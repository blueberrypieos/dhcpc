/*
 * SPDX-License-Identifier: BSD-2-Clause AND LicenseRef-BSD-3-Clause-ISC
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 *
 * dhcpc: Blueberry Pie OS's DHCP client (RFC 2131, 2132) for Ethernet
 * interfaces.
 *
 *   dhcpc [-1] [-t SECONDS] INTERFACE
 *   dhcpc -a
 *   dhcpc -P
 *   dhcpc -p INTERFACE [ROUTER]
 *   dhcpc -p auto
 *
 * -P lists the IPv4 preference and usable, confirmed DHCP gateways.
 * -p prefers one of these interfaces until reboot or a return to auto.
 * With ROUTER, the current lease must still offer that gateway.
 * Automatic selection takes over while the preferred link is unavailable.
 *
 * It gets a lease, gives the interface its address and a subnet route of
 * its own, records the lease in /var/run/dhcpc/INTERFACE, then stays in
 * the background to keep it (-1: exit once configured). -t limits the
 * wait for the first lease (default 30 seconds); the exit status says
 * whether one came. Without one, it goes on asking in the background: at
 * boot the link, a switch port (spanning tree holds a new one for 30 s or
 * more) or the server can take longer than that.
 *
 * It follows the interface. When the interface goes, it keeps the lease.
 * When an interface of that name comes back with the same hardware
 * address, it asks for that lease again, and otherwise for a new one. It
 * brings the interface up, so that the link starts, and waits up to 10 s
 * for the link before it asks. When the link comes back, it asks for the
 * lease again. Without an answer the address stays until a new lease
 * binds or the old one ends. A dhcpc that starts takes over the lease an
 * earlier one left for the interface, if its address is still set. An
 * address the interface has without a record, as after a soft reboot, is
 * asked for again with INIT-REBOOT, and goes if no server confirms it; the
 * default route stays meanwhile. An address that does not go when it
 * should is tried again every 5 s.
 *
 * In automatic mode the default goes through the lowest-numbered connected Ethernet
 * interface with a lease and a router, en0 before en1, and a lease a
 * server has confirmed goes before one that stays without an answer.
 * /var/run/resolv.conf, which /etc/resolv.conf links to, has that lease's
 * name servers, and mDNSResponder, which resolves names, is told. Every
 * dhcpc chooses again when a lease starts or ends, and when an
 * interface's link or flags change. With no interface to choose, the
 * default route dhcpc set goes and resolv.conf has no name servers. A
 * router outside its lease's subnet is not used.
 *
 * Each other connected interface with a lease and a router has a default
 * route that counts on this interface only, so that answers from its
 * address leave by it. It goes with the lease and the link. A dhcpc that
 * is stopped removes its own, and any other sets it again while the lease
 * lasts, as after -1.
 *
 * It starts IPv6 on the interface too. When the link comes up, it asks the
 * IPv6 routers for an advertisement, from which the kernel makes addresses
 * and a default route. It asks three times, and four times more within
 * nine minutes while the kernel knows no router.
 *
 * After it saw the link go and come back, it asks the router of the next
 * lease by ARP. The network is another one when only hardware addresses
 * answer that differ from the earlier router's. Then the addresses go that IPv6 advertisements had given
 * before, and the IPv6 routers of the interface, unless a router there or
 * an IPv6 default route is static, and it asks the routers again. On the
 * same network, without a lease or an answer, they stay until
 * their lifetime ends. Addresses, routers and routes set by hand stay, but
 * a learned route that was only changed by hand goes with its router.
 *
 * The IPv6 default route goes through the interface that has the IPv4
 * default route, and otherwise through the lowest-numbered connected
 * Ethernet interface. IPv6 name servers are not used. With -1 dhcpc
 * usually ends before it has asked the IPv6 routers.
 *
 * -a starts a dhcpc for each Ethernet interface there is, and for each
 * one that appears later, and stays in the foreground. One dhcpc runs for
 * each interface.
 *
 * On a full disk dhcpc keeps its records in shared memory, and tries every
 * 5 s to write them to files again. /var/run/resolv.conf stays as it was,
 * or is missing after a start of the system, until dhcpc can write it. The
 * locks are in /var/db/dhcpc.lock. If there is no room for this file, dhcpc
 * goes on without a lock, asks for it every 5 s, and ends when another
 * dhcpc has it.
 *
 * dhcpc sends and receives through BPF, since the interface has no
 * address to send from at first. Renewing goes through a UDP socket bound
 * to the leased address and the interface.
 */

#include <sys/types.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/time.h>

#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_var.h>
#include <net/net_kev.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "client.h"
#include "ip6.h"
#include "msg.h"
#include "state.h"
#include "store.h"
#include "v6.h"

#define CLIENT_PORT     68
#define SERVER_PORT     67
#define CHECK_MS        60000   /* how often a worker looks at its interface without an event */
#define V6_ADDRS        32      /* autoconfigured addresses that are removed at most */
#define ARP_ASKS        3
#define ARP_MS          1000
#define REMOVE_TRIES    4
#define V6_FIRST_MS     2000    /* the link-local address is past its duplicate check by then */
#define SLEPT_MS        5000    /* a longer standstill of the uptime is a sleep */
#define RETRY_MS        5000    /* how often a record or an address that would not go is tried again */

static const char *ifname;
static unsigned int ifindex;    /* the interface the client is on, 0 if none */
static uint8_t mac[6];
static int bpf = -1;
static u_int bpflen;
static uint8_t *bpfbuf;
static FILE *logfile;
static bool foreground = true;
static bool once;                /* -1 */
static int stop_pipe[2];
static bool stopping;           /* a signal asks dhcpc to end */
static int kev = -1;
static int sink = -1;           /* port 68, so that unicast replies do not draw port unreachables */
static unsigned int bpf_gen;    /* counts BPF's opens and closes */
static uint32_t bpf_client_gen; /* the client's arrival BPF was opened for */
static bool subnet_added, elect_wanted;
static struct record rec;       /* what /var/run/dhcpc/IF says, or is to say */
static bool rec_dirty;          /* rec could not be kept */
static bool unlocked;           /* the lock for the interface could not be asked for */
static bool resolv_dirty;       /* /var/run/resolv.conf could not be written */
static int64_t retry_at;        /* when these and rec's addresses to remove are tried again */
static struct client cl;
static struct v6ask ask;        /* the questions to the interface's IPv6 routers */
static bool v6_on;              /* IPv6 is started on the interface */
static struct network net;      /* of the confirmed lease */
static struct network before;   /* before the link went, while lost */
static bool lost;               /* the link went, and no lease has told the network since */
static struct {                 /* the ARP questions to the lease's router */
	int left;
	bool sent;
	int64_t at;
} arp;
static struct {                 /* what IPv6 kept from before the link went, and its removal */
	struct v6addr addr[V6_ADDRS];
	int n;
	bool unread;            /* the addresses could not be read: nothing is removed */
	bool routers;
	int tries;
	int64_t at;
} old;

static void elect(void);

static int64_t
uptime(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_UPTIME_RAW, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void
nap(int64_t ms)
{
	struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000 };

	while (ms > 0 && nanosleep(&ts, &ts) != 0 && errno == EINTR) {
	}
}

/* To /var/log/dhcpc.log, and to standard error until dhcpc goes to the background. */
static void
logmsg(const char *fmt, ...)
{
	va_list ap;
	char when[32], text[600];
	time_t now = time(NULL);

	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (logfile == NULL && (logfile = fopen("/var/log/dhcpc.log", "a")) != NULL) {
		fcntl(fileno(logfile), F_SETFD, FD_CLOEXEC);
	}
	if (logfile != NULL) {
		strftime(when, sizeof(when), "%b %e %H:%M:%S", localtime(&now));
		fprintf(logfile, "%s dhcpc[%d]: %s\n", when, (int)getpid(), text);
		fflush(logfile);
	}
	if (foreground) {
		fprintf(stderr, "dhcpc: %s\n", text);
	}
}

/* The last failure of one kind of request, to log it once. */
struct fault {
	const char *step;
	int err;
};

/* Log that step failed on interface name, unless f has it already. With step NULL it went well. */
static void
fault_log(struct fault *f, const char *name, const char *step)
{
	int e = errno;

	if (step != NULL && (f->step != step || f->err != e)) {
		logmsg("%s: %s: %s", name, step, strerror(e));
	}
	f->step = step;
	f->err = e;
}

/* The kernel's data link events: interfaces coming and going, links, flags. */
static void
kev_open(void)
{
	struct kev_request req = { KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS };

	kev = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
	if (kev >= 0 && (ioctl(kev, SIOCSKEVFILT, &req) != 0 || fcntl(kev, F_SETFL, O_NONBLOCK) != 0 ||
	    fcntl(kev, F_SETFD, FD_CLOEXEC) != 0)) {
		close(kev);
		kev = -1;
	}
}

/* Call f with each waiting event's interface name and code. */
static void
kev_read(void (*f)(const char *name, uint32_t code))
{
	union {
		struct kern_event_msg m;
		uint8_t buf[1024];
	} in;

	for (;;) {
		ssize_t n = recv(kev, &in, sizeof(in), 0);
		if (n < (ssize_t)(KEV_MSG_HEADER_SIZE + sizeof(struct net_event_data))) {
			break;
		}
		if (in.m.vendor_code != KEV_VENDOR_APPLE || in.m.kev_class != KEV_NETWORK_CLASS ||
		    in.m.kev_subclass != KEV_DL_SUBCLASS) {
			continue;
		}
		const struct net_event_data *d = (const struct net_event_data *)(const void *)in.m.event_data;
		char name[IFNAMSIZ + 16];
		snprintf(name, sizeof(name), "%.*s%u", IFNAMSIZ, d->if_name, d->if_unit);
		f(name, in.m.event_code);
	}
}

/* The interface's hardware address, if it has one of 6 bytes. */
static bool
get_mac(const char *name, uint8_t out[6])
{
	struct ifaddrs *ifa, *p;
	bool found = false;

	if (getifaddrs(&ifa) != 0) {
		return false;
	}
	for (p = ifa; p; p = p->ifa_next) {
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_LINK && !strcmp(p->ifa_name, name)) {
			struct sockaddr_dl *sdl = (struct sockaddr_dl *)(void *)p->ifa_addr;
			if (sdl->sdl_alen == 6) {
				memcpy(out, LLADDR(sdl), 6);
				found = true;
			}
		}
	}
	freeifaddrs(ifa);
	return found;
}

/* Bring the interface up: the driver then starts its link. */
static void
if_up(void)
{
	struct ifreq ifr;
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	if (s < 0) {
		return;
	}
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_UP)) {
		ifr.ifr_flags |= IFF_UP;
		ioctl(s, SIOCSIFFLAGS, &ifr);
	}
	close(s);
}

/* The link is active, or the driver does not report one. */
static bool
link_now(const char *name)
{
	struct ifmediareq ifmr;
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	bool up = true;

	if (s < 0) {
		return true;
	}
	memset(&ifmr, 0, sizeof(ifmr));
	strlcpy(ifmr.ifm_name, name, sizeof(ifmr.ifm_name));
	if (ioctl(s, SIOCGIFMEDIA, &ifmr) == 0 && (ifmr.ifm_status & IFM_AVALID)) {
		up = (ifmr.ifm_status & IFM_ACTIVE) != 0;
	}
	close(s);
	return up;
}

/*
 * The filter program in bpf_open() is from BSD dhclient's bpf.c, under
 * this notice:
 *
 * Copyright (c) 1995, 1996, 1998, 1999
 * The Internet Software Consortium.    All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of The Internet Software Consortium nor the names
 *    of its contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INTERNET SOFTWARE CONSORTIUM AND
 * CONTRIBUTORS ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED.  IN NO EVENT SHALL THE INTERNET SOFTWARE CONSORTIUM OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF
 * USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
 * OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT
 * OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * This software has been written for the Internet Software Consortium
 * by Ted Lemon <mellon@fugue.com> in cooperation with Vixie
 * Enterprises.  To learn more about the Internet Software Consortium,
 * see ``http://www.vix.com/isc''.  To learn more about Vixie
 * Enterprises, see ``http://www.vix.com''.
 */

/* A BPF device on the interface that passes UDP datagrams to port 68 and answers to ARP. */
static void
bpf_open(void)
{
	static struct bpf_insn filter[] = {
		BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),                 /* ethertype */
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_IP, 0, 8),
		BPF_STMT(BPF_LD + BPF_B + BPF_ABS, 23),                 /* IP protocol */
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, IPPROTO_UDP, 0, 10),
		BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 20),                 /* fragment offset */
		BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 0x1fff, 8, 0),
		BPF_STMT(BPF_LDX + BPF_B + BPF_MSH, 14),                /* IP header length */
		BPF_STMT(BPF_LD + BPF_H + BPF_IND, 16),                 /* UDP destination port */
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, CLIENT_PORT, 0, 5),
		BPF_STMT(BPF_RET + BPF_K, (u_int)-1),
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ETHERTYPE_ARP, 0, 3),
		BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 20),                 /* ARP operation */
		BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, ARPOP_REPLY, 0, 1),
		BPF_STMT(BPF_RET + BPF_K, (u_int)-1),
		BPF_STMT(BPF_RET + BPF_K, 0),
	};
	struct bpf_program prog = { sizeof(filter) / sizeof(filter[0]), filter };

	struct ifreq ifr;
	u_int one = 1;
	char dev[16];

	for (int i = 0; i < 256 && bpf < 0; i++) {
		snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
		bpf = open(dev, O_RDWR);
		if (bpf < 0 && errno != EBUSY) {
			break;
		}
	}
	if (bpf < 0) {
		logmsg("%s: no BPF device: %s", ifname, strerror(errno));
		return;
	}
	bpf_gen++;
	bpf_client_gen = cl.gen;
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (fcntl(bpf, F_SETFL, O_NONBLOCK) != 0 || fcntl(bpf, F_SETFD, FD_CLOEXEC) != 0 ||
	    ioctl(bpf, BIOCSETIF, &ifr) < 0 || ioctl(bpf, BIOCIMMEDIATE, &one) < 0 ||
	    ioctl(bpf, BIOCSHDRCMPLT, &one) < 0 || ioctl(bpf, BIOCSETF, &prog) < 0 ||
	    ioctl(bpf, BIOCGBLEN, &bpflen) < 0 || ioctl(bpf, BIOCFLUSH) < 0) {
		logmsg("%s: BPF: %s", ifname, strerror(errno));
		close(bpf);
		bpf = -1;
		return;
	}
	free(bpfbuf);
	bpfbuf = malloc(bpflen);
	if (bpfbuf == NULL) {
		err(1, "malloc");
	}
}

static void
bpf_close(void)
{
	if (bpf >= 0) {
		close(bpf);
		bpf_gen++;
	}
	bpf = -1;
}

/* BPF is on the interface the client follows: its name, index and hardware address. */
static bool
bpf_is_ours(void)
{
	struct ifreq ifr;
	uint8_t now[6];

	memset(&ifr, 0, sizeof(ifr));
	return bpf >= 0 && ioctl(bpf, BIOCGETIF, &ifr) == 0 &&
	    strncmp(ifr.ifr_name, ifname, sizeof(ifr.ifr_name)) == 0 && if_nametoindex(ifname) == ifindex &&
	    get_mac(ifname, now) && memcmp(now, mac, sizeof(now)) == 0;
}

static struct sockaddr_in
sin_of(struct in_addr a)
{
	struct sockaddr_in s;
	memset(&s, 0, sizeof(s));
	s.sin_len = sizeof(s);
	s.sin_family = AF_INET;
	s.sin_addr = a;
	return s;
}

/*
 * Renewing: m through a UDP socket from port 68 at the leased address to
 * the server, which the kernel routes on this interface.
 */
static void
send_unicast(const struct csend *m, const char *host)
{
	uint8_t d[MSG_DHCP_MAX];
	struct sockaddr_in from = sin_of(m->ciaddr), to = sin_of(m->dst);
	size_t len = msg_payload(d, m, mac, host);
	int one = 1, s = socket(AF_INET, SOCK_DGRAM, 0);

	from.sin_port = htons(CLIENT_PORT);
	to.sin_port = htons(SERVER_PORT);
	if (s < 0 || fcntl(s, F_SETFD, FD_CLOEXEC) != 0 ||
	    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0 ||
	    setsockopt(s, IPPROTO_IP, IP_BOUND_IF, &ifindex, sizeof(ifindex)) != 0 ||
	    bind(s, (struct sockaddr *)&from, sizeof(from)) != 0 ||
	    sendto(s, d, len, 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)len) {
		logmsg("%s: renewing with %s: %s", ifname, inet_ntoa(m->dst), strerror(errno));
	}
	if (s >= 0) {
		close(s);
	}
}

/* Send m: broadcast through BPF, or through a UDP socket when it is unicast. */
static void
send_msg(const struct csend *m)
{
	uint8_t frame[MSG_FRAME_MAX];
	char host[256];
	size_t len;

	if (gethostname(host, sizeof(host)) != 0) {
		host[0] = '\0';
	}
	host[sizeof(host) - 1] = '\0';
	if (m->unicast) {
		send_unicast(m, host);
		return;
	}
	if (bpf < 0) {
		return;
	}
	len = msg_build(frame, m, mac, host);
	if (write(bpf, frame, len) != (ssize_t)len) {
		logmsg("%s: send: %s", ifname, strerror(errno));
	}
}

static void
del_addr(struct in_addr addr)
{
	struct ifreq ifr;
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in sin = sin_of(addr);

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
	ioctl(s, SIOCDIFADDR, &ifr);
	close(s);
}

static bool
set_addr(const struct lease *l)
{
	struct ifaliasreq ifra;
	struct in_addr bcast = lease_broadcast(l);
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	bool ok;

	memset(&ifra, 0, sizeof(ifra));
	strlcpy(ifra.ifra_name, ifname, sizeof(ifra.ifra_name));
	struct sockaddr_in a = sin_of(l->addr), m = sin_of(l->mask), b = sin_of(bcast);
	memcpy(&ifra.ifra_addr, &a, sizeof(a));
	memcpy(&ifra.ifra_mask, &m, sizeof(m));
	memcpy(&ifra.ifra_broadaddr, &b, sizeof(b));
	ok = ioctl(s, SIOCAIFADDR, &ifra) == 0;
	if (!ok) {
		logmsg("SIOCAIFADDR: %s", strerror(errno));
	}
	close(s);
	return ok;
}

/* Log a default route that cannot be set or removed: once, then once an hour until one is set. */
static bool
route_log(const struct droute *r, bool scoped, bool set, bool ok)
{
	static int64_t next[2][32];
	int64_t *at = &next[scoped][r->ifindex % 32], now = uptime();
	int e = errno;

	if (!ok && (*at == 0 || now >= *at)) {
		logmsg("%s: %sdefault route: %s", r->name, scoped ? "scoped " : "", strerror(e));
		*at = now + 3600000;
	} else if (ok && set) {
		*at = 0;
	}
	return ok;
}

/*
 * Change the default route to go through r, or add it. A scoped one counts
 * on r's interface only. Without a router in r only the interface changes.
 */
static bool
put_default_route(const struct droute *r, bool scoped)
{
	struct rtset {
		struct rt_msghdr rtm;
		struct sockaddr_in dst, gw, mask;
		struct sockaddr_dl ifp;
	} msg;
	int s = socket(PF_ROUTE, SOCK_RAW, AF_INET), e;
	bool ok = false;

	if (s < 0) {
		return false;
	}
	for (int type = RTM_CHANGE;; type = RTM_ADD) {
		struct in_addr any = { 0 };
		memset(&msg, 0, sizeof(msg));
		msg.rtm.rtm_msglen = sizeof(msg);
		msg.rtm.rtm_version = RTM_VERSION;
		msg.rtm.rtm_type = (u_char)type;
		msg.rtm.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | (scoped ? RTF_IFSCOPE : 0);
		msg.rtm.rtm_index = scoped ? (u_short)r->ifindex : 0;
		msg.rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK | RTA_IFP;
		msg.rtm.rtm_seq = 1;
		msg.rtm.rtm_pid = getpid();
		msg.dst = sin_of(any);
		msg.gw = sin_of(r->router);
		msg.mask = sin_of(any);
		msg.ifp.sdl_len = sizeof(msg.ifp);
		msg.ifp.sdl_family = AF_LINK;
		msg.ifp.sdl_index = (u_short)r->ifindex;
		if (r->router.s_addr == 0) {
			msg.rtm.rtm_addrs &= ~RTA_GATEWAY;
			msg.rtm.rtm_msglen -= sizeof(msg.gw);
			memmove((uint8_t *)&msg + offsetof(struct rtset, gw), &msg.mask, sizeof(msg.mask) + sizeof(msg.ifp));
		}
		ok = write(s, &msg, msg.rtm.rtm_msglen) >= 0;
		if (ok || errno != ESRCH || type == RTM_ADD) {
			break;
		}
	}
	e = errno;
	close(s);
	errno = e;
	return ok;
}

/*
 * The lease's subnet route, scoped to the interface, as route add -net
 * NET -interface IF -ifscope IF makes it: xnu adds none for a second
 * interface on a subnet that has one. Deleted only if added here, or
 * found already there, as after a soft reboot.
 */
static void
subnet_route(int type, const struct lease *l)
{
	struct {
		struct rt_msghdr rtm;
		struct sockaddr_in dst;
		struct sockaddr_dl gw;
		struct sockaddr_in mask;
	} msg;
	struct ifaddrs *ifa, *p;
	struct in_addr net = { l->addr.s_addr & l->mask.s_addr };
	unsigned int index = if_nametoindex(ifname);
	int s;

	if (index == 0 || (type == RTM_DELETE && !subnet_added)) {
		return;
	}
	memset(&msg, 0, sizeof(msg));
	msg.gw.sdl_len = sizeof(msg.gw);
	msg.gw.sdl_family = AF_LINK;
	msg.gw.sdl_index = (u_short)index;
	if (getifaddrs(&ifa) == 0) {
		for (p = ifa; p; p = p->ifa_next) {
			if (p->ifa_addr && p->ifa_addr->sa_family == AF_LINK && !strcmp(p->ifa_name, ifname) &&
			    p->ifa_addr->sa_len <= sizeof(msg.gw)) {
				memcpy(&msg.gw, p->ifa_addr, p->ifa_addr->sa_len);
				msg.gw.sdl_len = sizeof(msg.gw);
			}
		}
		freeifaddrs(ifa);
	}
	msg.rtm.rtm_msglen = sizeof(msg);
	msg.rtm.rtm_version = RTM_VERSION;
	msg.rtm.rtm_type = (u_char)type;
	msg.rtm.rtm_flags = RTF_UP | RTF_STATIC | RTF_IFSCOPE;
	msg.rtm.rtm_index = (u_short)index;
	msg.rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	msg.rtm.rtm_seq = 1;
	msg.rtm.rtm_pid = getpid();
	msg.dst = sin_of(net);
	msg.mask = sin_of(l->mask);
	s = socket(PF_ROUTE, SOCK_RAW, AF_INET);
	if (s < 0) {
		return;
	}
	if (write(s, &msg, sizeof(msg)) >= 0 || type == RTM_DELETE) {
		subnet_added = type == RTM_ADD;
	} else if (errno == EEXIST) {
		subnet_added = true;
	} else {
		logmsg("%s: subnet route: %s", ifname, strerror(errno));
	}
	close(s);
}

/*
 * Write /var/run/resolv.conf from interface name's lease, if it changes it,
 * even with no name servers; with l NULL, for no lease. If it cannot be
 * written, it stays as it was, and is tried again.
 */
static bool
write_resolv_conf(const char *name, const struct lease *l)
{
	static struct fault fault;
	const char *tmp = "/var/run/resolv.conf.dhcpc";
	char text[1024], old[1024];
	size_t len = resolv_text(text, sizeof(text), name, l);
	FILE *f;
	bool ok;

	if (len >= sizeof(text)) {
		return false;
	}
	f = fopen("/var/run/resolv.conf", "r");
	if (f != NULL) {
		size_t n = fread(old, 1, sizeof(old), f);
		ok = !ferror(f) && n == len && memcmp(old, text, len) == 0;
		fclose(f);
		if (ok) {
			resolv_dirty = false;
			return true;
		}
	}
	resolv_dirty = true;
	f = fopen(tmp, "w");
	if (f == NULL) {
		fault_log(&fault, tmp, "cannot write the name servers");
		return false;
	}
	ok = fwrite(text, 1, len, f) == len;
	if (fclose(f) != 0 || !ok || rename(tmp, "/var/run/resolv.conf") != 0) {
		fault_log(&fault, "/var/run/resolv.conf", "cannot write the name servers");
		unlink(tmp);
		return false;
	}
	fault_log(&fault, tmp, NULL);
	resolv_dirty = false;
	/* mDNSResponder re-reads it on a hangup. */
	FILE *pidf = fopen("/var/run/mDNSResponder.pid", "r");
	int pid;
	if (pidf != NULL) {
		if (fscanf(pidf, "%d", &pid) == 1 && pid > 1) {
			kill(pid, SIGHUP);
		}
		fclose(pidf);
	}
	return true;
}

/* Keep len bytes of text as name, in memory if the disk takes no file. */
static enum stored
keep(const char *name, const char *text, size_t len)
{
	static struct fault fault;
	enum stored r = store_write(name, text, len);

	fault_log(&fault, STATE_DIR, r == STORE_FILE ? NULL : r == STORE_MEMORY ?
	    "no file can be written, using memory" : "nothing can be kept");
	return r;
}

/*
 * Keep rec as IF, for the election and for a dhcpc that takes the
 * interface over. If it cannot be kept, it is tried again.
 */
static bool
save(void)
{
	char text[STATE_TEXT_MAX];
	enum stored r = STORE_FAILED;
	size_t len;

	memcpy(rec.mac, mac, sizeof(rec.mac));
	rec.ifindex = ifindex;
	if (ifindex == 0) {
		rec.has_lease = false;
	}
	len = record_format(text, sizeof(text), &rec);
	if (len < sizeof(text)) {
		r = keep(ifname, text, len);
	}
	rec_dirty = r == STORE_FAILED;
	return !rec_dirty;
}

/* Interface name's record, if there is one and it is whole. If it cannot be read, errno is not ENOENT. */
static bool
read_state(const char *name, struct record *r)
{
	char text[STATE_TEXT_MAX];
	ssize_t len = store_read(name, text, sizeof(text));

	if (len >= 0) {
		errno = ENOENT;
	}
	return len >= 0 && record_parse(text, (size_t)len, r);
}

#define MARKER          ".default"
#define PREFERENCE      ".preferred"

/* The marker of the default routes dhcpc set, if it is there and whole. */
static bool
read_marker(struct marker *m)
{
	char text[STATE_TEXT_MAX];
	ssize_t len = store_read(MARKER, text, sizeof(text));

	memset(m, 0, sizeof(*m));
	return len >= 0 && marker_parse(text, (size_t)len, m);
}

static bool
write_marker(const struct marker *m)
{
	char text[STATE_TEXT_MAX];
	size_t len = marker_format(text, sizeof(text), m);

	return len < sizeof(text) && keep(MARKER, text, len) != STORE_FAILED;
}

/* Whether interface name has addr, or its addresses could not be read. */
static enum addrstate
addr_state(const char *name, struct in_addr addr)
{
	struct ifaddrs *ifa, *p;
	enum addrstate st = ADDR_ABSENT;

	if (getifaddrs(&ifa) != 0) {
		return ADDR_UNKNOWN;
	}
	for (p = ifa; p; p = p->ifa_next) {
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && !strcmp(p->ifa_name, name) &&
		    ((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr.s_addr == addr.s_addr) {
			st = ADDR_SET;
		}
	}
	freeifaddrs(ifa);
	return st;
}

/* Interface name has addr. */
static bool
has_addr(const char *name, struct in_addr addr)
{
	return addr_state(name, addr) == ADDR_SET;
}

/* Interface name's first IPv4 address, and its mask. */
static bool
first_inet(const char *name, struct in_addr *addr, struct in_addr *mask)
{
	struct ifaddrs *ifa, *p;
	bool found = false;

	if (getifaddrs(&ifa) != 0) {
		return false;
	}
	for (p = ifa; p && !found; p = p->ifa_next) {
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && !strcmp(p->ifa_name, name)) {
			*addr = ((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr;
			mask->s_addr = p->ifa_netmask != NULL ?
			    ((struct sockaddr_in *)(void *)p->ifa_netmask)->sin_addr.s_addr : 0;
			found = true;
		}
	}
	freeifaddrs(ifa);
	return found;
}

/* Interface name has addr, with mask and broadcast. */
static bool
addr_as(const char *name, struct in_addr addr, struct in_addr *mask, struct in_addr *broadcast)
{
	struct ifaddrs *ifa, *p;
	bool found = false;

	if (getifaddrs(&ifa) != 0) {
		return false;
	}
	for (p = ifa; p && !found; p = p->ifa_next) {
		if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && !strcmp(p->ifa_name, name) &&
		    ((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr.s_addr == addr.s_addr) {
			mask->s_addr = p->ifa_netmask != NULL ?
			    ((struct sockaddr_in *)(void *)p->ifa_netmask)->sin_addr.s_addr : 0;
			broadcast->s_addr = p->ifa_broadaddr != NULL && p->ifa_broadaddr->sa_family == AF_INET ?
			    ((struct sockaddr_in *)(void *)p->ifa_broadaddr)->sin_addr.s_addr : 0;
			found = true;
		}
	}
	freeifaddrs(ifa);
	return found;
}

/* Up, running, and with an active link where the media says. */
static bool
connected(const char *name)
{
	struct ifreq ifr;
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	bool up = false;

	if (s < 0) {
		return false;
	}
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0 && (ifr.ifr_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING)) {
		up = link_now(name);
	}
	close(s);
	return up;
}

/* An RTM_GET reply: its header, and its addresses, each copied into a whole sockaddr_in. */
struct rtget {
	struct rt_msghdr rtm;
	struct sockaddr_in sa[RTAX_MAX];
};

/* The route to dst with mask, scoped to the interface with index if it is not 0. */
static enum probe
route_get(struct in_addr dst, struct in_addr mask, unsigned int index, struct rtget *g)
{
	struct {
		struct rt_msghdr rtm;
		uint8_t space[512];
	} msg;
	struct sockaddr_in d = sin_of(dst), m = sin_of(mask), a = sin_of((struct in_addr){ 0 });
	struct timeval tv = { 1, 0 };
	pid_t pid = getpid();
	enum probe found = PROBE_FAILED;
	int s = socket(PF_ROUTE, SOCK_RAW, AF_INET);

	memset(g, 0, sizeof(*g));
	if (s < 0) {
		return PROBE_FAILED;
	}
	setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	memset(&msg, 0, sizeof(msg));
	msg.rtm.rtm_version = RTM_VERSION;
	msg.rtm.rtm_type = RTM_GET;
	msg.rtm.rtm_addrs = RTA_DST | RTA_NETMASK | RTA_IFA;
	msg.rtm.rtm_flags = index != 0 ? RTF_IFSCOPE : 0;
	msg.rtm.rtm_index = (u_short)index;
	msg.rtm.rtm_seq = 2;
	msg.rtm.rtm_pid = pid;
	memcpy(msg.space, &d, sizeof(d));
	memcpy(msg.space + sizeof(d), &m, sizeof(m));
	memcpy(msg.space + sizeof(d) + sizeof(m), &a, sizeof(a));
	msg.rtm.rtm_msglen = (u_short)(sizeof(msg.rtm) + sizeof(d) + sizeof(m) + sizeof(a));
	if (write(s, &msg, msg.rtm.rtm_msglen) < 0) {
		found = errno == ESRCH ? PROBE_NONE : PROBE_FAILED;
		close(s);
		return found;
	}
	for (int tries = 0; tries < 50; tries++) {
		ssize_t n = read(s, &msg, sizeof(msg));
		if (n < (ssize_t)sizeof(msg.rtm)) {
			break;
		}
		if (msg.rtm.rtm_type != RTM_GET || msg.rtm.rtm_seq != 2 || msg.rtm.rtm_pid != pid) {
			continue;
		}
		if (msg.rtm.rtm_errno != 0) {
			found = msg.rtm.rtm_errno == ESRCH ? PROBE_NONE : PROBE_FAILED;
			break;
		}
		uint8_t sa[RT_ADDRS][16];

		found = PROBE_FOUND;
		g->rtm = msg.rtm;
		rt_addrs(msg.space, (size_t)n - sizeof(msg.rtm), (unsigned int)msg.rtm.rtm_addrs, sa);
		for (int bit = 0; bit < RT_ADDRS && bit < RTAX_MAX; bit++) {
			memcpy(&g->sa[bit], sa[bit], sizeof(g->sa[bit]));
		}
		break;
	}
	close(s);
	return found;
}

/*
 * The default route that counts on the interface with index: its scoped
 * one, or the general one if that goes through it. With index 0 the
 * general one, unless a scoped one on the same interface hides it.
 */
static void
default_on(unsigned int index, struct kroute *k)
{
	const int scoped = RTF_IFSCOPE | RTF_GATEWAY | RTF_STATIC;
	struct rtget g;

	memset(k, 0, sizeof(*k));
	k->probe = route_get((struct in_addr){ 0 }, (struct in_addr){ 0 }, index, &g);
	if (k->probe != PROBE_FOUND) {
		return;
	}
	if (g.sa[RTAX_GATEWAY].sin_family == AF_INET) {
		k->r.router = g.sa[RTAX_GATEWAY].sin_addr;
		k->scoped = (g.rtm.rtm_flags & scoped) == scoped;
	}
	if (g.sa[RTAX_IFA].sin_family == AF_INET) {
		k->source = g.sa[RTAX_IFA].sin_addr;
	}
	k->r.ifindex = g.rtm.rtm_index;
	if (if_indextoname(k->r.ifindex, k->r.name) == NULL) {
		k->r.name[0] = '\0';
	}
}

static void
default_route(struct kroute *k)
{
	default_on(0, k);
}

/* k's interface no longer has the address that is k's source. */
static bool
source_gone(const struct kroute *k)
{
	return k->probe == PROBE_FOUND && k->source.s_addr != 0 && addr_state(k->r.name, k->source) == ADDR_ABSENT;
}

/* l's subnet route, scoped to the interface, is there. */
static bool
subnet_present(const struct lease *l)
{
	struct in_addr net = { l->addr.s_addr & l->mask.s_addr };
	unsigned int index = if_nametoindex(ifname);
	struct rtget g;

	return index != 0 && route_get(net, l->mask, index, &g) == PROBE_FOUND &&
	    (g.rtm.rtm_flags & (RTF_IFSCOPE | RTF_GATEWAY)) == RTF_IFSCOPE && g.rtm.rtm_index == index &&
	    g.sa[RTAX_DST].sin_addr.s_addr == net.s_addr && g.sa[RTAX_NETMASK].sin_addr.s_addr == l->mask.s_addr;
}

/* Add l's subnet route only if it is not there: adding a route clears the ARP entries under it. */
static void
subnet_ensure(const struct lease *l)
{
	if (subnet_present(l)) {
		subnet_added = true;
	} else {
		subnet_route(RTM_ADD, l);
	}
}

/* Remove the default route r, or the scoped one: true if it is gone. */
static bool
delete_default_route(const struct droute *r, bool scoped)
{
	struct {
		struct rt_msghdr rtm;
		struct sockaddr_in dst, gw, mask;
	} msg;
	struct in_addr any = { 0 };
	bool ok;
	int s = socket(PF_ROUTE, SOCK_RAW, AF_INET);

	if (s < 0) {
		return false;
	}
	memset(&msg, 0, sizeof(msg));
	msg.rtm.rtm_msglen = sizeof(msg);
	msg.rtm.rtm_version = RTM_VERSION;
	msg.rtm.rtm_type = RTM_DELETE;
	msg.rtm.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | (scoped ? RTF_IFSCOPE : 0);
	msg.rtm.rtm_index = scoped ? (u_short)r->ifindex : 0;
	msg.rtm.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	msg.rtm.rtm_seq = 3;
	msg.rtm.rtm_pid = getpid();
	msg.dst = sin_of(any);
	msg.gw = sin_of(r->router);
	msg.mask = sin_of(any);
	ok = write(s, &msg, sizeof(msg)) >= 0 || errno == ESRCH;
	route_log(r, scoped, false, ok);
	close(s);
	return ok;
}

/*
 * Make r the general default route. A scoped one on r's interface, or on
 * that of the present one, would hide it and goes first. While the present
 * one is on another interface, the kernel may find the router through this
 * route alone and refuse the change: then the interface is changed first.
 * If the router cannot follow, the route goes back, or goes when its own
 * router is out of reach there too.
 */
static bool
set_default_route(const struct droute *r)
{
	struct droute to = *r, back;
	struct kroute k;
	bool ok;

	if (r->router.s_addr == 0) {
		return false;
	}
	default_on(r->ifindex, &k);
	if (k.scoped && !delete_default_route(&k.r, true)) {
		return false;
	}
	default_route(&k);
	if (k.scoped) {
		if (!delete_default_route(&k.r, true)) {
			return false;
		}
		default_route(&k);
	}
	back = k.r;
	to.router.s_addr = back.router.s_addr = 0;
	ok = put_default_route(r, false);
	if (!ok && errno == EADDRINUSE && put_default_route(&to, false)) {
		ok = put_default_route(r, false);
		route_log(r, false, true, ok);
		if (!ok && (source_gone(&k) || !put_default_route(&back, false))) {
			delete_default_route(&k.r, false);
		}
		return ok;
	}
	return route_log(r, false, true, ok);
}

static bool
route_matches(const struct kroute *k, const struct droute *r)
{
	if (r == NULL) {
		return k->probe == PROBE_NONE;
	}
	return k->probe == PROBE_FOUND && k->r.ifindex == r->ifindex && k->r.router.s_addr == r->router.s_addr;
}

static bool
restore_default_route(const struct kroute *before, const struct droute *target, struct kroute *now)
{
	const struct droute *old = before->probe == PROBE_FOUND ? &before->r : NULL;
	bool ok;

	default_route(now);
	if (route_matches(now, old)) {
		return true;
	}
	if (now->probe == PROBE_FOUND && !route_matches(now, target)) {
		return false;
	}
	ok = old ? set_default_route(old) : target && delete_default_route(target, false);
	default_route(now);
	return now->probe == PROBE_FAILED ? ok : route_matches(now, old);
}

/* l's router is not in l's subnet. */
static bool
offlink(const struct lease *l)
{
	return l->router.s_addr != 0 && ((l->router.s_addr ^ l->addr.s_addr) & l->mask.s_addr) != 0;
}

/*
 * Give each interface that needs one its scoped default route, and remove
 * dhcpc's others: those on an interface with a lease of dhcpc's, or whose
 * source address is gone. The interface of the general one needs none.
 * While a found address is asked for, or the lease's router is not in its
 * subnet, the route stays.
 */
static void
scope_routes(void)
{
	struct if_nameindex *ifs = if_nameindex();
	uint8_t hw[6];

	if (!store_lock(false) && (errno == EACCES || errno == EPERM)) {
		goto done;
	}
	for (struct if_nameindex *p = ifs; p != NULL && p->if_index != 0; p++) {
		const char *name = p->if_name;
		struct droute want = { .ifindex = p->if_index };
		struct kroute k;
		struct record r;
		bool leased, current;

		if (v6_unit(name) < 0) {
			continue;
		}
		leased = read_state(name, &r) && r.has_lease && r.ifindex == p->if_index;
		default_on(p->if_index, &k);
		if (k.probe == PROBE_FAILED || (k.probe == PROBE_FOUND && !k.scoped)) {
			continue;
		}
		current = leased && get_mac(name, hw) &&
		    record_current(&r, hw, p->if_index, has_addr(name, r.l.addr), uptime()) && connected(name);
		if (current && r.status != L_FOUND && r.l.router.s_addr != 0 && !offlink(&r.l)) {
			strlcpy(want.name, name, sizeof(want.name));
			want.router = r.l.router;
			if (!route_matches(&k, &want) || source_gone(&k)) {
				route_log(&want, true, true, put_default_route(&want, true));
			}
		} else if (k.scoped && (source_gone(&k) ||
		    (leased && !(current && (r.status == L_FOUND || offlink(&r.l)))))) {
			delete_default_route(&k.r, true);
		}
	}
done:
	store_unlock();
	if (ifs != NULL) {
		if_freenameindex(ifs);
	}
}

/*
 * Choose the interface the default route goes through, by elect_choose()
 * over the interfaces whose record is current, and do as elect_plan()
 * says. Every dhcpc runs this, under a lock, and they all agree.
 * /var/run/dhcpc/.default lists the default routes dhcpc set, the new one
 * before the route changes, so that whenever a dhcpc stops, the routes it
 * may have set are listed.
 */
static int
select_gateway(bool list, const char *request, const char *gateway)
{
	struct candidate cand[32];
	char names[32][IFNAMSIZ];
	struct record recs[32];
	struct ifaddr4 set[32], covered[32];
	struct marker was, m;
	struct droute win;
	struct kroute k, after;
	struct record held;
	struct eplan ep;
	struct if_nameindex *ifs = NULL;
	int n = 0, ns = 0, best;
	bool known, found = false, stay = false, unrecorded = false;
	char previous[IFNAMSIZ] = { 0 };
	int rc = 0, preferred = -1;
	static struct fault fault;

	if (store_lock(list) || list) {
		fault_log(&fault, "/var/db", NULL);
	} else if (errno == EACCES || errno == EPERM) {
		rc = 1;
		goto done;
	} else {
		fault_log(&fault, "/var/db", "no lock for the default route");
	}
	int64_t now = uptime();
	ssize_t len = store_read(PREFERENCE, previous, sizeof(previous));
	if (len < 3 || strncmp(previous, "en", 2) || strspn(previous + 2, "0123456789") != (size_t)len - 2) {
		strlcpy(previous, "auto", sizeof(previous));
	}
	const char *choice = request ? request : previous;
	ifs = if_nameindex();
	if (ifs == NULL) {
		rc = 1;
		goto done;
	}
	for (struct if_nameindex *p = ifs; p->if_index != 0 && n < 32; p++) {
		const char *name = p->if_name;
		uint8_t hw[6];

		if (v6_unit(name) < 0) {
			continue;
		}
		if (!read_state(name, &recs[n])) {
			if (errno != ENOENT && !list) {
				rc = 1;
				goto done;
			}
			continue;
		}
		if (!recs[n].has_lease || !get_mac(name, hw) ||
		    !record_current(&recs[n], hw, p->if_index, has_addr(name, recs[n].l.addr), now)) {
			continue;
		}
		strlcpy(names[n], name, sizeof(names[n]));
		strlcpy(covered[n].name, name, sizeof(covered[n].name));
		covered[n].addr = recs[n].l.addr;
		cand[n].unit = v6_unit(name);
		cand[n].router = recs[n].l.router.s_addr != 0 && !offlink(&recs[n].l);
		cand[n].connected = connected(name);
		found |= recs[n].status == L_FOUND;
		cand[n].confirmed = recs[n].status == L_CONFIRMED;
		n++;
	}
	if (list) {
		printf("preferred %s\n", previous);
	}
	for (int i = 0; i < n; i++) {
		if (!cand[i].router || !cand[i].connected || !cand[i].confirmed) {
			continue;
		}
		const char *router = inet_ntoa(recs[i].l.router);
		if (list) {
			printf("%s %s\n", names[i], router);
		}
		if (strcmp(names[i], choice) == 0 && (!gateway || strcmp(gateway, router) == 0)) {
			preferred = i;
		}
	}
	if (list) {
		goto done;
	}
	if (request && preferred < 0 && strcmp(request, "auto")) {
		rc = 3;
		goto done;
	}
	known = read_marker(&was);
	if (!known) {
		struct ifaddrs *ifa, *p;

		if (getifaddrs(&ifa) != 0) {
			unrecorded = true;
		} else {
			for (p = ifa; p != NULL && ns < 32; p = p->ifa_next) {
				if (p->ifa_addr != NULL && p->ifa_addr->sa_family == AF_INET) {
					strlcpy(set[ns].name, p->ifa_name, sizeof(set[ns].name));
					set[ns++].addr = ((struct sockaddr_in *)(void *)p->ifa_addr)->sin_addr;
				}
			}
			unrecorded = p != NULL || unrecorded_address(set, ns, covered, n);
			freeifaddrs(ifa);
		}
	}
	default_route(&k);
	if (k.scoped && read_state(k.r.name, &held) && held.has_lease && delete_default_route(&k.r, true)) {
		default_route(&k);
	}
	/* A renewal with a router that is not used does not end what the interface has. */
	for (int i = 0; i < n; i++) {
		if (cand[i].connected && offlink(&recs[i].l) &&
		    (k.probe == PROBE_FAILED || recs[i].ifindex == k.r.ifindex)) {
			found = true;
			stay |= cand[i].confirmed && !source_gone(&k);
		}
	}
	best = preferred >= 0 ? preferred : stay ? -1 : elect_choose(cand, n);
	memset(&win, 0, sizeof(win));
	if (best >= 0) {
		strlcpy(win.name, names[best], sizeof(win.name));
		win.ifindex = recs[best].ifindex;
		win.router = recs[best].l.router;
	}
	const struct droute *target = best >= 0 ? &win : NULL;
	const struct lease *lease = best >= 0 ? &recs[best].l : NULL;
	elect_plan(target, found, unrecorded, known ? &was : NULL, &k, &ep);
	if (request && (ep.resolv || ep.clear) && k.probe == PROBE_FAILED) {
		rc = 4;
		goto done;
	}
	if (request && keep(PREFERENCE, request, strlen(request)) == STORE_FAILED) {
		rc = 1;
		goto done;
	}
	if (ep.set && !write_marker(&ep.intent)) {
		rc = 1;
		goto undo_preference;
	}
	if (((ep.set || (route_matches(&k, target) && source_gone(&k))) && !set_default_route(&win)) ||
	    (ep.remove && !delete_default_route(&k.r, false))) {
		rc = 4;
		goto undo_marker;
	}
	if (request && (ep.resolv || ep.remove)) {
		default_route(&after);
		if (!route_matches(&after, target)) {
			rc = 4;
		}
	}
	if (!rc && (ep.resolv || ep.clear) && !write_resolv_conf(target ? target->name : NULL, lease)) {
		rc = 1;
	}
	if (request && rc) {
		if ((!ep.set && !ep.remove) || restore_default_route(&k, target, &after)) {
			goto undo_marker;
		}
		logmsg("cannot restore the previous default route");
		if (!route_matches(&after, target)) {
			goto undo_preference;
		}
		if (!write_resolv_conf(target ? target->name : NULL, lease)) {
			goto done;
		}
	}
	if (ep.settle || ep.remove || ep.none) {
		memset(&m, 0, sizeof(m));
		if (ep.settle) {
			marker_add(&m, &win);
		}
		if (!write_marker(&m)) {
			rc = 1;
		} else if (ep.settle) {
			logmsg("default route through %s, router %s", win.name, inet_ntoa(win.router));
		} else if (ep.remove || (known && was.n > 0)) {
			logmsg("no interface for the default route");
		}
	}
	goto done;
undo_marker:
	if (ep.set && (known ? !write_marker(&was) : !store_remove(MARKER))) {
		rc = 1;
	}
undo_preference:
	if (request && keep(PREFERENCE, previous, strlen(previous)) == STORE_FAILED) {
		rc = 1;
	}
done:
	if (ifs != NULL) {
		if_freenameindex(ifs);
	}
	store_unlock();
	return rc;
}

/*
 * Choose the interface the IPv6 default route goes through, after the IPv4
 * default route is chosen. It stays as it is while the IPv4 default route
 * cannot be read or no interface is connected. With no Ethernet interface
 * at all it is lo0, which stands for none.
 */
static void
elect_v6(void)
{
	struct if_nameindex *list = if_nameindex();
	struct v6if ifs[32];
	static struct fault fault;
	struct kroute k;
	const char *name;
	int n = 0, best;

	if (list == NULL) {
		return;
	}
	store_lock(false);
	for (struct if_nameindex *p = list; p->if_index != 0 && n < 32; p++) {
		if (v6_unit(p->if_name) >= 0) {
			strlcpy(ifs[n].name, p->if_name, sizeof(ifs[n].name));
			ifs[n++].connected = connected(p->if_name);
		}
	}
	default_route(&k);
	best = v6_choose(k.probe == PROBE_FOUND ? k.r.name : "", ifs, n);
	if (k.probe != PROBE_FAILED && (k.probe != PROBE_FOUND || k.r.name[0] != '\0') && (best >= 0 || n == 0)) {
		name = n == 0 ? "lo0" : ifs[best].name;
		fault_log(&fault, name, ip6_default(name));
	}
	store_unlock();
	if_freenameindex(list);
}

static void
elect(void)
{
	select_gateway(false, NULL, NULL);
	scope_routes();
	elect_v6();
}

/* dhcpc -p: prefer interface name, or automatic selection. */
static int
prefer(const char *name, const char *router)
{
	int rc = select_gateway(false, name, router);

	scope_routes();
	if (rc) {
		warnx("%s", rc == 3 ? "gateway no longer available" : "cannot set default route");
	} else {
		elect_v6();
	}
	return rc;
}

/* Start IPv6 on the interface, or try again. */
static void
v6_start(void)
{
	static struct fault fault;
	const char *failed = NULL;

	if (!v6_on) {
		failed = ip6_start(ifname);
		v6_on = failed == NULL;
	}
	fault_log(&fault, ifname, failed);
}

/* Begin to ask the interface's IPv6 routers in delay ms. */
static void
v6_ask(int delay, int64_t now)
{
	v6_begin(&ask, ip6_routers(ifindex) > 0, delay, now);
}

/* Send the question that is due. */
static void
v6_timer(int64_t now)
{
	static struct fault fault;
	const char *failed = "ask for IPv6 routers";
	uint8_t hw[6];

	if (now < v6_next(&ask) || !v6_due(&ask, ip6_routers(ifindex) > 0, now)) {
		return;
	}
	errno = ENXIO;
	if (get_mac(ifname, hw)) {
		failed = ip6_ask(ifindex, hw);
	}
	fault_log(&fault, ifname, failed);
}

/* The link went: note the addresses that advertisements gave so far. */
static void
old_note(void)
{
	struct v6addr cur[V6_ADDRS];
	int n = ip6_autoconf(ifname, cur, V6_ADDRS);

	old.tries = 0;
	old.routers = false;
	if (n < 0) {
		logmsg("%s: the IPv6 addresses cannot be read: %s", ifname, strerror(errno));
		old.unread = true;
	}
	for (int i = 0; i < n; i++) {
		int j = 0;

		while (j < old.n && memcmp(&old.addr[j], &cur[i], sizeof(cur[i])) != 0) {
			j++;
		}
		if (j == old.n && j < V6_ADDRS) {
			old.addr[old.n++] = cur[i];
		}
	}
	if (old.n == V6_ADDRS) {
		logmsg("%s: more IPv6 addresses than %d are not followed", ifname, V6_ADDRS);
	}
}

/*
 * Remove what IPv6 has from the network before, and ask the routers of
 * this one: also for one that the kernel knew already, as it goes too.
 * What fails is tried again.
 */
static void
old_remove(int64_t now)
{
	static struct fault addresses, routers;
	const char *failed;
	int n;

	for (int i = old.n - 1; i >= 0; i--) {
		failed = ip6_drop(ifname, &old.addr[i]);
		fault_log(&addresses, ifname, failed);
		if (failed == NULL) {
			old.addr[i] = old.addr[--old.n];
		}
	}
	if (old.routers) {
		failed = ip6_forget(ifname, ifindex, &n);
		fault_log(&routers, ifname, failed);
		old.routers = failed != NULL;
		if (n > 0) {
			logmsg("%s: removed %d earlier IPv6 routers", ifname, n);
		}
		v6_ask(0, now);
	}
	old.at = now + RETRY_MS;
	if (--old.tries == 0 || (old.n == 0 && !old.routers)) {
		old.tries = old.n = 0;
		old.routers = false;
	}
}

/* The questions to the router are over: its answer, if there is one, tells the network. */
static void
net_known(int64_t now)
{
	bool other = lost && !old.unread && network_other(&before, &net);

	arp.left = 0;
	lost = false;
	if (!other) {
		if (old.tries == 0) {
			old.n = 0;
		}
		return;
	}
	logmsg("%s: another network; removing %d IPv6 addresses of the earlier one", ifname, old.n);
	old.routers = true;
	old.tries = REMOVE_TRIES;
	old_remove(now);
}

/*
 * Lease l is confirmed: ask its router for its hardware address, unless
 * that is known or asked for already. While the link is down, l tells
 * nothing about the network that comes.
 */
static void
net_bound(const struct lease *l, int64_t now)
{
	if (!cl.link || (net.addr.s_addr == l->addr.s_addr && net.router.s_addr == l->router.s_addr &&
	    (net.gw_known || arp.left > 0))) {
		return;
	}
	memset(&net, 0, sizeof(net));
	net.addr = l->addr;
	net.router = l->router;
	arp.left = l->router.s_addr != 0 ? ARP_ASKS + 1 : 1;
	arp.sent = false;
	arp.at = now;
}

/* The lease went, and with it the questions to its router. */
static void
net_unbound(void)
{
	memset(&net, 0, sizeof(net));
	arp.left = 0;
}

/*
 * frame may be the router's answer. After a loss of the link, one that
 * differs from the earlier router's has to stand until the questions are
 * over: when the earlier one answers too, the network is the same.
 */
static void
net_answer(const uint8_t *frame, size_t len, int64_t now)
{
	struct network n = net;

	if (arp.left == 0 || !arp.sent || !arp_answer(frame, len, mac, net.addr, net.router, n.gw)) {
		return;
	}
	n.gw_known = true;
	if (!lost || !network_other(&before, &n)) {
		net = n;
		net_known(now);
	} else if (!net.gw_known) {
		net = n;
	}
}

static void
net_timer(int64_t now)
{
	uint8_t frame[ARP_FRAME];

	if (arp.left > 0 && now >= arp.at) {
		if (--arp.left == 0) {
			net_known(now);
			return;
		}
		arp.at = now + ARP_MS;
		arp_ask(frame, mac, net.addr, net.router);
		if (bpf >= 0 && write(bpf, frame, sizeof(frame)) == (ssize_t)sizeof(frame)) {
			arp.sent = true;
		} else if (bpf >= 0) {
			logmsg("%s: asking for the router: %s", ifname, strerror(errno));
		}
	}
	if (old.tries > 0 && now >= old.at) {
		old_remove(now);
	}
}

/* When net_timer() is to be called next, or INT64_MAX. */
static int64_t
net_next(void)
{
	int64_t t = arp.left > 0 ? arp.at : INT64_MAX;

	return old.tries > 0 && old.at < t ? old.at : t;
}

static void
net_lost(void)
{
	if (!lost) {
		before = net;
		old.n = 0;
		old.unread = false;
	}
	lost = true;
	net_unbound();
	old_note();
}

/* The interface came or went: nothing is known of its network. */
static void
net_reset(void)
{
	net_unbound();
	memset(&old, 0, sizeof(old));
	lost = false;
	v6_end(&ask);
}

/* The system slept since the last call: the uptime stood still. */
static bool
slept(void)
{
	static int64_t behind = -1;
	struct timespec ts;
	int64_t was = behind;

	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	behind = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 - uptime();
	return was >= 0 && behind - was >= SLEPT_MS;
}

/* What the client asks of the interface and the system. */

static void
io_up(void *ctx)
{
	(void)ctx;
	if_up();
}

static bool
io_link(void *ctx)
{
	(void)ctx;
	return link_now(ifname);
}

static void
io_open(void *ctx)
{
	(void)ctx;
	ifindex = if_nametoindex(ifname);
	bpf_close();
	bpf_open();
	net_reset();
	v6_on = false;
	v6_start();
	if (link_now(ifname)) {
		v6_ask(V6_FIRST_MS, uptime());
	}
}

static void
io_close(void *ctx)
{
	(void)ctx;
	bpf_close();
	net_reset();
}

static void
io_send(void *ctx, const struct csend *m)
{
	(void)ctx;
	send_msg(m);
}

/* Remove the interface's scoped default route, if it is dhcpc's: with a lease there, or without its source address. */
static void
release_scope(bool leased)
{
	struct kroute k;

	if (ifindex == 0) {
		return;
	}
	store_lock(false);
	default_on(ifindex, &k);
	if (k.scoped && (leased || source_gone(&k))) {
		delete_default_route(&k.r, true);
	}
	store_unlock();
}

/*
 * Remove l's subnet route and address. An address that stays, or whose
 * absence cannot be read, is kept in rec and tried again every RETRY_MS
 * until it is known to be gone.
 */
static bool
remove_addr(const struct lease *l)
{
	enum addrstate st;
	bool kept;
	char a[16];

	release_scope(true);
	subnet_route(RTM_DELETE, l);
	del_addr(l->addr);
	st = addr_state(ifname, l->addr);
	kept = record_removed(&rec, l->addr, l->mask, st);
	if (st == ADDR_ABSENT) {
		return true;
	}
	strlcpy(a, inet_ntoa(l->addr), sizeof(a));
	logmsg("%s: %s %s; trying again", ifname, a, st == ADDR_SET ? "did not go" : "may not have gone");
	if (!kept) {
		logmsg("%s: no room to keep %s", ifname, a);
	}
	return false;
}

/*
 * Take the lock of the interface that the client follows. When it cannot be
 * asked for, dhcpc goes on and asks again; an ordinary user's ends.
 */
static void
lock_interface(int tries)
{
	static struct fault fault;
	enum claim c;

	while ((c = store_claim(ifname)) == CLAIM_HELD && --tries > 0) {
		nap(100);
	}
	if (c == CLAIM_HELD) {
		logmsg("%s: another dhcpc runs for it", ifname);
		exit(once ? 1 : 0);
	}
	if (c == CLAIM_FAILED && (errno == EACCES || errno == EPERM)) {
		err(1, "%s", ifname);
	}
	unlocked = c == CLAIM_FAILED;
	fault_log(&fault, ifname, unlocked ? "goes on without a lock" : NULL);
}

/* What is to be tried again every RETRY_MS. */
static bool
unfinished(void)
{
	return rec_dirty || resolv_dirty || unlocked || rec.nremove > 0 || store_spilled();
}

/* Every RETRY_MS while unfinished(). */
static void
retry(int64_t now)
{
	bool changed = false;

	if (unlocked) {
		lock_interface(1);
	}
	for (int i = rec.nremove - 1; i >= 0; i--) {
		struct addrmask a = rec.remove[i];
		enum addrstate st;

		if (if_nametoindex(ifname) != 0) {
			del_addr(a.addr);
		}
		st = addr_state(ifname, a.addr);
		if (st == ADDR_ABSENT) {
			logmsg("%s: %s went", ifname, inet_ntoa(a.addr));
			record_removed(&rec, a.addr, a.mask, st);
			changed = true;
		}
	}
	if (changed || rec_dirty) {
		save();
	}
	store_flush();
	if (changed || resolv_dirty) {
		elect_wanted = true;
	}
	retry_at = now + RETRY_MS;
}

/*
 * Set l's address and subnet route; false if l's address is not set. A
 * new address is recorded before it is set, so that a dhcpc that takes
 * the interface over finds every address dhcpc set; the record says it is
 * confirmed once it is set. An address that is set already, with the same
 * mask and broadcast, is not set again. The subnet route is looked for at
 * every bind, as the kernel removes it when the interface goes down, and
 * added only if it is not there: either would clear the ARP entries under
 * it.
 */
static bool
io_apply(void *ctx, const struct lease *old, const struct lease *l)
{
	bool moved = old != NULL && old->addr.s_addr != l->addr.s_addr;
	bool remasked = old != NULL && !moved && old->mask.s_addr != l->mask.s_addr;
	struct in_addr m, b;

	(void)ctx;
	if (if_nametoindex(ifname) != ifindex) {
		logmsg("%s: the interface changed; the lease of %s is not applied", ifname, inet_ntoa(l->addr));
		return false;
	}
	if (moved) {
		net_unbound();
		remove_addr(old);
		rec.has_lease = false;
	} else if (remasked) {
		subnet_route(RTM_DELETE, old);
	}
	if (!record_may_set(&rec, l->addr)) {
		logmsg("%s: %s is not set while %d addresses wait to go", ifname, inet_ntoa(l->addr), rec.nremove);
		elect();
		return false;
	}
	if (!rec.has_lease || rec.l.addr.s_addr != l->addr.s_addr) {
		struct record keep = rec;

		record_lease(&rec, l, L_CHECKING);
		if (!save()) {
			rec = keep;
			rec_dirty = true;
			logmsg("%s: %s is not set, as it cannot be recorded", ifname, inet_ntoa(l->addr));
			elect();
			return false;
		}
	}
	if (!(addr_as(ifname, l->addr, &m, &b) && lease_set_as(l, m, b)) && !set_addr(l)) {
		elect();
		return false;
	}
	subnet_ensure(l);
	record_lease(&rec, l, L_CONFIRMED);
	save();
	if (offlink(l) && (old == NULL || old->router.s_addr != l->router.s_addr)) {
		logmsg("%s: router %s is not in the lease's subnet; it is not used", ifname, inet_ntoa(l->router));
	}
	elect();
	net_bound(l, uptime());
	return true;
}

static void
io_hold(void *ctx, const struct lease *l, enum lstatus s)
{
	(void)ctx;
	record_lease(&rec, l, s);
	save();
	elect();
}

static void
io_drop(void *ctx, const struct lease *l)
{
	(void)ctx;
	net_unbound();
	remove_addr(l);
	rec.has_lease = false;
	save();
	elect();
}

/*
 * The interface went: its addresses went with it. If it is there still, as
 * when its adapter changed, l's address goes.
 */
static void
io_gone(void *ctx, const struct lease *l)
{
	(void)ctx;
	if (l != NULL && ifindex != 0 && if_nametoindex(ifname) == ifindex) {
		remove_addr(l);
	} else {
		rec.nremove = 0;
	}
	ifindex = 0;
	subnet_added = false;
	rec.has_lease = false;
	save();
	elect();
}

static void
io_log(void *ctx, const char *fmt, ...)
{
	char text[512];
	va_list ap;

	(void)ctx;
	va_start(ap, fmt);
	vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	logmsg("%s: %s", ifname, text);
}

static uint32_t
io_xid(void *ctx)
{
	(void)ctx;
	return arc4random();
}

static const struct cops io_ops = {
	io_up, io_link, io_open, io_close, io_send, io_apply, io_hold, io_drop, io_gone, io_log, io_xid,
};

/* The interface is there: tell the client, with its hardware address. */
static void
attach_now(int64_t now)
{
	if (get_mac(ifname, mac)) {
		client_attach(&cl, mac, now);
	}
}

static void
link_changed(bool up, int64_t now)
{
	if (cl.state == C_GONE) {
		return;
	}
	if (up) {
		v6_start();
		v6_ask(V6_FIRST_MS, now);
	} else {
		v6_end(&ask);
		net_lost();
	}
	client_link(&cl, up, now);
}

static void
worker_event(const char *name, uint32_t code)
{
	int64_t now = uptime();
	bool mine = strcmp(name, ifname) == 0;

	switch (code) {
	case KEV_DL_IF_ATTACHED:
		if (mine && (cl.state == C_GONE || if_nametoindex(ifname) != ifindex)) {
			attach_now(now);
		}
		break;
	case KEV_DL_IF_DETACHING:
	case KEV_DL_IF_DETACHED:
		if (mine) {
			client_detach(&cl, now);
		}
		elect_wanted = true;
		break;
	case KEV_DL_LINK_ON:
	case KEV_DL_LINK_OFF:
		if (mine) {
			link_changed(code == KEV_DL_LINK_ON, now);
		}
		elect_wanted = true;
		break;
	case KEV_DL_SIFFLAGS:
		elect_wanted = true;
		break;
	default:
		break;
	}
}

/*
 * Events can be lost, so the interface is looked at too: a changed index
 * is a departure and a new arrival, and every CHECK_MS an interface that is
 * there but not followed is taken up, and the link is read.
 */
static void
check_interface(int64_t now, bool full)
{
	unsigned int index = if_nametoindex(ifname);

	if (cl.state != C_GONE && index != ifindex) {
		client_detach(&cl, now);
		if (index != 0) {
			attach_now(now);
		}
	} else if (cl.state == C_GONE && index != 0 && full) {
		attach_now(now);
	}
	if (full && cl.state != C_GONE) {
		if (bpf < 0) {
			bpf_open();
		}
		bool up = link_now(ifname);
		if (up != cl.link) {
			link_changed(up, now);
		}
		if (!v6_on) {
			v6_start();
			if (v6_on && cl.link) {
				v6_ask(V6_FIRST_MS, now);
			}
		}
		elect_wanted = true;
	}
}

/* Read the replies BPF has: a departed interface's BPF says ENXIO. */
static void
read_bpf(void)
{
	unsigned int gen = bpf_gen;
	bool checked = false;
	ssize_t n = read(bpf, bpfbuf, bpflen);

	if (n < 0) {
		if (errno == ENXIO) {
			client_detach(&cl, uptime());
		}
		return;
	}
	for (uint8_t *p = bpfbuf; p < bpfbuf + n && bpf_gen == gen;) {
		struct bpf_hdr *bh = (struct bpf_hdr *)(void *)p;
		struct lease l;

		if (msg_parse(p + bh->bh_hdrlen, bh->bh_caplen, cl.xid, mac, &l)) {
			if (!checked && !bpf_is_ours()) {
				client_detach(&cl, uptime());
				if (if_nametoindex(ifname) != 0) {
					attach_now(uptime());
				}
				return;
			}
			checked = true;
			client_reply(&cl, &l, bpf_client_gen, uptime());
		} else {
			net_answer(p + bh->bh_hdrlen, bh->bh_caplen, uptime());
		}
		p += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen);
	}
}

static void
stop(int sig)
{
	int e = errno;

	(void)sig;
	(void)!write(stop_pipe[1], "", 1);
	errno = e;
}

/* From now on SIGTERM and SIGINT end run(), SIGINT unless it is ignored. */
static void
watch_stop(void)
{
	if (pipe(stop_pipe) != 0 || fcntl(stop_pipe[1], F_SETFL, O_NONBLOCK) != 0 ||
	    signal(SIGTERM, stop) == SIG_ERR ||
	    (signal(SIGINT, SIG_IGN) != SIG_IGN && signal(SIGINT, stop) == SIG_ERR)) {
		err(1, "signals");
	}
}

/* Run the client: until it has a lease or until passes, or with until 0 until it is stopped. */
static void
run(int64_t until)
{
	int64_t checked = uptime();

	for (;;) {
		int64_t now = uptime();
		if (until != 0 && (cl.bound_once || now >= until)) {
			return;
		}
		int64_t wake = client_next(&cl);
		if (wake > checked + CHECK_MS) {
			wake = checked + CHECK_MS;
		}
		if (unfinished() && wake > retry_at) {
			wake = retry_at;
		}
		if (wake > v6_next(&ask)) {
			wake = v6_next(&ask);
		}
		if (wake > net_next()) {
			wake = net_next();
		}
		if (until != 0 && wake > until) {
			wake = until;
		}
		int ms = wake > now ? (int)(wake - now) : 0;
		struct pollfd p[4] = { { stop_pipe[0], POLLIN, 0 } };
		nfds_t n = 1;
		int ki = -1, bi = -1, si = -1;
		unsigned int gen = bpf_gen;
		if (kev >= 0) {
			ki = (int)n;
			p[n++] = (struct pollfd){ kev, POLLIN, 0 };
		}
		if (bpf >= 0) {
			bi = (int)n;
			p[n++] = (struct pollfd){ bpf, POLLIN, 0 };
		}
		if (sink >= 0) {
			si = (int)n;
			p[n++] = (struct pollfd){ sink, POLLIN, 0 };
		}
		bool ready = false;
		if (poll(p, n, ms) > 0) {
			if (p[0].revents) {
				stopping = true;
				return;
			}
			if (ki >= 0 && p[ki].revents) {
				kev_read(worker_event);
			}
			if (si >= 0 && p[si].revents) {
				char drop[1500];
				while (recv(sink, drop, sizeof(drop), 0) > 0) {
				}
			}
			ready = bi >= 0 && p[bi].revents != 0;
		}
		now = uptime();
		if (now - checked >= CHECK_MS) {
			check_interface(now, true);
			checked = now;
		} else {
			check_interface(now, false);
		}
		if (ready && bpf >= 0 && bpf_gen == gen) {
			read_bpf();
		}
		client_timer(&cl, now);
		if (slept() && cl.state != C_GONE && cl.link) {
			v6_ask(0, now);
		}
		net_timer(now);
		v6_timer(now);
		if (unfinished() && now >= retry_at) {
			retry(now);
		} else if (!unfinished()) {
			retry_at = now + RETRY_MS;
		}
		if (elect_wanted) {
			elect_wanted = false;
			elect();
		}
	}
}

/* Port 68 on any address, so that unicast replies are taken and dropped rather than answered with port unreachables. */
static void
sink_open(void)
{
	struct sockaddr_in sin = sin_of((struct in_addr){ INADDR_ANY });
	int one = 1;

	sin.sin_port = htons(68);
	sink = socket(AF_INET, SOCK_DGRAM, 0);
	if (sink >= 0 && (setsockopt(sink, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(sink, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0 ||
	    bind(sink, (struct sockaddr *)&sin, sizeof(sin)) != 0 || fcntl(sink, F_SETFL, O_NONBLOCK) != 0 ||
	    fcntl(sink, F_SETFD, FD_CLOEXEC) != 0)) {
		close(sink);
		sink = -1;
	}
}

/*
 * What a dhcpc that ran before this one left for the interface, by
 * plan_takeover(): a recorded lease whose address is set is taken over
 * with its times, and a recorded address that cannot be taken over goes,
 * as do the addresses the record has yet to remove. An address set
 * without any record is asked for again with INIT-REBOOT, and elect()
 * leaves the default route and resolv.conf as they are meanwhile.
 */
static bool
take_over(int64_t now)
{
	struct record r;
	struct plan p;
	struct in_addr first, first_mask = { 0 };
	bool valid, any;
	char a[16];

	ifindex = if_nametoindex(ifname);
	valid = read_state(ifname, &r);
	memset(&rec, 0, sizeof(rec));
	if (valid) {
		record_reconcile(&r);
	}
	for (int i = 0; valid && record_here(&r, mac, ifindex) && i < r.nremove; i++) {
		if (addr_state(ifname, r.remove[i].addr) != ADDR_ABSENT) {
			struct lease x;

			memset(&x, 0, sizeof(x));
			x.addr = r.remove[i].addr;
			x.mask = r.remove[i].mask;
			logmsg("%s: removing %s, which an earlier dhcpc set", ifname, inet_ntoa(x.addr));
			subnet_added = true;
			remove_addr(&x);
		}
	}
	any = first_inet(ifname, &first, &first_mask);
	plan_takeover(valid ? &r : NULL, mac, ifindex,
	    valid && r.has_lease && addr_state(ifname, r.l.addr) != ADDR_ABSENT, any ? &first : NULL, first_mask,
	    now, &p);
	if (p.remove) {
		logmsg("%s: removing %s, which an earlier dhcpc set", ifname, inet_ntoa(p.rm.addr));
		subnet_added = true;
		remove_addr(&p.rm);
	}
	subnet_added = false;
	if (p.what == TAKE_ADOPT) {
		strlcpy(a, inet_ntoa(p.l.addr), sizeof(a));
		if (p.status == L_FOUND && !(valid && r.has_lease)) {
			logmsg("%s: %s is set without a record; asking for it", ifname, a);
		} else {
			logmsg("%s: took over the lease of %s", ifname, a);
		}
		record_lease(&rec, &p.l, p.status);
		save();
		subnet_ensure(&p.l);
		client_adopt(&cl, &p.l, mac, p.status, now);
		if (cl.link && cl.status == L_CONFIRMED) {
			net_bound(&p.l, now);
		}
		elect();
		return true;
	}
	save();
	if (p.what == TAKE_REMEMBER) {
		client_remember(&cl, &p.l, p.mac);
	}
	elect();
	return false;
}

/*
 * dhcpc -a: a dhcpc for each Ethernet interface, now and as they appear.
 * While the locks do not tell whether one runs, each is started once.
 */
static void
start_worker(const char *name)
{
	static char started[32][IFNAMSIZ];
	enum claim c;
	int i = 0;

	if (v6_unit(name) < 0 || (c = store_claimed(name)) == CLAIM_HELD) {
		return;
	}
	while (i < 32 && started[i][0] != '\0' && strcmp(started[i], name) != 0) {
		i++;
	}
	if (c == CLAIM_FAILED && (i == 32 || started[i][0] != '\0')) {
		return;
	}
	pid_t pid = fork();
	if (pid == 0) {
		execl("/sbin/dhcpc", "dhcpc", "-t", "30", name, (char *)NULL);
		_exit(127);
	}
	if (pid > 0 && i < 32) {
		strlcpy(started[i], name, sizeof(started[i]));
	}
}

static void
start_workers(void)
{
	struct ifaddrs *ifa, *p;

	if (getifaddrs(&ifa) == 0) {
		for (p = ifa; p; p = p->ifa_next) {
			if (p->ifa_addr && p->ifa_addr->sa_family == AF_LINK) {
				start_worker(p->ifa_name);
			}
		}
		freeifaddrs(ifa);
	}
}

static void
supervisor_event(const char *name, uint32_t code)
{
	if (code == KEV_DL_IF_ATTACHED) {
		start_worker(name);
	}
}

/* Take the lock of dhcpc -a, or go on and ask again at the next scan. */
static void
lock_supervisor(void)
{
	static struct fault fault;
	enum claim c = store_claim(".supervisor");

	if (c == CLAIM_HELD) {
		errx(0, "dhcpc -a runs already");
	}
	if (c == CLAIM_FAILED && (errno == EACCES || errno == EPERM)) {
		err(1, "dhcpc -a");
	}
	fault_log(&fault, "dhcpc -a", c == CLAIM_FAILED ? "goes on without a lock" : NULL);
}

static void
supervise(void)
{
	lock_supervisor();
	signal(SIGCHLD, SIG_IGN);
	kev_open();
	if (kev < 0) {
		err(1, "kernel event socket");
	}
	start_workers();
	for (int64_t scanned = uptime();;) {
		struct pollfd pfd = { kev, POLLIN, 0 };
		int64_t left = scanned + CHECK_MS - uptime();
		if (poll(&pfd, 1, left > 0 ? (int)left : 0) > 0) {
			kev_read(supervisor_event);
		}
		if (uptime() - scanned >= CHECK_MS) {
			lock_supervisor();
			start_workers();
			scanned = uptime();
		}
	}
}

static void
usage(void)
{
	fprintf(stderr, "usage: dhcpc [-1] [-t seconds] interface\n       dhcpc -a\n"
	    "       dhcpc -P\n       dhcpc -p interface [router] | auto\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	bool all = false;
	int wait = 30;
	int ch, null;

	if (argc == 2 && !strcmp(argv[1], "-P")) {
		return select_gateway(true, NULL, NULL);
	}
	if ((argc == 3 || argc == 4) && !strcmp(argv[1], "-p")) {
		if ((argc == 4 && !strcmp(argv[2], "auto")) || strlen(argv[2]) >= IFNAMSIZ) {
			usage();
		}
		return prefer(argv[2], argc == 4 ? argv[3] : NULL);
	}

	while ((ch = getopt(argc, argv, "1at:")) != -1) {
		switch (ch) {
		case '1':
			once = true;
			break;
		case 'a':
			all = true;
			break;
		case 't':
			wait = atoi(optarg);
			break;
		default:
			usage();
		}
	}
	/*
	 * Started in the background by /etc/rc, dhcpc would get the hangup
	 * that rc's exit sends to its process group.
	 */
	signal(SIGHUP, SIG_IGN);
	if (all) {
		if (argc != optind || once) {
			usage();
		}
		supervise();
	}
	if (argc - optind != 1) {
		usage();
	}
	ifname = argv[optind];
	if (strlen(ifname) >= IFNAMSIZ) {
		usage();
	}
	while ((null = open("/dev/null", O_RDWR)) >= 0 && null <= 2) {
	}
	lock_interface(30);
	kev_open();
	for (int i = 0; !get_mac(ifname, mac); i++) {
		if (i == 10) {
			errx(1, "%s: no such Ethernet interface", ifname);
		}
		nap(200);
	}
	sink_open();
	watch_stop();
	client_init(&cl, &io_ops, NULL);
	if (!take_over(uptime())) {
		client_attach(&cl, mac, uptime());
	}

	/* The first lease, within about `wait` seconds. */
	run(uptime() + (int64_t)(wait > 0 ? wait : 1) * 1000);
	if (stopping) {
		release_scope(!unlocked && rec.has_lease);
		return once && !cl.bound_once;
	}
	if (!cl.bound_once && once) {
		errx(1, "%s: no DHCP lease", ifname);
	} else if (!cl.bound_once) {
		warnx("%s: no DHCP lease yet; still asking in the background", ifname);
	}
	if (once) {
		return 0;
	}

	/* In the background: the first lease if it has not come, then keep it, and follow the interface. */
	pid_t pid = fork();
	if (pid < 0) {
		err(1, "fork");
	}
	if (pid > 0) {
		return cl.bound_once ? 0 : 1;
	}
	setsid();
	chdir("/");
	if (null >= 0) {
		dup2(null, 0);
		dup2(null, 1);
		dup2(null, 2);
		close(null);
	}
	foreground = false;
	run(0);
	release_scope(!unlocked && rec.has_lease);
	return 0;
}
