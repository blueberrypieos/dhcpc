/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 */

#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ip6.h"

static int
request(const char *name, unsigned long cmd, void *arg, char *argname)
{
	int s, rc, saved;

	if (strlen(name) >= IFNAMSIZ) {
		errno = ENXIO;
		return -1;
	}
	s = socket(AF_INET6, SOCK_DGRAM, 0);
	if (s < 0) {
		return -1;
	}
	strlcpy(argname, name, IFNAMSIZ);
	rc = ioctl(s, cmd, arg);
	saved = errno;
	close(s);
	errno = saved;
	return rc;
}

static int
alias(const char *name, unsigned long cmd)
{
	struct in6_aliasreq ar;

	memset(&ar, 0, sizeof(ar));
	return request(name, cmd, &ar, ar.ifra_name);
}

static int
simple(const char *name, unsigned long cmd)
{
	struct in6_ifreq ir;

	memset(&ir, 0, sizeof(ir));
	return request(name, cmd, &ir, ir.ifr_name);
}

const char *
ip6_start(const char *name)
{
	if (alias(name, SIOCPROTOATTACH_IN6) != 0 && errno != EEXIST) {
		return "attach IPv6";
	}
	if (alias(name, SIOCLL_START) != 0 && errno != EEXIST) {
		return "start the link-local address";
	}
	if (strncmp(name, "lo", 2) != 0 && simple(name, SIOCAUTOCONF_START) != 0) {
		return "accept router advertisements";
	}
	return NULL;
}

const char *
ip6_stop(const char *name)
{
	return simple(name, SIOCPROTODETACH_IN6) != 0 ? "detach IPv6" : NULL;
}

const char *
ip6_default(const char *name)
{
	struct in6_ndifreq nr;

	memset(&nr, 0, sizeof(nr));
	nr.ifindex = if_nametoindex(name);
	if (nr.ifindex == 0 || request(name, SIOCSDEFIFACE_IN6, &nr, nr.ifname) != 0) {
		return "choose the IPv6 default interface";
	}
	return NULL;
}

const char *
ip6_ask(unsigned int index, const uint8_t mac[6])
{
	struct {
		struct nd_router_solicit rs;
		struct nd_opt_hdr opt;
		uint8_t mac[6];
	} m;
	struct sockaddr_in6 to;
	int hops = 255, saved;
	int s = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
	const char *failed = NULL;

	memset(&m, 0, sizeof(m));
	m.rs.nd_rs_type = ND_ROUTER_SOLICIT;
	m.opt.nd_opt_type = ND_OPT_SOURCE_LINKADDR;
	m.opt.nd_opt_len = 1;
	memcpy(m.mac, mac, sizeof(m.mac));
	memset(&to, 0, sizeof(to));
	to.sin6_len = sizeof(to);
	to.sin6_family = AF_INET6;
	to.sin6_addr = (struct in6_addr)IN6ADDR_LINKLOCAL_ALLROUTERS_INIT;
	to.sin6_scope_id = index;
	if (s < 0 || fcntl(s, F_SETFD, FD_CLOEXEC) != 0 ||
	    setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof(index)) != 0 ||
	    setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) != 0 ||
	    sendto(s, &m, sizeof(m), 0, (struct sockaddr *)&to, sizeof(to)) != (ssize_t)sizeof(m)) {
		failed = "ask for IPv6 routers";
	}
	if (s >= 0) {
		saved = errno;
		close(s);
		errno = saved;
	}
	return failed;
}

/* What sysctl has at mib, into a new block of *len bytes; NULL if it cannot be read. */
static void *
fetch(int *mib, unsigned int n, size_t *len)
{
	void *p;

	for (int tries = 0;; tries++) {
		*len = 0;
		if (sysctl(mib, n, NULL, len, NULL, 0) != 0) {
			return NULL;
		}
		*len += 1024;
		p = malloc(*len);
		if (p == NULL || sysctl(mib, n, p, len, NULL, 0) == 0) {
			return p;
		}
		free(p);
		if (errno != ENOMEM || tries == 3) {
			return NULL;
		}
	}
}

static struct in6_defrouter *
router_list(size_t *n)
{
	int mib[] = { CTL_NET, PF_INET6, IPPROTO_ICMPV6, ICMPV6CTL_ND6_DRLIST };
	struct in6_defrouter *list = fetch(mib, 4, n);

	*n /= sizeof(*list);
	return list;
}

int
ip6_routers(unsigned int index)
{
	size_t len;
	struct in6_defrouter *list = router_list(&len);
	int n = 0;

	if (list == NULL) {
		return -1;
	}
	for (size_t i = 0; i < len; i++) {
		n += list[i].if_index == index && (list[i].stateflags & NDDRF_STATIC) == 0;
	}
	free(list);
	return n;
}

/* There is a static IPv6 default route: 1, or 0, or -1 if the routes cannot be read. */
static int
static_default(void)
{
	int mib[] = { CTL_NET, PF_ROUTE, 0, AF_INET6, NET_RT_FLAGS, RTF_STATIC };
	struct rt_msghdr rtm;
	struct sockaddr_in6 to;
	size_t len;
	uint8_t *routes = fetch(mib, 6, &len);
	int found = 0;

	if (routes == NULL) {
		return -1;
	}
	for (size_t o = 0; !found && len - o >= sizeof(rtm); o += rtm.rtm_msglen) {
		memcpy(&rtm, routes + o, sizeof(rtm));
		if (rtm.rtm_msglen < sizeof(rtm) + sizeof(to) || rtm.rtm_msglen > len - o) {
			found = -1;
			break;
		}
		memcpy(&to, routes + o + sizeof(rtm), sizeof(to));
		found = (rtm.rtm_addrs & RTA_DST) != 0 && IN6_IS_ADDR_UNSPECIFIED(&to.sin6_addr);
	}
	free(routes);
	return found;
}

const char *
ip6_forget(const char *name, unsigned int index, int *n)
{
	size_t len;
	struct in6_defrouter *list = router_list(&len);
	int listed = 0, fixed = 0;

	*n = 0;
	if (list == NULL) {
		return "read the IPv6 routers";
	}
	for (size_t i = 0; i < len; i++) {
		if (list[i].if_index == index) {
			listed++;
			fixed |= (list[i].stateflags & NDDRF_STATIC) != 0;
		}
	}
	free(list);
	if (listed == 0 || fixed) {
		return NULL;
	}
	fixed = static_default();
	if (fixed != 0) {
		return fixed < 0 ? "read the IPv6 routes" : NULL;
	}
	if (simple(name, SIOCSRTRFLUSH_IN6) != 0) {
		return "remove the earlier IPv6 routers";
	}
	*n = listed;
	return NULL;
}

static bool
autoconf(const char *name, const struct v6addr *a)
{
	struct in6_ifreq ir;

	memset(&ir, 0, sizeof(ir));
	ir.ifr_addr.sin6_len = sizeof(ir.ifr_addr);
	ir.ifr_addr.sin6_family = AF_INET6;
	memcpy(&ir.ifr_addr.sin6_addr, a->a, sizeof(a->a));
	return request(name, SIOCGIFAFLAG_IN6, &ir, ir.ifr_name) == 0 &&
	    (ir.ifr_ifru.ifru_flags6 & IN6_IFF_AUTOCONF) != 0;
}

int
ip6_autoconf(const char *name, struct v6addr *a, int cap)
{
	struct ifaddrs *ifa, *p;
	int n = 0;

	if (getifaddrs(&ifa) != 0) {
		return -1;
	}
	for (p = ifa; p != NULL && n < cap; p = p->ifa_next) {
		if (p->ifa_addr == NULL || p->ifa_addr->sa_family != AF_INET6 || strcmp(p->ifa_name, name) != 0) {
			continue;
		}
		memcpy(a[n].a, &((struct sockaddr_in6 *)(void *)p->ifa_addr)->sin6_addr, sizeof(a[n].a));
		if ((a[n].a[0] != 0xfe || (a[n].a[1] & 0xc0) != 0x80) && autoconf(name, &a[n])) {
			n++;
		}
	}
	freeifaddrs(ifa);
	return n;
}

const char *
ip6_drop(const char *name, const struct v6addr *a)
{
	struct in6_ifreq ir;

	if (!autoconf(name, a)) {
		return NULL;
	}
	memset(&ir, 0, sizeof(ir));
	ir.ifr_addr.sin6_len = sizeof(ir.ifr_addr);
	ir.ifr_addr.sin6_family = AF_INET6;
	memcpy(&ir.ifr_addr.sin6_addr, a->a, sizeof(a->a));
	return request(name, SIOCDIFADDR_IN6, &ir, ir.ifr_name) != 0 && errno != EADDRNOTAVAIL ?
	    "remove an earlier IPv6 address" : NULL;
}
