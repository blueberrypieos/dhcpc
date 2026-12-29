/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 *
 * The kernel's IPv6 on an interface. The functions that return a string
 * return NULL, or with errno set, the step that failed.
 */

#ifndef DHCPC_IP6_H
#define DHCPC_IP6_H

#include <stdint.h>

struct v6addr {
	uint8_t a[16];
};

/*
 * Attach IPv6 to interface name and give it a link-local address. Unless
 * it is a loopback interface, accept router advertisements: they bring
 * addresses and a default route. An interface that has IPv6 keeps it.
 */
const char *ip6_start(const char *name);

/* Remove interface name's IPv6 addresses and routes, and detach IPv6 from it. */
const char *ip6_stop(const char *name);

/* The IPv6 default route goes through a router of interface name. */
const char *ip6_default(const char *name);

/* Ask the routers of the interface with index and hardware address mac for an advertisement. */
const char *ip6_ask(unsigned int index, const uint8_t mac[6]);

/* How many routers the kernel has from advertisements on the interface with index, or -1. */
int ip6_routers(unsigned int index);

/*
 * The addresses that advertisements gave interface name, temporary ones
 * too, up to cap of them, into a. Returns how many, or -1.
 */
int ip6_autoconf(const char *name, struct v6addr *a, int cap);

/*
 * Remove the routers that the kernel has from advertisements on interface
 * name with index, and their routes; *n says how many. Nothing goes when
 * a router there or an IPv6 default route is static, as those set by hand
 * are. The kernel removes a learned route by its destination: a learned
 * one that was only changed by hand goes too, and so does a static one in
 * the place of a learned route to one prefix.
 */
const char *ip6_forget(const char *name, unsigned int index, int *n);

/* Remove address a from interface name, if an advertisement gave it. */
const char *ip6_drop(const char *name, const struct v6addr *a);

#endif
