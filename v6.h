/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 *
 * When dhcpc asks the IPv6 routers of an interface for an advertisement,
 * and which interface the IPv6 default route goes through.
 */

#ifndef DHCPC_V6_H
#define DHCPC_V6_H

#include <stdbool.h>
#include <stdint.h>

/* The questions since the link came up. */
struct v6ask {
	bool active;
	bool earlier;           /* the kernel listed a router when they began, perhaps one of another network */
	int asked;
	int64_t at;             /* the next question */
};

/* Begin the questions at now + delay ms. listed says that the kernel lists a router for the interface. */
void v6_begin(struct v6ask *a, bool listed, int delay, int64_t now);

void v6_end(struct v6ask *a);

/*
 * A question is to be sent at now. There are three, 4 s apart, and then
 * four more after 30 s, 1, 2 and 5 minutes. They end once a router is
 * listed; when one was listed at the beginning, after the third.
 */
bool v6_due(struct v6ask *a, bool listed, int64_t now);

/* When v6_due() is to be called next, or INT64_MAX. */
int64_t v6_next(const struct v6ask *a);

/* An Ethernet interface. */
struct v6if {
	char name[16];
	bool connected;
};

/*
 * The one of the n interfaces that the IPv6 default route goes through,
 * or -1: the one named v4, which has the IPv4 default route, and
 * otherwise the connected one with the lowest number.
 */
int v6_choose(const char *v4, const struct v6if *ifs, int n);

/* name's number, if it is en and a number, and otherwise -1. */
long v6_unit(const char *name);

#endif
