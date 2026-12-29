/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 *
 * ip6config: start or stop IPv6 on an interface.
 *
 *   ip6config start-v6 INTERFACE...
 *   ip6config stop-v6 INTERFACE...
 *
 * start-v6 attaches IPv6 to the interface and gives it a link-local
 * address. Unless it is a loopback interface, it then accepts router
 * advertisements, which bring addresses and a default route. stop-v6
 * removes the interface's IPv6 addresses and routes, those set by hand
 * too, and detaches IPv6 from it. That lasts until start-v6, or until
 * dhcpc starts or the interface comes back: dhcpc starts IPv6 on each
 * interface it follows and asks the routers. /etc/rc starts it on lo0.
 */

#include <err.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "ip6.h"

int
main(int argc, char **argv)
{
	bool start = argc > 1 && strcmp(argv[1], "start-v6") == 0;
	int status = 0;

	if (argc < 3 || (!start && strcmp(argv[1], "stop-v6") != 0)) {
		fprintf(stderr, "usage: ip6config start-v6 | stop-v6 interface ...\n");
		return 2;
	}
	for (int i = 2; i < argc; i++) {
		const char *failed = start ? ip6_start(argv[i]) : ip6_stop(argv[i]);

		if (failed != NULL) {
			warn("%s: %s", argv[i], failed);
			status = 1;
		}
	}
	return status;
}
