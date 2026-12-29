/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 */

#include <stdlib.h>
#include <string.h>

#include "v6.h"

#define ASKS            3

/* The wait after each question but the last, in ms. */
static const int pauses[] = { 4000, 4000, 30000, 60000, 120000, 300000 };

void
v6_begin(struct v6ask *a, bool listed, int delay, int64_t now)
{
	a->active = true;
	a->earlier = listed;
	a->asked = 0;
	a->at = now + delay;
}

void
v6_end(struct v6ask *a)
{
	a->active = false;
}

bool
v6_due(struct v6ask *a, bool listed, int64_t now)
{
	if (!a->active || now < a->at) {
		return false;
	}
	if (listed && (!a->earlier || a->asked >= ASKS)) {
		a->active = false;
		return false;
	}
	if (a->asked < (int)(sizeof(pauses) / sizeof(pauses[0]))) {
		a->at = now + pauses[a->asked];
	} else {
		a->active = false;
	}
	a->asked++;
	return true;
}

int64_t
v6_next(const struct v6ask *a)
{
	return a->active ? a->at : INT64_MAX;
}

long
v6_unit(const char *name)
{
	char *end;
	long unit;

	if (strncmp(name, "en", 2) != 0 || name[2] < '0' || name[2] > '9') {
		return -1;
	}
	unit = strtol(name + 2, &end, 10);
	return *end == '\0' ? unit : -1;
}

int
v6_choose(const char *v4, const struct v6if *ifs, int n)
{
	int best = -1;

	for (int i = 0; i < n; i++) {
		if (v6_unit(ifs[i].name) < 0) {
			continue;
		}
		if (strcmp(ifs[i].name, v4) == 0) {
			return i;
		}
		if (ifs[i].connected && (best < 0 || v6_unit(ifs[i].name) < v6_unit(ifs[best].name))) {
			best = i;
		}
	}
	return best;
}
