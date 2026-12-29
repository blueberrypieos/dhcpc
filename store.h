/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 *
 * Where dhcpc keeps its texts and locks. A text is the file NAME in
 * /var/run/dhcpc. When the file cannot be written, as on a full disk, the
 * text goes to shared memory, where every dhcpc finds it, and counts until
 * the file is written again or the system starts anew.
 *
 * The locks are single bytes of /var/db/dhcpc.lock, which only root can
 * open and which stays, so that they need no room. They belong to an open
 * file and end with the last process that has it. dhcpc 5 and earlier lock
 * files in /var/run/dhcpc: they are respected where they are there.
 */

#ifndef DHCPC_STORE_H
#define DHCPC_STORE_H

#include <sys/types.h>

#include <stdbool.h>
#include <stddef.h>

#include "state.h"

#define STATE_DIR       "/var/run/dhcpc"
#define STORE_NAME_MAX  16

/*
 * Begin and end work on the store that no other dhcpc may come between,
 * shared with other readers if shared. It can be nested. False if there is
 * no lock: errno says why.
 */
bool store_lock(bool shared);
void store_unlock(void);

enum stored {
	STORE_FAILED,   /* nowhere: errno says why */
	STORE_MEMORY,   /* the file could not be written: errno says why */
	STORE_FILE,
};

/* Write len bytes of text, less than STATE_TEXT_MAX, to name. A reader finds it whole, or the text before. */
enum stored store_write(const char *name, const char *text, size_t len);

/* name's text into buf, which holds cap bytes: its length, or -1: errno says why, ENOENT if there is none. */
ssize_t store_read(const char *name, char *buf, size_t cap);

/* Remove name's text. True if it is gone. */
bool store_remove(const char *name);

/* Whether texts are in memory, and write them to their files as far as there is room. */
bool store_spilled(void);
void store_flush(void);

enum claim {
	CLAIM_FAILED,   /* the locks cannot be used: errno says why */
	CLAIM_HELD,     /* another process has it */
	CLAIM_FREE,
	CLAIM_OURS,
};

/* Take the lock name, the one lock of this process and of those it forks, for as long as they run. */
enum claim store_claim(const char *name);

/* Whether another process has the lock name. */
enum claim store_claimed(const char *name);

#endif
