/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 The Blueberry Pie OS Authors
 */

#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "store.h"

#define LOCK_FILE       "/var/db/dhcpc.lock"
#define MEMORY          "/dhcpc.texts.1"        /* another number for another struct memory */
#define MEMORY_OWNER    0
#define TEXTS           40

struct memory {
	struct text {
		uint32_t used;          /* set once the rest is whole; 0: free */
		uint32_t len;
		char name[STORE_NAME_MAX];
		char text[STATE_TEXT_MAX];
	} text[TEXTS];
};

static struct memory *memory;
static int locks, lock_fd = -1, old_fd = -1;

static int
lock_open(void)
{
	int fd = open(LOCK_FILE, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
	struct stat st;

	if (fd >= 0 && fstat(fd, &st) == 0 && (st.st_mode & 07777) != 0600) {
		fchmod(fd, 0600);
	}
	return fd;
}

/* fcntl() with name's byte of the lock file. */
static int
lock_byte(int fd, int cmd, const char *name, struct flock *f)
{
	uint64_t h = 14695981039346656037u;

	for (; *name != '\0'; name++) {
		h = (h ^ (uint8_t)*name) * 1099511628211u;
	}
	f->l_whence = SEEK_SET;
	f->l_start = (off_t)(h >> 2);
	f->l_len = 1;
	return fcntl(fd, cmd, f);
}

bool
store_lock(bool shared)
{
	struct flock f = { .l_type = shared ? F_RDLCK : F_WRLCK };
	int r = -1, e;

	if (locks++ > 0) {
		return true;
	}
	lock_fd = lock_open();
	while (lock_fd >= 0 && (r = lock_byte(lock_fd, F_OFD_SETLKW, "store", &f)) != 0 && errno == EINTR) {
	}
	e = errno;
	old_fd = open(STATE_DIR "/.lock", O_RDONLY | O_CLOEXEC);
	while (old_fd >= 0 && flock(old_fd, shared ? LOCK_SH : LOCK_EX) != 0 && errno == EINTR) {
	}
	errno = e;
	return r == 0;
}

void
store_unlock(void)
{
	int e = errno;

	if (--locks == 0) {
		if (old_fd >= 0) {
			close(old_fd);
		}
		if (lock_fd >= 0) {
			close(lock_fd);
		}
		old_fd = lock_fd = -1;
	}
	errno = e;
}

/*
 * The shared memory, made if make says so. NULL if it cannot be used:
 * errno is ENOENT if there is none. One that another user made is none,
 * and one that another user sized is not used; both are replaced.
 */
static struct memory *
memory_open(bool make)
{
	struct stat st;
	void *p;
	int fd, e = 0;

	for (int i = 0; memory == NULL && i < 5; i++) {
		int prot = PROT_READ | PROT_WRITE;

		fd = shm_open(MEMORY, O_RDWR, 0);
		if (fd < 0 && errno == EACCES) {
			prot = PROT_READ;
			fd = shm_open(MEMORY, O_RDONLY, 0);
		}
		if (fd < 0 && errno == ENOENT && make) {
			fd = shm_open(MEMORY, O_RDWR | O_CREAT | O_EXCL, 0644);
			if (fd >= 0 && ftruncate(fd, sizeof(*memory)) != 0) {
				e = errno;
			}
		}
		if (fd < 0) {
			return NULL;
		}
		if (fstat(fd, &st) == 0 && st.st_uid == MEMORY_OWNER && (st.st_mode & 022) == 0 &&
		    st.st_size >= (off_t)sizeof(*memory)) {
			p = mmap(NULL, sizeof(*memory), prot, MAP_SHARED, fd, 0);
			e = errno;
			close(fd);
			errno = e;
			if (p == MAP_FAILED) {
				return NULL;
			}
			memory = p;
			break;
		}
		close(fd);
		errno = ENOENT;
		if (!make || (shm_unlink(MEMORY) != 0 && errno != ENOENT)) {
			return NULL;
		}
		errno = e != 0 ? e : EPERM;
	}
	return memory;
}

/* name's text in memory. */
static struct text *
text_find(const char *name)
{
	for (struct text *t = memory->text; t < memory->text + TEXTS; t++) {
		if (t->used != 0 && strncmp(t->name, name, sizeof(t->name)) == 0) {
			return t;
		}
	}
	return NULL;
}

/* Free name's texts except keep. */
static void
text_clear(const char *name, const struct text *keep)
{
	for (struct text *t = memory->text; t < memory->text + TEXTS; t++) {
		if (t != keep && t->used != 0 && strncmp(t->name, name, sizeof(t->name)) == 0) {
			__atomic_store_n(&t->used, 0, __ATOMIC_SEQ_CST);
		}
	}
}

/* Put a text into a free place, then let it count instead of the one before. False if there is no place. */
static bool
text_put(const char *name, const char *text, size_t len)
{
	struct text *place = NULL;

	for (struct text *t = memory->text; t < memory->text + TEXTS; t++) {
		place = t->used == 0 ? t : place;
	}
	if (place == NULL) {
		return false;
	}
	memcpy(place->text, text, len);
	place->len = (uint32_t)len;
	memset(place->name, 0, sizeof(place->name));
	strcpy(place->name, name);
	__atomic_store_n(&place->used, 1, __ATOMIC_SEQ_CST);
	text_clear(name, place);
	return true;
}

/* Write len bytes of text to name's file through name.new and a rename, so that it is whole or as it was. */
static bool
write_file(const char *name, const char *text, size_t len)
{
	char path[64], tmp[64];
	bool ok;
	int fd, e;

	if (mkdir(STATE_DIR, 0755) != 0 && errno != EEXIST) {
		return false;
	}
	snprintf(path, sizeof(path), STATE_DIR "/%s", name);
	snprintf(tmp, sizeof(tmp), STATE_DIR "/%s.new", name);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0) {
		return false;
	}
	errno = ENOSPC;
	ok = write(fd, text, len) == (ssize_t)len;
	e = errno;
	if (close(fd) != 0 && ok) {
		ok = false;
		e = errno;
	}
	if (ok && rename(tmp, path) != 0) {
		ok = false;
		e = errno;
	}
	if (!ok) {
		unlink(tmp);
		errno = e;
	}
	return ok;
}

/* A name that is in memory is written there first, so that an older text never counts, whenever this ends. */
enum stored
store_write(const char *name, const char *text, size_t len)
{
	enum stored r = STORE_FAILED;
	bool there, put;

	if (len >= STATE_TEXT_MAX || strlen(name) >= STORE_NAME_MAX) {
		errno = E2BIG;
		return STORE_FAILED;
	}
	store_lock(false);
	if (memory_open(false) != NULL || errno == ENOENT) {
		there = memory != NULL && text_find(name) != NULL;
		put = there && text_put(name, text, len);
		if (write_file(name, text, len)) {
			r = STORE_FILE;
			if (there) {
				text_clear(name, NULL);
			}
		} else {
			int e = errno;

			if (put || (memory_open(true) != NULL && text_put(name, text, len))) {
				r = STORE_MEMORY;
			}
			errno = e;
		}
	}
	store_unlock();
	return r;
}

ssize_t
store_read(const char *name, char *buf, size_t cap)
{
	const struct text *t = NULL;
	ssize_t r = -1, n;
	size_t len = 0;
	char path[64];
	int fd;

	store_lock(true);
	if (memory_open(false) != NULL) {
		t = text_find(name);
	} else if (errno != ENOENT) {
		goto done;
	}
	if (t != NULL) {
		errno = EMSGSIZE;
		if (t->len < cap && t->len < sizeof(t->text)) {
			memcpy(buf, t->text, t->len);
			r = (ssize_t)t->len;
		}
		goto done;
	}
	snprintf(path, sizeof(path), STATE_DIR "/%s", name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		while ((n = read(fd, buf + len, cap - len)) > 0) {
			len += (size_t)n;
		}
		if (n == 0 && len == cap) {
			errno = EMSGSIZE;
		} else if (n == 0) {
			r = (ssize_t)len;
		}
		int e = errno;
		close(fd);
		errno = e;
	}
done:
	store_unlock();
	return r;
}

bool
store_remove(const char *name)
{
	char path[64];
	bool gone = false;

	store_lock(false);
	if (memory_open(false) != NULL || errno == ENOENT) {
		snprintf(path, sizeof(path), STATE_DIR "/%s", name);
		gone = unlink(path) == 0 || errno == ENOENT;
		if (gone && memory != NULL) {
			text_clear(name, NULL);
		}
	}
	store_unlock();
	return gone;
}

bool
store_spilled(void)
{
	for (int i = 0; memory_open(false) != NULL && i < TEXTS; i++) {
		if (memory->text[i].used != 0) {
			return true;
		}
	}
	return false;
}

void
store_flush(void)
{
	char name[STORE_NAME_MAX], text[STATE_TEXT_MAX];
	bool room = true;

	store_lock(false);
	for (int i = 0; room && memory_open(false) != NULL && i < TEXTS; i++) {
		if (memory->text[i].used != 0) {
			ssize_t len;

			memcpy(name, memory->text[i].name, sizeof(name));
			len = store_read(name, text, sizeof(text));
			room = len >= 0 && store_write(name, text, (size_t)len) == STORE_FILE;
		}
	}
	store_unlock();
}

/* A dhcpc 5 has its lock for name. */
static bool
old_held(const char *name)
{
	char path[64];
	bool held;
	int fd;

	snprintf(path, sizeof(path), STATE_DIR "/%s%s", name, name[0] == '.' ? "" : ".lock");
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return false;
	}
	held = flock(fd, LOCK_EX | LOCK_NB) != 0 && errno == EWOULDBLOCK;
	close(fd);
	return held;
}

enum claim
store_claimed(const char *name)
{
	struct flock f = { .l_type = F_WRLCK };
	enum claim r = CLAIM_FAILED;
	int fd, e;

	if (old_held(name)) {
		return CLAIM_HELD;
	}
	fd = lock_open();
	if (fd >= 0) {
		if (lock_byte(fd, F_OFD_GETLK, name, &f) == 0) {
			r = f.l_type == F_UNLCK ? CLAIM_FREE : CLAIM_HELD;
		}
		e = errno;
		close(fd);
		errno = e;
	}
	return r;
}

enum claim
store_claim(const char *name)
{
	static int ours = -1;
	struct flock f = { .l_type = F_WRLCK };
	enum claim r;
	int fd, e;

	if (ours >= 0) {
		return CLAIM_OURS;
	}
	if (old_held(name)) {
		return CLAIM_HELD;
	}
	fd = lock_open();
	if (fd < 0) {
		return CLAIM_FAILED;
	}
	if (lock_byte(fd, F_OFD_SETLK, name, &f) == 0) {
		ours = fd;
		return CLAIM_OURS;
	}
	e = errno;
	r = e == EAGAIN || e == EACCES ? CLAIM_HELD : CLAIM_FAILED;
	close(fd);
	errno = e;
	return r;
}
