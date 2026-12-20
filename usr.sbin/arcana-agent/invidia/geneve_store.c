/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <net/if.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "geneve_store.h"

#define	RECEIPT_HEADER	"arcana-geneve 1"
#define	RECEIPT_TAG	"arcana-geneve-"
#define	RECEIPT_TEMP	".receipt."
#define	RECEIPT_LOCK	".inventory.lock"
#define	LIFECYCLE_LOCK	".lifecycle.lock"
#define	RECEIPT_MAX	512
#define	RECEIPT_COUNT	128
#define	DIR_COUNT	1024

static const char *const modes[] = {
	[GENEVE_RECEIPT_LIVE] = "live",
	[GENEVE_RECEIPT_BOOT] = "boot",
	[GENEVE_RECEIPT_RETIRING] = "retiring",
};
static const char *const keys[] = {
	"id", "local", "remote", "fib", "tunnelfib", "mtu", "inet", "inet6"
};
static const char digits[] = "0123456789";

static bool
name_ok(const char *name)
{

	return (name != NULL && strncmp(name, "geneve", 6) == 0 &&
	    name[6] != '\0' && strlen(name) < IFNAMSIZ &&
	    name[6 + strspn(name + 6, digits)] == '\0');
}

static bool
tag_ok(const char *tag)
{

	return (strnlen(tag, GENEVE_RECEIPT_TAG_SIZE) ==
	    GENEVE_RECEIPT_TAG_SIZE - 1 &&
	    strncmp(tag, RECEIPT_TAG, sizeof(RECEIPT_TAG) - 1) == 0 &&
	    strspn(tag + sizeof(RECEIPT_TAG) - 1, "0123456789abcdef") == 32);
}

static bool
arguments_ok(const char *const *args)
{
	const char	*allowed, *value;
	size_t		 i, len, max;

	for (i = 0; i < nitems(keys); i++) {
		value = args[2 * i + 1];
		if (args[2 * i] == NULL || strcmp(args[2 * i], keys[i]) != 0 ||
		    value == NULL)
			return (false);
		switch (i) {
		case 0:			/* VNI */
		case 3:			/* FIB */
		case 4:			/* Tunnel FIB */
		case 5:			/* MTU */
			allowed = digits;
			max = 10;
			break;
		case 1:			/* Local outer address */
		case 2:			/* Remote outer address */
			allowed = "0123456789abcdefABCDEF:.";
			max = 45;
			break;
		default:		/* Inner CIDRs */
			allowed = "0123456789abcdefABCDEF:./";
			max = 49;
			break;
		}
		len = strnlen(value, max + 1);
		if (len == 0 || len > max || strspn(value, allowed) != len)
			return (false);
	}
	return (true);
}

static bool
decode(char *text, struct geneve_receipt *receipt)
{
	const char	*mode, *index, *tag;
	char		*header, *identity, *args;
	uintmax_t	 n;
	size_t		 i;

	header = strsep(&text, "\n");
	identity = strsep(&text, "\n");
	args = strsep(&text, "\n");
	if (strcmp(header, RECEIPT_HEADER) != 0 || identity == NULL ||
	    args == NULL || text == NULL || *text != '\0')
		return (false);
	mode = strsep(&identity, " ");
	index = strsep(&identity, " ");
	tag = strsep(&identity, " ");
	for (i = 0; i < nitems(modes); i++)
		if (strcmp(mode, modes[i]) == 0)
			break;
	if (i == nitems(modes) || index == NULL || index[0] == '0' ||
	    index[0] == '\0' || strlen(index) > 10 ||
	    index[strspn(index, digits)] != '\0' ||
	    tag == NULL || !tag_ok(tag) || identity != NULL)
		return (false);
	n = strtoumax(index, NULL, 10);
	if (n == 0 || n > UINT_MAX)
		return (false);
	receipt->mode = (enum geneve_receipt_mode)i;
	receipt->index = (unsigned)n;
	memcpy(receipt->tag, tag, sizeof(receipt->tag));
	for (i = 0; i < nitems(receipt->args); i++)
		receipt->args[i] = strsep(&args, " ");
	return (args == NULL && arguments_ok(receipt->args));
}

static bool
encode(const struct geneve_receipt *receipt, char *text, size_t cap,
    size_t *len)
{
	size_t	 i, off;
	int	 n;

	if ((unsigned)receipt->mode >= nitems(modes) || receipt->index == 0 ||
	    !tag_ok(receipt->tag) || !arguments_ok(receipt->args))
		return (false);
	n = snprintf(text, cap, "%s\n%s %u %s\n", RECEIPT_HEADER,
	    modes[receipt->mode], receipt->index, receipt->tag);
	if (n < 0 || (size_t)n >= cap)
		return (false);
	off = (size_t)n;
	for (i = 0; i < nitems(receipt->args); i++) {
		n = snprintf(text + off, cap - off, "%s%c", receipt->args[i],
		    i + 1 == nitems(receipt->args) ? '\n' : ' ');
		if (n < 0 || (size_t)n >= cap - off)
			return (false);
		off += (size_t)n;
	}
	*len = off;
	return (true);
}

static bool
same_inode(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    timespeccmp(&a->st_birthtim, &b->st_birthtim, ==));
}

static bool
receipt_file(const struct stat *sb)
{

	return (S_ISREG(sb->st_mode) && sb->st_uid == geteuid() &&
	    (sb->st_mode & ALLPERMS) == 0600 && sb->st_nlink == 1 &&
	    sb->st_size > 0 && sb->st_size <= RECEIPT_MAX);
}

static bool
same_version(const struct stat *a, const struct stat *b)
{

	return (receipt_file(a) && receipt_file(b) && same_inode(a, b) &&
	    a->st_gid == b->st_gid && a->st_size == b->st_size &&
	    timespeccmp(&a->st_ctim, &b->st_ctim, ==) &&
	    timespeccmp(&a->st_mtim, &b->st_mtim, ==));
}

static bool
receipt_directory(int fd, struct stat *sb, bool managed)
{

	if (fstat(fd, sb) == -1)
		return (false);
	if (!S_ISDIR(sb->st_mode) || (sb->st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
	    (sb->st_uid != geteuid() && (managed || sb->st_uid != 0))) {
		errno = EPERM;
		return (false);
	}
	return (true);
}

/* Walk from the selected root without following aliases of the registry. */
static int
open_store(struct work *w, bool create, struct stat *sb)
{
	static const char *const dirs[] = { "var", "db", "arcana", "geneve" };
	const char	*error, *root;
	size_t		 i;
	int		 fd, child, saved;
	bool		 made;

	if (undo_jail_scope(w, "Geneve receipt access", &error) != 0) {
		errno = ESTALE;
		return (-1);
	}
	root = w->jail == NULL && opts.root != NULL ? opts.root : "/";
	fd = scope_dirfd(w, root);
	if (fd == -1) {
		if (errno == ENOENT)
			errno = ESTALE;
		return (-1);
	}
	if (!receipt_directory(fd, sb, false))
		goto fail;
	for (i = 0; i < nitems(dirs); i++) {
		made = false;
		if (create && i >= 2) {
			if (mkdirat(fd, dirs[i], i == 2 ? 0755 : 0700) == 0)
				made = true;
			else if (errno != EEXIST)
				goto fail;
		}
		child = openat(fd, dirs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC | O_RESOLVE_BENEATH);
		if (child == -1)
			goto fail;
		if (!receipt_directory(child, sb, i >= 2) ||
		    (made && (fsync(child) == -1 || fsync(fd) == -1))) {
			saved = errno;
			close(child);
			errno = saved;
			goto fail;
		}
		close(fd);
		fd = child;
	}
	return (fd);

fail:
	saved = errno;
	close(fd);
	errno = saved;
	return (-1);
}

static bool
store_current(struct work *w, const struct stat *expect, struct stat *actual)
{
	int	 fd;
	bool	 same;

	fd = open_store(w, false, actual);
	if (fd == -1)
		return (false);
	same = same_inode(expect, actual);
	close(fd);
	return (same);
}

/*
 * All cooperating operations in this network stack hold the same
 * stable inode from their first receipt read through live changes and
 * publication or undo. Replacing a receipt does not release the lock.
 */
int
geneve_lifecycle_lock(struct work *w, bool create)
{
	struct stat	 store, locked, got;
	int		 dir, fd;

	dir = open_store(w, create, &store);
	if (dir == -1)
		return (-1);
	fd = openat(dir, LIFECYCLE_LOCK, O_RDONLY | O_CREAT | O_EXLOCK |
	    O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd >= 0 && (fstat(fd, &locked) != 0 || !S_ISREG(locked.st_mode) ||
	    locked.st_uid != geteuid() || (locked.st_mode & ALLPERMS) != 0600 ||
	    locked.st_nlink != 1 || locked.st_size != 0 ||
	    fstatat(dir, LIFECYCLE_LOCK, &got, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_inode(&locked, &got) || !store_current(w, &store, &got))) {
		close(fd);
		fd = -1;
	}
	close(dir);
	if (fd == -1)
		errno = EBUSY;
	return (fd);
}

/* Hold the validated inode when mutating so checked unlink cannot drift. */
static int
open_receipt(int dir, const char *name, int lock, struct stat *sb)
{
	struct stat	 prior, named;
	int		 fd;

	if (fstatat(dir, name, &prior, AT_SYMLINK_NOFOLLOW) == -1)
		return (errno == ENOENT ? -2 : -1);
	if (!receipt_file(&prior))
		return (-1);
	fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW |
	    O_NONBLOCK | lock);
	if (fd == -1)
		return (-1);
	if (fstat(fd, sb) == 0 && same_version(&prior, sb) &&
	    fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
	    same_version(sb, &named))
		return (fd);
	close(fd);
	return (-1);
}

int
geneve_receipt_read(struct work *w, const char *name,
    struct geneve_receipt *receipt)
{
	char		 data[RECEIPT_MAX + 1], *text;
	struct stat	 store, old, named;
	size_t		 off, len;
	ssize_t		 n;
	int		 dir, fd, rc;

	memset(receipt, 0, sizeof(*receipt));
	if (!name_ok(name))
		return (-1);
	dir = open_store(w, false, &store);
	if (dir == -1)
		return (errno == ENOENT ? 1 : -1);
	fd = open_receipt(dir, name, O_SHLOCK, &old);
	rc = -1;
	if (fd < 0) {
		if (fd == -2 && store_current(w, &store, &named) &&
		    fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) == -1 &&
		    errno == ENOENT && !w->oom)
			rc = 1;
		goto out;
	}
	len = (size_t)old.st_size;
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = read(fd, data + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto out;
	}
	data[len] = '\0';
	if (memchr(data, '\0', len) != NULL ||
	    !store_current(w, &store, &named) ||
	    fstatat(dir, name, &named, AT_SYMLINK_NOFOLLOW) == -1 ||
	    !same_version(&old, &named) || w->oom)
		goto out;
	text = wstrdup(w, data);
	if (!w->oom && decode(text, receipt)) {
		receipt->version = old;
		rc = 0;
	}
out:
	if (fd >= 0)
		close(fd);
	close(dir);
	if (rc != 0)
		memset(receipt, 0, sizeof(*receipt));
	return (rc);
}

static bool
receipt_current(int dir, const char *name, int fd, const struct stat *expect)
{
	struct stat	 sb;

	if (expect == NULL)
		return (fstatat(dir, name, &sb, AT_SYMLINK_NOFOLLOW) == -1 &&
		    errno == ENOENT);
	return (fd >= 0 && fstat(fd, &sb) == 0 && same_version(expect, &sb) &&
	    fstatat(dir, name, &sb, AT_SYMLINK_NOFOLLOW) == 0 &&
	    same_version(expect, &sb));
}

const char *
geneve_receipt_save(struct work *w, const char *name,
    const struct geneve_receipt *next, const struct stat *expect)
{
	char		 data[RECEIPT_MAX + 1], temp[sizeof(RECEIPT_TEMP) + 16];
	struct stat	 store, sb, made;
	const char	*error;
	size_t		 off, len;
	ssize_t		 n;
	int		 dir, old, fd, lock = -1;

	if (!name_ok(name) || next == NULL || !encode(next, data, sizeof(data),
	    &len) ||
	    w->oom || (expect != NULL && !receipt_file(expect)))
		return ("invalid Geneve receipt");
	dir = open_store(w, expect == NULL && !w->dry, &store);
	if (dir == -1)
		return (w->dry && expect == NULL && errno == ENOENT ? NULL :
		    "cannot open the Geneve receipt directory");
	old = expect == NULL ? -1 : open_receipt(dir, name, O_EXLOCK, &sb);
	if (expect == NULL) {
		/* Serialize new names across agents sharing this store. A
		 * replacement or removal cannot increase the inventory. */
		if (!w->dry) {
			lock = openat(dir, RECEIPT_LOCK, O_WRONLY | O_CREAT |
			    O_EXLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
			error = "cannot lock the Geneve receipt inventory";
			if (lock == -1 || fstat(lock, &sb) != 0 ||
			    !S_ISREG(sb.st_mode) || sb.st_uid != geteuid() ||
			    (sb.st_mode & ALLPERMS) != 0600 || sb.st_nlink != 1 ||
			    sb.st_size != 0)
				goto out;
		}
		if ((error = geneve_receipt_space(w)) != NULL)
			goto out;
	}
	error = "Geneve receipt changed";
	if (!receipt_current(dir, name, old, expect))
		goto out;
	error = NULL;
	if (w->dry)
		goto out;
	error = "cannot write the Geneve receipt";
	snprintf(temp, sizeof(temp), RECEIPT_TEMP "%08x%08x", arc4random(),
	    arc4random());
	fd = openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	if (fd == -1)
		goto out;
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = write(fd, data + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto staged;
	}
	if (fchmod(fd, 0600) == -1 || fsync(fd) == -1 ||
	    fstat(fd, &made) == -1 || !receipt_file(&made))
		goto staged;
	error = "Geneve receipt or directory changed";
	if (!store_current(w, &store, &sb) || w->oom ||
	    fstatat(dir, temp, &sb, AT_SYMLINK_NOFOLLOW) == -1 ||
	    !same_version(&made, &sb) || !receipt_current(dir, name, old, expect))
		goto staged;
	if (expect == NULL ? renameat2(dir, temp, dir, name, AT_RENAME_NOREPLACE)
	    == -1 : renameat(dir, temp, dir, name) == -1)
		goto staged;
	error = "Geneve receipt published but its state could not be verified";
	if (fsync(dir) == 0 && store_current(w, &store, &sb) &&
	    fstat(fd, &made) == 0 &&
	    fstatat(dir, name, &sb, AT_SYMLINK_NOFOLLOW) == 0 &&
	    same_version(&made, &sb))
		error = NULL;
	close(fd);
	goto out;

staged:
	(void)funlinkat(dir, temp, fd, 0);
	close(fd);
out:
	if (lock >= 0)
		close(lock);
	if (old >= 0)
		close(old);
	close(dir);
	return (error);
}

const char *
geneve_receipt_remove(struct work *w, const char *name,
    const struct stat *expect)
{
	struct stat	 store, sb;
	const char	*error;
	int		 dir, old;

	if (!name_ok(name) || expect == NULL || !receipt_file(expect))
		return ("invalid Geneve receipt removal");
	if ((dir = open_store(w, false, &store)) == -1)
		return ("cannot open the Geneve receipt directory");
	old = open_receipt(dir, name, O_EXLOCK, &sb);
	error = "Geneve receipt or directory changed";
	if (old >= 0 && store_current(w, &store, &sb) && !w->oom &&
	    receipt_current(dir, name, old, expect)) {
		if (w->dry)
			error = NULL;
		else if (funlinkat(dir, name, old, 0) == 0) {
			error = "Geneve receipt removed but its state could not be verified";
			if (fsync(dir) == 0 && store_current(w, &store, &sb) &&
			    receipt_current(dir, name, -1, NULL))
				error = NULL;
		} else
			error = "could not remove the Geneve receipt";
	}
	if (old >= 0)
		close(old);
	close(dir);
	return (error);
}

static int
name_order(const void *a, const void *b)
{
	const char *const	*left = a, *const *right = b;

	return (strcmp(*left, *right));
}

const char *
geneve_receipt_list(struct work *w, const char ***names, size_t *count)
{
	struct stat	  store, after;
	struct dirent	 *de;
	const char	**entries;
	DIR		 *dir;
	int		  fd;
	size_t		  n, scanned;
	bool		  complete;

	*names = NULL;
	*count = 0;
	fd = open_store(w, false, &store);
	if (fd == -1)
		return (errno == ENOENT ? NULL : "cannot open the Geneve receipt directory");
	if ((dir = fdopendir(fd)) == NULL) {
		close(fd);
		return ("cannot read the Geneve receipt directory");
	}
	entries = wcalloc(w, RECEIPT_COUNT, sizeof(*entries));
	n = scanned = 0;
	complete = false;
	while (!w->oom) {
		errno = 0;
		if ((de = readdir(dir)) == NULL) {
			complete = errno == 0;
			break;
		}
		if (++scanned > DIR_COUNT)
			break;
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0 ||
		    strcmp(de->d_name, RECEIPT_LOCK) == 0 ||
		    strcmp(de->d_name, LIFECYCLE_LOCK) == 0 ||
		    (strncmp(de->d_name, RECEIPT_TEMP, sizeof(RECEIPT_TEMP) - 1) == 0 &&
		    de->d_namlen == sizeof(RECEIPT_TEMP) - 1 + 16 &&
		    strspn(de->d_name + sizeof(RECEIPT_TEMP) - 1,
		    "0123456789abcdef") == 16))
			continue;
		if (n == RECEIPT_COUNT || !name_ok(de->d_name))
			break;
		entries[n++] = wstrdup(w, de->d_name);
	}
	complete = complete && store_current(w, &store, &after) &&
	    timespeccmp(&store.st_ctim, &after.st_ctim, ==) &&
	    timespeccmp(&store.st_mtim, &after.st_mtim, ==) && !w->oom;
	closedir(dir);
	if (!complete)
		return ("incomplete Geneve receipt inventory");
	qsort(entries, n, sizeof(*entries), name_order);
	*names = entries;
	*count = n;
	return (NULL);
}

const char *
geneve_receipt_space(struct work *w)
{
	const char	**names, *error;
	size_t		  n;

	if ((error = geneve_receipt_list(w, &names, &n)) != NULL)
		return (error);
	return (n < RECEIPT_COUNT ? NULL : "managed Geneve receipt inventory is full");
}
