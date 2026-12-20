/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * The agent's watch registrations belong to the host, even when a job
 * is working in a jail. Only the binding names, reqid and digests of the
 * root, include, IKE identities and verified tunnel endpoints are recorded.
 * A row is jail (- for host), connection, child, interface, decimal
 * reqid and two 128-bit SHA-256 prefixes, separated by one tab and
 * terminated by a newline. During a live address change only, an
 * additional field identifies the job that suspended this watch. A
 * prepared job also pins the operation and the original interface state.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <net/if.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_watch_store.h"

#define	WATCH_HEADER	"arcana-ipsec-watch 1\n"
#define	WATCH_PENDING	"addressing-"
#define	WATCH_PREPARED	"prepared-"
#define	WATCH_SIZE	(sizeof(WATCH_HEADER) + IPSEC_WATCH_MAX * 544)
#define	NAME_CHARS	"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" \
			"abcdefghijklmnopqrstuvwxyz_-"

static bool
name_ok(const char *s)
{

	return (s != NULL && *s != '\0' && *s != '-' && strlen(s) <= 32 &&
	    s[strspn(s, NAME_CHARS)] == '\0');
}

static bool
valid(const struct ipsec_watch_db *db)
{
	const struct ipsec_watch_item	*a, *b;
	const char			*s;
	size_t				 i, j;

	if (db->n > nitems(db->items))
		return (false);
	for (i = 0; i < db->n; i++) {
		a = &db->items[i];
		s = a->jail;
		if (s != NULL && (!valid_jail(s) || strlen(s) > 255 ||
		    s[strlen(s) - 1] == '.' || s[strspn(s, NAME_CHARS ".")] != '\0'))
			return (false);
		s = a->interface;
		if (!name_ok(a->conn) || !name_ok(a->child) ||
		    s == NULL || strncmp(s, "ipsec", 5) != 0 ||
		    s[5] == '\0' || s[5 + strspn(s + 5, "0123456789")] != '\0' ||
		    strlen(s) >= IFNAMSIZ || a->reqid < 1 || a->reqid > 16383 ||
		    a->digest == NULL || strlen(a->digest) != 64 ||
		    strspn(a->digest, "0123456789abcdef") != 64)
			return (false);
		if (a->pending != NULL && (strlen(a->pending) != 32 ||
		    strspn(a->pending, "0123456789abcdef") != 32))
			return (false);
		if (a->prepared != NULL && (a->pending == NULL ||
		    strlen(a->prepared) != 64 ||
		    strspn(a->prepared, "0123456789abcdef") != 64))
			return (false);
		for (j = 0; j < i; j++) {
			b = &db->items[j];
			if ((a->jail == NULL) != (b->jail == NULL) ||
			    (a->jail != NULL && strcmp(a->jail, b->jail) != 0))
				continue;
			if (a->reqid == b->reqid || strcmp(a->child, b->child) == 0 ||
			    strcmp(a->interface, b->interface) == 0)
				return (false);
		}
	}
	return (true);
}

static bool
parse(struct ipsec_watch_db *db, char *text)
{
	struct ipsec_watch_item	*a;
	const char		*err;
	char			*row, *jail, *id;

	if (strncmp(text, WATCH_HEADER, sizeof(WATCH_HEADER) - 1) != 0)
		return (false);
	text += sizeof(WATCH_HEADER) - 1;
	while (*text != '\0') {
		row = strsep(&text, "\n");
		if (text == NULL || db->n == nitems(db->items))
			return (false);
		a = &db->items[db->n++];
		jail = strsep(&row, "\t");
		a->jail = strcmp(jail, "-") == 0 ? NULL : jail;
		a->conn = strsep(&row, "\t");
		a->child = strsep(&row, "\t");
		a->interface = strsep(&row, "\t");
		id = strsep(&row, "\t");
		a->digest = strsep(&row, "\t");
		if (row != NULL && strncmp(row, WATCH_PREPARED,
		    sizeof(WATCH_PREPARED) - 1) == 0) {
			row += sizeof(WATCH_PREPARED) - 1;
			a->pending = strsep(&row, "-");
			if (row == NULL)
				return (false);
			a->prepared = row;
		} else if (row != NULL) {
			if (strncmp(row, WATCH_PENDING,
			    sizeof(WATCH_PENDING) - 1) != 0)
				return (false);
			a->pending = row + sizeof(WATCH_PENDING) - 1;
		}
		if (id == NULL || *id == '0' || *id == '\0' ||
		    id[strspn(id, "0123456789")] != '\0')
			return (false);
		a->reqid = (uint32_t)strtonum(id, 1, 16383, &err);
		if (err != NULL)
			return (false);
	}
	return (valid(db));
}

/* Pin the host directory. Never follow a link in any path component. */
static int
watch_dir(struct work *w, const char *path, const char **base)
{
	char	*next, *part;
	int	 dfd, fd;

	if (path == NULL || *path == '\0' || strlen(path) >= MAXPATHLEN)
		return (-1);
	next = wstrdup(w, path);
	dfd = open(*path == '/' ? "/" : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd == -1)
		return (-1);
	while ((part = strsep(&next, "/")) != NULL) {
		if (strcmp(part, "..") == 0)
			break;
		if (next == NULL) {
			if (*part == '\0' || strcmp(part, ".") == 0)
				break;
			*base = part;
			return (dfd);
		}
		if (*part == '\0' || strcmp(part, ".") == 0)
			continue;
		fd = openat(dfd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		close(dfd);
		if (fd == -1)
			return (-1);
		dfd = fd;
	}
	close(dfd);
	return (-1);
}

static bool
private_file(const struct stat *sb)
{

	return (S_ISREG(sb->st_mode) && sb->st_uid == geteuid() &&
	    (sb->st_mode & 07777) == 0600 && sb->st_nlink == 1 &&
	    sb->st_size >= 0 && sb->st_size < (off_t)WATCH_SIZE);
}

static bool
same_version(const struct stat *a, const struct stat *b)
{

	return (private_file(b) && a->st_dev == b->st_dev &&
	    a->st_ino == b->st_ino && a->st_size == b->st_size &&
	    timespeccmp(&a->st_mtim, &b->st_mtim, ==) &&
	    timespeccmp(&a->st_ctim, &b->st_ctim, ==));
}

/*
 * Registry publication changes its inode, so use a separate stable inode
 * per binding. Never unlink it, truncate it or inherit it in a helper.
 * Consume the directory descriptor. The caller retains the lock descriptor
 * through the last confirmation or inverse, even if a scope check fails.
 */
int
ipsec_binding_lock(int dfd, const char *name)
{
	struct stat	 sb, got;
	int		 fd, flags;

	if (dfd == -1)
		return (-1);
	fd = -1;
	if (fstat(dfd, &sb) != 0 || !S_ISDIR(sb.st_mode) ||
	    sb.st_uid != geteuid() || (sb.st_mode & (S_IWGRP | S_IWOTH)) != 0)
		goto out;
	flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_EXLOCK;
	if (fstatat(dfd, name, &sb, AT_SYMLINK_NOFOLLOW) == -1) {
		if (errno != ENOENT)
			goto out;
		flags |= O_CREAT | O_EXCL;
	} else if (!private_file(&sb) || sb.st_size != 0)
		goto out;
	fd = openat(dfd, name, flags, 0600);
	if (fd != -1 && (fstat(fd, &got) != 0 || !private_file(&got) ||
	    got.st_size != 0 ||
	    ((flags & O_CREAT) == 0 && !same_version(&sb, &got)) ||
	    fstatat(dfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_version(&got, &sb))) {
		close(fd);
		fd = -1;
	}
out:
	close(dfd);
	return (fd);
}

int
ipsec_watch_lock(struct work *w, const struct ipsec_watch_db *db,
    const char *name)
{
	struct stat	 sb;
	const char	*base;
	int		 dfd;

	if ((dfd = watch_dir(w, db->path, &base)) == -1)
		return (-1);
	if (w->oom || strcmp(base, name) == 0 || fstat(dfd, &sb) != 0 ||
	    db->device != sb.st_dev || db->directory != sb.st_ino) {
		close(dfd);
		return (-1);
	}
	return (ipsec_binding_lock(dfd, name));
}

const char *
ipsec_watch_read(struct work *w, const char *path, struct ipsec_watch_db *db)
{
	struct stat	 sb;
	const char	*base, *error;
	char		*text;
	size_t		 len, off;
	ssize_t		 n;
	int		 dfd, fd;

	memset(db, 0, sizeof(*db));
	if ((dfd = watch_dir(w, path, &base)) == -1)
		return ("cannot open IPsec watch directory");
	error = "cannot read private IPsec watch file";
	fd = -1;
	if (fstat(dfd, &sb) != 0)
		goto out;
	db->device = sb.st_dev;
	db->directory = sb.st_ino;
	if (fstatat(dfd, base, &db->before, AT_SYMLINK_NOFOLLOW) != 0) {
		if (errno == ENOENT)
			error = NULL;
		goto out;
	}
	if (!private_file(&db->before))
		goto out;
	fd = openat(dfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd == -1 || fstat(fd, &sb) != 0 || !same_version(&db->before, &sb))
		goto out;
	db->exists = true;
	len = (size_t)db->before.st_size;
	text = wmalloc(w, len + 1);
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = read(fd, text + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto out;
	}
	text[len] = '\0';
	if (fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_version(&db->before, &sb))
		goto out;
	error = memchr(text, '\0', len) == NULL && parse(db, text) ? NULL :
	    "invalid IPsec watch file or conflicting registrations";
out:
	if (fd != -1)
		close(fd);
	close(dfd);
	if (error == NULL)
		db->path = wstrdup(w, path);
	if (w->oom)
		error = "cannot allocate IPsec watch snapshot";
	if (error != NULL)
		memset(db, 0, sizeof(*db));
	return (error);
}

/*
 * Serialize cooperating writers on the existing inode, check the
 * original version immediately before rename, and never overwrite a
 * concurrent first registration. Sync both the file and its directory.
 */
static const char *
publish(struct work *w, int dfd, const char *base, const struct ipsec_watch_db *db,
    const char *text, size_t len, bool barrier)
{
	struct stat	 sb;
	char		 tmp[64];
	const char	*error;
	size_t		 off;
	ssize_t		 n;
	int		 fd, old;

	old = -1;
	snprintf(tmp, sizeof(tmp), ".ipsec-watch.%08x%08x", arc4random(),
	    arc4random());
	fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	if (fd == -1)
		return ("cannot stage IPsec watch file");
	error = "cannot write IPsec watch file";
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = write(fd, text + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto out;
	}
	if (fchmod(fd, 0600) != 0 || fsync(fd) != 0 ||
	    fstat(fd, &sb) != 0 || !private_file(&sb))
		goto out;
	error = "IPsec watch file changed or could not be replaced";
	if (db->exists) {
		old = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC |
		    O_NONBLOCK | O_EXLOCK);
		if (old == -1 || fstat(old, &sb) != 0 ||
		    !same_version(&db->before, &sb) ||
		    fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !same_version(&db->before, &sb) ||
		    renameat(dfd, tmp, dfd, base) != 0)
			goto out;
	} else if (renameat2(dfd, tmp, dfd, base, AT_RENAME_NOREPLACE) != 0)
		goto out;
	/* Rename commits the registration. Never report a failed job
	 * and undo its tunnel while the new watch is already visible. */
	error = NULL;
	if (fsync(dfd) != 0) {
		int step;

		/* No address ioctl may start on an unsynced suspension.
		 * Leave the visible marker for explicit inspection. */
		if (barrier) {
			error = "IPsec watch suspended but directory sync "
			    "failed, inspect before changing addresses";
			goto published;
		}
		logmsg(LOG_WARNING, "IPsec watches published but directory "
		    "sync failed: %s", strerror(errno));
		step = step_begin(w, STEP_FILE, "IPsec watches", NULL);
		step_end(w, step, true, "published but directory sync failed, "
		    "verify the registration after a restart");
	}
out:
	if (error != NULL)
		(void)funlinkat(dfd, tmp, fd, 0);
published:
	if (old != -1)
		close(old);
	close(fd);
	return (error);
}

const char *
ipsec_watch_save(struct work *w, const char *path,
    const struct ipsec_watch_db *db, bool barrier)
{
	const struct ipsec_watch_item	*a;
	struct stat			 sb;
	const char			*base, *error;
	char				*text;
	size_t				 i, len;
	int				 dfd, n;

	if (path == NULL || db->path == NULL || strcmp(path, db->path) != 0 ||
	    !valid(db))
		return ("invalid IPsec watch snapshot or conflicting registrations");
	text = wmalloc(w, WATCH_SIZE);
	len = strlcpy(text, WATCH_HEADER, WATCH_SIZE);
	for (i = 0; i < db->n; i++) {
		a = &db->items[i];
		n = snprintf(text + len, WATCH_SIZE - len,
		    "%s\t%s\t%s\t%s\t%u\t%s%s%s%s%s\n",
		    a->jail == NULL ? "-" : a->jail, a->conn, a->child,
		    a->interface, a->reqid, a->digest,
		    a->pending == NULL ? "" : a->prepared != NULL ?
		    "\t" WATCH_PREPARED : "\t" WATCH_PENDING,
		    a->pending == NULL ? "" : a->pending,
		    a->prepared == NULL ? "" : "-",
		    a->prepared == NULL ? "" : a->prepared);
		if (n < 0 || (size_t)n >= WATCH_SIZE - len)
			return ("IPsec watch file too large");
		len += (size_t)n;
	}
	if ((dfd = watch_dir(w, path, &base)) == -1)
		return ("cannot open IPsec watch directory");
	if (w->oom || fstat(dfd, &sb) != 0 || db->device != sb.st_dev ||
	    db->directory != sb.st_ino)
		error = "IPsec watch directory changed or unavailable";
	else if (w->dry) {
		if (barrier)
			(void)work_dry(w, step_begin(w, STEP_FILE, "suspend",
			    "endpoint watch until confirmation or verified rollback"));
		else
			(void)work_dry(w, step_begin(w, STEP_FILE, "write",
			    "host IPsec watches, %zu registrations", db->n));
		error = NULL;
	} else
		error = publish(w, dfd, base, db, text, len, barrier);
	close(dfd);
	return (error);
}
