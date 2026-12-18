/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Verify the standard swanctl.conf and its single conf.d wildcard.
 * Keep only file identities and versions for the confirmation window.
 * Never use the agent's tracing or retained work buffers for source text.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <net/if.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_inventory.h"
#include "ipsec_overlay.h"
#include "ipsec_sources.h"

#define	MAX_FILES	IPSEC_BOOT_MAX
#define	MAX_BYTES	(2 * 1024 * 1024)
#define	MAX_ENTRIES	1024

struct source {
	struct source	*next;
	const char	*name;	/* NULL for the main file */
	struct stat	 sb;
};

struct ipsec_sources {
	struct source	*head;
	unsigned	 count;
	size_t		 bytes;
};

static bool
version(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_size == b->st_size && timespeccmp(&a->st_ctim,
	    &b->st_ctim, ==) && timespeccmp(&a->st_mtim, &b->st_mtim, ==));
}

/* Reserve interfaces in loaded configuration and dormant transit plans,
 * even before the interfaces have been restored at boot. */
static bool
separate_interface(const struct ipsec_inventory *inv, const char *name,
    char *text, mode_t mode, struct ipsec_reservation *plan)
{
	char		 ifname[IFNAMSIZ], file[40];
	unsigned	 id;
	int		 end;

	if (name == NULL || strncmp(name, "arcana.route.", 13) != 0)
		return (true);
	end = 0;
	if (sscanf(text, "# arcana route %32s %32s %15s %5u%n",
	    plan->parent, plan->child, ifname, &id, &end) != 4 || end == 0 ||
	    text[end] != '\n' || id == 0 || id > 16383 ||
	    inv->spec->interface == NULL ||
	    strcmp(ifname, inv->spec->interface) == 0)
		return (false);
	snprintf(file, sizeof(file), IPSEC_OVERLAY_NAME, id);
	if (strcmp(file, name) == 0)
		return (true);
	snprintf(file, sizeof(file), IPSEC_TRANSIT_NAME, id);
	plan->reqid = id;
	return (strcmp(file, name) == 0 && (mode & 07777) == 0600 &&
	    ipsec_overlay_decode(text));
}

/* A concurrent edit or replacement is cause to repeat the preview. */
static bool
source(struct work *w, struct ipsec_sources *db, struct ipsec_inventory *inv,
    int dir, const char *name)
{
	struct ipsec_reservation plan = { 0 };
	struct source	*item;
	struct stat	 sb, after;
	const char	*path;
	char		*data;
	size_t		 len, off;
	ssize_t		 n;
	int		 fd;
	bool		 ok;

	path = name != NULL ? name : "swanctl.conf";
	if (fstatat(dir, path, &sb, AT_SYMLINK_NOFOLLOW) == -1 ||
	    !S_ISREG(sb.st_mode) || sb.st_nlink != 1 ||
	    sb.st_uid != geteuid() || (sb.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
	    sb.st_size < 0 || sb.st_size > MAX_BYTES)
		return (false);
	for (item = db->head; item != NULL; item = item->next)
		if (name == NULL ? item->name == NULL :
		    (item->name != NULL && strcmp(item->name, name) == 0))
			return (inv == NULL && version(&item->sb, &sb));
	if (inv == NULL || db->count == MAX_FILES ||
	    (size_t)sb.st_size > MAX_BYTES - db->bytes)
		return (false);
	fd = openat(dir, path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
	if (fd == -1)
		return (false);
	ok = false;
	len = (size_t)sb.st_size;
	data = NULL;
	if (fstat(fd, &after) != 0 || !version(&sb, &after) ||
	    (data = malloc(len + 1)) == NULL)
		goto out;
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = read(fd, data + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto out;
	}
	data[len] = '\0';
	if (memchr(data, '\0', len) != NULL ||
	    !separate_interface(inv, name, data, sb.st_mode, &plan) ||
	    !ipsec_inventory_scan(inv, data, name == NULL,
	    plan.reqid == 0 ? NULL : &plan) ||
	    fstatat(dir, path, &after, AT_SYMLINK_NOFOLLOW) == -1 ||
	    !version(&sb, &after))
		goto out;
	item = wcalloc(w, 1, sizeof(*item));
	item->sb = sb;
	item->name = name != NULL ? wstrdup(w, name) : NULL;
	item->next = db->head;
	db->head = item;
	db->bytes += len;
	db->count++;
	ok = true;
out:
	if (data != NULL) {
		explicit_bzero(data, len + 1);
		free(data);
	}
	close(fd);
	return (ok);
}

/*
 * Only the overlay itself is omitted. Its exact bytes and ownership
 * are checked separately by ipsec_overlay_finish(). Directory mtimes
 * may change between passes, not while a pass is in progress.
 */
static bool
walk(struct work *w, const struct ipsec_overlay *overlay,
    struct ipsec_sources *db, struct ipsec_inventory *inv)
{
	struct stat	 before, after;
	struct dirent	*de;
	DIR		*dir;
	const char	*skip;
	size_t		 n;
	unsigned	 count, entries;
	int		 fd, top;
	bool		 ok;

	if ((fd = ipsec_overlay_dir(w, overlay)) == -1)
		return (false);
	if ((dir = fdopendir(fd)) == NULL) {
		close(fd);
		return (false);
	}
	top = scope_dirfd(w, opts.swanctl_dir);
	ok = false;
	if (top == -1 || fstat(fd, &before) != 0 ||
	    fstatat(top, "conf.d", &after, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !version(&before, &after) ||
	    !source(w, db, inv, top, NULL))
		goto out;
	skip = ipsec_overlay_name(overlay);
	count = 1;
	entries = 0;
	for (;;) {
		errno = 0;
		if ((de = readdir(dir)) == NULL)
			break;
		if (++entries > MAX_ENTRIES)
			goto out;
		n = strlen(de->d_name);
		if (n < 5 || strcmp(de->d_name, skip) == 0)
			continue;
		if (strcmp(de->d_name + n - 5, ".conf") != 0 &&
		    (strncmp(de->d_name, "arcana.route.", 13) != 0 ||
		    strcmp(de->d_name + n - 5, ".vici") != 0))
			continue;
		if (de->d_name[0] == '.' ||
		    !source(w, db, inv, fd, de->d_name))
			goto out;
		count++;
	}
	ok = errno == 0 && count == db->count && !w->oom &&
	    fstatat(top, "conf.d", &after, AT_SYMLINK_NOFOLLOW) == 0 &&
	    version(&before, &after);
out:
	if (top != -1)
		close(top);
	closedir(dir);
	return (ok);
}

const char *
ipsec_sources_read(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_overlay *overlay, const char *local, const char *remote,
    bool new_parent, struct ipsec_sources **out)
{
	struct ipsec_inventory	 inv = { .spec = sp, .local_id = local,
				     .remote_id = remote,
				     .new_parent = new_parent };
	struct ipsec_sources	*db;

	db = wcalloc(w, 1, sizeof(*db));
	if (!walk(w, overlay, db, &inv) ||
	    !ipsec_inventory_valid(&inv))
		return ("cannot verify swanctl sources, parent, selectors or "
		    "unique child and reqid");
	*out = db;
	return (ipsec_sources_check(w, overlay, db));
}

const char *
ipsec_sources_check(struct work *w,
    const struct ipsec_overlay *overlay, struct ipsec_sources *db)
{

	return (db != NULL && walk(w, overlay, db, NULL) ? NULL :
	    "swanctl configuration changed, repeat the preview");
}
