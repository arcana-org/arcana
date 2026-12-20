/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Keep generated swanctl overlays and their private records in the
 * checked configuration directory. Only private records are replaced.
 * The caller validates a complete re-rendering before authorizing removal.
 */
#include <sys/param.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_overlay.h"

#define	OVERLAY_MAX	4096
#define	RETIREMENT_MAX	(OVERLAY_MAX + 256)

struct directories {
	struct stat	root, swan, conf;
};

struct image {
	const char	*text;
	struct stat	 sb;
};

struct ipsec_overlay {
	const char		*name, *other;
	const char		*jail;
	int			 jid;
	struct directories	 dirs;
	struct image		 before, after;
	size_t			 limit;
	bool			 changed, vici, receipt;
};

/*
 * A private plan must be inert even if another loader broadens the
 * include after publication. Leave the reservation and boot markers
 * intact. Only Arcana decodes the commented body, on a private copy.
 */
const char *
ipsec_overlay_encode(struct work *w, const char *marker, const char *body)
{
	const char	*p;
	char		*plan, *out;
	size_t		 n;

	n = strlen(marker);
	plan = wmalloc(w, n + 4 * strlen(body) + 1);
	memcpy(plan, marker, n);
	out = plan + n;
	for (p = body; *p != '\0'; p++) {
		if (p == body || p[-1] == '\n') {
			memcpy(out, "#| ", 3);
			out += 3;
		}
		*out++ = *p;
	}
	*out = '\0';
	return (plan);
}

bool
ipsec_overlay_decode(char *text)
{
	char	*in, *out, *end;
	size_t	 n;

	if (strncmp(text, "# arcana route ", 15) != 0 ||
	    (in = strchr(text, '\n')) == NULL)
		return (false);
	in++;
	if (strncmp(in, "# arcana boot ", 14) == 0) {
		if ((in = strchr(in, '\n')) == NULL)
			return (false);
		in++;
	}
	if (strncmp(in, IPSEC_CLONE_MARKER, sizeof(IPSEC_CLONE_MARKER) - 1) == 0)
		in += sizeof(IPSEC_CLONE_MARKER) - 1;
	out = in;
	if (strncmp(in, "#| connections {\n", 17) != 0)
		return (false);
	while (*in != '\0') {
		if (strncmp(in, "#| ", 3) != 0 ||
		    (end = strchr(in + 3, '\n')) == NULL)
			return (false);
		n = end + 1 - (in + 3);
		memmove(out, in + 3, n);
		out += n;
		in = end + 1;
	}
	*out = '\0';
	return (true);
}

static bool
same_file(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino);
}

/* The jail must still have its own network and the same root. */
static bool
in_scope(struct work *w)
{
	struct jinfo	ji;

	return (w->jail == NULL || (jail_named(w, w->jail, &ji) >= 0 &&
	    ji.vnet && !ji.dying && ji.jid == w->jid &&
	    strcmp(ji.path, w->jroot) == 0));
}

/* As for terminal users, allow a root-owned sticky parent such as /tmp
 * only in an unprivileged fixture. Never relax swanctl or conf.d. */
static bool
directory(int fd, struct stat *sb, bool parent)
{

	if (fstat(fd, sb) != 0 || !S_ISDIR(sb->st_mode) ||
	    (sb->st_uid != geteuid() && !(parent && sb->st_uid == 0)))
		return (false);
	return ((sb->st_mode & (S_IWGRP | S_IWOTH)) == 0 ||
	    (parent && geteuid() != 0 && sb->st_uid == 0 &&
	    (sb->st_mode & S_ISTXT) != 0));
}

/* Do not follow even an in-jail alias of a different configuration tree. */
static int
open_dir(struct work *w, struct directories *d, bool *missing)
{
	struct stat	 sb;
	char		*path, *p;
	int		 fd, next, flags;

	*missing = false;
	if (!in_scope(w) || opts.swanctl_dir[0] == '\0' ||
	    strlen(opts.swanctl_dir) >= MAXPATHLEN)
		return (-1);
	path = wstrdup(w, opts.swanctl_dir);
	fd = scope_dirfd(w, *path == '/' ? "/" : ".");
	if (fd == -1)
		return (-1);
	if (!directory(fd, &d->root, true) || (w->jail != NULL &&
	    (lstat(w->jroot, &sb) != 0 || !same_file(&sb, &d->root))))
		goto fail;
	flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW |
	    O_RESOLVE_BENEATH;
	while ((p = strsep(&path, "/")) != NULL) {
		if (*p == '\0' || strcmp(p, ".") == 0)
			continue;
		if (strcmp(p, "..") == 0)
			goto fail;
		if ((next = openat(fd, p, flags)) == -1) {
			*missing = errno == ENOENT;
			goto fail;
		}
		close(fd);
		fd = next;
		if (!directory(fd, &sb, true))
			goto fail;
	}
	if (!directory(fd, &d->swan, false))
		goto fail;
	if ((next = openat(fd, "conf.d", flags)) == -1) {
		*missing = errno == ENOENT;
		goto fail;
	}
	close(fd);
	fd = next;
	if (directory(fd, &d->conf, false))
		return (fd);
fail:
	close(fd);
	return (-1);
}

/* Boot scans only the managed namespace in the local stack. Verify
 * directory stability and bound both the scan and the restore plan. */
const char *
ipsec_overlay_ids(struct work *w, uint32_t *ids, size_t *count)
{
	struct directories	 d;
	struct dirent		*de;
	struct stat		 sb;
	DIR			*dir;
	const char		*e, *file;
	bool			 missing;
	int			 fd;
	unsigned		 seen, id;
	size_t			 i;

	*count = 0;
	if ((fd = open_dir(w, &d, &missing)) == -1)
		return (missing ? NULL : "unsafe IPsec boot directory");
	if ((dir = fdopendir(fd)) == NULL) {
		close(fd);
		return ("cannot open IPsec boot directory");
	}
	e = "incomplete IPsec boot inventory";
	seen = 0;
	for (;;) {
		errno = 0;
		if ((de = readdir(dir)) == NULL) {
			if (errno == 0 && fstat(fd, &sb) == 0 &&
			    timespeccmp(&sb.st_mtim, &d.conf.st_mtim, ==) &&
			    timespeccmp(&sb.st_ctim, &d.conf.st_ctim, ==))
				e = NULL;
			break;
		}
		if (++seen > 1024)
			break;
		file = de->d_name;
		if (strncmp(file, "arcana.route.", 13) != 0 ||
		    (strcmp(file + strlen(file) - 5, ".conf") != 0 &&
		    strcmp(file + strlen(file) - 5, ".vici") != 0))
			continue;
		if (*count == IPSEC_BOOT_MAX ||
		    sscanf(file, "arcana.route.%5u", &id) != 1 ||
		    id == 0 || id > 16383 ||
		    (strcmp(file, wfmt(w, IPSEC_OVERLAY_NAME, id)) != 0 &&
		    strcmp(file, wfmt(w, IPSEC_TRANSIT_NAME, id)) != 0))
			break;
		for (i = 0; i < *count; i++)
			if (ids[i] == id)
				break;
		if (i < *count)
			break;
		ids[(*count)++] = id;
	}
	closedir(dir);
	return (w->oom ? "IPsec boot inventory exhausted memory" : e);
}

const char *
ipsec_overlay_name(const struct ipsec_overlay *o)
{

	return (o->name);
}

bool
ipsec_overlay_private(const struct ipsec_overlay *o)
{

	return (o != NULL && o->vici);
}

/* A rename or unlink can take effect before verification reports failure. */
bool
ipsec_overlay_changed(const struct ipsec_overlay *o)
{

	return (o != NULL && o->changed);
}

static bool
missing_file(int fd, const char *name)
{
	struct stat	sb;

	return (fstatat(fd, name, &sb, AT_SYMLINK_NOFOLLOW) == -1 &&
	    errno == ENOENT);
}

static int
checked_dir(struct work *w, const struct ipsec_overlay *o, bool retract)
{
	struct directories	 d;
	bool			 missing;
	int			 fd;

	if (o == NULL || o->jid != w->jid ||
	    (o->jail == NULL) != (w->jail == NULL) ||
	    (o->jail != NULL && strcmp(o->jail, w->jail) != 0))
		return (-1);
	if ((fd = open_dir(w, &d, &missing)) == -1)
		return (-1);
	if (!same_file(&o->dirs.root, &d.root) ||
	    !same_file(&o->dirs.swan, &d.swan) ||
	    !same_file(&o->dirs.conf, &d.conf) ||
	    (!retract && !missing_file(fd, o->other))) {
		close(fd);
		return (-1);
	}
	return (fd);
}

int
ipsec_overlay_dir(struct work *w, const struct ipsec_overlay *o)
{

	return (checked_dir(w, o, false));
}

/* Keep coordination files outside the loader's include directory. */
int
ipsec_overlay_parent(struct work *w, const struct ipsec_overlay *o)
{
	struct stat	sb;
	int		fd;

	if (o == NULL || !in_scope(w) || w->jid != o->jid ||
	    (fd = scope_dirfd(w, opts.swanctl_dir)) == -1)
		return (-1);
	if (!directory(fd, &sb, false) || !same_file(&sb, &o->dirs.swan)) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static bool
private_file(const struct stat *sb)
{

	return (S_ISREG(sb->st_mode) && sb->st_uid == geteuid() &&
	    (sb->st_mode & 07777) == 0600 && sb->st_nlink == 1 &&
	    sb->st_size > 0 && sb->st_size <= RETIREMENT_MAX);
}

static bool
same_version(const struct stat *a, const struct stat *b)
{

	return (private_file(b) && same_file(a, b) && a->st_gid == b->st_gid &&
	    a->st_size == b->st_size &&
	    timespeccmp(&a->st_mtim, &b->st_mtim, ==) &&
	    timespeccmp(&a->st_ctim, &b->st_ctim, ==));
}

/* An exclusive reader retains its fd through funlinkat(2). */
static bool
snapshot(struct work *w, int dfd, const char *name, struct image *img,
    size_t limit, int *locked)
{
	struct stat	 sb;
	char		*text;
	size_t		 len, off;
	ssize_t		 n;
	int		 fd;

	img->text = NULL;
	if (fstatat(dfd, name, &img->sb, AT_SYMLINK_NOFOLLOW) != 0)
		return (errno == ENOENT);
	if (!private_file(&img->sb) || (size_t)img->sb.st_size > limit)
		return (false);
	fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK |
	    (locked != NULL ? O_EXLOCK : O_SHLOCK));
	if (fd == -1)
		return (false);
	if (fstat(fd, &sb) != 0 || !same_version(&img->sb, &sb))
		goto fail;
	len = (size_t)sb.st_size;
	text = wmalloc(w, len + 1);
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = read(fd, text + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto fail;
	}
	if (memchr(text, '\0', len) != NULL ||
	    fstatat(dfd, name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_version(&img->sb, &sb))
		goto fail;
	text[len] = '\0';
	img->text = text;
	if (locked != NULL)
		*locked = fd;
	else
		close(fd);
	return (true);
fail:
	close(fd);
	return (false);
}

const char *
ipsec_overlay_read(struct work *w, uint32_t reqid, bool transit,
    struct ipsec_overlay **op, const char **text)
{
	struct ipsec_overlay	*o;
	const char		*conf, *vici;
	bool			 missing, ok;
	int			 fd;

	*op = NULL;
	*text = NULL;
	if (reqid == 0 || reqid > 16383)
		return ("invalid IPsec overlay reqid");
	o = wcalloc(w, 1, sizeof(*o));
	o->jid = w->jid;
	o->jail = w->jail;
	o->limit = OVERLAY_MAX;
	conf = wfmt(w, IPSEC_OVERLAY_NAME, reqid);
	vici = wfmt(w, IPSEC_TRANSIT_NAME, reqid);
	if ((fd = open_dir(w, &o->dirs, &missing)) == -1)
		return (missing ? NULL :
		    "unsafe or unavailable IPsec overlay directory");
	/*
	 * A new transit plan must never fall back to the loadable name,
	 * even if a legacy file disappears during the snapshot. Preserve
	 * existing plans in place and reserve both names through undo.
	 */
	o->vici = transit || !missing_file(fd, vici);
	o->name = o->vici ? vici : conf;
	o->other = o->vici ? conf : vici;
	ok = !w->oom && missing_file(fd, o->other) &&
	    snapshot(w, fd, o->name, &o->before, o->limit, NULL);
	close(fd);
	if (!ok || w->oom)
		return ("unsafe or unreadable IPsec overlay file");
	*op = o;
	*text = o->before.text;
	return (NULL);
}

/* A private record belongs to the plan's checked configuration directory. */
static const char *
receipt_read(struct work *w, const struct ipsec_overlay *plan,
    uint32_t reqid, const char *name, size_t limit, struct ipsec_overlay **out,
    const char **text)
{
	struct ipsec_overlay	*o;
	int			 fd;
	bool			 ok;

	if (plan == NULL || reqid == 0 || reqid > 16383)
		return ("invalid IPsec private record scope");
	o = wcalloc(w, 1, sizeof(*o));
	o->name = name;
	o->other = plan->other;
	o->jail = plan->jail;
	o->jid = plan->jid;
	o->dirs = plan->dirs;
	o->receipt = true;
	o->limit = limit;
	if (w->oom || (fd = checked_dir(w, o, false)) == -1)
		return ("cannot check IPsec private record directory");
	ok = snapshot(w, fd, o->name, &o->before, o->limit, NULL);
	close(fd);
	if (!ok || w->oom)
		return ("unsafe or unreadable IPsec private record");
	*out = o;
	*text = o->before.text;
	return (NULL);
}

const char *
ipsec_overlay_clone_read(struct work *w, const struct ipsec_overlay *plan,
    uint32_t reqid, struct ipsec_overlay **out, const char **text)
{

	return (receipt_read(w, plan, reqid, wfmt(w, IPSEC_CLONE_NAME, reqid),
	    OVERLAY_MAX, out, text));
}

const char *
ipsec_overlay_fence_read(struct work *w, const struct ipsec_overlay *plan,
    uint32_t reqid, struct ipsec_overlay **out, const char **text)
{

	return (receipt_read(w, plan, reqid, wfmt(w, IPSEC_ADDRESS_FENCE, reqid),
	    OVERLAY_MAX, out, text));
}

const char *
ipsec_overlay_intent_read(struct work *w, const struct ipsec_overlay *plan,
    uint32_t reqid, struct ipsec_overlay **out, const char **text)
{

	return (receipt_read(w, plan, reqid,
	    wfmt(w, IPSEC_ADDRESS_INTENT, reqid), OVERLAY_MAX, out, text));
}

const char *
ipsec_overlay_retirement_read(struct work *w, const struct ipsec_overlay *plan,
    uint32_t reqid, struct ipsec_overlay **out, const char **text)
{

	return (receipt_read(w, plan, reqid,
	    wfmt(w, IPSEC_RETIREMENT_NAME, reqid), RETIREMENT_MAX, out, text));
}

static bool
matches(struct work *w, int dfd, const struct ipsec_overlay *o,
    const struct image *want, int *locked)
{
	struct image	got;

	if (!snapshot(w, dfd, o->name, &got, o->limit, locked))
		return (false);
	if (got.text == NULL || want->text == NULL)
		return (got.text == want->text);
	return (same_version(&want->sb, &got.sb) &&
	    strcmp(got.text, want->text) == 0);
}

static const char *
verify(struct work *w, const struct ipsec_overlay *o, bool retract)
{
	int	fd;
	bool	ok;

	if ((fd = checked_dir(w, o, retract)) == -1)
		return ("IPsec overlay directory or VNET changed");
	ok = matches(w, fd, o, o->changed ? &o->after : &o->before, NULL);
	close(fd);
	return (ok ? NULL : "IPsec overlay changed, leaving it alone");
}

/* Re-open at the last possible point before publishing or removing a name. */
static bool
still_here(struct work *w, const struct ipsec_overlay *o, bool retract)
{
	int	fd;

	if ((fd = checked_dir(w, o, retract)) == -1)
		return (false);
	close(fd);
	return (true);
}

/*
 * The successful rename is the commit point. Record it before any later
 * error, never on EEXIST. Keep the staged inode's identity for readback.
 */
static const char *
create_file(struct work *w, struct ipsec_overlay *o, int dfd, int locked,
    bool undo)
{
	const struct image	*from;
	struct image		*to;
	struct stat	 sb;
	char		 tmp[64];
	const char	*error;
	size_t		 len, off;
	ssize_t		 n;
	int		 fd;

	from = undo ? &o->after : &o->before;
	to = undo ? &o->before : &o->after;
	len = strlen(to->text);
	snprintf(tmp, sizeof(tmp), ".arcana.route.%08x%08x", arc4random(),
	    arc4random());
	fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	if (fd == -1)
		return ("cannot stage IPsec overlay");
	error = "cannot write IPsec overlay";
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = write(fd, to->text + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			goto fail;
	}
	if (undo && (fstat(fd, &sb) != 0 || (sb.st_gid != to->sb.st_gid &&
	    fchown(fd, (uid_t)-1, to->sb.st_gid) != 0)))
		goto fail;
	if (fchmod(fd, 0600) != 0 || fsync(fd) != 0 ||
	    fstat(fd, &to->sb) != 0 || !private_file(&to->sb) ||
	    to->sb.st_size != (off_t)len)
		goto fail;
	error = "IPsec overlay changed or could not be published";
	if (!still_here(w, o, false) || (!undo && w->oom) ||
	    fstatat(dfd, tmp, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_version(&to->sb, &sb))
		goto fail;
	if (from->text == NULL) {
		if (renameat2(dfd, tmp, dfd, o->name, AT_RENAME_NOREPLACE) != 0)
			goto fail;
	} else if (!o->receipt || locked == -1 ||
	    fstat(locked, &sb) != 0 || !same_version(&from->sb, &sb) ||
	    fstatat(dfd, o->name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !same_version(&from->sb, &sb) ||
	    renameat(dfd, tmp, dfd, o->name) != 0)
		goto fail;
	o->changed = !undo;
	/* Rename may change ctime. Only take the new timestamp from
	 * the staged inode. A failed descriptor lookup must not leave
	 * undo relying on a timestamp from before the rename. */
	if (fstat(fd, &sb) == 0 ||
	    fstatat(dfd, o->name, &sb, AT_SYMLINK_NOFOLLOW) == 0) {
		if (same_file(&to->sb, &sb))
			to->sb.st_ctim = sb.st_ctim;
		if (same_version(&to->sb, &sb))
			error = NULL;
	}
	close(fd);
	return (error);
fail:
	if (funlinkat(dfd, tmp, fd, 0) != 0)
		error = "could not clean up staged IPsec overlay";
	close(fd);
	return (error);
}

static const char *
change_file(struct work *w, struct ipsec_overlay *o, bool undo)
{
	const struct image	*from, *to;
	struct stat		 sb;
	const char		*error;
	int			 dfd, fd, step;
	bool			 retract;

	/*
	 * A competing legacy file must not strand our just-published
	 * inert plan. Relax only the other-name check for this inverse.
	 * The directory, locked inode, version and bytes must still match.
	 */
	retract = undo && o->vici && o->before.text == NULL;
	from = undo ? &o->after : &o->before;
	to = undo ? &o->before : &o->after;
	if ((dfd = checked_dir(w, o, retract)) == -1)
		return ("IPsec overlay directory or VNET changed");
	fd = -1;
	error = "IPsec overlay changed, leaving it alone";
	if (!matches(w, dfd, o, from, w->dry ? NULL : &fd))
		goto out;
	step = step_begin(w, STEP_FILE, from->text == NULL ? "create" :
	    to->text == NULL ? "remove" : "replace", "conf.d/%s", o->name);
	if (work_dry(w, step)) {
		error = NULL;
		goto out;
	}
	if (!undo && w->oom)
		error = "cannot allocate IPsec overlay change";
	else if (to->text != NULL)
		error = create_file(w, o, dfd, fd, undo);
	else if (still_here(w, o, retract) && (undo || !w->oom) &&
	    fstat(fd, &sb) == 0 && same_version(&from->sb, &sb) &&
	    funlinkat(dfd, o->name, fd, 0) == 0) {
		o->changed = !undo;
		error = NULL;
	}
	if (error == NULL && fsync(dfd) != 0)
		error = "cannot sync IPsec overlay directory";
	if (error == NULL)
		error = verify(w, o, retract);
	step_end(w, step, error == NULL, NULL);
out:
	if (fd != -1)
		close(fd);
	close(dfd);
	return (error);
}

const char *
ipsec_overlay_apply(struct work *w, struct ipsec_overlay *o, const char *text)
{

	if (o == NULL || o->changed ||
	    (text == NULL) == (o->before.text == NULL) ||
	    (text != NULL && (*text == '\0' || strlen(text) > OVERLAY_MAX)))
		return ("expected a single IPsec overlay creation or removal");
	o->after.text = text == NULL ? NULL : wstrdup(w, text);
	return (change_file(w, o, false));
}

/*
 * Retain the verified snapshot through the next transition. A rename
 * or unlink followed by error still has a checked inverse.
 */
const char *
ipsec_overlay_receipt_write(struct work *w, struct ipsec_overlay *o,
    const char *text)
{
	const char	*e;

	if (o == NULL || !o->receipt || o->changed ||
	    (text == NULL && o->before.text == NULL) ||
	    (text != NULL && (*text == '\0' || strlen(text) > o->limit)))
		return ("invalid IPsec private record transition");
	o->after.text = text == NULL ? NULL : wstrdup(w, text);
	if (w->oom)
		return ("cannot allocate IPsec private record");
	e = change_file(w, o, false);
	if (e == NULL && !w->dry) {
		o->before = o->after;
		memset(&o->after, 0, sizeof(o->after));
		o->changed = false;
	}
	return (e);
}

const char *
ipsec_overlay_finish(struct work *w, struct ipsec_overlay *o, bool confirm)
{

	if (o == NULL)
		return ("missing IPsec overlay directory");
	if (confirm)
		return (verify(w, o, false));
	return (o->changed ? change_file(w, o, true) : NULL);
}
