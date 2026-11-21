/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Ira: jails made and taken away from the console, the way one keeps
 * them by hand.  /etc/jail.conf holds the defaults every jail shares;
 * each jail is a file of its own in /etc/jail.conf.d, which includes
 * them and holds the jail's block, and the templates it includes are
 * kept beside it as <name>.inc, outside rc.d/jail's *.conf; each jail
 * has a ZFS dataset of its own, mounted at its path, made from a base
 * jail's snapshot by a clone or by a copy (zfs send | zfs recv).  What
 * is written is read back by jail(8) before it is put in place, and
 * what fails undoes what was done before it.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <jailconf.h>

#include <ucl.h>

#include "agent.h"

#define	TEXT_MAX	65536

static bool
word_ok(const char *s, size_t max)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '.' ||
	    strlen(s) > max)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' &&
		    s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || s[i] ==
		    '_' || s[i] == '-' || s[i] == '.'))
			return (false);
	return (true);
}

/* A dataset that is not a pool's own: pool/a/b, ZFS's characters. */
static bool
dataset_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '/' ||
	    strchr(s, '/') == NULL || strlen(s) > 255 || strstr(s, "//") !=
	    NULL || s[strlen(s) - 1] == '/')
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' &&
		    s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || strchr(
		    "_-.:/", s[i]) != NULL))
			return (false);
	return (true);
}

static bool
snapshot_ok(const char *s)
{
	const char	*at;
	char		 ds[256];

	if (s == NULL || (at = strchr(s, '@')) == NULL || strchr(at + 1,
	    '@') != NULL || (size_t)(at - s) >= sizeof(ds) || !word_ok(at +
	    1, 255))
		return (false);
	snprintf(ds, sizeof(ds), "%.*s", (int)(at - s), s);
	/* A pool's own dataset may be a base: pool@snap. */
	return (dataset_ok(ds) || word_ok(ds, 255));
}

/* An absolute path of plain characters, no .. in it. */
static bool
path_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] != '/' || strlen(s) < 2 || strlen(s) > 1024 ||
	    strstr(s, "/../") != NULL || strcmp(s + strlen(s) - 3, "/..") ==
	    0)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' &&
		    s[i] <= 'Z') || (s[i] >= '0' && s[i] <= '9') || strchr(
		    "_-./+", s[i]) != NULL))
			return (false);
	return (true);
}

/* What a jail-conf job asks, checked before it is queued. */
const char *
jail_conf_check(const struct arc_job_spec *sp)
{
	const char	*v = sp->verb;

	if (sp->safe)
		return ("a jail made or taken away is not undone by a timer: "
		    "not in safe mode");
	if (sp->jail != NULL && sp->jail[0] != '\0' && v != NULL &&
	    strcmp(v, "make") != 0 && strcmp(v, "remove") != 0 && strcmp(v,
	    "edit") != 0)
		return ("only make, edit and remove name a jail");
	if (v == NULL)
		return ("a jail-conf job has a verb: make, edit, remove, "
		    "defaults, template, untemplate");
	if (strcmp(v, "edit") == 0) {
		if (!word_ok(sp->jail, 64))
			return ("a jail's name is letters, digits and _ - ., 64 "
			    "at most");
		if (sp->text == NULL || sp->text[0] == '\0' || strlen(sp->text) >
		    TEXT_MAX)
			return ("edit has the jail's file as text");
		return (NULL);
	}
	if (strcmp(v, "make") == 0 || strcmp(v, "remove") == 0) {
		if (!word_ok(sp->jail, 64))
			return ("a jail's name is letters, digits and _ - ., 64 "
			    "at most");
		if (sp->dataset != NULL && sp->dataset[0] != '\0' &&
		    !dataset_ok(sp->dataset))
			return ("a jail's dataset is under a pool, pool/jails/"
			    "name, ZFS's characters");
		if (strcmp(v, "remove") == 0)
			return (NULL);
		if (sp->text == NULL || sp->text[0] == '\0' || strlen(sp->text) >
		    TEXT_MAX)
			return ("make has the jail's file as text");
		if ((sp->snapshot != NULL && sp->snapshot[0] != '\0') !=
		    (sp->dataset != NULL && sp->dataset[0] != '\0'))
			return ("a dataset is made from a snapshot: both, or "
			    "neither");
		if (sp->snapshot != NULL && sp->snapshot[0] != '\0') {
			if (!snapshot_ok(sp->snapshot))
				return ("the base is a snapshot, dataset@name");
			if (sp->copy == NULL || (strcmp(sp->copy, "clone") != 0 &&
			    strcmp(sp->copy, "send") != 0))
				return ("the dataset is made by clone or send");
			if (!path_ok(sp->path))
				return ("the dataset is mounted at the jail's path, "
				    "an absolute one");
		}
		return (NULL);
	}
	if (strcmp(v, "defaults") == 0)
		return (sp->text == NULL || sp->text[0] == '\0' || strlen(
		    sp->text) > TEXT_MAX ? "defaults has the file as text" :
		    NULL);
	if (strcmp(v, "template") == 0 || strcmp(v, "untemplate") == 0) {
		if (sp->names.n != 1 || !word_ok(sp->names.v[0], 64))
			return ("a template has one name, letters, digits and "
			    "_ - .");
		if (strcmp(v, "template") == 0 && (sp->text == NULL ||
		    strlen(sp->text) > TEXT_MAX))
			return ("template has its lines as text");
		return (NULL);
	}
	return ("a jail-conf job's verb is make, edit, remove, defaults, "
	    "template or untemplate");
}

/* text written as path, mode 0644, in place at once. */
static int
put_file(struct work *w, const char *path, const char *text,
    const char **errp)
{
	int	step;

	step = step_begin(w, STEP_FILE, "write", "%s", path);
	if (work_dry(w, step))
		return (0);
	if (file_replace(path, text, strlen(text), 0644) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/*
 * A file jail(8) reads back before anything is put in place, beside
 * where it goes (its .include's are the directory's): written in a dry
 * run too, with a private hidden name that rc.d/jail's *.conf never
 * reads. The caller removes it after the check.
 */
static char *
put_check(struct work *w, const char *path, const char *text,
    const char **errp)
{
	char	*tmp;
	int	 fd, step, error;

	tmp = wfmt(w, "%s.XXXXXX", path);
	step = step_begin(w, STEP_FILE, "write", "%s", path);
	if ((fd = mkostemp(tmp, O_CLOEXEC)) == -1)
		error = errno;
	else if (close(fd) != 0 ||
	    file_replace(tmp, text, strlen(text), 0600) != 0) {
		error = errno;
		(void)unlink(tmp);
	} else {
		step_end(w, step, true, NULL);
		return (tmp);
	}
	*errp = wfmt(w, "%s: %s", path, strerror(error));
	step_end(w, step, false, "%s", *errp);
	return (NULL);
}

/* A file taken away; a dry run's said, not done. */
static int
rm_file(struct work *w, const char *path)
{
	int	step;

	step = step_begin(w, STEP_FILE, "remove", "%s", path);
	if (work_dry(w, step))
		return (0);
	if (unlink(path) == -1) {
		step_end(w, step, false, "%s", strerror(errno));
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* jail.conf.d made where it is not; a dry run's said, not made. */
static void
conf_d_make(struct work *w)
{

	if (w->dry) {
		if (access(opts.jail_conf_d, F_OK) != 0)
			(void)work_dry(w, step_begin(w, STEP_FILE, "mkdir",
			    "%s, mode 0755", opts.jail_conf_d));
		return;
	}
	(void)mkdir_mode(opts.jail_conf_d, 0755);
}

/* A file's whole content, or NULL. */
static char *
get_file(struct work *w, const char *path, size_t *lenp)
{
	struct stat	 st;
	char		*buf;
	ssize_t		 n;
	int		 fd;

	if ((fd = open(path, O_RDONLY | O_CLOEXEC)) == -1)
		return (NULL);
	if (fstat(fd, &st) == -1 || st.st_size > 4 * TEXT_MAX) {
		close(fd);
		return (NULL);
	}
	buf = wcalloc(w, 1, (size_t)st.st_size + 1);
	n = read(fd, buf, (size_t)st.st_size);
	close(fd);
	if (n != st.st_size)
		return (NULL);
	*lenp = (size_t)n;
	return (buf);
}

static int
zfs(struct work *w, const char **errp, const char *a0, const char *a1,
    const char *a2, const char *a3, const char *a4, const char *a5)
{
	struct execres	 res;
	char		*argv[8];
	int		 n;

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.zfs_bin;
	argv[n++] = (char *)(uintptr_t)a0;
	if (a1 != NULL)
		argv[n++] = (char *)(uintptr_t)a1;
	if (a2 != NULL)
		argv[n++] = (char *)(uintptr_t)a2;
	if (a3 != NULL)
		argv[n++] = (char *)(uintptr_t)a3;
	if (a4 != NULL)
		argv[n++] = (char *)(uintptr_t)a4;
	if (a5 != NULL)
		argv[n++] = (char *)(uintptr_t)a5;
	argv[n] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		if (errp != NULL)
			*errp = wtext(w, exec_error(w, &res, "zfs"));
		return (-1);
	}
	return (0);
}

/*
 * zfs send of the snapshot into zfs recv of the dataset, mounted at
 * path: a copy of its own, as two processes joined by a pipe.  The
 * children only make system calls, as a child of a process with
 * threads must.
 */
static int
send_recv(struct work *w, const char *snap, const char *ds,
    const char *path, const char **errp)
{
	char		*sv[5], *rv[8], mp[1100];
	pid_t		 sp, rp;
	int		 fd[2], ss, rs, step, null;

	snprintf(mp, sizeof(mp), "mountpoint=%s", path);
	sv[0] = (char *)(uintptr_t)opts.zfs_bin;
	sv[1] = (char *)(uintptr_t)"send";
	sv[2] = (char *)(uintptr_t)snap;
	sv[3] = NULL;
	rv[0] = (char *)(uintptr_t)opts.zfs_bin;
	rv[1] = (char *)(uintptr_t)"recv";
	rv[2] = (char *)(uintptr_t)"-o";
	rv[3] = mp;
	rv[4] = (char *)(uintptr_t)ds;
	rv[5] = NULL;
	step = step_begin(w, STEP_EXEC, "zfs", "send %s | zfs recv -o "
	    "%s %s", snap, mp, ds);
	if (work_dry(w, step))
		return (0);
	if (pipe2(fd, O_CLOEXEC) == -1) {
		*errp = wfmt(w, "pipe: %s", strerror(errno));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	null = open("/dev/null", O_RDWR | O_CLOEXEC);
	if ((sp = fork()) == 0) {
		(void)umask(022);
		dup2(fd[1], STDOUT_FILENO);
		if (null != -1)
			dup2(null, STDIN_FILENO);
		execv(sv[0], sv);
		_exit(127);
	}
	if (sp != -1 && (rp = fork()) == 0) {
		(void)umask(022);
		dup2(fd[0], STDIN_FILENO);
		if (null != -1)
			dup2(null, STDOUT_FILENO);
		execv(rv[0], rv);
		_exit(127);
	}
	close(fd[0]);
	close(fd[1]);
	if (null != -1)
		close(null);
	ss = rs = -1;
	if (sp != -1)
		while (waitpid(sp, &ss, 0) == -1 && errno == EINTR)
			;
	if (sp != -1 && rp != -1)
		while (waitpid(rp, &rs, 0) == -1 && errno == EINTR)
			;
	if (sp == -1 || rp == -1 || !WIFEXITED(ss) || WEXITSTATUS(ss) != 0 ||
	    !WIFEXITED(rs) || WEXITSTATUS(rs) != 0) {
		*errp = wfmt(w, "zfs send %s | zfs recv %s failed (send %d, recv "
		    "%d)", snap, ds, WIFEXITED(ss) ? WEXITSTATUS(ss) : -1,
		    WIFEXITED(rs) ? WEXITSTATUS(rs) : -1);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

static bool
ds_exists(struct work *w, const char *ds)
{

	struct execres	 res;
	char		*argv[7];

	/* Only reads: a dry run asks it too. */
	argv[0] = (char *)(uintptr_t)opts.zfs_bin;
	argv[1] = (char *)(uintptr_t)"list";
	argv[2] = (char *)(uintptr_t)"-H";
	argv[3] = (char *)(uintptr_t)"-o";
	argv[4] = (char *)(uintptr_t)"name";
	argv[5] = (char *)(uintptr_t)ds;
	argv[6] = NULL;
	return (run_read(w, argv, &res) == 0);
}

/* The one value of zfs get, or NULL. */
static const char *
ds_get(struct work *w, const char *ds, const char *prop)
{
	struct execres	 res;
	char		*argv[8];

	argv[0] = (char *)(uintptr_t)opts.zfs_bin;
	argv[1] = (char *)(uintptr_t)"get";
	argv[2] = (char *)(uintptr_t)"-H";
	argv[3] = (char *)(uintptr_t)"-o";
	argv[4] = (char *)(uintptr_t)"value";
	argv[5] = (char *)(uintptr_t)prop;
	argv[6] = (char *)(uintptr_t)ds;
	argv[7] = NULL;
	if (run_read(w, argv, &res) != 0 || res.out == NULL)
		return (NULL);
	return (wtext(w, wstrndup(w, res.out, res.outlen > 0 &&
	    res.out[res.outlen - 1] == '\n' ? res.outlen - 1 : res.outlen)));
}

/*
 * The path of the jail named in its file, as jail(8) reads the file:
 * the jails of the defaults it includes beside it, so the one of that
 * name; NULL when it has none.
 */
static const char *
own_path(struct work *w, const char *file, const char *name)
{
	struct cjail	*js;
	const char	*e;
	size_t		 n, i;

	if (conf_scope_read(w, file, &js, &n, &e) == -1)
		return (NULL);
	for (i = 0; i < n; i++)
		if (strcmp(js[i].name, name) == 0)
			return (cjail_param1(&js[i], "path"));
	return (NULL);
}

/* Past blanks and comments (# and // to the line's end, C's) at p. */
static const char *
skip_blank(const char *p, const char *end)
{

	while (p < end) {
		if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
			p++;
		else if (*p == '#' || (*p == '/' && p + 1 < end && p[1] ==
		    '/'))
			while (p < end && *p != '\n')
				p++;
		else if (*p == '/' && p + 1 < end && p[1] == '*') {
			p = strnstr(p + 2, "*/", (size_t)(end - p - 2)) != NULL ?
			    strnstr(p + 2, "*/", (size_t)(end - p - 2)) + 2 : end;
		} else
			break;
	}
	return (p);
}

/*
 * One jail's file is that jail's block alone, with the includes of the
 * defaults and the templates (.include) and comments: a parameter set
 * outside it, a "*" block or another jail's block would change every
 * jail read after it (their exec.* and allow.* among them).  *errp
 * otherwise.
 */
static int
one_jail_only(struct work *w, const char *text, const char *name,
    const char **errp)
{
	struct jc_conf		 c;
	const struct jc_file	*f;
	const char		*p, *end, *bs;
	size_t			 i;
	int			 rc;

	memset(&c, 0, sizeof(c));
	if (jc_load_buf(&c, "jail", text, strlen(text)) != 0 || c.nfiles ==
	    0) {
		*errp = wfmt(w, "the file is not jail.conf(5)'s: %s", c.error !=
		    NULL ? c.error : "not read");
		jc_free(&c);
		return (-1);
	}
	f = c.files[0];
	rc = 0;
	p = f->buf;
	end = f->buf + f->len;
	for (i = 0; i <= f->nblocks && rc == 0; i++) {
		if (i < f->nblocks && strcmp(f->blocks[i].name, name) != 0) {
			*errp = wfmt(w, "the file has a block of %s: one jail's "
			    "file holds its own alone", strcmp(f->blocks[i].name,
			    "*") == 0 ? "every jail (*)" : wtext(w,
			    f->blocks[i].name));
			rc = -1;
			break;
		}
		/* Up to the block's name: blanks, comments and includes. */
		bs = i < f->nblocks ? f->buf + f->blocks[i].open : end;
		while (bs > p && (bs[-1] == ' ' || bs[-1] == '\t' || bs[-1] ==
		    '\n'))
			bs--;
		while (bs > p && bs[-1] != ' ' && bs[-1] != '\t' && bs[-1] !=
		    '\n' && bs[-1] != ';' && bs[-1] != '}')
			bs--;
		for (p = skip_blank(p, bs); p < bs; p = skip_blank(p, bs)) {
			if (strncmp(p, ".include", 8) != 0) {
				*errp = "the file sets a parameter outside the "
				    "jail's block: one jail's file sets its own "
				    "alone";
				rc = -1;
				break;
			}
			while (p < bs && *p != ';' && *p != '\n')
				p++;
			if (p < bs)
				p++;
		}
		if (i < f->nblocks)
			p = f->buf + f->blocks[i].close + 1;
	}
	jc_free(&c);
	return (rc);
}

/*
 * jail(8)'s reading of file: the jails it defines beyond those of the
 * defaults it includes are the one named, alone, and its path is the
 * one asked; *errp otherwise.
 */
static int
reads_back(struct work *w, const char *file, const char *name,
    const char *path, const char **errp)
{
	struct cjail	*js, *ds;
	const char	*e, *p, *extra;
	size_t		 n, nd, i, k, mine;

	nd = 0;
	ds = NULL;
	if (access(opts.jail_conf, F_OK) == 0 && conf_scope_read(w,
	    opts.jail_conf, &ds, &nd, &e) == -1)
		nd = 0;
	for (k = 0; k < nd; k++)
		if (strcmp(ds[k].name, name) == 0) {
			*errp = wfmt(w, "%s defines a jail %s already",
			    opts.jail_conf, name);
			return (-1);
		}
	if (conf_scope_read(w, file, &js, &n, &e) == -1) {
		*errp = wfmt(w, "jail(8) does not take it: %s", e != NULL ? e :
		    "no reason given");
		return (-1);
	}
	mine = n;
	extra = NULL;
	for (i = 0; i < n; i++) {
		for (k = 0; k < nd; k++)
			if (strcmp(js[i].name, ds[k].name) == 0)
				break;
		if (k < nd)
			continue;
		if (strcmp(js[i].name, name) == 0)
			mine = i;
		else
			extra = extra == NULL ? js[i].name : wfmt(w, "%s, %s",
			    extra, js[i].name);
	}
	if (mine == n || extra != NULL) {
		*errp = wfmt(w, "the file defines %s%s%s, not the one jail %s",
		    mine == n ? "" : name, mine != n && extra != NULL ? " and " :
		    "", extra != NULL ? extra : mine == n ? "no jail of its own" :
		    "", name);
		return (-1);
	}
	if (path != NULL && path[0] != '\0' && ((p = cjail_param1(&js[mine],
	    "path")) == NULL || strcmp(p, path) != 0)) {
		*errp = wfmt(w, "the jail's path is %s, not %s, where its "
		    "dataset is mounted", p != NULL ? p : "not set", path);
		return (-1);
	}
	return (0);
}

/*
 * The datasets above ds that are not there yet, made (as the jails'
 * dataset of a host that has none, pool/jails), not mounted of their
 * own: the topmost one made, for an undo, or "" when all were there.
 */
static int
parents_make(struct work *w, const char *ds, const char **topp,
    const char **errp)
{
	char	*p, *slash;

	*topp = "";
	p = wstrdup(w, ds);
	/* Up to the first that is there.  A pool is never one made here,
	 * nor one taken away again: without it there is nothing to do. */
	for (;;) {
		if ((slash = strrchr(p, '/')) == NULL)
			return (0);
		*slash = '\0';
		if (ds_exists(w, p))
			break;
		if (strchr(p, '/') == NULL) {
			*topp = "";
			*errp = wfmt(w, "there is no pool %s", p);
			return (-1);
		}
		*topp = wstrdup(w, p);
	}
	if ((*topp)[0] == '\0')
		return (0);
	p = wstrdup(w, ds);
	*strrchr(p, '/') = '\0';
	if (zfs(w, errp, "create", "-p", "-o", "canmount=off", p, NULL) != 0) {
		*topp = "";
		return (-1);
	}
	return (0);
}

static int
jail_make(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct jail_done	 ar;
	const char		*file, *tmp, *e, *top;
	bool			 made;

	file = wfmt(w, "%s/%s.conf", opts.jail_conf_d, sp->jail);
	if (access(file, F_OK) == 0) {
		*errp = wfmt(w, "%s is there already", file);
		return (-1);
	}
	if (jail_getid(sp->jail) >= 0) {
		*errp = wfmt(w, "a jail %s runs already", sp->jail);
		return (-1);
	}
	conf_d_make(w);
	made = false;
	top = "";
	if (sp->dataset != NULL && sp->dataset[0] != '\0') {
		if (ds_exists(w, sp->dataset)) {
			*errp = wfmt(w, "the dataset %s is there already",
			    sp->dataset);
			return (-1);
		}
		if (parents_make(w, sp->dataset, &top, errp) != 0)
			return (-1);
		if (strcmp(sp->copy, "clone") == 0) {
			if (zfs(w, errp, "clone", "-o", wfmt(w, "mountpoint=%s",
			    sp->path), sp->snapshot, sp->dataset, NULL) != 0)
				goto undo;
		} else if (send_recv(w, sp->snapshot, sp->dataset, sp->path,
		    errp) != 0) {
			/* A recv cut short leaves nothing, or a part. */
			if (ds_exists(w, sp->dataset))
				(void)zfs(w, NULL, "destroy", "-r", sp->dataset,
				    NULL, NULL, NULL);
			goto undo;
		}
		made = true;
	}
	/* Read back by jail(8) first, beside where it goes. */
	if (one_jail_only(w, sp->text, sp->jail, errp) != 0)
		goto undo;
	tmp = wfmt(w, "%s/.%s.conf.arcana-check", opts.jail_conf_d, sp->jail);
	if (w->dry && access(opts.jail_conf_d, F_OK) != 0) {
		/* No directory yet, and a dry run makes none: the file is
		 * not read back, and the step says so. */
		step_end(w, step_begin(w, STEP_EXEC, "jail -e", "%s not there "
		    "yet: the file is read back when the job makes it",
		    opts.jail_conf_d), true, NULL);
		tmp = NULL;
	} else if ((tmp = put_check(w, tmp, sp->text, errp)) == NULL)
		goto undo;
	if (tmp != NULL && reads_back(w, tmp, sp->jail, sp->path, errp) != 0) {
		(void)unlink(tmp);
		goto undo;
	}
	if (tmp != NULL)
		(void)unlink(tmp);
	if (put_file(w, file, sp->text, errp) != 0)
		goto undo;
	if (sp->start && w->dry) {
		(void)work_dry(w, step_begin(w, STEP_DAEMON, "jail", "-c %s, "
		    "started from its new file", sp->jail));
		return (0);
	}
	if (sp->start) {
		memset(&ar, 0, sizeof(ar));
		do_action(w, sp->jail, ARC_ACTION_START, &ar);
		if (!ar.ok) {
			e = ar.error != NULL ? ar.error : "it did not start";
			*errp = wfmt(w, "made, but %s did not start: %s; its file "
			    "and dataset taken away again", sp->jail, e);
			(void)unlink(file);
			goto undo;
		}
	}
	return (0);
undo:
	if (made)
		(void)zfs(w, NULL, "destroy", "-r", sp->dataset, NULL, NULL,
		    NULL);
	/* What was made above it for it, gone with it. */
	if (top[0] != '\0')
		(void)zfs(w, NULL, "destroy", "-r", top, NULL, NULL, NULL);
	return (-1);
}

/*
 * A made jail's file written anew: read back by jail(8) as the one jail
 * of that name first, the one before kept beside.  A running jail keeps
 * its path, where its root is; it takes the rest when it is restarted.
 */
static int
jail_edit(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	const char	*file, *tmp, *path;
	char		*old;
	size_t		 len;

	file = wfmt(w, "%s/%s.conf", opts.jail_conf_d, sp->jail);
	errno = 0;
	if ((old = get_file(w, file, &len)) == NULL) {
		*errp = wfmt(w, "%s: %s", file, errno != 0 ? strerror(errno) :
		    "not read");
		return (-1);
	}
	path = jail_getid(sp->jail) >= 0 ? own_path(w, file, sp->jail) : NULL;
	if (one_jail_only(w, sp->text, sp->jail, errp) != 0)
		return (-1);
	tmp = wfmt(w, "%s/.%s.conf.arcana-check", opts.jail_conf_d, sp->jail);
	if ((tmp = put_check(w, tmp, sp->text, errp)) == NULL)
		return (-1);
	if (reads_back(w, tmp, sp->jail, path, errp) != 0) {
		(void)unlink(tmp);
		if (path != NULL && strstr(*errp, "where its dataset") != NULL)
			*errp = wfmt(w, "%s runs with its root at %s: stop it "
			    "to move it", sp->jail, path);
		return (-1);
	}
	(void)unlink(tmp);
	if (write_backup(w, file, old, len, errp) != 0)
		return (-1);
	return (put_file(w, file, sp->text, errp));
}

static int
jail_unmake(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct jail_done	 ar;
	const char		*file, *path, *mp;
	char			*buf;
	size_t			 len;

	file = wfmt(w, "%s/%s.conf", opts.jail_conf_d, sp->jail);
	if ((buf = get_file(w, file, &len)) == NULL) {
		*errp = wfmt(w, "no %s: a jail made elsewhere is not taken "
		    "away from here", file);
		return (-1);
	}
	path = own_path(w, file, sp->jail);
	/* Its dataset, only where it is the jail's root: asked before
	 * anything is done, the jail left running when it is not. */
	if (sp->dataset != NULL && sp->dataset[0] != '\0') {
		const char	*why;

		mp = ds_get(w, sp->dataset, "mountpoint");
		/* The path a directory's, absolute, where the system does
		 * not live: "none" is no path, and zroot/ROOT has it. */
		if (path == NULL || mp == NULL || path[0] != '/' || strcmp(mp,
		    path) != 0) {
			*errp = wfmt(w, "%s is not mounted at the jail's path "
			    "(%s): it is not destroyed, nor is anything else",
			    sp->dataset, path != NULL ? path : "unknown");
			return (-1);
		}
		if ((why = storage_protected(w, sp->dataset, false)) != NULL) {
			*errp = wfmt(w, "%s: it is not destroyed, nor is "
			    "anything else", why);
			return (-1);
		}
	}
	if (jail_getid(sp->jail) >= 0) {
		memset(&ar, 0, sizeof(ar));
		do_action(w, sp->jail, ARC_ACTION_STOP, &ar);
		if (!ar.ok) {
			*errp = wfmt(w, "%s did not stop: %s", sp->jail, ar.error !=
			    NULL ? ar.error : "no reason given");
			return (-1);
		}
	}
	if (write_backup(w, file, buf, len, errp) != 0)
		return (-1);
	if (rm_file(w, file) == -1) {
		*errp = wfmt(w, "%s: %s", file, strerror(errno));
		return (-1);
	}
	if (sp->dataset != NULL && sp->dataset[0] != '\0' && zfs(w, errp,
	    "destroy", "-r", sp->dataset, NULL, NULL, NULL) != 0)
		return (-1);
	return (0);
}

/* /etc/jail.conf: written, read back, the one before kept and put back
 * when jail(8) does not take it. */
static int
jail_defaults(struct work *w, const struct arc_job_spec *sp,
    const char **errp)
{
	struct cjail	*js;
	const char	*e;
	char		*old;
	size_t		 n, len;

	old = get_file(w, opts.jail_conf, &len);
	/*
	 * A dry run's: read back by jail(8) beside it, as a hidden file
	 * of the same directory (its .include's are that directory's),
	 * taken away at once; refused as the job would be, the file
	 * itself not written.
	 */
	if (w->dry) {
		const char	*tmp, *slash;

		slash = strrchr(opts.jail_conf, '/');
		tmp = slash != NULL ? wfmt(w, "%.*s/.%s.arcana-check",
		    (int)(slash - opts.jail_conf), opts.jail_conf, slash + 1) :
		    wfmt(w, ".%s.arcana-check", opts.jail_conf);
		if ((tmp = put_check(w, tmp, sp->text, errp)) == NULL)
			return (-1);
		if (conf_scope_read(w, tmp, &js, &n, &e) == -1) {
			(void)unlink(tmp);
			*errp = wfmt(w, "jail(8) does not take it: %s", e !=
			    NULL ? e : "no reason given");
			return (-1);
		}
		(void)unlink(tmp);
		if (old != NULL && write_backup(w, opts.jail_conf, old, len,
		    errp) != 0)
			return (-1);
		return (put_file(w, opts.jail_conf, sp->text, errp));
	}
	if (old != NULL && write_backup(w, opts.jail_conf, old, len, errp) != 0)
		return (-1);
	if (put_file(w, opts.jail_conf, sp->text, errp) != 0)
		return (-1);
	if (conf_scope_read(w, opts.jail_conf, &js, &n, &e) == -1) {
		*errp = wfmt(w, "jail(8) does not take it: %s; the one before "
		    "put back", e != NULL ? e : "no reason given");
		if (old != NULL)
			(void)put_file(w, opts.jail_conf, old, &e);
		else
			(void)unlink(opts.jail_conf);
		return (-1);
	}
	return (0);
}

/* The jail files in jail.conf.d that include a template. */
static const char *
includers(struct work *w, const char *inc)
{
	struct dirent	*d;
	DIR		*dir;
	const char	*who, *f;
	char		*buf;
	size_t		 len;

	who = NULL;
	if ((dir = opendir(opts.jail_conf_d)) == NULL)
		return (NULL);
	while ((d = readdir(dir)) != NULL) {
		if (strlen(d->d_name) < 6 || strcmp(d->d_name + strlen(
		    d->d_name) - 5, ".conf") != 0 || d->d_name[0] == '.')
			continue;
		f = wfmt(w, "%s/%s", opts.jail_conf_d, d->d_name);
		if ((buf = get_file(w, f, &len)) != NULL && strstr(buf, inc) !=
		    NULL)
			who = who == NULL ? wstrdup(w, d->d_name) : wfmt(w, "%s, "
			    "%s", who, d->d_name);
	}
	closedir(dir);
	return (who);
}

/*
 * A template run dry: each jail that includes it read back by jail(8)
 * with the new text, as hidden copies beside them (the template's and
 * each includer's, the includer's .include of it naming the copy),
 * taken away at once; refused as the job would be, the template itself
 * not written.
 */
static int
template_dry(struct work *w, const struct arc_job_spec *sp, const char *file,
    const char **errp)
{
	struct dirent	*d;
	DIR		*dir;
	struct cjail	*js;
	const char	*tmp, *f, *e, *at;
	char		*old, *buf, *copy, *cf;
	size_t		 len, n, flen;
	int		 rc;

	rc = 0;
	conf_d_make(w);
	old = get_file(w, file, &len);
	tmp = wfmt(w, "%s/.%s.inc.arcana-check", opts.jail_conf_d,
	    sp->names.v[0]);
	if ((dir = opendir(opts.jail_conf_d)) != NULL) {
		if ((tmp = put_check(w, tmp, sp->text, errp)) == NULL) {
			closedir(dir);
			return (-1);
		}
		flen = strlen(file);
		while (rc == 0 && (d = readdir(dir)) != NULL) {
			if (strlen(d->d_name) < 6 || strcmp(d->d_name + strlen(
			    d->d_name) - 5, ".conf") != 0 || d->d_name[0] == '.')
				continue;
			f = wfmt(w, "%s/%s", opts.jail_conf_d, d->d_name);
			if ((buf = get_file(w, f, &len)) == NULL || strstr(buf,
			    file) == NULL)
				continue;
			/* Each .include of the template, the copy's. */
			copy = wstrdup(w, "");
			for (at = buf; (e = strstr(at, file)) != NULL; at = e +
			    flen)
				copy = wfmt(w, "%s%.*s%s", copy, (int)(e - at), at,
				    tmp);
			copy = wfmt(w, "%s%s", copy, at);
			cf = wfmt(w, "%s/.%s.arcana-check", opts.jail_conf_d,
			    d->d_name);
			if ((cf = put_check(w, cf, copy, errp)) == NULL) {
				rc = -1;
				break;
			}
			if (conf_scope_read(w, cf, &js, &n, &e) == -1) {
				*errp = wfmt(w, "%s does not read with it: %s",
				    d->d_name, e != NULL ? e : "no reason given");
				rc = -1;
			}
			(void)unlink(cf);
		}
		closedir(dir);
		(void)unlink(tmp);
	}
	if (rc != 0)
		return (-1);
	if (old != NULL && write_backup(w, file, old, len, errp) != 0)
		return (-1);
	return (put_file(w, file, sp->text, errp));
}

static int
jail_template(struct work *w, const struct arc_job_spec *sp, bool rm,
    const char **errp)
{
	struct dirent	*d;
	DIR		*dir;
	struct cjail	*js;
	const char	*file, *who, *f, *e;
	char		*old;
	size_t		 len, n;

	file = wfmt(w, "%s/%s.inc", opts.jail_conf_d, sp->names.v[0]);
	if (rm) {
		if ((who = includers(w, file)) != NULL) {
			*errp = wfmt(w, "%s is included by %s: kept", file, who);
			return (-1);
		}
		if (rm_file(w, file) == -1) {
			*errp = wfmt(w, "%s: %s", file, strerror(errno));
			return (-1);
		}
		return (0);
	}
	if (w->dry)
		return (template_dry(w, sp, file, errp));
	(void)mkdir_mode(opts.jail_conf_d, 0755);
	old = get_file(w, file, &len);
	if (old != NULL && write_backup(w, file, old, len, errp) != 0)
		return (-1);
	if (put_file(w, file, sp->text, errp) != 0)
		return (-1);
	/* Each jail that includes it read back as it is now. */
	if ((dir = opendir(opts.jail_conf_d)) == NULL)
		return (0);
	while ((d = readdir(dir)) != NULL) {
		char	*buf;

		if (strlen(d->d_name) < 6 || strcmp(d->d_name + strlen(
		    d->d_name) - 5, ".conf") != 0 || d->d_name[0] == '.')
			continue;
		f = wfmt(w, "%s/%s", opts.jail_conf_d, d->d_name);
		if ((buf = get_file(w, f, &len)) == NULL || strstr(buf, file) ==
		    NULL)
			continue;
		if (conf_scope_read(w, f, &js, &n, &e) == -1) {
			closedir(dir);
			*errp = wfmt(w, "%s does not read with it: %s; the one "
			    "before put back", d->d_name, e != NULL ? e :
			    "no reason given");
			if (old != NULL)
				(void)put_file(w, file, old, &e);
			else
				(void)unlink(file);
			return (-1);
		}
	}
	closedir(dir);
	return (0);
}

int
do_jail_conf(struct work *w, const struct arc_job_spec *sp, const char **errp)
{

	if (strcmp(sp->verb, "make") == 0)
		return (jail_make(w, sp, errp));
	if (strcmp(sp->verb, "remove") == 0)
		return (jail_unmake(w, sp, errp));
	if (strcmp(sp->verb, "edit") == 0)
		return (jail_edit(w, sp, errp));
	if (strcmp(sp->verb, "defaults") == 0)
		return (jail_defaults(w, sp, errp));
	return (jail_template(w, sp, strcmp(sp->verb, "untemplate") == 0,
	    errp));
}

/* The jails' defaults, templates and files, as JSON (read-files). */
void
do_jail_files(struct work *w, struct json_rsp *rsp)
{
	struct dirent	*d;
	DIR		*dir;
	ucl_object_t	*top, *o, *tl, *jl, *e;
	const char	*f;
	char		*buf, *json, abs[MAXPATHLEN], absd[MAXPATHLEN];
	size_t		 len, n;

	/* Absolute, as an .include of them is: jail(8) takes a relative
	 * one from the including file's directory. */
	if (realpath(opts.jail_conf, abs) == NULL) {
		/* None yet: where it is to be. */
		if (opts.jail_conf[0] == '/' || getcwd(abs, sizeof(abs)) == NULL)
			snprintf(abs, sizeof(abs), "%s", opts.jail_conf);
		else {
			strlcat(abs, "/", sizeof(abs));
			strlcat(abs, opts.jail_conf, sizeof(abs));
		}
	}
	if (realpath(opts.jail_conf_d, absd) == NULL)
		snprintf(absd, sizeof(absd), "%s", opts.jail_conf_d);
	top = ucl_object_typed_new(UCL_OBJECT);
	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_fromstring(abs), "path", 0, false);
	buf = get_file(w, opts.jail_conf, &len);
	ucl_object_insert_key(o, buf != NULL ? ucl_object_fromlstring(buf, len) :
	    ucl_object_typed_new(UCL_NULL), "text", 0, false);
	ucl_object_insert_key(top, o, "defaults", 0, false);
	ucl_object_insert_key(top, ucl_object_fromstring(absd), "dir", 0,
	    false);
	tl = ucl_object_typed_new(UCL_ARRAY);
	jl = ucl_object_typed_new(UCL_ARRAY);
	if ((dir = opendir(opts.jail_conf_d)) != NULL) {
		while ((d = readdir(dir)) != NULL) {
			n = strlen(d->d_name);
			if (d->d_name[0] == '.' || n < 5)
				continue;
			if (strcmp(d->d_name + n - 4, ".inc") != 0 && (n < 6 ||
			    strcmp(d->d_name + n - 5, ".conf") != 0))
				continue;
			f = wfmt(w, "%s/%s", opts.jail_conf_d, d->d_name);
			if ((buf = get_file(w, f, &len)) == NULL || len > TEXT_MAX)
				continue;
			e = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(e, ucl_object_fromlstring(d->d_name,
			    n - (d->d_name[n - 1] == 'c' && d->d_name[n - 2] ==
			    'n' ? 4 : 5)), "name", 0, true);
			ucl_object_insert_key(e, ucl_object_fromlstring(buf, len),
			    "text", 0, false);
			ucl_array_append(strcmp(d->d_name + n - 4, ".inc") == 0 ?
			    tl : jl, e);
		}
		closedir(dir);
	}
	ucl_object_insert_key(top, tl, "templates", 0, false);
	ucl_object_insert_key(top, jl, "jails", 0, false);
	json = (char *)ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	rsp->json = json != NULL ? wtext(w, wstrdup(w, json)) : NULL;
	free(json);
	ucl_object_unref(top);
	rsp->has_ok = true;
	if (!(rsp->ok = rsp->json != NULL))
		rsp->error = "the files were not read";
}
