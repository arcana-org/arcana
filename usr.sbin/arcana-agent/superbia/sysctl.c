/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The kernel's state, sysctl(8).  What it is comes from the kernel
 * itself, sysctl(3), walked as sysctl -a walks it, a part at a time:
 * every name with its value, whether it can be set, and what it is
 * said to be (sysctl_read(), arcana-sysctl's).  One is set with
 * sysctl(8), which knows every kind of value, and kept in
 * sysctl.conf(5), where the line that set it before is replaced.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"

#define	SYSCTL_MAX	4000	/* values of a jail's, at most */
#define	SYSCTL_VALUE	1024	/* of one value, and no more is shown */
#define	SYSCTL_CONF_MAX	(256 * 1024)
#define	SYSCTL_CONF	"/etc/sysctl.conf"

static pthread_mutex_t	conf_lock = PTHREAD_MUTEX_INITIALIZER;

void	sysctl_conf_lock(void) __locks_exclusive(conf_lock);
void	sysctl_conf_unlock(void) __unlocks(conf_lock);

/* A name as sysctl(8) takes one: letters, digits and . _ - %. */
bool
sysctl_name_ok(const char *name)
{
	size_t	i;

	if (name == NULL || !isalnum((unsigned char)name[0]) ||
	    strlen(name) > 200)
		return (false);
	for (i = 0; name[i] != '\0'; i++)
		if (!isalnum((unsigned char)name[i]) && strchr("._-%",
		    name[i]) == NULL)
			return (false);
	return (true);
}

/* A value: one line, of what can be seen. */
bool
sysctl_value_ok(const char *value)
{
	size_t	i;

	if (value == NULL || strlen(value) > SYSCTL_VALUE)
		return (false);
	for (i = 0; value[i] != '\0'; i++)
		if ((unsigned char)value[i] < 0x20 || value[i] == 0x7f)
			return (false);
	return (true);
}

/* The numbers of a value, one after another, as sysctl(8) prints them. */
static const char *
numbers(struct work *w, u_int type, const unsigned char *p, size_t len)
{
	char	*out;
	size_t	 sz, off, cap, n;

	switch (type) {
	case CTLTYPE_S8:
	case CTLTYPE_U8:
		sz = 1;
		break;
	case CTLTYPE_S16:
	case CTLTYPE_U16:
		sz = 2;
		break;
	case CTLTYPE_INT:
	case CTLTYPE_UINT:
	case CTLTYPE_S32:
	case CTLTYPE_U32:
		sz = 4;
		break;
	case CTLTYPE_LONG:
	case CTLTYPE_ULONG:
		sz = sizeof(long);
		break;
	default:
		sz = 8;
		break;
	}
	cap = (len / sz + 1) * 22;
	out = wcalloc(w, cap, 1);
	for (off = 0, n = 0; off + sz <= len && n + 22 < cap; off += sz) {
		int64_t		s = 0;
		uint64_t	u = 0;

		switch (type) {
		case CTLTYPE_S8:
			s = *(const int8_t *)(p + off);
			break;
		case CTLTYPE_U8:
			u = *(const uint8_t *)(p + off);
			break;
		case CTLTYPE_S16:
			memcpy(&s, p + off, 2);
			s = (int16_t)s;
			break;
		case CTLTYPE_U16:
			memcpy(&u, p + off, 2);
			u = (uint16_t)u;
			break;
		case CTLTYPE_INT:
		case CTLTYPE_S32: {
			int32_t	v;

			memcpy(&v, p + off, 4);
			s = v;
			break;
		}
		case CTLTYPE_UINT:
		case CTLTYPE_U32: {
			uint32_t v;

			memcpy(&v, p + off, 4);
			u = v;
			break;
		}
		case CTLTYPE_LONG: {
			long	v;

			memcpy(&v, p + off, sizeof(v));
			s = v;
			break;
		}
		case CTLTYPE_ULONG: {
			u_long	v;

			memcpy(&v, p + off, sizeof(v));
			u = v;
			break;
		}
		case CTLTYPE_S64:
			memcpy(&s, p + off, 8);
			break;
		default:
			memcpy(&u, p + off, 8);
			break;
		}
		switch (type) {
		case CTLTYPE_S8:
		case CTLTYPE_S16:
		case CTLTYPE_INT:
		case CTLTYPE_S32:
		case CTLTYPE_LONG:
		case CTLTYPE_S64:
			n += (size_t)snprintf(out + n, cap - n, "%s%jd",
			    off > 0 ? " " : "", (intmax_t)s);
			break;
		default:
			n += (size_t)snprintf(out + n, cap - n, "%s%ju",
			    off > 0 ? " " : "", (uintmax_t)u);
			break;
		}
	}
	return (out);
}

static const char *
type_name(u_int type)
{

	switch (type) {
	case CTLTYPE_STRING:
		return ("string");
	case CTLTYPE_OPAQUE:
		return ("opaque");
	case CTLTYPE_NODE:
		return ("node");
	case CTLTYPE_S8:
	case CTLTYPE_S16:
	case CTLTYPE_INT:
	case CTLTYPE_S32:
	case CTLTYPE_LONG:
	case CTLTYPE_S64:
		return ("integer");
	default:
		return ("unsigned");
	}
}

/* What sysctl.conf sets at boot: {"name","value"} of each line. */

/*
 * The path of sysctl.conf, the host's: under the agent's root (a test's
 * tree) where it is the default, as given where it is not.
 */
const char *
sysctl_conf_path(char *buf, size_t len)
{

	if (opts.root == NULL || strcmp(opts.sysctl_conf, SYSCTL_CONF) != 0)
		return (opts.sysctl_conf);
	(void)snprintf(buf, len, "%s%s", opts.root, opts.sysctl_conf);
	return (buf);
}

/* The file is one writer's at a time: a job's, or a commit's. */
void
sysctl_conf_lock(void)
{

	pthread_mutex_lock(&conf_lock);
}

void
sysctl_conf_unlock(void)
{

	pthread_mutex_unlock(&conf_lock);
}

/* What one is: false for a node, or what is neither a number nor text. */
static bool
kind_of(int *oid, size_t nlen, u_int *kind)
{
	char	fmtbuf[128];
	size_t	len;
	u_int	type;

	oid[0] = CTL_SYSCTL;
	oid[1] = CTL_SYSCTL_OIDFMT;
	len = sizeof(fmtbuf);
	if (sysctl(oid, (u_int)nlen + 2, fmtbuf, &len, NULL, 0) == -1)
		return (false);
	memcpy(kind, fmtbuf, sizeof(*kind));
	type = *kind & CTLTYPE;
	return (type != CTLTYPE_NODE && type != CTLTYPE_OPAQUE);
}

bool
sysctl_flags(const char *name, bool *rw, bool *tun)
{
	int	oid[CTL_MAXNAME + 2];
	size_t	nlen = CTL_MAXNAME;
	u_int	kind;

	if (!sysctl_name_ok(name) || sysctlnametomib(name, oid + 2, &nlen) ==
	    -1 || !kind_of(oid, nlen, &kind))
		return (false);
	*rw = (kind & CTLFLAG_WR) != 0;
	*tun = (kind & CTLFLAG_TUN) != 0;
	return (true);
}

/*
 * One value, into *v, in w's pool: false for what is a node, is not a
 * number or text, or cannot be read.  oid has two free places before
 * the name's own numbers.
 */
static bool
one(struct work *w, int *oid, size_t nlen, const char *name,
    unsigned char *val, struct sysctl_value *v)
{
	char	descr[512];
	size_t	len;
	u_int	kind, type;

	if (!kind_of(oid, nlen, &kind))
		return (false);
	type = kind & CTLTYPE;
	len = SYSCTL_VALUE;
	if (sysctl(oid + 2, (u_int)nlen, val, &len, NULL, 0) == -1 &&
	    errno != ENOMEM)
		return (false);
	memset(v, 0, sizeof(*v));
	v->name = wstrdup(w, name);
	if (type == CTLTYPE_STRING) {
		val[len < SYSCTL_VALUE ? len : SYSCTL_VALUE] = '\0';
		v->value = wstrdup(w, wtext(w, (char *)val));
	} else
		v->value = numbers(w, type, val, len);
	v->type = type_name(type);
	v->rw = (kind & CTLFLAG_WR) != 0;
	v->tun = (kind & CTLFLAG_TUN) != 0;
	oid[1] = CTL_SYSCTL_OIDDESCR;
	len = sizeof(descr) - 1;
	if (sysctl(oid, (u_int)nlen + 2, descr, &len, NULL, 0) == 0 && len >
	    1) {
		descr[len] = '\0';
		v->descr = wstrdup(w, wtext(w, descr));
	}
	return (true);
}

/*
 * name as the kernel has it, into *v, in w's pool, its CTLTYPE in
 * *type: what loader.conf may set it to (yboot.c).  false: a sysctl the
 * kernel does not know, a node, or opaque.
 */
bool
sysctl_tunable(struct work *w, const char *name, struct sysctl_value *v,
    u_int *type)
{
	int	oid[CTL_MAXNAME + 2];
	size_t	nlen = CTL_MAXNAME;
	u_int	kind;

	if (!sysctl_name_ok(name) || sysctlnametomib(name, oid + 2, &nlen) ==
	    -1 || !kind_of(oid, nlen, &kind))
		return (false);
	*type = kind & CTLTYPE;
	return (one(w, oid, nlen, name, wcalloc(w, SYSCTL_VALUE + 1, 1), v));
}

/*
 * The kernel's values whose names begin with prefix (none: all of
 * them), in the kernel's order from the one after after (NULL: the
 * first), count of them at most (0: all), each to fn.  *total is how
 * many there are from there, counted on past count without their
 * values; *next the last one given when more remain, else NULL.  A
 * name the kernel leaves out of its list (an old name for another, say)
 * is still found when it is asked for by itself.  -1 with *errp: a name
 * that is none.
 */
int
sysctl_read(struct work *w, const char *prefix, const char *after,
    size_t count, sysctl_value_f *fn, void *arg, uint64_t *total,
    const char **next, const char **errp)
{
	struct sysctl_value	 v;
	unsigned char		*val;
	const char		*last;
	char			 name[256];
	int			 oid[CTL_MAXNAME + 2], nxt[CTL_MAXNAME + 2];
	size_t			 len, nlen, plen, n;
	u_int			 kind;
	int			 step;

	*total = 0;
	*next = NULL;
	plen = prefix != NULL ? strlen(prefix) : 0;
	if (plen > 0 && !sysctl_name_ok(prefix)) {
		*errp = "a sysctl is named with letters, digits and . _ - %";
		return (-1);
	}
	/* From the first: {0, 2} and a name give the name after it. */
	nxt[0] = CTL_SYSCTL;
	nxt[1] = CTL_SYSCTL_NEXT;
	nlen = CTL_MAXNAME;
	if (after == NULL) {
		nxt[2] = CTL_KERN;
		nlen = 1;
	} else if (strlen(after) > 256 || sysctlnametomib(after, nxt + 2,
	    &nlen) == -1) {
		*errp = wfmt(w, "%s: no such sysctl to go on after", after);
		return (-1);
	}
	step = step_begin(w, STEP_LIB, "sysctl(3)", plen > 0 ?
	    "the kernel's state under %s" : "the kernel's state%s", plen > 0 ?
	    prefix : "");
	val = wcalloc(w, SYSCTL_VALUE + 1, 1);
	last = NULL;
	n = 0;
	for (;;) {
		len = sizeof(oid) - 2 * sizeof(int);
		if (sysctl(nxt, (u_int)nlen + 2, oid + 2, &len, NULL, 0) ==
		    -1)
			break;
		nlen = len / sizeof(int);
		memcpy(nxt + 2, oid + 2, len);
		oid[0] = CTL_SYSCTL;
		oid[1] = CTL_SYSCTL_NAME;
		len = sizeof(name);
		if (sysctl(oid, (u_int)nlen + 2, name, &len, NULL, 0) == -1)
			continue;
		if (plen > 0 && strncmp(name, prefix, plen) != 0)
			continue;
		/* Counted beyond what is given, but not read. */
		if (count > 0 && n == count) {
			if (kind_of(oid, nlen, &kind))
				(*total)++;
			continue;
		}
		if (!one(w, oid, nlen, name, val, &v))
			continue;
		(*total)++;
		n++;
		last = v.name;
		fn(arg, &v);
	}
	if (n == 0 && after == NULL && plen > 0) {
		nlen = CTL_MAXNAME;
		if (sysctlnametomib(prefix, oid + 2, &nlen) == 0 && one(w,
		    oid, nlen, prefix, val, &v)) {
			*total = 1;
			fn(arg, &v);
		}
	}
	if (*total > n)
		*next = last;
	step_end(w, step, true, NULL);
	return (0);
}

/*
 * The one value named name, as sysctl_read() gives it, to fn: 1, or 0
 * where there is none (no such name, a node, an opaque one); a name the
 * kernel leaves out of its list (an old name for another) found too.
 */
int
sysctl_read_name(struct work *w, const char *name, sysctl_value_f *fn,
    void *arg)
{
	struct sysctl_value	 v;
	unsigned char		*val;
	int			 oid[CTL_MAXNAME + 2];
	size_t			 nlen = CTL_MAXNAME;

	if (!sysctl_name_ok(name) || strlen(name) > 256 ||
	    sysctlnametomib(name, oid + 2, &nlen) == -1)
		return (0);
	val = wcalloc(w, SYSCTL_VALUE + 1, 1);
	if (!one(w, oid, nlen, name, val, &v))
		return (0);
	fn(arg, &v);
	return (1);
}

/*
 * A vnet jail's, under prefix, as its own sysctl(8) prints them (w is
 * in the jail's scope, so that sysctl runs there): what its network has
 * is its own; name and value each.  -1 with *errp: sysctl not run.
 */
int
sysctl_read_jail(struct work *w, const char *prefix, sysctl_value_f *fn,
    void *arg, const char **errp)
{
	struct sysctl_value	 v;
	struct execres		 res;
	char			*argv[5], *text, *line, *eq;
	size_t			 n;

	if (!sysctl_name_ok(prefix)) {
		*errp = "a sysctl is named with letters, digits and . _ - %";
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.sysctl_bin;
	argv[1] = (char *)(uintptr_t)"-e";
	argv[2] = (char *)(uintptr_t)"--";
	argv[3] = (char *)(uintptr_t)prefix;
	argv[4] = NULL;
	/* One it lacks is none (sysctl -e exits 1 then): an empty list, as
	 * the host's has it.  Not run, or killed, is an error. */
	if (run_exec(w, argv, &res) != 0 && (res.status < 0 || res.status >=
	    128)) {
		*errp = wtext(w, exec_error(w, &res, "sysctl"));
		return (-1);
	}
	text = wcalloc(w, res.outlen + 1, 1);
	if (res.out != NULL)
		memcpy(text, res.out, res.outlen);
	n = 0;
	while ((line = strsep(&text, "\n")) != NULL && n < SYSCTL_MAX) {
		if ((eq = strchr(line, '=')) == NULL || eq == line)
			continue;
		*eq = '\0';
		memset(&v, 0, sizeof(v));
		v.name = line;
		v.value = eq + 1;
		fn(arg, &v);
		n++;
	}
	return (0);
}

static const char *sysctl_get(struct work *, const char *, const char **);

static const char *
conf_path(struct work *w, char *path, size_t size)
{

	return (w->jail != NULL ? "/etc/sysctl.conf" :
	    sysctl_conf_path(path, size));
}

/* Read complete text under conf_lock. NULL text represents absence. */
static int
sysctl_config_read(struct work *w, const char *path, char **text, mode_t *mode,
    const char **errp)
{
	struct stat	sb;
	size_t		len;

	*mode = 0644;
	*text = scope_slurp_stat(w, path, &len, &sb);
	if (*text == NULL) {
		if (errno == ENOENT)
			return (0);
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	if (len > SYSCTL_CONF_MAX || memchr(*text, '\0', len) != NULL) {
		*errp = wfmt(w, "%s: %s", path, len > SYSCTL_CONF_MAX ?
		    "file is too large to edit" : "file contains a NUL byte");
		explicit_bzero(*text, len);
		*text = NULL;
		return (-1);
	}
	*mode = sb.st_mode & ALLPERMS;
	return (0);
}

static bool
same_text(const char *a, const char *b)
{

	return (a == b || (a != NULL && b != NULL && strcmp(a, b) == 0));
}

/* Is this line of sysctl.conf the one that sets name? Then the value. */
static const char *
conf_line_sets(const char *line, const char *name, size_t nl)
{
	const char	*s;

	s = line + strspn(line, " \t");
	if (strncmp(s, name, nl) != 0 || (s[nl] != '=' && s[nl] != ' ' &&
	    s[nl] != '\t') || s[nl + strspn(s + nl, " \t")] != '=')
		return (NULL);
	s += nl + strspn(s + nl, " \t") + 1;
	return (s + strspn(s, " \t"));
}

/* Keep every byte outside the matching assignments. */
static char *
conf_edit(struct work *w, const char *text, const char *name,
    const char *replacement)
{
	char		*out;
	const char	*p, *next;
	size_t		 used, nl, len, rlen;
	bool		 found;

	rlen = replacement != NULL ? strlen(replacement) : 0;
	out = wmalloc(w, (text != NULL ? strlen(text) : 0) + rlen + 2);
	nl = strlen(name);
	used = 0;
	found = false;
	for (p = text; p != NULL && *p != '\0'; p = next) {
		next = p + strcspn(p, "\n");
		if (*next == '\n')
			next++;
		len = (size_t)(next - p);
		if (conf_line_sets(p, name, nl) == NULL) {
			memcpy(out + used, p, len);
			used += len;
		} else if (!found) {
			if (rlen != 0) {
				memcpy(out + used, replacement, rlen);
				used += rlen;
				if (*next != '\0' && replacement[rlen - 1] != '\n')
					out[used++] = '\n';
			}
			found = true;
		}
	}
	if (!found && rlen != 0) {
		if (used != 0 && out[used - 1] != '\n')
			out[used++] = '\n';
		memcpy(out + used, replacement, rlen);
		used += rlen;
	}
	out[used] = '\0';
	return (out);
}

static int
conf_write(struct work *w, const char *path, const char *text, mode_t mode,
    const char **errp)
{
	const char	*tmp;
	size_t		 len;
	int		 fd;

	if (text == NULL) {
		if (scope_unlink(w, path) == 0 || errno == ENOENT)
			return (0);
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	len = strlen(text);
	if (len > SYSCTL_CONF_MAX) {
		*errp = wfmt(w, "%s would be too large", path);
		return (-1);
	}
	if (w->jail != NULL) {
		if (scope_replace(w, path, text, len, mode, NULL) == 0)
			return (0);
		*errp = wfmt(w, "%s's %s: %s", w->jail, path, strerror(errno));
		return (-1);
	}
	tmp = wfmt(w, "%s.arcana-new", path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
	    0600);
	if (fd == -1 || fchmod(fd, mode) != 0 ||
	    write(fd, text, len) != (ssize_t)len || fsync(fd) == -1) {
		*errp = wfmt(w, "%s: %s", tmp, strerror(errno));
		if (fd != -1) {
			close(fd);
			(void)unlink(tmp);
		}
		return (-1);
	}
	close(fd);
	if (rename(tmp, path) == -1) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		(void)unlink(tmp);
		return (-1);
	}
	return (0);
}

static int
conf_set(struct work *w, const char *name, const char *value,
    struct sysctl_change *change, const char **errp)
{
	char		 pathbuf[MAXPATHLEN], *text, *out;
	const char	*path, *quote, *line;
	mode_t		 mode;
	int		 rc;

	path = conf_path(w, pathbuf, sizeof(pathbuf));
	pthread_mutex_lock(&conf_lock);
	rc = sysctl_config_read(w, path, &text, &mode, errp);
	if (rc != 0)
		goto out;
	if (change != NULL && (!same_text(text, change->conf_before) ||
	    mode != change->conf_mode)) {
		*errp = wfmt(w, "%s changed before the sysctl save", path);
		rc = -1;
		goto out;
	}
	quote = strpbrk(value, " \t#") != NULL ? "\"" : "";
	line = wfmt(w, "%s=%s%s%s\n", name, quote, value, quote);
	out = conf_edit(w, text, name, line);
	if (same_text(text, out))
		goto out;
	rc = conf_write(w, path, out, mode, errp);
	if (rc == 0 && change != NULL)
		change->conf_after = out;
out:
	if (text != NULL)
		explicit_bzero(text, strlen(text));
	pthread_mutex_unlock(&conf_lock);
	return (rc);
}

int
sysctl_prepare(struct work *w, const char *name, bool persist,
    struct sysctl_change *change, const char **errp)
{
	char	path[MAXPATHLEN];
	int	rc;

	change->live_before = sysctl_get(w, name, errp);
	if (change->live_before == NULL)
		return (-1);
	if (!persist)
		return (0);
	pthread_mutex_lock(&conf_lock);
	rc = sysctl_config_read(w, conf_path(w, path, sizeof(path)),
	    &change->conf_before, &change->conf_mode, errp);
	pthread_mutex_unlock(&conf_lock);
	return (rc);
}

bool
sysctl_unchanged(const struct sysctl_change *change)
{

	return (same_text(change->live_before, change->live_after) &&
	    change->conf_after == NULL);
}

int
do_sysctl_set(struct work *w, const char *name, const char *value,
    bool persist, struct sysctl_change *change, const char **errp)
{
	struct execres	 res;
	char		*argv[3], path[MAXPATHLEN];
	int		 step;

	if (!sysctl_name_ok(name)) {
		*errp = "a sysctl is named with letters, digits and . _ - %";
		return (-1);
	}
	if (!sysctl_value_ok(value)) {
		*errp = "a sysctl's value is one line";
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.sysctl_bin;
	argv[1] = wfmt(w, "%s=%s", name, value);
	argv[2] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "sysctl"));
		return (-1);
	}
	if (change != NULL) {
		change->live = true;
		change->live_after = sysctl_get(w, name, errp);
		if (change->live_after == NULL) {
			/*
			 * After a failed readback, undo requires an exact
			 * match to the requested value.
			 */
			change->live_after = value;
			return (-1);
		}
	}
	if (!persist)
		return (0);
	step = step_begin(w, STEP_FILE, w->jail != NULL ? wfmt(w,
	    "%s's /etc/sysctl.conf", w->jail) : sysctl_conf_path(path,
	    sizeof(path)), "%s=%s", name, value);
	if (work_dry(w, step))
		return (0);
	if (conf_set(w, name, value, change, errp) != 0) {
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* Count matching lines and copy the first with its original spelling. */
static size_t
conf_lines(struct work *w, const char *text, const char *name,
    const char **line)
{
	const char	*p, *next;
	size_t		 n, nl;

	*line = NULL;
	nl = strlen(name);
	for (n = 0, p = text; p != NULL && *p != '\0'; p = next) {
		next = p + strcspn(p, "\n");
		if (*next == '\n')
			next++;
		if (conf_line_sets(p, name, nl) == NULL)
			continue;
		if (n++ == 0)
			*line = wstrndup(w, p, (size_t)(next - p));
	}
	return (n);
}

static const char *
conf_display_value(struct work *w, const char *name, const char *line)
{
	const char	*value, *end;

	if (line == NULL)
		return (NULL);
	value = conf_line_sets(line, name, strlen(name));
	if (*value == '"') {
		value++;
		end = value + strcspn(value, "\"\r\n");
	} else {
		end = value + strcspn(value, "#\r\n");
		while (end > value && (end[-1] == ' ' || end[-1] == '\t'))
			end--;
	}
	return (wstrndup(w, value, (size_t)(end - value)));
}

/* Restore the original file or merge its original line into a later edit. */
static int
conf_restore(struct work *w, const char *name, const struct sysctl_change *change,
    const char **errp)
{
	char		 pathbuf[MAXPATHLEN], *current;
	const char	*path, *oldline, *new_line, *line, *restore, *value;
	size_t		 old_count, count;
	mode_t		 mode;
	int		 rc, step;

	path = conf_path(w, pathbuf, sizeof(pathbuf));
	pthread_mutex_lock(&conf_lock);
	rc = sysctl_config_read(w, path, &current, &mode, errp);
	if (rc != 0 || same_text(current, change->conf_before))
		goto out;
	old_count = conf_lines(w, change->conf_before, name, &oldline);
	if (same_text(current, change->conf_after))
		restore = change->conf_before;
	else {
		count = conf_lines(w, current, name, &line);
		if (old_count <= 1 && count <= 1 && same_text(line, oldline))
			goto out;
		(void)conf_lines(w, change->conf_after, name, &new_line);
		if (old_count > 1 || count != 1 || !same_text(line, new_line)) {
			*errp = wfmt(w, "%s's setting for %s changed since the "
			    "sysctl save", path, name);
			rc = -1;
			goto out;
		}
		restore = conf_edit(w, current, name, oldline);
	}
	value = conf_display_value(w, name, oldline);
	step = step_begin(w, STEP_FILE, path, value != NULL ? "%s=%s again" :
	    "%s no longer set%s", name, value != NULL ? value : "");
	if (!work_dry(w, step)) {
		rc = conf_write(w, path, restore, mode, errp);
		step_end(w, step, rc == 0, rc == 0 ? NULL : "%s",
		    rc == 0 ? NULL : *errp);
	}
out:
	if (current != NULL)
		explicit_bzero(current, strlen(current));
	pthread_mutex_unlock(&conf_lock);
	return (rc);
}

int
sysctl_undo(struct work *w, const char *name, const struct sysctl_change *change,
    const char **errp)
{
	struct jinfo	 ji;
	const char	*current, *live_error, *conf_error;

	if (!change->live)
		return (0);
	if (w->jail != NULL && (jail_named(w, w->jail, &ji) < 0 ||
	    ji.jid != w->jid || strcmp(ji.path, w->jroot) != 0)) {
		*errp = wfmt(w, "jail %s changed during the safe sysctl job",
		    w->jail);
		return (-1);
	}
	live_error = conf_error = NULL;
	current = sysctl_get(w, name, &live_error);
	if (current != NULL && strcmp(current, change->live_before) != 0) {
		if (change->live_after == NULL)
			live_error = wfmt(w, "%s's applied live value could not "
			    "be verified", name);
		else if (strcmp(current, change->live_after) != 0)
			live_error = wfmt(w, "%s's live value changed since the "
			    "sysctl edit", name);
		else if (do_sysctl_set(w, name, change->live_before, false, NULL,
		    &live_error) != 0)
			live_error = wfmt(w, "%s: the kernel keeps %s=%s until "
			    "it boots again", live_error, name, current);
	}
	if (change->conf_after != NULL)
		(void)conf_restore(w, name, change, &conf_error);
	if (live_error == NULL)
		*errp = conf_error;
	else if (conf_error != NULL)
		*errp = wfmt(w, "%s. %s", live_error, conf_error);
	else {
		*errp = live_error;
		if (change->conf_after != NULL && current != NULL &&
		    same_text(current, change->live_after) &&
		    !same_text(current, change->live_before))
			*errp = wfmt(w, "%s, when sysctl.conf, put back as it "
			    "was, sets it", live_error);
	}
	return (*errp == NULL ? 0 : -1);
}

/*
 * One sysctl's value as the kernel has it now (a vnet jail's, when w is
 * in its scope), in w's pool; NULL with *errp set when there is no such
 * sysctl, or sysctl(8) could not be run.
 */
static const char *
sysctl_get(struct work *w, const char *name, const char **errp)
{
	struct execres	 res;
	char		*argv[4], *v;
	size_t		 n;

	if (!sysctl_name_ok(name)) {
		*errp = "a sysctl is named with letters, digits and . _ - %";
		return (NULL);
	}
	argv[0] = (char *)(uintptr_t)opts.sysctl_bin;
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)name;
	argv[3] = NULL;
	if (run_read(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "sysctl"));
		return (NULL);
	}
	if (res.truncated || (res.out != NULL &&
	    memchr(res.out, '\0', res.outlen) != NULL)) {
		*errp = wfmt(w, "%s's live value could not be read in full",
		    name);
		return (NULL);
	}
	n = res.outlen;
	v = wcalloc(w, n + 1, 1);
	if (res.out != NULL)
		memcpy(v, res.out, n);
	while (n > 0 && (v[n - 1] == '\n' || v[n - 1] == '\r'))
		v[--n] = '\0';
	if (!sysctl_value_ok(v)) {
		*errp = wfmt(w, "%s's value is not one line: it cannot be put "
		    "back", name);
		return (NULL);
	}
	return (v);
}
