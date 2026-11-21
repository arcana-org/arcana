/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * cron(8), of the host or of a running jail (the read's jail, the job's):
 * every entry of the system crontab (/etc/crontab), of the files of the
 * cron.d directories cron reads (/etc/cron.d, /usr/local/etc/cron.d,
 * those whose names start with a dot left out as cron leaves them) and
 * of each user's crontab, as crontab -l -u prints it for each user
 * /var/cron/tabs has one of; with its schedule, user, command, file and
 * the comment line above it (arcana-cron's read).
 *
 * Arcana writes two places alone.  Its own file, /usr/local/etc/cron.d/
 * arcana, which cron reads by itself (it looks at the cron.d
 * directories' and files' times each minute): its entries are in the
 * system format, a user field after the schedule.  And a user's
 * crontab, between Arcana's markers, by crontab(1) alone (crontab -u
 * user -, the crontab whole on its standard input, the lines outside
 * the markers as they were); never /var/cron/tabs' files themselves.
 * The admin's /etc/crontab, the other cron.d files and a crontab's
 * lines outside the markers are read and never written.  A jail's are
 * read and written beneath its root, never through a link out of it
 * (scope.c), its users' crontabs by its own crontab(1), through
 * jexec(8); its users are its own passwd(5)'s.
 *
 * Each entry's next three runs are worked out from its fields in the
 * time zone cron has there: /etc/localtime, a jail's beneath its root
 * (its links followed as the jail sees them).  The agent cannot change
 * its own time zone (TZ is the process's, its threads share it), so the
 * helper does it (cron_next_helper()): the zone's file on its standard
 * input, the schedules its words.  The variables a file sets (SHELL=,
 * MAILTO=) are read with its entries; Arcana sets its own at the top of
 * its file, or just after its first marker in a crontab, before its
 * entries, so that they are the environment of each of them.
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <paths.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <ucl.h>

#include "agent.h"

#define	CRON_SYSTAB	"/etc/crontab"
#define	CRON_FILE	"/usr/local/etc/cron.d/arcana"
#define	CRON_TABS	"/var/cron/tabs"
#define	CRON_TEXT_MAX	(256 * 1024)
#define	CRON_LINE_MAX	1000
#define	CRON_NOTE_MAX	200

/* The directories cron(8) reads besides /etc/crontab, in its order. */
static const char *const cron_dirs[] = { "/etc/cron.d",
    "/usr/local/etc/cron.d" };

/* Arcana's markers in a user's crontab: its entries between them. */
#define	CRON_BEGIN	"# BEGIN arcana"
#define	CRON_BEGIN_LINE	CRON_BEGIN ": entries of Arcana's, written by " \
			"crontab(1); changed from Arcana"
#define	CRON_END	"# END arcana"

/* What Arcana's file begins with. */
#define	CRON_HEAD	"# Arcana's cron entries: cron(8) reads this file " \
			"by itself.\n# Written by arcana-agent; changed " \
			"from Arcana, not here.\n"

/* The special strings a schedule may be (crontab(5)). */
static const char *const cron_at[] = { "@reboot", "@yearly", "@annually",
    "@monthly", "@weekly", "@daily", "@midnight", "@hourly",
    "@every_minute", "@every_second" };

static const char *const cron_months[] = { "jan", "feb", "mar", "apr",
    "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" };
static const char *const cron_days[] = { "sun", "mon", "tue", "wed",
    "thu", "fri", "sat" };

/* An entry's line taken apart. */
struct centry {
	const char	*schedule;	/* its time fields, a space between */
	const char	*user;		/* the system format's, or NULL */
	const char	*command;
};

/* A file where it is: the host's (under -r's root), or a jail's own
 * path, which scope.c opens beneath the jail's root. */
static const char *
rooted(struct work *w, const char *path)
{

	if (w->jail != NULL)
		return (path);
	return (opts.root != NULL ? wfmt(w, "%s%s", opts.root, path) : path);
}

static void
put_s(ucl_object_t *o, const char *k, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(v), k, 0, true);
}

/* A user's name as passwd(5) and crontab(1) take it. */
static bool
cron_user_ok(const char *u)
{

	return (u != NULL && u[0] != '\0' && u[0] != '-' && strlen(u) <= 32 &&
	    strspn(u, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789._-") == strlen(u));
}

/* One line of printable characters (a tab too), n bytes at most. */
static bool
cron_one_line(const char *s, size_t n)
{
	const unsigned char	*p;

	if (s == NULL || strlen(s) > n)
		return (false);
	for (p = (const unsigned char *)s; *p != '\0'; p++)
		if ((*p < 0x20 && *p != '\t') || *p == 0x7f)
			return (false);
	return (true);
}

/* A number of a field, or a name of it (a month's, a day's). */
static bool
cron_value(const char *s, size_t len, int lo, int hi,
    const char *const *names, size_t nnames, bool *named)
{
	size_t	i;
	int	v;

	*named = false;
	if (len == 0)
		return (false);
	if (isdigit((unsigned char)s[0])) {
		v = 0;
		for (i = 0; i < len; i++) {
			if (!isdigit((unsigned char)s[i]) || i > 3)
				return (false);
			v = v * 10 + (s[i] - '0');
		}
		return (v >= lo && v <= hi);
	}
	for (i = 0; i < nnames; i++)
		if (len == 3 && strncasecmp(s, names[i], 3) == 0) {
			*named = true;
			return (true);
		}
	return (false);
}

/*
 * A time field of crontab(5): items between commas, each * or a value
 * or a range of two, with a /step after * or a range; a name (a month's
 * or a day's) alone, never in a range or with a step.
 */
static bool
cron_field(const char *f, int lo, int hi, const char *const *names,
    size_t nnames)
{
	const char	*item, *end, *slash, *dash;
	size_t		 len;
	bool		 named, named2;

	for (item = f; ; item = end + 1) {
		end = strchr(item, ',');
		len = end != NULL ? (size_t)(end - item) : strlen(item);
		if (len == 0)
			return (false);
		slash = memchr(item, '/', len);
		if (slash != NULL) {
			bool	n2;

			if (!cron_value(slash + 1, len - (size_t)(slash + 1 -
			    item), 1, hi > 0 ? hi : 1, NULL, 0, &n2) || n2)
				return (false);
			len = (size_t)(slash - item);
		}
		if (len == 1 && item[0] == '*')
			;
		else if ((dash = memchr(item, '-', len)) != NULL) {
			if (!cron_value(item, (size_t)(dash - item), lo, hi,
			    names, nnames, &named) || !cron_value(dash + 1,
			    len - (size_t)(dash + 1 - item), lo, hi, names,
			    nnames, &named2) || named || named2)
				return (false);
		} else if (!cron_value(item, len, lo, hi, names, nnames,
		    &named) || (named && slash != NULL))
			return (false);
		if (end == NULL)
			return (true);
	}
}

/* A schedule: five time fields, or one of the special strings. */
static bool
cron_schedule_ok(char *const *f, size_t n)
{
	size_t	i;

	if (n == 1 && f[0][0] == '@') {
		for (i = 0; i < nitems(cron_at); i++)
			if (strcmp(f[0], cron_at[i]) == 0)
				return (true);
		/* @ and seconds: that long after the last run ended. */
		return (f[0][1] != '\0' && strlen(f[0]) <= 10 &&
		    strspn(f[0] + 1, "0123456789") == strlen(f[0] + 1));
	}
	return (n == 5 && cron_field(f[0], 0, 59, NULL, 0) &&
	    cron_field(f[1], 0, 23, NULL, 0) &&
	    cron_field(f[2], 1, 31, NULL, 0) &&
	    cron_field(f[3], 1, 12, cron_months, nitems(cron_months)) &&
	    cron_field(f[4], 0, 7, cron_days, nitems(cron_days)));
}

/*
 * A line taken apart: its schedule's words, then (sys, the system
 * format) the user, then the command, the rest of it as it is.  -1 when
 * it is no entry.
 */
static int
cron_split(struct work *w, const char *line, bool sys, struct centry *e)
{
	const char	*p, *q, *words[6];
	size_t		 lens[6], n, k, want;
	char		*s;

	p = line + strspn(line, " \t");
	want = p[0] == '@' ? 1 : 5;
	for (n = 0; n < want + (sys ? 1 : 0); n++) {
		q = p + strcspn(p, " \t");
		if (q == p)
			return (-1);
		words[n] = p;
		lens[n] = (size_t)(q - p);
		p = q + strspn(q, " \t");
	}
	if (*p == '\0')
		return (-1);
	/* The schedule, a space between its words. */
	for (k = 0, s = NULL; k < want; k++)
		s = wfmt(w, "%s%s%.*s", s != NULL ? s : "", k > 0 ? " " : "",
		    (int)lens[k], words[k]);
	e->schedule = s;
	e->user = sys ? wstrndup(w, words[want], lens[want]) : NULL;
	/* The command, its trailing blanks off. */
	k = strlen(p);
	while (k > 0 && (p[k - 1] == ' ' || p[k - 1] == '\t' || p[k - 1] ==
	    '\r'))
		k--;
	e->command = wstrndup(w, p, k);
	return (0);
}

/* Is the line an entry, a comment, a variable's or blank? */
enum { CL_BLANK, CL_COMMENT, CL_VAR, CL_ENTRY, CL_OTHER };

static int
cron_kind(const char *line)
{
	const char	*p;

	p = line + strspn(line, " \t");
	if (*p == '\0' || *p == '\r')
		return (CL_BLANK);
	if (*p == '#')
		return (CL_COMMENT);
	if (*p == '@' || *p == '*' || isdigit((unsigned char)*p))
		return (CL_ENTRY);
	if (strchr(p, '=') != NULL)
		return (CL_VAR);
	return (CL_OTHER);
}

/* A comment's text, its # and the blank after it off. */
static const char *
cron_note(struct work *w, const char *line)
{
	const char	*p;
	size_t		 k;

	p = line + strspn(line, " \t") + 1;
	p += strspn(p, " \t");
	k = strlen(p);
	while (k > 0 && (p[k - 1] == ' ' || p[k - 1] == '\t' || p[k - 1] ==
	    '\r'))
		k--;
	return (wstrndup(w, p, k));
}

/* Is a comment line one of Arcana's own (its file's head, its
 * markers), which says nothing of the entry below it? */
static bool
cron_ours(const char *line)
{
	const char	*p;

	p = line + strspn(line, " \t");
	return (strncmp(p, CRON_BEGIN, strlen(CRON_BEGIN)) == 0 ||
	    strncmp(p, CRON_END, strlen(CRON_END)) == 0 ||
	    strncmp(p, "# Arcana's cron entries:", 24) == 0 ||
	    strncmp(p, "# Written by arcana-agent;", 26) == 0);
}

/*
 * text's entries onto list: of source, in file, run as user (a
 * crontab's owner) or each line's own (sys); Arcana's those of its file
 * (all) or between its markers.
 */
/*
 * A variable's line taken apart as cron(8) reads it (load_env()): its
 * name, blanks and =, its value, either quoted to keep its blanks.
 * false when it is none.
 */
static bool
cron_var(struct work *w, const char *line, const char **namep,
    const char **valuep)
{
	const char	*p, *q;
	size_t		 k;

	p = line + strspn(line, " \t");
	if (*p == '"' || *p == '\'') {
		if ((q = strchr(p + 1, *p)) == NULL)
			return (false);
		*namep = wstrndup(w, p + 1, (size_t)(q - p - 1));
		p = q + 1;
	} else {
		q = p + strcspn(p, "= \t");
		*namep = wstrndup(w, p, (size_t)(q - p));
		p = q;
	}
	p += strspn(p, " \t");
	if (*p != '=' || (*namep)[0] == '\0')
		return (false);
	p++;
	p += strspn(p, " \t");
	k = strlen(p);
	while (k > 0 && (p[k - 1] == ' ' || p[k - 1] == '\t' || p[k - 1] ==
	    '\r'))
		k--;
	if (k >= 2 && (p[0] == '"' || p[0] == '\'') && p[k - 1] == p[0]) {
		p++;
		k -= 2;
	}
	*valuep = wstrndup(w, p, k);
	return (true);
}

static void
cron_entries(struct work *w, ucl_object_t *list, ucl_object_t *vars,
    const char *text, const char *source, const char *file,
    const char *user, bool sys, bool all)
{
	const char	*vname, *vvalue;
	struct centry	 e;
	ucl_object_t	*o;
	const char	*note, *p, *nl;
	char		*line;
	uint32_t	 n;
	bool		 inside;

	note = NULL;
	inside = false;
	for (p = text, n = 1; *p != '\0'; p = nl != NULL ? nl + 1 :
	    p + strlen(p), n++) {
		nl = strchr(p, '\n');
		line = wstrndup(w, p, nl != NULL ? (size_t)(nl - p) :
		    strlen(p));
		switch (cron_kind(line)) {
		case CL_COMMENT:
			if (strncmp(line + strspn(line, " \t"), CRON_BEGIN,
			    strlen(CRON_BEGIN)) == 0)
				inside = true;
			else if (strncmp(line + strspn(line, " \t"), CRON_END,
			    strlen(CRON_END)) == 0)
				inside = false;
			note = cron_ours(line) ? NULL : cron_note(w, line);
			continue;
		case CL_ENTRY:
			break;
		case CL_VAR:
			note = NULL;
			if (vars == NULL || !cron_var(w, line, &vname, &vvalue))
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			put_s(o, "source", source);
			put_s(o, "file", file);
			ucl_object_insert_key(o, ucl_object_fromint(n), "line",
			    0, false);
			if (!sys)
				put_s(o, "user", user);
			put_s(o, "name", wtext(w, vname));
			put_s(o, "value", wtext(w, vvalue));
			ucl_object_insert_key(o, ucl_object_frombool(all ||
			    inside), "arcana", 0, false);
			ucl_array_append(vars, o);
			continue;
		default:
			note = NULL;
			continue;
		}
		if (cron_split(w, line, sys, &e) != 0) {
			note = NULL;
			continue;
		}
		o = ucl_object_typed_new(UCL_OBJECT);
		put_s(o, "source", source);
		put_s(o, "file", file);
		ucl_object_insert_key(o, ucl_object_fromint(n), "line", 0,
		    false);
		put_s(o, "schedule", wtext(w, e.schedule));
		put_s(o, "user", wtext(w, sys ? e.user : user));
		put_s(o, "command", wtext(w, e.command));
		if (note != NULL && note[0] != '\0')
			put_s(o, "comment", wtext(w, note));
		ucl_object_insert_key(o, ucl_object_frombool(all || inside),
		    "arcana", 0, false);
		ucl_array_append(list, o);
		note = NULL;
	}
}

/* Require complete text before interpreting or editing a schedule. */
static char *
cron_file_read(struct work *w, const char *path, struct stat *sb)
{
	char	*buf;
	size_t	 n;

	buf = scope_slurp_stat(w, path, &n, sb);
	if (buf == NULL)
		return (NULL);
	if (n > CRON_TEXT_MAX) {
		errno = EFBIG;
		return (NULL);
	}
	if (memchr(buf, '\0', n) != NULL) {
		errno = EINVAL;
		return (NULL);
	}
	return (buf);
}

static char *
cron_slurp(struct work *w, const char *path)
{

	return (cron_file_read(w, rooted(w, path), NULL));
}

static int
cron_cmp(const void *a, const void *b)
{

	return (strcmp(*(const char *const *)a, *(const char *const *)b));
}

/*
 * The names in a directory of the host's or the jail's, sorted: regular
 * files whose names do not start with a dot (as cron reads cron.d);
 * NULL with errno for none.
 */
static char **
cron_names(struct work *w, const char *dir, size_t *np)
{
	struct dirent	 *dp;
	struct stat	  sb;
	DIR		 *d;
	char		**v;
	size_t		  n, cap;
	int		  fd;

	*np = 0;
	if ((fd = scope_dirfd(w, rooted(w, dir))) == -1)
		return (NULL);
	if ((d = fdopendir(fd)) == NULL) {
		close(fd);
		return (NULL);
	}
	v = NULL;
	n = cap = 0;
	while ((dp = readdir(d)) != NULL) {
		if (dp->d_name[0] == '.' || fstatat(dirfd(d), dp->d_name, &sb,
		    AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(sb.st_mode))
			continue;
		v = wgrow(w, v, n, &cap, sizeof(*v));
		v[n++] = wstrdup(w, dp->d_name);
	}
	closedir(d);
	if (v == NULL)
		v = wcalloc(w, 1, sizeof(*v));
	qsort(v, n, sizeof(*v), cron_cmp);
	*np = n;
	return (v);
}

/*
 * A user's crontab as crontab -l -u prints it (crontab(1) leaves out
 * the head it wrote), of the host or by the jail's own crontab(1):
 * *textp, "" and *hadp false when the user has none.  -1 and *errp.
 */
static int
cron_tab_read(struct work *w, const char *user, const char **textp,
    bool *hadp, const char **errp)
{
	struct execres	 res;
	char		*argv[5];

	*textp = "";
	*hadp = false;
	argv[0] = (char *)(uintptr_t)opts.crontab_bin;
	argv[1] = (char *)(uintptr_t)"-l";
	argv[2] = (char *)(uintptr_t)"-u";
	argv[3] = (char *)(uintptr_t)user;
	argv[4] = NULL;
	if (run_read_max(w, scope_jexec(w, argv), &res, CRON_TEXT_MAX) == 0 &&
	    res.status == 0) {
		if (res.truncated) {
			*errp = wfmt(w, "%s's crontab is too large", user);
			return (-1);
		}
		if (res.out != NULL && memchr(res.out, '\0', res.outlen) !=
		    NULL) {
			*errp = wfmt(w, "%s's crontab contains a NUL byte", user);
			return (-1);
		}
		*textp = res.out != NULL ? res.out : "";
		*hadp = true;
		return (0);
	}
	if (res.err != NULL && strstr(res.err, "no crontab for") != NULL)
		return (0);
	*errp = wtext(w, exec_error(w, &res, wfmt(w, "crontab -l -u %s%s%s",
	    user, w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail :
	    "")));
	return (-1);
}

/*
 * A user's crontab made text by crontab(1), the jail's own in a jail;
 * NULL removes it (crontab -r -f). Empty text installs an empty crontab.
 */
static int
cron_tab_write(struct work *w, const char *user, const char *text,
    const char **errp)
{
	struct execres	 res;
	char		*argv[6];
	int		 rc;

	if (text != NULL && strlen(text) > CRON_TEXT_MAX) {
		*errp = wfmt(w, "%s's crontab would be too large", user);
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.crontab_bin;
	argv[1] = (char *)(uintptr_t)"-u";
	argv[2] = (char *)(uintptr_t)user;
	if (text == NULL) {
		argv[3] = (char *)(uintptr_t)"-r";
		argv[4] = (char *)(uintptr_t)"-f";
		argv[5] = NULL;
		if (run_exec(w, scope_jexec(w, argv), &res) == 0 &&
		    res.status == 0)
			return (0);
		/* None to remove: as asked. */
		if (res.err != NULL && strstr(res.err, "no crontab for") !=
		    NULL)
			return (0);
		*errp = wtext(w, exec_error(w, &res, wfmt(w, "crontab -u %s "
		    "-r", user)));
		return (-1);
	}
	argv[3] = (char *)(uintptr_t)"-";
	argv[4] = NULL;
	exec_set_stdin(text, strlen(text));
	rc = run_exec(w, scope_jexec(w, argv), &res);
	exec_set_stdin(NULL, 0);
	if (rc == 0 && res.status == 0)
		return (0);
	*errp = wtext(w, exec_error(w, &res, wfmt(w, "crontab -u %s -%s%s",
	    user, w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail :
	    "")));
	return (-1);
}

/* rc.conf's cron, of the host or the jail: its own service(8) asked
 * there, through jexec. */
static ucl_object_t *
cron_daemon(struct work *w, const char *flags)
{
	struct execres	 res;
	ucl_object_t	*o;
	char		*argv[4];
	bool		 running, enabled;

	if (w->jail == NULL)
		service_state(w, "cron", &running, &enabled);
	else {
		argv[0] = (char *)(uintptr_t)opts.service_bin;
		argv[1] = (char *)(uintptr_t)"cron";
		argv[2] = (char *)(uintptr_t)"onestatus";
		argv[3] = NULL;
		running = run_read(w, scope_jexec(w, argv), &res) == 0 &&
		    res.status == 0;
		argv[2] = (char *)(uintptr_t)"enabled";
		enabled = run_read(w, scope_jexec(w, argv), &res) == 0 &&
		    res.status == 0;
	}
	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_frombool(enabled), "enabled", 0,
	    false);
	ucl_object_insert_key(o, ucl_object_frombool(running), "running", 0,
	    false);
	put_s(o, "flags", flags);
	return (o);
}

/* FreeBSD's rc script appends -s when cron_dst is enabled. */
static bool
cron_dst(const char *setting, const char *flags)
{
	const char	*p, *end;
	bool		 arg = false, dst = false;

	for (p = flags != NULL ? flags : ""; *p != '\0'; p = end) {
		p += strspn(p, " \t");
		end = p + strcspn(p, " \t");
		if (end == p)
			break;
		if (arg) {
			arg = false;
			continue;
		}
		if (p[0] != '-' || end - p == 1 ||
		    (end - p == 2 && p[1] == '-'))
			return (dst);
		for (++p; p < end; p++) {
			if (*p == 's' || *p == 'o')
				dst = *p == 's';
			else if (strchr("jJmx", *p) != NULL) {
				arg = p + 1 == end;
				break;
			}
		}
	}
	return (dst || (!arg && (setting == NULL ||
	    strcasecmp(setting, "yes") == 0 || strcasecmp(setting, "true") == 0 ||
	    strcasecmp(setting, "on") == 0 || strcmp(setting, "1") == 0)));
}

/* ---- When each entry runs next ---- */

#define	CRON_NEXT	3		/* runs worked out of each entry */
#define	CRON_NEXT_DAYS	3660		/* days looked at: ten years */
#define	CRON_TZ_MAX	(256 * 1024)	/* of a time zone's file */
#define	CRON_MINUTE	60
#define	CRON_HOUR	3600
#define	CRON_DAY	86400

/* A schedule as the times it matches. */
struct cbits {
	uint64_t	min;		/* 0-59 */
	uint32_t	hour;		/* 0-23 */
	uint32_t	dom;		/* 1-31 */
	uint32_t	mon;		/* 1-12 */
	uint32_t	dow;		/* 0-6, Sunday 0 (7 is 0 too) */
	bool		domstar;	/* the day of the month's field is *... */
	bool		dowstar;	/* the day of the week's */
	bool		every_second;
};

/* What the @ strings are as five fields; NULL, ones of no time. */
static const char *const cron_at_fields[][2] = {
	{ "@yearly", "0 0 1 1 *" }, { "@annually", "0 0 1 1 *" },
	{ "@monthly", "0 0 1 * *" }, { "@weekly", "0 0 * * 0" },
	{ "@daily", "0 0 * * *" }, { "@midnight", "0 0 * * *" },
	{ "@hourly", "0 * * * *" }, { "@every_minute", "*/1 * * * *" },
};

/* A value of a field: a number, or a name (a month's 1-12, a day's
 * 0-6). -1 for none. */
static int
cron_num(const char *s, size_t len, const char *const *names, size_t nnames,
    int base)
{
	size_t	i;
	int	v;

	if (len == 0 || len > 4)
		return (-1);
	if (isdigit((unsigned char)s[0])) {
		for (i = 0, v = 0; i < len; i++) {
			if (!isdigit((unsigned char)s[i]))
				return (-1);
			v = v * 10 + (s[i] - '0');
		}
		return (v);
	}
	for (i = 0; i < nnames; i++)
		if (len == 3 && strncasecmp(s, names[i], 3) == 0)
			return ((int)i + base);
	return (-1);
}

/* A field's items as bits lo to hi: *, a value, a-b, each a /step
 * (a value with one, from it to hi); false when it is none. */
static bool
cron_bits(const char *f, size_t flen, int lo, int hi,
    const char *const *names, size_t nnames, int base, uint64_t *bits)
{
	const char	*item, *end, *fend, *slash, *dash;
	size_t		 len;
	int		 a, b, step, v;

	*bits = 0;
	fend = f + flen;
	for (item = f; item < fend; item = end + 1) {
		end = memchr(item, ',', (size_t)(fend - item));
		if (end == NULL)
			end = fend;
		len = (size_t)(end - item);
		step = 1;
		if ((slash = memchr(item, '/', len)) != NULL) {
			if ((step = cron_num(slash + 1, (size_t)(end - slash -
			    1), NULL, 0, 0)) <= 0)
				return (false);
			len = (size_t)(slash - item);
		}
		if (len == 1 && item[0] == '*') {
			a = lo;
			b = hi;
		} else if ((dash = memchr(item, '-', len)) != NULL) {
			a = cron_num(item, (size_t)(dash - item), names,
			    nnames, base);
			b = cron_num(dash + 1, len - (size_t)(dash + 1 - item),
			    names, nnames, base);
		} else {
			a = cron_num(item, len, names, nnames, base);
			b = slash != NULL ? hi : a;
		}
		if (a < lo || b > hi || a > b)
			return (false);
		for (v = a; v <= b; v += step)
			*bits |= UINT64_C(1) << v;
		if (end == fend)
			break;
	}
	return (true);
}

/* A schedule's fields as bits; false for none of a time (@reboot). */
static bool
cron_parse(const char *sched, struct cbits *cb)
{
	const char	*f[5], *p;
	size_t		 len[5], i;
	uint64_t	 b;

	memset(cb, 0, sizeof(*cb));
	p = sched + strspn(sched, " \t");
	if (*p == '@') {
		if (strcmp(p, "@every_second") == 0) {
			cb->every_second = true;
			return (true);
		}
		for (i = 0; i < nitems(cron_at_fields); i++)
			if (strcmp(p, cron_at_fields[i][0]) == 0)
				return (cron_parse(cron_at_fields[i][1], cb));
		return (false);
	}
	for (i = 0; i < 5; i++) {
		f[i] = p;
		len[i] = strcspn(p, " \t");
		if (len[i] == 0)
			return (false);
		p += len[i];
		p += strspn(p, " \t");
	}
	if (*p != '\0')
		return (false);
	if (!cron_bits(f[0], len[0], 0, 59, NULL, 0, 0, &cb->min))
		return (false);
	if (!cron_bits(f[1], len[1], 0, 23, NULL, 0, 0, &b))
		return (false);
	cb->hour = (uint32_t)b;
	if (!cron_bits(f[2], len[2], 1, 31, NULL, 0, 0, &b))
		return (false);
	cb->dom = (uint32_t)b;
	if (!cron_bits(f[3], len[3], 1, 12, cron_months, nitems(cron_months),
	    1, &b))
		return (false);
	cb->mon = (uint32_t)b;
	if (!cron_bits(f[4], len[4], 0, 7, cron_days, nitems(cron_days), 0,
	    &b))
		return (false);
	cb->dow = (uint32_t)(b | (b >> 7)) & 0x7f;
	/* cron(8)'s rule: a day field that starts with * leaves it to the
	 * other; both given, either day will do. */
	cb->domstar = f[2][0] == '*';
	cb->dowstar = f[4][0] == '*';
	return (true);
}

struct cshift {
	time_t		at;
	long		offset;
};

struct czone {
	struct cshift	*shifts;
	size_t		 n;
	time_t		 end;
};

static bool
cron_offset(time_t at, long *offset)
{
	struct tm	tm;

	if (localtime_r(&at, &tm) == NULL)
		return (false);
	*offset = tm.tm_gmtoff;
	return (true);
}

static bool
cron_shift(struct czone *zone, time_t at, long offset)
{
	struct cshift	*shifts;

	shifts = reallocarray(zone->shifts, zone->n + 1, sizeof(*shifts));
	if (shifts == NULL)
		return (false);
	zone->shifts = shifts;
	zone->shifts[zone->n++] = (struct cshift){ at, offset };
	return (true);
}

/* Look up the zone once for all schedules. Refine an offset change to
 * the minute where cron first sees it. Start early enough to reconstruct
 * the state of a job whose transition window is still under way. */
static bool
cron_zone(struct czone *zone, time_t now)
{
	time_t	left, right, lo, hi, mid;
	long	before, after, offset;

	left = now - now % CRON_MINUTE - 2 * CRON_DAY;
	zone->end = now - now % CRON_MINUTE +
	    (time_t)CRON_NEXT_DAYS * CRON_DAY;
	if (!cron_offset(left, &before) || !cron_shift(zone, left, before))
		return (false);
	for (right = left + CRON_HOUR; left < zone->end; right += CRON_HOUR) {
		right = MIN(right, zone->end);
		if (!cron_offset(right, &after))
			return (false);
		if (before != after) {
			lo = left;
			hi = right;
			while (hi - lo > CRON_MINUTE) {
				mid = lo + (hi - lo) / (2 * CRON_MINUTE) *
				    CRON_MINUTE;
				if (!cron_offset(mid, &offset))
					return (false);
				if (offset == before)
					lo = mid;
				else
					hi = mid;
			}
			if (!cron_shift(zone, hi, after))
				return (false);
			before = after;
		}
		left = right;
	}
	return (true);
}

static bool
cron_day(const struct cbits *cb, const struct tm *tm)
{
	bool	dom, dow;

	if ((cb->mon & (UINT32_C(1) << (tm->tm_mon + 1))) == 0)
		return (false);
	dom = (cb->dom & (UINT32_C(1) << tm->tm_mday)) != 0;
	dow = (cb->dow & (UINT32_C(1) << tm->tm_wday)) != 0;
	return (cb->domstar || cb->dowstar ? dom && dow : dom || dow);
}

static bool
cron_matches(const struct cbits *cb, time_t wall)
{
	struct tm	tm;

	return (gmtime_r(&wall, &tm) != NULL && cron_day(cb, &tm) &&
	    (cb->hour & (UINT32_C(1) << tm.tm_hour)) != 0 &&
	    (cb->min & (UINT64_C(1) << tm.tm_min)) != 0);
}

struct cpredict {
	time_t	 now;
	time_t	 last;
	time_t	*out;
	int	 n;
};

static void
cron_run_at(struct cpredict *p, time_t at)
{

	p->last = at;
	if (at > p->now)
		p->out[p->n++] = at;
}

/* Walk only matching days and minutes in a constant-offset interval. */
static void
cron_window(const struct cbits *cb, time_t from, time_t to, long offset,
    struct cpredict *p)
{
	struct tm	tm;
	time_t		wall, day, at;
	int		h, m;

	if (from >= to)
		return;
	wall = from + offset;
	day = wall - (wall % CRON_DAY + CRON_DAY) % CRON_DAY;
	for (; day < to + offset && p->n < CRON_NEXT; day += CRON_DAY) {
		if (gmtime_r(&day, &tm) == NULL || !cron_day(cb, &tm))
			continue;
		for (h = 0; h < 24 && p->n < CRON_NEXT; h++) {
			if ((cb->hour & (UINT32_C(1) << h)) == 0)
				continue;
			for (m = 0; m < 60 && p->n < CRON_NEXT; m++) {
				if ((cb->min & (UINT64_C(1) << m)) == 0)
					continue;
				at = day + h * CRON_HOUR + m * CRON_MINUTE -
				    offset;
				if (at >= from && at < to)
					cron_run_at(p, at);
			}
		}
	}
}

/* cron -s compares the two wall clocks until the shift wears off. */
static void
cron_transition(const struct cbits *cb, time_t from, time_t to, long before,
    long after, struct cpredict *p)
{
	time_t	at;
	bool	run_at, not_until;

	run_at = after > before && p->last < from - CRON_HOUR;
	not_until = after < before;
	for (at = from; at < to && p->n < CRON_NEXT; at += CRON_MINUTE) {
		if (run_at || not_until) {
			if (cron_matches(cb, at + before)) {
				not_until = false;
				if (run_at) {
					run_at = false;
					cron_run_at(p, at);
					continue;
				}
			} else if (not_until)
				continue;
		}
		if (cron_matches(cb, at + after)) {
			run_at = false;
			cron_run_at(p, at);
		}
	}
}

static int
cron_next(const struct cbits *cb, const struct czone *zone, bool dst,
    time_t now, time_t *out)
{
	struct cpredict		p = { .now = now, .last = INT64_MIN, .out = out };
	const struct cshift	*shift;
	time_t			 from, to, limit;
	long			 offset;
	size_t			 i;

	if (cb->every_second) {
		for (i = 0; i < CRON_NEXT; i++)
			out[i] = now + (time_t)i + 1;
		return (CRON_NEXT);
	}
	for (i = 0; i < zone->n && p.n < CRON_NEXT; i++) {
		shift = &zone->shifts[i];
		from = shift->at;
		offset = shift->offset;
		to = i + 1 < zone->n ? shift[1].at : zone->end;
		if (dst && i != 0) {
			limit = MIN(to, from + labs(offset - shift[-1].offset));
			cron_transition(cb, from, limit, shift[-1].offset,
			    offset, &p);
			from = limit;
		}
		cron_window(cb, from, to, offset, &p);
	}
	return (p.n);
}

/* A time as RFC 3339 has it, in this process's time zone, its offset
 * after it. */
static void
cron_fmt(time_t tt, char *buf, size_t len)
{
	struct tm	tm;
	long		off;
	size_t		k;

	buf[0] = '\0';
	if (localtime_r(&tt, &tm) == NULL || (k = strftime(buf, len,
	    "%Y-%m-%dT%H:%M:%S", &tm)) == 0)
		return;
	off = tm.tm_gmtoff;
	snprintf(buf + k, len - k, "%c%02ld:%02ld", off < 0 ? '-' : '+',
	    labs(off) / 3600, labs(off) % 3600 / 60);
}

/*
 * The helper's cron-next (scope_helper(), of the host's alone): the time
 * zone's file on its standard input (none: UTC, as cron has it with no
 * /etc/localtime), then -s or -o and the schedule words.  It prints "zone ABBR
 * +hh:mm", then for each schedule its index and its next runs, a space
 * between them.  The file is written to a file of its own for TZ, this
 * process's alone, and taken away again.
 */
int
cron_next_helper(int argc, char **argv)
{
	struct cbits	 cb;
	struct czone	 zone = { 0 };
	struct tm	 tm;
	time_t		 now, t[CRON_NEXT];
	const char	*err;
	char		*buf, path[PATH_MAX], when[40], abbr[16];
	size_t		 len;
	ssize_t		 r;
	int		 ch, fd, i, k, n;
	bool		 dst = false;

	now = time(NULL);
	while ((ch = getopt(argc, argv, "ost:")) != -1) {
		switch (ch) {
		case 'o':
		case 's':
			dst = ch == 's';
			break;
		case 't':
			now = (time_t)strtonum(optarg, 0, INT64_MAX -
			    (CRON_NEXT_DAYS + 2LL) * CRON_DAY, &err);
			if (err != NULL)
				return (1);
			break;
		default:
			return (1);
		}
	}
	if ((buf = malloc(CRON_TZ_MAX)) == NULL)
		return (1);
	for (len = 0; len < CRON_TZ_MAX; len += (size_t)r) {
		do {
			r = read(STDIN_FILENO, buf + len, CRON_TZ_MAX - len);
		} while (r == -1 && errno == EINTR);
		if (r == 0)
			break;
		if (r == -1) {
			free(buf);
			return (1);
		}
	}
	path[0] = '\0';
	if (len > 0) {
		snprintf(path, sizeof(path), "%s/arcana-tz.XXXXXX", tmp_dir());
		if ((fd = mkstemp(path)) == -1 || write(fd, buf, len) !=
		    (ssize_t)len) {
			fprintf(stderr, "%s: %s\n", path, strerror(errno));
			if (fd != -1) {
				close(fd);
				unlink(path);
			}
			free(buf);
			return (1);
		}
		close(fd);
		setenv("TZ", path, 1);
	} else
		setenv("TZ", "UTC0", 1);
	free(buf);
	tzset();
	if (!cron_zone(&zone, now)) {
		free(zone.shifts);
		if (path[0] != '\0')
			unlink(path);
		return (1);
	}
	if (localtime_r(&now, &tm) != NULL) {
		if (strftime(abbr, sizeof(abbr), "%Z", &tm) == 0)
			snprintf(abbr, sizeof(abbr), "UTC");
		cron_fmt(now, when, sizeof(when));
		printf("zone %s %s\n", abbr, strlen(when) > 19 ? when + 19 :
		    "+00:00");
	}
	for (i = optind; i < argc; i++) {
		n = cron_parse(argv[i], &cb) ? cron_next(&cb, &zone, dst, now,
		    t) : 0;
		printf("%d", i - optind);
		for (k = 0; k < n; k++) {
			cron_fmt(t[k], when, sizeof(when));
			printf(" %s", when);
		}
		printf("\n");
	}
	if (path[0] != '\0')
		unlink(path);
	free(zone.shifts);
	return (fflush(stdout) == 0 ? 0 : 1);
}

/*
 * Each entry of list given its next runs (next_run) and top the time
 * zone they are in, by the helper: the zone's file opened here, the
 * host's or beneath the jail's root (its links as the jail sees them),
 * its standard input.  What goes wrong is said in unread.
 */
static void
cron_next_runs(struct work *w, ucl_object_t *top, ucl_object_t *list,
    ucl_object_t *unread, const char *flags)
{
	struct execres		 res;
	const ucl_object_t	*e;
	ucl_object_t		*o, *a;
	const char		**words, *sched;
	char			**argv, *out, *line, *v;
	size_t			 n, i, k, nw;
	int			 fd;

	n = ucl_array_size(list);
	if (n == 0)
		return;
	/* The schedules, each once. */
	words = wcalloc(w, n, sizeof(*words));
	nw = 0;
	for (i = 0; i < n; i++) {
		e = ucl_array_find_index(list, (unsigned)i);
		if ((sched = ucl_object_tostring(ucl_object_lookup(e,
		    "schedule"))) == NULL)
			continue;
		for (k = 0; k < nw && strcmp(words[k], sched) != 0; k++)
			;
		if (k == nw)
			words[nw++] = sched;
	}
	argv = wcalloc(w, nw + 6, sizeof(*argv));
	argv[0] = (char *)(uintptr_t)opts.helper_bin;
	argv[1] = (char *)(uintptr_t)"--scope-helper";
	argv[2] = (char *)(uintptr_t)"0";
	argv[3] = (char *)(uintptr_t)"cron-next";
	/* Read the setting in the same host or jail as the crontab. */
	argv[4] = (char *)(uintptr_t)(cron_dst(rc_get(w, "cron_dst"), flags) ?
	    "-s" : "-o");
	for (k = 0; k < nw; k++)
		argv[5 + k] = (char *)(uintptr_t)words[k];
	argv[5 + nw] = NULL;
	errno = 0;
	fd = scope_open_read(w, rooted(w, "/etc/localtime"));
	if (fd == -1 && errno != ENOENT) {
		ucl_array_append(unread, ucl_object_fromstring(wfmt(w,
		    "/etc/localtime: %s: the next runs not worked out",
		    strerror(errno))));
		return;
	}
	exec_set_fds(fd, -1);
	if (run_read(w, argv, &res) != 0 || res.status != 0) {
		if (fd != -1)
			close(fd);
		ucl_array_append(unread, ucl_object_fromstring(wtext(w,
		    exec_error(w, &res, "the next runs (cron-next)"))));
		return;
	}
	if (fd != -1)
		close(fd);
	out = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	while ((line = strsep(&out, "\n")) != NULL) {
		if (strncmp(line, "zone ", 5) == 0) {
			put_s(top, "timezone", wtext(w, line + 5));
			continue;
		}
		if ((v = strchr(line, ' ')) == NULL)
			continue;
		*v++ = '\0';
		k = strtoul(line, NULL, 10);
		if (k >= nw)
			continue;
		/* Each entry of that schedule. */
		for (i = 0; i < n; i++) {
			e = ucl_array_find_index(list, (unsigned)i);
			sched = ucl_object_tostring(ucl_object_lookup(e,
			    "schedule"));
			if (sched == NULL || strcmp(sched, words[k]) != 0)
				continue;
			a = ucl_object_typed_new(UCL_ARRAY);
			{
				char	*vv = wstrdup(w, v), *t;

				while ((t = strsep(&vv, " ")) != NULL)
					if (t[0] != '\0')
						ucl_array_append(a,
						    ucl_object_fromstring(t));
			}
			o = (ucl_object_t *)(uintptr_t)e;
			ucl_object_insert_key(o, a, "next_run", 0, false);
		}
	}
}

/* The read: arcana-cron's, of the host or of the jail w works in. */
void
do_cron(struct work *w, struct json_rsp *rsp)
{
	ucl_object_t	*top, *list, *unread, *vars;
	const char	*tab, *path, *flags;
	char		*text, **names, *json;
	size_t		 i, k, n;
	bool		 had;

	rsp->has_ok = true;
	rsp->ok = false;
	top = ucl_object_typed_new(UCL_OBJECT);
	list = ucl_object_typed_new(UCL_ARRAY);
	unread = ucl_object_typed_new(UCL_ARRAY);
	vars = ucl_object_typed_new(UCL_ARRAY);
	put_s(top, "jail", w->jail);
	flags = rc_get(w, "cron_flags");
	ucl_object_insert_key(top, cron_daemon(w, flags), "daemon", 0, false);
	/* The system crontab. */
	if ((text = cron_slurp(w, CRON_SYSTAB)) != NULL)
		cron_entries(w, list, vars, text, "system", CRON_SYSTAB, NULL,
		    true, false);
	else if (errno != ENOENT)
		ucl_array_append(unread, ucl_object_fromstring(wfmt(w, "%s: %s",
		    CRON_SYSTAB, strerror(errno))));
	/* The cron.d directories', Arcana's file among them. */
	for (i = 0; i < nitems(cron_dirs); i++) {
		if ((names = cron_names(w, cron_dirs[i], &n)) == NULL) {
			if (errno != ENOENT)
				ucl_array_append(unread, ucl_object_fromstring(
				    wfmt(w, "%s: %s", cron_dirs[i],
				    strerror(errno))));
			continue;
		}
		for (k = 0; k < n; k++) {
			path = wfmt(w, "%s/%s", cron_dirs[i], names[k]);
			if ((text = cron_slurp(w, path)) == NULL) {
				ucl_array_append(unread, ucl_object_fromstring(
				    wfmt(w, "%s: %s", path, strerror(errno))));
				continue;
			}
			cron_entries(w, list, vars, text, "cron-d", path, NULL,
			    true, strcmp(path, CRON_FILE) == 0);
		}
	}
	/* The users' crontabs, each by crontab -l -u. */
	if ((names = cron_names(w, CRON_TABS, &n)) == NULL && errno != ENOENT)
		ucl_array_append(unread, ucl_object_fromstring(wfmt(w, "%s: %s",
		    CRON_TABS, strerror(errno))));
	for (k = 0; names != NULL && k < n; k++) {
		const char	*e = NULL;

		if (!cron_user_ok(names[k]))
			continue;
		if (cron_tab_read(w, names[k], &tab, &had, &e) != 0) {
			ucl_array_append(unread, ucl_object_fromstring(e));
			continue;
		}
		if (had)
			cron_entries(w, list, vars, tab, "user", wfmt(w,
			    "%s/%s", CRON_TABS, names[k]), names[k], false,
			    false);
	}
	cron_next_runs(w, top, list, unread, flags);
	ucl_object_insert_key(top, list, "entry", 0, false);
	ucl_object_insert_key(top, vars, "variable", 0, false);
	if (ucl_array_size(unread) > 0)
		ucl_object_insert_key(top, unread, "unread", 0, false);
	else
		ucl_object_unref(unread);
	json = (char *)ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL) {
		rsp->error = "out of memory";
		return;
	}
	rsp->json = wstrdup(w, json);
	free(json);
	rsp->ok = true;
}

/* ---- The cron job: an entry of Arcana's added, deleted, replaced ---- */

/* A line of an entry as a job gives it: the schedule's fields, then
 * (sys) a user, then a command; NULL, or what is wrong. */
static const char *
cron_line_check(const char *line, bool sys)
{
	char		*copy, *p, *f[6];
	size_t		 n, want;
	const char	*why;

	if (line == NULL || line[0] == '\0')
		return ("a cron entry is a line: its schedule, then the user "
		    "and the command (a crontab's, the command)");
	if (!cron_one_line(line, CRON_LINE_MAX))
		return ("a cron entry is one line of printable characters, "
		    "1000 at most");
	if ((copy = strdup(line)) == NULL)
		return ("out of memory");
	p = copy + strspn(copy, " \t");
	want = *p == '@' ? 1 : 5;
	for (n = 0; n < want + (sys ? 1 : 0); n++) {
		f[n] = p;
		p += strcspn(p, " \t");
		if (*p == '\0') {
			n++;
			break;
		}
		*p++ = '\0';
		p += strspn(p, " \t");
	}
	why = NULL;
	if (!cron_schedule_ok(f, n < want ? n : want))
		why = "a cron entry's schedule is five fields (minute 0-59, "
		    "hour 0-23, day of the month 1-31, month 1-12 or jan-dec, "
		    "day of the week 0-7 or sun-sat; each *, a value, a range "
		    "a-b, a list, a /step), or @reboot, @yearly, @annually, "
		    "@monthly, @weekly, @daily, @midnight, @hourly, "
		    "@every_minute, @every_second, or @ and seconds";
	else if (sys && (n < want + 1 || !cron_user_ok(f[want])))
		why = "an entry of Arcana's file names the user it runs as "
		    "after its schedule, then its command";
	else if (*p == '\0' || n < want + (sys ? 1 : 0))
		why = "a cron entry runs a command, after its schedule";
	free(copy);
	return (why);
}

/* Is the verb a variable's (setvar, unsetvar)? */
static bool
cron_isvar(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "setvar") == 0 || strcmp(sp->verb,
	    "unsetvar") == 0);
}

/* A variable's name as a job gives it: letters, digits and _, not a
 * digit first; LOGNAME and USER cron sets itself. */
static bool
cron_varname_ok(const char *s, size_t len)
{
	size_t	i;

	if (len == 0 || len > 64 || isdigit((unsigned char)s[0]))
		return (false);
	for (i = 0; i < len; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_')
			return (false);
	return (!(len == 7 && strncmp(s, "LOGNAME", 7) == 0) && !(len == 4 &&
	    strncmp(s, "USER", 4) == 0));
}

/* Must a value be quoted to be read back as it is: none, blanks at an
 * end, a quote first? */
static bool
cron_quoted(const char *v)
{
	size_t	k = strlen(v);

	return (k == 0 || strchr(" \t\"'", v[0]) != NULL || v[k - 1] == ' ' ||
	    v[k - 1] == '\t');
}

/* setvar's NAME=value, unsetvar's NAME: NULL, or what is wrong. */
static const char *
cron_var_check(const char *text, bool set)
{
	const char	*eq;

	if (text == NULL)
		return ("a cron variable is NAME=value to set, NAME to unset");
	eq = strchr(text, '=');
	if (!cron_varname_ok(text, eq != NULL ? (size_t)(eq - text) :
	    strlen(text)))
		return ("a cron variable's name is letters, digits and _, 64 at "
		    "most, not a digit first; LOGNAME and USER are cron's own");
	if (!set)
		return (eq == NULL ? NULL : "a cron unsetvar takes the "
		    "variable's name alone");
	if (eq == NULL)
		return ("a cron setvar is NAME=value (MAILTO= and nothing after "
		    "it: no mail)");
	if (!cron_one_line(eq + 1, CRON_LINE_MAX))
		return ("a cron variable's value is one line of printable "
		    "characters, 1000 at most");
	if (cron_quoted(eq + 1) && strchr(eq + 1, '"') != NULL)
		return ("a cron variable's value with blanks at an end, or a "
		    "quote first, is written in double quotes: it cannot hold "
		    "one");
	return (NULL);
}

/* ---- run now: an entry's command, as cron would run it ---- */

static bool	cron_user_there(struct work *, const char *);

#define	CRON_RUN_SEC	300		/* a command run, at most */
#define	CRON_RUN_IN	4096		/* what its %'s give it to read */

enum cron_table {
	CT_INVALID,
	CT_SYSTEM,
	CT_USER
};

/* Only spool paths supply an owner. System tables name one per entry. */
static enum cron_table
cron_run_table(const char *path, const char **owner)
{
	const char	*b;
	size_t		 i, n;

	if (path == NULL)
		return (CT_INVALID);
	if (strcmp(path, CRON_SYSTAB) == 0)
		return (CT_SYSTEM);
	for (i = 0; i < nitems(cron_dirs); i++) {
		n = strlen(cron_dirs[i]);
		if (strncmp(path, cron_dirs[i], n) == 0 && path[n] == '/') {
			b = path + n + 1;
			return (b[0] != '\0' && b[0] != '.' && strchr(b, '/') ==
			    NULL ? CT_SYSTEM : CT_INVALID);
		}
	}
	n = strlen(CRON_TABS);
	if (strncmp(path, CRON_TABS, n) == 0 && path[n] == '/' &&
	    cron_user_ok(path + n + 1)) {
		if (owner != NULL)
			*owner = path + n + 1;
		return (CT_USER);
	}
	return (CT_INVALID);
}

/*
 * The run job: the entry at that file's line, read where the job works
 * (the host's files, or a jail's beneath its root; a crontab by crontab
 * -l -u), its command run now by the helper as its user, attached to
 * the jail when there is one, with the environment cron gives it (HOME,
 * LOGNAME, USER, SHELL, PATH, and the variables set above it in its
 * file), within CRON_RUN_SEC; what it says is the job's step's.
 */
static int
cron_run_job(struct work *w, const struct arc_job_spec *sp,
    const char **errp)
{
	struct execres	 res;
	struct centry	 e, expected;
	const char	*file, *text, *p, *nl, *vname, *vvalue, *user;
	const char	**words;
	char		*line;
	size_t		 nw, cap;
	long		 want, n;
	bool		 sys, had;
	int		 rc;

	file = sp->names.v[0];
	want = strtol(sp->names.v[1], NULL, 10);
	user = NULL;
	sys = cron_run_table(file, &user) == CT_SYSTEM;
	if (sys) {
		errno = 0;
		if ((text = cron_slurp(w, file)) == NULL) {
			*errp = wfmt(w, "%s%s%s: %s", file, w->jail != NULL ?
			    " in " : "", w->jail != NULL ? w->jail : "",
			    strerror(errno));
			return (-1);
		}
	} else {
		if (cron_tab_read(w, user, &text, &had, errp) != 0)
			return (-1);
		if (!had) {
			*errp = wfmt(w, "%s has no crontab", user);
			return (-1);
		}
	}
	cap = 16;
	words = wcalloc(w, cap + 4, sizeof(*words));
	nw = 1;				/* words[0]: the user, below */
	e.command = NULL;
	for (p = text, n = 1; *p != '\0' && n <= want; p = nl != NULL ? nl + 1 :
	    p + strlen(p), n++) {
		nl = strchr(p, '\n');
		line = wstrndup(w, p, nl != NULL ? (size_t)(nl - p) :
		    strlen(p));
		if (n < want) {
			/* The variables set above it, as cron reads them. */
			if (cron_kind(line) == CL_VAR && cron_var(w, line,
			    &vname, &vvalue)) {
				if (nw + 2 >= cap) {
					const char	**nv;

					nv = wcalloc(w, cap * 2 + 4, sizeof(*nv));
					memcpy(nv, words, nw * sizeof(*nv));
					words = nv;
					cap *= 2;
				}
				words[nw++] = wfmt(w, "%s=%s", vname, vvalue);
			}
			continue;
		}
		if (cron_kind(line) != CL_ENTRY || cron_split(w, line, sys,
		    &e) != 0)
			e.command = NULL;
	}
	if (e.command == NULL) {
		*errp = wfmt(w, "%s has no entry at line %ld%s%s: read the "
		    "entries again", file, want, w->jail != NULL ? " in " : "",
		    w->jail != NULL ? w->jail : "");
		return (-1);
	}
	if (sp->text != NULL &&
	    (cron_split(w, sp->text, sys, &expected) != 0 ||
	    strcmp(expected.schedule, e.schedule) != 0 ||
	    (sys && strcmp(expected.user, e.user) != 0) ||
	    strcmp(expected.command, e.command) != 0)) {
		*errp = wfmt(w, "%s line %ld has changed. Read the cron "
		    "entries again", file, want);
		return (-1);
	}
	words[0] = sys ? e.user : user;
	if (!cron_user_there(w, words[0])) {
		*errp = wfmt(w, "no user %s%s%s: an entry runs as a user of "
		    "passwd(5)", words[0], w->jail != NULL ? " in the jail " :
		    "", w->jail != NULL ? w->jail : "");
		return (-1);
	}
	words[nw++] = "--";
	words[nw++] = e.command;
	exec_set_limit(CRON_RUN_SEC);
	rc = run_exec(w, helper_argv(w, "cron-run", nw, words), &res);
	if (rc != 0 || res.status != 0) {
		*errp = wtext(w, exec_error(w, &res, wfmt(w, "%s's command",
		    words[0])));
		return (-1);
	}
	return (0);
}

/*
 * The helper's side of a run, attached to the jail when there is one:
 * "cron-run user [NAME=value ...] -- command".  As cron(8) runs an
 * entry (do_command.c): the user's groups, gid and uid, the
 * environment it gives (HOME, LOGNAME, USER, SHELL /bin/sh, PATH
 * _PATH_DEFPATH, then the file's variables), in the user's home, the
 * command by SHELL -c, its first unescaped % ending it and what follows
 * its standard input, each further % a newline.
 */
int
cron_run_helper(int argc, char **argv)
{
	struct passwd	*pw;
	const char	*command, *home, *shell;
	char		*cmd, *in, *p, *q, **env;
	size_t		 ne, nin;
	int		 i, k, fd[2];
	bool		 escaped, newline, mail, quiet;

	if (argc < 4 || strcmp(argv[0], "cron-run") != 0)
		return (2);
	if ((pw = getpwnam(argv[1])) == NULL) {
		fprintf(stderr, "no user %s\n", argv[1]);
		return (1);
	}
	for (k = 2; k < argc && strcmp(argv[k], "--") != 0; k++)
		;
	if (k + 1 >= argc)
		return (2);
	command = argv[k + 1];
	mail = quiet = false;
	while (*command == '-') {
		if (command[1] == 'n' && !mail)
			mail = true;
		else if (command[1] == 'q' && !quiet)
			quiet = true;
		else
			return (2);
		if (command[2] != ' ' && command[2] != '\t')
			return (2);
		command += 2 + strspn(command + 2, " \t");
	}
	if (*command == '\0')
		return (2);
	/* The command, and what its %'s give it to read. */
	/* Reserve a byte for the newline appended to percent input. */
	if ((cmd = malloc(strlen(command) + 2)) == NULL)
		return (1);
	strcpy(cmd, command);
	in = NULL;
	for (p = q = cmd; *p != '\0'; p++) {
		if (*p == '\\' && (p[1] == '%' || p[1] == '\\')) {
			*q++ = *++p;
		} else if (*p == '%') {
			*q = '\0';
			in = p + 1;
			break;
		} else
			*q++ = *p;
	}
	if (in == NULL)
		*q = '\0';
	nin = 0;
	if (in != NULL) {
		escaped = newline = false;
		for (p = q = in; *p != '\0'; p++) {
			if (escaped && *p != '%')
				*q++ = '\\';
			if (*p != '\\') {
				*q++ = !escaped && *p == '%' ? '\n' : *p;
				newline = q[-1] != '\n';
			}
			escaped = *p == '\\';
		}
		if (escaped)
			*q++ = '\\';
		if (newline)
			*q++ = '\n';
		*q = '\0';
		if ((nin = (size_t)(q - in)) > CRON_RUN_IN) {
			fprintf(stderr, "its input after %% is longer than %d "
			    "bytes\n", CRON_RUN_IN);
			return (1);
		}
	}
	/* As the user: root's run as any; another runs as itself alone. */
	if (getuid() != pw->pw_uid) {
		if (setgid(pw->pw_gid) != 0 || initgroups(pw->pw_name,
		    pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0) {
			fprintf(stderr, "cannot become %s: %s\n", pw->pw_name,
			    strerror(errno));
			return (1);
		}
	}
	ne = 0;
	if ((env = calloc((size_t)(k - 2) + 7, sizeof(*env))) == NULL)
		return (1);
	if (asprintf(&env[ne++], "HOME=%s", pw->pw_dir) == -1 ||
	    asprintf(&env[ne++], "LOGNAME=%s", pw->pw_name) == -1 ||
	    asprintf(&env[ne++], "USER=%s", pw->pw_name) == -1 ||
	    asprintf(&env[ne++], "SHELL=%s", _PATH_BSHELL) == -1 ||
	    asprintf(&env[ne++], "PATH=%s", _PATH_DEFPATH) == -1)
		return (1);
	home = pw->pw_dir;
	shell = _PATH_BSHELL;
	/* The file's own, in its order, over cron's. */
	for (i = 2; i < k; i++) {
		size_t	 l, j;

		if ((p = strchr(argv[i], '=')) == NULL ||
		    strncmp(argv[i], "LOGNAME=", 8) == 0 ||
		    strncmp(argv[i], "USER=", 5) == 0)
			continue;
		l = (size_t)(p - argv[i]) + 1;
		for (j = 0; j < ne && strncmp(env[j], argv[i], l) != 0; j++)
			;
		env[j] = argv[i];
		if (j == ne)
			ne++;
		if (strncmp(argv[i], "HOME=", 5) == 0)
			home = argv[i][5] != '\0' ? argv[i] + 5 : pw->pw_dir;
		if (strncmp(argv[i], "SHELL=", 6) == 0)
			shell = argv[i] + 6;
	}
	env[ne] = NULL;
	if (chdir(home) != 0 && chdir("/") != 0)
		return (1);
	if (nin > 0) {
		if (pipe(fd) != 0)
			return (1);
		/* Small, so that the pipe holds it before the command runs. */
		(void)write(fd[1], in, nin);
		close(fd[1]);
		dup2(fd[0], STDIN_FILENO);
		close(fd[0]);
	}
	execle(shell, shell, "-c", cmd, (char *)NULL, env);
	fprintf(stderr, "%s: %s\n", shell, strerror(errno));
	return (127);
}

const char *
cron_check(const struct arc_job_spec *sp)
{
	const char	*why;
	bool		 sys;

	if (sp->verb == NULL || (strcmp(sp->verb, "add") != 0 &&
	    strcmp(sp->verb, "delete") != 0 && strcmp(sp->verb, "replace") !=
	    0 && strcmp(sp->verb, "run") != 0 && !cron_isvar(sp)))
		return ("a cron job's verb is add, delete, replace, setvar, "
		    "unsetvar or run");
	if (sp->jail != NULL && sp->jail[0] != '\0' && !valid_jail(sp->jail))
		return ("invalid jail name");
	/* run: an entry as the read lists it, by its file and line. */
	if (strcmp(sp->verb, "run") == 0) {
		if (sp->safe)
			return ("a command run is not taken back: not in safe "
			    "mode");
		if (sp->names.n != 2 ||
		    cron_run_table(sp->names.v[0], NULL) == CT_INVALID ||
		    sp->names.v[1][0] == '\0' || strlen(sp->names.v[1]) > 6 ||
		    strspn(sp->names.v[1], "0123456789") !=
		    strlen(sp->names.v[1]))
			return ("a cron run names an entry as the read lists it: "
			    "its file (/etc/crontab, a cron.d file, "
			    "/var/cron/tabs/<user>) and its line");
		if (sp->text != NULL && (sp->text[0] == '\0' ||
		    strpbrk(sp->text, "\r\n") != NULL))
			return ("the expected cron entry is a single line");
		return (NULL);
	}
	if (sp->text == NULL)
		return ("a cron add, delete, replace, setvar or unsetvar takes "
		    "its line or variable as text");
	sys = sp->user == NULL || sp->user[0] == '\0';
	if (!sys && !cron_user_ok(sp->user))
		return ("a crontab's user is a name of passwd(5): letters, "
		    "digits, ., _ and -");
	if (cron_isvar(sp)) {
		if ((why = cron_var_check(sp->text, strcmp(sp->verb,
		    "setvar") == 0)) != NULL)
			return (why);
		if (sp->names.n != 0 || (sp->description != NULL &&
		    sp->description[0] != '\0'))
			return ("a cron setvar or unsetvar takes its variable as "
			    "text, and no args nor comment");
		return (NULL);
	}
	if ((why = cron_line_check(sp->text, sys)) != NULL)
		return (why);
	if (strcmp(sp->verb, "replace") == 0) {
		if (sp->names.n != 1)
			return ("a cron replace names the line it replaces, as "
			    "its one arg");
		if ((why = cron_line_check(sp->names.v[0], sys)) != NULL)
			return (why);
	} else if (sp->names.n != 0)
		return ("a cron add or delete takes its line as text, and no "
		    "args");
	if (sp->description != NULL && (strcmp(sp->verb, "delete") == 0 ||
	    !cron_one_line(sp->description, CRON_NOTE_MAX) ||
	    strchr(sp->description, '\n') != NULL))
		return ("a cron entry's comment is one line, 200 characters at "
		    "most, given to add and replace");
	return (NULL);
}

char *
cron_title(const struct arc_job_spec *sp)
{
	char	*t;

	if (strcmp(sp->verb, "run") == 0) {
		if (asprintf(&t, "cron run: %s, line %s", sp->names.n > 0 ?
		    sp->names.v[0] : "?", sp->names.n > 1 ? sp->names.v[1] :
		    "?") == -1)
			return (NULL);
		return (t);
	}
	if (asprintf(&t, "cron %s: %s%s%s", sp->verb, sp->text,
	    sp->user != NULL && sp->user[0] != '\0' ? ", crontab of " : "",
	    sp->user != NULL && sp->user[0] != '\0' ? sp->user : "") == -1)
		return (NULL);
	return (t);
}

/* Does passwd(5) of the host, or the jail's own, have user? */
static bool
cron_user_there(struct work *w, const char *user)
{
	const char	*p, *nl;
	char		*text;
	size_t		 len;

	if ((text = cron_slurp(w, "/etc/passwd")) == NULL)
		return (false);
	len = strlen(user);
	for (p = text; *p != '\0'; p = nl != NULL ? nl + 1 : p + strlen(p)) {
		nl = strchr(p, '\n');
		if (strncmp(p, user, len) == 0 && p[len] == ':')
			return (true);
	}
	return (false);
}

/* Two lines of an entry the same: the same words, whatever blanks are
 * between them. */
static bool
cron_same(const char *a, const char *b)
{

	for (;;) {
		a += strspn(a, " \t\r");
		b += strspn(b, " \t\r");
		if (*a == '\0' || *b == '\0')
			return (*a == *b);
		while (*a != '\0' && *a == *b && strchr(" \t\r", *a) == NULL) {
			a++;
			b++;
		}
		if ((*a == '\0' || strchr(" \t\r", *a) != NULL) && (*b ==
		    '\0' || strchr(" \t\r", *b) != NULL))
			continue;
		return (false);
	}
}

/* Lines of a text: v[0 .. n-1], each without its newline. */
struct clines {
	char	**v;
	size_t	  n, cap;
};

static void
cl_add(struct work *w, struct clines *l, const char *s)
{

	l->v = wgrow(w, l->v, l->n, &l->cap, sizeof(*l->v));
	l->v[l->n++] = wstrdup(w, s);
}

static void
cl_split(struct work *w, struct clines *l, const char *text)
{
	const char	*p, *nl;

	memset(l, 0, sizeof(*l));
	for (p = text; p != NULL && *p != '\0'; p = nl != NULL ? nl + 1 :
	    p + strlen(p)) {
		nl = strchr(p, '\n');
		cl_add(w, l, wstrndup(w, p, nl != NULL ? (size_t)(nl - p) :
		    strlen(p)));
	}
}

static char *
cl_join(struct work *w, const struct clines *l)
{
	char	*s;
	size_t	 i, len;

	for (i = 0, len = 1; i < l->n; i++)
		len += strlen(l->v[i]) + 1;
	s = wmalloc(w, len);
	s[0] = '\0';
	for (i = 0, len = 0; i < l->n; i++) {
		memcpy(s + len, l->v[i], strlen(l->v[i]));
		len += strlen(l->v[i]);
		s[len++] = '\n';
	}
	s[len] = '\0';
	return (s);
}

/* Lines from at, n of them, out; the rest after them moved up. */
static void
cl_cut(struct clines *l, size_t at, size_t n)
{

	memmove(&l->v[at], &l->v[at + n], (l->n - at - n) * sizeof(*l->v));
	l->n -= n;
}

/* A line put at at, those from it moved down. */
static void
cl_put(struct work *w, struct clines *l, size_t at, const char *s)
{

	cl_add(w, l, s);
	memmove(&l->v[at + 1], &l->v[at], (l->n - 1 - at) * sizeof(*l->v));
	l->v[at] = wstrdup(w, s);
}

/* The entry's line in l from lo to hi (not hi), or -1. */
static ssize_t
cl_find(const struct clines *l, size_t lo, size_t hi, const char *line)
{
	size_t	i;

	for (i = lo; i < hi; i++)
		if (cron_kind(l->v[i]) == CL_ENTRY && cron_same(l->v[i], line))
			return ((ssize_t)i);
	return (-1);
}

/* Is l's line i a variable named name (len bytes)? */
static bool
cl_isvar(struct work *w, const struct clines *l, size_t i, const char *name,
    size_t len)
{
	const char	*n, *v;

	return (cron_kind(l->v[i]) == CL_VAR && cron_var(w, l->v[i], &n, &v) &&
	    strlen(n) == len && strncmp(n, name, len) == 0);
}

/* Is the variable set in l's lines lo to hi? */
static bool
cl_hasvar(struct work *w, const struct clines *l, size_t lo, size_t hi,
    const char *name, size_t len)
{
	size_t	i;

	for (i = lo; i < hi; i++)
		if (cl_isvar(w, l, i, name, len))
			return (true);
	return (false);
}

/*
 * A variable set or unset in l's lines lo to hi (Arcana's): its lines
 * there taken away, and set, written at the top of them, after the
 * variables already there, so that it is the environment of each entry
 * below.  *hip moved.  0, or -1 and *errp.
 */
static int
cron_var_edit(struct work *w, const struct arc_job_spec *sp,
    struct clines *l, size_t lo, size_t *hip, const char *where,
    const char **errp)
{
	const char	*eq;
	size_t		 hi = *hip, i, len;
	bool		 had;

	eq = strchr(sp->text, '=');
	len = eq != NULL ? (size_t)(eq - sp->text) : strlen(sp->text);
	had = false;
	for (i = lo; i < hi; ) {
		if (cl_isvar(w, l, i, sp->text, len)) {
			cl_cut(l, i, 1);
			hi--;
			had = true;
		} else
			i++;
	}
	if (strcmp(sp->verb, "unsetvar") == 0) {
		if (!had) {
			*errp = wfmt(w, "%s sets no %.*s", where, (int)len,
			    sp->text);
			return (-1);
		}
		*hip = hi;
		return (0);
	}
	for (i = lo; i < hi && cron_kind(l->v[i]) == CL_VAR; i++)
		;
	cl_put(w, l, i, cron_quoted(eq + 1) ? wfmt(w, "%.*s=\"%s\"", (int)len,
	    sp->text, eq + 1) : sp->text);
	*hip = hi + 1;
	return (0);
}

/*
 * The change made in l's lines lo to hi (Arcana's), at end of them a new
 * entry: an add, a delete (the comment just above taken too), a replace
 * (the old's comment with it, the new's in its place).  *hip moved.
 * 0, or -1 and *errp.
 */
static int
cron_edit(struct work *w, const struct arc_job_spec *sp, struct clines *l,
    size_t lo, size_t *hip, const char *where, const char **errp)
{
	const char	*line;
	ssize_t		 at;
	size_t		 hi = *hip, i;

	if (cron_isvar(sp))
		return (cron_var_edit(w, sp, l, lo, hip, where, errp));
	line = sp->text + strspn(sp->text, " \t");
	if (strcmp(sp->verb, "add") == 0) {
		if (cl_find(l, lo, hi, line) >= 0) {
			*errp = wfmt(w, "%s has that entry already", where);
			return (-1);
		}
		i = hi;
		if (sp->description != NULL && sp->description[0] != '\0')
			cl_put(w, l, i++, wfmt(w, "# %s", sp->description));
		cl_put(w, l, i++, line);
		*hip = i;
		return (0);
	}
	if ((at = cl_find(l, lo, hi, strcmp(sp->verb, "replace") == 0 ?
	    sp->names.v[0] : line)) < 0) {
		*errp = wfmt(w, "%s has no entry %s", where, strcmp(sp->verb,
		    "replace") == 0 ? sp->names.v[0] : line);
		return (-1);
	}
	if (strcmp(sp->verb, "replace") == 0 && strcmp(sp->names.v[0],
	    line) != 0 && cl_find(l, lo, hi, line) >= 0) {
		*errp = wfmt(w, "%s has that entry already", where);
		return (-1);
	}
	/* Its comment with it: the line just above, one of the entry's. */
	if ((size_t)at > lo && cron_kind(l->v[at - 1]) == CL_COMMENT &&
	    !cron_ours(l->v[at - 1])) {
		cl_cut(l, (size_t)at - 1, 2);
		at--;
		hi -= 2;
	} else {
		cl_cut(l, (size_t)at, 1);
		hi--;
	}
	if (strcmp(sp->verb, "replace") == 0) {
		i = (size_t)at;
		if (sp->description != NULL && sp->description[0] != '\0') {
			cl_put(w, l, i++, wfmt(w, "# %s", sp->description));
			hi++;
		}
		cl_put(w, l, i, line);
		hi++;
	}
	*hip = hi;
	return (0);
}

/* The line's user, of the system format: the word after its schedule. */
static const char *
cron_line_user(struct work *w, const char *line)
{
	struct centry	e;

	if (cron_split(w, line, true, &e) != 0)
		return (NULL);
	return (e.user);
}

/* Arcana's file changed: written whole beneath the jail's root where it
 * works in one, its directory made where it is not. */
static int
cron_file_job(struct work *w, const struct arc_job_spec *sp,
    struct cron_was *was, const char **errp)
{
	struct clines	 l;
	struct stat	 sb;
	const char	*path, *user, *before, *text;
	size_t		 lo, hi;
	mode_t		 mode;
	int		 step;

	user = cron_isvar(sp) ? "" : cron_line_user(w, sp->text);
	if (!cron_isvar(sp) && (user == NULL || !cron_user_there(w, user))) {
		*errp = wfmt(w, "no user %s%s%s: an entry runs as a user of "
		    "passwd(5)", user != NULL ? user : "", w->jail != NULL ?
		    " in the jail " : "", w->jail != NULL ? w->jail : "");
		return (-1);
	}
	path = rooted(w, CRON_FILE);
	before = cron_file_read(w, path, &sb);
	if (before == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s%s%s: %s", CRON_FILE, w->jail != NULL ?
		    " in " : "", w->jail != NULL ? w->jail : "",
		    strerror(errno));
		return (-1);
	}
	mode = before != NULL ? sb.st_mode & ALLPERMS : 0644;
	cl_split(w, &l, before != NULL && before[0] != '\0' ?
	    before : CRON_HEAD);
	/* Its head left first. */
	for (lo = 0; lo < l.n && cron_kind(l.v[lo]) == CL_COMMENT &&
	    cron_ours(l.v[lo]); lo++)
		;
	hi = l.n;
	if (cron_edit(w, sp, &l, lo, &hi, "Arcana's cron file", errp) != 0)
		return (-1);
	text = cl_join(w, &l);
	if (strlen(text) > CRON_TEXT_MAX) {
		*errp = wfmt(w, "%s would be too large", path);
		return (-1);
	}
	step = step_begin(w, STEP_FILE, "write", "%s%s%s", CRON_FILE,
	    w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail : "");
	if (work_dry(w, step))
		return (0);
	if (scope_mkdirs(w, rooted(w, "/usr/local/etc/cron.d")) != 0 ||
	    scope_replace(w, path, text, strlen(text), mode, NULL) != 0) {
		*errp = wfmt(w, "%s%s%s: %s", CRON_FILE, w->jail != NULL ?
		    " in " : "", w->jail != NULL ? w->jail : "",
		    strerror(errno));
		step_end(w, step, false, "%s", strerror(errno));
		return (-1);
	}
	if (was != NULL) {
		was->before = before;
		was->after = text;
		was->mode = mode;
		was->attempted = true;
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* A user's crontab changed between Arcana's markers, by crontab(1). */
static int
cron_tab_job(struct work *w, const struct arc_job_spec *sp,
    struct cron_was *was, const char **errp)
{
	struct clines	 l;
	const char	*text, *line, *next;
	ssize_t		 b, e;
	size_t		 i, hi;
	bool		 had;

	if (!cron_user_there(w, sp->user)) {
		*errp = wfmt(w, "no user %s%s%s: a crontab is a user's of "
		    "passwd(5)", sp->user, w->jail != NULL ? " in the jail " :
		    "", w->jail != NULL ? w->jail : "");
		return (-1);
	}
	if (cron_tab_read(w, sp->user, &text, &had, errp) != 0)
		return (-1);
	cl_split(w, &l, text);
	b = e = -1;
	for (i = 0; i < l.n; i++) {
		line = l.v[i] + strspn(l.v[i], " \t");
		if (b < 0 && strncmp(line, CRON_BEGIN, strlen(CRON_BEGIN)) == 0)
			b = (ssize_t)i;
		else if (b >= 0 && e < 0 && strncmp(line, CRON_END,
		    strlen(CRON_END)) == 0)
			e = (ssize_t)i;
	}
	if (b >= 0 && e < 0) {
		*errp = wfmt(w, "%s's crontab has Arcana's first marker and "
		    "not its last: crontab -e -u %s to mend it", sp->user,
		    sp->user);
		return (-1);
	}
	/* Not Arcana's: the user's own, outside the markers. */
	if (strcmp(sp->verb, "unsetvar") == 0 && (b < 0 || !cl_hasvar(w, &l,
	    (size_t)b, (size_t)e, sp->text, strlen(sp->text))) &&
	    cl_hasvar(w, &l, 0, l.n, sp->text, strlen(sp->text))) {
		*errp = wfmt(w, "%s of %s's crontab is not Arcana's: it is "
		    "outside Arcana's markers, the user's own (crontab -e -u "
		    "%s)", sp->text, sp->user, sp->user);
		return (-1);
	}
	if (strcmp(sp->verb, "add") != 0 && !cron_isvar(sp)) {
		line = strcmp(sp->verb, "replace") == 0 ? sp->names.v[0] :
		    sp->text;
		if ((b < 0 || cl_find(&l, (size_t)b, (size_t)e, line) < 0) &&
		    (cl_find(&l, 0, b >= 0 ? (size_t)b : l.n, line) >= 0 ||
		    (e >= 0 && cl_find(&l, (size_t)e, l.n, line) >= 0))) {
			*errp = wfmt(w, "that entry of %s's crontab is not "
			    "Arcana's: it is outside Arcana's markers, the "
			    "user's own (crontab -e -u %s)", sp->user,
			    sp->user);
			return (-1);
		}
	}
	if (b < 0) {
		/* Arcana's markers, at the end. */
		if (l.n > 0 && cron_kind(l.v[l.n - 1]) != CL_BLANK)
			cl_add(w, &l, "");
		b = (ssize_t)l.n;
		cl_add(w, &l, CRON_BEGIN_LINE);
		cl_add(w, &l, CRON_END);
		e = b + 1;
	}
	hi = (size_t)e;
	if (cron_edit(w, sp, &l, (size_t)b + 1, &hi, wfmt(w, "%s's crontab",
	    sp->user), errp) != 0)
		return (-1);
	/* Nothing of Arcana's left: its markers too. */
	if (hi == (size_t)b + 1) {
		cl_cut(&l, (size_t)b, 2);
		if (b > 0 && (size_t)b == l.n && cron_kind(l.v[b - 1]) ==
		    CL_BLANK)
			cl_cut(&l, (size_t)b - 1, 1);
	}
	next = cl_join(w, &l);
	if (next[strspn(next, " \t\r\n")] == '\0')
		next = NULL;
	if (was != NULL) {
		was->before = had ? text : NULL;
		was->after = next;
		was->attempted = true;
	}
	return (cron_tab_write(w, sp->user, next, errp));
}

int
do_cron_job(struct work *w, const struct arc_job_spec *sp,
    struct cron_was *was, const char **errp)
{

	if ((*errp = cron_check(sp)) != NULL)
		return (-1);
	if (strcmp(sp->verb, "run") == 0)
		return (cron_run_job(w, sp, errp));
	if (sp->user == NULL || sp->user[0] == '\0')
		return (cron_file_job(w, sp, was, errp));
	return (cron_tab_job(w, sp, was, errp));
}

static bool
cron_text_equal(const char *a, const char *b)
{

	return (a == b || (a != NULL && b != NULL && strcmp(a, b) == 0));
}

/* Cron rereads its managed file after the original contents are restored. */
static int
cron_file_undo(struct work *w, const struct cron_was *was, const char **errp)
{
	struct stat	 sb;
	const char	*path, *current;
	int		 error, step, rc;

	path = rooted(w, CRON_FILE);
	current = cron_file_read(w, path, &sb);
	if (current == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	if (current != NULL && (sb.st_mode & ALLPERMS) != was->mode)
		goto changed;
	if (cron_text_equal(current, was->before))
		return (0);
	if (!cron_text_equal(current, was->after))
		goto changed;
	step = step_begin(w, STEP_FILE, was->before != NULL ? "write" :
	    "remove", "%s, as it was", path);
	if (work_dry(w, step))
		return (0);
	rc = was->before != NULL ? scope_replace(w, path, was->before,
	    strlen(was->before), was->mode, NULL) : scope_unlink(w, path);
	if (rc == 0 || (was->before == NULL && errno == ENOENT)) {
		step_end(w, step, true, NULL);
		return (0);
	}
	error = errno;
	*errp = wfmt(w, "%s: %s", path, strerror(error));
	step_end(w, step, false, "%s", *errp);
	undo_report(path, error, *errp);
	return (-1);
changed:
	*errp = wfmt(w, "%s changed since the safe cron edit", path);
	return (-1);
}

struct cron_region {
	const char	*begin, *end;
};

/* Find at most one complete Arcana block, including both markers. */
static bool
cron_tab_region(const char *text, struct cron_region *region)
{
	const char	*line, *next, *mark;

	memset(region, 0, sizeof(*region));
	for (line = text; line != NULL && *line != '\0'; line = next) {
		next = line + strcspn(line, "\n");
		if (*next == '\n')
			next++;
		mark = line + strspn(line, " \t");
		if (strncmp(mark, CRON_BEGIN, strlen(CRON_BEGIN)) == 0) {
			if (region->begin != NULL)
				return (false);
			region->begin = line;
		} else if (strncmp(mark, CRON_END, strlen(CRON_END)) == 0) {
			if (region->begin == NULL || region->end != NULL)
				return (false);
			region->end = next;
		}
	}
	return (region->begin == NULL || region->end != NULL);
}

static bool
cron_region_equal(const struct cron_region *a, const struct cron_region *b)
{
	size_t	len;

	if (a->begin == NULL || b->begin == NULL)
		return (a->begin == b->begin);
	len = (size_t)(a->end - a->begin);
	return ((size_t)(b->end - b->begin) == len &&
	    memcmp(a->begin, b->begin, len) == 0);
}

/* Keep the user's surrounding lines if the installed block is intact. */
static bool
cron_tab_merge(struct work *w, const struct cron_was *was, const char *text,
    const char **restored)
{
	struct cron_region	before, after, current;

	if (!cron_tab_region(text, &current) ||
	    !cron_tab_region(was->before, &before))
		return (false);
	if (cron_region_equal(&current, &before)) {
		*restored = text;
		return (true);
	}
	if (!cron_tab_region(was->after, &after) || after.begin == NULL ||
	    !cron_region_equal(&current, &after))
		return (false);
	*restored = wfmt(w, "%.*s%.*s%s", (int)(current.begin - text), text,
	    before.begin != NULL ? (int)(before.end - before.begin) : 0,
	    before.begin != NULL ? before.begin : "", current.end);
	return (true);
}

int
cron_undo(struct work *w, const struct arc_job_spec *sp,
    const struct cron_was *was, const char **errp)
{
	struct jinfo	 ji;
	const char	*current, *restored;
	bool		 had;

	if (!was->attempted)
		return (0);
	if (w->jail != NULL && (jail_named(w, w->jail, &ji) < 0 ||
	    ji.jid != w->jid || strcmp(ji.path, w->jroot) != 0)) {
		*errp = wfmt(w, "jail %s changed during the safe cron job",
		    w->jail);
		return (-1);
	}
	if (sp->user == NULL || sp->user[0] == '\0')
		return (cron_file_undo(w, was, errp));
	if (cron_tab_read(w, sp->user, &current, &had, errp) != 0)
		return (-1);
	if (!had)
		current = NULL;
	if (cron_text_equal(current, was->before))
		return (0);
	if (cron_text_equal(current, was->after))
		return (cron_tab_write(w, sp->user, was->before, errp));
	if (!cron_tab_merge(w, was, current, &restored)) {
		*errp = wfmt(w, "%s's crontab changed since the safe cron edit",
		    sp->user);
		return (-1);
	}
	if (restored == current)
		return (0);
	return (cron_tab_write(w, sp->user, restored, errp));
}
