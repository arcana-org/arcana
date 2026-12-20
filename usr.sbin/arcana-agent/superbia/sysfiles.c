/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The system's own configuration files, a fixed table of them: each
 * read whole and written whole by a sysfile job, whose verb names the
 * entry (no other path can be written this way), then the daemon that
 * reads it told (reload or restart).  devfs.rules(5), devd.conf(5) (a
 * file of Arcana's own beside the system's), syslog.conf(5),
 * newsyslog.conf(5), periodic.conf(5), audit_control(5), audit_user(5),
 * krb5.conf(5), ipsec.conf for setkey(8), rctl.conf(5) and a
 * loader.conf.d file for the boot's tunables (loader.conf(5) itself,
 * entry loader.conf, with the system's config files, cfgfiles.c; a
 * read of the other's name finds none).  Read with what shows
 * each at work (the system operation; ipsec.conf's, the SPD read by
 * PF_KEY in the agent's own process, invidia/pfkey.c, whose each policy
 * it is told), with the host's NTP peers,
 * Linux compatibility, securelevel, MAC modules, GEOM's tree, GELI's
 * providers, periodic's variables and service jails.
 *
 * A jail's own daemons' files too, by the job's jail and the read's:
 * syslog.conf, newsyslog.conf, periodic.conf (and periodic's variables),
 * krb5.conf and dma's; ipsec.conf in a jail with a network of its own
 * (rc.d/ipsec is nojailvnet).  Read and written beneath the jail's root
 * and never through a link out of it (scope.c), sysrc run in it (-j),
 * its daemon told there by its own service(8), through jexec(8).  The
 * rest is the host's by its nature, refused for a jail with why: devfs's
 * rules, devd, auditd, rctl, the loader's tunables and securelevel at
 * boot.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <ctype.h>
#include <dirent.h>
#include <grp.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ucl.h>

#include "agent.h"

static ucl_object_t	*dma_json(struct work *);

/* Whose a file of the table can be: the host's alone, any jail's too, or
 * a jail's with a network of its own too. */
#define	SF_HOST		0
#define	SF_JAIL		1
#define	SF_VNET		2

#define	TEXT_MAX	(256 * 1024)

static const struct sysfile {
	const char	*name;
	const char	*path;
	mode_t		 mode;
	const char	*service;	/* told after a write, or NULL */
	uint8_t		 action;	/* reload or restart */
	const char	*shows;		/* a tool and its words, or NULL */
	int		 inmode;	/* 0 always; 1 Arcana's files, 2 the
					 * system's (config-files) */
	const char	*(*showfn)(struct work *);	/* or the agent's own */
	uint8_t		 where;		/* SF_HOST, SF_JAIL, SF_VNET */
	const char	*why;		/* why a jail has it not */
} files[] = {
	{ "devfs.rules", "/etc/devfs.rules", 0644, "devfs",
	    ARC_SERVICE_ACTION_RESTART, "devfs rule showsets", 0, NULL, SF_HOST,
	    "devfs's rules are the host's: a jail's /dev is the rule set its "
	    "jail.conf names (devfs_ruleset)" },
	{ "devd", "/usr/local/etc/devd/arcana.conf", 0644, "devd",
	    ARC_SERVICE_ACTION_RESTART, NULL, 0, NULL, SF_HOST,
	    "devd(8) is the host's: a jail has no devices' events" },
	{ "syslog.conf", "/etc/syslog.conf", 0644, "syslogd",
	    ARC_SERVICE_ACTION_RELOAD, NULL, 0, NULL, SF_JAIL, NULL },
	{ "newsyslog.conf", "/etc/newsyslog.conf", 0644, NULL, 0, NULL, 0,
	    NULL, SF_JAIL, NULL },
	{ "periodic.conf", "/etc/periodic.conf", 0644, NULL, 0, NULL, 0,
	    NULL, SF_JAIL, NULL },
	{ "audit_control", "/etc/security/audit_control", 0600, "auditd",
	    ARC_SERVICE_ACTION_RESTART, NULL, 0, NULL, SF_HOST,
	    "auditd(8) is the host's: audit(4) records the jails' processes "
	    "with the host's" },
	{ "audit_user", "/etc/security/audit_user", 0600, "auditd",
	    ARC_SERVICE_ACTION_RESTART, NULL, 0, NULL, SF_HOST,
	    "auditd(8) is the host's: audit(4) records the jails' processes "
	    "with the host's" },
	{ "krb5.conf", "/etc/krb5.conf", 0644, NULL, 0, NULL, 0, NULL,
	    SF_JAIL, NULL },
	{ "ipsec.conf", "/etc/ipsec.conf", 0600, "ipsec",
	    ARC_SERVICE_ACTION_RESTART, NULL, 0, pfkey_spd_text, SF_VNET,
	    "a jail without a network of its own has the host's IPsec" },
	{ "rctl.conf", "/etc/rctl.conf", 0644, "rctl",
	    ARC_SERVICE_ACTION_RESTART, "rctl", 0, NULL, SF_HOST,
	    "rctl(8)'s rules are the host's kernel's: a jail is limited from "
	    "the host (subject jail)" },
	{ "loader.conf.d", "/boot/loader.conf.d/arcana.conf", 0644, NULL, 0,
	    NULL, 1, NULL, SF_HOST, "the loader's tunables are the host's "
	    "boot's" },
	{ "loader.conf", "/boot/loader.conf", 0644, NULL, 0, NULL, 2,
	    NULL, SF_HOST, "the loader's tunables are the host's boot's" },
};

/* Whether the entry is the host's, by its config-files. */
static bool
in_mode(const struct sysfile *f)
{

	return (f->inmode == 0 || f->inmode == (cf_system() ? 2 : 1));
}

/* A file where it is: the host's (under -r's root), or a jail's own
 * path, which scope.c opens beneath the jail's root. */
static const char *
rooted(struct work *w, const char *path)
{

	if (w->jail != NULL)
		return (path);
	return (opts.root != NULL ? wfmt(w, "%s%s", opts.root, path) : path);
}

/* Whether the jail w works in may have f: a jail's own daemon's file;
 * NULL, or why not. */
static const char *
jail_may(struct work *w, const struct sysfile *f)
{
	struct jinfo	ji;

	if (w->jail == NULL || f->where == SF_JAIL)
		return (NULL);
	if (f->where == SF_VNET && jail_named(w, w->jail, &ji) >= 0 &&
	    ji.vnet)
		return (NULL);
	return (wfmt(w, "%s is not the jail %s's: %s", f->name, w->jail,
	    f->why));
}

/* A service's state, of the host or of the jail w works in: there, its
 * own service(8) asked through jexec, rc.subr's own answers. */
static void
svc_state(struct work *w, const char *svc, bool *running, bool *enabled)
{
	struct execres	 res;
	char		*argv[4];

	if (w->jail == NULL) {
		service_state(w, svc, running, enabled);
		return;
	}
	argv[0] = (char *)(uintptr_t)opts.service_bin;
	argv[1] = (char *)(uintptr_t)svc;
	argv[2] = (char *)(uintptr_t)"onestatus";
	argv[3] = NULL;
	*running = run_read(w, scope_jexec(w, argv), &res) == 0 &&
	    res.status == 0;
	argv[2] = (char *)(uintptr_t)"enabled";
	*enabled = run_read(w, scope_jexec(w, argv), &res) == 0 &&
	    res.status == 0;
}

/* A service told (reload or restart), of the host or the jail's; 0, or
 * -1 with why in *errp. */
static int
svc_tell(struct work *w, const char *svc, uint8_t action, const char **errp)
{
	struct service_action_rsp	 r;
	struct execres			 res;
	char				*argv[4];

	*errp = NULL;
	if (w->jail == NULL) {
		memset(&r, 0, sizeof(r));
		if (do_service_action(w, svc, action, &r) == 0 && r.ok)
			return (0);
		*errp = r.error;
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.service_bin;
	argv[1] = (char *)(uintptr_t)svc;
	argv[2] = (char *)(uintptr_t)(action == ARC_SERVICE_ACTION_RELOAD ?
	    "onereload" : "onerestart");
	argv[3] = NULL;
	if (run_exec(w, scope_jexec(w, argv), &res) == 0 && res.status == 0)
		return (0);
	*errp = wtext(w, exec_error(w, &res, wfmt(w, "service %s %s in %s",
	    svc, argv[2], w->jail)));
	return (-1);
}

/* onestatus exits 1 without an error diagnostic for a stopped daemon. */
int
service_run_scoped(struct work *w, const char *name, const char *verb,
    bool *running, const char **errp)
{
	struct execres	 res;
	char		*argv[4];
	int		 rc;

	argv[0] = (char *)(uintptr_t)opts.service_bin;
	argv[1] = (char *)(uintptr_t)name;
	argv[2] = (char *)(uintptr_t)verb;
	argv[3] = NULL;
	if (running != NULL) {
		rc = run_read(w, scope_jexec(w, argv), &res);
		*running = rc == 0;
		if (rc == 0 || (res.status == 1 && res.errlen == 0))
			return (0);
	} else if (run_exec(w, scope_jexec(w, argv), &res) == 0)
		return (0);
	*errp = wtext(w, exec_error(w, &res, wfmt(w, "service %s %s", name,
	    verb)));
	return (-1);
}

char *
service_file_read(struct work *w, const struct service_file_edit *edit,
    struct service_file_change *change, const char **errp)
{
	const char	*e;
	char		*text;
	size_t		 len;
	int		 step;

	len = 0;
	text = scope_slurp_stat(w, edit->path, &len, &change->original);
	change->before = text;
	change->before_len = len;
	if (text != NULL)
		return (text);
	if (errno == ENOENT)
		return (wstrdup(w, ""));
	e = strerror(errno);
	step = step_begin(w, STEP_FILE, "read", "%s", edit->path);
	step_end(w, step, false, "%s", e);
	*errp = wfmt(w, "%s: %s", edit->path, e);
	return (NULL);
}

/* A saved version can also be checked through its backup hard link. */
static bool
service_file_matches(struct work *w, const char *path, const char *text,
    size_t len, mode_t mode, const struct stat *version)
{
	struct stat	 sb;
	char		*current;
	size_t		 n;
	bool		 same;

	current = scope_slurp_stat(w, path, &n, &sb);
	if (current == NULL)
		return (text == NULL && errno == ENOENT);
	same = text != NULL && n == len && memcmp(current, text, len) == 0 &&
	    (sb.st_mode & ALLPERMS) == mode;
	explicit_bzero(current, n);
	if (!same || version == NULL)
		return (same);
	return (sb.st_dev == version->st_dev && sb.st_ino == version->st_ino &&
	    sb.st_uid == version->st_uid && sb.st_gid == version->st_gid &&
	    timespeccmp(&sb.st_mtim, &version->st_mtim, ==));
}

int
service_restore_running(struct work *w, const char *name, bool was_running,
    const char **errp)
{
	bool	running;

	if (was_running)
		return (service_run_scoped(w, name, "onerestart", NULL, errp));
	if (service_run_scoped(w, name, "onestatus", &running, errp) != 0)
		return (-1);
	if (running)
		return (service_run_scoped(w, name, "onestop", NULL, errp));
	return (0);
}

/* Restore the file and boot settings independently after a safe edit. */
int
service_file_undo(struct work *w, const struct service_file_change *change,
    const char **errp)
{
	const struct arc_variable	*saved;
	const char			*base, *backup, *current, *value, *e;
	size_t				 i;
	int				 step, rc;

	*errp = NULL;
	if (change->after == NULL)
		return (0);
	if (undo_jail_scope(w, "service file edit", errp) != 0)
		return (-1);
	base = strrchr(change->path, '/');
	base = base != NULL ? base + 1 : change->path;
	backup = wfmt(w, "%.*s%s", (int)(base - change->path), change->path,
	    change->backup);
	step = step_begin(w, STEP_FILE, "restore", "%s", change->path);
	if (!work_dry(w, step)) {
		if (!service_file_matches(w, change->path, change->after,
		    strlen(change->after), change->mode, change->observed ?
		    &change->installed : NULL))
			*errp = wfmt(w, "%s changed since the job's edit",
			    change->path);
		else if (change->before != NULL && !service_file_matches(w,
		    backup, change->before, change->before_len,
		    change->original.st_mode & ALLPERMS, &change->original))
			*errp = wfmt(w, "%s's rollback copy changed", change->path);
		else if (scope_rename(w, change->path, change->before != NULL ?
		    change->backup : base, change->before != NULL ? base :
		    NULL) != 0)
			*errp = wfmt(w, "%s: %s", change->path, strerror(errno));
		step_end(w, step, *errp == NULL, *errp != NULL ? "%s" : NULL,
		    *errp);
	}
	for (i = change->attempted; i > 0; i--) {
		saved = &change->saved[i - 1];
		e = NULL;
		rc = rc_read_raw_override(w, saved->key, &value, &current, &e);
		if (rc == 0 && !rc_same(current, saved->value)) {
			if (rc_same(current, change->assigned[i - 1]))
				rc = rc_restore_value(w, saved->key, saved->value, &e);
			else {
				e = wfmt(w, "%s changed since the job's edit",
				    saved->key);
				rc = -1;
			}
		}
		if (rc != 0 && *errp == NULL)
			*errp = e;
	}
	if (*errp != NULL)
		return (-1);
	if (change->told)
		return (service_restore_running(w, change->service,
		    change->was_running, errp));
	return (0);
}

/* Keep the old file, settings and daemon state for an immediate or safe undo. */
int
service_file_update(struct work *w, const struct service_file_edit *edit,
    const char *text, struct service_file_change *change, bool safe,
    const char **errp)
{
	struct arc_variable *saved;
	const char	*value, *enabled, *verb, *base, *e, *rollback;
	mode_t		 mode;
	size_t		 n, i;
	int		 dfd, step;
	bool		 stop;

	if (service_run_scoped(w, edit->service, "onestatus",
	    &change->was_running, errp) != 0)
		return (-1);
	for (n = 0; n < nitems(edit->settings) && edit->settings[n].key != NULL;
	    n++) {
		saved = &change->saved[n];
		saved->key = edit->settings[n].key;
		if (rc_read_raw_override(w, saved->key, &value, &saved->value,
		    errp) != 0)
			return (-1);
		if (!rc_value_ok(saved->value) || (saved->value != NULL &&
		    !rc_same(saved->value, value))) {
			*errp = wfmt(w, "%s cannot be restored through sysrc",
			    saved->key);
			return (-1);
		}
		if (edit->verify_settings && !rc_same(value,
		    edit->settings[n].expected)) {
			*errp = wfmt(w, "%s changed before the job's edit", saved->key);
			return (-1);
		}
		change->assigned[n] = edit->settings[n].value;
	}
	mode = change->before != NULL ? change->original.st_mode & ALLPERMS :
	    0644;
	if (!service_file_matches(w, edit->path, change->before,
	    change->before_len, mode, &change->original) || w->oom) {
		*errp = wfmt(w, "%s changed before the job's edit", edit->path);
		return (-1);
	}
	change->path = edit->path;
	change->service = edit->service;
	change->backup = edit->backup;
	change->mode = mode;
	step = step_begin(w, STEP_FILE, "write", "%s", edit->path);
	if (scope_replace(w, edit->path, text, strlen(text), mode,
	    edit->backup) != 0) {
		e = strerror(errno);
		step_end(w, step, false, "%s", e);
		*errp = wfmt(w, "%s: %s", edit->path, e);
		return (-1);
	}
	change->after = text;
	if (!w->dry && (dfd = scope_open_dir(w, edit->path, &base)) != -1) {
		change->observed = fstatat(dfd, base, &change->installed,
		    AT_SYMLINK_NOFOLLOW) == 0;
		close(dfd);
	}
	step_end(w, step, true, NULL);
	for (i = 0; i < n; i++) {
		/* sysrc can write the value before reporting failure. */
		change->attempted = i + 1;
		if (rc_set(w, change->saved[i].key, "=", change->assigned[i],
		    errp) != 0)
			goto undo;
	}
	if (edit->action == SERVICE_FILE_RESTART_IF_RUNNING && !change->was_running)
		return (0);
	stop = edit->action == SERVICE_FILE_STOP;
	enabled = NULL;
	if (!stop && rc_read(w, wfmt(w, "%s_enable", edit->service),
	    &enabled, errp) != 0)
		goto undo;
	stop |= edit->action == SERVICE_FILE_STOP_IF_DISABLED &&
	    (enabled == NULL || strcasecmp(enabled, "YES") != 0);
	if (stop && !change->was_running)
		return (0);
	verb = stop ? "onestop" : enabled != NULL &&
	    strcasecmp(enabled, "YES") == 0 ? "restart" : "onerestart";
	change->told = true;
	if (service_run_scoped(w, edit->service, verb, NULL, errp) == 0)
		return (0);
undo:
	if (!safe && !w->dry && service_file_undo(w, change, &rollback) != 0)
		*errp = wfmt(w, "%s; could not restore %s: %s", *errp,
		    edit->service, rollback);
	return (-1);
}

static void
put_s(ucl_object_t *o, const char *k, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(v), k, 0, true);
}

static char *
slurp(struct work *w, const char *path)
{
	FILE	*fp;
	char	*buf;
	size_t	 n;

	/* A jail's, beneath its root, never through a link out of it. */
	if (w->jail != NULL) {
		if ((buf = scope_slurp(w, path, &n)) != NULL && n > TEXT_MAX)
			buf[TEXT_MAX] = '\0';
		return (buf);
	}
	if ((fp = fopen(path, "re")) == NULL)
		return (NULL);
	buf = wcalloc(w, TEXT_MAX + 1, 1);
	n = fread(buf, 1, TEXT_MAX, fp);
	fclose(fp);
	buf[n] = '\0';
	return (buf);
}

/* A tool's words, its output; NULL when it is not there or fails. */
static const char *
shows(struct work *w, const char *cmd)
{
	struct execres	 res;
	const char	*bin;
	char		*copy, *it, *argv[8];
	int		 n;

	copy = wstrdup(w, cmd);
	it = copy;
	if ((bin = tool(w, strsep(&it, " "))) == NULL)
		return (NULL);
	n = 0;
	argv[n++] = (char *)(uintptr_t)bin;
	while (it != NULL && n < 7)
		argv[n++] = strsep(&it, " ");
	argv[n] = NULL;
	if (run_exec(w, argv, &res) != 0 && res.outlen == 0)
		return (NULL);
	return (wtext(w, res.out));
}

/* ntpq -pn, with a timeout of its own (ntpq(8)'s "timeout"). */
static const char *
ntp_peers(struct work *w)
{
	struct execres	 res;
	const char	*bin;
	char		*argv[7];

	if ((bin = tool(w, "ntpq")) == NULL)
		return (NULL);
	argv[0] = (char *)(uintptr_t)bin;
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)"-c";
	argv[3] = (char *)(uintptr_t)"timeout 500";
	argv[4] = (char *)(uintptr_t)"-c";
	argv[5] = (char *)(uintptr_t)"peers";
	argv[6] = NULL;
	if (run_exec(w, argv, &res) != 0 && res.outlen == 0)
		return (NULL);
	return (wtext(w, res.out));
}

static const struct sysfile *
file_of(const char *name)
{
	size_t	i;

	for (i = 0; i < nitems(files); i++)
		if (name != NULL && strcmp(files[i].name, name) == 0 &&
		    in_mode(&files[i]))
			return (&files[i]);
	return (NULL);
}

/* A name of the table, the other config-files mode's too: a read of
 * it is no error, it is only not there. */
static bool
known(const char *name)
{

	for (size_t i = 0; i < nitems(files); i++)
		if (name != NULL && strcmp(files[i].name, name) == 0)
			return (true);
	return (false);
}

static ucl_object_t *
file_json(struct work *w, const struct sysfile *f)
{
	ucl_object_t	*o;
	const char	*v;
	bool		 enabled, running;

	o = ucl_object_typed_new(UCL_OBJECT);
	put_s(o, "path", f->path);
	if ((v = slurp(w, rooted(w, f->path))) != NULL)
		put_s(o, "text", wtext(w, v));
	if (f->service != NULL) {
		enabled = running = false;
		svc_state(w, f->service, &running, &enabled);
		put_s(o, "service", f->service);
		ucl_object_insert_key(o, ucl_object_frombool(enabled),
		    "enabled", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(running),
		    "running", 0, false);
	}
	/* What shows it at work is the host's (its kernel's, read here). */
	if (w->jail != NULL)
		return (o);
	if (f->shows != NULL && (v = shows(w, f->shows)) != NULL)
		put_s(o, "shows", v);
	else if (f->showfn != NULL && (v = f->showfn(w)) != NULL)
		put_s(o, "shows", v);
	return (o);
}

static int64_t
sysctl_int(const char *name, int64_t def)
{
	int	v;
	size_t	len;

	len = sizeof(v);
	return (sysctlbyname(name, &v, &len, NULL, 0) == 0 ? v : def);
}

/* The value the last line "name=value" of text gives name, unquoted. */
static const char *
last_value(struct work *w, const char *text, const char *name)
{
	const char	*p, *v, *found;
	size_t		 n;

	n = strlen(name);
	found = NULL;
	for (p = text; p != NULL && *p != '\0'; p = strchr(p, '\n') != NULL ?
	    strchr(p, '\n') + 1 : NULL) {
		if (strncmp(p, name, n) != 0 || p[n] != '=')
			continue;
		v = p + n + 1;
		if (*v == '"')
			v++;
		found = wfmt(w, "%.*s", (int)strcspn(v, "\"\n \t#"), v);
	}
	return (found);
}

/* periodic's variables: those of /etc/defaults/periodic.conf, each
 * with the value periodic.conf gives it, where it does. */
static ucl_object_t *
periodic_json(struct work *w)
{
	ucl_object_t	*arr, *o;
	char		*def, *cur, *it, *line, *eq, *val;
	const char	*mine;

	arr = ucl_object_typed_new(UCL_ARRAY);
	if ((def = slurp(w, rooted(w, "/etc/defaults/periodic.conf"))) ==
	    NULL)
		return (arr);
	cur = slurp(w, rooted(w, "/etc/periodic.conf"));
	for (it = def; (line = strsep(&it, "\n")) != NULL;) {
		if (!islower((unsigned char)line[0]) || (eq = strchr(line,
		    '=')) == NULL)
			continue;
		*eq = '\0';
		if (strlen(line) > 64 || strspn(line,
		    "abcdefghijklmnopqrstuvwxyz0123456789_") != strlen(line) ||
		    strstr(line, "_enable") == NULL)
			continue;
		val = eq + 1;
		val[strcspn(val, "#")] = '\0';
		while (*val == '"')
			val++;
		val[strcspn(val, "\" \t")] = '\0';
		o = ucl_object_typed_new(UCL_OBJECT);
		put_s(o, "name", line);
		put_s(o, "default", val);
		/* What periodic.conf says of it, the last line that does. */
		mine = cur != NULL ? last_value(w, cur, line) : NULL;
		if (mine != NULL)
			put_s(o, "value", mine);
		ucl_array_append(arr, o);
	}
	return (arr);
}

/* rc.conf's service jails: NAME_svcj and NAME_svcj_options. */
static ucl_object_t *
svcj_json(struct work *w)
{
	struct execres	 res;
	ucl_object_t	*o;
	char		*argv[3], *copy, *it, *line, *sep;

	o = ucl_object_typed_new(UCL_OBJECT);
	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-a";
	argv[2] = NULL;
	if (run_exec(w, argv, &res) != 0 || res.out == NULL)
		return (o);
	copy = wstrdup(w, res.out);
	for (it = copy; (line = strsep(&it, "\n")) != NULL;) {
		if ((sep = strstr(line, ": ")) == NULL)
			continue;
		*sep = '\0';
		if (strstr(line, "_svcj") == NULL)
			continue;
		put_s(o, line, sep + 2);
	}
	return (o);
}

/* Which kernel modules are loaded, of those named. */
static ucl_object_t *
modules_json(const char *const *mods, size_t n)
{
	ucl_object_t	*o;
	size_t		 i;

	o = ucl_object_typed_new(UCL_OBJECT);
	for (i = 0; i < n; i++)
		ucl_object_insert_key(o, ucl_object_frombool(kmod_loaded(
		    mods[i])), mods[i], 0, false);
	return (o);
}

/*
 * Sysctls of hardening, those this kernel has, with their values now:
 * the helper of the Sysctl tab says what each should be and why.
 */
static const char *const hardening[] = {
	"security.bsd.see_other_uids", "security.bsd.see_other_gids",
	"security.bsd.see_jail_proc", "security.bsd.unprivileged_read_msgbuf",
	"security.bsd.unprivileged_proc_debug",
	"security.bsd.hardlink_check_uid", "security.bsd.hardlink_check_gid",
	"security.bsd.unprivileged_get_quota",
	"kern.elf64.aslr.enable", "kern.elf64.aslr.pie_enable",
	"kern.elf64.aslr.stack", "kern.elf64.allow_wx",
	"kern.elf32.aslr.enable", "kern.sugid_coredump",
	"net.inet.tcp.blackhole", "net.inet.udp.blackhole",
	"net.inet.icmp.drop_redirect", "net.inet6.icmp6.rediraccept",
	"net.inet.ip.redirect", "net.inet6.ip6.redirect",
	"net.inet.ip.random_id", "net.inet.tcp.drop_synfin",
	"net.inet.ip.sourceroute", "net.inet.ip.accept_sourceroute",
	"net.inet.icmp.bmcastecho", "kern.securelevel",
};

static ucl_object_t *
hardening_json(void)
{
	ucl_object_t	*o;
	size_t		 i, len;
	int		 v;

	o = ucl_object_typed_new(UCL_OBJECT);
	for (i = 0; i < nitems(hardening); i++) {
		len = sizeof(v);
		if (sysctlbyname(hardening[i], &v, &len, NULL, 0) == 0 &&
		    len == sizeof(v))
			ucl_object_insert_key(o, ucl_object_fromint(v),
			    hardening[i], 0, false);
	}
	return (o);
}

void
do_system(struct work *w, const char *const *names, size_t n,
    struct json_rsp *rsp)
{
	static const char *const mac[] = { "mac_bsdextended", "mac_portacl",
	    "mac_seeotheruids", "mac_partition", "mac_ifoff", "mac_ntpd",
	    "mac_do", "mac_mls", "mac_biba", "mac_lomac" };
	static const char *const linux[] = { "linux", "linux64",
	    "linprocfs", "linsysfs", "fdescfs" };
	ucl_object_t	*top, *o, *fo;
	const char	*v;
	char		*json;
	size_t		 i;
	bool		 enabled, running;

	rsp->has_ok = true;
	rsp->ok = false;
	for (i = 0; i < n; i++)
		if (names[i] == NULL || (!known(names[i]) &&
		    strcmp(names[i], "host") != 0 &&
		    strcmp(names[i], "boot-environments") != 0)) {
			rsp->error = "system reads its files by name, host, and boot-environments";
			return;
		}
	top = ucl_object_typed_new(UCL_OBJECT);
	fo = ucl_object_typed_new(UCL_OBJECT);
	for (i = 0; i < nitems(files); i++) {
		size_t	k;

		for (k = 0; k < n; k++)
			if (strcmp(names[k], files[i].name) == 0)
				break;
		if ((n == 0 || k < n) && in_mode(&files[i]) && jail_may(w,
		    &files[i]) == NULL)
			ucl_object_insert_key(fo, file_json(w, &files[i]),
			    files[i].name, 0, false);
	}
	ucl_object_insert_key(top, fo, "files", 0, false);
	put_s(top, "jail", w->jail);
	for (i = 0; i < n && strcmp(names[i], "boot-environments") != 0; i++)
		;
	if (w->jail == NULL && (n == 0 || i < n))
		bootenv_read(w, top);
	for (i = 0; i < n && strcmp(names[i], "host") != 0; i++)
		;
	/* A jail's settings: its periodic and its dma alone, the rest
	 * being the host's. */
	if (w->jail != NULL && (n == 0 || i < n)) {
		ucl_object_insert_key(top, periodic_json(w), "periodic", 0,
		    false);
		ucl_object_insert_key(top, dma_json(w), "dma", 0, false);
	} else if (n == 0 || i < n) {
		/* NTP: its servers as ntp.conf has them, its peers. */
		o = ucl_object_typed_new(UCL_OBJECT);
		enabled = running = false;
		service_state(w, "ntpd", &running, &enabled);
		ucl_object_insert_key(o, ucl_object_frombool(enabled), "enabled",
		    0, false);
		ucl_object_insert_key(o, ucl_object_frombool(running), "running",
		    0, false);
		if ((v = slurp(w, opts.ntp_conf)) != NULL)
			put_s(o, "conf", wtext(w, v));
		/* Its peers, asked a second at most: an ntpd that will not
		 * answer queries leaves ntpq waiting 5 s, twice. */
		if ((v = ntp_peers(w)) != NULL)
			put_s(o, "peers", v);
		ucl_object_insert_key(top, o, "ntp", 0, false);
		/* Linux compatibility: the service, its modules. */
		o = ucl_object_typed_new(UCL_OBJECT);
		enabled = running = false;
		service_state(w, "linux", &running, &enabled);
		ucl_object_insert_key(o, ucl_object_frombool(enabled), "enabled",
		    0, false);
		ucl_object_insert_key(o, modules_json(linux, nitems(linux)),
		    "modules", 0, false);
		put_s(o, "osrelease", NULL);
		ucl_object_insert_key(top, o, "linux", 0, false);
		/* securelevel, now and at boot. */
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromint(sysctl_int(
		    "kern.securelevel", -1)), "now", 0, false);
		put_s(o, "kern_securelevel_enable", rc_get(w,
		    "kern_securelevel_enable"));
		put_s(o, "kern_securelevel", rc_get(w, "kern_securelevel"));
		ucl_object_insert_key(top, o, "securelevel", 0, false);
		/* MAC: its modules loaded. */
		ucl_object_insert_key(top, modules_json(mac, nitems(mac)),
		    "mac", 0, false);
		/* auditd. */
		o = ucl_object_typed_new(UCL_OBJECT);
		enabled = running = false;
		service_state(w, "auditd", &running, &enabled);
		ucl_object_insert_key(o, ucl_object_frombool(enabled), "enabled",
		    0, false);
		ucl_object_insert_key(o, ucl_object_frombool(running), "running",
		    0, false);
		ucl_object_insert_key(top, o, "auditd", 0, false);
		/* GEOM's tree, GELI's providers, as they say them. */
		if ((v = shows(w, "geom -t")) != NULL)
			put_s(top, "geom", v);
		if ((v = shows(w, "geli list")) != NULL)
			put_s(top, "geli", v);
		ucl_object_insert_key(top, geom_classes_json(w), "geom_classes",
		    0, false);
		/* periodic's variables, and the service jails of rc.conf. */
		ucl_object_insert_key(top, periodic_json(w), "periodic", 0,
		    false);
		ucl_object_insert_key(top, svcj_json(w), "svcj", 0, false);
		/* rctl(8) needs racct, a tunable of the boot. */
		ucl_object_insert_key(top, ucl_object_fromint(sysctl_int(
		    "kern.racct.enable", 0)), "racct", 0, false);
		ucl_object_insert_key(top, hardening_json(), "hardening", 0,
		    false);
		/* dma(8): what it relays by. */
		ucl_object_insert_key(top, dma_json(w), "dma", 0, false);
	}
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

/* ---- dma(8): the smart host it relays by, TLS, and its sign-in ---- */

/*
 * dma.conf's keys Arcana sets; the others are the admin's.  SMARTHOST
 * and PORT take a value; SECURETRANSFER, STARTTLS and AUTHPATH are
 * dma's flags and path (dma.conf(5)).
 */
static const char *const dma_keys[] = { "SMARTHOST", "PORT",
    "SECURETRANSFER", "STARTTLS", "OPPORTUNISTIC_TLS", "AUTHPATH" };
#define	DMA_CONF	"/etc/dma/dma.conf"
#define	DMA_AUTH	"/etc/dma/auth.conf"

/* An active line of dma.conf for the key: its value, or "" for a flag;
 * NULL when the file has none. */
static const char *
dma_get(struct work *w, const char *conf, const char *key)
{
	char		*copy, *line;
	size_t		 n;

	if (conf == NULL)
		return (NULL);
	copy = wstrdup(w, conf);
	n = strlen(key);
	while ((line = strsep(&copy, "\n")) != NULL) {
		line += strspn(line, " \t");
		if (strncmp(line, key, n) == 0 && (line[n] == '\0' ||
		    line[n] == ' ' || line[n] == '\t')) {
			line += n + strspn(line + n, " \t");
			line[strcspn(line, " \t#")] = '\0';
			return (line);
		}
	}
	return (NULL);
}

/* The user of auth.conf's line for that smart host ("user|host:pw"),
 * or NULL; *setp whether it has a password. */
static const char *
dma_auth_user(struct work *w, const char *auth, const char *host,
    bool *setp, const char **pwp)
{
	char	*copy, *line, *bar, *colon;

	*setp = false;
	if (pwp != NULL)
		*pwp = NULL;
	if (auth == NULL || host == NULL || host[0] == '\0')
		return (NULL);
	copy = wstrdup(w, auth);
	while ((line = strsep(&copy, "\n")) != NULL) {
		if (line[0] == '#' || (bar = strchr(line, '|')) == NULL ||
		    (colon = strchr(bar, ':')) == NULL)
			continue;
		if ((size_t)(colon - bar - 1) == strlen(host) && strncmp(bar + 1,
		    host, strlen(host)) == 0) {
			*setp = colon[1] != '\0';
			if (pwp != NULL)
				*pwp = colon + 1;
			return (wstrndup(w, line, (size_t)(bar - line)));
		}
	}
	return (NULL);
}

/* What dma relays by, as dma.conf and auth.conf say. */
static ucl_object_t *
dma_json(struct work *w)
{
	ucl_object_t	*o;
	const char	*conf, *auth, *host, *v, *user;
	bool		 set, sec, start;

	o = ucl_object_typed_new(UCL_OBJECT);
	conf = slurp(w, rooted(w, DMA_CONF));
	auth = slurp(w, rooted(w, DMA_AUTH));
	put_s(o, "conf_path", DMA_CONF);
	host = dma_get(w, conf, "SMARTHOST");
	put_s(o, "smarthost", host != NULL ? host : "");
	v = dma_get(w, conf, "PORT");
	put_s(o, "port", v != NULL ? v : "");
	sec = dma_get(w, conf, "SECURETRANSFER") != NULL;
	start = dma_get(w, conf, "STARTTLS") != NULL;
	put_s(o, "tls", !sec ? "none" : start ? (dma_get(w, conf,
	    "OPPORTUNISTIC_TLS") != NULL ? "opportunistic" : "starttls") :
	    "tls");
	user = dma_auth_user(w, auth, host, &set, NULL);
	put_s(o, "user", user != NULL ? user : "");
	ucl_object_insert_key(o, ucl_object_frombool(set), "password_set", 0,
	    false);
	return (o);
}

/* Is it a host name for SMARTHOST: letters, digits, dots, dashes (an
 * address too, IPv4's; auth.conf's ':' leaves IPv6 out). */
static bool
dma_host_ok(const char *s)
{

	return (s[0] != '\0' && strlen(s) <= 253 && s[0] != '-' && strspn(s,
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
	    == strlen(s));
}

/* A word of the dma verb: key=value, its value. */
static const char *
dma_word(const struct arc_job_spec *sp, const char *key)
{
	size_t	i, n;

	n = strlen(key);
	for (i = 0; i < sp->names.n; i++)
		if (strncmp(sp->names.v[i], key, n) == 0 && sp->names.v[i][n] ==
		    '=')
			return (sp->names.v[i] + n + 1);
	return (NULL);
}

static const char *
dma_check(const struct arc_job_spec *sp)
{
	const char	*v;
	size_t		 i;

	for (i = 0; i < sp->names.n; i++) {
		v = sp->names.v[i];
		if (v == NULL || (strncmp(v, "smarthost=", 10) != 0 &&
		    strncmp(v, "port=", 5) != 0 && strncmp(v, "tls=", 4) != 0 &&
		    strncmp(v, "user=", 5) != 0))
			return ("dma takes smarthost=, port=, tls= and user=");
	}
	if ((v = dma_word(sp, "smarthost")) == NULL)
		return ("dma takes smarthost= (empty: delivered straight to "
		    "each domain's servers)");
	if (v[0] != '\0' && !dma_host_ok(v))
		return ("smarthost is a host's name or IPv4 address");
	if ((v = dma_word(sp, "port")) != NULL && v[0] != '\0' && (strspn(v,
	    "0123456789") != strlen(v) || atoi(v) < 1 || atoi(v) > 65535))
		return ("port is 1 to 65535");
	if ((v = dma_word(sp, "tls")) != NULL && strcmp(v, "none") != 0 &&
	    strcmp(v, "starttls") != 0 && strcmp(v, "tls") != 0 &&
	    strcmp(v, "opportunistic") != 0)
		return ("tls is none, starttls, opportunistic or tls");
	if ((v = dma_word(sp, "user")) != NULL && v[0] != '\0' && (strlen(v) >
	    128 || strcspn(v, "|: \t\n") != strlen(v)))
		return ("user is one word, with no | or :");
	if (sp->text != NULL && (strlen(sp->text) > 256 || strchr(sp->text,
	    '\n') != NULL))
		return ("the password is one line, 256 characters at most");
	return (NULL);
}

/* A group's number as the jail's own group(5) has it; -1: none. */
static gid_t
jail_gid(struct work *w, const char *name)
{
	char	*text, *line, *f;
	size_t	 n = strlen(name);

	if ((text = scope_slurp(w, "/etc/group", NULL)) == NULL)
		return ((gid_t)-1);
	while ((line = strsep(&text, "\n")) != NULL) {
		if (strncmp(line, name, n) != 0 || line[n] != ':')
			continue;
		/* name:password:gid:members */
		if ((f = strchr(line + n + 1, ':')) == NULL || !isdigit(
		    (unsigned char)f[1]))
			return ((gid_t)-1);
		return ((gid_t)strtoul(f + 1, NULL, 10));
	}
	return ((gid_t)-1);
}

/* The same in a jail: beneath its root, the group its own mail. */
static int
dma_put_jail(struct work *w, const char *path, const char *text, mode_t mode,
    const char **errp)
{
	gid_t	gid;
	int	fd;

	if (scope_replace(w, path, text, strlen(text), mode, NULL) != 0) {
		*errp = wfmt(w, "%s in %s: %s", path, w->jail, strerror(errno));
		return (-1);
	}
	if (geteuid() == 0 && (gid = jail_gid(w, "mail")) != (gid_t)-1 &&
	    (fd = scope_open(w, path, O_RDONLY, 0)) != -1) {
		(void)fchown(fd, 0, gid);
		(void)close(fd);
	}
	return (0);
}

/* A file of /etc/dma written whole, owner root and group mail where
 * the agent may say so, mode as given. */
static int
dma_put(struct work *w, const char *path, const char *text, mode_t mode,
    const char **errp)
{
	struct group	*gr;
	const char	*tmp;
	size_t		 len;
	int		 fd;

	if (w->jail != NULL)
		return (dma_put_jail(w, path, text, mode, errp));
	tmp = wfmt(w, "%s.arcana-new", path);
	len = strlen(text);
	if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
	    O_NOFOLLOW, mode)) == -1 || fchmod(fd, mode) != 0 || write(fd,
	    text, len) != (ssize_t)len || fsync(fd) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		if (fd != -1)
			(void)close(fd);
		(void)unlink(tmp);
		return (-1);
	}
	/* dma runs setgid mail: auth.conf is the group's to read. */
	if (geteuid() == 0 && (gr = getgrnam("mail")) != NULL)
		(void)fchown(fd, 0, gr->gr_gid);
	if (close(fd) != 0 || rename(tmp, path) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		(void)unlink(tmp);
		return (-1);
	}
	return (0);
}

/*
 * dma relays by the smart host given (none: straight to each domain's
 * servers), on its port, with TLS as said, signing in as user: dma.conf's
 * keys of these alone written, the admin's other lines kept; the
 * sign-in a line of auth.conf for that host ("user|host:password"),
 * the other hosts' kept.  No password given keeps the one there.
 */
static int
dma_job(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	const char	*host, *port, *tls, *user, *conf, *auth, *oldpw, *pw;
	const char	*cpath, *apath;
	char		*copy, *line, *out, *aout;
	size_t		 i, n;
	bool		 set, owned;

	host = dma_word(sp, "smarthost");
	port = dma_word(sp, "port");
	tls = dma_word(sp, "tls") != NULL ? dma_word(sp, "tls") : "none";
	user = dma_word(sp, "user");
	cpath = rooted(w, DMA_CONF);
	apath = rooted(w, DMA_AUTH);
	conf = slurp(w, cpath);
	auth = slurp(w, apath);
	/* The sign-in first: a user with no password there or given is
	 * refused before anything is written. */
	pw = sp->text != NULL && sp->text[0] != '\0' ? sp->text : NULL;
	if (user != NULL && user[0] != '\0' && host[0] != '\0') {
		const char	*was;

		/* The password kept is that user's alone, not another's of
		 * the same host. */
		was = dma_auth_user(w, auth, host, &set, &oldpw);
		if (was == NULL || strcmp(was, user) != 0)
			set = false;
		if (pw == NULL && !set) {
			*errp = wfmt(w, "a password for %s at %s is needed: none "
			    "is kept for it", user, host);
			return (-1);
		}
		if (pw == NULL)
			pw = oldpw;
	}
	/* dma.conf: its lines kept but those of the keys set here. */
	out = wstrdup(w, "");
	copy = wstrdup(w, conf != NULL ? conf : "");
	while ((line = strsep(&copy, "\n")) != NULL) {
		const char	*t = line + strspn(line, " \t");

		owned = false;
		for (i = 0; i < nitems(dma_keys) && !owned; i++) {
			n = strlen(dma_keys[i]);
			owned = strncmp(t, dma_keys[i], n) == 0 && (t[n] == '\0' ||
			    t[n] == ' ' || t[n] == '\t');
		}
		if (owned || (t[0] == '\0' && copy == NULL))
			continue;
		if (strcmp(line, "# The smart host, set by Arcana:") == 0)
			continue;
		out = wfmt(w, "%s%s\n", out, line);
	}
	if (host[0] != '\0') {
		out = wfmt(w, "%s# The smart host, set by Arcana:\nSMARTHOST %s\n",
		    out, host);
		if (port != NULL && port[0] != '\0')
			out = wfmt(w, "%sPORT %s\n", out, port);
		if (strcmp(tls, "none") != 0)
			out = wfmt(w, "%sSECURETRANSFER\n", out);
		if (strcmp(tls, "starttls") == 0 || strcmp(tls,
		    "opportunistic") == 0)
			out = wfmt(w, "%sSTARTTLS\n", out);
		if (strcmp(tls, "opportunistic") == 0)
			out = wfmt(w, "%sOPPORTUNISTIC_TLS\n", out);
		if (user != NULL && user[0] != '\0')
			out = wfmt(w, "%sAUTHPATH %s\n", out, DMA_AUTH);
	}
	/* auth.conf: that host's line put in place, or taken out. */
	aout = wstrdup(w, "");
	copy = wstrdup(w, auth != NULL ? auth : "");
	while ((line = strsep(&copy, "\n")) != NULL) {
		char	*bar = strchr(line, '|'), *colon;

		if (line[0] == '\0' && copy == NULL)
			continue;
		if (host[0] != '\0' && line[0] != '#' && bar != NULL && (colon =
		    strchr(bar, ':')) != NULL && (size_t)(colon - bar - 1) ==
		    strlen(host) && strncmp(bar + 1, host, strlen(host)) == 0)
			continue;
		aout = wfmt(w, "%s%s\n", aout, line);
	}
	if (host[0] != '\0' && user != NULL && user[0] != '\0')
		aout = wfmt(w, "%s%s|%s:%s\n", aout, user, host, pw);
	if (w->jail != NULL) {
		if (scope_mkdirs(w, "/etc/dma") != 0) {
			*errp = wfmt(w, "/etc/dma in %s: %s", w->jail,
			    strerror(errno));
			return (-1);
		}
	} else {
		char	*dir = wstrdup(w, cpath);

		if (strrchr(dir, '/') != NULL) {
			*strrchr(dir, '/') = '\0';
			(void)mkdir_mode(dir, 0755);
		}
	}
	if (dma_put(w, apath, aout, 0640, errp) != 0 || dma_put(w, cpath, out,
	    0644, errp) != 0)
		return (-1);
	return (0);
}

/* ---- The sysfile job: a file of the table written ------------------ */

static bool
text_ok(const char *t)
{
	const unsigned char	*p;

	if (t == NULL || strlen(t) > TEXT_MAX)
		return (false);
	for (p = (const unsigned char *)t; *p != '\0'; p++)
		if (*p < 0x20 && *p != '\n' && *p != '\t' && *p != '\r')
			return (false);
	return (true);
}

const char *
sysfile_check(const struct arc_job_spec *sp)
{
	const struct sysfile	*f;
	size_t			 i;

	/* A jail's own daemons' files; the rest the host's by nature. */
	if (sp->jail != NULL && sp->jail[0] != '\0') {
		if (!valid_jail(sp->jail))
			return ("invalid jail name");
		if (sp->verb != NULL && strcmp(sp->verb, "rc") == 0)
			return ("securelevel at boot is the host's: a jail's is "
			    "its jail.conf's securelevel");
		for (i = 0; sp->verb != NULL && i < nitems(files); i++) {
			f = &files[i];
			if (strcmp(f->name, sp->verb) == 0 && f->where ==
			    SF_HOST)
				return (f->why);
		}
	}
	/* dma's smart host is not put back: never safe. */
	if (sp->safe && sp->verb != NULL && strcmp(sp->verb, "dma") == 0)
		return ("dma's smart host is not undone: not in safe mode");
	/* rc.conf's variables no service owns: securelevel's at boot. */
	if (sp->verb != NULL && strcmp(sp->verb, "rc") == 0) {
		if (sp->names.n == 0)
			return ("rc sets kern_securelevel_enable= and "
			    "kern_securelevel=");
		for (i = 0; i < sp->names.n; i++) {
			const char	*v = sp->names.v[i];

			if (v == NULL || !((strncmp(v, "kern_securelevel_enable=",
			    24) == 0 && (strcmp(v + 24, "YES") == 0 ||
			    strcmp(v + 24, "NO") == 0)) || (strncmp(v,
			    "kern_securelevel=", 17) == 0 && (strcmp(v + 17,
			    "-1") == 0 || (v[17] >= '0' && v[17] <= '3' &&
			    v[18] == '\0')))))
				return ("rc sets kern_securelevel_enable=YES or "
				    "NO and kern_securelevel=-1 to 3");
		}
		return (NULL);
	}
	if (sp->verb != NULL && strcmp(sp->verb, "dma") == 0)
		return (dma_check(sp));
	if (sp->verb != NULL && strcmp(sp->verb, "periodic") == 0) {
		/* periodic.conf's variables: name=YES|NO, each a periodic
		 * one. */
		if (sp->names.n == 0)
			return ("periodic sets its variables: name=YES or NO");
		for (i = 0; i < sp->names.n; i++) {
			const char	*v = sp->names.v[i], *eq;

			if (v == NULL || (eq = strchr(v, '=')) == NULL || eq - v >
			    64 || (size_t)(eq - v) != strspn(v,
			    "abcdefghijklmnopqrstuvwxyz0123456789_") ||
			    strstr(v, "_enable=") == NULL || (strcmp(eq + 1,
			    "YES") != 0 && strcmp(eq + 1, "NO") != 0))
				return ("periodic sets its variables: "
				    "name_enable=YES or NO");
		}
		return (NULL);
	}
	if (file_of(sp->verb) == NULL)
		return ("a sysfile job's verb names its file: devfs.rules, devd, "
		    "syslog.conf, newsyslog.conf, periodic.conf, audit_control, "
		    "audit_user, krb5.conf, ipsec.conf, rctl.conf, loader.conf.d "
		    "(loader.conf with the system's config files); "
		    "or periodic");
	if (!text_ok(sp->text))
		return ("a file's text is lines of printable characters, 256 KB "
		    "at most");
	return (NULL);
}

char *
sysfile_title(const struct arc_job_spec *sp)
{
	char	*t;

	if (asprintf(&t, "%s written", strcmp(sp->verb, "periodic") == 0 ?
	    "periodic.conf's variables" : strcmp(sp->verb, "dma") == 0 ?
	    "dma's smart host" : strcmp(sp->verb, "rc") == 0 ?
	    "securelevel at boot" : sp->verb) == -1)
		return (NULL);
	return (t);
}

/* Is a file there, of the host or beneath the jail's root (a link
 * counts, not followed)? */
static int
file_present(struct work *w, const char *path, bool *present)
{
	struct stat	 sb;
	const char	*base;
	int		 dfd, rc, error;

	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	rc = fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW);
	error = errno;
	close(dfd);
	if (rc != 0 && error != ENOENT) {
		errno = error;
		return (-1);
	}
	*present = rc == 0;
	return (0);
}

/*
 * Tell the daemon about the replacement. If it refuses the file,
 * restore the previous name or remove a file that was newly created.
 */
static int
told(struct work *w, const struct sysfile *f, const char *path,
    const char *old, bool had, const char *installed, const char **errp)
{
	struct stat	 sb;
	const char	*e, *refusal, *base;
	char		*current;
	size_t		 len;
	int		 rc;
	bool		 enabled, running, owned;

	if (f->service != NULL) {
		enabled = running = false;
		svc_state(w, f->service, &running, &enabled);
		if ((running || enabled) && svc_tell(w, f->service, f->action,
		    &e) != 0) {
			refusal = wfmt(w, "%s%s%s did not take it%s%s",
			    f->service, w->jail != NULL ?
			    " in " : "", w->jail != NULL ? w->jail : "", e !=
			    NULL ? ": " : "", e != NULL ? e : "");
			current = scope_slurp_stat(w, path, &len, &sb);
			owned = current != NULL && len == strlen(installed) &&
			    (sb.st_mode & ALLPERMS) == f->mode &&
			    memcmp(current, installed, len) == 0;
			if (current != NULL)
				explicit_bzero(current, len);
			if (!owned) {
				*errp = wfmt(w, "%s. %s changed or could not "
				    "be checked for rollback", refusal, path);
				return (-1);
			}
			base = strrchr(path, '/') + 1;
			rc = had ? scope_rename(w, path, old, base) :
			    scope_unlink(w, path);
			if (rc != 0 && (had || errno != ENOENT))
				*errp = wfmt(w, "%s; could not %s %s: %s",
				    refusal, had ? "restore" : "remove", path,
				    strerror(errno));
			else
				*errp = wfmt(w, "%s; %s", refusal, had ?
				    "the previous file was put back" :
				    "the new file was removed");
			if (rc == 0 && had && svc_tell(w, f->service, f->action,
			    &e) != 0)
				*errp = wfmt(w, "%s. Applying the previous file "
				    "failed%s%s", *errp, e != NULL ? ": " : "",
				    e != NULL ? e : "");
			return (-1);
		}
	}
	if (had)
		(void)scope_rename(w, path, old, NULL);
	return (0);
}

static int
periodic_settings(struct work *w, const struct arc_job_spec *sp,
    const char *path, const char **errp)
{
	struct execres	 res;
	char		*argv[5];
	size_t		 i;

	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-f";
	argv[2] = (char *)(uintptr_t)path;
	argv[4] = NULL;
	for (i = 0; i < sp->names.n; i++) {
		argv[3] = (char *)(uintptr_t)sp->names.v[i];
		if (run_exec(w, argv, &res) != 0) {
			*errp = wtext(w, exec_error(w, &res, "sysrc"));
			return (-1);
		}
	}
	return (0);
}

/* Let sysrc edit a private copy. Publish only after every setting succeeds. */
static int
periodic_safe(struct work *w, const struct arc_job_spec *sp, const char *path,
    struct sysfile_change *change, const char **errp)
{
	struct stat	 sb;
	const char	*base, *candidate;
	char		 tmp[] = ".periodic.conf.XXXXXX", *text;
	size_t		 len;
	int		 dfd, fd, rc;

	if ((dfd = scope_open_dir(w, path, &base)) == -1) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	rc = -1;
	if ((fd = mkostempsat(dfd, tmp, 0, O_CLOEXEC)) == -1) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		close(dfd);
		return (-1);
	}
	candidate = rooted(w, wfmt(w, "/etc/%s", tmp));
	if (change->before_len != 0 && write(fd, change->periodic_before,
	    change->before_len) != (ssize_t)change->before_len) {
		*errp = wfmt(w, "could not copy %s for the periodic edit", path);
		close(fd);
		goto out;
	}
	if (close(fd) != 0) {
		*errp = wfmt(w, "%s: %s", candidate, strerror(errno));
		goto out;
	}
	if (periodic_settings(w, sp, candidate, errp) != 0)
		goto out;
	if ((text = scope_slurp_stat(w, candidate, &len, &sb)) == NULL) {
		*errp = wfmt(w, "%s: %s", candidate, strerror(errno));
		goto out;
	}
	if (!service_file_matches(w, path, change->periodic_before,
	    change->before_len, change->mode, NULL)) {
		*errp = wfmt(w, "%s changed before the periodic edit", path);
		goto out;
	}
	if (scope_replace(w, path, text, len, change->mode, NULL) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		goto out;
	}
	change->periodic_after = text;
	change->periodic_len = len;
	change->writes = sp->names.n;
	rc = 0;
out:
	(void)unlinkat(dfd, tmp, 0);
	close(dfd);
	return (rc);
}

static struct rc_boot_setting *
sysfile_boot(struct sysfile_change *change, const char *key)
{
	size_t	i;

	for (i = 0; i < change->nboot; i++)
		if (strcmp(change->boot[i].key, key) == 0)
			return (&change->boot[i]);
	return (NULL);
}

int
sysfile_rc_prepare(struct work *w, const struct arc_job_spec *sp,
    struct sysfile_change *change, const char **errp)
{
	struct rc_boot_setting	*saved;
	const char		*assignment, *key, *value, *raw, *e;
	size_t			 i;

	change->boot = wcalloc(w, sp->names.n, sizeof(*change->boot));
	for (i = 0; i < sp->names.n; i++) {
		assignment = sp->names.v[i];
		key = wstrndup(w, assignment, strcspn(assignment, "="));
		if (sysfile_boot(change, key) != NULL)
			continue;
		if (rc_read_raw_override(w, key, &value, &raw, &e) != 0) {
			*errp = wfmt(w, "%s could not be read: %s", key, e);
			return (-1);
		}
		saved = &change->boot[change->nboot];
		if (rc_boot_prepare(w, saved, key, errp) != 0)
			return (-1);
		if (!rc_same(raw, saved->before)) {
			*errp = wfmt(w, "%s changed while reading its boot file", key);
			return (-1);
		}
		change->nboot++;
	}
	return (0);
}

int
do_sysfile_job(struct work *w, const struct arc_job_spec *sp,
    struct sysfile_change *change, const char **errp)
{
	const struct sysfile		*f;
	const char			*path, *old, *slash;
	char				*dir, *p;
	size_t				 i;
	bool				 had;

	if ((*errp = sysfile_check(sp)) != NULL)
		return (-1);
	if (strcmp(sp->verb, "rc") == 0) {
		for (i = 0; i < sp->names.n; i++) {
			char	*name = wstrdup(w, sp->names.v[i]), *eq;

			eq = strchr(name, '=');
			*eq = '\0';
			if (!w->dry)
				change->attempted = i + 1;
			if (rc_boot_write(w, w->dry ? NULL : sysfile_boot(change,
			    name), name, eq + 1, "system-file edit", errp) != 0)
				return (-1);
			if (!w->dry)
				change->writes++;
		}
		return (0);
	}
	if (strcmp(sp->verb, "dma") == 0)
		return (dma_job(w, sp, errp));
	if (strcmp(sp->verb, "periodic") == 0) {
		path = rooted(w, "/etc/periodic.conf");
		if (sp->safe && !w->dry)
			return (periodic_safe(w, sp, path, change, errp));
		return (periodic_settings(w, sp, path, errp));
	}
	f = file_of(sp->verb);
	if ((*errp = jail_may(w, f)) != NULL)
		return (-1);
	path = rooted(w, f->path);
	slash = strrchr(path, '/');
	old = wfmt(w, "%s.arcana-old", slash + 1);
	dir = slash == path ? wstrdup(w, "/") :
	    wstrndup(w, path, (size_t)(slash - path));
	if (w->jail != NULL) {
		if (scope_mkdirs(w, dir) != 0)
			goto fail;
	} else {
		for (p = dir + 1; (p = strchr(p, '/')) != NULL; p++) {
			*p = '\0';
			(void)mkdir_mode(dir, 0755);
			*p = '/';
		}
		(void)mkdir_mode(dir, 0755);
	}
	if (file_present(w, path, &had) != 0 || scope_replace(w, path,
	    sp->text, strlen(sp->text), f->mode, had ? old : NULL) != 0)
		goto fail;
	if (told(w, f, path, old, had, sp->text, errp) != 0)
		return (-1);
	change->wrote_file = !w->dry;
	change->mode = f->mode;
	return (0);

fail:
	if (w->jail != NULL)
		*errp = wfmt(w, "%s in %s: %s", path, w->jail, strerror(errno));
	else
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
	return (-1);
}

/*
 * For a safe change: the file a verb writes, where the host keeps it
 * or, w in a jail, the jail (periodic's is periodic.conf); NULL for rc,
 * which sets rc.conf's variables, and dma, which is never safe.
 */
const char *
sysfile_path(struct work *w, const char *verb)
{
	const struct sysfile	*f;

	if (verb == NULL || strcmp(verb, "rc") == 0 || strcmp(verb, "dma") == 0)
		return (NULL);
	if (strcmp(verb, "periodic") == 0)
		return (rooted(w, "/etc/periodic.conf"));
	if ((f = file_of(verb)) == NULL)
		return (NULL);
	return (rooted(w, f->path));
}

/* The file is as it was again: its daemon told once more, where it
 * runs, as it was told after the write. */
int
sysfile_tell(struct work *w, const char *verb, const char **errp)
{
	const struct sysfile	*f;
	const char		*e;
	bool			 enabled, running;

	if ((f = file_of(verb)) == NULL || f->service == NULL)
		return (0);
	enabled = running = false;
	svc_state(w, f->service, &running, &enabled);
	if (!running && !enabled)
		return (0);
	if (svc_tell(w, f->service, f->action, &e) != 0) {
		*errp = wfmt(w, "%s did not take the file as it was%s%s",
		    f->service, e != NULL ? ": " : "", e != NULL ? e : "");
		return (-1);
	}
	return (0);
}
