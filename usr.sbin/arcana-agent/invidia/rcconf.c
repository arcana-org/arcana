/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: what of the network is kept in rc.conf, so that a change
 * made live is there again after a boot. sysrc(8) resolves the boot
 * settings. A confirmed single-owner sparse alias is edited in its
 * canonical file.
 */

#include <sys/param.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"
#include "varconf.h"

#define	ALIAS_MAX	256	/* aliases of one interface looked through */

/*
 * A name sysrc(8) may be given: it evaluates what it is asked for, so
 * nothing but what a variable of sh(1) is made of.
 */
bool
rc_name_ok(const char *s)
{

	if (s == NULL || *s == '\0' || isdigit((unsigned char)*s) ||
	    strlen(s) > 128)
		return (false);
	for (; *s != '\0'; s++)
		if (!isalnum((unsigned char)*s) && *s != '_')
			return (false);
	return (true);
}

/*
 * A value rc.conf can hold between double quotes as it is: nothing
 * sh(1) would expand, end the quotes with, or read as another line.
 */
bool
rc_value_ok(const char *s)
{

	if (s == NULL)
		return (true);
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f || strchr("\"`$\\",
		    *s) != NULL)
			return (false);
	return (true);
}

/* An interface in the name of a variable, as rc(8) spells it: em0_100. */
const char *
rc_ifname(struct work *w, const char *ifname)
{
	char	*s, *p;

	s = wstrdup(w, ifname);
	for (p = s; *p != '\0'; p++)
		if (!isalnum((unsigned char)*p))
			*p = '_';
	return (s);
}

static bool
rc_missing(const struct execres *res)
{

	return (res->status == 1 && res->outlen == 0 && res->errlen == 0);
}

static char *rc_boot_line(struct work *, const struct execres *);

static bool
rc_raw_missing(const struct execres *res)
{

	return (rc_missing(res) && !res->truncated && !res->timedout &&
	    !res->cancelled);
}

static int
rc_raw_unavailable(struct work *w, const char *name, const char **errp)
{

	if (errp != NULL)
		*errp = wfmt(w, "%s requires a sysrc raw read (-r)", name);
	return (-1);
}

/* An unset variable has no value or diagnostic. */
static int
rc_read_mode(struct work *w, const char *svc, const char *name,
    const char *mode, const char **value, const char **errp)
{
	struct execres	 res;
	char		*argv[7];
	size_t		 n;
	bool		 raw = strcmp(mode, "-rn") == 0;

	*value = NULL;
	if (!rc_name_ok(name)) {
		if (errp != NULL)
			*errp = "not an rc.conf variable name";
		return (-1);
	}

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.sysrc_bin;
	if (svc != NULL) {
		argv[n++] = (char *)(uintptr_t)"-s";
		argv[n++] = (char *)(uintptr_t)svc;
	}
	argv[n++] = (char *)(uintptr_t)"-i";
	argv[n++] = (char *)(uintptr_t)mode;
	argv[n++] = (char *)(uintptr_t)name;
	argv[n] = NULL;
	if (run_read(w, argv, &res) != 0) {
		if (raw ? rc_raw_missing(&res) : rc_missing(&res))
			return (0);
		if (raw)
			return (rc_raw_unavailable(w, name, errp));
		if (errp != NULL)
			*errp = wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
		return (-1);
	}
	if (raw) {
		*value = rc_boot_line(w, &res);
		return (*value != NULL ? 0 : rc_raw_unavailable(w, name, errp));
	}
	if (res.out != NULL) {
		n = strcspn(res.out, "\n");
		if (errp != NULL && res.out[n] == '\n' && res.out[n + 1] != '\0') {
			*errp = wfmt(w, "%s has more than one line", name);
			return (-1);
		}
		*value = wstrndup(w, res.out, n);
	}
	return (0);
}

int
rc_read(struct work *w, const char *name, const char **value, const char **errp)
{

	return (rc_read_mode(w, NULL, name, "-n", value, errp));
}

/* Include the service's rc.conf.d overrides in the target scope. */
int
rc_read_service(struct work *w, const char *svc, const char *name,
    const char **value, const char **errp)
{

	return (rc_read_mode(w, svc, name, "-n", value, errp));
}

int
rc_read_raw(struct work *w, const char *name, const char **value,
    const char **errp)
{

	return (rc_read_mode(w, NULL, name, "-rn", value, errp));
}

/* Find the file that defines the setting without reading its value. */
static int
rc_origin(struct work *w, const char *name, struct execres *res)
{
	char	*argv[6];

	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-i";
	argv[2] = (char *)(uintptr_t)"-F";
	argv[3] = (char *)(uintptr_t)"-n";
	argv[4] = (char *)(uintptr_t)name;
	argv[5] = NULL;
	return (run_read(w, argv, res));
}

/* Read the effective value and the override a rollback must restore. */
int
rc_read_override(struct work *w, const char *name, const char **value,
    const char **override, const char **errp)
{
	struct execres	res;

	*override = NULL;
	if (rc_read(w, name, value, errp) != 0)
		return (-1);
	if (*value == NULL)
		return (0);
	if (rc_origin(w, name, &res) != 0) {
		*errp = wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
		return (-1);
	}
	if (strcmp(res.out, "/etc/defaults/rc.conf\n") == 0)
		return (0);
	if (!rc_value_ok(*value)) {
		*errp = wfmt(w, "%s could not be restored to its current value",
		    name);
		return (-1);
	}
	*override = *value;
	return (0);
}

/*
 * Keep the effective value for callers that need it. Return the literal
 * assignment for an override, or NULL for an inherited or missing setting.
 */
int
rc_read_raw_override(struct work *w, const char *name, const char **value,
    const char **override, const char **errp)
{
	const char	*raw;

	/* Even an override created from an inherited setting needs raw undo. */
	if (rc_read_override(w, name, value, override, errp) != 0 ||
	    rc_read_raw(w, name, &raw, errp) != 0)
		return (-1);
	if (*override == NULL)
		return (0);
	*override = raw;
	if (raw != NULL)
		return (0);
	*errp = wfmt(w, "%s changed while reading its override", name);
	return (-1);
}

/* For ordinary reads, an empty or unavailable value is left out. */
const char *
rc_get(struct work *w, const char *name)
{
	const char	*v;

	if (rc_read(w, name, &v, NULL) != 0 || v == NULL || v[0] == '\0')
		return (NULL);
	return (v);
}

/*
 * The value of sysrc's += for one word. Keep existing spaces
 * and duplicates as sysrc does, stripping one leading separator.
 */
const char *
rc_list_append(struct work *w, const char *list, const char *name)
{
	const char	*p;
	size_t		 len, n;

	if (list == NULL || *list == '\0')
		return (name);
	len = strlen(name);
	for (p = list + strspn(list, " "); *p != '\0';
	    p += n + strspn(p + n, " ")) {
		n = strcspn(p, " ");
		if (n == len && memcmp(p, name, n) == 0)
			return (list + (*list == ' '));
	}
	return (wfmt(w, "%s %s", list + (*list == ' '), name));
}

/* name=value, or with op "+=" and "-=" an item on or off its list. */
int
rc_set(struct work *w, const char *name, const char *op, const char *value,
    const char **errp)
{
	struct execres	 res;
	char		*argv[3];

	if (!rc_name_ok(name) || !rc_value_ok(value)) {
		*errp = wfmt(w, "%s cannot be kept in rc.conf as it is: a "
		    "name is letters, digits and _, a value has no quote, $, "
		    "` or \\", name);
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = wfmt(w, "%s%s%s", name, op, value);
	argv[2] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
		return (-1);
	}
	return (0);
}

/* Take name out of rc.conf; that it was not there is no failure. */
int
rc_unset(struct work *w, const char *name)
{
	struct execres	 res;
	char		*argv[5];

	if (!rc_name_ok(name))
		return (-1);
	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-i";
	argv[2] = (char *)(uintptr_t)"-x";
	argv[3] = (char *)(uintptr_t)name;
	argv[4] = NULL;
	if (run_exec(w, argv, &res) == 0)
		return (0);
	/* A silent status 1 can mean that the setting was already absent. */
	if (!rc_missing(&res))
		return (-1);
	if (rc_origin(w, name, &res) != 0)
		return (rc_missing(&res) ? 0 : -1);
	return (res.out != NULL && strcmp(res.out, "/etc/defaults/rc.conf\n") ==
	    0 ? 0 : -1);
}

/* A literal boot setting read or written in exactly one rc.conf file. */
static int
rc_boot_run(struct work *w, const char *file, const char *opt,
    const char *arg, bool read, struct execres *res)
{
	char	*argv[7];
	int	 n, rc;

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.sysrc_bin;
	if (file != NULL) {
		argv[n++] = (char *)(uintptr_t)"-f";
		argv[n++] = (char *)(uintptr_t)file;
	}
	if (opt != NULL) {
		argv[n++] = (char *)(uintptr_t)"-i";
		argv[n++] = (char *)(uintptr_t)opt;
	}
	argv[n++] = (char *)(uintptr_t)arg;
	argv[n] = NULL;
	exec_set_secret(true);
	rc = read ? run_read(w, argv, res) : run_exec(w, argv, res);
	exec_set_secret(false);
	return (rc);
}

static char *
rc_boot_line(struct work *w, const struct execres *res)
{
	size_t	 len;

	if (res->truncated || res->errlen != 0 || res->outlen == 0 ||
	    res->timedout || res->cancelled || res->out == NULL)
		return (NULL);
	len = strcspn(res->out, "\n");
	if (len != res->outlen - 1 || res->out[len] != '\n')
		return (NULL);
	return (wstrndup(w, res->out, len));
}

static int
rc_boot_origin(struct work *w, const char *file, const char *key,
    const char **origin)
{
	struct execres	 res;

	*origin = NULL;
	if (rc_boot_run(w, file, "-Fn", key, true, &res) != 0)
		return (rc_missing(&res) && !res.timedout && !res.cancelled ?
		    0 : -1);
	*origin = rc_boot_line(w, &res);
	if (*origin == NULL || **origin == '\0')
		return (-1);
	if (strcmp(*origin, "/etc/defaults/rc.conf") == 0)
		*origin = NULL;
	return (0);
}

/* Query the variable rather than sysrc -l, which exits before -j. */
static const char *
rc_boot_file(struct work *w, const char *origin)
{
	struct execres	 res;
	char		*files, *path;

	if (rc_boot_run(w, NULL, "-n", "rc_conf_files", true, &res) != 0 ||
	    (files = rc_boot_line(w, &res)) == NULL)
		return (NULL);
	/* Missing or inherited settings go in the first configured file.
	 * An explicit setting must belong to a configured, writable layer. */
	if (origin == NULL)
		return (strsep(&files, " \t"));
	while ((path = strsep(&files, " \t")) != NULL)
		if (strcmp(path, origin) == 0)
			return (origin);
	return (NULL);
}

/* Read the local override even when a later file shadows our write. */
static int
rc_boot_read(struct work *w, const char *file, const char *key,
    const char **raw, const char **errp)
{
	struct execres	 res;
	const char	*origin, *current, *value = NULL;

	*raw = NULL;
	if (rc_boot_origin(w, file, key, &origin) != 0 ||
	    (origin != NULL && !rc_same(origin, file)))
		return (-1);
	if (rc_boot_run(w, file, "-rn", key, true, &res) != 0) {
		if (!rc_raw_missing(&res))
			return (rc_raw_unavailable(w, key, errp));
		if (origin != NULL)
			return (-1);
	} else if ((value = rc_boot_line(w, &res)) == NULL)
		return (rc_raw_unavailable(w, key, errp));
	if (rc_boot_origin(w, file, key, &current) != 0 ||
	    !rc_same(origin, current))
		return (-1);
	if (origin != NULL)
		*raw = value;
	return (0);
}

int
rc_boot_prepare(struct work *w, struct rc_boot_setting *s, const char *key,
    const char **errp)
{
	const char	*origin, *e = NULL;

	if (rc_boot_origin(w, NULL, key, &origin) != 0)
		goto unknown;
	s->file = rc_boot_file(w, origin);
	if (s->file == NULL || s->file[0] != '/' || s->file[1] == '\0' ||
	    strcmp(s->file, "/etc/defaults/rc.conf") == 0 ||
	    !rc_value_ok(s->file) || strpbrk(s->file, " \t*?[") != NULL ||
	    rc_boot_read(w, s->file, key, &s->before, &e) != 0 ||
	    ((origin != NULL) != (s->before != NULL)))
		goto unknown;
	if (!rc_value_ok(s->before)) {
		*errp = wfmt(w, "%s cannot be put back through sysrc", key);
		return (-1);
	}
	s->key = key;
	return (0);
unknown:
	*errp = e != NULL ? e :
	    wfmt(w, "could not establish the boot file for %s", key);
	return (-1);
}

int
rc_boot_write(struct work *w, struct rc_boot_setting *s, const char *key,
    const char *value, const char *edit, const char **errp)
{
	struct rc_boot_setting	 now;
	struct execres		 res;
	const char		*before;

	if (s == NULL)
		return (rc_set(w, key, "=", value, errp));
	if (!rc_value_ok(value)) {
		*errp = wfmt(w, "%s cannot be kept in rc.conf", key);
		return (-1);
	}
	if (rc_boot_prepare(w, &now, key, errp) != 0)
		return (-1);
	before = s->assigned != NULL ? s->assigned : s->before;
	if (!rc_same(s->file, now.file) || !rc_same(before, now.before)) {
		*errp = wfmt(w, "%s or its boot file changed before the %s "
		    "could save it", key, edit);
		return (-1);
	}
	s->assigned = value;
	s->prior = NULL;
	if (rc_boot_run(w, s->file, NULL, wfmt(w, "%s=%s", key, value),
	    false, &res) == 0)
		return (0);
	s->prior = before;
	*errp = wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
	return (-1);
}

int
rc_boot_restore(struct work *w, const struct rc_boot_setting *s,
    const char *edit, const char **errp)
{
	struct execres	 res;
	const char	*raw, *arg, *opt, *e = NULL;

	if (s->assigned == NULL)
		return (0);
	if (rc_boot_read(w, s->file, s->key, &raw, &e) != 0) {
		*errp = e != NULL ? e :
		    wfmt(w, "could not read the boot file for %s", s->key);
		return (-1);
	}
	if (rc_same(raw, s->before))
		return (0);
	if (!rc_same(raw, s->assigned) &&
	    (s->prior == NULL || !rc_same(raw, s->prior))) {
		*errp = wfmt(w, "%s changed since the %s", s->key, edit);
		return (-1);
	}
	opt = s->before == NULL ? "-x" : NULL;
	arg = s->before == NULL ? s->key :
	    wfmt(w, "%s=%s", s->key, s->before);
	if (rc_boot_run(w, s->file, opt, arg, false, &res) == 0)
		return (0);
	*errp = wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
	return (-1);
}

/* An empty override and an inherited value are different. */
bool
rc_same(const char *a, const char *b)
{

	return (a == b || (a != NULL && b != NULL && strcmp(a, b) == 0));
}

const char *
rc_assigned(const struct arc_variable *var)
{

	return (var->remove ? NULL : var->value != NULL ? var->value : "");
}

/* Put back one override if it still holds a value written by the job. */
int
rc_restore_override(struct work *w, const struct arc_variable *saved,
    const char *assigned, const struct arc_variable *previous, const char *edit,
    const char **errp)
{
	const char	*current, *effective;
	int		 rc;

	exec_set_secret(true);
	rc = rc_read_override(w, saved->key, &effective, &current, errp);
	if (rc == 0 && !rc_same(current, saved->value)) {
		if (!rc_same(current, assigned) && (previous == NULL ||
		    !rc_same(current, rc_assigned(previous)))) {
			*errp = wfmt(w, "%s changed since the %s", saved->key,
			    edit);
			rc = -1;
		} else
			rc = rc_restore_value(w, saved->key, saved->value, errp);
	}
	exec_set_secret(false);
	return (rc);
}

/* A later expression may expand to a value assigned by the job. */
int
rc_restore_raw_override(struct work *w, const struct arc_variable *saved,
    const char *assigned, const char *previous, const char *edit,
    const char **errp)
{
	const char	*current, *effective;
	int		 rc;

	exec_set_secret(true);
	rc = rc_read_raw_override(w, saved->key, &effective, &current, errp);
	if (rc == 0 && !rc_same(current, saved->value)) {
		if (rc_same(current, assigned) || (previous != NULL &&
		    rc_same(current, previous)))
			rc = rc_restore_value(w, saved->key, saved->value, errp);
		else {
			*errp = wfmt(w, "%s changed since the %s", saved->key,
			    edit);
			rc = -1;
		}
	}
	exec_set_secret(false);
	return (rc);
}

int
rc_restore_value(struct work *w, const char *name, const char *value,
    const char **errp)
{

	if (value != NULL)
		return (rc_set(w, name, "=", value, errp));
	if (rc_unset(w, name) == 0)
		return (0);
	*errp = wfmt(w, "could not unset %s", name);
	return (-1);
}

/* Attempt every saved variable even if one cannot be restored. */
int
rc_restore_vars(struct work *w, const struct arc_variable *vars, size_t n,
    const char **errp)
{
	const struct arc_variable	*v;
	const char			*e;
	size_t				 i;
	int				 rc;

	rc = 0;
	*errp = NULL;
	for (i = 0; i < n; i++) {
		v = &vars[i];
		exec_set_secret(true);
		if (rc_restore_value(w, v->key, v->value, &e) != 0) {
			if (rc == 0)
				*errp = e;
			rc = -1;
		}
		exec_set_secret(false);
	}
	return (rc);
}

/* Is word one of the words of value? */
static bool
has_word(const char *value, const char *word)
{
	const char	*p;
	size_t		 len;

	len = strlen(word);
	for (p = value; (p = strstr(p, word)) != NULL; p += len)
		if ((p == value || p[-1] == ' ') && (p[len] == '\0' ||
		    p[len] == ' ' || p[len] == '/'))
			return (true);
	return (false);
}

/* Resolve netif's own service files inside its jail, if there is one. */
static int
rc_alias_netif(struct work *w, const char *mode, const char *key,
    struct execres *res)
{
	char	*argv[7];
	int	 n = 0;

	argv[n++] = (char *)(uintptr_t)opts.sysrc_bin;
	if (key != NULL)
		argv[n++] = (char *)(uintptr_t)"-i";
	argv[n++] = (char *)(uintptr_t)mode;
	argv[n++] = (char *)(uintptr_t)"-s";
	argv[n++] = (char *)(uintptr_t)"netif";
	if (key != NULL)
		argv[n++] = (char *)(uintptr_t)key;
	argv[n] = NULL;
	return (run_read(w, scope_jexec(w, argv), res));
}

static int
rc_alias_netif_read(struct work *w, const char *key, const char **value,
    const char **errp)
{
	struct execres	 res;
	size_t		 n;

	*value = NULL;
	if (rc_alias_netif(w, "-n", key, &res) != 0) {
		if (rc_missing(&res))
			return (0);
	} else if (!res.truncated && res.errlen == 0 && res.out != NULL) {
		n = strcspn(res.out, "\n");
		if (res.out[n] == '\0' || res.out[n + 1] == '\0') {
			*value = wstrndup(w, res.out, n);
			return (0);
		}
	}
	*errp = wfmt(w, "could not read boot alias %s", key);
	return (-1);
}

/* A shifted slot needs the same value and source in the boot service. */
static int
rc_alias_same_source(struct work *w, const char *key, const char *value,
    const char **errp)
{
	struct execres	 global, netif;
	const char	*effective, *current;

	if (rc_alias_netif_read(w, key, &effective, errp) != 0)
		return (-1);
	if (rc_origin(w, key, &global) != 0 || global.truncated ||
	    global.outlen == 0 || global.errlen != 0 ||
	    rc_alias_netif(w, "-Fn", key, &netif) != 0 || netif.truncated ||
	    netif.outlen == 0 || netif.errlen != 0) {
		*errp = wfmt(w, "could not check the boot source of %s", key);
		return (-1);
	}
	if (rc_same(global.out, netif.out)) {
		if (rc_same(effective, value))
			return (0);
		if (rc_read(w, key, &current, errp) != 0)
			return (-1);
		if (!rc_same(current, value)) {
			*errp = wfmt(w, "%s changed before the address edit", key);
			return (-1);
		}
	}
	*errp = wfmt(w, "%s has a service-specific boot assignment", key);
	return (-1);
}

/* An empty slot stops boot's scan. Missing slots alone do not stop it. */
static int
rc_alias_check_empty(struct work *w, const char *key, const char **errp)
{
	struct execres	 res;
	const char	*digits, *line, *end;
	unsigned long	 slot;
	size_t		 prefix, keylen, len;

	if (rc_alias_netif(w, "-AN", NULL, &res) != 0 || res.truncated ||
	    res.errlen != 0) {
		*errp = "could not read all boot alias names";
		return (-1);
	}
	keylen = strlen(key);
	for (digits = key + keylen; digits > key &&
	    isdigit((unsigned char)digits[-1]); digits--)
		;
	slot = strtoul(digits, NULL, 10);
	prefix = (size_t)(digits - key);
	for (line = res.out; line != NULL && *line != '\0'; line =
	    end != NULL ? end + 1 : NULL) {
		end = strchr(line, '\n');
		len = end != NULL ? (size_t)(end - line) : strlen(line);
		if (len <= prefix || strncmp(line, key, prefix) != 0 ||
		    !isdigit((unsigned char)line[prefix]) ||
		    (len == keylen && memcmp(line, key, keylen) == 0))
			continue;
		/* Boot also matches suffixes, and may sort a numeric tie later. */
		if (strtoul(line + prefix, NULL, 10) >= slot) {
			*errp = wfmt(w, "%s cannot be emptied because a later "
			    "boot alias would be hidden", key);
			return (-1);
		}
	}
	return (0);
}

static int
rc_alias_terminal(struct work *w, const char *key, const char *current,
    const char **value, const char **errp)
{
	const char	*fallback, *e;

	*value = NULL;
	if (rc_read_mode(w, NULL, key, "-Dn", &fallback, &e) != 0) {
		*errp = wfmt(w, "could not read the default for %s: %s", key, e);
		return (-1);
	}
	if (rc_alias_same_source(w, key, current, errp) != 0)
		return (-1);
	if (fallback != NULL) {
		if (rc_alias_check_empty(w, key, errp) != 0)
			return (-1);
		if (*fallback != '\0')
			*value = "";
	}
	return (0);
}

#define SPARSE_RC "/etc/rc.conf"

struct rc_alias_hit {
	const char	*key;
	const char	*value;
	unsigned long	 number;
	bool		 standalone;
};

struct rc_alias_remove {
	const char	*ifname;
	const char	*addr;
	struct rc_alias_hit boot;
	int		 gap;
	bool		 sparse;
};

static const char *
rc_alias_rooted(struct work *w, const char *path)
{

	if (w->jail == NULL && opts.root != NULL)
		return (wfmt(w, "%s%s", opts.root, path));
	return (path);
}

/* Return the family and binary address of a numeric ifconfig operand. */
static int
rc_alias_numeric(const char *word, unsigned char *ip)
{
	char	 name[INET6_ADDRSTRLEN];
	size_t	 n;

	n = strcspn(word, "/%");
	if (n >= sizeof(name))
		return (AF_UNSPEC);
	memcpy(name, word, n);
	name[n] = '\0';
	if (inet_pton(AF_INET, name, ip) == 1)
		return (AF_INET);
	if (inet_pton(AF_INET6, name, ip) == 1)
		return (AF_INET6);
	return (AF_UNSPEC);
}

enum rc_alias_match {
	RC_ALIAS_NO_MATCH,
	RC_ALIAS_STANDALONE,
	RC_ALIAS_OPTIONS,
	RC_ALIAS_AMBIGUOUS,
};

/*
 * Only a group's first address is primary. network.subr accepts another
 * group at each family keyword and ifconfig accepts options after the
 * primary address. A secondary group would be lost if we unset its key.
 */
static enum rc_alias_match
rc_alias_match(struct work *w, const char *value, const char *addr, int family)
{
	unsigned char	 ip[sizeof(struct in6_addr)], want[sizeof(ip)];
	char		*words, *word, *end, *suffix, *start;
	size_t		 len;
	int		 af, got;
	bool		 primary, group, first;
	enum rc_alias_match match;

	af = rc_alias_numeric(addr, want);
	len = af == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
	start = words = wstrdup(w, value);
	primary = group = first = false;
	match = RC_ALIAS_NO_MATCH;
	while ((word = strsep(&words, " \t")) != NULL) {
		if (*word == '\0')
			continue;
		if (strcmp(word, "inet") == 0 || strcmp(word, "inet6") == 0 ||
		    strcmp(word, "link") == 0 || strcmp(word, "ether") == 0) {
			if (match != RC_ALIAS_NO_MATCH)
				return (RC_ALIAS_AMBIGUOUS);
			family = strcmp(word, "inet") == 0 ? AF_INET :
			    strcmp(word, "inet6") == 0 ? AF_INET6 : AF_LINK;
			group = word != start;
			first = !group;
			primary = false;
			continue;
		}
		if (primary || family != af)
			continue;
		primary = true;
		got = rc_alias_numeric(word, ip);
		/* Ranges, hostnames and other unparsed addresses may match. */
		if (got == AF_UNSPEC)
			return (RC_ALIAS_AMBIGUOUS);
		if (got != af || memcmp(ip, want, len) != 0)
			continue;
		if (group || strchr(word, '%') != NULL)
			return (RC_ALIAS_AMBIGUOUS);
		suffix = strchr(word, '/');
		if (suffix != NULL && (!isdigit((unsigned char)suffix[1]) ||
		    strtoul(suffix + 1, &end, 10) > (af == AF_INET ? 32 : 128) ||
		    *end != '\0'))
			return (RC_ALIAS_AMBIGUOUS);
		match = first && (words == NULL || words[strspn(words, " \t")] ==
		    '\0') ? RC_ALIAS_STANDALONE : RC_ALIAS_OPTIONS;
	}
	return (match);
}

static int
rc_alias_file(struct work *w, const char *path, struct vc_file *f,
    struct stat *sb)
{
	char	*buf;
	size_t	 len;
	int	 rc;

	buf = scope_slurp_stat(w, rc_alias_rooted(w, path), &len, sb);
	if (buf == NULL)
		return (-1);
	rc = vc_parse(f, VC_SH, buf, len, NULL, 0);
	explicit_bzero(buf, len);
	return (rc);
}

static int
rc_file_literal(const struct vc_file *f, const char *key, const char **value)
{
	const struct vc_assign *a;
	size_t			 i;

	*value = NULL;
	if (!vc_sh_settled(f, key))
		return (-1);
	for (i = 0; i < f->na; i++) {
		a = &f->a[i];
		if (strcmp(a->name, key) != 0)
			continue;
		if (*value != NULL || a->nstmt != 1 || a->value == NULL)
			return (-1);
		*value = a->value;
	}
	return (0);
}

struct service_boot_layer {
	const char	*file, *before, *assigned, *prior;
	bool		 attempted, failed;
};

struct service_boot_var {
	const char		   *key;
	struct service_boot_layer *layers;
	size_t			    n;
	size_t			    create_at;
	bool			    removes;
};

/* The parser supplies the value span. Recognize a single parameter read. */
static bool
service_boot_depends(const struct vc_file *f, const struct vc_assign *a,
    const char *key)
{
	const char *p, *end;
	size_t	    n;

	p = f->text + a->voff;
	end = f->text + a->vend;
	if (end - p >= 2 && *p == '"' && end[-1] == '"') {
		p++;
		end--;
	}
	if (p == end || *p++ != '$')
		return (true);
	if (end - p >= 2 && *p == '{' && end[-1] == '}') {
		p++;
		end--;
	}
	n = strspn(p, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "abcdefghijklmnopqrstuvwxyz0123456789_");
	return (n == 0 || n != (size_t)(end - p) || isdigit((unsigned char)*p) ||
	    (n == strlen(key) && strncmp(p, key, n) == 0));
}

/* Only assignments that sysrc can remove and put back individually. */
static int
service_boot_read(struct work *w, const char *file, const char *key,
    const char **value, bool missing_ok, bool may_remove)
{
	struct work		 read;
	struct stat		 sb;
	struct vc_file		 f;
	const struct vc_assign	*a;
	const char		*raw, *line;
	char			*buf;
	size_t			 i, length;
	bool			 found;
	int			 rc;

	*value = NULL;
	work_init(&read);
	read.jail = w->jail;
	read.jid = w->jid;
	read.jroot = w->jroot;
	buf = scope_slurp_stat(&read, file, &length, &sb);
	if (buf == NULL) {
		rc = missing_ok && errno == ENOENT ? 0 : -1;
		work_free(&read);
		return (rc);
	}
	rc = vc_parse(&f, VC_SH, buf, length, NULL, 0);
	explicit_bzero(buf, length);
	work_free(&read);
	if (rc != 0)
		return (-1);
	rc = rc_file_literal(&f, key, &raw);
	found = false;
	for (i = 0; rc == 0 && i < f.na; i++) {
		a = &f.a[i];
		if (strcmp(a->name, key) != 0) {
			/* sysrc would append the restored assignment after this. */
			if (may_remove && found && (a->flags & VC_COMPUTED) != 0 &&
			    service_boot_depends(&f, a, key))
				rc = -1;
			continue;
		}
		found = true;
		line = f.text + a->soff;
		line += strspn(line, " \t");
		length = strlen(key);
		if (strncmp(line, key, length) != 0 || line[length] != '=' ||
		    a->send <= a->soff || memchr(f.text + a->soff, '\n',
		    a->send - a->soff - 1) != NULL)
			rc = -1;
	}
	if (rc == 0 && raw != NULL)
		*value = wstrdup(w, raw);
	explicit_bzero(f.text, f.len);
	vc_free(&f);
	return (rc);
}

static char *
service_boot_files(struct work *w)
{
	struct execres	 res;

	if (rc_boot_run(w, NULL, "-n", "rc_conf_files", true, &res) != 0)
		return (NULL);
	return (rc_boot_line(w, &res));
}

static struct service_boot_var *
service_boot_find(struct service_boot_change *change, const char *key)
{
	size_t	 i;

	for (i = 0; i < change->n; i++)
		if (strcmp(change->vars[i].key, key) == 0)
			return (&change->vars[i]);
	return (NULL);
}

int
service_boot_prepare(struct work *w, struct service_boot_change *change,
    const struct arc_variable *vars, size_t n, const char **errp)
{
	struct service_boot_var	*var;
	struct service_boot_layer *layer;
	const char		*key, *native, *effective, *winning, *origin, *e;
	char			*list, *file, **paths;
	size_t			 i, j, nf, cap;
	int			 rc;

	change->files = service_boot_files(w);
	if (change->files == NULL)
		goto files_unknown;
	list = wstrdup(w, change->files);
	paths = NULL;
	nf = cap = 0;
	while ((file = strsep(&list, " \t")) != NULL) {
		if (*file == '\0')
			continue;
		if (*file != '/' || file[strlen(file) - 1] == '/' ||
		    !rc_value_ok(file) || strpbrk(file, "*?[") != NULL ||
		    strstr(file, "//") != NULL || strstr(file, "/./") != NULL ||
		    strstr(file, "/../") != NULL ||
		    strcmp(strrchr(file, '/'), "/.") == 0 ||
		    strcmp(strrchr(file, '/'), "/..") == 0 ||
		    strcmp(file, "/etc/defaults/rc.conf") == 0)
			goto files_unknown;
		for (j = 0; j < nf && strcmp(paths[j], file) != 0; j++)
			;
		if (j == nf) {
			paths = wgrow(w, paths, nf, &cap, sizeof(*paths));
			paths[nf++] = file;
		}
	}
	if (nf == 0)
		goto files_unknown;
	change->vars = wcalloc(w, n, sizeof(*change->vars));
	for (i = 0; i < n; i++) {
		key = vars[i].key;
		if (service_boot_find(change, key) != NULL)
			continue;
		var = &change->vars[change->n++];
		var->key = key;
		for (j = i; j < n; j++)
			if (vars[j].remove && strcmp(vars[j].key, key) == 0) {
				var->removes = true;
				break;
			}
		var->n = nf;
		var->layers = wcalloc(w, nf, sizeof(*var->layers));
		winning = NULL;
		file = NULL;
		for (j = 0; j < nf; j++) {
			layer = &var->layers[j];
			layer->file = paths[j];
			if (service_boot_read(w, layer->file, key, &layer->before,
			    true, var->removes) != 0 || !rc_value_ok(layer->before))
				goto unrestorable;
			if (layer->before != NULL) {
				file = paths[j];
				winning = layer->before;
			}
		}
		exec_set_secret(true);
		rc = rc_read_raw_override(w, key, &effective, &native, &e);
		exec_set_secret(false);
		if (rc != 0 || rc_boot_origin(w, NULL, key, &origin) != 0)
			goto unrestorable;
		if (!rc_same(winning, native) || !rc_same(file, origin) ||
		    (native != NULL && !rc_same(native, effective)))
			goto unrestorable;
	}
	return (0);
unrestorable:
	*errp = wfmt(w, "not changed: %s cannot be put back through sysrc", key);
	return (-1);
files_unknown:
	*errp = "not changed: could not establish the jail's boot files";
	return (-1);
}

static int
service_boot_write(struct work *w, const char *key, const char *file,
    const char *value, const char **errp)
{
	struct execres	 res;

	if (undo_jail_scope(w, "service job", errp) != 0)
		return (-1);
	if (rc_boot_run(w, file, value == NULL ? "-x" : NULL, value == NULL ?
	    key : wfmt(w, "%s=%s", key, value), false, &res) == 0)
		return (0);
	*errp = value == NULL ? wfmt(w, "could not unset %s in %s", key, file) :
	    wtext(w, wmask(w, exec_error(w, &res, "sysrc")));
	return (-1);
}

int
service_boot_apply(struct work *w, struct service_boot_change *change,
    const char *key, const char *value, const char **errp)
{
	struct service_boot_var	*var;
	struct service_boot_layer *layer, *target;
	const char		*raw, *expected;
	size_t			 i;

	var = service_boot_find(change, key);
	if (undo_jail_scope(w, "service job", errp) != 0)
		return (-1);
	if (var == NULL || !rc_same(change->files, service_boot_files(w))) {
		*errp = wfmt(w, "the boot files for %s changed before writing", key);
		return (-1);
	}
	target = &var->layers[var->create_at];
	for (i = 0; i < var->n; i++) {
		layer = &var->layers[i];
		expected = layer->attempted ? layer->assigned : layer->before;
		if (service_boot_read(w, layer->file, key, &raw,
		    layer->before == NULL, value == NULL && layer->before != NULL)
		    != 0 || !rc_same(raw, expected))
			goto conflict;
		if (raw != NULL)
			target = layer;
	}
	for (i = 0; i < var->n; i++) {
		layer = &var->layers[i];
		expected = layer->attempted ? layer->assigned : layer->before;
		if (value != NULL ? layer != target : expected == NULL)
			continue;
		if (service_boot_read(w, layer->file, key, &raw,
		    layer->before == NULL, value == NULL && layer->before != NULL)
		    != 0 || !rc_same(raw, expected))
			goto conflict;
		layer->prior = expected;
		layer->assigned = value;
		layer->attempted = change->attempted = true;
		layer->failed = service_boot_write(w, key, layer->file, value,
		    errp) != 0;
		if (layer->failed)
			return (-1);
	}
	return (0);
conflict:
	*errp = wfmt(w, "%s in %s changed before writing", key, layer->file);
	return (-1);
}

int
service_boot_undo(struct work *w, struct service_boot_change *change,
    const char **errp)
{
	struct service_boot_var	*var;
	struct service_boot_layer *layer;
	const char		*raw, *e;
	size_t			 i, j;

	*errp = NULL;
	if (!change->attempted)
		return (0);
	if (undo_jail_scope(w, "service job", errp) != 0)
		return (-1);
	for (i = 0; i < change->n; i++) {
		var = &change->vars[i];
		for (j = 0; j < var->n; j++) {
			layer = &var->layers[j];
			if (!layer->attempted)
				continue;
			if (service_boot_read(w, layer->file, var->key, &raw,
			    layer->before == NULL, false) != 0)
				e = wfmt(w, "%s changed in %s", var->key,
				    layer->file);
			else if (rc_same(raw, layer->before))
				continue;
			else if (rc_same(raw, layer->assigned) ||
			    (layer->failed && rc_same(raw, layer->prior))) {
				if (service_boot_write(w, var->key, layer->file,
				    layer->before, &e) == 0)
					continue;
			} else
				e = wfmt(w, "%s changed in %s", var->key,
				    layer->file);
			if (*errp == NULL)
				*errp = e;
		}
	}
	return (*errp == NULL ? 0 : -1);
}

/*
 * Defining a previously absent key can change a parameter expansion as
 * surely as removing the old one. Refuse both, including in other layers.
 * Treat even a quoted or commented reference conservatively.
 */
static bool
rc_mentions(const char *text, const char *key)
{
	const char	*p;
	size_t		 len;

	len = strlen(key);
	for (p = text; (p = strchr(p, '$')) != NULL; ) {
		p++;
		if (*p == '{') {
			p++;
			if (*p == '#')
				p++;
		}
		if (strncmp(p, key, len) == 0 && p[len] != '_' &&
		    !isalnum((unsigned char)p[len]))
			return (true);
	}
	return (false);
}

static int
rename_references(struct work *w, const struct service_boot_var *var,
    const char *other, const char **errp)
{
	const char	*file;
	char		*text;
	size_t		 i, len;
	bool		 unsafe;

	for (i = 0; i < var->n; i++) {
		file = var->layers[i].file;
		text = scope_slurp(w, file, &len);
		if (text == NULL) {
			if (errno == ENOENT && var->layers[i].before == NULL)
				continue;
			*errp = wfmt(w, "cannot check boot references in %s", file);
			return (-1);
		}
		unsafe = strlen(text) != len || rc_mentions(text, var->key) ||
		    rc_mentions(text, other);
		explicit_bzero(text, len);
		if (unsafe) {
			*errp = wfmt(w, "cannot safely rename a key referenced "
			    "in %s", file);
			return (-1);
		}
	}
	return (0);
}

/*
 * Move a literal assignment and its single reference in a boot list.
 * Keep the name in position. Publish the replacement before changing
 * the list, and keep the old assignment until the list is verified.
 */
int
rc_rename_listed(struct work *w, const char *list, const char *words,
    const char *prefix, const char *old, const char *name, const char *value,
    const char **errp)
{
	struct service_boot_change change = { 0 }, one;
	struct service_boot_layer *layer;
	struct arc_variable vars[3] = { 0 };
	const char	*before[3], *after[3], *raw, *e, *failed;
	char		*copy, *it, *word, *at;
	size_t		 i, j, owner;

	if (!rc_name_ok(name) || strlen(name) > 64 || !rc_name_ok(old)) {
		*errp = "invalid boot entry name";
		return (-1);
	}
	if (strcmp(old, name) == 0)
		return (0);
	copy = wstrdup(w, words);
	at = NULL;
	for (it = copy; (word = strsep(&it, " \t")) != NULL; ) {
		if (strcmp(word, name) == 0 ||
		    (strcmp(word, old) == 0 && at != NULL)) {
			*errp = wfmt(w, "rename would duplicate a name in %s", list);
			return (-1);
		}
		if (strcmp(word, old) == 0)
			at = word;
	}
	if (at == NULL) {
		*errp = wfmt(w, "%s is not listed in %s", old, list);
		return (-1);
	}
	vars[0].key = wfmt(w, "%s%s", prefix, name);
	vars[1].key = list;
	vars[2].key = wfmt(w, "%s%s", prefix, old);
	vars[2].remove = true;
	before[0] = after[2] = NULL;
	before[1] = words;
	before[2] = after[0] = value;
	after[1] = wfmt(w, "%.*s%s%s", (int)(at - copy), words, name,
	    words + (at - copy) + strlen(old));
	if (rc_read(w, vars[0].key, &raw, errp) != 0)
		return (-1);
	if (raw != NULL) {
		*errp = wfmt(w, "%s is already defined", vars[0].key);
		return (-1);
	}
	if (service_boot_prepare(w, &change, vars, nitems(vars), errp) != 0)
		return (-1);
	if (change.n != nitems(vars)) {
		*errp = "a boot entry cannot also be its own list";
		return (-1);
	}
	if (rename_references(w, &change.vars[2], vars[0].key, errp) != 0)
		return (-1);
	/* A shadowed assignment cannot be moved without losing a layer. */
	owner = 0;
	for (i = 0; i < nitems(vars); i++) {
		raw = NULL;
		for (j = 0; j < change.vars[i].n; j++) {
			layer = &change.vars[i].layers[j];
			if (layer->before == NULL)
				continue;
			if (raw != NULL)
				goto conflict;
			raw = layer->before;
			if (i == 2)
				owner = j;
		}
		if (!rc_same(raw, before[i]))
			goto conflict;
	}
	change.vars[0].create_at = owner;
	for (i = 0; i < nitems(vars); i++) {
		if (service_boot_apply(w, &change, vars[i].key, after[i],
		    &failed) != 0)
			goto rollback;
		/* A later write may have raced an edit of an earlier key. */
		for (j = 0; !w->dry && j <= i; j++) {
			if (rc_read(w, vars[j].key, &raw, &failed) == 0 &&
			    rc_same(raw, after[j]))
				continue;
			failed = wfmt(w, "could not verify %s", vars[j].key);
			goto rollback;
		}
	}
	return (0);
conflict:
	*errp = wfmt(w, "%s changed or has multiple definitions", vars[i].key);
	return (-1);
rollback:
	/* Never remove the replacement while the list may still need it. */
	one = change;
	one.n = 1;
	for (j = i + 1; !w->dry && j > 0; j--) {
		one.vars = &change.vars[j - 1];
		if (service_boot_undo(w, &one, &e) == 0) {
			if (rc_read(w, vars[j - 1].key, &raw, &e) == 0 &&
			    rc_same(raw, before[j - 1]))
				continue;
			e = wfmt(w, "could not verify %s", vars[j - 1].key);
		}
		*errp = wfmt(w, "rename failed: %s. Rollback failed: %s",
		    failed, e);
		return (-1);
	}
	*errp = wfmt(w, "rename failed: %s", failed);
	return (-1);
}

/* Unsetting one local literal must not expose a second assignment. */
static int
rc_alias_sparse_literal(struct work *w, const char *key, const char **value,
    const char **errp)
{
	struct execres	 list;
	struct vc_file	 f;
	struct stat	 sb;
	const char	*v;
	char		*files, *path;
	bool		 canonical, seen, valid;

	*value = NULL;
	if (rc_alias_netif(w, "-l", NULL, &list) != 0 || list.outlen == 0 ||
	    list.truncated || list.errlen != 0)
		goto ambiguous;
	files = wstrdup(w, list.out);
	seen = false;
	while ((path = strsep(&files, " \t\n")) != NULL) {
		if (*path == '\0')
			continue;
		if (*path != '/')
			goto ambiguous;
		canonical = strcmp(path, SPARSE_RC) == 0;
		if (rc_alias_file(w, path, &f, &sb) != 0) {
			if (!canonical && errno == ENOENT)
				continue;
			goto ambiguous;
		}
		valid = rc_file_literal(&f, key, &v) == 0 &&
		    (v == NULL || (canonical && !seen));
		if (canonical && valid && v != NULL)
			*value = wstrdup(w, v);
		seen |= canonical;
		vc_free(&f);
		if (!valid)
			goto ambiguous;
	}
	if (seen)
		return (0);
ambiguous:
	*errp = wfmt(w, "%s needs one literal assignment in " SPARSE_RC, key);
	return (-1);
}

/* The native boot inventory includes names beyond a gap and legacy keys. */
static int
rc_alias_find(struct work *w, const struct rc_alias_remove *remove,
    struct rc_alias_hit *hit, const char **errp)
{
	struct execres	 res;
	enum rc_alias_match match;
	const char	*v, *prefix, *legacy, *list, *range;
	char		**argv, *lines, *name, *end, *items, *item;
	unsigned long	 n, empty;
	size_t		 len, oldlen, namelen, argc, cap, i;
	bool		 numbered, old;

	memset(hit, 0, sizeof(*hit));
	if (rc_alias_netif(w, "-AN", NULL, &res) != 0 || res.truncated ||
	    res.errlen != 0) {
		*errp = "could not read all boot alias names";
		return (-1);
	}
	prefix = wfmt(w, "ifconfig_%s_alias", remove->ifname);
	legacy = wfmt(w, "ipv6_%s", prefix);
	list = wfmt(w, "%ses", prefix);
	range = wfmt(w, "ipv4_addrs_%s", remove->ifname);
	len = strlen(prefix);
	oldlen = strlen(legacy);
	lines = res.out != NULL ? wstrdup(w, res.out) : NULL;
	cap = 0;
	argv = wgrow(w, NULL, 0, &cap, sizeof(*argv));
	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-i";
	argv[2] = (char *)(uintptr_t)"-s";
	argv[3] = (char *)(uintptr_t)"netif";
	argc = 4;
	while ((name = strsep(&lines, "\n")) != NULL) {
		numbered = strncmp(name, prefix, len) == 0 &&
		    isdigit((unsigned char)name[len]);
		old = strncmp(name, legacy, oldlen) == 0 &&
		    isdigit((unsigned char)name[oldlen]);
		if (!numbered && !old && strcmp(name, list) != 0 &&
		    strcmp(name, range) != 0)
			continue;
		if (!rc_name_ok(name))
			goto unavailable;
		argv = wgrow(w, argv, argc, &cap, sizeof(*argv));
		argv[argc++] = name;
	}
	if (argc == 4)
		return (0);

	/* Named output must have one line for each requested key, in order. */
	argv = wgrow(w, argv, argc, &cap, sizeof(*argv));
	argv[argc] = NULL;
	if (run_read(w, scope_jexec(w, argv), &res) != 0 || res.truncated ||
	    res.errlen != 0 || res.outlen == 0)
		goto unavailable;
	lines = wstrdup(w, res.out);
	empty = ULONG_MAX;
	for (i = 4; i < argc; i++) {
		name = argv[i];
		namelen = strlen(name);
		item = strsep(&lines, "\n");
		if (item == NULL || strncmp(item, name, namelen) != 0 ||
		    strncmp(item + namelen, ": ", 2) != 0)
			goto unavailable;
		v = item + namelen + 2;
		numbered = strncmp(name, prefix, len) == 0 &&
		    isdigit((unsigned char)name[len]);
		old = strncmp(name, legacy, oldlen) == 0;
		end = NULL;
		n = numbered ? strtoul(name + len, &end, 10) : ULONG_MAX;
		if (numbered && *v == '\0' && n < empty)
			empty = n;
		if (strcmp(name, range) == 0) {
			items = wstrdup(w, v);
			while ((item = strsep(&items, " \t")) != NULL)
				if (rc_alias_match(w, item, remove->addr,
				    AF_INET) != RC_ALIAS_NO_MATCH)
					goto ambiguous;
			continue;
		}
		match = rc_alias_match(w, v, remove->addr, numbered ? AF_INET :
		    old ? AF_INET6 : AF_LINK);
		if (match == RC_ALIAS_NO_MATCH)
			continue;
		if (match == RC_ALIAS_AMBIGUOUS || !numbered || *end != '\0' ||
		    n == ULONG_MAX || (name[len] == '0' && name[len + 1] != '\0'))
			goto ambiguous;
		if (hit->key != NULL) {
			*errp = wfmt(w, "%s and %s contain the same boot address",
			    hit->key, name);
			return (-1);
		}
		hit->key = name;
		hit->number = n;
		hit->value = v;
		hit->standalone = match == RC_ALIAS_STANDALONE;
	}
	if (lines != NULL && *lines != '\0')
		goto unavailable;
	if (hit->key != NULL && empty <= hit->number) {
		*errp = wfmt(w, "%s is beyond an empty boot alias", hit->key);
		return (-1);
	}
	return (0);
ambiguous:
	*errp = wfmt(w, "%s may keep the address in an unsupported boot alias",
	    name);
	return (-1);
unavailable:
	*errp = "could not read the boot alias values";
	return (-1);
}

static int
rc_alias_sparse_owner(struct work *w, const struct rc_alias_remove *remove,
    const char **errp)
{
	struct execres	 netif;
	const char	*key, *v, *raw;

	key = remove->boot.key;
	if (rc_alias_netif(w, "-Fn", key, &netif) != 0 || netif.truncated ||
	    netif.errlen != 0 || netif.outlen == 0)
		goto unknown;
	if (!remove->boot.standalone || !rc_same(netif.out, SPARSE_RC "\n")) {
		*errp = wfmt(w, "%s needs a standalone alias in " SPARSE_RC, key);
		return (-1);
	}
	if (rc_alias_netif_read(w, wfmt(w, "ifconfig_%s_alias%d",
	    remove->ifname, remove->gap), &v, errp) != 0)
		return (-1);
	if (v != NULL) {
		*errp = wfmt(w, "the gap before %s is no longer missing", key);
		return (-1);
	}
	if (rc_read_mode(w, NULL, key, "-Dn", &v, errp) != 0)
		return (-1);
	if (v != NULL) {
		*errp = wfmt(w, "%s has an inherited boot assignment", key);
		return (-1);
	}
	if (rc_alias_sparse_literal(w, key, &raw, errp) != 0)
		return (-1);
	if (!rc_same(raw, remove->boot.value)) {
		*errp = wfmt(w, "%s is not a literal boot assignment", key);
		return (-1);
	}
	return (0);
unknown:
	*errp = wfmt(w, "could not check the boot source of %s", key);
	return (-1);
}

/* Edit the parsed assignment without rewriting any unrelated line. */
static int
rc_alias_sparse_edit(struct work *w, const struct arc_variable *saved,
    bool restore, const char **errp)
{
	struct vc_file	 f;
	struct stat	 sb;
	const char	*path, *current;
	int		 step, rc;

	path = rc_alias_rooted(w, SPARSE_RC);
	if (rc_alias_file(w, SPARSE_RC, &f, &sb) != 0) {
		*errp = wfmt(w, "%s: %s", SPARSE_RC, strerror(errno));
		return (-1);
	}
	rc = -1;
	if (rc_file_literal(&f, saved->key, &current) != 0 ||
	    !rc_same(current, restore ? NULL : saved->value)) {
		*errp = wfmt(w, "%s changed before the address edit", saved->key);
		goto done;
	}
	if ((restore ? vc_set(&f, saved->key, saved->value, NULL, 0) :
	    vc_unset(&f, saved->key, NULL, 0)) != 0) {
		*errp = wfmt(w, "could not edit %s: %s", saved->key, strerror(errno));
		goto done;
	}
	if (undo_jail_scope(w, "interface address change", errp) != 0)
		goto done;
	step = step_begin(w, STEP_FILE, "write", "%s", SPARSE_RC);
	if (scope_replace_checked(w, path, f.text, f.len, &sb) != 0) {
		*errp = wfmt(w, "%s: %s", SPARSE_RC, strerror(errno));
		step_end(w, step, false, "%s", *errp);
		goto done;
	}
	step_end(w, step, true, NULL);
	if (!w->dry) {
		if (rc_alias_netif_read(w, saved->key, &current, errp) != 0)
			goto done;
		if (!rc_same(current, restore ? saved->value : NULL)) {
			*errp = wfmt(w, "could not verify the edit to %s", saved->key);
			goto done;
		}
	}
	rc = 0;
done:
	vc_free(&f);
	return (rc);
}

static int
rc_alias_sparse_undo(struct work *w, const struct rc_alias_change *change,
    const char **errp)
{
	const struct arc_variable *saved;
	const char	*current, *effective;
	struct rc_alias_hit hit;

	saved = &change->slots[0].saved;

	if (rc_alias_sparse_literal(w, saved->key, &current, errp) != 0 ||
	    rc_alias_netif_read(w, saved->key, &effective, errp) != 0)
		return (-1);
	if (rc_same(current, saved->value) && rc_same(current, effective))
		return (0);
	if (current != NULL || effective != NULL) {
		*errp = wfmt(w, "%s changed since the address edit", saved->key);
		return (-1);
	}
	if (rc_alias_find(w, change->remove, &hit, errp) != 0)
		return (-1);
	if (hit.key != NULL) {
		*errp = wfmt(w, "%s now keeps the address of %s", hit.key,
		    saved->key);
		return (-1);
	}
	if (undo_jail_scope(w, "interface address change", errp) != 0)
		return (-1);
	return (rc_alias_sparse_edit(w, saved, true, errp));
}

/*
 * CARP options can precede the address, including a pass word that
 * itself looks like an IP address. Never remove a whole assignment
 * when it also contains another address or belongs to another VHID.
 */
static enum rc_alias_match
rc_carp_match(struct work *w, const char *line, const char *addr,
    const char *vhid)
{
	unsigned char	 ip[sizeof(struct in6_addr)], want[sizeof(ip)];
	char		*p, *word;
	const char	*owner;
	int		 af, got, count;
	bool		 match, skip, ambiguous;

	af = rc_alias_numeric(addr, want);
	if (af == AF_UNSPEC)
		return (RC_ALIAS_AMBIGUOUS);
	owner = NULL;
	count = 0;
	match = skip = ambiguous = false;
	p = wstrdup(w, line);
	while ((word = strsep(&p, " \t")) != NULL) {
		if (*word == '\0')
			continue;
		if (skip) {
			skip = false;
			continue;
		}
		if (strcmp(word, "pass") == 0) {
			skip = true;
			continue;
		}
		if (strcmp(word, "vhid") == 0) {
			if (owner != NULL || p == NULL)
				ambiguous = true;
			if (p != NULL) {
				p += strspn(p, " \t");
				owner = strsep(&p, " \t");
			}
			continue;
		}
		got = rc_alias_numeric(word, ip);
		if (got == AF_UNSPEC)
			continue;
		count++;
		if (got == af && memcmp(ip, want, af == AF_INET ?
		    sizeof(struct in_addr) : sizeof(ip)) == 0) {
			match = true;
			if (strchr(word, '%') != NULL)
				ambiguous = true;
		}
	}
	if (!match)
		return (RC_ALIAS_NO_MATCH);
	if (skip || ambiguous || count != 1 || !rc_same(owner, vhid))
		return (RC_ALIAS_AMBIGUOUS);
	return (RC_ALIAS_STANDALONE);
}

/* Plan edits to the contiguous slots. Boot may read beyond a missing slot. */
static int
rc_alias_plan(struct work *w, const char *ifname, const char *af,
    const char *addr, const char *spec, bool remove, bool tracked,
    const char *vhid, struct rc_alias_change *change, const char **errp)
{
	struct rc_alias_slot	*slot;
	struct rc_alias_remove	*saved;
	const char		*names[ALIAS_MAX], *values[ALIAS_MAX];
	const char		*v, *effective, *override, *tail;
	int			 n, at, first, end, i;

	memset(change, 0, sizeof(*change));
	ifname = rc_ifname(w, ifname);
	at = -1;
	for (n = 0; n < ALIAS_MAX; n++) {
		names[n] = wfmt(w, "ifconfig_%s_alias%d", ifname, n);
		if (!tracked && vhid == NULL)
			v = rc_get(w, names[n]);
		else if (rc_read(w, names[n], &v, errp) != 0) {
			if (vhid != NULL)
				*errp = wfmt(w, "%s could not be read for rollback",
				    names[n]);
			return (-1);
		}
		values[n] = v;
		if (v == NULL || v[0] == '\0')
			break;
		if (remove && tracked)
			continue;
		if (vhid == NULL) {
			if (at == -1 && has_word(v, addr))
				at = n;
			continue;
		}
		switch (rc_carp_match(w, v, addr, vhid)) {
		case RC_ALIAS_NO_MATCH:
			continue;
		case RC_ALIAS_STANDALONE:
			if (at == -1) {
				at = n;
				continue;
			}
			/* FALLTHROUGH */
		default:
			*errp = wfmt(w, "%s does not identify a unique saved "
			    "CARP address for vhid %s", names[n], vhid);
			return (-1);
		}
	}
	if (vhid != NULL && n == ALIAS_MAX) {
		*errp = "too many aliases in rc.conf";
		return (-1);
	}
	if (remove && tracked) {
		saved = wcalloc(w, 1, sizeof(*saved));
		saved->ifname = ifname;
		saved->addr = addr;
		saved->gap = n;
		change->remove = saved;
		if (rc_alias_find(w, saved, &saved->boot, errp) != 0)
			return (-1);
		if (saved->boot.key == NULL)
			return (0);
		saved->sparse = saved->boot.number >= (unsigned long)n;
		if (saved->sparse) {
			if (rc_alias_sparse_owner(w, saved, errp) != 0)
				return (-1);
			slot = change->slots = wcalloc(w, 1, sizeof(*slot));
			change->nslots = 1;
			slot->saved.key = saved->boot.key;
			slot->saved.value = saved->boot.value;
			return (0);
		}
		at = (int)saved->boot.number;
		if (!rc_same(values[at], saved->boot.value)) {
			*errp = wfmt(w, "%s differs from its boot assignment",
			    saved->boot.key);
			return (-1);
		}
	}
	tail = NULL;
	if (!remove) {
		if (at != -1)
			return (0);	/* kept already */
		if (n == ALIAS_MAX) {
			*errp = "too many aliases in rc.conf";
			return (-1);
		}
		first = n;
		end = n + 1;
	} else {
		if (at == -1)
			return (0);	/* not kept: nothing to forget */
		first = at;
		end = n;
		if (tracked && rc_alias_terminal(w, names[end - 1],
		    values[end - 1], &tail, errp) != 0)
			return (-1);
	}
	change->nslots = (size_t)(end - first);
	change->slots = wcalloc(w, change->nslots, sizeof(*change->slots));
	for (i = first; i < end; i++) {
		override = NULL;
		if (tracked) {
			if (remove && i + 1 < end &&
			    rc_alias_same_source(w, names[i], values[i], errp) != 0)
				return (-1);
			if (rc_read_raw_override(w, names[i], &effective, &override,
			    errp) != 0)
				return (-1);
			if (!rc_same(effective, values[i])) {
				*errp = wfmt(w, "%s changed while reading "
				    "the boot aliases", names[i]);
				return (-1);
			}
			if (!rc_value_ok(override)) {
				*errp = wfmt(w, "%s cannot be put back through "
				    "sysrc", names[i]);
				return (-1);
			}
		}
		slot = &change->slots[i - first];
		slot->saved.key = (char *)(uintptr_t)names[i];
		slot->saved.value = (char *)(uintptr_t)override;
		slot->effective = values[i];
		slot->assigned = !remove ? wfmt(w, "%s %s", af, spec) :
		    i + 1 < n ? values[i + 1] : tail;
	}
	return (0);
}

static int
rc_alias_write(struct work *w, struct rc_alias_change *change, bool recheck,
    const char **errp)
{
	const struct rc_alias_slot	*slot;
	const char			*key, *v, *effective, *current, *tail;
	const struct rc_alias_remove	*remove;
	struct rc_alias_hit		 hit;
	size_t				 i;
	bool				 sparse;

	remove = change->remove;
	sparse = remove != NULL && remove->sparse;
	if (recheck && remove != NULL) {
		if (rc_alias_find(w, remove, &hit, errp) != 0)
			return (-1);
		if (!rc_same(remove->boot.key, hit.key) ||
		    !rc_same(remove->boot.value, hit.value)) {
			key = remove->boot.key != NULL ? remove->boot.key : hit.key;
			*errp = wfmt(w, "%s changed before the address edit", key);
			return (-1);
		}
		if (sparse && rc_alias_sparse_owner(w, remove, errp) != 0)
			return (-1);
		if (!sparse) {
			for (i = 0; i + 1 < change->nslots; i++) {
				slot = &change->slots[i];
				if (rc_alias_same_source(w, slot->saved.key,
				    slot->effective, errp) != 0)
					return (-1);
			}
		}
		if (undo_jail_scope(w, "interface address change", errp) != 0)
			return (-1);
	}
	for (i = 0; i < change->nslots; i++) {
		slot = &change->slots[i];
		key = slot->saved.key;
		v = slot->assigned;
		if (recheck && !sparse) {
			if (rc_read_raw_override(w, key, &effective, &current,
			    errp) != 0)
				return (-1);
			if (!rc_same(current, slot->saved.value) ||
			    !rc_same(effective, slot->effective)) {
				*errp = wfmt(w, "%s changed before the address edit",
				    key);
				return (-1);
			}
			if (i + 1 == change->nslots) {
				if (rc_alias_terminal(w, key, slot->effective, &tail,
				    errp) != 0)
					return (-1);
				if (!rc_same(v, tail)) {
					*errp = wfmt(w, "the default for %s changed "
					    "before the address edit", key);
					return (-1);
				}
			}
			if (undo_jail_scope(w, "interface address change", errp) != 0)
				return (-1);
		}
		/* An assignment or unset can take effect before sysrc fails. */
		if (!w->dry)
			change->attempted++;
		if (sparse) {
			if (rc_alias_sparse_edit(w, &slot->saved, false, errp) != 0)
				return (-1);
		} else if (v != NULL) {
			if (rc_set(w, key, "=", v, errp) != 0)
				return (-1);
		} else if (rc_unset(w, key) != 0) {
			*errp = wfmt(w, "could not unset %s", key);
			return (-1);
		}
	}
	return (0);
}

/* CARP uses the numbered alias edits with per-file boot rollback. */
int
rc_carp_alias_plan(struct work *w, const struct arc_job_spec *sp,
    const char *af, const char *spec, struct rc_alias_change *change,
    const char **errp)
{
	const char	*addr;

	addr = wstrndup(w, sp->address, strcspn(sp->address, "/"));
	return (rc_alias_plan(w, sp->interface, af, addr, spec, spec == NULL,
	    false, carp_vhid_of(sp), change, errp));
}

int
rc_alias_remove_prepare(struct work *w, const char *ifname, const char *addr,
    struct rc_alias_change *change, const char **errp)
{

	return (rc_alias_plan(w, ifname, NULL, addr, NULL, true, true, NULL,
	    change, errp));
}

int
rc_alias_remove_apply(struct work *w, struct rc_alias_change *change,
    const char **errp)
{

	if (undo_jail_scope(w, "interface address change", errp) != 0)
		return (-1);
	return (rc_alias_write(w, change, true, errp));
}

int
rc_alias_tracked(struct work *w, const char *ifname, const char *af,
    const char *addr, const char *spec, bool remove,
    struct rc_alias_change *change, const char **errp)
{
	struct rc_alias_change	 plan;
	bool			 tracked = change != NULL;

	if (!tracked)
		change = &plan;
	if (rc_alias_plan(w, ifname, af, addr, spec, remove, tracked, NULL,
	    change, errp) != 0)
		return (-1);
	return (rc_alias_write(w, change, false, errp));
}

/* Restore each attempted slot only while it holds the job's override. */
int
rc_alias_undo(struct work *w, const struct rc_alias_change *change,
    const char **errp)
{
	const struct rc_alias_slot	*slot;
	const char			*e;
	size_t				 i;
	int				 rc;

	*errp = NULL;
	if (change->attempted != 0 && change->remove != NULL &&
	    change->remove->sparse) {
		exec_set_secret(true);
		rc = rc_alias_sparse_undo(w, change, errp);
		exec_set_secret(false);
		return (rc);
	}
	for (i = 0; i < change->attempted; i++) {
		slot = &change->slots[i];
		if (rc_restore_raw_override(w, &slot->saved, slot->assigned,
		    NULL, "address edit", &e) != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp == NULL ? 0 : -1);
}

int
rc_alias(struct work *w, const char *ifname, const char *af, const char *addr,
    const char *spec, bool remove, const char **errp)
{

	return (rc_alias_tracked(w, ifname, af, addr, spec, remove, NULL, errp));
}

/*
 * "word N" in ifconfig_<if>, word mtu, fib or tunnelfib: mtu's number
 * replaced where the word is, the pair added at the end where it is
 * not; a table's pair first on the line; with value NULL, the pair
 * taken out.
 */
/* v without the pair key N (key ends in a space): NULL when nothing
 * is left; v itself when it has no such pair. */
static const char *
word_out(struct work *w, const char *v, const char *key)
{
	const char	*p, *e;
	size_t		 len;

	len = strlen(key);
	for (p = v; (p = strstr(p, key)) != NULL; p += len) {
		if (p != v && p[-1] != ' ')
			continue;
		e = p + len + strspn(p + len, "0123456789");
		/* Out, and the space after it, or before it at the end. */
		e += strspn(e, " ");
		if (*e == '\0')
			while (p > v && p[-1] == ' ')
				p--;
		if (p == v && *e == '\0')
			return (NULL);
		return (wfmt(w, "%.*s%s", (int)(p - v), v, e));
	}
	return (v);
}

int
rc_word(struct work *w, const char *ifname, const char *word,
    const char *value, const char **errp)
{
	const char	*v, *p, *e;
	char		*name, *key;
	size_t		 len;

	name = wfmt(w, "ifconfig_%s", rc_ifname(w, ifname));
	key = wfmt(w, "%s ", word);
	len = strlen(key);
	v = rc_get(w, name);
	/*
	 * A table leads the line: ifconfig(8) takes its words in order at
	 * boot, and an address set before the table has its route in
	 * table 0.  Taken out where it was, put first: one sysrc, worked
	 * out from the line read once (a dry run's is the job's).
	 */
	if (value != NULL && (strcmp(word, "fib") == 0 || strcmp(word,
	    "tunnelfib") == 0)) {
		v = v != NULL ? word_out(w, v, key) : NULL;
		return (rc_set(w, name, "=", v != NULL && v[0] != '\0' ?
		    wfmt(w, "%s%s %s", key, value, v) : wfmt(w, "%s%s", key,
		    value), errp));
	}
	if (v == NULL)
		return (value == NULL ? 0 : rc_set(w, name, "=", wfmt(w,
		    "%s%s", key, value), errp));
	if (value == NULL) {
		if ((p = word_out(w, v, key)) == v)
			return (0);
		if (p == NULL) {
			if (rc_unset(w, name) == 0)
				return (0);
			*errp = wfmt(w, "could not unset %s", name);
			return (-1);
		}
		return (rc_set(w, name, "=", p, errp));
	}
	for (p = v; (p = strstr(p, key)) != NULL; p += len) {
		if (p != v && p[-1] != ' ')
			continue;
		e = p + len + strspn(p + len, "0123456789");
		return (rc_set(w, name, "=", wfmt(w, "%.*s%s%s%s",
		    (int)(p - v), v, key, value, e), errp));
	}
	return (rc_set(w, name, "=", wfmt(w, "%s %s%s", v, key, value), errp));
}

/* The variables removed when rc.conf stops bringing up a clone. */
const char **
rc_if_names(struct work *w, const char *ifname, size_t *np,
    const char **errp)
{
	const char	**names, *name, *value;
	int		 n, error;

	ifname = rc_ifname(w, ifname);
	names = wcalloc(w, 4 + ALIAS_MAX, sizeof(*names));
	names[0] = wfmt(w, "ifconfig_%s", ifname);
	names[1] = wfmt(w, "ifconfig_%s_descr", ifname);
	names[2] = wfmt(w, "ifconfig_%s_ipv6", ifname);
	names[3] = wfmt(w, "create_args_%s", ifname);
	*np = 4;
	for (n = 0; n < ALIAS_MAX; n++) {
		name = wfmt(w, "ifconfig_%s_alias%d", ifname, n);
		/* A CARP alias can contain its passphrase. */
		exec_set_secret(true);
		error = rc_read(w, name, &value, errp);
		exec_set_secret(false);
		if (error != 0) {
			if (errp != NULL)
				return (NULL);
			break;
		}
		if (value == NULL || value[0] == '\0')
			break;
		names[(*np)++] = name;
	}
	return (names);
}

/* Remove a clone's variables. With no error output this is best effort. */
int
rc_forget_if(struct work *w, const char *ifname, const char **errp)
{
	const char	**names;
	size_t		 i, n;

	if ((names = rc_if_names(w, ifname, &n, errp)) == NULL)
		return (-1);
	for (i = 0; i < n; i++) {
		if (rc_unset(w, names[i]) == 0 || errp == NULL)
			continue;
		*errp = wfmt(w, "could not unset %s", names[i]);
		return (-1);
	}
	return (0);
}
