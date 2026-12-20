/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The host's ZFS boot environments, as seen by bectl(8).
 */

#include <ctype.h>
#include <string.h>
#include <ucl.h>

#include "agent.h"

static bool
be_host(struct work *w)
{

	return (w->jail == NULL &&
	    sysctl_int_here(w, "security.jail.jailed") == 0);
}

static const ucl_object_t *
be_find(const ucl_object_t *list, const char *name)
{
	ucl_object_iter_t	 it = NULL;
	const ucl_object_t	*o;

	while ((o = ucl_object_iterate(list, &it, true)) != NULL)
		if (strcmp(ucl_object_tostring(ucl_object_lookup(o, "name")),
		    name) == 0)
			return (o);
	return (NULL);
}

/* The five tab-separated columns of bectl list -H. Keep the mountpoint
 * intact: ZFS mountpoints can contain spaces. */
static ucl_object_t *
be_list(struct work *w, const char **errp)
{
	const char	*check[] = { opts.bectl_bin, "check", NULL };
	const char	*list[] = { opts.bectl_bin, "list", "-H", NULL };
	struct execres	 res;
	ucl_object_t	*all, *o;
	char		*text, *line, *name, *active, *mount, *used, *created;
	size_t		 running = 0, reboot = 0, once = 0;

	if (!be_host(w)) {
		*errp = "boot environments are available only on the FreeBSD host";
		return (NULL);
	}
	if (run_read(w, __DECONST(char **, check), &res) != 0) {
		*errp = "the host does not have boot environments available";
		return (NULL);
	}
	if (run_read_max(w, __DECONST(char **, list), &res, 1024 * 1024) != 0) {
		*errp = wtext(w, exec_error(w, &res, "bectl list"));
		return (NULL);
	}
	if (res.truncated || res.errlen != 0 || res.outlen == 0 ||
	    res.out[res.outlen - 1] != '\n' ||
	    memchr(res.out, '\0', res.outlen) != NULL) {
		*errp = "bectl list did not return a complete listing";
		return (NULL);
	}
	all = ucl_object_typed_new(UCL_ARRAY);
	text = wstrndup(w, res.out, res.outlen);
	while ((line = strsep(&text, "\n")) != NULL && text != NULL) {
		name = strsep(&line, "\t");
		active = strsep(&line, "\t");
		mount = strsep(&line, "\t");
		used = strsep(&line, "\t");
		created = strsep(&line, "\t");
		if (name[0] == '\0' || active == NULL || active[0] == '\0' ||
		    mount == NULL || mount[0] == '\0' || used == NULL ||
		    used[0] == '\0' || created == NULL || created[0] == '\0' ||
		    line != NULL || be_find(all, name) != NULL)
			goto malformed;
		if (strcmp(active, "-") != 0) {
			const char *flag = active;

			if (*flag == 'N') {
				running++;
				flag++;
			}
			if (*flag == 'R') {
				reboot++;
				flag++;
			}
			if (*flag == 'T') {
				once++;
				flag++;
			}
			if (*flag != '\0' || running > 1 || reboot > 1 || once > 1)
				goto malformed;
		}
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(name), "name",
		    0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(active), "active",
		    0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(mount),
		    "mountpoint", 0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(used), "used",
		    0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(created), "created",
		    0, false);
		ucl_array_append(all, o);
	}
	if (running == 1)
		return (all);
malformed:
	ucl_object_unref(all);
	*errp = "bectl list has ambiguous or incomplete boot environment state";
	return (NULL);
}

void
bootenv_read(struct work *w, ucl_object_t *top)
{
	ucl_object_t	*list;
	const char	*error;

	list = be_list(w, &error);
	ucl_object_insert_key(top, ucl_object_frombool(list != NULL),
	    "boot_environments_available", 0, false);
	if (list != NULL)
		ucl_object_insert_key(top, list, "boot_environment", 0, false);
}

static bool
be_name(const char *name)
{

	return (name != NULL && (isalnum((unsigned char)name[0]) ||
	    name[0] == '_') && strlen(name) <= 64 &&
	    name[strspn(name, "abcdefghijklmnopqrstuvwxyz"
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")] == '\0');
}

const char *
bootenv_check(const struct arc_job_spec *sp)
{
	const char	*verb = sp->verb;
	bool		 rename;

	if (sp->jail != NULL || sp->safe || sp->force || sp->recursive)
		return ("boot environments are host jobs without safe or force");
	if (verb == NULL || (strcmp(verb, "create") != 0 &&
	    strcmp(verb, "activate") != 0 && strcmp(verb, "activate-once") != 0 &&
	    strcmp(verb, "rename") != 0 && strcmp(verb, "destroy") != 0))
		return ("boot environment action must be create, activate, "
		    "activate-once, rename or destroy");
	rename = strcmp(verb, "rename") == 0;
	if (sp->names.n != (rename ? 2 : 1) || !be_name(sp->names.v[0]) ||
	    (rename && !be_name(sp->names.v[1])))
		return ("invalid boot environment name or number of names");
	return (NULL);
}

static const char *
be_flags(const ucl_object_t *o)
{

	return (ucl_object_tostring(ucl_object_lookup(o, "active")));
}

int
do_bootenv_job(struct work *w, const struct arc_job_spec *sp,
    const char **errp)
{
	const char		*verb = sp->verb, *name = sp->names.v[0];
	const char		*newname, *args[5];
	const ucl_object_t	*before, *after;
	ucl_object_t		*all;
	struct execres		 res;
	size_t			 n = 0;
	bool			 create, rename, destroy, once, ok;
	char			 expected;

	create = strcmp(verb, "create") == 0;
	rename = strcmp(verb, "rename") == 0;
	destroy = strcmp(verb, "destroy") == 0;
	once = strcmp(verb, "activate-once") == 0;
	newname = rename ? sp->names.v[1] : name;
	if ((all = be_list(w, errp)) == NULL)
		return (-1);
	before = be_find(all, name);
	if ((!create && before == NULL) || ((create || rename) &&
	    be_find(all, newname) != NULL)) {
		*errp = before == NULL && !create ? "boot environment does not exist" :
		    "the requested boot environment name is occupied";
		ucl_object_unref(all);
		return (-1);
	}
	if ((rename || destroy) && (strcmp(be_flags(before), "-") != 0 ||
	    strcmp(ucl_object_tostring(ucl_object_lookup(before, "mountpoint")),
	    "-") != 0)) {
		*errp = "boot environment is active, selected for boot or mounted";
		ucl_object_unref(all);
		return (-1);
	}
	ucl_object_unref(all);
	args[n++] = opts.bectl_bin;
	args[n++] = once ? "activate" : verb;
	if (once)
		args[n++] = "-t";
	args[n++] = name;
	if (rename)
		args[n++] = newname;
	args[n] = NULL;
	if (run_exec(w, __DECONST(char **, args), &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "bectl"));
		return (-1);
	}
	if (w->dry)
		return (0);
	if ((all = be_list(w, errp)) == NULL)
		return (-1);
	after = be_find(all, newname);
	if (destroy)
		ok = after == NULL;
	else if (create || rename)
		ok = after != NULL && (!rename || be_find(all, name) == NULL);
	else {
		expected = once ? 'T' : 'R';
		ok = after != NULL && strchr(be_flags(after), expected) != NULL;
	}
	ucl_object_unref(all);
	if (!ok) {
		*errp = "bectl finished, but the requested change did not read back";
		return (-1);
	}
	return (0);
}
