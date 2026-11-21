/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Configuration templates: a host's setup kept by the console under a
 * name, for other hosts to be made the same.  A template is a host's
 * bundle (config-export's: the files Arcana manages, the packages put
 * there by hand, the hardware it needs) whose text has {{name}} where
 * each host has a value of its own, its hostname above all:
 *
 *	{"description": "an edge router",
 *	 "files": [{"path": "/etc/rc.conf", "mode": "0644",
 *	            "owner": "root", "group": "wheel",
 *	            "text": "hostname=\"{{hostname}}\"\n..."}],
 *	 "packages": [{"name": "bird3", "origin": "net/bird3"}],
 *	 "facts": {"arch": "amd64", "interfaces": [{"name": "vtnet0"}]},
 *	 "variables": {"hostname": {"description": "...", "default": ""}}}
 *
 * {{ }} and not ${ }, which rc.conf, jail.conf and the shell use for
 * their own.  A template carries no secrets: a key is the host's own.
 *
 * Applied (hosts/host=<id>/apply-configuration with template and
 * values),
 * each placeholder is given its value, or its default, and the result
 * goes to the host as config-apply's bundle: checked first (what each
 * file would become, what the hardware lacks), and only then written,
 * as a bundle is.  One without a value refuses the whole.
 *
 * Kept in templates.json, under the store lock. Each request publishes
 * its changes together from a task (cyang.c).
 */

#include <sys/param.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>

#include "console.h"

#define	TEMPLATES_FILE	"templates.json"
#define	TEMPLATES_LOCK	"templates.lock"
#define	TEMPLATES_MAX	200
#define	FILES_MAX	512		/* as the agent's bundle */
#define	TEXT_MAX	(1024 * 1024)	/* a file's */
#define	VARS_MAX	64

/* key's value v, in place of one it had. */
static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_replace_key(o, v, key, 0, true);
}

static const char *
str(const ucl_object_t *o, const char *key)
{
	const ucl_object_t	*v;

	return ((v = ucl_object_lookup(o, key)) != NULL &&
	    ucl_object_type(v) == UCL_STRING ? ucl_object_tostring(v) : NULL);
}

/* How many keys an object has. */
static size_t
obj_len(const ucl_object_t *o)
{
	ucl_object_iter_t	it = NULL;
	size_t			n = 0;

	while (ucl_object_iterate(o, &it, true) != NULL)
		n++;
	return (n);
}

/* A template's name: letters, digits, . _ -, 64 at most. */
bool
template_name_ok(const char *s)
{
	size_t	n;

	if (s == NULL || (n = strlen(s)) == 0 || n > 64 || s[0] == '.')
		return (false);
	return (strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789._-") == n);
}

/* A placeholder's name: a letter or _, then letters, digits and _. */
static bool
var_ok(const char *s, size_t n)
{
	size_t	i;

	if (n == 0 || n > 32 || !(isalpha((unsigned char)s[0]) || s[0] == '_'))
		return (false);
	for (i = 1; i < n; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_')
			return (false);
	return (true);
}

/* The placeholders of text into set, each once ({{name}}). */
static void
vars_of(const char *text, ucl_object_t *set)
{
	const char	*p, *e;
	char		 name[40];

	for (p = text; p != NULL && (p = strstr(p, "{{")) != NULL; p = e + 2) {
		if ((e = strstr(p + 2, "}}")) == NULL)
			break;
		if (!var_ok(p + 2, (size_t)(e - p - 2)))
			continue;
		snprintf(name, sizeof(name), "%.*s", (int)(e - p - 2), p + 2);
		if (ucl_object_lookup(set, name) == NULL)
			put(set, name, ucl_object_frombool(true));
	}
}

/*
 * text with each {{name}} its value (values', else the variable's
 * default).  NULL, and the first without one in missing, when one has
 * none.  malloc(3)ed.
 */
static char *
render(const char *text, const ucl_object_t *values,
    const ucl_object_t *variables, char *missing, size_t mlen)
{
	struct buf	*b;
	const char	*p, *q, *e, *v;
	char		 name[40], *out;

	b = buf_alloc(strlen(text) + 64);
	for (p = text; (q = strstr(p, "{{")) != NULL; ) {
		if ((e = strstr(q + 2, "}}")) == NULL ||
		    !var_ok(q + 2, (size_t)(e - q - 2))) {
			/* Not a placeholder: as it is. */
			buf_append(b, p, (size_t)(q + 2 - p));
			p = q + 2;
			continue;
		}
		snprintf(name, sizeof(name), "%.*s", (int)(e - q - 2), q + 2);
		if ((v = str(values, name)) == NULL)
			v = str(ucl_object_lookup(variables, name), "default");
		if (v == NULL || v[0] == '\0') {
			snprintf(missing, mlen, "%s", name);
			buf_free(b);
			return (NULL);
		}
		buf_append(b, p, (size_t)(q - p));
		buf_append(b, v, strlen(v));
		p = e + 2;
	}
	buf_append(b, p, strlen(p));
	if ((out = malloc(b->offset + 1)) == NULL) {
		buf_free(b);
		return (NULL);
	}
	memcpy(out, b->data, b->offset);
	out[b->offset] = '\0';
	buf_free(b);
	return (out);
}

/* {"templates": {name: template}}, an empty one when there is none. */
static ucl_object_t *
all_load(void)
{
	ucl_object_t	*o;

	if ((o = store_load(TEMPLATES_FILE)) == NULL ||
	    ucl_object_type(o) != UCL_OBJECT) {
		if (o != NULL)
			ucl_object_unref(o);
		o = ucl_object_typed_new(UCL_OBJECT);
	}
	if (ucl_object_lookup(o, "templates") == NULL)
		put(o, "templates", ucl_object_typed_new(UCL_OBJECT));
	return (o);
}

/* A template, a copy; NULL when there is none of that name. */
ucl_object_t *
template_get(const char *name)
{
	ucl_object_t		*all, *t;
	const ucl_object_t	*v;

	all = all_load();
	v = ucl_object_lookup(ucl_object_lookup(all, "templates"), name);
	t = v != NULL ? ucl_object_copy(v) : NULL;
	ucl_object_unref(all);
	return (t);
}

/*
 * Is t a template that may be kept?  NULL, or what is wrong with it.
 * Its files each a path (absolute, no ..), a mode, an owner and a group
 * and its text, no secret; the agent checks again, against the paths a
 * bundle may carry, when it is applied.
 */
static const char *
check(const ucl_object_t *t, char *why, size_t wlen)
{
	const ucl_object_t	*f, *v, *vars;
	ucl_object_iter_t	 it;
	const char		*path, *mode;
	size_t			 n;

	if (t == NULL || ucl_object_type(t) != UCL_OBJECT)
		return ("a template is a JSON object");
	if ((v = ucl_object_lookup(t, "description")) != NULL &&
	    (ucl_object_type(v) != UCL_STRING || strlen(ucl_object_tostring(
	    v)) > 512))
		return ("its description is a line of text, 512 at most");
	if ((v = ucl_object_lookup(t, "files")) == NULL ||
	    ucl_object_type(v) != UCL_ARRAY || ucl_array_size(v) == 0 ||
	    ucl_array_size(v) > FILES_MAX)
		return ("its files are a list, 1 to 256 of them");
	n = 0;
	it = NULL;
	while ((f = ucl_object_iterate(v, &it, true)) != NULL) {
		n++;
		path = str(f, "path");
		mode = str(f, "mode");
		if (path == NULL || path[0] != '/' || strstr(path, "/../") !=
		    NULL || strlen(path) > 255) {
			snprintf(why, wlen, "file %zu: its path is absolute, "
			    "without ..", n);
			return (why);
		}
		if (ucl_object_toboolean(ucl_object_lookup(f, "secret"))) {
			snprintf(why, wlen, "%s: a template carries no secrets: "
			    "a host's key is its own", path);
			return (why);
		}
		if (mode == NULL || strlen(mode) < 3 || strlen(mode) > 4 ||
		    strspn(mode, "01234567") != strlen(mode) || str(f,
		    "owner") == NULL || str(f, "group") == NULL) {
			snprintf(why, wlen, "%s: its mode (octal), owner and "
			    "group", path);
			return (why);
		}
		if (str(f, "text") == NULL || strlen(str(f, "text")) >
		    TEXT_MAX) {
			snprintf(why, wlen, "%s: its text, 1 MB at most", path);
			return (why);
		}
	}
	if ((v = ucl_object_lookup(t, "packages")) != NULL) {
		if (ucl_object_type(v) != UCL_ARRAY)
			return ("its packages are a list, each with its name, as "
			    "config-export's");
		it = NULL;
		while ((f = ucl_object_iterate(v, &it, true)) != NULL)
			if (ucl_object_type(f) != UCL_OBJECT || str(f, "name") ==
			    NULL)
				return ("its packages are a list, each with its "
				    "name, as config-export's");
	}
	if ((v = ucl_object_lookup(t, "facts")) != NULL &&
	    ucl_object_type(v) != UCL_OBJECT)
		return ("its facts are an object, as config-export's");
	if ((vars = ucl_object_lookup(t, "variables")) != NULL) {
		if (ucl_object_type(vars) != UCL_OBJECT || obj_len(
		    vars) > VARS_MAX)
			return ("its variables are an object, 64 at most");
		it = NULL;
		while ((f = ucl_object_iterate(vars, &it, true)) != NULL)
			if (!var_ok(ucl_object_key(f), strlen(ucl_object_key(f)))
			    || ucl_object_type(f) != UCL_OBJECT) {
				snprintf(why, wlen, "variable %s: named as a "
				    "placeholder is ({{name}}), an object of its "
				    "description and default", ucl_object_key(f));
				return (why);
			}
	}
	return (NULL);
}

/* The placeholders its files have, beside the variables it says. */
static ucl_object_t *
placeholders(const ucl_object_t *t)
{
	const ucl_object_t	*f;
	ucl_object_iter_t	 it;
	ucl_object_t		*set, *arr;

	set = ucl_object_typed_new(UCL_OBJECT);
	it = NULL;
	while ((f = ucl_object_iterate(ucl_object_lookup(t, "files"), &it,
	    true)) != NULL)
		vars_of(str(f, "text"), set);
	arr = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((f = ucl_object_iterate(set, &it, true)) != NULL)
		ucl_array_append(arr, ucl_object_fromstring(ucl_object_key(f)));
	ucl_object_unref(set);
	return (arr);
}

/* Is template t one of tenant's to see ("": every one's)?  One kept
 * by a user of a tenant is that tenant's alone. */
static bool
seen_by(const ucl_object_t *t, const char *tenant)
{

	return (tenant[0] == '\0' || (str(t, "tenant") != NULL && strcmp(str(t,
	    "tenant"), tenant) == 0));
}

/*
 * The template name made a host's bundle with values: config-apply's,
 * JSON, malloc(3)ed; NULL and why when there is no such template of
 * tenant's ("": any) or a placeholder has no value.
 */
char *
template_render(const char *name, const char *tenant,
    const ucl_object_t *values, char *why, size_t wlen)
{
	ucl_object_t		*t, *b, *files, *nf;
	const ucl_object_t	*f, *vars, *v;
	ucl_object_iter_t	 it;
	unsigned char		*json;
	char			 missing[40], *text;

	if ((t = template_get(name)) == NULL || !seen_by(t, tenant)) {
		if (t != NULL)
			ucl_object_unref(t);
		snprintf(why, wlen, "no template %s", name);
		return (NULL);
	}
	vars = ucl_object_lookup(t, "variables");
	b = ucl_object_typed_new(UCL_OBJECT);
	put(b, "arcana", ucl_object_fromstring("host"));
	put(b, "format", ucl_object_fromint(1));
	files = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((f = ucl_object_iterate(ucl_object_lookup(t, "files"), &it,
	    true)) != NULL) {
		if ((text = render(str(f, "text"), values, vars, missing,
		    sizeof(missing))) == NULL) {
			snprintf(why, wlen, "%s: {{%s}} has no value", str(f,
			    "path"), missing);
			ucl_object_unref(files);
			ucl_object_unref(b);
			ucl_object_unref(t);
			return (NULL);
		}
		nf = ucl_object_copy(f);
		put(nf, "text", ucl_object_fromstring(text));
		free(text);
		ucl_array_append(files, nf);
	}
	put(b, "files", files);
	if ((v = ucl_object_lookup(t, "packages")) != NULL)
		put(b, "packages", ucl_object_copy(v));
	if ((v = ucl_object_lookup(t, "facts")) != NULL)
		put(b, "facts", ucl_object_copy(v));
	json = ucl_object_emit(b, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(b);
	ucl_object_unref(t);
	return ((char *)json);
}

/* ---- arcana-console's templates (cyang.c) ---------------------------- */

static const char *const fkeys[] = { "path", "mode", "owner", "group",
    "text", NULL };
static const char *const pkeys[] = { "name", "origin", "version", NULL };
static const char *const vkeys[] = { "description", "default", NULL };

/* Of o, the keys named copied into to, those it has as text. */
static void
strings(ucl_object_t *to, const ucl_object_t *o, const char *const *keys)
{

	for (; *keys != NULL; keys++)
		if (str(o, *keys) != NULL)
			put(to, *keys, ucl_object_fromstring(str(o, *keys)));
}

/* Each element of list, its keys copied, into an array. */
static ucl_object_t *
each(const ucl_object_t *list, const char *const *keys)
{
	ucl_object_t		*a, *x;
	const ucl_object_t	*f;
	ucl_object_iter_t	 it = NULL;

	a = ucl_object_typed_new(UCL_ARRAY);
	while ((f = ucl_object_iterate(list, &it, true)) != NULL) {
		x = ucl_object_typed_new(UCL_OBJECT);
		strings(x, f, keys);
		ucl_array_append(a, x);
	}
	return (a);
}

/* arcana-console:templates's value: each template the request may see,
 * whole. */
ucl_object_t *
templates_yang(struct http_request *req)
{
	ucl_object_t		*all, *arr, *e, *a, *x, *o;
	const ucl_object_t	*t, *f, *v;
	ucl_object_iter_t	 it, fit;
	unsigned char		*json;
	const char		*tenant;

	tenant = req_tenant(req);
	all = all_load();
	arr = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((t = ucl_object_iterate(ucl_object_lookup(all, "templates"),
	    &it, true)) != NULL) {
		if (!seen_by(t, tenant))
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "name", ucl_object_fromstring(ucl_object_key(t)));
		if (str(t, "description") != NULL)
			put(e, "description", ucl_object_fromstring(str(t,
			    "description")));
		if (str(t, "from") != NULL)
			put(e, "from", ucl_object_fromstring(str(t, "from")));
		put(e, "file", each(ucl_object_lookup(t, "files"), fkeys));
		put(e, "package", each(ucl_object_lookup(t, "packages"), pkeys));
		if ((v = ucl_object_lookup(t, "facts")) != NULL &&
		    (json = ucl_object_emit(v, UCL_EMIT_JSON_COMPACT)) != NULL) {
			put(e, "facts", ucl_object_fromstring((char *)json));
			free(json);
		}
		a = ucl_object_typed_new(UCL_ARRAY);
		fit = NULL;
		while ((f = ucl_object_iterate(ucl_object_lookup(t,
		    "variables"), &fit, true)) != NULL) {
			x = ucl_object_typed_new(UCL_OBJECT);
			put(x, "name", ucl_object_fromstring(ucl_object_key(f)));
			strings(x, f, vkeys);
			ucl_array_append(a, x);
		}
		put(e, "variable", a);
		if (ucl_array_size((o = placeholders(t))) > 0)
			put(e, "placeholder", o);
		else
			ucl_object_unref(o);
		if (ucl_object_lookup(t, "updated") != NULL)
			put(e, "updated", yang_time((double)ucl_object_toint(
			    ucl_object_lookup(t, "updated"))));
		ucl_array_append(arr, e);
	}
	ucl_object_unref(all);
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "template", arr);
	return (o);
}

/* A template's YANG entry as kept; NULL and why on invalid facts. */
static ucl_object_t *
body_of(const ucl_object_t *y, char *why, size_t len)
{
	struct ucl_parser	*p;
	ucl_object_t		*b, *a, *x, *facts;
	const ucl_object_t	*f;
	ucl_object_iter_t	 it;
	const char		*s;

	b = ucl_object_typed_new(UCL_OBJECT);
	if (str(y, "description") != NULL)
		put(b, "description", ucl_object_fromstring(str(y,
		    "description")));
	if (str(y, "from") != NULL)
		put(b, "from", ucl_object_fromstring(str(y, "from")));
	put(b, "files", each(ucl_object_lookup(y, "file"), fkeys));
	if (ucl_object_lookup(y, "package") != NULL)
		put(b, "packages", each(ucl_object_lookup(y, "package"), pkeys));
	if ((s = str(y, "facts")) != NULL) {
		facts = NULL;
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_string(p, s, strlen(s)))
			facts = ucl_parser_get_object(p);
		ucl_parser_free(p);
		if (facts == NULL || ucl_object_type(facts) != UCL_OBJECT) {
			if (facts != NULL)
				ucl_object_unref(facts);
			ucl_object_unref(b);
			snprintf(why, len, "its facts are a JSON object, as "
			    "config-export's");
			return (NULL);
		}
		put(b, "facts", facts);
	}
	if (ucl_object_lookup(y, "variable") != NULL) {
		a = ucl_object_typed_new(UCL_OBJECT);
		it = NULL;
		while ((f = ucl_object_iterate(ucl_object_lookup(y, "variable"),
		    &it, true)) != NULL) {
			x = ucl_object_typed_new(UCL_OBJECT);
			strings(x, f, vkeys);
			put(a, str(f, "name"), x);
		}
		put(b, "variables", a);
	}
	return (b);
}

/* Copy the changed entries and the request's tenant for the task. */
int
templates_yang_changes(struct http_request *req, const ucl_object_t *was,
    const ucl_object_t *now, ucl_object_t **changes, char *why __unused,
    size_t len __unused)
{
	const ucl_object_t	*t, *o;
	ucl_object_iter_t	 it;
	ucl_object_t		*set;
	const char		*name;

	was = ucl_object_lookup(was, "template");
	now = ucl_object_lookup(now, "template");
	set = ucl_object_typed_new(UCL_OBJECT);
	it = NULL;
	while ((t = ucl_object_iterate(now, &it, true)) != NULL) {
		name = str(t, "name");
		o = cyang_entry(was, "name", name);
		if (o == NULL || !cyang_same(o, t))
			put(set, name, ucl_object_copy(t));
	}
	it = NULL;
	while ((t = ucl_object_iterate(was, &it, true)) != NULL) {
		name = str(t, "name");
		if (cyang_entry(now, "name", name) == NULL)
			put(set, name, ucl_object_typed_new(UCL_NULL));
	}
	if (set->len == 0) {
		ucl_object_unref(set);
		return (0);
	}
	*changes = ucl_object_typed_new(UCL_OBJECT);
	put(*changes, "tenant", ucl_object_fromstring(req_tenant(req)));
	put(*changes, "templates", set);
	return (0);
}

/* Apply to an in-memory copy under the lock, checking current ownership. */
static int
apply_changes(ucl_object_t *tmpls, const ucl_object_t *set,
    const char *tenant, char *why, size_t len)
{
	ucl_object_iter_t	 it = NULL;
	const ucl_object_t	*v, *old;
	ucl_object_t		*b;
	const char		*name, *owner, *bad;
	char			 w[300];
	time_t			 now;
	bool			 added;

	added = false;
	now = time(NULL);
	while ((v = ucl_object_iterate(set, &it, true)) != NULL) {
		name = ucl_object_key(v);
		old = ucl_object_lookup(tmpls, name);
		if (ucl_object_type(v) == UCL_NULL) {
			if (old == NULL || !seen_by(old, tenant)) {
				snprintf(why, len, "no template %s", name);
				return (404);
			}
			ucl_object_delete_key(tmpls, name);
			continue;
		}
		if (old != NULL && !seen_by(old, tenant)) {
			snprintf(why, len, "template %s: the name is taken: "
			    "choose another", name);
			return (409);
		}
		if (!template_name_ok(name)) {
			snprintf(why, len, "template %s: a template is named "
			    "with letters, digits, . _ and -", name);
			return (400);
		}
		b = body_of(v, w, sizeof(w));
		bad = b != NULL ? check(b, w, sizeof(w)) : w;
		if (bad != NULL) {
			snprintf(why, len, "template %s: %s", name, bad);
			ucl_object_unref(b);
			return (400);
		}
		owner = old != NULL ? str(old, "tenant") : tenant;
		if (owner != NULL && owner[0] != '\0')
			put(b, "tenant", ucl_object_fromstring(owner));
		put(b, "updated", ucl_object_fromint(now));
		added |= old == NULL;
		put(tmpls, name, b);
	}
	if (added && obj_len(tmpls) > TEMPLATES_MAX) {
		snprintf(why, len, "%d templates at most", TEMPLATES_MAX);
		return (400);
	}
	return (0);
}

/* Publish the whole batch through one fenced save. */
int
templates_save(const ucl_object_t *changes, char *why, size_t len)
{
	struct store_lock	 lock;
	const ucl_object_t	*set, *v;
	ucl_object_t		*all, *tmpls;
	ucl_object_iter_t	 it = NULL;
	char			 who[256], peer[80];
	int			 rc;

	if (!store_lock_take(&lock, TEMPLATES_LOCK)) {
		snprintf(why, len, "could not lock the templates");
		return (503);
	}
	if ((all = store_load_map(TEMPLATES_FILE, "templates")) == NULL) {
		store_lock_give(&lock);
		snprintf(why, len, "cannot read the saved templates");
		return (500);
	}
	tmpls = (ucl_object_t *)(uintptr_t)ucl_object_lookup(all, "templates");
	set = ucl_object_lookup(changes, "templates");
	rc = apply_changes(tmpls, set, str(changes, "tenant"), why, len);
	if (rc == 0 && store_lock_save(&lock, TEMPLATES_FILE, all) != 0) {
		snprintf(why, len, "the templates could not be written");
		rc = 500;
	}
	ucl_object_unref(all);
	store_lock_give(&lock);
	if (rc != 0)
		return (rc);
	web_acting_words(who, sizeof(who), peer, sizeof(peer));
	while ((v = ucl_object_iterate(set, &it, true)) != NULL)
		log_msg(LOG_NOTICE, "template %s %s by %s", ucl_object_key(v),
		    ucl_object_type(v) == UCL_NULL ? "forgotten" : "kept",
		    who[0] != '\0' ? who : "?");
	cyang_changed("templates");
	return (0);
}
