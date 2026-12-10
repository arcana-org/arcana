/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"

static char host_id[16];
static char target[256] = "@host";
static struct {
	char sid[16];
	ucl_object_t *values;
	uintptr_t request;
	bool ready;
} saved;

static const struct {
	const char *field, *key, *label;
	bool flag;
} options[] = {
	{ "architecture", "architecture", "Architecture", false },
	{ "platform", "platform", "Platform", false },
	{ "unprivileged-user", "unprivileged_user", "Kyua unprivileged user", false },
	{ "network", "test_suites.FreeBSD.allow_network_access",
	    "Allow tests that access the network", true },
	{ "devfs", "test_suites.FreeBSD.allow_devfs_side_effects",
	    "Allow device-node side effects", true },
	{ "sysctl", "test_suites.FreeBSD.allow_sysctl_side_effects",
	    "Allow sysctl side effects", true },
	{ "disks", "test_suites.FreeBSD.disks", "Disposable disks", false },
	{ "fibs", "test_suites.FreeBSD.fibs", "Test FIBs", false },
};

bool
developer_host(const struct server *s)
{

	return (s != NULL && !s->failed &&
	    jbool(s->list, "host.developer_mode"));
}

bool
developer_visible(void)
{

	for (int i = 0; i < app.nservers; i++)
		if (developer_host(&app.servers[i]))
			return (true);
	return (false);
}

static bool
has_kyua_feature(const struct server *s, const char *name)
{
	const ucl_object_t *feature;
	ucl_object_iter_t it = NULL;

	while ((feature = ucl_object_iterate(jget(s->list, "host.features"),
	    &it, true)) != NULL) {
		if (strcmp(ucl_object_tostring_forced(feature), name) == 0)
			return (true);
	}
	return (false);
}

static void
settings_cb(int status, const ucl_object_t *o, const char *err, void *arg)
{
	const ucl_object_t *option;
	uintptr_t request = (uintptr_t)arg;

	if ((request >> 1) != saved.request)
		return;
	saved.ready = true;
	if (status != 200 && status != 204) {
		toast(true, "%s", err != NULL ? err : "Could not read Kyua defaults");
		return;
	}
	ucl_object_unref(saved.values);
	option = jget(o, "option");
	saved.values = option != NULL ? ucl_object_copy(option) : NULL;
	if ((request & 1) != 0)
		toast(false, "Kyua configuration saved");
}

static void
settings_request(const struct server *s, const ucl_object_t *options)
{
	ucl_object_t *input;
	char *json = NULL, url[256];
	bool save = options != NULL;

	if (save) {
		input = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(input, ucl_object_frombool(true), "save", 0,
		    false);
		ucl_object_insert_key(input, ucl_object_copy(options), "option", 0,
		    false);
		json = (char *)ucl_object_emit(input, UCL_EMIT_JSON_COMPACT);
		ucl_object_unref(input);
		if (json == NULL)
			abort();
	}
	saved.ready = false;
	rc_h(url, sizeof(url), s->id, "arcana-agent:agent/kyua-settings");
	rc_action(url, json, NULL, settings_cb,
	    (void *)((++saved.request << 1) | (uintptr_t)save));
	free(json);
}

static const char *
saved_value(const char *key)
{
	const ucl_object_t *node;
	ucl_object_iter_t it = NULL;
	const char *option;
	size_t len = strlen(key);

	while ((node = ucl_object_iterate(saved.values, &it, true)) != NULL) {
		option = ucl_object_tostring(node);
		if (option != NULL && strncmp(option, key, len) == 0 &&
		    option[len] == '=')
			return (option + len + 1);
	}
	return ("");
}

static void
last_run(struct html *h, const struct server *s)
{
	const struct op *o;

	for (int i = 0; i < app.nops; i++) {
		o = &app.ops[i];
		if (o->what != JOB_KYUA || strcmp(o->sid, s->id) != 0)
			continue;
		h_raw(h, "<div class=\"kyua-result pane\"><h3>Latest job on ");
		h_txt(h, s->name);
		h_raw(h, "</h3><p role=\"status\">");
		h_txt(h, o->title);
		h_fmt(h, " · %s</p>", o->state == OP_RUNNING ?
		    o->waiting ? "Waiting for host" : "In progress" :
		    o->state == OP_OK ? "Succeeded" : "Failed");
		if (o->error[0] != '\0') {
			h_raw(h, "<p class=\"err\">");
			h_txt(h, o->error);
			h_raw(h, "</p>");
		}
		h_fmt(h, "<button type=\"button\" class=\"ghost small\" "
		    "data-act=\"trace\" data-arg=\"%d\">View job output"
		    "</button></div>", o->id);
		return;
	}
}

bool
developer_action(const char *action, const char *value)
{
	struct server *s;

	if (strcmp(action, "select-developer") == 0) {
		app.node = NODE_DEVELOPER;
		app.rail_open = false;
		app.jail[0] = '\0';
		return (true);
	}
	if (strcmp(action, "input:kyua-target") == 0) {
		snprintf(target, sizeof(target), "%s", value != NULL ? value : "@host");
		return (true);
	}
	if (strcmp(action, "input:kyua-host") != 0)
		return (false);
	s = value != NULL ? server_by_id(value) : NULL;
	if (developer_host(s)) {
		snprintf(host_id, sizeof(host_id), "%s", s->id);
		strcpy(target, "@host");
		refresh_jails(s, false);
	}
	return (true);
}

void
view_developer(struct html *h)
{
	const ucl_object_t *j;
	const char *name, *state, *value;
	ucl_object_iter_t it = NULL;
	struct server *s = server_by_id(host_id);
	int i;
	bool suite, host, host_target, jail = false, can_save;

	if (!developer_visible()) {
		h_raw(h, "<section class=\"secpage\"><h2>Developer</h2>"
		    "<p>Enable Developer Mode for a host in Console Settings.</p>"
		    "</section>");
		return;
	}
	h_raw(h, "<section class=\"secpage\"><h2>Developer</h2>"
	    "<nav class=\"tabs\" aria-label=\"Developer tools\">");
	h_fmt(h, "<button class=\"tab%s\" data-act=\"select-developer\" "
	    "aria-current=\"%s\">Kyua</button><button class=\"tab%s\" "
	    "data-act=\"select-builder\" aria-current=\"%s\">"
	    "Poudriere Builder</button></nav>",
	    app.node == NODE_DEVELOPER ? " on" : "",
	    app.node == NODE_DEVELOPER ? "page" : "false",
	    app.node == NODE_BUILDER ? " on" : "",
	    app.node == NODE_BUILDER ? "page" : "false");
	if (app.node == NODE_BUILDER) {
		view_builder(h);
		h_raw(h, "</section>");
		return;
	}
	if (!developer_host(s)) {
		for (i = 0; i < app.nservers; i++)
			if (developer_host(&app.servers[i])) {
				s = &app.servers[i];
				break;
			}
	}
	suite = has_kyua_feature(s, "kyua-suite");
	host = has_kyua_feature(s, "kyua-host");
	host_target = host && strcmp(target, "@host") == 0;
	can_save = host && app.online && !app.by_token;
	if (can_save && strcmp(saved.sid, s->id) != 0) {
		snprintf(saved.sid, sizeof(saved.sid), "%s", s->id);
		ucl_object_unref(saved.values);
		saved.values = NULL;
		settings_request(s, NULL);
	}
	h_fmt(h, "<form id=\"kyua-%s-%s\" class=\"kyua-form pane\" data-form=\"kyua\">"
	    "<div class=\"kyua-fields\">"
	    "<label>Host<select data-input=\"kyua-host\" name=\"host\">", s->id,
	    host_target ? "host" : "jail");
	for (i = 0; i < app.nservers; i++) {
		if (!developer_host(&app.servers[i]))
			continue;
		h_raw(h, "<option");
		h_attr(h, "value", app.servers[i].id);
		h_fmt(h, "%s>", s == &app.servers[i] ? " selected" : "");
		h_txt(h, app.servers[i].name);
		h_raw(h, "</option>");
	}
	h_raw(h, "</select></label><label>Target<select name=\"jail\" "
	    "data-input=\"kyua-target\" required>");
	if (host)
		h_fmt(h, "<option value=\"@host\"%s>Host system</option>",
		    host_target ? " selected" : "");
	while ((j = ucl_object_iterate(jget(s->list, "jails"), &it, true)) !=
	    NULL) {
		name = jstr(j, "name");
		state = jstr(j, "state");
		if (name == NULL || state == NULL || strcmp(state, "running") != 0)
			continue;
		h_raw(h, "<option");
		h_attr(h, "value", name);
		h_fmt(h, "%s>", strcmp(target, name) == 0 ? " selected" : "");
		h_txt(h, name);
		h_raw(h, "</option>");
		jail = true;
	}
	h_raw(h, "</select></label><label>Test profile<input name=\"profile\" "
	    "aria-describedby=\"kyua-profile-help\" required maxlength=\"40\" "
	    "pattern=\"[a-z0-9][a-z0-9_\\-]*\" spellcheck=\"false\"");
	if (host_target)
		h_attr(h, "value", "base");
	h_raw(h, "><small id=\"kyua-profile-help\">");
	h_raw(h, host_target ? "Base runs the FreeBSD suite as root on this "
	    "host. Use a named profile to select a single debug case." :
	    "Enter a profile provisioned for this jail.");
	h_raw(h, "</small></label><label>Operation<select name=\"operation\">");
	if (suite)
		h_raw(h, "<option value=\"test\">Run tests</option>"
		    "<option value=\"list\">List tests</option>"
		    "<option value=\"prepare\">Prepare test environment</option>"
		    "<option value=\"config\">Show configuration</option>"
		    "<option value=\"report\">Run and show text report</option>"
		    "<option value=\"report-junit\">Run and show JUnit report</option>");
	h_raw(h, "<option value=\"debug\">Debug one test case</option>"
	    "</select></label></div>");
	if (suite) {
		h_raw(h, "<details><summary>Kyua and FreeBSD overrides</summary>"
		    "<p>The host administrator must allow these overrides in "
		    "the selected profile.</p><div class=\"kyua-fields\">"
		    "<label>Parallelism<input type=\"number\" name=\"parallelism\" "
		    "min=\"1\" max=\"32\" placeholder=\"Profile default\"");
		if (host_target)
			h_attr(h, "value", saved_value("parallelism"));
		h_raw(h, "></label>");
		for (size_t j = 0; j < nitems(options); j++) {
			h_raw(h, "<label>");
			h_txt(h, options[j].label);
			h_raw(h, options[j].flag ? "<select" :
			    "<input type=\"text\" maxlength=\"255\" spellcheck=\"false\"");
			h_attr(h, "name", options[j].field);
			if (strcmp(options[j].field, "disks") == 0)
				h_raw(h, " placeholder=\"/dev/md0 /dev/md1\"");
			else if (strcmp(options[j].field, "fibs") == 0)
				h_raw(h, " placeholder=\"1 2\"");
			else if (!options[j].flag)
				h_raw(h, " placeholder=\"Profile default\"");
			value = host_target ? saved_value(options[j].key) : "";
			if (options[j].flag)
				h_fmt(h, "><option value=\"\">Profile default</option>"
				    "<option value=\"true\"%s>Allow</option>"
				    "<option value=\"false\"%s>Deny</option></select></label>",
				    strcmp(value, "true") == 0 ? " selected" : "",
				    strcmp(value, "false") == 0 ? " selected" : "");
			else {
				h_attr(h, "value", value);
				h_raw(h, "></label>");
			}
		}
		h_raw(h, "</div></details>");
	}
	h_fmt(h, "<button type=\"submit\" class=\"primary\"%s>Start Kyua job</button>",
	    (host_target || jail) && app.online ? "" : " disabled");
	if (host_target && can_save)
		h_fmt(h, " <button type=\"submit\" class=\"ghost\" name=\"intent\" "
		    "value=\"save\" formnovalidate%s>Save host defaults</button>",
		    saved.ready ? "" : " disabled");
	if (!host && !jail)
		h_raw(h, "<p role=\"status\">Start a jail on this host before "
		    "submitting a job.</p>");
	else if (!app.online)
		h_raw(h, "<p role=\"status\">Reconnect to submit a job.</p>");
	h_raw(h, "</form>");
	last_run(h, s);
	h_raw(h, "</section>");
}

bool
developer_form(const char *form, const ucl_object_t *f)
{
	struct server *s;
	const ucl_object_t *j;
	ucl_object_t *job, *args;
	const char *host, *jail, *profile, *operation, *parallel, *state, *v;
	char *json, *end, argument[320], title[96];
	long n;
	bool suite, host_target;

	if (strcmp(form, "kyua") != 0)
		return (false);
	host = jstr(f, "host");
	s = host != NULL ? server_by_id(host) : NULL;
	jail = jstr(f, "jail");
	profile = jstr(f, "profile");
	operation = jstr(f, "operation");
	host_target = jail != NULL && strcmp(jail, "@host") == 0;
	if (!developer_host(s) || jail == NULL || profile == NULL ||
	    operation == NULL || (host_target ? !has_kyua_feature(s, "kyua-host") :
	    (j = find_jail(s, jail)) == NULL || (state = jstr(j, "state")) == NULL ||
	    strcmp(state, "running") != 0)) {
		toast(true, "Choose an enabled host, a target and a test profile");
		return (true);
	}
	suite = has_kyua_feature(s, "kyua-suite");
	n = 0;
	if (suite && (parallel = jstr(f, "parallelism")) != NULL &&
	    parallel[0] != '\0') {
		n = strtol(parallel, &end, 10);
		if (*end != '\0' || n < 1 || n > 32) {
			toast(true, "Parallelism must be between 1 and 32");
			return (true);
		}
	}
	job = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(job, ucl_object_fromstring("run-test-profile"),
	    "kind", 0, false);
	ucl_object_insert_key(job, ucl_object_fromstring(jail), "jail", 0, false);
	ucl_object_insert_key(job, ucl_object_fromstring(profile), "profile", 0,
	    false);
	if (suite) {
		ucl_object_insert_key(job, ucl_object_fromstring(operation), "verb",
		    0, false);
		args = ucl_object_typed_new(UCL_ARRAY);
		if (n > 0) {
			snprintf(argument, sizeof(argument), "parallelism=%ld", n);
			ucl_array_append(args, ucl_object_fromstring(argument));
		}
		for (size_t i = 0; i < nitems(options); i++) {
			v = jstr(f, options[i].field);
			if (v == NULL || *v == '\0')
				continue;
			snprintf(argument, sizeof(argument), "%s=%s", options[i].key,
			    v);
			ucl_array_append(args, ucl_object_fromstring(argument));
		}
		if (host_target && (v = jstr(f, "intent")) != NULL &&
		    strcmp(v, "save") == 0) {
			settings_request(s, args);
			ucl_object_unref(job);
			ucl_object_unref(args);
			return (true);
		}
		if (ucl_array_size(args) > 0)
			ucl_object_insert_key(job, args, "args", 0, false);
		else
			ucl_object_unref(args);
	}
	json = (char *)ucl_object_emit(job, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(job);
	if (json == NULL)
		abort();
	snprintf(title, sizeof(title), "Kyua %s on %s", operation,
	    host_target ? "host" : jail);
	job_send_host(s, json, title, JOB_KYUA, host_target ? "" : jail);
	return (true);
}
