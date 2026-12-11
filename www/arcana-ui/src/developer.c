/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#define	_GNU_SOURCE		/* strcasestr(3) */
#include <ctype.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"

static char host_id[16];
static char target[256] = "@host";
static char profile_id[41] = "base";
static char selection[256], test_query[96], result_filter[24];
static unsigned int case_page;
static bool show_catalog;
static enum { DEV_KYUA, DEV_BENCH, DEV_WORLD } devtab;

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
developer_feature(const struct server *s, const char *name)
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

static bool
job_on(const struct op *o, const struct server *s, const char *prefix)
{
	return (strcmp(o->sid, s->id) == 0 &&
	    strncmp(o->title, prefix, strlen(prefix)) == 0);
}

static const struct op *
latest(const struct server *s, const char *prefix)
{
	for (int i = 0; i < app.nops; i++)
		if (job_on(&app.ops[i], s, prefix))
			return (&app.ops[i]);
	return (NULL);
}

static const ucl_object_t *
trace_step(const struct op *o, const char *label)
{
	const ucl_object_t *e;
	const char *name;
	ucl_object_iter_t it = NULL;

	while (o != NULL && (e = ucl_object_iterate(o->trace, &it, true)) != NULL)
		if ((name = jstr(e, "label")) != NULL && strstr(name, label) != NULL)
			return (e);
	return (NULL);
}

static void
job_status(struct html *h, const struct op *o)
{
	if (o == NULL)
		return;
	h_raw(h, "<div class=\"dev-job\"><p role=\"status\"><b>");
	h_txt(h, o->title);
	h_fmt(h, "</b> · %s", o->state == OP_RUNNING ?
	    o->waiting ? "Waiting for host" : o->stage[0] == '\0' ?
	    "Submitted" : o->stage : o->state == OP_OK ? "Finished" : "Failed");
	if (o->state != OP_RUNNING && o->finished >= o->started)
		h_fmt(h, " · %.1f s", (o->finished - o->started) / 1000);
	h_raw(h, "</p>");
	if (o->error[0] != '\0') {
		h_raw(h, "<p class=\"err\">");
		h_txt(h, o->error);
		h_raw(h, "</p>");
	}
	h_fmt(h, "<button type=\"button\" class=\"ghost small\" "
	    "data-act=\"trace\" data-arg=\"%d\">View job output</button></div>", o->id);
}

static const char *const states[] = {
	"passed", "failed", "broken", "skipped", "expected_failure"
};

static bool
case_id(const char *name)
{
	return (strchr(name, ':') != NULL &&
	    name[strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789/._-:")] == '\0');
}

static int
case_state(const char *text)
{
	for (size_t i = 0; i < nitems(states); i++) {
		size_t len = strlen(states[i]);

		if (strncmp(text, states[i], len) == 0 &&
		    (text[len] == '\0' || text[len] == ' ' || text[len] == ':'))
			return ((int)i);
	}
	return (-1);
}

static bool
kyua_context(const struct op *o, const char *scope, const char *profile)
{
	ucl_object_t *job = o->again != NULL ? json_parse(o->again) : NULL;
	const char *jail = jstr(job, "jail"), *name = jstr(job, "profile");
	bool match = jail != NULL && name != NULL && strcmp(jail, scope) == 0 &&
	    strcmp(name, profile) == 0;

	ucl_object_unref(job);
	return (match);
}

static void
kyua_cases(struct html *h, const struct op *o, bool catalog, const char *form)
{
	const ucl_object_t *step = trace_step(o, "run-test-profile");
	const char *output = jstr(step, "output"), *detail = jstr(step, "detail");
	char *copy, *line, *rest, *result;
	unsigned int count[nitems(states)] = {0}, matches = 0, shown = 0;
	bool truncated = detail != NULL && strstr(detail, "output-truncated") != NULL;
	int state;
	const unsigned int per_page = 25;

	if (output == NULL || (copy = strdup(output)) == NULL)
		return;
	h_raw(h, "<section class=\"dev-cases\"><h3>");
	h_raw(h, catalog ? "Suite browser" : "Case results");
	h_raw(h, "</h3><label>Find a case <input type=\"search\" "
	    "data-input=\"kyua-query\" maxlength=\"95\"");
	h_attr(h, "value", test_query);
	h_raw(h, "></label>");
	if (!catalog) {
		h_raw(h, "<label>Result <select data-input=\"kyua-result-filter\">"
		    "<option value=\"\">All results</option>");
		for (size_t i = 0; i < nitems(states); i++)
			h_fmt(h, "<option value=\"%s\"%s>%s</option>", states[i],
			    strcmp(result_filter, states[i]) == 0 ? " selected" : "",
			    states[i]);
		h_raw(h, "</select></label>");
	}
	h_raw(h, "<div class=\"dev-table\"><table class=\"net\"><thead>"
	    "<tr><th>Case</th>");
	if (!catalog)
		h_raw(h, "<th>Result</th>");
	if (form != NULL)
		h_raw(h, "<th>Actions</th>");
	h_raw(h, "</tr></thead><tbody>");
	rest = copy;
	while ((line = strsep(&rest, "\n")) != NULL) {
		state = -1;
		if (!catalog) {
			char *arrow;

			if (strncmp(line, "Kyua report", 11) == 0)
				break;
			if ((arrow = strstr(line, " -> ")) == NULL)
				continue;
			result = arrow + 4;
			result += strspn(result, " ");
			while (arrow > line && arrow[-1] == ' ')
				arrow--;
			*arrow = '\0';
			if ((state = case_state(result)) < 0)
				continue;
		} else
			result = NULL;
		if (!case_id(line) || strlen(line) > 255)
			continue;
		if (state >= 0)
			count[state]++;
		if ((test_query[0] != '\0' && strcasestr(line, test_query) == NULL) ||
		    (state >= 0 && result_filter[0] != '\0' &&
		    strcmp(result_filter, states[state]) != 0))
			continue;
		if (matches++ / per_page != case_page)
			continue;
		shown++;
		h_raw(h, "<tr><td class=\"mono\">");
		h_txt(h, line);
		h_raw(h, "</td>");
		if (!catalog) {
			h_fmt(h, "<td class=\"kyua-%s\">", states[state]);
			h_txt(h, result);
			h_raw(h, "</td>");
		}
		if (form != NULL) {
			h_raw(h, "<td class=\"acts\"><button class=\"ghost small\" "
			    "name=\"case-run\"");
			h_attr(h, "form", form);
			h_attr(h, "value", line);
			h_raw(h, ">Run</button> <button class=\"ghost small\" "
			    "name=\"case-debug\"");
			h_attr(h, "form", form);
			h_attr(h, "value", line);
			h_raw(h, ">Debug</button></td>");
		}
		h_raw(h, "</tr>");
	}
	free(copy);
	h_raw(h, "</tbody></table></div>");
	if (!catalog) {
		h_raw(h, "<div class=\"dev-counts\" aria-label=\"Captured case totals\">");
		for (size_t i = 0; i < nitems(states); i++)
			h_fmt(h, "<span class=\"kyua-%s\"><b>%u</b> %s</span>",
			    states[i], count[i], states[i]);
		h_raw(h, "</div>");
	}
	if (shown == 0)
		h_raw(h, "<p class=\"dim\">No matching cases in the captured output.</p>");
	h_fmt(h, "<p class=\"dim\" role=\"status\">%u of %u matches</p>", shown,
	    matches);
	if (case_page != 0)
		h_raw(h, "<button type=\"button\" class=\"ghost small\" "
		    "data-act=\"kyua-prev\">Previous page</button> ");
	if (matches > (case_page + 1) * per_page)
		h_raw(h, "<button type=\"button\" class=\"ghost small\" "
		    "data-act=\"kyua-next\">Next page</button>");
	if (truncated)
		h_raw(h, "<p class=\"dim\">Output reached the capture limit. "
		    "Choose a smaller subtree to see all its cases.</p>");
	h_raw(h, "</section>");
}

const char *
developer_location(void)
{
	return (devtab == DEV_BENCH ? "#/developer/benchmarks" :
	    devtab == DEV_WORLD ? "#/developer/freebsd" : "#/developer");
}

bool
developer_action(const char *action, const char *arg, const char *value)
{
	struct server *s;

	if (strcmp(action, "select-developer") == 0) {
		devtab = strcmp(arg, "benchmarks") == 0 ? DEV_BENCH :
		    strcmp(arg, "freebsd") == 0 ? DEV_WORLD : DEV_KYUA;
		app.node = NODE_DEVELOPER;
		app.rail_open = false;
		app.jail[0] = '\0';
		return (true);
	}
	if (strcmp(action, "kyua-view") == 0) {
		show_catalog = strcmp(arg, "suite") == 0;
		case_page = 0;
		return (true);
	}
	if (strcmp(action, "kyua-prev") == 0 || strcmp(action, "kyua-next") == 0) {
		if (strcmp(action, "kyua-next") == 0)
			case_page++;
		else if (case_page != 0)
			case_page--;
		return (true);
	}
	if (strcmp(action, "input:kyua-query") == 0 ||
	    strcmp(action, "input:kyua-result-filter") == 0) {
		if (strcmp(action, "input:kyua-query") == 0)
			strlcpy(test_query, value != NULL ? value : "", sizeof(test_query));
		else
			strlcpy(result_filter, value != NULL ? value : "", sizeof(result_filter));
		case_page = 0;
		return (true);
	}
	if (strcmp(action, "input:kyua-target") == 0) {
		snprintf(target, sizeof(target), "%s", value != NULL ? value : "@host");
		strlcpy(profile_id, strcmp(target, "@host") == 0 ? "base" : "",
		    sizeof(profile_id));
		selection[0] = '\0';
		case_page = 0;
		return (true);
	}
	if (strcmp(action, "input:kyua-profile") == 0) {
		strlcpy(profile_id, value != NULL ? value : "", sizeof(profile_id));
		case_page = 0;
		return (true);
	}
	if (strcmp(action, "input:kyua-host") != 0)
		return (false);
	s = value != NULL ? server_by_id(value) : NULL;
	if (developer_host(s)) {
		snprintf(host_id, sizeof(host_id), "%s", s->id);
		strcpy(target, "@host");
		strcpy(profile_id, "base");
		selection[0] = '\0';
		case_page = 0;
		refresh_jails(s, false);
	}
	return (true);
}

static void
developer_host_picker(struct html *h, const struct server *s, const char *label)
{
	h_raw(h, "<label>");
	h_txt(h, label);
	h_raw(h, "<select data-input=\"kyua-host\" name=\"host\">");
	for (int i = 0; i < app.nservers; i++) {
		if (!developer_host(&app.servers[i]))
			continue;
		h_raw(h, "<option");
		h_attr(h, "value", app.servers[i].id);
		h_fmt(h, "%s>", s == &app.servers[i] ? " selected" : "");
		h_txt(h, app.servers[i].name);
		h_raw(h, "</option>");
	}
	h_raw(h, "</select></label>");
}

static bool
benchmark_result(const struct op *o, double *rate, char units[32])
{
	const char *text = jstr(trace_step(o, "/usr/local/bin/netperf"), "output");
	char *end;
	size_t len;

	for (; text != NULL && *text != '\0'; text = strchr(text, '\n')) {
		text += strspn(text, " \t\n");
		*rate = strtod(text, &end);
		if (end == text || *end != ',' || !isfinite(*rate) || *rate < 0)
			continue;
		text = end + 1;
		len = strcspn(text, "\r\n");
		if (len == 0 || len >= 32 || memchr(text, ',', len) != NULL)
			continue;
		memcpy(units, text, len);
		units[len] = '\0';
		return (true);
	}
	return (false);
}

static void
view_benchmarks(struct html *h, struct server *s)
{
	const struct op *o = latest(s, "netperf ");
	double rate, high = 0;
	char units[32], measure[32];
	int n = 0;

	h_raw(h, "<h3>Netperf</h3><form class=\"kyua-form pane\" "
	    "data-form=\"netperf\">");
	developer_host_picker(h, s, "Benchmark client");
	if (!developer_feature(s, "netperf")) {
		h_raw(h, "<p>Update this Agent to run netperf from Arcana.</p></form>");
		return;
	}
	h_raw(h, "<div class=\"kyua-fields\"><label>Netserver address "
	    "<input name=\"address\" required maxlength=\"45\" placeholder=\"IPv4 or IPv6\">"
	    "</label><label>Control port <input type=\"number\" name=\"port\" "
	    "min=\"1\" max=\"65535\" value=\"12865\" required></label>"
	    "<label>Test <select name=\"verb\">"
	    "<option value=\"tcp-stream\">TCP upload</option>"
	    "<option value=\"tcp-maerts\">TCP download</option>"
	    "<option value=\"tcp-rr\">TCP request and response</option>"
	    "<option value=\"udp-stream\">UDP upload</option>"
	    "<option value=\"udp-rr\">UDP request and response</option>"
	    "</select></label><label>Duration (seconds) "
	    "<input type=\"number\" name=\"seconds\" min=\"1\" max=\"60\" value=\"10\" "
	    "required></label></div><p class=\"dim\">Use a netserver listener "
	    "configured on the test peer.</p>");
	h_fmt(h, "<button class=\"primary\"%s>Run benchmark</button> "
	    "<button class=\"ghost\" name=\"intent\" value=\"install\" "
	    "formnovalidate%s>Install netperf</button></form>",
	    app.online ? "" : " disabled", app.online ? "" : " disabled");
	job_status(h, o);
	if (!benchmark_result(o, &rate, measure))
		return;
	h_fmt(h, "<section class=\"pane dev-history\"><h3>Benchmark result</h3>"
	    "<p class=\"dev-rate\">%.2f ", rate);
	h_txt(h, measure);
	h_raw(h, "</p><h4>Recent runs for this test and peer</h4>");
	for (int i = 0; i < app.nops && n < 8; i++) {
		const struct op *r = &app.ops[i];

		if (!job_on(r, s, "netperf ") || strcmp(r->title, o->title) != 0 ||
		    !benchmark_result(r, &rate, units) || strcmp(units, measure) != 0)
			continue;
		if (rate > high)
			high = rate;
		n++;
	}
	n = 0;
	h_raw(h, "<ol>");
	for (int i = 0; i < app.nops && n < 8; i++) {
		const struct op *r = &app.ops[i];

		if (!job_on(r, s, "netperf ") || strcmp(r->title, o->title) != 0 ||
		    !benchmark_result(r, &rate, units) || strcmp(units, measure) != 0)
			continue;
		h_fmt(h, "<li><span>%s</span> <meter min=\"0\" max=\"%.8g\" "
		    "value=\"%.8g\" aria-label=\"Benchmark rate\"></meter> %.2f ",
		    r == o ? "Latest" : "Earlier", high > 0 ? high : 1, rate, rate);
		h_txt(h, measure);
		h_fmt(h, " <button class=\"ghost small\" data-act=\"trace\" "
		    "data-arg=\"%d\">Details</button></li>", r->id);
		n++;
	}
	h_raw(h, "</ol></section>");
}

static void
view_freebsd(struct html *h, struct server *s)
{
	static const char *const phases[] = { "buildworld", "buildkernel", "packages" };
	const struct op *o = latest(s, "FreeBSD build ");
	const ucl_object_t *phase;
	const char *status, *repo;

	h_raw(h, "<h3>FreeBSD source build</h3><form class=\"kyua-form pane\" "
	    "data-form=\"freebsd-build\">");
	developer_host_picker(h, s, "Build host");
	if (!developer_feature(s, "freebsd-build")) {
		h_raw(h, "<p>Update this Agent to build FreeBSD from Arcana.</p></form>");
		return;
	}
	h_raw(h, "<div class=\"kyua-fields\"><label>Kernel configuration "
	    "<input name=\"kernconf\" required maxlength=\"64\" "
	    "pattern=\"[A-Za-z0-9][A-Za-z0-9_\\-]*\" value=\"GENERIC-NODEBUG\"></label>"
	    "<label>Parallel make jobs <input type=\"number\" name=\"parallelism\" "
	    "min=\"1\" max=\"128\" value=\"32\" required></label></div>"
	    "<p>Build world, kernel, and base packages from <code>/usr/src</code>.</p>");
	h_fmt(h, "<button class=\"primary\"%s>Build FreeBSD packages</button></form>",
	    app.online ? "" : " disabled");
	if (o == NULL)
		return;
	job_status(h, o);
	h_raw(h, "<ol class=\"dev-phases\">");
	for (size_t i = 0; i < nitems(phases); i++) {
		const ucl_object_t *node;
		ucl_object_iter_t it = NULL;

		phase = NULL;
		while ((node = ucl_object_iterate(o->trace, &it, true)) != NULL)
			if (jstr(node, "label") != NULL &&
			    strcmp(jstr(node, "label"), phases[i]) == 0) {
				phase = node;
				break;
			}
		status = jstr(phase, "status");
		h_fmt(h, "<li><code>%s</code><span>%s</span></li>", phases[i],
		    status == NULL ? "Waiting" : strcmp(status, "ok") == 0 ?
		    "Complete" : strcmp(status, "failed") == 0 ||
		    strcmp(status, "error") == 0 ? "Failed" : "Running");
	}
	h_raw(h, "</ol>");
	if ((repo = jstr(trace_step(o, "Package repository"), "detail")) != NULL) {
		h_raw(h, "<p>Package repository <code>");
		h_txt(h, repo);
		h_raw(h, "</code></p>");
	}
}

void
view_developer(struct html *h)
{
	const ucl_object_t *j;
	const struct op *o, *catalog = NULL, *results = NULL;
	const char *name, *state, *value, *scope;
	char form_id[32];
	ucl_object_iter_t it = NULL;
	struct server *s = server_by_id(host_id);
	int i;
	bool suite, host, host_target, jail = false, can_save, selectable;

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
	    "data-act=\"select-developer\" data-arg=\"benchmarks\" aria-current=\"%s\">"
	    "Benchmarks</button><button class=\"tab%s\" data-act=\"select-developer\" "
	    "data-arg=\"freebsd\" aria-current=\"%s\">FreeBSD Build</button>"
	    "<button class=\"tab%s\" data-act=\"select-builder\" aria-current=\"%s\">"
	    "Poudriere Builder</button></nav>",
	    app.node == NODE_DEVELOPER && devtab == DEV_KYUA ? " on" : "",
	    app.node == NODE_DEVELOPER && devtab == DEV_KYUA ? "page" : "false",
	    app.node == NODE_DEVELOPER && devtab == DEV_BENCH ? " on" : "",
	    app.node == NODE_DEVELOPER && devtab == DEV_BENCH ? "page" : "false",
	    app.node == NODE_DEVELOPER && devtab == DEV_WORLD ? " on" : "",
	    app.node == NODE_DEVELOPER && devtab == DEV_WORLD ? "page" : "false",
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
	if (devtab != DEV_KYUA) {
		if (devtab == DEV_BENCH)
			view_benchmarks(h, s);
		else
			view_freebsd(h, s);
		h_raw(h, "</section>");
		return;
	}
	selectable = developer_feature(s, "kyua-selection");
	suite = developer_feature(s, "kyua-suite");
	host = developer_feature(s, "kyua-host");
	host_target = host && strcmp(target, "@host") == 0;
	can_save = host && app.online && !app.by_token;
	if (can_save && strcmp(saved.sid, s->id) != 0) {
		snprintf(saved.sid, sizeof(saved.sid), "%s", s->id);
		ucl_object_unref(saved.values);
		saved.values = NULL;
		settings_request(s, NULL);
	}
	snprintf(form_id, sizeof(form_id), "kyua-%s-%s", s->id,
	    host_target ? "host" : "jail");
	h_fmt(h, "<form id=\"%s\" class=\"kyua-form pane\" data-form=\"kyua\">"
	    "<div class=\"kyua-fields\">", form_id);
	developer_host_picker(h, s, "Host");
	h_raw(h, "<label>Target<select name=\"jail\" "
	    "data-input=\"kyua-target\" required>");
	scope = host_target ? "@host" : target;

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
		if (!host_target && !jail && strcmp(scope, "@host") == 0)
			scope = name;
		jail = true;
	}
	h_raw(h, "</select></label><label>Test profile<input name=\"profile\" "
	    "aria-describedby=\"kyua-profile-help\" data-input=\"kyua-profile\" "
	    "required maxlength=\"40\" pattern=\"[a-z0-9][a-z0-9_\\-]*\" spellcheck=\"false\"");
	h_attr(h, "value", host || strcmp(profile_id, "base") != 0 ? profile_id : "");
	h_raw(h, "><small id=\"kyua-profile-help\">");
	h_raw(h, host_target ? "Base runs the FreeBSD suite as root on this "
	    "host." :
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
	    "</select></label>");
	if (selectable) {
		h_raw(h, "<label>Test selection <input name=\"selection\" "
		    "maxlength=\"255\" placeholder=\"sys/netinet or program:case\"");
		h_attr(h, "value", selection);
		h_raw(h, "><small>Leave empty to use the profile’s full selection."
		    "</small></label>");
	}
	h_raw(h, "</div>");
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
	if (selectable)
		h_fmt(h, " <button class=\"ghost\" name=\"intent\" value=\"browse\"%s>"
		    "Browse suite</button>", (host_target || jail) && app.online ?
		    "" : " disabled");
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
	o = latest(s, "Kyua ");
	job_status(h, o);
	for (int k = 0; k < app.nops && (catalog == NULL || results == NULL); k++) {
		const struct op *candidate = &app.ops[k];

		if (!job_on(candidate, s, "Kyua ") ||
		    !kyua_context(candidate, scope, profile_id))
			continue;
		name = candidate->title + strlen("Kyua ");
		if (catalog == NULL && strncmp(name, "list ", 5) == 0)
			catalog = candidate;
		else if (results == NULL && (strncmp(name, "test ", 5) == 0 ||
		    strncmp(name, "report", 6) == 0 || strncmp(name, "debug ", 6) == 0))
			results = candidate;
	}
	if (catalog != NULL && results != NULL)
		h_raw(h, "<div class=\"actions\"><button type=\"button\" class=\"ghost\" "
		    "data-act=\"kyua-view\" data-arg=\"suite\">Suite browser</button>"
		    "<button type=\"button\" class=\"ghost\" data-act=\"kyua-view\" "
		    "data-arg=\"results\">Case results</button></div>");
	if (show_catalog && catalog != NULL)
		kyua_cases(h, catalog, true,
		    selectable && app.online ? form_id : NULL);
	else if (results != NULL)
		kyua_cases(h, results, false,
		    selectable && app.online ? form_id : NULL);
	else if (catalog != NULL)
		kyua_cases(h, catalog, true,
		    selectable && app.online ? form_id : NULL);
	h_raw(h, "</section>");
}

static long
form_number(const ucl_object_t *f, const char *name, long max)
{
	const char *value = jstr(f, name);
	char *end;
	long n;

	if (value == NULL || *value < '0' || *value > '9')
		return (0);
	n = strtol(value, &end, 10);
	return (*end == '\0' && n > 0 && n <= max ? n : 0);
}

static void
send_developer_job(struct server *s, ucl_object_t *job, const char *title,
    int what, const char *jail)
{
	char *json = (char *)ucl_object_emit(job, UCL_EMIT_JSON_COMPACT);

	ucl_object_unref(job);
	if (json == NULL)
		abort();
	job_send_host(s, json, title, what, jail);
}

static void
tool_form(const char *form, const ucl_object_t *f)
{
	const char *id = jstr(f, "host"), *verb, *address, *kernconf;
	const char *intent = jstr(f, "intent");
	struct server *s = id != NULL ? server_by_id(id) : NULL;
	ucl_object_t *job;
	char title[160];
	long port, duration, parallel;

	if (!app.online || !developer_host(s) || !developer_feature(s, form)) {
		toast(true, "Choose an available host with Developer Mode and an updated Agent");
		return;
	}
	if (strcmp(form, "netperf") == 0 && intent != NULL &&
	    strcmp(intent, "install") == 0) {
		job_send_host(s, strdup("{\"kind\":\"pkg-install\",\"packages\":[\"netperf\"]}"),
		    "Install netperf", JOB_PACKAGES, "");
		return;
	}
	job = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(job, ucl_object_fromstring(form), "kind", 0, false);
	if (strcmp(form, "netperf") == 0) {
		address = jstr(f, "address");
		verb = jstr(f, "verb");
		port = form_number(f, "port", 65535);
		duration = form_number(f, "seconds", 60);
		if (address == NULL || *address == '\0' || verb == NULL ||
		    port == 0 || duration == 0) {
			toast(true, "Enter a peer address, control port and duration");
			ucl_object_unref(job);
			return;
		}
		ucl_object_insert_key(job, ucl_object_fromstring(address), "address", 0, false);
		ucl_object_insert_key(job, ucl_object_fromstring(verb), "verb", 0, false);
		ucl_object_insert_key(job, ucl_object_fromint(port), "port", 0, false);
		ucl_object_insert_key(job, ucl_object_fromint(duration), "seconds", 0, false);
		snprintf(title, sizeof(title), "netperf %.16s to %.45s port %ld (%ld s)",
		    verb, address, port, duration);
		send_developer_job(s, job, title, JOB_NETPERF, "");
	} else {
		kernconf = jstr(f, "kernconf");
		parallel = form_number(f, "parallelism", 128);
		if (kernconf == NULL || *kernconf == '\0' || parallel == 0) {
			toast(true, "Enter a kernel configuration and parallel job count");
			ucl_object_unref(job);
			return;
		}
		ucl_object_insert_key(job, ucl_object_fromstring(kernconf), "kernconf", 0, false);
		ucl_object_insert_key(job, ucl_object_fromint(parallel), "parallelism", 0, false);
		snprintf(title, sizeof(title), "FreeBSD build and packages (%.64s)", kernconf);
		send_developer_job(s, job, title, JOB_FREEBSD_BUILD, "");
	}
}

bool
developer_form(const char *form, const ucl_object_t *f)
{
	struct server *s;
	const ucl_object_t *j;
	ucl_object_t *job, *args;
	const char *host, *jail, *profile, *operation, *parallel, *state, *v;
	const char *chosen, *intent;
	char *end, argument[320], title[160];
	long n;
	bool suite, host_target;

	if (strcmp(form, "netperf") == 0 || strcmp(form, "freebsd-build") == 0) {
		tool_form(form, f);
		return (true);
	}
	if (strcmp(form, "kyua") != 0)
		return (false);
	host = jstr(f, "host");
	s = host != NULL ? server_by_id(host) : NULL;
	jail = jstr(f, "jail");
	profile = jstr(f, "profile");
	operation = jstr(f, "operation");
	host_target = jail != NULL && strcmp(jail, "@host") == 0;
	if (!developer_host(s) || jail == NULL || profile == NULL ||
	    operation == NULL || (host_target ? !developer_feature(s, "kyua-host") :
	    (j = find_jail(s, jail)) == NULL || (state = jstr(j, "state")) == NULL ||
	    strcmp(state, "running") != 0)) {
		toast(true, "Choose an enabled host, a target and a test profile");
		return (true);
	}
	intent = jstr(f, "intent");
	chosen = jstr(f, "selection");
	if (developer_feature(s, "kyua-selection")) {
		if ((v = jstr(f, "case-debug")) != NULL) {
			operation = "debug";
			chosen = v;
		} else if ((v = jstr(f, "case-run")) != NULL) {
			operation = "test";
			chosen = v;
		} else if (intent != NULL && strcmp(intent, "browse") == 0)
			operation = "list";
		if (strcmp(operation, "config") == 0 || strcmp(operation, "prepare") == 0)
			chosen = NULL;
		if (chosen != NULL && strlen(chosen) > 255) {
			toast(true, "Test selection must fit within 255 characters");
			return (true);
		}
	} else
		chosen = NULL;
	suite = developer_feature(s, "kyua-suite");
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
	if (chosen != NULL && *chosen != '\0')
		ucl_object_insert_key(job, ucl_object_fromstring(chosen), "selection", 0, false);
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
	strlcpy(profile_id, profile, sizeof(profile_id));
	strlcpy(target, jail, sizeof(target));
	v = jstr(f, "selection");
	strlcpy(selection, v != NULL ? v : "", sizeof(selection));
	case_page = 0;
	show_catalog = strcmp(operation, "list") == 0;
	snprintf(title, sizeof(title), "Kyua %s on %.48s%s%.72s", operation,
	    host_target ? "host" : jail, chosen != NULL && *chosen != '\0' ? " · " : "",
	    chosen != NULL ? chosen : "");
	send_developer_job(s, job, title, JOB_KYUA, host_target ? "" : jail);
	return (true);
}
