/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The PWA in a real browser: Chromium, driven through chromedriver's
 * WebDriver interface, with a virtual CTAP2 authenticator, against
 * arcana-console and arcana-agent in the work directory.  Skipped when
 * Chromium or chromedriver are not installed.
 *
 * Configuration variables: arcana-console, arcana-agent (as for console_test),
 * chrome, chromedriver, webroot (the built PWA).
 */

#include <sys/param.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <netinet/in.h>

#include <openssl/evp.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "harness.h"
#include "qrcodegen.h"

static int	wd_port;
static char	wd_sid[128];
static char	wd_auth[128];	/* the virtual security key's id */

/* One WebDriver command; returns its "value", which the caller unrefs. */
static ucl_object_t *
wd(const char *method, const char *path, const char *body)
{
	struct resp		 r;
	const ucl_object_t	*v;
	ucl_object_t		*out;
	char			 host[32], full[512];
	char			 saved[sizeof(cookie)];

	snprintf(host, sizeof(host), "127.0.0.1:%d", wd_port);
	if (wd_sid[0] != '\0' && strncmp(path, "/session/", 9) == 0)
		snprintf(full, sizeof(full), "/session/%s%s", wd_sid, path + 8);
	else
		snprintf(full, sizeof(full), "%s", path);
	/* Keep the console's cookie: chromedriver sets none, but be sure. */
	memcpy(saved, cookie, sizeof(saved));
	http_on(tcp_socket(wd_port), host, "", method, full, body, &r);
	memcpy(cookie, saved, sizeof(saved));
		ATF_REQUIRE_MSG(r.status == 200, "WebDriver %s %s: %d %.400s; sent: "
	    "%.300s", method, path, r.status, r.body != NULL ? r.body : "",
	    body != NULL ? body : "");
	v = r.json != NULL ? ucl_object_lookup(r.json, "value") : NULL;
	out = v != NULL ? ucl_object_ref((ucl_object_t *)(uintptr_t)v) : NULL;
	resp_free(&r);
	return (out);
}

/*
 * With the configuration variable "shots" naming a directory, keep a
 * picture of the page there as <name>.png: for looking at a change of
 * layout, which no assertion sees.
 */
static const char	*shots;
/* More of the browser's command line, for a case that needs it. */
static const char	*browser_flags = "";

static void	run(const char *);
static int	busy_secs(int);
static void	js_str(char *, size_t, const char *);
static void	dock_closed(void);
static bool	host_has(const char *);
static void	queued_run(void);
static void	moves_measure(void);
static void	ptr_define(void);
static void	deploy_wait(const char *, int);

static void
shot(const char *name)
{
	ucl_object_t	*v;
	const char	*b64;
	unsigned char	*png;
	char		 path[MAXPATHLEN];
	size_t		 len;
	FILE		*fp;
	int		 n;

	if (shots == NULL)
		return;
	usleep(400000);		/* let transitions end */
	/* The pictures go into the book: the toasts are not of the page. */
	run("var t = document.querySelector('.toasts'); if (t) "
	    "t.style.visibility = 'hidden';");
	v = wd("GET", "/session/screenshot", NULL);
	run("var t = document.querySelector('.toasts'); if (t) "
	    "t.style.visibility = '';");
	if (v == NULL)
		return;
	b64 = ucl_object_tostring(v);
	len = strlen(b64);
	if ((png = malloc(len)) != NULL && (n = EVP_DecodeBlock(png,
	    (const unsigned char *)b64, (int)len)) > 0) {
		while (len > 0 && b64[--len] == '=')
			n--;
		snprintf(path, sizeof(path), "%s/%s.png", shots, name);
		if ((fp = fopen(path, "w")) != NULL) {
			fwrite(png, 1, (size_t)n, fp);
			fclose(fp);
		}
	}
	free(png);
	ucl_object_unref(v);
}

/* Run script in the page; returns its result. */
static ucl_object_t *
js(const char *script)
{
	ucl_object_t	*b, *res;
	char		*body;

	b = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(b, ucl_object_fromstring(script), "script", 0,
	    false);
	ucl_object_insert_key(b, ucl_object_typed_new(UCL_ARRAY), "args", 0,
	    false);
	body = (char *)ucl_object_emit(b, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(b);
	res = wd("POST", "/session/execute/sync", body);
	free(body);
	return (res);
}

static bool
js_true(const char *expr)
{
	ucl_object_t	*v;
	char		 script[2048];
	bool		 t;

	/* What is not there yet throws: that is false, not an error. */
	snprintf(script, sizeof(script), "try { return !!(%s); } catch (e) "
	    "{ return false; }", expr);
	v = js(script);
	t = v != NULL && ucl_object_toboolean(v);
	if (v != NULL)
		ucl_object_unref(v);
	return (t);
}

static void
wait_js(const char *expr, int seconds)
{
	ucl_object_t	*v;
	int		 i;

	/* Longer the busier the machine: many browsers run at once. */
	seconds = busy_secs(seconds);
	for (i = 0; i < seconds * 10; i++) {
		if (js_true(expr))
			return;
		usleep(100000);
	}
	shot("failed");
	/* With what the page last said, which is most often why. */
	v = js("return document.readyState + ' ' + document.title + ' at ' + "
	    "document.documentURI.split(/[?#]/, 1)[0] + ' / location: ' + "
	    "location.origin + location.pathname + ' / browser error: ' + "
	    "((document.querySelector('#main-frame-error .error-code, "
	    ".error-code') || {}).textContent || 'none').trim().slice(0, 160) + "
	    "' / ' + ([...document.querySelectorAll("
	    "'.toast, .err, .notice')].map("
	    "t => t.textContent.slice(0, 120)).join(' | ').slice(-700) + ' / "
	    "the box: ' + ((document.querySelector('.modal h2') || {}).textContent "
	    "|| 'none open') + ' / loaders: ' + document.querySelectorAll("
	    "'.loader').length + ' / the textarea: ' + JSON.stringify(("
	    "document.querySelector('.modal textarea') || {}).value || ''));");
	atf_tc_fail("timed out waiting for %s; console origin %s; the page says: %s",
	    expr, harness_origin,
	    v != NULL && ucl_object_tostring(v) != NULL ?
	    ucl_object_tostring(v) : "nothing");
}

static void
run(const char *script)
{
	ucl_object_t	*v;

	if ((v = js(script)) != NULL)
		ucl_object_unref(v);
}

/*
 * Waited for and clicked in one step: the page may be drawn anew between
 * a wait and a click of their own, and the click then finds nothing.  A
 * disabled button is waited on: a click on it does nothing.
 */
static void
click_when(const char *sel, int seconds)
{
	char	expr[512];

	snprintf(expr, sizeof(expr), "(b => b && !b.disabled ? (b.click(), "
	    "true) : false)(document.querySelector(\"%s\"))", sel);
	wait_js(expr, seconds);
}

/* A jail's page, from its host's Jails tab. */
static void	host_open(const char *);

static void
jail_open(const char *host, const char *jail)
{
	char	sel[128], expr[256];

	host_open(host);
	click_when("button.tab[data-arg=jails]", 10);
	snprintf(sel, sizeof(sel), "#j-%s", jail);
	click_when(sel, 20);
	snprintf(expr, sizeof(expr), "document.querySelector('.jail-page h1') "
	    "&& document.querySelector('.jail-page h1').textContent === '%s'",
	    jail);
	wait_js(expr, 10);
}

/* A host opened from Devices, by its name in the console. */
static void
host_open(const char *name)
{
	char	expr[512];

	click_when("button[data-act=select-devices]", 10);
	/* NULL: the first. */
	if (name == NULL) {
		click_when("table.devices tr.pick", 10);
		wait_js("document.querySelector('.hostbar[data-server]')", 10);
		return;
	}
	snprintf(expr, sizeof(expr), "(r => r ? (r.click(), true) : false)("
	    "[...document.querySelectorAll('table.devices tr.pick')].find(t => "
	    "t.querySelector('b').textContent === '%s'))", name);
	wait_js(expr, 10);
	snprintf(expr, sizeof(expr), "document.querySelector('.hostbar"
	    "[data-server=\"%s\"]')", name);
	wait_js(expr, 10);
}

/* A host's tab by its name of before: a section of the tab it is in
 * now ("kernel" System's), or a tab. */
static void
host_tab(const char *name)
{
	static const struct {
		const char	*name, *tab;
	} in[] = {
		{ "sysctl", "system" }, { "kernel", "system" },
		{ "processes", "system" }, { "ssh", "security" },
		{ "certificates", "security" }, { "bird", "network" },
		{ "strongswan", "network" }, { "relay", "network" },
		{ "alerts", "monitoring" }, { "utilization", "monitoring" },
		{ "tunnels", "monitoring" }, { "mail", "services" },
		{ "crashes", "system" },
	};
	char	sel[128];
	size_t	i;

	for (i = 0; i < nitems(in) && strcmp(in[i].name, name) != 0; i++)
		;
	snprintf(sel, sizeof(sel), "nav.tabs:not(.sub) button.tab[data-arg="
	    "%s]", i < nitems(in) ? in[i].tab : name);
	click_when(sel, 10);
	if (i == nitems(in))
		return;
	snprintf(sel, sizeof(sel), "nav.hsects button.tab[data-arg='%s/%s']",
	    in[i].tab, name);
	click_when(sel, 10);
}

/* The first host's page with its tabs: where a part begins. */
static void
host_tabs(void)
{

	host_open(NULL);
	wait_js("document.querySelector('button.tab[data-arg=network]')", 10);
}

static double
js_num(const char *expr)
{
	ucl_object_t	*v;
	char		 script[2048];
	double		 d;

	snprintf(script, sizeof(script), "return (%s);", expr);
	v = js(script);
	d = v != NULL ? ucl_object_todouble(v) : 0;
	if (v != NULL)
		ucl_object_unref(v);
	return (d);
}

/*
 * A mouse, as a hand moves one: the browser decides what is under it,
 * which a click() from a script does not ask.  what is pointerMove,
 * pointerDown or pointerUp.
 */
static void
mouse(const char *what, double x, double y)
{
	char	body[512];

	if (strcmp(what, "pointerMove") == 0)
		snprintf(body, sizeof(body), "{\"actions\":[{\"type\":\"pointer\","
		    "\"id\":\"mouse\",\"parameters\":{\"pointerType\":\"mouse\"},"
		    "\"actions\":[{\"type\":\"pointerMove\",\"duration\":60,"
		    "\"x\":%d,\"y\":%d}]}]}", (int)x, (int)y);
	else
		snprintf(body, sizeof(body), "{\"actions\":[{\"type\":\"pointer\","
		    "\"id\":\"mouse\",\"parameters\":{\"pointerType\":\"mouse\"},"
		    "\"actions\":[{\"type\":\"%s\",\"button\":0}]}]}", what);
	ucl_object_unref(wd("POST", "/session/actions", body));
}

/* A click where the thing is, if the browser lets it be reached. */
static void
click_at(const char *selector)
{
	char	expr[600];
	double	x, y;

	snprintf(expr, sizeof(expr), "(r => r.x + r.width / 2)(document."
	    "querySelector('%s').getBoundingClientRect())", selector);
	x = js_num(expr);
	snprintf(expr, sizeof(expr), "(r => r.y + r.height / 2)(document."
	    "querySelector('%s').getBoundingClientRect())", selector);
	y = js_num(expr);
	mouse("pointerMove", x, y);
	mouse("pointerDown", 0, 0);
	mouse("pointerUp", 0, 0);
}

static void
browser_start(const atf_tc_t *tc)
{
	const char	*chrome, *driver;
	ucl_object_t	*v;
	char		 port[32], body[2048], cwd[MAXPATHLEN];
	char		*argv[4];
	FILE		*fp;
	pid_t		 pid;
	int		 i;

	chrome = atf_tc_get_config_var_wd(tc, "chrome",
	    "/usr/local/bin/chrome");
	driver = atf_tc_get_config_var_wd(tc, "chromedriver",
	    "/usr/local/bin/chromedriver");
	if (access(chrome, X_OK) == -1 || access(driver, X_OK) == -1)
		atf_tc_skip("needs %s and %s", chrome, driver);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	wd_port = free_port();
	snprintf(port, sizeof(port), "--port=%d", wd_port);
	argv[0] = (char *)(uintptr_t)driver;
	argv[1] = port;
	argv[2] = NULL;
	pid = spawn(argv, "chromedriver.out");
	harness_record(pid);
	ATF_REQUIRE((fp = fopen("chromedriver.pid", "w")) != NULL);
	fprintf(fp, "%d\n", (int)pid);
	fclose(fp);
	for (i = 0; i < 100; i++) {
		int s = socket(AF_INET, SOCK_STREAM, 0);
		struct sockaddr_in sin;

		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		sin.sin_port = htons((uint16_t)wd_port);
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		if (connect(s, (struct sockaddr *)&sin, sizeof(sin)) == 0) {
			close(s);
			break;
		}
		close(s);
		usleep(50000);
	}
	snprintf(body, sizeof(body), "{\"capabilities\":{\"alwaysMatch\":{"
	    "\"browserName\":\"chrome\","
	    "\"acceptInsecureCerts\":true,"
	    "\"webauthn:virtualAuthenticators\":true,"
	    "\"goog:chromeOptions\":{\"binary\":\"%s\",\"args\":["
	    "\"--headless=new\",\"--no-sandbox\",\"--user-data-dir=%s/chrome\","
	    "\"--window-size=1280,800\"%s]}}}}", chrome, cwd, browser_flags);
	wd_sid[0] = '\0';
	v = wd("POST", "/session", body);
	ATF_REQUIRE(v != NULL && ucl_object_lookup(v, "sessionId") != NULL);
	snprintf(wd_sid, sizeof(wd_sid), "%s", ucl_object_tostring(
	    ucl_object_lookup(v, "sessionId")));
	ucl_object_unref(v);
	/* A script waits its turn behind a page busy drawing a large map:
	 * far longer than the driver's half minute. */
	ucl_object_unref(wd("POST", "/session/timeouts", "{\"script\":600000}"));
	v = wd("POST", "/session/webauthn/authenticator", "{\"protocol\":"
	    "\"ctap2\",\"transport\":\"usb\",\"hasResidentKey\":false,"
	    "\"hasUserVerification\":true,\"isUserConsenting\":true,"
	    "\"isUserVerified\":true}");
	wd_auth[0] = '\0';
	if (v != NULL && ucl_object_type(v) == UCL_STRING)
		snprintf(wd_auth, sizeof(wd_auth), "%s", ucl_object_tostring(v));
	if (v != NULL)
		ucl_object_unref(v);
}

static void
browser_stop(void)
{
	FILE	*fp;
	int	 pid;

	if ((fp = fopen("chromedriver.pid", "r")) != NULL) {
		if (fscanf(fp, "%d", &pid) == 1)
			kill(pid, SIGTERM);
		fclose(fp);
	}
	stop();
}

static void
go(const char *path)
{
	ucl_object_t	*v;
	char		 body[256];

	snprintf(body, sizeof(body), "{\"url\":\"%s%s\"}", harness_origin,
	    path);
	if ((v = wd("POST", "/session/url", body)) != NULL)
		ucl_object_unref(v);
}

/* Chromium blocks HTTP and HTTPS on port 10080. */
static int
browser_port(void)
{
	int i, port;

	for (i = 0; i < 100; i++) {
		port = free_port();
		if (port != 10080)
			return (port);
	}
	atf_tc_fail("no free port usable by Chromium");
}

/* The viewport of a phone, or the window's own again. */
static void
phone(bool on)
{
	ucl_object_t	*v;

	v = wd("POST", "/session/goog/cdp/execute", on ?
	    "{\"cmd\":\"Emulation.setDeviceMetricsOverride\",\"params\":{"
	    "\"width\":390,\"height\":844,\"deviceScaleFactor\":2,"
	    "\"mobile\":true}}" :
	    "{\"cmd\":\"Emulation.clearDeviceMetricsOverride\",\"params\":{}}");
	if (v != NULL)
		ucl_object_unref(v);
	usleep(300000);
}

static void
offline(bool off)
{
	ucl_object_t	*v;
	char		 body[256];

	v = wd("POST", "/session/goog/cdp/execute",
	    "{\"cmd\":\"Network.enable\",\"params\":{}}");
	if (v != NULL)
		ucl_object_unref(v);
	snprintf(body, sizeof(body), "{\"cmd\":"
	    "\"Network.emulateNetworkConditions\",\"params\":{\"offline\":%s,"
	    "\"latency\":0,\"downloadThroughput\":-1,"
	    "\"uploadThroughput\":-1}}", off ? "true" : "false");
	if ((v = wd("POST", "/session/goog/cdp/execute", body)) != NULL)
		ucl_object_unref(v);
}

/*
 * Each case of the browser: the console started with the built shell
 * and Chromium with a virtual security key, enrolled; with servers, the
 * one agent here added as lab (with a third jail, so the tree has one to
 * leave out) and, by another name of its socket, as lab2, lab selected
 * again after.  The cases run side by side, each its own console.
 */
static char	cwd[MAXPATHLEN];	/* the case's directory, for the parts */

/* name in the case's directory, into buf. */
static char *
wfmt_cwd(char *buf, size_t len, const char *name)
{

	snprintf(buf, len, "%s/%s", cwd, name);
	return (buf);
}

static void
browser_webroot(const atf_tc_t *tc, char *web)
{
	const char	*path;

	path = locate(tc, "../../arcana-ui/dist", "webroot",
	    "/usr/local/www/arcana-console");
	if (access(path, R_OK) == -1)
		atf_tc_skip("no built PWA at %s", path);
	ATF_REQUIRE_MSG(realpath(path, web) != NULL, "could not resolve %s",
	    path);
}

static void
prologue_at(const atf_tc_t *tc, int nservers, bool copy)
{
	char		 web[MAXPATHLEN], script[2048];
	char		*token;
	FILE		*fp;

	browser_webroot(tc, web);
	harness_newer_agent = true;
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	if (copy) {
		/* The shell update case changes the served files. */
		snprintf(script, sizeof(script), "cp -R '%s' www-copy", web);
		ATF_REQUIRE(system(script) == 0);
		snprintf(web, sizeof(web), "%s/www-copy", cwd);
	}
	shots = atf_tc_has_config_var(tc, "shots") ?
	    atf_tc_get_config_var(tc, "shots") : NULL;
	start(tc, browser_port(), web);
	browser_start(tc);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);

	/* Opened at an address it is not set up for, the console says so
	 * before the browser can only say "SecurityError". */
	if (!harness_origin_tls) {
		snprintf(script, sizeof(script), "{\"url\":\"https://127.0.0.1:"
		    "%d/\"}", harness_port);
		ucl_object_unref(wd("POST", "/session/url", script));
		wait_js("document.querySelector('.err.origin') && document."
		    "querySelector('.err.origin').textContent.includes('rp_id "
		    "localhost')", 20);
	}

	/* The enrolment page's CSP must allow the effects script in its head. */
	go("/");
	wait_js("document.querySelector('form[data-form=enrol]') && "
	    "document.documentElement.classList.contains('fx')", 20);
	ATF_CHECK(!js_true("document.querySelector('.err.origin')"));
	/* Enrol: the setup token and the (virtual) security key. */
	ATF_REQUIRE((fp = fopen("data/setup-token", "r")) != NULL);
	ATF_REQUIRE((token = calloc(1, 128)) != NULL);
	ATF_REQUIRE(fgets(token, 128, fp) != NULL);
	fclose(fp);
	token[strcspn(token, "\n")] = '\0';
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=enrol]'); f.token.value = '%s'; f.name.value = "
	    "'virtual key'; f.requestSubmit();", token);
	free(token);
	run(script);
	wait_js("document.querySelector('.shell')", 20);
	/* A repository to build the agent from, so the hosts offer the
	 * build; no key for it here: the builds use the host's own. */
	run("window.unset = false; fetch('/restconf/data/arcana-console:"
	    "settings', { method: 'PATCH', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:settings': { 'agent-ssh-key': "
	    "'', 'agent-source': 'git@git.example.org:me/arcana.git' } }) })"
	    ".then(r => { window.unset = r.ok; });");
	wait_js("window.unset", 10);
	/* The page learns of the repository from the console's health,
	 * read as it opens: opened again. */
	go("/");
	wait_js("document.querySelector('.shell')", 20);
	if (nservers == 0)
		return;
	ATF_REQUIRE((fp = fopen("etc/jail.conf.d/cache.conf", "w")) != NULL);
	fprintf(fp, "cache {\n\tpath = \"/jails/cache\";\n\tip4.addr = "
	    "10.0.0.30;\n}\n");
	fclose(fp);
	run("document.querySelector('button[data-act=add-server]').click()");
	wait_js("document.querySelector('form[data-form=add-server]')", 5);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'lab'; f.uri.value "
	    "= 'unix:%s/jgd.sock'; f.requestSubmit();", cwd);
	run(script);
	wait_js("document.querySelector('.hostbar[data-server=lab]') && "
	    "document.querySelector('.tiles .tile')", 20);
	if (nservers == 1)
		return;
	ATF_REQUIRE(symlink("jgd.sock", "jgd2.sock") == 0);
	run("document.querySelector('button[data-act=add-server]').click()");
	wait_js("document.querySelector('form[data-form=add-server]')", 5);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'lab2'; f.uri.value "
	    "= 'unix:%s/jgd2.sock'; f.requestSubmit();", cwd);
	run(script);
	wait_js("document.querySelector('.hostbar[data-server=lab2]')", 20);
	host_open("lab");
	wait_js("document.querySelector('.tiles .tile')", 10);
}

static void
prologue(const atf_tc_t *tc, int nservers)
{

	prologue_at(tc, nservers, false);
}

/*
 * A game controller (a stand-in for the Gamepad API's) shows the
 * buttons' words, moves a visible focus with the D-pad, and goes to the
 * next tab with RB, the side bar's next page where there is none.
 */
static void
part_pad(void)
{

	run("window.__pad = { connected: true, index: 0, id: 'stand-in', "
	    "mapping: 'standard', axes: [0, 0, 0, 0], buttons: Array.from({ "
	    "length: 17 }, () => ({ pressed: false, value: 0 })) }; "
	    "navigator.getGamepads = () => [window.__pad]; window.padPress = "
	    "(n) => { window.__pad.buttons[n].pressed = true; }; "
	    "window.padUp = (n) => { window.__pad.buttons[n].pressed = false; "
	    "}; "
	    "window.dispatchEvent(new Event('gamepadconnected'));");
	wait_js("document.documentElement.classList.contains('pad') && "
	    "document.querySelector('.padhint') && document.querySelector("
	    "'.padhint').textContent.includes('Press')", 5);
	/* Held until the page has seen it, however slow its frames. */
	run("window.padPress(13)");
	wait_js("document.activeElement && document.activeElement !== "
	    "document.body", 10);
	run("window.padUp(13)");
	/* No tabs on the page: the side bar's next page. */
	wait_js("document.querySelector('aside.rail .titem.selected')", 20);
	run("window.tab0 = document.querySelector('aside.rail .titem."
	    "selected').textContent; setTimeout(() => window.padPress(5), "
	    "300);");
	wait_js("document.querySelector('aside.rail .titem.selected') && "
	    "document.querySelector('aside.rail .titem.selected')."
	    "textContent !== window.tab0", 10);
	run("window.padUp(5)");
	shot("0p-game-mode");
	/*
	 * A Nintendo pad (a stand-in's id): confirm is its right button
	 * (1, its A), back its bottom one (0, its B), and the words say
	 * so; a plugin may set the bottom one instead, kept for that
	 * device, and auto again.
	 */
	ATF_CHECK(js_true("window.Arcana.pad.button === 0 && document."
	    "querySelector('.padhint .pad-ok b').textContent === 'A'"));
	run("window.__pad.id = 'Nintendo Switch Pro Controller (STANDARD "
	    "GAMEPAD Vendor: 057e Product: 2009)'; window.backs = 0; "
	    "history.back = () => { window.backs++; }; window.okd = 0; "
	    "const t = document.createElement('button'); t.id = 'padprobe'; "
	    "t.textContent = 'probe'; t.style = 'position:fixed;top:0;"
	    "left:0;z-index:99999'; t.onclick = () => { window.okd++; }; "
	    "document.documentElement.appendChild(t); t.focus();");
	wait_js("window.Arcana.pad.button === 1 && window.Arcana.pad.confirm "
	    "=== 'auto' && document.querySelector('.padhint .pad-ok b')."
	    "textContent === 'A' && document.querySelector('.padhint "
	    ".pad-back b').textContent === 'B'", 5);
	run("document.getElementById('padprobe').focus(); window.padPress(1)");
	wait_js("window.okd === 1", 5);
	run("window.padUp(1)");
	ATF_CHECK(js_true("window.backs === 0"));
	run("document.getElementById('padprobe').focus(); window.padPress(0)");
	wait_js("window.backs === 1", 5);
	run("window.padUp(0)");
	ATF_CHECK(js_true("window.okd === 1"));
	run("window.Arcana.pad.confirm = 'bottom'");
	ATF_CHECK(js_true("window.Arcana.pad.button === 0 && localStorage."
	    "getItem('arc_pad_confirm:' + window.__pad.id) === 'bottom' && "
	    "document.querySelector('.padhint .pad-ok b').textContent === "
	    "'B'"));
	run("window.Arcana.pad.confirm = 'auto'");
	ATF_CHECK(js_true("window.Arcana.pad.button === 1 && localStorage."
	    "getItem('arc_pad_confirm:' + window.__pad.id) === null"));
	run("document.getElementById('padprobe').remove()");
}

static void
part_shell(void)
{
	char		 web[MAXPATHLEN], script[2048];
	char		*token;
	FILE		*fp;
	int		 i;

	(void)web;
	(void)script;
	(void)token;
	(void)fp;
	(void)i;

	/* Notify: allowed once by the browser (a stand-in here), then
	 * turned off and on again by the button, and kept so. */
	run("Object.defineProperty(Notification, 'permission', { get: () => "
	    "window.perm || 'default' }); Notification.requestPermission = "
	    "() => { window.perm = 'granted'; return (Promise.resolve("
	    "'granted')); };");
	run("document.querySelector('button[data-act=notify]').click()");
	wait_js("document.querySelector('button.on[data-act=notify]')", 5);
	run("document.querySelector('button[data-act=notify]').click()");
	wait_js("!document.querySelector('button.on[data-act=notify]') && "
	    "localStorage.getItem('arc_notify') === 'off' && document."
	    "querySelector('button[data-act=notify]').title.includes("
	    "'press to turn on')", 5);
	run("document.querySelector('button[data-act=notify]').click()");
	wait_js("document.querySelector('button.on[data-act=notify]') && "
	    "localStorage.getItem('arc_notify') === ''", 5);

	/* Settings: a repository to build the agent from is set from the
	 * page, kept by the console, and what web.conf fixes is shown. */
	run("window.subbed = false; fetch('/restconf/data/arcana-console:"
	    "push', { method: 'POST', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:subscription': [{ endpoint: "
	    "'https://push.example.org/x', p256dh: 'BCVxsr7N_eNgVRqvHtD0zTZsEc"
	    "6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4', "
	    "auth: 'BTBZMqHH6r4Tts7J_aSIgg', name: 'Chrome on Android' }] }) "
	    "}).then(r => { window.subbed = r.ok; });");
	wait_js("window.subbed", 10);
	/*
	 * Settings, a section at the foot of the side bar, a tab for each
	 * part; the top bar has no Settings or Keys any more.
	 */
	ATF_CHECK(!js_true("document.querySelector('header button[data-act="
	    "settings]') || document.querySelector('header button[data-act="
	    "keys]')"));
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	wait_js("document.querySelector('section.setsect button.tab.on"
	    "[data-arg=look]') && document.querySelector('.crumb.place')"
	    ".textContent === 'Settings'", 10);
	/* Settings uses the Console's model, even before selecting a host. */
	ATF_CHECK(js_true("!document.querySelector('.setsect .schema')"));
	click_when(".setsect button[data-act=settings-schema]", 5);
	wait_js("(() => { const s = document.querySelector('.setsect .schema');"
	    "const p = s?.querySelector('pre.cddl'); return p && "
	    "s.querySelector('h4').textContent.includes('arcana-console@') && "
	    "p.textContent.includes('module: arcana-console') && "
	    "p.textContent.includes('+--rw settings') && "
	    "p.textContent.includes('+--rw update-url'); })()", 10);
	ATF_CHECK(js_true("document.querySelector('.setsect button[data-act="
	    "settings-schema]').getAttribute('aria-expanded') === 'true'"));
	click_when(".setsect button[data-act=settings-schema]", 5);
	wait_js("!document.querySelector('.setsect .schema')", 5);
	ATF_CHECK(js_true("document.querySelector('.setsect button[data-act="
	    "settings-schema]').getAttribute('aria-expanded') === 'false'"));
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "webconf]').click()");
	wait_js("document.querySelector('section.setsect dl.kv') && document."
	    "querySelector('section.setsect dl.kv').textContent.includes("
	    "'localhost')", 10);
	/* A device that subscribed to be told of tasks is listed, and
	 * taken off with its cross. */
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "notify]').click()");
	wait_js("document.querySelector('ul.devices li .name') && document."
	    "querySelector('ul.devices').textContent.includes('Chrome on "
	    "Android')", 10);
	ATF_CHECK(js_true("document.querySelector('ul.devices').textContent"
	    ".includes('push.example.org')"));
	run("document.querySelector('ul.devices button[data-act=push-remove]')"
	    ".click()");
	wait_js("document.querySelector('ul.devices').textContent.includes("
	    "'No device yet')", 10);
	/* By mail: its settings here, and none of them under Console. */
	wait_js("document.querySelector('form[data-form=settings-mail] "
	    "input[name=mail_to]')", 10);
	run("const f = document.querySelector('form[data-form=settings-mail]');"
	    " f.mail_to.value = 'ops@example.org'; f.mail_faults.value = "
	    "'Critical'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('Settings saved'))", 10);
	ATF_CHECK(system("grep -q 'ops@example.org' data/settings.json && "
	    "grep -q '\"mail_faults\": *\"Critical\"' data/settings.json") ==
	    0);
	run("document.querySelector('button[data-act=mail-test]').click()");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('A test mail went to ops@example.org'))",
	    10);
	ATF_CHECK(system("grep -qx 'To: ops@example.org' mail.out") == 0);
	shot("0b-mail");
	/* By Telegram: its own form, its choices chosen, its token kept
	 * and never shown; the test says why it cannot be sent here. */
	run("const f = document.querySelector('form[data-form="
	    "settings-telegram]'); f.telegram_chats.value = '-100'; "
	    "f.telegram_token.value = '123:abc_DEF'; f.telegram_faults.value "
	    "= 'Critical'; f.requestSubmit();");
	for (i = 0; i < 100 && system("grep -q '\"telegram_chats\": *\"-100\"'"
	    " data/settings.json") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '\"telegram_faults\": *\"Critical\"' "
	    "data/settings.json") == 0);
	wait_js("document.querySelector('form[data-form=settings-telegram]') "
	    "&& document.querySelector('form[data-form=settings-telegram] "
	    "select[name=telegram_via]') && !document.body.innerHTML.includes("
	    "'abc_DEF')", 10);
	/* Disabled until the save's reply: settings.json is written
	 * before the page has it. */
	click_when("button[data-act=telegram-test]", 10);
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('No message sent'))", 20);
	/*
	 * What is typed in a field stays there when the page is drawn
	 * again under it: the key's path typed first is still there when
	 * the form is sent, and is what the console keeps.
	 */
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "update]').click()");
	wait_js("document.querySelector('form[data-form=settings-update] "
	    "input[name=agent_source]')", 10);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=settings-update] "
	    "input[name=mail_to]')"));
	run("const f = document.querySelector('form[data-form=settings-update]'); "
	    "f.agent_ssh_key.value = '/usr/local/etc/arcana/id_ed25519'; "
	    "f.update_check.checked = !f.update_check.checked; "
	    "window.wasChecked = f.update_check.checked; "
	    "window.dispatchEvent(new Event('resize'));");
	usleep(300000);
	ATF_CHECK_MSG(js_true("document.querySelector('form[data-form="
	    "settings-update]').agent_ssh_key.value === "
	    "'/usr/local/etc/arcana/id_ed25519'"), "what was typed was lost "
	    "when the page was drawn again");
	ATF_CHECK(js_true("document.querySelector('form[data-form=settings-update]')"
	    ".update_check.checked === window.wasChecked"));
	shot("0a-settings");
	run("const f = document.querySelector('form[data-form=settings-update]'); "
	    "f.update_check.checked = !f.update_check.checked; "
	    "f.agent_source.value = 'git@git.example.org:me/arcana.git'; "
	    "f.requestSubmit();");
	/* The mail's "Settings saved" may still be up: the file says. */
	for (i = 0; i < 100 && system("grep -q '/usr/local/etc/arcana/"
	    "id_ed25519' data/settings.json") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '/usr/local/etc/arcana/id_ed25519' "
	    "data/settings.json") == 0);
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "console]').click()");
	wait_js("document.querySelector('form[data-form=settings]')", 10);
	/* The rollback timer for every host: none to show yet. */
	ATF_CHECK(js_true("document.querySelector('form[data-form=settings]')"
	    ".safe_wait && document.querySelector('.safehosts-none')"));
	/* The keys that sign in, a tab of their own. */
	run("document.querySelector('button[data-act=set-tab][data-arg=aaa]')"
	    ".click()");
	run("document.querySelector('button[data-act=aaa-tab][data-arg=keys]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=add-key] ul.keys li "
	    ".name')", 10);
	/* AAA: users with roles (RBAC): the built-in owner listed with the
	 * owner role; the user form with the tenant and the roles; the
	 * roles sub-tab with the three built in and the role form. */
	run("document.querySelector('button[data-act=aaa-tab][data-arg=users]')"
	    ".click()");
	wait_js("[...document.querySelectorAll('table.users tbody tr')].some("
	    "tr => tr.textContent.includes('admin') && tr.textContent.includes("
	    "'owner'))", 10);
	ATF_CHECK(js_true("document.querySelector('header .who-user')?."
	    "textContent.includes('admin')"));
	/* The account: a button at the bar's end with the name and the
	 * role; its menu says who is signed in and holds Log out. */
	ATF_CHECK(js_true("document.querySelector('header .acct-btn .acct-id "
	    "small')?.textContent === 'Console owner' && !document.querySelector("
	    "'.acct-menu.open')"));
	shot("0a-account");
	run("document.querySelector('header .acct-btn').click()");
	wait_js("document.querySelector('.acct-menu.open') && document."
	    "querySelector('.acct-menu.open .acct-who').textContent.includes("
	    "'admin') && document.querySelector('.acct-menu.open button["
	    "data-act=logout]')", 5);
	shot("0b-account-menu");
	/* A password of the console's own, from that menu: two that are
	 * not the same refused, then set; the users table says so. */
	run("document.querySelector('.acct-menu.open button[data-act="
	    "password]').click()");
	wait_js("document.querySelector('.modal form[data-form=password-set]"
	    "') && !document.querySelector('.acct-menu.open')", 5);
	run("const f = document.querySelector('form[data-form=password-set]');"
	    " f.password.value = 'a long lab password'; f.again.value = "
	    "'another lab password'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .err')?.textContent.includes("
	    "'not the same')", 5);
	shot("0b1-password");
	run("const f = document.querySelector('form[data-form=password-set]');"
	    " f.password.value = 'a long lab password'; f.again.value = "
	    "'a long lab password'; f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.toast')].some(t => t.textContent.includes("
	    "'admin password set')) && [...document.querySelectorAll("
	    "'table.users tbody tr')].some(tr => tr.textContent.includes("
	    "'admin') && tr.textContent.includes('password'))", 15);
	ATF_CHECK(system("grep -q '\"password\": *\"\\$2b\\$' "
	    "data/users.json") == 0);
	/* That one proved by the key (no current password yet); now by the
	 * current one: a wrong one refused, the right one taken, and the
	 * sign-in below by the new one. */
	run("document.querySelector('header .acct-btn').click()");
	wait_js("document.querySelector('.acct-menu.open button[data-act="
	    "password]')", 5);
	run("document.querySelector('.acct-menu.open button[data-act="
	    "password]').click()");
	wait_js("document.querySelector('.modal form[data-form=password-set] "
	    "input[name=current]')", 5);
	run("const f = document.querySelector('form[data-form=password-set]');"
	    " f.current.value = 'not the password at all'; f.password.value = "
	    "'a longer lab password'; f.again.value = 'a longer lab password'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('.modal .err')?.textContent.includes("
	    "'current password is not right')", 15);
	run("const f = document.querySelector('form[data-form=password-set]');"
	    " f.current.value = 'a long lab password'; f.password.value = "
	    "'a longer lab password'; f.again.value = 'a longer lab password'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.toast')].some(t => t.textContent.includes("
	    "'admin password set'))", 15);
	run("document.querySelector('button[data-act=user-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=user] "
	    "select[name=tenant]') !== null && document.querySelector('.modal "
	    "input[name=r_owner]') !== null", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	run("document.querySelector('button[data-act=aaa-tab][data-arg=roles]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.roles tbody tr').length >= 3",
	    5);
	run("document.querySelector('button[data-act=role-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=role] "
	    "select[name=console]') !== null && document.querySelector('.modal "
	    "select[name=all]') !== null", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	/* Groups: none yet, then one made with the form, a role and a
	 * member ticked; the member's row says the group. */
	run("document.querySelector('button[data-act=aaa-tab][data-arg=groups]')"
	    ".click()");
	wait_js("document.querySelector('.empty button[data-act=group-add]')",
	    5);
	run("document.querySelector('button[data-act=group-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=ugroup] "
	    "input[name=r_operator]') !== null && document.querySelector("
	    "'.modal input[name=m_admin]') !== null", 5);
	run("const f = document.querySelector('.modal form[data-form=ugroup]'); "
	    "f.querySelector('input[name=name]').value = 'noc'; "
	    "f.querySelector('input[name=description]').value = 'the night "
	    "shift'; f.querySelector('input[name=r_operator]').checked = true; "
	    "f.querySelector('input[name=m_admin]').checked = true; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('table.ugroups tbody tr')].some("
	    "tr => tr.textContent.includes('noc') && tr.textContent.includes("
	    "'operator') && tr.textContent.includes('admin') && tr.textContent."
	    "includes('the night shift'))", 10);
	shot("0b4-groups");
	run("document.querySelector('button[data-act=aaa-tab][data-arg=users]')"
	    ".click()");
	wait_js("[...document.querySelectorAll('table.users tbody tr')].some("
	    "tr => tr.textContent.includes('admin') && tr.querySelector("
	    "'.chip.grp')?.textContent === 'noc group')", 10);
	shot("0b4-users");
	/* A read API token: made with a name in the settings, its value
	 * shown once, listed, and deleted once confirmed. */
	run("document.querySelector('button[data-act=aaa-tab][data-arg="
	    "tokens]').click()");
	wait_js("document.querySelector('input[data-input=token-name]')", 10);
	run("const i = document.querySelector('input[data-input=token-name]'); "
	    "i.value = 'overlay planner'; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true })); document.querySelector('button[data-act="
	    "token-new]').click();");
	wait_js("document.querySelector('pre.out.token') && document."
	    "querySelector('pre.out.token').textContent.startsWith('arcr_') "
	    "&& [...document.querySelectorAll('ul.tokens li')].some(l => "
	    "l.textContent.includes('overlay planner') && l.textContent."
	    "includes('never used'))", 10);
	/* Beside it, the code the Arcana app scans: the console's address
	 * and the token, drawn while the value is shown. */
	ATF_CHECK(js_true("document.querySelector('.token-qr svg path') && "
	    "document.querySelector('.token-qr svg path').getAttribute('d')."
	    "length > 2000 && document.querySelector('.token-qr').closest("
	    "'.notice').querySelector('pre.out.token')"));
	shot("0b-token");
	run("document.querySelector('ul.tokens button[data-act=token-del]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]')", 5);
	for (i = 0; i < 100 && system("grep -q 'overlay planner' "
	    "data/tokens.json") == 0; i++)
		usleep(50000);
	ATF_CHECK(system("! grep -q 'overlay planner' data/tokens.json") == 0);
	/* A write token: chosen beside the name, marked in the list. */
	run("const k = document.querySelector('select[data-input=token-kind]'); "
	    "k.value = 'write'; k.dispatchEvent(new Event('input', { bubbles: "
	    "true })); const i = document.querySelector('input[data-input="
	    "token-name]'); i.value = 'claude'; i.dispatchEvent(new Event("
	    "'input', { bubbles: true })); document.querySelector('button["
	    "data-act=token-new]').click();");
	wait_js("document.querySelector('pre.out.token') && document."
	    "querySelector('pre.out.token').textContent.startsWith('arcw_') "
	    "&& [...document.querySelectorAll('ul.tokens li')].some(l => "
	    "l.textContent.includes('claude') && l.querySelector('.chip.warn')"
	    " && l.textContent.includes('write'))", 10);
	shot("0b2-token-write");
	/*
	 * Signed in with that write token: the Sign-in keys tab says why it
	 * shows no keys, and offers none to add; signed in with the key
	 * again, they are there.
	 */
	run("sessionStorage.setItem('wtok', document.querySelector("
	    "'pre.out.token').textContent.trim())");
	run("document.querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-token]')", 10);
	run("document.querySelector('details.login-token').open = true; "
	    "const f = document.querySelector('form[data-form=login-token]'); "
	    "f.token.value = sessionStorage.getItem('wtok'); "
	    "f.requestSubmit();");
	wait_js("document.querySelector('.shell')", 20);
	go("/#/settings/aaa/keys");
	wait_js("document.querySelector('.set-body .keys-token')?.textContent"
	    ".includes('opened with an API token') && !document.querySelector("
	    "'form[data-form=add-key]') && !document.querySelector("
	    "'.set-body .notice.bad')", 20);
	shot("0b3-keys-token");
	/* Settings' other tabs: the token's limit said once, no refusal of
	 * what was not asked for; Cluster says this console is not one, or,
	 * built without WITH_CLUSTER, is not there. */
#ifdef ARCANA_CLUSTER
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "cluster]').click()");
	wait_js("document.querySelector('.set-body')?.textContent.includes("
	    "'not one of a cluster') && !document.querySelector("
	    "'.set-body .notice.bad')", 20);
#else
	wait_js("document.querySelector('button[data-act=set-tab][data-arg="
	    "aaa]') && !document.querySelector('button[data-act=set-tab]"
	    "[data-arg=cluster]')", 20);
#endif
	/* Signed in with the password: the page offers it now, and the
	 * session has the user's roles (web.conf's password_full, on unless
	 * set off): the keys listed, one's own password offered. */
	run("document.querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-password]')", 10);
	run("const f = document.querySelector('form[data-form=login-password]'"
	    "); f.user.value = 'admin'; f.password.value = 'a long lab "
	    "password'; f.requestSubmit();");
	wait_js("document.querySelector('p.err:not(.origin)')?.textContent."
	    "includes('not right')", 20);
	run("const f = document.querySelector('form[data-form=login-password]'"
	    "); f.user.value = 'admin'; f.password.value = 'a longer lab "
	    "password'; f.requestSubmit();");
	wait_js("document.querySelector('.shell')", 20);
	go("/#/settings/aaa/keys");
	wait_js("document.querySelector('form[data-form=add-key] ul.keys li "
	    ".name') && !document.querySelector('.set-body .keys-token')",
	    20);
	run("document.querySelector('header .acct-btn').click()");
	wait_js("document.querySelector('.acct-menu.open button"
	    "[data-act=password]')", 5);
	run("document.querySelector('header .acct-btn').click()");
	run("document.querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-key]')", 10);
	run("const f = document.querySelector('form[data-form=login-key]'); "
	    "f.querySelector('details').open = true; f.user.value = 'admin'; "
	    "f.querySelector('button').click()");
	wait_js("document.querySelector('.shell')", 20);
	go("/#/settings/aaa/keys");
	wait_js("document.querySelector('form[data-form=add-key] ul.keys li "
	    ".name')", 20);
	/*
	 * The console's CA changed for another: made, rolled out (no host
	 * over TLS here to give it to), finished; the new one alone is
	 * trusted after.
	 */
	run("document.querySelector('button[data-act=set-tab][data-arg=ca]')"
	    ".click()");
	wait_js("[...document.querySelectorAll('#ca-now tbody tr')].some(r => "
	    "r.textContent.includes('CN=arcana CA'))", 10);
	run("const f = document.querySelector('form[data-form=ca-make]'); "
	    "f.cn.value = 'lab CA 2'; f.requestSubmit();");
	wait_js("document.querySelector('#ca-next') && document.querySelector("
	    "'#ca-next').textContent.includes('CN=lab CA 2')", 10);
	shot("0c-ca");
	click_when("button[data-act=ca-rollout]", 5);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	wait_js("document.querySelector('.set-body').textContent.includes("
	    "'switched') && document.querySelector('button[data-act="
	    "ca-finish]')", 20);
	click_when("button[data-act=ca-finish]", 5);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	wait_js("document.querySelector('.set-body').textContent.includes("
	    "'finished') && [...document.querySelectorAll('#ca-now tbody tr')]"
	    ".every(r => r.textContent.includes('lab CA 2'))", 20);
	ATF_CHECK(system("openssl x509 -in data/console.pem -noout -issuer | "
	    "grep -q 'lab CA 2'") == 0);
	run("document.querySelector('button[data-act=select-fleet]').click()");
	wait_js("!document.querySelector('section.setsect')", 10);
	/* There is no such key here: the builds below use the host's own. */
	run("window.unset = false; fetch('/restconf/data/arcana-console:"
	    "settings', { method: 'PATCH', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:settings': { 'agent-ssh-key': "
	    "'' } }) }).then(r => { window.unset = r.ok; });");
	wait_js("window.unset", 10);

	/* A desktop browser is not asked to install the console; a phone
	 * is, with the browser's own prompt, and can say not now. */
	ATF_CHECK(!js_true("document.querySelector('.banner.install')"));
	run("Object.defineProperty(navigator, 'userAgent', { get: () => "
	    "'Mozilla/5.0 (Linux; Android 14) Chrome/126 Mobile' }); "
	    "const e = new Event('beforeinstallprompt'); "
	    "e.prompt = () => { window.prompted = true; }; "
	    "e.userChoice = Promise.resolve({ outcome: 'dismissed' }); "
	    "window.dispatchEvent(e);");
	wait_js("document.querySelector('.banner.install button"
	    "[data-act=install]')", 5);
	shot("0-install-offer");
	run("document.querySelector('button[data-act=install]').click()");
	wait_js("window.prompted === true && "
	    "!document.querySelector('.banner.install')", 5);
	run("const e = new Event('beforeinstallprompt'); e.prompt = () => {}; "
	    "e.userChoice = Promise.resolve({ outcome: 'dismissed' }); "
	    "window.dispatchEvent(e);");
	wait_js("document.querySelector('.banner.install')", 5);
	run("document.querySelector('button[data-act=install-dismiss]')"
	    ".click()");
	wait_js("!document.querySelector('.banner.install') && "
	    "localStorage.getItem('arc_install') === '0'", 5);
	ATF_CHECK_MSG(access("data/setup-token", F_OK) == -1,
	    "setup token not consumed");

	/* Log out, and in again with the key: one that keeps no passkey,
	 * found by its explicitly supplied account name. */
	run("document.querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-key]')", 10);
	run("const f = document.querySelector('form[data-form=login-key]'); "
	    "f.querySelector('details').open = true; f.user.value = 'admin'; "
	    "f.querySelector('button').click()");
	wait_js("document.querySelector('.shell')", 20);
	/* The same key by the name typed, nothing remembered. */
	run("localStorage.setItem('arc_signin_user','stale-user'); document."
	    "querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-key]')", 10);
	run("document.querySelector('details.login-named').open = true; "
	    "const f = document.querySelector('form[data-form=login-key]'); "
	    "f.user.value = 'admin'; f.requestSubmit();");
	wait_js("document.querySelector('.shell')", 20);
	/* A passkey (an authenticator that keeps one): signed in with no
	 * name at all, the console naming no key. */
	{
		ucl_object_t	*v;

		char		 p[256];

		v = wd("POST", "/session/webauthn/authenticator", "{\"protocol\":"
		    "\"ctap2\",\"transport\":\"internal\",\"hasResidentKey\":true,"
		    "\"hasUserVerification\":true,\"isUserConsenting\":true,"
		    "\"isUserVerified\":true}");
		if (v != NULL)
			ucl_object_unref(v);
		/* The security key away: the passkey's authenticator alone. */
		ATF_REQUIRE(wd_auth[0] != '\0');
		snprintf(p, sizeof(p), "/session/webauthn/authenticator/%s",
		    wd_auth);
		if ((v = wd("DELETE", p, NULL)) != NULL)
			ucl_object_unref(v);
	}
	go("/#/settings/aaa/keys");
	wait_js("document.querySelector('form[data-form=add-key] input"
	    "[name=name]')", 20);
	run("const f = document.querySelector('form[data-form=add-key]'); "
	    "f.querySelector('input[name=name]').value = 'passkey'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('form[data-form=add-key] ul.keys "
	    "li .name')].some(n => n.textContent.includes('passkey'))", 20);
	run("localStorage.setItem('arc_signin_user','stale-user'); document."
	    "querySelector('button[data-act=logout]').click()");
	wait_js("document.querySelector('form[data-form=login-key]')", 10);
	ATF_CHECK(js_true("document.querySelectorAll('form[data-form=login-key] button').length === 1"));
	click_when("form[data-form=login-key] button", 10);
	wait_js("document.querySelector('.shell')", 20);
	ATF_CHECK(system("grep -q '\"sign_count\"' data/credentials.json") == 0);

	/* The shell works offline and says the data needs the network. */
	run("return navigator.serviceWorker.ready.then(() => true)");
	if (!js_true("navigator.serviceWorker.controller")) {
		go("/");
		wait_js("document.querySelector('.shell')", 20);
	}
	ATF_REQUIRE(js_true("navigator.serviceWorker.controller"));
	offline(true);
	go("/");
	wait_js("document.querySelector('.auth .offline')", 20);
	offline(false);
	wait_js("document.querySelector('.shell')", 30);
	/*
	 * A newer shell on the console: the page finds it when it comes
	 * back into view, takes it and loads itself again, still logged
	 * in, and what it shows is the new files, not copies it kept.
	 */
	/* Installed assets are 0444. Only edit the disposable copy. */
	ATF_REQUIRE(chmod("www-copy/style.css", 0644) == 0);
	ATF_REQUIRE((fp = fopen("www-copy/style.css", "a")) != NULL);
	fprintf(fp, "\n/* v2 */\n");
	fclose(fp);
	ATF_REQUIRE(system("sed -i '' 's/const CACHE = \"arcana-/const CACHE "
	    "= \"arcana-2-/' www-copy/sw.js") == 0);
	run("window.before = true; "
	    "document.dispatchEvent(new Event('visibilitychange'));");
	wait_js("window.before === undefined && "
	    "document.querySelector('.shell')", 40);
	run("fetch('style.css').then(r => r.text()).then(t => { "
	    "window.v2 = t.includes('/* v2 */'); });");
	wait_js("window.v2 === true", 10);
}

static void
part_hosts(void)
{
	char		 web[MAXPATHLEN], script[2048];
	char		*token;
	FILE		*fp;
	int		 i;

	(void)web;
	(void)script;
	(void)token;
	(void)fp;
	(void)i;

	/* A server, its jails, and starting one. */
	/* A third jail, so the tree has something to leave out. */
	ATF_REQUIRE((fp = fopen("etc/jail.conf.d/cache.conf", "w")) != NULL);
	fprintf(fp, "cache {\n\tpath = \"/jails/cache\";\n\tip4.addr = "
	    "10.0.0.30;\n}\n");
	fclose(fp);
	click_when("button[data-act=add-server]", 10);
	wait_js("document.querySelector('form[data-form=add-server]')", 5);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'lab'; f.uri.value "
	    "= 'unix:%s/jgd.sock'; f.requestSubmit();", cwd);
	run(script);
	/* The new host is selected: its summary, with usage and a graph
	 * of its jails; the side bar has the fleet's views, not the hosts,
	 * which are on Devices. */
	wait_js("document.querySelector('.hostbar[data-server=lab]')", 20);
	wait_js("document.querySelector('.topo .tnode.s-stopped')", 20);
	ATF_CHECK(!js_true("document.querySelector('.rail .titem.server') || "
	    "document.querySelector('.rail .titem.leaf')"));
	ATF_CHECK(js_true("document.querySelector('.tiles .tile')"));
	shot("1-host-summary");
	/* Its events by RESTCONF's stream, as a browser reads one
	 * (EventSource): a job's event comes as a message. */
	run("window.esMsgs = []; fetch('/restconf/data/arcana-fleet:fleet')"
	    ".then(r => r.json()).then(j => { const id = j['arcana-fleet:"
	    "fleet'].host[0].id; window.es = new EventSource('/restconf/"
	    "streams/' + id + '/json'); window.es.onmessage = e => window."
	    "esMsgs.push(e.data); window.es.onopen = () => setTimeout(() => "
	    "fetch('/restconf/data/arcana-fleet:fleet/host=' + id + "
	    "'/arcana-jobs:submit', { method: 'POST', headers: { "
	    "'Content-Type': 'application/yang-data+json', 'X-Arcana': '1' }, "
	    "body: JSON.stringify({ 'arcana-jobs:input': { change: [{ "
	    "monitor: { verb: 'set', args: ['name=gre8', 'interface=gre8', "
	    "'address=192.0.2.8', 'interval=500', 'eval=10000'] } }] } }) }), "
	    "1500); });");
	wait_js("window.esMsgs.some(m => m.includes('arcana-events:event'))",
	    30);
	run("window.es.close()");
	/*
	 * The host runs an older arcana-agent than the console has: its
	 * bar says so and leads to Devices, where each host's agent is
	 * updated, here without a restart.  (Another build of the same
	 * version is not older: the console_test's other-agent.)
	 */
	click_when(".hostbar button[data-act=select-devices]", 10);
	wait_js("document.querySelector('table.devices td.warn')", 10);
	ATF_CHECK(js_true("document.querySelector('.pane-actions button["
	    "data-act=agent-update]:not([data-arg])').textContent.includes("
	    "'Update 1 agent')"));
	shot("1a-devices-update");
	click_when("table.devices button[data-act=agent-update][data-arg]",
	    5);
	wait_js("document.querySelector('form[data-form=agent-update]')", 5);
	shot("1b-agent-update");
	run("const f = document.querySelector('form[data-form=agent-update]'); "
	    "f.restart.checked = false; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('in place'))", 20);
	ATF_CHECK(access("installed-agent", X_OK) == 0);

	/*
	 * With the repository set, the host can be asked to build, from
	 * its row.  It is reached over SSH and the host does not know its
	 * server: the page shows the server's key for the user to confirm,
	 * and the build goes on once it is.
	 */
	ATF_REQUIRE(system("ssh-keygen -q -t ed25519 -N '' -f hostkey") == 0);
	click_when("table.devices td.acts button[data-act=agent-reinstall]", 5);
	wait_js("document.querySelector('form[data-form=agent-reinstall] "
	    "button[value=install]')", 5);
	click_when("form[data-form=agent-reinstall] button[value=build]", 5);
	wait_js("document.querySelector('form[data-form=host-key] "
	    ".fingerprints code') && document.querySelector('form[data-form="
	    "host-key] .fingerprints code').textContent.includes('SHA256:') "
	    "&& document.querySelector('pre.deploy-key').textContent."
	    "startsWith('ssh-ed25519 ')", 20);
	shot("1c-host-key");
	run("document.querySelector('form[data-form=host-key]')"
	    ".requestSubmit()");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('built arcana-agent'))", 30);
	/* What was built is the host's own build here: nothing to send. */
	wait_js("!document.querySelector('table.devices button[data-act="
	    "agent-update]')", 10);
	/* The console's own update, in Settings: on the host it runs on,
	 * the one reached by a local socket. */
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	click_when("button[data-act=set-tab][data-arg=update]", 5);
	wait_js("document.querySelector('.upd button[data-act=console-update]"
	    "')", 5);
	ATF_CHECK(js_true("[...document.querySelectorAll('.upd')].some(d => "
	    "d.textContent.includes('Every host that answers runs it'))"));
	/* The tasks of the build, folded away for the picture. */
	run("document.querySelector('section.dock.open header[data-act=dock]')"
	    "?.click()");
	wait_js("!document.querySelector('section.dock.open')", 5);
	shot("0e-update");
	/* Back to the host, from its row. */
	run("document.querySelector('.tree .titem.devnode').click()");
	click_when("table.devices tr[data-act=select-server]", 5);
	wait_js("document.querySelector('.hostbar[data-server=lab]') && "
	    "document.querySelector('.topo .tnode')", 10);

	/* A jail picked in the summary's graph opens in a box over it,
	 * and the page under it stays the summary. */
	run("document.querySelector('.topo .tnode[data-act=peek-jail]')"
	    ".click()");
	wait_js("document.querySelector('.peek-box .jail-page')", 5);
	ATF_CHECK(js_true("document.querySelector('.tiles .tile') && "
	    "document.querySelector('button.tab.on, button.tab.active, "
	    "button.tab[aria-selected=true]') !== undefined"));
	ATF_CHECK(js_true("document.querySelector('.peek-box button[data-act="
	    "address-add]')"));
	shot("1d-jail-overlay");
	run("document.querySelector('.peek-box .close').click()");
	wait_js("!document.querySelector('.peek-box')", 5);

	/*
	 * The page keeps itself current without being asked: a host is
	 * read again every few seconds while the page is in view.
	 */
	run("window.listed = 0; const of2 = window.fetch; window.fetch = "
	    "function (u, o) { if (String(u).endsWith(':jails')) "
	    "window.listed++; return of2.call(this, u, o); };");
	wait_js("window.listed >= 1", 15);

	/* Local agents are managed in Devices. */
	run("document.querySelector('.tree .titem.fleet').click()");
	wait_js("document.querySelector('main h1').textContent === 'Dashboard' "
	    "&& !document.querySelector('.hostcard, .topo .tnode.host') && "
	    "document.querySelector('main button[data-act=select-devices]')", 5);
	shot("2-fleet");
	/* Devices: the hosts as a table, filtered; a row opens its host. */
	run("document.querySelector('.tree .titem.devnode').click()");
	wait_js("document.querySelectorAll('table.devices tbody tr.pick')"
	    ".length >= 1 && location.hash === '#/devices'", 10);
	ATF_CHECK(js_true("[...document.querySelectorAll('table.devices thead "
	    "th')].map(t => t.textContent).join(',').startsWith('Host,Address,"
	    "State,Agent,FreeBSD,Jails running')"));
	run("const i = document.querySelector('#filter'); i.value = "
	    "'nothing-matches-this'; i.dispatchEvent(new Event('input', { "
	    "bubbles: true }));");
	wait_js("document.querySelectorAll('table.devices tbody tr.pick')"
	    ".length === 0", 5);
	run("const i = document.querySelector('#filter'); i.value = ''; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.devices tbody tr.pick')"
	    ".length >= 1", 5);
	shot("2b-devices");
	run("document.querySelector('table.devices tbody tr.pick').click()");
	wait_js("document.querySelector('.hostbar[data-server]') && "
	    "location.hash.startsWith('#/hosts/')", 10);
	run("document.querySelector('button.tab[data-arg=jails]').click()");
	wait_js("document.querySelector('#j-web.s-stopped')", 20);
	ATF_CHECK(js_true("document.querySelector('#j-db')"));
	/* Jails: those running first (gw), by name within; by name when
	 * asked, and the other way round when asked again. */
	ATF_CHECK(js_true("document.querySelector('.sorts button.on')."
	    "dataset.arg === 'running'"));
	ATF_CHECK(js_true("document.querySelector('.grid > *').id === "
	    "'j-gw'"));
	run("document.querySelector('.sorts button[data-arg=name]').click()");
	run("document.querySelector('.sorts button[data-arg=name]').click()");
	wait_js("document.querySelector('.grid > *').id === 'j-web'", 20);
	run("document.querySelector('.sorts button[data-arg=running]')"
	    ".click()");
	wait_js("document.querySelector('.grid > *').id === 'j-gw'", 20);
	/* A change waits in the queue until it is sent. */
	ATF_CHECK(js_true("document.querySelector('button[data-act=queue].on')"));
	run("document.querySelector('#j-web button[data-act=start]').click()");
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	ATF_CHECK(js_true("document.querySelector('#j-web.s-stopped')"));
	click_when("button[data-act=queue-run]", 5);
	/* The dock opened with the queue, so the task is in its list, not
	 * the strip along the header (that one shows while it is closed). */
	wait_js("document.querySelector('.dock.open ol.ops .op.o-ok') && "
	    "!document.querySelector('.dock .recent .last') && "
	    "!document.querySelector('button[data-act=queue-run]')", 20);

	/* The tree and the dock are resized by dragging their edges; the
	 * browser keeps the sizes, and a double click drops them. */
	run("const drag = (sel, x, y) => { const h = document.querySelector("
	    "sel); h.dispatchEvent(new PointerEvent('pointerdown', { bubbles: "
	    "true, button: 0 })); window.dispatchEvent(new PointerEvent("
	    "'pointermove', { clientX: x, clientY: y })); window.dispatchEvent("
	    "new PointerEvent('pointerup', {})); }; "
	    "drag('.rail > .resizer', 400, 300); "
	    "drag('.dock > .resizer', 600, 200);");
	wait_js("Math.round(document.querySelector('.rail')."
	    "getBoundingClientRect().width) === 400 && Math.abs(document."
	    "querySelector('.dock-body').getBoundingClientRect().top - 200) < 3"
	    " && JSON.parse(localStorage.getItem('arc_sizes')).rail === 400", 5);
	shot("3a-resized");
	/* One handle at a time: the page may draw again between them. */
	run("document.querySelector('.rail > .resizer').dispatchEvent("
	    "new MouseEvent('dblclick', { bubbles: true }));");
	wait_js("Math.round(document.querySelector('.rail')."
	    "getBoundingClientRect().width) === 250 && !('rail' in JSON.parse("
	    "localStorage.getItem('arc_sizes')))", 15);
	wait_js("document.querySelector('.dock > .resizer')", 15);
	run("document.querySelector('.dock > .resizer').dispatchEvent("
	    "new MouseEvent('dblclick', { bubbles: true }));");
	wait_js("localStorage.getItem('arc_sizes') === '{}'", 15);

	/* The workflow and the raw output of jail(8): sending the queue
	 * opened the dock, and the graph fills in as the job runs. */
	wait_js("document.querySelector('.graph .node.k-exec')", 20);
	shot("3-jails-and-workflow");
	ATF_CHECK(js_true("document.querySelector('.graph .node.k-daemon')"));
	/* A step picked shows beside the graph, in view whatever the
	 * graph's length, and goes when closed. */
	run("document.querySelector('.graph .node.k-exec').click()");
	wait_js("document.querySelector('.trace-main.has-step .step-pane "
	    ".step-detail')", 5);
	ATF_CHECK(js_true("(() => { const p = document.querySelector("
	    "'.step-pane').getBoundingClientRect(), d = document.querySelector("
	    "'.dock').getBoundingClientRect(); return p.top >= d.top && "
	    "p.top < d.bottom - 40; })()"));
	shot("3b-step");
	run("document.querySelector('.step-pane .close').click()");
	wait_js("!document.querySelector('.step-pane .step-detail')", 5);
	/* Beside the operation, once asked for ({ }, off by default), what
	 * it is on the wire: a job is arcana-jobs', its module as RFC 8340
	 * draws it. */
	ATF_CHECK(js_true("!document.querySelector('.schema pre.cddl')"));
	run("document.querySelector('.trace button[data-act=schema]').click()");
	/* Its heading comes at once, the tree once yang.json is read. */
	wait_js("(() => { const t = document.querySelector('.schema')."
	    "textContent; return t.includes('YANG model') && "
	    "t.includes('module: arcana-jobs') && t.includes('+---x read') "
	    "&& t.includes('+---x submit') && t.includes('lanes?'); })()",
	    10);
	shot("3c-schema");
	run("document.querySelector('.trace button[data-act=schema]').click()");
	wait_js("!document.querySelector('.step-pane')", 5);
	run("document.querySelector('.trace button[data-act=schema]').click()");
	wait_js("document.querySelector('.schema pre.cddl')", 5);
	ATF_CHECK(js_true("document.querySelector('.graph .node.k-auth')"));
	run("document.querySelector('.trace button[data-act=raw]').click()");
	wait_js("document.querySelector('.terminal') && document."
	    "querySelector('.terminal').textContent.includes('fake-jail: -f "
	    "etc/jail.conf -c web')", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	run("document.querySelector('.dock > header').click()");
	/*
	 * Started at boot or not: arcana-jails' boot, a confirmed commit;
	 * refused until Arcana's rc.conf file is named in rc_conf_files,
	 * which the jail's card offers to accept.  Then jail_list there,
	 * the jail as it is.
	 */
	wait_js("document.querySelector('#j-web button[data-act=jail-boot]"
	    "[data-value=enable]')", 20);
	run("document.querySelector('#j-web button[data-act=jail-boot]')"
	    ".click()");
	wait_js("document.querySelector('#j-web button[data-act=jail-yc-accept]')"
	    " && document.querySelector('#j-web p.note').textContent.includes("
	    "'rc-conf-files')", 20);
	shot("4-jail-boot-accept");
	run("document.querySelector('#j-web button[data-act=jail-yc-accept]')"
	    ".click()");
	for (i = 0; i < 100 && system("grep -q '^jail_list=\"web\"$' "
	    "root/usr/local/etc/rc.conf.d/arcana && grep -q "
	    "'^jail_enable=\"YES\"$' root/usr/local/etc/rc.conf.d/arcana") != 0;
	    i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 100, "web is not in jail_list");
	wait_js("document.querySelector('#j-web button[data-act=jail-boot].on"
	    "[data-value=disable]') && document.querySelector('#j-web p.note')"
	    ".textContent.includes('Saved')", 20);
	ATF_CHECK(system("! grep -q jail_list rc.conf") == 0);

	/* Previewing a persistent address change shows the diff. */
	run("document.querySelector('#j-db').click()");
	wait_js("document.querySelector('.jail-page')", 5);
	shot("4-jail-page");
	/* Its permissions: the table, and the form to change them. */
	ATF_CHECK(js_true("document.querySelector('.jail-page table.allow') !== null"));
	run("document.querySelector('.jail-page button[data-act=jm-allow]').click()");
	wait_js("document.querySelector('form[data-form=jm-allow] table.allow select')", 5);
	shot("4-jail-allow");
	ATF_CHECK(js_true("document.querySelector('.modal .buttons button.primary').textContent === 'Change'"));
	ATF_CHECK(js_true("document.querySelector('form[data-form=jm-allow] table.allow select').getBoundingClientRect().width > 100"));
	ATF_CHECK(js_true("(() => { const m = document.querySelector('.modal'), t = m.querySelector('table.allow'); return t.getBoundingClientRect().right <= m.getBoundingClientRect().right + 1; })()"));
	/* A parameter set: its field is named allow.chflags, a dotted key
	 * the form's reader must take as it is. */
	run("const f = document.querySelector('form[data-form=jm-allow]'); "
	    "f.querySelector('select[name=\"allow.chflags\"]').value = '1'; f.safe.checked = false; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=jm-allow]')", 10);
	ATF_CHECK(js_true("!(document.querySelector('.modal .err') || {})"
	    ".textContent?.includes('Nothing to change')"));
	/* The queue is on: sent from there. */
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'allow.chflags' "
	    "etc/jail.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 100, "allow.chflags is not in db's file");
	ATF_CHECK(js_true("document.querySelector('.jail-page h1').textContent "
	    "=== 'db'"));
	run("document.querySelector('.jail-page button[data-act=address-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=address]')", 5);
	run("const f = document.querySelector('form[data-form=address]'); "
	    "f.address.value = '10.0.0.21'; f.live.checked = false; "
	    "f.persist.checked = true; "
	    "f.querySelector('button[value=preview]').click();");
	wait_js("document.querySelector('pre.diff') && document.querySelector("
	    "'pre.diff').textContent.includes('\"10.0.0.21\"')", 10);
	run("document.querySelector('.modal button[data-act=close]').click()");
	/* Services: those running first, then those enabled; by name when
	 * asked, and the other way round when asked again. */
	run("document.querySelector('.jail-page button[data-act=close-drawer]')"
	    ".click()");
	run("document.querySelector('button.tab[data-arg=services]').click()");
	wait_js("document.querySelectorAll('.services .svc').length === 2", 20);
	ATF_CHECK(js_true("document.querySelector('.sorts button.on')."
	    "dataset.arg === 'running'"));
	ATF_CHECK(js_true("document.querySelector('.services .svc')."
	    "dataset.arg === 'sshd'"));
	run("document.querySelector('.sorts button[data-arg=name]').click()");
	wait_js("document.querySelector('.services .svc').dataset.arg === "
	    "'ntpd'", 5);
	run("document.querySelector('.sorts button[data-arg=name]').click()");
	wait_js("document.querySelector('.services .svc').dataset.arg === "
	    "'sshd'", 5);
	shot("6-services");
	/*
	 * A read asked for goes over the console's socket: its task says
	 * live, not running, and draws each step as the host takes it,
	 * the program that runs now in its box before the answer comes;
	 * the services shown stay while it is read again.
	 */
	put("hold.status", "");
	run("document.querySelector('button[data-act=refresh]').click()");
	run("document.querySelector('section.dock:not(.open) header[data-act="
	    "dock]')?.click()");
	wait_js("[...document.querySelectorAll('.dock .op.o-live')].some(t => "
	    "t.textContent.includes('list services')) && document."
	    "querySelector('.dock.open .trace.o-live .node.k-exec."
	    "st-incomplete') && document.querySelectorAll('.services .svc')"
	    ".length === 2 && [...document.querySelectorAll('.dock.open "
	    ".trace .node.k-exec')].some(n => n.textContent.includes("
	    "'status'))", 20);
	shot("6a-services-live");
	(void)unlink("hold.status");
	wait_js("[...document.querySelectorAll('.dock .op.o-ok')].some(t => "
	    "t.textContent.includes('list services')) && !document."
	    "querySelector('.dock .op.o-live')", 20);
	run("document.querySelector('.dock > header').click()");
	/*
	 * A service's configuration, a confirmed commit: sshd_flags is
	 * yours (rc.conf; Arcana's file named in rc_conf_files already, by
	 * the jail's boot), so the drawer offers to accept the conflict;
	 * then, a value no merge of words gives, the merge editor: yours
	 * and Arcana's side by side, the result edited, given to the host
	 * (config-files resolve) and committed again.  Arcana's file has
	 * the result, yours stays as it is.  A variable taken out goes from
	 * Arcana's file, yours read again.
	 */
	run("document.querySelector('.svc[data-arg=sshd]').click()");
	wait_js("document.querySelector('form[data-form=svc-config] "
	    "input[name=\"v:sshd_flags\"]')", 20);
	run("const f = document.querySelector('form[data-form=svc-config]'); "
	    "f.querySelector('input[name=\"v:sshd_flags\"]').value = '-6'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('.drawer button[data-act=svc-yc-accept]')"
	    " && document.querySelector('.drawer p.note').textContent.includes("
	    "'Accept rc-conf-conflict')", 20);
	shot("6b-service-accept");
	click_when(".drawer button[data-act=svc-yc-accept]", 5);
	wait_js("document.querySelector('.drawer button[data-act=svc-yc-merge]')"
	    " && document.querySelector('.drawer p.note').textContent.includes("
	    "'rc-conf-merge')", 20);
	click_when(".drawer button[data-act=svc-yc-merge]", 5);
	wait_js("document.querySelector('form[data-form=cfg-merge] "
	    "textarea[name=\"r:rc:sshd_flags\"]') && document.querySelector("
	    "'form[data-form=cfg-merge] pre.diff.y del')?.textContent === '-4'"
	    " && document.querySelector('form[data-form=cfg-merge] pre.diff.a "
	    "ins')?.textContent === '-6'", 20);
	run("const f = document.querySelector('form[data-form=cfg-merge]'); "
	    "f.querySelector('textarea[name=\"r:rc:sshd_flags\"]').value = "
	    "'-4 -6';");
	shot("6c-service-merge");
	run("document.querySelector('form[data-form=cfg-merge]')"
	    ".requestSubmit()");
	wait_js("document.querySelector('.drawer p.note') && document."
	    "querySelector('.drawer p.note').textContent.includes('Saved') && "
	    "document.querySelector('form[data-form=svc-config] "
	    "input[name=\"v:sshd_flags\"]').value === '-4 -6'", 20);
	ATF_CHECK(system("grep -q '^sshd_flags=\"-4 -6\"$' "
	    "root/usr/local/etc/rc.conf.d/arcana && grep -q "
	    "'^sshd_flags=\"-4\"$' root/etc/rc.conf") == 0);
	run("document.querySelector('.drawer button[data-act=svc-unset]"
	    "[data-arg=sshd_flags]').click()");
	wait_js("document.querySelector('.drawer p.note').textContent.includes("
	    "'Saved') && document.querySelector('form[data-form=svc-config] "
	    "input[name=\"v:sshd_flags\"]')?.value === '-4'", 20);
	ATF_CHECK(system("! grep -q sshd_flags root/usr/local/etc/rc.conf.d/"
	    "arcana") == 0);
	run("document.querySelector('.drawer button[data-act=close-drawer]')"
	    ".click()");

	/*
	 * A reading that takes its time is waited for once: leaving its
	 * tab and coming back does not ask again.  And it can be given
	 * up from the activity list.
	 */
	ATF_REQUIRE((fp = fopen("fake-pkg", "r")) != NULL);
	fclose(fp);
	/* Held until the test lets it go, not for a time a busy host may
	 * outlast before Cancel is pressed. */
	put("hold.pkg", "");
	ATF_REQUIRE(system("cp fake-pkg fake-pkg.fast && "
	    "{ echo '#!/bin/sh'; echo 'i=0; while [ -e hold.pkg ] && "
	    "[ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done'; echo 'exec "
	    "./fake-pkg.fast \"$@\"'; } > fake-pkg.slow && chmod +x "
	    "fake-pkg.slow && mv fake-pkg.slow fake-pkg") == 0);
	/* Asked through the fleet mount, over the console's socket or not. */
	run("window.pkgAsked = 0; const of = window.fetch; window.fetch = "
	    "function (u, o) { if (String(u).includes(':packages/')) "
	    "window.pkgAsked++; return of.call(this, u, o); }; const os = "
	    "WebSocket.prototype.send; WebSocket.prototype.send = function "
	    "(m) { if (String(m).includes(':packages/')) window.pkgAsked++; "
	    "return os.call(this, m); };");
	run("document.querySelector('button.tab[data-arg=packages]').click()");
	wait_js("window.pkgAsked === 1", 5);
	run("document.querySelector('button.tab[data-arg=jails]').click()");
	run("document.querySelector('button.tab[data-arg=packages]').click()");
	run("document.querySelector('button.tab[data-arg=summary]').click()");
	run("document.querySelector('button.tab[data-arg=packages]').click()");
	ATF_CHECK(js_true("window.pkgAsked === 1"));
	/* Given up: the entry ends as cancelled, and the tab says so. */
	run("document.querySelector('.dock > header').click()");
	/* The packages read's own entry: on a busy host other reads may
	 * be on their way too, each with its own cancel. */
	wait_js("(window.pkgOp = [...document.querySelectorAll('.ops .op')]"
	    ".find(o => o.querySelector('.t')?.textContent.includes('packages')"
	    " && o.querySelector('button[data-act=op-cancel]'))) !== undefined",
	    5);
	shot("6a-cancel");
	run("window.pkgId = window.pkgOp.querySelector('button[data-act="
	    "op-cancel]').dataset.arg; window.pkgOp.querySelector('button"
	    "[data-act=op-cancel]').click()");
	wait_js("[...document.querySelectorAll('.ops .op.o-failed')].some(o =>"
	    " o.querySelector('.t')?.textContent.includes('packages')) && "
	    "!document.querySelector('.ops button[data-act=op-cancel][data-arg="
	    "\"' + window.pkgId + '\"]')", 15);
	(void)unlink("hold.pkg");
	run("document.querySelector('.dock > header').click()");
	ATF_REQUIRE(system("mv fake-pkg.fast fake-pkg") == 0);
	/*
	 * A repository for a newer FreeBSD: pkg refuses, and the page asks
	 * whether to go past OSVERSION; approved, the same upgrade again
	 * with IGNORE_OSVERSION.
	 */
	ATF_REQUIRE(system("touch newer-os && cp pending pending.keep") == 0);
	/* gw on pkgbase: the host's read says so, for "Upgrade the jails"
	 * to say that its base moves too. */
	put("pkgbase.gw", "");
	run("document.querySelector('button.tab[data-arg=packages]').click()");
	/* At first the installed, from the host's own database: by hand
	 * or automatic; the repository is asked under Upgrades. */
	wait_js("[...document.querySelectorAll('table.pkg-installed tbody "
	    "tr')].some(r => r.textContent.includes('pimd') && r.textContent."
	    "includes('automatic')) && [...document.querySelectorAll('table."
	    "pkg-installed tbody tr')].some(r => r.textContent.includes("
	    "'aria2') && r.textContent.includes('by hand'))", 20);
	ATF_CHECK(system("grep -q '^query ' pkg.log") == 0);
	shot("6b-installed");
	/* The cache cleaned, all of it: what and where asked in one box.
	 * Jails run here (gw, web): theirs may be chosen too, how many
	 * said; nothing chosen to clean is refused. */
	run("document.querySelector('button[data-act=pkg-clean-ask]').click()");
	wait_js("document.querySelector('form[data-form=pkg-clean]')", 5);
	shot("6b-clean");
	ATF_CHECK(js_true("!document.querySelector('form[data-form=pkg-clean] "
	    "input[name=jails]').disabled && /The jails: [0-9]+/.test(document"
	    ".querySelector('.modal').textContent)"));
	run("const f = document.querySelector('form[data-form=pkg-clean]'); "
	    "f.host.checked = false; f.jails.checked = false; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('.modal').textContent.includes("
	    "'Where: this host')", 5);
	run("const f = document.querySelector('form[data-form=pkg-clean]'); "
	    "f.host.checked = true; f.querySelector('input[name=all][value=\"1\"]')"
	    ".checked = true; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^clean -ay$' pkg.log "
	    "2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^clean -ay$' pkg.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Packages installed: named in a box, checked, then a job. */
	run("document.querySelector('button[data-act=pkg-install]').click()");
	wait_js("document.querySelector('form[data-form=pkg-install]')", 5);
	run("const f = document.querySelector('form[data-form=pkg-install]'); "
	    "f.names.value = 'strongswan;rm'; f.requestSubmit();");
	wait_js("document.querySelector('.modal').textContent.includes("
	    "'letters, digits')", 5);
	run("const f = document.querySelector('form[data-form=pkg-install]'); "
	    "f.names.value = 'strongswan  wireguard-tools'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q 'install -y strongswan "
	    "wireguard-tools$' pkg.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q 'install -y strongswan wireguard-tools$' "
	    "pkg.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Of every running jail at once (gw, and web started above):
	 * the host's lanes and what runs now beside the button; asked
	 * first, the lanes said and gw's base moving with it, as gw is on
	 * pkgbase; cancelled here. */
	wait_js("/^[0-9]+ lanes?, [0-9]+ jobs? running$/.test(document."
	    "querySelector('.pkg-lanes')?.textContent)", 10);
	ATF_CHECK(system("grep -q '^-j gw info -q FreeBSD-runtime$' pkg.log")
	    == 0);
	run("document.querySelector('button[data-act=pkg-upgrade-jails]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "/pkg upgrade -y in each of the [0-9]+ running jails/.test("
	    "document.querySelector('.modal').textContent)", 5);
	shot("6b-upgrade-jails");
	ATF_CHECK(js_true("/runs [0-9]+ of these jobs at once \\(its lanes"
	    "/.test(document.querySelector('.modal').textContent)"));
	ATF_CHECK(js_true("/On pkgbase, ([a-z0-9_.-]+, )*gw(, [a-z0-9_.-]+)*: "
	    "(its|their) FreeBSD base system packages \\(FreeBSD-\\*\\) are "
	    "upgraded too/.test(document.querySelector('.modal').textContent)"));
	ATF_CHECK(js_true("!/On pkgbase, [^:]*web/.test(document.querySelector("
	    "'.modal').textContent)"));
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('form[data-form=confirm]')", 5);
	/* Over IPv6 only: pkg -6, chosen in its box, kept in the browser. */
	run("document.querySelector('button[data-act=pkg-net-ask]').click()");
	wait_js("document.querySelector('form[data-form=pkg-net]')", 5);
	run("const f = document.querySelector('form[data-form=pkg-net]'); "
	    "f.pkg_ip.value = '6'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=pkg-net-ask]')"
	    ".textContent.includes('IPv6 only')", 5);
	run("document.querySelector('button[data-act=pkg-mode][data-arg=\"1\"]')"
	    ".click()");
	/* The pending read is refused by the newer repository: asked once
	 * whether to read past OSVERSION; approved, read again past it. */
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('.modal').textContent.includes('Read "
	    "anyway')", 20);
	shot("6b-osversion-read");
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	wait_js("document.querySelector('button[value=go]:not([disabled])')",
	    20);
	ATF_CHECK(system("grep -q '^-6 version -vRl <$' pkg.log") == 0);
	ATF_CHECK(system("grep -q '^-6 -o IGNORE_OSVERSION=yes version -vRl <$' "
	    "pkg.log") == 0);
	run("document.querySelector('button[value=go]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('.modal').textContent.includes("
	    "'Packages for a newer FreeBSD') && document.querySelector("
	    "'.modal').textContent.includes('IGNORE_OSVERSION')", 20);
	shot("6b-osversion");
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^-6 -o IGNORE_OSVERSION=yes "
	    "upgrade -y$' pkg.log 2>/dev/null && ! [ -s pending ]") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^-6 -o IGNORE_OSVERSION=yes upgrade -y$' "
	    "pkg.log && ! [ -s pending ]") == 0);
	wait_js("[...document.querySelectorAll('.ops .op')].some(o => "
	    "o.textContent.includes('ignoring OSVERSION'))", 10);
	run("document.querySelector('.dock > header').click()");
	ATF_REQUIRE(system("rm newer-os && mv pending.keep pending") == 0);
	run("document.querySelector('button[data-act=pkg-net-ask]').click()");
	wait_js("document.querySelector('form[data-form=pkg-net]')", 5);
	run("const f = document.querySelector('form[data-form=pkg-net]'); "
	    "f.pkg_ip.value = '0'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=pkg-net-ask]')"
	    ".textContent.includes('either')", 5);
	/* From one of pkg's repositories alone: pkg upgrade -r. */
	run("document.querySelector('button[data-act=pkg-check]').click()");
	wait_js("[...document.querySelectorAll('select[name=repo] option')]"
	    ".some(o => o.value === 'builder') && document.querySelector("
	    "'button[value=dry]:not([disabled])')", 20);
	run("document.querySelector('select[name=repo]').value = 'builder'; "
	    "document.querySelector('button[value=dry]').click();");
	for (i = 0; i < 100 && system("grep -q '^upgrade -r builder -n$' "
	    "pkg.log") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^upgrade -r builder -n$' pkg.log") == 0);
	/* The choice stays after it, for the upgrade to follow. */
	wait_js("document.querySelector('select[name=repo]')?.value === "
	    "'builder' && document.querySelector('button[value=go]:not("
	    "[disabled])')", 20);
	shot("6c-pkg-repo");
	/* And the console keeps the choice for the host, per action, so the
	 * next time the tab opens it is chosen already. */
	run("fetch('/restconf/data/arcana-console:hosts').then(r => r.json())"
	    ".then(j => { window.prk = j['arcana-console:hosts'].host.some(s "
	    "=> (s['pkg-repos'] || []).some(p => p.jail === '.' && p.upgrade "
	    "=== 'builder')); });");
	wait_js("window.prk === true", 10);

	/* The page opened again: what ended is still along the bottom. */
	go("/");
	wait_js("document.querySelector('.shell')", 20);
	/*
	 * The page was loaded again: the tasks that ended before are
	 * still along the bottom, with their hosts and how they ended;
	 * one picked opens the list at it.
	 */
	wait_js("document.querySelectorAll('.dock .recent .last').length >= 4 "
	    "&& [...document.querySelectorAll('.dock .recent .last small')]."
	    "some(e => /done|failed/.test(e.textContent))", 20);
	/* Kept as the page keeps them, which may come a moment after. */
	wait_js("JSON.parse(localStorage.getItem('arc_tasks') || '[]')"
	    ".length > 5", 5);
	shot("9a-recent-tasks");
	run("[...document.querySelectorAll('.dock .recent .last')].pop()."
	    "click()");
	wait_js("document.querySelector('.dock.open ol.ops li.op.selected .w')",
	    5);
	/* A job kept over the reload: its trace read from its host again
	 * as it is opened. */
	run("const k = JSON.parse(localStorage.getItem('arc_tasks')).find(t => "
	    "t.job); window.keptJob = k ? k.title : ''; [...document."
	    "querySelectorAll('.dock.open ol.ops li.op')].find(l => l."
	    "querySelector('.t').textContent === window.keptJob).click()");
	wait_js("window.keptJob !== '' && document.querySelector('.trace-pane "
	    ".trace svg')", 10);
	run("document.querySelector('.dock > header').click()");
	wait_js("!document.querySelector('.dock.open')", 5);
	/*
	 * Jails made from the page: a template; a jail of its own file that
	 * includes the defaults and the template, read back by jail(8),
	 * then taken away; the defaults written, the file before kept.
	 */
	host_open("lab");
	click_when("button.tab[data-arg=jails]", 10);
	wait_js("document.querySelector('button[data-act=jm-new]')", 10);
	run("document.querySelector('button[data-act=jm-files]').click()");
	wait_js("document.querySelector('form[data-form=jm-files] button"
	    "[data-act=jm-tpl-new]')", 5);
	run("document.querySelector('button[data-act=jm-tpl-new]').click()");
	wait_js("document.querySelector('form[data-form=jm-template]')", 5);
	run("const f = document.querySelector('form[data-form=jm-template]'); "
	    "f.name.value = 'certbot'; f.text.value = 'allow.raw_sockets;\\n'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && access("etc/jail.conf.d/certbot.inc", F_OK) !=
	    0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -qx 'allow.raw_sockets;' "
	    "etc/jail.conf.d/certbot.inc") == 0);
	run("document.querySelector('button[data-act=jm-new]').click()");
	wait_js("document.querySelector('form[data-form=jm-new] "
	    "input[name=tpl_certbot]')", 10);
	shot("4j-jail-new");
	run("const f = document.querySelector('form[data-form=jm-new]'); "
	    "f.name.value = 'www'; f.ip4.value = 'lo0|127.0.0.9'; "
	    "f.ruleset.value = '4'; f.sysvsem.checked = true; "
	    "f.tpl_certbot.checked = true; f.start.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && access("etc/jail.conf.d/www.conf", F_OK) != 0;
	    i++)
		usleep(100000);
	ATF_CHECK(system("grep -Eqx '\\.include \"/.*/etc/jail\\.conf\";' "
	    "etc/jail.conf.d/www.conf && grep -qx 'www {' etc/jail.conf.d/www.conf "
	    "&& grep -q 'devfs_ruleset = 4;' etc/jail.conf.d/www.conf && grep -q "
	    "'sysvsem = new;' etc/jail.conf.d/www.conf && grep -q 'ip4.addr = "
	    "\"lo0|127.0.0.9\";' etc/jail.conf.d/www.conf && grep -Eq '\\.include "
	    "\"/.*/etc/jail\\.conf\\.d/certbot\\.inc\";' etc/jail.conf.d/www.conf") ==
	    0);
	/* Its file changed from the page, read back first. */
	run("document.querySelector('button[data-act=jm-files]').click()");
	click_when("button[data-act=jm-file-edit][data-arg=www]", 10);
	wait_js("document.querySelector('form[data-form=jm-file] textarea') && "
	    "document.querySelector('form[data-form=jm-file] textarea').value"
	    ".includes('www {')", 10);
	run("const f = document.querySelector('form[data-form=jm-file]'); "
	    "f.text.value = f.text.value.replace('devfs_ruleset = 4;', "
	    "'devfs_ruleset = 5;'); f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'devfs_ruleset = 5;' "
	    "etc/jail.conf.d/www.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q 'devfs_ruleset = 5;' etc/jail.conf.d/www.conf "
	    "&& grep -q 'devfs_ruleset = 4;' etc/jail.conf.d/www.conf.arcana.bak")
	    == 0);
	/* Taken away again, its file kept beside. */
	run("document.querySelector('button[data-act=jm-files]').click()");
	wait_js("document.querySelector('button[data-act=jm-rm][data-arg=www]')",
	    10);
	run("document.querySelector('button[data-act=jm-rm][data-arg=www]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=jm-remove]')", 5);
	run("document.querySelector('form[data-form=jm-remove]')"
	    ".requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && access("etc/jail.conf.d/www.conf", F_OK) == 0;
	    i++)
		usleep(100000);
	ATF_CHECK(access("etc/jail.conf.d/www.conf", F_OK) != 0 &&
	    access("etc/jail.conf.d/www.conf.arcana.bak", F_OK) == 0);
	/* The defaults: the path there now offered, the domain asked. */
	run("document.querySelector('button[data-act=jm-defaults]').click()");
	wait_js("document.querySelector('form[data-form=jm-defaults]') && "
	    "document.querySelector('form[data-form=jm-defaults] details')", 10);
	ATF_CHECK(js_true("document.querySelector('form[data-form=jm-defaults]')"
	    ".path.value === '/jails/$name'"));
	run("const f = document.querySelector('form[data-form=jm-defaults]'); "
	    "f.domain.value = 'example.org'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'host.domainname = "
	    "\"example.org\";' etc/jail.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q 'host.hostname = \"${name}.example.org\";' "
	    "etc/jail.conf && grep -qx 'exec.clean;' etc/jail.conf && grep -q "
	    "'^web {' etc/jail.conf.arcana.bak") == 0);
}

/*
 * The network tab's kinds: a tunnel's monitor, the routes and sockets
 * whole, an interface's label, the neighbours, multicast, CARP, span
 * ports and the nexthop groups, those also beside the map.
 */
static void
part_nettab_kinds(void)
{
	int	i;

	host_tabs();
	/* Reboot, on the System tab, asks for the host's name typed; closed
	 * here, never sent: this agent has no stand-in for shutdown(8). */
	run("document.querySelector('button.tab[data-arg=system]').click()");
	click_when("button[data-act=host-reboot]", 10);
	wait_js("document.querySelector('form[data-form=confirm].danger') && "
	    "document.querySelector('form[data-form=confirm] h2').textContent "
	    "=== 'Reboot the host' && document.querySelector("
	    "'form[data-form=confirm] input[name=typed]')", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('form[data-form=confirm]')", 5);

	/*
	 * Network › Tunnel quality: no tunnel here, so a monitor is set
	 * as a job would; its row, changed by its dialog (kept in
	 * monitors.json), and stopped, asked first.
	 */
	run("window.mset = false; fetch('/restconf/data/arcana-console:"
	    "hosts').then(r => r.json()).then(j => fetch('/restconf/data/"
	    "arcana-fleet:fleet/host=' + j['arcana-console:hosts'].host[0].id "
	    "+ '/arcana-jobs:submit', { method: 'POST', headers: { "
	    "'Content-Type': 'application/yang-data+json', 'X-Arcana': '1' }, "
	    "body: JSON.stringify({ 'arcana-jobs:input': { change: [{ "
	    "monitor: { verb: 'set', args: ['name=gre9', 'interface=gre9', "
	    "'address=192.0.2.9', 'loss-max=2'] } }, { monitor: { verb: "
	    "'set', args: ['name=ul-wg0', 'interface=wg0', 'address=127.0.0.2'] "
	    "} }] } }) })).then(r => { "
	    "window.mset = r.ok; });");
	wait_js("window.mset === true", 10);
	run("document.querySelector('button.tab[data-arg=network]').click()");
	host_tab("tunnels");
	wait_js("[...document.querySelectorAll('table.mon tbody tr.mon')]"
	    ".some(r => r.textContent.includes('gre9') && r.textContent."
	    "includes('192.0.2.9'))", 20);
	wait_js("[...document.querySelectorAll('table.mon tr.mon')].some(r => "
	    "r.textContent.includes('ul-wg0') && r.textContent.includes("
	    "'Local only'))", 20);
	click_when("button[data-act=mon-remove][data-arg=ul-wg0]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	wait_js("!document.querySelector('[data-act=mon-remove][data-arg=ul-wg0]')", 20);
	shot("7t-tunnel-quality");
	click_when("button[data-act=mon-edit][data-arg=gre9]", 10);
	wait_js("document.querySelector('form[data-form=mon-set] input"
	    "[name=address]')?.value === '192.0.2.9' && document.querySelector("
	    "'form[data-form=mon-set] input[name=loss-max]')?.value === '2'",
	    10);
	run("const f = document.querySelector('form[data-form=mon-set]'); "
	    "f.interval.value = '1000'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '\"interval\":1000' "
	    "monitors.json") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the monitor is not changed");
	click_when("button[data-act=mon-remove][data-arg=gre9]", 20);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && access("monitors.json", F_OK) == 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the monitor is not removed");
	wait_js("!document.querySelector('table.mon tbody tr.mon:not(.off)')",
	    20);

	/* The interfaces, in the network tab: an address is added to one
	 * through the queue, as any change is. */
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	/*
	 * The routes and the sockets come in parts over the stream, and
	 * are whole: no word of a table cut short.
	 */
	run("window.netw = []; window.ws1 = WebSocket.prototype.send; "
	    "WebSocket.prototype.send = function (t) { window.netw.push(t); "
	    "if (typeof t === 'string' && t.includes('\"what\":\"routes\"')) { "
	    "const id = JSON.parse(t).id; this.addEventListener('message', "
	    "function complete(e) { const r = JSON.parse(e.data); "
	    "if (r.id === id && r.done) { window.routesComplete = true; "
	    "this.removeEventListener('message', complete); } }); } "
	    "return window.ws1.call(this, t); };");
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]').click()");
	wait_js("[...document.querySelectorAll('.stage table.net td')].some("
	    "t => t.textContent === 'default') && !document.querySelector("
	    "'.routes-cut') && window.routesComplete && window.netw.some(t => t.includes("
	    "'\"what\":\"routes\"'))", 20);
	/* A failed stream for a different FIB must not show the old table. */
	run("window.pickFib = v => { const i = document.querySelector("
	    "'input[data-input=net-fib]'); i.value = v; "
	    "i.dispatchEvent(new Event('input', { bubbles: true })); }; "
	    "window.netCell = s => [...document.querySelectorAll("
	    "'.stage table.net td')].some(c => c.textContent === s); "
	    "window.routeSend = WebSocket.prototype.send; "
	    "WebSocket.prototype.send = function(t) { "
	    "if (typeof t !== 'string' || !t.includes('\"what\":\"routes\"')) "
	    "return window.routeSend.call(this, t); const q = JSON.parse(t); "
	    "const reply = data => this.dispatchEvent(new MessageEvent("
	    "'message', { data: JSON.stringify({ id: q.id, ...data }) })); "
	    "if (q.what === 'routes' && q.fib === 3) { "
	    "window.routeChunk = () => reply({ rows: [{ family: 'Internet', "
	    "destination: '198.51.100.0/24' }] }); "
	    "window.failRoutes = () => reply({ error: 'FIB route read failed' }); "
	    "return; } "
	    "if (q.what === 'routes' && q.fib === 0) { "
	    "window.refreshChunk = () => reply({ rows: [{ family: 'Internet', "
	    "destination: '198.51.100.1/32' }] }); "
	    "window.finishRoutes = () => reply({ done: true }); "
	    "return; } return window.routeSend.call(this, t); }; pickFib('3');");
	wait_js("window.failRoutes", 10);
	ATF_CHECK_MSG(js_true("!netCell('default')"),
	    "The Routes table showed the previous FIB while loading");
	run("window.routeChunk();");
	ATF_CHECK_MSG(js_true("netCell('198.51.100.0/24')"),
	    "The first chunk for a new FIB did not render while loading");
	run("window.failRoutes();");
	wait_js("document.querySelector('.stage .notice.bad')?.textContent."
	    "includes('FIB route read failed')", 10);
	ATF_CHECK_MSG(js_true("!netCell('default') && netCell('198.51.100.0/24')"),
	    "The Routes table did not keep only the current FIB's partial rows");
	run("window.pickFib('');");
	wait_js("window.finishRoutes", 10);
	ATF_CHECK_MSG(js_true("netCell('default')"),
	    "Routes did not reuse the table for its original FIB");
	ATF_CHECK_MSG(js_true("!document.querySelector('.stage .notice.bad')"),
	    "Routes showed another FIB's read error");
	run("window.refreshChunk();");
	ATF_CHECK_MSG(js_true("netCell('default') && !netCell('198.51.100.1/32')"),
	    "A same-FIB refresh replaced its rows before it completed");
	run("window.finishRoutes();");
	wait_js("netCell('198.51.100.1/32') && !netCell('default')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=sockets]').click()");
	wait_js("document.querySelectorAll('.stage table.net tbody tr')."
	    "length > 0 && window.netw.some(t => t.includes('\"what\":"
	    "\"sockets\"'))", 20);
	/* Once Sockets replaces the active rows, a later visit to Routes
	 * starts without the previously streamed table. */
	run("delete window.finishRoutes; document.querySelector("
	    "'button[data-act=net-kind][data-arg=routes]').click();");
	wait_js("window.finishRoutes", 10);
	ATF_CHECK_MSG(js_true("!netCell('198.51.100.1/32')"),
	    "A streamed Routes table was retained after leaving Routes");
	run("WebSocket.prototype.send = window.ws1; document.querySelector("
	    "'button[data-act=net-kind][data-arg=sockets]').click();");
	/* Found by a port: sshd's, alone or as address:port. */
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = '22'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("[...document.querySelectorAll('.stage table.net tbody tr')]"
	    ".some(r => r.textContent.includes('sshd'))", 10);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = '*:22'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	/* Port 22 in every row: the table drawn for this filter, not the
	 * one before, which a 22 anywhere let in. */
	wait_js("(rows => rows.length > 0 && rows.some(r => r.textContent."
	    "includes('sshd')) && rows.every(r => /:22(?![0-9])/.test(r."
	    "textContent)))([...document.querySelectorAll('.stage table.net "
	    "tbody tr')])", 10);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true "
	    "}));");
	/* A label of the console's on an interface: typed in place, kept,
	 * shown under the name, found by the filter. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "if-label-edit]')", 20);
	/* Read by the standard models (the console's ytrans.c), shown as
	 * the agent's table was: the addresses with their prefixes, a
	 * link-local one with its zone; no link state for a loopback. */
	{
		ucl_object_t	*t = js("return document.querySelector("
		    "'tr.iface[data-if=lo0]').textContent;");

		ATF_CHECK_MSG(js_true("(r => r.textContent.includes("
		    "'127.0.0.1/8') && r.textContent.includes('::1/128') && "
		    "r.textContent.includes('fe80::1%lo0/64') && "
		    "!r.textContent.includes('link'))(document.querySelector("
		    "'tr.iface[data-if=lo0]'))"), "lo0's row: %s", t != NULL &&
		    ucl_object_tostring(t) != NULL ? ucl_object_tostring(t) :
		    "none");
		if (t != NULL)
			ucl_object_unref(t);
	}
	run("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "if-label-edit]').click()");
	wait_js("document.querySelector('tr.iface[data-if=lo0] form[data-form="
	    "if-label] input[name=label]')", 5);
	run("const f = document.querySelector('tr.iface[data-if=lo0] form["
	    "data-form=if-label]'); f.label.value = 'the loopback labelled'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('tr.iface[data-if=lo0] .chip.tag') && "
	    "document.querySelector('tr.iface[data-if=lo0] .chip.tag')."
	    "textContent === 'the loopback labelled'", 20);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = 'labelled'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelectorAll('tr.iface').length === 1 && document."
	    "querySelector('tr.iface[data-if=lo0]')", 10);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true "
	    "}));");
	/* The neighbours, ARP's and NDP's, asked of the kernel. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=neighbours]').click()");
	wait_js("[...document.querySelectorAll('.stage table.net tbody tr')]"
	    ".some(r => r.textContent.includes('58:9c:fc:00:00:02') && "
	    "r.textContent.includes('reachable'))", 20);
	/* One set by hand, aging out; and one taken away. */
	run("document.querySelector('button[data-act=neigh-add]').click()");
	wait_js("document.querySelector('form[data-form=neigh]')", 5);
	run("const f = document.querySelector('form[data-form=neigh]'); "
	    "f.address.value = '10.0.0.9'; f.lladdr.value = "
	    "'02:00:00:00:00:09'; f.temp.checked = true; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -qx 'arp -s 10.0.0.9 "
	    "02:00:00:00:00:09 temp' neigh.log") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -qx 'arp -s 10.0.0.9 02:00:00:00:00:09 temp' "
	    "neigh.log") == 0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('button[data-act=neigh-delete][data-arg="
	    "\"10.0.0.2\"]').click()");
	click_when(".modal button.danger", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -qx 'arp -d 10.0.0.2' neigh.log") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -qx 'arp -d 10.0.0.2' neigh.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/* IGMP and MLD: each interface's version, the groups joined with
	 * their sources; a setting changed, a sysctl job kept at boot. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=multicast]').click()");
	wait_js("[...document.querySelectorAll('table.mcast tbody tr')].some(r "
	    "=> r.textContent.includes('232.1.1.1') && r.textContent.includes("
	    "'include') && r.textContent.includes('10.9.9.9')) && document."
	    "querySelector('table.mcast-ifs').textContent.includes('IGMPv3') "
	    "&& document.querySelector('table.mcast-ifs').textContent."
	    "includes('MLDv2')", 20);
	shot("7o2-multicast");
	/* inet6's groups alone, then all again. */
	run("document.querySelector('button[data-act=net-family][data-arg=\"6\"]')"
	    ".click()");
	wait_js("(() => { const t = document.querySelector('table.mcast'); "
	    "return t && t.textContent.includes('ff02::1') && !t.textContent."
	    "includes('232.1.1.1'); })()", 20);
	run("document.querySelector('button[data-act=net-family][data-arg=\"0\"]')"
	    ".click()");
	wait_js("(() => { const t = document.querySelector('table.mcast'); "
	    "return t && t.textContent.includes('232.1.1.1'); })()", 20);
	run("const f = document.querySelector('form[data-form=mcast-set]'); "
	    "f.elements['net.inet.igmp.default_version'].value = '2'; f."
	    "elements['net.inet.igmp.sendra'].checked = false; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* Set live first, kept in sysctl.conf after: wait for both. */
	for (i = 0; i < 300 && system("grep -q 'sysctl net.inet.igmp.sendra=0' "
	    "kld.log && grep -q 'sysctl net.inet.igmp.default_version=2' "
	    "kld.log && grep -q 'net.inet.igmp.sendra=0' sysctl.conf") != 0;
	    i++)
		usleep(100000);
	if (system("grep -q 'sysctl net.inet.igmp.sendra=0' kld.log && "
	    "grep -q 'sysctl net.inet.igmp.default_version=2' kld.log && ! "
	    "grep -q 'net.inet6.mld.v1enable=' kld.log && grep -q "
	    "'net.inet.igmp.sendra=0' sysctl.conf") != 0) {
		(void)system("grep -h igmp kld.log sysctl.conf >&2");
		ATF_CHECK_MSG(false, "the IGMP settings were not set and kept");
	}
	run("document.querySelector('.dock > header').click()");
	/* CARP: an address shared under a vhid, its key never on a line. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=carp]').click()");
	wait_js("document.querySelector('table.carp') || document."
	    "querySelector('button[data-act=carp-load]')", 20);
	run("document.querySelector('button[data-act=carp-add]').click()");
	wait_js("document.querySelector('form[data-form=carp] select[name="
	    "ifname] option')", 10);
	{
		ucl_object_t	*v;
		char		 cmd[300], ifn[32];

		v = js("return document.querySelector('form[data-form=carp]')"
		    ".ifname.value;");
		snprintf(ifn, sizeof(ifn), "%s", v != NULL &&
		    ucl_object_tostring(v) != NULL ? ucl_object_tostring(v) : "");
		if (v != NULL)
			ucl_object_unref(v);
		run("const f = document.querySelector('form[data-form=carp]'); "
		    "f.address.value = '192.0.2.77/24'; f.vhid.value = '9'; "
		    "f.advskew.value = '20'; f.key.value = 'labkey';");
		shot("7p2-carp");
		/* Filled again with the submit: the page may draw it anew. */
		run("const f = document.querySelector('form[data-form=carp]'); "
		    "f.address.value = '192.0.2.77/24'; f.vhid.value = '9'; "
		    "f.advskew.value = '20'; f.key.value = 'labkey'; "
		    "f.requestSubmit();");
		click_when("button[data-act=queue-run]", 5);
		snprintf(cmd, sizeof(cmd), "grep -qx '%s inet 192.0.2.77/24 vhid 9 "
		    "alias' ifconfig.log", ifn);
		for (i = 0; i < 100 && system(cmd) != 0; i++)
			usleep(100000);
		ATF_CHECK_MSG(system(cmd) == 0, "%s", cmd);
		snprintf(cmd, sizeof(cmd), "grep -q 'carp-set %s 9 advskew=20$' "
		    "helper.log && ! grep -q labkey helper.log && grep -q "
		    "'vhid 9 advskew 20 pass labkey 192.0.2.77/24' rc.conf", ifn);
		ATF_CHECK_MSG(system(cmd) == 0, "%s", cmd);
	}
	run("document.querySelector('.dock > header').click()");
	/*
	 * Span: a bridge's span port, a rule mirrored to its own tap, and
	 * packets taken off that tap, with their pcap to save.
	 */
	run("document.querySelector('button[data-act=net-kind][data-arg=span]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=span-port]') && "
	    "document.querySelector('#span-sources option[value=ipfw150]')",
	    20);
	run("const f = document.querySelector('form[data-form=span-port]'); "
	    "f.bridge.value = 'bridge0'; f.port.value = 'em2'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -qx 'bridge0 span em2' "
	    "ifconfig.log") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -qx 'bridge0 span em2' ifconfig.log") == 0);
	run("document.querySelector('.dock > header').click()");
	run("const f = document.querySelector('form[data-form=span-rule]'); "
	    "f.num.value = '150'; f.proto.value = 'icmp'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'add 150 count log logdst bpf "
	    "icmp from any to any' ipfw.log 2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q 'add 150 count log logdst bpf icmp from any "
	    "to any' ipfw.log") == 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelector('form[data-form=span-capture]')", 10);
	run("const f = document.querySelector('form[data-form=span-capture]'); "
	    "f.source.value = 'ipfw150'; f.filter.value = 'icmp and host "
	    "10.0.0.2'; f.packets.value = '5'; f.seconds.value = '3'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('pre.span-lines') && document."
	    "querySelector('pre.span-lines').textContent.includes('ICMP echo "
	    "reply') && document.querySelector('button[data-act=span-save]')",
	    20);
	ATF_CHECK(js_true("document.querySelector('.span-sum').textContent."
	    "includes('2 packets from ipfw150')"));
	ATF_CHECK(system("grep -q 'tcpdump -n -U -i ipfw150 -c 5 -w .*/c.pcap "
	    "-- icmp and host 10.0.0.2$' tcpdump.log") == 0);
	/* Nothing left behind. */
	ATF_CHECK(system("test -z \"$(ls -A tools/tmp)\"") == 0);
	run("document.querySelector('button[data-act=span-save]').click()");
	shot("7q-span");
	/* The nexthop groups, as netstat -O has them, under Nexthops:
	 * each next hop a line of its own, with its share. */
	ATF_CHECK(js_true("!document.querySelector('nav.sub button[data-act="
	    "net-kind][data-arg=nhgroups]')"));
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=nexthops]').click()");
	wait_js("document.querySelector('nav.sub button[data-act=net-kind]"
	    "[data-arg=nhgroups]')", 10);
	wait_js("[...document.querySelectorAll('.stage table.net td')]"
	    ".some(c => c.textContent === '10.0.0.1')", 10);
	/* Keep the latest FIB's rows when an older read finishes afterward. */
	run("window.fetchNhop = window.fetch; window.nhopReply = {}; "
	    "window.nhopDone = {}; window.fetch = (u, o) => { "
	    "if (!String(u).endsWith(':network/nexthops')) "
	    "return window.fetchNhop(u, o); const fib = "
	    "JSON.parse(o.body)['arcana-network:input'].fib; "
	    "if (fib < 1 || fib > 3 || fib === undefined) "
	    "return window.fetchNhop(u, o); "
	    "return new Promise(ok => { window.nhopReply[fib] = () => { "
	    "const body = fib === 3 ? { 'ietf-restconf:errors': { error: [{ "
	    "'error-message': 'FIB nexthop read failed' }] } } : { "
	    "'arcana-network:output': { fib, 'rt-family': [{ "
	    "'address-family': 'Internet', 'nh-entry': [{ index: 1, "
	    "gateway: '192.0.2.' + fib, 'interface-name': 'em0' }] }] } }; "
	    "const response = new Response(JSON.stringify(body), "
	    "{ status: fib === 3 ? 500 : 200, headers: { "
	    "'Content-Type': 'application/yang-data+json' } }); "
	    "const read = response.text.bind(response); response.text = () => "
	    "read().then(body => { setTimeout(() => window.nhopDone[fib] = "
	    "true, 0); return body; }); ok(response); }; }); }; "
	    "window.pickFib('1');");
	wait_js("window.nhopReply[1]", 10);
	run("window.pickFib('2');");
	wait_js("window.nhopReply[2]", 10);
	run("window.nhopReply[2]();");
	wait_js("window.nhopDone[2] && netCell('192.0.2.2')", 10);
	run("window.nhopReply[1]();");
	wait_js("window.nhopDone[1]", 10);
	ATF_REQUIRE_MSG(js_true("document.querySelector('input[data-input="
	    "net-fib]').value === '2' && netCell('192.0.2.2')"),
	    "An older nexthop reply replaced the selected FIB's rows");
	run("window.pickFib('3');");
	wait_js("window.nhopReply[3]", 10);
	ATF_CHECK_MSG(js_true("!netCell('192.0.2.2')"),
	    "Nexthops showed the previous FIB while loading");
	run("window.nhopReply[3]();");
	wait_js("document.querySelector('.stage .notice.bad')?.textContent."
	    "includes('FIB nexthop read failed')", 10);
	ATF_CHECK_MSG(js_true("!netCell('192.0.2.2')"),
	    "Nexthops showed the previous FIB after a failed read");
	run("delete window.nhopReply[2]; delete window.nhopDone[2]; "
	    "window.pickFib('2');");
	wait_js("window.nhopReply[2]", 10);
	ATF_CHECK_MSG(js_true("netCell('192.0.2.2')"),
	    "Nexthops did not reuse the table for its original FIB");
	ATF_CHECK_MSG(js_true("!document.querySelector('.stage .notice.bad')"),
	    "Nexthops showed another FIB's read error");
	run("window.nhopReply[2]();");
	wait_js("window.nhopDone[2]", 10);
	/* An offline selection supersedes the outstanding request too. */
	run("delete window.nhopReply[1]; delete window.nhopDone[1]; "
	    "window.pickFib('1');");
	wait_js("window.nhopReply[1]", 10);
	run("window.dispatchEvent(new Event('offline')); window.pickFib('3'); "
	    "window.nhopReply[1]();");
	wait_js("window.nhopDone[1]", 10);
	ATF_CHECK_MSG(js_true("!document.querySelector('.stage .loader') && "
	    "!netCell('192.0.2.1') && !netCell('192.0.2.2')"),
	    "An offline FIB selection showed stale rows or kept loading");
	run("window.fetch = window.fetchNhop; "
	    "window.dispatchEvent(new Event('online')); window.pickFib('');");
	/*
	 * What each next hop carried, from the agent's samples: told here
	 * that em0 sent 3000 bytes a second and em1 1000, for ten minutes,
	 * so the group sent 75% and 25% where its weights say 67% and 33%.
	 */
	run("window.fetchH = window.fetch; window.hist = () => { const now = "
	    "Date.now() / 1000, s = []; for (let t = now - 600; t <= now; t "
	    "+= 5) s.push({ time: new Date(t * 1000).toISOString(), cpu: '1', "
	    "load: '0.1', memory: '1000000000', swap: '0', received: '4000', "
	    "sent: '4000', read: '0', written: '0', interface: [{ name: "
	    "'em0', received: '500', sent: '3000' }, { name: 'em1', received: "
	    "'700', sent: '1000' }] }); return { 'arcana-history:output': { "
	    "sampling: { step: 5, keep: 720 }, ncpu: 1, 'memory-total': "
	    "'2000000000', 'swap-total': '0', bytes: '1', interface: ['em0', "
	    "'em1'], sample: s } }; }; window.fetch = (u, o) => String(u)."
	    "includes(':history/read') ? Promise.resolve(new Response("
	    "JSON.stringify(window.hist()), { status: 200, headers: { "
	    "'Content-Type': 'application/yang-data+json' } })) : "
	    "window.fetchH(u, o);");
	run("document.querySelector('nav.sub button[data-act=net-kind]"
	    "[data-arg=nhgroups]').click()");
	wait_js("document.querySelectorAll('.stage table.nhgroups .nhg-hop')"
	    ".length >= 2 && document.querySelector('button[data-act="
	    "net-kind][data-arg=nexthops].on')", 20);
	ATF_CHECK(js_true("(() => { const h = [...document.querySelectorAll("
	    "'.nhg-hop')].map(e => e.textContent); return h[0].includes("
	    "'10.0.0.1') && h[0].includes('67%') && h[1].includes('em1') && "
	    "h[1].includes('33%'); })()"));
	wait_js("(() => { const k = [...document.querySelectorAll('table."
	    "nhgroups .ecmp-side')[0].querySelectorAll('.ecmp-key li')].map("
	    "l => l.textContent); return k.length === 2 && k[0].includes("
	    "'10.0.0.1') && k[0].includes('75%of weight 67%') && k[1]."
	    "includes('25%of weight 33%'); })()", 20);
	/* Ten minutes of fifteen: two thirds of the columns. */
	ATF_CHECK(js_true("(() => { const e = document.querySelectorAll("
	    "'table.nhgroups .ecmp-side'); return e[0].querySelectorAll("
	    "'rect.hit').length >= 35 && e[0].querySelectorAll('line.ecmp-"
	    "weight').length === 1 && e[1].textContent.includes('Received'); "
	    "})()"));
	ATF_CHECK(js_true("document.querySelector('.stage').scrollWidth <= "
	    "document.querySelector('.stage').clientWidth + 1"));
	shot("7n-nhgroups");
	/* The same in the network section, a tab beside the map. */
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('.netsect button.tab.on[data-arg=map]"
	    "') && document.querySelector('.netsect svg.topo')", 20);
	run("document.querySelector('.netsect button.tab[data-arg=groups]')"
	    ".click()");
	wait_js("[...document.querySelectorAll('.ecmp-page .ecmp-group')]"
	    ".some(g => g.querySelector('h4').textContent.includes('group 7') "
	    "&& g.textContent.includes('75%of weight 67%'))", 30);
	ATF_CHECK(js_true("!document.querySelector('.netsect svg.topo')"));
	shot("7n-network-nhgroups");
	/* Prefix lists of the console's: one made on its tab, listed; the
	 * groups tab again after. */
	run("document.querySelector('.netsect button.tab[data-arg=lists]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=px-add]')", 10);
	run("document.querySelector('button[data-act=px-add]').click()");
	wait_js("document.querySelector('form[data-form=px-list] textarea')", 5);
	run("const f = document.querySelector('form[data-form=px-list]'); "
	    "f.name.value = 'branches'; f.description.value = 'the branches'; "
	    "f.prefixes.value = '10.1.8.0/22\\n2001:db8:9::/48'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=px-list]') && [..."
	    "document.querySelectorAll('table.pfxlists tbody tr')].some(r => r."
	    "textContent.includes('branches') && r.textContent.includes("
	    "'2001:db8:9::/48'))", 20);
	shot("7o-prefix-lists");
	run("document.querySelector('.netsect button.tab[data-arg=groups]')"
	    ".click()");
	wait_js("document.querySelector('.ecmp-page .ecmp')", 20);
	phone(true);
	wait_js("document.documentElement.scrollWidth <= window.innerWidth + 1 "
	    "&& document.querySelector('.ecmp-page .ecmp')", 10);
	shot("m7n-network-nhgroups");
	phone(false);
	run("document.querySelector('.netsect button.tab[data-arg=map]')"
	    ".click()");
	wait_js("document.querySelector('.netsect svg.topo')", 20);
	run("window.fetch = window.fetchH;");
}

/*
 * The interfaces: an address added, changed, a box closed by a click
 * beside it, the table as CSV; static and kept routes, a nexthop, a
 * lookup, an interface's MTU and tables, a task as it waits, given up
 * and refused; netgraph, and the host's record of jobs.
 */
static void
part_nettab_ifaces(void)
{
	int	i;

	host_open(NULL);
	click_when("button.tab[data-arg=network]", 10);
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('table.ifaces tr[data-if=lo0] .chip')",
	    20);
	shot("7-interfaces");
	/*
	 * A box closes when a hand clicks beside it, as with Escape:
	 * a real mouse, which goes to what the browser has there.
	 */
	run("document.querySelector('tr[data-if=lo0] button[data-act="
	    "if-addr-add]').click()");
	wait_js("document.querySelector('form[data-form=if-address]')", 5);
	run("window.under = document.elementFromPoint(12, window.innerHeight - "
	    "60); window.underName = window.under ? window.under.className + "
	    "' ' + window.under.tagName : 'none';");
	mouse("pointerMove", 12, js_num("window.innerHeight - 60"));
	mouse("pointerDown", 0, 0);
	mouse("pointerUp", 0, 0);
	for (i = 0; i < 50 && js_true("document.querySelector('form[data-form="
	    "if-address]')"); i++)
		usleep(100000);
	{
		ucl_object_t *u = js("return window.underName;");

		ATF_CHECK_MSG(i < 50, "a click beside the box left it open; "
		    "under the hand: %s", u != NULL && ucl_object_tostring(u)
		    != NULL ? ucl_object_tostring(u) : "?");
		if (u != NULL)
			ucl_object_unref(u);
	}
	run("document.querySelector('tr[data-if=lo0] button[data-act="
	    "if-addr-add]').click()");
	wait_js("document.querySelector('form[data-form=if-address]')", 5);
	run("const f = document.querySelector('form[data-form=if-address]'); "
	    "f.address.value = '10.9.0.7/24'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* Done, as the dock keeps it: a toast goes by itself. */
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('lo0: add 10.9.0.7/24'))", 20);
	ATF_CHECK(system("grep -q '^lo0 inet 10.9.0.7/24 alias$' ifconfig.log")
	    == 0);
	run("document.querySelector('.dock > header').click()");
	/* Every table can be had as CSV: its columns by their names, its
	 * rows as shown, without the buttons. */
	/* The button hands the table to window.arcCsvSave(); called on the
	 * table here, so that the moment of the click does not count. */
	run("window.arcCsvSave(document.querySelector('tr[data-if=lo0]')"
	    ".closest('table'));");
	wait_js("typeof window.arcCsvLast === 'string'", 5);
	ATF_CHECK(js_true("(() => { const l = window.arcCsvLast.split('\\n');"
	    " return l.length > 2 && !l[0].startsWith(',') && l.some(x => "
	    "x.startsWith('lo0')) && !window.arcCsvLast.includes('+ "
	    "address'); })()"));
	/* A cell a spreadsheet would take for a formula goes as text; a
	 * number, a negative one too, as a number. */
	run("const t = document.createElement('table'); t.innerHTML = "
	    "'<thead><tr><th>Name</th><th>Delta</th></tr></thead><tbody><tr>"
	    "<td>=HYPERLINK(1)</td><td>-3.5</td></tr><tr><td>-x</td><td>-</td>"
	    "</tr></tbody>'; window.arcCsvSave(t);");
	ATF_CHECK(js_true("window.arcCsvLast === 'Name,Delta\\n\\'=HYPERLINK"
	    "(1),-3.5\\n\\'-x,-'"));
	/* An address changed: the form with what it is now; the new one
	 * added, then the old one taken off. */
	run("document.querySelector('tr[data-if=lo0] button[data-act="
	    "if-addr-edit][data-value=\"127.0.0.1/8\"]').click()");
	wait_js("document.querySelector('form[data-form=if-address]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=if-address]')"
	    ".address.value === '127.0.0.1/8' && document.querySelector('.modal "
	    "button.primary').textContent === 'Change'"));
	run("const f = document.querySelector('form[data-form=if-address]'); "
	    "f.address.value = '127.0.0.2/8'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('lo0: remove 127.0.0.1'))", 20);
	ATF_CHECK(system("grep -n 'lo0 inet 127.0.0.2/8 alias\\|lo0 inet "
	    "127.0.0.1 -alias' ifconfig.log | sed 's/:.*inet / /' | tr '\\n' "
	    "' ' | grep -q '127.0.0.2/8 alias .*127.0.0.1 -alias'") == 0);
	run("document.querySelector('.dock > header').click()");

	/* A static route, from the routes table: asked for in a dialog,
	 * queued, and run with route(8). */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]').click()");
	click_when("button[data-act=route-add]", 10);
	wait_js("document.querySelector('form[data-form=route]')", 5);
	/* On a phone a dialog is a sheet from the bottom, its fields one
	 * under the other and as wide as it; a tap above it closes it. */
	phone(true);
	wait_js("document.querySelector('.modal').getBoundingClientRect()."
	    "bottom >= window.innerHeight - 2", 10);
	shot("m3a-route-form");
	run("document.querySelector('.modal > form').scrollTop = 1e6;");
	shot("m3b-route-form-end");
	mouse("pointerMove", 30, 30);
	mouse("pointerDown", 0, 0);
	mouse("pointerUp", 0, 0);
	wait_js("!document.querySelector('form[data-form=route]')", 5);
	phone(false);
	run("document.querySelector('button[data-act=route-add]').click()");
	wait_js("document.querySelector('form[data-form=route]')", 5);
	/* With its cost, its share, the address sent from and the table. */
	run("const f = document.querySelector('form[data-form=route]'); "
	    "f.destination.value = '10.88.0.0/16'; f.gateway.value = "
	    "'10.0.0.1'; f.metric.value = '5'; f.weight.value = '20'; "
	    "f.source.value = '10.0.0.9'; f.fib.value = '2'; "
	    "f.name.value = 'lan_fib2'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('route "
	    "add 10.88.0.0/16 via 10.0.0.1'))", 20);
	ATF_CHECK(system("grep -q '^0 route-add 10.88.0.0/16 10.0.0.1 - 2 5 "
	    "20 10.0.0.9$' route.log") == 0);
	/* Kept in rc.conf by the name given. */
	ATF_CHECK(system("grep -q '^route_lan_fib2=\"10.88.0.0/16 10.0.0.1 "
	    "-fib 2 ' rc.conf && grep -q '^static_routes=\".*lan_fib2' "
	    "rc.conf") == 0);
	run("document.querySelector('.dock > header').click()");

	/*
	 * What rc.conf keeps, beside the table, each route by its name:
	 * renamed there, its words as they are, and forgotten there, the
	 * kernel's table not asked either time.
	 */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=kept-routes]').click()");
	wait_js("[...document.querySelectorAll('table.net.kept tbody tr')].some("
	    "r => r.textContent.includes('lan_fib2') && r.textContent.includes("
	    "'10.88.0.0/16') && r.textContent.includes('-metric 5'))", 15);
	ATF_CHECK(js_true("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes].on') !== null"));
	shot("7k-kept-routes");
	ATF_CHECK(js_true("document.querySelector('button[data-act=kept-rename]"
	    "[data-arg=\"10.88.0.0/16\"]').textContent === 'Rename'"));
	run("document.querySelector('button[data-act=kept-rename][data-arg="
	    "\"10.88.0.0/16\"]').click()");
	wait_js("document.querySelector('form[data-form=kept-rename]') && "
	    "document.querySelector('form[data-form=kept-rename]').name.value "
	    "=== 'lan_fib2'", 5);
	run("const f = document.querySelector('form[data-form=kept-rename]'); "
	    "f.name.value = 'edge2_lan'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* The new name is written first, the old one taken out after. */
	for (i = 0; i < 100 && system("grep -q '^route_edge2_lan=' rc.conf && "
	    "! grep -q lan_fib2 rc.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^route_edge2_lan=\"10.88.0.0/16 10.0.0.1 "
	    "-fib 2 -ifa 10.0.0.9 -metric 5 -weight 20\"$' rc.conf && ! grep "
	    "-q lan_fib2 rc.conf") == 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("[...document.querySelectorAll('table.net.kept tbody tr')].some("
	    "r => r.textContent.includes('edge2_lan'))", 15);
	run("document.querySelector('button[data-act=kept-forget][data-arg="
	    "\"10.88.0.0/16\"]').click()");
	click_when(".modal button.danger", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q edge2_lan rc.conf") == 0; i++)
		usleep(100000);
	ATF_CHECK(system("! grep -q edge2_lan rc.conf") == 0);
	ATF_CHECK(system("test \"$(grep -c 10.88.0.0 route.log)\" = 1") == 0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]').click()");

	/* A route's nexthop opens in a box, read from the host. */
	wait_js("document.querySelector('table.net button.cell-link[data-act="
	    "net-nhop]')", 10);
	run("window.nh = document.querySelector('table.net button.cell-link"
	    "[data-act=net-nhop][data-value=nexthop]').textContent; document."
	    "querySelector('table.net button.cell-link[data-act=net-nhop]"
	    "[data-value=nexthop]').click();");
	wait_js("document.querySelector('form[data-form=nhop] h2').textContent "
	    "=== 'Nexthop ' + window.nh && document.querySelector('form"
	    "[data-form=nhop] dl.kv') && document.querySelector('form[data-form="
	    "nhop] dl.kv').textContent.includes('MTU1500')", 15);
	shot("7a-nhop");
	run("document.querySelector('button[data-act=net-nhop-all]').click()");
	wait_js("!document.querySelector('.modal') && document.querySelector("
	    "'button[data-act=net-kind][data-arg=nexthops].on')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]').click()");
	wait_js("document.querySelector('button[data-act=net-lookup]')", 10);

	/*
	 * The route to an address, looked up on the host: what it takes,
	 * in a box over the table.  And an interface's traffic and its
	 * MTU, in the interfaces.
	 */
	run("document.querySelector('button[data-act=net-lookup]').click()");
	wait_js("document.querySelector('form[data-form=lookup] input[name="
	    "address]')", 5);
	/* As pasted, blanks around it: IPv4 by its form. */
	run("const f = document.querySelector('form[data-form=lookup]'); "
	    "f.address.value = ' 10.77.5.5\\n'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .notice.lookup') && document."
	    "querySelector('.modal .notice.lookup').textContent.includes("
	    "'10.0.0.1')", 10);
	shot("7a-lookup");
	/* IPv6, a prefix's address, a zone: each looked up; what is no
	 * address said to be none, by what it is. */
	run("const f = document.querySelector('form[data-form=lookup]'); "
	    "f.address.value = 'fe80::1%em0'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .notice.lookup') && "
	    "!document.querySelector('.modal .notice.bad')", 10);
	run("const f = document.querySelector('form[data-form=lookup]'); "
	    "f.address.value = '10.77.0.0/16'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .notice.lookup') && "
	    "!document.querySelector('.modal .notice.bad')", 10);
	run("const f = document.querySelector('form[data-form=lookup]'); "
	    "f.address.value = 'gateway'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .notice.bad') && document."
	    "querySelector('.modal .notice.bad').textContent.includes("
	    "'gateway is not an address')", 10);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('tr[data-if=lo0] button[data-act="
	    "if-edit]')", 20);
	run("document.querySelector('tr[data-if=lo0] button[data-act=if-edit]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-set]')", 5);
	/* Change the loopback's MTU and FIB. */
	ATF_CHECK(js_true("document.querySelector('form[data-form=if-set] "
	    "input[name=tunnelfib]').value === ''"));
	run("const f = document.querySelector('form[data-form=if-set]'); "
	    "f.mtu.value = '9000'; f.fib.value = '1'; "
	    "f.persist.checked = false; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('lo0: set'))", 20);
	ATF_CHECK(system("grep -q '^lo0 mtu 9000$' ifconfig.log") == 0);
	ATF_CHECK(system("grep -q '^lo0 fib 1$' ifconfig.log") == 0);
	/*
	 * A task that waits says what it asked and where it is: the
	 * request held back here, then the job's readings, to see each
	 * stage.
	 */
	run("window.hold = { jobs: true, poll: false }; const of3 = window."
	    "fetch; window.fetch = function (u, o) { const s = String(u); "
	    "const wait = k => new Promise(r => { const t = setInterval(() => "
	    "{ if (!window.hold[k]) { clearInterval(t); r(); } }, 50); }); "
	    "if (o && o.method === 'POST' && s.endsWith(':submit') && "
	    "window.hold.jobs) return wait('jobs').then(() => of3.call(this, "
	    "u, o)); if (/job=[0-9]+\\/read$/.test(s) && window.hold.poll) "
	    "return wait('poll').then(() => of3.call(this, u, o)); return "
	    "of3.call(this, u, o); };");
	run("document.querySelector('tr[data-if=lo0] button[data-act=if-edit]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-set]')", 5);
	run("const f = document.querySelector('form[data-form=if-set]'); "
	    "f.mtu.value = '16384'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.dock.open .pending-graph') && "
	    "document.querySelector('.pending-graph').textContent.includes("
	    "'POST /restconf/data/') && document.querySelector('.pending-graph')"
	    ".textContent.includes('waiting for the answer') && document."
	    "querySelector('.pending-graph .node.k-lib.st-incomplete')", 10);
	shot("5a-task-sent");
	run("window.hold.poll = true; window.hold.jobs = false;");
	wait_js("document.querySelector('.pending-graph') && document."
	    "querySelector('.pending-graph').textContent.includes('job #') && "
	    "document.querySelector('.pending-graph .node.k-daemon."
	    "st-incomplete') && document.querySelector('.pending-graph .node."
	    "k-api.st-ok')", 10);
	shot("5b-task-waiting");
	run("window.hold.poll = false;");
	wait_js("[...document.querySelectorAll('.dock .o-ok')].filter(t => "
	    "t.textContent.includes('lo0: set')).length >= 2", 20);
	/*
	 * A task whose request is still on its way can be given up from
	 * the list: the request is aborted and the entry ends as cancelled,
	 * its pending graph gone, instead of waiting for ever.
	 */
	run("window.hold.jobs = true;");
	run("document.querySelector('tr[data-if=lo0] button[data-act=if-edit]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-set]')", 5);
	run("const f = document.querySelector('form[data-form=if-set]'); "
	    "f.mtu.value = '1500'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.dock.open .pending-graph') && "
	    "document.querySelector('.pending-graph').textContent.includes("
	    "'waiting for the answer') && document.querySelector('.dock li."
	    "o-running button[data-act=op-cancel]')", 10);
	run("document.querySelector('.dock li.o-running button[data-act="
	    "op-cancel]').click()");
	/* The hold kept the request from going out at all: let it go,
	 * aborted as it is, so that its answer is the abort. */
	run("window.hold.jobs = false;");
	wait_js("[...document.querySelectorAll('.dock li.o-failed')].some(t => "
	    "t.textContent.includes('lo0: set')) && !document.querySelector("
	    "'.dock li.o-running') && !document.querySelector('.pending-graph')",
	    10);
	/*
	 * Answered without a job number, a task ends as failed and says
	 * so, rather than waiting to begin for ever.
	 */
	run("const of4 = window.fetch; window.fetch = function (u, o) { "
	    "const s = String(u); if (o && o.method === 'POST' && s.endsWith("
	    "':submit') && window.nojob) { window.nojob = false; return Promise."
	    "resolve(new Response('{\"arcana-jobs:output\":{\"id\":[\"0\"]}}', "
	    "{ status: 200, headers: { 'Content-Type': 'application/json' } "
	    "})); } return of4.call(this, u, o); }; window.nojob = true;");
	run("document.querySelector('tr[data-if=lo0] button[data-act=if-edit]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-set]')", 5);
	run("const f = document.querySelector('form[data-form=if-set]'); "
	    "f.mtu.value = '1500'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock li.o-failed')].filter(t "
	    "=> t.textContent.includes('lo0: set')).length >= 2 && !document."
	    "querySelector('.dock li.o-running') && !document.querySelector("
	    "'.pending-graph')", 10);
	run("document.querySelector('.dock > header').click()");

	/* Netgraph: the nodes as a graph, with the hooks that join them. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=netgraph]').click()");
	wait_js("document.querySelectorAll('.ngmap .tnode').length === 2 && "
	    "document.querySelector('.ngmap .tlink .lbl')", 20);
	ATF_CHECK(js_true("document.querySelector('.ngmap .tlink .lbl')."
	    "textContent.includes('lower')"));
	run("window.ptr = (el, type, x, y) => { const r = el."
	    "getBoundingClientRect(); (type === 'pointerdown' ? el : document)"
	    ".dispatchEvent(new PointerEvent(type, { bubbles: true, button: "
	    "0, clientX: x === undefined ? r.x + r.width / 2 : x, clientY: "
	    "y === undefined ? r.y + r.height / 2 : y })); };");
	run("const n = document.querySelector('.ngmap .tnode .box'); "
	    "ptr(n, 'pointerdown'); ptr(n, 'pointerup');");
	wait_js("document.querySelector('.ngmap .tnode.sel') && document."
	    "querySelector('.ngmap button[data-act=ng-rmhook]')", 5);
	shot("7b-netgraph");

	/* The host's own record of jobs has the start that was done. */
	run("document.querySelector('button.tab[data-arg=jails]').click()");
	run("document.querySelector('#j-db').click()");
	wait_js("document.querySelector('.jail-page')", 5);
	run("document.querySelector('.jail-page button[data-act=close-drawer]')"
	    ".click()");
	run("document.querySelector('button.tab[data-arg=jobs]').click()");
	wait_js("document.querySelector('table.jobs tr.j-done')", 10);
	shot("5-jobs");
	/* A job that is over cannot be taken back, and with none queued
	 * there is no queue to clear. */
	ATF_CHECK(js_true("!document.querySelector('table.jobs tr.j-done "
	    "button[data-act=job-cancel]')"));
	ATF_CHECK(js_true("!document.querySelector('button[data-act="
	    "jobs-clear]')"));
	/* How many jobs of pkg in jails run at once: said, and set. */
	wait_js("document.querySelector('form[data-form=jobs-lanes] "
	    "input[name=lanes]') && document.querySelector('form[data-form="
	    "jobs-lanes] input[name=lanes]').value === '4'", 10);
	run("const f = document.querySelector('form[data-form=jobs-lanes]'); "
	    "f.lanes.value = '2'; f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=jobs-lanes] "
	    "input[name=lanes]').value === '2'", 10);
	/* A jail's base by pkg: the buttons are a jail's, not the host's
	 * (no jail runs here, so only the host can be chosen). */
	run("document.querySelector('button.tab[data-arg=packages]').click()");
	wait_js("document.querySelector('button[data-act=pkg-target]')", 10);
	ATF_CHECK(js_true("!document.querySelector('button[data-act="
	    "jail-base]')"));
	run("document.querySelector('button.tab[data-arg=jobs]').click()");
}

/*
 * On a phone: nothing is wider than the screen, on any of the
 * pages, and what is pressed is large enough to press; the themes.
 */
static void
part_nettab_phone(void)
{
	char	script[2048];

	host_tabs();
	phone(true);
	{
		static const char *tabs[] = { "summary", "jails", "services",
		    "network", "packages", "sysctl", "processes", "log",
		    "jobs" };
		char name[32];
		size_t t;

		for (t = 0; t < 9; t++) {
			host_tab(tabs[t]);
			usleep(700000);
			snprintf(name, sizeof(name), "m%zu-%s", t, tabs[t]);
			shot(name);
			ATF_CHECK_MSG(js_true("document.documentElement."
			    "scrollWidth <= window.innerWidth + 1"),
			    "the %s tab is wider than a phone", tabs[t]);
			/* A table is a card for each row, each value with
			 * its column's name; none scrolls sideways. */
			ATF_CHECK_MSG(js_true("[...document.querySelectorAll("
			    "'.stage table.net')].every(t => t.classList."
			    "contains('cards') && t.scrollWidth <= t."
			    "clientWidth + 1)"), "a table of the %s tab is not "
			    "cards", tabs[t]);
		}
		host_tab("processes");
		wait_js("document.querySelector('table.procs.cards tbody tr td"
		    "[data-label=PID]')", 10);
		/* A card is titled by the command, not by its number. */
		ATF_CHECK(js_true("(() => { const tr = document.querySelector("
		    "'table.procs.cards tbody tr'), t = tr.querySelector("
		    "'td.ctitle'); return t && t.dataset.label === 'Command' && "
		    "t.getBoundingClientRect().top <= tr.querySelector("
		    "'td[data-label=PID]').getBoundingClientRect().top; })()"));
		shot("m9-processes-cards");
		/* The firewall's parts as a strip above its rules. */
		run("document.querySelector('button.tab[data-arg=firewall]')"
		    ".click()");
		wait_js("document.querySelector('.fw-strip') && getComputedStyle("
		    "document.querySelector('.fw-strip')).display === 'flex' && "
		    "document.querySelectorAll('.fw-strip button').length >= 4",
		    20);
		ATF_CHECK(js_true("document.documentElement.scrollWidth <= "
		    "window.innerWidth + 1"));
		shot("m9b-firewall");
		run("[...document.querySelectorAll('.fw-strip button')].find(b "
		    "=> b.textContent.includes('As text')).click()");
		wait_js("document.querySelector('.fw-strip button.on') && document"
		    ".querySelector('.fw-strip button.on').textContent.includes("
		    "'As text')", 10);
		run("document.querySelector('.fw-strip button').click()");
		wait_js("document.querySelector('.fw-strip button.on') && document"
		    ".querySelector('.fw-strip button.on').textContent === "
		    "'Overview'", 10);
		host_tab("processes");
		wait_js("document.querySelector('table.procs.cards')", 10);
	}
	/* The tree is one line until unfolded, and folds again when
	 * something in it is picked. */
	ATF_CHECK(js_true("getComputedStyle(document.querySelector('.tree'))"
	    ".display === 'none'"));
	run("document.querySelector('button[data-act=rail-toggle]').click()");
	wait_js("getComputedStyle(document.querySelector('.tree')).display "
	    "!== 'none'", 5);
	shot("m5a-tree");
	run("document.querySelector('.tree .titem.fleet').click()");
	wait_js("getComputedStyle(document.querySelector('.tree')).display "
	    "=== 'none' && document.querySelector('main h1').textContent "
	    "=== 'Dashboard'", 5);
	usleep(500000);
	shot("m6-fleet");
	/* Every control of the top bar can be reached: what does not fit
	 * the one row is behind its menu, which the next thing done
	 * closes. */
	ATF_CHECK(js_true("getComputedStyle(document.querySelector('.who'))"
	    ".display === 'none'"));
	run("document.querySelector('button[data-act=who-toggle]').click()");
	wait_js("getComputedStyle(document.querySelector('.who')).display "
	    "!== 'none'", 5);
	ATF_CHECK(js_true("(() => { const r = document.querySelector("
	    "'button[data-act=logout]').getBoundingClientRect(); return "
	    "r.width > 0 && r.left >= 0 && r.right <= innerWidth + 1 && "
	    "r.top >= 0 && r.bottom <= innerHeight; })()"));
	shot("m6a-menu");
	run("document.querySelector('button[data-act=who-toggle]').click()");
	wait_js("getComputedStyle(document.querySelector('.who')).display "
	    "=== 'none'", 5);
	ATF_CHECK(js_true("document.documentElement.scrollWidth <= "
	    "window.innerWidth + 1"));
	run("document.querySelector('.dock > header').click()");
	usleep(500000);
	shot("m7-activity");
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	wait_js("document.querySelector('section.setsect .themes') && "
	    "document.documentElement.scrollWidth <= window.innerWidth + 1",
	    10);
	shot("m8-settings");
	/* A theme is picked there, takes at once, and is kept. */
	run("document.querySelector('button.theme[data-arg=amber]').click()");
	wait_js("document.documentElement.dataset.theme === 'amber' && "
	    "localStorage.getItem('arc_theme') === 'amber' && "
	    "getComputedStyle(document.documentElement).getPropertyValue("
	    "'--cyan').trim() === '#ffb547'", 5);
	shot("m9-amber");
	run("document.querySelector('button.theme[data-arg=onyx]').click()");
	wait_js("document.documentElement.dataset.theme === 'onyx' && "
	    "getComputedStyle(document.documentElement).getPropertyValue("
	    "'--cyan').trim() === '#e5484d' && !getComputedStyle(document.body)"
	    ".fontFamily.startsWith('\"JetBrains')", 5);
	shot("m9a-onyx");
	run("document.querySelector('button.theme[data-arg=paper]').click()");
	wait_js("document.documentElement.dataset.theme === 'paper'", 5);
	shot("m10-paper");
	/* The other light ones: each a light ground and its own colour. */
	{
		static const char *const light[] = { "sand", "mist", "mint" };
		char	name[32];
		size_t	k;

		for (k = 0; k < 3; k++) {
			snprintf(script, sizeof(script), "document.querySelector("
			    "'button.theme[data-arg=%s]').click()", light[k]);
			run(script);
			snprintf(script, sizeof(script), "document."
			    "documentElement.dataset.theme === '%s' && "
			    "getComputedStyle(document.documentElement)."
			    "colorScheme === 'light' && /^#[ef]/.test("
			    "getComputedStyle(document.documentElement)."
			    "getPropertyValue('--bg').trim())", light[k]);
			wait_js(script, 5);
			snprintf(name, sizeof(name), "m10-%s", light[k]);
			shot(name);
		}
	}
	/* Tron, the neon one: its glow and capitals. */
	run("document.querySelector('button.theme[data-arg=tron]').click()");
	wait_js("document.documentElement.dataset.theme === 'tron' && "
	    "localStorage.getItem('arc_theme') === 'tron' && document."
	    "documentElement.classList.contains('neon') && getComputedStyle("
	    "document.documentElement).getPropertyValue('--cyan').trim() === "
	    "'#3be8ff'", 5);
	shot("m10b-tron");
	/* Graphite, the default, everywhere: none kept, no neon. */
	run("document.querySelector('button.theme[data-arg=\"\"]').click()");
	wait_js("!document.documentElement.dataset.theme && localStorage."
	    "getItem('arc_theme') === null && !document.documentElement."
	    "classList.contains('neon') && document.querySelector('button."
	    "theme[data-arg=\"\"]').classList.contains('on') && !getComputedStyle("
	    "document.body).fontFamily.startsWith('\"JetBrains')", 5);
	run("const s = document.createElement('script'); s.src = '/fx.js?again';"
	    " document.head.appendChild(s);");
	usleep(500000);
	ATF_CHECK(js_true("!document.documentElement.dataset.theme"));
	shot("m10a-phone-default");
	/* A theme kept from before Graphite was the default: moved to it
	 * once; one picked after that stays. */
	run("localStorage.setItem('arc_theme', 'tron'); localStorage."
	    "removeItem('arc_theme_v'); const s = document.createElement("
	    "'script'); s.src = '/fx.js?once'; document.head.appendChild(s);");
	usleep(500000);
	ATF_CHECK(js_true("!document.documentElement.dataset.theme && "
	    "localStorage.getItem('arc_theme') === null && localStorage."
	    "getItem('arc_theme_v') === '2'"));
	run("localStorage.setItem('arc_theme', 'paper'); const s = document."
	    "createElement('script'); s.src = '/fx.js?kept'; document.head."
	    "appendChild(s);");
	usleep(500000);
	ATF_CHECK(js_true("document.documentElement.dataset.theme === "
	    "'paper'"));
	run("localStorage.removeItem('arc_theme')");
	run("delete document.documentElement.dataset.theme");
	host_open("lab");
	phone(false);

}

static void
part_plugins_hosts(void)
{
	char		 web[MAXPATHLEN], script[2048];
	char		*token;
	FILE		*fp;
	int		 i;

	(void)web;
	(void)script;
	(void)token;
	(void)fp;
	(void)i;

	/*
	 * Two hosts with a service of the same name: an action on the one
	 * leaves the other's alone.  The second host here is the same
	 * agent, reached by another name of its socket.
	 */
	ATF_REQUIRE(symlink("jgd.sock", "jgd2.sock") == 0);
	run("document.querySelector('button[data-act=add-server]').click()");
	wait_js("document.querySelector('form[data-form=add-server]')", 5);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'lab2'; f.uri.value "
	    "= 'unix:%s/jgd2.sock'; f.requestSubmit();", cwd);
	run(script);
	wait_js("document.querySelector('.hostbar[data-server=lab2]')", 20);
	ATF_REQUIRE((fp = fopen("slow", "w")) != NULL);
	fclose(fp);
	run("document.querySelector('button.tab[data-arg=services]').click()");
	wait_js("document.querySelector('.svc[data-arg=sshd] button"
	    "[data-value=restart]')", 20);
	run("document.querySelector('.svc[data-arg=sshd] button"
	    "[data-value=restart]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.svc[data-arg=sshd] button"
	    "[disabled]')", 10);
	host_open("lab");
	click_when("button.tab[data-arg=services]", 10);
	wait_js("document.querySelector('.svc[data-arg=sshd] button"
	    "[data-value=restart]')", 20);
	ATF_CHECK_MSG(!js_true("document.querySelector('.svc[data-arg=sshd] "
	    "button[disabled]')"), "sshd on lab is held by lab2's action");
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('service sshd restart'))", 20);
	(void)unlink("slow");
	run("document.querySelector('.dock > header').click()");

	/*
	 * A jail with a network of its own: its page sends to the host's
	 * Network tab with the jail picked there, which shows that network,
	 * read through the host; a change made there is made in the jail,
	 * and kept in the jail's own rc.conf.
	 */
	jail_open("lab", "gw");
	wait_js("document.querySelector('.jail-page .jail-net button[data-act="
	    "jail-net]')", 20);
	ATF_CHECK(js_true("!document.querySelector('.jail-page table.ifaces')"));
	run("document.querySelector('.jail-net button[data-act=jail-net]')"
	    ".click()");
	wait_js("document.querySelector('button.tab[data-arg=network].on') && "
	    "document.querySelector('select[data-input=net-jail]')?.value === "
	    "'gw' && document.querySelector('table.ifaces tr[data-if=epair1b] "
	    ".chip')", 20);
	ATF_CHECK(js_true("document.querySelector('table.ifaces').textContent"
	    ".includes('10.99.0.2/24') && !document.querySelector('table.ifaces "
	    "tr[data-if=lo0]')"));
	shot("7g-vnet-jail");
	run("document.querySelector('table.ifaces tr[data-if=epair1b] button"
	    "[data-act=if-addr-add]').click()");
	wait_js("document.querySelector('form[data-form=if-address]')", 5);
	run("const f = document.querySelector('form[data-form=if-address]'); "
	    "f.address.value = '10.99.0.7/24'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('gw: "
	    "epair1b: add 10.99.0.7/24'))", 20);
	ATF_CHECK(system("grep -q '^-j 4 epair1b inet 10.99.0.7/24 alias$' "
	    "ifconfig.log && grep -q '10.99.0.7/24' jroot/etc/rc.conf && "
	    "! grep -q 10.99.0.7 rc.conf") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * An interface from the host: a new epair, made there, whose b
	 * end the jail gets; the host does it, not told to work in the
	 * jail.  And one the jail has, taken back to the host.
	 */
	run("document.querySelector('button[data-act=if-vnet-give]').click()");
	wait_js("document.querySelector('form[data-form=if-vnet] input[name="
	    "persist]')", 5);
	shot("7h-vnet-give");
	run("document.querySelector('form[data-form=if-vnet]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('give epair to gw'))", 20);
	for (i = 0; i < 100 && system("grep -q '^epair create$' ifconfig.log")
	    != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^epair create$' ifconfig.log && ! grep -q "
	    "'^-j 4 epair create' ifconfig.log") == 0);
	wait_js("document.querySelector('table.ifaces tr[data-if=epair1b] "
	    "button[data-act=if-vnet-back]')", 20);
	run("document.querySelector('table.ifaces tr[data-if=epair1b] button"
	    "[data-act=if-vnet-back]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('take epair1b back from gw'))", 20);
	ATF_CHECK(system("grep -q '^epair1b -vnet 4$' ifconfig.log") == 0);
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]')", 20);
	/* Its routes, by the host's netstat told which jail. */
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=routes]').click()");
	wait_js("document.querySelector('button[data-act=route-add]') && "
	    "document.querySelector('select[data-input=net-jail]')?.value === "
	    "'gw'", 10);
	/* And the host's again, picked there; gw runs, so the picker
	 * stays, on the host. */
	run("const p = document.querySelector('select[data-input=net-jail]'); "
	    "p.value = ''; p.dispatchEvent(new Event('input', {bubbles: "
	    "true}));");
	wait_js("document.querySelector('select[data-input=net-jail]')?.value "
	    "=== '' && document.querySelector('button[data-act=route-add]')",
	    10);
	host_tabs();
}

/*
 * WireGuard, in a host's network tab: an interface without a key
 * is given one, made on the host, and then a peer.
 */
static void
part_plugins_wg(void)
{
	int	i;

	host_tabs();
	/*
	 * A plugin not installed: its tab is there still, and says what
	 * to install, with a button that installs it by pkg(8).  Put back,
	 * the tab comes alive once the job is done.
	 */
	ATF_REQUIRE(rename("fake-swanctl", "fake-swanctl.off") == 0);
	/* The host summary refresh reads the host's installed plugins. */
	click_when("button[data-act=refresh]", 10);
	click_when("nav.tabs:not(.sub) button.tab[data-arg=network]", 10);
	wait_js("document.querySelector('button.tab.plugin.missing[data-arg="
	    "\"network/strongswan\"]')", 20);
	host_tab("strongswan");
	wait_js("document.querySelector('.plugin-missing button[data-act="
	    "plugin-install][data-arg=strongswan]')", 10);
	ATF_CHECK(js_true("document.querySelector('.plugin-missing')."
	    "textContent.includes('Click the button to install it') && "
	    "document.querySelector('.plugin-missing').textContent.includes("
	    "'swanctl(8)')"));
	shot("4p-plugin-missing");
	ATF_REQUIRE(rename("fake-swanctl.off", "fake-swanctl") == 0);
	run("document.querySelector('.plugin-missing button[data-act="
	    "plugin-install]').click()");
	run("const q = document.querySelector('button[data-act=queue-run]'); "
	    "if (q) q.click();");
	for (i = 0; i < 100 && system("grep -q 'install.*strongswan' pkg.log "
	    "2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 100, "no pkg install strongswan");
	wait_js("!document.querySelector('button.tab.plugin.missing') && "
	    "!document.querySelector('.plugin-missing')", 20);

	/* BIRD and IPsec are plugins, installed on the host: each a tab
	 * of its own, not among what the Network tab has of the base
	 * system.  WireGuard is the base system's: a view of Network,
	 * after Netgraph, and no tab of its own. */
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	ATF_CHECK(js_true("!document.querySelector('button.tab.plugin"
	    "[data-arg=wireguard]') && !document.querySelector('button"
	    "[data-act=net-kind][data-arg=bird]') && document.querySelector("
	    "'button.tab.plugin[data-arg=\"network/bird\"]') && "
	    "document.querySelector("
	    "'button[data-act=net-kind][data-arg=netgraph] + button[data-act="
	    "net-kind][data-arg=wireguard]')"));
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=wireguard]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=wireguard].on') && document.querySelector("
	    "'button.tab[data-arg=network].on')", 10);
	wait_js("document.querySelector('.pane.wg button[data-act=wg-init]')",
	    20);
	ATF_CHECK(js_true("document.querySelector('.pane.wg').textContent."
	    "includes('no key yet')"));
	run("document.querySelector('.pane.wg button[data-act=wg-init]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=wg-init]')", 5);
	run("const f = document.querySelector('form[data-form=wg-init]'); "
	    "f.port.value = '51820'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.pane.wg code.key') && document."
	    "querySelector('.pane.wg code.key').textContent.startsWith('HIgo')",
	    20);
	run("document.querySelector('.pane.wg button[data-act=wg-peer-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=wg-peer]')", 5);
	run("const f = document.querySelector('form[data-form=wg-peer]'); "
	    "f.peer.value = 'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg='; "
	    "f.endpoint.value = '192.0.2.9:51820'; f.allowed.value = "
	    "'10.9.9.2/32, fd00::2/128'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.pane.wg button[data-act=wg-unpeer]')",
	    20);
	ATF_CHECK(system("grep -q '^set wg0 peer xTIBA5rboUvnH4htodjb6e697QjLER"
	    "t1NAB4mZqp8Dg= endpoint 192.0.2.9:51820 allowed-ips 10.9.9.2/32,"
	    "fd00::2/128$' wg.log") == 0);
	/* The peer's whole key, to read and copy; and the peer changed: its
	 * form filled with what it has, the key that names it fixed. */
	ATF_CHECK(js_true("[...document.querySelectorAll('table.wgpeers "
	    "code.key')].some(c => c.textContent === 'xTIBA5rboUvnH4htodjb6e697"
	    "QjLERt1NAB4mZqp8Dg=') && document.querySelector('table.wgpeers "
	    "button.copy[data-copy]')"));
	run("document.querySelector('.pane.wg button[data-act=wg-peer-edit]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=wg-peer]')", 5);
	run("window.wf = document.querySelector('form[data-form=wg-peer]');");
	ATF_CHECK(js_true("wf.peer.readOnly && wf.peer.value === "
	    "'xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=' && wf.endpoint."
	    "value === '192.0.2.9:51820' && wf.allowed.value === "
	    "'10.9.9.2/32'"));
	run("const f = document.querySelector('form[data-form=wg-peer]'); "
	    "f.keepalive.value = '25'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'persistent-keepalive 25$' "
	    "wg.log") != 0; i++)
		usleep(100000);
	/* What it has now (the stand-in keeps 10.9.9.2/32), with the
	 * keepalive. */
	ATF_CHECK(system("grep -q '^set wg0 peer xTIBA5rboUvnH4htodjb6e697QjLER"
	    "t1NAB4mZqp8Dg= endpoint 192.0.2.9:51820 allowed-ips 10.9.9.2/32 "
	    "persistent-keepalive 25$' wg.log") == 0);
	/* A client: the form offers the next address after the peers', the
	 * host and the port, everything through the tunnel; made, its
	 * configuration is shown once with its QR code, the private key in
	 * it, the host's peer its public half. */
	run("document.querySelector('.pane.wg button[data-act=wg-client-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=wg-client]')", 5);
	run("window.wf = document.querySelector('form[data-form=wg-client]');");
	ATF_CHECK(js_true("wf.address.value === '10.9.9.3/32' && wf.endpoint"
	    ".value.endsWith(':51820') && wf.allowed.value === '0.0.0.0/0, ::/0' "
	    "&& wf.keepalive.value === '25'"));
	run("wf.name.value = 'phone'; wf.dns.value = '10.9.9.1'; "
	    "wf.persist.checked = false; wf.requestSubmit();");
	wait_js("document.querySelector('form[data-form=wg-conf] pre.wg-conf') "
	    "&& document.querySelector('form[data-form=wg-conf] svg')", 10);
	run("window.wc = document.querySelector('pre.wg-conf').textContent;");
	ATF_CHECK(js_true("/^\\[Interface\\]\\nPrivateKey = [A-Za-z0-9+\\/]{43}"
	    "=\\nAddress = 10\\.9\\.9\\.3\\/32\\nDNS = 10\\.9\\.9\\.1\\n\\n"
	    "\\[Peer\\]\\nPublicKey = HIgo/.test(wc) && wc.includes('AllowedIPs = "
	    "0.0.0.0/0, ::/0') && wc.includes('PersistentKeepalive = 25') && "
	    "document.querySelector('form[data-form=wg-conf] a[download="
	    "\"phone.conf\"]') !== null"));
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && system("grep -q 'allowed-ips 10.9.9.3/32$' "
	    "wg.log") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -Eq '^set wg0 peer [A-Za-z0-9+/]{43}= "
	    "allowed-ips 10.9.9.3/32 preshared-key .*/\\.wg0\\.psk\\.[0-9a-f]{8}$' "
	    "wg.log") == 0);
	ATF_CHECK(js_true("/\\nPresharedKey = [A-Za-z0-9+\\/]{43}=\\nEndpoint = "
	    "/.test(wc)"));
	shot("7c-wireguard-client");
	run("document.querySelector('.modal button[data-act=close]').click()");
	/* A new key for a client: its address kept, the new peer in and
	 * then the old one out. */
	run("window.rk = document.querySelector('table.wgpeers button"
	    "[data-act=wg-rekey]').dataset.value; document.querySelector("
	    "'table.wgpeers button[data-act=wg-rekey]').click()");
	wait_js("document.querySelector('form[data-form=wg-client]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=wg-client] "
	    "h2').textContent.startsWith('A new key for a client') && "
	    "document.querySelector('form[data-form=wg-client]').address.value "
	    "=== '10.9.9.2/32'"));
	run("const f = document.querySelector('form[data-form=wg-client]'); "
	    "f.name.value = 'laptop'; f.persist.checked = false; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=wg-conf] pre.wg-conf')",
	    10);
	click_when("button[data-act=queue-run]", 5);
	{
		ucl_object_t	*rk = js("return window.rk;");
		char		 cmd[300];

		ATF_REQUIRE(rk != NULL && ucl_object_tostring(rk) != NULL);
		snprintf(cmd, sizeof(cmd), "grep -n '' wg.log | grep -A3 "
		    "'allowed-ips 10.9.9.2/32 preshared-key' | grep -qF 'peer %s "
		    "remove'", ucl_object_tostring(rk));
		for (i = 0; i < 100 && system(cmd) != 0; i++)
			usleep(100000);
		ATF_CHECK_MSG(system(cmd) == 0, "the old peer %s was not taken "
		    "away after the new one came", ucl_object_tostring(rk));
		ucl_object_unref(rk);
	}
	/* The stand-in keeps one peer, which went with the old key: the
	 * peer of before, back, for what follows. */
	ATF_REQUIRE(system("printf 'wg0\\txTIBA5rboUvnH4htodjb6e697QjLERt1NAB4"
	    "mZqp8Dg=\\t(none)\\t192.0.2.9:51820\\t10.9.9.2/32\\t0\\t0\\t0\\t0"
	    "\\n' > wg.peers.wg0") == 0);
	run("document.querySelector('.modal button[data-act=close]').click()");
	run("document.querySelector('.dock > header').click()");
	shot("7c-wireguard");
}

/*
 * IPsec, strongSwan: the host makes its key, whose public half is
 * shown; a connection is made with the form, IKEv2, and its SA is
 * there.
 */
static void
part_plugins_ipsec(void)
{
	int	i;

	host_tabs();
	host_tab("strongswan");
	wait_js("document.querySelector('.pane.ipsec button[data-act="
	    "ipsec-init]')", 20);
	ATF_CHECK(js_true("document.querySelector('.pane.ipsec').textContent."
	    "includes('no key yet')"));
	run("document.querySelector('.pane.ipsec button[data-act=ipsec-init]')"
	    ".click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.pane.ipsec code.key.pub')", 20);
	run("window.pub = document.querySelector('.pane.ipsec code.key.pub')"
	    ".textContent; document.querySelector('.pane.ipsec button"
	    "[data-act=ipsec-conn-add]').click()");
	wait_js("document.querySelector('form[data-form=ipsec-conn]')", 5);
	/* A reqid is an interface's: tunnel mode only. */
	run("const f = document.querySelector('form[data-form=ipsec-conn]'); "
	    "f.conn.value = 'to-lab2'; f.local.value = '192.0.2.1'; "
	    "f.remote.value = '192.0.2.2'; f.mode.value = 'transport'; "
	    "f.pubkey.value = '-----BEGIN PUBLIC KEY-----\\n' + window.pub + "
	    "'\\n-----END PUBLIC KEY-----'; f.local_ts.value = "
	    "'192.0.2.1[gre]'; f.remote_ts.value = '192.0.2.2[gre]'; "
	    "f.reqid.value = '7'; f.start.value = 'start'; f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=ipsec-conn]') && "
	    "document.querySelector('.modal').textContent.includes('tunnel "
	    "mode')", 5);
	shot("7d-ipsec-form");
	phone(true);
	usleep(500000);
	shot("m7d-ipsec-form");
	run("document.querySelector('.modal > form').scrollTop = 1e6;");
	shot("m7d-ipsec-form-end");
	phone(false);
	run("const f = document.querySelector('form[data-form=ipsec-conn]'); "
	    "f.reqid.value = ''; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.ipsec tbody tr.up') && "
	    "document.querySelector('table.ipsec').textContent.includes("
	    "'TRANSPORT')", 20);
	ATF_CHECK(system("grep -q 'version = 2' "
	    "swanctl/conf.d/arcana-to-lab2.conf && grep -q "
	    "'local_ts = 192.0.2.1\\[gre\\]' swanctl/conf.d/arcana-to-lab2.conf "
	    "&& grep -q 'start_action = start' "
	    "swanctl/conf.d/arcana-to-lab2.conf") == 0);
	run("document.querySelector('.dock > header').click()");
	shot("7e-ipsec");
	/* The certificates in swanctl's x509 and x509ca are listed, and a
	 * peer may be known by one; a child of the connection's own,
	 * added and taken away. */
	ATF_CHECK(js_true("[...document.querySelectorAll('table.ipsec-certs "
	    "tbody tr')].some(r => r.textContent.includes('edge-b.pem') && "
	    "r.textContent.includes('CN=edge-b.example')) && [...document."
	    "querySelectorAll('table.ipsec-certs tbody tr')].some(r => r."
	    "textContent.includes('lab-ca.pem') && r.textContent.includes("
	    "'CA'))"));
	/* Until when: a date, and the days left when few. */
	ATF_CHECK(js_true("[...document.querySelectorAll('table.ipsec-certs "
	    "tbody tr')].every(r => /\\d{4}-\\d{2}-\\d{2}/.test(r.lastElementChild"
	    ".textContent) && r.lastElementChild.textContent.includes('in ') "
	    "&& r.lastElementChild.querySelector('.warn'))"));
	shot("7e-ipsec-certs");
	run("document.querySelector('table.ipsec button[data-act="
	    "ipsec-child-add]').click()");
	wait_js("document.querySelector('form[data-form=ipsec-child] "
	    "input[name=child]')", 5);
	run("const f = document.querySelector('form[data-form=ipsec-child]'); "
	    "f.child.value = 'lan'; f.local_ts.value = '10.1.0.0/24'; "
	    "f.remote_ts.value = '10.2.0.0/24'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q 'local_ts = 10.1.0.0/24' "
	    "swanctl/conf.d/arcana-to-lab2.conf 2>/dev/null") != 0; i++)
		usleep(50000);
	if (i == 200) {
		show("arcana-agent.out");
		atf_tc_fail("the child lan was not written");
	}
	wait_js("[...document.querySelectorAll('table.ipsec td .child')].some("
	    "c => c.textContent.includes('lan') && c.textContent.includes("
	    "'TUNNEL'))", 20);
	shot("7e-ipsec-child");
	run("[...document.querySelectorAll('table.ipsec td .child')].find(c => "
	    "c.textContent.includes('lan')).querySelector('button[data-act="
	    "ipsec-unchild]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("![...document.querySelectorAll('table.ipsec td .child')]."
	    "some(c => c.textContent.includes('lan'))", 20);
	/* The form offers the certificate and the CA as ways to know the
	 * peer. */
	run("document.querySelector('button[data-act=ipsec-conn-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=ipsec-conn] "
	    "select[name=auth] option[value=cert]') && document.querySelector("
	    "'form[data-form=ipsec-conn] select[name=auth] option[value=ca]')",
	    5);
	run("const s = document.querySelector('form[data-form=ipsec-conn] "
	    "select[name=auth]'); s.value = 'cert'; s.dispatchEvent(new "
	    "Event('input', { bubbles: true }));");
	wait_js("document.querySelector('form[data-form=ipsec-conn] "
	    "select[name=remote_cert] option[value=\"edge-b.pem\"]')", 5);
	shot("7e-ipsec-by-certificate");
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);
	run("document.querySelector('table.ipsec button[data-act="
	    "ipsec-unconn]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("!document.querySelector('table.ipsec')", 20);
}

/*
 * BIRD: its protocols, one of them reloaded; its neighbours, its
 * routes, its configuration changed by parts and by forms.
 */
static void
part_plugins_bird(void)
{

	host_tabs();
	host_tab("bird");
	wait_js("document.querySelectorAll('table.bird tbody tr').length === 4",
	    20);
	ATF_CHECK(js_true("document.querySelector('.pane.bird').textContent."
	    "includes('Router ID is 192.0.2.1')"));
	/* BFD: each session, up or not. */
	ATF_CHECK(js_true("document.querySelector('table.bfd tbody tr.up') && "
	    "document.querySelector('table.bfd').textContent.includes("
	    "'fe80::2')"));
	run("[...document.querySelectorAll('table.bird button[data-act="
	    "bird-verb][data-arg=reload]')].find(b => b.dataset.value === "
	    "'bgp_core').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('bird reload bgp_core'))", 20);
	ATF_CHECK(system("grep -q '^reload bgp_core$' birdc.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * Its neighbours drawn around it: two BGP ones, an OSPF one, an
	 * RPKI cache.  And the parts of its configuration, once read.
	 */
	wait_js("document.querySelectorAll('.birdmap .tnode.peer').length === 4 "
	    "&& document.querySelector('.birdmap .tnode.peer.ospf') && "
	    "document.querySelector('.birdmap .tnode.peer.rpki')", 10);
	wait_js("[...document.querySelectorAll('.conf-grid ul.blocks li b')]"
	    ".some(b => b.textContent === 'bgp_in') && [...document."
	    "querySelectorAll('.conf-grid ul.blocks li')].some(l => "
	    "l.textContent.includes('CUSTOMERS') && l.textContent.includes("
	    "'communities')) && [...document.querySelectorAll('.conf-grid "
	    "ul.blocks li')].some(l => l.textContent.includes('BLACKHOLE_LC') "
	    "&& l.textContent.includes('large communities'))", 20);
	shot("7d-bird");
	/*
	 * BIRD's routes: asked for by an address, with what they carry;
	 * the one in use marked, the other shown beside it.
	 */
	run("const f = document.querySelector('form[data-form=bird-routes]'); "
	    "f.q.value = '10.1.2.3'; f.all.checked = true; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.broutes tbody tr.best')."
	    "length === 1 && document.querySelectorAll('table.broutes tbody "
	    "tr.other').length === 1", 20);
	ATF_CHECK(js_true("document.querySelector('table.broutes').textContent"
	    ".includes('10.1.0.0/16') && document.querySelector('table.broutes "
	    "tr.attrs').textContent.includes('BGP.large_community: (65001, 1, "
	    "100)') && document.querySelector('table.broutes').textContent"
	    ".includes('198.51.100.7')"));
	ATF_CHECK(system("grep -q '^-r show route for 10.1.2.3 all$' birdc.log")
	    == 0);
	shot("7d-bird-routes");
	/* A table that is the whole Internet is counted, not carried. */
	run("const f = document.querySelector('form[data-form=bird-routes]'); "
	    "f.q.value = ''; f.all.checked = false; f.proto.value = 'bgp_core'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form.bird-routes + .notice.bad') && "
	    "document.querySelector('form.bird-routes + .notice.bad')."
	    "textContent.includes('845233 routes')", 20);
	/*
	 * A change to the configuration is made in safe mode unless that
	 * is turned off: the steps here follow each other faster than a
	 * change is confirmed, so it is off until its own step below.
	 */
	run("document.querySelector('button[data-act=bird-safe]').click()");
	wait_js("document.querySelector('button[data-act=bird-safe]')."
	    "textContent.includes('off')", 5);
	/* A neighbour picked opens in a box: what the daemon says of it,
	 * and the part of the configuration that makes it. */
	run("document.querySelector('.birdmap .tnode.peer.bgp').dispatchEvent("
	    "new MouseEvent('click', { bubbles: true }))");
	wait_js("document.querySelector('form[data-form=bird-block] textarea') "
	    "&& document.querySelector('form[data-form=bird-block] textarea')"
	    ".value.includes('neighbor 192.0.2.1 as 65001')", 5);
	ATF_CHECK(js_true("document.querySelector('.modal dl.kv').textContent"
	    ".includes('65001') && document.querySelector('.modal table.net')"
	    ".textContent.includes('bgp_out')"));
	/* Of each channel its family and its routes' counts, the best of
	 * them (preferred) among them; our AS beside the neighbour's. */
	ATF_CHECK(js_true("(() => { const r = document.querySelector('.modal "
	    "table.bird-chan tbody tr'); return r && r.children[1].textContent "
	    "=== 'ipv4-unicast' && r.children[6].textContent === '845233' && "
	    "r.children[7].textContent === '12' && r.children[8].textContent "
	    "=== '400000'; })() && document.querySelector('.modal dl.kv')"
	    ".textContent.includes('Local AS65000')"));
	shot("7e-bird-neighbour");
	run("const t = document.querySelector('form[data-form=bird-block] "
	    "textarea'); t.value = t.value.replace('Core uplink', 'Core uplink, "
	    "east'); t.form.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('BIRD has its new configuration')) && "
	    "!document.querySelector('.modal')", 20);
	ATF_CHECK(system("grep -q 'description \"Core uplink, east\";' "
	    "bird/bird.conf && grep -q '^configure$' birdc.log && grep -q "
	    "'filter bgp_in' bird/bird.conf") == 0);
	/* What bird refuses does not stay, and what was typed is kept. */
	run("[...document.querySelectorAll('.conf-grid ul.blocks li')].find("
	    "l => l.querySelector('b').textContent === 'bgp_in').click()");
	wait_js("document.querySelector('form[data-form=bird-block] textarea')",
	    5);
	run("const t = document.querySelector('form[data-form=bird-block] "
	    "textarea'); t.value = 'filter bgp_in {\\n\\tBROKEN\\n}'; "
	    "t.form.requestSubmit();");
	wait_js("document.querySelector('.modal .err') && document."
	    "querySelector('.modal .err').textContent.includes('syntax error')",
	    20);
	ATF_CHECK(js_true("document.querySelector('form[data-form=bird-block] "
	    "textarea').value.includes('BROKEN')"));
	ATF_CHECK(system("grep -q BROKEN bird/bird.conf") != 0);
	run("document.querySelector('.modal button[data-act=close]').click()");
	/* A community set, as a list: an entry more. */
	run("[...document.querySelectorAll('.conf-grid ul.blocks li')].find("
	    "l => l.querySelector('b').textContent === 'CUSTOMERS').click()");
	wait_js("document.querySelector('form[data-form=bird-set] textarea') "
	    "&& document.querySelector('form[data-form=bird-set] textarea')"
	    ".value === '(65000,100)\\n(65000,200)'", 5);
	shot("7f-bird-communities");
	run("const t = document.querySelector('form[data-form=bird-set] "
	    "textarea'); t.value += '\\n(65000, 300..399)'; "
	    "t.form.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.conf-grid ul.blocks li')].some(l => "
	    "l.textContent.includes('300..399'))", 20);
	ATF_CHECK(system("grep -q '(65000, 300..399)' bird/bird.conf && "
	    "grep -q '^define CUSTOMERS = \\[$' bird/bird.conf") == 0);
	/* A set with comments in it is communities all the same, each
	 * comment kept on its entry's line and written back after the
	 * entry's comma. */
	ATF_CHECK(js_true("[...document.querySelectorAll('.conf-grid ul.blocks "
	    "li')].some(l => l.querySelector('b').textContent === 'PEERS' && "
	    "l.querySelector('.dim').textContent === 'communities')"));
	run("[...document.querySelectorAll('.conf-grid ul.blocks li')].find("
	    "l => l.querySelector('b').textContent === 'PEERS').click()");
	wait_js("document.querySelector('form[data-form=bird-set] textarea') "
	    "&& document.querySelector('form[data-form=bird-set] textarea')"
	    ".value === '# the exchange\\n(65000,300) # ix-a\\n(65000,301) "
	    "/* ix-b */'", 5);
	run("const t = document.querySelector('form[data-form=bird-set] "
	    "textarea'); t.value += '\\n(65000,302)'; t.form.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.conf-grid ul.blocks li')].some(l => "
	    "l.textContent.includes('(65000,302)'))", 20);
	ATF_CHECK(system("grep -q '^\t# the exchange$' bird/bird.conf && "
	    "grep -q '^\t(65000,300), # ix-a$' bird/bird.conf && grep -q "
	    "'^\t(65000,301), /\\* ix-b \\*/$' bird/bird.conf && grep -q "
	    "'^\t(65000,302)$' bird/bird.conf") == 0);
	/* A set of large communities, new. */
	run("document.querySelector('button[data-act=bird-new][data-arg=lset]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-set]')", 5);
	run("const f = document.querySelector('form[data-form=bird-set]'); "
	    "f.name.value = 'PEERS_LC'; f.text.value = '(65000, 1, *)'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.conf-grid ul.blocks li')].some(l => "
	    "l.textContent.includes('PEERS_LC'))", 20);
	/* An RPKI cache: its tables, its protocol, and the function that
	 * filters ask. */
	run("document.querySelector('button[data-act=bird-new][data-arg=rpki]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-rpki]')", 5);
	run("const f = document.querySelector('form[data-form=bird-rpki]'); "
	    "f.host.value = '192.0.2.81'; f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('.conf-grid ul.blocks li b')].some(b => "
	    "b.textContent === 'rpki_invalid')", 20);
	ATF_CHECK(system("grep -q 'remote \"192.0.2.81\" port 3323;' "
	    "bird/bird.conf && grep -q '^roa6 table r6;$' bird/bird.conf && "
	    "test \"$(grep -c '^roa4 table r4;$' bird/bird.conf)\" = 1 && "
	    "grep -q 'protocol rpki rpki2' bird/bird.conf && grep -q "
	    "'define PEERS_LC' bird/bird.conf") == 0);
	/*
	 * A neighbour's filter is chosen from the filters there are, and
	 * written into its part of the configuration.  In safe mode BIRD
	 * is told to take the change back by itself, and the page, still
	 * reaching the host a while after, says that it stays.
	 */
	run("document.querySelector('button[data-act=bird-safe]').click()");
	wait_js("document.querySelector('button[data-act=bird-safe]')."
	    "textContent.includes('on')", 5);
	run("document.querySelector('.birdmap .tnode.peer.bgp').dispatchEvent("
	    "new MouseEvent('click', { bubbles: true }))");
	wait_js("document.querySelector('form[data-form=bird-block] select"
	    "[name=export_ipv4]')", 10);
	ATF_CHECK(js_true("[...document.querySelector('select[name=import_ipv4]"
	    "').options].map(o => o.value).join('|') === '|all|none|filter "
	    "bgp_out'"));
	shot("7f-bird-filter-list");
	run("const f = document.querySelector('form[data-form=bird-block]'); "
	    "f.export_ipv4.value = 'none'; f.import_ipv4.value = 'filter "
	    "bgp_out'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('takes it back by itself unless it is "
	    "confirmed in time'))", 20);
	ATF_CHECK(system("grep -q '^\t\timport filter bgp_out;$' bird/bird.conf "
	    "&& grep -q '^\t\texport none;$' bird/bird.conf && ! grep -q "
	    "'export filter bgp_out' bird/bird.conf && grep -q '^configure "
	    "timeout 65$' birdc.log") == 0);
	/* Kept only when told so: the seconds left shown, then Confirm. */
	wait_js("document.querySelector('.notice button[data-act=bird-confirm]') && "
	    "/takes it back by itself in [0-9]+ s/.test(document.querySelector("
	    "'.notice button[data-act=bird-confirm]').closest('.notice').textContent)", 10);
	shot("7g-bird-confirm");
	run("document.querySelector('.notice button[data-act=bird-confirm]').click()");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('BIRD keeps its new configuration'))", 30);
	/* The commit confirmed, BIRD is told so in a moment. */
	ATF_CHECK(system("for i in $(seq 1 40); do grep -q '^configure "
	    "confirm$' birdc.log && break; sleep 0.1; done; grep -q "
	    "'^configure confirm$' birdc.log") == 0);
	/*
	 * BGP, OSPF and BFD each a tab of the host's BIRD, with a form: a
	 * protocol made, one changed, and one the form cannot show left
	 * to be changed as text.  Out of safe mode, to save one after the
	 * other.
	 */
	run("document.querySelector('button[data-act=bird-safe]').click()");
	wait_js("document.querySelector('button[data-act=bird-safe]')."
	    "textContent.includes('off')", 5);
	run("document.querySelector('button[data-act=bird-sub][data-arg=\"1\"]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.bird-bgp tbody tr').length === "
	    "2 && [...document.querySelectorAll('table.bird-bgp tbody tr')]"
	    ".some(r => r.textContent.includes('bgp_edge') && r.textContent."
	    "includes('as text')) && [...document.querySelectorAll("
	    "'table.bird-bgp tbody tr')].some(r => r.textContent.includes("
	    "'192.0.2.1 AS65001'))", 10);
	run("document.querySelector('button[data-act=bird-pnew][data-arg=bgp]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-pform] "
	    "input[name=nbr]')", 5);
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.elements.name.value = 'transit1'; f.nbr.value = '203.0.113.9'; "
	    "f.nas.value = '70000000000'; f.las.value = '65000'; f.requestSubmit();");
	wait_js("document.querySelector('.modal .err') && document."
	    "querySelector('.modal .err').textContent.includes('AS is a number')", 5);
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.nas.value = '64500'; f.bfd.value = 'on'; f.imp0.value = "
	    "'filter bgp_in'; f.ch1.checked = true; f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('table.bird-bgp tbody tr')].some(r => r."
	    "textContent.includes('transit1'))", 20);
	ATF_CHECK(system("grep -q '^protocol bgp transit1 {$' bird/bird.conf "
	    "&& grep -q '^\tneighbor 203.0.113.9 as 64500;$' bird/bird.conf && "
	    "grep -q '^\tbfd on;$' bird/bird.conf && grep -q '^\t\timport "
	    "filter bgp_in;$' bird/bird.conf && grep -q '^\tipv6 {$' "
	    "bird/bird.conf") == 0);
	/* One from a template: what it leaves empty, the template says. */
	run("document.querySelector('button[data-act=bird-pnew][data-arg=bgp]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-pform] "
	    "select[name=tmpl] option[value=ibgp_t]')", 5);
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.elements.name.value = 'core2'; f.tmpl.value = 'ibgp_t'; "
	    "f.nbr.value = '2001:db8::7'; f.ch0.checked = false; "
	    "f.efa.value = 'off'; f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('table.bird-bgp tbody tr')].some(r => r."
	    "textContent.includes('ibgp_t · '))", 20);
	ATF_CHECK(system("grep -q '^protocol bgp core2 from ibgp_t {$' "
	    "bird/bird.conf && grep -q '^\tneighbor 2001:db8::7;$' bird/bird.conf "
	    "&& grep -q '^\tenforce first as off;$' bird/bird.conf && ! grep -A4 "
	    "'^protocol bgp core2' bird/bird.conf | grep -q 'local as'") == 0);
	shot("7g-bird-bgp-tab");
	/* One there already, read into the form and changed. */
	run("[...document.querySelectorAll('table.bird-bgp tbody tr')].find(r "
	    "=> r.dataset.arg === 'bgp_core').click()");
	wait_js("document.querySelector('form[data-form=bird-pform] "
	    "input[name=nbr]') && document.querySelector('form[data-form="
	    "bird-pform]').nbr.value === '192.0.2.1' && document.querySelector("
	    "'form[data-form=bird-pform]').las.value === 'MY_AS' && document."
	    "querySelector('form[data-form=bird-pform]').desc.value === 'Core "
	    "uplink, east' && document.querySelector('form[data-form=bird-pform]')"
	    ".imp0.value === 'filter bgp_out' && document.querySelector("
	    "'form[data-form=bird-pform]').notes.value.includes('the old "
	    "uplink: 192.0.2.9')", 5);
	shot("7g-bird-bgp-form");
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.nas.value = '65011'; f.requestSubmit();");
	wait_js("!document.querySelector('.modal')", 20);
	ATF_CHECK(system("grep -q '^\tneighbor 192.0.2.1 as 65011;$' "
	    "bird/bird.conf && grep -q '^\tlocal as MY_AS;$' bird/bird.conf && "
	    "grep -q '^\t# the old uplink: 192.0.2.9$' bird/bird.conf && "
	    "grep -q '^\tdescription \"Core uplink, east\";$' bird/bird.conf") == 0);
	/* What the form cannot show is changed as text. */
	run("[...document.querySelectorAll('table.bird-bgp tbody tr')].find(r "
	    "=> r.dataset.arg === 'bgp_edge').click()");
	wait_js("document.querySelector('.modal button[data-act=bird-astext]')",
	    5);
	run("document.querySelector('.modal button[data-act=bird-astext]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-block] textarea')"
	    " && document.querySelector('form[data-form=bird-block] textarea')"
	    ".value.includes('198.51.100.7')", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);
	/* OSPF: an instance on an interface; its neighbour as BIRD has it. */
	run("document.querySelector('button[data-act=bird-sub][data-arg=\"2\"]')"
	    ".click()");
	wait_js("document.querySelector('table.bird-ospfn tbody tr') && "
	    "document.querySelector('table.bird-ospfn').textContent.includes("
	    "'Full/PtP')", 10);
	run("document.querySelector('button[data-act=bird-pnew][data-arg=ospf]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-pform] "
	    "input[name=if0]')", 5);
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.elements.name.value = 'ospf1'; f.if0.value = 'gif0'; f.cost0.value "
	    "= '10'; f.if1.value = '-gif9, gif*'; f.type0.value = 'ptp'; f.bfd0.checked = true; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('table.bird-ospf tbody tr')].some(r => r."
	    "textContent.includes('area 0'))", 20);
	ATF_CHECK(system("grep -q '^protocol ospf v2 ospf1 {$' bird/bird.conf "
	    "&& grep -q '^\t\tinterface \"gif0\" {$' bird/bird.conf && grep -q "
	    "'^\t\t\ttype ptp;$' bird/bird.conf && grep -q '^\t\t\tbfd on;$' "
	    "bird/bird.conf && grep -q '^\t\tinterface -\"gif9\", \"gif\\*\";$' "
	    "bird/bird.conf") == 0);
	shot("7g-bird-ospf-tab");
	/* BFD: the interface's times and a neighbour of its own. */
	run("document.querySelector('button[data-act=bird-sub][data-arg=\"3\"]')"
	    ".click()");
	wait_js("document.querySelector('table.bird-bfdn tbody tr') && "
	    "document.querySelector('table.bird-bfdn').textContent.includes("
	    "'fe80::2')", 10);
	run("document.querySelector('button[data-act=bird-pnew][data-arg=bfd]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=bird-pform] "
	    "input[name=rx0]')", 5);
	run("const f = document.querySelector('form[data-form=bird-pform]'); "
	    "f.elements.name.value = 'bfd1'; f.if0.value = 'gif0'; f.rx0.value = "
	    "'200'; f.tx0.value = '200'; f.mult0.value = '5'; f.nb0.value = "
	    "'10.255.0.2'; f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && document.querySelector("
	    "'table.bird-bfd tbody tr')", 20);
	ATF_CHECK(system("grep -q '^protocol bfd bfd1 {$' bird/bird.conf && "
	    "grep -q '^\t\tinterval 200 ms;$' bird/bird.conf && grep -q "
	    "'^\tneighbor 10.255.0.2;$' bird/bird.conf") == 0);
	run("document.querySelector('button[data-act=bird-sub][data-arg=\"0\"]')"
	    ".click()");
	wait_js("document.querySelector('table.bird')", 5);
	run("document.querySelector('button[data-act=bird-safe]').click()");
	wait_js("document.querySelector('button[data-act=bird-safe]')."
	    "textContent.includes('on')", 5);
	/* Routes a neighbour sent, from its box. */
	run("[...document.querySelectorAll('table.bird tbody tr')].find(r => "
	    "r.textContent.includes('bgp_edge')).click()");
	wait_js("document.querySelector('.modal button[data-act=bird-routes-of]"
	    "')", 10);
	run("document.querySelector('.modal button[data-act=bird-routes-of]"
	    "[data-arg=protocol]').click()");
	wait_js("!document.querySelector('.modal') && document.querySelector("
	    "'table.broutes tbody tr.best')", 20);
	ATF_CHECK(system("grep -q '^-r show route protocol bgp_edge$' birdc.log")
	    == 0);
	/* Where the host has BIRD, what the forms wrote was BIRD's own
	 * parser's to take (bird -p), and it took it. */
	ATF_CHECK_MSG(system("test ! -x /usr/local/sbin/bird || test \"$(wc -l "
	    "< bird-real.log)\" -gt 5") == 0, "BIRD's parser was not asked");
	ATF_CHECK(system("test ! -x /usr/local/sbin/bird || "
	    "/usr/local/sbin/bird -p -c bird/bird.conf") == 0);
}

/*
 * The certificates OpenSSL trusts: read with OpenSSL, one ending soon
 * said; one given to the host, one distrusted and trusted again.
 */
static void
part_certs(void)
{
	char	 js[8192], pem[4096], *p, *q;
	FILE	*f;
	size_t	 n;
	int	 i;

	ATF_REQUIRE(system("R=tools/certroot; mkdir -p $R/usr/share/certs/"
	    "trusted && for n in root:400 soon:10 mine:400; do openssl req "
	    "-x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "
	    "${n%:*}.key -out ${n%:*}.pem -days ${n#*:} -subj \"/O=Arcana/"
	    "CN=Arcana ${n%:*} CA\" 2>/dev/null || exit 1; done; cp root.pem "
	    "soon.pem $R/usr/share/certs/trusted/ && tools/certctl -D $R "
	    "rehash") == 0);
	host_tab("certificates");
	wait_js("location.hash.endsWith('/certificates') && [...document."
	    "querySelectorAll('table.certs tbody tr')].some(r => r.textContent"
	    ".includes('Arcana root CA') && r.textContent.includes('EC "
	    "prime256v1'))", 20);
	ATF_CHECK(js_true("document.querySelector('.chip.warn').textContent"
	    ".includes('1 ends within 30 days') && [...document."
	    "querySelectorAll('table.certs td.warn')].length === 1"));
	/* One given: its PEM pasted, a key never. */
	ATF_REQUIRE((f = fopen("mine.pem", "r")) != NULL);
	n = fread(pem, 1, sizeof(pem) - 1, f);
	fclose(f);
	pem[n] = '\0';
	q = js + snprintf(js, sizeof(js), "const f = document.querySelector("
	    "'form[data-form=cert-add]'); f.name.value = 'mine'; f.pem.value "
	    "= '");
	for (p = pem; *p != '\0'; p++) {
		if (*p == '\n') {
			*q++ = '\\';
			*q++ = 'n';
		} else
			*q++ = *p;
	}
	snprintf(q, sizeof(js) - (size_t)(q - js), "'; f.requestSubmit();");
	run("document.querySelector('button[data-act=cert-add]').click()");
	wait_js("document.querySelector('form[data-form=cert-add]')", 5);
	run(js);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.certs tbody tr')].some("
	    "r => r.textContent.includes('Arcana mine CA') && r.textContent"
	    ".includes('/usr/local/share/certs/trusted/mine.pem'))", 20);
	run("document.querySelector('.dock > header').click()");
	shot("9-certificates");
	/* Distrusted, and trusted again. */
	run("document.querySelector('button[data-act=cert-untrust][data-arg="
	    "\"root.0\"]').click()");
	click_when(".modal button.danger", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && access("tools/certroot/usr/local/share/certs/"
	    "untrusted/root.0.pem", F_OK) != 0; i++)
		usleep(100000);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('button[data-act=certs-show][data-arg="
	    "untrusted]').click()");
	wait_js("[...document.querySelectorAll('table.certs tbody tr')].some("
	    "r => r.textContent.includes('Arcana root CA') && r.querySelector("
	    "'button[data-act=cert-trust]'))", 20);
	run("document.querySelector('button[data-act=cert-trust]').click()");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 100 && access("tools/certroot/usr/local/share/certs/"
	    "untrusted/root.0.pem", F_OK) == 0; i++)
		usleep(100000);
	ATF_CHECK(access("tools/certroot/usr/local/share/certs/untrusted/"
	    "root.0.pem", F_OK) != 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelectorAll('table.certs tbody tr td.dim')"
	    ".length === 1", 20);
}

/* A file's text as a JavaScript string's, between single quotes. */
static void
js_text(char *out, size_t len, const char *path)
{
	FILE	*f;
	size_t	 o;
	int	 c;

	ATF_REQUIRE((f = fopen(path, "r")) != NULL);
	for (o = 0; o + 3 < len && (c = fgetc(f)) != EOF; ) {
		if (c == '\n') {
			out[o++] = '\\';
			out[o++] = 'n';
		} else if (c == '\'' || c == '\\') {
			out[o++] = '\\';
			out[o++] = (char)c;
		} else
			out[o++] = (char)c;
	}
	out[o] = '\0';
	fclose(f);
}

/*
 * The base system's sshd: a setting changed, the banner, a user's key
 * added and taken away, the host key signed by a CA's, and that CA
 * trusted for user certificates.
 */
static void
part_ssh(void)
{
	char	 key[4096], js[8192];
	int	 i;

	ATF_REQUIRE(system("R=tools/sshroot; mkdir -p $R/etc/ssh $R/root "
	    "$R/home/alice && printf 'PermitRootLogin no\\nPasswordAuthentication"
	    " yes\\n' > $R/etc/ssh/sshd_config && printf 'root:*:0:0::/root:"
	    "/bin/sh\\nalice:*:%d:%d:Alice:/home/alice:/bin/sh\\n' $(id -u) "
	    "$(id -g) > $R/etc/passwd && ssh-keygen -q -t ed25519 -N '' -C host "
	    "-f $R/etc/ssh/ssh_host_ed25519_key && ssh-keygen -q -t ed25519 -N "
	    "'' -C alice@lab -f alice_key && ssh-keygen -q -t ed25519 -N '' -C "
	    "lab-ca -f lab_ca") == 0);
	host_tab("ssh");
	wait_js("location.hash.endsWith('/ssh') && [...document."
	    "querySelectorAll('table.ssh-set tbody tr')].some(r => r."
	    "textContent.includes('PermitRootLogin') && r.textContent."
	    "includes('no'))", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('table.ssh-hk tbody "
	    "tr')].some(r => r.textContent.includes('ssh-ed25519') && r."
	    "textContent.includes('SHA256:'))"));
	/* A setting, from what it takes. */
	run("document.querySelector('button[data-act=ssh-set][data-arg="
	    "PermitRootLogin]').click()");
	wait_js("document.querySelector('form[data-form=ssh-set] select')", 5);
	run("const f = document.querySelector('form[data-form=ssh-set]'); "
	    "f.value.value = 'prohibit-password'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.ssh-set tbody tr')]"
	    ".some(r => r.textContent.includes('prohibit-password'))", 20);
	ATF_CHECK(system("grep -qx 'PermitRootLogin prohibit-password' "
	    "tools/sshroot/etc/ssh/sshd_config") == 0);
	run("document.querySelector('.dock > header').click()");
	/* The banner. */
	run("const f = document.querySelector('form[data-form=ssh-banner]'); "
	    "f.text.value = 'Authorised use only.'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* The file first, then sshd_config naming it. */
	for (i = 0; i < 100 && system("grep -qx 'Banner /etc/ssh/banner' "
	    "tools/sshroot/etc/ssh/sshd_config") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -qx 'Authorised use only.' "
	    "tools/sshroot/etc/ssh/banner") == 0);
	run("document.querySelector('.dock > header').click()");
	/* alice's key, added and taken away. */
	js_text(key, sizeof(key), "alice_key.pub");
	run("document.querySelector('button[data-act=ssh-key-add][data-arg="
	    "alice]').click()");
	wait_js("document.querySelector('form[data-form=ssh-key]')", 5);
	snprintf(js, sizeof(js), "const f = document.querySelector('form"
	    "[data-form=ssh-key]'); f.key.value = '%s'; f.requestSubmit();",
	    key);
	run(js);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.ssh-keys tbody tr')]"
	    ".some(r => r.textContent.includes('alice@lab'))", 20);
	run("document.querySelector('.dock > header').click()");
	/* Its options in a form: principals and no-pty set, read back
	 * into the form when opened again. */
	run("document.querySelector('button[data-act=ssh-key-opts]').click()");
	wait_js("document.querySelector('form[data-form=ssh-opts] "
	    "input[name=o_principals]')", 5);
	run("const f = document.querySelector('form[data-form=ssh-opts]'); "
	    "f.o_principals.value = 'alice,admin'; f['o_no-pty'].checked = "
	    "true; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.ssh-keys td.opts')]"
	    ".some(t => t.textContent === 'principals=\"alice,admin\",no-pty')",
	    20);
	ATF_CHECK(system("grep -q '^principals=\"alice,admin\",no-pty "
	    "ssh-ed25519 ' tools/sshroot/home/alice/.ssh/authorized_keys") ==
	    0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('button[data-act=ssh-key-opts]').click()");
	wait_js("document.querySelector('form[data-form=ssh-opts]').o_principals"
	    ".value === 'alice,admin' && document.querySelector('form"
	    "[data-form=ssh-opts]')['o_no-pty'].checked", 5);
	shot("7e-ssh-key-options");
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);
	run("document.querySelector('button[data-act=ssh-key-del]').click()");
	click_when(".modal button.danger", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("![...document.querySelectorAll('table.ssh-keys tbody tr')]"
	    ".some(r => r.textContent.includes('alice@lab'))", 20);
	ATF_CHECK(system("test ! -s tools/sshroot/home/alice/.ssh/"
	    "authorized_keys") == 0);
	run("document.querySelector('.dock > header').click()");
	/* The host key signed: the CA's key given once. */
	js_text(key, sizeof(key), "lab_ca");
	run("document.querySelector('button[data-act=ssh-sign]').click()");
	wait_js("document.querySelector('form[data-form=ssh-sign]')", 5);
	snprintf(js, sizeof(js), "const f = document.querySelector('form"
	    "[data-form=ssh-sign]'); f.key.value = '%s'; f.principals.value = "
	    "'lab.example lab'; f.requestSubmit();", key);
	run(js);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.ssh-hk tbody tr')]"
	    ".some(r => r.textContent.includes('for lab.example lab'))", 20);
	ATF_CHECK(system("grep -qx 'HostCertificate /etc/ssh/"
	    "ssh_host_ed25519_key-cert.pub' tools/sshroot/etc/ssh/sshd_config")
	    == 0);
	ATF_CHECK(system("ls -a tools/sshroot/etc/ssh | grep -q arcana-ca") !=
	    0);
	run("document.querySelector('.dock > header').click()");
	/* The same CA's public key trusted for user certificates. */
	js_text(key, sizeof(key), "lab_ca.pub");
	snprintf(js, sizeof(js), "const f = document.querySelector('form"
	    "[data-form=ssh-cas]'); f.text.value = '%s'; f.requestSubmit();",
	    key);
	wait_js("document.querySelector('form[data-form=ssh-cas]')", 5);
	run(js);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('table.ssh-cas tbody tr')]"
	    ".some(r => r.textContent.includes('lab-ca') && r.textContent."
	    "includes('SHA256:'))", 20);
	ATF_CHECK(system("grep -qx 'TrustedUserCAKeys /etc/ssh/"
	    "trusted_user_ca_keys' tools/sshroot/etc/ssh/sshd_config") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Nothing wider than the page. */
	ATF_CHECK(js_true("document.querySelector('.stage').scrollWidth <= "
	    "document.querySelector('.stage').clientWidth + 1"));
	shot("9b-ssh");
	run("document.querySelector('table.ssh-hk').scrollIntoView()");
	shot("9c-ssh-keys");
}

/*
 * A host's own configuration: the System tab (NTP, periodic), the
 * Security tab (securelevel at boot, a MAC module), the Storage tab's
 * devfs, the Logs tab's syslog and the Sysctl tab's hardening, each
 * change a job, the files where the host keeps them.
 */
/* What a change put in the queue, where the queue is on, run. */
static void
queued_run(void)
{
	int	k;

	for (k = 0; k < 20 && !js_true("!!document.querySelector('button["
	    "data-act=queue-run]')"); k++)
		usleep(100000);
	run("const b = document.querySelector('button[data-act=queue-run]'); "
	    "if (b) b.click();");
}

/*
 * Settings, Notifications: how dma relays the console's mail, on a
 * console with an agent beside it; written on that host by its agent.
 */
static void
part_dma(void)
{
	int	i;

	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=set-tab][data-arg="
	    "notify]')", 10);
	run("document.querySelector('button[data-act=set-tab][data-arg="
	    "notify]').click()");
	/* How dma relays: the console's host's smart host, TLS and
	 * sign-in, written there by its agent; the password into
	 * auth.conf alone, and never shown again. */
	wait_js("document.querySelector('form[data-form=dma]')", 20);
	run("const f = document.querySelector('form[data-form=dma]'); "
	    "f.smarthost.value = 'smtp.example.net'; f.port.value = '587'; "
	    "f.tls.value = 'starttls'; f.user.value = 'alerts@example.net'; "
	    "f.password.value = 'pw-0f-dma'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^alerts@example.net|smtp."
	    "example.net:pw-0f-dma$' root/etc/dma/auth.conf 2>/dev/null && "
	    "grep -q '^SMARTHOST' root/etc/dma/dma.conf 2>/dev/null") != 0;
	    i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "dma's sign-in is not written");
	ATF_CHECK(system("grep -q '^SMARTHOST smtp.example.net$' "
	    "root/etc/dma/dma.conf && grep -q '^STARTTLS$' root/etc/dma/dma.conf "
	    "&& grep -q '^AUTHPATH /etc/dma/auth.conf$' root/etc/dma/dma.conf") ==
	    0);
	dock_closed();
	wait_js("document.querySelector('form[data-form=dma] input[name="
	    "password]') && document.querySelector('form[data-form=dma] "
	    "input[name=password]').placeholder.includes('set')", 20);
	{
		ucl_object_t	*t = js("const h = document.body.innerHTML; const "
		    "i = h.indexOf('pw-0f-dma'); return i < 0 ? 'none' : h.slice("
		    "Math.max(0, i - 300), i + 60);");

		ATF_CHECK_MSG(t != NULL && strcmp(ucl_object_tostring_forced(t),
		    "none") == 0, "the password is in the page: %s", t != NULL ?
		    ucl_object_tostring_forced(t) : "?");
		if (t != NULL)
			ucl_object_unref(t);
	}
	run("document.querySelector('form[data-form=dma]').scrollIntoView("
	    "{block: 'center'})");
	shot("0c-dma");
}

/* The FEC relay tab: its flags from the form, in safe mode, the key
 * never on the page; what the FEC costs, from the relay's report; the
 * ratios changed. */
static void
part_relay(void)
{
	static const char key_set[] =
	    "[...document.querySelectorAll('.relayview dl.kv dt')].some("
	    "t => t.textContent === 'Key' && t.nextElementSibling?.textContent "
	    "=== 'set (not shown)')";
	static const char key_absent[] =
	    "!document.body.innerHTML.includes('pwasecret')";
	FILE	*fp;
	int	 i, tries;

	host_tab("relay");
	wait_js("document.querySelector('section.relayview form[data-form="
	    "rl-conf]')", 20);
	run("const f = document.querySelector('form[data-form=rl-conf]'); "
	    "f.listen.value = '127.0.0.1:51821'; f.remote.value = "
	    "'192.0.2.1:14350'; f.fec.value = '1:2,2:3,8:4,20:10'; f.mode.value "
	    "= '1'; f.key.value = 'pwasecret'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -qs '^arcana_relay_flags=\"-c "
	    "-l127.0.0.1:51821 -r192.0.2.1:14350 -k pwasecret --mode 1 "
	    "-f1:2,2:3,8:4,20:10 --report 10 --fifo /var/run/arcana_relay/fifo\"$' "
	    "root/usr/local/etc/rc.conf.d/arcana_relay") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the relay's flags are not written");
	wait_js("[...document.querySelectorAll('table.relay-report td')].some("
	    "t => t.textContent === '50.0 %') && document.querySelector("
	    "'table.relay-groups') && document.querySelector('form[data-form="
	    "rl-fec]')", 20);
	/* The file changes before the page reads and draws the new status. */
	ATF_CHECK_MSG(js_true(key_absent), "the relay key appeared in the page");
	tries = busy_secs(20) * 10;
	for (i = 0; i < tries && !js_true(key_set); i++)
		usleep(100000);
	ATF_CHECK_MSG(i < tries, "the relay key was not marked set after refresh");
	ATF_CHECK_MSG(js_true(key_absent), "the relay key appeared after refresh");
	run("const d = document.querySelector('.dock.open > header'); "
	    "if (d) d.click();");
	wait_js("!document.querySelector('.dock.open')", 5);
	shot("8r-relay");
	wait_js("(() => { const f = document.querySelector('form[data-form="
	    "rl-fec]'); if (!f) return false; f.fec.value = '10:5'; "
	    "f.requestSubmit(); return true; })()", 20);
	queued_run();
	for (i = 0; i < 300 && system("grep -q -- '-f10:5 ' "
	    "root/usr/local/etc/rc.conf.d/arcana_relay") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the ratios are not kept");
	/* The overhead's history, and what FEC does: two monitors, the
	 * underlay's far relay host filled in from remote=, compared. */
	wait_js("document.querySelector('figure.relay-series path.w1')", 20);
	click_when("button[data-act=rl-compare]", 20);
	wait_js("document.querySelector('form[data-form=rl-compare] input"
	    "[name=raw]')?.value === '192.0.2.1'", 10);
	/* The relay's read, taken again every few seconds, can catch the
	 * relay restarting for the ratios above and leave the section out
	 * for one draw: filled and sent once the form is there. */
	wait_js("(() => { const f = document.querySelector('form[data-form="
	    "rl-compare]'); if (!f) return false; f.tunnel.value = "
	    "'10.9.9.2'; f.requestSubmit(); return true; })()", 20);
	queued_run();
	queued_run();
	for (i = 0; i < 300 && system("grep -q '\"fec-raw\"' monitors.json && "
	    "grep -q '\"fec-tunnel\"' monitors.json && grep -q '10.9.9.2' "
	    "monitors.json") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the comparison's monitors are not set");
	wait_js("document.querySelector('table.relay-compare') && document."
	    "querySelector('.relay-impact').textContent.includes('192.0.2.1')",
	    20);
	run("const d = document.querySelector('.dock.open > header'); "
	    "if (d) d.click();");
	shot("8s-relay-fec");
	click_when("button[data-act=rl-compare-stop]", 10);
	queued_run();
	queued_run();
	for (i = 0; i < 300 && access("monitors.json", F_OK) == 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the comparison's monitors stayed");
	/* Another relay, a profile of Arcana's rc script: its own flags,
	 * the plain one's said not to run while profiles are listed;
	 * picked, started and removed (asked first). */
	click_when("button[data-act=rl-add]", 30);
	wait_js("document.querySelector('form[data-form=rl-conf] input"
	    "[name=profile]')", 10);
	run("const f = document.querySelector('form[data-form=rl-conf]'); "
	    "f.profile.value = 'lte'; f.role.value = 'server'; f.listen.value = "
	    "'192.0.2.2:14351'; f.remote.value = '127.0.0.1:51822'; "
	    "f.svcj.checked = true; f.svcj_ipaddrs.value = "
	    "'192.0.2.2,127.0.0.1'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^arcana_relay_profiles=\"lte\"$' "
	    "rc.conf && grep -q '^arcana_relay_lte_flags=\"-s -l192.0.2.2:14351 "
	    "-r127.0.0.1:51822' root/usr/local/etc/rc.conf.d/arcana_relay")
	    != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the second relay's flags are not written");
	/* In rc.subr's service jail of its own, held to its addresses. */
	ATF_CHECK(system("grep -q '^arcana_relay_lte_svcj=\"YES\"$' rc.conf && "
	    "grep -q '^arcana_relay_lte_svcj_options=\"net_basic\"$' rc.conf && "
	    "grep -q '^arcana_relay_lte_svcj_ipaddrs=\"192.0.2.2 127.0.0.1\"$' "
	    "rc.conf") == 0);
	dock_closed();
	wait_js("document.querySelector('nav.relays button.on[data-act=rl-pick]"
	    "[data-arg=lte]') && document.querySelector('.relayview .notice."
	    "warn code')?.textContent === 'arcana_relay_flags' && document."
	    "querySelector('.relayview dl.kv').textContent.includes("
	    "'192.0.2.2:14351') && document.querySelector('.relayview dl.kv')"
	    ".textContent.includes('svcj-arcana_relay_lte')", 20);
	click_when("button[data-act=rl-start]", 10);
	queued_run();
	for (i = 0; i < 300 && access("running.arcana_relay_lte", F_OK) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the second relay is not started");
	dock_closed();
	wait_js("document.querySelector('nav.relays button[data-arg=lte] "
	    ".dot.st-up')", 20);
	shot("8t-relay-profiles");
	/* The plain one is still there to pick. */
	click_when("nav.relays button[data-act=rl-pick][data-arg='']", 10);
	wait_js("document.querySelector('.relayview dl.kv').textContent."
	    "includes('192.0.2.1:14350')", 10);
	click_when("nav.relays button[data-act=rl-pick][data-arg=lte]", 10);
	click_when("button[data-act=rl-remove]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("! grep -q 'arcana_relay_lte_\\|"
	    "arcana_relay_profiles' rc.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the second relay is not removed");
	ATF_CHECK(system("! grep -q '^arcana_relay_lte_flags=' "
	    "root/usr/local/etc/rc.conf.d/arcana_relay") == 0);
	ATF_CHECK(access("running.arcana_relay_lte", F_OK) != 0);
	dock_closed();
	wait_js("!document.querySelector('nav.relays button[data-arg=lte]')",
	    20);
	/*
	 * Its overhead kept in the host's history, beside the interfaces'
	 * rates: two reports of now in its log, read on by the sampler, and
	 * drawn under Utilization with what the FEC added of what it carried.
	 */
	{
		char		 was[32], now[32];
		struct tm	 tm;
		time_t		 t;

		t = time(NULL) - 10;
		strftime(was, sizeof(was), "%Y-%m-%d %H:%M:%S", localtime_r(&t,
		    &tm));
		t += 10;
		strftime(now, sizeof(now), "%Y-%m-%d %H:%M:%S", localtime_r(&t,
		    &tm));
		ATF_REQUIRE((fp = fopen("speeder.log", "a")) != NULL);
		fprintf(fp, "Oct 28 10:00:00 h arcana_relay[7]: [%s][INFO][report]"
		    "client-->server:(original:100 pkt;100000 byte) (fec:150 pkt,"
		    "160000 byte)  server-->client:(original:50 pkt;40000 byte) "
		    "(fec:80 pkt;60000 byte)\n", was);
		fprintf(fp, "Oct 28 10:00:10 h arcana_relay[7]: [%s][INFO][report]"
		    "client-->server:(original:200 pkt;200000 byte) (fec:300 pkt,"
		    "330000 byte)  server-->client:(original:100 pkt;80000 byte) "
		    "(fec:160 pkt;120000 byte)\n", now);
		fclose(fp);
	}
	run("document.querySelector('button[data-act=select-usage]').click()");
	wait_js("[...document.querySelectorAll('section.ucard figure.uplot "
	    "figcaption b')].some(b => b.textContent === 'FEC relay · "
	    "arcana_relay') && [...document.querySelectorAll('.urelays + .upick "
	    "+ p.ujails')].some(p => p.textContent.includes('Overhead over "
	    "the window: 64.3%'))", 40);
	run("document.querySelector('.urelays').scrollIntoView({block: "
	    "'center'})");
	shot("8u-relay-history");
}

/* The Mail tab: OpenSMTPD's form rendered on the host; a table written;
 * the queue's limit set. */
static void
part_mail(void)
{
	int	i;

	host_tab("mail");
	wait_js("document.querySelector('section.mailview') && document."
	    "querySelector('button[data-act=ml-conf]')", 20);
	click_when("button[data-act=ml-conf]", 10);
	wait_js("document.querySelector('form[data-form=ml-conf]')", 10);
	run("const f = document.querySelector('form[data-form=ml-conf]'); "
	    "f.listeners.value = 'localhost\\nem0 port 587 tls pki mail auth'; "
	    "f.domains.value = 'example.org'; f.aliases.checked = true; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^listen on em0 port 587 tls pki "
	    "mail auth <credentials>$' smtpd.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "smtpd.conf is not rendered from the form");
	/* The tables smtpd.conf declares (the form's own here): one opened,
	 * entries put in by key, one removed, asked first; the others
	 * kept. */
	click_when("button[data-act=ml-table][data-arg=aliases]", 10);
	wait_js("document.querySelector('form[data-form=ml-entry]')", 10);
	run("const f = document.querySelector('form[data-form=ml-entry]'); "
	    "f.text.value = 'root: admin@example.org\\npostmaster: root\\n'; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^root: admin@example.org$' "
	    "smtpd.d/aliases && grep -q '^postmaster: root$' smtpd.d/aliases") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the aliases are not put in");
	dock_closed();
	wait_js("document.querySelector('button[data-act=ml-unentry][data-value="
	    "root]')", 20);
	run("document.querySelector('form[data-form=ml-entry]').scrollIntoView("
	    "{block: 'center'})");
	shot("7q-mail-entries");
	run("document.querySelector('button[data-act=ml-unentry][data-value="
	    "root]').click()");
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('.modal').textContent.includes('every "
	    "other entry is kept')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^root:' smtpd.d/aliases") == 0;
	    i++)
		usleep(100000);
	ATF_CHECK(system("! grep -q '^root:' smtpd.d/aliases && grep -q "
	    "'^postmaster: root$' smtpd.d/aliases") == 0);
	dock_closed();
	/* smtpd.conf as text: made the admin's own (its header gone), put
	 * in place once checked, the one before kept; from then on the
	 * text leads, and the form is there on asking, with its warning. */
	click_when("button[data-act=ml-text]", 10);
	wait_js("document.querySelector('form[data-form=ml-conftext]')", 10);
	run("const f = document.querySelector('form[data-form=ml-conftext]'); "
	    "f.text.value = '# mine now\\n' + f.text.value.split('\\n')"
	    ".filter(l => !l.startsWith('# Written by arcana-agent')).join("
	    "'\\n'); f.querySelector('button[value=save]').click();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^# mine now$' smtpd.conf") != 0;
	    i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "smtpd.conf is not written as text");
	ATF_CHECK(system("grep -q '^# Written by arcana-agent' "
	    "smtpd.conf.arcana-old") == 0);
	dock_closed();
	wait_js("document.querySelector('form[data-form=ml-conftext]') && "
	    "document.querySelector('form[data-form=ml-conftext]').text.value."
	    "startsWith('# mine now') && ![...document.querySelectorAll("
	    "'.mailview dl.kv')].length", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('.mailview details "
	    "summary')].some(s => s.textContent.includes(\"Arcana's form "
	    "instead\"))"));
	run("document.querySelector('form[data-form=ml-conftext]')."
	    "scrollIntoView({block: 'start'})");
	shot("7q-mail");
	/* The queue's limit, over which it is a fault: kept on the host. */
	run("const f = document.querySelector('form[data-form=ml-watch]'); "
	    "f.max.value = '25'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '\"queue_max\":25' "
	    "smtpd.d/watch.json") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the queue's limit is not kept");
	dock_closed();
	wait_js("document.querySelector('form[data-form=ml-watch]').max.value "
	    "=== '25'", 20);
}

static void
part_system(void)
{
	int	i;

	run("document.querySelector('button.tab[data-arg=system]').click()");
	wait_js("document.querySelector('form[data-form=sv-ntp]') && "
	    "document.querySelector('table.periodic') && document.querySelector("
	    "'table.periodic').textContent.includes('daily_clean_tmps_enable')",
	    20);
	run("const f = document.querySelector('form[data-form=sv-ntp]'); "
	    "f.servers.value = '0.lab.pool.ntp.org, 1.lab.pool.ntp.org'; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '0.lab.pool.ntp.org' ntp.conf") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the NTP servers are not written");
	click_when("table.periodic button[data-act=sv-periodic][data-arg="
	    "daily_clean_tmps_enable]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^daily_clean_tmps_enable=\"YES"
	    "\"$' root/etc/periodic.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "periodic.conf is not written");
	/*
	 * A service jail, committed to Arcana's rc.conf file: off when
	 * neither variable is there is done, nothing to take out; on,
	 * NAME_svcj YES and its options; off, both taken out, never NO.
	 */
	run("const f = document.querySelector('form[data-form=sv-svcj]'); "
	    "f.service.value = 'ntpd'; f.on.checked = false; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=sv-svcj] + p.note') && "
	    "document.querySelector('form[data-form=sv-svcj] + p.note')"
	    ".textContent.includes('Saved')", 20);
	ATF_CHECK(system("test ! -e root/usr/local/etc/rc.conf.d/arcana || "
	    "! grep -q ntpd_svcj root/usr/local/etc/rc.conf.d/arcana") == 0);
	run("const f = document.querySelector('form[data-form=sv-svcj]'); "
	    "f.service.value = 'ntpd'; f.on.checked = true; "
	    "f.requestSubmit();");
	/* Arcana's file not named in rc_conf_files yet: the warning
	 * accepted under the form. */
	click_when("form[data-form=sv-svcj] + p.note button[data-act="
	    "sv-yc-accept]", 20);
	for (i = 0; i < 300 && system("grep -q '^ntpd_svcj=\"YES\"$' "
	    "root/usr/local/etc/rc.conf.d/arcana && grep -q "
	    "'^ntpd_svcj_options=\"net_basic\"$' root/usr/local/etc/rc.conf.d/"
	    "arcana") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the service jail is not written");
	wait_js("document.querySelector('form[data-form=sv-svcj] + p.note') && "
	    "document.querySelector('form[data-form=sv-svcj] + p.note')"
	    ".textContent.includes('Saved')", 20);
	run("const f = document.querySelector('form[data-form=sv-svcj]'); "
	    "f.service.value = 'ntpd'; f.on.checked = false; "
	    "f.requestSubmit();");
	for (i = 0; i < 300 && system("! grep -q ntpd_svcj root/usr/local/etc/"
	    "rc.conf.d/arcana") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the service jail is not taken out");
	ATF_CHECK(system("! grep -q 'svcj=\"NO\"' root/usr/local/etc/rc.conf.d/"
	    "arcana") == 0);
	dock_closed();
	shot("7p-system");
	/* Security: securelevel at boot; a MAC module, kept in kld_list. */
	run("document.querySelector('button.tab[data-arg=security]').click()");
	wait_js("document.querySelector('form[data-form=sv-securelevel]') && "
	    "document.querySelector('table.macs')", 20);
	run("const f = document.querySelector('form[data-form=sv-securelevel]'); "
	    "f.enable.checked = true; f.level.value = '1'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^kern_securelevel=\"1\"$' "
	    "rc.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "securelevel at boot is not written");
	click_when("table.macs button[data-act=sv-mac][data-arg="
	    "mac_seeotheruids]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q 'mac_seeotheruids' kld.log") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the MAC module is not loaded");
	dock_closed();
	/* mac_do's rules, where the kernel has it: one added, kept in
	 * sysctl.conf and set by sysctl(8), a stand-in here. */
	wait_js("document.getElementById('macdo') && !document.querySelector("
	    "'#macdo ~ .loader')", 20);
	if (js_true("!!document.querySelector('form[data-form=md-add]')")) {
		run("const f = document.querySelector('form[data-form=md-add]'); "
		    "f.querySelector('[name=type]').value = 'uid'; "
		    "f.querySelector('[name=id]').value = '4321'; "
		    "f.querySelector('[name=to]').value = 'uid=0'; "
		    "f.requestSubmit();");
		for (i = 0; i < 300 && system("grep -q "
		    "'^security.mac.do.rules=.*uid=4321>uid=0$' sysctl.conf && "
		    "grep -q 'sysctl security.mac.do.rules=.*uid=4321>uid=0' "
		    "kld.log") != 0; i++)
			usleep(100000);
		ATF_CHECK_MSG(i < 300, "mac_do's rule is not kept and set");
		wait_js("[...document.querySelectorAll('p.note')].some(p => "
		    "p.textContent.includes('Saved: the kernel has the rules'))",
		    20);
	} else
		printf("no mac_do in this kernel: its rules not tried\n");
	shot("7q-security");
	/* devfs rules, of the Storage tab. */
	run("document.querySelector('button.tab[data-arg=storage]').click()");
	click_when("button[data-act=sv-show][data-arg=storage][data-value='3']",
	    10);
	wait_js("document.querySelector('form[data-form=sv-file] input[name="
	    "file][value=\"devfs.rules\"]')", 20);
	run("const f = document.querySelector('form[data-form=sv-file]'); "
	    "f.text.value = '[lab=10]\\nadd include $devfsrules_hide_all\\n'; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^\\[lab=10\\]$' "
	    "root/etc/devfs.rules") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "devfs.rules is not written");
	click_when("button[data-act=st-kind][data-arg=pools]", 10);
	/* syslog: sent to another host. */
	run("document.querySelector('button.tab[data-arg=log]').click()");
	click_when("button[data-act=sv-show][data-arg=logconf]", 10);
	wait_js("document.querySelector('form[data-form=sv-remote]')", 20);
	run("const f = document.querySelector('form[data-form=sv-remote]'); "
	    "f.host.value = 'logs.example.org'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^\\*\\.\\*.@logs.example.org$' "
	    "root/etc/syslog.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "syslog.conf is not written");
	click_when("button[data-act=sv-show][data-arg=logconf]", 10);
	/* Hardening: the sysctls this kernel has, one applied. */
	host_tab("sysctl");
	click_when("button[data-act=sv-show][data-arg=hardening]", 10);
	wait_js("document.querySelector('table.hardening') && document."
	    "querySelector('table.hardening').textContent.includes("
	    "'kern.elf64.aslr.enable')", 20);
	if (js_true("!!document.querySelector('table.hardening button[data-act="
	    "sv-harden]')")) {
		click_when("table.hardening button[data-act=sv-harden]", 10);
		queued_run();
		for (i = 0; i < 300 && system("grep -q 'sysctl .*=' kld.log") !=
		    0; i++)
			usleep(100000);
		ATF_CHECK_MSG(i < 300, "the hardening sysctl is not set");
	}
	dock_closed();
	shot("7r-hardening");
	click_when("button[data-act=sv-show][data-arg=hardening]", 10);
}

/*
 * A jail's own daemons' files, the jail picked in the System and Logs
 * tabs: periodic turned on and syslog.conf saved, each written beneath
 * the jail's root (gw's, jroot), the host's left; what is the host's
 * alone said, not offered.
 */
static void
part_system_jail(void)
{
	int	i;

	ATF_REQUIRE(mkdir("jroot/etc/defaults", 0755) == 0 || errno ==
	    EEXIST);
	put("jroot/etc/defaults/periodic.conf",
	    "daily_clean_tmps_enable=\"NO\"\n");
	put("jroot/etc/syslog.conf", "*.*\t/var/log/all\n");
	run("document.querySelector('button.tab[data-arg=system]').click()");
	wait_js("document.querySelector('select[data-input=sv-jail] "
	    "option[value=gw]')", 20);
	run("const k = document.querySelector('select[data-input=sv-jail]'); "
	    "k.value = 'gw'; k.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('table.periodic') && document."
	    "querySelector('p.jail-host') && !document.querySelector("
	    "'form[data-form=sv-ntp]') && !document.querySelector('button"
	    "[data-act=host-reboot]')", 20);
	click_when("table.periodic button[data-act=sv-periodic][data-arg="
	    "daily_clean_tmps_enable]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^daily_clean_tmps_enable=\"YES"
	    "\"$' jroot/etc/periodic.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's periodic.conf is not written");
	ATF_CHECK(system("! grep -qs daily_clean_tmps_enable root/etc/"
	    "periodic.conf") == 0);
	dock_closed();
	/* syslog: the jail's file, saved from its editor. */
	run("document.querySelector('button.tab[data-arg=log]').click()");
	click_when("button[data-act=sv-show][data-arg=logconf]", 10);
	wait_js("document.querySelector('select[data-input=sv-jail]')?.value "
	    "=== 'gw' && document.querySelector('form[data-form=sv-file] "
	    "input[name=file][value=\"syslog.conf\"]') && document."
	    "querySelector('form[data-form=sv-file] textarea').value."
	    "includes('/var/log/all')", 20);
	run("const f = document.querySelector('form[data-form=sv-file]'); "
	    "f.text.value = '*.err\\t/var/log/errors\\n'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^\\*\\.err.*/var/log/errors$' "
	    "jroot/etc/syslog.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's syslog.conf is not written");
	ATF_CHECK(system("! grep -qs /var/log/errors root/etc/syslog.conf") ==
	    0);
	dock_closed();
	shot("7s-system-jail");
	/* The host again: its own. */
	run("const k = document.querySelector('select[data-input=sv-jail]'); "
	    "k.value = ''; k.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('form[data-form=sv-file] textarea') && "
	    "!document.querySelector('form[data-form=sv-file] textarea')."
	    "value.includes('/var/log/errors')", 20);
	click_when("button[data-act=sv-show][data-arg=logconf]", 10);
}

/*
 * cron in a jail picked in the System tab: an entry added from the
 * form, written to Arcana's file beneath the jail's root (gw's, jroot),
 * the host's left; then edited and deleted from its row, each written
 * there.  Its next runs in the jail's time zone; a variable set and
 * unset from its form, written there; cron started and enabled in the
 * jail by the service-action job (service -j, sysrc -j); the jail's
 * cron log beside the entries.
 */
static void
part_cron_jail(void)
{
	FILE	*fp;
	char	 line[256];
	bool	 ran;
	int	 i;

	put("jroot/etc/passwd", "root:*:0:0:Charlie &:/root:/bin/sh\n"
	    "www:*:80:80:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\n");
	put("jroot/etc/crontab", "SHELL=/bin/sh\n# the jail's own\n0 4 * * * "
	    "root /usr/local/bin/jail-job\n");
	/* The jail's time zone, Tehran's (+03:30); its log; its cron. */
	ATF_REQUIRE(system("cp /usr/share/zoneinfo/Asia/Tehran "
	    "jroot/etc/localtime && mkdir -p jroot/log jroot/etc/rc.d && "
	    "printf '#!/bin/sh\\n' > jroot/etc/rc.d/cron && chmod 755 "
	    "jroot/etc/rc.d/cron && rm -f jroot/running.cron") == 0);
	put("jroot/log/cron", "Nov 20 12:00:00 gw /usr/sbin/cron[77]: (root) "
	    "CMD (/usr/local/bin/jail-job)\n");
	run("document.querySelector('button.tab[data-arg=system]').click()");
	wait_js("document.querySelector('select[data-input=sv-jail] "
	    "option[value=gw]')", 20);
	run("const k = document.querySelector('select[data-input=sv-jail]'); "
	    "k.value = 'gw'; k.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	/* The jail's own entries, the admin's read alone. */
	wait_js("document.querySelector('table.cron') && document.querySelector("
	    "'table.cron').textContent.includes('/usr/local/bin/jail-job') && "
	    "document.querySelector('table.cron').textContent.includes("
	    "\"admin's\")", 20);
	click_when("table.cron button[data-act=cronrun-ask]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	for (i = 0; i < 300 && system("grep -q 'cron-run root SHELL=/bin/sh "
	    "-- /usr/local/bin/jail-job$' helper.log") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the displayed cron entry did not run");
	dock_closed();
	click_when("table.cron button[data-act=cronrun-ask]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	put("jroot/etc/crontab", "SHELL=/bin/sh\n# the jail's own\n0 4 * * * "
	    "root /usr/local/bin/different-job\n");
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	wait_js("document.querySelector('.dock').textContent.includes("
	    "'line 3 has changed')", 30);
	ATF_CHECK(system("! grep -q 'cron-run .*different-job' helper.log") == 0);
	dock_closed();
	click_when("button[data-act=cr-new]", 10);
	wait_js("document.querySelector('form[data-form=cr-entry]')", 10);
	run("const f = document.querySelector('form[data-form=cr-entry]'); "
	    "f.schedule.value = '*/5 * * * *'; f.user.value = 'www'; "
	    "f.command.value = '/usr/local/www/bin/poll'; f.comment.value = "
	    "'poll the queue'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^\\*/5 \\* \\* \\* \\* www "
	    "/usr/local/www/bin/poll$' jroot/usr/local/etc/cron.d/arcana") != 0;
	    i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's cron file is not written");
	ATF_CHECK(system("grep -q '^# poll the queue$' "
	    "jroot/usr/local/etc/cron.d/arcana") == 0);
	ATF_CHECK(system("test ! -e root/usr/local/etc/cron.d/arcana") == 0);
	dock_closed();
	/* Read again: Arcana's, its Edit there. */
	wait_js("document.querySelector('table.cron tr.ours button[data-act="
	    "cr-edit]') && document.querySelector('table.cron tr.ours')."
	    "textContent.includes('/usr/local/www/bin/poll')", 20);
	shot("7t-system-cron-jail");
	click_when("table.cron tr.ours button[data-act=cr-edit]", 10);
	wait_js("document.querySelector('form[data-form=cr-entry] "
	    "input[name=old]')", 10);
	run("const f = document.querySelector('form[data-form=cr-entry]'); "
	    "f.schedule.value = '@hourly'; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^@hourly www "
	    "/usr/local/www/bin/poll$' jroot/usr/local/etc/cron.d/arcana") != 0;
	    i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's cron entry is not replaced");
	ATF_CHECK(system("! grep -q '^\\*/5' jroot/usr/local/etc/cron.d/arcana")
	    == 0);
	dock_closed();
	/* Deleted, asked first. */
	wait_js("document.querySelector('table.cron tr.ours') && document."
	    "querySelector('table.cron tr.ours').textContent.includes("
	    "'@hourly')", 20);
	click_when("table.cron tr.ours button[data-act=cr-del]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]')", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q poll "
	    "jroot/usr/local/etc/cron.d/arcana") == 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's cron entry is not deleted");
	dock_closed();
	/* The jail's next runs, in its time zone; its log beside. */
	wait_js("document.querySelector('table.cron td.next span[title$="
	    "\"T04:00:00+03:30\"]')", 20);
	wait_js("document.querySelector('pre.cronlog')?.textContent.includes("
	    "'CMD (/usr/local/bin/jail-job)')", 20);
	ATF_CHECK(js_true("document.querySelector('table.cronvars')."
	    "textContent.includes('SHELL') && document.querySelector("
	    "'#cron').parentNode.textContent.includes('+0330 +03:30')"));
	/* A variable of Arcana's, set from its form. */
	click_when("button[data-act=cr-vnew]", 10);
	wait_js("document.querySelector('form[data-form=cr-var]')", 10);
	run("const f = document.querySelector('form[data-form=cr-var]'); "
	    "f.name.value = 'MAILTO'; f.value.value = 'ops'; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^MAILTO=ops$' "
	    "jroot/usr/local/etc/cron.d/arcana") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's cron variable is not set");
	ATF_CHECK(system("test ! -e root/usr/local/etc/cron.d/arcana") == 0);
	dock_closed();
	/* Unset from its row, asked first. */
	wait_js("document.querySelector('table.cronvars tr.ours button"
	    "[data-act=cr-vdel]')", 20);
	shot("7t-system-cron-jail-vars");
	click_when("table.cronvars tr.ours button[data-act=cr-vdel]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]')", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q MAILTO "
	    "jroot/usr/local/etc/cron.d/arcana") == 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's cron variable is not unset");
	dock_closed();
	/* cron itself, enabled and started in the jail: its own rc.conf
	 * and service(8) (sysrc -j, service -j), none of the host's. */
	click_when("button[data-act=cr-svc][data-arg=enable]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^cron_enable=\"YES\"' "
	    "jroot/etc/rc.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "cron was not enabled in the jail's rc.conf");
	ATF_CHECK(system("! grep -qs cron_enable rc.conf") == 0);
	dock_closed();
	click_when("button[data-act=cr-svc][data-arg=start]", 10);
	queued_run();
	for (i = 0; i < 300 && access("jroot/running.cron", F_OK) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "cron was not started in the jail");
	ATF_CHECK_MSG(access("running.cron", F_OK) == -1,
	    "cron was started on the host");
	ran = false;
	if ((fp = fopen("svc.log", "r")) != NULL) {
		while (fgets(line, sizeof(line), fp) != NULL)
			if (strcmp(line, "-j 4 cron start\n") == 0)
				ran = true;
		fclose(fp);
	}
	ATF_CHECK_MSG(ran, "no service -j 4 cron start in svc.log");
	dock_closed();
}

/*
 * A host's tabs of several sections (Monitoring, Network, System,
 * Security), a row of them under the tabs, an address each and the
 * old addresses led there; and a host not sampled, a line on the
 * fleet's page until unfolded, as this browser keeps it.
 */
static void
part_hosttabs(void)
{
	ucl_object_t	*fold;

	host_tab("utilization");
	wait_js("location.hash.endsWith('/monitoring/utilization') && "
	    "document.querySelector('nav.hsects button.tab.on[data-arg="
	    "\"monitoring/utilization\"]') && document.querySelector("
	    "'section.hutil section.ucard') && document.querySelector("
	    "'section.usampling form[data-form=usage-set] input[name=hold]')",
	    20);
	ATF_CHECK(js_true("document.querySelectorAll('nav.tabs:not(.sub) "
	    "button.tab').length === 13 && document.querySelector('nav.tabs:"
	    "not(.sub) button.tab[data-arg=terminal]') && !document.querySelector('nav.tabs:"
	    "not(.sub) button.tab[data-arg=kernel]') && !document."
	    "querySelector('nav.tabs:not(.sub) button.tab[data-arg=mail]')"));
	shot("8h-monitoring");
	/* The alerts' Save under the toggles, at their left. */
	host_tab("alerts");
	wait_js("document.querySelector('form[data-form=tr-mute] .toolbar "
	    "button')", 10);
	ATF_CHECK(js_true("(() => { const f = document.querySelector("
	    "'form[data-form=tr-mute] fieldset').getBoundingClientRect(), "
	    "b = document.querySelector('form[data-form=tr-mute] .toolbar "
	    "button').getBoundingClientRect(); return Math.abs(f.left - "
	    "b.left) < 2 && b.top >= f.bottom; })()"));
	shot("8h-monitoring-alerts");
	click_when("nav.hsects button.tab[data-arg='monitoring/tunnels']", 10);
	wait_js("document.querySelector('nav.tabs:not(.sub) button.tab.on"
	    "[data-arg=monitoring]') && location.hash.endsWith("
	    "'/monitoring/tunnels') && !document.querySelector('button"
	    "[data-act=net-kind]')", 10);
	host_tab("kernel");
	wait_js("document.querySelectorAll('nav.hsects button.tab').length "
	    "=== 6 && document.querySelector('nav.hsects button.tab[data-arg="
	    "\"system/models\"]') && location.hash.endsWith('/system/kernel')", 10);
	shot("8h-system-kernel");
	host_tab("ssh");
	wait_js("location.hash.endsWith('/security/ssh')", 10);
	shot("8h-security-ssh");
	host_tab("relay");
	wait_js("location.hash.endsWith('/network/relay') && document."
	    "querySelector('nav.hsects button.tab.plugin.on[data-arg="
	    "\"network/relay\"]')", 10);
	shot("8h-network-relay");
	/* Network as it was left: its base system's view. */
	click_when("nav.tabs:not(.sub) button.tab[data-arg=network]", 10);
	wait_js("location.hash.endsWith('/network/base') && document."
	    "querySelector('button[data-act=net-kind]')", 10);
	ATF_CHECK(js_true("document.documentElement.scrollWidth <= "
	    "window.innerWidth + 1"));
	shot("8h-network");
	/* An address of before: where it is now, in its place. */
	run("window.hl = history.length; location.hash = location.hash."
	    "replace(/\\/network\\/base$/, '/sysctl')");
	wait_js("location.hash.endsWith('/system/sysctl') && history.length "
	    "=== window.hl + 1", 10);

	/* Sampling off: its Usage card is collapsed. */
	host_tab("utilization");
	wait_js("document.querySelector('section.usampling input[name="
	    "enabled]:checked')", 20);
	run("const f = document.querySelector('form[data-form=usage-set]'); "
	    "f.enabled.checked = false; f.requestSubmit();");
	wait_js("document.querySelector('section.ucard.uoff')", 20);
	/* A change no part made a task for has one all the same: in the
	 * dock's recent tasks, done. */
	wait_js("[...document.querySelectorAll('.dock .recent .last.o-ok')]"
	    ".some(o => o.textContent.includes('set arcana-history:history'))",
	    10);
	run("document.querySelector('button[data-act=select-usage]').click()");
	wait_js("document.querySelector('section.ucard.uoff h4.boxhead."
	    "shut')", 20);
	shot("8h-usage-folded");
	/*
	 * A resize redraws the Usage card, whose head and body both
	 * check the fold. Write the preference directly between draws.
	 */
	fold = js("const store = localStorage, key = 'arc_open', "
	    "get = Storage.prototype.getItem, saved = get.call(store, key), "
	    "arg = document.querySelector('section.ucard.uoff h4.boxhead.shut')"
	    ".dataset.arg, selector = 'h4.boxhead[data-arg=' + "
	    "JSON.stringify(arg) + ']'; let reads = 0; "
	    "function restore() { if (saved === null) store.removeItem(key); "
	    "else store.setItem(key, saved); } "
	    "function redraw() { reads = 0; "
	    "window.dispatchEvent(new Event('resize')); "
	    "return [reads, document.querySelector(selector)"
	    ".classList.contains('shut')]; } "
	    "Storage.prototype.getItem = function (item) { "
	    "if (this === store && item === key) reads++; "
	    "return get.call(this, item); }; "
	    "try { const folded = JSON.parse(saved) || []; "
	    "store.setItem(key, JSON.stringify([...folded, arg])); "
	    "const open = redraw(); restore(); const close = redraw(); "
	    "return {openReads: open[0], closeReads: close[0], "
	    "opened: !open[1], closed: close[1]}; } "
	    "finally { Storage.prototype.getItem = get; restore(); }");
	ATF_REQUIRE(fold != NULL && ucl_object_type(fold) == UCL_OBJECT);
	ATF_CHECK_EQ(1, ucl_object_toint(ucl_object_lookup(fold,
	    "openReads")));
	ATF_CHECK_EQ(1, ucl_object_toint(ucl_object_lookup(fold,
	    "closeReads")));
	ATF_CHECK(ucl_object_toboolean(ucl_object_lookup(fold, "opened")));
	ATF_CHECK(ucl_object_toboolean(ucl_object_lookup(fold, "closed")));
	ucl_object_unref(fold);
	/* Sampled again. */
	host_open("lab");
	host_tab("utilization");
	wait_js("document.querySelector('section.usampling input[name="
	    "enabled]')", 20);
	run("const f = document.querySelector('form[data-form=usage-set]'); "
	    "f.enabled.checked = true; f.requestSubmit();");
	wait_js("!document.querySelector('section.ucard.uoff')", 20);
}

/*
 * Storage: the pools with their devices, the datasets, a snapshot
 * taken and one destroyed once its name is typed, the disks as
 * the kernel has them, what is mounted, and fstab edited.
 */
static void
part_storage_zfs(void)
{
	int	i;

	run("document.querySelector('button.tab[data-arg=storage]').click()");
	wait_js("document.querySelector('section.pool[data-pool=tank] table."
	    "vdevs tr.bad')", 20);
	ATF_CHECK(js_true("document.querySelector('section.pool').textContent"
	    ".includes('DEGRADED') && document.querySelectorAll('table.vdevs "
	    "tbody tr').length === 4 && document.querySelector('table.vdevs "
	    "button[data-arg=online]')"));
	shot("7j-storage-pools");
	run("[...document.querySelectorAll('section.pool button[data-act="
	    "st-zpool]')].find(b => b.dataset.arg === 'scrub').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('zpool scrub tank'))", 20);
	ATF_CHECK(system("grep -q '^zpool scrub tank$' storage.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/* A pool made of two devices that mirror each other; one found
	 * on the host's devices imported. */
	run("document.querySelector('button[data-act=st-pool-new]').click()");
	wait_js("document.querySelector('form[data-form=st-pool-new] select"
	    "[name=layout]')", 5);
	run("const f = document.querySelector('form[data-form=st-pool-new]'); "
	    "f.name.value = 'lab'; f.layout.value = 'mirror'; f.devices.value "
	    "= 'ada8p1 ada9p1'; f.mountpoint.value = '/srv/lab'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('zpool create lab mirror ada8p1 ada9p1 "
	    "mountpoint=/srv/lab'))", 20);
	ATF_CHECK(system("grep -q '^zpool create -m /srv/lab lab mirror ada8p1 "
	    "ada9p1$' storage.log") == 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelector('button[data-act=st-pool-import]')", 20);
	run("document.querySelector('button[data-act=st-pool-import]')."
	    "click()");
	/* Read once the jobs before it are through: as long as they take. */
	wait_js("document.querySelector('.modal li[data-act=st-import]"
	    "[data-arg=spare]')", 30);
	shot("7j-storage-import");
	run("document.querySelector('.modal li[data-act=st-import]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('zpool import spare'))", 20);
	run("document.querySelector('.dock > header').click()");
	/* A device replaced, by the one named. */
	wait_js("document.querySelector('table.vdevs button[data-act=st-vdev]"
	    "[data-arg=replace]')", 20);
	run("[...document.querySelectorAll('table.vdevs button[data-act="
	    "st-vdev][data-arg=replace]')].find(b => b.dataset.value === "
	    "'tank ada2p1').click()");
	wait_js("document.querySelector('form[data-form=st-vdev-replace] input"
	    "[name=device]')", 5);
	run("const f = document.querySelector('form[data-form=st-vdev-replace]"
	    "'); f.device.value = 'ada6p1'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('zpool "
	    "replace tank ada2p1 ada6p1'))", 20);
	ATF_CHECK(system("grep -q '^zpool replace tank ada2p1 ada6p1$' "
	    "storage.log") == 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelector('button[data-act=st-kind][data-arg="
	    "datasets]')", 20);
	run("document.querySelector('button[data-act=st-kind][data-arg="
	    "datasets]').click()");
	wait_js("document.querySelector('table.datasets tr[data-ds=\"tank/data"
	    "\"]')", 20);
	ATF_CHECK(js_true("document.querySelector('table.datasets').textContent"
	    ".includes('volume') && !document.querySelector('table.datasets tr"
	    "[data-ds=tank] button[data-act=st-destroy]')"));
	shot("7k-storage-datasets");
	/* Every table sorts by a column picked, and back; the filter
	 * leaves the rows that have the text. */
	run("[...document.querySelectorAll('table.datasets th.sortable')]"
	    ".find(t => t.textContent === 'Used').click()");
	wait_js("document.querySelector('table.datasets th.asc') && document."
	    "querySelector('table.datasets tbody tr').dataset.ds === "
	    "'tank/vol'", 5);
	run("document.querySelector('table.datasets th.asc').click()");
	wait_js("document.querySelector('table.datasets th.desc') && document."
	    "querySelector('table.datasets tbody tr').dataset.ds === 'tank'",
	    5);
	run("document.querySelector('table.datasets th.desc').click()");
	wait_js("!document.querySelector('table.datasets th.asc, table.datasets "
	    "th.desc')", 5);
	run("const i = document.getElementById('filter'); i.value = 'vol'; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.datasets tbody tr').length "
	    "=== 1", 5);
	run("const i = document.getElementById('filter'); i.value = ''; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.datasets tbody tr').length "
	    "=== 4", 5);
	run("document.querySelector('table.datasets tr[data-ds=\"tank/data\"] "
	    "button[data-act=st-snapshot]').click()");
	wait_js("document.querySelector('form[data-form=st-snapshot] input"
	    "[name=name]')", 5);
	run("const f = document.querySelector('form[data-form=st-snapshot]'); "
	    "f.name.value = 'before'; f.recursive.checked = true; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('zfs "
	    "snapshot tank/data@before'))", 20);
	ATF_CHECK(system("grep -q '^zfs snapshot -r tank/data@before$' "
	    "storage.log") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Its snapshots; one destroyed, once it is confirmed: nothing is
	 * typed for a snapshot. */
	wait_js("document.querySelector('table.datasets tr[data-ds=\"tank/data"
	    "\"] button[data-act=st-snaps-of]')", 20);
	run("document.querySelector('table.datasets tr[data-ds=\"tank/data\"] "
	    "button[data-act=st-snaps-of]').click()");
	wait_js("document.querySelectorAll('table.snapshots tbody tr').length "
	    "=== 2", 20);
	run("document.querySelector('table.snapshots tr[data-snap=\"tank/data@a"
	    "\"] button[data-act=st-destroy]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=confirm] "
	    "input')"));
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('zfs destroy tank/data@a'))", 20);
	ATF_CHECK(system("grep -q '^zfs destroy tank/data@a$' storage.log") ==
	    0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * Several picked, here all of them, and destroyed at once: one
	 * question, one batch of a job each.
	 */
	run("document.querySelector('input[data-act=st-sel-all]').click()");
	wait_js("document.querySelectorAll('table.snapshots tr.picked')."
	    "length === 2 && document.querySelector('button[data-act="
	    "st-destroy-sel]').textContent === 'Destroy 2'", 5);
	shot("7l-snapshots-picked");
	run("document.querySelector('button[data-act=st-destroy-sel]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "!document.querySelector('form[data-form=confirm] input')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("[ $(grep -c '^zfs destroy tank/data@' "
	    "storage.log) -ge 3 ]") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^zfs destroy tank/data@b$' storage.log && "
	    "[ $(grep -c '^zfs destroy tank/data@a$' storage.log) -eq 2 ]") ==
	    0);
	ATF_CHECK(js_true("!document.querySelector('button[data-act="
	    "st-destroy-sel]')"));
	run("document.querySelector('.dock > header').click()");
	/* The newest of a dataset's snapshots, and only it, taken again
	 * under its name: the new one first, then the old one goes. */
	ATF_CHECK(js_true("document.querySelector('table.snapshots tr[data-"
	    "snap=\"tank/data@b\"] button[data-act=st-resnap]') && !document."
	    "querySelector('table.snapshots tr[data-snap=\"tank/data@a\"] "
	    "button[data-act=st-resnap]')"));
	run("document.querySelector('table.snapshots tr[data-snap=\"tank/data@b"
	    "\"] button[data-act=st-resnap]').click()");
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "!document.querySelector('form[data-form=confirm] input')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('zfs resnapshot tank/data@b'))", 20);
	ATF_CHECK(system("grep -A2 '^zfs snapshot tank/data@b.resnap$' "
	    "storage.log | tr '\\n' '|' | grep -q '^zfs snapshot "
	    "tank/data@b.resnap|zfs destroy tank/data@b|zfs rename "
	    "tank/data@b.resnap tank/data@b|'") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * A snapshot sent to another host: chosen in Replicate's box, the
	 * console carrying it, and listed with what it carried.
	 */
	ATF_REQUIRE(system("dd if=/dev/random of=zsend.data bs=1m count=6 "
	    "2>/dev/null") == 0);
	run("document.querySelector('table.snapshots tr[data-snap=\"tank/data@b"
	    "\"] button[data-act=st-ask][data-arg=replicate]').click()");
	wait_js("document.querySelector('form select[name=to]') && "
	    "document.querySelector('form select[name=to]').options.length "
	    "=== 2", 5);
	run("const f = document.querySelector('form select[name=to]').form; "
	    "f.to.selectedIndex = 1; f.name.value = 'tank/copy'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('ul.xfers li.done') && document."
	    "querySelector('ul.xfers li.done').textContent.includes("
	    "'tank/data@b') && document.querySelector('ul.xfers li.done')."
	    "textContent.includes('6.00M')", 30);
	ATF_CHECK(system("cmp -s zsend.data zrecv.data") == 0);
	shot("7l-transfer");
	/* Several at once: the newest of each dataset picked, and taken
	 * again in one batch; one picked that is not the newest left. */
	run("document.querySelector('button[data-act=st-sel-newest]').click()");
	wait_js("document.querySelectorAll('table.snapshots tr.picked')."
	    "length === 1 && document.querySelector('table.snapshots tr."
	    "picked').dataset.snap === 'tank/data@b' && document."
	    "querySelector('button[data-act=st-resnap-sel]').textContent "
	    "=== 'Resnapshot 1'", 5);
	run("document.querySelector('table.snapshots tr[data-snap=\"tank/data@a"
	    "\"] input[data-act=st-sel]').click()");
	wait_js("document.querySelectorAll('table.snapshots tr.picked')."
	    "length === 2 && document.querySelector('button[data-act="
	    "st-resnap-sel]').textContent === 'Resnapshot 1'", 5);
	shot("7l-snapshots-resnap");
	run("document.querySelector('button[data-act=st-resnap-sel]').click()");
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('form[data-form=confirm]').textContent."
	    "includes('not the newest of their dataset are left')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("[ $(grep -c '^zfs rename "
	    "tank/data@b.resnap tank/data@b$' storage.log) -ge 2 ]") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("[ $(grep -c '^zfs rename tank/data@b.resnap "
	    "tank/data@b$' storage.log) -eq 2 ] && ! grep -q 'tank/data@a."
	    "resnap' storage.log") == 0);
	ATF_CHECK(js_true("!document.querySelector('table.snapshots tr."
	    "picked')"));
	run("document.querySelector('.dock > header').click()");
	/* The disks are this machine's own. */
	run("document.querySelector('button[data-act=st-kind][data-arg=disks]')"
	    ".click()");
	wait_js("document.querySelector('section.disk, .empty')", 20);
	shot("7l-storage-disks");
	/*
	 * How the disks say they are; a dataset that is encrypted, its
	 * key loaded where it is kept; a snapshot sent into a new one.
	 */
	run("document.querySelector('button[data-act=st-kind][data-arg=health]"
	    "').click()");
	wait_js("document.querySelectorAll('table.health tbody tr').length "
	    "=== 3 && document.querySelector('table.health .chip.ok') && "
	    "document.querySelector('table.health .chip.bad').textContent "
	    "=== 'failing' && document.querySelector('table.health')."
	    "textContent.includes('88 reallocated sectors')", 20);
	shot("7m-storage-health");
	run("document.querySelector('button[data-act=st-kind][data-arg="
	    "datasets]').click()");
	wait_js("document.querySelector('tr[data-ds=\"tank/data\"] .chip.warn')"
	    " && document.querySelector('tr[data-ds=\"tank/data\"] button"
	    "[data-act=st-key][data-arg=load-key]')", 20);
	run("document.querySelector('tr[data-ds=\"tank/data\"] button"
	    "[data-act=st-key]').click()");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^zfs load-key tank/data$' "
	    "storage.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^zfs load-key tank/data$' storage.log") ==
	    0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * One asked for at a prompt: typed, straight to the host, in no
	 * job; zfs reads it from a file that is gone after.
	 */
	ATF_CHECK(js_true("!document.querySelector('tr[data-ds=\"tank/vault\"] "
	    "button[data-act=st-key]')"));
	run("document.querySelector('tr[data-ds=\"tank/vault\"] button"
	    "[data-act=st-typekey][data-arg=load]').click()");
	wait_js("document.querySelector('form[data-form=st-typekey] input"
	    "[type=password][name=key]')", 5);
	run("const f = document.querySelector('form[data-form=st-typekey]'); "
	    "f.key.value = 'short'; f.requestSubmit();");
	/*
	 * The host's answer, not the box's own hint (which says the same),
	 * and the form answered: one sent and not answered drops the next.
	 */
	wait_js("document.querySelector('.modal .err')?.textContent.includes("
	    "'8 characters at least') && !(document.querySelector("
	    "'form[data-form=st-typekey]')._arcBusy > 0)", 10);
	run("const f = document.querySelector('form[data-form=st-typekey]'); "
	    "f.key.value = 'correct horse battery'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('The key is loaded'))", 10);
	ATF_CHECK(system("grep -qx 'key=correct horse battery' storage.log && "
	    "grep -qx 'zfs load-key tank/vault' storage.log") == 0);
	ATF_CHECK(system("test -z \"$(ls -A tools/tmp)\"") == 0);
	ATF_CHECK(js_true("![...document.querySelectorAll('.dock .op')].some("
	    "o => o.textContent.includes('correct horse'))"));
	/*
	 * A dataset with ZFS's own properties chosen; one made encrypted,
	 * its passphrase typed (not in a job), the rest set once it is.
	 */
	run("document.querySelector('button[data-act=st-kind][data-arg="
	    "datasets]').click()");
	click_when("button[data-act=st-dataset]", 10);
	wait_js("document.querySelector('form[data-form=st-dataset] select"
	    "[name=z_compression]')", 5);
	run("const f = document.querySelector('form[data-form=st-dataset]'); "
	    "f.name.value = 'tank/plain'; f.z_compression.value = 'lz4'; "
	    "f.z_atime.value = 'off'; f.z_quota.value = '20G'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q 'zfs create .*compression=lz4.*"
	    "tank/plain' storage.log") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep 'zfs create' storage.log | grep 'tank/plain' | "
	    "grep -q 'atime=off' && grep 'zfs create' storage.log | grep "
	    "'tank/plain' | grep -q 'quota=20G'") == 0);
	click_when("button[data-act=st-dataset]", 10);
	wait_js("document.querySelector('form[data-form=st-dataset] select"
	    "[name=z_encryption]')", 5);
	run("const f = document.querySelector('form[data-form=st-dataset]'); "
	    "f.name.value = 'tank/secret'; f.z_encryption.value = "
	    "'aes-256-gcm'; f.z_pass.value = 'correct horse staple'; "
	    "f.z_again.value = 'correct horse stable'; f.requestSubmit();");
	wait_js("document.querySelector('.modal').textContent.includes("
	    "'the same twice')", 10);
	run("const f = document.querySelector('form[data-form=st-dataset]'); "
	    "f.z_again.value = 'correct horse staple'; f.z_compression.value = "
	    "'zstd'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('tank/secret: made, encrypted'))", 10);
	ATF_CHECK(system("grep -qx 'newkey=correct horse staple' storage.log") ==
	    0);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q 'zfs set compression=zstd "
	    "tank/secret\\|zfs set tank/secret compression=zstd' storage.log") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 200, "the encrypted dataset's properties are not set");
	ATF_CHECK(js_true("![...document.querySelectorAll('.dock .op')].some("
	    "o => o.textContent.includes('correct horse staple'))"));
	run("document.querySelector('tr[data-ds=\"tank/data\"] button"
	    "[data-act=st-ask][data-arg=jail]').click()");
	wait_js("document.querySelector('form[data-form=st-ask] input[name="
	    "name]')", 5);
	run("const f = document.querySelector('form[data-form=st-ask]'); "
	    "f.name.value = 'web'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^zfs jail web tank/data$' "
	    "storage.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^zfs jail web tank/data$' storage.log") ==
	    0);
	run("document.querySelector('.dock > header').click()");
	/* fstab, with a line more. */
	run("document.querySelector('button[data-act=st-kind][data-arg=mounts]"
	    "').click()");
	wait_js("document.querySelector('table.fstab tr[data-fs=\"/mnt/data\"] "
	    "button[data-act=st-mount]')", 20);
	ATF_CHECK(js_true("document.querySelector('table.swap') && document."
	    "querySelector('button[data-act=st-ask][data-arg=swapon]')"));
	shot("7m-storage-mounts");
	run("document.querySelector('button[data-act=st-fstab]').click()");
	wait_js("document.querySelector('form[data-form=st-fstab] textarea') "
	    "&& document.querySelector('form[data-form=st-fstab] textarea')"
	    ".value.includes('/mnt/data')", 10);
	run("const t = document.querySelector('form[data-form=st-fstab] "
	    "textarea'); t.value += 'not an entry\\n'; t.form.requestSubmit();");
	wait_js("document.querySelector('.modal .err') && document."
	    "querySelector('.modal .err').textContent.includes('an entry is "
	    "a device')", 10);
	run("const t = document.querySelector('form[data-form=st-fstab] "
	    "textarea'); t.value = t.value.replace('not an entry\\n', "
	    "'/dev/ada0p5\\t/mnt/web\\tufs\\trw\\t2\\t2\\n'); "
	    "t.form.requestSubmit();");
	wait_js("!document.querySelector('.modal') && document.querySelector("
	    "'table.fstab tr[data-fs=\"/mnt/web\"]')", 20);
	ATF_CHECK(system("grep -q '/mnt/web' fstab && ! grep -q '/mnt/web' "
	    "fstab.arcana-old") == 0);
	run("document.querySelector('table.fstab tr[data-fs=\"/mnt/web\"] "
	    "button[data-act=st-mount]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('mount /mnt/web'))", 20);
	ATF_CHECK(system("grep -q '^mount -F .*/fstab /mnt/web$' storage.log")
	    == 0);
	run("document.querySelector('.dock > header').click()");
}

/*
 * What running Arcana on its own hosts found missing: /dev with two
 * devfs mounted on it, devctl hidden and devd down, said on the mounts
 * with what to do on the host and no button; a service rc says is
 * stopped while its program runs, its pidfile stale, said so and
 * mended by its job, the pidfile then naming that process.
 */
static void
part_host_gaps(void)
{
	char	 buf[2048], *argv[3], prog[MAXPATHLEN];
	pid_t	 sp;
	FILE	*fp;
	long	 v;

	put("devfs.n", "2\n");
	ATF_REQUIRE(unlink("dev/devctl") == 0);
	ATF_REQUIRE(unlink("devd.pipe") == 0);
	host_open(NULL);
	host_tab("storage");
	click_when("button[data-act=st-kind][data-arg=mounts]", 20);
	wait_js("document.querySelector('.notice.dev-stacked')?.textContent."
	    "includes('2 devfs file systems are mounted on /dev') && document."
	    "querySelector('.notice.dev-hidden')?.textContent.includes("
	    "'devctl') && document.querySelector('.notice.dev-devd')?."
	    "textContent.includes('devd is not running')", 20);
	/* Said how, never done: no button, nothing unmounted. */
	ATF_CHECK(js_true("!document.querySelector('.notice.dev-stacked "
	    "button') && document.querySelector('.notice.dev-stacked')."
	    "textContent.includes('umount /dev') && document.querySelector("
	    "'.notice.dev-devd').textContent.includes('service devd start')"));
	ATF_CHECK(system("grep -q '^mount -p -t devfs$' storage.log && ! grep "
	    "-q umount storage.log") == 0);
	shot("7n-storage-dev");
	/* Mended on the host: the notices go at the next read. */
	put("devfs.n", "1\n");
	put("dev/devctl", "");
	devd_stand_in(wfmt_cwd(buf, sizeof(buf), "devd.pipe"));
	run("document.querySelector('button[data-act=refresh]').click()");
	wait_js("!document.querySelector('.notice.dev-stacked') && !document."
	    "querySelector('.notice.dev-hidden') && !document.querySelector("
	    "'.notice.dev-devd') && document.querySelector('table.mounts')",
	    20);

	/* A service whose program runs while its pidfile names this
	 * test's own process. */
	snprintf(prog, sizeof(prog), "%s/staled", cwd);
	snprintf(buf, sizeof(buf), "cp /bin/sleep '%s'", prog);
	ATF_REQUIRE(system(buf) == 0);
	snprintf(buf, sizeof(buf), "#!/bin/sh\nname=staled\npidfile=%s/"
	    "staled.pid\ncommand=%s\nrun_rc_command \"$1\"\n", cwd, prog);
	put("rc.d/staled", buf);
	ATF_REQUIRE(chmod("rc.d/staled", 0755) == 0);
	ATF_REQUIRE(system("echo 'staled_enable=\"YES\"' >> root/etc/rc.conf")
	    == 0);
	argv[0] = prog;
	argv[1] = (char *)(uintptr_t)"300";
	argv[2] = NULL;
	sp = spawn(argv, "staled.out");
	snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	put("staled.pid", buf);
	host_tab("services");
	run("document.querySelector('button[data-act=refresh]').click()");
	snprintf(buf, sizeof(buf), "document.querySelector('.svc[data-arg="
	    "staled].stale b.warn')?.textContent.includes('pid %d, its "
	    "pidfile is stale') && document.querySelector('.svc[data-arg="
	    "staled] button[data-act=svc][data-value=pidfile]') && !document."
	    "querySelector('.svc[data-arg=staled] button[data-value=start]')",
	    (int)sp);
	wait_js(buf, 30);
	run("document.querySelector('.svc[data-arg=staled]').click()");
	snprintf(buf, sizeof(buf), "document.querySelector('.drawer "
	    ".svc-stale')?.textContent.includes('names pid %d, another "
	    "program') && document.querySelector('.drawer .svc-stale')."
	    "textContent.includes('writes pid %d')", (int)getpid(), (int)sp);
	wait_js(buf, 20);
	shot("6c-service-stale");
	run("document.querySelector('.drawer .svc-stale button[data-act=svc]"
	    "[data-value=pidfile]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('service staled pidfile'))", 20);
	run("document.querySelector('.dock > header').click()");
	/* The host's effect: the pidfile names the process. */
	v = 0;
	if ((fp = fopen("staled.pid", "r")) != NULL) {
		if (fscanf(fp, "%ld", &v) != 1)
			v = 0;
		fclose(fp);
	}
	ATF_CHECK_EQ_MSG(v, (long)sp, "staled.pid names %ld, not %d", v,
	    (int)sp);
	run("document.querySelector('button[data-act=refresh]').click()");
	wait_js("document.querySelector('.svc[data-arg=staled]') && !document."
	    "querySelector('.svc[data-arg=staled].stale')", 20);
	(void)kill(sp, SIGTERM);
}

/*
 * The kernel: the files linked into it with the modules each
 * holds, what its memory went to, a module loaded and one
 * unloaded, kept in rc.conf's kld_list or taken out of it.
 */
static void
part_storage_kernel(void)
{
	int	i;

	host_tab("kernel");
	wait_js("document.querySelector('table.kmods tr[data-kld=kernel]') && "
	    "document.querySelectorAll('table.kmem tbody tr').length > 3", 20);
	ATF_CHECK(js_true("!document.querySelector('table.kmods tr[data-kld="
	    "kernel] button[data-act=kmod-unload]') && document.querySelector("
	    "'.facts.kmem').textContent.includes('kernel memory in use') && "
	    "document.querySelectorAll('#kmods option').length > 0"));
	/* Opened, the tab's read is a task, told live over the socket,
	 * and the tab says how old what it shows is. */
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('read the kernel')) && document."
	    "querySelector('.toolbar .tally.fresh')", 20);
	shot("7i-kernel");
	run("document.querySelector('button[data-act=kmem][data-arg=zones]')"
	    ".click()");
	wait_js("document.querySelector('table.kmem thead').textContent."
	    "includes('Item size')", 5);
	run("const f = document.querySelector('form[data-form=kmod-load]'); "
	    "f.name.value = 'if_disc'; f.persist.checked = true; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('kldload if_disc'))", 20);
	ATF_CHECK(system("grep -q '^kldload -n if_disc$' kld.log && grep -q "
	    "'^kld_list=\"if_disc\"$' rc.conf") == 0);
	/* Kept, and not in this kernel: said.  A module hardly ever
	 * loaded, so that the kernel the test runs on has not. */
	wait_js("document.querySelector('.notice.info') && document."
	    "querySelector('.notice.info').textContent.includes('if_disc')", 20);
	run("document.querySelector('.dock > header').click()");
	/* Out of kld_list from the notice, the kernel as it is; and one
	 * loaded kept at boot by its row's button, not loaded again. */
	run("document.querySelector('.notice.info button[data-act=kmod-forget]"
	    "[data-arg=if_disc]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('if_disc out of kld_list'))", 20);
	ATF_CHECK(system("! grep -q 'if_disc' rc.conf") == 0);
	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelector('table.kmods button[data-act="
	    "kmod-keep]')", 20);
	run("window.kept = document.querySelector('table.kmods button[data-act="
	    "kmod-keep]').dataset.arg; document.querySelector('table.kmods "
	    "button[data-act=kmod-keep]').click()");
	click_when("button[data-act=queue-run]", 5);
	/* Done when the tab, read again after the job, has it kept: the
	 * dock, just closed, may or may not open with the queue.  The host
	 * first, then the page, which reads it again after the job (later
	 * under a loaded run). */
	for (int k = 0; k < 300 && system("grep -q '^kld_list=' rc.conf") != 0;
	    k++)
		usleep(100000);
	wait_js("document.querySelector('table.kmods button.on[data-act="
	    "kmod-forget][data-arg=\"' + window.kept + '\"]')", 45);
	ATF_CHECK(system("grep -q '^kld_list=' rc.conf && test \"$(grep -c "
	    "'^kldload' kld.log)\" = 1") == 0);
	run("document.querySelector('.dock > header').click()");
	/* One that is in is unloaded once its name is typed. */
	run("window.kld = [...document.querySelectorAll('table.kmods button"
	    "[data-act=kmod-unload]')][0].dataset.arg; document.querySelector("
	    "'table.kmods button[data-act=kmod-unload]').click()");
	wait_js("document.querySelector('form[data-form=confirm] input')", 5);
	run("const f = document.querySelector('form[data-form=confirm]'); "
	    "const i = f.querySelector('input'); i.value = window.kld; "
	    "i.dispatchEvent(new Event('input', { bubbles: true })); "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('kldunload "
	    "' + window.kld + ''))", 20);
	ATF_CHECK(system("grep -q '^kldunload ' kld.log") == 0);
	run("document.querySelector('.dock > header').click()");

	/*
	 * The kernel's state: a part of the tree, read from the kernel;
	 * another part named; one value set in its row, and kept.
	 */
	host_tab("sysctl");
	wait_js("document.querySelectorAll('table.sysctl tbody tr').length > "
	    "20 && [...document.querySelectorAll('table.sysctl tbody tr b')]."
	    "some(b => b.textContent === 'kern.ostype')", 20);
	wait_js("document.querySelector('.sy-kept').textContent."
	    "includes('kern.ipc.somaxconn=')", 10);
	/* Sorted by a column, as every table is. */
	run("document.querySelector('table.sysctl th[data-act=t-sort]')."
	    "click()");
	wait_js("document.querySelector('table.sysctl th.sortable.up, "
	    "table.sysctl th.sortable.down, table.sysctl th.sortable.asc, "
	    "table.sysctl th.sortable.desc')", 5);
	run("document.querySelector('table.sysctl th[data-act=t-sort]')."
	    "click(); document.querySelector('table.sysctl th[data-act=t-sort]')"
	    ".click();");
	shot("7n-sysctl");
	/*
	 * A column is as wide as its border is dragged, and stays so when
	 * the table is drawn again; a double click on the border lets it
	 * be as wide as what is in it.
	 */
	{
		double	x, y, w0, w1;

		x = js_num("document.querySelector('table.sysctl th')."
		    "getBoundingClientRect().right");
		y = js_num("(r => r.y + r.height / 2)(document.querySelector("
		    "'table.sysctl th').getBoundingClientRect())");
		w0 = js_num("document.querySelector('table.sysctl th')."
		    "getBoundingClientRect().width");
		mouse("pointerMove", x - 2, y);
		mouse("pointerDown", 0, 0);
		mouse("pointerMove", x + 70, y);
		mouse("pointerUp", 0, 0);
		usleep(1300000);
		w1 = js_num("document.querySelector('table.sysctl th')."
		    "getBoundingClientRect().width");
		ATF_CHECK_MSG(w1 > w0 + 50, "the column was %.0f wide and is "
		    "%.0f after its border was dragged by 72", w0, w1);
		ATF_CHECK(js_true("document.querySelector('table.sysctl th')."
		    "style.width !== ''"));
		run("const th = document.querySelector('table.sysctl th'), r = "
		    "th.getBoundingClientRect(); th.dispatchEvent(new MouseEvent("
		    "'dblclick', { bubbles: true, cancelable: true, clientX: "
		    "r.right - 2, clientY: r.y + 4 }));");
		wait_js("document.querySelector('table.sysctl th').style.width "
		    "=== ''", 5);
	}
	/*
	 * A tunable the kernel does not change while it runs: set for the
	 * next boot in its row, in the host's loader.conf.d file, listed
	 * under Next boot with a reboot needed.
	 */
	(void)mkdir("root/boot", 0755);
	wait_js("document.querySelector('.sy-boot')", 20);
	run("const i = document.querySelector('#filter'); i.value = "
	    "'kern.maxusers'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	click_when("table.sysctl button[data-act=sy-boot][data-arg="
	    "'kern.maxusers']", 10);
	wait_js("document.querySelector('form[data-form=sy-bset] input')", 5);
	run("const f = document.querySelector('form[data-form=sy-bset]'); "
	    "const i = f.querySelector('input'); window.mu = String(Number("
	    "i.value) + 1); i.value = window.mu; f.requestSubmit();");
	for (i = 0; i < 300 && system("grep -q '^kern.maxusers=\"[0-9]*\"$' "
	    "root/boot/loader.conf.d/arcana.conf 2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "kern.maxusers is not set for the next boot");
	wait_js("[...document.querySelectorAll('table.sysboot tbody tr')]."
	    "some(t => t.textContent.includes('kern.maxusers') && "
	    "t.textContent.includes(window.mu) && t.querySelector("
	    "'.chip.warn'))", 20);
	shot("7n-sysctl-boot");
	run("const i = document.querySelector('#filter'); i.value = ''; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	/*
	 * The whole tree comes in parts, over the console's socket, and
	 * the table fills as they arrive: more of it than one reply was
	 * ever allowed to carry.
	 */
	run("document.querySelector('button[data-act=sy-tree][data-arg=\"\"]')"
	    ".click()");
	wait_js("document.querySelector('.toolbar .fresh').textContent."
	    "includes('so far') || /[0-9]+ more/.test(document.querySelector("
	    "'.stage').textContent)", 20);
	wait_js("!document.querySelector('.toolbar .fresh').textContent."
	    "includes('reading') && (m => m && parseInt(m[1], 10) > 3600)("
	    "/([0-9]+) more/.exec(document.querySelector('.stage')."
	    "textContent))", 60);
	ATF_CHECK(js_true("[...document.querySelectorAll('table.sysctl tbody "
	    "tr b')].some(b => b.textContent === 'kern.ostype')"));
	run("const f = document.querySelector('form[data-form=sy-from]'); "
	    "f.name.value = 'kern.ipc.somaxconn'; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.sysctl tbody tr').length "
	    "=== 1 && document.querySelector('table.sysctl button[data-act="
	    "sy-edit]')", 20);
	run("document.querySelector('table.sysctl button[data-act=sy-edit]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=sy-set] input[name="
	    "value]')", 5);
	/* It is kept already: so says the box, ticked. */
	wait_js("document.querySelector('form[data-form=sy-set] "
	    "input[name=persist]').checked", 5);
	run("const f = document.querySelector('form[data-form=sy-set]'); "
	    "f.value.value = '8192'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('sysctl "
	    "kern.ipc.somaxconn=8192'))", 20);
	ATF_CHECK(system("grep -q '^sysctl kern.ipc.somaxconn=8192$' kld.log "
	    "&& grep -q '^kern.ipc.somaxconn=8192$' sysctl.conf") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * Changed on the host by somebody else, sysctl.conf is read again
	 * by itself: the agent is told by the kernel (EVFILT_VNODE), and
	 * says so to the page following the host's events; nothing is
	 * clicked, and no task is made of it.
	 */
	run("window.opsBefore = document.querySelector('.dock [data-act="
	    "trace]').dataset.arg");
	ATF_REQUIRE(system("echo 'kern.maxfiles=4321' >> sysctl.conf") == 0);
	wait_js("document.querySelector('.sy-kept').textContent."
	    "includes('kern.maxfiles=4321')", 20);
	ATF_CHECK(js_true("document.querySelector('.dock [data-act=trace]')."
	    "dataset.arg === window.opsBefore"));
	shot("7j-sysctl-pushed");
}

/*
 * What runs: in the order of what each uses; one picked is given
 * a nice value, and sent a signal once that is confirmed.
 */
static void
part_storage_procs(void)
{
	char	script[2048];
	FILE	*fp;
	size_t	len;
	int	i, racct = 0;

	ATF_REQUIRE(system("sleep 300 & echo $! > sleep.pid") == 0);
	{
		char	pid[16], cmd[96];

		ATF_REQUIRE((fp = fopen("sleep.pid", "r")) != NULL);
		ATF_REQUIRE(fgets(pid, sizeof(pid), fp) != NULL);
		fclose(fp);
		pid[strcspn(pid, "\n")] = '\0';
		host_tab("processes");
		snprintf(script, sizeof(script), "document.querySelectorAll("
		    "'table.procs tbody tr').length > 3 && document."
		    "querySelector('table.procs tr[data-arg=\"%s\"]')", pid);
		wait_js(script, 20);
		ATF_CHECK(js_true("document.querySelector('.ps-sum')."
		    "textContent.includes('processes') && document."
		    "querySelector('button[data-act=ps-live].on')"));
		/* By memory: the most first, and so the table says. */
		run("document.querySelector('button[data-act=ps-sort]"
		    "[data-arg=\"6\"]').click()");
		wait_js("document.querySelector('table.procs th.sortable.desc') "
		    "&& document.querySelector('table.procs th.sortable.desc')"
		    ".textContent === 'Res' && document.querySelector("
		    "'button[data-act=ps-sort][data-arg=\"6\"].on')", 5);
		for (i = 0; i < 4; i++) {
			static const char *const by[] = { "8", "9", "10", "6" };

			snprintf(script, sizeof(script), "document."
			    "querySelector('button[data-act=ps-sort][data-arg="
			    "\"%s\"]').click()", by[i]);
			run(script);
			snprintf(script, sizeof(script), "document."
			    "querySelector('button[data-act=ps-sort][data-arg="
			    "\"%s\"].on')", by[i]);
			wait_js(script, 5);
		}
		shot("7r-processes");
		snprintf(script, sizeof(script), "const r = document."
		    "querySelector('table.procs tr[data-arg=\"%s\"]'); "
		    "r.scrollIntoView({ block: 'center' }); r.click()", pid);
		run(script);
		wait_js("document.querySelector('form[data-form=ps-renice]') "
		    "&& document.querySelector('.ps-what code').textContent."
		    "includes('sleep 300') && document.querySelector("
		    "'table.ps-threads tbody tr')", 10);
		shot("7r-process-picked");
		run("const f = document.querySelector('form[data-form="
		    "ps-renice]'); f.nice.value = '7'; f.requestSubmit();");
		wait_js("document.querySelector('button[data-act=queue-run]')",
		    5);
		run("document.querySelector('button[data-act=queue-run]')."
		    "click()");
		snprintf(cmd, sizeof(cmd), "[ \"$(ps -o nice= -p %s | tr -d "
		    "' ')\" = 7 ]", pid);
		for (i = 0; i < 200 && system(cmd) != 0; i++)
			usleep(50000);
		ATF_CHECK(system(cmd) == 0);
		run("const f = document.querySelector('form[data-form="
		    "ps-signal]'); f.signal.value = 'KILL'; f.requestSubmit();");
		wait_js("document.querySelector('form[data-form=confirm]') && "
		    "document.querySelector('.modal').textContent.includes("
		    "'SIGKILL')", 5);
		run("document.querySelector('form[data-form=confirm]')."
		    "requestSubmit()");
		wait_js("document.querySelector('button[data-act=queue-run]')",
		    5);
		run("document.querySelector('button[data-act=queue-run]')."
		    "click()");
		snprintf(cmd, sizeof(cmd), "! kill -0 %s 2>/dev/null", pid);
		for (i = 0; i < 200 && system(cmd) != 0; i++)
			usleep(50000);
		ATF_CHECK(system(cmd) == 0);
		run("document.querySelector('.dock > header').click()");
	}

	/*
	 * A jail's process, its jail picked above the table: the signal's
	 * job names the jail, and the host checks the process is that
	 * jail's.  The reads say here that a sleep of the host's is gw's
	 * (jid 4): the host, asked, finds it is not, and leaves it be.
	 */
	ATF_REQUIRE(system("sleep 300 & echo $! > sleep2.pid") == 0);
	{
		char	pid[16], cmd[96];

		ATF_REQUIRE((fp = fopen("sleep2.pid", "r")) != NULL);
		ATF_REQUIRE(fgets(pid, sizeof(pid), fp) != NULL);
		fclose(fp);
		pid[strcspn(pid, "\n")] = '\0';
		snprintf(script, sizeof(script), "window.subBody = ''; "
		    "window.fetchP = window.fetch; window.fetch = function (u, o) "
		    "{ const s = String(u); if (o && o.method === 'POST' && s."
		    "endsWith(':submit')) window.subBody += String(o.body); "
		    "return window.fetchP.call(this, u, o).then(r => { if (!s."
		    "includes('arcana-processes:processes')) return r; return r."
		    "clone().json().then(j => { const v = j[Object.keys(j)[0]]; "
		    "if (!v || !Array.isArray(v.process)) return r; v.process."
		    "forEach(p => { if (String(p.pid) === '%s' && p.state) { p."
		    "state.jail = 'gw'; p.state.jid = 4; } }); v.jail = (v.jail "
		    "|| []).concat([{ jid: 4, name: 'gw', procs: 1 }]); return "
		    "new Response(JSON.stringify(j), { status: r.status, headers: "
		    "r.headers }); }).catch(() => r); }); };", pid);
		run(script);
		wait_js("document.querySelector('button[data-act=ps-jail]"
		    "[data-arg=gw]')", 20);
		run("document.querySelector('button[data-act=ps-jail]"
		    "[data-arg=gw]').click()");
		snprintf(script, sizeof(script), "document.querySelector("
		    "'table.procs tr[data-arg=\"%s\"]') && document."
		    "querySelectorAll('table.procs tbody tr').length === 1", pid);
		wait_js(script, 20);
		snprintf(script, sizeof(script), "document.querySelector("
		    "'table.procs tr[data-arg=\"%s\"]').click()", pid);
		run(script);
		wait_js("document.querySelector('form[data-form=ps-signal]')", 10);
		run("const f = document.querySelector('form[data-form="
		    "ps-signal]'); f.signal.value = 'TERM'; f.requestSubmit();");
		wait_js("document.querySelector('form[data-form=confirm]')", 5);
		run("document.querySelector('form[data-form=confirm]')."
		    "requestSubmit()");
		wait_js("document.querySelector('button[data-act=queue-run]')",
		    5);
		run("document.querySelector('button[data-act=queue-run]')."
		    "click()");
		wait_js("window.subBody.includes('gw') && document.body."
		    "textContent.includes('is not a process of jail gw')", 20);
		shot("7r-process-jail");
		snprintf(cmd, sizeof(cmd), "kill -0 %s 2>/dev/null", pid);
		ATF_CHECK(system(cmd) == 0);
		run("window.fetch = window.fetchP; document.querySelector("
		    "'button[data-act=ps-jail][data-arg=\"\"]') && document."
		    "querySelector('button[data-act=ps-jail][data-arg=\"\"]')."
		    "click()");
		snprintf(cmd, sizeof(cmd), "kill %s 2>/dev/null", pid);
		(void)system(cmd);
		run("document.querySelector('.dock > header') && document."
		    "querySelector('.dock > header').click()");
	}

	/*
	 * A log: its lines taken apart, the newest first; a text searched
	 * for on the host; and what is written while it is shown.
	 */
	run("document.querySelector('button.tab[data-arg=log]').click()");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "3 && document.querySelector('table.logs tbody tr b').textContent "
	    "=== 'cron' && document.querySelectorAll('label.lg-file option')"
	    ".length === 5", 20);
	run("const f = document.querySelector('form[data-form=lg-find]'); "
	    "f.text.value = 'publickey for'; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "1 && document.querySelector('table.logs tbody tr b').textContent "
	    "=== 'sshd'", 10);
	run("const f = document.querySelector('form[data-form=lg-find]'); "
	    "f.text.value = ''; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "3", 10);
	ATF_REQUIRE(system("printf 'Oct  5 12:00:09 web1 ntpd[5]: time set"
	    "\\nOct  5 12:00:10 web1 kernel: em0: link state changed to DOWN"
	    "\\n' >> log/messages") == 0);
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "5 && document.querySelector('table.logs tbody tr.l-warn td.msg')"
	    ".textContent.includes('changed to DOWN')", 15);
	shot("7s-log");
	run("const s = document.querySelector('label.lg-file select'); "
	    "s.value = 'auth.log'; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "1 && document.querySelector('table.logs tbody tr b').textContent "
	    "=== 'su'", 10);

	/* A jail's own logs (gw runs: its file beneath its root); the
	 * kernel's messages, or why not. */
	ATF_REQUIRE(system("mkdir -p jroot/var/log && printf 'Oct  5 12:00:11 "
	    "gw sshd[9]: the jail'\\''s own line\\n' > jroot/var/log/messages")
	    == 0);
	run("const s = document.querySelector('label.lg-file select'); "
	    "s.value = 'messages'; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === 5",
	    10);
	ATF_CHECK(js_true("document.querySelector('button[data-act=lg-jail]"
	    "[data-arg=gw]')"));
	if (js_true("document.querySelector('button[data-act=lg-jail]"
	    "[data-arg=gw]')")) {
		run("document.querySelector('button[data-act=lg-jail]"
		    "[data-arg=gw]').click()");
		wait_js("document.querySelector('table.logs tbody tr td.msg') "
		    "&& document.querySelector('table.logs tbody tr td.msg')."
		    "textContent === \"the jail's own line\"", 10);
		run("document.querySelector('button[data-act=lg-jail]"
		    "[data-arg=\"\"]').click()");
		wait_js("document.querySelectorAll('table.logs tbody tr')."
		    "length === 5", 10);
	}
	run("const s = document.querySelector('label.lg-file select'); "
	    "s.value = '@dmesg'; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelector('table.logs tbody tr') || document."
	    "querySelector('.notice.bad')", 10);
	/* What the kernel told the agent, in the same place. */
	run("const s = document.querySelector('label.lg-file select'); "
	    "s.value = '@events'; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelector('.stage').textContent.includes("
	    "'events, the newest first') && document.querySelector("
	    "'label.lg-file select').value === '@events'", 10);
	/* Told as it happens, not asked for: a limit of the memory's
	 * crossed is shown as the agent tells it, over the stream. */
	wait_js("document.querySelector('.stage').textContent.includes("
	    "'the moment the agent tells it')", 10);
	run("window.evt0 = performance.now(); window.lim = (cpu, mem) => "
	    "fetch('/restconf/data/arcana-console:hosts').then(r => r.json())"
	    ".then(j => Promise.all(j['arcana-console:hosts'].host.map(s => "
	    "fetch('/restconf/ds/ietf-datastores:candidate/arcana-fleet:fleet/"
	    "host=' + s.id + '/arcana-history:history', { method: 'PUT', "
	    "headers: { 'Content-Type': 'application/yang-data+json', "
	    "'X-Arcana': '1' }, body: JSON.stringify({ 'arcana-history:"
	    "history': { sampling: { step: 5, keep: 720, hold: 0, enabled: "
	    "true }, limits: { cpu: cpu, memory: mem, swap: 50, storage: 0 }, "
	    "rule: [] } }) }).then(() => fetch('/restconf/data/arcana-fleet:"
	    "fleet/host=' + s.id + '/ietf-netconf:commit', { method: 'POST', "
	    "headers: { 'Content-Type': 'application/yang-data+json', "
	    "'X-Arcana': '1' }, body: '{}' })))));");
	/* The agent samples every five seconds, then tells the fleet's
	 * stream, and the page draws it. */
	run("window.lim(90, 1);");
	wait_js("[...document.querySelectorAll('table.logs tbody tr')].some("
	    "r => r.textContent.includes('threshold') && r.textContent."
	    "includes('mem at'))", 40);
	/* Nothing was asked again for it: it came by itself. */
	ATF_CHECK(js_true("!performance.getEntriesByType('resource').some("
	    "e => e.name.includes('arcana-events:events/read') && "
	    "e.startTime > window.evt0)"));
	/* And the way back under, as well, while it stays followed. */
	run("window.lim(90, 90);");
	wait_js("[...document.querySelectorAll('table.logs tbody tr')].some("
	    "r => r.textContent.includes('back under its limit of 90%')) && "
	    "document.querySelector('.stage').textContent.includes("
	    "'the moment the agent tells it')", 40);
	shot("7r-events-live");
	run("const s = document.querySelector('label.lg-file select'); "
	    "s.value = 'auth.log'; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('table.logs tbody tr').length === "
	    "1", 10);

	/*
	 * How busy the hosts have been: the agent kept it by itself, and
	 * it is drawn as lines.
	 */
	run("document.querySelector('button[data-act=select-usage]').click()");
	wait_js("document.querySelectorAll('section.ucard').length === 2 && "
	    "document.querySelectorAll('section.ucard figure.uplot').length "
	    "=== 10 && document.querySelectorAll('section.ucard figure.uplot "
	    "svg path.line').length >= 10 && document.querySelectorAll("
	    "'.uplots.compare figure.uplot').length === 3 && document."
	    "querySelectorAll('.uplots.compare .ukey').length === 6", 30);
	ATF_CHECK(js_true("document.querySelector('.crumb.place').textContent "
	    "=== 'Utilization' && document.querySelector('section.ucard h4')"
	    ".textContent.includes('CPUs')"));
	run("document.querySelector('button[data-act=usage-window][data-arg="
	    "\"300\"]').click()");
	wait_js("document.querySelector('button[data-act=usage-window]"
	    "[data-arg=\"300\"].on')", 5);
	/*
	 * The network is all the interfaces or the one picked, by name;
	 * how the agent samples is said with what it takes, and set.
	 */
	ATF_CHECK(js_true("[...document.querySelectorAll('section.ucard "
	    "figure.uplot figcaption b')].some(b => /^Network · all [0-9]+ "
	    "interfaces$/.test(b.textContent)) && document.querySelector("
	    "'section.ucard h4 small').textContent.includes('every 5 s, 720 "
	    "kept (1 h)')"));
	if (js_true("document.querySelector('button[data-act=usage-net]"
	    ":not([data-value=\"\"])')")) {
		run("window.ifn = document.querySelector('button[data-act="
		    "usage-net]:not([data-value=\"\"])'); window.ifn = "
		    "window.ifn.dataset.value; document.querySelector("
		    "'button[data-act=usage-net]:not([data-value=\"\"])')."
		    "click()");
		wait_js("[...document.querySelectorAll('section.ucard "
		    "figure.uplot figcaption b')].some(b => b.textContent "
		    "=== 'Network · ' + window.ifn) && document.querySelector("
		    "'button[data-act=usage-net].on').dataset.value === "
		    "window.ifn", 5);
	}
	run("document.querySelectorAll('main, .stage').forEach(e => { "
	    "e.scrollTop = 0; })");
	usleep(300000);
	shot("7t-usage");
	run("document.querySelector('button[data-act=usage-cfg]').click()");
	wait_js("document.querySelector('form[data-form=usage-set]') && "
	    "document.querySelector('form[data-form=usage-set] small.dim')."
	    "textContent.includes('interfaces') && document.querySelector("
	    "'form[data-form=usage-set] input[name=cpu]').value === '90'", 5);
	shot("7t-usage-sampling");
	/* The limits of devices and jails, a line each. */
	run("const f = document.querySelector('form[data-form=usage-set]'); "
	    "f.step.value = '2'; f.keep.value = '50'; f.rules.value = "
	    "'net:lo0=1000000\\n jail-mem:web=1073741824\\n'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('section.ucard h4 small').textContent"
	    ".includes('every 2 s, 50 kept') && !document.querySelector("
	    "'form[data-form=usage-set]') && document.querySelectorAll("
	    "'section.ucard figure.uplot svg path.line').length >= 10", 30);
	ATF_CHECK(system("grep -q '^step=2$' history.conf && grep -q "
	    "'^keep=50$' history.conf") == 0);
	ATF_CHECK(system("grep -q '^rule=net:lo0=1000000$' history.conf && "
	    "grep -q '^rule=jail-mem:web=1073741824$' history.conf") == 0);
	/* Without the kernel's accounting, what turns it on is said; with
	 * it (the host's, the agent's kernel), never. */
	len = sizeof(racct);
	if (sysctlbyname("kern.racct.enable", &racct, &len, NULL, 0) == -1 ||
	    racct == 0)
		ATF_CHECK(js_true("document.querySelector('section.ucard "
		    "p.ujails') ? document.querySelector('section.ucard "
		    "p.ujails').textContent.includes('kern.racct.enable') : "
		    "document.querySelector('section.ucard .ujails')"));
	else
		ATF_CHECK(js_true("!document.querySelector('section.ucard "
		    "p.ujails')"));
	run("document.querySelector('section.ucard .uname').click()");
	wait_js("document.querySelector('button.tab[data-arg=log].on')", 5);
	part_hosttabs();
}

/* The host's Firewall tab, its layout in the side bar. */
static void
fw_open(void)
{

	run("document.querySelector('button.tab[data-arg=firewall]').click()");
	/* The layout is in the side bar, a line for each part, in place of
	 * the hosts; the light that says it is on is the switch. */
	wait_js("document.querySelectorAll('.fwrail .titem.fw').length >= 34 "
	    "&& document.querySelector('table.fw-layout tr.pick')", 20);
}

/*
 * The firewall: the layout with a tab for each of its parts; a
 * part's rules, those of now and those only kept; a rule added
 * now and kept; the kept rules as a text, and the files of the
 * host's own that it loads.
 */
static void
part_firewall_rules(void)
{
	int	i;

	fw_open();
	ATF_CHECK(js_true("document.querySelector('button.switch.on[data-act="
	    "fw-onoff]') && document.querySelector('.fw-count').textContent."
	    "includes('7 rules now') && !document.querySelector('.tree "
	    "[data-act=select-devices]')"));
	/* The chain drawn: rule 20's call into 9100 an arrow across, rule
	 * 5's skipto 500 a dashed one down the chain. */
	ATF_CHECK(js_true("document.querySelectorAll('svg.fwchain path.call:"
	    "not(.skip)').length === 1 && document.querySelectorAll('svg."
	    "fwchain path.call.skip').length === 1"));
	/* Each line said what it is, beside the graph. */
	ATF_CHECK(js_true("document.querySelector('svg.fwchain + ul.glegend "
	    "li.fw-call') && document.querySelector('svg.fwchain + ul.glegend "
	    "li.fw-skip')"));
	/* What the rules take: the busiest as bars, 9100 never matched
	 * (check-state at 200 and the returns pass, they are left out). */
	ATF_CHECK_MSG(js_true("document.querySelectorAll('ol.fwbusy li')."
	    "length >= 1 && !document.querySelector('ol.fwbusy').textContent."
	    "includes('call 9100') && getComputedStyle(document.querySelector("
	    "'ol.fwbusy .track i')).backgroundColor !== 'rgba(0, 0, 0, 0)' && "
	    "document.querySelector('ul.fwnever').textContent."
	    "includes('09100') && !document.querySelector('ul.fwnever')."
	    "textContent.includes('00200')"), "%s", "the rule load");
	shot("7o-firewall-layout");
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"10\"]')."
	    "click()");
	wait_js("document.querySelector('table.fw-rules tr[data-rule=\"1001\"]"
	    "') && document.querySelector('table.fw-rules tr[data-rule="
	    "\"1002\"].off')", 10);
	ATF_CHECK(js_true("document.querySelector('table.fw-rules tr[data-rule="
	    "\"1001\"]').textContent.includes('now, kept') && document."
	    "querySelector('table.fw-rules tr[data-rule=\"1002\"]')."
	    "textContent.includes('kept, not loaded') && document."
	    "querySelector('form[data-form=fw-add]').num.value === '1003'"));
	/* Read again while the part is shown: what a rule takes, drawn. */
	wait_js("document.querySelector('table.fw-rules tr[data-rule=\"1001\"]"
	    " svg.hits polyline') && document.querySelector('button.live.on"
	    "[data-act=fw-live]')", 30);
	shot("7o-firewall-hits");
	/* A rule dragged above another: its row opened with the number
	 * between, for Save to move it there. */
	run("const a = document.querySelector('table.fw-rules tr[data-rule="
	    "\"1999\"]'), b = document.querySelector('table.fw-rules "
	    "tr[data-rule=\"1001\"]'), d = new DataTransfer(), r = b."
	    "getBoundingClientRect(), y = r.top + 2; "
	    "a.dispatchEvent(new DragEvent('dragstart', { bubbles: true, "
	    "dataTransfer: d })); b.dispatchEvent(new DragEvent('dragover', "
	    "{ bubbles: true, cancelable: true, dataTransfer: d, clientY: y "
	    "})); b.dispatchEvent(new DragEvent('drop', { bubbles: true, "
	    "cancelable: true, dataTransfer: d, clientY: y })); "
	    "a.dispatchEvent(new DragEvent('dragend', { bubbles: true, "
	    "dataTransfer: d }));");
	wait_js("document.querySelector('table.fw-rules tr.editing[data-rule="
	    "\"1999\"] input[name=num]') && document.querySelector('table."
	    "fw-rules tr.editing[data-rule=\"1999\"] input[name=num]')."
	    "value === '1000'", 5);
	/* Not saved: the row closed again as it was. */
	run("document.querySelector('table.fw-rules tr.editing button"
	    "[data-act=fw-edit][data-arg=\"0\"]').click()");
	wait_js("!document.querySelector('table.fw-rules tr.editing')", 5);
	/* A rule's words offered as it is typed, by ipfw's order: after
	 * from, the addresses and the host's tables; then to. */
	run("const i = document.querySelector('form[data-form=fw-add] "
	    "input[name=rule]'); i.value = 'allow tcp from '; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("(() => { const o = [...document.querySelectorAll("
	    "'#fw-words option')].map(e => e.value); return o.includes("
	    "'allow tcp from any') && o.includes('allow tcp from me6') && "
	    "o.includes('allow tcp from table(T46)'); })()", 5);
	run("const i = document.querySelector('form[data-form=fw-add] "
	    "input[name=rule]'); i.value = 'allow tcp from any '; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("[...document.querySelectorAll('#fw-words option')].some(e => "
	    "e.value === 'allow tcp from any to')", 5);
	run("const i = document.querySelector('form[data-form=fw-add] "
	    "input[name=rule]'); i.value = 'sk'; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("[...document.querySelectorAll('#fw-words option')].some(e => "
	    "e.value === 'skipto')", 5);
	run("const i = document.querySelector('form[data-form=fw-add] "
	    "input[name=rule]'); i.value = ''; "
	    "i.dispatchEvent(new Event('input', { bubbles: true }));");
	run("const f = document.querySelector('form[data-form=fw-add]'); "
	    "f.num.value = '1500'; f.rule.value = 'allow tcp from any to me6 "
	    "8443 in'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('ipfw "
	    "add 1500'))", 20);
	ATF_CHECK(system("grep -q '^ipfw -q add 1500 allow tcp from any to me6 "
	    "8443 in$' ipfw.log && grep -q '^add 01500 allow tcp from any to "
	    "me6 8443 in$' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * Aliases: an address list made (a table of its name), then a
	 * rule written with it, kept with its own words and loaded as
	 * ipfw reads it; shown by its own words, ipfw's when hovered.
	 */
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-10\"]').click()");
	wait_js("document.querySelector('form[data-form=fw-alias]')", 10);
	run("const f = document.querySelector('form[data-form=fw-alias]'); "
	    "f.name.value = 'lan'; f.kind.value = 'addr'; f.value.value = "
	    "'10.0.0.0/8, 192.168.1.0/24'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.fwaliases') && document."
	    "querySelector('table.fwaliases').textContent.includes('$lan') && "
	    "document.querySelector('table.fwaliases').textContent.includes("
	    "'10.0.0.0/8 192.168.1.0/24')", 20);
	ATF_CHECK(system("grep -q '^ipfw -q table lan add 192.168.1.0/24$' "
	    "ipfw.log && grep -q '^#arcana alias lan addr$' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"10\"]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=fw-add] input[name=num]"
	    "') && document.querySelector('form[data-form=fw-add] input[name="
	    "rule]')", 10);
	run("const f = document.querySelector('form[data-form=fw-add]'); "
	    "f.num.value = '1600'; f.rule.value = 'allow tcp from $lan to me "
	    "443 in'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.fw-rules tr[data-rule=\"1600\"]"
	    " .aliased') && document.querySelector('table.fw-rules tr[data-rule"
	    "=\"1600\"] .aliased').textContent === 'allow tcp from $lan to me "
	    "443 in' && document.querySelector('table.fw-rules tr[data-rule="
	    "\"1600\"] .aliased').title.includes('table(lan)')", 20);
	ATF_CHECK(system("grep -q '^ipfw -q add 1600 allow tcp from table(lan) "
	    "to me 443 in$' ipfw.log && grep -q '^#arcana add 01600 allow tcp "
	    "from \\$lan to me 443 in$' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	/* A rule's number is one of its part's. */
	run("const f = document.querySelector('form[data-form=fw-add]'); "
	    "f.num.value = '5'; f.rule.value = 'allow ip from any to any'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('from 1000 to 1999'))", 5);
	/* A rule is pressed, and changed in its own row: the words it is
	 * kept with are the ones in the field; saved, the old one goes
	 * and the new one comes, now and kept. */
	wait_js("document.querySelector('table.fw-rules tr.pick[data-rule="
	    "\"1001\"]')", 20);
	run("document.querySelector('table.fw-rules tr.pick[data-rule=\"1001\"]"
	    "').click()");
	wait_js("document.querySelector('form[data-form=fw-edit] input[name="
	    "rule]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=fw-edit]')."
	    "rule.value === 'allow tcp from any to me6 22 in' && document."
	    "querySelector('form[data-form=fw-edit]').live.checked && document"
	    ".querySelector('form[data-form=fw-edit]').persist.checked"));
	shot("7o-firewall-part");
	/* One job: the new rule read by ipfw -n first, then one script of
	 * ipfw's, set 0's rule 1001 out and the new one in; an interface's
	 * pattern, quoted the shell's way, given to ipfw without its
	 * quotes. */
	run("const f = document.querySelector('form[data-form=fw-edit]'); "
	    "f.rule.value = 'allow tcp from any to me6 2222 in via \"wg[0-1]\"'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('ipfw "
	    "1001 changed: 1001 allow tcp from any to me6 2222'))", 20);
	/* The kept rules written by a step after it. */
	for (i = 0; i < 100 && system("grep -q '^add 01001 allow tcp from any "
	    "to me6 2222 in via wg\\[0-1\\]$' ipfw.rules") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -A3 '^ipfw -n /dev/stdin$' ipfw.log | grep -A2 "
	    "'^ipfw -q /dev/stdin$' | grep -A1 '^set 0 delete 1001$' | grep -q "
	    "'^add 1001 allow tcp from any to me6 2222 in via wg\\[0-1\\]$' && "
	    "! grep -q '^ipfw -q delete 1001$' ipfw.log && grep -q '^add "
	    "01001 allow tcp from any to me6 2222 in via wg\\[0-1\\]$' "
	    "ipfw.rules && ! grep -q 'me6 22 in' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	/*
	 * Two kept rules of one number are two rows; one deleted, by its
	 * words, the other stays.  A rule moved down where the numbers are
	 * packed: asked first, the rules in its way moved on by one, the
	 * farthest first, and none deleted.
	 */
	ATF_REQUIRE(system("printf 'add 01700 allow tcp from any to me 80 in\\n"
	    "add 01700 allow tcp from any to me 443 in\\nadd 01701 count ip "
	    "from any to any\\nadd 01702 count tcp from any to any\\n' >> "
	    "ipfw.rules") == 0);
	wait_js("document.querySelectorAll('table.fw-rules tr[data-rule="
	    "\"1700\"]').length === 2", 30);
	click_when("table.fw-rules tr[data-arg='1700/1']", 5);
	click_when("tr.editing button[data-act=fw-del]", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t."
	    "textContent.includes('ipfw delete 1700'))", 30);
	for (i = 0; i < 50 && system("grep -q '^add 01700 allow tcp from any "
	    "to me 80 in$' ipfw.rules && ! grep -q '^add 01700 allow tcp from "
	    "any to me 443 in$' ipfw.rules && grep -q '^add 01600 ' ipfw.rules")
	    != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 50, "the one rule of 1700 is not deleted alone: %s",
	    "see ipfw.rules");
	if (i >= 50)
		(void)system("grep -n '' ipfw.rules >&2; tail -20 ipfw.log >&2");

	run("document.querySelector('.dock > header').click()");
	wait_js("document.querySelectorAll('table.fw-rules tr[data-rule="
	    "\"1700\"]').length === 1", 30);
	click_when("table.fw-rules tr[data-arg='1700/0']", 5);
	click_when("tr.editing button[data-act=fw-move][data-arg=down]", 5);
	wait_js("document.querySelector('form[data-form=confirm]') && document."
	    "querySelector('.modal').textContent.includes('01702 becomes 01703') && "
	    "document.querySelector('.modal').textContent.includes('takes "
	    "01702')", 5);
	shot("7o-firewall-make-room");
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t."
	    "textContent.includes('ipfw renumber 1702 1703 1700 1702'))", 30);
	for (i = 0; i < 50 && system("grep -q '^add 01701 count ip from any to "
	    "any$' ipfw.rules && grep -q '^add 01702 allow tcp from any to me 80 "
	    "in$' ipfw.rules && grep -q '^add 01703 count tcp from any to any$' "
	    "ipfw.rules && ! grep -q '^add 01700' ipfw.rules") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 50, "the rules are not moved on to make room: %s",
	    "see ipfw.rules");
	if (i >= 50)
		(void)system("grep -n '' ipfw.rules >&2");
	run("document.querySelector('.dock > header').click()");
	ATF_REQUIRE(system("sed -i '' -e '/^add 0170[0-3] /d' ipfw.rules") == 0);
}

/* Rule 1500 kept, as part_firewall_rules adds it. */
static void
fw_kept_1500(void)
{

	ATF_REQUIRE(system("printf 'add 01500 allow tcp from any to me6 8443 "
	    "in\\n' >> ipfw.rules") == 0);
}

/*
 * The kept rules as a text, the connections let through now, and the
 * files of the host's own that the firewall loads, read as that text.
 */
static void
part_firewall_files(void)
{

	fw_kept_1500();
	fw_open();
	/* The kept rules as a text, and the connections let through now,
	 * read again by themselves. */
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"-3\"]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=fw-text] textarea') && "
	    "document.querySelector('form[data-form=fw-text] textarea').value."
	    "includes('add 01500 allow')", 10);
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"-2\"]')."
	    "click()");
	wait_js("document.querySelectorAll('table.fw-dyn tbody tr').length === "
	    "2 && document.querySelector('table.fw-dyn').textContent.includes("
	    "'2001:db8::9 51234 <-> 2001:db8::1 22') && document.querySelector("
	    "'button.live.on[data-act=fw-live]')", 20);
	shot("7o-firewall-dynamic");
	/* A file of the host's own that the firewall loads now, as
	 * rc.conf names it: read again with the rules. */
	ATF_REQUIRE(system("printf -- '-f flush\\nadd 100 allow ip from any "
	    "to any via lo0\\n' > host.rules && printf 'firewall_type=\"%s/"
	    "host.rules\"\\n' \"$(pwd)\" >> rc.conf") == 0);
	/* Read with GET, or over the console's socket. */
	run("window.fwn = 0; window.fetch1 = window.fetch; window.fetch = "
	    "function (u, o) { if (String(u).endsWith('/arcana-firewall:"
	    "firewall')) window.fwn++; return window.fetch1(u, o); }; const os "
	    "= WebSocket.prototype.send; WebSocket.prototype.send = function "
	    "(m) { if (String(m).includes('\"path\":\"arcana-firewall:"
	    "firewall\"')) window.fwn++; return os.call(this, m); };");
	wait_js("window.fwn >= 2", 15);
	run("window.fetch = window.fetch1;");
	/* A state pressed leads to the rule that made it. */
	run("document.querySelector('table.fw-dyn tbody tr').click()");
	wait_js("document.querySelector('table.fw-rules tr[data-rule=\"1001\"]"
	    "')", 10);
	/*
	 * That file loaded as the kept rules' text, not kept until Keep:
	 * the migration's dry run, rc.firewall's own rules (as the kernel
	 * has them) before the file's.
	 */
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"-3\"]')."
	    "click()");
	click_when("button[data-act=fw-load-rc]", 10);
	wait_js("document.querySelector('form[data-form=fw-text] textarea')"
	    ".value.startsWith('# rc.firewall\\'s own, as the kernel has "
	    "them:\\n') && document.querySelector('form[data-form=fw-text] "
	    "textarea').value.endsWith('# left out, applying does it: -f "
	    "flush\\nadd 100 allow ip from any to any via lo0\\n') && "
	    "document.querySelector('.notice.info').textContent.includes("
	    "'host.rules, with rc.firewall')", 10);
	shot("7p-firewall-load-rc");
	ATF_CHECK(system("grep -q 'add 01500 allow' ipfw.rules && ! grep -q "
	    "'via lo0' ipfw.rules") == 0);
	/* A script of the host's own, as firewall_script names it, read
	 * first: its ipfw commands taken out, its own lines as comments. */
	ATF_REQUIRE(system("printf '#!/bin/sh\\nfwcmd=\"/sbin/ipfw -q\"\\n"
	    "${fwcmd} add 200 allow ip from any to any via lo0\\n' > fw.sh && "
	    "printf 'firewall_script=\"%s/fw.sh\"\\n' \"$(pwd)\" >> rc.conf")
	    == 0);
	/* Read again: a read still on its way is not asked twice, so the
	 * tab is refreshed until the page has the script's name. */
	run("document.querySelector('.fwrail .titem.fw[data-arg=\"-3\"]')."
	    "click()");
	wait_js("(() => { const b = document.querySelector('button[data-act="
	    "fw-load-rc]'); if (b && b.title.includes('fw.sh')) return true; "
	    "if (!window.fwk || Date.now() - window.fwk > 3000) { window.fwk "
	    "= Date.now(); document.querySelector('button[data-act=refresh]')"
	    "?.click(); } return false; })()", 30);
	/* Disabled while the kept rules' read is on its way. */
	click_when("button[data-act=fw-load-rc]", 10);
	wait_js("document.querySelector('form[data-form=fw-text] textarea')"
	    ".value === '# left out, the script\\'s own: fwcmd=\"/sbin/ipfw -q\""
	    "\\nadd 200 allow ip from any to any via lo0\\n'", 10);
	ATF_REQUIRE(system("sed -i '' -e '/^firewall_type=/d' -e "
	    "'/^firewall_script=/d' rc.conf") == 0);
	/*
	 * Kept through the fleet mount: a first commit that would boot
	 * other rules than those loaded is the host's to refuse, and the
	 * file stays as it was; a change made from a file changed
	 * meanwhile is refused before it is sent, and the file keeps what
	 * was put in it.
	 */
	run("const f = document.querySelector('form[data-form=fw-text]'); "
	    "f.text.value = 'add 01500 allow tcp from any to me6 8443 in\\n"
	    "add 01501 allow tcp from any to me6 8444 in\\n'; f.requestSubmit("
	    "f.querySelector('button[value=write]'));");
	wait_js("document.querySelector('.notice.bad') && document."
	    "querySelector('.notice.bad').textContent.includes('first "
	    "commit')", 30);
	ATF_CHECK(system("grep -q '^add 01501 allow' ipfw.rules") != 0);
	ATF_REQUIRE(system("printf 'add 01502 allow tcp from any to me6 8445 "
	    "in\\n' >> ipfw.rules") == 0);
	run("const f = document.querySelector('form[data-form=fw-text]'); "
	    "f.text.value = 'add 01500 allow tcp from any to me6 8443 in\\n'; "
	    "f.requestSubmit(f.querySelector('button[value=write]'));");
	wait_js("document.querySelector('.notice.bad') && document."
	    "querySelector('.notice.bad').textContent.includes('somebody "
	    "changed it')", 20);
	ATF_CHECK(system("grep -q '^add 01502 allow' ipfw.rules") == 0);
}

/*
 * A table and what is in it, an entry more; what Apply would
 * change; a packet followed through the rules; NAT and QoS by
 * forms; the firewall of a jail with a network of its own.
 */
static void
part_firewall_objects(void)
{
	int	i;

	fw_open();
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-4\"]').click()");
	wait_js("document.querySelectorAll('table.fwentries tbody tr').length "
	    "=== 2 && document.querySelector('section.fwtable h4').textContent"
	    ".includes('T46')", 10);
	run("const f = document.querySelector('form[data-form=fw-entry]'); "
	    "f.key.value = '198.51.100.0/24'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^ipfw -q table T46 add "
	    "198.51.100.0/24$' ipfw.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q table T46 add 198.51.100.0/24$' "
	    "ipfw.log") == 0);
	run("document.querySelector('.dock > header').click()");
	shot("7o-firewall-tables");
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-6\"]').click()");
	wait_js("document.querySelector('table.fw-diff tr.d-add') && document."
	    "querySelector('table.fw-diff tr.d-del') && document."
	    "querySelector('.stage').textContent.includes('added ·')", 10);
	shot("7o-firewall-diff");
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-7\"]').click()");
	wait_js("document.querySelector('form[data-form=fw-trace]')", 10);
	run("const f = document.querySelector('form[data-form=fw-trace]'); "
	    "f.src.value = '2001:db8::9'; f.dst.value = '2001:db8::1'; "
	    "f.port.value = '22'; f.requestSubmit();");
	/* The agent walks the ruleset (path-check): the call into 9100 is
	 * followed, the rule after it decides, as the kernel would. */
	wait_js("document.querySelectorAll('ol.fw-steps li').length === 2 && "
	    "document.querySelector('ol.fw-steps li').textContent.includes("
	    "'call 9100') && document.querySelector('ol.fw-steps li.decides')"
	    ".textContent.includes('65535') && document.querySelector('.stage "
	    ".fw-steps + .notice').textContent.includes('Dropped') && document."
	    "querySelector('.fw-tctx a[href^=\"#/troubleshoot?src=2001%3Adb8"
	    "%3A%3A9\"]')", 20);
	shot("7o-firewall-trace");
	/* And the kernel's own answer, for an address: the packets it
	 * decided, each with the rule that did, a press away. */
	ATF_CHECK(js_true("document.querySelector('form[data-form=fw-ktrace]')"
	    ".address.value === '2001:db8::1'"));
	run("const f = document.querySelector('form[data-form=fw-ktrace]'); "
	    "f.address.value = '10.0.0.2'; f.seconds.value = '3'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('table.ktrace tbody tr') && document."
	    "querySelector('table.ktrace tbody tr').textContent.includes("
	    "'pass') && document.querySelector('table.ktrace button[data-act="
	    "fw-goto][data-arg=\"100\"]')", 20);
	ATF_CHECK(system("grep -q '^tick-3s$' trace.d") == 0);
	shot("7o-firewall-ktrace");
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-5\"]').click()");
	wait_js("document.querySelector('form[data-form=fw-object] select')",
	    10);
	/* A NAT instance and a pipe, by what they are: ipfw's words made
	 * of the forms, and kept. */
	run("const f = document.querySelector('form[data-form=fw-nat]'); "
	    "f.num.value = '7'; f.what.value = 'em0'; f.deny_in.checked = "
	    "true; f.redirects.value = 'tcp 10.0.0.5:80 8080\\nudp "
	    "10.0.0.6:53 53'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^nat 7 config' ipfw.rules "
	    "2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q nat 7 config if em0 same_ports "
	    "deny_in redirect_port tcp 10.0.0.5:80 8080 redirect_port udp "
	    "10.0.0.6:53 53$' ipfw.log && grep -q '^nat 7 config if em0 "
	    "same_ports deny_in' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	shot("7o-firewall-objects");
	/*
	 * QoS: dummynet's pipes, schedulers and queues read as what they
	 * are; a pipe, a queue and a rule that sends to it, by forms.
	 */
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-9\"]').click()");
	wait_js("[...document.querySelectorAll('table.qos-pipes tbody tr')]"
	    ".some(r => r.textContent.includes('10 Mbit/s') && r.textContent"
	    ".includes('1%') && r.textContent.includes('each destination "
	    "address'))", 10);
	ATF_CHECK(js_true("[...document.querySelectorAll('table.qos-scheds "
	    "tbody tr')].some(r => r.textContent.includes('WF2Q+') && r."
	    "textContent.includes('each source /24'))"));
	ATF_CHECK(js_true("[...document.querySelectorAll('table.qos-queues "
	    "tbody tr')].some(r => r.cells[2].textContent === '30')"));
	run("document.querySelector('button[data-act=fw-qos-new][data-arg="
	    "pipe]').click()");
	wait_js("document.querySelector('form[data-form=fw-qos] input[name="
	    "bw]')", 5);
	/* What is not a number is said, and nothing is done. */
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '3'; f.bw.value = 'fast'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('are numbers'))", 5);
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '3'; f.bw.value = '20'; f.delay.value = '15'; "
	    "f.plr.value = '1'; f.mask.value = 'src'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* ipfw first, then the kept line. */
	for (i = 0; i < 200 && system("grep -q '^pipe 3 config' ipfw.rules "
	    "2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q pipe 3 config bw 20Mbit/s delay "
	    "15 plr 0.01 mask src-ip 0xffffffff$' ipfw.log && grep -q '^pipe 3 "
	    "config bw 20Mbit/s' ipfw.rules") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Configured again: one line of it kept, the new. */
	run("document.querySelector('button[data-act=fw-qos-new][data-arg="
	    "pipe]').click()");
	wait_js("document.querySelector('form[data-form=fw-qos] input[name="
	    "bw]')", 5);
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '3'; f.bw.value = '30'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^pipe 3 config bw 30' "
	    "ipfw.rules 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("test $(grep -c '^pipe 3 config' ipfw.rules) = 1") ==
	    0);
	run("document.querySelector('.dock > header').click()");
	/* A scheduler: its mask before its type, as ipfw takes it. */
	run("document.querySelector('button[data-act=fw-qos-new][data-arg="
	    "sched]').click()");
	wait_js("document.querySelector('form[data-form=fw-qos] select[name="
	    "type]')", 5);
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '3'; f.type.value = 'fq_codel'; f.mask.value = "
	    "'src'; f.target.value = '5'; f.interval.value = '100'; "
	    "f.ecn.checked = true; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^sched 3 config' ipfw.rules "
	    "2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q sched 3 config pipe 3 mask src-ip "
	    "0xffffffff type fq_codel target 5ms interval 100ms ecn$' ipfw.log")
	    == 0);
	run("document.querySelector('.dock > header').click()");
	/* A queue on scheduler 1, and a rule that sends to it. */
	run("document.querySelector('button[data-act=fw-qos-new][data-arg="
	    "queue]').click()");
	wait_js("document.querySelector('form[data-form=fw-qos] select[name="
	    "sched]')", 5);
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '4'; f.weight.value = '20'; f.mask.value = 'dst'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^ipfw -q queue 4 config' "
	    "ipfw.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q queue 4 config sched 1 weight 20 "
	    "mask dst-ip 0xffffffff$' ipfw.log") == 0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('button[data-act=fw-qos-new][data-arg="
	    "rule]').click()");
	wait_js("document.querySelector('form[data-form=fw-qos] select[name="
	    "target]')", 5);
	run("const f = document.querySelector('form[data-form=fw-qos]'); "
	    "f.num.value = '5000'; f.target.value = 'pipe 1'; f.proto.value = "
	    "'tcp'; f.port.value = '443'; f.dir.value = 'out'; f.via.value = "
	    "'em0'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q 'add 5000 pipe 1' ipfw.log "
	    "2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q 'add 5000 pipe 1 tcp from any to any "
	    "dst-port 443 out via em0' ipfw.log") == 0);
	run("document.querySelector('.dock > header').click()");
	shot("7p-firewall-qos");
	/* Taken away, and out of the kept rules. */
	run("document.querySelector('button[data-act=fw-qos-del][data-arg="
	    "pipe][data-value=\"1\"]').click()");
	click_when(".modal button.danger", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q '^ipfw -q pipe 1 delete' "
	    "ipfw.log 2>/dev/null") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^ipfw -q pipe 1 delete' ipfw.log") == 0);
	run("document.querySelector('.dock > header').click()");
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-8\"]').click()");
	wait_js("document.querySelector('.stage').textContent.includes("
	    "'Logged packets')", 10);
	run("document.querySelector('.fwrail li[data-act=fw-jail]:not("
	    "[data-arg=\"\"])') && document.querySelector('.fwrail "
	    "li[data-act=fw-jail]:not([data-arg=\"\"])').click()");
	usleep(700000);
	run("document.querySelector('.fwrail li[data-act=fw-jail][data-arg="
	    "\"\"]').click()");
	wait_js("document.querySelector('table.fw-layout')", 20);
	/* Back to the hosts, and to the layout again. */
	run("document.querySelector('.fwrail button[data-act=fw-rail]')."
	    "click()");
	wait_js("document.querySelector('.tree [data-act=select-devices]') && "
	    "document.querySelector('.fwbar button[data-act=fw-rail]')", 5);
	run("document.querySelector('.fwbar button[data-act=fw-rail]').click()");
	wait_js("document.querySelector('.fwrail .titem.fw')", 5);
}

/*
 * Apply needs net.inet.ip.fw.dyn_keep_states, and tables_sets for
 * a kept table: neither set, the page asks, saying what each does
 * and why; Set and apply sets them, and the kernel refusing one
 * is said with why, nothing applied.  Once they are set, Apply
 * goes on.  Then a bridge, and geneve tunnels.
 */
static void
part_firewall_apply(void)
{
	int	i;

	fw_kept_1500();
	fw_open();
	ATF_REQUIRE(system("printf 'table T46 create type addr\\n' >> "
	    "ipfw.rules && printf 'net.inet.ip.fw.dyn_keep_states=0\\n"
	    "net.inet.ip.fw.tables_sets=0\\n' > fw.sysctl && touch "
	    "tables-busy") == 0);
	/* A read on its way is not asked again, and may have begun before
	 * the files changed: the refresh asked once none is. */
	wait_js("!document.querySelector('.fwbar .fresh.reading')",
	    10);
	run("document.querySelector('.fwbar button[data-act=refresh]')"
	    ".click()");
	usleep(300000);
	wait_js("!document.querySelector('.fwbar .fresh.reading')",
	    10);
	run("document.querySelector('button[data-act=fw-apply]').click()");
	wait_js("document.querySelector('.fw-ask') && document.querySelector("
	    "'.fw-ask').textContent.includes('net.inet.ip.fw.dyn_keep_states "
	    "is 0') && document.querySelector('.fw-ask').textContent.includes("
	    "'net.inet.ip.fw.tables_sets is 0')", 10);
	ATF_CHECK(js_true("!document.querySelector('.modal') && document."
	    "querySelector('.fw-ask').textContent.includes('connections they "
	    "let through') && document.querySelector('.fw-ask').textContent."
	    "includes('/etc/sysctl.conf')"));
	shot("7o-firewall-apply-ask");
	run("document.querySelector('button[data-act=fw-set-apply]').click()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.fw-ask') && document.querySelector("
	    "'.fw-ask').textContent.includes('The kernel refused "
	    "net.inet.ip.fw.tables_sets=1') && document.querySelector("
	    "'.fw-ask').textContent.includes('Device busy') && !document."
	    "querySelector('.fw-ask button[data-act=fw-set-apply][disabled]')",
	    20);
	ATF_CHECK(js_true("document.querySelector('.fw-ask').textContent."
	    "includes('every rule that uses a table is in set 0')"));
	ATF_CHECK(system("grep -q '^net.inet.ip.fw.dyn_keep_states=1$' "
	    "fw.sysctl && ! grep -q 'set swap' ipfw.log") == 0);
	run("document.querySelector('.dock.open > header') && "
	    "document.querySelector('.dock.open > header').click()");
	wait_js("!document.querySelector('.dock.open')", 5);
	shot("7o-firewall-apply-refused");
	ATF_REQUIRE(unlink("tables-busy") == 0);
	run("document.querySelector('button[data-act=fw-set-apply]').click()");
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 200 && system("grep -q "
	    "'^net.inet.ip.fw.tables_sets=1$' fw.sysctl") != 0; i++)
		usleep(50000);
	ATF_CHECK(system("grep -q '^net.inet.ip.fw.tables_sets=1$' "
	    "fw.sysctl") == 0);
	run("document.querySelector('.dock.open > header') && "
	    "document.querySelector('.dock.open > header').click()");
	/* Set, and read again: Apply goes on.  Rules the kernel has and
	 * that are not kept would be gone: said first, by number, and the
	 * word typed to go on. */
	wait_js("document.querySelector('form[data-form=confirm] "
	    "input[name=typed]')", 20);
	{
		ucl_object_t	*t = js("return document.querySelector('.modal')"
		    ".textContent");

		ATF_CHECK_MSG(js_true("document.querySelector('.modal')."
		    "textContent.includes('would be gone')"), "%s", t != NULL ?
		    ucl_object_tostring_forced(t) : "?");
		if (t != NULL)
			ucl_object_unref(t);
	}
	shot("7o-firewall-apply-gone");
	run("const f = document.querySelector('form[data-form=confirm]'); "
	    "f.typed.value = 'apply'; f.typed.dispatchEvent(new Event('input', "
	    "{bubbles: true})); f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('ipfw "
	    "apply'))", 40);
	ATF_CHECK(system("grep -q '^ipfw -q set disable 1$' ipfw.log && [ "
	    "\"$(grep -c 'set swap 0 1' ipfw.log)\" = 1 ] && grep -q '^ipfw "
	    "-q -f delete set 1$' ipfw.log && grep -q '^add 01500 set 1 allow' "
	    "loaded.rules") == 0);
	run("document.querySelector('.dock > header').click()");

	/*
	 * A bridge, drawn as a switch: each port by what the spanning tree
	 * made of it; a member that has an address is marked; a port made
	 * an access port.
	 */
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind][data-arg="
	    "bridges]')", 10);
	run("document.querySelector('button[data-act=net-kind][data-arg="
	    "bridges]').click()");
	wait_js("document.querySelectorAll('.pane.bridge .ports .port').length "
	    "=== 3", 20);
	ATF_CHECK(js_true("document.querySelector('.ports .port.st-forwarding')"
	    ".textContent.includes('epair5a') && document.querySelector("
	    "'.ports .port.st-discarding').textContent.includes('tap3') && "
	    "document.querySelector('.ports .port.st-nostp').textContent."
	    "includes('trunk 10-20,30') && document.querySelector('.ports "
	    ".port.st-nostp .warn') && document.querySelector('.pane.bridge')."
	    "textContent.includes('filters VLANs')"));
	/* What it has learned, and its own options, unfolded and set. */
	ATF_CHECK(js_true("document.querySelector('table.brmac') && document."
	    "querySelector('table.brmac').textContent.includes("
	    "'02:00:00:00:00:01') && document.querySelector('form[data-form="
	    "br-set] input[name=priority]')"));
	shot("7p-bridge");
	/* A bridge's box folds at its head, and unfolds. */
	run("document.querySelector('.pane.bridge .boxhead .chev').click()");
	wait_js("!document.querySelector('.pane.bridge .ports') && document."
	    "querySelector('.pane.bridge .boxhead.shut')", 5);
	run("document.querySelector('.pane.bridge .boxhead .chev').click()");
	wait_js("document.querySelector('.pane.bridge .ports')", 5);
	run("document.querySelector('.ports .port.st-nostp').click()");
	wait_js("document.querySelector('form[data-form=br-port]')", 5);
	ATF_CHECK(js_true("document.querySelector('.pane.bridge .notice.warn')"
	    ".textContent.includes('192.0.2.7')"));
	run("const f = document.querySelector('form[data-form=br-port]'); "
	    "f.mode.value = 'access'; f.untagged.value = '30'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('bridge0 "
	    "access'))", 20);
	ATF_CHECK(system("grep -q '^bridge0 ifuntagged em1 30 iftagged em1 "
	    "none$' ifconfig.log") == 0);
	run("document.querySelector('.dock > header').click()");

	/* Geneve tunnels: both modes; one made, to a group. */
	wait_js("document.querySelector('button[data-act=net-kind][data-arg="
	    "geneve]')", 20);
	run("document.querySelector('button[data-act=net-kind][data-arg="
	    "geneve]').click()");
	wait_js("document.querySelectorAll('table.geneve tbody tr.pick')."
	    "length === 2", 20);
	ATF_CHECK(js_true("document.querySelector('table.geneve').textContent."
	    "includes('l3') && document.querySelector('table.geneve')."
	    "textContent.includes('[ff08::db8:1]:6081')"));
	run("document.querySelector('button[data-act=gn-pick][data-arg=\"+\"]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=gn-set] select[name="
	    "mode]')", 5);
	shot("7q-geneve");
	run("const f = document.querySelector('form[data-form=gn-set]'); "
	    "f.name.value = 'geneve9'; f.mode.value = 'l3'; f.id.value = '9'; "
	    "f.local.value = '192.0.2.1'; f.group.value = '239.0.0.9'; "
	    "f.dev.value = 'em0'; f.ttl.value = 'inherit'; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => t.textContent.includes('geneve9 "
	    "create'))", 20);
	ATF_CHECK(system("grep -q '^geneve9 create genevemode l3 geneveid 9 "
	    "genevelocal 192.0.2.1 genevegroup 239.0.0.9 genevedev em0 "
	    "genevettl inherit genevelearn -genevedscpinherit "
	    "-geneveexternal up$' ifconfig.log") == 0);
	run("document.querySelector('.dock > header').click()");
}

/* The console keeps mutes a and b of the host, and not c. */
static void
mute_kept(const char *a, const char *b, const char *c)
{
	char	test[400];

	snprintf(test, sizeof(test), "grep -A4 notify_mute data/servers.json "
	    "| grep -q '\"%s\"' && grep -A4 notify_mute data/servers.json | "
	    "grep -q '\"%s\"' && ! grep -A4 notify_mute data/servers.json | "
	    "grep -q '\"%s\"'", a, b, c);
	ATF_CHECK_MSG(host_has(test), "mutes kept are not %s and %s alone", a,
	    b);
}

/*
 * How the host is reached, on its summary: the agent's listener,
 * the console's own connection among those open now.  A local
 * socket is not switched to anything.  Its rollback timer, the
 * alerts it is left out of, the host as a bundle and a template,
 * and its connections read again while shown.
 */
static void
part_firewall_host(void)
{

	host_tabs();
	run("document.querySelector('button.tab[data-arg=summary]').click()");
	wait_js("document.querySelector('.transport ul.listeners li.up') && "
	    "document.querySelector('table.sessions tbody tr')", 20);
	/* The drift box: the host's addresses beyond the fake rc.conf,
	 * each with its origin and api-path. */
	wait_js("document.querySelector('#drift table.drift tbody tr')", 20);
	ATF_CHECK(js_true("document.querySelector('#drift').textContent."
	    "includes('Configuration drift') && [...document.querySelectorAll("
	    "'#drift table.drift tbody tr')].some(r => r.textContent.includes("
	    "'/ietf-interfaces:interfaces/interface=') && (r.textContent."
	    "includes('the kernel') || r.textContent.includes('learned') || "
	    "r.textContent.includes('set by hand')))"));
	ATF_CHECK(js_true("document.querySelector('.transport ul.listeners')."
	    "textContent.includes('the console\\'s way in') && !document."
	    "querySelector('button[data-act=tr-switch]') && document."
	    "querySelector('table.sessions tbody').textContent.includes("
	    "'unix')"));
	/* A line is the address, and what it means is said when hovered. */
	ATF_CHECK(js_true("!document.querySelector('.transport ul.listeners')"
	    ".textContent.includes('title=') && document.querySelector("
	    "'.transport ul.listeners li').title.length > 10"));
	/* Green is before the console's own way in, and before no other. */
	ATF_CHECK(js_true("document.querySelectorAll('.transport ul.listeners "
	    "li.up').length === 1 && document.querySelector('.transport "
	    "ul.listeners li.up .chip')"));
	shot("1e-transport");
	/* Its certificate: a local socket has none, and says so. */
	wait_js("document.querySelector('section.tlscert') && document."
	    "querySelector('section.tlscert').textContent.includes('local "
	    "socket only')", 20);

	/*
	 * The host's rollback timer, beside it: saved, said, and the
	 * agent's own again when emptied.
	 */
	ATF_CHECK(js_true("document.querySelector('form[data-form=tr-safe]') "
	    "!== null && document.body.textContent.includes('Rollback "
	    "timer')"));
	/* Emptied where there is none: saved, nothing to take out. */
	run("var f = document.querySelector('form[data-form=tr-safe]'); "
	    "f.querySelector('input[name=wait]').value = ''; "
	    "f.requestSubmit();");
	wait_js("document.body.textContent.includes('Rollback timer saved')",
	    10);
	ATF_CHECK(js_true("!document.body.textContent.includes('rollback "
	    "timer was not saved')"));
	run("var f = document.querySelector('form[data-form=tr-safe]'); "
	    "f.querySelector('input[name=wait]').value = '30'; "
	    "f.requestSubmit();");
	wait_js("document.body.textContent.includes('This host waits 30 s')",
	    10);
	run("var f = document.querySelector('form[data-form=tr-safe]'); "
	    "f.querySelector('input[name=wait]').value = ''; "
	    "f.requestSubmit();");
	wait_js("document.body.textContent.includes('its agent\\'s own')",
	    10);
	/* Its agent says its own; Settings' for every host comes before
	 * it, told there host by host, and here. */
	wait_js("document.body.textContent.includes(\"its agent's own <code>"
	    "\") || document.body.textContent.includes('-w says: 60 s')", 10);
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	click_when("button[data-act=set-tab][data-arg=console]", 10);
	wait_js("document.querySelector('table.safehosts tbody tr') && "
	    "document.querySelector('table.safehosts').textContent.includes("
	    "\"its agent's\") && document.querySelector('table.safehosts')."
	    "textContent.includes('60 s')", 10);
	run("const f = document.querySelector('form[data-form=settings]'); "
	    "f.safe_wait.value = '45'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('table.safehosts tbody tr')]."
	    "every(r => r.textContent.includes('45 s') && r.textContent."
	    "includes(\"every host's\"))", 10);
	shot("1f-rollback-hosts");
	run("const f = document.querySelector('form[data-form=settings]'); "
	    "f.safe_wait.value = ''; f.requestSubmit();");
	wait_js("![...document.querySelectorAll('table.safehosts tbody tr')]."
	    "some(r => r.textContent.includes('45 s'))", 10);
	host_open(NULL);
	host_tab("alerts");

	/* What of the host the alerts leave out: its utilization ticked,
	 * said on Settings' table, and nothing again. */
	wait_js("document.querySelector('form[data-form=tr-mute] "
	    "input[name=utilization]')", 10);
	run("var f = document.querySelector('form[data-form=tr-mute]'); "
	    "f.querySelector('input[name=utilization]').checked = true; "
	    "f.requestSubmit();");
	wait_js("document.body.textContent.includes('Alerts of the host "
	    "saved')", 10);
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("document.querySelector('form[data-form=settings-alerts] "
	    "input[name=notify_cooldown]') && [...document.querySelectorAll("
	    "'table.mutehosts tbody tr')].some(r => r.textContent.includes("
	    "'utilization'))", 10);
	shot("1g-alert-mutes");
	host_open(NULL);
	host_tab("alerts");
	wait_js("document.querySelector('form[data-form=tr-mute] "
	    "input[name=utilization]:checked')", 10);
	run("var f = document.querySelector('form[data-form=tr-mute]'); "
	    "f.querySelector('input[name=utilization]').checked = false; "
	    "f.requestSubmit();");
	ATF_REQUIRE_MSG(host_has("! grep -q notify_mute data/servers.json"),
	    "the console did not clear the host's mute");
	/* The checked attribute reflects the saved state after the refresh. */
	wait_js("document.querySelector('form[data-form=tr-mute] "
	    "input[name=utilization]:not([checked]):not(:checked)')", 10);
	/* Two at once, each way, in one request: ticked, then one unticked
	 * and another ticked, then two unticked; the console keeps each. */
	run("var f = document.querySelector('form[data-form=tr-mute]'); "
	    "f.querySelector('input[name=utilization]').checked = true; "
	    "f.querySelector('input[name=sessions]').checked = true; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=tr-mute] "
	    "input[name=utilization][checked]:checked') && document.querySelector("
	    "'form[data-form=tr-mute] input[name=sessions][checked]:checked')", 10);
	mute_kept("utilization", "sessions", "all");
	run("var f = document.querySelector('form[data-form=tr-mute]'); "
	    "f.querySelector('input[name=utilization]').checked = false; "
	    "f.querySelector('input[name=all]').checked = true; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=tr-mute] "
	    "input[name=utilization]:not([checked]):not(:checked)') && "
	    "document.querySelector('form[data-form=tr-mute] "
	    "input[name=all][checked]:checked')", 10);
	mute_kept("sessions", "all", "utilization");
	run("var f = document.querySelector('form[data-form=tr-mute]'); "
	    "f.querySelector('input[name=sessions]').checked = false; "
	    "f.querySelector('input[name=all]').checked = false; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=tr-mute]') && "
	    "!document.querySelector('form[data-form=tr-mute] "
	    "input:is([checked], :checked)')", 10);
	ATF_CHECK(js_true("!document.body.textContent.includes('was not "
	    "saved')"));
	ATF_CHECK_MSG(host_has("! grep -q notify_mute data/servers.json"),
	    "a mute is left");
	host_tab("summary");

	/*
	 * The host as a whole: saved as a bundle, JSON and YAML, the files
	 * Arcana manages in it (those of the test's tree, --root); a bundle
	 * from a file, changed, checked first: the file it changes said,
	 * with its diff, and nothing written until Apply.
	 */
	wait_js("document.querySelector('section.hostconf button[data-act="
	    "hc-export][data-arg=json]')", 10);
	run("window.arcSaved = null; document.querySelector('section.hostconf "
	    "button[data-act=hc-export][data-arg=json]').click()");
	wait_js("window.arcSaved && window.arcSaved.name.match(/^lab-config-"
	    "[0-9]{8}-[0-9]{4}\\.json$/) && JSON.parse(window.arcSaved.text)"
	    ".arcana === 'host' && JSON.parse(window.arcSaved.text).files"
	    ".some(f => f.path === '/etc/hosts' && f.text.includes("
	    "'localhost'))", 20);
	run("window.arcBundle = JSON.parse(window.arcSaved.text); "
	    "document.querySelector('section.hostconf button[data-act="
	    "hc-export][data-arg=yaml]').click()");
	wait_js("window.arcSaved.name.endsWith('.yaml') && window.arcSaved."
	    "text.includes('\\narcana: host\\n') && window.arcSaved.text."
	    "includes('  - path: /etc/hosts\\n')", 20);
	run("const b = window.arcBundle; b.files.find(f => f.path === "
	    "'/etc/hosts').text += '192.0.2.7 db\\n'; const dt = new "
	    "DataTransfer(); dt.items.add(new File([JSON.stringify(b)], "
	    "'lab.json', { type: 'application/json' })); const i = "
	    "document.querySelector('input[data-file=hc-bundle]'); i.files = "
	    "dt.files; i.dispatchEvent(new Event('change', { bubbles: true "
	    "}));");
	wait_js("document.querySelector('.hcreport') && document.querySelector("
	    "'.hcreport').textContent.includes('what it would do') && "
	    "document.querySelector('table.hcfiles tr.changed') && document."
	    "querySelector('table.hcfiles tr.changed').textContent.includes("
	    "'/etc/hosts') && document.querySelector('pre.diff').textContent"
	    ".includes('+192.0.2.7 db') && document.querySelector("
	    "'button[data-act=hc-apply]')", 20);
	shot("1f-host-bundle");
	ATF_CHECK(system("! grep -q 192.0.2.7 root/etc/hosts") == 0);

	/*
	 * Kept as a template: the host's files without secrets, its name
	 * {{hostname}}; opened on the Devices page's Templates, a default
	 * given and saved; applied to the host with another name, checked
	 * first: rc.conf's hostname the value given.
	 */
	run("const i = document.querySelector('input[data-input=hc-tname]'); "
	    "i.value = 'lab-edge'; i.dispatchEvent(new Event('input', { "
	    "bubbles: true }));");
	click_when("button[data-act=hc-template]:not([disabled])", 10);
	wait_js("location.hash === '#/devices/templates' && document."
	    "querySelector('section.template h3')?.textContent === 'lab-edge' "
	    "&& [...document.querySelectorAll('table.tpvars code')].some(c => "
	    "c.textContent === '{{hostname}}') && [...document.querySelectorAll("
	    "'details.tpfile textarea')].some(t => t.value.includes("
	    "'hostname=\"{{hostname}}\"'))", 20);
	ATF_CHECK(system("grep -q '\"lab-edge\"' data/templates.json && ! "
	    "grep -q 'PrivateKey' data/templates.json") == 0);
	run("const i = document.querySelector('input[data-input=tp-desc]'); "
	    "i.value = 'the lab, as an edge'; i.dispatchEvent(new Event('input',"
	    " { bubbles: true }));");
	click_when("button[data-act=tp-save]:not([disabled])", 5);
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Template lab-edge kept'))", 10);
	/* The toast may be the template's first: the file is what says. */
	for (int k = 0; k < 100 && system("grep -q 'the lab, as an edge' "
	    "data/templates.json") != 0; k++)
		usleep(100000);
	ATF_CHECK(system("grep -q 'the lab, as an edge' data/templates.json")
	    == 0);
	shot("1g-template");
	/* Applied to the host, as lab2: checked, nothing written. */
	/* The target first: the page draws again, then the value. */
	run("const s = document.querySelector('select[data-input=tp-target]');"
	    " s.value = s.options[1].value; s.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelector('input[data-input=tp-val][data-arg="
	    "hostname]')", 10);
	run("const v = document.querySelector('input[data-input=tp-val]["
	    "data-arg=hostname]'); v.value = 'lab2'; v.dispatchEvent(new Event("
	    "'input', { bubbles: true }));");
	wait_js("document.querySelector('input[data-input=tp-val][data-arg="
	    "hostname]')?.value === 'lab2'", 10);
	click_when("button[data-act=tp-check]:not([disabled])", 10);
	wait_js("document.querySelector('section.template .hcreport')?."
	    "textContent.includes('what it would do') && [...document."
	    "querySelectorAll('section.template pre.diff')].some(p => p."
	    "textContent.includes('+hostname=\"lab2\"'))", 20);
	ATF_CHECK(system("grep -q 'hostname=\"lab\"' root/etc/rc.conf") == 0);
	/* The list, and the template forgotten. */
	click_when("button[data-act=tp-close]", 5);
	wait_js("[...document.querySelectorAll('table.templates tbody tr')]."
	    "some(r => r.textContent.includes('lab-edge') && r.textContent."
	    "includes('the lab, as an edge') && r.textContent.includes("
	    "'hostname'))", 10);
	run("document.querySelector('table.templates tbody tr').click()");
	click_when("button[data-act=tp-delete]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	wait_js("document.querySelector('section.hostbar') && document."
	    "querySelector('.empty h2')?.textContent === 'No template yet'", 10);
	host_open(NULL);
	click_when("button.tab[data-arg=summary]", 10);

	/*
	 * Connections are read again by themselves while they are shown,
	 * until paused.
	 */
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind][data-arg="
	    "connections]')", 10);
	run("document.querySelector('button[data-act=net-kind][data-arg="
	    "connections]').click()");
	wait_js("document.querySelector('button.live.on')", 10);
	/* They come over the stream: what is sent on it is counted. */
	run("window.nets = 0; window.ws0 = WebSocket.prototype.send; "
	    "WebSocket.prototype.send = function (t) { if (String(t)."
	    "includes('\"what\":\"connections\"')) window.nets++; return "
	    "window.ws0.call(this, t); };");
	wait_js("window.nets >= 2", 15);
	run("document.querySelector('button[data-act=net-live]').click()");
	wait_js("!document.querySelector('button.live.on')", 5);
	usleep(2500000);
	run("window.nets = 0;");
	usleep(4500000);
	ATF_CHECK_MSG(js_true("window.nets === 0"), "paused, the connections "
	    "were still read again");
	run("WebSocket.prototype.send = window.ws0; document.querySelector("
	    "'button[data-act=net-live]').click()");

}

/*
 * Workflows: one made in the editor, its steps' forms from
 * jobs.json, a parameter, a condition; run, its chain drawn as it
 * went, a step's trace; and the queue kept as one.  Then the API's
 * own page.
 */
static void
part_flows_wf(void)
{

	run("document.querySelector('button.titem.wfnode').click()");
	wait_js("document.querySelector('button[data-act=wf-new]')", 10);
	{
		/* What a page's input does: its value, then the event. */
		static const char set[] = "window.setf = (sel, v) => { const e = "
		    "document.querySelector(sel); if (e.type === 'checkbox') "
		    "e.checked = v; else e.value = v; e.dispatchEvent(new Event("
		    "'input', { bubbles: true })); };";
		/* A drag in the drawing, as a pointer does it: from the
		 * middle of one thing to the middle of another. */
		static const char drag[] = "window.svgdrag = (from, to) => { "
		    "document.querySelector(to).scrollIntoView({ block: 'center' "
		    "}); const a = document.querySelector(from).getBoundingClientRect(),"
		    " b = document.querySelector(to).getBoundingClientRect(), "
		    "ax = a.left + a.width / 2, ay = a.top + a.height / 2, bx = "
		    "b.left + b.width / 2, by = b.top + b.height / 2, o = { bubbles:"
		    " true, pointerId: 7, button: 0 }; document.querySelector("
		    "from).dispatchEvent(new PointerEvent('pointerdown', { ...o, "
		    "clientX: ax, clientY: ay })); document.dispatchEvent(new "
		    "PointerEvent('pointermove', { ...o, clientX: ax + 9, clientY: "
		    "ay + 9 })); document.dispatchEvent(new PointerEvent("
		    "'pointermove', { ...o, clientX: bx, clientY: by })); "
		    "document.dispatchEvent(new PointerEvent('pointerup', { ...o, "
		    "clientX: bx, clientY: by })); };";

		run(set);
		run(drag);
	}
	/*
	 * A template: Arcana kept up to date, drawn: what starts it (every
	 * hour), its four steps Arcana's own, each after the check only if
	 * its head is newer, said in words.
	 */
	run("const t = document.querySelector('select[data-input=wf-template]'"
	    "); t.value = 'arcana-update'; t.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('svg.wfdraw g.wfnode.arcana')."
	    "length === 4 && document.querySelectorAll('svg.wfdraw g.wfnode "
	    "text.c').length === 3 && document.querySelector('svg.wfdraw "
	    "g.wfnode.trig').textContent.includes('every 1 hour')", 10);
	ATF_CHECK(js_true("document.querySelector('svg.wfdraw g.wfnode text.c')"
	    ".textContent.includes('what check answered: new is true')"));
	shot("9-workflow-template");
	run("document.querySelector('button[data-act=wf-back]').click()");
	wait_js("document.querySelector('button[data-act=wf-new]')", 10);
	/* And one that installs a plugin's package, by a parameter. */
	run("const t = document.querySelector('select[data-input=wf-template]'"
	    "); t.value = 'plugin-install'; t.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('svg.wfdraw g.wfnode.job').length "
	    "=== 1 && document.querySelector('input[data-arg=\"text:"
	    "params.0.default\"]').value === 'bird3'", 10);
	run("document.querySelector('svg.wfdraw g.wfnode.job').dispatchEvent("
	    "new PointerEvent('pointerdown', { bubbles: true, pointerId: 3, "
	    "button: 0 })); document.dispatchEvent(new PointerEvent("
	    "'pointerup', { bubbles: true, pointerId: 3 }));");
	wait_js("document.querySelector('.wfpanel select[data-input=wf-kind]')"
	    "?.value === 'pkg-install'", 10);
	/* Saved as YAML, and read back from it: the same workflow. */
	run("window.arcSaved = null; document.querySelector('button[data-act="
	    "wf-export][data-arg=yaml]').click()");
	wait_js("window.arcSaved && window.arcSaved.name === "
	    "'workflow-Plugin-installed.yaml' && window.arcSaved.text."
	    "includes('\\nparams:\\n  - name: package\\n    default: "
	    "bird3\\n')", 10);
	run("document.querySelector('button[data-act=wf-back]').click()");
	wait_js("document.querySelector('input[data-file=wf-import]')", 10);
	run("const dt = new DataTransfer(); dt.items.add(new File(["
	    "window.arcSaved.text.replace('bird3', 'squid')], 'w.yaml', "
	    "{ type: 'application/yaml' })); const i = document.querySelector("
	    "'input[data-file=wf-import]'); i.files = dt.files; "
	    "i.dispatchEvent(new Event('change', { bubbles: true }));");
	wait_js("document.querySelector('input[data-arg=\"text:params.0."
	    "default\"]')?.value === 'squid' && document.querySelectorAll("
	    "'svg.wfdraw g.wfnode.job').length === 1", 10);
	run("document.querySelector('button[data-act=wf-back]').click()");
	/* A service restarted when it crashes: the trigger in words. */
	wait_js("document.querySelector('button[data-act=wf-new]')", 10);
	run("const t = document.querySelector('select[data-input=wf-template]'"
	    "); t.value = 'service-crash'; t.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelector('svg.wfdraw g.wfnode.trig') && "
	    "document.querySelector('svg.wfdraw g.wfnode.trig').textContent."
	    "includes('when a program crashes: ${param.process}') && "
	    "document.querySelectorAll('svg.wfdraw g.wfnode.job').length === 1",
	    10);
	run("document.querySelector('button[data-act=wf-back]').click()");
	/*
	 * Every jail's packages: the jail a choice among the fleet's, every
	 * running one here; pkg's network a choice in words, under More
	 * options; and a field turned to an expression, a variable put in.
	 */
	wait_js("document.querySelector('button[data-act=wf-new]')", 10);
	run("const t = document.querySelector('select[data-input=wf-template]'"
	    "); t.value = 'pkg-every-jail'; t.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("document.querySelectorAll('svg.wfdraw g.wfnode.job').length === "
	    "2", 10);
	ATF_CHECK(js_true("document.querySelector('ul.glegend li.wf-fail') && "
	    "document.querySelector('ul.glegend li.wf-then')"));
	run("document.querySelectorAll('svg.wfdraw g.wfnode.job')[1]."
	    "dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, "
	    "pointerId: 6, button: 0 })); document.dispatchEvent(new "
	    "PointerEvent('pointerup', { bubbles: true, pointerId: 6 }));");
	wait_js("document.querySelector('select[data-arg=\"text:steps.1.job."
	    "jail\"]') && document.querySelector('select[data-arg=\"text:steps.1."
	    "job.jail\"]').value === '*' && [...document.querySelectorAll("
	    "'select[data-arg=\"num:steps.1.job.pkg_ip\"] option')].some(o => "
	    "o.textContent === 'IPv6 only (pkg -6)') && document.querySelector("
	    "'details.wfmore')", 10);
	ATF_CHECK(js_true("[...document.querySelectorAll('.wffield small.help')]"
	    ".some(s => s.textContent.includes('Which way pkg reaches'))"));
	run("document.querySelector('details.wfmore').open = true; "
	    "document.querySelector('button[data-act=wf-expr][data-arg=\"steps.1."
	    "job.pkg_ip\"]').click()");
	wait_js("document.querySelector('select.wfvar[data-arg=\"steps.1.job."
	    "pkg_ip\"]')", 5);
	run("setf('select.wfvar[data-arg=\"steps.1.job.pkg_ip\"]', "
	    "'${host.name}')");
	wait_js("document.querySelector('input[data-arg=\"text:steps.1.job."
	    "pkg_ip\"]') && document.querySelector('input[data-arg=\"text:steps."
	    "1.job.pkg_ip\"]').value === '${host.name}'", 5);
	shot("9-workflow-fields");
	/* Back to a value of its own: the expression goes. */
	run("document.querySelector('button[data-act=wf-expr][data-arg=\"steps.1."
	    "job.pkg_ip\"]').click()");
	wait_js("document.querySelector('select[data-arg=\"num:steps.1.job."
	    "pkg_ip\"]') && document.querySelector('select[data-arg=\"num:steps."
	    "1.job.pkg_ip\"]').value === ''", 5);
	run("document.querySelector('button[data-act=wf-back]').click()");
	/* What starts one, in words: a jail stops, which jail asked. */
	click_when("button[data-act=wf-new]", 10);
	wait_js("document.querySelector('.wfpanel select[data-input=wf-kind]') "
	    "&& document.querySelector('.wfpanel select[data-input=wf-kind]')."
	    "options.length > 25", 10);
	run("svgdrag('svg.wfdraw g.wfnode.trig rect', 'svg.wfdraw g.wfnode."
	    "trig rect')");
	run("document.querySelector('svg.wfdraw g.wfnode.trig').dispatchEvent("
	    "new PointerEvent('pointerdown', { bubbles: true, pointerId: 4, "
	    "button: 0 })); document.dispatchEvent(new PointerEvent("
	    "'pointerup', { bubbles: true, pointerId: 4 }));");
	wait_js("document.querySelector('button[data-act=wf-on-add]')", 5);
	run("document.querySelector('button[data-act=wf-on-add]').click()");
	wait_js("document.querySelector('select[data-input=wf-on-kind]')", 5);
	run("setf('select[data-input=wf-on-kind]', 'jail-stopped')");
	wait_js("document.querySelector('input[data-arg=\"text:on.0.match."
	    "jail\"]')", 5);
	run("setf('input[data-arg=\"text:on.0.match.jail\"]', 'web')");
	wait_js("document.querySelector('svg.wfdraw g.wfnode.trig')."
	    "textContent.includes('when a jail stops: web')", 5);
	shot("9-workflow-trigger");
	/* Not on it after all: by hand. */
	run("document.querySelector('button[data-act=wf-on-del]').click()");
	wait_js("document.querySelector('svg.wfdraw g.wfnode.trig')."
	    "textContent.includes('by hand')", 5);
	run("document.querySelector('svg.wfdraw g.wfnode.job').dispatchEvent("
	    "new PointerEvent('pointerdown', { bubbles: true, pointerId: 5, "
	    "button: 0 })); document.dispatchEvent(new PointerEvent("
	    "'pointerup', { bubbles: true, pointerId: 5 }));");
	wait_js("document.querySelector('.wfpanel select[data-input=wf-kind]')",
	    5);
	run("setf('input[data-arg=\"text:name\"]', 'restart a service')");
	run("document.querySelector('button[data-act=wf-param-add]').click()");
	wait_js("document.querySelector('input[data-arg=\"text:params.0.name\"]')",
	    5);
	run("setf('input[data-arg=\"text:params.0.name\"]', 'svc'); "
	    "setf('input[data-arg=\"text:params.0.default\"]', 'ntpd')");
	/* The first step's kind: its fields, those it needs marked. */
	run("setf('select[data-input=wf-kind]', 'service-action')");
	wait_js("document.querySelector('input[data-arg=\"text:steps.0.job."
	    "service\"]') && document.querySelector('select[data-arg=\"text:"
	    "steps.0.job.action\"]')", 5);
	run("setf('input[data-arg=\"text:steps.0.job.service\"]', "
	    "'${param.svc}'); setf('select[data-arg=\"text:steps.0.job."
	    "action\"]', 'restart')");
	/* Only if the jail web is stopped, as a read of the jails says,
	 * said back in words. */
	run("document.querySelector('input[data-act=wf-when]').click()");
	wait_js("document.querySelector('select[data-input=wf-when-of]')", 5);
	run("setf('select[data-input=wf-when-of]', 'read:jails'); "
	    "setf('input[data-arg=\"text:steps.0.when.path\"]', "
	    "'jails[name=web].state'); setf('select[data-arg=\"text:steps.0."
	    "when.op\"]', 'eq'); setf('input[data-arg=\"text:steps.0.when."
	    "value\"]', 'stopped')");
	wait_js("document.querySelector('.wfsays').textContent.includes("
	    "\"the host's jails: jails[name=web].state is stopped\") && [..."
	    "document.querySelectorAll('select[data-arg=\"text:steps.0.when."
	    "op\"] option')].map(o => o.textContent).includes('is more than')",
	    5);
	/* A second step, dragged from the palette onto the drawing below
	 * the first. */
	run("const it = [...document.querySelectorAll('.wfpalette li')].find("
	    "l => l.dataset.arg === 'read:hello'), z = document.querySelector("
	    "'.wfcanvas'), n = document.querySelector('svg.wfdraw g.wfnode."
	    "job').getBoundingClientRect(), dt = new DataTransfer(); it."
	    "dispatchEvent(new DragEvent('dragstart', { bubbles: true, "
	    "dataTransfer: dt })); z.dispatchEvent(new DragEvent('dragover', "
	    "{ bubbles: true, cancelable: true, dataTransfer: dt })); z."
	    "dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: "
	    "true, dataTransfer: dt, clientX: n.left + 20, clientY: n.bottom + "
	    "90 })); it.dispatchEvent(new DragEvent('dragend', { bubbles: "
	    "true, dataTransfer: dt }));");
	wait_js("document.querySelectorAll('svg.wfdraw g.wfnode.read').length "
	    "=== 1 && document.querySelector('.wfpanel select[data-input="
	    "wf-type][data-arg=\"1\"]')?.value === 'read:hello'", 5);
	/* The read made a message instead: how it goes, and its text,
	 * said on the drawing; and back. */
	run("setf('.wfpanel select[data-input=wf-type][data-arg=\"1\"]', "
	    "'notify')");
	wait_js("document.querySelector('.wfpanel select[data-arg=\"text:"
	    "steps.1.notify.via\"]') && document.querySelector('svg.wfdraw "
	    "g.wfnode.notify')", 5);
	run("setf('input[data-arg=\"text:steps.1.notify.text\"]', "
	    "'${host.name} is ready')");
	wait_js("document.querySelector('svg.wfdraw g.wfnode.notify')."
	    "textContent.includes('tell: ${host.name} is ready')", 5);
	run("setf('.wfpanel select[data-input=wf-type][data-arg=\"1\"]', "
	    "'read:hello')");
	wait_js("document.querySelectorAll('svg.wfdraw g.wfnode.read').length "
	    "=== 1 && !document.querySelector('svg.wfdraw g.wfnode.notify')",
	    5);
	/*
	 * Steps dragged to another place in the drawing: the read put
	 * first, and back again.
	 */
	run("svgdrag('svg.wfdraw g.wfnode[data-arg=\"1\"] rect', 'svg.wfdraw "
	    "g.wfnode.trig rect')");
	wait_js("document.querySelector('svg.wfdraw g.wfnode[data-arg=\"0\"]')"
	    ".classList.contains('read')", 5);
	run("svgdrag('svg.wfdraw g.wfnode[data-arg=\"0\"] rect', 'svg.wfdraw "
	    "g.wfnode.end rect')");
	wait_js("document.querySelector('svg.wfdraw g.wfnode[data-arg=\"1\"]')"
	    ".classList.contains('read')", 5);
	/* A failure of the first, drawn to the end: the host's run stops;
	 * then on at the second, as the panel says it. */
	run("svgdrag('svg.wfdraw circle.port.fail[data-arg=\"f:0\"]', "
	    "'svg.wfdraw g.wfnode.end rect')");
	wait_js("document.querySelector('.wfpanel select[data-arg=\"text:"
	    "steps.0.on_fail\"]')?.value === 'stop' && document."
	    "querySelector('svg.wfdraw path.wffail')", 5);
	run("setf('select[data-arg=\"text:steps.0.on_fail\"]', document."
	    "querySelector('select[data-arg=\"text:steps.0.on_fail\"] option:"
	    "last-child').value)");
	shot("9a-workflow-edit");
	run("document.querySelector('button[data-act=wf-save]').click()");
	wait_js("document.querySelector('ul.wflist button[data-act=wf-run]') "
	    "&& document.querySelector('ul.wflist').textContent.includes("
	    "'restart a service')", 10);
	run("document.querySelector('ul.wflist button[data-act=wf-run]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=wf-run] input"
	    "[name=p_svc]')", 5);
	run("const f = document.querySelector('form[data-form=wf-run]'); "
	    "f.p_svc.value = 'sshd'; f.requestSubmit();");
	wait_js("document.querySelectorAll('.wfgraph button.wfstep.done')."
	    "length === 2", 30);
	/* The jump drawn under the row, from the first step to the next,
	 * not beside them; not taken: the first did not fail. */
	ATF_CHECK(js_true("(() => { const j = document.querySelector('.wfgraph "
	    ".wfjump').getBoundingClientRect(), a = document.querySelector("
	    "'.wfgraph button.wfstep').getBoundingClientRect(); return j.top "
	    ">= a.bottom - 4 && j.left < a.right; })()"));
	ATF_CHECK(js_true("document.querySelector('.wfgraph .wfjump') && "
	    "!document.querySelector('.wfgraph .wfjump.taken') && document."
	    "querySelector('.wfgraph .wfjump').textContent.includes("
	    "'on a failure')"));
	/* The run is a task of the activity bar too, and ended there. */
	wait_js("document.querySelector('.dock').textContent.includes("
	    "'workflow restart a service') && document.querySelector('.dock')"
	    ".textContent.includes('done')", 15);
	/* On its clock: a lane for the host, a bar a step, done; what it
	 * came to above.  A bar pressed shows the step as a box does. */
	ATF_CHECK(js_true("document.querySelectorAll('svg.wftl .bar.done')."
	    "length === 2 && document.querySelector('.wfsum').textContent."
	    "includes('1/1 hosts done') && document.querySelector('.wfsum')."
	    "textContent.includes('2/2 steps done')"));
	run("document.querySelector('svg.wftl .bar.done').dispatchEvent(new "
	    "MouseEvent('click', {bubbles: true}))");
	wait_js("document.querySelector('section.wftrace') && document."
	    "querySelector('section.wftrace').textContent.includes('sshd') "
	    "&& document.querySelector('svg.wftl .bar.on')", 10);
	shot("9b-workflow-run");
	/* What waits in the queue, kept as one. */
	run("document.querySelector('button[data-act=wf-back]').click()");
	ATF_CHECK(js_true("document.querySelector('ul.wfruns li.done')"));
	/* The workflow's last runs beside it, the last in words. */
	ATF_CHECK(js_true("document.querySelector('ul.wflist .wfrecent i."
	    "done') && document.querySelector('ul.wflist .wfrecent small')."
	    "textContent.includes('last done')"));
	/* Opened again from the list of runs: drawn, not a loader. */
	run("document.querySelector('ul.wfruns li.done').click()");
	wait_js("document.querySelector('.wfgraph button.wfstep') && "
	    "!document.querySelector('.loader')", 10);
	run("document.querySelector('button[data-act=wf-back]').click()");
	/* The history cleared, asked first: no run left in the list. */
	click_when("button[data-act=wf-runs-clear]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("!document.querySelector('ul.wfruns li.done') && "
	    "!document.querySelector('button[data-act=wf-runs-clear]')", 10);
	host_open(NULL);
	click_when("button.tab[data-arg=services]", 10);
	wait_js("document.querySelector('button[data-act=svc][data-value="
	    "restart]')", 10);
	/*
	 * The tab exported: what it read, the data without its trace, as
	 * YAML, then as JSON.
	 */
	run("window.arcSaved = null; document.querySelector('nav.tabs "
	    ".tabexport button[data-arg=yaml]').click()");
	wait_js("window.arcSaved && window.arcSaved.name.match(/-services-"
	    "[0-9]{8}-[0-9]{4}\\.yaml$/) && window.arcSaved.type === "
	    "'application/yaml' && window.arcSaved.text.startsWith('---\\n"
	    "arcana: tab\\n') && window.arcSaved.text.includes('\\nreads:"
	    "\\n  services:\\n') && window.arcSaved.text.includes('sshd') "
	    "&& !window.arcSaved.text.includes('trace')", 10);
	run("document.querySelector('nav.tabs .tabexport button[data-arg="
	    "json]').click()");
	wait_js("window.arcSaved.name.endsWith('.json') && JSON.parse("
	    "window.arcSaved.text).reads.services !== undefined", 10);
	run("document.querySelector('button[data-act=svc][data-value=restart]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	click_when("button[data-act=queue-to-wf]", 5);
	wait_js("document.querySelector('svg.wfdraw g.wfnode.job') && "
	    "document.querySelector('input[data-arg=\"text:name\"]').value "
	    "=== 'From the queue'", 10);
	shot("9c-workflow-queue");
	run("document.querySelector('button[data-act=wf-back]').click()");
	run("document.querySelector('button[data-act=queue-clear]').click()");
}

/*
 * SD-WAN, a section of its own: nothing kept yet; the example, as
 * the document, checked; one that breaks a requirement told which;
 * kept, and then in the overview and the service's own tables.
 */
static void
part_flows_sdwan(void)
{

	host_open(NULL);
	wait_js("document.querySelector('button.tab[data-arg=summary]')", 10);
	/* The agent on the console's own host, by its socket, is told
	 * apart on its page. */
	ATF_CHECK(js_true("document.querySelector('.hostbar .chip.here')"));
	run("document.querySelector('button[data-act=select-sdwan]').click()");
	wait_js("document.querySelector('section.sdwan .sd-block') && "
	    "document.querySelector('section.sdwan').textContent.includes("
	    "'None yet')", 20);
	ATF_CHECK(js_true("document.querySelector('.crumb.place').textContent "
	    "=== 'SD-WAN'"));
	/*
	 * The way through, step by step: the step to take now lit, its
	 * button opening its form; each kept as it is made, a service with
	 * nothing in it yet among them; what an edge changes on its host
	 * said before it is added.
	 */
	wait_js("document.querySelector('.sd-guide li.g-now')?.textContent."
	    "includes('Underlays')", 10);
	shot("9-sdwan-guide");
	run("document.querySelector('.sd-guide button[data-act=sd-go]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=sd-ucs] input[name=id]"
	    "')", 5);
	/* uswe's own settings only when the tunnel is uswe. */
	ATF_CHECK(js_true("!document.querySelector('form[data-form=sd-ucs] "
	    "input[name=lifetime]') && document.querySelector('form[data-form="
	    "sd-ucs] input[name=ipsec]')"));
	run("const k = document.querySelector('form[data-form=sd-ucs] select["
	    "name=kind]'); k.value = 'uswe'; k.dispatchEvent(new Event('input',"
	    " { bubbles: true }));");
	wait_js("document.querySelector('form[data-form=sd-ucs] input[name="
	    "lifetime]') && !document.querySelector('form[data-form=sd-ucs] "
	    "input[name=ipsec]')", 5);
	run("const k = document.querySelector('form[data-form=sd-ucs] select["
	    "name=kind]'); k.value = 'gre'; k.dispatchEvent(new Event('input',"
	    " { bubbles: true }));");
	wait_js("!document.querySelector('form[data-form=sd-ucs] input[name="
	    "lifetime]')", 5);
	run("const f = document.querySelector('form[data-form=sd-ucs]'); "
	    "f.id.value = 'net'; f.type.value = 'public'; f.kind.value = "
	    "'gre'; f.requestSubmit();");
	wait_js("document.querySelector('.sd-guide li.g-now')?.textContent."
	    "includes('Edges')", 20);
	/*
	 * What a form does not know of its object stays as it was: a value
	 * put into the document by hand survives the form's save (the
	 * page is opened again first, to read the document as it is).  A
	 * key of no model is not kept: the document is the L3NM's.
	 */
	run("fetch('/restconf/data/arcana-console:sdwan/document').then(r => "
	    "r.json()).then(j => { const d = j['arcana-console:document']; "
	    "d.ucs[0].tunnel.mtu = 'auto'; d.ucs[0].billing = 'usage-based'; "
	    "return fetch('/restconf/data/arcana-console:sdwan/document', { "
	    "method: 'PUT', headers: { 'content-type': 'application/"
	    "yang-data+json', 'X-Arcana': '1' }, body: JSON.stringify({ "
	    "'arcana-console:document': d }) }); }).then(r => { "
	    "window.mtuput = r.status; });");
	wait_js("window.mtuput === 204", 10);
	host_open(NULL);
	wait_js("document.querySelector('button.tab[data-arg=summary]')", 10);
	run("document.querySelector('button[data-act=select-sdwan]').click()");
	wait_js("document.querySelector('button[data-act=sd-ucs-edit][data-arg="
	    "net]')", 20);
	run("document.querySelector('button[data-act=sd-ucs-edit][data-arg="
	    "net]').click()");
	wait_js("document.querySelector('form[data-form=sd-ucs] input[name=id]"
	    "')?.value === 'net'", 5);
	run("document.querySelector('form[data-form=sd-ucs]').requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-ucs]')", 10);
	run("window.mtukept = null; fetch('/restconf/data/arcana-console:"
	    "sdwan/document').then(r => r.json()).then(j => { const d = "
	    "j['arcana-console:document']; window.mtukept = d.ucs[0].tunnel."
	    "mtu === 'auto' && d.ucs[0].billing === 'usage-based'; });");
	wait_js("window.mtukept === true", 20);
	run("document.querySelector('.sd-guide button[data-act=sd-go]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=sd-edge] details."
	    "sd-effects[open]')?.textContent.includes('net.inet.ip."
	    "forwarding')", 5);
	shot("9-sdwan-guide-edge");
	/* A vnet jail on the host may be the edge instead: its name. */
	ATF_CHECK(js_true("document.querySelector('form[data-form=sd-edge] "
	    "input[name=jail]')?.value === ''"));
	run("document.querySelector('form[data-form=sd-edge]')."
	    "requestSubmit();");
	wait_js("document.querySelector('.sd-guide li.g-now')?.textContent."
	    "includes('WAN links')", 20);
	run("document.querySelector('.sd-guide button[data-act=sd-go]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=sd-link] "
	    "select[name=interface] option')", 15);
	run("document.querySelector('form[data-form=sd-link]')."
	    "requestSubmit();");
	wait_js("document.querySelector('.sd-guide li.g-now')?.textContent."
	    "includes('A service')", 20);
	run("document.querySelector('.sd-guide button[data-act=sd-go]')."
	    "click()");
	wait_js("document.querySelector('form[data-form=sd-swvc] input[name="
	    "id]')", 5);
	run("const f = document.querySelector('form[data-form=sd-swvc]'); "
	    "f.id.value = 'trial'; f.requestSubmit();");
	/* Kept with no end point, zone or application yet: each table says
	 * so, with its button, and the next step is the end points. */
	wait_js("document.querySelector('.sd-guide li.g-now')?.textContent."
	    "includes('End points') && document.querySelectorAll('section."
	    "sdwan tr.empty-row').length === 7", 20);
	ATF_CHECK(js_true("!document.querySelector('select[data-input="
	    "sd-swvc]')"));
	shot("9-sdwan-guide-service");
	ATF_CHECK(system("grep -q '\"trial\"' data/l3nm.json") == 0);
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "document]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')", 10);
	run("document.querySelector('button[data-act=sd-example]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"office\"')", 10);
	run("window.sdText = document.querySelector('form[data-form=sd-doc] "
	    "textarea').value;");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "check]').click()");
	wait_js("(document.querySelector('section.sdwan .notice') || {})."
	    "textContent?.includes('MEF 70.2 allows')", 20);
	run("const t = document.querySelector('form[data-form=sd-doc] "
	    "textarea'); t.value = window.sdText.replace('\"ceiling\": 50', "
	    "'\"ceiling\": 20');");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "check]').click()");
	wait_js("(document.querySelector('section.sdwan .notice.bad') || {})."
	    "textContent?.includes('(R72)')", 20);
	shot("9-sdwan-refused");
	/* Its UNIs on lo0 and gif for geneve: what the stand-ins can make. */
	run("const t = document.querySelector('form[data-form=sd-doc] "
	    "textarea'); t.value = window.sdText.replaceAll('\"vtnet2\"', "
	    "'\"lo0\"').replace('\"geneve\"', '\"gif\"').replace(', "
	    "\"fd00:64::/64\"', '').replace('\"guard-dpf\"]}', '\"guard-dpf\"], "
	    "\"ids\": {\"mode\": \"detect\", \"ruleset\": true, "
	    "\"rules\": [\"alert tcp any any -> any 80 (sid:1000001; rev:1;)\"]}}');");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "keep]').click()");
	wait_js("/version [0-9]+/.test((document.querySelector('section."
	    "sdwan .notice') || {}).textContent)", 20);
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "overview]').click()");
	wait_js("[...document.querySelectorAll('section.sdwan table.sd')]"
	    ".length === 3 && document.querySelector('section.sdwan "
	    "button[data-act=sd-swvc]')?.textContent === 'office'", 10);
	/* Four WAN links, and each edge's own line below its links. */
	ATF_CHECK(js_true("document.querySelectorAll('section.sdwan table.sd')"
	    "[1].querySelectorAll('tbody tr').length === 6 && document."
	    "querySelectorAll('section.sdwan table.sd')[1].querySelectorAll("
	    "'tbody tr.sd-edge-row').length === 2"));
	/* The dashboard: the tiles, and the topology with the two edges
	 * and the plan's two tunnels between them. */
	wait_js("document.querySelectorAll('svg.sd-topo g.node').length === 2 "
	    "&& document.querySelectorAll('svg.sd-topo g.tun').length === 2 && "
	    "document.querySelector('.sd-tiles .tile b').textContent === '2'",
	    20);
	shot("9-sdwan-overview");
	/* What SD-WAN needs on the edges, and that the apply installs none. */
	wait_js("document.querySelector('section.sd-needs') && document."
	    "querySelector('section.sd-needs').textContent.includes("
	    "'Before using SD-WAN') && document.querySelector('section.sd-needs')"
	    ".textContent.includes('dnsmasq')", 15);
	/*
	 * The forms: an underlay added, changed and taken away; a WAN link
	 * on an edge, its interface picked from the host's own list, with
	 * the address the interface has; the document kept each time.
	 */
	run("document.querySelector('button[data-act=sd-ucs-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-ucs] input[name=id]')",
	    5);
	shot("9-sdwan-form-underlay");
	run("const f = document.querySelector('form[data-form=sd-ucs]'); "
	    "f.id.value = 'lte'; f.type.value = 'public'; f.kind.value = 'wg'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-ucs]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd')][0]"
	    ".textContent.includes('lte') && [...document.querySelectorAll("
	    "'section.sdwan table.sd')][0].textContent.includes('wg')", 20);
	run("[...document.querySelectorAll('button[data-act=sd-ucs-edit]')]"
	    ".find(b => b.dataset.arg === 'lte').click()");
	wait_js("document.querySelector('form[data-form=sd-ucs] input[name=id]')"
	    "?.value === 'lte'", 5);
	run("const f = document.querySelector('form[data-form=sd-ucs]'); "
	    "f.billing.value = 'usage-based'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-ucs]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('lte') && r.textContent."
	    "includes('usage-based'))", 20);
	run("document.querySelector('button[data-act=sd-link-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-link] "
	    "select[name=interface] option')", 15);
	ATF_CHECK(js_true("document.querySelector('form[data-form=sd-link] "
	    "input[name=address]').value.length > 0"));
	shot("9-sdwan-form-link");
	run("const f = document.querySelector('form[data-form=sd-link]'); "
	    "f.ucs.value = 'lte'; f.breakout.checked = true; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-link]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('lab-lte') && r.textContent."
	    "includes('breakout'))", 20);
	run("[...document.querySelectorAll('button[data-act=sd-link-del]')]"
	    ".find(b => b.dataset.value === 'lab-lte').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]') && ![..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('lab-lte'))", 20);
	run("[...document.querySelectorAll('button[data-act=sd-ucs-del]')]"
	    ".find(b => b.dataset.arg === 'lte').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]') && ![..."
	    "document.querySelectorAll('section.sdwan table.sd')][0]"
	    ".textContent.includes('lte')", 20);
	run("document.querySelector('button[data-act=sd-swvc]').click()");
	wait_js("[...document.querySelectorAll('section.sdwan h3')].some(h => "
	    "h.textContent.startsWith('End points')) && document."
	    "querySelector('section.sdwan h3.inline')?.textContent."
	    "includes('office')", 10);
	ATF_CHECK(js_true("document.querySelector('section.sdwan').textContent"
	    ".includes('10.10.0.0/24')"));
	shot("9-sdwan-service");
	/*
	 * The service's parts by forms: a zone, a flow matching an
	 * application, a policy with a performance threshold, and a rule
	 * at an end point tying them; each kept and checked.
	 */
	run("document.querySelector('button[data-act=sd-zone-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-zone] input[name="
	    "name]')", 5);
	run("const f = document.querySelector('form[data-form=sd-zone]'); "
	    "f.name.value = 'guests'; f.prefixes.value = '10.10.9.0/24'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-zone]') && "
	    "document.querySelector('section.sdwan').textContent.includes("
	    "'guests')", 20);
	run("document.querySelector('button[data-act=sd-flow-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-flow] input[name="
	    "name]')", 5);
	shot("9-sdwan-form-flow");
	run("const f = document.querySelector('form[data-form=sd-flow]'); "
	    "f.name.value = 'web'; f.app_https.checked = true; f.app_http."
	    "checked = true; f.proto.value = 'tcp'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-flow]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('web') && r.textContent."
	    "includes('http'))", 20);
	/* A named list of prefixes, and a flow from it: after the flow's
	 * save is answered, the version it made the next one's. */
	usleep(1500000);
	run("document.querySelector('button[data-act=sd-nlist-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-nlist] textarea["
	    "name=items]')", 5);
	run("const f = document.querySelector('form[data-form=sd-nlist]'); "
	    "f.name.value = 'branches'; f.kind.value = 'prefixes'; f.items."
	    "value = '10.1.8.0/22\\n2001:db8:9::/48\\n'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-nlist]') && "
	    "document.querySelector('.sd-nlists') && document.querySelector("
	    "'.sd-nlists').textContent.includes('branches') && document."
	    "querySelector('.sd-nlists').textContent.includes('2001:db8:9::/48')",
	    20);
	run("document.querySelector('button[data-act=sd-flow-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-flow] select[name="
	    "src_list] option[value=branches]')", 5);
	run("const f = document.querySelector('form[data-form=sd-flow]'); "
	    "f.name.value = 'branchweb'; f.src_list.value = 'branches'; "
	    "f.dport.value = '8443'; f.proto.value = 'tcp'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-flow]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('branchweb'))", 20);
	shot("9-sdwan-lists");
	run("document.querySelector('button[data-act=sd-policy-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-policy] select[name="
	    "metric]')", 5);
	shot("9-sdwan-form-policy");
	run("const f = document.querySelector('form[data-form=sd-policy]'); "
	    "f.name.value = 'cheap'; f['internet-breakout'].value = 'enabled'; "
	    "f.metric.value = 'loss'; f.threshold.value = '0.02'; f.commit.value"
	    " = '2000000'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-policy]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('cheap') && r.textContent."
	    "includes('loss'))", 20);
	run("document.querySelector('button[data-act=sd-map-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-map] select[name="
	    "zone] option[value=guests]')", 5);
	run("const f = document.querySelector('form[data-form=sd-map]'); "
	    "f.zone.value = 'guests'; f.app.value = 'web'; f.ingress.value = "
	    "'cheap'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-map]') && [..."
	    "document.querySelectorAll('section.sdwan .pmap')].some(p => p."
	    "textContent.includes('guests') && p.textContent.includes('web') "
	    "&& p.textContent.includes('cheap'))", 20);
	ATF_CHECK(system("grep -q guests data/l3nm.json && grep -q https "
	    "data/l3nm.json && grep -q internet-breakout data/l3nm.json") ==
	    0);
	/* The end point form, with the edge's interfaces. */
	run("[...document.querySelectorAll('button[data-act=sd-ep-edit]')]"
	    ".find(b => b.dataset.arg === 'hq').click()");
	wait_js("document.querySelector('form[data-form=sd-ep] select[name="
	    "interface] option') && document.querySelector('form[data-form="
	    "sd-ep] input[name=p4]').value === '10.10.0.0/24'", 15);
	shot("9-sdwan-form-endpoint");
	/* The hosts' IPv4 addresses given by the edge (DHCP by dnsmasq),
	 * with a reserved prefix, the DNS server told and a lease; the
	 * service's table says DHCP, the document holds it. */
	run("const f = document.querySelector('form[data-form=sd-ep]'); "
	    "f.m4.value = 'dhcp'; f.r4.value = '10.10.0.0/28'; f.d4.value = "
	    "'10.10.0.1'; f.l4.value = '2h'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-ep]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('hq') && r.textContent."
	    "includes('DHCP'))", 20);
	ATF_CHECK(system("grep -q dhcp data/l3nm.json && grep -q 10.10.0.0/28 "
	    "data/l3nm.json && grep -q '\"2h\"' data/l3nm.json") == 0);
	/* The measurement intervals' percentiles, the service's (RFC
	 * 9375's perf-mon): kept in its L3NM, the form showing them again;
	 * the intermediate one left empty, the agent's 50.  Its intervals of
	 * 30 s, and a class of service its tunnels are measured in too. */
	usleep(1500000);
	run("document.querySelector('button[data-act=sd-swvc-edit]').click()");
	wait_js("document.querySelector('form[data-form=sd-swvc] input[name="
	    "pb_low_percentile]')", 5);
	run("const f = document.querySelector('form[data-form=sd-swvc]'); "
	    "f.pb_low_percentile.value = '25'; f.pb_high_percentile.value = "
	    "'99.9'; f.pb_measurement_interval.value = '30'; f.pb_classes."
	    "value = 'voice=46'; "
	    "f.fe_collector.value = '192.0.2.10'; f.fe_sampling.value = "
	    "'100'; f.rm_on.checked = true; f.rm_kept.value = '8'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-swvc]')", 20);
	/* Kept once the save is answered, which the form's closing does not
	 * wait for. */
	{
		int	ok = -1;

		for (int i = 0; i < 100 && ok != 0; i++) {
			if ((ok = system("grep -Eq '\"low-percentile\": *\"?25' "
			    "data/l3nm.json && grep -Eq '\"high-percentile\": "
			    "*\"?99.9' data/l3nm.json && ! grep -q "
			    "intermediate-percentile data/l3nm.json && grep -Eq "
			    "'\"measurement-interval\": *30' data/l3nm.json && "
			    "! grep -q alt-marking-period data/l3nm.json && "
			    "grep -Eq '\"collector\": "
			    "*\"192.0.2.10\"' data/l3nm.json && grep -Eq "
			    "'\"sampling\": *100' data/l3nm.json && "
			    "grep -Eq '\"updates-kept\": *8' data/l3nm.json && "
			    "grep -Eq '\"name\": *\"voice\"' data/l3nm.json")) !=
			    0)
				usleep(100000);
		}
		ATF_CHECK(ok == 0);
	}
	run("document.querySelector('button[data-act=sd-swvc-edit]').click()");
	wait_js("document.querySelector('form[data-form=sd-swvc] input[name="
	    "pb_low_percentile]')?.value === '25' && document.querySelector("
	    "'form[data-form=sd-swvc] input[name=pb_high_percentile]').value "
	    "=== '99.9' && document.querySelector('form[data-form=sd-swvc] "
	    "input[name=pb_intermediate_percentile]').value === '' && "
	    "document.querySelector('form[data-form=sd-swvc] input[name="
	    "pb_measurement_interval]').value === '30' && document."
	    "querySelector('form[data-form=sd-swvc] input[name=pb_classes]')"
	    ".value === 'voice=46' && document.querySelector('form[data-form="
	    "sd-swvc] input[name=pb_alt_marking]').value === '' && "
	    "document.querySelector('form[data-form=sd-swvc] input[name="
	    "fe_collector]').value === '192.0.2.10' && document."
	    "querySelector('form[data-form=sd-swvc] input[name=fe_sampling]')"
	    ".value === '100' && document.querySelector('form[data-form="
	    "sd-swvc] input[name=rm_on]').checked && document.querySelector("
	    "'form[data-form=sd-swvc] input[name=rm_kept]').value === '8'", 10);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('form[data-form=sd-swvc]')", 10);
	/*
	 * What was JSON alone, by forms too: a rate limiter, a topology of
	 * a root and a leaf; and a document read from a file into the box,
	 * laid out, not kept until it is.
	 */
	run("document.querySelector('button[data-act=sd-lim-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-lim] input[name="
	    "name]')", 5);
	run("const f = document.querySelector('form[data-form=sd-lim]'); "
	    "f.name.value = 'bulk'; f.commit.value = '1000000'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-lim]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('bulk'))", 20);
	run("document.querySelector('button[data-act=sd-topo-add]').click()");
	wait_js("document.querySelector('form[data-form=sd-topo] select[name="
	    "role_1]')", 5);
	run("const f = document.querySelector('form[data-form=sd-topo]'); "
	    "f.name.value = 'hub'; f.role_0.value = 'root'; f.role_1.value = "
	    "'leaf'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-topo]') && [..."
	    "document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(r => r.textContent.includes('hub') && r.textContent."
	    "includes('rooted-multipoint'))", 20);
	ATF_CHECK(system("grep -q '\"rate-limiter\"' data/l3nm.json && "
	    "grep -q rooted-multipoint data/l3nm.json") == 0);
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "document]').click()");
	wait_js("document.querySelector('input[data-file=sd-import]')", 10);
	run("const dt = new DataTransfer(); dt.items.add(new File(["
	    "'{\"ucs\":[],\"edges\":[],\"swvcs\":[]}'], 'empty.json', "
	    "{ type: 'application/json' })); const i = document."
	    "querySelector('input[data-file=sd-import]'); i.files = dt.files; "
	    "i.dispatchEvent(new Event('change', { bubbles: true }));");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"swvcs\": [') && document.querySelector("
	    "'section.sdwan .notice').textContent.includes('empty.json')", 10);
	shot("9-sdwan-imported");
	/* As YAML too: put in the box as JSON. */
	run("const dt = new DataTransfer(); dt.items.add(new File(["
	    "'# by hand\\nucs: []\\nedges: []\\nswvcs:\\n  - id: yamlsvc\\n'"
	    "], 'svc.yaml', { type: 'application/yaml' })); const i = "
	    "document.querySelector('input[data-file=sd-import]'); i.files = "
	    "dt.files; i.dispatchEvent(new Event('change', { bubbles: true }));");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"id\": \"yamlsvc\"') && document.querySelector("
	    "'section.sdwan .notice').textContent.includes('svc.yaml')", 10);
	run("document.querySelector('button[data-act=sd-revert]').click()");
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "services]').click()");
	/*
	 * Edges: the tunnels and what each edge is to have; applied, each
	 * step done, and then nothing left to do.
	 */
	run("document.querySelector('button[data-act=sd-tab][data-arg=edges]')"
	    ".click()");
	deploy_wait("document.querySelectorAll('table.sd-plan tbody tr').length "
	    "> 8", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan h3')]"
	    ".find(h => h.textContent.startsWith('Tunnels')).closest('.sd-block')"
	    ".querySelectorAll('tbody tr').length === 2"));
	shot("9-sdwan-edges-plan");
	/* Deploy asks first, saying what changes; then it runs. */
	run("document.querySelector('button[data-act=sd-apply-ask]').click()");
	wait_js("document.querySelector('form[data-form=confirm]') && document."
	    "querySelector('form[data-form=confirm]').textContent.includes("
	    "'to make')", 5);
	shot("9-sdwan-deploy-ask");
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	/* The apply is jobs on both edges, then the plan read again: as
	 * long as the machine takes, the busier the longer. */
	wait_js("(document.querySelector('.sd-applied h3') || {}).textContent"
	    "?.startsWith('Last apply') && document.querySelector("
	    "'button[data-act=sd-apply-ask]').disabled", 60);
	ATF_CHECK(js_true("document.querySelector('table.sd-history tbody tr') "
	    "&& document.querySelectorAll('table.sd-plan tr.sd-edge-head')"
	    ".length === 2"));
	ATF_CHECK(js_true("document.querySelector('.sd-applied h3')"
	    ".textContent.startsWith('Last apply: done')"));
	shot("9-sdwan-edges-applied");
	/* Paths: each tunnel's two ends, as their probes see them; the
	 * agent here runs without root, so each end says so. */
	run("document.querySelector('button[data-act=sd-tab][data-arg=paths]')"
	    ".click()");
	wait_js("document.querySelectorAll('.sd-path').length === 2 && "
	    "[...document.querySelectorAll('.sd-path .chip')].length === 4 && "
	    "document.querySelector('.sd-path').textContent.includes('needs "
	    "root')", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan h3')]"
	    ".some(h => h.textContent.startsWith('Steering'))"));
	/* hq's dnsmasq instance: its form as arcana-sdwan says it, the
	 * file the agent rendered of it, folded below its row. */
	wait_js("(d => d && d.querySelector('dl.sd-form dt') && [...d."
	    "querySelectorAll('dl.sd-form dt')].some(t => t.textContent === "
	    "'unis') && d.querySelector('pre.sd-conf').textContent.includes("
	    "'dhcp-range=set:'))(document.querySelector('table.sd-dhcp "
	    "tr.sd-inst details'))", 30);
	/* The monitor of each tunnel: nothing to draw without root, and
	 * a span to choose. */
	ATF_CHECK(js_true("document.querySelectorAll('.sd-path .sd-mon').length"
	    " === 2 && document.querySelector('.sd-path .sd-mon p').textContent"
	    ".includes('No sample in the last 15 min')"));
	run("document.querySelector('button[data-act=sd-span][data-arg=\"3600\"]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=sd-span][data-arg="
	    "\"3600\"].on') && document.querySelector('.sd-path .sd-mon p')"
	    ".textContent.includes('last 60 min')", 5);
	/* How each end measures (arcana-stamp): a row an end, its method,
	 * the round trip, the delay and the loss each way, the DSCP, the
	 * NAT, authenticated; sorted by a column picked. */
	wait_js("document.querySelectorAll('.sd-stamp tbody tr').length >= 2 "
	    "&& [...document.querySelectorAll('.sd-stamp th.sortable')].map(t "
	    "=> t.textContent).join('|') === 'From|Tunnel|Method|Round trip|"
	    "Forward|Backward|Lost fwd|Lost back|DSCP|NAT|Authenticated' && "
	    "document.querySelector('.sd-stamp tbody').textContent.includes("
	    "'STAMP')", 20);
	run("document.querySelector('.sd-stamp th[data-act=t-sort][data-value="
	    "\"3\"]').click()");
	wait_js("document.querySelector('.sd-stamp th[data-value=\"3\"]')"
	    ".classList.contains('asc')", 5);
	/* The measurement intervals (arcana-probe's pm): a row an end and
	 * a class of service, the service's voice (DSCP 46) beside the
	 * probes' own, through the apply to the agents and back; the round
	 * trip's percentiles named as the service's form set them (25, the
	 * agent's 50, 99.9), the jitter's, the loss; sorted by a column. */
	wait_js("document.querySelectorAll('.sd-pm tbody tr').length >= 4 && "
	    "[...document.querySelectorAll('.sd-pm th.sortable')].map(t => "
	    "t.textContent).join('|') === 'From|Tunnel|Class|DSCP|Ended|RTT p25|"
	    "RTT p50|RTT p99.9|Jitter p50|Loss %|Lost' && [...document."
	    "querySelectorAll('.sd-pm tbody tr')].some(r => r.textContent."
	    "includes('voice') && r.textContent.includes('46'))", 20);
	run("document.querySelector('.sd-pm th[data-act=t-sort][data-value="
	    "\"6\"]').click()");
	wait_js("document.querySelector('.sd-pm th[data-value=\"6\"]')"
	    ".classList.contains('asc')", 5);
	/* Alternate marking (5.5) is off for now (ipfw's table swap bug):
	 * no colour rule nor table in the edges' ipfw; its tables still
	 * shown, sorted and filtered, empty and saying so. */
	ATF_CHECK(system("! grep -q 'arcam' ipfw.log") == 0);
	wait_js("[...document.querySelectorAll('.sd-am table')[0]."
	    "querySelectorAll('th.sortable')].map(t => t.textContent).join('|')"
	    " === 'Service|Tunnel|From|To|Block|Sent|Arrived|Lost|Loss %' && "
	    "[...document.querySelectorAll('.sd-am table')[1].querySelectorAll("
	    "'th.sortable')].map(t => t.textContent).join('|') === 'Service|"
	    "Cluster|Links|Last block|Lost|Loss %|Blocks|Lost in all|Loss % in "
	    "all' && document.querySelector('.sd-am tbody').textContent"
	    ".includes('No block counted at both ends yet')", 20);
	run("document.querySelector('.sd-am th[data-act=t-sort][data-value="
	    "\"7\"]').click()");
	wait_js("document.querySelector('.sd-am th[data-value=\"7\"]')"
	    ".classList.contains('asc') || document.querySelector('.sd-am "
	    "th[data-value=\"7\"]').classList.contains('desc')", 5);
	/* The edges' alarms, ietf-alarms' (5.4.2): BIRD's BGP session that
	 * never came up, an edge's own, a row with its severity and a
	 * shelve button; shelved through the candidate and a confirmed
	 * commit: the host keeps the shelf in its running configuration,
	 * the row says the shelf and offers to unshelve, which takes the
	 * shelf out of the host's again. */
	wait_js("[...document.querySelectorAll('.sd-alarms th.sortable')].map("
	    "t => t.textContent).join('|') === 'Edge|Path|Severity|Type|"
	    "Resource|Text|Changed|Shelf' && [...document.querySelectorAll("
	    "'.sd-alarms tbody tr')].some(r => r.textContent.includes("
	    "'bgp-neighbor') && r.textContent.includes('Minor') && "
	    "r.querySelector('button[data-act=sd-shelve]'))", 30);
	ATF_CHECK(host_has("! grep -qs bgp-neighbor $(find . -name "
	    "alarm-control.json) /dev/null"));
	run("[...document.querySelectorAll('.sd-alarms tbody tr')].find(r => "
	    "r.textContent.includes('bgp-neighbor') && r.querySelector("
	    "'button[data-act=sd-shelve]')).querySelector('button[data-act="
	    "sd-shelve]').click()");
	ATF_CHECK_MSG(host_has("grep -qs '\"arcana-alarms:bgp-neighbor\"' "
	    "$(find . -name alarm-control.json) /dev/null"),
	    "the shelf not kept by the host");
	wait_js("[...document.querySelectorAll('.sd-alarms tbody tr.shelved')]"
	    ".some(r => r.textContent.includes('bgp-neighbor') && r.textContent"
	    ".includes('bgp-neighbor host:') && r.querySelector('button"
	    "[data-act=sd-unshelve]'))", 30);
	shot("9-sdwan-paths-alarms");
	run("document.querySelector('.sd-alarms tbody tr.shelved button"
	    "[data-act=sd-unshelve]').click()");
	ATF_CHECK_MSG(host_has("! grep -qs bgp-neighbor $(find . -name "
	    "alarm-control.json) /dev/null"), "the shelf not taken out");
	wait_js("![...document.querySelectorAll('.sd-alarms tbody tr')].some(r "
	    "=> r.textContent.includes('bgp-neighbor') && r.querySelector("
	    "'button[data-act=sd-unshelve]'))", 30);
	shot("9-sdwan-paths");
	/* Security: the policies, and the record of what their deny rules
	 * logged, nothing yet; its filter and the CSV link. */
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "security]').click()");
	wait_js("[...document.querySelectorAll('section.sdwan h3')].some(h => "
	    "h.textContent.startsWith('Record')) && document.querySelector("
	    "'section.sdwan').textContent.includes('Nothing logged yet')", 20);
	ATF_CHECK(js_true("document.querySelector('input[data-input="
	    "sd-record-filter]') !== null && document.querySelector('button"
	    "[data-act=sd-csv][data-arg=record]') !== null"));
	/* Zero trust (MEF 118.1): the Access Control Policies, Subject Actor
	 * to Target Actor, the staff zone Allowed to every zone and the
	 * Internet, anything else Blocked; the Policy End Points; the audit
	 * trail, intact, the document kept and applied by this key. */
	wait_js("[...document.querySelectorAll('section.sdwan h4')].some(h => "
	    "h.textContent.startsWith('Audit Events')) && document.querySelector("
	    "'section.sdwan').textContent.includes('policies-applied')", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan table.sd "
	    "tbody tr')].some(tr => tr.textContent.startsWith('staff') && tr"
	    ".textContent.includes('every zone, the Internet') && tr.textContent"
	    ".includes('Allow')) && [...document.querySelectorAll('section.sdwan "
	    "table.sd tbody tr')].some(tr => tr.textContent.startsWith('any "
	    "other') && tr.textContent.includes('Block')) && [...document"
	    ".querySelectorAll('section.sdwan .chip')].some(c => c.textContent "
	    "=== 'intact') && document.querySelector('button[data-act=sd-csv]"
	    "[data-arg=audit]') !== null && [...document.querySelectorAll("
	    "'section.sdwan h4')].some(h => h.textContent.startsWith('Policy "
	    "End Points'))"));
	/* The trail as CSV, RESTCONF's by Accept, saved as a file. */
	run("window.arcSaved = null; document.querySelector('button[data-act="
	    "sd-csv][data-arg=audit]').click()");
	wait_js("window.arcSaved?.name === 'sdwan-audit.csv' && window.arcSaved"
	    ".text.split('\\n').length > 2 && window.arcSaved.text.includes("
	    "'policies-applied')", 10);
	/* MEF 138's notifications: the SENs and SANs kept, the SANs of the
	 * example's function policies there, with their IDs. */
	wait_js("[...document.querySelectorAll('section.sdwan h4')].some(h => "
	    "h.textContent.startsWith('Security Admin Notifications')) && "
	    "document.querySelectorAll('table.sd-san tbody tr').length >= 3",
	    20);
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan h4')]"
	    ".some(h => h.textContent.startsWith('Security Event Notifications'"
	    ")) && document.querySelector('button[data-act=sd-csv][data-arg="
	    "sen]') !== "
	    "null && document.querySelector('table.sd-san tbody tr td:nth-child"
	    "(2)').textContent.length === 36"));
	/* Intrusion detection: the policy's IDS in its column, the block of
	 * the edges' Suricata, and the form's mode, rules and ruleset. */
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan h3')]"
	    ".some(h => h.textContent.startsWith('Intrusion detection')) && "
	    "[...document.querySelectorAll('section.sdwan table.sd tbody tr')]"
	    ".some(tr => tr.textContent.includes('detect, 1 rule and the "
	    "ruleset'))"));
	run("document.querySelector('button[data-act=sd-secpol-edit]').click()");
	wait_js("document.querySelector('.modal select[name=idsmode]') !== null",
	    5);
	ATF_CHECK(js_true("document.querySelector('.modal select[name=idsmode]')"
	    ".value === 'detect' && document.querySelector('.modal textarea[name="
	    "idsrules]').value.includes('sid:1000001') && document.querySelector("
	    "'.modal input[name=idsruleset]').checked"));
	ATF_CHECK(js_true("[...document.querySelectorAll('.modal input[name^=fp]')]"
	    ".filter(i => i.checked).map(i => i.value).join() === "
	    "'guard-ippf,guard-dnf,guard-dpf'"));
	run("document.querySelector('.modal button[data-act=close]').click()");
	/* The function policies (MEF 138): each with its function and lists,
	 * the security policy it is in; the IPPF's form with its entry as
	 * words, its No-match and Duration. */
	ATF_CHECK(js_true("[...document.querySelectorAll('section.sdwan table.sd "
	    "tbody tr')].some(tr => tr.textContent.startsWith('guard-ippf') && "
	    "tr.textContent.includes('IP, port and protocol filtering (IPPF)') && "
	    "tr.textContent.includes('6 h') && tr.textContent.includes('guard'))"));
	run("document.querySelector('button[data-act=sd-sfp-edit][data-arg="
	    "guard-ippf]').click()");
	wait_js("document.querySelector('.modal form[data-form=sd-sfp]') !== "
	    "null", 5);
	ATF_CHECK(js_true("document.querySelector('.modal textarea[name=block]')"
	    ".value.trim() === 'dav4=192.0.2.0/24' && document.querySelector("
	    "'.modal select[name=function]').value === 'ippf' && document"
	    ".querySelector('.modal select[name=nomatch]').value === 'allow' && "
	    "document.querySelector('.modal input[name=nblock]').checked && "
	    "!document.querySelector('.modal input[name=nallow]').checked"));
	run("document.querySelector('.modal button[data-act=close]').click()");
	shot("9-sdwan-security");
	run("[...document.querySelectorAll('section.sdwan h3')].find(h => "
	    "h.textContent.startsWith('Security function policies'))"
	    ".scrollIntoView()");
	shot("9-sdwan-security-functions");
	/* Identities: the example's alice, at the remote end point, with
	 * the address the plan gave her. */
	run("document.querySelector('button[data-act=sd-tab][data-arg="
	    "identities]').click()");
	wait_js("[...document.querySelectorAll('section.sdwan table.sd tbody "
	    "tr')].some(tr => tr.textContent.includes('alice') && tr.textContent"
	    ".includes('10.30.0.2'))", 20);
	ATF_CHECK(js_true("document.querySelector('button[data-act="
	    "sd-ident-add]') !== null && document.querySelector('button[data-act="
	    "sd-ident-revoke]') !== null"));
	/* Groups of the remote's identities: the example's staff with its
	 * pool and carol in it, the form with the end point, a zone, the
	 * pool and the groups reached; the identity form offers a group. */
	ATF_CHECK(js_true("[...document.querySelectorAll('.sd-groups tbody tr')]"
	    ".some(tr => tr.textContent.includes('staff') && tr.textContent"
	    ".includes('10.30.0.64/26') && tr.textContent.includes('1'))"));
	run("document.querySelector('button[data-act=sd-group-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=sd-group] "
	    "select[name=at]') !== null && document.querySelector('.modal "
	    "input[name=pool]') !== null && document.querySelector('.modal "
	    "input[name=reach]') !== null", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	run("document.querySelector('button[data-act=sd-ident-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=sd-identity] "
	    "input[name=group]') !== null && document.querySelector('#sd-groups "
	    "option[value=staff]') !== null", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	shot("9-sdwan-identities");
	phone(true);
	wait_js("document.documentElement.scrollWidth <= window.innerWidth + 1",
	    10);
	shot("m12-sdwan");
	phone(false);

}

/*
 * The network section, both hosts up on its map; wg0 with a key and
 * the peer of before, as part_plugins_wg leaves them.
 */
static void
netsect_open(void)
{

	ATF_REQUIRE(system("printf 'yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fB"
	    "mk=\\n' > wg.key && printf 'wg0\\txTIBA5rboUvnH4htodjb6e697QjLER"
	    "t1NAB4mZqp8Dg=\\t(none)\\t192.0.2.9:51820\\t10.9.9.2/32\\t0\\t0"
	    "\\t0\\t0\\n' > wg.peers.wg0") == 0);
	ptr_define();
	run("document.querySelector('button[data-act=select-network]').click()");
	/* The two hosts (gw, a vnet jail of each, beside them). */
	wait_js("document.querySelectorAll('svg.topo .tnode.up:not(.vjail)')"
	    ".length === 2", 30);
}

/*
 * The network: every host a node of a map, joined to the others
 * as its interfaces join it.  Both agents here read the same
 * machine, so they share its networks.
 */
static void
part_netsect_map(void)
{

	netsect_open();
	/* The hosts and their links alone: gw, a vnet jail of each that
	 * runs, not drawn (all, then none). */
	click_at("button[data-act=topo-vnet]");
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]')"
	    ".textContent.includes('none') && !document.querySelector("
	    "'svg.topo .tnode.vjail')", 10);
	wait_js("document.querySelector('.map-panel .facts')", 10);
	/* A host's bridge is drawn above it: a dot for each member, in
	 * the colour the spanning tree gave it. */
	wait_js("document.querySelectorAll('svg.topo g.tbridge').length >= 1 "
	    "&& document.querySelector('svg.topo g.tbridge circle.p-fwd') && "
	    "document.querySelector('svg.topo g.tbridge circle.p-block') && "
	    "document.querySelector('svg.topo g.tbridge circle.p-off')", 30);
	shot("8-network");
	/* The traffic runs as the SVG's dashes, a link with some; the
	 * WebGL layer's canvas under the map, where there is WebGL 2,
	 * for what it adds. */
	wait_js("window.arcGl !== undefined", 15);
	fprintf(stderr, "WebGL 2: %s\n", js_true("window.arcGl.ok") ? "yes" :
	    "no");
	/* Waited for: the rates are of two reads, and the hosts here were
	 * only just added. */
	wait_js("document.querySelector('svg.topo .tlink .flow') && "
	    "(window.arcGl.ok ? document.querySelector('.map-wrap > "
	    "canvas#map-gl + svg.topo') && window.arcGl.flows >= 1 : "
	    "!document.querySelector('canvas#map-gl'))", 30);
	run("for (let i = 0; i < 3; i++) document.querySelector('button"
	    "[data-act=topo-zoom-in]').click();");
	usleep(800000);
	shot("8-network-traffic");
	run("for (let i = 0; i < 3; i++) document.querySelector('button"
	    "[data-act=topo-zoom-out]').click();");
	/* The legend takes a kind of line out of the map, and puts it back. */
	/* Picked with the mouse itself: it has to be reached by one. */
	ATF_REQUIRE(js_true("document.querySelector('svg.topo .tlink.lan')"));
	click_at(".map-legend li[data-arg=lan]");
	wait_js("!document.querySelector('svg.topo .tlink.lan') && "
	    "!document.querySelector('svg.topo .tseg') && "
	    "document.querySelector('.map-legend li.off[data-arg=lan]')", 5);
	click_at(".map-legend li[data-arg=lan]");
	wait_js("document.querySelector('svg.topo .tlink.lan') && "
	    "!document.querySelector('.map-legend li.off')", 5);
	/* Every interface of the lab is in the first routing table: no FIB
	 * to pick in the toolbar, no colour key in the legend. */
	ATF_CHECK(js_true("!document.querySelector('select[data-input=topo-fib]') "
	    "&& !document.querySelector('.map-legend li.key')"));
	/* Drawn as a diagram: router glyphs in place of the boxes, straight
	 * lines (a shared network of three or more would be a bar); and back. */
	click_at("button[data-act=topo-stencil]");
	wait_js("document.querySelector('svg.topo.stencil') && document."
	    "querySelectorAll('svg.topo .tnode circle.glyph').length >= 2 && "
	    "!document.querySelector('svg.topo .tnode rect.box')", 5);
	shot("8-network-diagram");
	click_at("button[data-act=topo-stencil]");
	wait_js("!document.querySelector('svg.topo.stencil') && document."
	    "querySelector('svg.topo .tnode rect.box')", 5);
	/* Labels, kind by kind: the shared networks' left out, the others
	 * as they were. */
	click_at(".map-tools button[data-act=topo-labels]");
	wait_js("document.querySelectorAll('.map-labels button').length === 8",
	    5);
	run("window.otherQuiet = [...document.querySelectorAll('svg.topo "
	    ".tlink:not(.lan)')].map(g => g.classList.contains('quiet'))"
	    ".join()");
	click_at(".map-labels button[data-arg=lan].on");
	wait_js("document.querySelector('.map-labels button[data-arg=lan]:not(.on)')"
	    " && [...document.querySelectorAll('svg.topo .tlink.lan')].every(g "
	    "=> g.classList.contains('quiet')) && [...document.querySelectorAll("
	    "'svg.topo .tlink:not(.lan)')].map(g => g.classList.contains("
	    "'quiet')).join() === window.otherQuiet", 5);
	shot("8a-labels");
	click_at(".map-labels button[data-arg=lan]");
	wait_js("document.querySelector('.map-labels button[data-arg=lan].on') "
	    "&& ![...document.querySelectorAll('svg.topo .tlink.lan')].some(g "
	    "=> g.classList.contains('quiet'))", 5);
	click_at(".map-tools button[data-act=topo-labels]");
	wait_js("!document.querySelector('.map-labels')", 5);
	/* On no line is its name written over its rate. */
	ATF_CHECK(js_true("[...document.querySelectorAll('svg.topo g.tlink, svg.topo g.tlabel')]"
	    ".every(g => { const r = g.querySelector('.rate'); if (!r) "
	    "return true; const b = r.getBBox(); return [...g.querySelectorAll("
	    "'.lbl')].every(l => { const a = l.getBBox(); return a.x + a.width "
	    "<= b.x || b.x + b.width <= a.x || a.y + a.height <= b.y || b.y + "
	    "b.height <= a.y; }); })"));
	/* A line dragged aside bends to the pointer, and stays so. */
	{
		double	x0, y0;
		int	step;

		run("window.d0 = document.querySelector('svg.topo g.tlink.lan "
		    ".wire').getAttribute('d')");
		x0 = js_num("(p => { const l = p.getTotalLength(), m = p."
		    "getPointAtLength(l / 2), c = p.getScreenCTM(); return m.x "
		    "* c.a + c.e; })(document.querySelector('svg.topo g.tlink."
		    "lan .hit'))");
		y0 = js_num("(p => { const l = p.getTotalLength(), m = p."
		    "getPointAtLength(l / 2), c = p.getScreenCTM(); return m.y "
		    "* c.d + c.f; })(document.querySelector('svg.topo g.tlink."
		    "lan .hit'))");
		mouse("pointerMove", x0, y0);
		mouse("pointerDown", 0, 0);
		for (step = 1; step <= 6; step++) {
			mouse("pointerMove", x0 + step, y0 + 12 * step);
			usleep(150000);
		}
		mouse("pointerUp", 0, 0);
		wait_js("document.querySelector('svg.topo g.tlink.lan .wire')"
		    ".getAttribute('d') !== window.d0 && (localStorage."
		    "getItem('arc_topo_bends') || '').length > 0", 5);
		shot("8b-bent");
		/* A neighbour outside, dragged elsewhere, stays there. */
		/* The live map can redraw or reorder peers between driver calls.
		 * Take both coordinates from one hit-tested peer and follow its key. */
		run("window.peerRect = () => [...document.querySelectorAll("
		    "'svg.topo g.tpeer[data-drag]')].find(g => g.dataset.arg === "
		    "window.peerKey)?.querySelector('.cloud, .glyph').getBoundingClientRect()");
		wait_js("(() => { for (const g of document.querySelectorAll("
		    "'svg.topo g.tpeer[data-drag]')) { const r = g.querySelector("
		    "'.cloud, .glyph').getBoundingClientRect(), x = r.x + r.width / 2, "
		    "y = r.y + r.height / 2; if (x < 61 || y + 24 >= innerHeight || "
		    "!g.contains(document.elementFromPoint(x, y))) continue; "
		    "window.peerKey = g.dataset.arg; window.peerStart = {x, y, left: r.x}; "
		    "return true; } return false; })()", 5);
		x0 = js_num("window.peerStart.x");
		y0 = js_num("window.peerStart.y");
		mouse("pointerMove", x0, y0);
		mouse("pointerDown", 0, 0);
		for (step = 1; step <= 6; step++) {
			mouse("pointerMove", x0 - 10 * step, y0 + 4 * step);
			usleep(150000);
		}
		mouse("pointerUp", 0, 0);
		wait_js("window.peerRect().x !== window.peerStart.left && "
		    "(localStorage.getItem('arc_topo_peers') || '').split('\\n').some("
		    "line => line.endsWith(' ' + window.peerKey))", 5);
		/* Taken by where it was held: it does not jump to the
		 * pointer, it moves with it. */
		{
			double	cx, cy;

			cx = js_num("(r => r.x + r.width / 2)(window.peerRect())");
			cy = js_num("(r => r.y + r.height / 2)(window.peerRect())");
			ATF_CHECK_MSG(fabs(cx - (x0 - 60)) < 6 && fabs(cy -
			    (y0 + 24)) < 6, "the neighbour is at %.0f,%.0f and "
			    "the pointer at %.0f,%.0f", cx, cy, x0 - 60, y0 + 24);
		}
		shot("8c-peer");
		run("document.querySelector('button[data-act=topo-arrange]')"
		    ".click()");
		wait_js("!(localStorage.getItem('arc_topo_bends') || '') && "
		    "!(localStorage.getItem('arc_topo_peers') || '')", 5);
		/* A release can arrive before the next animation frame. */
		run("const sel = 'svg.topo g.tpeer[data-drag] :is(.cloud, .glyph)', "
		    "peer = document.querySelector(sel), r = peer.getBounding"
		    "ClientRect(), x = r.x + r.width / 2, y = r.y + r.height / 2, "
		    "send = (target, type, cx) => target.dispatchEvent(new "
		    "PointerEvent(type, {bubbles: true, cancelable: true, "
		    "pointerId: 31, pointerType: 'mouse', clientX: cx, clientY: y})); "
		    "window.peerX = r.x; send(peer, 'pointerdown', x); "
		    "send(document, 'pointermove', x + 40); "
		    "send(document, 'pointerup', x + 40);");
		wait_js("Math.abs(document.querySelector('svg.topo g.tpeer"
		    "[data-drag] :is(.cloud, .glyph)').getBoundingClientRect().x "
		    "- window.peerX - 40) < 6 && "
		    "(localStorage.getItem('arc_topo_peers') || '').length > 0", 5);
		run("document.querySelector('button[data-act=topo-arrange]')"
		    ".click()");
		wait_js("!(localStorage.getItem('arc_topo_peers') || '')", 5);
	}
	/*
	 * A host dragged by the mouse stays under it, all the way, and
	 * while the map reads the hosts again: taken by its middle, its
	 * middle is where the pointer is after every move.
	 */
	{
		double	x0, y0, x, y, cx, cy;
		int	step;

		x0 = js_num("(r => r.x + r.width / 2)(document.querySelector("
		    "'svg.topo .tnode .box').getBoundingClientRect())");
		y0 = js_num("(r => r.y + r.height / 2)(document.querySelector("
		    "'svg.topo .tnode .box').getBoundingClientRect())");
		/* And no other node moves with it: the neighbours outside,
		 * the other hosts. */
		run("window.others = () => [...document.querySelectorAll('svg.topo "
		    "g.tpeer[data-drag] :is(.cloud, .glyph), svg.topo g.tnode .box')]"
		    ".filter(e => e !== document.querySelector('svg.topo g.tnode "
		    ".box')).map(e => { const r = e.getBoundingClientRect(); "
		    "return Math.round(r.x) + ',' + Math.round(r.y); }).join(' '); "
		    "window.before = window.others();");
		mouse("pointerMove", x0, y0);
		mouse("pointerDown", 0, 0);
		for (step = 1; step <= 16; step++) {
			x = x0 + 9 * step * (step % 4 < 2 ? 1 : 0.6);
			y = y0 + 6 * step;
			mouse("pointerMove", x, y);
			usleep(450000);
			cx = js_num("(r => r.x + r.width / 2)(document."
			    "querySelector('svg.topo .tnode .box')."
			    "getBoundingClientRect())");
			cy = js_num("(r => r.y + r.height / 2)(document."
			    "querySelector('svg.topo .tnode .box')."
			    "getBoundingClientRect())");
			ATF_CHECK_MSG(fabs(cx - x) < 6 && fabs(cy - y) < 6,
			    "step %d: the host is at %.0f,%.0f and the "
			    "pointer at %.0f,%.0f", step, cx, cy, x, y);
		}
		mouse("pointerUp", 0, 0);
		usleep(400000);
		ATF_CHECK_MSG(js_true("window.others() === window.before"),
		    "other nodes moved with the host dragged: the %.0fth of %.0f "
		    "(%.0f neighbours first)", js_num("(() => { const a = window."
		    "before.split(' '), b = window.others().split(' '); return "
		    "a.findIndex((v, i) => v !== b[i]); })()"), js_num("window."
		    "before.split(' ').length"), js_num("document.querySelectorAll("
		    "'svg.topo g.tpeer[data-drag]').length"));
	}
	/* Two fingers parting on the map bring it closer. */
	run("window.vb = document.querySelector('svg.topo').getAttribute("
	    "'viewBox'); const s = document.querySelector('svg.topo'), r = "
	    "s.getBoundingClientRect(), ev = (t, id, x, y) => (t === "
	    "'pointerdown' ? s : document).dispatchEvent(new PointerEvent(t, "
	    "{ bubbles: true, cancelable: true, pointerId: id, pointerType: "
	    "'touch', clientX: x, clientY: y })); const cx = r.x + r.width / "
	    "2, cy = r.y + r.height / 2; ev('pointerdown', 11, cx - 40, cy); "
	    "ev('pointerdown', 12, cx + 40, cy); ev('pointermove', 12, cx + "
	    "120, cy); ev('pointerup', 11, cx - 40, cy); ev('pointerup', 12, "
	    "cx + 120, cy);");
	wait_js("parseFloat(document.querySelector('svg.topo').getAttribute("
	    "'viewBox').split(' ')[2]) < parseFloat(window.vb.split(' ')[2])",
	    5);
	run("document.querySelector('button[data-act=topo-fit]').click()");
	/* A host is picked: its interfaces, with their addresses.  The
	 * drawing keeps its size whatever the panel beside it shows: it
	 * would grow or shrink under the pointer otherwise. */
	{
		double	w0, h0, w1, h1;

		w0 = js_num("document.querySelector('svg.topo')."
		    "getBoundingClientRect().width");
		h0 = js_num("document.querySelector('svg.topo')."
		    "getBoundingClientRect().height");
		run("const n = document.querySelector('svg.topo .tnode .box'); "
		    "ptr(n, 'pointerdown'); ptr(n, 'pointerup');");
		wait_js("document.querySelector('svg.topo .tnode.sel') && "
		    "document.querySelector('.map-panel .iflist li')", 5);
		w1 = js_num("document.querySelector('svg.topo')."
		    "getBoundingClientRect().width");
		h1 = js_num("document.querySelector('svg.topo')."
		    "getBoundingClientRect().height");
		ATF_CHECK_MSG(fabs(w1 - w0) < 1 && fabs(h1 - h0) < 1,
		    "the map was %.0fx%.0f and is %.0fx%.0f with a host "
		    "picked", w0, h0, w1, h1);
	}
	ATF_CHECK(js_true("document.querySelector('.map-panel .iflist')."
	    "textContent.includes('lo0')"));
	/* And dragged: it is where it was put, and stays there. */
	run("window.was = document.querySelector('svg.topo .tnode')."
	    "getAttribute('transform'); const n = document.querySelector("
	    "'svg.topo .tnode .box'), r = n.getBoundingClientRect(); "
	    "ptr(n, 'pointerdown'); ptr(n, 'pointermove', r.x + 150, r.y + "
	    "90);");
	wait_js("document.querySelector('svg.topo .tnode').getAttribute("
	    "'transform') !== window.was", 5);
	run("const r = document.querySelector('svg.topo .tnode .box')."
	    "getBoundingClientRect(); ptr(document.body, 'pointerup', r.x + "
	    "10, r.y + 10);");
	wait_js("(localStorage.getItem('arc_topo') || '').split('\\n')."
	    "length >= 2", 5);
	/* The traffic of an interface, once it was read twice. */
	wait_js("document.querySelector('.map-panel svg.bw path.in')", 30);
	shot("8a-host-panel");
	/* Nothing picked: the fleet's traffic; and the jails, when asked. */
	run("document.querySelector('button[data-act=topo-unselect]').click()");
	run("document.querySelector('button[data-act=topo-jails]').click()");
	wait_js("document.querySelector('button[data-act=topo-jails].on') && "
	    "document.querySelector('.map-panel .io-now')", 30);
	/*
	 * Routing on the map: the BGP and OSPF neighbours that are not
	 * hosts of this console, beside the host that speaks to them; and
	 * every WireGuard peer, with when it last shook hands.
	 */
	wait_js("document.querySelectorAll('svg.topo g.tpeer.bgp').length >= 2 "
	    "&& document.querySelector('svg.topo g.tpeer.ospf') && "
	    "[...document.querySelectorAll('.map-panel h4')].some(h => "
	    "h.textContent === 'Routing')", 60);
	ATF_CHECK(js_true("document.querySelector('svg.topo g.tpeer.bgp')."
	    "textContent.includes('AS65001')"));
	shot("8a-overview");
	/* The Overlay tab: every tunnel end, and WireGuard's peers with
	 * when each shook hands. */
	run("document.querySelector('.netsect button.tab[data-arg=overlay]')"
	    ".click()");
	wait_js("document.querySelector('.overlay-page table.overlay tbody tr') "
	    "&& [...document.querySelectorAll('table.overlay td')].some(t => "
	    "t.textContent === 'WireGuard') && document.querySelector("
	    "'.overlay-page .iflist.wgs').textContent.includes('192.0.2.9:51820')",
	    30);
	shot("8a-overlay");
	run("document.querySelector('.netsect button.tab[data-arg=map]')"
	    ".click()");
	wait_js("document.querySelector('svg.topo g.tpeer.bgp')", 20);
	run("document.documentElement.dataset.theme = 'onyx'");
	shot("8a-onyx");
	run("delete document.documentElement.dataset.theme");
}

/*
 * A tunnel is drawn: from one host's port onto the other.  That
 * asks for its details, with addresses offered, and makes its two
 * ends, one on each host.
 */
/*
 * A line drawn from the first host's port onto the second, as a hand
 * draws it, once the map has settled: the nodes are placed again for
 * the shape the links make when a host's links or jails come in
 * (topo.c's layout_follow()), later the busier the machine, and a drop
 * where the host was before that misses it, no dialog opened.  The
 * drop is aimed where the host is as it is let go.
 */
static void
topo_join_start(void)
{

	wait_js("(k => { const t = window.tsettle; if (t && t.k === k) return "
	    "(Date.now() - t.at > 1500); window.tsettle = { k: k, at: Date."
	    "now() }; return (false); })([...document.querySelectorAll("
	    "'svg.topo .tnode')].slice(0, 2).map(n => JSON.stringify(n."
	    "querySelector('.box').getBoundingClientRect())).join())", 30);
	run("window.tsettle = null; const ns = document.querySelectorAll("
	    "'svg.topo .tnode'), p = ns[0].querySelector('.port'), b = ns[1]."
	    "querySelector('.box').getBoundingClientRect(); window.tgt = ns[1]."
	    "id; ptr(p, 'pointerdown'); ptr(p, 'pointermove', b.x + b.width / "
	    "2, b.y + b.height / 2);");
	wait_js("document.querySelector('svg.topo .tdraft')", 5);
}

static void
topo_join_drop(void)
{

	run("const b = document.getElementById(window.tgt).querySelector("
	    "'.box').getBoundingClientRect(); ptr(document.body, 'pointerup', "
	    "b.x + b.width / 2, b.y + b.height / 2);");
}

static void
part_netsect_draw(void)
{

	netsect_open();
	topo_join_start();
	topo_join_drop();
	wait_js("document.querySelector('form[data-form=tunnel]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=tunnel]')."
	    "inner_a.value === '10.255.0.1/30'"));
	/* What each end is to run, from the fields, and again as they
	 * change. */
	ATF_CHECK(js_true("document.querySelector('section.tun-plan')."
	    "textContent.includes('ifconfig gif0 inet 10.255.0.1/30 "
	    "10.255.0.2')"));
	run("const t = document.querySelector('form[data-form=tunnel]').type; "
	    "t.value = 'gre'; t.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('section.tun-plan').textContent."
	    "includes('ifconfig gre0 tunnel')", 5);
	run("const t = document.querySelector('form[data-form=tunnel]').type; "
	    "t.value = 'gif'; t.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('section.tun-plan').textContent."
	    "includes('ifconfig gif0 tunnel')", 5);
	shot("8b-tunnel");
	/* Not kept: the two hosts here are one, with one rc.conf, which
	 * would have the second end's name already. */
	run("const f = document.querySelector('form[data-form=tunnel]'); "
	    "f.persist.checked = false; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.toast')].filter(t => "
	    "t.textContent.includes('create gif0')).length >= 1", 20);
	for (int k = 0; k < 100 && system("test \"$(grep -c '^gif0 inet "
	    "10.255.0' ifconfig.log)\" = 2") != 0; k++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^gif0 inet 10.255.0.1/30 10.255.0.2$' "
	    "ifconfig.log && grep -q '^gif0 inet 10.255.0.2/30 10.255.0.1$' "
	    "ifconfig.log && test \"$(grep -c '^gif0 tunnel ' ifconfig.log)\" "
	    "= 2") == 0);
	run("document.querySelector('.dock > header').click()");

	/*
	 * The same, as WireGuard: each host makes its interface and its
	 * key, and when both public keys are known each is given the
	 * other as its peer, by that key, at its outer address.
	 */
	topo_join_start();
	topo_join_drop();
	wait_js("document.querySelector('form[data-form=tunnel]')", 5);
	run("const f = document.querySelector('form[data-form=tunnel]'); "
	    "f.type.value = 'wg'; f.inner_a.value = '10.254.0.1/30'; "
	    "f.inner_b.value = '10.254.0.2/30'; f.persist.checked = false; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	/* The peers are queued once the keys are read: run them too. */
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('Queued: wg0: wireguard peer'))", 40);
	/* Run when the queue may run again: the first run can still be at
	 * work, its button disabled, on a busy machine. */
	for (int k = 0, n = busy_secs(15) * 10; k < n && system("grep -q "
	    "'allowed-ips 10.254.0.2/32$' wg.log 2>/dev/null && grep -q "
	    "'allowed-ips 10.254.0.1/32$' wg.log") != 0; k++) {
		if (k % 10 == 0)
			run("const b = document.querySelector('button[data-act="
			    "queue-run]'); if (b && !b.disabled) b.click();");
		usleep(100000);
	}
	ATF_CHECK(system("grep -q '^wg0 create$' ifconfig.log && grep -q "
	    "'^wg0 inet 10.254.0.1/30$' ifconfig.log && grep -Eq '^set wg0 "
	    "peer HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw= endpoint "
	    "[^ ]+:51820 allowed-ips 10.254.0.2/32$' wg.log && grep -q "
	    "'allowed-ips 10.254.0.1/32$' wg.log") == 0);
	run("document.querySelector('.dock > header').click()");

	/*
	 * A BGP session drawn the same way: the dialog asks what joins
	 * them, what the session goes over and each end's AS, and opens
	 * the first end's BIRD with the neighbour filled in.  Saved there,
	 * the other end is offered, filled in from its side.
	 */
	topo_join_start();
	/* The line alive in the WebGL layer, and the host it can go to
	 * lit round its box. */
	wait_js("!window.arcGl.ok || window.arcGl.points >= 72", 5);
	shot("8b-join-draft");
	topo_join_drop();
	wait_js("document.querySelector('form[data-form=tunnel] nav.join-kinds')",
	    5);
	run("document.querySelector('button[data-act=topo-join][data-arg=bgp]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=join] select[name=over]"
	    " option') && document.querySelector('form[data-form=join] input"
	    "[name=as_a]')", 5);
	run("const f = document.querySelector('form[data-form=join]'); "
	    "window.over = f.over.options[f.over.selectedIndex].textContent; "
	    "f.as_a.value = '64512'; f.as_b.value = '64513';");
	shot("8b-join-bgp");
	run("document.querySelector('form[data-form=join]').requestSubmit();");
	wait_js("document.querySelector('form[data-form=bird-pform]') && "
	    "document.querySelector('form[data-form=bird-pform]').las.value "
	    "=== '64512' && document.querySelector('form[data-form=bird-pform]')"
	    ".nas.value === '64513' && document.querySelector('form[data-form="
	    "bird-pform]').nbr.value !== '' && window.over.includes(document."
	    "querySelector('form[data-form=bird-pform]').nbr.value)", 20);
	run("window.nbr1 = document.querySelector('form[data-form=bird-pform]')"
	    ".nbr.value; window.src1 = document.querySelector('form[data-form="
	    "bird-pform]').src.value;");
	shot("8b-join-bgp-first");
	run("document.querySelector('form[data-form=bird-pform]')"
	    ".requestSubmit();");
	wait_js("document.querySelector('button[data-act=bird-sess-next]')", 30);
	for (int k = 0; k < 100 && system("grep -q '^protocol bgp to_' "
	    "bird/bird.conf") != 0; k++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^protocol bgp to_' bird/bird.conf && grep -q "
	    "'local as 64512;' bird/bird.conf && grep -q 'as 64513;' "
	    "bird/bird.conf") == 0);
	click_when("button[data-act=bird-sess-next]", 5);
	/* The other end: its own AS, the first end's address its
	 * neighbour. */
	wait_js("document.querySelector('form[data-form=bird-pform]') && "
	    "document.querySelector('form[data-form=bird-pform]').las.value "
	    "=== '64513' && document.querySelector('form[data-form=bird-pform]')"
	    ".nas.value === '64512' && document.querySelector('form[data-form="
	    "bird-pform]').nbr.value === window.src1 && document.querySelector("
	    "'form[data-form=bird-pform]').src.value === window.nbr1", 20);
	run("document.querySelector('.scrim[data-act=close]')"
	    "?.click();");
	wait_js("!document.querySelector('form[data-form=bird-pform]')", 5);
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelectorAll('svg.topo .tnode').length >= 2", 20);
	/* OSPF: the interface the session goes over, in the form of an
	 * OSPF instance, the one the host runs or a new one. */
	topo_join_start();
	topo_join_drop();
	wait_js("document.querySelector('form[data-form=tunnel] nav.join-kinds')",
	    5);
	run("document.querySelector('button[data-act=topo-join][data-arg=ospf]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=join] select[name=over]"
	    " option')", 5);
	run("const f = document.querySelector('form[data-form=join]'); "
	    "window.ifa = f.over.options[f.over.selectedIndex].textContent."
	    "split(' ')[0]; f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=bird-pform]') && [..."
	    "document.querySelectorAll('form[data-form=bird-pform] input[name^="
	    "if]')].some(i => i.value === window.ifa)", 20);
	run("document.querySelector('.scrim[data-act=close]')?.click();");
	wait_js("!document.querySelector('form[data-form=bird-pform]')", 5);
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelectorAll('svg.topo .tnode').length >= 2", 20);
}

/*
 * The route from a host to an address, a running vnet jail on the map,
 * nexthop groups by link-local address, traceroute, and BGP, OSPF and
 * BFD across the fleet.
 */
static void
part_netsect_paths(void)
{

	netsect_open();
	/* The route from a host to an address: asked of the host, drawn
	 * over the map, and told hop by hop. */
	run("const i = document.querySelector('#topo-addr'); i.value = "
	    "'10.77.5.5'; i.dispatchEvent(new Event('input', { bubbles: true "
	    "}));");
	run("document.querySelector('button[data-act=topo-trace]').click()");
	wait_js("document.querySelector('.hops li') && document.querySelector("
	    "'svg.topo .tpath.best')", 15);
	ATF_CHECK(js_true("document.querySelector('.hops').textContent."
	    "includes('10.0.0.1') && document.querySelector('.hops')."
	    "textContent.includes('leaves the fleet')"));
	shot("8c-path");
	run("document.querySelector('button[data-act=topo-path-clear]')."
	    "click()");
	/*
	 * A running jail with a network of its own is a node of the map,
	 * tied to its host, read through it: gw, as the host's jails say.
	 */
	host_open(NULL);
	click_when("button[data-act=refresh]", 10);
	click_when("button.tab[data-arg=jails]", 10);
	wait_js("document.querySelector('#j-gw.s-running')", 15);
	/* The host's graph opens a jail over its Summary. */
	host_tab("summary");
	wait_js("document.querySelector('.topo .tnode.s-running[data-arg=gw]')",
	    10);
	run("document.querySelector('.topo .tnode[data-act=peek-jail]"
	    "[data-arg=gw]')"
	    ".click()");
	wait_js("document.querySelector('.peek-box .jail-page') && "
	    "document.querySelector('.hostbar[data-server]')", 5);
	run("document.querySelector('.peek-box .close').click()");
	wait_js("!document.querySelector('.peek-box') && "
	    "document.querySelector('.hostbar[data-server]')", 5);
	shot("2a-host-running");
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('svg.topo .tnode.vjail.up') && "
	    "document.querySelector('svg.topo .tlink.vnet')", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('svg.topo .tnode.vjail "
	    ".name')].some(n => n.textContent === 'gw')"));
	run("const n = document.querySelector('svg.topo .tnode.vjail .box'); "
	    "ptr(n, 'pointerdown'); ptr(n, 'pointerup');");
	wait_js("document.querySelector('svg.topo .tnode.vjail.sel') && "
	    "document.querySelector('.map-panel .iflist').textContent."
	    "includes('epair1b')", 10);
	shot("8d-vnet-jail-node");
	/* Shown whole first: the jail hangs under its host, maybe out of
	 * view or under the legend after the drags above. */
	run("document.querySelector('button[data-act=topo-fit]').click()");
	usleep(500000);
	/*
	 * A real mouse over the jail's node, and then dragging it: it stays
	 * where its transform attribute puts it, under the pointer.  A CSS
	 * transform of a rule meant for something else (the jails' cards'
	 * hover) once moved it off to the drawing's corner.
	 */
	{
		double	jx, jy, mx, my;

		jx = js_num("(r => r.x + r.width / 2)(document.querySelector("
		    "'svg.topo .tnode.vjail .box').getBoundingClientRect())");
		jy = js_num("(r => r.y + r.height / 2)(document.querySelector("
		    "'svg.topo .tnode.vjail .box').getBoundingClientRect())");
		mouse("pointerMove", jx, jy);
		usleep(400000);
		ATF_CHECK(js_true("(n => getComputedStyle(n).transform === "
		    "'none' || (m => Math.abs(m.e - n.transform.baseVal."
		    "consolidate().matrix.e) < 0.5 && Math.abs(m.f - n."
		    "transform.baseVal.consolidate().matrix.f) < 0.5)(new "
		    "DOMMatrix(getComputedStyle(n).transform)))(document."
		    "querySelector('svg.topo .tnode.vjail'))"));
		mouse("pointerDown", 0, 0);
		mouse("pointerMove", jx + 40, jy + 30);
		mouse("pointerMove", jx + 80, jy + 60);
		usleep(300000);
		mx = js_num("(r => r.x + r.width / 2)(document.querySelector("
		    "'svg.topo .tnode.vjail .box').getBoundingClientRect())");
		my = js_num("(r => r.y + r.height / 2)(document.querySelector("
		    "'svg.topo .tnode.vjail .box').getBoundingClientRect())");
		mouse("pointerUp", 0, 0);
		ATF_CHECK_MSG(mx - jx > 70 && mx - jx < 90 && my - jy > 50 &&
		    my - jy < 70, "the jail moved by %.0f,%.0f, not 80,60",
		    mx - jx, my - jy);
	}
	/* The vnet jails: those linked to more than their host (the
	 * default), all of them, none, and round again. */
	ATF_CHECK(js_true("document.querySelector('button[data-act=topo-vnet]')"
	    ".textContent.includes('linked')"));
	run("window.vj = document.querySelectorAll('svg.topo .tnode.vjail').length;");
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]').textContent"
	    ".includes('all') && document.querySelectorAll('svg.topo .tnode.vjail')"
	    ".length >= window.vj", 5);
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]').textContent"
	    ".includes('none') && !document.querySelector('svg.topo .tnode.vjail')",
	    5);
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]').textContent"
	    ".includes('linked') && document.querySelectorAll('svg.topo "
	    ".tnode.vjail').length === window.vj", 10);
	/* Its network is its host's Network tab, the jail picked there. */
	run("document.querySelector('.map-panel button[data-act="
	    "topo-open-host]').click()");
	wait_js("document.querySelector('select[data-input=net-jail]')?.value "
	    "=== 'gw' && document.querySelector('table.ifaces tr[data-if="
	    "epair1b]')", 20);
	run("window.labIds = null; fetch('/restconf/data/arcana-console:"
	    "hosts').then(r => r.json()).then(j => { const ids = {}; "
	    "j['arcana-console:hosts'].host.forEach(v => ids[v.name] = v.id); "
	    "window.labIds = ids; });");
	wait_js("window.labIds && window.labIds.lab2", 10);
	/*
	 * gw stopped (out of ./jails), as each agent would tell the fleet's
	 * stream (the page reads no jails on a timer while the stream is
	 * up): its node gone from the map, its addresses no gateway's
	 * below.
	 */
	wait_js("window.arcanaStream && window.arcanaStream.readyState === 1 "
	    "&& window.arcanaStreams[1] === 'fleet'", 10);
	ATF_REQUIRE(system("cp jails jails.before-paths") == 0);
	ATF_REQUIRE(system("sed -i '' '/^gw /d' jails") == 0);
	run("Object.values(window.labIds).forEach((id, i) => window."
	    "arcanaStream.dispatchEvent(new MessageEvent('fleet', { data: "
	    "JSON.stringify({ 'ietf-restconf:notification': { eventTime: new "
	    "Date().toISOString(), 'arcana-fleet:fleet': { host: [{ id: id, "
	    "'arcana-events:event': { number: String(900000 + i), time: new "
	    "Date().toISOString(), kind: 'arcana-events:jail-state', "
	    "'jail-state': { jail: 'gw', state: 'stopped' } } }] } } }) })));");
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('svg.topo .tnode') && !document."
	    "querySelector('svg.topo .tnode.vjail')", 15);
	/*
	 * A nexthop group's far ends found by their link-local addresses:
	 * told here that lab sends by em1 to fe80::2, which lab2 has on
	 * two links, em6 and em5, of which only em5 shares a network with
	 * lab's em1; and by em0 to fe80::1, which lab2 has on its loopback
	 * alone, as every host does: no host of the fleet is that one.
	 */
	run("window.fetchL = window.fetch; const ids = window.labIds; "
	    "const A = (f, a, p) => ({ family: f, "
	    "address: a, prefixlen: p }), I = (n, ad) => ({ name: n, up: "
	    "true, mtu: 1500, addresses: ad, ibytes: 0, obytes: 0 }); "
	    "const ifs = { lab: [I('lo0', [A('inet6', 'fe80::1%lo0', 64)]), "
	    "I('em0', [A('inet', '10.0.0.1', 24), A('inet6', 'fe80::a%em0', "
	    "64)]), I('em1', [A('inet', '10.0.1.1', 24), A('inet6', "
	    "'fe80::1%em1', 64)])], lab2: [I('lo0', [A('inet6', 'fe80::1%lo0'"
	    ", 64)]), I('em6', [A('inet', '10.9.9.2', 24), A('inet6', "
	    "'fe80::2%em6', 64)]), I('em5', [A('inet', '10.0.1.2', 24), A("
	    "'inet6', 'fe80::2%em5', 64)])] }; const nets = { lab: ['em0', "
	    "'em1'], lab2: ['em6', 'em5'] }, rate = { lab: [0, 1000, 0, "
	    "1000], lab2: [0, 0, 2000, 0] }; const who = u => Object.keys("
	    "ids).find(k => String(u).includes('/servers/' + ids[k] + '/') || "
	    "String(u).includes('host=' + ids[k] + '/')); "
	    "const R = o => Promise.resolve(new Response(JSON.stringify(o), { "
	    "status: 200, headers: { 'Content-Type': 'application/json' } })); "
	    "window.fetch = (u, o) => { const k = who(u); if (!k) return "
	    "window.fetchL(u, o); if (String(u).includes(':network/"
	    "interfaces')) return R({ 'arcana-network:output': { interfaces: "
	    "ifs[k], time: String(Date.now()) } }); if (String(u).includes("
	    "':network/nhgroups')) return R({ 'arcana-network:output': { "
	    "'rt-family': k !== 'lab' ? [] : [{ 'address-family': 'Internet6', "
	    "'nhgrp-entry': [{ 'nhgrp-index': 9, 'nhg-refcnt': '1', "
	    "'nhop-weights': [{ 'nh-index': 1, 'nh-weight': 1, 'nh-gw': "
	    "'fe80::2%em1', 'nh-interface': 'em1' }, { 'nh-index': 2, "
	    "'nh-weight': 1, 'nh-gw': 'fe80::1%em0', 'nh-interface': 'em0' }] "
	    "}] }] } }); if (String(u).includes("
	    "':history/read')) { const now = Date.now() / 1000, s = []; for "
	    "(let t = now - 600; t <= now; t += 5) s.push({ time: new Date(t * "
	    "1000).toISOString(), cpu: '1', load: '0.1', memory: '1000000000', "
	    "interface: nets[k].map((n, i) => ({ name: n, received: "
	    "String(rate[k][2 * i]), sent: String(rate[k][2 * i + 1]) })) }); "
	    "return R({ 'arcana-history:output': { sampling: { step: 5, keep: "
	    "720 }, ncpu: 1, 'memory-total': '2000000000', 'swap-total': '0', "
	    "bytes: '1', interface: nets[k], sample: s } }); } return "
	    "window.fetchL(u, o); };");
	run("document.querySelector('.netsect button.tab[data-arg=groups]')"
	    ".click()");
	wait_js("(() => { const g = [...document.querySelectorAll('.ecmp-page "
	    ".ecmp-group')].find(g => g.querySelector('h4').textContent."
	    "includes('group 9')); if (!g) return false; const r = g."
	    "querySelectorAll('.ecmp-side')[1].textContent; return r.includes("
	    "'lab2 · em5') && !r.includes('em6') && r.includes('no host of "
	    "this console has it on that link'); })()", 40);
	shot("8-network-nhgroups-linklocal");
	/*
	 * Traceroute, as mtr: rounds one after the other, each hop with
	 * its loss and times; the host itself named where it is a hop.
	 */
	run("window.fetch = window.fetchL;");
	run("document.querySelector('.netsect button.tab[data-arg=traceroute]')"
	    ".click()");
	wait_js("document.querySelector('input[data-input=mtr-to]')", 10);
	run("const i = document.querySelector('input[data-input=mtr-to]'); "
	    "i.value = '192.0.2.77'; i.dispatchEvent(new Event('input', { "
	    "bubbles: true }));");
	run("document.querySelector('button[data-act=mtr-start]').click()");
	wait_js("(() => { const r = [...document.querySelectorAll('table."
	    "mtr-table tbody tr')].map(t => t.textContent); return r.length "
	    "=== 4 && r[1].includes('127.0.0.1') && r[1].includes('in lo0') "
	    "&& r[2].includes('198.51.100.1') && document.querySelectorAll("
	    "'table.mtr-table tbody tr')[2].children[5].textContent === '50%' "
	    "&& r[3]"
	    ".includes('192.0.2.77'); })()", 40);
	shot("8-network-traceroute");
	run("document.querySelector('button[data-act=mtr-stop]').click()");
	wait_js("document.querySelector('button[data-act=mtr-start]')", 5);
	ATF_REQUIRE(rename("jails.before-paths", "jails") == 0);
	put("root/etc/resolv.conf", "nameserver 192.0.2.53\n");
	put("jroot/etc/resolv.conf", "nameserver 192.0.2.54\n");
	run("const s = document.querySelector('[data-input=mtr-from]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab').value; "
	    "s.dispatchEvent(new Event('input', {bubbles:true}));");
	click_when("button[data-act=pingdns-dns]", 10);
	wait_js("document.querySelector('.pingdns dl').textContent."
	    "includes('192.0.2.53')", 15);
	put("tools/ping", "#!/bin/sh\n"
	    "echo '64 bytes from 192.0.2.77: icmp_seq=0 ttl=63 time=1.234 ms'\n"
	    "echo '1 packets transmitted, 1 packets received, 0.0% packet loss'\n");
	ATF_REQUIRE(chmod("tools/ping", 0755) == 0);
	/* A ping from the selected host finishes after opening another. */
	host_open("lab");
	click_when("button[data-act=select-network]", 10);
	wait_js("document.querySelector('[data-input=pingdns-to]')", 10);
	run("const i = document.querySelector('[data-input=pingdns-to]'); "
	    "i.value = '192.0.2.77'; i.dispatchEvent(new Event('input', "
	    "{bubbles:true})); const send = window.fetch; window.fetch = (u, o) "
	    "=> { const response = send(u, o); if (!String(u).endsWith("
	    "':troubleshoot/ping')) return response; window.fetch = send; "
	    "return response.then(r => new Promise(resolve => { "
	    "window.releasePing = () => resolve(r); })); };");
	click_when("button[data-act=pingdns-ping]", 10);
	wait_js("window.releasePing && document.querySelector("
	    "'button[data-act=pingdns-ping]:disabled')", 15);
	host_open("lab2");
	run("window.releasePing(); delete window.releasePing;");
	click_when("button[data-act=select-network]", 10);
	wait_js("document.querySelector('button[data-act=pingdns-ping]"
	    ":enabled')", 10);
	wait_js("document.querySelector('.pingdns table').textContent."
	    "includes('192.0.2.77')", 15);
	run("const i = document.querySelector('[data-input=pingdns-jail]'); "
	    "i.value = 'gw'; i.dispatchEvent(new Event('input', {bubbles:true}));");
	wait_js("!document.querySelector('.pingdns dl, .pingdns table')", 10);
	click_when("button[data-act=pingdns-dns]", 10);
	wait_js("document.querySelector('.pingdns dl').textContent."
	    "includes('192.0.2.54')", 15);
	/*
	 * BGP, OSPF and BFD across the fleet: both agents' BIRD, a row a
	 * session, a line each in the colour of its state.
	 */
	run("document.querySelector('.netsect button.tab[data-arg=bgp]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.rt-bgp tbody tr').length === 4 "
	    "&& document.querySelectorAll('svg.rtg.bgp .edge.up').length === 2 "
	    "&& document.querySelectorAll('svg.rtg.bgp .edge.warn').length === "
	    "2", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('.rt-tiles .tile')]"
	    ".some(t => t.textContent.includes('2 of 4') && t.textContent."
	    "includes('BGP sessions')) && [...document.querySelectorAll("
	    "'.rt-tiles .tile')].some(t => t.textContent.includes('2 of 2') && "
	    "t.textContent.includes('BFD sessions'))"));
	ATF_CHECK(js_true("[...document.querySelectorAll('table.rt-bgp tbody "
	    "tr')].some(r => r.textContent.includes('Established') && r."
	    "textContent.includes('845233') && r.textContent.includes('65001'))"
	    " && [...document.querySelectorAll('table.rt-bgp tbody tr')].some("
	    "r => r.textContent.includes('Active') && r.querySelector("
	    "'.chip.warn'))"));
	/* Sorted by what came in, most first; filtered by a state. */
	run("document.querySelector('table.rt-bgp th[data-value=\"7\"]')"
	    ".click()");
	run("document.querySelector('table.rt-bgp th[data-value=\"7\"]')"
	    ".click()");
	wait_js("document.querySelector('table.rt-bgp th.desc') && document."
	    "querySelector('table.rt-bgp tbody tr').textContent.includes("
	    "'845233')", 5);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = 'Active'; i.dispatchEvent(new Event('input', { "
	    "bubbles: true }));");
	wait_js("document.querySelectorAll('table.rt-bgp tbody tr').length === 2 "
	    "&& document.querySelectorAll('svg.rtg .edge').length === 2", 5);
	run("const i = document.querySelector('input[data-input=filter]'); "
	    "i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true "
	    "}));");
	wait_js("document.querySelectorAll('table.rt-bgp tbody tr').length === 4",
	    5);
	shot("8-network-bgp");
	/* The top bar's ? opens this page in the book. */
	ATF_CHECK(js_true("document.querySelector('.who a.help').href.endsWith("
	    "'sections/map.html#bgp-ospf-and-bfd')"));
	run("document.querySelector('.netsect button.tab[data-arg=ospf]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.rt-ospf tbody tr').length === "
	    "2 && document.querySelectorAll('svg.rtg.ospf .edge.up').length === "
	    "2 && document.querySelector('table.rt-ospf').textContent.includes("
	    "'Full/PtP')", 10);
	shot("8-network-ospf");
	run("document.querySelector('.netsect button.tab[data-arg=bfd]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.rt-bfd tbody tr').length === "
	    "2 && document.querySelectorAll('svg.rtg.bfd .edge.up').length === "
	    "2 && document.querySelector('table.rt-bfd').textContent.includes("
	    "'fe80::2')", 10);
	/* A row opens its protocol in its host's BIRD. */
	run("document.querySelector('.netsect button.tab[data-arg=bgp]')"
	    ".click()");
	wait_js("document.querySelector('table.rt-bgp tbody tr')", 10);
	run("[...document.querySelectorAll('table.rt-bgp tbody tr')].find(r => "
	    "r.dataset.value === 'bgp_core').click()");
	wait_js("document.querySelector('button.tab.plugin[data-arg="
	    "\"network/bird\"].on') "
	    "&& document.querySelector('form[data-form=bird-block] h2') && "
	    "document.querySelector('form[data-form=bird-block] h2')"
	    ".textContent.includes('bgp_core')", 20);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('.netsect button.tab[data-arg=map]')",
	    10);
	run("window.fetch = window.fetchL;");
	run("document.querySelector('.netsect button.tab[data-arg=map]')"
	    ".click()");
	wait_js("document.querySelectorAll('svg.topo .tnode.up:not(.vjail)')"
	    ".length === 2 "
	    "&& document.querySelector('svg.topo .tlink.lan')", 40);
	/* On a phone the map is above its panel, each as wide as the screen;
	 * its tools in a line of their own, its legend under it. */
	phone(true);
	wait_js("document.querySelector('.map-wrap').getBoundingClientRect()"
	    ".width <= window.innerWidth && document.documentElement."
	    "scrollWidth <= window.innerWidth + 1", 10);
	ATF_CHECK(js_true("(() => { const t = document.querySelector("
	    "'.map-tools').getBoundingClientRect(), w = document."
	    "querySelector('.map-wrap').getBoundingClientRect(); return "
	    "t.right <= w.right + 1 && document.querySelector('.map-legend')"
	    ".getBoundingClientRect().right <= w.right + 1 && document."
	    "querySelector('.map-legend').getBoundingClientRect().top > "
	    "t.bottom; })()"));
	run("document.querySelector('button[data-act=topo-arrange]').click()");
	usleep(500000);
	shot("m11-network");
	phone(false);
	host_open(NULL);
	wait_js("document.querySelector('button.tab[data-arg=jails]')", 10);

}

/*
 * The page's address names what it shows: written as it changes, gone
 * back through with the browser's history, and followed when the page
 * is opened at it.
 */
static void
part_routes(void)
{
	ucl_object_t	*v;
	char		 id[16], expr[512], path[128];

	wait_js("location.hash.startsWith('#/hosts/')", 10);
	v = js("return location.hash.split('/')[2];");
	ATF_REQUIRE(v != NULL && ucl_object_type(v) == UCL_STRING);
	snprintf(id, sizeof(id), "%s", ucl_object_tostring(v));
	ucl_object_unref(v);
	ATF_REQUIRE_MSG(strlen(id) > 0, "no host in the address");
	snprintf(expr, sizeof(expr), "location.hash === '#/hosts/%s'", id);
	wait_js(expr, 5);

	/* A tab, and back. */
	run("document.querySelector('button[data-act=tab][data-arg=jails]')"
	    ".click()");
	snprintf(expr, sizeof(expr), "location.hash === '#/hosts/%s/jails'",
	    id);
	wait_js(expr, 5);
	run("history.back()");
	snprintf(expr, sizeof(expr), "location.hash === '#/hosts/%s' && "
	    "document.querySelector('button[data-act=tab][data-arg=summary]"
	    ".on')", id);
	wait_js(expr, 5);
	run("history.forward()");
	snprintf(expr, sizeof(expr), "location.hash === '#/hosts/%s/jails' && "
	    "document.querySelector('button[data-act=tab][data-arg=jails].on')",
	    id);
	wait_js(expr, 5);

	/* A jail from its host's Jails tab. */
	click_when("#j-cache", 10);
	snprintf(expr, sizeof(expr), "location.hash === "
	    "'#/hosts/%s/jails/cache'", id);
	wait_js(expr, 5);
	run("document.querySelector('.tree [data-act=select-fleet]').click()");
	wait_js("location.hash === '#/'", 5);

	/* An address given, as a link in the page would: followed. */
	snprintf(path, sizeof(path), "/#/hosts/%s/processes", id);
	go(path);
	snprintf(expr, sizeof(expr), "location.hash === "
	    "'#/hosts/%s/system/processes' && document.querySelector("
	    "'button[data-act=tab][data-arg=\"system/processes\"].on')", id);
	wait_js(expr, 20);
	go("/#/settings/aaa/tokens");
	wait_js("location.hash === '#/settings/aaa/tokens' && document."
	    "querySelector('button[data-act=aaa-tab][data-arg=tokens].on')", 20);
	/* A host that is not there: the fleet, and the address says so. */
	go("/#/hosts/ffffffff/log");
	wait_js("location.hash === '#/' && document.querySelector("
	    "'.tree [data-act=select-fleet].selected')", 20);

	/* Opened at an address: there once the hosts are known. */
	snprintf(path, sizeof(path), "/#/hosts/%s/jails/cache", id);
	go(path);
	run("window.before = 1; location.reload();");
	wait_js("window.before === undefined && document.querySelector("
	    "'.jail-page h1') && document.querySelector('.jail-page h1')"
	    ".textContent === 'cache'", 30);
	/*
	 * Opened on Settings: the hosts are read in the background, and
	 * no task says so (it was one for the first host, not asked).  The
	 * tasks kept in the browser are emptied in the same breath as the
	 * reload, so the jail page's own, landing late on a loaded machine,
	 * are not taken for Settings's.
	 */
	go("/#/settings/update");
	run("window.before = 1; localStorage.setItem('arc_tasks', '[]'); "
	    "location.reload();");
	wait_js("window.before === undefined && document.querySelector("
	    "'button[data-act=set-tab][data-arg=update].on') && document."
	    "querySelector('.upd')", 30);
	usleep(1500000);
	run("document.querySelector('section.dock:not(.open) header[data-act="
	    "dock]')?.click()");
	wait_js("document.querySelector('section.dock.open')", 5);
	if (!js_true("![...document.querySelectorAll('.dock [data-act="
	    "trace]')].some(t => t.textContent.includes('list jails'))")) {
		/* What made it, to know next time: each task, and where
		 * the page was. */
		ucl_object_t	*why = js("return location.hash + ' | ' + [...document"
		    ".querySelectorAll('.dock [data-act=trace]')].map(t => t."
		    "textContent).join(' / ');");

		ATF_CHECK_MSG(false, "a list jails task on opening Settings: %s",
		    why != NULL ? ucl_object_tostring_forced(why) : "?");
		if (why != NULL)
			ucl_object_unref(why);
	}
	/* Opening a host does ask for its jails: a task, even with a
	 * periodic read of them on its way. */
	run("document.querySelector('.tree [data-act=select-devices]')"
	    ".click()");
	click_when("table.devices tr[data-act=select-server]", 10);
	wait_js("[...document.querySelectorAll('.dock [data-act=trace]')]"
	    ".some(t => t.textContent.includes('list jails'))", 20);
	/* list's task shows arcana-jails, as RFC 8340 draws the module,
	 * on asking ({ }, off by default). */
	run("[...document.querySelectorAll('.dock [data-act=trace]')].find(t "
	    "=> t.textContent.includes('list jails')).click()");
	click_when(".trace button[data-act=schema]", 10);
	/* The tree, not the heading over the loader (yang.json read). */
	wait_js("[...document.querySelectorAll('.schema pre.cddl')].some(p => "
	    "p.textContent.includes('module: arcana-jails'))", 10);
	ATF_CHECK(js_true("(() => { const s = [...document.querySelectorAll("
	    "'.schema')].find(x => x.querySelector('h4').textContent."
	    "includes('YANG model')); const t = s.textContent; return "
	    "t.includes('arcana-jails@2026-10-14') && "
	    "t.includes('module: arcana-jails') && t.includes('+---x start') "
	    "&& t.includes('+--rw jail* [name]'); })()"));
	shot("3d-yang");
	go("/#/usage");
	run("window.before = 1; location.reload();");
	wait_js("window.before === undefined && location.hash === '#/usage' && "
	    "document.querySelector('.tree [data-act=select-usage].selected')", 30);
	go("/#/hosts/ffffffff/log");
	run("window.before = 1; location.reload();");
	wait_js("window.before === undefined && location.hash === '#/' && "
	    "document.querySelector('.tree [data-act=select-fleet].selected')", 30);
}

/*
 * What the page is told rather than asks for (sse.c): on Devices, the
 * fleet's stream and every host's stats as a periodic subscription.
 * Over an idle stretch longer than two of the old refreshes, no read of
 * the jails or of the stats, the stats pushed meanwhile; a jail added
 * to jail.conf (the agent's conf event) shown well within the old ten
 * seconds' poll.
 */
static void
part_streams(void)
{
	FILE	*fp;
	char	 got[512];
	double	 ms;
	int	 idle;

	click_when("button[data-act=select-devices]", 10);
	wait_js("document.querySelector('table.devices tr.pick')", 10);
	/*
	 * The fleet's stream open, and the stats' subscription of every
	 * host's (the host's own, of the page before, given up for it):
	 * each subscription of the stats' listened to on the page's
	 * stream, its first push waited for.
	 */
	wait_js("window.arcanaStream && window.arcanaStream.readyState === 1 "
	    "&& window.arcanaStreams[1] === 'fleet'", 30);
	run("window.pushes = []; window.subs = 0; setInterval(() => { "
	    "const es = window.arcanaStream, n = window.arcanaStreams[2]; "
	    "if (es && n && !(es.tHeard = es.tHeard || {})[n]) { "
	    "es.tHeard[n] = true; window.subs++; es.addEventListener(n, "
	    "e => window.pushes.push(e.data)); } }, 100);");
	wait_js("window.pushes.some(p => p.includes('\"arcana-fleet:fleet\"'))",
	    40);
	run("window.pushes = []; window.subs = 0; window.reqs = []; "
	    "window.fetch0 = window.fetch; window.fetch = function (u, o) { "
	    "window.reqs.push((o && o.method || 'GET') + ' ' + String(u && "
	    "u.url || u)); return window.fetch0.apply(this, arguments); };");
	idle = 25;
	sleep(idle);
	js_str(got, sizeof(got), "window.reqs.filter(r => r.includes("
	    "'arcana-jails:jails') || r.includes('arcana-host:host')).join("
	    "' | ').slice(0, 500) || 'none'");
	fprintf(stderr, "streams: %d s idle on Devices: %d requests, %d "
	    "stats pushed, %d subscriptions made again; jails or stats "
	    "read: %s\n", idle, (int)js_num("window.reqs.length"),
	    (int)js_num("window.pushes.length"), (int)js_num("window.subs"),
	    got);
	ATF_CHECK_STREQ_MSG("none", got, "jails or stats read while idle: %s",
	    got);
	ATF_CHECK(js_num("window.subs") == 0);
	/* The stats came anyway, each host's in its entry. */
	ATF_CHECK(js_true("window.pushes.some(p => p.includes("
	    "'\"arcana-fleet:fleet\"') && p.includes('push-update') && "
	    "p.includes('\"stats\"'))"));
	ATF_CHECK(js_true("[...document.querySelectorAll('table.devices "
	    "tr.pick')][0].children[7].textContent.trim() !== '—'"));

	/* A jail added: shown as the agent tells of jail.conf. */
	run("window.jails0 = [...document.querySelectorAll('table.devices "
	    "tr.pick')][0].children[6].textContent; window.t0 = "
	    "performance.now();");
	ATF_REQUIRE((fp = fopen("etc/jail.conf", "a")) != NULL);
	fprintf(fp, "told {\n\tip4.addr = 10.0.0.40;\n}\n");
	fclose(fp);
	wait_js("(() => { const t = [...document.querySelectorAll("
	    "'table.devices tr.pick')][0].children[6].textContent; if (t !== "
	    "window.jails0 && !window.t1) window.t1 = performance.now(); "
	    "return !!window.t1; })()", 10);
	ms = js_num("window.t1 - window.t0");
	fprintf(stderr, "streams: a jail added shown after %.0f ms (the old "
	    "poll: every 10000 ms)\n", ms);
	ATF_CHECK_MSG(ms < busy_secs(5) * 1000.0, "a jail added shown after "
	    "%.0f ms", ms);
	/* By the event, not by a read on a timer: one read, after it. */
	ATF_CHECK(js_true("window.reqs.filter(r => r.includes("
	    "'arcana-jails:jails')).length >= 1"));
}

ATF_TC_WITH_CLEANUP(pwa_streams);
ATF_TC_HEAD(pwa_streams, tc)
{

	atf_tc_set_md_var(tc, "descr", "The page follows the fleet's event stream and a stats subscription: no periodic reads of jails or stats while idle, a jail added shown within seconds");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_streams, tc)
{

	prologue(tc, 1);
	part_streams();
}
ATF_TC_CLEANUP(pwa_streams, tc)
{

	browser_stop();
}

/*
 * The page's streams on one EventSource (bridge.js; the console's page
 * stream, rcstream.c): a host's Jobs tab has the fleet's stream, the
 * host's stats and every host's jobs live at once, all three on one, as
 * the browser counts its EventSources; each still tells: the stats
 * pushed, a job submitted shown on the Jobs tab, its change and its
 * event told.
 */
static void
part_page_stream(void)
{
	ucl_object_t	*v;

	/* Every EventSource the page makes, counted while it is open. */
	v = wd("POST", "/session/goog/cdp/execute", "{\"cmd\":\"Page."
	    "addScriptToEvaluateOnNewDocument\",\"params\":{\"source\":\""
	    "window.esOpen = 0; window.esMade = 0; const E = window."
	    "EventSource; window.EventSource = class extends E { constructor("
	    "u, o) { super(u, o); window.esMade++; window.esOpen++; this."
	    "addEventListener('error', () => { if (this.readyState === 2 && "
	    "!this.gone) { this.gone = true; window.esOpen--; } }); } close() "
	    "{ if (!this.gone) { this.gone = true; window.esOpen--; } super."
	    "close(); } };\"}}");
	if (v != NULL)
		ucl_object_unref(v);
	run("window.before = 1; location.reload();");
	wait_js("window.before === undefined && window.esMade !== undefined "
	    "&& document.querySelector('.hostbar[data-server=lab]')", 30);
	run("window.labId = null; fetch('/restconf/data/arcana-fleet:fleet')"
	    ".then(r => r.json()).then(j => { window.labId = j['arcana-fleet:"
	    "fleet'].host[0].id; });");
	wait_js("window.labId", 10);
	run("location.hash = '#/hosts/' + window.labId + '/jobs';");
	wait_js("(() => { const n = Object.values(window.arcanaStreams || {}); "
	    "return window.arcanaStream && window.arcanaStream.readyState === 1 "
	    "&& n.length === 3 && n[0] === 'fleet'; })()", 30);
	/* Each source's records, heard on the one EventSource. */
	run("window.heard = {}; const es = window.arcanaStream; Object.entries("
	    "window.arcanaStreams).forEach(([id, n]) => { window.heard[id] = "
	    "[]; es.addEventListener(n, e => window.heard[id].push(e.data)); "
	    "});");
	wait_js("window.heard[2].filter(d => d.includes('push-update') && "
	    "d.includes('stats')).length >= 2", 30);
	run("fetch('/restconf/data/arcana-fleet:fleet/host=' + window.labId + "
	    "'/arcana-jobs:submit', { method: 'POST', headers: { "
	    "'Content-Type': 'application/yang-data+json', 'X-Arcana': '1' }, "
	    "body: JSON.stringify({ 'arcana-jobs:input': { change: [{ "
	    "monitor: { verb: 'set', args: ['name=gre7', 'interface=gre7', "
	    "'address=192.0.2.7', 'interval=500', 'eval=10000'] } }] } }) });");
	wait_js("window.heard[1].some(d => d.includes('arcana-events:event')) "
	    "&& window.heard[3].length > 0", 30);
	wait_js("document.querySelector('table.jobs tr.j-done')", 20);
	fprintf(stderr, "page stream: %d EventSource open, %d made; heard "
	    "%d of the fleet's, %d of the stats', %d of the jobs'\n",
	    (int)js_num("window.esOpen"), (int)js_num("window.esMade"),
	    (int)js_num("window.heard[1].length"),
	    (int)js_num("window.heard[2].length"),
	    (int)js_num("window.heard[3].length"));
	ATF_CHECK_MSG(js_num("window.esOpen") == 1, "%d EventSources open",
	    (int)js_num("window.esOpen"));
}

ATF_TC_WITH_CLEANUP(pwa_page_stream);
ATF_TC_HEAD(pwa_page_stream, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host's Jobs tab has the fleet's stream, its stats and the jobs live on one EventSource, each still told");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_page_stream, tc)
{

	prologue(tc, 1);
	part_page_stream();
}
ATF_TC_CLEANUP(pwa_page_stream, tc)
{

	browser_stop();
}

/*
 * Pages of the console in several tabs of one browser, over HTTPS: one
 * HTTP/2 connection for them all, each page's event streams and its
 * WebSocket held on it, their polls added every tick.  A stream
 * libwebsockets still counted after the browser had its end made the
 * browser's next one past the limit, which ended the connection and
 * every request on it: "The console does not answer".  Each page
 * counts its requests (window.arcanaHttp) and is watched for the
 * banner from its first moment.
 */
#define	TABS_N		3
/* One of a page's counts of its requests (bridge.js). */
#define	HTTP_N(k)	"((window.arcanaHttp || {})." k " || 0)"

static void
tab_watch(void)
{

	run("window.downSeen = false; new MutationObserver(() => { if ("
	    "document.querySelector('.banner.bad')) window.downSeen = true; })"
	    ".observe(document.body, { childList: true, subtree: true });");
}

ATF_TC_WITH_CLEANUP(pwa_tabs);
ATF_TC_HEAD(pwa_tabs, tc)
{

	atf_tc_set_md_var(tc, "descr", "Pages in several tabs on one HTTP/2 connection, left to their ticks: no request fails, no page says the console does not answer");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_tabs, tc)
{
	ucl_object_t	*v;
	char		 hd[TABS_N][128], body[256];
	int		 i, k;

	harness_tls_port = browser_port();
	harness_origin_tls = true;
	prologue(tc, 1);
	ATF_REQUIRE(strncmp(harness_origin, "https:", 6) == 0);
	/* The first tab the prologue's, on the fleet; two more, a host's
	 * page in each. */
	v = wd("GET", "/session/window", NULL);
	ATF_REQUIRE(v != NULL);
	snprintf(hd[0], sizeof(hd[0]), "%s", ucl_object_tostring(v));
	ucl_object_unref(v);
	tab_watch();
	for (i = 1; i < TABS_N; i++) {
		v = wd("POST", "/session/window/new", "{\"type\":\"tab\"}");
		ATF_REQUIRE(v != NULL && ucl_object_lookup(v, "handle") != NULL);
		snprintf(hd[i], sizeof(hd[i]), "%s", ucl_object_tostring(
		    ucl_object_lookup(v, "handle")));
		ucl_object_unref(v);
		snprintf(body, sizeof(body), "{\"handle\":\"%s\"}", hd[i]);
		ucl_object_unref(wd("POST", "/session/window", body));
		go("/");
		wait_js("document.querySelector('.shell')", 30);
		tab_watch();
		host_open("lab");
		wait_js("document.querySelector('.tiles .tile')", 30);
	}
	/* A minute of ticks, each tab brought forward in turn, its timers
	 * then the browser's full ones. */
	for (k = 0; k < 6; k++)
		for (i = 0; i < TABS_N; i++) {
			snprintf(body, sizeof(body), "{\"handle\":\"%s\"}",
			    hd[i]);
			ucl_object_unref(wd("POST", "/session/window", body));
			sleep(3);
		}
	for (i = 0; i < TABS_N; i++) {
		snprintf(body, sizeof(body), "{\"handle\":\"%s\"}", hd[i]);
		ucl_object_unref(wd("POST", "/session/window", body));
		/* Over HTTP/2, the requests' connection the tabs' one. */
		ATF_CHECK_MSG(js_true("performance.getEntriesByType('resource')"
		    ".some(e => e.nextHopProtocol === 'h2')"), "tab %d: not "
		    "over HTTP/2", i);
		ATF_CHECK_MSG(js_num(HTTP_N("sent")) > 20, "tab %d: hardly a "
		    "request sent (%g)", i, js_num(HTTP_N("sent")));
		ATF_CHECK_MSG(js_num(HTTP_N("failed")) == 0, "tab %d: %g "
		    "requests failed (%g sent again)", i,
		    js_num(HTTP_N("failed")), js_num(HTTP_N("retried")));
		ATF_CHECK_MSG(!js_true("window.downSeen"), "tab %d said the "
		    "console does not answer", i);
	}
}
ATF_TC_CLEANUP(pwa_tabs, tc)
{

	browser_stop();
}

/*
 * The browser's requests to what urls names (a JSON array of patterns,
 * * any characters) failed, as a fetch whose connection went under it
 * fails, the console never asked; "[]" none.
 */
static void
block_urls(const char *urls)
{
	ucl_object_t	*v;
	char		 body[512];

	v = wd("POST", "/session/goog/cdp/execute",
	    "{\"cmd\":\"Network.enable\",\"params\":{}}");
	if (v != NULL)
		ucl_object_unref(v);
	snprintf(body, sizeof(body), "{\"cmd\":\"Network.setBlockedURLs\","
	    "\"params\":{\"urls\":%s}}", urls);
	if ((v = wd("POST", "/session/goog/cdp/execute", body)) != NULL)
		ucl_object_unref(v);
}

ATF_TC_WITH_CLEANUP(pwa_unreached);
ATF_TC_HEAD(pwa_unreached, tc)
{

	atf_tc_set_md_var(tc, "descr", "The console not reached as the page opens, or as a key is enrolled: the page says it tries again, does, ever later, and goes on once it answers");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_unreached, tc)
{
	char	 web[MAXPATHLEN], script[512], token[128];
	double	 sent;
	FILE	*fp;

	browser_webroot(tc, web);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	start(tc, browser_port(), web);
	browser_start(tc);

	/* Opened while the console does not answer: not blank, not an
	 * error, but what it waits for, and asked again by itself. */
	block_urls("[\"*/api/auth/*\"]");
	go("/");
	wait_js("document.querySelector('.auth .offline .retrying')", 20);
	ATF_CHECK(!js_true("document.querySelector('.auth .err')"));
	sent = js_num(HTTP_N("sent"));
	wait_js("document.querySelector('.auth .offline .retrying')."
	    "textContent.includes('in 2 s') || document.querySelector("
	    "'.auth .offline .retrying').textContent.includes('in 4 s')", 20);
	ATF_CHECK_MSG(js_num(HTTP_N("sent")) > sent, "not asked again (%g "
	    "sent, %g before)", js_num(HTTP_N("sent")), sent);
	/* The console answers: the page goes on, as if opened now. */
	block_urls("[]");
	wait_js("document.querySelector('form[data-form=enrol]')", 20);
	ATF_CHECK(!js_true("document.querySelector('.auth .offline')"));

	/* The key's enrolment begun while the console does not answer:
	 * sent again, the page saying so, enrolled once it does. */
	ATF_REQUIRE((fp = fopen("data/setup-token", "r")) != NULL);
	ATF_REQUIRE(fgets(token, sizeof(token), fp) != NULL);
	fclose(fp);
	token[strcspn(token, "\n")] = '\0';
	block_urls("[\"*/api/auth/register/begin\"]");
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=enrol]'); f.token.value = '%s'; f.name.value = "
	    "'virtual key'; f.requestSubmit();", token);
	run(script);
	wait_js("document.querySelector('.auth .retrying')", 20);
	ATF_CHECK(!js_true("document.querySelector('.auth .err')"));
	block_urls("[]");
	wait_js("document.querySelector('.shell')", 30);
}
ATF_TC_CLEANUP(pwa_unreached, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_routes);
ATF_TC_HEAD(pwa_routes, tc)
{

	atf_tc_set_md_var(tc, "descr", "The page's address follows what is shown, the history goes back through it, and opening an address shows what it names");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_routes, tc)
{

	prologue(tc, 1);
	part_routes();
}
ATF_TC_CLEANUP(pwa_routes, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_settings_launcher);
ATF_TC_HEAD(pwa_settings_launcher, tc)
{

	atf_tc_set_md_var(tc, "descr", "Settings keeps its own handler "
	    "when a plugin prepends a launcher");
}
ATF_TC_BODY(pwa_settings_launcher, tc)
{

	prologue_at(tc, 0, true);
	/* A plugin prepends an unkeyed launcher with a direct handler.
	 * A rail redraw must never recycle it as Settings. */
	run("const li = document.createElement('li'), "
	    "btn = document.createElement('button'); li.append(btn); "
	    "btn.onclick = () => window.launchCount++; window.launchCount = 0; "
	    "document.querySelector('.rail-foot').prepend(li); "
	    "document.querySelector('.rail-foot button[data-act=settings]').click()");
	wait_js("document.querySelector('.setsect')", 10);
	run("document.querySelector('.rail-foot button[data-act=settings]').click()");
	ATF_CHECK(js_true("window.launchCount === 0"));
	ATF_CHECK(js_true("document.querySelector('.crumb.place').textContent "
	    "=== 'Settings'"));
}
ATF_TC_CLEANUP(pwa_settings_launcher, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_token_expiry);
ATF_TC_HEAD(pwa_token_expiry, tc)
{

	atf_tc_set_md_var(tc, "descr", "Issue a read token with a lifetime");
}
ATF_TC_BODY(pwa_token_expiry, tc)
{

	prologue_at(tc, 0, true);
	click_when(".rail-foot button[data-act=settings]", 10);
	click_when("button[data-act=set-tab][data-arg=aaa]", 10);
	click_when("button[data-act=aaa-tab][data-arg=tokens]", 10);
	wait_js("document.querySelector('[data-input=token-lifetime]')", 10);
	run("const l = document.querySelector('[data-input=token-lifetime]'); "
	    "l.value = '3600'; l.dispatchEvent(new Event('input',{bubbles:true})); "
	    "const n = document.querySelector('[data-input=token-name]'); "
	    "n.value = 'hourly'; n.dispatchEvent(new Event('input',{bubbles:true})); "
	    "document.querySelector('[data-act=token-new]').click()");
	wait_js("document.querySelector('ul.tokens').textContent.includes('Expires ') "
	    "&& document.querySelector('ul.tokens').textContent.includes('left)')", 10);
}
ATF_TC_CLEANUP(pwa_token_expiry, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_shell);
ATF_TC_HEAD(pwa_shell, tc)
{

	atf_tc_set_md_var(tc, "descr", "Enrol, the settings, the install offer, log in again, offline, and a newer shell, in Chromium");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_shell, tc)
{

	prologue_at(tc, 0, true);
	part_shell();
}
ATF_TC_CLEANUP(pwa_shell, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pad);
ATF_TC_HEAD(pwa_pad, tc)
{

	atf_tc_set_md_var(tc, "descr", "A game controller moves the focus, presses and goes between tabs, its buttons' words shown");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pad, tc)
{

	prologue(tc, 0);
	part_pad();
}
ATF_TC_CLEANUP(pwa_pad, tc)
{

	browser_stop();
}

/*
 * Console plugins in the page: a test plugin with a screen, a menu
 * entry and what it reads of window.Arcana; one whose script throws;
 * one whose file is changed after it was listed, its size and time
 * kept, so that the console lists it as it was and serves it as it is.
 */
static const char cplug_test_js[] =
    "window.tlog = [];\n"
    "Arcana.registerPlugin({\n"
    "\tid: 'test',\n"
    "\tscreens: {\n"
    "\t\tmain: {\n"
    "\t\t\ttitle: 'Test screen',\n"
    "\t\t\tenter: function (root, ctx) {\n"
    "\t\t\t\tvar h = document.createElement('h1');\n"
    "\t\t\t\tvar b = document.createElement('button');\n"
    "\t\t\t\th.id = 'test-h';\n"
    "\t\t\t\th.textContent = 'Test screen';\n"
    "\t\t\t\tb.id = 'test-exit';\n"
    "\t\t\t\tb.textContent = 'Exit';\n"
    "\t\t\t\tb.addEventListener('click', function () { ctx.exit(); });\n"
    "\t\t\t\troot.append(h, b);\n"
    "\t\t\t\twindow.tctx = { rest: ctx.rest };\n"
    "\t\t\t\twindow.tlog.push('enter ' + ctx.rest);\n"
    "\t\t\t},\n"
    "\t\t\tleave: function () { window.tlog.push('leave'); }\n"
    "\t\t}\n"
    "\t},\n"
    "\tmenu: [{ label: 'Test screen', screen: 'main' }],\n"
    "\ton: {\n"
    "\t\troute: function (r) { window.tlog.push('route ' + r.hash); },\n"
    "\t\tservers: function (s) { window.tservers = s; }\n"
    "\t}\n"
    "});\n"
    "Arcana.on('gamepad-first', function () {\n"
    "\twindow.tpad = (window.tpad || 0) + 1;\n"
    "\treturn (true);\n"
    "});\n"
    "window.tuser = Arcana.user;\n"
    "window.tversion = Arcana.version;\n"
    "Arcana.api('GET', '/restconf/data/arcana-console:hosts')"
    ".then(function (o) {\n"
    "\twindow.tapi = o;\n"
    "});\n"
    /* Its store: none yet, a first write, one with no tag refused,
     * one with the tag read; the shared one.  From promises' callbacks,
     * where the page knows the plugin by its file. */
    "window.tstore = [];\n"
    "Arcana.store.get().then(function (g) {\n"
    "\twindow.tstore.push(g.data === null && g.etag === null);\n"
    "\treturn (Arcana.store.put({ n: 1 }));\n"
    "}).then(function (p) {\n"
    "\treturn (Arcana.store.put({ n: 2 }).catch(function (e) {\n"
    "\t\twindow.tstore.push(e.status);\n"
    "\t\treturn (Arcana.store.put({ n: 2 }, p.etag));\n"
    "\t}));\n"
    "}).then(function () {\n"
    "\treturn (Arcana.store.get());\n"
    "}).then(function (g) {\n"
    "\twindow.tstore.push(g.data.n);\n"
    "\treturn (Arcana.store.shared.put({ s: 'x' }));\n"
    "}).then(function () {\n"
    "\treturn (Arcana.store.shared.get());\n"
    "}).then(function (g) {\n"
    "\twindow.tstore.push(g.data.s);\n"
    "}).catch(function (e) {\n"
    "\twindow.tstore.push('error ' + e.status + ' ' + e.message);\n"
    "});\n";

static void
cplug_put(const char *id, const char *name, const char *js, const char *css)
{
	char	path[MAXPATHLEN], json[512];

	snprintf(path, sizeof(path), "plugins/%s", id);
	ATF_REQUIRE(mkdir(path, 0755) == 0);
	snprintf(json, sizeof(json), "{\"id\":\"%s\",\"name\":\"%s\","
	    "\"version\":\"1.0.0\",\"arcana\":\"0.1.0\",\"description\":"
	    "\"A plugin of the tests\",\"author\":\"Tests\",\"trusted\":true,"
	    "\"entry\":[\"main.js\"]%s,\"provides\":[\"screen\"]}", id, name,
	    css != NULL ?
	    ",\"styles\":[\"look.css\"]" : "");
	snprintf(path, sizeof(path), "plugins/%s/plugin.json", id);
	put(path, json);
	snprintf(path, sizeof(path), "plugins/%s/main.js", id);
	put(path, js);
	if (css != NULL) {
		snprintf(path, sizeof(path), "plugins/%s/look.css", id);
		put(path, css);
	}
}

#define	CPLUG_ROW(id)	"document.querySelector('table.cplugs " \
			    "tr[data-plugin=" id "]')"
#define	CPLUG_STATE(id, text)	"(" CPLUG_ROW(id) " || {})." \
			    "textContent.includes('" text "')"

/* A trusted plugin enabled: its Enable, then the owner's yes. */
static void
cplug_trust(const char *id)
{
	char	sel[128];

	snprintf(sel, sizeof(sel), "table.cplugs.trusted tr[data-plugin=%s] "
	    "button[data-act=plugin-enable]", id);
	click_when(sel, 10);
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('form[data-form=confirm]').textContent."
	    "includes('as every user who opens it')", 5);
	run("document.querySelector('form[data-form=confirm]')."
	    "requestSubmit();");
	wait_js("!document.querySelector('form[data-form=confirm]')", 5);
}

static void
part_cplug(void)
{
	struct stat	sb;
	struct timespec	ts[2];
	FILE		*fp;

	/* Listed in Settings, none enabled: nothing loaded, Arcana there. */
	run("location.hash = '#/settings/plugins'");
	wait_js("document.querySelectorAll('table.cplugs tr[data-plugin]')."
	    "length === 3", 10);
	ATF_CHECK(js_true("typeof Arcana.registerPlugin === 'function' && "
	    "!document.querySelector('script[data-plugin]')"));
	/* Its table sorts and filters as every table does. */
	click_when("table.cplugs th.sortable", 5);
	wait_js("[...document.querySelectorAll('table.cplugs tr[data-plugin]')]"
	    ".map(r => r.dataset.plugin).join() === 'broken,tamper,test'", 5);
	click_when("table.cplugs th.sortable", 5);
	wait_js("[...document.querySelectorAll('table.cplugs tr[data-plugin]')]"
	    ".map(r => r.dataset.plugin).join() === 'test,tamper,broken'", 5);
	run("const f = document.getElementById('filter'); f.value = 'Tamp'; "
	    "f.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.cplugs tr[data-plugin]')."
	    "length === 1 && " CPLUG_ROW("tamper"), 5);
	run("const f = document.getElementById('filter'); f.value = ''; "
	    "f.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.cplugs tr[data-plugin]')."
	    "length === 3", 5);

	/* Changed on disk as it was listed: its size and time kept. */
	ATF_REQUIRE(stat("plugins/tamper/main.js", &sb) == 0);
	ATF_REQUIRE((fp = fopen("plugins/tamper/main.js", "r+")) != NULL);
	fputs("window.tampered = 2;\n", fp);
	fclose(fp);
	ts[0] = sb.st_atim;
	ts[1] = sb.st_mtim;
	ATF_REQUIRE(utimensat(AT_FDCWD, "plugins/tamper/main.js", ts, 0) == 0);

	/* Enabled, asked first: loaded at once with its integrity, given
	 * Arcana. */
	cplug_trust("test");
	wait_js("window.tapi && Array.isArray(window.tapi["
	    "'arcana-console:hosts'].host) && "
	    "window.tservers && window.tservers.length === 1 && "
	    "window.tservers[0].name === 'lab' && window.tuser.name !== '' && "
	    "/^[0-9]+[.][0-9]+[.][0-9]+/.test(window.tversion) && "
	    CPLUG_STATE("test", "running here"), 15);
	ATF_CHECK(js_true("document.querySelector('script[data-plugin=test]')."
	    "integrity.startsWith('sha384-') && document.querySelector("
	    "'link[data-plugin=test]').integrity.startsWith('sha384-')"));
	wait_js("document.querySelector('button[data-act=plugin-open]"
	    "[data-arg=\"test/main\"]')", 5);
	wait_js("JSON.stringify(window.tstore) === '[true,412,2,\"x\"]'", 15);
	ATF_CHECK(access("data/plugin-store/test.shared.json", F_OK) == 0);
	shot("0c-cplug-settings");

	/* Its screen from its menu entry, over the page; ctx.exit() back. */
	run("document.querySelector('button[data-act=plugin-open][data-arg="
	    "\"test/main\"]').click()");
	wait_js("location.hash === '#/p/test/main' && document.querySelector("
	    "'#plug-root #test-h') && document.documentElement.classList."
	    "contains('plug-screen') && document.querySelector('.shell')."
	    "offsetParent === null && getComputedStyle(document."
	    "getElementById('test-h')).color === 'rgb(1, 2, 3)' && "
	    "document.title.startsWith('Test screen')", 10);
	shot("0c-cplug-screen");
	run("document.getElementById('test-exit').click()");
	wait_js("!document.getElementById('plug-root') && location.hash === "
	    "'#/settings/plugins' && window.tlog.includes('leave') && "
	    "document.querySelector('.shell').offsetParent !== null", 10);
	ATF_CHECK(js_true("window.tlog.includes('route #/p/test/main')"));

	/* A controller's first press on the page: the plugin took it. */
	run("window.__pad = { connected: true, index: 0, id: 'stand-in', "
	    "mapping: 'standard', axes: [0, 0, 0, 0], buttons: Array.from({ "
	    "length: 17 }, () => ({ pressed: false, value: 0 })) }; "
	    "navigator.getGamepads = () => [window.__pad]; "
	    "window.dispatchEvent(new Event('gamepadconnected'));");
	run("document.activeElement.blur(); window.__pad.buttons[13].pressed "
	    "= true;");
	wait_js("window.tpad === 1", 10);
	ATF_CHECK(js_true("document.activeElement === document.body"));
	run("window.__pad.buttons[13].pressed = false;");
	usleep(300000);
	run("window.__pad.buttons[13].pressed = true;");
	wait_js("document.activeElement !== document.body", 10);
	run("window.__pad.buttons[13].pressed = false;");
	ATF_CHECK(js_true("window.tpad === 1"));

	/* One that throws: its error said, the page goes on. */
	cplug_trust("broken");
	wait_js(CPLUG_STATE("broken", "broken on purpose"), 15);
	click_when("button.tab[data-arg=look]", 5);
	wait_js("document.querySelector('.themes')", 5);
	click_when("button.tab[data-arg=plugins]", 5);
	/* One not as listed: the browser refuses it, and it is said. */
	wait_js(CPLUG_ROW("tamper") " && " CPLUG_ROW("tamper") ".querySelector("
	    "'button[data-act=plugin-enable]:not([disabled])')", 10);
	cplug_trust("tamper");
	wait_js(CPLUG_STATE("tamper", "integrity"), 15);
	ATF_CHECK(!js_true("window.tampered"));
	shot("0c-cplug-errors");

	/* Its screen by the address a page is opened at, the rest of the
	 * address its own. */
	go("/#/p/test/main/a/b");
	wait_js("document.querySelector('#plug-root #test-h') && "
	    "window.tctx.rest === 'a/b' && location.hash === "
	    "'#/p/test/main/a/b'", 20);
	/* A screen none has: said, and the page's own again. */
	run("location.hash = '#/p/test/nosuch'");
	wait_js("!document.getElementById('plug-root') && location.hash !== "
	    "'#/p/test/nosuch' && [...document.querySelectorAll('.toast')]."
	    "some(t => t.textContent.includes('No plugin'))", 10);

	/* Disabled: running here until the page is loaded again. */
	run("location.hash = '#/settings/plugins'");
	wait_js(CPLUG_STATE("test", "running here"), 10);
	click_when("tr[data-plugin=test] button[data-act=plugin-enable]", 10);
	wait_js(CPLUG_STATE("test", "until this page is reloaded"), 10);
	go("/");
	wait_js("document.querySelector('script[data-plugin=broken]')", 20);
	ATF_CHECK(!js_true("document.querySelector('script[data-plugin=test]') "
	    "|| document.querySelector('button[data-act=plugin-open]')"));
}

/*
 * The page's address and its route events under load: a plugin that
 * keeps every route it is told; navigate() twice in a task, back(),
 * back() and navigate() in one task, a tab pressed, each with the page
 * busy in a loop, with a timer that keeps it busier still.  Once quiet,
 * the last route told is the address, and the page shows what the
 * address names.
 */
static const char croute_js[] =
    "window.troutes = [];\n"
    "Arcana.registerPlugin({\n"
    "\tid: 'route',\n"
    "\tscreens: {\n"
    "\t\tmain: {\n"
    "\t\t\ttitle: 'Route screen',\n"
    "\t\t\tenter: function (root) {\n"
    "\t\t\t\tvar h = document.createElement('h1');\n"
    "\t\t\t\th.textContent = 'Route screen';\n"
    "\t\t\t\troot.append(h);\n"
    "\t\t\t}\n"
    "\t\t},\n"
    /* One that sends the page elsewhere as it is drawn. */
    "\t\tjump: {\n"
    "\t\t\tenter: function () {\n"
    "\t\t\t\tArcana.navigate('#/settings/notify');\n"
    "\t\t\t}\n"
    "\t\t}\n"
    "\t},\n"
    "\ton: {\n"
    "\t\troute: function (r) {\n"
    "\t\t\twindow.troutes.push(r.hash);\n"
    "\t\t\twindow.tlast = Date.now();\n"
    "\t\t}\n"
    "\t}\n"
    "});\n";

/* What the page shows names the address: a Settings tab or the screen. */
#define	ROUTE_SHOWN							\
	"(h => h === '#/p/route/main' ? !!document.querySelector("	\
	"'#plug-root[data-screen=main]') : h.startsWith('#/settings/') " \
	"&& !document.getElementById('plug-root') && !!document."	\
	"querySelector('button.tab.on[data-act=set-tab][data-arg=' + "	\
	"h.slice(11) + ']'))(location.hash)"

static void
part_route(int round)
{
	char	script[4096], got[1024];

	snprintf(script, sizeof(script),
	    "var seed = %d, n = 0, at = ['#/settings/look', "
	    "'#/settings/notify', '#/settings/plugins', '#/p/route/main', "
	    "'#/settings/news'];\n"
	    "function rnd(k) { seed = (seed * 1103515245 + 12345) %% 2147483648;"
	    " return (seed %% k); }\n"
	    "function spin(ms) { var t = Date.now(); while (Date.now() - t < ms)"
	    " ; }\n"
	    "function to() { return (at[rnd(at.length)]); }\n"
	    /* Never back past the page's own entries: a deep history. */
	    "function nav(h) { if (location.hash !== h) depth++;"
	    " Arcana.navigate(h); }\n"
	    "function back() { if (depth > 1) { depth--; history.back(); } }\n"
	    "var depth = 0;\n"
	    "for (var i = 0; i < 40; i++) nav(at[i %% 2]);\n"
	    "window.tdone = false; window.tlast = Date.now(); window.tbad = [];\n"
	    "var hog = setInterval(function () { spin(30); }, 35);\n"
	    "function step() {\n"
	    "\tvar b;\n"
	    /* Between tasks, the last told is the address. */
	    "\tif (window.troutes.length > 0 && window.troutes["
	    "window.troutes.length - 1] !== location.hash)\n"
	    "\t\twindow.tbad.push(location.hash + ' told ' +"
	    " window.troutes.slice(-3).join(' '));\n"
	    "\tif (n++ === 60) { clearInterval(hog); window.tdone = true;"
	    " return; }\n"
	    "\tswitch (rnd(8)) {\n"
	    "\tcase 0: nav(to()); break;\n"
	    "\tcase 1: nav(to()); spin(rnd(20)); nav(to()); break;\n"
	    "\tcase 2: back(); break;\n"
	    "\tcase 3: back(); spin(rnd(20)); nav(to()); break;\n"
	    "\tcase 4: b = document.querySelector('button.tab[data-act=set-tab]"
	    "[data-arg=' + ['look', 'notify', 'news'][rnd(3)] + ']');"
	    " if (b && !document.getElementById('plug-root')) { depth++;"
	    " b.click(); } break;\n"
	    "\tcase 5: nav(to()); back(); break;\n"
	    /* A tab pressed and an address in the same task. */
	    "\tcase 6: b = document.querySelector('button.tab[data-act=set-tab]"
	    "[data-arg=' + ['look', 'notify', 'news'][rnd(3)] + ']');"
	    " if (b && !document.getElementById('plug-root')) { depth++;"
	    " b.click(); } nav(to()); break;\n"
	    "\tcase 7: nav('#/p/route/jump'); break;\n"
	    "\t}\n"
	    "\tspin(rnd(40));\n"
	    "\tsetTimeout(step, rnd(3) === 0 ? 0 : rnd(60));\n"
	    "}\n"
	    "step();\n", 12345 + round * 7919);
	run(script);
	wait_js("window.tdone && Date.now() - window.tlast > 2000",
	    60);
	js_str(got, sizeof(got), "location.hash + ' told ' + window.troutes."
	    "slice(-6).join(' ')");
	ATF_CHECK_MSG(js_true("window.troutes[window.troutes.length - 1] === "
	    "location.hash"), "round %d: the last route is not the address: "
	    "%s", round, got);
	ATF_CHECK_MSG(js_true(ROUTE_SHOWN), "round %d: the page does not show "
	    "the address: %s", round, got);
	/* An address told once as it changes, not again. */
	ATF_CHECK_MSG(js_true("window.troutes.every((h, i, a) => i === 0 || "
	    "a[i - 1] !== h)"), "round %d: an address told twice in a row: %s",
	    round, got);
	js_str(got, sizeof(got), "window.tbad.slice(0, 4).join(' | ')");
	ATF_CHECK_MSG(got[0] == '\0', "round %d: between tasks, the address "
	    "not the last told: %s", round, got);
	run("window.troutes.length = 0;");
}

/* The console with the route plugin, enabled: the rounds' page. */
static void
route_prologue(const atf_tc_t *tc)
{
	char	dir[MAXPATHLEN];

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	ATF_REQUIRE(mkdir("plugins", 0755) == 0);
	cplug_put("route", "Route", croute_js, NULL);
	snprintf(harness_webconf, sizeof(harness_webconf), "plugins_dir = "
	    "\"%s/plugins\";\n", dir);
	prologue(tc, 0);
	run("location.hash = '#/settings/plugins'");
	cplug_trust("route");
	wait_js("Array.isArray(window.troutes)", 15);
}

/* Each round its own seed: half of them a case, side by side. */
ATF_TC_WITH_CLEANUP(pwa_route_early);
ATF_TC_HEAD(pwa_route_early, tc)
{

	atf_tc_set_md_var(tc, "descr", "The page's address under load, rounds 0 to 2: rapid navigate() and back() between renders, a plugin told every address once it is where it stays");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_route_early, tc)
{

	route_prologue(tc);
	for (int i = 0; i < 3; i++)
		part_route(i);
}
ATF_TC_CLEANUP(pwa_route_early, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_route_late);
ATF_TC_HEAD(pwa_route_late, tc)
{

	atf_tc_set_md_var(tc, "descr", "The page's address under load, rounds 3 to 5: rapid navigate() and back() between renders, a plugin told every address once it is where it stays");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_route_late, tc)
{

	route_prologue(tc);
	for (int i = 3; i < 6; i++)
		part_route(i);
}
ATF_TC_CLEANUP(pwa_route_late, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_cplug);
ATF_TC_HEAD(pwa_cplug, tc)
{

	atf_tc_set_md_var(tc, "descr", "Console plugins in the page: listed and enabled in Settings, loaded with their integrity, window.Arcana, a plugin's screen and menu entry, a plugin that throws and one not as listed told");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_cplug, tc)
{
	char	dir[MAXPATHLEN];

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	ATF_REQUIRE(mkdir("plugins", 0755) == 0);
	cplug_put("test", "Test", cplug_test_js,
	    "#test-h { color: rgb(1, 2, 3); }\n");
	cplug_put("broken", "Broken", "throw new Error('broken on "
	    "purpose');\n", NULL);
	cplug_put("tamper", "Tamper", "window.tampered = 1;\n", NULL);
	snprintf(harness_webconf, sizeof(harness_webconf), "plugins_dir = "
	    "\"%s/plugins\";\n", dir);
	prologue(tc, 1);
	part_cplug();
}
ATF_TC_CLEANUP(pwa_cplug, tc)
{

	browser_stop();
}

/*
 * Console plugins of data: a theme of two colours, a guide pack of a
 * square and a line, a theme whose file is changed after it was listed;
 * a trusted plugin whose script is told the guide packs.
 */
static void
cdata_put(const char *id, const char *rest)
{
	char	path[MAXPATHLEN], json[1024];

	snprintf(path, sizeof(path), "plugins/%s", id);
	ATF_REQUIRE(mkdir(path, 0755) == 0);
	snprintf(json, sizeof(json), "{\"id\":\"%s\",\"name\":\"%s\","
	    "\"version\":\"1.0.0\",\"arcana\":\"0.1.0\",%s}", id, id, rest);
	snprintf(path, sizeof(path), "plugins/%s/plugin.json", id);
	put(path, json);
}

#define	CDATA_BG	"getComputedStyle(document.documentElement)." \
			    "getPropertyValue('--bg').trim()"

static void
part_cplug_data(void)
{
	struct stat	sb;
	struct timespec	ts[2];

	/* Apart: the data plugins, then the trusted one under a warning. */
	run("location.hash = '#/settings/plugins'");
	wait_js("document.querySelectorAll('table.cplugs:not(.trusted) "
	    "tr[data-plugin]').length === 3 && document.querySelector("
	    "'table.cplugs.trusted tr[data-plugin=trust]')", 10);
	ATF_CHECK(js_true("document.querySelector('.cplug-warn')."
	    "textContent.includes('as every user who opens it, with that "
	    "user\\'s session') && document.querySelector('.cplug-warn')."
	    "compareDocumentPosition(document.querySelector('table.cplugs."
	    "trusted')) & Node.DOCUMENT_POSITION_FOLLOWING"));
	ATF_CHECK(js_true("!document.querySelector('script[data-plugin]')"));
	shot("0c-cdata-settings");

	/* A theme: enabled without a question, no script nor style of it
	 * in the page; picked in Look, its tokens on :root. */
	click_when("tr[data-plugin=duo] button[data-act=plugin-enable]", 10);
	wait_js(CPLUG_STATE("duo", "in use here"), 15);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=confirm]')"
	    " && !document.querySelector('script[data-plugin], "
	    "link[data-plugin]')"));
	ATF_CHECK(js_true(CDATA_BG " === '#0f1216'"));
	click_when("button.tab[data-arg=look]", 5);
	click_when("button.theme[data-arg='p:duo/duo']", 10);
	wait_js(CDATA_BG " === '#123456' && getComputedStyle(document."
	    "documentElement).getPropertyValue('--cyan').trim() === "
	    "'#abcdef' && localStorage.getItem('arc_theme') === 'p:duo/duo' "
	    "&& document.querySelector('button.theme.on[data-arg=\"p:duo/"
	    "duo\"]')", 10);
	shot("0c-cdata-theme");
	/* Kept in this browser: worn again in a page loaded anew. */
	run("window.__old = true; location.reload();");
	wait_js("!window.__old && " CDATA_BG " === '#123456' && document."
	    "querySelector('button.theme.on[data-arg=\"p:duo/duo\"]')", 20);
	/* Disabled: off at once, the stylesheet's own again. */
	click_when("button.tab[data-arg=plugins]", 5);
	click_when("tr[data-plugin=duo] button[data-act=plugin-enable]", 10);
	wait_js(CDATA_BG " === '#0f1216' && document.documentElement.style."
	    "getPropertyValue('--bg') === '' && " CPLUG_STATE("duo", "off"),
	    15);
	click_when("button.tab[data-arg=look]", 5);
	wait_js("document.querySelector('.themes') && !document.querySelector("
	    "'button.theme[data-arg=\"p:duo/duo\"]')", 5);
	click_when("button.tab[data-arg=plugins]", 5);

	/* A guide pack: its picture an <img> from its plugin, its line
	 * text. */
	click_when("tr[data-plugin=hello] button[data-act=plugin-enable]", 10);
	wait_js("(f => f && f.querySelector('img') && f.querySelector('img')."
	    "complete && f.querySelector('img').naturalWidth > 0)(document."
	    "querySelector('figure.cplug-pack[data-pack=hello]'))", 15);
	ATF_CHECK(js_true("(f => f.querySelector('img').getAttribute('src') "
	    "=== '/plugins/hello/sq.svg' && f.querySelector('q').textContent "
	    "=== '<b>hello</b>' && !f.querySelector('q b') && !document."
	    "querySelector('svg rect[width=\"8\"]'))(document.querySelector("
	    "'figure.cplug-pack[data-pack=hello]'))"));
	ATF_CHECK(js_true("!document.querySelector('script[data-plugin]')"));
	shot("0c-cdata-pack");

	/* Trusted: asked first; its script told the guide pack as a
	 * guide's runtime registers it. */
	cplug_trust("trust");
	wait_js("document.querySelector('script[data-plugin=trust]') && "
	    "Array.isArray(window.tpacks) && window.tpacks.length === 1", 15);
	ATF_CHECK(js_true("(p => p.id === 'hello' && p.name === 'Hello' && "
	    "p.plugin === 'hello' && p.base === '/plugins/hello/' && "
	    "p.expressions === 'pack.json' && p.lines === 'lines.json')("
	    "window.tpacks[0]) && Arcana.guidePacks().length === 1"));
	/* The pack's plugin disabled: told it is gone. */
	click_when("tr[data-plugin=hello] button[data-act=plugin-enable]", 10);
	wait_js("window.tpacks.length === 0 && !document.querySelector("
	    "'figure.cplug-pack')", 15);

	/* A theme's file not as listed: said, and nothing of it worn. */
	ATF_REQUIRE(stat("plugins/tamp/duo.json", &sb) == 0);
	put("plugins/tamp/duo.json", "{\"tokens\":{\"--bg\":\"#222222\"}}");
	ts[0] = sb.st_atim;
	ts[1] = sb.st_mtim;
	ATF_REQUIRE(utimensat(AT_FDCWD, "plugins/tamp/duo.json", ts, 0) == 0);
	click_when("tr[data-plugin=tamp] button[data-act=plugin-enable]", 10);
	wait_js(CPLUG_STATE("tamp", "In this page") " && " CPLUG_STATE("tamp",
	    "duo.json"), 15);
	click_when("button.tab[data-arg=look]", 5);
	wait_js("document.querySelector('.themes')", 5);
	ATF_CHECK(js_true("!document.querySelector('button.theme[data-arg^="
	    "\"p:tamp\"]') && " CDATA_BG " === '#0f1216'"));
}

ATF_TC_WITH_CLEANUP(pwa_cplug_data);
ATF_TC_HEAD(pwa_cplug_data, tc)
{

	atf_tc_set_md_var(tc, "descr", "Console plugins of data in the page: a theme worn from its tokens and put away when disabled, a guide pack's picture and line as text, no script for either, a file not as listed told; a trusted plugin apart, under a warning, asked for and given the guide packs");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_cplug_data, tc)
{
	char	dir[MAXPATHLEN];

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	ATF_REQUIRE(mkdir("plugins", 0755) == 0);
	cdata_put("duo", "\"themes\":[{\"id\":\"duo\",\"name\":\"Duo\","
	    "\"file\":\"duo.json\"}],\"provides\":[\"theme\"]");
	put("plugins/duo/duo.json", "{\"scheme\":\"dark\",\"tokens\":{"
	    "\"--bg\":\"#123456\",\"--cyan\":\"#abcdef\"}}");
	cdata_put("hello", "\"guide-packs\":[{\"id\":\"hello\",\"name\":"
	    "\"Hello\",\"expressions\":\"pack.json\",\"lines\":\"lines.json\"}],"
	    "\"assets\":[\"sq.svg\"],\"provides\":[\"guide-pack\"]");
	put("plugins/hello/pack.json", "{\"version\":1,\"images\":{\"calm\":"
	    "\"sq.svg\"}}");
	put("plugins/hello/lines.json", "{\"version\":1,\"moments\":{"
	    "\"greeting-first\":[{\"expression\":\"calm\",\"text\":"
	    "\"<b>hello</b>\"}]}}");
	put("plugins/hello/sq.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\" "
	    "width=\"64\" height=\"64\" viewBox=\"0 0 8 8\"><rect width=\"8\" "
	    "height=\"8\" fill=\"#888\"/></svg>\n");
	cdata_put("tamp", "\"themes\":[{\"id\":\"duo\",\"name\":\"Tamp\","
	    "\"file\":\"duo.json\"}],\"provides\":[\"theme\"]");
	put("plugins/tamp/duo.json", "{\"tokens\":{\"--bg\":\"#111111\"}}");
	cplug_put("trust", "Trust", "Arcana.on('guide-packs', function (l) "
	    "{\n\twindow.tpacks = l;\n});\n", NULL);
	snprintf(harness_webconf, sizeof(harness_webconf), "plugins_dir = "
	    "\"%s/plugins\";\n", dir);
	prologue(tc, 0);
	part_cplug_data();
}
ATF_TC_CLEANUP(pwa_cplug_data, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_hosts);
ATF_TC_HEAD(pwa_hosts, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host added, its summary, agent and jails, services and packages, the queue, and the tasks kept");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_hosts, tc)
{

	prologue(tc, 0);
	part_hosts();
}
ATF_TC_CLEANUP(pwa_hosts, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_agent_downgrade);
ATF_TC_HEAD(pwa_agent_downgrade, tc)
{

	atf_tc_set_md_var(tc, "descr", "Agent versions and explicit per-host downgrade");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_agent_downgrade, tc)
{
	char summary[512];

	prologue(tc, 0);
	/*
	 * Keep real navigation and confirmation. Replace just the version
	 * reads and catch every update request before it can reach an agent.
	 */
	run("window.agents = { offer: '2.0.0', posts: [], hosts: ["
	    "['Ahead', '3.0.0', 'admin', true], ['Equal', '2.0.0', 'admin', true], "
	    "['Behind', '1.0.0', 'admin', true], ['Unknown', null, 'admin', true], "
	    "['Legacy', '3.0.0', 'admin', false], ['Viewer', '3.0.0', 'viewer', true]"
	    "].map(([name, version, role, signed], i) => ({name, version, role, "
	    "signed, id: 'abcd000' + i})) }; const fetchReal = window.fetch; "
	    "const answer = data => Promise.resolve(new Response(JSON.stringify(data), "
	    "{ headers: {'Content-Type': 'application/yang-data+json'} })); "
	    "window.fetch = (u, o) => { const path = new URL(u, location.href).pathname; "
	    "const a = window.agents; if (path === '/api/health') "
	    "return fetchReal(u, o).then(r => r.json()).then(j => answer({...j, "
	    "agent_version: a.offer, agent_build: 'offered-build'})); "
	    "if (path === '/restconf/data/arcana-console:hosts') "
	    "return answer({'arcana-console:hosts': { host: a.hosts.map(h => "
	    "({id: h.id, name: h.name, role: h.role, uri: 'unix:/' + h.name})) }}); "
	    "const match = path.match(/host=(abcd000[0-5])\\/([^/]+)$/); "
	    "if (match) { const h = a.hosts.find(e => e.id === match[1]); "
	    "if (match[2] === 'arcana-jails:jails') "
	    "return answer({'arcana-jails:jails': {jail: []}}); "
	    "if (match[2] === 'arcana-host:host') "
	    "return answer({'arcana-host:host': {hostname: h.name, agent: "
	    "{version: h.version || undefined, build: 'host-' + h.id, "
	    "feature: h.signed ? ['gzip-update', 'signed-update'] : ['gzip-update']}}}); } "
	    "if (path.endsWith('/agent-update')) { "
	    "a.posts.push({path, input: JSON.parse(o.body)['arcana-console:input']}); "
	    "return answer({'arcana-console:output': {result: {ok: true}}}); } "
	    "return fetchReal(u, o); }; window.dispatchEvent(new Event('online')); "
	    "const refresh = document.createElement('button'); "
	    "refresh.dataset.act = 'servers-again'; document.body.append(refresh); "
	    "refresh.click(); refresh.remove();");
	click_when(".tree .titem.devnode", 10);
	wait_js("document.querySelectorAll('table.devices tbody tr').length === 6 && "
	    "[...document.querySelectorAll('table.devices tbody tr')].every("
	    "r => r.querySelector('.st-up')) && "
	    "document.querySelector('.hostbar').textContent.includes('2.0.0')", 10);
	click_when(".rail-foot button[data-act=settings]", 10);
	click_when("button[data-act=set-tab][data-arg=update]", 5);
	js_str(summary, sizeof(summary), "[...document.querySelectorAll('.upd')]"
	    ".find(e => e.querySelector('h3')?.textContent === 'Agents').textContent");
	printf("Agents summary: %s\n", summary);
	ATF_REQUIRE_MSG(strstr(summary, "1 older, 1 on this version, 3 newer, "
	    "1 unknown") != NULL, "Agents summary: %s", summary);
	click_when("button[data-act=select-devices]", 5);
	wait_js("document.querySelectorAll('table.devices tbody tr').length === 6", 10);
	ATF_CHECK(js_true("Array.from(document.querySelectorAll('table.devices "
	    "button[data-act=agent-downgrade]'), b => b.dataset.arg).join() "
	    "=== 'abcd0000'"));

	click_when("button[data-act=agent-downgrade][data-arg=abcd0000]", 5);
	wait_js("document.querySelector('form[data-form=agent-downgrade]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=agent-downgrade]')"
	    ".textContent.includes('Ahead from 3.0.0 to 2.0.0')"));
	ATF_CHECK(js_true("!document.querySelector('input[name=downgrade]').checked"));
	run("document.querySelector('form[data-form=agent-downgrade]').requestSubmit()");
	ATF_CHECK(js_true("window.agents.posts.length === 0"));
	click_when("form[data-form=agent-downgrade] button[data-act=close]", 5);
	ATF_CHECK(js_true("window.agents.posts.length === 0"));

	click_when("button[data-act=agent-downgrade][data-arg=abcd0000]", 5);
	run("window.agents.offer = '2.1.0'; "
	    "window.dispatchEvent(new Event('online'));");
	wait_js("document.querySelector('.hostbar').textContent.includes('2.1.0')", 10);
	run("const f = document.querySelector('form[data-form=agent-downgrade]'); "
	    "f.downgrade.checked = true; f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=agent-downgrade] .err')"
	    "?.textContent.includes('changed')", 5);
	ATF_CHECK(js_true("window.agents.posts.length === 0"));
	click_when("form[data-form=agent-downgrade] button[data-act=close]", 5);

	click_when("button[data-act=agent-downgrade][data-arg=abcd0000]", 5);
	wait_js("document.querySelector('form[data-form=agent-downgrade]')"
	    ".textContent.includes('Ahead from 3.0.0 to 2.1.0')", 5);
	/* A redraw or a different background host cannot retarget consent. */
	run("document.querySelector('table.devices tr[data-arg=abcd0001]').click(); "
	    "window.dispatchEvent(new Event('resize')); const f = "
	    "document.querySelector('form[data-form=agent-downgrade]'); "
	    "f.restart.checked = false; f.downgrade.checked = true; f.requestSubmit();");
	wait_js("window.agents.posts.length === 1", 5);
	ATF_CHECK(js_true("window.agents.posts[0].path.endsWith('host=abcd0000/agent-update') "
	    "&& window.agents.posts[0].input.downgrade === true "
	    "&& !window.agents.posts[0].input.restart"));

	run("window.agents.offer = '2.0.0'; "
	    "window.dispatchEvent(new Event('online'));");
	click_when(".tree .titem.devnode", 5);
	wait_js("document.querySelector('.hostbar').textContent.includes('2.0.0')", 10);
	click_when(".pane-actions button[data-act=agent-update]:not([data-arg])", 5);
	run("document.querySelector('form[data-form=agent-update]').requestSubmit()");
	wait_js("window.agents.posts.length === 3", 5);
	ATF_CHECK(js_true("window.agents.posts.slice(1).every(p => "
	    "p.input.restart === true && !('downgrade' in p.input)) && "
	    "window.agents.posts.slice(1).map(p => p.path.split('host=')[1])"
	    ".sort().join() === 'abcd0002/agent-update,abcd0003/agent-update'"));
	js_str(summary, sizeof(summary), "JSON.stringify(window.agents.posts)");
	printf("Intercepted agent updates: %s\n", summary);
	ATF_CHECK(access("installed-agent", F_OK) == -1);
}
ATF_TC_CLEANUP(pwa_agent_downgrade, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_transport_switch);
ATF_TC_HEAD(pwa_transport_switch, tc)
{

	atf_tc_set_md_var(tc, "descr", "Switch a host from TCP to SCTP and back "
	    "through its Console page");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_transport_switch, tc)
{
	static const char *const ways[] = { "tcp", "sctp", "tcp" };
	char	uri[64], script[512], button[96];
	int	fd, port;

	if ((fd = socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)) == -1)
		atf_tc_skip("cannot open an SCTP socket: %s", strerror(errno));
	close(fd);
	harness_tls_port = browser_port();
	harness_origin_tls = true;
	prologue(tc, 0);
	port = free_port();
	snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%d", port);
	agent_restart_with("-l", uri);
	click_when("button[data-act=add-server]", 10);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'transport'; "
	    "f.uri.value = '%s'; f.peer.value = 'localhost'; f.requestSubmit();",
	    uri);
	run(script);
	wait_js("document.querySelector('.hostbar[data-server=transport]')", 20);
	host_tab("summary");
	for (size_t i = 0; i < nitems(ways); i++) {
		if (i > 0) {
			snprintf(button, sizeof(button), "button[data-act=tr-switch]"
			    "[data-arg=%s]", ways[i]);
			click_when(button, 20);
			click_when("form[data-form=confirm] button.primary", 10);
		}
		snprintf(uri, sizeof(uri), "%s://127.0.0.1:%d", ways[i], port);
		snprintf(script, sizeof(script), "document.querySelector("
		    "'.transport .listeners li.up code')?.textContent === '%s' "
		    "&& [...document.querySelectorAll('table.sessions tbody tr')]."
		    "some(r => r.cells[0].textContent.trim() === '%s' && "
		    "r.cells[2].textContent.includes('console'))", uri, ways[i]);
		wait_js(script, 30);
		snprintf(script, sizeof(script), "grep -Fq '%s' data/servers.json",
		    uri);
		ATF_CHECK_MSG(system(script) == 0, "the Console did not keep %s",
		    uri);
		if (i == 1)
			wait_js("document.querySelector('table.sessions "
			    "td.paths .path.active')", 15);
	}
	click_when("button[data-act=select-fleet]", 10);
	wait_js("document.querySelector('main h1').textContent === 'Dashboard' "
	    "&& document.querySelector('.hostcard .fleet-host-link').textContent "
	    "=== 'transport' && document.querySelector('.topo .tnode.host')", 10);
}
ATF_TC_CLEANUP(pwa_transport_switch, tc)
{

	browser_stop();
}

/*
 * Settings, Notifications: each way's cases, a table that sorts and
 * filters.  The mail's OSPF neighbour left out and a cool-down given
 * the limits, saved by the mail's form and kept by the console; the
 * neighbour down then not mailed, and its coming back mailed once it is
 * let in again.
 */
ATF_TC_WITH_CLEANUP(pwa_notify_cases);
ATF_TC_HEAD(pwa_notify_cases, tc)
{

	atf_tc_set_md_var(tc, "descr", "Each way's cases on Settings, Notifications: one left out of the mail and a cool-down given, saved, kept, and the case not mailed");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_notify_cases, tc)
{
	int	i;

	harness_bird_watch = true;
	snprintf(harness_webconf, sizeof(harness_webconf), "mail_tick = 1;\n"
	    "cooldown_unit = 1;\n");
	prologue(tc, 1);
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("document.querySelector('form[data-form=settings-mail] "
	    "table.mailcases tr[data-case=ospf-neighbor]') && document."
	    "querySelector('form[data-form=settings-telegram] table.tgcases "
	    "tr[data-case=bfd]')", 10);
	/* A case a row, named; each told, with the cool-down for all. */
	ATF_CHECK(js_true("document.querySelector('table.mailcases "
	    "tr[data-case=ospf-neighbor]').textContent.includes('OSPF "
	    "neighbour') && document.querySelector('table.tgcases "
	    "tr[data-case=bfd]').textContent.includes('BFD session') && "
	    "[...document.querySelectorAll('table.mailcases input[type="
	    "checkbox]')].every(c => c.checked)"));
	/* A type the host's alarm inventory has and the page does not
	 * name: a row of its own, by the host's description. */
	wait_js("(() => { const r = document.querySelector('table.mailcases "
	    "tr[data-case=alarm-list-full]'); return r && r.textContent."
	    "includes('Every place of the alarm list is an open alarm'); })()",
	    10);
	/* Filtered: the neighbour's row alone; sorted by the type. */
	run("const i = document.querySelector('input[data-input=case-filter]"
	    "[data-arg=mail]'); i.value = 'OSPF'; i.dispatchEvent(new Event("
	    "'input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.mailcases tbody tr').length "
	    "=== 1 && document.querySelectorAll('table.tgcases tbody tr')."
	    "length > 1", 10);
	run("const i = document.querySelector('input[data-input=case-filter]"
	    "[data-arg=mail]'); i.value = ''; i.dispatchEvent(new Event("
	    "'input', { bubbles: true }));");
	wait_js("document.querySelectorAll('table.mailcases tbody tr').length "
	    "> 1", 10);
	run("document.querySelector('table.mailcases th[data-act=t-sort]"
	    "[data-value=\"1\"]').click()");
	/* alarm-list-full first: a type the inventory alone names. */
	wait_js("document.querySelector('table.mailcases tbody tr')."
	    "dataset.case === 'alarm-list-full'", 10);
	run("document.querySelector('fieldset.cases').scrollIntoView()");
	shot("0c-notify-cases");
	/* The neighbour left out of the mail, the limits' cool-down five
	 * minutes: saved, kept by type. */
	run("const f = document.querySelector('form[data-form=settings-mail]');"
	    " f.mail_to.value = 'ops@example.org'; f.mail_faults.value = "
	    "'Major'; f.querySelector('input[name=\"case-in:ospf-neighbor\"]')"
	    ".checked = false; f.querySelector('input[name=\"case-cd:"
	    "threshold\"]').value = '5'; f.requestSubmit();");
	for (i = 0; i < 100 && system("grep -q '\"ospf-neighbor\"' "
	    "data/settings.json") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '\"mail_case\"' data/settings.json && "
	    "grep -q '\"include\": *false' data/settings.json && "
	    "grep -q '\"threshold\"' data/settings.json && "
	    "grep -q '\"cooldown\": *5' data/settings.json && "
	    "! grep -q '\"telegram_case\"' data/settings.json") == 0);
	wait_js("document.querySelector('table.mailcases input[name=\"case-in:"
	    "ospf-neighbor\"]') && !document.querySelector('table.mailcases "
	    "input[name=\"case-in:ospf-neighbor\"]').checked && document."
	    "querySelector('table.mailcases input[name=\"case-cd:threshold\"]')"
	    ".value === '5'", 10);
	/* The neighbour down: not mailed. */
	sleep(3);
	ATF_REQUIRE(system("touch ospf.down") == 0);
	sleep(6);
	ATF_CHECK(system("grep -qs 'ospf-neighbor' mail.out") != 0);
	/* Let in again: its coming back mailed. */
	run("const f = document.querySelector('form[data-form=settings-mail]');"
	    " f.querySelector('input[name=\"case-in:ospf-neighbor\"]').checked "
	    "= true; f.requestSubmit();");
	for (i = 0; i < 100 && system("grep -q '\"ospf-neighbor\"' "
	    "data/settings.json") == 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '\"ospf-neighbor\"' data/settings.json") !=
	    0);
	ATF_REQUIRE(unlink("ospf.down") == 0);
	for (i = 0; i < 150 && system("grep -qs 'lab: cleared: ospf-neighbor' "
	    "mail.out") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(system("grep -q 'lab: cleared: ospf-neighbor' "
	    "mail.out") == 0, "the neighbour's coming back not mailed");
}
ATF_TC_CLEANUP(pwa_notify_cases, tc)
{

	browser_stop();
}

static int
inventory_count(const char *phase, int expected)
{
	int	count;

	count = (int)js_num("inventoryReads.length");
	printf("Alarm inventory requests at %s: %d\n", phase, count);
	ATF_CHECK_EQ_MSG(expected, count, "alarm inventory requests at %s",
	    phase);
	return (count);
}

/* The Agent's dynamic alarm kinds are needed only on Notifications. */
ATF_TC_WITH_CLEANUP(pwa_notify_inventory);
ATF_TC_HEAD(pwa_notify_inventory, tc)
{

	atf_tc_set_md_var(tc, "descr", "Settings defers Agent alarm inventory "
	    "until Notifications and uses the current visible hosts on re-entry");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_notify_inventory, tc)
{
	ucl_object_t	*v;
	char		 path[180], hash[128];

	prologue(tc, 2);
	js_str(hash, sizeof(hash), "location.hash");
	ATF_REQUIRE(strncmp(hash, "#/hosts/", 8) == 0);
	run("window.timerSaved = false; fetch('/restconf/data/arcana-console:"
	    "settings', { method: 'PATCH', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:settings': { 'safe-wait': 47 } })"
	    " }).then(r => { window.timerSaved = r.ok; });");
	wait_js("window.timerSaved", 10);
	v = wd("POST", "/session/goog/cdp/execute", "{\"cmd\":\"Page."
	    "addScriptToEvaluateOnNewDocument\",\"params\":{\"source\":\""
	    "window.inventoryReads = []; window.visible = null; "
	    "window.failInventory = location.search.includes('retry'); "
	    "const realFetch = window.fetch; window.fetch = (u, o) => { "
	    "const path = new URL(String(u.url || u), location.href).pathname; "
	    "if (path.endsWith('/alarm-inventory')) { "
	    "  inventoryReads.push(path.split('/').find(s => s.startsWith("
	    "'host=')).slice(5)); if (failInventory) return Promise.resolve("
	    "  new Response('{}', {status: 503})); } "
	    "const resp = realFetch(u, o); if (!visible || "
	    "!path.endsWith('arcana-console:hosts')) return resp; "
	    "return resp.then(async r => { const j = await r.json(); "
	    "const h = j['arcana-console:hosts']; h.host = h.host.filter("
	    "s => s.id === visible); return new Response(JSON.stringify(j), "
	    "{status: r.status, headers: r.headers}); }); };\"}}");
	ATF_REQUIRE(v != NULL);
	ucl_object_unref(v);

	snprintf(path, sizeof(path), "/?inventory=host%s", hash);
	go(path);
	wait_js("document.querySelector('form[data-form=tr-safe]') && "
	    "document.body.textContent.includes('This host waits 47 s')", 25);
	inventory_count("host rollback timer", 0);

	go("/?inventory=look#/settings/look");
	wait_js("document.querySelector('button.tab.on[data-arg=look]')", 25);
	inventory_count("Look", 0);
	click_when("button[data-act=set-tab][data-arg=aaa]", 10);
	inventory_count("Access", 0);
	click_when("button[data-act=set-tab][data-arg=console]", 10);
	wait_js("document.querySelectorAll('table.safehosts tbody tr').length "
	    "=== 2 && document.querySelector('table.safehosts').textContent."
	    "includes('47 s')", 20);
	inventory_count("Console settings", 0);

	go("/?inventory=notify#/settings/notify");
	wait_js("document.querySelector('table.tgcases "
	    "tr[data-case=alarm-list-full]')", 25);
	inventory_count("direct Notifications", 2);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	inventory_count("active tab reselected", 2);

	go("/?inventory=retry#/settings/notify");
	wait_js("inventoryReads.length === 2 && document.querySelector("
	    "'table.mailcases tr[data-case=ospf-neighbor]')", 25);
	ATF_CHECK(js_true("!document.querySelector('table.mailcases "
	    "tr[data-case=alarm-list-full]')"));
	click_when("button[data-act=set-tab][data-arg=console]", 10);
	run("failInventory = false; visible = inventoryReads[0]; "
	    "const b = document.createElement('button'); b.dataset.act = "
	    "'servers-again'; document.body.append(b); b.click(); b.remove();");
	wait_js("document.querySelectorAll('table.safehosts tbody tr').length "
	    "=== 1", 20);
	inventory_count("roster changed outside Notifications", 2);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	if (inventory_count("Notifications retry with one visible host", 3) ==
	    3) {
		ATF_CHECK(js_true("inventoryReads[2] === visible"));
		wait_js("document.querySelector('table.mailcases "
		    "tr[data-case=alarm-list-full]')", 20);
	}
	click_when("button[data-act=set-tab][data-arg=console]", 10);
	run("visible = null; const b = document.createElement('button'); "
	    "b.dataset.act = 'servers-again'; document.body.append(b); "
	    "b.click(); b.remove();");
	wait_js("document.querySelectorAll('table.safehosts tbody tr').length "
	    "=== 2", 20);
	inventory_count("roster restored outside Notifications", 3);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	inventory_count("Notifications with both hosts visible again", 5);
}
ATF_TC_CLEANUP(pwa_notify_inventory, tc)
{

	browser_stop();
}

/* A setting can outlive the host that first described its alarm type. */
ATF_TC_WITH_CLEANUP(pwa_notify_inventory_removed);
ATF_TC_HEAD(pwa_notify_inventory_removed, tc)
{

	atf_tc_set_md_var(tc, "descr", "Notification inventory follows the "
	    "visible hosts and ignores late replies without losing saved cases");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_notify_inventory_removed, tc)
{
	bool	draft_ok;

	prologue(tc, 2);
	run("window.inventoryReady = false; const root = '/restconf/data/"
	    "arcana-console:'; Promise.all([fetch(root + 'hosts').then(r => "
	    "r.json()), fetch(root + 'settings', {method:'PATCH', headers: "
	    "{'Content-Type':'application/yang-data+json', 'X-Arcana':'1'}, "
	    "body: JSON.stringify({'arcana-console:settings': { 'mail-case': "
	    "[{type:'stale-saved', include:false, cooldown:17}], "
	    "'telegram-case': [{type:'stale-saved', include:true, "
	    "cooldown:23}]}})})]).then(([j, r]) => {const hosts = "
	    "j['arcana-console:hosts'].host; window.liveId = hosts.find("
	    "s => s.name === 'lab').id; window.oldId = hosts.find("
	    "s => s.name === 'lab2').id; inventoryReady = r.ok; });");
	wait_js("window.inventoryReady", 10);
	run("window.inv = {round: 0, hidden: false, held: [], settled: 0}; "
	    "const realFetch = window.fetch; const reply = types => new "
	    "Response(JSON.stringify({'ietf-alarms:alarm-inventory': "
	    "{'alarm-type': types.map(([id, label]) => ({'alarm-type-id': "
	    "'test:' + id, description: label}))}}), {headers: "
	    "{'Content-Type':'application/yang-data+json'}}); "
	    "window.fetch = (u, o) => { const path = new URL(String(u.url || "
	    "u), location.href).pathname; if (path.endsWith('/alarm-inventory')) "
	    "{ if (path.includes('host=' + oldId + '/')) { "
	    "if (inv.round === 0) return Promise.resolve(reply(["
	    "['stale-only', 'Removed host only'], ['stale-middle', "
	    "'Also removed'], ['stale-saved', 'Old label'], "
	    "['stale-shared', 'Old shared label']])); "
	    "if (inv.round === 1) return new Promise(resolve => "
	    "inv.held.push(() => { const r = reply([['stale-late', 'Late row'], "
	    "['stale-only', 'Removed host only'], ['stale-shared', "
	    "'Late shared label']]); const text = r.text.bind(r); r.text = () "
	    "=> text().then(t => { setTimeout(() => inv.settled++, 0); "
	    "return t; }); resolve(r); })); "
	    "return Promise.resolve(reply([['stale-new', 'Rejoined host'], "
	    "['stale-shared', 'New shared label']])); } "
	    "if (inv.round === 1) return Promise.resolve(new Response('{}', "
	    "{status:503})); return Promise.resolve(reply(inv.round === 0 ? "
	    "[['stale-live', 'Surviving host'], ['stale-shared', "
	    "'Live shared label']] : [['stale-live', 'Updated survivor'], "
	    "['stale-shared', 'New shared label']])); } "
	    "const r = realFetch(u, o); if (path.endsWith("
	    "'arcana-console:settings') && o?.method === 'PATCH') { "
	    "inv.patch = JSON.parse(o.body); return r.then(res => { "
	    "inv.saved = res.ok; return res; }); } "
	    "if (!inv.hidden || !path.endsWith("
	    "'arcana-console:hosts')) return r; return r.then(async res => { "
	    "const j = await res.json(), h = j['arcana-console:hosts']; "
	    "h.host = h.host.filter(s => s.id !== oldId); return new Response("
	    "JSON.stringify(j), {status: res.status, headers: res.headers}); "
	    "}); }; window.refreshInventoryHosts = () => { const b = document."
	    "createElement('button'); b.dataset.act = 'servers-again'; "
	    "document.body.append(b); b.click(); b.remove(); };");
	click_when(".rail-foot button[data-act=settings]", 10);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("document.querySelector('table.mailcases tr[data-case=stale-"
	    "only]') && document.querySelector('table.mailcases tr[data-case="
	    "stale-live]') && document.querySelector('table.mailcases "
	    "tr[data-case=stale-saved] b').textContent === 'Old label'", 15);

	run("inv.round = 1");
	for (int i = 1; i <= 2; i++) {
		click_when("button[data-act=set-tab][data-arg=look]", 10);
		click_when("button[data-act=set-tab][data-arg=notify]", 10);
	}
	wait_js("inv.held.length === 2", 10);
	ATF_CHECK(js_true("document.querySelector('table.mailcases "
	    "tr[data-case=stale-live] b').textContent === 'Surviving host'"));
	/* Put the removal-only rows immediately before the row being edited. */
	click_when("table.mailcases th[data-value='1']", 10);
	click_when("table.mailcases th.asc[data-value='1']", 10);
	wait_js("(() => { const row = document.querySelector('table.mailcases "
	    "tr[data-case=stale-live]'); return row?.previousElementSibling"
	    "?.dataset.case === 'stale-middle' && row.previousElementSibling"
	    ".previousElementSibling?.dataset.case === 'stale-only'; })()", 10);
	run("const row = document.querySelector('table.mailcases "
	    "tr[data-case=stale-live]'); inv.draft = row.querySelector("
	    "'[inputmode=numeric]'); inv.draft.focus(); inv.draft.value = '41'; "
	    "inv.draft.setSelectionRange(1, 1); row.querySelector("
	    "'[type=checkbox]').checked = false;");
	ATF_REQUIRE(js_true("document.activeElement === inv.draft"));
	run("inv.hidden = true; refreshInventoryHosts();");
	wait_js("document.querySelector('.rail [data-act=select-fleet] "
	    ".count').textContent === '1'", 15);
	ATF_CHECK_MSG(js_true("!document.querySelector('tr[data-case=stale-"
	    "only], tr[data-case=stale-middle]') && document.querySelector("
	    "'table.mailcases tr[data-case=stale-shared] b').textContent "
	    "=== 'Live shared label'"),
	    "rows or descriptions from the removed host remained visible");
	ATF_CHECK_MSG(js_true("['mailcases', 'tgcases'].every((name, i) => { "
	    "const row = document.querySelector('table.' + name + "
	    "' tr[data-case=stale-saved]'); return row.querySelector('b')."
	    "textContent === 'stale-saved' && row.querySelector('[type=checkbox]')"
	    ".checked === !!i && row.querySelector('[inputmode=numeric]')."
	    "value === (i ? '23' : '17'); })"),
	    "saved case values or fallback labels changed on host removal");
	ATF_CHECK_MSG(js_true("document.activeElement === inv.draft && "
	    "inv.draft.selectionStart === 1 && inv.draft.closest('tr')"
	    "?.dataset.case === 'stale-live'"),
	    "focus and caret must stay in the surviving case's cooldown");
	draft_ok = js_true("(() => { const row = document.querySelector("
	    "'table.mailcases tr[data-case=stale-live]'), cd = row.querySelector("
	    "'[inputmode=numeric]'), on = row.querySelector('[type=checkbox]'); "
	    "return cd.name === 'case-cd:stale-live' && cd.value === '41' && "
	    "on.name === 'case-in:stale-live' && !on.checked; })()");
	ATF_CHECK_MSG(draft_ok, "the surviving case must retain its draft and "
	    "form field names when other rows disappear");
	if (draft_ok) {
		run("document.querySelector('form[data-form=settings-mail]')"
		    ".requestSubmit()");
		wait_js("inv.saved === true", 10);
		ATF_CHECK_MSG(js_true("(() => { const edits = inv.patch["
		    "'ietf-yang-patch:yang-patch'].edit.filter(e => "
		    "e.target.startsWith('/mail-case=')); return edits.length "
		    "=== 1 && edits[0].target === '/mail-case=stale-live' && "
		    "edits[0].value['arcana-console:mail-case'][0].type === "
		    "'stale-live' && edits[0].value['arcana-console:mail-case']"
		    "[0].cooldown === 41 && !edits[0].value["
		    "'arcana-console:mail-case'][0].include; })()"),
		    "only the surviving case should receive the submitted draft");
	}
	run("inv.held[0]()");
	wait_js("inv.settled === 1", 10);
	ATF_CHECK_MSG(!js_true("document.querySelector('tr[data-case=stale-"
	    "late]')"), "a removed host's late reply added a case");

	run("inv.round = 2; inv.hidden = false; refreshInventoryHosts();");
	wait_js("document.querySelector('.rail [data-act=select-fleet] "
	    ".count').textContent === '2'", 15);
	click_when("button[data-act=set-tab][data-arg=look]", 10);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("document.querySelector('tr[data-case=stale-new]')", 15);
	run("inv.held[1]()");
	wait_js("inv.settled === 2", 10);
	ATF_CHECK_MSG(js_true("!document.querySelector('tr[data-case=stale-"
	    "late], tr[data-case=stale-only]') && document.querySelector("
	    "'table.mailcases tr[data-case=stale-live] b').textContent === "
	    "'Updated survivor' && document.querySelector('table.mailcases "
	    "tr[data-case=stale-shared] b').textContent === 'New shared label'"),
	    "a stale response or previous label survived the fresh inventories");
}
ATF_TC_CLEANUP(pwa_notify_inventory_removed, tc)
{

	browser_stop();
}

/* Late settings failures must leave the visible editor and its draft intact. */
ATF_TC_WITH_CLEANUP(pwa_settings_failed_draft);
ATF_TC_HEAD(pwa_settings_failed_draft, tc)
{

	atf_tc_set_md_var(tc, "descr", "Failed Settings writes preserve the "
	    "active draft for retry and on another Settings tab; a late DMA "
	    "read preserves the Telegram draft and focus");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_settings_failed_draft, tc)
{

	prologue(tc, 1);
	run("window.draftTest = { hold: true, calls: [], reply: null }; "
	    "const fetch0 = window.fetch; window.fetch = (u, o) => { "
	    "const path = new URL(String(u.url || u), location.href).pathname; "
	    "if (path.endsWith('/alarm-inventory')) return Promise.resolve("
	    "new Response(JSON.stringify({'ietf-alarms:alarm-inventory': "
	    "{'alarm-type': []}}), {headers: {'Content-Type': "
	    "'application/yang-data+json'}})); "
	    "if (path.endsWith('/arcana-system:system/read') && "
	    "!draftTest.dmaReply) return new Promise(resolve => { "
	    "draftTest.dmaReply = () => resolve(fetch0(u, o)); }); "
	    "if (path.endsWith('arcana-console:settings') && "
	    "o?.method === 'PATCH') { draftTest.calls.push(JSON.parse(o.body)); "
	    "if (draftTest.hold) return new Promise(resolve => { "
	    "draftTest.reply = () => resolve(new Response(JSON.stringify("
	    "{'ietf-restconf:errors': {error: [{'error-message': "
	    "'Synthetic Settings retry failure'}]}}), {status:503, "
	    "headers:{'Content-Type':'application/yang-data+json'}})); "
	    "}); } const pending = fetch0(u, o); if ("
	    "path.endsWith('arcana-console:settings') && "
	    "(!o?.method || o.method === 'GET')) "
	    "return pending.then(r => { const text = r.text.bind(r); "
	    "r.text = () => text().then(t => { "
	    "setTimeout(() => draftTest.readDone = true, 0); return t; }); "
	    "return r; }); return pending; }; "
	    "draftTest.field = name => document.querySelector("
	    "'.set-body input[name=' + name + ']'); "
	    "draftTest.mail = () => document.querySelector("
	    "'form[data-form=settings-mail]'); "
	    "draftTest.to = () => draftTest.field('mail_to'); "
	    "draftTest.chat = () => draftTest.field('telegram_sen'); "
	    "draftTest.error = () => [...document.querySelectorAll("
	    "'.set-body .notice.bad')].some(e => e.textContent.includes("
	    "'Synthetic Settings retry failure')); "
	    "draftTest.notice = () => document.getElementById('settings-error'); "
	    "draftTest.hidden = () => { const e = draftTest.notice(); "
	    "return e?.hidden && e.textContent === '' && "
	    "getComputedStyle(e).display === 'none'; };");
	click_when(".rail-foot button[data-act=settings]", 10);
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("draftTest.readDone && draftTest.dmaReply && draftTest.to() && "
	    "draftTest.chat()", 10);
	ATF_CHECK_MSG(js_true("draftTest.hidden()"),
	    "an empty Settings alert must stay hidden");
	run("draftTest.to().value = 'draft@example.test'; "
	    "draftTest.mail().requestSubmit();");
	wait_js("draftTest.calls.length === 1 && draftTest.reply", 10);
	ATF_REQUIRE(js_true("draftTest.to().value === 'draft@example.test'"));
	/* While mail's save waits, keep editing the separate Telegram form. */
	run("draftTest.chat().value = '-941'; draftTest.chat().focus();");
	ATF_REQUIRE(js_true("draftTest.chat().value === '-941' && "
	    "document.activeElement === draftTest.chat()"));
	/* The relay form can appear while another editor has focus. */
	run("draftTest.dmaReply()");
	wait_js("document.querySelector('form[data-form=dma]')", 10);
	ATF_CHECK_MSG(js_true("draftTest.chat().value === '-941' && "
	    "document.activeElement === draftTest.chat()"),
	    "the late DMA read discarded the Telegram draft or focus");
	run("draftTest.reply()");
	wait_js("draftTest.error() && !draftTest.mail().querySelector("
	    "'button.primary').disabled", 10);
	ATF_CHECK_MSG(js_true("draftTest.notice()?.getAttribute('role') === "
	    "'alert' && !draftTest.notice().hidden && "
	    "getComputedStyle(draftTest.notice()).display !== 'none'"),
	    "a failed save must expose the visible Settings error as an alert");
	ATF_CHECK_MSG(js_true("draftTest.to().value === 'draft@example.test'"),
	    "the failed mail save discarded its recipient draft");
	ATF_CHECK_MSG(js_true("draftTest.chat().value === '-941' && "
	    "document.activeElement === draftTest.chat()"),
	    "the failed mail save discarded another form's draft or focus");

	run("draftTest.hold = false; draftTest.mail().requestSubmit();");
	wait_js("!draftTest.error() && !draftTest.mail().querySelector("
	    "'button.primary').disabled", 10);
	ATF_CHECK_MSG(js_true("JSON.stringify(draftTest.calls[1]) === "
	    "JSON.stringify(draftTest.calls[0]) && "
	    "draftTest.calls[1]?.['ietf-yang-patch:yang-patch']"
	    ".edit.some(e => e.target === '/mail-to' && "
	    "e.value['arcana-console:mail-to'] === 'draft@example.test')"),
	    "retry did not send the original mail recipient");
	ATF_CHECK_MSG(js_true("draftTest.hidden()"),
	    "successful retry must clear and hide its Settings alert");

	run("draftTest.reply = null; draftTest.hold = true; "
	    "draftTest.to().value = 'late@example.test'; "
	    "draftTest.mail().requestSubmit();");
	wait_js("draftTest.reply", 10);
	click_when("button[data-act=set-tab][data-arg=console]", 10);
	wait_js("draftTest.field('safe_wait')", 10);
	run("const f = draftTest.field('safe_wait'); f.value = '73'; "
	    "f.focus(); draftTest.reply();");
	wait_js("draftTest.error()", 10);
	ATF_CHECK_MSG(js_true("draftTest.field('safe_wait').value === '73' && "
	    "document.activeElement === draftTest.field('safe_wait')"),
	    "the late Notifications failure discarded a draft on Console");
}
ATF_TC_CLEANUP(pwa_settings_failed_draft, tc)
{

	browser_stop();
}

/*
 * What the page is told is text, however hostile: an alarm's type that
 * holds markup, quotes, an ampersand and a newline (the console's
 * settings as a console that let one in would send them) is shown as it
 * is, no element made of it, the field named by it whole, and sent back
 * as one JSON string.  A form sent twice at once sends one change.
 * Signed out, the page starts over: nothing of the session left in it.
 */
ATF_TC_WITH_CLEANUP(pwa_hostile);
ATF_TC_HEAD(pwa_hostile, tc)
{

	atf_tc_set_md_var(tc, "descr", "A hostile value from the console "
	    "shown as text; a form not sent twice; signing out starts over");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_hostile, tc)
{

	prologue(tc, 1);
	/* The settings' reply given a mail case of that type; each change
	 * sent kept, its body. */
	run("window.H = '\"><button data-act=\"pwn\">pwn</button>\\' <b>&amp; "
	    "& \\n x'; window.sent = []; const ofh = window.fetch; "
	    "window.fetch = function (u, o) { const s = String(u && u.url || "
	    "u), m = (o && o.method) || 'GET'; if (m !== 'GET') "
	    "window.sent.push({ m: m, s: s, b: o && o.body }); "
	    "if (m !== 'GET' || !/arcana-console:settings$/.test(s)) "
	    "return ofh.apply(this, arguments); return ofh.apply(this, "
	    "arguments).then(r => r.text().then(t => { const j = JSON.parse(t), "
	    "v = j['arcana-console:settings'] || j; (v['mail-case'] = "
	    "v['mail-case'] || []).push({ type: window.H, include: true }); "
	    "return new Response(JSON.stringify(j), { status: r.status, "
	    "headers: r.headers }); })); };");
	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	click_when("button[data-act=set-tab][data-arg=notify]", 10);
	wait_js("[...document.querySelectorAll('table.mailcases tbody tr')]"
	    ".some(r => r.dataset.case === window.H)", 20);
	/* Shown as it is, nothing made of it: no button of its own, no
	 * bold; the field's name, and the row's, it whole. */
	ATF_CHECK(js_true("document.querySelector('[data-act=pwn]') === "
	    "null && !document.querySelector('table.mailcases b b') && "
	    "[...document.querySelectorAll('table.mailcases td.mono')].some("
	    "d => d.textContent === window.H)"));
	ATF_CHECK(js_true("[...document.querySelectorAll('table.mailcases "
	    "input[type=checkbox]')].some(i => i.name === 'case-in:' + "
	    "window.H) && [...document.querySelectorAll('table.mailcases "
	    "input[inputmode=numeric]')].some(i => i.name === 'case-cd:' + "
	    "window.H)"));
	ATF_CHECK_MSG(js_true("(() => { const row = [...document.querySelectorAll("
	    "'table.mailcases tr')].find(r => r.dataset.case === window.H); "
	    "return row.id.startsWith('mailcases-row-') && "
	    "decodeURIComponent(row.id.slice('mailcases-row-'.length)) "
	    "=== window.H && document.getElementById(row.id) === row; })()"),
	    "the row's DOM key must encode the whole case type");
	/* Every data-act the page's own: no word of the value's. */
	ATF_CHECK(js_true("[...document.querySelectorAll('[data-act]')]"
	    ".every(e => e.dataset.act !== 'pwn' && !e.dataset.act.includes("
	    "'\"'))"));
	/* Left out of the mail, sent twice at once: one change, its body
	 * JSON, the type one string in it. */
	run("const f = document.querySelector('form[data-form=settings-mail]');"
	    " [...f.querySelectorAll('input[type=checkbox]')].find(i => i.name "
	    "=== 'case-in:' + window.H).checked = false; f.mail_to.value = "
	    "'ops@example.org'; f.requestSubmit(); f.requestSubmit();");
	wait_js("window.sent.some(x => x.m === 'PATCH')", 10);
	usleep(500000);
	ATF_CHECK_MSG(js_true("window.sent.filter(x => x.m === 'PATCH')"
	    ".length === 1"), "the form sent twice");
	ATF_CHECK(js_true("(() => { const x = window.sent.find(x => x.m === "
	    "'PATCH'); const j = JSON.parse(x.b); return JSON.stringify(j)"
	    ".includes(JSON.stringify(window.H).slice(1, -1)); })()"));

	/* Signed out: the page loaded anew, nothing of the session's. */
	run("window.mark = 1; document.querySelector('button[data-act=logout]')"
	    ".click()");
	click_when("form[data-form=login-key] button", 20);
	ATF_CHECK(js_true("window.mark === undefined && "
	    "window.sent === undefined"));
}
ATF_TC_CLEANUP(pwa_hostile, tc)
{

	browser_stop();
}

/*
 * A host's configuration files on its System tab: Arcana's own, then
 * switched to the system's.  The dry run's rows drawn, a word list's
 * Additive by default, a value both set waiting for a choice; the rows
 * filtered; Yours chosen and the switch sent; the host's rc.conf has
 * both, Arcana's file gone.
 */
ATF_TC_WITH_CLEANUP(pwa_cfgfiles);
ATF_TC_HEAD(pwa_cfgfiles, tc)
{

	atf_tc_set_md_var(tc, "descr", "The configuration files switched on the System tab: the dry run's rows, a choice each, the switch sent");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_cfgfiles, tc)
{
	char	conf[4096], many[1024], rc[2048], want[2048];
	FILE	*fp;
	size_t	n;
	int	off = 0;

	prologue(tc, 1);
	/* A long list of yours: the box must fit it without a sideways
	 * scroll. */
	for (int i = 1; i <= 40; i++)
		off += snprintf(many + off, sizeof(many) - (size_t)off,
		    "webjail%02d ", i);
	snprintf(rc, sizeof(rc), "rc_conf_files=\"/etc/rc.conf "
	    "/etc/rc.conf.local /usr/local/etc/rc.conf.d/arcana\"\n"
	    "hostname=\"lab\"\nsshd_enable=\"YES\"\nsshd_flags=\"-4\"\n"
	    "jail_list=\"%sa b\"\n", many);
	(void)mkdir("root/usr/local/etc/rc.conf.d", 0755);
	put("root/etc/rc.conf", rc);
	put("root/usr/local/etc/rc.conf.d/arcana", "jail_list=\"b c\"\n"
	    "sshd_flags=\"-6\"\nntpd_enable=\"YES\"\n");
	run("document.querySelector('button.tab[data-arg=system]').click()");
	wait_js("document.querySelector('.cfgfiles button[data-act=cfg-switch]')"
	    " && document.querySelector('.cfgfiles').textContent.includes("
	    "\"Arcana's own files\")", 30);
	run("document.querySelector('.cfgfiles button[data-act=cfg-switch]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=cfg-switch] "
	    "tr[data-var=jail_list]') && document.querySelector('form"
	    "[data-form=cfg-switch] tr[data-var=sshd_flags] select')", 30);
	shot("8c1-cfgfiles-switch");
	/* As wide as the screen allows, nothing beyond it. */
#define	CFG_FITS "(() => { const m = document.querySelector('.modal'); " \
	    "const t = document.querySelector('table.cfg-rows'); return " \
	    "m.scrollWidth <= m.clientWidth + 1 && t.getBoundingClientRect()" \
	    ".right <= m.getBoundingClientRect().right + 1; })()"
	ATF_CHECK_MSG(js_true(CFG_FITS), "the switch's box scrolls sideways");
	phone(true);
	if (!js_true(CFG_FITS)) {
		char	why[512];

		/* What sticks out, to say so. */
		js_str(why, sizeof(why), "(() => { const m = document."
		    "querySelector('.modal'), r = m.getBoundingClientRect()."
		    "right; return m.clientWidth + '/' + m.scrollWidth + ' ' + "
		    "[...m.querySelectorAll('*')].filter(e => e."
		    "getBoundingClientRect().right > r + 1).slice(0, 4).map(e "
		    "=> e.tagName + '.' + e.className + ':' + Math.round(e."
		    "getBoundingClientRect().width)).join(' '); })()");
		ATF_CHECK_MSG(false, "the switch's box scrolls sideways on a "
		    "phone: %s", why);
	}
	/* Rows as cards: no header row, each value under its name. */
#define	CFG_CARDS "document.querySelector('table.cfg-rows').classList" \
	    ".contains('cards') && getComputedStyle(document.querySelector(" \
	    "'table.cfg-rows tbody td:nth-child(2)'), '::before').content" \
	    ".includes('File')"
	if (!js_true(CFG_CARDS)) {
		char	why[256];

		js_str(why, sizeof(why), "innerWidth + ' ' + document."
		    "querySelector('table.cfg-rows').className + ' ' + "
		    "getComputedStyle(document.querySelector('table.cfg-rows "
		    "tbody td:nth-child(2)'), '::before').content");
		ATF_CHECK_MSG(false, "the switch's rows are no cards on a "
		    "phone: %s", why);
	}
	/* A sheet the phone's width, edge to edge. */
	ATF_CHECK_MSG(js_true("(() => { const r = document.querySelector("
	    "'.modal').getBoundingClientRect(); return Math.abs(r.left) < 1 "
	    "&& Math.abs(r.right - innerWidth) < 1; })()"), "the switch's box "
	    "is not the phone's width");
	/* The page under it no wider than the phone, or the box is off. */
	{
		char	w[128];

		js_str(w, sizeof(w), "innerWidth + ' ' + document."
		    "documentElement.scrollWidth");
		ATF_CHECK_MSG(js_true("document.documentElement.scrollWidth <= "
		    "innerWidth"), "the page is wider than the phone: %s", w);
	}
	shot("8c1b-cfgfiles-switch-phone");
	phone(false);
	/* The list's Additive by default, the value's to choose. */
	ATF_CHECK(js_true("document.querySelector('select[name=\"c:rc:"
	    "jail_list\"]').value === 'additive'"));
	ATF_CHECK(js_true("document.querySelector('select[name=\"c:rc:"
	    "sshd_flags\"]').value === ''"));
	ATF_CHECK(js_true("![...document.querySelector('select[name=\"c:rc:"
	    "sshd_flags\"]').options].some(o => o.value === 'additive')"));
	ATF_CHECK(js_true("document.querySelector('tr[data-var=jail_list] "
	    "ins')?.textContent === 'c'"));
	/* Filtered, and back. */
	run("const i = document.querySelector('input[data-input=cfg-filter]');"
	    " i.value = 'sshd'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelectorAll('table.cfg-rows tbody tr').length "
	    "=== 1", 10);
	run("const i = document.querySelector('input[data-input=cfg-filter]');"
	    " i.value = ''; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelectorAll('table.cfg-rows tbody tr').length "
	    "=== 3", 10);
	/* Arcana's alone: Arcana's by default, Edit or Remove besides, no
	 * Yours. */
	ATF_CHECK(js_true("(() => { const o = [...document.querySelector("
	    "'select[name=\"c:rc:ntpd_enable\"]').options].map(o => o.value);"
	    " return document.querySelector('select[name=\"c:rc:ntpd_enable"
	    "\"]').value === 'arcana' && o.includes('edit') && o.includes("
	    "'remove') && !o.includes('yours'); })()"));
	run("document.querySelector('select[name=\"c:rc:sshd_flags\"]').value "
	    "= 'yours'; document.querySelector('select[name=\"c:rc:ntpd_enable"
	    "\"]').value = 'remove'; document.querySelector('form[data-form="
	    "cfg-switch]').requestSubmit();");
	wait_js("document.querySelector('.cfgfiles') && document.querySelector("
	    "'.cfgfiles').textContent.includes(\"The system's\")", 30);
	shot("8c2-cfgfiles-system");
	ATF_REQUIRE((fp = fopen("root/etc/rc.conf", "r")) != NULL);
	n = fread(conf, 1, sizeof(conf) - 1, fp);
	conf[n] = '\0';
	fclose(fp);
	snprintf(want, sizeof(want), "hostname=\"lab\"\nsshd_enable="
	    "\"YES\"\nsshd_flags=\"-4\"\njail_list=\"%sa b c\"\n", many);
	ATF_CHECK_STREQ_MSG(want, conf, "%s", conf);
	ATF_CHECK(access("root/usr/local/etc/rc.conf.d/arcana", F_OK) == -1);
}
ATF_TC_CLEANUP(pwa_cfgfiles, tc)
{

	browser_stop();
}

/*
 * A host's access rules on its Security tab: read from its agent, a
 * group added and the console's operators allowed in the page, saved
 * as a confirmed commit confirmed at once, and the host has them.
 */
ATF_TC_WITH_CLEANUP(pwa_nacm);
ATF_TC_HEAD(pwa_nacm, tc)
{

	atf_tc_set_md_var(tc, "descr", "The access rules (NACM) edited and saved by a confirmed commit");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_nacm, tc)
{

	prologue(tc, 1);
	run("document.querySelector('button[data-act=tab][data-arg=security]')"
	    ".click()");
	wait_js("document.querySelector('#nacm') && [...document."
	    "querySelectorAll('table.net')].some(t => t.textContent.includes("
	    "'console') && t.textContent.includes('admin'))", 30);
	shot("8n1-nacm");
	run("const f = document.querySelector('form[data-form=nacm-group]'); "
	    "f.name.value = 'audit'; f.users.value = 'carol, dave'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('table.net')].some(t => t."
	    "textContent.includes('carol, dave'))", 10);
	run("document.querySelector('button[data-act=nacm-operators]').click()");
	wait_js("[...document.querySelectorAll('.nacm-rl h4')].some(h => h."
	    "textContent.includes('operators'))", 10);
	run("document.querySelector('button[data-act=nacm-save]').click()");
	wait_js("document.querySelector('#nacm') && document.body.textContent"
	    ".includes('Saved: the host holds every request to the new rules')",
	    30);
	shot("8n2-nacm-saved");
	/* The host's own: read again, the group and the rule-list kept. */
	wait_js("!document.querySelector('button[data-act=nacm-save]') && "
	    "[...document.querySelectorAll('table.net')].some(t => t."
	    "textContent.includes('carol, dave'))", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('.nacm-rl h4')]."
	    "some(h => h.textContent.includes('operators'))"));
}
ATF_TC_CLEANUP(pwa_nacm, tc)
{

	browser_stop();
}

/*
 * An interface's router advertisements, from its row on the Network
 * tab: the form read from the host's running datastore, the interval
 * and a DNS server set, saved as a confirmed commit; the host's
 * warning (rc-conf-files) shown and accepted; the host's rtadvd.conf
 * has the record.
 */
ATF_TC_WITH_CLEANUP(pwa_ra);
ATF_TC_HEAD(pwa_ra, tc)
{

	atf_tc_set_md_var(tc, "descr", "An interface's router advertisements (rtadvd.conf) edited and saved by a confirmed commit");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_ra, tc)
{
	char	conf[4096];
	FILE	*fp;
	size_t	n;

	prologue(tc, 1);
	(void)mkdir("root/usr", 0755);
	(void)mkdir("root/usr/local", 0755);
	(void)mkdir("root/usr/local/etc", 0755);
	(void)mkdir("root/usr/local/etc/rc.conf.d", 0755);
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "ra-open]')", 20);
	run("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "ra-open]').click()");
	wait_js("document.querySelector('#ra form[data-form=ra-main]') && "
	    "document.querySelector('#ra .ra-state')", 20);
	shot("8r1-ra");
	/* No record yet: the form empty, rtadvd not running. */
	ATF_CHECK(js_true("document.querySelector('#ra form[data-form=ra-main] "
	    "input[name=maxinterval]').value === ''"));
	ATF_CHECK(js_true("document.querySelector('#ra .ra-state').textContent"
	    ".includes('does not run')"));
	run("const f = document.querySelector('form[data-form=ra-main]'); "
	    "f.maxinterval.value = '300'; f.send.checked = true; "
	    "f.pref.value = 'high'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=ra-save]')", 10);
	run("const f = document.querySelector('form[data-form=ra-rdnss]'); "
	    "f.address.value = '2001:db8::53'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('#ra table[data-list=\"arcana-ra:"
	    "rdnss\"] td')].some(t => t.textContent === '2001:db8::53')", 10);
	run("document.querySelector('button[data-act=ra-save]').click()");
	/* The host stops at its warning: accepted here. */
	wait_js("document.querySelector('button[data-act=ra-accept]')", 30);
	ATF_CHECK(js_true("document.querySelector('#ra .note').textContent"
	    ".includes('rc_conf_files')"));
	shot("8r2-ra-warning");
	run("document.querySelector('button[data-act=ra-accept]').click()");
	wait_js("document.body.textContent.includes('Saved: rtadvd.conf holds "
	    "the record')", 30);
	shot("8r3-ra-saved");
	/* Read again from the host: the form has what was saved. */
	wait_js("!document.querySelector('button[data-act=ra-save]') && "
	    "document.querySelector('#ra form[data-form=ra-main] "
	    "input[name=maxinterval]').value === '300'", 20);
	ATF_CHECK(js_true("document.querySelector('#ra form[data-form=ra-main] "
	    "select[name=pref]').value === 'high'"));
	ATF_REQUIRE((fp = fopen("rtadvd.conf", "r")) != NULL);
	n = fread(conf, 1, sizeof(conf) - 1, fp);
	conf[n] = '\0';
	fclose(fp);
	ATF_CHECK_MSG(strstr(conf, "lo0:\\\n\t:maxinterval#300:raflags=\"h\":"
	    "rdnss=\"2001:db8::53\":\n") != NULL, "%s", conf);
}
ATF_TC_CLEANUP(pwa_ra, tc)
{

	browser_stop();
}

/*
 * The lists of an interface's router advertisements, each by its own
 * form: a prefix, a route, a DNS search domain, a NAT64 prefix and a
 * field of rtadvd.conf's own, saved by one confirmed commit; the
 * host's rtadvd.conf has each.
 */
ATF_TC_WITH_CLEANUP(pwa_ra_lists);
ATF_TC_HEAD(pwa_ra_lists, tc)
{

	atf_tc_set_md_var(tc, "descr", "An interface's router advertisements: a prefix, a route, a DNSSL domain, a PREF64 prefix and a field of its own, each by its form, saved to rtadvd.conf");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_ra_lists, tc)
{
	char	conf[4096];
	FILE	*fp;
	size_t	n;

	prologue(tc, 1);
	(void)mkdir("root/usr", 0755);
	(void)mkdir("root/usr/local", 0755);
	(void)mkdir("root/usr/local/etc", 0755);
	(void)mkdir("root/usr/local/etc/rc.conf.d", 0755);
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "ra-open]')", 20);
	run("document.querySelector('tr.iface[data-if=lo0] button[data-act="
	    "ra-open]').click()");
	wait_js("document.querySelector('#ra form[data-form=ra-prefix]')", 20);
	/* A valid lifetime shorter than the preferred one's default is
	 * said here, not by the host's commit, and nothing is added. */
	run("const f = document.querySelector('form[data-form=ra-prefix]'); "
	    "f.prefix.value = '2001:db8:1::/64'; f.valid.value = '7200'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('preferred lifetime is at most'))", 10);
	ATF_CHECK(js_true("!document.querySelector('#ra').textContent"
	    ".includes('2001:db8:1::/64')"));
	run("const f = document.querySelector('form[data-form=ra-prefix]'); "
	    "f.prefix.value = '2001:db8:1::/64'; f.valid.value = '7200'; "
	    "f.preferred.value = '3600'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=ra-save]')", 10);
	run("const f = document.querySelector('form[data-form=ra-route]'); "
	    "f.prefix.value = '2001:db8:100::/48'; f.pref.value = 'high'; "
	    "f.lifetime.value = '600'; f.requestSubmit();");
	run("const f = document.querySelector('form[data-form=ra-dnssl]'); "
	    "f.domain.value = 'example.org'; f.requestSubmit();");
	run("const f = document.querySelector('form[data-form=ra-pref64]'); "
	    "f.prefix.value = '64:ff9b::/96'; f.requestSubmit();");
	run("const f = document.querySelector('form[data-form=ra-other]'); "
	    "f.text.value = 'hatime#100'; f.requestSubmit();");
	wait_js("document.querySelector('#ra').textContent.includes("
	    "'example.org') && document.querySelector('#ra').textContent"
	    ".includes('hatime#100')", 10);
	run("document.querySelector('button[data-act=ra-save]').click()");
	wait_js("document.querySelector('button[data-act=ra-accept]') || "
	    "document.body.textContent.includes('Saved: rtadvd.conf')", 30);
	run("document.querySelector('button[data-act=ra-accept]')?.click()");
	wait_js("document.body.textContent.includes('Saved: rtadvd.conf holds "
	    "the record')", 30);
	ATF_REQUIRE((fp = fopen("rtadvd.conf", "r")) != NULL);
	n = fread(conf, 1, sizeof(conf) - 1, fp);
	conf[n] = '\0';
	fclose(fp);
	ATF_CHECK_MSG(strstr(conf, ":addr=\"2001:db8:1::\":") != NULL &&
	    strstr(conf, ":prefixlen#64:") != NULL &&
	    strstr(conf, ":vltime#7200:") != NULL &&
	    strstr(conf, ":pltime#3600:") != NULL, "prefix: %s", conf);
	ATF_CHECK_MSG(strstr(conf, ":rtprefix=\"2001:db8:100::\":") != NULL &&
	    strstr(conf, ":rtplen#48:") != NULL &&
	    strstr(conf, ":rtflags=\"h\":") != NULL &&
	    strstr(conf, ":rtltime#600:") != NULL, "route: %s", conf);
	ATF_CHECK_MSG(strstr(conf, ":dnssl=\"example.org\":") != NULL,
	    "dnssl: %s", conf);
	/* 96, rtadvd's default length, is not written. */
	ATF_CHECK_MSG(strstr(conf, ":pref64=\"64:ff9b::\":") != NULL,
	    "pref64: %s", conf);
	ATF_CHECK_MSG(strstr(conf, ":hatime#100:") != NULL, "other: %s", conf);
}
ATF_TC_CLEANUP(pwa_ra_lists, tc)
{

	browser_stop();
}

/* Wait up to 30 s for sh's test to succeed; false when it never does. */
static bool
host_has(const char *test)
{
	int	i;

	for (i = 0; i < 300 && system(test) != 0; i++)
		usleep(100000);
	return (i < 300);
}

/*
 * The Storage page's other forms, each submitted and its effect on the
 * host checked: the NFS server's settings (rc.conf's flags, the
 * sysctl), a dataset shared, ctl.conf and hast.conf as typed.
 */
static void
part_netstore_forms(void)
{

	click_when("button.nasnode[data-act=select-storage]", 10);
	wait_js("location.hash.startsWith('#/storage/nfs') && document."
	    "querySelector('select[data-input=nas-host]')", 10);
	run("const s = document.querySelector('select[data-input=nas-host]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab2').value; "
	    "s.dispatchEvent(new Event('input', {bubbles: true}));");
	wait_js("document.querySelector('form[data-form=nas-nfs]')", 20);
	run("const f = document.querySelector('form[data-form=nas-nfs]'); "
	    "f.enable.checked = true; f.minor.value = '1'; f.threads.value = "
	    "'8'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^vfs.nfsd.server_max_minorversion=1$' "
	    "sysctl.conf"), "the minor version is not kept");
	ATF_CHECK_MSG(host_has("grep -rqs 'nfs_server_flags=\"-u -t -n 8\"' "
	    "root/etc root/usr/local/etc rc.conf"), "nfsd's flags are not kept");
	ATF_CHECK_MSG(host_has("grep -rqs 'nfsv4_server_only=\"YES\"' "
	    "root/etc root/usr/local/etc rc.conf"), "NFSv4 alone is not set");
	dock_closed();
	wait_js("document.querySelector('form[data-form=nas-share]')", 20);
	run("const f = document.querySelector('form[data-form=nas-share]'); "
	    "f.dataset.value = 'tank/data'; f.sharenfs.value = "
	    "'-maproot=root'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^zfs set sharenfs=-maproot=root "
	    "tank/data$' storage.log"), "the dataset is not shared");
	dock_closed();
	click_when("button[data-act=nas-tab][data-arg=iscsi]", 10);
	wait_js("document.querySelector('form[data-form=nas-ctl]')", 20);
	run("const f = document.querySelector('form[data-form=nas-ctl]'); "
	    "f.text.value = 'portal-group pg9 {\\n\\tlisten 0.0.0.0\\n}\\n'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^portal-group pg9 {$' ctl.conf"),
	    "ctl.conf is not written");
	dock_closed();
	click_when("button[data-act=nas-tab][data-arg=hast]", 10);
	wait_js("document.querySelector('form[data-form=nas-hast]')", 20);
	run("const f = document.querySelector('form[data-form=nas-hast]'); "
	    "f.text.value = 'resource other {\\n\\ton lab {\\n\\t\\tlocal "
	    "/dev/md8\\n\\t\\tremote 10.0.0.3\\n\\t}\\n}\\n'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^resource other {$' hast.conf"),
	    "hast.conf is not written");
	dock_closed();
}

/*
 * The Storage page's NFS tab of a vnet jail with allow.nfsd: the jail
 * picked, its own exports(5) read; its exports and its server's
 * settings submitted, found beneath the jail's root and in its rc.conf,
 * the host's untouched; no pNFS and no sharenfs offered there, and the
 * iSCSI and HAST tabs offer no jail.
 */
ATF_TC_WITH_CLEANUP(pwa_nas_jail);
ATF_TC_HEAD(pwa_nas_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Storage page's NFS server of a vnet jail: its exports and settings saved in the jail's root and rc.conf");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_nas_jail, tc)
{
	char	wd[MAXPATHLEN], line[MAXPATHLEN + 128];

	prologue(tc, 1);
	ATF_REQUIRE(getcwd(wd, sizeof(wd)) != NULL);
	/* gw may serve NFS (jail(8)'s allow.nfsd), its exports its own. */
	snprintf(line, sizeof(line), "gw 4 new %s/jroot 16.0-CURRENT "
	    "allow.nfsd=1 enforce_statfs=2\n", wd);
	put("jails", line);
	put("jroot/exports", "/jail -network 10.1.0.0/24\n");
	click_when("button.nasnode[data-act=select-storage]", 10);
	wait_js("document.querySelector('select[data-input=nas-jail] "
	    "option[value=gw]') && document.querySelector('form[data-form="
	    "nas-nfs]')", 30);
	run("const s = document.querySelector('select[data-input=nas-jail]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', {bubbles: "
	    "true}));");
	wait_js("location.hash.endsWith('/gw') && document.querySelector("
	    "'form[data-form=nas-exports] textarea')?.value.includes('/jail "
	    "-network')", 20);
	/* TCP alone there, no pNFS; sharenfs the host's; the jail's root
	 * no mount point, said. */
	ATF_CHECK(js_true("!document.querySelector('form[data-form=nas-nfs] "
	    "input[name=pnfs]') && !document.querySelector('form[data-form="
	    "nas-share]') && !document.querySelector('.nas-jail-error') && "
	    "document.querySelector('.nas-jail-warning')"));
	shot("8n1-nas-jail");
	run("const f = document.querySelector('form[data-form=nas-exports]'); "
	    "f.text.value = '# from the page\\n'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^# from the page$' jroot/exports"),
	    "the jail's exports are not written");
	ATF_CHECK_MSG(system("grep -q 'from the page' exports") != 0,
	    "the host's exports were written");
	dock_closed();
	wait_js("document.querySelector('form[data-form=nas-nfs]')", 20);
	run("const f = document.querySelector('form[data-form=nas-nfs]'); "
	    "f.enable.checked = true; f.threads.value = '6'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^nfs_server_flags=\"-t -n 6\"$' "
	    "jroot/etc/rc.conf && grep -q '^nfs_server_enable=\"YES\"$' "
	    "jroot/etc/rc.conf && grep -q '^nfsv4_server_only=\"YES\"$' "
	    "jroot/etc/rc.conf"), "the jail's rc.conf is not set");
	ATF_CHECK_MSG(host_has("grep -q '^vfs.nfsd.server_max_minorversion=2$' "
	    "jroot/etc/sysctl.conf"), "the jail's minor version is not kept");
	ATF_CHECK_MSG(host_has("grep -q '^jexec 4 .*fake-service nfsd "
	    "onerestart$' jexec.log"), "nfsd is not started in the jail");
	ATF_CHECK_MSG(system("grep -q nfs_server rc.conf") != 0,
	    "the host's rc.conf was set");
	dock_closed();
	/* The iSCSI target is the host's alone: no jail offered. */
	click_when("button[data-act=nas-tab][data-arg=iscsi]", 10);
	wait_js("document.querySelector('form[data-form=nas-ctl]')", 20);
	ATF_CHECK(js_true("!document.querySelector('select[data-input="
	    "nas-jail]')"));
}
ATF_TC_CLEANUP(pwa_nas_jail, tc)
{

	browser_stop();
}

/*
 * Router advertisements on a vnet jail's interface, from its row on the
 * Network tab with the jail picked: the prefix and a DNS server
 * submitted, found in the jail's rtadvd.conf and rc.conf, rtadvd
 * restarted in the jail; the host's rtadvd.conf untouched.
 */
ATF_TC_WITH_CLEANUP(pwa_ra_jail);
ATF_TC_HEAD(pwa_ra_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "Router advertisements on a vnet jail's interface: rtadvd in the jail by an rtadvd job, its rtadvd.conf and rc.conf");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_ra_jail, tc)
{
	char	wd[MAXPATHLEN], cmd[2 * MAXPATHLEN + 128];

	prologue(tc, 1);
	ATF_REQUIRE(getcwd(wd, sizeof(wd)) != NULL);
	/* rtadvd.conf's path, as the jail has it beneath its root. */
	snprintf(cmd, sizeof(cmd), "mkdir -p 'jroot%s'", wd);
	ATF_REQUIRE(system(cmd) == 0);
	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('select[data-input=net-jail] "
	    "option[value=gw]')", 30);
	run("const p = document.querySelector('select[data-input=net-jail]'); "
	    "p.value = 'gw'; p.dispatchEvent(new Event('input', {bubbles: "
	    "true}));");
	wait_js("document.querySelector('table.ifaces tr[data-if=epair1b] "
	    "button[data-act=ra-open]')", 20);
	run("document.querySelector('table.ifaces tr[data-if=epair1b] "
	    "button[data-act=ra-open]').click()");
	wait_js("document.querySelector('#ra form[data-form=ra-jail]')", 10);
	ATF_CHECK(js_true("document.querySelector('#ra h3').textContent"
	    ".includes('in jail gw')"));
	shot("8r4-ra-jail");
	run("const f = document.querySelector('#ra form[data-form=ra-jail]'); "
	    "f.prefix.value = '2001:db8:7::/64'; f.dns.value = "
	    "'2001:db8::53, 2001:db8::54'; f.requestSubmit();");
	queued_run();
	snprintf(cmd, sizeof(cmd), "grep -q 'addr=\"2001:db8:7::\":prefixlen"
	    "#64:rdnss=\"2001:db8::53,2001:db8::54\":' 'jroot%s/rtadvd.conf'",
	    wd);
	ATF_CHECK_MSG(host_has(cmd), "the jail's rtadvd.conf has no entry");
	ATF_CHECK_MSG(host_has("grep -q '^rtadvd_enable=\"YES\"$' "
	    "jroot/etc/rc.conf && grep -q '^rtadvd_interfaces=\"epair1b\"$' "
	    "jroot/etc/rc.conf"), "the jail's rc.conf is not set");
	ATF_CHECK_MSG(host_has("grep -q '^jexec 4 .*fake-service rtadvd "
	    "restart$' jexec.log"), "rtadvd is not restarted in the jail");
	ATF_CHECK_MSG(system("grep -qs epair1b rtadvd.conf rc.conf") != 0,
	    "the host's rtadvd.conf or rc.conf was written");
}
ATF_TC_CLEANUP(pwa_ra_jail, tc)
{

	browser_stop();
}

/*
 * System, Crashes: the cores where kern.corefile puts them, the host's
 * and a jail's beneath its root with its jail, a table that sorts and
 * filters; the jail's core's backtrace read with the jail's program
 * (lldb a stand-in that says what it was given, the kernel's line for
 * the crash the test's); the jail's core deleted by a crash job, gone
 * from beneath the jail's root, the host's of the same name kept.
 */
ATF_TC_WITH_CLEANUP(pwa_crashes);
ATF_TC_HEAD(pwa_crashes, tc)
{

	atf_tc_set_md_var(tc, "descr", "System, Crashes: the host's and a jail's cores listed, a backtrace read with the jail's program, a core deleted by a crash job");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_crashes, tc)
{
	char	wd[MAXPATHLEN], cmd[4 * MAXPATHLEN + 256];
	FILE	*rc;

	prologue(tc, 1);
	ATF_REQUIRE(getcwd(wd, sizeof(wd)) != NULL);
	/* The host's cores, and gw's (jid 4, its root ./jroot) where
	 * kern.corefile puts one for its processes; the jail's nginx. */
	snprintf(cmd, sizeof(cmd), "mkdir -p cores 'jroot%s/cores' "
	    "jroot/usr/local/sbin", wd);
	ATF_REQUIRE(system(cmd) == 0);
	put("cores/nginx.812.core", "CORE-H\n");
	put("cores/sh.4242.core", "CORE-S\n");
	snprintf(cmd, sizeof(cmd), "jroot%s/cores/nginx.812.core", wd);
	put(cmd, "CORE-J\n");
	put("jroot/usr/local/sbin/nginx", "#!/bin/sh\n");
	ATF_REQUIRE(chmod("jroot/usr/local/sbin/nginx", 0755) == 0);
	/* lldb, a stand-in: the program it was given, as a backtrace. */
	put("tools/lldb", "#!/bin/sh\neval p=\"\\${$#}\"\necho \"* thread "
	    "#1, stop reason = signal SIGSEGV\"\necho \"  frame #0: main of "
	    "$p\"\n");
	ATF_REQUIRE(chmod("tools/lldb", 0755) == 0);
	/* The kernel's line for the jail's crash: its core is read. */
	snprintf(cmd, sizeof(cmd), "pid 812 (nginx), jid 4, uid %d: exited "
	    "on signal 11 (core dumped)\n", (int)getuid());
	put("msgbuf", cmd);
	ATF_REQUIRE(mkdir("kernel-dumps", 0755) == 0);
	put("kernel-dumps/info.4294967295", "  Panic String: dump fixture\n");
	put("kernel-dumps/vmcore.4294967295", "KERNEL-4294967295\n");
	put("kernel-dumps/vmcore.72", "KERNEL-72\n");
	ATF_REQUIRE((rc = fopen("rc.conf", "a")) != NULL);
	ATF_REQUIRE(fprintf(rc, "dumpdir=\"%s/kernel-dumps\"\n", wd) > 0);
	ATF_REQUIRE(fclose(rc) == 0);
	host_tab("crashes");
	wait_js("document.querySelector('table.crashes tr[data-core=\"nginx.812"
	    ".core\"][data-jail=gw]') && document.querySelector('table.crashes "
	    "tr[data-core=\"nginx.812.core\"][data-jail=\"\"]') && document."
	    "querySelector('table.crashes tr[data-core=\"sh.4242.core\"]')", 30);
	ATF_CHECK(js_true("document.querySelector('table.crashes tr[data-jail="
	    "gw]').textContent.includes('gw') && document.querySelector("
	    "'table.crashes tr[data-jail=gw] button[data-act=crash-delete]')"));
	shot("7k-crashes");
	/* Filtered, as every table is: the jail's name leaves its row. */
	run("const f = document.querySelector('#filter'); f.value = 'sh.4242'; "
	    "f.dispatchEvent(new Event('input', {bubbles: true}));");
	wait_js("document.querySelectorAll('table.crashes tbody tr').length === "
	    "1", 10);
	run("const f = document.querySelector('#filter'); f.value = ''; "
	    "f.dispatchEvent(new Event('input', {bubbles: true}));");
	wait_js("document.querySelectorAll('table.crashes tbody tr').length >= "
	    "3", 10);
	/* Sorted by a column. */
	run("document.querySelector('table.crashes th[data-act=t-sort]')."
	    "click()");
	wait_js("document.querySelector('table.crashes th.sortable.up, "
	    "table.crashes th.sortable.down, table.crashes th.sortable.asc, "
	    "table.crashes th.sortable.desc')", 5);
	/* Once the agent has the kernel's line (its crash fault). */
	ATF_REQUIRE_MSG(host_has("grep -q 'fault crash (Major) jail:gw/nginx' "
	    "arcana-agent.out"), "the agent did not read the kernel's line");
	/* The jail's core's backtrace, with the jail's program. */
	run("document.querySelector('table.crashes tr[data-jail=gw] "
	    "button[data-act=crash-bt]').click()");
	snprintf(cmd, sizeof(cmd), "document.querySelector('pre.crbt') && "
	    "document.querySelector('pre.crbt').textContent.includes('main of "
	    "%s/jroot/usr/local/sbin/nginx') && document.querySelector("
	    "'section.cr-bt h4').textContent.includes('in jail gw')", wd);
	wait_js(cmd, 30);
	shot("7k-crash-backtrace");
	/* The jail's core deleted: gone beneath its root, the host's of
	 * the name kept. */
	run("document.querySelector('table.crashes tr[data-jail=gw] "
	    "button[data-act=crash-delete]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	snprintf(cmd, sizeof(cmd), "test ! -e 'jroot%s/cores/nginx.812.core'",
	    wd);
	ATF_CHECK_MSG(host_has(cmd), "the jail's core is still there");
	ATF_CHECK_MSG(access("cores/nginx.812.core", F_OK) == 0,
	    "the host's core of the same name went too");
	wait_js("!document.querySelector('table.crashes tr[data-jail=gw]') && "
	    "document.querySelector('table.crashes tr[data-core=\"nginx.812."
	    "core\"][data-jail=\"\"]')", 30);
	click_when("button[data-act=kdump-info][data-arg='4294967295']", 30);
	wait_js("document.querySelector('.kdumps pre') && document."
	    "querySelector('.kdumps pre').textContent.includes('dump fixture')",
	    10);
	click_when("button[data-act=kdump-delete][data-arg='4294967295']", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	ATF_CHECK_MSG(host_has("test ! -e kernel-dumps/info.4294967295 && "
	    "test ! -e kernel-dumps/vmcore.4294967295 && "
	    "test -e kernel-dumps/vmcore.72"), "the wrong dump files remain");
	wait_js("!document.querySelector('button[data-act=kdump-delete]"
	    "[data-arg=\"4294967295\"]') && document.querySelector('button[data-act="
	    "kdump-delete][data-arg=\"72\"]')", 30);
}
ATF_TC_CLEANUP(pwa_crashes, tc)
{

	browser_stop();
}

/*
 * A bridge's forms on the Network tab, each submitted and found in
 * what ifconfig was told: a member taken in and kept, its own options
 * (only the one changed sent), an address set behind a member; then a
 * firewall table made and an object of ipfw's own words.
 */
static void
part_l2_forms(void)
{

	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind][data-arg="
	    "bridges]')", 10);
	run("document.querySelector('button[data-act=net-kind][data-arg="
	    "bridges]').click()");
	wait_js("document.querySelector('form[data-form=br-add]') && "
	    "document.querySelector('form[data-form=br-set] input[name="
	    "priority]')", 20);
	ATF_CHECK(js_true("document.querySelector('form[data-form=br-set] "
	    "input[name=proto]').value === 'rstp'"));
	run("const f = document.querySelector('form[data-form=br-add]'); "
	    "f.member.value = 'tap9'; f.persist.checked = true; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^bridge0 addm tap9' ifconfig.log"),
	    "the member is not taken in");
	ATF_CHECK_MSG(host_has("grep -q 'ifconfig_bridge0=.*addm tap9' "
	    "root/etc/rc.conf root/usr/local/etc/rc.conf.d/arcana rc.conf "
	    "2>/dev/null"), "the member is not kept");
	dock_closed();
	/* Only what was changed is set: the others are the bridge's now. */
	wait_js("document.querySelector('form[data-form=br-set] input[name="
	    "priority]')", 20);
	run("const f = document.querySelector('form[data-form=br-set]'); "
	    "f.priority.value = '4096'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^bridge0 priority 4096' ifconfig.log"),
	    "the priority is not set");
	usleep(1000000);
	ATF_CHECK_MSG(system("grep -qE '^bridge0 (proto|hellotime|fwddelay|"
	    "maxage|holdcnt|maxaddr|timeout) ' ifconfig.log") != 0,
	    "options not changed were set too");
	dock_closed();
	wait_js("document.querySelector('form[data-form=br-static] select"
	    "[name=member] option')", 20);
	run("const f = document.querySelector('form[data-form=br-static]'); "
	    "f.mac.value = '02:00:00:00:00:09'; f.member.value = 'em1'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^bridge0 static em1 "
	    "02:00:00:00:00:09' ifconfig.log"), "the address is not set");
	dock_closed();

	fw_open();
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-4\"]').click()");
	wait_js("document.querySelector('form[data-form=fw-table]')", 10);
	run("const f = document.querySelector('form[data-form=fw-table]'); "
	    "f.name.value = 'blocked_v4'; f.type.value = 'addr'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^ipfw -q table blocked_v4 create "
	    "type addr$' ipfw.log"), "the table is not made");
	ATF_CHECK_MSG(host_has("grep -q '^table blocked_v4 create type addr$' "
	    "ipfw.rules"), "the table is not kept");
	dock_closed();
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-5\"]').click()");
	wait_js("document.querySelector('form[data-form=fw-object] select')",
	    10);
	run("const f = document.querySelector('form[data-form=fw-object]'); "
	    "f.kind.value = 'pipe'; f.words.value = '3 config bw 5Mbit/s'; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^ipfw -q pipe 3 config bw 5Mbit/s$' "
	    "ipfw.log"), "the pipe is not configured");
	ATF_CHECK_MSG(host_has("grep -q '^pipe 3 config bw 5Mbit/s$' "
	    "ipfw.rules"), "the pipe is not kept");
	dock_closed();
}

/*
 * The console's own role and user forms, submitted: a role of a dotted
 * name (net.ops), an operator on every host and an admin on the one;
 * a user given it by its box, r_net.ops, a dotted field; users.json
 * has both.
 */
static void
part_aaa_forms(void)
{

	run("document.querySelector('.rail-foot button[data-act=settings]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=set-tab][data-arg=aaa]')",
	    10);
	run("document.querySelector('button[data-act=set-tab][data-arg=aaa]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=aaa-tab][data-arg="
	    "roles]')", 10);
	run("document.querySelector('button[data-act=aaa-tab][data-arg=roles]')"
	    ".click()");
	wait_js("document.querySelectorAll('table.roles tbody tr').length >= 3",
	    10);
	run("document.querySelector('button[data-act=role-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=role] "
	    "select[name=console]')", 5);
	run("const f = document.querySelector('.modal form[data-form=role]'); "
	    "f.querySelector('input[name=name]').value = 'net.ops'; "
	    "f.console.value = 'operator'; f.all.value = 'operator'; "
	    "const h = f.querySelector('select[name^=h_]'); h.value = 'admin'; "
	    "f.requestSubmit();");
	wait_js("!document.querySelector('.modal') && [...document."
	    "querySelectorAll('table.roles tbody tr')].some(tr => tr."
	    "textContent.includes('net.ops'))", 10);
	ATF_CHECK_MSG(host_has("grep -q '\"net.ops\"' data/users.json"),
	    "the role is not kept");
	ATF_CHECK(system("grep -q '\"admin\"' data/users.json") == 0);
	run("document.querySelector('button[data-act=aaa-tab][data-arg=users]')"
	    ".click()");
	wait_js("document.querySelector('button[data-act=user-add]')", 10);
	run("document.querySelector('button[data-act=user-add]').click()");
	wait_js("document.querySelector('.modal form[data-form=user] "
	    "input[name=\"r_net.ops\"]')", 5);
	run("const f = document.querySelector('.modal form[data-form=user]'); "
	    "f.querySelector('input[name=name]').value = 'carol'; "
	    "f.querySelector('input[name=\"r_net.ops\"]').checked = true; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('.modal .err') || (!document."
	    "querySelector('.modal') && [...document.querySelectorAll("
	    "'table.users tbody tr')].some(tr => tr.textContent.includes("
	    "'carol')))", 10);
	ATF_CHECK_MSG(js_true("!document.querySelector('.modal')"),
	    "the user form stays");
	ATF_CHECK_MSG(host_has("tr -d ' \\n' < data/users.json | grep -q "
	    "'\"name\":\"carol\"[^}]*\"net.ops\"'"), "the user and its role "
	    "are not kept");
	/* The directory's settings, a form of their own: kept. */
	run("document.querySelector('button[data-act=aaa-tab][data-arg=ldap]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=settings-ldap] "
	    "input[name=ldap_url]')", 10);
	run("const f = document.querySelector('form[data-form=settings-ldap]'); "
	    "f.ldap_url.value = 'ldaps://ldap.example.invalid'; "
	    "f.ldap_base.value = 'ou=people,dc=example,dc=invalid'; "
	    "f.ldap_group.value = 'cn=ops,dc=example,dc=invalid'; "
	    "f.requestSubmit();");
	ATF_CHECK_MSG(host_has("grep -q 'ldaps://ldap.example.invalid' "
	    "data/settings.json && grep -q 'ou=people,dc=example,dc=invalid' "
	    "data/settings.json && grep -q 'cn=ops,dc=example,dc=invalid' "
	    "data/settings.json"), "the directory's settings are not kept");
}

/*
 * Interfaces made by the Network tab's form, each kind's fields sent
 * and found in what ifconfig was told and rc.conf keeps: a VLAN on
 * lo0 (the kernel's: the agent looks for the parent) with an address,
 * a gif tunnel; then a netgraph node made by mkpeer from a node picked
 * on the graph.
 */
static void
part_if_forms(void)
{

	run("document.querySelector('button.tab[data-arg=network]').click()");
	wait_js("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]')", 10);
	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=interfaces]').click()");
	wait_js("document.querySelector('button[data-act=topo-if-create]')",
	    20);
	run("document.querySelector('button[data-act=topo-if-create]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-create] select"
	    "[name=kind]')", 5);
	run("const s = document.querySelector('form[data-form=if-create] "
	    "select[name=kind]'); s.value = 'vlan'; s.dispatchEvent(new "
	    "Event('input', {bubbles: true}));");
	wait_js("document.querySelector('form[data-form=if-create] "
	    "input[name=parent]')", 5);
	run("const f = document.querySelector('form[data-form=if-create]'); "
	    "f.number.value = '20'; f.id.value = '20'; f.parent.value = 'lo0'; "
	    "f.address.value = '10.20.0.1/24'; f.description.value = 'lab "
	    "vlan'; f.persist.checked = true; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^vlan20 create' ifconfig.log && "
	    "grep '^vlan20 create' ifconfig.log | grep -q 'vlan 20' && "
	    "grep '^vlan20 create' ifconfig.log | grep -q 'vlandev lo0'"),
	    "the VLAN is not made with its tag and parent");
	ATF_CHECK_MSG(host_has("grep -rqs 'cloned_interfaces=.*vlan20' "
	    "root/etc/rc.conf root/usr/local/etc/rc.conf.d/arcana rc.conf"),
	    "the VLAN is not kept");
	ATF_CHECK_MSG(host_has("grep -rqs '10.20.0.1' ifconfig.log"),
	    "the VLAN's address is not set");
	dock_closed();
	run("document.querySelector('button[data-act=topo-if-create]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=if-create] select"
	    "[name=kind]')", 5);
	run("const s = document.querySelector('form[data-form=if-create] "
	    "select[name=kind]'); s.value = 'gif'; s.dispatchEvent(new "
	    "Event('input', {bubbles: true}));");
	wait_js("document.querySelector('form[data-form=if-create] "
	    "input[name=tunnel_local]')", 5);
	run("const f = document.querySelector('form[data-form=if-create]'); "
	    "f.number.value = '7'; f.tunnel_local.value = '192.0.2.1'; "
	    "f.tunnel_remote.value = '192.0.2.2'; f.tunnelfib.value = '1'; "
	    "f.persist.checked = false; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^gif7 ' ifconfig.log && grep '^gif7 ' "
	    "ifconfig.log | grep -q 'tunnel 192.0.2.1 192.0.2.2' && "
	    "grep '^gif7 ' ifconfig.log | grep -q 'tunnelfib 1'"),
	    "the gif tunnel is not made with its ends and table");
	dock_closed();

	run("document.querySelector('button[data-act=net-kind]"
	    "[data-arg=netgraph]').click()");
	wait_js("document.querySelectorAll('.ngmap .tnode').length === 2", 20);
	run("window.ptr = (el, type, x, y) => { const r = el."
	    "getBoundingClientRect(); (type === 'pointerdown' ? el : document)"
	    ".dispatchEvent(new PointerEvent(type, { bubbles: true, button: "
	    "0, clientX: x === undefined ? r.x + r.width / 2 : x, clientY: "
	    "y === undefined ? r.y + r.height / 2 : y })); };");
	run("const n = document.querySelector('.ngmap .tnode .box'); "
	    "ptr(n, 'pointerdown'); ptr(n, 'pointerup');");
	wait_js("document.querySelector('.pane-actions button[data-act="
	    "ng-mkpeer]')", 5);
	run("document.querySelector('.pane-actions button[data-act=ng-mkpeer]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=ng-mkpeer]')", 5);
	run("const f = document.querySelector('form[data-form=ng-mkpeer]'); "
	    "f.hook.value = 'upper'; f.type.value = 'tee'; f.peerhook.value = "
	    "'right'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -qE '^mkpeer [^ ]+ tee upper right$' "
	    "ngctl.log"), "the node is not made");
	dock_closed();
}

/*
 * A jail's address by its form, not previewed but sent: an address
 * job, into the jail's file alone; then taken out again.
 */
static void
part_address_job(void)
{

	run("document.querySelector('button.tab[data-arg=jails]').click()");
	wait_js("document.querySelector('#j-db')", 20);
	run("document.querySelector('#j-db').click()");
	wait_js("document.querySelector('.jail-page button[data-act="
	    "address-add]')", 10);
	run("document.querySelector('.jail-page button[data-act=address-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=address]')", 5);
	run("const f = document.querySelector('form[data-form=address]'); "
	    "f.address.value = '10.0.0.21/24'; f.live.checked = false; "
	    "f.persist.checked = true; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '10.0.0.21' etc/jail.conf"),
	    "the address is not in db's file");
	dock_closed();
	wait_js("document.querySelector('.jail-page button[data-act="
	    "address-add]')", 10);
	run("document.querySelector('.jail-page button[data-act=address-add]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=address]')", 5);
	run("const f = document.querySelector('form[data-form=address]'); "
	    "f.address.value = '10.0.0.21/24'; f.mode.value = 'remove'; "
	    "f.live.checked = false; f.persist.checked = true; "
	    "f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("! grep -q '10.0.0.21' etc/jail.conf"),
	    "the address is still in db's file");
	dock_closed();
}

/*
 * After part_security: a ruleset file's rules disabled whole by its
 * form, shown as set; a rule source of one's own added by its form,
 * kept by suricata-update's sources.
 */
static void
part_suricata_forms(void)
{

	click_when("button[data-act=sec-tab][data-arg=ids]", 10);
	click_when("button[data-act=sec-idsview][data-arg=rules]", 10);
	wait_js("document.querySelector('form[data-form=sur-group]')", 20);
	run("const f = document.querySelector('form[data-form=sur-group]'); "
	    "f.file.value = 'emerging-games.rules'; f.to.value = 'off'; "
	    "f.requestSubmit();");
	queued_run();
	wait_js("[...document.querySelectorAll('.secpage .row')].some(r => "
	    "r.textContent.includes('emerging-games.rules') && r.textContent"
	    ".includes('off'))", 30);
	ATF_CHECK_MSG(host_has("grep -rqs 'group:emerging-games.rules' "
	    "--include='*.conf' ."), "the group is not kept");
	dock_closed();
	click_when("button[data-act=sec-idsview][data-arg=sources]", 10);
	click_when("button[data-act=sus-adding]", 10);
	wait_js("document.querySelector('form[data-form=sus-add]')", 5);
	run("const f = document.querySelector('form[data-form=sus-add]'); "
	    "f.name.value = 'lab/rules'; f.url.value = "
	    "'https://rules.example.invalid/lab.tar.gz'; f.requestSubmit();");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -rqs 'rules.example.invalid/lab.tar.gz' "
	    "update"), "the source is not kept");
	dock_closed();
}

/*
 * The base system's IPsec on a host without strongSwan: a part of the
 * Network tab's base system, in its row, not a section of its own,
 * there all the same while strongSwan's section says it is not
 * installed, the SAD and SPD of RFC 9061's lists in it (manual SAs are
 * the lists' since PLAN-SDN-YANG 6.2.5: no form of their own); its
 * address leads back to it.
 */
static void
part_ipsec_base(void)
{

	host_tabs();
	ATF_REQUIRE(rename("fake-swanctl", "fake-swanctl.off") == 0);
	run("document.querySelector('button[data-act=refresh]').click()");
	click_when("nav.tabs:not(.sub) button.tab[data-arg=network]", 10);
	wait_js("document.querySelector('button.tab.plugin.missing[data-arg="
	    "\"network/strongswan\"]')", 20);
	ATF_CHECK(js_true("![...document.querySelectorAll('nav.hsects "
	    "button.tab')].some(b => b.dataset.arg.endsWith('ipsec'))"));
	click_when("nav.hsects button.tab[data-arg='network/base']", 10);
	click_when("nav.sub button[data-arg='network/base/ipsec']", 10);
	wait_js("document.querySelector('.pane.ipsec-base') && "
	    "document.querySelector('.pane.ipsec-ikeless button[data-act="
	    "ikl-new]') && location.hash.endsWith('/network/base/ipsec')"
	    " && document.querySelector('nav.hsects button.tab.on[data-arg="
	    "\"network/base\"]') && document.querySelector('nav.sub button.on"
	    "[data-arg=\"network/base/ipsec\"]') && document.querySelector("
	    "'nav.tabs:not(.sub) button.tab.on[data-arg=network]')", 20);
	ATF_CHECK(js_true("!document.querySelector('.plugin-missing') && "
	    "document.querySelector('.pane.ipsec-base').textContent.includes("
	    "'PF_KEY') && document.querySelector('.pane.ipsec-base')."
	    "textContent.includes('rc.d/ipsec') && !document.querySelector("
	    "'[data-act=ipsec-sa-add]')"));
	/* The row's other views from it, and back by its address. */
	run("document.querySelector('nav.sub button[data-act=net-kind]"
	    "[data-arg=routes]').click()");
	wait_js("!document.querySelector('.pane.ipsec-base') && location."
	    "hash.endsWith('/network/base') && document.querySelector("
	    "'nav.sub button.on[data-act=net-kind][data-arg=routes]')", 10);
	run("location.hash = location.hash + '/ipsec'");
	wait_js("document.querySelector('.pane.ipsec-base') && document."
	    "querySelector('nav.sub button.on[data-arg=\"network/base/ipsec"
	    "\"]')", 10);
	ATF_REQUIRE(rename("fake-swanctl.off", "fake-swanctl") == 0);
}

ATF_TC_WITH_CLEANUP(pwa_ipsec_base);
ATF_TC_HEAD(pwa_ipsec_base, tc)
{

	atf_tc_set_md_var(tc, "descr", "The base system's IPsec, a part of Network's Base system, on a host without strongSwan, its SAD and SPD there, found by its address");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_ipsec_base, tc)
{

	prologue(tc, 1);
	part_ipsec_base();
}
ATF_TC_CLEANUP(pwa_ipsec_base, tc)
{

	browser_stop();
}

/*
 * RFC 9061's IKE-less lists in the base system's IPsec (PLAN-SDN-YANG
 * 6.2.4): the kernel's SAD and SPD as the host tells them; an SA made by
 * the form its model makes (an sad-entry, transport mode between two
 * addresses, AES-CBC with HMAC-SHA1), committed, and PF_KEY sent its
 * SADB_ADD; listed by its name with Remove (Edit off: a name with a /
 * cannot be named in a request's path); removed by a YANG Patch,
 * committed, and PF_KEY sent its SADB_DELETE.
 */
static void
part_ipsec_ikeless(void)
{

	host_tabs();
	click_when("nav.tabs:not(.sub) button.tab[data-arg=network]", 10);
	click_when("nav.hsects button.tab[data-arg='network/base']", 10);
	click_when("nav.sub button[data-arg='network/base/ipsec']", 10);
	wait_js("document.querySelector('.pane.ipsec-ikeless') && !document."
	    "querySelector('.pane.ipsec-ikeless .loader')", 30);
	ATF_CHECK(js_true("document.querySelector('.pane.ipsec-ikeless')."
	    "textContent.includes('RFC 9061')"));
	click_when(".pane.ipsec-ikeless button[data-act=ikl-new][data-arg$="
	    "\\'sad/sad-entry\\']", 10);
	wait_js("document.querySelector('form[data-form=ymf] input[name=name]') "
	    "&& document.querySelector('form[data-form=ymf] [name=\\'"
	    "ipsec-sa-config/spi\\']')", 30);
	run("const f = document.querySelector('form[data-form=ymf]'); "
	    "const q = n => f.querySelector('[name=\"' + n + '\"]'); "
	    "q('name').value = 'out/trans/a-b'; q('reqid').value = '1'; "
	    "q('ipsec-sa-config/spi').value = '34501'; "
	    "q('ipsec-sa-config/traffic-selector/local-prefix').value = "
	    "'192.0.2.1/32'; "
	    "q('ipsec-sa-config/traffic-selector/remote-prefix').value = "
	    "'192.0.2.2/32'; "
	    "q('ipsec-sa-config/esp-sa/encryption/encryption-algorithm').value "
	    "= '12'; "
	    "q('ipsec-sa-config/esp-sa/encryption/key').value = "
	    "'00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff'; "
	    "q('ipsec-sa-config/esp-sa/integrity/integrity-algorithm').value "
	    "= '2'; "
	    "q('ipsec-sa-config/esp-sa/integrity/key').value = "
	    "'01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67';");
	shot("4i-ikeless-sa");
	run("document.querySelector('form[data-form=ymf]').requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Created and committed'))", 60);
	ATF_CHECK_MSG(host_has("grep -q '^add 192.0.2.1 192.0.2.2 esp 0x86c5 "
	    "-m transport -u 1 ' setkey.conf && grep -q '^get 192.0.2.1 "
	    "192.0.2.2 esp 0x86c5 ;' setkey.conf"), "the SA is not put in");
	/* Listed by its name, the controller's: Remove, and Edit, which a
	 * name with a / in it (RFC 9061's kind) cannot be read for by a
	 * path, there but off. */
	wait_js("document.querySelector('.pane.ipsec-ikeless button[data-act="
	    "ikl-del][data-arg=\\'sad-entry|out/trans/a-b\\']')", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('.pane.ipsec-ikeless "
	    "table.ikl-sad tr')].some(r => r.textContent.includes("
	    "'out/trans/a-b') && r.querySelector('button[disabled]') && r."
	    "textContent.includes('192.0.2.1/32'))"));
	shot("4i-ikeless-lists");
	run("document.querySelector('.pane.ipsec-ikeless button[data-act="
	    "ikl-del][data-arg=\\'sad-entry|out/trans/a-b\\']').click()");
	wait_js("document.querySelector('.pane.ipsec-ikeless') && document."
	    "querySelector('.pane.ipsec-ikeless').textContent.includes('Saved:"
	    " the kernel has it')", 60);
	ATF_CHECK_MSG(host_has("grep -q '^delete 192.0.2.1 192.0.2.2 esp "
	    "0x86c5 ;' setkey.conf"), "the SA is not taken out");
	wait_js("!document.querySelector('.pane.ipsec-ikeless button[data-act="
	    "ikl-del][data-arg=\\'sad-entry|out/trans/a-b\\']')", 30);
}

ATF_TC_WITH_CLEANUP(pwa_ipsec_ikeless);
ATF_TC_HEAD(pwa_ipsec_ikeless, tc)
{

	atf_tc_set_md_var(tc, "descr", "RFC 9061's IKE-less lists in the base system's IPsec: an SA made by its model's form, committed, found in what PF_KEY was sent, listed by its name, removed and taken out");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_ipsec_ikeless, tc)
{

	prologue(tc, 1);
	part_ipsec_ikeless();
}
ATF_TC_CLEANUP(pwa_ipsec_ikeless, tc)
{

	browser_stop();
}

/*
 * A job's program followed from its step in the trace: Follow output
 * while it runs, what it wrote so far at once, the rest as it comes,
 * the end said; Stop lets it go.
 */
static void
part_follow(void)
{
	FILE	*fp;

	host_open("lab");
	ATF_REQUIRE((fp = fopen("chatty", "w")) != NULL);
	fclose(fp);
	click_when("button.tab[data-arg=services]", 10);
	wait_js("document.querySelector('.svc[data-arg=sshd] button"
	    "[data-value=restart]')", 20);
	run("document.querySelector('.svc[data-arg=sshd] button"
	    "[data-value=restart]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit()");
	click_when("button[data-act=queue-run]", 5);
	/* The program's step, picked while it runs. */
	wait_js("[...document.querySelectorAll('.graph .node.k-exec')].some("
	    "n => n.title.includes('fake-service'))", 30);
	run("[...document.querySelectorAll('.graph .node.k-exec')].find(n => "
	    "n.title.includes('fake-service')).click()");
	click_when(".step-pane button[data-act=follow]", 10);
	wait_js("(() => { const p = document.querySelector('.follow .out.live')"
	    "; return p && p.textContent.includes('first'); })()", 20);
	ATF_CHECK(js_true("!document.querySelector('.follow .out.live')"
	    ".textContent.includes('second')"));
	ATF_CHECK(js_true("Object.values(window.arcanaStreams).some(n => "
	    "n.startsWith('out-'))"));
	shot("follow-running");
	/* The rest, then the end. */
	ATF_REQUIRE((fp = fopen("go", "w")) != NULL);
	fclose(fp);
	wait_js("(() => { const f = document.querySelector('.follow'); return "
	    "f && f.textContent.includes('second') && f.textContent.includes("
	    "'has exited'); })()", 20);
	shot("follow-done");
	run("document.querySelector('.follow button[data-act=follow]')"
	    ".click()");
	wait_js("!document.querySelector('.follow') && !Object.values(window."
	    "arcanaStreams).some(n => n.startsWith('out-'))", 10);
	(void)unlink("chatty");
	(void)unlink("go");
}

ATF_TC_WITH_CLEANUP(pwa_follow);
ATF_TC_HEAD(pwa_follow, tc)
{

	atf_tc_set_md_var(tc, "descr", "A job's program followed from its step in the trace: what it wrote so far, the rest as it comes, the end said, let go by Stop");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_follow, tc)
{

	prologue(tc, 1);
	part_follow();
}
ATF_TC_CLEANUP(pwa_follow, tc)
{

	browser_stop();
}

/*
 * A service stopped on the host, which its agent tells on the fleet's
 * stream (the event service-state, ira/services.c): the Services tab
 * shows it stopped at once, the page not loaded again.  The host's
 * events of processes, which read the tab too, are held back from the
 * page here (their data read as nothing), so that service-state alone
 * may; nothing is started for it (running.sshd taken away by
 * unlink(2)).
 */
static void
part_service_told(void)
{
	FILE	*fp;

	ATF_REQUIRE((fp = fopen("running.sshd", "w")) != NULL);
	fclose(fp);
	host_open("lab");
	click_when("button.tab[data-arg=services]", 10);
	wait_js("document.querySelector('.svc[data-arg=sshd].s-running')", 20);
	run("window.svcPage = 1; window.labIds = null; fetch('/restconf/data/"
	    "arcana-console:hosts').then(r => r.json()).then(j => { const ids "
	    "= {}; j['arcana-console:hosts'].host.forEach(v => ids[v.name] = "
	    "v.id); window.labIds = ids; });");
	wait_js("window.labIds && window.labIds.lab", 20);
	wait_js("window.arcanaStream && window.arcanaStream.readyState === 1 "
	    "&& window.arcanaStreams[1] === 'fleet'", 10);
	run("const d = Object.getOwnPropertyDescriptor(MessageEvent.prototype, "
	    "'data'); Object.defineProperty(MessageEvent.prototype, 'data', { "
	    "configurable: true, get() { const v = d.get.call(this); return "
	    "typeof v === 'string' && v.includes('arcana-events:procs') ? '' : "
	    "v; } });");
	ATF_REQUIRE(unlink("running.sshd") == 0);
	run("window.arcanaStream.dispatchEvent(new MessageEvent('fleet', { "
	    "data: JSON.stringify({ 'ietf-restconf:notification': { eventTime: "
	    "new Date().toISOString(), 'arcana-fleet:fleet': { host: [{ id: "
	    "window.labIds.lab, 'arcana-events:event': { number: '900100', "
	    "time: new Date().toISOString(), kind: 'arcana-events:"
	    "service-state', 'service-state': { service: 'sshd', state: "
	    "'stopped' } } }] } } }) }));");
	wait_js("document.querySelector('.svc[data-arg=sshd].s-stopped') && "
	    "window.svcPage === 1", 15);
}

ATF_TC_WITH_CLEANUP(pwa_service_told);
ATF_TC_HEAD(pwa_service_told, tc)
{

	atf_tc_set_md_var(tc, "descr", "A service stopped on the host, its agent's event service-state on the fleet's stream: the Services tab shows it stopped, the page not loaded again");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_service_told, tc)
{

	prologue(tc, 1);
	part_service_told();
}
ATF_TC_CLEANUP(pwa_service_told, tc)
{

	(void)unlink("running.sshd");
	browser_stop();
}

/*
 * A running jail's services on the host's Services tab: the jail gw
 * picked, its own scripts listed (crowdsec, enabled there), started
 * there by the service-action job with the jail, and the host's effect
 * checked: the fake service(8) run as service -j 4, its marker in the
 * jail's root, none on the host; the drawer says the jail.
 */
static void
part_service_jail(void)
{
	FILE	*fp;
	char	 line[256];
	bool	 ran;

	ATF_REQUIRE(system("mkdir -p jroot/usr/local/etc/rc.d && printf "
	    "'#!/bin/sh\\n' > jroot/usr/local/etc/rc.d/crowdsec && chmod 755 "
	    "jroot/usr/local/etc/rc.d/crowdsec && printf "
	    "'crowdsec_enable=\"YES\"\\n' >> jroot/etc/rc.conf && rm -f "
	    "jroot/running.crowdsec running.crowdsec") == 0);
	host_open("lab");
	click_when("button.tab[data-arg=services]", 10);
	wait_js("document.querySelector('.svc[data-arg=sshd]') && document."
	    "querySelector('select[data-input=svc-jail] option[value=gw]')",
	    20);
	run("const p = document.querySelector('select[data-input=svc-jail]'); "
	    "p.value = 'gw'; p.dispatchEvent(new Event('input', {bubbles: "
	    "true}));");
	wait_js("document.querySelector('select[data-input=svc-jail]')?.value "
	    "=== 'gw' && document.querySelector('.svc[data-arg=crowdsec]"
	    ".s-stopped.enabled') && !document.querySelector('.svc[data-arg="
	    "sshd]')", 20);
	shot("6d-services-jail");
	run("document.querySelector('.svc[data-arg=crowdsec] button[data-act="
	    "svc][data-value=start]').click()");
	/* Through the queue when it is on. */
	wait_js("document.querySelector('button[data-act=queue-run]') || "
	    "[...document.querySelectorAll('.dock .o-ok, .dock .o-running')]."
	    "some(t => t.textContent.includes('service crowdsec start in "
	    "gw'))", 10);
	run("document.querySelector('button[data-act=queue-run]')?.click()");
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('service crowdsec start in gw'))", 30);
	/* The host's effect: the jail's service(8), in the jail. */
	ATF_CHECK_MSG(access("jroot/running.crowdsec", F_OK) == 0,
	    "crowdsec was not started in the jail");
	ATF_CHECK_MSG(access("running.crowdsec", F_OK) == -1,
	    "crowdsec was started on the host");
	ran = false;
	if ((fp = fopen("svc.log", "r")) != NULL) {
		while (fgets(line, sizeof(line), fp) != NULL)
			if (strcmp(line, "-j 4 crowdsec start\n") == 0)
				ran = true;
		fclose(fp);
	}
	ATF_CHECK_MSG(ran, "no service -j 4 crowdsec start in svc.log");
	wait_js("document.querySelector('.svc[data-arg=crowdsec].s-running')",
	    20);
	/* Its drawer: the jail's, by the jail's read action. */
	run("document.querySelector('.svc[data-arg=crowdsec]').click()");
	wait_js("document.querySelector('.drawer.open')?.textContent.includes("
	    "'In the jail gw') && document.querySelector('.drawer.open')."
	    "textContent.includes('The crowdsec daemon.') && document."
	    "querySelector('.drawer .kv')?.textContent.includes("
	    "'/usr/local/etc/rc.d/crowdsec')", 20);
	shot("6e-service-jail-drawer");
	run("document.querySelector('.drawer button[data-act=close-drawer]')"
	    ".click()");
}

/*
 * A stale pidfile in the jail: its program runs while its pidfile names
 * this test's own process.  The script is read by the jail's sh and
 * rc.subr (jexec, the jail's paths beneath its root here), its
 * processes and pidfile by the helper attached to it (the agent's own,
 * on this host's processes, the pidfile beneath the jail's root); the
 * row says it, and Mend pidfile writes the one process's pid beneath
 * the jail's root.
 */
static void
part_service_jail_stale(const char *agent)
{
	char	buf[2048], prog[MAXPATHLEN], *argv[3];
	pid_t	sp;
	int	i;

	snprintf(buf, sizeof(buf), "#!/bin/sh\necho \"jexec $*\" >> "
	    "%s/jexec.log\nr=$(awk -v j=\"$1\" '$2 == j { print $4 }' "
	    "%s/jails)\nshift\n[ \"$1\" = /bin/sh -a \"$2\" = -c ] && exec "
	    "/bin/sh -c \"$3\" \"$4\" \"$r$5\" \"$r$6\"\nexit 1\n", cwd, cwd);
	put("fake-jexec", buf);
	ATF_REQUIRE(chmod("fake-jexec", 0755) == 0);
	ATF_REQUIRE(rename("fake-helper", "fake-helper.real") == 0);
	snprintf(buf, sizeof(buf), "#!/bin/sh\nif [ \"$3\" = rc-stale ]; then "
	    "r=$(awk -v j=\"$2\" '$2 == j { print $4 }' %s/jails); \"%s\" "
	    "--scope-helper 0 rc-stale \"$r$4\" \"$5\" \"$6\" \"$7\" | sed "
	    "\"s|$r||g\"; exit 0; fi\nexec %s/fake-helper.real \"$@\"\n", cwd,
	    agent, cwd);
	put("fake-helper", buf);
	ATF_REQUIRE(chmod("fake-helper", 0755) == 0);
	snprintf(prog, sizeof(prog), "%s/staled", cwd);
	snprintf(buf, sizeof(buf), "cp /bin/sleep '%s' && mkdir -p "
	    "jroot/etc/rc.d jroot/var/run && printf '# rc.subr, stood in "
	    "for\\n' > jroot/etc/rc.subr && echo 'staled_enable=\"YES\"' >> "
	    "jroot/etc/rc.conf", prog);
	ATF_REQUIRE(system(buf) == 0);
	snprintf(buf, sizeof(buf), "#!/bin/sh\nname=staled\npidfile=/var/run/"
	    "staled.pid\ncommand=%s\nrun_rc_command \"$1\"\n", prog);
	put("jroot/etc/rc.d/staled", buf);
	ATF_REQUIRE(chmod("jroot/etc/rc.d/staled", 0755) == 0);
	argv[0] = prog;
	argv[1] = (char *)(uintptr_t)"300";
	argv[2] = NULL;
	sp = spawn(argv, "staled.out");
	snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
	put("jroot/var/run/staled.pid", buf);
	run("document.querySelector('button[data-act=refresh]').click()");
	snprintf(buf, sizeof(buf), "document.querySelector('select[data-input="
	    "svc-jail]')?.value === 'gw' && document.querySelector('.svc"
	    "[data-arg=staled].stale b.warn')?.textContent.includes('pid %d, "
	    "its pidfile is stale') && document.querySelector('.svc[data-arg="
	    "staled] button[data-act=svc][data-value=pidfile]') && !document."
	    "querySelector('.svc[data-arg=staled] button[data-value=start]')",
	    (int)sp);
	wait_js(buf, 30);
	run("document.querySelector('.svc[data-arg=staled]').click()");
	snprintf(buf, sizeof(buf), "document.querySelector('.drawer "
	    ".svc-stale')?.textContent.includes('/var/run/staled.pid names pid "
	    "%d, another program') && document.querySelector('.drawer "
	    ".svc-stale').textContent.includes('service -j gw staled status') "
	    "&& document.querySelector('.drawer .svc-stale').textContent."
	    "includes('writes pid %d')", (int)getpid(), (int)sp);
	wait_js(buf, 20);
	shot("6f-service-jail-stale");
	run("document.querySelector('.drawer .svc-stale button[data-act=svc]"
	    "[data-value=pidfile]').click()");
	wait_js("document.querySelector('button[data-act=queue-run]') || "
	    "[...document.querySelectorAll('.dock .o-ok, .dock .o-running')]."
	    "some(t => t.textContent.includes('service staled pidfile'))", 10);
	run("document.querySelector('button[data-act=queue-run]')?.click()");
	wait_js("[...document.querySelectorAll('.dock .o-ok')].some(t => "
	    "t.textContent.includes('service staled pidfile'))", 30);
	/* The host's effect: the one process's pid, beneath the jail's
	 * root. */
	snprintf(buf, sizeof(buf), "test \"$(cat jroot/var/run/staled.pid)\" "
	    "= %d", (int)sp);
	for (i = 0; i < 100 && system(buf) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(system(buf) == 0, "the jail's pidfile was not mended");
	wait_js("document.querySelector('.svc[data-arg=staled].s-stopped') && "
	    "!document.querySelector('.svc[data-arg=staled].stale')", 20);
	(void)kill(sp, SIGTERM);
}

ATF_TC_WITH_CLEANUP(pwa_service_jail);
ATF_TC_HEAD(pwa_service_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "A running jail picked on the Services tab: its own scripts listed, one started there by the job with the jail (service -j, its marker in the jail's root), its drawer the jail's; a stale pidfile in the jail said on its row and in its drawer, mended by the job beneath the jail's root");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_service_jail, tc)
{

	prologue(tc, 1);
	part_service_jail();
	part_service_jail_stale(locate(tc,
	    "../../../usr.sbin/arcana-agent/arcana-agent", "arcana-agent",
	    "/usr/local/sbin/arcana-agent"));
}
ATF_TC_CLEANUP(pwa_service_jail, tc)
{

	browser_stop();
}

/*
 * Keys typed as a hand types them, into what has the focus.
 */
static void
keys(const char *text)
{
	ucl_object_t	*b, *src, *acts, *a;
	char		*body, c[2];
	const char	*v;
	int		 down;

	acts = ucl_object_typed_new(UCL_ARRAY);
	for (; *text != '\0'; text++) {
		c[0] = *text;
		c[1] = '\0';
		/* WebDriver's Tab, Enter and Escape. */
		v = *text == '\t' ? "\xee\x80\x84" :
		    *text == '\r' ? "\xee\x80\x87" :
		    *text == '\033' ? "\xee\x80\x8c" : c;
		for (down = 1; down >= 0; down--) {
			a = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(a, ucl_object_fromstring(down ?
			    "keyDown" : "keyUp"), "type", 0, false);
			ucl_object_insert_key(a, ucl_object_fromstring(v),
			    "value", 0, false);
			ucl_array_append(acts, a);
		}
	}
	src = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(src, ucl_object_fromstring("key"), "type", 0,
	    false);
	ucl_object_insert_key(src, ucl_object_fromstring("keyboard"), "id", 0,
	    false);
	ucl_object_insert_key(src, acts, "actions", 0, false);
	b = ucl_object_typed_new(UCL_OBJECT);
	a = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(a, src);
	ucl_object_insert_key(b, a, "actions", 0, false);
	body = (char *)ucl_object_emit(b, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(b);
	ucl_object_unref(wd("POST", "/session/actions", body));
	free(body);
}

ATF_TC_WITH_CLEANUP(pwa_rail_keys);
ATF_TC_HEAD(pwa_rail_keys, tc)
{

	atf_tc_set_md_var(tc, "descr", "Tab and activate Fleet destinations "
	    "with Enter and Space");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_rail_keys, tc)
{
	ucl_object_t	*v;
	int		 i;

	prologue(tc, 0);
	run("document.querySelector('.rail-head [data-act=add-server]')"
	    ".focus()");
	keys("\t");
	ATF_REQUIRE(js_true("document.activeElement.dataset.act === "
	    "'select-fleet'"));
	keys("\t");
	ATF_REQUIRE(js_true("document.activeElement.dataset.act === "
	    "'select-devices'"));
	keys("\r");
	wait_js("location.hash === '#/devices' && document.activeElement"
	    ".getAttribute('aria-current') === 'page'", 5);
	keys("\t");
	ATF_REQUIRE(js_true("document.activeElement.dataset.act === "
	    "'select-network'"));
	keys(" ");
	wait_js("location.hash.startsWith('#/network') && document."
	    "activeElement.getAttribute('aria-current') === 'page'", 5);

	/* The closed drawer's controls are outside the tab order. */
	phone(true);
	run("document.querySelector('button.burger').focus()");
	for (i = 0; i < 40; i++) {
		keys("\t");
		ATF_CHECK_MSG(!js_true("document.activeElement.closest("
		    "'aside.rail')"), "Tab reached the closed Fleet drawer");
		if (js_true("document.activeElement.matches('button.burger')"))
			break;
	}
	ATF_REQUIRE(i < 40);

	/* A key opens the drawer and puts focus inside. Escape returns it. */
	keys("\r");
	wait_js("document.querySelector('aside.rail.open')", 5);
	ATF_CHECK_MSG(js_true("document.activeElement.matches('aside.rail "
	    "button[data-act=select-fleet]')"), "opening left focus outside");
	ATF_CHECK(js_true("document.querySelector('button.burger')."
	    "getAttribute('aria-expanded') === 'true'"));
	keys("\033");
	ATF_CHECK_MSG(js_true("!document.querySelector('aside.rail.open') && "
	    "document.activeElement.matches('button.burger')"),
	    "Escape did not close the Fleet drawer and return focus");
	ATF_REQUIRE(js_true("document.activeElement.getAttribute("
	    "'aria-expanded') === 'false'"));

	/* Selection still closes the drawer and continues at the page. */
	v = wd("POST", "/session/goog/cdp/execute",
	    "{\"cmd\":\"Emulation.setEmulatedMedia\",\"params\":{\"features\":["
	    "{\"name\":\"prefers-reduced-motion\",\"value\":\"reduce\"}]}}");
	if (v != NULL)
		ucl_object_unref(v);
	ATF_REQUIRE(js_true("matchMedia('(prefers-reduced-motion: reduce)')"
	    ".matches"));
	keys("\r");
	wait_js("document.activeElement.matches('aside.rail.open "
	    "button[data-act=select-fleet]')", 5);
	keys("\t");
	ATF_REQUIRE(js_true("document.activeElement.dataset.act === "
	    "'select-devices'"));
	keys(" ");
	wait_js("location.hash === '#/devices' && document.querySelector("
	    "'aside.rail button[aria-current=page][data-act=select-devices]')"
	    "?.getClientRects().length === 0 && document.activeElement"
	    ".matches('main.stage') && document.activeElement"
	    ".getClientRects().length > 0", 5);
}
ATF_TC_CLEANUP(pwa_rail_keys, tc)
{

	browser_stop();
}

/* What the terminal shows, its rows' text. */
#define	TERM_TEXT	"(document.querySelector('.termbox .xterm-rows') || " \
			"{}).textContent"
#define	TERM_ROWS	"document.querySelectorAll('.termbox .xterm-rows > " \
			"div').length"

/*
 * A host's Terminal tab: Connect, the host's login (the agent's
 * stand-in) asks, a name and a password typed into xterm.js, echo
 * hello seen, the terminal made smaller and stty size telling its new
 * height, Disconnect, and the session in the audit trail.
 */
static void
part_terminal(void)
{
	FILE	*fp;
	char	 expr[512], line[4096];
	bool	 opened, closed;
	int	 rows;

	host_open("lab");
	host_tab("terminal");
	wait_js("document.querySelector('.termwrap[data-keep]') && "
	    "document.querySelector('#term-jail option[value=\"\"]')", 10);
	/* The host's running jails to pick from, once its list is in. */
	wait_js("document.querySelector('#term-jail option[value=gw]')", 20);
	click_when("#term-open", 10);
	wait_js("document.querySelector('.termwrap').dataset.state === 'open'",
	    20);
	wait_js(TERM_TEXT ".includes('login:')", 20);
	ATF_CHECK(js_true("document.activeElement && document.activeElement"
	    ".classList.contains('xterm-helper-textarea')"));
	keys("tester\r");
	wait_js(TERM_TEXT ".includes('Password:')", 20);
	keys("secret\r");
	wait_js(TERM_TEXT ".includes('tester$')", 20);
	keys("echo he''llo\r");
	wait_js(TERM_TEXT ".includes('hello')", 20);
	shot("terminal");
	/* Smaller: fitted, and the host told. */
	rows = (int)js_num(TERM_ROWS);
	run("document.querySelector('.termbox').style.height = '160px'");
	snprintf(expr, sizeof(expr), TERM_ROWS " > 0 && " TERM_ROWS " < %d",
	    rows);
	wait_js(expr, 10);
	rows = (int)js_num(TERM_ROWS);
	run("document.querySelector('.termbox textarea').focus()");
	keys("clear; stty size\r");
	snprintf(expr, sizeof(expr), "new RegExp('(^|\\\\s)%d \\\\d+')"
	    ".test(" TERM_TEXT ")", rows);
	wait_js(expr, 20);
	/* Disconnect: hung up, said. */
	click_when("#term-close", 10);
	wait_js("document.querySelector('.termwrap').dataset.state === 'ended'"
	    " && document.querySelector('.termstat').textContent.includes("
	    "'Disconnected')", 10);
	/* The audit trail has it, opened and closed with its bytes. */
	opened = closed = false;
	for (int i = 0; i < 100 && !closed; i++) {
		if ((fp = fopen("data/sdwan-audit.jsonl", "r")) != NULL) {
			while (fgets(line, sizeof(line), fp) != NULL) {
				if (strstr(line, "\"terminal-opened\"") != NULL &&
				    strstr(line, "host lab (") != NULL)
					opened = true;
				if (strstr(line, "\"terminal-closed\"") != NULL &&
				    strstr(line, " bytes typed, ") != NULL &&
				    strstr(line, "the page closed it") != NULL)
					closed = true;
			}
			fclose(fp);
		}
		usleep(100000);
	}
	ATF_CHECK(opened);
	ATF_CHECK(closed);
	/* Another tab hangs up what is left; back, it is not connected. */
	host_tab("summary");
	host_tab("terminal");
	wait_js("document.querySelector('.termwrap').dataset.state === 'idle'",
	    10);
}

ATF_TC_WITH_CLEANUP(pwa_terminal);
ATF_TC_HEAD(pwa_terminal, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host's Terminal tab: login asked in xterm.js, a name and a password typed, echo seen, a smaller terminal told to the host, Disconnect, the audit trail's rows");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_terminal, tc)
{

	prologue(tc, 1);
	part_terminal();
}
ATF_TC_CLEANUP(pwa_terminal, tc)
{

	browser_stop();
}

/*
 * A mapped login from the Terminal tab: the host's admin maps itself
 * to alice by the tab's form (under its warning); before Connect the
 * tab says whom it will be logged in as; Connect logs alice in, no
 * password, confirmed by the host; the password prompt turned off by
 * the switch and the mapping removed, the tab says there is no way in
 * and Connect is off.
 */
static void
part_terminal_mapped(void)
{
	char	expr[1024];

	put("passwd", "alice:$6$x:1001:1001::0:0:Alice:/home/alice:/bin/sh\n");
	put("terminal-users", "host alice admin\n");
	ATF_REQUIRE(chmod("terminal-users", 0600) == 0);
	host_open("lab");
	host_tab("terminal");
	wait_js("document.querySelector('#term-maps-warn') && document."
	    "querySelector('#term-maps-warn').textContent.includes('full "
	    "rights')", 20);
	ATF_CHECK(js_true("!document.querySelector('#term-as')"));
	run("const f = document.querySelector('form[data-form=term-map]'); "
	    "f.user.value = 'admin'; f.account.value = 'alice'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('#term-as') && document.querySelector("
	    "'#term-as').textContent.includes('You will be logged in as "
	    "alice')", 20);
	shot("terminal-mapped");
	click_when("#term-open", 10);
	wait_js(TERM_TEXT ".includes('logged in as alice')", 20);
	wait_js("document.querySelector('.termstat').textContent.includes("
	    "'confirmed by the host')", 20);
	run("document.querySelector('.termbox textarea').focus()");
	keys("echo he''llo\r");
	wait_js(TERM_TEXT ".includes('hello')", 20);
	click_when("#term-close", 10);
	wait_js("document.querySelector('.termwrap').dataset.state === 'ended'",
	    10);
	/* The mapping taken out elsewhere, behind the tab's back: the
	 * tab, stale, turns the password prompt off, which brings back
	 * nothing (the switch is written by its own path, and the host's
	 * ETag the tab read refuses it); the tab reads the host again and
	 * the switch saved then. */
	snprintf(expr, sizeof(expr), "window.unmapped = false; let tag; "
	    "fetch('/restconf/data/arcana-console:hosts').then(r => { tag = "
	    "r.headers.get('ETag'); return r.json(); }).then(j => fetch("
	    "'/restconf/data/arcana-console:hosts/host=' + "
	    "j['arcana-console:hosts'].host.find(h => h.name === 'lab').id + "
	    "'/terminal-login=.,admin', { method: 'DELETE', headers: { "
	    "'X-Arcana': '1', 'If-Match': tag } })).then(r => { "
	    "window.unmapped = r.ok; });");
	run(expr);
	wait_js("window.unmapped", 10);
	ATF_CHECK(js_true("document.querySelector('button[data-act="
	    "term-unmap]') !== null"));
	run("const f = document.querySelector('form[data-form=term-switch]'); "
	    "f.prompt.value = 'never'; f.requestSubmit();");
	wait_js("!document.querySelector('button[data-act=term-unmap]')", 20);
	ATF_CHECK_MSG(host_has("! grep -q '\"account\": *\"alice\"' "
	    "data/servers.json"), "the stale tab brought the mapping back");
	run("const f = document.querySelector('form[data-form=term-switch]'); "
	    "f.prompt.value = 'never'; f.requestSubmit();");
	wait_js("document.querySelector('#term-switch') && document."
	    "querySelector('#term-switch').value === 'never'", 20);
	ATF_CHECK_MSG(host_has("grep -q '\"terminal_never\": *true' "
	    "data/servers.json"), "the switch is not kept");
	/* No password prompt and no mapping: no way in. */
	wait_js("document.querySelector('#term-as') && document.querySelector("
	    "'#term-as').textContent.includes('allows no password prompt') "
	    "&& document.querySelector('#term-open').disabled", 20);
}

ATF_TC_WITH_CLEANUP(pwa_terminal_mapped);
ATF_TC_HEAD(pwa_terminal_mapped, tc)
{

	atf_tc_set_md_var(tc, "descr", "A mapped login: mapped by the Terminal tab's form under its warning, 'you will be logged in as' before Connect, alice logged in without a password and confirmed, the prompt switched off and the mapping removed leaving no way in");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_terminal_mapped, tc)
{

	prologue(tc, 1);
	part_terminal_mapped();
}
ATF_TC_CLEANUP(pwa_terminal_mapped, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_address_job);
ATF_TC_HEAD(pwa_address_job, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail's address added by its form as a job, and taken out, found in its file");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_address_job, tc)
{

	prologue(tc, 1);
	part_address_job();
}
ATF_TC_CLEANUP(pwa_address_job, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_if_forms);
ATF_TC_HEAD(pwa_if_forms, tc)
{

	atf_tc_set_md_var(tc, "descr", "A VLAN and a gif tunnel made by the interface form, a netgraph node by mkpeer, each found in what the host was told");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_if_forms, tc)
{

	prologue(tc, 1);
	part_if_forms();
}
ATF_TC_CLEANUP(pwa_if_forms, tc)
{

	browser_stop();
}

/*
 * The console's own host forms: a host enrolled (a token made, the
 * command to run shown); a host added at an address nothing answers,
 * told the right one by its page's form, then reached.
 */
static void
part_console_forms(void)
{
	const char	*id;
	ucl_object_t	*v;
	char		 path[256], script[1024];

	run("document.querySelector('button[data-act=add-server]').click()");
	wait_js("document.querySelector('form[data-form=add-server] a[data-act="
	    "enrol]')", 5);
	run("document.querySelector('form[data-form=add-server] a[data-act="
	    "enrol]').click()");
	wait_js("document.querySelector('form[data-form=enrol-host]')", 5);
	v = wd("POST", "/session/element", "{\"using\":\"css selector\","
	    "\"value\":\".modal:has(form[data-form=enrol-host])\"}");
	ATF_REQUIRE(v != NULL);
	id = ucl_object_tostring(ucl_object_lookup(v,
	    "element-6066-11e4-a52e-4f735466cecf"));
	ATF_REQUIRE(id != NULL);
	snprintf(path, sizeof(path), "/session/element/%s/computedlabel", id);
	ucl_object_unref(v);
	v = wd("GET", path, NULL);
	ATF_REQUIRE(v != NULL && ucl_object_type(v) == UCL_STRING);
	ATF_CHECK_STREQ("Enrol a host", ucl_object_tostring(v));
	ucl_object_unref(v);
	run("const f = document.querySelector('form[data-form=enrol-host]'); "
	    "f.name.value = 'edge9'; f.host.value = 'edge9.example.invalid'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=enrol-host] pre') && "
	    "document.querySelector('form[data-form=enrol-host] pre')"
	    ".textContent.includes('arcana-enrol')", 10);
	/* One token, the CA's fingerprint in it: no -f beside it. */
	wait_js("/^arcana-enrol -s \\S+ arce1_[A-Za-z0-9_-]{86}$/.test("
	    "document.querySelector('form[data-form=enrol-host] pre')"
	    ".textContent) && document.querySelector('form[data-form="
	    "enrol-host]').textContent.includes('SHA-256 of the console')", 5);
	run("document.querySelector('.modal button[data-act=close]').click()");
	wait_js("!document.querySelector('.modal')", 5);

	ATF_REQUIRE(symlink("jgd.sock", "jgd3.sock") == 0);
	run("document.querySelector('button[data-act=add-server]').click()");
	wait_js("document.querySelector('form[data-form=add-server]')", 5);
	/* Over TCP, where nothing listens: a socket would be the
	 * console's own host, whose address is not offered. */
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=add-server]'); f.name.value = 'far'; f.uri.value "
	    "= 'tcp://127.0.0.1:%d'; f.requestSubmit();", free_port());
	run(script);
	wait_js("document.querySelector('.hostbar[data-server=far]') && "
	    "document.querySelector('form[data-form=server-uri]')", 30);
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=server-uri]'); f.uri.value = 'unix:%s/jgd3.sock'; "
	    "f.requestSubmit();", cwd);
	run(script);
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('reaches it at the new address'))", 15);
	wait_js("!document.querySelector('form[data-form=server-uri]')", 30);
	ATF_CHECK_MSG(host_has("grep -q 'jgd3.sock' data/hosts.json 2>/dev/null "
	    "|| grep -rqs 'jgd3.sock' data"), "the new address is not kept");
}

/*
 * mac_do's programs (security.mac.do.exec_paths, a dotted name the
 * commit keys a sysctl by), where the kernel has mac_do: saved by
 * their form, kept in sysctl.conf and set.
 */
static void
part_macdo_paths(void)
{

	host_tabs();
	run("document.querySelector('button.tab[data-arg=security]').click()");
	wait_js("document.getElementById('macdo') && !document.querySelector("
	    "'#macdo ~ .loader')", 20);
	if (!js_true("!!document.querySelector('form[data-form=md-paths]')")) {
		printf("no mac_do in this kernel: its programs not tried\n");
		return;
	}
	run("const f = document.querySelector('form[data-form=md-paths]'); "
	    "f.paths.value = '/usr/bin/mdo:/usr/local/bin/lab-tool'; "
	    "f.requestSubmit();");
	ATF_CHECK_MSG(host_has("grep -q '^security.mac.do.exec_paths=/usr/bin/"
	    "mdo:/usr/local/bin/lab-tool$' sysctl.conf && grep -q 'sysctl "
	    "security.mac.do.exec_paths=/usr/bin/mdo:/usr/local/bin/lab-tool' "
	    "kld.log"), "mac_do's programs are not kept and set");
	wait_js("[...document.querySelectorAll('p.note')].some(p => "
	    "p.textContent.includes('Saved'))", 20);
}

/*
 * Packages ticked for an upgrade, many of them (a host behind on many):
 * their names more than a confirmation's value holds, yet every one
 * is in the upgrade that is confirmed.
 */
static void
part_pkg_selected(void)
{

	run("document.querySelector('button.tab[data-arg=packages]').click()");
	click_when("button[data-act=pkg-mode][data-arg='1']", 20);
	wait_js("document.querySelector('form[data-form=packages] input"
	    "[name=\"p:aria2\"]') && document.querySelector('button[value=go]:"
	    "not([disabled])')", 20);
	/* Forty more, ticked with aria2, sent at once. */
	run("const f = document.querySelector('form[data-form=packages]'); "
	    "f.querySelector('input[name=\"p:aria2\"]').checked = true; "
	    "for (let i = 0; i < 40; i++) { const c = document.createElement("
	    "'input'); c.type = 'checkbox'; c.name = 'p:lab-package-' + "
	    "String(i).padStart(2, '0') + '-of-a-long-name'; c.checked = true; "
	    "c.hidden = true; f.appendChild(c); } "
	    "f.requestSubmit(f.querySelector('button[value=go]'));");
	wait_js("document.querySelector('form[data-form=confirm]') && document."
	    "querySelector('.modal').textContent.includes('selected')", 10);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^upgrade -y .*aria2.*"
	    "lab-package-39-of-a-long-name' pkg.log"), "the upgrade is not of "
	    "every package ticked");
	dock_closed();
}

/*
 * Vulnerable packages: the database never fetched is said, with the
 * button that fetches it (pkg audit -F, a job); pressed, the job runs
 * on the host, and the list read again has pimd first, marked, with
 * its CVE; aria2 not.
 */
static void
part_pkg_vulnerable(void)
{

	run("document.querySelector('button.tab[data-arg=packages]').click()");
	wait_js("document.querySelector('.notice.pkg-audit button[data-act="
	    "pkg-audit-fetch]') && document.querySelector('table."
	    "pkg-installed tbody tr')", 20);
	ATF_CHECK(js_true("!document.querySelector('.pkg-vuln') && document."
	    "querySelector('.notice.pkg-audit').textContent.includes('not "
	    "fetched')"));
	ATF_CHECK(system("test ! -e vulndb") == 0);
	run("document.querySelector('.notice.pkg-audit button[data-act="
	    "pkg-audit-fetch]').click()");
	queued_run();
	ATF_CHECK_MSG(host_has("grep -q '^audit -F$' pkg.log && test -e "
	    "vulndb"), "pkg audit -F was not run on the host");
	wait_js("(() => { const r = document.querySelector('table."
	    "pkg-installed tbody tr'); return !!r && r.classList.contains("
	    "'vulnerable') && r.textContent.includes('pimd') && r."
	    "querySelector('.pkg-vuln-ids')?.textContent === 'CVE-2026-0001';"
	    " })()", 20);
	ATF_CHECK(js_true("[...document.querySelectorAll('table.pkg-installed "
	    "tbody tr')].find(r => r.textContent.includes('aria2'))?.classList"
	    ".contains('vulnerable') === false && !document.querySelector("
	    "'.notice.pkg-audit button[data-act=pkg-audit-fetch]')"));
	shot("pkg-vulnerable");
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_vulnerable);
ATF_TC_HEAD(pwa_pkg_vulnerable, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Packages tab: the vulnerability database not fetched said, fetched by its button (pkg audit -F on the host), then the vulnerable package first with its CVE");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pkg_vulnerable, tc)
{

	prologue(tc, 1);
	part_pkg_vulnerable();
}
ATF_TC_CLEANUP(pwa_pkg_vulnerable, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_feedback);
ATF_TC_HEAD(pwa_pkg_feedback, tc)
{

	atf_tc_set_md_var(tc, "descr", "Package checks keep the last result "
	    "while pending or failed and drop superseded replies");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pkg_feedback, tc)
{

	prologue(tc, 1);
	host_tab("packages");
	wait_js("document.querySelector('table.pkg-installed tbody tr')", 20);
	/* Hold only package checks, then answer with the console's wire
	 * format. Each request still has its ordinary activity entry. */
	run("window.pkgReads = []; const send = WebSocket.prototype.send; "
	    "WebSocket.prototype.send = function (text) { "
	    "if (this.url.endsWith('/api/stream')) { const m = JSON.parse(text); "
	    "if (m.path === 'arcana-packages:packages/refresh') { "
	    "pkgReads.push({ws:this,id:m.id}); return; } } "
	    "return send.call(this, text); }; "
	    "window.pkgReply = (i, status, reply) => { "
	    "const r = pkgReads[i]; r.ws.dispatchEvent(new MessageEvent("
	    "'message', {data: JSON.stringify({id:r.id,status,reply})})); }; "
	    "window.pkgRows = {'arcana-packages:output': {package: [{"
	    "name:'lab-package',installed:'1',available:'2'}]}}; "
	    "window.pkgEmpty = {'arcana-packages:output': {}}; "
	    "window.pkgChecking = () => document.querySelector("
	    "'button[data-act=pkg-check][disabled]')?.textContent"
	    ".includes('Checking'); "
	    "window.pkgText = () => document.querySelector('main.stage')"
	    ".textContent;");

	click_when("button[data-act=pkg-mode][data-arg='1']", 5);
	wait_js("pkgReads.length === 1 && pkgChecking()", 5);
	run("pkgReply(0, 200, pkgRows)");
	wait_js("pkgText().includes('lab-package') && !pkgChecking()", 5);
	run("const f = document.querySelector('input[data-input=filter]'); "
	    "f.value = 'no matching package'; f.dispatchEvent(new Event("
	    "'input', {bubbles:true}));");
	wait_js("pkgText().includes('No package upgrades match the filter.')",
	    5);
	run("const f = document.querySelector('input[data-input=filter]'); "
	    "f.value = ''; f.dispatchEvent(new Event('input', {bubbles:true}));");
	click_when("button[data-act=pkg-check]", 5);
	wait_js("pkgReads.length === 2 && pkgChecking() && "
	    "pkgText().includes('lab-package') && pkgText().includes("
	    "'Checking for package upgrades')", 5);
	run("pkgReply(1, 500, {error:{message:'lab repository unavailable'}})");
	wait_js("!pkgChecking() && pkgText().includes('lab-package') && "
	    "pkgText().includes('lab repository unavailable') && "
	    "!pkgText().includes('Everything is up to date.')", 5);

	click_when("button[data-act=pkg-check]", 5);
	wait_js("pkgReads.length === 3 && pkgChecking() && "
	    "!pkgText().includes('lab repository unavailable')", 5);
	click_when("button[data-act=refresh]", 5);
	wait_js("pkgReads.length === 4", 5);
	run("pkgReply(2, 500, {error:{message:'old OSVERSION error'}})");
	ATF_CHECK(js_true("pkgChecking() && !document.querySelector('.modal') "
	    "&& !pkgText().includes('old OSVERSION error')"));
	run("pkgReply(3, 200, pkgEmpty)");
	wait_js("!pkgChecking() && !pkgText().includes('lab-package') && "
	    "pkgText().includes('Everything is up to date.')", 5);

	click_when("button[data-act=pkg-check]", 5);
	wait_js("pkgReads.length === 5 && pkgChecking() && "
	    "!pkgText().includes('Everything is up to date.')", 5);
	click_when("button[data-act=refresh]", 5);
	wait_js("pkgReads.length === 6", 5);
	run("pkgReply(5, 200, pkgEmpty); pkgReply(4, 200, pkgRows)");
	wait_js("!pkgChecking() && !pkgText().includes('lab-package') && "
	    "pkgText().includes('Everything is up to date.')", 5);
}
ATF_TC_CLEANUP(pwa_pkg_feedback, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_busy_scope);
ATF_TC_HEAD(pwa_pkg_busy_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "A direct package upgrade only blocks "
	    "its own target and a missing host does not block future work");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pkg_busy_scope, tc)
{

	prologue(tc, 2);
	host_tab("packages");
	click_when("button[data-act=pkg-mode][data-arg='1']", 10);
	click_when("button[data-act=queue].on", 10);
	/* Hold the direct submission until its host has been removed. */
	run("window.pkgDryRuns = 0; const send = window.fetch; "
	    "const reply = (status, body) => new Response(JSON.stringify(body), "
	    "{status,headers:{'Content-Type':'application/yang-data+json'}}); "
	    "window.fetch = function(u, o) { const s = String(u); "
	    "if (s.endsWith('/arcana-jobs:submit')) { "
	    "window.pkgSubmitHost = s.match(/host=([^/]+)/)[1]; "
	    "return new Promise(resolve => { window.pkgSubmitFail = () => "
	    "resolve(reply(404, {'ietf-restconf:errors':{error:[{ "
	    "'error-tag':'data-missing','error-message':'test host gone' "
	    "}]}})); }); } "
	    "if (s.endsWith('/arcana-packages:packages/upgrade')) { "
	    "pkgDryRuns++; return Promise.resolve(reply(200, "
	    "{'arcana-packages:output':{upgraded:1}})); } "
	    "return send.call(this, u, o); };");
	click_when("form[data-form=packages] button[value=go]", 20);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("window.pkgSubmitFail && document.querySelector('form"
	    "[data-form=packages] button[value=go][disabled]')", 10);

	host_open("lab2");
	host_tab("packages");
	click_when("form[data-form=packages] button[value=dry]", 20);
	wait_js("window.pkgDryRuns === 1 && document.querySelector('main.stage')"
	    ".textContent.includes('1 package would be upgraded')", 10);

	click_when("button[data-act=select-devices]", 5);
	run("document.querySelector('button[data-act=delete-server][data-arg='"
	    " + CSS.escape(pkgSubmitHost) + ']').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("!document.querySelector('button[data-act=delete-server]"
	    "[data-arg=' + CSS.escape(pkgSubmitHost) + ']')", 10);
	run("pkgSubmitFail(); document.querySelector('.dock:not(.open) > "
	    "header')?.click()");
	wait_js("[...document.querySelectorAll('.ops .op.o-failed')].some(o => "
	    "o.querySelector('.t')?.textContent.includes('pkg upgrade'))", 10);
	dock_closed();

	host_open("lab2");
	host_tab("packages");
	click_when("form[data-form=packages] button[value=dry]", 20);
	wait_js("window.pkgDryRuns === 2", 10);
}
ATF_TC_CLEANUP(pwa_pkg_busy_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_selected);
ATF_TC_HEAD(pwa_pkg_selected, tc)
{

	atf_tc_set_md_var(tc, "descr", "Many packages ticked for an upgrade, more than a confirmation's value holds: every one upgraded");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pkg_selected, tc)
{

	prologue(tc, 1);
	part_pkg_selected();
}
ATF_TC_CLEANUP(pwa_pkg_selected, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_macdo_paths);
ATF_TC_HEAD(pwa_macdo_paths, tc)
{

	atf_tc_set_md_var(tc, "descr", "mac_do's programs saved by their form, kept in sysctl.conf and set");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_macdo_paths, tc)
{

	prologue(tc, 1);
	part_macdo_paths();
}
ATF_TC_CLEANUP(pwa_macdo_paths, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_console_forms);
ATF_TC_HEAD(pwa_console_forms, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host enrolled by its form; a host added at a wrong address told the right one by its page's form, then reached");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_console_forms, tc)
{

	prologue(tc, 1);
	part_console_forms();
}
ATF_TC_CLEANUP(pwa_console_forms, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_aaa_forms);
ATF_TC_HEAD(pwa_aaa_forms, tc)
{

	atf_tc_set_md_var(tc, "descr", "The console's role and user forms submitted, a role of a dotted name given to a user by its box; users.json has both; the hosts' default for actions set to deny in the Roles tab and synchronized: the host's access rules say so; permit again");
	atf_tc_set_md_var(tc, "timeout", "240");
}

/*
 * The hosts' default for actions (AAA, Roles), chosen and saved, the
 * roles synchronized by the button: the host's access rules (read by
 * the recovery session) have exec-default deny and every-role; permit
 * again, and they have neither.
 */
static void
part_nacm_default(const atf_tc_t *tc)
{
	const char	*ctl;
	char		 cmd[3 * MAXPATHLEN];
	int		 i;

	ctl = locate(tc, "../../../usr.sbin/arcanactl/arcanactl", "arcanactl",
	    "/usr/local/sbin/arcanactl");
	run("document.querySelector('button[data-act=aaa-tab][data-arg=roles]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=settings-nacm] "
	    "select[name=nacm_exec_default]')", 10);
	for (i = 0; i < 2; i++) {
		snprintf(cmd, sizeof(cmd), "const f = document.querySelector("
		    "'form[data-form=settings-nacm]'); f.nacm_exec_default."
		    "value = '%s'; f.requestSubmit();", i == 0 ? "deny" :
		    "permit");
		run(cmd);
		/* permit, the default, kept as no override. */
		ATF_CHECK_MSG(host_has(i == 0 ? "grep -q "
		    "'\"nacm_exec_default\": *\"deny\"' data/settings.json" :
		    "! grep -q '\"nacm_exec_default\": *\"deny\"' "
		    "data/settings.json"), "the default is not kept");
		wait_js("document.querySelector('button[data-act=roles-sync]"
		    ":not([disabled])')", 10);
		run("document.querySelector('button[data-act=roles-sync]')"
		    ".click()");
		snprintf(cmd, sizeof(cmd), "%s -c unix:%s/jgd.sock get nacm | "
		    "grep -q '\"exec-default\": *\"%s\"'", ctl, cwd, i == 0 ?
		    "deny" : "permit");
		ATF_CHECK_MSG(host_has(cmd), "the host's rules do not say %s",
		    i == 0 ? "deny" : "permit");
		snprintf(cmd, sizeof(cmd), "%s -c unix:%s/jgd.sock get nacm | "
		    "grep -q every-role", ctl, cwd);
		ATF_CHECK_MSG(i == 0 ? host_has(cmd) : system(cmd) != 0,
		    "every-role %s", i == 0 ? "missing" : "left");
	}
}

ATF_TC_BODY(pwa_aaa_forms, tc)
{

	prologue(tc, 1);
	part_aaa_forms();
	part_nacm_default(tc);
}
ATF_TC_CLEANUP(pwa_aaa_forms, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_l2_forms);
ATF_TC_HEAD(pwa_l2_forms, tc)
{

	atf_tc_set_md_var(tc, "descr", "A bridge's member, options and static address, a firewall table and an ipfw object, each submitted and found on the host");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_l2_forms, tc)
{

	prologue(tc, 1);
	part_l2_forms();
}
ATF_TC_CLEANUP(pwa_l2_forms, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_netstore_forms);
ATF_TC_HEAD(pwa_netstore_forms, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Storage page's NFS server settings, a ZFS share, ctl.conf and hast.conf, each submitted and found on the host");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_netstore_forms, tc)
{

	prologue(tc, 2);
	part_netstore_forms();
}
ATF_TC_CLEANUP(pwa_netstore_forms, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_feeds);
ATF_TC_HEAD(pwa_feeds, tc)
{

	atf_tc_set_md_var(tc, "descr", "Threat feeds: a preset used on the Network section's tab, its source and terms shown, fetched and sent to the host, its tables sorted and filtered; its ipfw table on the host's Firewall page with a rule offered in Silent drop's add form, kept or not as any");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_feeds, tc)
{
	char	script[512];
	int	port;

	port = feeds_server(tc);
	prologue(tc, 1);
	/* The stand-in source is on loopback: let through by Settings. */
	run("window.unset = false; fetch('/restconf/data/arcana-console:"
	    "settings', { method: 'PATCH', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:settings': { "
	    "'feeds-allow-private': '127.0.0.1/32' } }) }).then(r => { "
	    "window.unset = r.ok; });");
	wait_js("window.unset", 10);
	run("document.querySelector('button[data-act=select-network]').click()");
	click_when(".netsect button.tab[data-arg=feeds]", 20);
	wait_js("document.querySelector('table.feed-presets button[data-act="
	    "fd-preset][data-arg=spamhaus-drop-v4]')", 20);
	/* The facility named; the presets each with its source and terms. */
	ATF_CHECK(js_true("document.querySelector('.rt-note').textContent"
	    ".includes('ipfw(8) tables')"));
	ATF_CHECK(js_true("[...document.querySelectorAll('table.feed-presets "
	    "tbody tr')].length === 7 && document.querySelector('table."
	    "feed-presets a[href=\"https://www.spamhaus.org/drop/terms/\"]')"));
	ATF_CHECK(js_true("document.querySelector('table.feeds tr.empty-row')"));
	shot("7q-feeds-presets");
	/* Sorted by a column, filtered by what is typed. */
	run("document.querySelector('table.feed-presets th.sortable').click()");
	wait_js("document.querySelector('table.feed-presets th.sortable.asc')",
	    10);
	run("const i = document.querySelector('input[data-input=fd-filter]'); "
	    "i.value = 'Botnet'; i.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelectorAll('table.feed-presets tbody tr')."
	    "length === 1", 10);
	run("const i = document.querySelector('input[data-input=fd-filter]'); "
	    "i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true "
	    "}));");
	wait_js("document.querySelectorAll('table.feed-presets tbody tr')."
	    "length === 7", 10);
	/* Used: its form, the source the fixture's, the host chosen. */
	run("document.querySelector('button[data-act=fd-preset][data-arg="
	    "spamhaus-drop-v4]').click()");
	wait_js("document.querySelector('form[data-form=feed]')", 10);
	ATF_CHECK(js_true("document.querySelector('form[data-form=feed]')."
	    "textContent.includes('Terms:')"));
	snprintf(script, sizeof(script), "const f = document.querySelector("
	    "'form[data-form=feed]'); f.url.value = 'http://127.0.0.1:%d/"
	    "drop_v4.json'; f.querySelector('input[name^=host_]').checked = "
	    "true; f.requestSubmit();", port);
	run(script);
	wait_js("[...document.querySelectorAll('table.feeds tbody tr')].some("
	    "r => r.textContent.includes('Spamhaus DROP (IPv4)') && r."
	    "querySelector('.chip').textContent === 'ok')", 60);
	run("document.querySelector('table.feeds tr[data-act=fd-open]')"
	    ".click()");
	wait_js("[...document.querySelectorAll('section.feed-detail table."
	    "net tbody tr')].some(r => r.textContent.includes('lab') && r."
	    "textContent.includes('feed_spamhaus_drop_v4'))", 30);
	ATF_CHECK(js_true("document.querySelector('section.feed-detail')."
	    "textContent.includes('1.10.16.0/20')"));
	shot("7q-feeds-detail");
	ATF_CHECK(access("feeds/feed_spamhaus_drop_v4", F_OK) == 0);

	/* The host's Firewall page: the feed's table, marked, and its rule
	 * offered where the incoming drops are. */
	ATF_REQUIRE(system("printf -- '--- table(feed_spamhaus_drop_v4), "
	    "set(0) ---\\n kindex: 2, type: addr\\n items: 4, size: 0\\n' > "
	    "tables.extra") == 0);
	host_open("lab");
	click_when("button.tab[data-arg=firewall]", 10);
	wait_js("document.querySelector('.fwrail li[data-act=fw-sect]"
	    "[data-arg=\"-4\"]')", 20);
	run("document.querySelector('.fwrail li[data-act=fw-sect][data-arg="
	    "\"-4\"]').click()");
	wait_js("[...document.querySelectorAll('section.fwtable h4')].some(h => "
	    "h.textContent.includes('feed_spamhaus_drop_v4') && h.textContent."
	    "includes('feed spamhaus-drop-v4') && h.querySelector('button["
	    "data-act=fw-feed-rule]') && !h.querySelector('button[data-act="
	    "fw-table-destroy]'))", 20);
	shot("7q-feeds-firewall-table");
	run("document.querySelector('button[data-act=fw-feed-rule]').click()");
	wait_js("document.querySelector('form[data-form=fw-add] input[name="
	    "rule]') && document.querySelector('form[data-form=fw-add] input["
	    "name=rule]').value === 'deny ip from table(feed_spamhaus_drop_v4) "
	    "to any in'", 20);
	ATF_CHECK(js_true("document.querySelector('form[data-form=fw-add] "
	    "input[name=num]').value.startsWith('91')"));
	shot("7q-feeds-offered-rule");
	/* Nothing was added by itself: the rule is the admin's to keep. */
	ATF_CHECK(system("grep -q 'table(feed_spamhaus_drop_v4)' ipfw.log "
	    "ipfw.rules") != 0);
}
ATF_TC_CLEANUP(pwa_feeds, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_nettab_kinds);
ATF_TC_HEAD(pwa_nettab_kinds, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network tab: monitors, routes, sockets, labels, neighbours, multicast, CARP, span and nexthop groups");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_nettab_kinds, tc)
{

	prologue(tc, 1);
	part_nettab_kinds();
}
ATF_TC_CLEANUP(pwa_nettab_kinds, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_routes_selection);
ATF_TC_HEAD(pwa_routes_selection, tc)
{

	atf_tc_set_md_var(tc, "descr", "Route family, host search and "
	    "pagination use their own results");
}
ATF_TC_BODY(pwa_routes_selection, tc)
{

	prologue(tc, 1);
	host_tabs();
	host_tab("network");
	/* The family changes on the parts stream. Close that stream when
	 * inet is chosen, and exercise the paged HTTP fallback below. */
	run("window.rtRead = {}; window.rtHttp = []; "
	    "window.rtCell = s => [...document.querySelectorAll("
	    "'.stage table.net td')].some(c => c.textContent === s); "
	    "const send = WebSocket.prototype.send, fetch0 = window.fetch; "
	    "WebSocket.prototype.send = function(t) { "
	    "const q = typeof t === 'string' && JSON.parse(t); "
	    "const reply = data => this.dispatchEvent(new MessageEvent("
	    "'message', { data: JSON.stringify({ id: q.id, ...data }) })); "
	    "if (q.what === 'routes') { if (q.family === 'inet') "
	    "queueMicrotask(() => this.close()); "
	    "else window.rtRead[q.family] = reply; return; } "
	    "if (q.what === 'restconf' && q.path.endsWith(':network/routes')) { "
	    "queueMicrotask(() => reply({ error: 'use HTTP' })); return; } "
	    "return send.call(this, t); }; "
	    "window.fetch = (u, o) => { if (!String(u).endsWith("
	    "':network/routes')) return fetch0(u, o); "
	    "const q = JSON.parse(o.body)['arcana-network:input']; rtHttp.push(q); "
	    "const fail = q.filter === 'nomatch' || (q.offset && window.failMore); "
	    "const dest = q.filter === 'em9' ? (q.offset ? '203.0.113.1/32' : "
	    "'203.0.113.0/24') : (q.offset ? '198.51.100.9/32' : '198.51.100.0/24'); "
	    "const body = fail ? { 'ietf-restconf:errors': { error: [{ "
	    "'error-message': q.offset ? 'page read failed' : 'host search failed' "
	    "}] } } : { "
	    "'arcana-network:output': { total: q.offset ? '2' : '3', "
	    "truncated: !q.offset, "
	    "'rt-family': [{ 'address-family': 'Internet', 'rt-entry': [{ "
	    "destination: dest, 'interface-name': q.filter || 'em0' }] }] } }; "
	    "return Promise.resolve(new Response(JSON.stringify(body), { "
	    "status: fail ? 500 : 200, headers: { "
	    "'Content-Type': 'application/yang-data+json' } })); }; "
	    "window.rtSearch = s => { const f = document.querySelector("
	    "'input[data-input=filter]'); f.value = s; "
	    "f.dispatchEvent(new Event('input', { bubbles: true })); "
	    "document.querySelector('button[data-act=net-search]').click(); }; ");
	click_when("button[data-act=net-kind][data-arg=routes]", 10);
	wait_js("window.rtRead.all", 10);
	run("rtRead.all({ rows: [{ family: 'Internet', destination: 'default' }], "
	    "done: true });");
	wait_js("rtCell('default')", 10);
	click_when("button[data-act=net-family][data-arg='6']", 10);
	wait_js("window.rtRead.inet6", 10);
	run("rtRead.inet6({ rows: [{ family: 'Internet6', "
	    "destination: '2001:db8::/64' }] }); "
	    "rtRead.inet6({ error: 'IPv6 routes failed' });");
	wait_js("document.querySelector('.stage .notice.bad')?.textContent."
	    "includes('IPv6 routes failed')", 10);
	ATF_CHECK_MSG(js_true("!rtCell('default') && rtCell('2001:db8::/64')"),
	    "A failed family change showed another family's rows");
	click_when("button[data-act=net-family][data-arg='4']", 10);
	wait_js("rtCell('198.51.100.0/24') && document.querySelector("
	    "'button[data-act=net-more]')", 10);

	run("window.rtSearch('nomatch');");
	wait_js("document.querySelector('.stage .notice.bad')?.textContent."
	    "includes('host search failed')", 10);
	ATF_CHECK_MSG(js_true("!rtCell('198.51.100.0/24') && !document."
	    "querySelector('button[data-act=net-more]')"),
	    "A failed host search exposed unrelated rows or their next page");
	click_when("button[data-act=net-search-clear]", 10);
	wait_js("rtCell('198.51.100.0/24') && !document.querySelector("
	    "'.stage .notice.bad')", 10);
	click_when("button[data-act=net-more]", 10);
	wait_js("rtCell('198.51.100.9/32')", 10);
	ATF_CHECK_MSG(js_true("!document.querySelector('button[data-act=net-more]')"
	    " && document.querySelector('.routes-cut b')?.textContent === '2' && "
	    "!/More|too many/.test(document.querySelector('.routes-cut').textContent)"),
	    "The last route page showed an old count or advertised another page");

	run("window.rtSearch('em9');");
	wait_js("rtCell('203.0.113.0/24') && !rtCell('198.51.100.0/24')", 10);
	run("window.failMore = true;");
	click_when("button[data-act=net-more]", 10);
	wait_js("document.querySelector('.stage .notice.bad')?.textContent."
	    "includes('page read failed')", 10);
	ATF_CHECK_MSG(js_true("rtCell('203.0.113.0/24') && document.querySelector("
	    "'button[data-act=net-more]:enabled')"),
	    "A failed next page lost its rows or retry");
	run("window.failMore = false;");
	click_when("button[data-act=net-more]", 10);
	wait_js("rtCell('203.0.113.1/32')", 10);
	ATF_CHECK(js_true("rtCell('203.0.113.0/24') && document.querySelector("
	    "'button[data-act=net-search-clear]') && rtHttp.filter(q => "
	    "q.family === 'inet' && q.filter === 'em9' && q.offset === 1)"
	    ".length === 2"));
}
ATF_TC_CLEANUP(pwa_routes_selection, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_routes_long_search);
ATF_TC_HEAD(pwa_routes_long_search, tc)
{

	atf_tc_set_md_var(tc, "descr", "A maximum-length jail and route "
	    "search travel together on the parts stream");
}
ATF_TC_BODY(pwa_routes_long_search, tc)
{
	char	 jail[256];
	FILE	*fp;

	prologue(tc, 1);
	memset(jail, 'j', sizeof(jail) - 1);
	jail[sizeof(jail) - 1] = '\0';
	ATF_REQUIRE((fp = fopen("etc/jail.conf", "a")) != NULL);
	ATF_REQUIRE(fprintf(fp, "\n%s {\n\tvnet;\n}\n", jail) > 0);
	ATF_REQUIRE(fclose(fp) == 0);
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	ATF_REQUIRE(fprintf(fp, "%s 42 new %s/jroot\n", jail, cwd) > 0);
	ATF_REQUIRE(fclose(fp) == 0);
	host_tabs();
	host_tab("network");
	run("window.longJail = 'j'.repeat(255); window.longFilter = "
	    "'f'.repeat(128); window.routeFrames = []; "
	    "const send = WebSocket.prototype.send; "
	    "WebSocket.prototype.send = function(t) { "
	    "if (typeof t !== 'string' || !t.includes('\"what\":\"routes\"')) "
	    "return send.call(this, t); window.routeFrames.push(t); "
	    "try { const q = JSON.parse(t); queueMicrotask(() => "
	    "this.dispatchEvent(new MessageEvent('message', { data: "
	    "JSON.stringify({ id: q.id, done: true }) }))); } catch (_) {} }; ");
	wait_js("[...(document.querySelector('select[data-input=net-jail]')"
	    "?.options || [])].some(o => o.value === window.longJail)", 20);
	run("const p = document.querySelector('select[data-input=net-jail]'); "
	    "p.value = window.longJail; p.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	click_when("button[data-act=net-kind][data-arg=routes]", 10);
	wait_js("routeFrames.some(t => { const q = JSON.parse(t); "
	    "return q.jail === window.longJail && q.filter === ''; })", 10);
	run("const f = document.querySelector('input[data-input=filter]'); "
	    "f.value = window.longFilter; f.dispatchEvent(new Event('input', "
	    "{ bubbles: true })); document.querySelector("
	    "'button[data-act=net-search]').click();");
	wait_js("window.longFrame = routeFrames.find(t => t.includes("
	    "'\"filter\":\"ffff'))", 10);
	ATF_REQUIRE_MSG(js_true("(() => { const q = JSON.parse(window.longFrame); "
	    "return q.what === 'routes' && q.jail === window.longJail && "
	    "q.filter === window.longFilter && q.family === 'all' && q.fib === 0; "
	    "})()"), "Long jail search did not reach the stream intact (%d bytes)",
	    (int)js_num("window.longFrame.length"));
	/* An overlong input is refused instead of being truncated and sent. */
	run("window.beforeLong = routeFrames.length; const f = document."
	    "querySelector('input[data-input=filter]'); f.value = 'f'.repeat(129); "
	    "f.dispatchEvent(new Event('input', { bubbles: true })); "
	    "document.querySelector('button[data-act=net-search]').click();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes('Search host accepts at most 128 characters'))",
	    10);
	ATF_CHECK(js_true("routeFrames.length === window.beforeLong"));
}
ATF_TC_CLEANUP(pwa_routes_long_search, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_nettab_ifaces);
ATF_TC_HEAD(pwa_nettab_ifaces, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network tab's interfaces and routes, a task as it waits, netgraph, and jobs");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_nettab_ifaces, tc)
{

	prologue(tc, 1);
	part_nettab_ifaces();
}
ATF_TC_CLEANUP(pwa_nettab_ifaces, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_nettab_phone);
ATF_TC_HEAD(pwa_nettab_phone, tc)
{

	atf_tc_set_md_var(tc, "descr", "Every page on a phone, with its themes");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_nettab_phone, tc)
{

	prologue(tc, 1);
	part_nettab_phone();
}
ATF_TC_CLEANUP(pwa_nettab_phone, tc)
{

	browser_stop();
}

/*
 * The five-node lab of build/lab/mesh5-lab.sh (run as root first; the
 * case is skipped without it): every node a server of the console by
 * its unix socket, and the map drawn of them, as boxes, as a diagram,
 * and with one routing table picked.  Pictures for the eye more than
 * checks: the lab has several underlays, overlays and tables at once.
 */
static void
part_mesh(const atf_tc_t *tc)
{
	char	script[512];
	int	k;

	if (access("/usr/jails/arcmesh1/tmp/s.sock", R_OK | W_OK) == -1)
		atf_tc_skip("no five-node lab: run build/lab/mesh5-lab.sh up");
	prologue(tc, 0);
	for (k = 1; k <= 5; k++) {
		run("document.querySelector('button[data-act=add-server]')"
		    ".click()");
		wait_js("document.querySelector('form[data-form=add-server]')",
		    5);
		snprintf(script, sizeof(script), "const f = document."
		    "querySelector('form[data-form=add-server]'); f.name.value "
		    "= 'arcmesh%d'; f.uri.value = 'unix:/usr/jails/arcmesh%d/tmp/"
		    "s.sock'; f.requestSubmit();", k, k);
		run(script);
		snprintf(script, sizeof(script), "document.querySelector('"
		    ".hostbar[data-server=arcmesh%d]')", k);
		wait_js(script, 20);
	}
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelectorAll('svg.topo .tnode.up').length === 5",
	    60);
	wait_js("document.querySelectorAll('svg.topo .tlink.tunnel').length "
	    ">= 10 && document.querySelector('select[data-input=topo-fib]')",
	    30);
	/* And the neighbours: an AS outside, OSPF outside, iBGP and OSPF
	 * between hosts. */
	wait_js("document.querySelector('svg.topo g.tpeer.bgp .cloud') && "
	    "document.querySelector('svg.topo g.tpeer.ospf circle.glyph') && "
	    "document.querySelector('svg.topo .tlink.bgp') && document."
	    "querySelector('svg.topo .tlink.lan .ospfin')", 60);
	/* OSPF over the shared network is drawn inside its links, not as a
	 * link of its own. */
	ATF_CHECK(js_true("!document.querySelector('svg.topo .tlink.ospf')"));
	ATF_CHECK(js_true("[...document.querySelectorAll('svg.topo .tlink.bgp .lbl, svg.topo "
	    ".tlabel.bgp .lbl')].some(t => t.textContent.startsWith('iBGP AS64512'))"));
	usleep(1500000);
	click_at("button[data-act=topo-fit]");
	usleep(500000);
	shot("9-mesh-map");
	moves_measure();
	click_at("button[data-act=topo-stencil]");
	wait_js("document.querySelector('svg.topo.stencil') && document."
	    "querySelectorAll('svg.topo .tnode circle.glyph').length >= 4 && "
	    "!document.querySelector('svg.topo .tuplink')", 10);
	usleep(2500000);	/* the forwarding sysctls read: routers */
	click_at("button[data-act=topo-fit]");
	usleep(500000);
	shot("9-mesh-diagram");
	/* Saved as a PNG picture: twice the size shown. */
	run("window.arcSaved = null;");
	click_at("button[data-act=topo-png]");
	wait_js("window.arcSaved && window.arcSaved.type === 'image/png' && "
	    "window.arcSaved.size > 10000 && window.arcSaved.name === "
	    "'network-diagram.png'", 10);
	/* The picture itself, shown over the page: the light theme, readable
	 * text; and the page keeps its own theme. */
	wait_js("window.arcSaved.url", 10);
	run("const i = document.createElement('img'); i.id = 'pngview'; "
	    "i.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;"
	    "object-fit:contain;z-index:99999;background:#888'; i.src = "
	    "window.arcSaved.url; document.body.appendChild(i);");
	wait_js("document.getElementById('pngview').complete", 5);
	shot("9-mesh-png");
	run("document.getElementById('pngview').remove();");
	/* A close look at a switch and the router it hangs on. */
	run("const g = document.querySelector('svg.topo.stencil g.tbridge rect')"
	    ".getBBox(); document.querySelector('svg.topo').setAttribute("
	    "'viewBox', (g.x - 90) + ' ' + (g.y - 50) + ' 240 170');");
	shot("9-mesh-diagram-switch");
	run("const b = document.querySelector('svg.topo .tlink.o2 .wire').getBBox(); "
	    "document.querySelector('svg.topo').setAttribute('viewBox', "
	    "(b.x + b.width / 2 - 140) + ' ' + (b.y + b.height / 2 - 95) + "
	    "' 280 190');");
	shot("9-mesh-outer");
	/*
	 * The OSPF map: two domains here, the shared network's (three hosts)
	 * and the outside router's; one link-state database read for each,
	 * not one per host.
	 */
	click_at("button[data-act=topo-fit]");
	click_at("button[data-act=topo-ospfmap]");
	wait_js("document.querySelector('.map-legend.om .note') && document."
	    "querySelector('.map-legend.om .note').textContent.includes('read "
	    "from')", 30);
	ATF_CHECK(js_true("document.querySelectorAll('svg.topo .omr.fleet')"
	    ".length === 3 && document.querySelectorAll('svg.topo .omr:not(.fleet)')"
	    ".length >= 1 && document.querySelector('svg.topo .omnet') && "
	    "document.querySelector('.map-legend.om .note').textContent."
	    "includes('read from 2 link-state databases')"));
	shot("9-mesh-ospf");
	click_at("button[data-act=topo-ospfmap]");
	wait_js("!document.querySelector('.map-legend.om') && document."
	    "querySelector('svg.topo .tnode')", 10);
	/*
	 * The Leaking tab: each host's tables (three here); the LTE link's
	 * network leaked from FIB 2 into FIB 0 by the form, listed as a
	 * route, and taken out again.
	 */
	run("document.querySelector('.netsect button.tab[data-arg=leaks]')"
	    ".click()");
	/* Changes sent at once, not held in the queue. */
	run("const q = document.querySelector('button[data-act=queue].on'); "
	    "if (q) q.click();");
	wait_js("[...document.querySelectorAll('table.leaks-sys tbody tr')]"
	    ".some(r => r.textContent.startsWith('arcmesh4') && r.children[1]"
	    ".textContent === '3')", 30);
	/* The lab's own: the LTE link was given its address before it
	 * moved to FIB 2, so the kernel left its network in FIB 0; taken
	 * out (an interface's route is the kernel's, deleted by force). */
	wait_js("[...document.querySelectorAll('table.leaks tbody tr')].some(r => "
	    "r.textContent.includes('192.0.2.0/30') && r.textContent.includes("
	    "'left from its earlier FIB'))", 30);
	/* On both ends of the link. */
	wait_js("[...document.querySelectorAll('table.leaks tbody tr')].filter(r "
	    "=> r.children[1].textContent === '192.0.2.0/30').length === 2", 30);
	run("[...document.querySelectorAll('table.leaks tbody tr')].filter(r => r."
	    "textContent.includes('192.0.2.0/30')).forEach(r => r.querySelector("
	    "'button[data-act=lk-remove]').click())");
	wait_js("![...document.querySelectorAll('table.leaks tbody tr')].some(r => "
	    "r.textContent.includes('192.0.2.0/30'))", 90);
	run("const s = document.querySelector('select[data-input=lk-node]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'arcmesh4')"
	    ".value; s.dispatchEvent(new Event('input', { bubbles: true }));");
	wait_js("document.querySelector('select[data-input=lk-if] option[value=lte0]')",
	    5);
	run("const s = document.querySelector('select[data-input=lk-if]'); "
	    "s.value = 'lte0'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('select[data-input=lk-prefix] option[value="
	    "\"192.0.2.0/30\"]')", 5);
	run("const p = document.querySelector('select[data-input=lk-prefix]'); "
	    "p.value = '192.0.2.0/30'; p.dispatchEvent(new Event('input', "
	    "{ bubbles: true })); const f = document.querySelector('select["
	    "data-input=lk-fib]'); f.value = '0'; f.dispatchEvent(new Event("
	    "'input', { bubbles: true }));");
	run("document.querySelector('button[data-act=lk-add]').click()");
	wait_js("[...document.querySelectorAll('table.leaks tbody tr')].some(r => "
	    "r.textContent.includes('192.0.2.0/30') && r.textContent.includes("
	    "'lte0') && r.textContent.includes('a route'))", 90);
	shot("9-mesh-leaks");
	run("[...document.querySelectorAll('table.leaks tbody tr')].find(r => r."
	    "textContent.includes('192.0.2.0/30')).querySelector('button["
	    "data-act=lk-remove]').click()");
	wait_js("![...document.querySelectorAll('table.leaks tbody tr')].some(r => "
	    "r.textContent.includes('192.0.2.0/30'))", 90);
	run("document.querySelector('.netsect button.tab[data-arg=map]')"
	    ".click()");
	click_at("button[data-act=topo-fit]");
	usleep(300000);
	run("const s = document.querySelector('select[data-input=topo-fib]');"
	    " s.value = '1'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }));");
	wait_js("document.querySelector('svg.topo .tlink.dim')", 5);
	usleep(500000);
	shot("9-mesh-diagram-fib1");
	click_at("button[data-act=topo-stencil]");
	wait_js("!document.querySelector('svg.topo.stencil')", 5);
	usleep(500000);
	shot("9-mesh-map-fib1");

	/*
	 * Overlay › Quality: each tunnel with both its ends.  The gre
	 * between arcmesh4 and arcmesh5 over underlay A (overlay in FIB 1,
	 * its outer packets in FIB 0) is measured from both sides, each
	 * probe in its own table, the dialog filled in from what the
	 * agents say; the four monitors' samples, real here, drawn per
	 * criterion; then stopped.  (The one over the lte link is not: its
	 * underlay is the Leaking tab's example, its route left in FIB 0.)
	 */
	run("document.querySelector('.netsect button.tab[data-arg=overlay]')"
	    ".click()");
	click_when("button[data-act=ov-sub][data-arg=quality]", 10);
	wait_js("document.querySelectorAll('table.tq tbody tr.pick').length "
	    ">= 10", 30);
	run("window.tqk = [...document.querySelectorAll('table.tq tbody "
	    "tr.pick')].filter(r => r.textContent.includes('arcmesh4') && r."
	    "textContent.includes('arcmesh5')).map(r => r.dataset.arg);");
	for (k = 0; k < 4; k++) {
		snprintf(script, sizeof(script), "(() => { const a = window.tqk"
		    "[%d]; if (!a) return false; document.querySelector('button"
		    "[data-act=tq-measure][data-arg=\"' + a + '\"]').click(); "
		    "return true; })()", k);
		if (!js_true(script))
			break;
		wait_js("document.querySelector('form[data-form=tq-set]')", 10);
		if (js_true("(f => f.A_ulfib.value === '0' && f.A_ovfib.value "
		    "=== '1')(document.querySelector('form[data-form=tq-set]'))"))
			break;
		run("document.querySelector('.modal button[data-act=close]')"
		    ".click()");
		wait_js("!document.querySelector('form[data-form=tq-set]')", 5);
	}
	ATF_REQUIRE_MSG(js_true("document.querySelector('form[data-form="
	    "tq-set]')?.A_ulfib.value === '0'"), "no tunnel over underlay A "
	    "between arcmesh4 and arcmesh5");
	/* Both ends filled in: inner addresses in FIB 1, outer in FIB 0. */
	ATF_CHECK(js_true("(f => f.A_ov.value !== '' && f.B_ov.value !== '' "
	    "&& f.A_ul.value.startsWith('203.0.113.') && f.B_ul.value."
	    "startsWith('203.0.113.') && f.A_ovfib.value === '1' && f.B_ovfib."
	    "value === '1' && f.B_ulfib.value === '0')(document.querySelector("
	    "'form[data-form=tq-set]'))"));
	shot("9-mesh-tq-dialog");
	run("const f = document.querySelector('form[data-form=tq-set]'); "
	    "f.interval.value = '100'; f.eval.value = '1000'; f.requestSubmit();");
	/* Each end's host commits its monitors (arcana-probe): no job. */
	/* All four answered, nothing lost: delay figures in each of the
	 * row's cells, each up. */
	wait_js("(r => r && r.querySelectorAll('td.tq-cell.st-up').length === "
	    "4)("
	    "document.querySelector('table.tq tbody tr.pick[data-arg=\"' + "
	    "window.tqk.find(a => document.querySelector('button[data-act="
	    "tq-stop][data-arg=\"' + a + '\"]')) + '\"]'))", 90);
	run("const d = document.querySelector('.dock.open > header'); "
	    "if (d) d.click();");
	wait_js("!document.querySelector('.dock.open')", 5);
	/* Measured, the tunnel's charts open by themselves: three, a line
	 * each for the four monitors.  Charts closes them and opens them
	 * again. */
	wait_js("document.querySelectorAll('section.tq-detail figure.tq-chart')."
	    "length === 3 && [...document.querySelectorAll('section.tq-detail "
	    "figure.tq-chart')].every(f => f.querySelectorAll('path').length "
	    "=== 4)", 30);
	run("window.tqb = () => document.querySelector('button[data-act="
	    "tq-pick][data-arg=\"' + window.tqk.find(a => document."
	    "querySelector('button[data-act=tq-stop][data-arg=\"' + a + "
	    "'\"]')) + '\"]'); window.tqb().click();");
	wait_js("!document.querySelector('section.tq-detail')", 10);
	run("window.tqb().click();");
	wait_js("document.querySelectorAll('section.tq-detail figure.tq-chart')."
	    "length === 3 && window.tqb().classList.contains('on')", 10);
	run("document.querySelector('section.tq-detail').scrollIntoView({ block: "
	    "'start' });");
	usleep(500000);
	shot("9-mesh-tunnel-quality");
	/* On the map, the tunnel measured carries its probes: its last
	 * sample under its rate, the probes crossing it in WebGL. */
	run("document.querySelector('.netsect button.tab[data-arg=map]')"
	    ".click()");
	wait_js("document.querySelector('svg.topo .tlink.tunnel text.probe, "
	    "svg.topo .tlabels text.probe') && (!window.arcGl.ok || "
	    "window.arcGl.probes >= 1)", 40);
	run("document.querySelector('svg.topo text.probe').scrollIntoView({"
	    "block: 'center'});");
	shot("9-mesh-probes");
	/* The links' words shown do not cover one another. */
	ATF_CHECK(js_true("(() => { const b = [...document.querySelectorAll("
	    "'svg.topo .tlabels text.lbl:not(.end), svg.topo .tlabels text.rate,"
	    " svg.topo text.probe')].filter(t => getComputedStyle(t).display !=="
	    " 'none' && getComputedStyle(t).visibility !== 'hidden').map(t => t."
	    "getBoundingClientRect()); for (let i = 0; i < b.length; i++) for "
	    "(let j = i + 1; j < b.length; j++) if (b[i].left < b[j].right - 1 "
	    "&& b[j].left < b[i].right - 1 && b[i].top < b[j].bottom - 1 && b[j]"
	    ".top < b[i].bottom - 1) return false; return b.length > 0; })()"));
	/* Every point the WebGL layer draws lies on a link the SVG draws:
	 * none is left past a tunnel's end.  Read from what it hands the
	 * GPU (only the slice drawn), over two seconds of frames. */
	if (js_true("!!(window.arcGl && window.arcGl.ok)")) {
		run("const P = WebGL2RenderingContext.prototype; if (!P.__o) { "
		    "P.__o = P.bufferSubData; P.bufferSubData = function (t, o, s, "
		    "so, len) { if (len !== undefined && s && s.buffer) window."
		    "__glbuf = new Float32Array(s.buffer.slice(s.byteOffset + so, "
		    "s.byteOffset + so + len)); return P.__o.apply(this, arguments);"
		    " }; } window.__off = 0; window.__seen = 0; window.__tick = "
		    "setInterval(() => { const c = document.querySelector("
		    "'canvas#map-gl'), r = c.getBoundingClientRect(), b = window."
		    "__glbuf || [], sv = document.querySelector('svg.topo'), segs ="
		    " []; for (const g of sv.querySelectorAll('g.tlink')) { const p "
		    "= g.querySelector('path.wire'); if (!p) continue; const L = p."
		    "getTotalLength(), m = p.getScreenCTM(); for (let k = 0; k <= "
		    "60; k++) { const q = p.getPointAtLength(L * k / 60), z = sv."
		    "createSVGPoint(); z.x = q.x; z.y = q.y; segs.push(z."
		    "matrixTransform(m)); } } for (let i = 0; i + 6 < b.length; i "
		    "+= 7) { const x = r.x + (b[i] + 1) / 2 * r.width, y = r.y + (1"
		    " - b[i + 1]) / 2 * r.height; let d = 1e9; for (const z of segs)"
		    " d = Math.min(d, Math.hypot(z.x - x, z.y - y)); window.__seen++;"
		    " if (d > 8) window.__off++; } }, 100);");
		usleep(2500000);
		run("clearInterval(window.__tick);");
		fprintf(stderr, "probe points: %g seen, %g off a link\n",
		    js_num("window.__seen"), js_num("window.__off"));
		ATF_CHECK(js_true("window.__seen > 0 && window.__off === 0"));
	}
	/* Tunnel quality is a layer of the legend's: off, no probes nor
	 * sample on the map; on again, both back. */
	click_at(".map-legend li.quality");
	wait_js("document.querySelector('.map-legend li.quality.off') && "
	    "!document.querySelector('svg.topo text.probe') && (!window.arcGl."
	    "ok || window.arcGl.probes === 0)", 10);
	click_at(".map-legend li.quality");
	wait_js("!document.querySelector('.map-legend li.quality.off') && "
	    "document.querySelector('svg.topo text.probe')", 10);
	run("document.querySelector('.netsect button.tab[data-arg=overlay]')"
	    ".click()");
	wait_js("document.querySelector('table.tq button[data-act=tq-stop]')",
	    20);
	run("document.querySelector('button[data-act=tq-stop][data-arg=\"' + "
	    "window.tqk.find(a => document.querySelector('button[data-act="
	    "tq-stop][data-arg=\"' + a + '\"]')) + '\"]').click();");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]')"
	    ".requestSubmit();");
	wait_js("!document.querySelector('table.tq button[data-act=tq-stop]')",
	    60);
}

/*
 * The map at scale, of build/lab/scale-lab.sh's fleet (up first, as
 * root; skipped without it): every node added, the map drawn as boxes
 * and as a diagram, a picture of each named by the shape and size, and
 * no two nodes, nor a node and a neighbour outside, drawn over each
 * other.
 */
static const char overlaps_js[] =
    "(() => { const r = [...document.querySelectorAll('svg.topo g.tnode "
    ":is(rect.box, .glyph)')].map(e => e.getBoundingClientRect()); "
    "const p = [...document.querySelectorAll('svg.topo g.tpeer[data-drag] "
    ":is(.cloud, .glyph)')].map(e => e.getBoundingClientRect()); "
    "const hit = (a, b) => a.x < b.x + b.width - 2 && b.x < a.x + a.width - 2 "
    "&& a.y < b.y + b.height - 2 && b.y < a.y + a.height - 2; let n = 0; "
    "for (let i = 0; i < r.length; i++) { for (let k = i + 1; k < r.length; "
    "k++) n += hit(r[i], r[k]); for (const q of p) n += hit(r[i], q); } "
    "return n; })()";

/* How many nodes lie outside the map shown, after Fit. */
static const char outside_js[] =
    "(() => { const s = document.querySelector('svg.topo').getBoundingClientRect(); "
    "return [...document.querySelectorAll('svg.topo g.tnode :is(rect.box, "
    ".glyph)')].filter(e => { const r = e.getBoundingClientRect(); "
    "return r.x < s.x - 1 || r.y < s.y - 1 || r.x + r.width > s.x + s.width + 1 "
    "|| r.y + r.height > s.y + s.height + 1; }).length; })()";

static void
part_scale(const atf_tc_t *tc)
{
	char	script[512], shape[32], name[64];
	FILE	*fp;
	int	k, n, tunnels;

	if ((fp = fopen("/usr/jails/arcscale1/tmp/shape", "r")) == NULL ||
	    access("/usr/jails/arcscale1/tmp/s.sock", R_OK | W_OK) == -1)
		atf_tc_skip("no scale lab: run build/lab/scale-lab.sh up N SHAPE");
	ATF_REQUIRE(fscanf(fp, "%31s %d %d", shape, &n, &tunnels) == 3);
	fclose(fp);
	prologue(tc, 0);
	for (k = 1; k <= n; k++) {
		run("document.querySelector('button[data-act=add-server]')"
		    ".click()");
		wait_js("document.querySelector('form[data-form=add-server]')",
		    5);
		snprintf(script, sizeof(script), "const f = document."
		    "querySelector('form[data-form=add-server]'); f.name.value "
		    "= 'n%d'; f.uri.value = 'unix:/usr/jails/arcscale%d/tmp/"
		    "s.sock'; f.requestSubmit();", k, k);
		run(script);
		snprintf(script, sizeof(script), "document.querySelector('"
		    ".hostbar[data-server=n%d]')", k);
		wait_js(script, 20);
	}
	run("document.querySelector('button[data-act=select-network]').click()");
	snprintf(script, sizeof(script), "document.querySelectorAll('svg.topo "
	    ".tnode.up').length === %d && document.querySelectorAll('svg.topo "
	    ".tlink.tunnel').length >= %d", n, tunnels);
	wait_js(script, 120);
	usleep(3000000);
	click_at("button[data-act=topo-fit]");
	usleep(800000);
	k = (int)js_num(overlaps_js);
	snprintf(name, sizeof(name), "10-scale-%s-%d-map", shape, n);
	shot(name);
	ATF_CHECK_MSG(k == 0, "%s of %d: %d overlaps in the map", shape, n, k);
	k = (int)js_num(outside_js);
	ATF_CHECK_MSG(k == 0, "%s of %d: %d nodes out of view after Fit", shape,
	    n, k);
	click_at("button[data-act=topo-stencil]");
	wait_js("document.querySelector('svg.topo.stencil')", 5);
	usleep(3000000);	/* the forwarding sysctls read */
	click_at("button[data-act=topo-fit]");
	usleep(800000);
	k = (int)js_num(overlaps_js);
	snprintf(name, sizeof(name), "10-scale-%s-%d-diagram", shape, n);
	shot(name);
	ATF_CHECK_MSG(k == 0, "%s of %d: %d overlaps in the diagram", shape, n,
	    k);
}

/*
 * A safe change the console cannot confirm, on the map.  Hold the
 * browser's confirmation until the job is pending.  Move the socket
 * for that fresh dial alone, so sending the job and reading it do not
 * depend on an idle pooled connection.  Let confirmation resume only
 * after the dock and map have shown the fuse.
 */
static void
part_safefuse(void)
{

	host_open("lab");
	wait_js("document.querySelector('.hostbar[data-server]')", 10);
	host_tab("relay");
	wait_js("document.querySelector('section.relayview form[data-form="
	    "rl-conf]')", 20);
	run("window.fuse = {gate: null, probe: null, allow: false, "
	    "refused: false, confirmed: false}; const realFetch = window.fetch; "
	    "window.fetch = (u, o) => { const p = new URL(String(u.url || u), "
	    "location.href).pathname; if (!p.includes('/arcana-jobs:jobs/job=') "
	    "|| !p.endsWith('/confirm')) return realFetch(u, o); "
	    "const send = () => realFetch(u, o).then(r => { "
	    "if (r.ok) fuse.confirmed = true; else if (r.status === 502) "
	    "r.clone().text().then(t => { fuse.refused = t.includes('jgd.sock') "
	    "&& t.includes('No such file or directory'); }); return r; }); "
	    "if (fuse.allow) return send(); if (fuse.gate === null) "
	    "fuse.gate = new Promise((resolve, reject) => { fuse.probe = () "
	    "=> send().then(resolve, reject); }); "
	    "return fuse.gate.then(r => r.clone()); };");
	run("const f = document.querySelector('form[data-form=rl-conf]'); "
	    "f.listen.value = '127.0.0.1:51821'; f.remote.value = "
	    "'192.0.2.1:14350'; f.requestSubmit();");
	queued_run();
	wait_js("window.fuse.probe !== null", 30);
	ATF_REQUIRE(rename("jgd.sock", "jgd.sock.away") == 0);
	run("fuse.probe()");
	wait_js("window.fuse.refused", 20);
	ATF_REQUIRE(rename("jgd.sock.away", "jgd.sock") == 0);
	wait_js("[...document.querySelectorAll('.dock .op')].some(o => o."
	    "textContent.includes('unless confirmed'))", 30);
	run("const d = document.querySelector('.dock.open > header'); "
	    "if (d) d.click();");
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('svg.topo text.tsafe') && document."
	    "querySelector('svg.topo text.tsafe').textContent.includes("
	    "'unless confirmed') && (!window.arcGl.ok || window.arcGl.points "
	    ">= 120)", 20);
	shot("8-network-safe");
	run("fuse.allow = true");
	wait_js("window.fuse.confirmed", 30);
	wait_js("!document.querySelector('svg.topo text.tsafe')", 60);
}

/*
 * Seconds to wait for what the browser does in its own time, more the
 * busier the machine is: twice more for each run queue's worth of load
 * on every CPU, up to five times (a full make check runs a browser for
 * most of its cases, and the load average lags behind).
 */
static int
busy_secs(int secs)
{
	double	load;
	long	ncpu;

	if (getloadavg(&load, 1) != 1 || (ncpu = sysconf(
	    _SC_NPROCESSORS_ONLN)) < 1)
		return (secs);
	return ((int)ceil(secs * (1.0 + fmin(2.0 * load / (double)ncpu,
	    4.0))));
}

/*
 * SD-WAN's Deploy enabled, and what expr says too (NULL: nothing more);
 * not in time, why: the button's word and title (no plan, an apply
 * running, packages missing, nothing to do), or no button while the
 * plan is not read, and the page's notices.
 */
static void
deploy_wait(const char *expr, int seconds)
{
	char	all[1024], why[1024];
	int	i;

	snprintf(all, sizeof(all), "%s%sdocument.querySelector('button["
	    "data-act=sd-apply-ask]') && !document.querySelector('button["
	    "data-act=sd-apply-ask]').disabled", expr != NULL ? expr : "",
	    expr != NULL ? " && " : "");
	seconds = busy_secs(seconds);
	for (i = 0; i < seconds * 10; i++) {
		if (js_true(all))
			return;
		usleep(100000);
	}
	shot("failed");
	js_str(why, sizeof(why), "(b => b ? b.textContent + (b.disabled ? "
	    "' (disabled: ' + b.title + ')' : '') : 'no Deploy button, ' + (l "
	    "=> l ? 'a loader: ' + (l.title || 'untitled') : 'no loader')("
	    "document.querySelector('.loader')))(document."
	    "querySelector('button[data-act=sd-apply-ask]')) + ' / ' + [..."
	    "document.querySelectorAll("
	    "'section.sdwan .notice')].map(n => n.textContent.slice(0, 160))"
	    ".join(' | ')");
	atf_tc_fail("timed out waiting for %s; Deploy: %s", all, why);
}

/* What a script says, as text. */
static void
js_str(char *out, size_t len, const char *expr)
{
	ucl_object_t	*v;
	char		 script[1024];

	snprintf(script, sizeof(script), "return (%s);", expr);
	v = js(script);
	snprintf(out, len, "%s", v != NULL && ucl_object_tostring(v) != NULL ?
	    ucl_object_tostring(v) : "");
	if (v != NULL)
		ucl_object_unref(v);
}

/* window.ptr(el, type, x, y): a pointer event at el's middle, or at
 * x, y; pointerdown on el itself, the others on the document. */
static void
ptr_define(void)
{

	run("window.ptr = (el, type, x, y) => { const r = el."
	    "getBoundingClientRect(); (type === 'pointerdown' ? el : document)"
	    ".dispatchEvent(new PointerEvent(type, { bubbles: true, button: "
	    "0, clientX: x === undefined ? r.x + r.width / 2 : x, clientY: "
	    "y === undefined ? r.y + r.height / 2 : y })); };");
}

/* The network section, its map drawn with a host up. */
static void
map_open(void)
{

	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('svg.topo .tnode.up') && window.arcGl "
	    "!== undefined", 30);
}

/*
 * Hold one scheduled interface read per host and resolve both in the
 * same turn.  Count completed page draws by the title render sets,
 * through the draw that shows both hosts' new interface counts.
 */
ATF_TC_WITH_CLEANUP(pwa_map_poll_burst);
ATF_TC_HEAD(pwa_map_poll_burst, tc)
{

	atf_tc_set_md_var(tc, "descr", "A burst of fleet map poll replies draws once");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_map_poll_burst, tc)
{
	double	 ms;
	int	 immediate, draws;

	prologue(tc, 2);
	map_open();
	run("const fetch0 = window.fetch; const b = window.mapBurst = "
	    "{ pending: new Map(), draws: 0, immediate: -1, seen: 0 }; "
	    "window.fetch = function (u, o) { "
	    "const m = /\\/host=([^/]+)\\/arcana-network:network"
	    "\\/interfaces$/.exec(String(u)); "
	    "if (!m || !o || o.method !== 'POST' || "
	    "JSON.parse(o.body)['arcana-network:input']?.jail "
	    "|| b.pending.has(m[1])) return fetch0.apply(this, arguments); "
	    "return new Promise(resolve => b.pending.set(m[1], resolve)); };");
	wait_js("window.mapBurst.pending.size === 2", 30);
	run("window.dispatchEvent(new Event('offline')); "
	    "const b = window.mapBurst, counts = new Map(); "
	    "const title = Object.getOwnPropertyDescriptor(Document.prototype, "
	    "'title'); "
	    "Object.defineProperty(document, 'title', { configurable: true, "
	    "get: () => title.get.call(document), set(v) { "
	    "title.set.call(document, v); b.draws++; "
	    "const nodes = [...document.querySelectorAll('svg.topo .tnode')]; "
	    "const both = [...counts].every(([id, n]) => nodes.find(e => "
	    "e.dataset.arg === id)?.querySelector('text.sub').textContent"
	    ".startsWith(n + ' if')); "
	    "if (!b.seen && counts.size === 2 && both) { b.seen = b.draws; "
	    "b.ms = performance.now() - b.started; } } }); "
	    "b.started = performance.now(); "
	    "for (const [id, done] of b.pending) { const n = 11 + counts.size; "
	    "counts.set(id, n); const interfaces = Array.from({ length: n }, "
	    "(_, i) => ({ name: 'burst' + i, up: true })); "
	    "const r = new Response(); r.text = () => Promise.resolve("
	    "JSON.stringify({ 'arcana-network:output': { time: String(Date.now()), "
	    "interfaces } })); done(r); } "
	    "queueMicrotask(() => queueMicrotask(() => { b.immediate = b.draws; "
	    "}));");
	wait_js("window.mapBurst.immediate >= 0 && window.mapBurst.seen > 0", 20);
	immediate = (int)js_num("window.mapBurst.immediate");
	draws = (int)js_num("window.mapBurst.seen");
	ms = js_num("window.mapBurst.ms");
	fprintf(stderr, "2 fleet replies: %d immediate draws, %d draws "
	    "for both updates, %.1f ms\n", immediate, draws, ms);
	ATF_CHECK(immediate == 0);
	ATF_CHECK(draws == 1);
	run("delete document.title;");
	ATF_CHECK(js_true("(() => { document.querySelector('button[data-act="
	    "select-fleet]').click(); return location.hash === '#/' && "
	    "!document.querySelector('svg.topo'); })()"));
}
ATF_TC_CLEANUP(pwa_map_poll_burst, tc)
{

	browser_stop();
}

/*
 * The host list arrives before its inventory.  Bursts of jail/host
 * replies fill in vnet nodes, while an error, removal and navigation
 * remain visible at their usual entry points.
 */
ATF_TC_WITH_CLEANUP(pwa_map_inventory_burst);
ATF_TC_HEAD(pwa_map_inventory_burst, tc)
{

	atf_tc_set_md_var(tc, "descr", "The first fleet inventory batches map draws");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_map_inventory_burst, tc)
{

	prologue(tc, 2);
	map_open();
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]')."
	    "textContent.includes('all')", 5);
	run("const fetch0 = window.fetch, title = Object.getOwnPropertyDescriptor("
	    "Document.prototype, 'title'), b = window.inventoryBurst = { "
	    "hosts: ['pf1', 'pf2', 'pf3', 'pf4'], jail: new Map(), "
	    "host: new Map(), draws: 0, immediate: null, roster: null }; "
	    "Object.defineProperty(document, 'title', { configurable: true, "
	    "get: () => title.get.call(document), set(v) { "
	    "title.set.call(document, v); b.draws++; } }); "
	    "window.fetch = (u, o) => { const url = String(u), "
	    "m = /host=(pf[1-4])\\/arcana-(jails:jails|host:host)$/.exec(url); "
	    "if (m) return new Promise(resolve => "
	    "b[m[2] === 'jails:jails' ? 'jail' : 'host'].set(m[1], resolve)); "
	    "if (/host=pf[1-4]\\//.test(url)) return Promise.resolve("
	    "new Response('{}')); "
	    "if (/\\/restconf\\/data\\/arcana-console:hosts$/.test(url)) "
	    "return fetch0(u, o).then(async r => { const j = await r.json(); "
	    "for (const id of b.hosts) j['arcana-console:hosts'].host.push({ "
	    "id, name: id, uri: 'tcp://' + id + '.example:4310' }); "
	    "const reply = new Response(null, { status: r.status, headers: "
	    "r.headers }); reply.text = () => { queueMicrotask(() => "
	    "queueMicrotask(() => { b.roster = document.querySelectorAll("
	    "'svg.topo .tnode[data-arg^=pf]').length; })); "
	    "return Promise.resolve(JSON.stringify(j)); }; return reply; }); "
	    "return fetch0(u, o); }; "
	    "b.reload = () => { const el = document.createElement('button'); "
	    "el.dataset.act = 'servers-again'; document.body.appendChild(el); "
	    "el.click(); el.remove(); }; "
	    "b.release = (kind, ids, data, status = 200) => { const n = b.draws; "
	    "b.immediate = null; for (const id of ids) { const r = new Response("
	    "null, { status }); r.text = () => Promise.resolve(JSON.stringify("
	    "data)); b[kind].get(id)(r); } queueMicrotask(() => queueMicrotask("
	    "() => { b.immediate = b.draws - n; })); }; b.reload();");
	wait_js("inventoryBurst.jail.size === 4 && document.querySelectorAll("
	    "'svg.topo .tnode[data-arg^=pf]').length === 4", 10);
	ATF_CHECK_EQ((int)js_num("inventoryBurst.roster"), 4);
	/* Keep other timer/stream draws out of the two controlled bursts. */
	run("window.dispatchEvent(new Event('offline'));");
	wait_js("!Object.values(window.arcanaStreams || {}).includes('fleet')",
	    10);
	run("inventoryBurst.release('jail', ['pf1', 'pf2'], "
	    "{ 'arcana-jails:jails': { jail: [{ name: 'room', vnet: true, "
	    "state: 'running' }] } });");
	wait_js("inventoryBurst.immediate !== null && "
	    "inventoryBurst.host.size === 2", 10);
	ATF_CHECK_EQ((int)js_num("inventoryBurst.immediate"), 0);
	run("inventoryBurst.release('host', ['pf1', 'pf2'], "
	    "{ 'arcana-host:host': {} });");
	wait_js("inventoryBurst.immediate !== null && "
	    "document.querySelectorAll('svg.topo .tnode.vjail[data-arg^=pf]')"
	    ".length === 2", 10);
	ATF_CHECK_EQ((int)js_num("inventoryBurst.immediate"), 0);
	run("inventoryBurst.release('jail', ['pf3'], { error: 'unavailable' },"
	    "404);");
	wait_js("inventoryBurst.immediate !== null && document.querySelector("
	    "'svg.topo .tnode.down[data-arg=pf3]')", 10);
	ATF_CHECK_EQ((int)js_num("inventoryBurst.immediate"), 1);
	ATF_CHECK(js_true("!inventoryBurst.host.has('pf3')"));
	run("inventoryBurst.hosts.pop(); inventoryBurst.reload();");
	wait_js("!document.querySelector('svg.topo .tnode[data-arg=pf4]')", 10);
	ATF_CHECK(js_true("(() => { document.querySelector('button[data-act="
	    "select-fleet]').click(); return location.hash === '#/' && "
	    "!document.querySelector('svg.topo'); })()"));
	run("inventoryBurst.release('jail', ['pf4'], { 'arcana-jails:jails': "
	    "{ jail: [{ name: 'old', vnet: true, state: 'running' }] } });");
	wait_js("inventoryBurst.immediate !== null", 10);
	ATF_CHECK(js_true("!inventoryBurst.host.has('pf4') && "
	    "location.hash === '#/' && !document.querySelector('svg.topo')"));
	run("delete document.title;");
}
ATF_TC_CLEANUP(pwa_map_inventory_burst, tc)
{

	browser_stop();
}

/*
 * A host joining a map already on screen gets its first interfaces
 * before the next sweep of known hosts.  The allowance can reach a
 * third host when the first two have no link to each other.
 */
ATF_TC_WITH_CLEANUP(pwa_map_discovery);
ATF_TC_HEAD(pwa_map_discovery, tc)
{

	atf_tc_set_md_var(tc, "descr", "New hosts appear on the open network map");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_map_discovery, tc)
{

	prologue(tc, 2);
	run("const oldFetch = window.fetch, d = window.discovery = { "
	    "hosts: ['dl0'], sent: [], loaded: false }; "
	    "const peers = { dl0: [1, 2], dl1: [2, 1], dl2: [5, 6], "
	    "dl4: [6, 5] }; window.fetch = (u, o) => { const url = String(u), "
	    "m = /host=(dl[0-4])\\/(.*)$/.exec(url); "
	    "if (m) { let result = {}; if (m[2] === "
	    "'arcana-network:network/interfaces') { d.sent.push(m[1]); "
	    "const p = peers[m[1]], addr = n => '10.240.0.' + n; "
	    "const interfaces = p ? [{ name: 'point', up: true, addresses: [{ "
	    "address: addr(p[0]), prefixlen: 30, destination: addr(p[1]) }] "
	    "}] : []; result = { 'arcana-network:output': { interfaces, "
	    "time: String(Date.now()) } }; } "
	    "return Promise.resolve(new Response(JSON.stringify(result))); } "
	    "if (/\\/restconf\\/data\\/arcana-console:hosts$/.test(url)) "
	    "return oldFetch(u, o).then(async r => { const j = await r.json(); "
	    "for (const id of d.hosts) j['arcana-console:hosts'].host.push({ "
	    "id, name: id, uri: 'tcp://' + id + '.example:4310' }); "
	    "const reply = new Response(null, { status: r.status, headers: "
	    "r.headers }); reply.text = () => { d.sent.length = 0; "
	    "queueMicrotask(() => "
	    "queueMicrotask(() => { d.loaded = true; })); "
	    "return Promise.resolve(JSON.stringify(j)); }; "
	    "if (d.hold) return new Promise(resolve => { "
	    "d.deliver = () => resolve(reply); }); return reply; }); "
	    "return oldFetch(u, o); }; "
	    "d.reload = () => { const b = document.createElement('button'); "
	    "b.dataset.act = 'servers-again'; document.body.appendChild(b); "
	    "b.click(); b.remove(); }; d.reload();");
	wait_js("discovery.loaded", 10);
	map_open();
	wait_js("document.querySelector('svg.topo .tnode.up[data-arg=dl0]')",
	    10);
	/* An old-host sweep can run before the new inventory arrives. */
	run("discovery.sent.length = 0; discovery.hold = true; "
	    "discovery.hosts.push('dl1'); "
	    "discovery.reload();");
	wait_js("discovery.deliver && discovery.sent.includes('dl0')", 15);
	run("discovery.hold = false; discovery.deliver()");
	wait_js("document.querySelector("
	    "\"svg.topo .tlink .hit[data-arg*='|10.240.0.1|10.240.0.2']\")",
	    15);
	ATF_CHECK_MSG(js_true("discovery.sent[0] === 'dl1'"),
	    "a new peer should be read before the next old-host sweep");

	run("discovery.sent.length = 0;");
	map_open();
	wait_js("discovery.sent.includes('dl0') && discovery.sent.includes('dl1')",
	    5);
	run("discovery.hosts.push('dl2', 'dl3', 'dl4'); discovery.reload();");
	wait_js("document.querySelector("
	    "\"svg.topo .tlink .hit[data-arg*='|10.240.0.5|10.240.0.6']\")",
	    15);
	ATF_CHECK_MSG(js_true("discovery.sent.slice(0, 3).join(',') === "
	    "'dl2,dl3,dl4'"),
	    "discovery should reach a third host before the old-host sweep");
}
ATF_TC_CLEANUP(pwa_map_discovery, tc)
{

	browser_stop();
}

/*
 * Observe the map's real charts and draw count from periodic interface
 * replies.  Fill complete flat histories first, then keep the same
 * two-ended /30 while traffic, counters, and availability change.
 */
static void
map_steady_sample(const char *label, int counter, int status)
{
	char	script[128], out[512];

	wait_js("steady.pending.size === 2", 20);
	snprintf(script, sizeof(script), "steady.measure(%d, %d);", counter,
	    status);
	run(script);
	wait_js("steady.result !== null", 10);
	js_str(out, sizeof(out), "JSON.stringify(steady.result)");
	fprintf(stderr, "steady map %s: %s\n", label, out);
}

ATF_TC_WITH_CLEANUP(pwa_map_steady);
ATF_TC_HEAD(pwa_map_steady, tc)
{

	atf_tc_set_md_var(tc, "descr", "Steady fleet map samples and traffic history");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_map_steady, tc)
{
	double	x, y;

	prologue(tc, 2);
	run("const fetch0 = window.fetch, d = window.steady = { "
	    "loaded: false, mode: 'warm', pending: new Map(), draws: 0, "
	    "time: Date.now(), samples: null, result: null, hosts: ['ss1','ss2'], "
	    "shape: 'pair', linkUp: true, tunnelLocal: '10.241.0.1', "
	    "tunnelRemote: '10.241.0.2' }; "
	    "d.reply = (id, counter, status, round) => { const n = Number("
	    "id.slice(2)), offset = d.shape === 'moved' ? 4 : 0, "
	    "addr = x => '10.241.0.' + (offset + x), r = new Response("
	    "null, { status }); const link = { name: 'steady', up: d.linkUp, "
	    "ibytes: n === 1 ? counter : 10000, obytes: 10000, addresses: "
	    "[d.shape === 'lan' ? { address: addr(n), prefixlen: 24 } : "
	    "{ address: addr(n), prefixlen: 30, destination: addr(3-n) }] }; "
	    "if (n === 3 && d.shape === 'lan') link.name = 'third'; "
	    "if (d.shape === 'tunnel' && n === 1) link.tunnel = "
	    "{ local: d.tunnelLocal, remote: d.tunnelRemote }; "
	    "const output = { time: String(d.time), interfaces: "
	    "((n === 3 && d.shape !== 'lan') || (n === 2 && "
	    "d.shape === 'missing')) ? [] : [link] }; "
	    "r.text = () => { if (round) queueMicrotask(() => "
	    "queueMicrotask(() => { if (++round.n === 2) round.done(); })); "
	    "return Promise.resolve(JSON.stringify({ 'arcana-network:output': "
	    "output })); }; return r; }; "
	    "window.fetch = (u, o) => { const url = String(u), "
	    "m = /host=(ss[123])\\/(.*)$/.exec(url); "
	    "if (d.failHealth && url === '/api/health') return Promise.resolve("
	    "new Response(JSON.stringify({ error: 'Fixture unavailable' }), "
	    "{ status: 503 })); if (m && m[1] === 'ss3') { "
	    "if (m[2] === 'arcana-host:host') { const r = new Response(); "
	    "r.text = () => { queueMicrotask(() => queueMicrotask(() => "
	    "{ d.birdKnown = true; })); return Promise.resolve(JSON.stringify("
	    "{ 'arcana-host:host': { plugin: ['bird'] } })); }; "
	    "return Promise.resolve(r); } "
	    "if (m[2] === 'arcana-bird:bird/read') return Promise.resolve(new "
	    "Response(JSON.stringify({ 'arcana-bird:output': { protocol: [{ "
	    "name: 'peer', type: 'BGP', state: 'up', bgp: { neighbor: "
	    "'10.241.0.2', 'local-as': 65003, 'neighbor-as': 65002 } }] } }), "
	    "{ status: d.birdFailure ? 404 : 200 })); } if (m) { if (m[2] === "
	    "'arcana-network:network/interfaces' && "
	    "!JSON.parse(o.body)['arcana-network:input']?.jail) { "
	    "if (d.mode === 'held') return new Promise(r => d.pending.set(m[1], r)); "
	    "return Promise.resolve(d.reply(m[1], 10000, 200, d.samples)); } "
	    "return Promise.resolve(new Response('{}', { status: m[2] === "
	    "'arcana-wireguard:wireguard/read' ? 404 : 200 })); } "
	    "if (/\\/restconf\\/data\\/arcana-console:hosts$/.test(url)) "
	    "return fetch0(u, o).then(async r => { const j = await r.json(); "
	    "for (const id of d.hosts) j['arcana-console:hosts'].host."
	    "push({ id, name: id, uri: 'tcp://' + id + '.example:4310' }); "
	    "const res = new Response(null, { status: r.status, headers: "
	    "r.headers }); res.text = () => { queueMicrotask(() => "
	    "queueMicrotask(() => { d.loaded = true; })); return Promise."
	    "resolve(JSON.stringify(j)); }; return res; }); return fetch0(u, o); }; "
	    "d.reload = () => { const b = document.createElement('button'); "
	    "b.dataset.act = 'servers-again'; document.body.appendChild(b); "
	    "d.loaded = false; b.click(); b.remove(); }; "
	    "d.reopen = () => document.querySelector("
	    "'button[data-act=select-network]').click(); d.reload();");
	wait_js("steady.loaded", 10);
	map_open();
	wait_js("document.querySelector('svg.topo .tlink .hit[data-arg*="
	    "\"|10.241.0.1|10.241.0.2\"]')", 10);
	run("const d = window.steady; (async () => { for (let i = 0; i < 50; "
	    "i++) { d.time += 5000; const round = new Promise(done => { "
	    "d.samples = { n: 0, done }; }); document.querySelector("
	    "'button[data-act=select-network]').click(); await round; } "
	    "d.samples = null; d.mode = 'held'; })();");
	wait_js("steady.mode === 'held'", 30);
	wait_js("((p) => p && (p.getAttribute('d').match(/ L/g) || [])."
	    "length === 49)(document.querySelector('.map-panel svg.bw path.in'))",
	    5);
	run("const d = window.steady, title = Object.getOwnPropertyDescriptor("
	    "Document.prototype, 'title'), later = window.setTimeout, "
	    "eventSource = window.EventSource; "
	    "window.arcanaStream?.close(); window.EventSource = new Proxy("
	    "eventSource, { construct(c, args) { const e = Reflect."
	    "construct(c, args); e.close(); return e; } }); "
	    "Object.defineProperty(document, 'title', { configurable: true, "
	    "get: () => title.get.call(document), set(v) { "
	    "title.set.call(document, v); d.draws++; } }); "
	    "window.setTimeout = (f, ms, ...args) => { "
	    "if (d.measuring && ms === 32) d.timers++; "
	    "return later(f, ms, ...args); }; "
	    "d.restore = () => { delete document.title; window.setTimeout = later; "
	    "window.EventSource = eventSource; }; "
	    "d.led = name => [...document.querySelectorAll('.topbar .links .link')]"
	    ".find(e => e.textContent === name)?.className; "
	    "d.quiet = () => [...document.querySelectorAll('.dock.open .o-quiet')]"
	    ".filter(e => e.querySelector('.t').textContent.endsWith("
	    "'/interfaces') && /^ss[12]$/.test(e.querySelector('.s').textContent))"
	    ".slice(0, 2).map(e => e.className); "
	    "d.view = () => { const p = document.querySelector('.map-panel'), "
	    "n = document.querySelector('svg.topo .tnode[data-arg=ss1]'); "
	    "return { chart: p.querySelector('svg.bw path.in')?.getAttribute('d'), "
	    "rate: p.querySelector('.io-now .in, .iflist .sel .io')?.textContent, "
	    "link: document.querySelector('svg.topo .tlink .wire')?.getAttribute('d'), "
	    "up: n.classList.contains('up'), selected: n.classList.contains('sel'), "
	    "api: d.led('API'), net: d.led('NET'), quiet: d.quiet() }; }; "
	    "d.measure = async (counter, status) => { "
	    "const prior = d.view(), start = d.draws; d.result = null; "
	    "d.timers = 0; d.measuring = true; d.failHealth = false; "
	    "d.time += 5000; const held = [...d.pending]; d.pending.clear(); "
	    "for (const [id, done] of held) done(d.reply(id, counter, "
	    "id === 'ss1' ? status : 200, null)); "
	    "await new Promise(r => later(r, 140)); const after = d.view(); "
	    "d.measuring = false; d.result = { draws: d.draws - start, "
	    "timers: d.timers, sameChart: prior.chart === after.chart, "
	    "sameLink: prior.link === after.link, rate: after.rate, "
	    "up: after.up, selected: after.selected, api: [prior.api, after.api], "
	    "net: [prior.net, after.net], quiet: [prior.quiet, after.quiet] }; };");

	map_steady_sample("flat overview", 10000, 200);
	ATF_CHECK(js_true("steady.result.sameChart && steady.result.sameLink"
	    " && steady.result.rate.includes('0 b/s') && steady.result.api."
	    "every(c => c === 'link up') && steady.result.net.every("
	    "c => c === 'link up')"));
	wait_js("steady.pending.size === 2", 20);
	run("steady.failHealth = true; window.dispatchEvent(new Event('online')); "
	    "window.dispatchEvent(new Event('online'));");
	wait_js("steady.led('API') === 'link down' && steady.led('NET') === "
	    "'link up'", 5);
	map_steady_sample("flat with API recovery", 10000, 200);
	ATF_CHECK(js_true("steady.result.sameChart && steady.result.api[0] "
	    "=== 'link down' && steady.result.api[1] === 'link up'"));
	run("document.querySelector('.dock > header').click(); "
	    "document.querySelector('.dock [data-act=quiet-toggle]').click();");
	map_steady_sample("flat with Activity open", 10000, 200);
	ATF_CHECK(js_true("steady.result.sameChart && steady.result.quiet[0]."
	    "length === 2 && steady.result.quiet[0].every(c => "
	    "c.includes('o-running')) && steady.result.quiet[1].length === 2 "
	    "&& steady.result.quiet[1].every(c => c.includes('o-ok'))"));
	run("document.querySelector('.dock > header').click();");
	map_steady_sample("traffic", 12500, 200);
	ATF_CHECK(js_true("!steady.result.sameChart && steady.result.sameLink"
	    " && steady.result.rate.includes('4.0 kb/s')"));

	click_at("svg.topo .tnode[data-arg=ss1] .box");
	wait_js("document.querySelector('.map-panel .iflist "
	    "[data-act=topo-sel-if][data-arg=steady]')", 5);
	run("document.querySelector('.map-panel "
	    "[data-act=topo-sel-if][data-arg=steady]').click();");
	wait_js("document.querySelector('.map-panel .iflist .sel svg.bw')", 5);
	map_steady_sample("selected idle", 12500, 200);
	ATF_CHECK(js_true("steady.result.selected && !steady.result.sameChart "
	    "&& steady.result.rate.includes('0 b/s')"));
	map_steady_sample("counter reset", 100, 200);
	ATF_CHECK(js_true("steady.result.selected && steady.result.sameChart "
	    "&& steady.result.rate.includes('0 b/s')"));
	map_steady_sample("counter recovery", 1350, 200);
	ATF_CHECK(js_true("steady.result.selected && !steady.result.sameChart "
	    "&& steady.result.rate.includes('2.0 kb/s')"));
	map_steady_sample("missing reply", 1350, 404);
	ATF_CHECK(js_true("steady.result.selected && !steady.result.up "
	    "&& steady.result.sameChart"));
	map_steady_sample("recovered reply", 1350, 200);
	ATF_CHECK(js_true("steady.result.selected && steady.result.up "
	    "&& steady.result.rate.includes('0 b/s')"));
	run("steady.restore(); steady.mode = 'warm'; steady.time += 5000; "
	    "steady.linkUp = false; steady.reopen();");
	wait_js("document.querySelector('svg.topo .tlink.p2p.down') && "
	    "document.querySelector('svg.topo .tnode.up.sel[data-arg=ss1]')", 10);
	run("steady.linkUp = true; steady.shape = 'moved'; steady.reopen();");
	wait_js("document.querySelector(\"svg.topo .tlink.p2p.up .hit"
	    "[data-arg*='|10.241.0.5|10.241.0.6']\") && "
	    "!document.querySelector(\"svg.topo .hit[data-arg*='|10.241.0.1|"
	    "10.241.0.2']\")", 10);
	run("steady.shape = 'tunnel'; steady.reopen();");
	wait_js("document.querySelector(\"svg.topo .tlink.tunnel .hit"
	    "[data-arg*='|10.241.0.1|10.241.0.2']\")", 10);
	run("steady.tunnelLocal = '10.241.1.1'; steady.reopen();");
	wait_js("document.querySelector(\"svg.topo .tlink.tunnel .hit"
	    "[data-arg*='|10.241.0.2|10.241.1.1']\")", 10);
	run("steady.tunnelRemote = '10.241.9.1'; steady.reopen();");
	wait_js("!document.querySelector('svg.topo .tlink.tunnel') && "
	    "document.querySelector('svg.topo .tlink.p2p')", 10);
	run("steady.shape = 'missing'; steady.reopen();");
	wait_js("!document.querySelector('svg.topo .tlink') && "
	    "document.querySelector('svg.topo .tnode.up[data-arg=ss2]')", 10);
	run("steady.shape = 'pair'; steady.hosts.push('ss3'); steady.reload();");
	wait_js("steady.loaded && steady.birdKnown && document.querySelector("
	    "'svg.topo .tnode[data-arg=ss3]')", 10);
	run("steady.reopen();");
	wait_js("document.querySelector('svg.topo .tlink.p2p') && document."
	    "querySelector('svg.topo .tnode.up[data-arg=ss3]') && "
	    "document.querySelector('svg.topo .tlink.bgp.up')", 10);
	run("steady.birdFailure = true; steady.reopen();");
	wait_js("!document.querySelector('svg.topo .tlink.bgp') && "
	    "document.querySelector('svg.topo .tlink.p2p')", 10);
	run("steady.hosts = ['ss2','ss3','ss1']; steady.reload();");
	wait_js("steady.loaded && [...document.querySelectorAll('svg.topo "
	    ".tnode[data-arg^=ss]')].map(n => n.dataset.arg).join(',') === "
	    "'ss2,ss3,ss1'", 10);
	ATF_CHECK(js_true("(() => { const p = document.querySelector("
	    "'svg.topo .tlink.p2p .hit'), a = p.getPointAtLength(0), "
	    "b = p.getPointAtLength(p.getTotalLength()); return ['ss1','ss2']."
	    "every(id => { const m = document.querySelector(\"svg.topo "
	    ".tnode[data-arg=\" + id + \"]\").transform.baseVal.consolidate().matrix; "
	    "return [a,b].some(e => Math.hypot(e.x-m.e,e.y-m.f) < 0.3); }); })()"));

	run("steady.shape = 'lan'; steady.reopen();");
	wait_js("document.querySelector('svg.topo .tseg') && document."
	    "querySelectorAll('svg.topo .tlink.lan').length === 3", 10);
	run("window.steady.segment = document.querySelector('svg.topo .tseg')"
	    ".getAttribute('transform');");
	x = js_num("(r => r.x + r.width / 2)(document.querySelector("
	    "'svg.topo .tnode[data-arg=ss1] .box').getBoundingClientRect())");
	y = js_num("(r => r.y + r.height / 2)(document.querySelector("
	    "'svg.topo .tnode[data-arg=ss1] .box').getBoundingClientRect())");
	mouse("pointerMove", x, y);
	mouse("pointerDown", 0, 0);
	mouse("pointerMove", x + 40, y + 30);
	mouse("pointerUp", 0, 0);
	wait_js("document.querySelector('svg.topo .tseg').getAttribute("
	    "'transform') !== steady.segment", 5);
	run("steady.hosts = ['ss2','ss3']; steady.reload();");
	wait_js("steady.loaded && !document.querySelector('svg.topo "
	    ".tnode[data-arg=ss1]') && !document.querySelector('svg.topo "
	    ".tseg') && document.querySelector('svg.topo .tlink.lan')", 10);
}
ATF_TC_CLEANUP(pwa_map_steady, tc)
{

	browser_stop();
}

/*
 * What a pointer move costs the page, measured in the browser: the
 * time spent in arc_on_action (the action and the drawing after it)
 * for forty moves of a host, forty of the map, and forty turns of the
 * wheel, with how many times the SVG was changed meanwhile.  Printed
 * for docs/notes/webgl-map.md; what is asserted is in the caller.
 */
static void
moves_measure(void)
{
	char	s[400];

	ptr_define();
	run("window.raf = () => new Promise(r => requestAnimationFrame(r));"
	    "if (!window.arcT) { window.arcT = []; const f0 = Module."
	    "_arc_on_action; Module._arc_on_action = function (a, b, c) { const "
	    "t = performance.now(); f0.call(this, a, b, c); window.arcT.push("
	    "performance.now() - t); }; }"
	    "window.muts = 0; window.mo = new MutationObserver(ms => { window."
	    "muts += ms.length; });"
	    "window.stat = (t) => { if (!t.length) return 'none'; const s = t."
	    "slice().sort((a, b) => a - b); return 'n=' + t.length + ' mean=' + "
	    "(t.reduce((a, b) => a + b, 0) / t.length).toFixed(1) + ' median=' + "
	    "s[s.length >> 1].toFixed(1) + ' max=' + s[s.length - 1].toFixed(1) "
	    "+ ' ms'; };"
	    "window.dragMoves = async (sel, n) => { const el = document."
	    "querySelector(sel), r = el.getBoundingClientRect(); let x = r.x + "
	    "r.width / 2, y = r.y + r.height / 2; window.lastWires = 0; "
	    "ptr(el, 'pointerdown', x, y); "
	    "for (let i = 0; i < n; i++) { x += 3; y += 2; ptr(document."
	    "documentElement, 'pointermove', x, y); await raf(); await raf(); "
	    "if (i === 0) { "
	    "arcT.length = 0; muts = 0; mo.observe(document.querySelector("
	    "'svg.topo'), { attributes: true, childList: true, subtree: true }); "
	    "} window.lastWires = Math.max(window.lastWires || 0, (window.arcGl "
	    "|| {}).wires || 0); } const out = stat(arcT) + ' svg-changes=' + "
	    "muts + ' canvas-lines=' + window.lastWires; window.lastMuts = muts; "
	    "if (sel.includes('tnode')) { window.hostWires = window.lastWires; "
	    "window.hostMuts = muts; } mo.disconnect(); ptr(document."
	    "documentElement, 'pointerup', x, y); await raf(); await raf(); "
	    "return out; };"
	    "window.wheelMoves = async (n) => { const s = document.querySelector("
	    "'svg.topo'), r = s.getBoundingClientRect(); arcT.length = 0; for "
	    "(let i = 0; i < n; i++) { s.dispatchEvent(new WheelEvent('wheel', { "
	    "deltaY: i % 2 ? 100 : -100, clientX: r.x + r.width / 2, clientY: "
	    "r.y + r.height / 2, bubbles: true, cancelable: true })); await raf(); "
	    "} return stat(arcT); };");
	run("window.res = null; dragMoves('svg.topo .tnode .box', 40).then(s "
	    "=> { window.res = s; }, e => { window.res = 'error: ' + (e.stack || "
	    "e); });");
	wait_js("window.res !== null", 60);
	js_str(s, sizeof(s), "window.res");
	fprintf(stderr, "nodes=%d links=%d host drag: %s\n", (int)js_num(
	    "document.querySelectorAll('svg.topo .tnode').length"), (int)js_num(
	    "document.querySelectorAll('svg.topo .tlink').length"), s);
	ATF_CHECK_MSG(strncmp(s, "error", 5) != 0, "%s", s);
	run("window.res = null; dragMoves('svg.topo .bg', 40).then(s => { "
	    "window.res = s; }, e => { window.res = 'error: ' + (e.stack || e); "
	    "});");
	wait_js("window.res !== null", 60);
	js_str(s, sizeof(s), "window.res");
	fprintf(stderr, "map drag: %s\n", s);
	ATF_CHECK_MSG(strncmp(s, "error", 5) != 0, "%s", s);
	run("window.res = null; wheelMoves(40).then(s => { window.res = s; }, "
	    "e => { window.res = 'error: ' + (e.stack || e); });");
	wait_js("window.res !== null", 60);
	js_str(s, sizeof(s), "window.res");
	fprintf(stderr, "wheel: %s\n", s);
	ATF_CHECK_MSG(strncmp(s, "error", 5) != 0, "%s", s);
	/* The zoom buttons draw the whole map again each: what a move cost
	 * before the canvas took the moving lines, at this size. */
	run("window.res = null; (async () => { arcT.length = 0; for (let i = 0; "
	    "i < 10; i++) { document.querySelector('button[data-act=topo-zoom-' "
	    "+ (i % 2 ? 'out' : 'in') + ']').click(); await raf(); } window.res "
	    "= stat(arcT); })();");
	wait_js("window.res !== null", 120);
	js_str(s, sizeof(s), "window.res");
	fprintf(stderr, "a whole redraw (the zoom buttons): %s\n", s);
	js_str(s, sizeof(s), "JSON.stringify(window.arcGl) + ' ' + (window."
	    "arcGlNote || '')");
	fprintf(stderr, "the layer: %s\n", s);
	usleep(300000);
}

/*
 * The map itself, on the one lab host: over the whole screen (the
 * Fullscreen API, which the browser allows from a click of the hand),
 * its box is the screen and the WebGL canvas is drawn at that size; a
 * redraw keeps the box the screen was given to; F on the map gives it
 * back, as Escape would.
 */
static void
part_map_full(void)
{

	map_open();
	fprintf(stderr, "WebGL 2: %s\n", js_true("window.arcGl.ok") ? "yes" :
	    "no");
	run("window.cw0 = document.querySelector('#map-box').clientWidth;");
	click_at("button[data-act=topo-full]");
	wait_js("document.fullscreenElement === document.querySelector("
	    "'#map-box') && document.querySelector('#map-box').clientWidth > "
	    "window.cw0 && document.querySelector('button[data-act=topo-full]')"
	    ".getAttribute('aria-pressed') === 'true'", 5);
	wait_js("!window.arcGl.ok || document.querySelector('canvas#map-gl')."
	    "width >= Math.floor(document.querySelector('#map-box').clientWidth "
	    "* Math.min(devicePixelRatio, 2)) - 2", 5);
	shot("8-network-fullscreen");
	run("document.querySelector('button[data-act=topo-zoom-in]').click();");
	usleep(300000);
	ATF_CHECK(js_true("document.fullscreenElement === document.querySelector("
	    "'#map-box')"));
	run("const m = document.querySelector('#map-box'); m.focus(); "
	    "m.dispatchEvent(new KeyboardEvent('keydown', { key: 'f', bubbles: "
	    "true }));");
	wait_js("!document.fullscreenElement && document.querySelector('button"
	    "[data-act=topo-full]').getAttribute('aria-pressed') === 'false'", 5);
	moves_measure();
}

/*
 * Draw mode: kept for this viewer; what a line makes picked by its
 * key; a line drawn by the hand lights the hosts that can take it
 * and says why of those that cannot; by the keys (C on a host, an
 * arrow, Enter) it ends in the dialog with its plan beside it and
 * a ghost on the map, which, applied, goes planned or pending as
 * its ends' jobs say; a list says the same for a screen reader.
 */
static void
part_map_draw(void)
{

	map_open();
	ptr_define();
	click_at("button[data-act=topo-draw]");
	wait_js("document.querySelector('button[data-act=topo-draw]')."
	    "getAttribute('aria-pressed') === 'true' && localStorage.getItem("
	    "'arc_topo_draw') === 'on'", 5);
	run("const m = document.querySelector('#map-box'); m.focus(); m."
	    "dispatchEvent(new KeyboardEvent('keydown', { key: 'b', bubbles: "
	    "true }));");
	wait_js("document.querySelector('button[data-act=topo-dkind][data-arg="
	    "bgp]').getAttribute('aria-pressed') === 'true'", 5);
	run("const ns = document.querySelectorAll('svg.topo .tnode'), p = ns[0]"
	    ".querySelector('.port'), r = ns[1].querySelector('.box')."
	    "getBoundingClientRect(); ptr(p, 'pointerdown'); ptr(document."
	    "documentElement, 'pointermove', r.x + r.width / 2, r.y + r.height + "
	    "60);");
	wait_js("(n => n.classList.contains('target') || (n.classList.contains("
	    "'invalid') && n.querySelector('text.why').textContent.length > 3))"
	    "(document.querySelectorAll('svg.topo .tnode')[1])", 5);
	fprintf(stderr, "a BGP session from the first host: %s\n", js_true(
	    "document.querySelectorAll('svg.topo .tnode')[1].classList."
	    "contains('target')") ? "can end at the second" : "cannot end at "
	    "the second, and says why");
	shot("8e-draw-targets");
	run("const r = document.querySelector('svg.topo').getBoundingClientRect(); "
	    "ptr(document.documentElement, 'pointerup', r.x + 5, r.y + r.height "
	    "- 5);");
	run("const m = document.querySelector('#map-box'); m.dispatchEvent(new "
	    "KeyboardEvent('keydown', { key: 't', bubbles: true }));");
	wait_js("document.querySelector('button[data-act=topo-dkind][data-arg="
	    "tunnel]').getAttribute('aria-pressed') === 'true'", 5);
	run("const n = document.querySelector('svg.topo .tnode'); n.focus(); n."
	    "dispatchEvent(new KeyboardEvent('keydown', { key: 'c', bubbles: "
	    "true }));");
	wait_js("document.activeElement && document.activeElement.classList."
	    "contains('kbsel') && document.activeElement.classList.contains("
	    "'target')", 5);
	run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', "
	    "{ key: 'Enter', bubbles: true }));");
	wait_js("document.querySelector('form[data-form=tunnel] section.tun-plan"
	    ".plan-side') && document.querySelector('svg.topo .tghost.s-ghost."
	    "k-tunnel')", 5);
	shot("8e-draw-plan");
	run("const f = document.querySelector('form[data-form=tunnel]'); "
	    "f.persist.checked = false; f.requestSubmit();");
	usleep(500000);
	run("const b = document.querySelector('button[data-act=queue-run]'); "
	    "if (b) b.click();");
	wait_js("document.querySelector('svg.topo .tghost:is(.s-planned, "
	    ".s-pending, .s-live, .failed)')", 30);
	wait_js("document.querySelector('.map-wrap .sr-only ul[aria-label="
	    "Drawn]').textContent.includes('A tunnel between')", 5);
	run("const d = document.querySelector('.dock.open > header'); if (d) "
	    "d.click();");
	shot("8e-draw-applied");
	{
		char	st[200];

		js_str(st, sizeof(st), "document.querySelector('svg.topo .tghost "
		    "text.st').textContent");
		fprintf(stderr, "the tunnel drawn: %s\n", st);
	}
	click_at("button[data-act=topo-draw]");
	wait_js("localStorage.getItem('arc_topo_draw') === 'off'", 5);
}

/*
 * A fleet of 40 hosts and 500 links invented here, every host's
 * agent answered from the browser: a size the map has to stay
 * usable at (a thousand links do not even load in the case's time:
 * every poll's answer rebuilds the links, docs/notes/webgl-map.md).
 * Its links are point to point, each a /30 whose two ends name
 * each other.
 */
static void
part_map_fleet(void)
{

	map_open();
	/* The hosts alone: gw, the vnet jail that runs beside lab, not
	 * drawn (all, then none), so that the host dragged is a host. */
	click_when("button[data-act=topo-vnet]", 10);
	click_at("button[data-act=topo-vnet]");
	wait_js("document.querySelector('button[data-act=topo-vnet]')"
	    ".textContent.includes('none') && !document.querySelector("
	    "'svg.topo .tnode.vjail')", 10);
	run("window.synN = 40; window.synL = 500; window.synSeen = new Set(); "
	    "window.synIfs = (id) => { "
	    "const n = parseInt(id.slice(2)) - 1, out = []; for (let k = 0; k < "
	    "synL; k++) { const a = k % synN, b = (a + 1 + Math.floor(k / synN)) "
	    "% synN; if (a !== n && b !== n) continue; const me = a === n, x = "
	    "(k >> 8) & 255, y = k & 255; out.push({ name: 'p' + k + (me ? 'a' : "
	    "'b'), up: true, ibytes: k * 1000, obytes: k * 500, addresses: [{ "
	    "address: '10.' + x + '.' + y + (me ? '.1' : '.2'), prefixlen: 30, "
	    "destination: '10.' + x + '.' + y + (me ? '.2' : '.1') }] }); } "
	    "return out; }; window.fetch0 = window.fetch; window.fetch = (u, o) "
	    "=> { const s = String(u), m = /host=(sy\\d+)\\/(.*)$/"
	    ".exec(s); if (m) { let body = {}; if (m[2].startsWith("
	    "'arcana-network:network/interfaces')) { body = { "
	    "'arcana-network:output': { time: String(Date.now()), interfaces: "
	    "synIfs(m[1]) } }; synSeen.add(m[1]); if "
	    "(synSeen.size === synN && !window.synOff) { window.synOff = true; "
	    "window.dispatchEvent(new Event('offline')); } } return Promise."
	    "resolve(new Response(JSON.stringify(body), { status: 200, headers: { "
	    "'Content-Type': 'application/json' } })); } if (/\\/restconf\\/data"
	    "\\/arcana-console:hosts(\\?|$)/.test(s) && (!o || !o.method || "
	    "o.method === 'GET')) return fetch0(u, o).then(r => r.text().then("
	    "t => { const j = JSON.parse(t), h = j['arcana-console:hosts']; "
	    "h.host = h.host || []; for (let i = 1; i <= synN; i++) h.host.push("
	    "{ id: 'sy' + String(i).padStart(2, '0'), name: 'n' + i, uri: "
	    "'tcp://n' + i + '.example:4310', local: false }); return new "
	    "Response(JSON.stringify(j), { status: r.status, headers: r.headers "
	    "}); })); "
	    "return fetch0(u, o); };");
	run("const b = document.createElement('button'); b.dataset.act = "
	    "'servers-again'; document.body.appendChild(b); b.click(); "
	    "b.remove();");
	wait_js("document.querySelectorAll('svg.topo .tnode').length === 40 && "
	    "document.querySelectorAll('svg.topo .tlink').length >= 500", 600);
	/*
	 * Measured with the page offline: every host is polled every five
	 * seconds and each answer draws the map again, which at this size
	 * is a page busy with nothing else (docs/notes/webgl-map.md).  The
	 * stub above takes it offline once every host has answered: a
	 * script sent from here waits behind each draw already queued, a
	 * backlog of minutes by the time the links are all there.  Offline
	 * the fleet's stream is closed too: lab's events (its processes',
	 * every few seconds) would each draw the map again in the middle
	 * of the drag, which a busy machine makes last half a minute.
	 */
	run("window.dispatchEvent(new Event('offline'));");
	usleep(3000000);
	click_at("button[data-act=topo-fit]");
	usleep(1000000);
	shot("8-network-500");
	moves_measure();
	/*
	 * Which backend drew: WebGPU only where the browser has it and gave
	 * a device, else WebGL 2 (this headless Chromium has none unless
	 * started for it: pwa_mapgpu), else the SVG alone.  While a host
	 * is dragged its lines are the canvas's and the SVG changes only
	 * by the host's own transform, once a move, not a thousand links.
	 */
	ATF_CHECK(js_true("!navigator.gpu ? window.arcGl.gpu === 0 && "
	    "window.arcGl.backend === 'webgl2' : window.arcGl.gpu === 2 ? "
	    "window.arcGl.backend === 'webgpu' : window.arcGl.backend === "
	    "'webgl2'"));
	ATF_CHECK_MSG(js_true("!window.arcGl.ok || (window.hostWires > 0 && "
	    "window.hostMuts <= 100)"), "the host dragged: canvas-lines=%d "
	    "svg-changes=%d", (int)js_num("window.hostWires || 0"),
	    (int)js_num("window.hostMuts || 0"));
	/* The hand let go: the SVG's lines are drawn again, none hidden. */
	wait_js("!document.querySelector('svg.topo .tlink.moving') && "
	    "window.arcGl.wires === 0", 5);
}

/* The same map, moved by the WebGPU backend, in a browser started with
 * WebGPU on; skipped where it gives no device, or where it took the
 * device away at any time. */
static void
part_mapgpu(void)
{
	char	note[300];
	double	losts;
	int	i;
	bool	be;

	/*
	 * Every device lost, counted the moment the page hears of it (it
	 * says why at once, its report of the count waits for the next
	 * frame drawn): the browser can take it away at any time, also
	 * after a probe, in the middle of a drag.
	 */
	run("window.glLosts = 0; Object.defineProperty(window, 'arcGlNote', "
	    "{ configurable: true, get() { return window.glNote; }, set(v) { "
	    "window.glNote = v; window.glLosts++; } });");
	run("document.querySelector('button[data-act=select-network]').click()");
	wait_js("document.querySelector('svg.topo .tnode.up') && window.arcGl "
	    "!== undefined && window.arcGl.gpu !== 1", 30);
	if (!js_true("navigator.gpu && (window.arcGl.gpu === 2 || "
	    "window.glLosts > 0)"))
		atf_tc_skip("this headless Chromium gives no WebGPU device");
	/* Offline, as in part_map: a host's answer draws the whole map
	 * again, and a drag slowed by a busy machine sees more of them. */
	run("window.dispatchEvent(new Event('offline'));");
	usleep(2000000);
	be = js_true("window.arcGl.backend === 'webgpu'");
	moves_measure();
	shot("8-network-webgpu");
	if (js_true("window.glLosts === 0")) {
		ATF_CHECK(be);
		ATF_CHECK_MSG(js_true("window.hostWires > 0 && window.hostMuts "
		    "<= 100"), "the host dragged: canvas-lines=%d "
		    "svg-changes=%d", (int)js_num("window.hostWires || 0"),
		    (int)js_num("window.hostMuts || 0"));
		return;
	}
	/*
	 * A device the browser takes away (SwiftShader's WebGPU in headless
	 * Chromium does, "Device was destroyed"): asked for again, and
	 * after the third, or a request it refuses, the map is WebGL 2's,
	 * on a fresh canvas; the drag goes on there.  Measured again once
	 * a frame was drawn after the last loss (a resize draws the map,
	 * and the frames with it, where none runs), and again if a device
	 * goes in the middle: three at most.
	 */
	for (i = 0;; i++) {
		ATF_REQUIRE_MSG(i <= 3, "devices lost after the fallback");
		wait_js("(window.arcGl.ok && window.arcGl.losts === window."
		    "glLosts) || window.dispatchEvent(new Event('resize')) && "
		    "false", 30);
		losts = js_num("window.glLosts");
		moves_measure();
		if (js_num("window.glLosts") == losts)
			break;
	}
	ATF_REQUIRE(js_true("window.hostWires > 0 && window.hostMuts <= 100"));
	js_str(note, sizeof(note), "window.arcGlNote || ''");
	atf_tc_skip("this headless Chromium's WebGPU device does not last "
	    "(%s); the fallback to WebGL 2 worked", note);
}

ATF_TC_WITH_CLEANUP(pwa_mapgpu);
ATF_TC_HEAD(pwa_mapgpu, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network map drawn by WebGPU, where headless Chromium has it");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_mapgpu, tc)
{

#ifndef ARC_WEBGPU
	atf_tc_skip("the page is built without WebGPU (WITH_WEBGPU)");
#endif
	browser_flags = ",\"--enable-unsafe-webgpu\",\"--enable-features=Vulkan\","
	    "\"--use-angle=swiftshader\"";
	prologue(tc, 2);
	part_mapgpu();
}
ATF_TC_CLEANUP(pwa_mapgpu, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_map_full);
ATF_TC_HEAD(pwa_map_full, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network map: over the whole screen, and moved");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_map_full, tc)
{

	prologue(tc, 2);
	part_map_full();
}
ATF_TC_CLEANUP(pwa_map_full, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_map_draw);
ATF_TC_HEAD(pwa_map_draw, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network map's draw mode: a BGP session and a tunnel drawn by the pointer and by the keys");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_map_draw, tc)
{

	prologue(tc, 2);
	part_map_draw();
}
ATF_TC_CLEANUP(pwa_map_draw, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_map_fleet);
ATF_TC_HEAD(pwa_map_fleet, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network map of 40 hosts and 500 links, moved");
	atf_tc_set_md_var(tc, "timeout", "900");
}
ATF_TC_BODY(pwa_map_fleet, tc)
{

	prologue(tc, 2);
	part_map_fleet();
}
ATF_TC_CLEANUP(pwa_map_fleet, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_hosts);
ATF_TC_HEAD(pwa_plugins_hosts, tc)
{

	atf_tc_set_md_var(tc, "descr", "Two hosts with a service of one name, and a vnet jail's network");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_plugins_hosts, tc)
{

	prologue(tc, 1);
	part_plugins_hosts();
}
ATF_TC_CLEANUP(pwa_plugins_hosts, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_wg);
ATF_TC_HEAD(pwa_plugins_wg, tc)
{

	atf_tc_set_md_var(tc, "descr", "A plugin installed from its tab, and WireGuard: a key, peers and clients");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_plugins_wg, tc)
{

	prologue(tc, 1);
	part_plugins_wg();
}
ATF_TC_CLEANUP(pwa_plugins_wg, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_ipsec);
ATF_TC_HEAD(pwa_plugins_ipsec, tc)
{

	atf_tc_set_md_var(tc, "descr", "strongSwan: the host's key, a connection, its certificates and a child");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_plugins_ipsec, tc)
{

	prologue(tc, 1);
	part_plugins_ipsec();
}
ATF_TC_CLEANUP(pwa_plugins_ipsec, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_bird);
ATF_TC_HEAD(pwa_plugins_bird, tc)
{

	atf_tc_set_md_var(tc, "descr", "BIRD: its protocols, routes and configuration, by parts and by forms");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_plugins_bird, tc)
{

	ATF_REQUIRE(setenv("FAKEROUTEDUMP", "1", 1) == 0);
	prologue(tc, 1);
	/* An oversized live routing table must not stop the BGP form's
	 * candidate edit and commit below. Verify that the fault is active. */
	run("window.routing = null; (async () => { "
	    "const hosts = await fetch('/restconf/data/arcana-console:hosts')"
	    ".then(r => r.json()); const id = hosts['arcana-console:hosts']"
	    ".host[0].id; const path = '/arcana-fleet:fleet/host=' + id + "
	    "'/ietf-routing:routing'; const ds = '/restconf/ds/ietf-datastores:'; "
	    "const live = await fetch(ds + 'operational' + path); "
	    "const config = await fetch(ds + 'running' + path); "
	    "window.routing = { live: live.status, error: await live.text(), "
	    "running: config.status, config: await config.text() }; })();");
	wait_js("window.routing !== null", 20);
	ATF_REQUIRE_MSG(js_true("window.routing.live >= 400 && "
	    "window.routing.error.includes('Cannot allocate memory')"),
	    "the live route dump did not hit the test's memory error");
	ATF_CHECK_MSG(js_true("window.routing.running === 200 && "
	    "window.routing.config.includes('ipv4-master')"),
	    "the running routing datastore could not be read");
	part_plugins_bird();
}
ATF_TC_CLEANUP(pwa_plugins_bird, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_netmap);
ATF_TC_HEAD(pwa_plugins_netmap, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network map of two hosts: its legend, labels, drags and panel");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_plugins_netmap, tc)
{

	prologue(tc, 2);
	part_netsect_map();
}
ATF_TC_CLEANUP(pwa_plugins_netmap, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_netdraw);
ATF_TC_HEAD(pwa_plugins_netdraw, tc)
{

	atf_tc_set_md_var(tc, "descr", "Tunnels, WireGuard, BGP and OSPF drawn between two hosts on the map");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_plugins_netdraw, tc)
{

	prologue(tc, 2);
	part_netsect_draw();
}
ATF_TC_CLEANUP(pwa_plugins_netdraw, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_netpaths);
ATF_TC_HEAD(pwa_plugins_netpaths, tc)
{

	atf_tc_set_md_var(tc, "descr", "The network section: a path, a vnet jail, nexthop groups, traceroute, and routing across the fleet");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_plugins_netpaths, tc)
{

	prologue(tc, 2);
	part_netsect_paths();
}
ATF_TC_CLEANUP(pwa_plugins_netpaths, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_plugins_safefuse);
ATF_TC_HEAD(pwa_plugins_safefuse, tc)
{

	atf_tc_set_md_var(tc, "descr", "A change that waits for its confirmation burns down a fuse on the map");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_plugins_safefuse, tc)
{

	prologue(tc, 1);
	part_safefuse();
}
ATF_TC_CLEANUP(pwa_plugins_safefuse, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_scale);
ATF_TC_HEAD(pwa_scale, tc)
{

	atf_tc_set_md_var(tc, "descr", "The map of build/lab/scale-lab.sh's fleet, of any size and shape: no node over another (skipped without the lab)");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(pwa_scale, tc)
{

	part_scale(tc);
}
ATF_TC_CLEANUP(pwa_scale, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_mesh);
ATF_TC_HEAD(pwa_mesh, tc)
{

	atf_tc_set_md_var(tc, "descr", "The five-node lab on the map: boxes, the diagram, a routing table picked (skipped without the lab)");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_mesh, tc)
{

	part_mesh(tc);
}
ATF_TC_CLEANUP(pwa_mesh, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_zfs);
ATF_TC_HEAD(pwa_storage_zfs, tc)
{

	atf_tc_set_md_var(tc, "descr", "Storage: pools, datasets, snapshots, disks, mounts and fstab");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_zfs, tc)
{

	prologue(tc, 2);
	part_storage_zfs();
}
ATF_TC_CLEANUP(pwa_storage_zfs, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_host_gaps);
ATF_TC_HEAD(pwa_host_gaps, tc)
{

	atf_tc_set_md_var(tc, "descr", "/dev mounted over and devd down said on the mounts; a service's stale pidfile said and mended by its job");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_host_gaps, tc)
{

	prologue(tc, 1);
	part_host_gaps();
}
ATF_TC_CLEANUP(pwa_host_gaps, tc)
{

	(void)system("pkill -f \"$(pwd)/staled\" 2>/dev/null");
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_kernel);
ATF_TC_HEAD(pwa_storage_kernel, tc)
{

	atf_tc_set_md_var(tc, "descr", "The kernel's modules and memory, and sysctl: set, kept, for the next boot, the whole tree");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_kernel, tc)
{

	prologue(tc, 2);
	part_storage_kernel();
}
ATF_TC_CLEANUP(pwa_storage_kernel, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_procs);
ATF_TC_HEAD(pwa_storage_procs, tc)
{

	atf_tc_set_md_var(tc, "descr", "Processes, logs, events as they happen, and utilization");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_procs, tc)
{
	int	n;

	/* The sleep it starts is given nice 7: below the suite's own
	 * where it runs niced, which a process that is not root cannot
	 * go back to. */
	errno = 0;
	if ((n = getpriority(PRIO_PROCESS, 0)) > 0 && errno == 0)
		atf_tc_skip("the suite runs at nice %d: a process given nice "
		    "7 needs less, which a process that is not root cannot "
		    "go back to", n);
	prologue(tc, 2);
	part_storage_procs();
}
ATF_TC_CLEANUP(pwa_storage_procs, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_certs);
ATF_TC_HEAD(pwa_storage_certs, tc)
{

	atf_tc_set_md_var(tc, "descr", "The certificates OpenSSL trusts, and the base system's sshd");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_certs, tc)
{

	prologue(tc, 2);
	part_certs();
	part_ssh();
}
ATF_TC_CLEANUP(pwa_storage_certs, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_system);
ATF_TC_HEAD(pwa_storage_system, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host's NTP, periodic, service jails, securelevel, MAC, devfs, syslog and hardening");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_system, tc)
{

	prologue(tc, 2);
	part_system();
}
ATF_TC_CLEANUP(pwa_storage_system, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_system_jail);
ATF_TC_HEAD(pwa_system_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail picked in the System and Logs tabs: its periodic and its syslog.conf written beneath its root, the host's left");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_system_jail, tc)
{

	prologue(tc, 2);
	part_system_jail();
}
ATF_TC_CLEANUP(pwa_system_jail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_cron_jail);
ATF_TC_HEAD(pwa_cron_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "cron in a jail picked in the System tab: an entry added, edited and deleted from the page, each written to Arcana's file beneath the jail's root, the host's left; its next runs in the jail's time zone, a variable set and unset, cron started and enabled in the jail, its log shown");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_cron_jail, tc)
{

	prologue(tc, 2);
	part_cron_jail();
}
ATF_TC_CLEANUP(pwa_cron_jail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_mail);
ATF_TC_HEAD(pwa_storage_mail, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Mail tab: OpenSMTPD's form, its tables, its text, its queue's limit");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_mail, tc)
{

	prologue(tc, 2);
	part_mail();
}
ATF_TC_CLEANUP(pwa_storage_mail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_relay);
ATF_TC_HEAD(pwa_storage_relay, tc)
{

	atf_tc_set_md_var(tc, "descr", "The FEC relay tab: its flags, its ratios, a comparison, a profile, its history");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_storage_relay, tc)
{

	prologue(tc, 2);
	part_relay();
}
ATF_TC_CLEANUP(pwa_storage_relay, tc)
{

	browser_stop();
}

/* The host and a jail share the same display name. Jobs and reads are
 * answered in the browser; the disposable Agent only provides inventory. */
static void
part_service_jail_scope(const atf_tc_t *tc, bool mail)
{
	FILE	*fp;

	prologue(tc, 2);
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	ATF_REQUIRE(fputs("lab 91 inherit /jails/lab\n", fp) >= 0);
	ATF_REQUIRE(fclose(fp) == 0);
	run(mail ? "window.scopeMail = true;" : "window.scopeMail = false;");
	run("const mail = scopeMail, kind = mail ? 'smtpd' : 'speeder', "
	    "prefix = mail ? 'ml' : 'rl', field = mail ? 'domains' : 'remote'; "
	    "const s = window.serviceScope = {jobs: [], finish: [], "
	    "held:[], hold:false, applied:false, monitor:61, monitorReads:0, "
	    "jobReads:0}; "
	    "s.base = jail => mail ? (jail || 'host') + '.example.test' : "
	    "'192.0.2.' + (jail === 'lab' ? 62 : jail === 'gw' ? 63 : 61) + "
	    "':19000'; s.draft = mail ? 'draft.example.test' : "
	    "'192.0.2.68:19000'; "
	    "s.where = () => document.querySelector('select[data-input=' + "
	    "prefix + '-where]'); "
	    "s.pick = jail => { const e = s.where(); e.value = jail; "
	    "e.dispatchEvent(new Event('input', {bubbles:true})); }; "
	    "s.field = () => document.querySelector('form[data-form=' + "
	    "prefix + '-conf] [name=' + field + ']'); "
	    "s.summary = () => document.querySelector((mail ? '.mailview' : "
	    "'.relayview') + ' dl.kv')?.textContent || ''; "
	    "const title = t => t.textContent.startsWith(mail ? 'smtpd.conf' : "
	    "'speederv2'); s.done = () => "
	    "[...document.querySelectorAll('.dock .op.o-ok .t')].filter(title)"
	    ".length; s.title = () => "
	    "[...document.querySelectorAll('.dock .op .t')].find(title)"
	    "?.textContent; "
	    "s.edit = () => { s.editor = s.field(); s.editor.value = s.draft; "
	    "s.editor.focus(); s.editor.setSelectionRange(3,3); }; "
	    "s.intact = () => s.field() === s.editor && "
	    "document.activeElement === s.editor && s.editor.value === s.draft "
	    "&& s.editor.selectionStart === 3; "
	    "s.release = () => { s.hold = false; "
	    "s.held.splice(0).forEach(f => f()); }; "
	    "const send = window.fetch, response = body => new Response("
	    "JSON.stringify(body), {headers:"
	    "{'Content-Type':'application/yang-data+json'}}), "
	    "reply = (mod, body) => response({[mod + ':output']:body}); "
	    "window.fetch = (u, o) => { const p = new URL(u.url || u, "
	    "location.href).pathname; "
	    "if (p.endsWith('/arcana-' + kind + ':' + kind + '/read')) { "
	    "const jail = JSON.parse(o.body)['arcana-' + kind + ':input']"
	    ".jail || ''; const v = jail === 'lab' && s.applied ? s.draft : "
	    "s.base(jail); "
	    "if (s.fail) return Promise.resolve(new Response(JSON.stringify("
	    "{'ietf-restconf:errors':{error:[{'error-tag':'operation-failed', "
	    "'error-message':'fixture service read failed'}]}}), {status:503, "
	    "headers:{'Content-Type':'application/yang-data+json'}})); "
	    "const body = mail ? {installed:true, running:true, enabled:true, "
	    "spec:JSON.stringify({listeners:[{on:'localhost'}], domains:[v]})} "
	    ": {installed:true, role:'client', jail, "
	    "flags:'-c -l127.0.0.1:18000 -r'+v, "
	    "listen:'127.0.0.1:18000', remote:v}; "
	    "const r = reply('arcana-' + kind, body); "
	    "if (s.hold) return new Promise(f => s.held.push(() => f(r))); "
	    "return Promise.resolve(r); } "
	    "if (p.endsWith('/arcana-probe:probes/read')) { s.monitorReads++; "
	    "return Promise.resolve(reply('arcana-probe', "
	    "{target:['', 'lab', 'gw'].map(jail => ({id:'fec-raw', jail, "
	    "address:'198.51.100.'+s.monitor}))})); } "
	    "if (p.endsWith('/arcana-jobs:jobs')) { s.jobReads++; "
	    "return Promise.resolve(response({'arcana-jobs:jobs':{lanes:3}})); "
	    "} if (p.endsWith('/arcana-jobs:submit')) { "
	    "const job = JSON.parse(o.body)['arcana-jobs:input'].change[0]; "
	    "s.jobs.push(job[kind]); return Promise.resolve(reply('arcana-jobs', "
	    "{id:[String(4241+s.jobs.length)]})); } "
	    "const id = p.match(/arcana-jobs:jobs\\/job=(424[2345])\\/read$/); "
	    "if (id) return new Promise(f => { s.finish[Number(id[1])-4242] = "
	    "() => f(reply('arcana-jobs', {state:'done',ok:true})); }); "
	    "return send(u, o); };");
	host_open("lab");
	host_tab("jails");
	click_when(".hostbar button[data-act=refresh]", 10);
	host_tab("jobs");
	wait_js("document.querySelector('#jobs-lanes')?.value === '3'", 10);
	host_tab(mail ? "mail" : "relay");
	wait_js("serviceScope.where()?.querySelector('option[value=lab]') && "
	    "serviceScope.where()?.querySelector('option[value=gw]')", 15);
	run("serviceScope.pick('')");
	wait_js("serviceScope.summary().includes(serviceScope.base(''))", 10);
	run("serviceScope.pick('lab')");
	wait_js("serviceScope.summary().includes(serviceScope.base('lab'))", 10);
	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	run("serviceScope.field().form.requestSubmit()");
	queued_run();
	wait_js("serviceScope.finish[0]", 10);
	ATF_REQUIRE(js_true("serviceScope.jobs[0].jail === 'lab'"));

	run("serviceScope.pick('')");
	wait_js("serviceScope.summary().includes(serviceScope.base(''))", 10);
	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	if (!mail)
		wait_js("document.querySelector('.relay-impact')?.textContent"
		    ".includes('198.51.100.61')", 10);
	run("document.querySelector('.dock:not(.open) > header')?.click(); "
	    "const s = serviceScope; s.edit(); s.hold = true; "
	    "s.before = s.monitorReads;");
	/* Hold the periodic config read, so the next periodic pass cannot
	 * refresh the monitor inventory on the completion's behalf. */
	if (!mail)
		wait_js("serviceScope.held.length && "
		    "serviceScope.monitorReads > serviceScope.before", 10);
	run("const s = serviceScope; s.monitor = 64; s.completedTitle = s.title(); "
	    "s.priorJobs = s.jobReads; s.finish[0]()");
	wait_js("serviceScope.done() === 1 && "
	    "serviceScope.jobReads > serviceScope.priorJobs", 10);
	ATF_REQUIRE_MSG(js_true("serviceScope.intact()"),
	    "a jail job discarded the same-named host's draft or focus");
	ATF_CHECK_MSG(js_true("serviceScope.completedTitle && "
	    "[...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes(serviceScope.completedTitle + ': done'))"),
	    "the completion toast omitted the submitted job's title");
	if (!mail)
		wait_js("document.querySelector('.relay-impact')?.textContent"
		    ".includes('198.51.100.64')", 10);
	run("serviceScope.release(); serviceScope.editor.form.requestSubmit()");
	queued_run();
	wait_js("serviceScope.finish[1]", 10);
	ATF_REQUIRE(js_true("!serviceScope.jobs[1].jail"));

	run("serviceScope.pick('lab')");
	wait_js("serviceScope.summary().includes(serviceScope.base('lab'))", 10);
	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	run("const s = serviceScope; s.edit(); s.hold = true; s.finish[1]();");
	wait_js("serviceScope.done() === 2", 10);
	ATF_REQUIRE_MSG(js_true("serviceScope.intact()"),
	    "a host job discarded the same-named jail's draft or focus");

	run("serviceScope.release(); serviceScope.editor.form.requestSubmit()");
	queued_run();
	wait_js("serviceScope.finish[2]", 10);
	ATF_REQUIRE(js_true("serviceScope.jobs[2].jail === 'lab' && "
	    "serviceScope.jobs[2].verb === 'conf' && (scopeMail ? "
	    "JSON.parse(serviceScope.jobs[2].text).domains[0] === "
	    "serviceScope.draft : serviceScope.jobs[2].args.includes("
	    "'remote=' + serviceScope.draft))"));
	run("const s = serviceScope; s.applied = true; s.hold = true; "
	    "s.finish[2]()");
	wait_js("serviceScope.done() === 3 && !serviceScope.summary()", 10);
	run("serviceScope.release()");
	wait_js("serviceScope.summary().includes(serviceScope.draft)", 10);

	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	run("serviceScope.edit(); serviceScope.pick('gw');");
	wait_js("serviceScope.summary().includes(serviceScope.base('gw'))", 10);
	ATF_CHECK_MSG(!js_true("serviceScope.editor.isConnected"),
	    "choosing a different jail retained the old editor");
	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	run("serviceScope.field().form.requestSubmit()");
	queued_run();
	wait_js("serviceScope.finish[3]", 10);
	ATF_REQUIRE(js_true("serviceScope.jobs[3].jail === 'gw'"));

	run("serviceScope.pick('lab')");
	wait_js("serviceScope.summary().includes(serviceScope.draft)", 10);
	click_when(mail ? "button[data-act=ml-conf]" :
	    "button[data-act=rl-conf]", 10);
	run("const s = serviceScope; s.edit(); s.hold = true; s.finish[3]()");
	wait_js("serviceScope.done() === 4", 10);
	ATF_REQUIRE_MSG(js_true("serviceScope.intact()"),
	    "a job in another jail discarded the selected jail's draft or focus");

	run("serviceScope.release(); serviceScope.fail = true; "
	    "document.querySelector('.hostbar button[data-act=refresh]').click()");
	wait_js("document.querySelector('main').textContent.includes("
	    "'fixture service read failed')", 10);
	run("serviceScope.fail = false;");
	click_when(mail ? "button[data-act=ml-retry]" :
	    "button[data-act=rl-retry]", 10);
	wait_js("serviceScope.where()?.value === 'lab' && "
	    "(serviceScope.summary().includes(serviceScope.draft) || "
	    "serviceScope.field()?.value.trim() === serviceScope.draft)", 10);
}

ATF_TC_WITH_CLEANUP(pwa_relay_jail_scope);
ATF_TC_HEAD(pwa_relay_jail_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "Relay jobs respect the selected jail "
	    "while comparison data is still refreshed for the host");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_relay_jail_scope, tc)
{

	part_service_jail_scope(tc, false);
}
ATF_TC_CLEANUP(pwa_relay_jail_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_mail_jail_scope);
ATF_TC_HEAD(pwa_mail_jail_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "Mail jobs respect the selected jail "
	    "even when a jail and host share a name");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_mail_jail_scope, tc)
{

	part_service_jail_scope(tc, true);
}
ATF_TC_CLEANUP(pwa_mail_jail_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_relay_host_scope);
ATF_TC_HEAD(pwa_relay_host_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "An unrelated host's relay completion "
	    "preserves the open Relay draft, with comparison scoped to its host");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_relay_host_scope, tc)
{

	prologue(tc, 2);
	run("window.relayScope = {a: '', b: '', reply: null, oldMonitor: false, "
	    "hold: false, held: [], jailRead: false}; "
	    "const send = window.fetch; fetch('/restconf/data/arcana-console:"
	    "hosts').then(r => r.json()).then(j => { const h = "
	    "j['arcana-console:hosts'].host; relayScope.a = "
	    "h.find(x => x.name === 'lab').id; relayScope.b = "
	    "h.find(x => x.name === 'lab2').id; }); "
	    "const reply = (mod, body) => new Response(JSON.stringify("
	    "{[mod + ':output']: body}), {headers: "
	    "{'Content-Type':'application/yang-data+json'}}); "
	    "window.fetch = (u, o) => { const p = new URL(String(u.url || u), "
	    "location.href).pathname; const id = p.split('/').find("
	    "k => k.startsWith('host='))?.slice(5); "
	    "const s = relayScope; const isA = id === s.a, isB = id === s.b; "
	    "if (!isA && !isB) return send(u, o); "
	    "if (p.endsWith('/arcana-speeder:speeder/read')) { const jail = "
	    "JSON.parse(o.body)['arcana-speeder:input'].jail; "
	    "if (jail === 'gw') s.jailRead = true; "
	    "const remote = jail ? '192.0.2.63:19000' : "
	    "isA ? '192.0.2.61:19000' : '192.0.2.62:19000'; "
	    "const r = reply('arcana-speeder', {installed: true, role: 'client', "
	    "flags: '-c -l127.0.0.1:18000 -r' + remote, "
	    "listen: '127.0.0.1:18000', remote, jail}); "
	    "if (isB && s.hold) return new Promise(resolve => "
	    "s.held.push(() => resolve(r))); return Promise.resolve(r); } "
	    "if (p.endsWith('/arcana-probe:probes/read')) { "
	    "const r = reply('arcana-probe', {target: isA ? "
	    "[{id:'fec-raw', address:'198.51.100.61'}] : []}); "
	    "return Promise.resolve(r); } "
	    "if (isA && p.endsWith('/arcana-jobs:submit')) return "
	    "Promise.resolve(reply('arcana-jobs', {id: ['4242']})); "
	    "if (isA && p.endsWith('/arcana-jobs:jobs/job=4242/read')) return "
	    "new Promise(resolve => { s.reply = () => resolve("
	    "reply('arcana-jobs', {state:'done', ok:true})); }); "
	    "return send(u, o); };");
	wait_js("relayScope.a && relayScope.b", 10);
	host_tab("relay");
	wait_js("document.querySelector('.relay-impact')?.textContent"
	    ".includes('198.51.100.61')", 20);
	click_when("button[data-act=rl-conf]", 10);
	run("document.querySelector('form[data-form=rl-conf]').requestSubmit()");
	queued_run();
	wait_js("relayScope.reply", 10);

	/* Catch even one draw of A's comparison on B before periodic reads. */
	run("const s = relayScope; s.watch = new MutationObserver(() => { "
	    "if (document.querySelector('.hostbar[data-server=lab2]') && "
	    "document.querySelector('.relayview dl.kv')?.textContent"
	    ".includes('192.0.2.62:19000') && document.querySelector("
	    "'.relay-impact')?.textContent.includes('198.51.100.61')) "
	    "s.oldMonitor = true; }); s.watch.observe(document.body, "
	    "{childList:true, subtree:true, characterData:true});");
	host_open("lab2");
	host_tab("relay");
	wait_js("document.querySelector('.relayview dl.kv')?.textContent"
	    ".includes('192.0.2.62:19000')", 20);
	ATF_CHECK_MSG(js_true("!relayScope.oldMonitor && !document.querySelector("
	    "'.relay-impact')?.textContent.includes('198.51.100.61')"),
	    "the selected host showed the other host's monitor comparison");
	run("relayScope.watch.disconnect(); "
	    "const d = document.querySelector('.dock:not(.open) > header'); "
	    "if (d) d.click();");
	click_when("button[data-act=rl-conf]", 10);
	run("const s = relayScope; s.editor = document.querySelector("
	    "'form[data-form=rl-conf] [name=remote]'); "
	    "s.editor.value = '192.0.2.68:19000'; s.editor.focus(); "
	    "s.editor.setSelectionRange(2, 2); s.hold = true; s.reply();");
	wait_js("Array.from(document.querySelectorAll('.dock .op.o-ok')).some(o "
	    "=> o.querySelector('.t')?.textContent.startsWith('speederv2') && "
	    "o.querySelector('.s')?.textContent === 'lab')", 10);
	ATF_CHECK_MSG(js_true("document.querySelector('form[data-form=rl-conf] "
	    "[name=remote]') === relayScope.editor && document.activeElement "
	    "=== relayScope.editor && relayScope.editor.selectionStart === 2 && "
	    "relayScope.editor.value === '192.0.2.68:19000'"),
	    "the other host's job completion discarded the Relay draft or focus");
	run("relayScope.hold = false; relayScope.held.splice(0).forEach(f => f())");

	/* A deliberate host or jail change still replaces the previous editor. */
	host_open("lab");
	host_tab("relay");
	wait_js("document.querySelector('.relayview dl.kv')?.textContent"
	    ".includes('192.0.2.61:19000')", 20);
	ATF_CHECK_MSG(!js_true("relayScope.editor.isConnected"),
	    "switching hosts retained the previous host's Relay editor");
	run("if (!document.querySelector('form[data-form=rl-conf]')) "
	    "document.querySelector('button[data-act=rl-conf]').click(); "
	    "relayScope.editor = document.querySelector('form[data-form=rl-conf] "
	    "[name=remote]'); relayScope.editor.value = '192.0.2.67:19000'; "
	    "const p = document.querySelector('select[data-input=rl-where]'); "
	    "p.value = 'gw'; p.dispatchEvent(new Event('input', {bubbles:true}));");
	wait_js("relayScope.jailRead && document.querySelector('.relayview "
	    "dl.kv')?.textContent.includes('192.0.2.63:19000')", 20);
	ATF_CHECK_MSG(!js_true("relayScope.editor.isConnected"),
	    "switching jails retained the previous scope's Relay editor");
}
ATF_TC_CLEANUP(pwa_relay_host_scope, tc)
{

	browser_stop();
}

/* A refreshed inventory can move both automatically selected plugins. */
ATF_TC_WITH_CLEANUP(pwa_service_inventory_move);
ATF_TC_HEAD(pwa_service_inventory_move, tc)
{

	atf_tc_set_md_var(tc, "descr", "Mail and Relay follow automatic plugin "
	    "moves, with each view's read and editor scoped to its selected jail");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_service_inventory_move, tc)
{

	prologue(tc, 1);
	run("const fetch0 = window.fetch, send = WebSocket.prototype.send; "
	    "const s = window.pluginMove = {at:'one', spare:'spare', hold:false, "
	    "pending:[], reads:[], jobs:0}; "
	    "const rows = () => ({'arcana-jails:jails':{jail:"
	    "['one','two',s.spare].map((name,i) => ({name,jid:80+i,"
	    "state:'running',vnet:true,plugin:name === s.at ? "
	    "['smtpd','speederv2'] : []}))}}); "
	    "const reply = (obj,status=200) => new Response(JSON.stringify(obj), "
	    "{status,headers:{'Content-Type':'application/yang-data+json'}}); "
	    "WebSocket.prototype.send = function(t) { "
	    "if (typeof t === 'string' && this.url.endsWith('/api/stream')) { "
	    "const m = JSON.parse(t); if (m.path === 'arcana-jails:jails') { "
	    "s.sid = m.server; const body = rows(); queueMicrotask(() => "
	    "this.dispatchEvent(new MessageEvent('message', "
	    "{data:JSON.stringify({id:m.id,status:200,reply:body})}))); "
	    "return; } } return send.call(this,t); }; "
	    "window.fetch = async (u,o) => { const p = new URL(u.url || u, "
	    "location.href).pathname, host=p.split('/').find(x=>x.startsWith('host=')); "
	    "if (!host) return fetch0(u,o); "
	    "if (p.endsWith('/arcana-jails:jails')) { s.sid = host.slice(5); "
	    "return reply(rows()); } "
	    "if (p.endsWith('/arcana-host:host')) { const r = await fetch0(u,o); "
	    "if (!r.ok) return r; const j = await r.json(); "
	    "if (j['arcana-host:host']) j['arcana-host:host'].plugin = []; "
	    "return reply(j); } "
	    "if (p.endsWith('/arcana-jobs:submit')) { s.jobs++; "
	    "return reply({'ietf-restconf:errors':{error:[{"
	    "'error-message':'Unexpected fixture job'}]}},400); } "
	    "const m=p.endsWith('/arcana-smtpd:smtpd/read') ? 'arcana-smtpd' : "
	    "p.endsWith('/arcana-speeder:speeder/read') ? 'arcana-speeder' : ''; "
	    "if (!m) return fetch0(u,o); "
	    "const jail = JSON.parse(o.body)[m+':input'].jail || 'host'; "
	    "s.reads.push([m,jail]); "
	    "const remote = '192.0.2.'+(jail==='one'?61:jail==='two'?62:63)+"
	    "':19000'; const body = m === 'arcana-smtpd' ? "
	    "{installed:true,running:true,enabled:true,jail,spec:JSON.stringify("
	    "{listeners:[{on:'localhost'}],domains:[jail+'.example.test']})} : "
	    "{installed:true,running:true,role:'client',"
	    "flags:'-c -l127.0.0.1:18000 -r'+remote,"
	    "listen:'127.0.0.1:18000',remote,jail}; "
	    "const r = reply({[m+':output']:body}); "
	    "if (jail === 'two' && s.hold) "
	    "return new Promise(resolve => s.pending.push(() => resolve(r))); "
	    "return r; };");
	run("const s = pluginMove; "
	    "s.mail = () => document.querySelector('.mailview dl.kv')?.textContent; "
	    "s.relay = () => document.querySelector('.relayview dl.kv')?.textContent; "
	    "s.pick = p => document.querySelector('[data-input='+p+'-where]'); "
	    "s.editor = p => document.querySelector(p === 'ml' ? "
	    "'form[data-form=ml-conf] [name=domains]' : "
	    "'form[data-form=rl-conf] [name=remote]'); "
	    "s.announce = () => window.arcanaStream.dispatchEvent("
	    "new MessageEvent('fleet',{data:JSON.stringify({"
	    "'ietf-restconf:notification':{'arcana-fleet:fleet':{host:[{id:s.sid,"
	    "'arcana-events:event':{kind:'arcana-events:jail-state',"
	    "'jail-state':{jail:s.at,state:'running'}}}]}}})})); "
	    "s.release = () => {s.hold=false;s.pending.splice(0).forEach(f=>f());}; "
	    "s.choose = (p,v) => {const el=s.pick(p); el.value=v; "
	    "el.dispatchEvent(new Event('input',{bubbles:true}));};");
	host_open(NULL);
	host_tab("jails");
	wait_js("document.querySelector('#j-one') && "
	    "document.querySelector('#j-two') && pluginMove.sid", 15);
	host_tab("mail");
	wait_js("pluginMove.pick('ml')?.value === 'one' && "
	    "pluginMove.mail()?.includes('one.example.test')", 15);
	host_tab("relay");
	wait_js("pluginMove.pick('rl')?.value === 'one' && "
	    "pluginMove.relay()?.includes('192.0.2.61:19000')", 15);
	host_tab("mail");
	wait_js("window.arcanaStream?.readyState === 1 && "
	    "Object.values(window.arcanaStreams || {}).includes('fleet') && "
	    "pluginMove.sid", 10);

	/* An unrelated inventory update leaves the current draft and cursor. */
	click_when("button[data-act=ml-conf]", 10);
	run("const s = pluginMove; s.draft = s.editor('ml'); "
	    "s.draft.value='pending.example.test'; s.draft.focus(); "
	    "s.draft.setSelectionRange(2, 2); s.spare='other'; s.announce();");
	wait_js("Array.from(pluginMove.pick('ml').options).some("
	    "o => o.value === 'other')", 10);
	ATF_CHECK_MSG(js_true("pluginMove.editor('ml') === pluginMove.draft && "
	    "document.activeElement === pluginMove.draft && "
	    "pluginMove.draft.value === 'pending.example.test' && "
	    "pluginMove.draft.selectionStart === 2"),
	    "an unrelated jail inventory update discarded the Mail draft");
	click_when("button[data-act=ml-enable][data-arg=no]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	run("const s = pluginMove; s.hold=true; s.at='two'; s.announce();");
	wait_js("pluginMove.pick('ml')?.value === 'two'", 15);
	ATF_CHECK_MSG(js_true("!pluginMove.mail() && !pluginMove.draft.isConnected "
	    "&& !document.querySelector('form[data-form=confirm]')"),
	    "Mail kept previous-jail data, editor or confirmation during the move");
	run("pluginMove.release();");
	wait_js("pluginMove.mail() || pluginMove.editor('ml')", 15);
	ATF_CHECK_MSG(js_true("pluginMove.mail()?.includes('two.example.test')"),
	    "Mail did not read the configuration in the new jail");

	/* Relay still has a cached read from the previously selected jail. */
	run("pluginMove.hold=true;");
	host_tab("relay");
	wait_js("pluginMove.pick('rl')?.value === 'two'", 15);
	ATF_CHECK_MSG(!js_true("pluginMove.relay()?.includes('192.0.2.61:19000')"),
	    "Relay showed the previous jail's configuration while loading");
	run("pluginMove.release();");
	wait_js("pluginMove.relay()", 15);
	ATF_CHECK_MSG(js_true("pluginMove.relay().includes('192.0.2.62:19000')"),
	    "Relay did not read the configuration in the new jail");
	ATF_CHECK_MSG(js_true("pluginMove.reads.some(([m,j]) => "
	    "m === 'arcana-smtpd' && j === 'two') && "
	    "pluginMove.reads.some(([m,j]) => m === 'arcana-speeder' && "
	    "j === 'two') && pluginMove.jobs === 0"),
	    "the automatic move must read both installations without any jobs");

	/* A manual selection of the same jail survives an automatic move. */
	host_tab("mail");
	run("const s=pluginMove; s.choose('ml','two'); s.spare='again'; "
	    "s.at='one'; s.announce();");
	wait_js("Array.from(pluginMove.pick('ml').options).some("
	    "o => o.value === 'again') && pluginMove.mail()", 10);
	ATF_CHECK_MSG(js_true("pluginMove.pick('ml').value === 'two' && "
	    "pluginMove.mail()?.includes('two.example.test')"),
	    "a manual selection did not survive the plugin inventory change");
}
ATF_TC_CLEANUP(pwa_service_inventory_move, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_storage_dma);
ATF_TC_HEAD(pwa_storage_dma, tc)
{

	atf_tc_set_md_var(tc, "descr", "How dma relays the console's mail, written on its host");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_storage_dma, tc)
{

	prologue(tc, 2);
	part_dma();
}
ATF_TC_CLEANUP(pwa_storage_dma, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_rules);
ATF_TC_HEAD(pwa_firewall_rules, tc)
{

	atf_tc_set_md_var(tc, "descr", "The firewall's layout and rules: added, dragged, aliased, kept and moved");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_firewall_rules, tc)
{

	prologue(tc, 1);
	part_firewall_rules();
}
ATF_TC_CLEANUP(pwa_firewall_rules, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_files);
ATF_TC_HEAD(pwa_firewall_files, tc)
{

	atf_tc_set_md_var(tc, "descr", "The firewall's kept rules as text, its states, and the host's own files it loads");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_firewall_files, tc)
{

	prologue(tc, 1);
	part_firewall_files();
}
ATF_TC_CLEANUP(pwa_firewall_files, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_safe);
ATF_TC_HEAD(pwa_firewall_safe, tc)
{

	atf_tc_set_md_var(tc, "descr", "Watching another client's NAT64LSN "
	    "create leaves it waiting for confirmation");
	atf_tc_set_md_var(tc, "timeout", "100");
}
ATF_TC_BODY(pwa_firewall_safe, tc)
{
	int	i;

	prologue(tc, 1);
	/* Submit outside the page's own queue, as another client would. */
	run("window.lsnReads = window.lsnConfirms = 0; const orig = fetch; "
	    "window.fetch = (u, o) => { const a = String(u); "
	    "if (a.includes('arcana-jobs:jobs/job=')) { "
	    "if (a.endsWith('/read')) window.lsnReads++; "
	    "if (a.endsWith('/confirm')) window.lsnConfirms++; } "
	    "return orig(u, o); }; fetch('/restconf/data/arcana-console:"
	    "hosts').then(r => r.json()).then(j => fetch('/restconf/data/"
	    "arcana-fleet:fleet/host=' + j['arcana-console:hosts'].host[0].id "
	    "+ '/arcana-jobs:submit', { method: 'POST', headers: { "
	    "'Content-Type': 'application/yang-data+json', 'X-Arcana': '1' }, "
	    "body: JSON.stringify({ 'arcana-jobs:input': { change: [{ "
	    "safe: true, 'safe-wait': 45, ipfw: { verb: 'nat64lsn', "
	    "live: true, args: ['demo','create','set','1','prefix4',"
	    "'192.0.2.0/28'] } }] } }) })).then(r => window.lsnOK = r.ok);");
	wait_js("window.lsnOK", 10);
	click_when("button.tab[data-arg=jobs]", 10);
	click_when("table.jobs tr.j-unconfirmed", 15);
	wait_js("window.lsnReads >= 2 || window.lsnConfirms > 0", 10);
	ATF_REQUIRE(js_true("window.lsnConfirms === 0"));
	ATF_REQUIRE(access("demo.obj", F_OK) == 0);
	click_when("table.jobs tr.j-unconfirmed button[data-act=job-cancel]",
	    5);
	for (i = 0; i < 200 && access("demo.obj", F_OK) == 0; i++)
		usleep(50000);
	ATF_CHECK(access("demo.obj", F_OK) == -1 && errno == ENOENT);
	ATF_CHECK(js_true("window.lsnConfirms === 0"));
	wait_js("!document.querySelector('.dock [data-act=op-confirm]')", 10);
	run("document.querySelector('.dock > header').click()");
	/* The page's own create first previews the very same change. */
	fw_open();
	click_when(".fwrail li[data-act=fw-sect][data-arg='-5']", 10);
	wait_js("document.querySelector('form[data-form=fw-lsn]')", 5);
	run("window.lsnTry = () => { const f = document.querySelector("
	    "'form[data-form=fw-lsn]'); f.instance.value = 'demo'; "
	    "f.set.value = '1'; f.prefix4.value = '192.0.2.0/28'; "
	    "f.seconds.value = '300'; f.requestSubmit(); }; window.lsnTry()");
	wait_js("document.querySelector('form[data-form=confirm]')?."
	    "textContent.includes('+ set 1 nat64lsn demo prefix4')", 10);
	ATF_CHECK(js_true("document.querySelector('form[data-form=confirm]')"
	    ".textContent.includes('within 300 s')"));
	ATF_REQUIRE(access("demo.obj", F_OK) == -1 && errno == ENOENT);
	ATF_CHECK(system("grep -q '^ipfw -n set 1 nat64lsn demo create "
	    "prefix4 192.0.2.0/28' ipfw.log") == 0);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.dock [data-act=op-confirm]')", 10);
	ATF_CHECK(js_true("window.lsnConfirms === 0"));
	ATF_REQUIRE(access("demo.obj", F_OK) == 0);
	click_when(".dock [data-act=op-confirm]", 5);
	wait_js("window.lsnConfirms === 1 && [...document.querySelectorAll("
	    "'.dock .o-ok')].some(o => o.textContent.includes('demo'))", 10);
	ATF_REQUIRE(access("demo.obj", F_OK) == 0);
	run("window.lsnTry()");
	wait_js("[...document.querySelectorAll('.toast')].some(o => "
	    "o.textContent.includes('already exists'))", 10);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=confirm]') "
	    "&& !document.querySelector('button[data-act=queue-run]')"));
	ATF_CHECK(system("test $(grep -c '^ipfw set 1 nat64lsn demo create ' "
	    "ipfw.log) -eq 2 && test $(grep -c '^ipfw set 1 nat64lsn demo "
	    "destroy$' ipfw.log) -eq 1") == 0);

	/* The same name and set in a VNET are independent of the host. */
	dock_closed();
	click_when(".fwrail li[data-act=fw-jail][data-arg=gw]", 10);
	wait_js("document.querySelector('table.fw-layout')", 10);
	click_when(".fwrail li[data-act=fw-sect][data-arg='-5']", 10);
	wait_js("document.querySelector('form[data-form=fw-lsn]')", 10);
	run("window.lsnTry()");
	wait_js("document.querySelector('form[data-form=confirm]')?."
	    "textContent.includes('lab / gw')", 10);
	ATF_CHECK(access("jroot/demo.obj", F_OK) == -1 && errno == ENOENT);
	ATF_CHECK(system("grep -q '^jexec 4 .*ipfw -n set 1 nat64lsn demo "
	    "create ' jexec.log") == 0);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.dock [data-act=op-confirm]')", 10);
	ATF_REQUIRE(access("jroot/demo.obj", F_OK) == 0);
	ATF_CHECK(js_true("document.querySelector('.dock .o-running')"
	    ".textContent.includes('gw') && /29[0-9] s|300 s/.test(document."
	    "querySelector('.dock .o-running').textContent)"));
	click_when(".dock .o-running [data-act=op-cancel]", 5);
	for (i = 0; i < 200 && access("jroot/demo.obj", F_OK) == 0; i++)
		usleep(50000);
	ATF_CHECK(access("jroot/demo.obj", F_OK) == -1 && errno == ENOENT);
	ATF_CHECK(access("demo.obj", F_OK) == 0);
	ATF_CHECK(js_true("window.lsnConfirms === 1"));
	ATF_CHECK(system("! grep -Eq 'flush|set swap|delete set|-q /dev/stdin' "
	    "ipfw.log") == 0);
}
ATF_TC_CLEANUP(pwa_firewall_safe, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_objects);
ATF_TC_HEAD(pwa_firewall_objects, tc)
{

	atf_tc_set_md_var(tc, "descr", "The firewall's tables, its diff, a packet followed, NAT and QoS");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_firewall_objects, tc)
{

	prologue(tc, 1);
	part_firewall_objects();
}
ATF_TC_CLEANUP(pwa_firewall_objects, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_apply);
ATF_TC_HEAD(pwa_firewall_apply, tc)
{

	atf_tc_set_md_var(tc, "descr", "The firewall applied, its sysctls asked first; a bridge and geneve tunnels");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_firewall_apply, tc)
{

	prologue(tc, 1);
	part_firewall_apply();
}
ATF_TC_CLEANUP(pwa_firewall_apply, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_firewall_host);
ATF_TC_HEAD(pwa_firewall_host, tc)
{

	atf_tc_set_md_var(tc, "descr", "The host's transport, rollback timer, alert mutes, bundle, template and connections");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_firewall_host, tc)
{

	prologue(tc, 1);
	part_firewall_host();
}
ATF_TC_CLEANUP(pwa_firewall_host, tc)
{

	browser_stop();
}

/*
 * Troubleshoot, in the side bar: a packet followed, the host itself a
 * router of the made-up network (ts_net): in on em0 from the client's
 * network, on to 10.12.0.2, which is no place of the console's; then
 * the jails as places, and r2's firewall stopping it, said first.
 */
static void
part_trouble(void)
{
	char	here[MAXPATHLEN];

	ATF_REQUIRE(getcwd(here, sizeof(here)) != NULL);
	ts_net(here, "10.1.0.0/24 10.12.0.1 em0\n",
	    "01000 deny tcp from any to 10.3.0.0/24 22 in\n"
	    "65535 allow ip from any to any\n");
	click_when("button.tsnode[data-act=select-trouble]", 10);
	wait_js("document.querySelector('form[data-form=ts-path]') && "
	    "location.hash === '#/troubleshoot'", 10);
	/* A box opened by hand stays open when the page draws again: the
	 * answer below redraws the whole page. */
	run("document.querySelector('details.tsplaces').open = true");
	run("const f = document.querySelector('form[data-form=ts-path]'); "
	    "f.src.value = '10.1.0.2'; f.dst.value = '10.3.0.2'; f.proto.value "
	    "= 'tcp'; f.port.value = '22'; f.requestSubmit();");
	wait_js("document.querySelector('ol.tsway li.tshop') && document."
	    "querySelector('ol.tsway li.tshop').textContent.includes('in on "
	    "em0') && document.querySelector('ol.tsway li.tshop').textContent"
	    ".includes('via 10.12.0.2 on em1') && document.querySelector("
	    "'ol.tsway li.tsend.blocked') && document.querySelectorAll("
	    "'ol.tsway li.tshop').length === 2 && document.querySelectorAll("
	    "'ol.tsway li.tshop')[1].textContent.includes('jail r2')", 20);
	/* The way drawn: the source, the place, the destination, and the
	 * address names the packet, to share. */
	{
		ucl_object_t	*g = js("return (document.querySelector('svg."
		    "tsgraph') ? document.querySelector('svg.tsgraph')."
		    "outerHTML.slice(0, 600) : 'no graph') + ' ' + location."
		    "hash;");

		ATF_CHECK_MSG(js_true("document.querySelectorAll('svg.tsgraph "
		    "g.tsnode').length === document.querySelectorAll('ol.tsway "
		    "li.tshop').length && document.querySelector('svg.tsgraph "
		    "g.tsnode .name').textContent === document.querySelector("
		    "'ol.tsway li.tshop b').textContent && document."
		    "querySelector('svg.tsgraph .way.bad') && document."
		    "querySelector('svg.tsgraph + ul.glegend li.ts-bad') && "
		    "location.hash "
		    "=== '#/troubleshoot?src=10.1.0.2&dst=10.3.0.2&proto=tcp&"
		    "port=22'"), "%s", g != NULL ? ucl_object_tostring_forced(g)
		    : "?");
		if (g != NULL)
			ucl_object_unref(g);
	}
	ATF_CHECK(js_true("document.querySelector('datalist#ts-addrs')"));
	ATF_CHECK(js_true("document.querySelector('details.tsplaces').open"));
	shot("9t-troubleshoot");
	/* Several places ticked: every one of them accounted for in the
	 * result, on the path or not, and why. */
	run("document.querySelectorAll('details.tsplaces input[type=checkbox]')"
	    ".forEach(b => { b.checked = true; }); document.querySelector("
	    "'form[data-form=ts-path]').requestSubmit();");
	wait_js("document.querySelector('ul.tsplaces-asked') && document."
	    "querySelectorAll('ul.tsplaces-asked li').length >= 2 && document."
	    "querySelectorAll('ul.tsplaces-asked li').length === document."
	    "querySelectorAll('details.tsplaces input[type=checkbox]:checked')"
	    ".length", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('ul.tsplaces-asked "
	    "li')].every(l => /on the way|not on the path|not asked|asked,/."
	    "test(l.textContent) || l.classList.contains('bad'))"));
	shot("9t-troubleshoot-places");
	run("document.querySelectorAll('details.tsplaces input[type=checkbox]')"
	    ".forEach(b => { b.checked = false; }); document.querySelector("
	    "'form[data-form=ts-path]').requestSubmit();");
	wait_js("document.querySelector('ol.tsway li.tshop')", 20);
	/* Swapped: the other way round, asked at once. */
	run("document.querySelector('button[data-act=ts-swap]').click()");
	wait_js("document.querySelector('form[data-form=ts-path]').src.value "
	    "=== '10.3.0.2' && location.hash === '#/troubleshoot?src=10.3.0.2&"
	    "dst=10.1.0.2&proto=tcp&port=22'", 20);
	run("document.querySelector('button[data-act=ts-swap]').click()");
	wait_js("document.querySelector('form[data-form=ts-path]').src.value "
	    "=== '10.1.0.2' && document.querySelector('svg.tsgraph .way."
	    "bad')", 20);
	/* As YAML, what was found. */
	run("window.arcSaved = null; document.querySelector('.tsverdict "
	    "button[data-arg=yaml]').click()");
	wait_js("window.arcSaved && window.arcSaved.name === "
	    "'path-10.1.0.2-to-10.3.0.2.yaml' && window.arcSaved.text."
	    "includes('\\nhops:\\n')", 10);

	/* No probes on follow. Only a local source can run both pings. */
	ATF_CHECK(js_true("!document.querySelector('.tsmtu button')"));
	put("tools/setfib", "#!/bin/sh\nshift 2\nexec \"$@\"\n");
	put("tools/ping", "#!/bin/sh\necho \"$*\" >> mtu.log\n"
	    "case \"$*\" in\n"
	    "*'-s 1472 '*) echo 'frag needed and DF set (MTU 1400)' ;;\n"
	    "*'-s 1422 '*) : ;;\n"
	    "*) echo '1 packets transmitted, 1 packets received, 0.0% packet loss'; exit 0 ;;\n"
	    "esac\necho '1 packets transmitted, 0 packets received, 100.0% packet loss'\nexit 2\n");
	ATF_REQUIRE(chmod("tools/setfib", 0755) == 0);
	ATF_REQUIRE(chmod("tools/ping", 0755) == 0);
	run("const f = document.querySelector('#ts-path'); "
	    "f.src.value = '10.1.0.1'; f.dst.value = '10.3.0.2'; "
	    "f.port.value = '80'; f.requestSubmit()");
	wait_js("document.querySelector('.tsmtu button') && "
	    "document.querySelector('.tsmtu').textContent.includes('1400 B')", 15);
	ATF_CHECK(access("mtu.log", F_OK) != 0);
	click_when(".tsmtu button", 10);
	wait_js("document.querySelector('.tsmtu output').textContent."
	    "includes('feedback reported 1400')", 15);
	ATF_CHECK(js_true("!document.querySelector('.tsfindings').textContent."
	    "includes('Asymmetric across the places')"));
	run("document.querySelector('.tsmtu').scrollIntoView({block:'center'})");
	shot("trouble-pmtu");
	run("document.querySelector('.tsmtu input').value = '1450'; "
	    "document.querySelector('.tsmtu button').click()");
	wait_js("document.querySelector('.tsmtu output').textContent."
	    "includes('1450 bytes got no reply')", 15);
	run("document.querySelector('.tsmtu input').value = '1400'; "
	    "document.querySelector('.tsmtu button').click()");
	wait_js("document.querySelector('.tsmtu output').textContent."
	    "includes('1400 bytes succeeded')", 15);
	put("tools/ping", "#!/bin/sh\necho \"$*\" >> control.log\n"
	    "echo '1 packets transmitted, 0 packets received, 100.0% packet loss'\nexit 2\n");
	ATF_REQUIRE(chmod("tools/ping", 0755) == 0);
	click_when(".tsmtu button", 10);
	wait_js("document.querySelector('.tsmtu output').textContent."
	    "includes('Larger probe skipped')", 15);
	ATF_CHECK(system("test $(wc -l < control.log) -eq 1 && "
	    "grep -q -- '-4 -D -n -c 1 -s 56 -W 1000 -S 10.1.0.1 10.3.0.2' control.log") == 0);
	/* A translation is neither a confirmed drop nor delivery. */
	put("fw-12.list", "00100 nat64clat demo ip4 from any to 10.3.0.0/24 in\n"
	    "65535 deny ip from any to any\n");
	run("document.querySelector('#ts-path').requestSubmit()");
	wait_js("document.querySelector('.tsend.nat64') && "
	    "document.querySelector('.tsgraph').textContent.includes('NAT64')", 15);
	ATF_CHECK(js_true("!document.querySelector('.tsgraph .bad, "
	    ".tsgraph .blocked, .tsway .bad, .tsverdict.bad') && "
	    "document.querySelectorAll('ol.tsway').length === 1"));
	run("document.querySelector('.tsgraph').scrollIntoView({block:'center'})");
	shot("trouble-nat64");
	put("fw-12.list", "65535 allow ip from any to any\n");
	/* The name stays shareable, the result identifies the actual IP. */
	run("const f = document.querySelector('#ts-path'); "
	    "f.src.value = '10.1.0.2'; f.dst.value = 'localhost'; "
	    "f.requestSubmit()");
	wait_js("document.querySelector('.tsresolved code')?.textContent "
	    "=== '127.0.0.1' && location.hash.includes('dst=localhost')", 15);
	shot("trouble-dns");
	run("const f = document.querySelector('#ts-path'); "
	    "f.src.value = 'localhost'; f.dst.value = 'localhost'; "
	    "f.requestSubmit()");
	wait_js("document.querySelectorAll('.tsresolved').length === 2 && "
	    "document.querySelector('button[data-act=ts-dst]')", 15);
	run("const b = document.querySelector('button[data-act=ts-dst]'); "
	    "window.chosen = b.dataset.arg; b.click()");
	wait_js("document.querySelector('#ts-path').dst.value === chosen && "
	    "document.querySelectorAll('.tsresolved').length === 1 && "
	    "document.querySelector('.tsresolved code').textContent === chosen", 15);
	run("const f = document.querySelector('#ts-path'); "
	    "f.dst.value = 'bad..name'; f.requestSubmit()");
	wait_js("document.querySelector('.trouble .notice.bad') && "
	    "!document.querySelector('.tsverdict, .tsresolved')", 10);
}

/*
 * The Security page: a host chosen; a URL filter made by its form (the
 * stand-in Squid takes it), shown running with its CA where TLS is
 * opened; scanning for malware listed on its tab; Suricata made the
 * same way; each removed after asking.
 */
/* The task dock folded away, as it opens on a change run. */
static void
dock_closed(void)
{

	run("const d = document.querySelector('.dock'); if (d && d.classList."
	    "contains('open')) d.querySelector('header').click();");
	usleep(300000);
}

/* A change sent: run at once, or from the queue when it is on. */
static void
sent(void)
{

	usleep(400000);
	run("const b = document.querySelector('button[data-act=queue-run]'); "
	    "if (b) b.click();");
}

/*
 * The Storage page: a host's NFS exports written, an iSCSI target added
 * to ctl.conf by its form, a HAST resource's role set, each a job; what
 * the tools say shown.
 */
static void
part_netstore(void)
{
	int	i;

	click_when("button.nasnode[data-act=select-storage]", 10);
	wait_js("location.hash.startsWith('#/storage/nfs') && document."
	    "querySelector('select[data-input=nas-host]')", 10);
	run("const s = document.querySelector('select[data-input=nas-host]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab2').value; "
	    "s.dispatchEvent(new Event('input', {bubbles: true}));");
	wait_js("document.querySelector('form[data-form=nas-exports]') && "
	    "document.querySelector('.naspage').textContent.includes('Exports "
	    "list on localhost')", 20);
	/* NFSv4's root is a directory on ZFS: this directory, when it is
	 * (the agent checks with statfs); elsewhere the job is refused. */
	{
		struct statfs	 sf;
		char		 js[600], here[MAXPATHLEN];
		bool		 zfs;

		ATF_REQUIRE(getcwd(here, sizeof(here)) != NULL);
		zfs = statfs(".", &sf) == 0 && strcmp(sf.f_fstypename, "zfs") ==
		    0;
		snprintf(js, sizeof(js), "const f = document.querySelector("
		    "'form[data-form=nas-exports]'); f.text.value = 'V4: %s "
		    "-sec=sys\\n/export -network 10.0.0.0/24\\n'; "
		    "f.requestSubmit();", here);
		run(js);
		wait_js("document.querySelector('button[data-act=queue-run]')", 5);
		click_when("button[data-act=queue-run]", 5);
		if (zfs) {
			snprintf(js, sizeof(js), "grep -q '^V4: %s -sec=sys$' exports",
			    here);
			for (i = 0; i < 300 && system(js) != 0; i++)
				usleep(100000);
			ATF_CHECK_MSG(i < 300, "the exports are not written");
		} else
			wait_js("document.body.textContent.includes('is not on "
			    "ZFS')", 30);
	}
	dock_closed();
	shot("9y-storage-nfs");
	/* iSCSI: a target by its form, into ctl.conf, root's alone. */
	click_when("button[data-act=nas-tab][data-arg=iscsi]", 10);
	wait_js("document.querySelector('.naspage').textContent.includes("
	    "'LABSERIAL0')", 20);
	click_when("button[data-act=nas-target]", 10);
	wait_js("document.querySelector('form[data-form=nas-target]')", 5);
	run("const f = document.querySelector('form[data-form=nas-target]'); "
	    "f.iqn.value = 'iqn.2026-10.org.example:lab'; f.path.value = "
	    "'/dev/zvol/tank/lab'; f.user.value = 'labuser'; f.secret.value = "
	    "'labsecret1234'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 300 && system("grep -q '^target iqn.2026-10.org."
	    "example:lab {$' ctl.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the target is not written");
	ATF_CHECK(system("grep -q 'chap labuser \"labsecret1234\"' ctl.conf "
	    "&& grep -q 'path /dev/zvol/tank/lab' ctl.conf && ls -l ctl.conf | "
	    "grep -q '^-rw-------'") == 0);
	dock_closed();
	shot("9y-storage-iscsi");
	/* HAST: a resource of hast.conf made primary. */
	click_when("button[data-act=nas-tab][data-arg=hast]", 10);
	wait_js("document.querySelector('table.hastres') && document."
	    "querySelector('table.hastres').textContent.includes('shared')",
	    20);
	click_when("table.hastres button[data-act=nas-role][data-value="
	    "primary]", 10);
	/* Asked first, the resource's name typed: two primaries split. */
	wait_js("document.querySelector('form[data-form=confirm] input[name="
	    "typed]')", 5);
	run("const f = document.querySelector('form[data-form=confirm]'); "
	    "f.typed.value = 'shared'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 300 && system("grep -q '^hastctl role primary shared$' "
	    "netstore.log") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the role is not set");
	dock_closed();
	shot("9y-storage-hast");
}

/*
 * An instance's own rules as text, a line more, saved whole: written
 * to its rules file, checked first; the table again after.
 */
static void
part_forms_ownall(void)
{
	int	i;

	click_when("button[data-act=own-text]", 10);
	wait_js("document.querySelector('form[data-form=own-all] "
	    "textarea[name=rules]')", 10);
	/* Saved by its button, which waits for the change before. */
	wait_js("document.querySelector('form[data-form=own-all] "
	    "button[type=submit]:not([disabled])')", 30);
	run("const f = document.querySelector('form[data-form=own-all]'); "
	    "f.rules.value += '\\nalert udp any any -> any 69 (msg:\\\"LOCAL "
	    "tftp\\\"; sid:1000020; rev:1;)\\n'; f.querySelector('button"
	    "[type=submit]').click();");
	for (i = 0; i < 300 && system("grep -qF 'alert udp any any -> any 69 "
	    "(msg:\"LOCAL tftp\"; sid:1000020; rev:1;)' "
	    "sdwan-ids-sec-lan.rules") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the rules written as text are not written");
	wait_js("document.querySelector('table.ownrules') && document."
	    "querySelector('table.ownrules').textContent.includes('1000020')",
	    30);
	/* Taken away again, as the part goes on with one. */
	wait_js("document.querySelector('table.secids.applying') === null && "
	    "document.querySelector('table.ownrules button[data-act=own-del]"
	    "[data-arg=\"1\"]:not([disabled])')", 30);
	run("document.querySelector('table.ownrules button[data-act=own-del]"
	    "[data-arg=\"1\"]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("document.querySelectorAll('table.ownrules tbody tr').length "
	    "== 1", 30);
}

/*
 * The Security page's SSL inspection tab: the edge's CA issued from the
 * fleet's root (made on the console, its key kept there; the edge's key
 * made on the host), the form sent and the host's sslproxy.conf and fwd
 * rules checked, then enabled: started, the rules loaded by ipfw into
 * set 27 by set 26.
 */
static void
part_sslinspect(void)
{
	int	i;

	/* The console's prefix lists the form takes clients from. */
	put("data/prefix-lists.json", "{\"lists\":{\"guests\":{\"description\":"
	    "\"\",\"prefixes\":[\"192.0.2.128/25\"]},\"office\":{\"description\":"
	    "\"\",\"prefixes\":[\"198.51.100.64/26\"]}}}");
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("document.querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab').value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=tls]", 10);
	wait_js("location.hash.startsWith('#/security/tls') && document."
	    "querySelector('.sslview button[data-act=ssl-issue]') && document."
	    "querySelector('form[data-form=ssl-conf]')", 20);
	ATF_CHECK(js_true("document.querySelector('.sslview').textContent."
	    "includes('ipfw fwd') && document.querySelector('.sslview')."
	    "textContent.includes('sslproxy(1)')"));
	/* The CA first: the key made on the host, signed by the root. */
	click_when("button[data-act=ssl-issue]", 10);
	for (i = 0; i < 300 && (access("ssl.d/ca.crt", F_OK) != 0 ||
	    access("data/inspection-roots.json", F_OK) != 0); i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the edge's CA is not issued");
	/* The key is put in place after the certificate: wait for it. */
	for (i = 0; i < 100 && (access("ssl.d/ca.key", F_OK) != 0 ||
	    access("ssl.d/ca.key.next", F_OK) == 0); i++)
		usleep(100000);
	ATF_CHECK(access("ssl.d/ca.key", F_OK) == 0 &&
	    access("ssl.d/ca.key.next", F_OK) != 0);
	/* The root is the cluster's document's (the fleet's), its key
	 * beside it, readable by the console alone. */
	ATF_CHECK(system("grep -qF \"$(sed -n 2p ssl.d/chain.crt)\" "
	    "data/inspection-roots.json && grep -q '\"_fleet\"' "
	    "data/inspection-roots.json && grep -q 'PRIVATE KEY' "
	    "data/inspection-roots.json && ls -l data/inspection-roots.json | "
	    "grep -q '^-rw-------'") == 0);
	ATF_CHECK(system("openssl verify -CAfile ssl.d/chain.crt ssl.d/ca.crt "
	    "> /dev/null 2>&1") == 0);
	wait_js("document.querySelector('.ssl-ca').textContent.includes("
	    "'Arcana SSL inspection on') && document.querySelector("
	    "'a.ssl-root[download]')", 20);
	/* The form: https and smtps, the clients (and the office list's)
	 * and the interface; never opened (phase 3): hosts and a *. one, a
	 * destination, a port, a client and the guests list's, one
	 * category.  SSLproxy's limit of a *. host said beside the field. */
	wait_js("document.querySelector('form[data-form=ssl-conf] "
	    "select[name=pass_pfx] option[value=guests]')", 20);
	wait_js("(() => { const h = document.querySelector("
	    "'form[data-form=ssl-conf] input[name=pass]').parentElement."
	    "querySelector('.ssl-wild'); return h && h.textContent.includes("
	    "'SSLproxy matches *.example.org as a substring') && "
	    "h.textContent.includes('www.example.org.attacker.example') && "
	    "h.textContent.includes('a zone opened by Squid'); })()", 10);
	run("const f = document.querySelector('form[data-form=ssl-conf]'); "
	    "f.p_smtps.checked = true; f.interfaces.value = 'em1'; "
	    "f.clients.value = '192.0.2.0/24, 2001:db8::/64'; "
	    "f.clients_pfx.querySelector('option[value=office]').selected = "
	    "true; f.pass.value = 'bank.example, www.bank.example, "
	    "*.health.example'; "
	    "f.pass_destinations.value = '203.0.113.0/24'; "
	    "f.pass_ports.value = '8443'; f.pass_clients.value = "
	    "'192.0.2.7/32'; f.pass_pfx.querySelector('option[value=guests]')"
	    ".selected = true; f.cat_pinned.checked = true; "
	    "f.ssh_log.checked = true; f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^ProxySpec smtps 127.0.0.1 8465 "
	    "ipfw$' sslproxy.conf") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "sslproxy.conf is not written");
	/* The fwd rules are written after sslproxy.conf: wait for them. */
	for (i = 0; i < 100 && system("grep -q 'sslproxy:smtps$' "
	    "ssl.d/fwd.rules 2>/dev/null && grep -q 'sslproxy:pass$' "
	    "ssl.d/fwd.rules") != 0; i++)
		usleep(100000);
	ATF_CHECK(system("grep -q '^ProxySpec https ::1 8443 ipfw$' sslproxy.conf "
	    "&& grep -q '^ProxySpec tcp 127.0.0.1 8022 ipfw$' sslproxy.conf && "
	    "grep -q '^Divert no$' sslproxy.conf && ! grep -q ContentLog "
	    "sslproxy.conf") == 0);
	ATF_CHECK(system("grep -q '^add 7 set 26 fwd 127.0.0.1,8443 tcp from "
	    "192.0.2.0/24,198.51.100.64/26 to not me 443 in recv em1 // "
	    "sslproxy:https$' ssl.d/fwd.rules && grep -q '^add 7 set 26 fwd "
	    "::1,8465 tcp from 2001:db8::/64 to not me6 465 in recv em1 // "
	    "sslproxy:smtps$' ssl.d/fwd.rules") == 0);
	/* What is never opened: the hosts by SNI and CN, the *. one its
	 * apex and a substring (said in a comment), the one category
	 * ticked; the rest skipped before the fwd. */
	ATF_CHECK_MSG(system("grep -q '^Pass to sni bank.example$' sslproxy.conf "
	    "&& grep -q '^Pass to cn www.bank.example$' sslproxy.conf && "
	    "grep -q \"^# Arcana's category pinned: \" sslproxy.conf && grep "
	    "-q '^Pass to sni mtalk.google.com$' sslproxy.conf && ! grep -q "
	    "pkg.FreeBSD sslproxy.conf && ! grep -q '^Pass .*bank.*[*]' "
	    "sslproxy.conf && grep -q '^Pass to sni health[.]example$' "
	    "sslproxy.conf && grep -q '^Pass to sni [.]health[.]example[*]$' "
	    "sslproxy.conf && grep -q '^Pass to cn [.]health[.]example[*]$' "
	    "sslproxy.conf && grep -q '^# [*].health.example: SSLproxy "
	    "matches it as a substring' sslproxy.conf && ! grep -q "
	    "'^Pass .* [*]' sslproxy.conf") == 0, "sslproxy.conf's Pass rules "
	    "are not the form's");
	ATF_CHECK_MSG(system("grep -q '^add 7 set 26 skipto 8 tcp from "
	    "192.0.2.7/32,192.0.2.128/25 to not me 443,465 in recv em1 // "
	    "sslproxy:pass$' ssl.d/fwd.rules && grep -q '^add 7 set 26 skipto 8 "
	    "tcp from 192.0.2.0/24,198.51.100.64/26 to 203.0.113.0/24 443,465 "
	    "in recv em1 // sslproxy:pass$' ssl.d/fwd.rules && grep -q '^add 7 "
	    "set 26 skipto 8 tcp from 2001:db8::/64 to not me6 8443 in recv em1 "
	    "// sslproxy:pass$' ssl.d/fwd.rules") == 0, "the fwd rules do not "
	    "skip what is never opened");
	dock_closed();
	/* Shown again as saved. */
	wait_js("(() => { const f = document.querySelector('form[data-form="
	    "ssl-conf]'); return f && f.pass.value === 'bank.example, "
	    "www.bank.example, *.health.example' && "
	    "f.pass_clients.value.includes('192.0.2.128/25')"
	    " && f.cat_pinned.checked && !f['cat_os-updates'].checked; })()",
	    20);
	/* Enabled: started, the rules loaded and swapped in. */
	wait_js("document.querySelector('.sslview button[data-act=ssl-job]"
	    "[data-arg=enable]')", 20);
	click_when(".sslview button[data-act=ssl-job][data-arg=enable]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q 'ipfw -q set swap 26 27' "
	    "ipfw.log") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the fwd rules are not loaded");
	ATF_CHECK(system("grep -q '^add 7 set 26 fwd 127.0.0.1,8022 tcp from "
	    "192.0.2.0/24,198.51.100.64/26 to not me 22 in recv em1 // "
	    "sslproxy:ssh$' ipfw.log && grep -q '^add 7 set 26 skipto 8 tcp "
	    "from 192.0.2.7/32,192.0.2.128/25 to not me 443,465' ipfw.log "
	    "&& grep -q '^arcana_sslproxy_enable=\"YES\"$' rc.conf") == 0);
	ATF_CHECK(access("running.arcana_sslproxy", F_OK) == 0);
	dock_closed();
	wait_js("document.querySelector('.sslview .chip.st-up')", 20);
	shot("9x-security-tls");
}

/*
 * Security, SSL inspection of a jail's own SSLproxy: gw (a vnet jail,
 * jroot) picked on the tab, sslproxy offered there by pkg -j, the
 * jail's CA issued (its key made beneath the jail's root, named for the
 * jail), the form sent: sslproxy.conf and the fwd rules beneath the
 * jail's root, Arcana's rc script copied there, its rc.conf the jail's;
 * enabled, started in the jail and the rules loaded by its own ipfw,
 * the host's untouched.
 */
static void
part_sslinspect_jail(void)
{
	char	dir[MAXPATHLEN], buf[2048], cmd[MAXPATHLEN * 3];
	int	i;

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	/* jexec, in the jail as far as a stand-in goes: a path the jail has
	 * is its own, its root the working directory (the service's
	 * markers, its ipfw's log); the agent's stand-ins (./fake-*) the
	 * test's. */
	snprintf(buf, sizeof(buf), "#!/bin/sh\necho \"jexec $*\" >> "
	    "%s/jexec.log\nr=$(awk -v j=\"$1\" '$2 == j { print $4 }' "
	    "%s/jails)\n[ -n \"$r\" ] || exit 1\nshift\nn=0\nfor a; do case "
	    "\"$a\" in /*) [ -e \"$r$a\" ] && a=$r$a ;; ./*) [ $n = 0 ] && "
	    "a=%s/${a#./} ;; esac; set -- \"$@\" \"$a\"; n=$((n+1)); done\n"
	    "shift $n\ncd \"$r\" || exit 1\nexec \"$@\"\n", dir, dir, dir);
	put("fake-jexec", buf);
	ATF_REQUIRE(chmod("fake-jexec", 0755) == 0);
	put("rc.d/arcana_sslproxy", "#!/bin/sh\n# Arcana's, the host's copy\n");
	ATF_REQUIRE(chmod("rc.d/arcana_sslproxy", 0555) == 0);
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("document.querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab').value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=tls]", 10);
	wait_js("location.hash.startsWith('#/security/tls') && document."
	    "querySelector('select[data-input=ssl-where] option[value=gw]')",
	    20);
	run("const s = document.querySelector('select[data-input=ssl-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	/* Not in the jail: offered there, by pkg -j. */
	wait_js("document.querySelector('.sec-missing button[data-act="
	    "ssl-install]') && document.querySelector('.sec-missing')."
	    "textContent.includes('in jail gw')", 20);
	click_when(".sec-missing button[data-act=ssl-install]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q -- '-j gw install.*sslproxy' "
	    "pkg.log") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "pkg -j gw install sslproxy was not run");
	dock_closed();
	/* What pkg -j leaves there: the jail's sslproxy. */
	ATF_REQUIRE(system("mkdir -p jroot/usr/local/bin") == 0);
	put("jroot/usr/local/bin/sslproxy", "#!/bin/sh\necho \"sslproxy $*\" "
	    ">> sslproxy.log\n[ \"$1\" = -V ] && echo 'SSLproxy 0.10.0' >&2\n"
	    "exit 0\n");
	ATF_REQUIRE(chmod("jroot/usr/local/bin/sslproxy", 0755) == 0);
	run("const s = document.querySelector('select[data-input=ssl-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('.sslview button[data-act=ssl-issue]') "
	    "&& document.querySelector('form[data-form=ssl-conf]') && document."
	    "querySelector('.sslview').textContent.includes('in jail gw') && "
	    "document.querySelector('.sslview').textContent.includes("
	    "'its own ipfw')", 20);
	/* Its CA: the key made beneath the jail's root, never the host's. */
	click_when("button[data-act=ssl-issue]", 10);
	snprintf(cmd, sizeof(cmd), "jroot%s/ssl.d/ca.crt", dir);
	for (i = 0; i < 300 && access(cmd, F_OK) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's CA is not issued");
	ATF_CHECK(access("ssl.d/ca.crt", F_OK) != 0 && access("ssl.d/ca.key",
	    F_OK) != 0);
	snprintf(cmd, sizeof(cmd), "test -f jroot%s/ssl.d/ca.key && openssl "
	    "x509 -in jroot%s/ssl.d/ca.crt -noout -subject | grep -q '/gw$' && "
	    "openssl verify -CAfile jroot%s/ssl.d/chain.crt jroot%s/ssl.d/ca.crt "
	    "> /dev/null 2>&1", dir, dir, dir, dir);
	ATF_CHECK_MSG(system(cmd) == 0, "the jail's intermediate is not its "
	    "own");
	wait_js("document.querySelector('.ssl-ca').textContent.includes("
	    "'Arcana SSL inspection on') && document.querySelector('.ssl-ca')."
	    "textContent.includes('/gw')", 20);
	/* The form: https, its clients and the jail's interface. */
	run("const f = document.querySelector('form[data-form=ssl-conf]'); "
	    "f.interfaces.value = 'epair1b'; f.clients.value = "
	    "'192.0.2.0/24'; f.ipv6.checked = false; f.pass.value = "
	    "'bank.example'; f.pass_clients.value = '192.0.2.9/32'; "
	    "f.requestSubmit();");
	queued_run();
	snprintf(cmd, sizeof(cmd), "grep -q '^ProxySpec https 127.0.0.1 8443 "
	    "ipfw$' jroot%s/sslproxy.conf", dir);
	for (i = 0; i < 300 && system(cmd) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's sslproxy.conf is not written");
	ATF_CHECK(access("sslproxy.conf", F_OK) != 0);
	snprintf(cmd, sizeof(cmd), "grep -q '^add 7 set 26 fwd 127.0.0.1,8443 "
	    "tcp from 192.0.2.0/24 to not me 443 in recv epair1b // "
	    "sslproxy:https$' jroot%s/ssl.d/fwd.rules && grep -q 'host.s copy' "
	    "jroot/usr/local/etc/rc.d/arcana_sslproxy && grep -q "
	    "'^arcana_sslproxy_fwd=\"%s/ssl.d/fwd.rules\"$' jroot/etc/rc.conf",
	    dir, dir);
	/* The rules, rc script and rc.conf follow sslproxy.conf. */
	for (i = 0; i < 100 && system(cmd) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 100, "the jail's rules, rc script or "
	    "rc.conf are not there");
	/* Never opened, in the jail: its Pass rules and skips beneath its
	 * root. */
	snprintf(cmd, sizeof(cmd), "grep -q '^Pass to sni bank.example$' "
	    "jroot%s/sslproxy.conf && grep -q '^Pass to cn bank.example$' "
	    "jroot%s/sslproxy.conf && ! grep -q mtalk jroot%s/sslproxy.conf && "
	    "grep -q '^add 7 set 26 skipto 8 tcp from 192.0.2.9/32 to not me "
	    "443 in recv epair1b // sslproxy:pass$' jroot%s/ssl.d/fwd.rules",
	    dir, dir, dir, dir);
	ATF_CHECK_MSG(system(cmd) == 0, "the jail's Pass rules or skips are "
	    "not there");
	dock_closed();
	/* Enabled: started in the jail, its own ipfw loading the rules. */
	wait_js("document.querySelector('.sslview button[data-act=ssl-job]"
	    "[data-arg=enable]')", 20);
	click_when(".sslview button[data-act=ssl-job][data-arg=enable]", 10);
	queued_run();
	for (i = 0; i < 300 && system("grep -q 'ipfw -q set swap 26 27' "
	    "jroot/ipfw.log 2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's ipfw did not load the rules");
	ATF_CHECK(system("grep -q '^add 7 set 26 fwd 127.0.0.1,8443 tcp from "
	    "192.0.2.0/24 to not me 443 in recv epair1b // sslproxy:https$' "
	    "jroot/ipfw.log && grep -q '^jexec 4 .*fake-ipfw -q set swap 26 "
	    "27$' jexec.log && ! grep -q 'set swap 26 27' ipfw.log && grep -q "
	    "'^arcana_sslproxy_enable=\"YES\"$' jroot/etc/rc.conf") == 0);
	ATF_CHECK(access("jroot/running.arcana_sslproxy", F_OK) == 0 &&
	    access("running.arcana_sslproxy", F_OK) != 0);
	dock_closed();
	wait_js("document.querySelector('.sslview .chip.st-up')", 20);
	shot("9x-security-tls-jail");
}

/*
 * The Security page in a jail: Runs in picks the jail gw (./jails, its
 * root ./jroot); an intrusion detection made there is the jail's, its
 * Suricata's YAML beneath the jail's root and its Suricata the jail's
 * own, run there by jexec (the stand-in rewrites the jail's paths
 * beneath ./jroot); the host's place shows none of it.
 */
static void
part_security_jail(void)
{
	FILE	*fp;
	int	 i;

	ATF_REQUIRE((fp = fopen("fake-jexec", "w")) != NULL);
	fputs("#!/bin/sh\necho \"jexec $*\" >> jexec.log\n"
	    "r=$(awk -v j=\"$1\" '$2 == j { print $4 }' jails)\n"
	    "[ -n \"$r\" ] || exit 1\nshift\np=$1\nshift\n"
	    "case \"$p\" in /usr/local/*|/var/*) p=$r$p ;; esac\n"
	    "for a; do case \"$a\" in /usr/local/*|/var/*) a=$r$a ;; esac; "
	    "set -- \"$@\" \"$a\"; shift; done\n"
	    "JROOT=$r exec \"$p\" \"$@\"\n", fp);
	fclose(fp);
	ATF_REQUIRE(chmod("fake-jexec", 0755) == 0);
	ATF_REQUIRE(system("mkdir -p jroot/usr/local/bin && sed "
	    "'s|^d=\\$(sed|d=${JROOT}$(sed|' tools/suricata > "
	    "jroot/usr/local/bin/suricata && chmod +x "
	    "jroot/usr/local/bin/suricata") == 0);
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("location.hash.startsWith('#/security/') && document."
	    "querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=ids]", 10);
	wait_js("document.querySelector('select[data-input=sec-where]') && "
	    "[...document.querySelector('select[data-input=sec-where]')."
	    "options].some(o => o.value === 'gw')", 20);
	run("const s = document.querySelector('select[data-input=sec-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes("
	    "'the jail gw')", 10);
	click_when("button[data-act=sec-new]", 10);
	wait_js("document.querySelector('form[data-form=sec-ids]') && "
	    "document.querySelector('form[data-form=sec-ids]').jail.value === "
	    "'gw' && document.querySelector('form[data-form=sec-ids] "
	    ".secwhere')", 10);
	run("const f = document.querySelector('form[data-form=sec-ids]'); "
	    "f.interfaces.value = 'lo0'; f.ruleset.checked = false; "
	    "f.rules.value = 'alert tcp any any -> any 23 (sid:1000011;)'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('table.secids') && document."
	    "querySelector('table.secids').textContent.includes('lo0') && "
	    "!document.querySelector('form[data-form=sec-ids]')", 30);
	/* The host's effect: the jail's files, its own Suricata run in it,
	 * nothing of it beside the agent's. */
	for (i = 0; i < 100 && system("grep -qx 'default-log-dir: /var/db/"
	    "arcana-security/sdwan-ids-sec-lan.d' jroot/var/db/arcana-security/"
	    "sdwan-ids-sec-lan.yaml") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 100, "its YAML is not beneath the jail's root");
	ATF_CHECK(system("grep -q 'sid:1000011' jroot/var/db/arcana-security/"
	    "sdwan-ids-sec-lan.rules") == 0);
	ATF_CHECK(system("grep -q '^jexec 4 /usr/local/bin/suricata -c "
	    "/var/db/arcana-security/sdwan-ids-sec-lan.yaml ' jexec.log") == 0);
	ATF_CHECK(access("sdwan-ids-sec-lan.yaml", F_OK) != 0);
	wait_js("document.querySelector('table.secids .chip.st-up')", 30);
	/* Its form and the YAML beneath the jail's root, as the jail's
	 * Suricata reads it, folded below its row. */
	click_when("table.secids tr.sd-inst summary", 10);
	wait_js("(() => { const d = document.querySelector('table.secids "
	    "tr.sd-inst details'); const c = d && d.querySelector("
	    "'pre[data-file=conf]'); return d && d.open && [...d."
	    "querySelectorAll('dl.sd-form dt')].some(t => t.textContent === "
	    "'interfaces') && d.querySelector('dl.sd-form').textContent."
	    "includes('lo0') && c && c.textContent.includes('default-log-dir: "
	    "/var/db/arcana-security/sdwan-ids-sec-lan.d') && d.textContent."
	    "includes('beneath the jail gw\\'s root'); })()", 20);
	shot("9w-security-jail");
	/* The host's own place: none of the jail's there. */
	run("const s = document.querySelector('select[data-input=sec-where]'); "
	    "s.value = ''; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes("
	    "'this host') && !document.querySelector('table.secids')", 10);
}

/*
 * IDS/IPS's Rules in a jail: Runs in picks the jail gw; Fetch the
 * ruleset runs the jail's own suricata-update there (jexec), into the
 * jail's /var/lib/suricata beneath its root; Rules reads that ruleset,
 * and a rule set on there is kept for the jail apart from the host's,
 * given to the jail's suricata-update beneath its root.
 */
static void
part_security_rules_jail(void)
{
	FILE	*fp;
	int	 i;

	ATF_REQUIRE((fp = fopen("fake-jexec", "w")) != NULL);
	fputs("#!/bin/sh\necho \"jexec $*\" >> jexec.log\n"
	    "r=$(awk -v j=\"$1\" '$2 == j { print $4 }' jails)\n"
	    "[ -n \"$r\" ] || exit 1\nshift\np=$1\nshift\n"
	    "case \"$p\" in /usr/local/*|/var/*) p=$r$p ;; esac\n"
	    "for a; do case \"$a\" in /usr/local/*|/var/*) a=$r$a ;; esac; "
	    "set -- \"$@\" \"$a\"; shift; done\n"
	    "JROOT=$r exec \"$p\" \"$@\"\n", fp);
	fclose(fp);
	ATF_REQUIRE(chmod("fake-jexec", 0755) == 0);
	ATF_REQUIRE(system("mkdir -p jroot/usr/local/bin && cp "
	    "tools/suricata-update jroot/usr/local/bin/suricata-update && "
	    "cp tools/suricata jroot/usr/local/bin/suricata && chmod +x "
	    "jroot/usr/local/bin/suricata-update jroot/usr/local/bin/suricata")
	    == 0);
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("location.hash.startsWith('#/security/') && document."
	    "querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=ids]", 10);
	wait_js("document.querySelector('select[data-input=sec-where]') && "
	    "[...document.querySelector('select[data-input=sec-where]')."
	    "options].some(o => o.value === 'gw')", 20);
	run("const s = document.querySelector('select[data-input=sec-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	/* The jail's ruleset, not fetched there yet. */
	click_when("button[data-act=sec-idsview][data-arg=rules]", 10);
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes('not "
	    "fetched for the jail gw')", 20);
	click_when("button[data-act=sec-idsview][data-arg=instances]", 10);
	click_when("button[data-act=sec-ruleset]", 10);
	queued_run();
	/* The host's effect: the jail's suricata-update run in it, the
	 * ruleset beneath the jail's root, none on the host. */
	for (i = 0; i < 300 && access("jroot/var/lib/suricata/rules/"
	    "suricata.rules", F_OK) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's ruleset is not fetched");
	ATF_CHECK(system("grep -q '^jexec 4 /usr/local/bin/suricata-update "
	    "--no-test --no-reload --suricata /usr/local/bin/suricata -o "
	    "/var/lib/suricata/rules -D /var/lib/suricata ' jexec.log") == 0);
	ATF_CHECK(system("! find . -path ./jroot -prune -o -name "
	    "suricata.rules -print | grep -q .") == 0);
	dock_closed();
	click_when("button[data-act=sec-idsview][data-arg=rules]", 10);
	wait_js("document.querySelector('table.surules') && document."
	    "querySelector('.secpage').textContent.includes('3 rules, 2 "
	    "enabled')", 20);
	run("const f = document.querySelector('form[data-form=sur-search]'); "
	    "f.q.value = 'CURL'; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.surules tbody tr').length == 1 "
	    "&& document.querySelector('table.surules').textContent.includes("
	    "'ET INFO curl')", 20);
	click_when("table.surules button[data-act=sur-set][data-value=on]", 10);
	queued_run();
	wait_js("document.querySelector('table.surules') && document."
	    "querySelector('table.surules').textContent.includes('set on') && "
	    "document.querySelector('table.surules .chip.st-up')", 30);
	/* Kept for the jail alone, given to its suricata-update beneath
	 * its root; the host's choices untouched. */
	ATF_CHECK(system("grep -rqx '2000005 on' --include=suricata-rule-state."
	    "gw .") == 0);
	ATF_CHECK(system("! find . -name suricata-rule-state | grep -q .") ==
	    0);
	ATF_CHECK(system("grep -qx 2000005 jroot/var/db/arcana-security/"
	    "suricata-enable.conf") == 0);
	ATF_CHECK(system("grep -q 'suricata-update .* --offline$' jexec.log") ==
	    0);
	dock_closed();
	shot("9w-security-rules-jail");
	/* The host's place: its own ruleset, still not fetched. */
	run("const s = document.querySelector('select[data-input=sec-where]'); "
	    "s.value = ''; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes('not "
	    "fetched for this host')", 20);
}

static void
part_security(void)
{
	int	i;

	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("location.hash.startsWith('#/security/url') && document."
	    "querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('button[data-act=sec-new]')", 20);
	click_when("button[data-act=sec-new]", 10);
	wait_js("document.querySelector('form[data-form=sec-proxy]')", 10);
	run("const f = document.querySelector('form[data-form=sec-proxy]'); "
	    "f.listen.value = '127.0.0.1'; f.allow.value = '10.0.0.0/8, "
	    "192.168.0.0/16'; f.deny.value = 'bad.example\\nworse.example'; "
	    "f.mode.value = 'inspect'; f.malware.checked = true; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('table.secproxy') && document."
	    "querySelector('table.secproxy td b').textContent === 'sec-web' "
	    "&& document.querySelector('table.secproxy').textContent."
	    "includes('inspected') && !document.querySelector("
	    "'form[data-form=sec-proxy]')", 30);
	wait_js("document.querySelector('table.secproxy .chip.st-up') && "
	    "document.querySelector('table.secproxy details pre.cert')", 30);
	shot("9u-security-url");
	/* Its form as arcana-sdwan says it and the files the agent
	 * rendered of it, folded below its row: Squid's, and c-icap's
	 * where it scans. */
	click_when("table.secproxy tr.sd-inst summary", 10);
	wait_js("(() => { const d = document.querySelector('table.secproxy "
	    "tr.sd-inst details'); const c = d && d.querySelector("
	    "'pre[data-file=conf]'), i = d && d.querySelector("
	    "'pre[data-file=icap_conf]'); return d && d.open && [...d."
	    "querySelectorAll('dl.sd-form dt')].some(t => t.textContent === "
	    "'deny') && d.querySelector('dl.sd-form').textContent.includes("
	    "'worse.example') && d.querySelector('dl.sd-form').textContent."
	    "includes('inspect') && c && c.textContent.includes('http_port "
	    "127.0.0.1:3128') && i && i.textContent.includes('Service avscan "
	    "virus_scan.so') && d.textContent.includes('squid.conf') && d."
	    "textContent.includes('c-icap.conf'); })()", 20);
	shot("9u-security-url-fold");
	/* Its form again, as it was saved. */
	click_when("table.secproxy button[data-act=sec-edit]", 10);
	wait_js("document.querySelector('form[data-form=sec-proxy]') && "
	    "document.querySelector('form[data-form=sec-proxy]').deny.value "
	    "=== 'bad.example\\nworse.example' && document.querySelector("
	    "'form[data-form=sec-proxy]').allow.value === '10.0.0.0/8, "
	    "192.168.0.0/16'", 10);
	click_when("form[data-form=sec-proxy] button[data-act=sec-cancel]", 10);
	/*
	 * Stop and Start are tested by agent_test:sdwan and console_test:
	 * sdwan_apply: this harness's squid ends at once, never seen running,
	 * so the row offers Start, not Stop.
	 */
	/* Antivirus: ClamAV's scanning and its signatures, one tab. */
	click_when("button[data-act=sec-tab][data-arg=antivirus]", 10);
	wait_js("location.hash.startsWith('#/security/antivirus/') && document."
	    "querySelector('table.secproxy button[data-act=sec-unscan]') && "
	    "document.querySelector('.secpage h3.secsub') && (document."
	    "querySelector('.secpage .empty') || document.querySelector("
	    "'table.secsigs'))", 10);
	ATF_CHECK(js_true("!document.querySelector('button[data-act=sec-tab]"
	    "[data-arg=malware]') && !document.querySelector('button[data-act="
	    "sec-tab][data-arg=signatures]')"));
	/* No ClamAV here: installed by the button, when it is pressed. */
	click_when(".sec-missing button[data-act=sec-install][data-arg=clamav]",
	    10);
	sent();
	{
		for (i = 0; i < 100 && system("grep -q 'install.* clamav' "
		    "pkg.log") != 0; i++)
			usleep(100000);
		ATF_CHECK(system("grep -q 'install.* clamav' pkg.log") == 0);
	}
	dock_closed();
	/* Suricata: refused with neither rules nor the ruleset; made. */
	click_when("button[data-act=sec-tab][data-arg=ids]", 10);
	click_when("button[data-act=sec-new]", 10);
	wait_js("document.querySelector('form[data-form=sec-ids]')", 10);
	/* The networks it guards from several of the console's lists. */
	ATF_CHECK(js_true("document.querySelector('form[data-form=sec-ids] "
	    "select[name=home_pfx]').multiple"));
	run("const f = document.querySelector('form[data-form=sec-ids]'); "
	    "f.interfaces.value = 'lo0'; f.ruleset.checked = false; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('suricata-update'))", 20);
	run("const f = document.querySelector('form[data-form=sec-ids]'); "
	    "f.rules.value = 'alert tcp any any -> any 23 (sid:1000009;)'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('table.secids') && document."
	    "querySelector('table.secids').textContent.includes('lo0') && "
	    "document.querySelector('table.secids').textContent.includes("
	    "'detects')", 30);
	shot("9v-security-ids");
	/* Its form and Suricata's YAML, its places filled, folded. */
	click_when("table.secids tr.sd-inst summary", 10);
	wait_js("(() => { const d = document.querySelector('table.secids "
	    "tr.sd-inst details'); const c = d && d.querySelector("
	    "'pre[data-file=conf]'); return d && d.open && [...d."
	    "querySelectorAll('dl.sd-form dt')].some(t => t.textContent === "
	    "'interfaces') && d.querySelector('dl.sd-form').textContent."
	    "includes('lo0') && c && c.textContent.includes('HOME_NET') && "
	    "c.textContent.includes('sdwan-ids-sec-lan.d') && !c.textContent."
	    "includes('@LOGDIR@') && d.textContent.includes('suricata.yaml') "
	    "&& !d.textContent.includes('beneath the jail'); })()", 20);
	/* Its alert as the host tells it: when, the rule, from and to;
	 * suppressed from its source, a line of its thresholds. */
	wait_js("document.querySelector('ul.secalerts') && document."
	    "querySelector('ul.secalerts').textContent.includes('LOCAL telnet') "
	    "&& document.querySelector('ul.secalerts').textContent.includes("
	    "'sid 1000009') && document.querySelector('ul.secalerts')."
	    "textContent.includes('10.0.0.9:4444 → 10.0.0.1:23') && document."
	    "querySelector('ul.secalerts').textContent.includes('2026-10-19')",
	    40);
	click_when("ul.secalerts button[data-act=own-suppress]", 10);
	for (i = 0; i < 300 && system("grep -qx 'suppress gen_id 1, sig_id "
	    "1000009, track by_src, ip 10.0.0.9' sdwan-ids-sec-lan.threshold") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the alert is not suppressed");
	/* Its statistics: Suricata's stats records as graphs, its flows
	 * by protocol, the most seen of its alerts. */
	click_when("table.secids button[data-act=ist-open]", 10);
	wait_js("document.querySelectorAll('.secpage figure.uplot').length == 5 "
	    "&& document.querySelector('.idstops') && document.querySelector("
	    "'.idstops').textContent.includes('tls') && document.querySelector("
	    "'.idstops').textContent.includes('LOCAL telnet') && document."
	    "querySelector('.secpage').textContent.includes('3 k packets') && "
	    "document.querySelector('.secpage').textContent.includes('200 /s')",
	    40);
	/* Suricata itself, by its socket; the advice; profiling, which
	 * this build has not. */
	if (access("/usr/local/bin/python3", X_OK) == 0) {
		click_when("button[data-act=ist-ask]", 10);
		wait_js("document.querySelector('.secpage').textContent.includes("
		    "'Memcaps') && document.querySelector('.secpage').textContent"
		    ".includes('rules_loaded') && document.querySelector("
		    "'.secpage').textContent.includes('invalid-checksums')", 20);
	}
	wait_js("document.querySelector('.secpage').textContent.includes("
	    "'built without rule profiling') && document.querySelector("
	    "'ul.advice')", 10);
	/* Packet profiling, which it has not either: how to get it. */
	ATF_CHECK(js_true("document.querySelector('.secpage').textContent."
	    "includes('built without packet profiling') && document."
	    "querySelector('.secpage').textContent.includes('CONFIGURE_ARGS+="
	    "--enable-profiling\\n') && !document.querySelector('button"
	    "[data-act=ist-prof]')"));
	dock_closed();
	shot("9v-security-ids-stats");
	/* A capture replayed through it: a job, its alerts shown. */
	ATF_CHECK(system("printf PCAP > lab.pcap") == 0);
	{
		char	script[MAXPATHLEN + 200], here[MAXPATHLEN];

		ATF_REQUIRE(getcwd(here, sizeof(here)) != NULL);
		snprintf(script, sizeof(script), "const f = document.querySelector("
		    "'form[data-form=ist-replay]'); f.file.value = '%s/lab.pcap'; "
		    "f.requestSubmit();", here);
		run(script);
	}
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.secpage').textContent.includes("
	    "'lab.pcap, replayed') && document.querySelector('.secpage')."
	    "textContent.includes('ET REPLAYED')", 40);
	/* A capture this browser has: up to the host, in two parts (a
	 * part 4 MB), kept beside the replay, then replayed. */
	run("const i = document.querySelector('input[data-upload=ist-capture]'); "
	    "const b = new Uint8Array(4 * 1024 * 1024 + 6); b.set([80, 67, 65, "
	    "80, 85, 80], 0); const dt = new DataTransfer(); dt.items.add(new "
	    "File([b], 'up.pcap')); i.files = dt.files; i.dispatchEvent(new "
	    "Event('change', { bubbles: true }));");
	wait_js("document.querySelector('button[data-act=queue-run]')", 20);
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.secpage').textContent.includes("
	    "'captures/up.pcap, replayed') && document.querySelector('button"
	    "[data-act=ist-replay-cap]')", 40);
	ATF_CHECK(system("[ \"$(stat -f %z sdwan-ids-sec-lan.replay.d/captures/"
	    "up.pcap)\" = 4194310 ] && head -c 6 sdwan-ids-sec-lan.replay.d/"
	    "captures/up.pcap | grep -qx PCAPUP") == 0);
	run("document.querySelector('ul.advice').scrollIntoView()");
	shot("9v-security-ids-engine");
	ATF_CHECK(js_true("document.scrollingElement.scrollWidth <= "
	    "document.scrollingElement.clientWidth + 1 && document.querySelector("
	    "'.secpage').scrollWidth <= document.querySelector('.secpage')."
	    "clientWidth + 1"));
	click_when("button[data-act=ist-back]", 10);
	/* Applied and read again before the next change. */
	wait_js("document.querySelector('table.secids') && !document."
	    "querySelector('table.secids.applying')", 20);
	/* Its alert's packets, kept by pcap-log in a file begun before it:
	 * a link on its row, which downloads the file through the
	 * console. */
	ATF_CHECK(system("mkdir -p sdwan-ids-sec-lan.d && printf PCAPLOG > "
	    "sdwan-ids-sec-lan.d/log.pcap.1792403990") == 0);
	wait_js("document.querySelector('ul.secalerts a[href*=\"ids/pcap-log"
	    "?instance=sec-lan&file=log.pcap.1792403990\"]')", 40);
	run("window.arcGot = null; window.arcSt = -1; fetch(document."
	    "querySelector('ul.secalerts a[href*=\"ids/pcap-log\"]').href, { "
	    "credentials: 'same-origin' }).then(r => { window.arcSt = r.status; "
	    "return r.text(); }).then(t => { window.arcGot = t; });");
	wait_js("window.arcGot !== null", 20);
	ATF_CHECK_MSG(js_true("window.arcGot === 'PCAPLOG'"), "status %d, %d "
	    "bytes", (int)js_num("window.arcSt"), (int)js_num("window.arcGot."
	    "length"));
	/* Stopped, after asking, its form kept; started again. */
	click_when("table.secids button[data-act=sec-ids-stop]", 30);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("document.querySelector('table.secids button[data-act="
	    "sec-ids-run][data-value=start]') && document.querySelector("
	    "'table.secids').textContent.includes('stopped') && document."
	    "querySelector('table.secids').textContent.includes('lo0')", 30);
	click_when("table.secids button[data-act=sec-ids-run][data-value=start]",
	    10);
	wait_js("document.querySelector('table.secids button[data-act="
	    "sec-ids-stop]')", 30);
	/* Its settings changed in the form: logging, performance, the
	 * stream and HTTP, each into its YAML; the rest kept. */
	click_when("table.secids button[data-act=sec-edit]", 10);
	wait_js("document.querySelector('form[data-form=sec-ids]') && "
	    "document.querySelector('form[data-form=sec-ids]').runmode", 5);
	/* lo0 checksums by offloading: said, until it is turned off. */
	if (system("ifconfig lo0 | grep -q RXCSUM") == 0)
		wait_js("document.querySelector('table.secids .chip.warn') && "
		    "document.querySelector('table.secids .chip.warn')."
		    "textContent === 'offload'", 20);
	run("const f = document.querySelector('form[data-form=sec-ids]'); "
	    "f.querySelectorAll('details').forEach(d => d.open = true); "
	    "f.offload_off.checked = true; f.preset.value = 'small'; "
	    "f.eve_http.checked = true; f.eve_dns.checked = true; "
	    "f.runmode.value = 'workers'; f.worker_cpus.value = '0'; "
	    "f.http_response_body.value = '1mb'; f.stream_inline.value = "
	    "'auto'; f.requestSubmit();");
	for (i = 0; i < 300 && system("f=sdwan-ids-sec-lan.yaml; grep -q "
	    "'^runmode: workers$' $f && grep -q '^        - http$' $f && "
	    "grep -q '^        - dns$' $f && grep -q '^  inline: auto$' $f "
	    "&& grep -q 'response-body-limit: 1mb$' $f && grep -q "
	    "'^  interval: 10$' $f") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the settings are not written");
	wait_js("document.querySelector('table.secids') && !document."
	    "querySelector('table.secids .chip.warn')", 20);
	/* Kept as arcana-sdwan says it: the settings its form (spec,
	 * ids-form), the offloading the instance's own. */
	ATF_CHECK(system("grep -q '\"offload\":false' security-ids.json && "
	    "grep -q '\"spec\":{[^}]*\"runmode\":\"workers\"' security-ids.json "
	    "&& grep -q '\"worker_cpus\":\"0\"' security-ids.json && ! grep -q "
	    "'\"offload_off\"' security-ids.json") == 0);
	ATF_CHECK(system("grep -q 'suppress gen_id 1, sig_id 1000009' "
	    "sdwan-ids-sec-lan.threshold") == 0);
	wait_js("document.querySelector('table.secids') && !document."
	    "querySelector('form[data-form=sec-ids]') && !document."
	    "querySelector('table.secids.applying')", 20);
	click_when("table.secids button[data-act=sec-edit]", 10);
	wait_js("document.querySelector('form[data-form=sec-ids]') && "
	    "document.querySelector('form[data-form=sec-ids]').runmode.value "
	    "=== 'workers' && document.querySelector('form[data-form=sec-ids]')"
	    ".eve_http.checked && document.querySelector('form[data-form="
	    "sec-ids]').offload_off.checked && document.querySelector('form"
	    "[data-form=sec-ids]').worker_cpus.value === '0'", 10);
	shot("9v-security-ids-settings");
	click_when("form[data-form=sec-ids] button[data-act=sec-cancel]", 5);
	/* The ruleset's rules: fetched, then searched and one enabled by
	 * sid, a job; the choice shown as set here. */
	click_when("button[data-act=sec-idsview][data-arg=rules]", 10);
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes('not "
	    "fetched')", 20);
	click_when("button[data-act=sec-idsview][data-arg=instances]", 10);
	click_when("button[data-act=sec-ruleset]", 10);
	/* The queue left on before: what it holds run. */
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.secpage') && document."
	    "querySelector('.secpage').textContent.includes('suricata.rules, "
	    "fetched')", 30);
	click_when("button[data-act=sec-idsview][data-arg=rules]", 10);
	wait_js("document.querySelector('table.surules') && document."
	    "querySelector('.secpage').textContent.includes('3 rules, 2 "
	    "enabled') && document.querySelector('table.surules').textContent."
	    "includes('ET SCAN ssh')", 20);
	run("const f = document.querySelector('form[data-form=sur-search]'); "
	    "f.q.value = 'CURL'; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.surules tbody tr').length == 1 "
	    "&& document.querySelector('table.surules').textContent.includes("
	    "'ET INFO curl') && document.querySelector('table.surules')."
	    "textContent.includes('as it ships')", 20);
	click_when("table.surules button[data-act=sur-open]", 10);
	wait_js("document.querySelector('pre.surule') && document."
	    "querySelector('pre.surule').textContent.includes('sid:2000005;')",
	    10);
	click_when("table.surules button[data-act=sur-set][data-value=on]", 10);
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.surules') && document."
	    "querySelector('table.surules').textContent.includes('set on') && "
	    "document.querySelector('table.surules .chip.st-up')", 30);
	dock_closed();
	shot("9w-security-ids-rules");
	/* A class's rules set whole, and modify.conf kept. */
	click_when("button[data-act=sur-set][data-arg='classtype:policy-"
	    "violation'][data-value=off]", 10);
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('.secpage table.net tr')].some("
	    "r => r.textContent.includes('policy-violation') && r.textContent."
	    "includes('off') && r.querySelector('button[data-value=default]'))",
	    30);
	dock_closed();
	run("const f = document.querySelector('form[data-form=sur-modify]'); "
	    "f.text.value = '2000005 \"flow:established\" \"flow:established,"
	    "to_server\"\\n'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	for (i = 0; i < 300 && system("grep -q to_server data/agent/suricata-"
	    "modify.conf 2>/dev/null || grep -rq to_server --include="
	    "suricata-modify.conf . 2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "modify.conf is not kept");
	dock_closed();
	/* Its sources: the list fetched, a commercial one enabled with its
	 * secret code, which the host keeps alone. */
	click_when("button[data-act=sec-idsview][data-arg=sources]", 10);
	wait_js("document.querySelector('.secpage .empty') && document."
	    "querySelector('.secpage .empty').textContent.includes('list of "
	    "sources is not fetched')", 20);
	click_when("button[data-act=sus-index]", 10);
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.susources') && document."
	    "querySelector('table.susources').textContent.includes('et/pro') "
	    "&& document.querySelector('table.susources').textContent."
	    "includes('the default')", 30);
	click_when("table.susources button[data-act=sus-ask][data-arg='et/pro']",
	    10);
	wait_js("document.querySelector('form[data-form=sus-enable]')", 5);
	run("const f = document.querySelector('form[data-form=sus-enable]'); "
	    "f.elements['secret-code'].value = 'S3CRET'; f.requestSubmit();");
	wait_js("document.querySelector('button[data-act=queue-run]')", 5);
	ATF_CHECK(js_true("!document.body.textContent.includes('S3CRET')"));
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.susources') && document."
	    "querySelector('table.susources .chip.st-up')", 30);
	ATF_CHECK(system("grep -qx \"  secret-code: 'S3CRET'\" "
	    "update/sources/et-pro.yaml") == 0);
	ATF_CHECK(js_true("!document.body.textContent.includes('S3CRET')"));
	dock_closed();
	shot("9w-security-ids-sources");
	click_when("button[data-act=sec-idsview][data-arg=instances]", 10);
	/* Its rules of its own as a table: one added as its parts, one
	 * disabled (kept, commented out), one changed, one deleted after
	 * asking; each written to the instance's rules file. */
	click_when("table.secids button[data-act=own-open]", 10);
	wait_js("document.querySelector('table.ownrules') && document."
	    "querySelector('table.ownrules').textContent.includes('1000009')",
	    10);
	click_when("button[data-act=own-new]", 10);
	wait_js("document.querySelector('form[data-form=own-rule]')", 5);
	ATF_CHECK(js_true("document.querySelector('form[data-form=own-rule]')"
	    ".sid.value === '1000010'"));
	run("const f = document.querySelector('form[data-form=own-rule]'); "
	    "f.dport.value = '23'; f.msg.value = 'LOCAL telnet \\\"in\\\"'; "
	    "f.opts.value = 'flow:to_server;'; f.requestSubmit();");
	wait_js("document.querySelectorAll('table.ownrules tbody tr').length "
	    "== 2 && document.querySelector('table.ownrules').textContent."
	    "includes('LOCAL telnet \"in\"')", 30);
	ATF_CHECK_MSG(system("grep -qF 'alert tcp any any -> $HOME_NET 23 "
	    "(msg:\"LOCAL telnet \\\"in\\\"\"; flow:to_server; "
	    "sid:1000010; rev:1;)' sdwan-ids-sec-lan.rules") == 0,
	    "the rule added is not written");
	click_when("table.ownrules button[data-act=own-toggle][data-arg='0']",
	    10);
	wait_js("document.querySelector('table.ownrules .chip.st-down')", 30);
	ATF_CHECK(system("grep -q '^# alert tcp any any -> any 23 "
	    "(sid:1000009;)' sdwan-ids-sec-lan.rules") == 0);
	click_when("table.ownrules button[data-act=own-edit][data-arg='1']", 10);
	wait_js("document.querySelector('form[data-form=own-rule]') && "
	    "document.querySelector('form[data-form=own-rule]').msg.value === "
	    "'LOCAL telnet \"in\"' && document.querySelector('form[data-form="
	    "own-rule]').opts.value === 'flow:to_server;'", 5);
	run("const f = document.querySelector('form[data-form=own-rule]'); "
	    "f.rev.value = '2'; f.action.value = 'drop'; f.requestSubmit();");
	wait_js("document.querySelector('table.ownrules') && document."
	    "querySelector('table.ownrules').textContent.includes('drop')", 30);
	ATF_CHECK(system("grep -q '^drop tcp .*sid:1000010; rev:2;)' "
	    "sdwan-ids-sec-lan.rules") == 0);
	click_when("table.ownrules button[data-act=own-del][data-arg='0']", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("document.querySelectorAll('table.ownrules tbody tr').length "
	    "== 1", 30);
	ATF_CHECK(system("grep -q 'sid:1000009' sdwan-ids-sec-lan.rules") != 0);
	/* A threshold added by its kind's fields, the suppression deleted. */
	wait_js("document.querySelector('table.thresholds') && document."
	    "querySelector('table.thresholds').textContent.includes('track "
	    "by_src, ip 10.0.0.9')", 10);
	click_when("button[data-act=thr-new]", 10);
	wait_js("document.querySelector('form[data-form=thr-add]')", 5);
	run("const k = document.querySelector('form[data-form=thr-add]').kind; "
	    "k.value = 'rate_filter'; k.dispatchEvent(new Event('input', "
	    "{bubbles: true})); k.dispatchEvent(new Event('change', {bubbles: "
	    "true}));");
	wait_js("document.querySelector('form[data-form=thr-add]') && document."
	    "querySelector('form[data-form=thr-add]').new_action", 5);
	run("const f = document.querySelector('form[data-form=thr-add]'); "
	    "f.sid.value = '1000010'; f.count.value = '10'; f.seconds.value = "
	    "'5'; f.timeout.value = '300'; f.requestSubmit();");
	for (i = 0; i < 300 && system("grep -qx 'rate_filter gen_id 1, sig_id "
	    "1000010, track by_src, count 10, seconds 5, new_action drop, "
	    "timeout 300' sdwan-ids-sec-lan.threshold") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the rate filter is not written");
	wait_js("document.querySelectorAll('table.thresholds tbody tr').length "
	    "== 2", 30);
	click_when("table.thresholds button[data-act=thr-del]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("document.querySelectorAll('table.thresholds tbody tr').length "
	    "== 1", 30);
	ATF_CHECK(system("grep -q 'suppress' sdwan-ids-sec-lan.threshold") != 0);
	/* A Lua script, kept with it and written by the host; deleted. */
	click_when("button[data-act=lua-new]", 10);
	wait_js("document.querySelector('form[data-form=lua-add]')", 5);
	run("const f = document.querySelector('form[data-form=lua-add]'); "
	    "f.name.value = 'ua.lua'; f.text.value = '-- the user agent\\n'; "
	    "f.requestSubmit();");
	for (i = 0; i < 300 && system("grep -q 'the user agent' "
	    "sdwan-ids-sec-lan.lua/ua.lua") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the Lua script is not written");
	wait_js("document.querySelector('table.luas') && document."
	    "querySelector('table.luas').textContent.includes('ua.lua')", 20);
	shot("9x-security-ids-lua");
	click_when("table.luas button[data-act=lua-del]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	for (i = 0; i < 300 && access("sdwan-ids-sec-lan.lua/ua.lua", F_OK) ==
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the Lua script stayed");
	part_forms_ownall();
	shot("9x-security-ids-own-rules");
	click_when("button[data-act=own-back]", 10);
	wait_js("document.querySelector('table.secids') && document."
	    "querySelector('table.secids').textContent.includes('Own rules "
	    "(1)')", 10);
	/* Removed, after asking; once the last change is applied, for the
	 * page takes one at a time and drops another meanwhile. */
	wait_js("document.querySelector('table.secids') && !document."
	    "querySelector('table.secids.applying')", 30);
	click_when("table.secids button[data-act=sec-remove]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("!document.querySelector('table.secids') && document."
	    "querySelector('.secpage .empty')", 30);
	click_when("button[data-act=sec-tab][data-arg=url]", 10);
	wait_js("document.querySelector('table.secproxy') && !document."
	    "querySelector('table.secproxy.applying')", 30);
	click_when("table.secproxy button[data-act=sec-remove]", 10);
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	wait_js("!document.querySelector('table.secproxy')", 30);
}

/*
 * The Builder: poudriere's jail and ports tree made, then BIRD built
 * with debug symbols, the set's make.conf written first, one batch.
 */
static void
part_builder(void)
{

	click_when("button.bldnode[data-act=select-builder]", 10);
	wait_js("location.hash.startsWith('#/builder/jails') && document."
	    "querySelector('select[data-input=bld-host]')", 10);
	run("const s = document.querySelector('select[data-input=bld-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=bld-tab][data-arg=config]", 10);
	wait_js("document.querySelector('form.bldconf input[name=ZPOOL]')"
	    "?.value === 'tank'", 20);
	click_when("button[data-act=bld-tab][data-arg=jails]", 10);
	click_when("button[data-act=bld-new][data-arg=jail]", 10);
	wait_js("document.querySelector('form[data-form=bld-jail]')", 10);
	run("const f = document.querySelector('form[data-form=bld-jail]'); "
	    "f.name.value = '150amd64'; f.version.value = '15.0-RELEASE'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.bldjails tr[data-jail="
	    "\"150amd64\"]') && document.querySelector('table.bldjails')."
	    "textContent.includes('15.0-RELEASE') && [...document."
	    "querySelectorAll('li.bldrun')].some(l => l.textContent.includes("
	    "'jail -c -j 150amd64 -v 15.0-RELEASE') && l.textContent."
	    "includes('done'))", 30);
	run("document.querySelector('.dock > header').click()");
	shot("9w-builder-jails");
	/* Updated by a form: to a version (-t), with a kernel (-K); no
	 * Build the source for a jail made from the release's sets. */
	click_when("table.bldjails tr[data-jail='150amd64'] "
	    "button[data-act=bld-jail-update]", 10);
	wait_js("document.querySelector('form[data-form=bld-jail-update]') && "
	    "!document.querySelector('form[data-form=bld-jail-update] "
	    "input[name=build]')", 10);
	run("const f = document.querySelector('form[data-form=bld-jail-update]'); "
	    "f.version.value = '15.1-RELEASE'; f.kernel.value = 'GENERIC'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('li.bldrun')].some(l => l."
	    "textContent.includes('jail -u -j 150amd64 -t 15.1-RELEASE -K "
	    "GENERIC'))", 30);
	run("document.querySelector('.dock > header').click()");
	click_when("button[data-act=bld-tab][data-arg=ports]", 10);
	click_when("button[data-act=bld-new][data-arg=ports]", 10);
	wait_js("document.querySelector('form[data-form=bld-ports]')", 10);
	run("const f = document.querySelector('form[data-form=bld-ports]'); "
	    "f.name.value = 'default'; f.branch.value = 'main'; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('table.bldports tr[data-ports="
	    "\"default\"]')", 30);
	run("document.querySelector('.dock > header').click()");
	/* BIRD, with debug symbols: the set debug's make.conf, then its
	 * build. */
	click_when("button[data-act=bld-tab][data-arg=bulk]", 10);
	wait_js("location.hash.startsWith('#/builder/bulk/') && document."
	    "querySelector('form[data-form=bld-bulk]')", 10);
	run("const f = document.querySelector('form[data-form=bld-bulk]'); "
	    "f.jail.value = '150amd64'; f.ports.value = 'default'; "
	    "f.origins.value = 'net/bird3'; f.debug.checked = true; "
	    "f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("[...document.querySelectorAll('li.bldrun')].some(l => l."
	    "textContent.includes('bulk -j 150amd64 -p default -z debug "
	    "net/bird3') && l.textContent.includes('done')) && document."
	    "querySelector('ul.bldmc button[data-arg=debug]') && document."
	    "querySelector('table.bldbuilds') && document.querySelector("
	    "'table.bldbuilds').textContent.includes('debug')", 40);
	ATF_CHECK(system("grep -qx 'WITH_DEBUG_PORTS+= net/bird3' "
	    "pe/poudriere.d/debug-make.conf") == 0);
	/* The build's failed port, beneath it: phase, reason, its log. */
	run("document.querySelector('table.bldbuilds tr.bldfail details')"
	    ".open = true; document.querySelector('ul.bldfailed details')"
	    ".open = true");
	wait_js("document.querySelector('ul.bldfailed').textContent.includes("
	    "'devel/broken') && document.querySelector('ul.bldfailed')."
	    "textContent.includes('compiler_error') && document.querySelector("
	    "'ul.bldfailed pre.bldlog').textContent.includes('cc: error: no "
	    "such file')", 10);
	ATF_CHECK(system("grep -q '^poudriere bulk -j 150amd64 -p default -z "
	    "debug net/bird3$' poudriere.log") == 0);
	run("document.querySelector('.dock > header').click()");
	shot("9x-builder-bulk");
	/* BIRD's options for that build: MRT on, BGP off. */
	run("const f = document.querySelector('form[data-form=bld-optshow]'); "
	    "f.jail.value = '150amd64'; f.ports.value = 'default'; "
	    "f.set.value = 'debug'; f.origin.value = 'net/bird3'; "
	    "f.requestSubmit();");
	wait_js("document.querySelector('form[data-form=bld-options] "
	    "input[name=MRT]') && document.querySelector('form.bldopts')."
	    "textContent.includes('Routing Protocols') && document."
	    "querySelector('form.bldopts').textContent.includes("
	    "'150amd64-default-debug-options')", 20);
	run("const f = document.querySelector('form[data-form=bld-options]'); "
	    "f.MRT.checked = true; f.BGP.checked = false; f.requestSubmit();");
	click_when("button[data-act=queue-run]", 5);
	wait_js("document.querySelector('.bldoptdir') && document."
	    "querySelector('.bldoptdir').textContent.includes('+MRT') && "
	    "document.querySelector('.bldoptdir').textContent.includes("
	    "'−BGP') && document.querySelector('form.bldopts h4 .chip."
	    "st-up')", 30);
	ATF_CHECK(system("grep -qx 'OPTIONS_FILE_SET+=MRT' pe/poudriere.d/"
	    "150amd64-default-debug-options/net_bird3/options && grep -qx "
	    "'OPTIONS_FILE_UNSET+=BGP' pe/poudriere.d/150amd64-default-debug-"
	    "options/net_bird3/options") == 0);
	run("document.querySelector('.dock > header').click()");
	/* Asked again: the line is there, not written twice. */
	click_when("ul.bldmc button[data-arg=debug]", 10);
	wait_js("document.querySelector('form[data-form=bld-makeconf]') && "
	    "document.querySelector('form[data-form=bld-makeconf]').text.value "
	    "=== 'WITH_DEBUG_PORTS+= net/bird3\\n'", 10);
	click_when("form[data-form=bld-makeconf] button[data-act=bld-cancel]",
	    10);
}

ATF_TC_WITH_CLEANUP(pwa_flows_wf);
ATF_TC_HEAD(pwa_flows_wf, tc)
{

	atf_tc_set_md_var(tc, "descr", "Workflows: made, drawn, run, from the queue; and the API's page");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_flows_wf, tc)
{

	prologue(tc, 2);
	part_flows_wf();
}
ATF_TC_CLEANUP(pwa_flows_wf, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_flows_sdwan);
ATF_TC_HEAD(pwa_flows_sdwan, tc)
{

	atf_tc_set_md_var(tc, "descr", "SD-WAN: the guide, the forms, the edges applied, paths, security and identities");
	atf_tc_set_md_var(tc, "timeout", "360");
}
ATF_TC_BODY(pwa_flows_sdwan, tc)
{

	need_fibs(2);
	/* The service's flow records: the agent refuses their ngtee rules
	 * unless ng_ipfw is in the kernel (netflow_ready), and the rules
	 * step and the whole apply are rolled back. */
	need_kmod("ng_ipfw", "the edges' flow records (ipfw ngtee) need it, "
	    "or their rules step is refused and the apply rolled back");
	/* BIRD watched: its BGP session that never came up an alarm for
	 * the Paths tab to shelve. */
	harness_bird_watch = true;
	prologue(tc, 2);
	part_flows_sdwan();
}
ATF_TC_CLEANUP(pwa_flows_sdwan, tc)
{

	browser_stop();
}

/* Exercise getUserMedia with Chromium's synthetic camera. Supply only the
 * decoder result, since this browser may lack a native QR detector. */
ATF_TC_WITH_CLEANUP(pwa_pair_camera);
ATF_TC_HEAD(pwa_pair_camera, tc)
{
	atf_tc_set_md_var(tc, "descr", "Scan a same-console pairing code, "
	    "reject other links and stop the camera before review");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pair_camera, tc)
{
	ucl_object_t	*v;
	struct resp	 r;
	char		 script[128];

	browser_flags = ",\"--use-fake-device-for-media-stream\","
	    "\"--use-fake-ui-for-media-stream\"";
	prologue(tc, 0);
	phone(true);
	v = wd("POST", "/session/goog/cdp/execute", "{\"cmd\":\"Page."
	    "addScriptToEvaluateOnNewDocument\",\"params\":{\"source\":\""
	    "window.BarcodeDetector = class { static async getSupportedFormats() "
	    "{ return ['qr_code']; } async detect(video) { "
	    "window.track = video.srcObject.getVideoTracks()[0]; "
	    "return [{rawValue:window.result || 'https://other.invalid/pair?"
	    "code=ABCD-2345'}]; } };\"}}");
	ATF_REQUIRE(v != NULL);
	ucl_object_unref(v);
	go("/pair");
	wait_js("document.querySelector('#scan')?.hidden === false", 10);
	shot("scan-entry");
	click_when("#scan", 5);
	wait_js("window.track?.readyState === 'live' && document."
	    "querySelector('#guide').textContent.includes('this console')", 15);
	ATF_CHECK(js_true("!document.querySelector('#code').value && "
	    "document.querySelector('dialog').open && "
	    "document.documentElement.scrollWidth <= innerWidth"));
	shot("scan-preview");
	click_when("#cancel", 5);
	wait_js("track.readyState === 'ended' && !document."
	    "querySelector('video').srcObject", 5);

	http("POST", "/api/auth/device/start", "{\"client\":\"deck\"}", &r);
	EXPECT(&r, 200);
	ATF_REQUIRE(jstr(&r, "user_code") != NULL);
	snprintf(script, sizeof(script), "window.result = location.origin + "
	    "'/pair?code=%s';", jstr(&r, "user_code"));
	resp_free(&r);
	run(script);
	click_when("#scan", 5);
	wait_js("document.querySelector('#code').value.length === 9 && "
	    "track.readyState === 'ended' && !document.querySelector('dialog').open"
	    " && !document.querySelector('video').srcObject", 15);
	ATF_CHECK(js_true("location.pathname === '/pair' && !location.search && "
	    "!document.querySelector('[name=review]')"));
	click_when("button.primary", 5);
	wait_js("document.querySelector('form.decision')", 10);
	ATF_CHECK(js_true("!document.querySelector('#scan, video, script')"));
	click_when("button.deny", 5);
	wait_js("document.querySelector('h1').textContent === 'Pairing denied'", 10);

	go("/pair");
	wait_js("document.querySelector('#scan')?.hidden === false", 10);
	run("navigator.mediaDevices.getUserMedia = async () => { throw "
	    "new DOMException('Denied', 'NotAllowedError'); }");
	click_when("#scan", 5);
	wait_js("document.querySelector('#scan-status').textContent."
	    "includes('denied') && !document.querySelector('dialog').open && "
	    "document.querySelector('#code').disabled === false", 5);
}
ATF_TC_CLEANUP(pwa_pair_camera, tc)
{
	browser_stop();
}

/* Feed a small Deck QR through the video element. Model a detector that
 * misses the full frame and only reads a magnified, intact symbol. */
ATF_TC_WITH_CLEANUP(pwa_pair_crop);
ATF_TC_HEAD(pwa_pair_crop, tc)
{
	atf_tc_set_md_var(tc, "descr", "Retry a missed camera frame with "
	    "the centered QR intact and stop before approval");
	atf_tc_set_md_var(tc, "timeout", "90");
}
enum pair_scan { SCAN_CROP, SCAN_LOCAL, SCAN_FOREIGN, SCAN_ABSENT, SCAN_ERROR };

static void
pair_frame(const atf_tc_t *tc, enum pair_scan mode)
{
	uint8_t buf[qrcodegen_BUFFER_LEN_FOR_VERSION(6)], qr[sizeof(buf)];
	char bits[41 * 41 + 1], url[128], script[4096];
	ucl_object_t *v;
	int n;

	prologue(tc, 0);
	phone(true);
	snprintf(url, sizeof(url), "%s/pair?code=ABCD-2345",
	    mode == SCAN_FOREIGN ? "https://other.invalid" : harness_origin);
	ATF_REQUIRE(qrcodegen_encodeText(url, buf, qr, qrcodegen_Ecc_MEDIUM,
	    1, 6, qrcodegen_Mask_AUTO, true));
	n = qrcodegen_getSize(qr);
	for (int y = 0; y < n; y++)
		for (int x = 0; x < n; x++)
			bits[y * n + x] = qrcodegen_getModule(qr, x, y) ? '1' : '0';
	bits[n * n] = '\0';
	v = wd("POST", "/session/goog/cdp/execute", "{\"cmd\":\"Page."
	    "addScriptToEvaluateOnNewDocument\",\"params\":{\"source\":\""
	    "window.BarcodeDetector = class { detect(image) { return "
	    "window.checkFrame(image); } };\"}}");
	ATF_REQUIRE(v != NULL);
	ucl_object_unref(v);
	if (mode == SCAN_FOREIGN) {
		go("/");
		wait_js("!!navigator.serviceWorker.controller", 15);
		run("caches.match('/jsQR.js').then(r => window.cachedQR = !!r?.ok)");
		wait_js("window.cachedQR", 5);
	}
	if (mode == SCAN_ABSENT) {
		v = wd("POST", "/session/goog/cdp/execute", "{\"cmd\":\"Page."
		    "addScriptToEvaluateOnNewDocument\",\"params\":{\"source\":\""
		    "window.BarcodeDetector=undefined;\"}}");
		ATF_REQUIRE(v != NULL);
		ucl_object_unref(v);
	}
	go(mode == SCAN_ABSENT ? "/pair#native-test" :
	    mode == SCAN_ERROR ? "/pair#scan-debug" : "/pair");
	ATF_CHECK(js_true("!document.querySelector('#scan-report')"));
	wait_js("document.querySelector('#scan')?.hidden === false", 10);
	snprintf(script, sizeof(script),
	    "const src = document.createElement('canvas'), n = %d, bits = '%s';"
	    "src.width = 1280; src.height = 720;"
	    "const ctx = src.getContext('2d');"
	    "navigator.mediaDevices.getUserMedia = async opts => {"
	    " window.opts = opts; const stream = src.captureStream(10);"
	    " window.track = stream.getVideoTracks()[0];"
	    " ctx.fillStyle = 'white'; ctx.fillRect(0,0,1280,720);"
	    " ctx.fillStyle = 'black';"
	    " for (let i=0; i<bits.length; i++) if (bits[i] === '1')"
	    " ctx.fillRect(640-2*n+4*(i%%n),360-2*n+4*Math.floor(i/n),4,4);"
	    " return stream; };"
	    "window.checkFrame = image => {"
	    " if (image instanceof HTMLVideoElement) { window.missed=true; return []; }"
	    " const w=image.width, c=image.getContext('2d');"
	    " if (w !== image.height || w < 540) return [];"
	    " const pixels=c.getImageData(0,0,w,w).data;"
	    " const at=i => Math.floor(w/2+(i-(n-1)/2)*4*w/360);"
	    " for (let i=0;i<bits.length;i++) if ("
	    " (pixels[4*(at(Math.floor(i/n))*w+at(i%%n))] < 128)"
	    " !== (bits[i] === '1')) return [];"
	    " return [{rawValue:'%s'}]; };", n, bits, url);
	run(script);
	if (mode == SCAN_ERROR)
		run("window.checkFrame = () => { window.missed=true; throw Error(); };");
	else if (mode != SCAN_CROP)
		run("window.checkFrame = () => { window.missed=true; return []; };");
	click_when("#scan", 5);
	if (mode == SCAN_FOREIGN) {
		wait_js("document.querySelector('#guide').textContent."
		    "includes('this console')", 8);
		ATF_CHECK(js_true("!document.querySelector('#code').value && "
		    "document.querySelector('dialog').open"));
		click_when("#cancel", 5);
	} else {
		wait_js("document.querySelector('#code').value === 'ABCD-2345'", 8);
		ATF_CHECK(js_true(mode == SCAN_ABSENT ?
		    "!window.BarcodeDetector && !window.missed" : "window.missed"));
	}
	ATF_CHECK(js_true(mode != SCAN_CROP ? "typeof window.jsQR === 'function'" :
	    "typeof window.jsQR === 'undefined'"));
	ATF_CHECK(js_true("location.pathname === '/pair' && "
	    "!document.querySelector('[name=review]')"));
	ATF_CHECK(js_true("track.readyState === 'ended' && !document."
	    "querySelector('video').srcObject && !document.querySelector("
	    "'dialog').open && !location.search && opts.audio === false && "
	    "opts.video.facingMode.ideal === 'environment'"));
}

ATF_TC_BODY(pwa_pair_crop, tc)
{
	pair_frame(tc, SCAN_CROP);
}
ATF_TC_CLEANUP(pwa_pair_crop, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pair_fallback);
ATF_TC_HEAD(pwa_pair_fallback, tc)
{
	atf_tc_set_md_var(tc, "descr", "Decode real QR pixels locally when "
	    "the browser detector never returns a result");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_pair_fallback, tc)
{
	pair_frame(tc, SCAN_LOCAL);
}
ATF_TC_CLEANUP(pwa_pair_fallback, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pair_absent);
ATF_TC_HEAD(pwa_pair_absent, tc)
{
	atf_tc_set_md_var(tc, "descr", "Decode real QR pixels locally when "
	    "the browser detector is unavailable");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_pair_absent, tc)
{
	pair_frame(tc, SCAN_ABSENT);
}
ATF_TC_CLEANUP(pwa_pair_absent, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pair_error);
ATF_TC_HEAD(pwa_pair_error, tc)
{
	atf_tc_set_md_var(tc, "descr", "Decode real QR pixels locally when "
	    "the browser detector throws an exception");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_pair_error, tc)
{
	pair_frame(tc, SCAN_ERROR);
}
ATF_TC_CLEANUP(pwa_pair_error, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pair_foreign);
ATF_TC_HEAD(pwa_pair_foreign, tc)
{
	atf_tc_set_md_var(tc, "descr", "Reject a foreign pairing QR with the "
	    "cached local decoder");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_pair_foreign, tc)
{
	pair_frame(tc, SCAN_FOREIGN);
}
ATF_TC_CLEANUP(pwa_pair_foreign, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pair_device);
ATF_TC_HEAD(pwa_pair_device, tc)
{
	atf_tc_set_md_var(tc, "descr", "Device pairing from the account menu "
	    "and API tokens, including a narrow review and a final decision");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pair_device, tc)
{
	struct resp	r;
	char		path[64];

	prologue(tc, 0);
	click_when("button[data-act=acct-toggle]", 10);
	wait_js("document.querySelector('.acct-menu.open a.pair-link')", 5);
	shot("pair-menu");
	click_when(".acct-menu.open a.pair-link", 5);
	wait_js("location.pathname === '/pair' && document.querySelector('#code')", 10);
	ATF_CHECK(js_true("document.querySelector('button.primary').offsetHeight >= 44"));
	shot("pair-entry");
	go("/#/settings/aaa/tokens");
	wait_js("document.querySelector('.pair-entry a.pair-link')", 15);
	shot("pair-settings");
	click_when(".pair-entry a.pair-link", 5);
	wait_js("document.querySelector('#code')", 10);
	phone(true);
	shot("pair-phone");
	http("POST", "/api/auth/device/start", "{\"client\":\"deck\"}", &r);
	EXPECT(&r, 200);
	ATF_REQUIRE(jstr(&r, "user_code") != NULL);
	snprintf(path, sizeof(path), "/pair?code=%s", jstr(&r, "user_code"));
	resp_free(&r);
	go(path);
	ATF_CHECK(js_true("document.querySelector('#code').value.length === 9 && "
	    "!document.querySelector('[name=review]')"));
	click_when("button.primary", 5);
	wait_js("document.querySelector('form.decision')", 10);
	ATF_CHECK(js_true("document.querySelector('.compare dd').innerText === "
	    "location.origin && document.documentElement.scrollWidth <= innerWidth "
	    "&& document.querySelector('.decision .primary').offsetHeight >= 44"));
	shot("pair-review");
	click_when("button.deny", 5);
	wait_js("document.querySelector('h1').textContent === 'Pairing denied' "
	    "&& !document.querySelector('form')", 10);
	shot("pair-denied");
	phone(false);

	http("POST", "/api/auth/device/start", "{\"client\":\"deck\"}", &r);
	EXPECT(&r, 200);
	ATF_REQUIRE(jstr(&r, "user_code") != NULL);
	snprintf(path, sizeof(path), "/pair?code=%s", jstr(&r, "user_code"));
	resp_free(&r);
	go(path);
	click_when("button.primary", 5);
	click_when("button[value=approve]", 5);
	wait_js("document.querySelector('h1').textContent === 'Pairing approved' "
	    "&& !document.querySelector('form')", 10);
	shot("pair-approved");
}
ATF_TC_CLEANUP(pwa_pair_device, tc)
{
	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_flows_trouble);
ATF_TC_HEAD(pwa_flows_trouble, tc)
{

	atf_tc_set_md_var(tc, "descr", "Troubleshoot: a packet followed through a made-up network");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_flows_trouble, tc)
{

	/* A second alias of this same agent would duplicate every gateway. */
	prologue(tc, 1);
	part_trouble();
}
ATF_TC_CLEANUP(pwa_flows_trouble, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_security_tls);
ATF_TC_HEAD(pwa_security_tls, tc)
{

	atf_tc_set_md_var(tc, "descr", "Security, SSL inspection: the edge's CA from the fleet's root, the form sent with what is never opened (hosts and a *. one, its substring limit said beside the field, a destination, a port, clients typed and from a prefix list, one category ticked), sslproxy.conf and the fwd rules on the host, enabled and the rules loaded");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_security_tls, tc)
{

	prologue(tc, 2);
	part_sslinspect();
}
ATF_TC_CLEANUP(pwa_security_tls, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_security_tls_jail);
ATF_TC_HEAD(pwa_security_tls_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "Security, SSL inspection in a vnet jail picked on the tab: sslproxy offered there by pkg -j, the jail's CA from the fleet's root, the form sent with what is never opened, sslproxy.conf (its Pass rules) and the fwd rules beneath the jail's root, enabled and the rules loaded by the jail's own ipfw");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_security_tls_jail, tc)
{

	prologue(tc, 2);
	part_sslinspect_jail();
}
ATF_TC_CLEANUP(pwa_security_tls_jail, tc)
{

	browser_stop();
}

static void	part_sdwan_record_jail(void);

ATF_TC_WITH_CLEANUP(pwa_sdwan_record_jail);
ATF_TC_HEAD(pwa_sdwan_record_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "SD-WAN's Security section: a vnet jail's own rules logged, the record's entry and the SEN of it with the jail, the record picked by its jail and filtered by it");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_sdwan_record_jail, tc)
{

	snprintf(harness_webconf, sizeof(harness_webconf), "mail_tick = 1;\n");
	prologue(tc, 2);
	part_sdwan_record_jail();
}
ATF_TC_CLEANUP(pwa_sdwan_record_jail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_security_jail);
ATF_TC_HEAD(pwa_security_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Security page in a jail: Runs in, an intrusion detection made there, its YAML beneath the jail's root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_security_jail, tc)
{

	prologue(tc, 2);
	part_security_jail();
}
ATF_TC_CLEANUP(pwa_security_jail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_security_rules_jail);
ATF_TC_HEAD(pwa_security_rules_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "IDS/IPS's Rules with a jail picked: the jail's own suricata-update run there, its ruleset beneath its root, a rule set on kept for the jail apart from the host's");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_security_rules_jail, tc)
{

	prologue(tc, 2);
	part_security_rules_jail();
}
ATF_TC_CLEANUP(pwa_security_rules_jail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_flows_security);
ATF_TC_HEAD(pwa_flows_security, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Security page: a URL filter, antivirus and Suricata");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_flows_security, tc)
{

	prologue(tc, 2);
	part_security();
	part_suricata_forms();
}
ATF_TC_CLEANUP(pwa_flows_security, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_flows_netstore);
ATF_TC_HEAD(pwa_flows_netstore, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Storage page: NFS exports, an iSCSI target, a HAST role");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_flows_netstore, tc)
{

	prologue(tc, 2);
	part_netstore();
}
ATF_TC_CLEANUP(pwa_flows_netstore, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_flows_builder);
ATF_TC_HEAD(pwa_flows_builder, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Builder: jails updated, a bulk build, a port's options");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_flows_builder, tc)
{

	prologue(tc, 2);
	part_builder();
}
ATF_TC_CLEANUP(pwa_flows_builder, tc)
{

	browser_stop();
}

/*
 * The forms below are submitted as a user would, and what the host was
 * told is checked where it lands: the command a stand-in ran, the file
 * written, the state read back.
 */

/* Waits until the shell command cmd succeeds, or fails with what. */
static void
host_tool(const char *cmd, const char *what)
{
	int	i;

	for (i = 0; i < 300 && system(cmd) != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "%s", what);
}

/*
 * Storage's other boxes: properties set and one inherited, a snapshot
 * cloned, devices added to a pool; and on a disk the host shows, when
 * it shows one (gpart is a stand-in), a partition added with its size
 * and label left empty, labelled, and resized to the room after it.
 */
static void
part_forms_storage(void)
{
	char	disk[64], idx[16], cmd[512];

	run("document.querySelector('button.tab[data-arg=storage]').click()");
	click_when("button[data-act=st-kind][data-arg=datasets]", 20);
	click_when("tr[data-ds='tank/data'] button[data-act=st-props]", 20);
	wait_js("document.querySelector('form[data-form=st-props] "
	    "textarea[name=props]')", 5);
	run("const f = document.querySelector('form[data-form=st-props]'); "
	    "f.z_compression.value = 'zstd'; f.props.value = "
	    "'com.example:note=lab'; f.inherit.value = 'atime'; "
	    "f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^zfs set com.example:note=lab compression=zstd "
	    "tank/data$' storage.log", "the properties are not set");
	host_tool("grep -q '^zfs inherit atime tank/data$' storage.log",
	    "the property is not inherited");
	dock_closed();
	click_when("tr[data-ds='tank/data'] button[data-act=st-snaps-of]",
	    20);
	click_when("table.snapshots tr[data-snap='tank/data@a'] "
	    "button[data-act=st-clone]", 20);
	wait_js("document.querySelector('form[data-form=st-clone] "
	    "input[name=name]')", 5);
	run("const f = document.querySelector('form[data-form=st-clone]'); "
	    "f.name.value = 'tank/fork'; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^zfs clone tank/data@a tank/fork$' storage.log",
	    "the snapshot is not cloned");
	dock_closed();
	click_when("button[data-act=st-kind][data-arg=pools]", 20);
	click_when("section.pool[data-pool=tank] button[data-act=st-pool-add]",
	    20);
	wait_js("document.querySelector('form[data-form=st-pool-add] "
	    "select[name=layout]')", 5);
	run("const f = document.querySelector('form[data-form=st-pool-add]'); "
	    "f.layout.value = 'log'; f.devices.value = 'ada7p1'; "
	    "f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^zpool add tank log ada7p1$' storage.log",
	    "the device is not added to the pool");
	dock_closed();
	/* A snapshot replicated on this host, what changed since another,
	 * with what is under it: a job of the host's own. */
	click_when("button[data-act=st-kind][data-arg=datasets]", 20);
	click_when("tr[data-ds='tank/data'] button[data-act=st-snaps-of]",
	    20);
	click_when("table.snapshots tr[data-snap='tank/data@b'] "
	    "button[data-act=st-ask][data-arg=replicate]", 20);
	wait_js("document.querySelector('form[data-form=st-ask] "
	    "input[name=from]')", 5);
	run("const f = document.querySelector('form[data-form=st-ask]'); "
	    "if (f.to) f.to.value = ''; f.name.value = 'tank/copy2'; "
	    "f.from.value = 'tank/data@a'; f.recursive.checked = true; "
	    "f.requestSubmit();");
	queued_run();
	/* zfs send piped to receive by the agent's helper, a stand-in. */
	host_tool("grep -q 'zfs-pipe ./fake-zfs tank/data@b tank/copy2 "
	    "tank/data@a r$' helper.log", "the snapshot is not replicated on "
	    "the host");
	dock_closed();
	/* Swap on a device, from the mounts. */
	click_when("button[data-act=st-kind][data-arg=mounts]", 20);
	click_when("button[data-act=st-ask][data-arg=swapon]", 20);
	wait_js("document.querySelector('form[data-form=st-ask] "
	    "input[name=name]')", 5);
	run("const f = document.querySelector('form[data-form=st-ask]'); "
	    "f.name.value = '/dev/ada0p9'; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^swapon /dev/ada0p9$' storage.log", "swapon is "
	    "not run");
	dock_closed();
	/* The disks are the machine's own, where it has any. */
	click_when("button[data-act=st-kind][data-arg=disks]", 20);
	wait_js("document.querySelector('section.disk, .empty')", 20);
	if (!js_true("document.querySelector('button[data-act=st-part-add]')")) {
		printf("no disk with a partition table here: gpart's boxes "
		    "not tried\n");
		return;
	}
	js_str(disk, sizeof(disk), "document.querySelector('button[data-act="
	    "st-part-add]').dataset.arg");
	run("document.querySelector('button[data-act=st-part-add]').click()");
	wait_js("document.querySelector('form[data-form=st-part-add] "
	    "select[name=type]')", 5);
	run("const f = document.querySelector('form[data-form=st-part-add]'); "
	    "f.type.value = 'freebsd-ufs'; f.size.value = ''; f.label.value = "
	    "''; f.requestSubmit();");
	queued_run();
	snprintf(cmd, sizeof(cmd), "grep -q '^gpart add -t freebsd-ufs -a 1m "
	    "%s$' storage.log", disk);
	host_tool(cmd, "the partition is not added");
	dock_closed();
	if (!js_true("document.querySelector('button[data-act=st-part-label]')"))
		return;
	js_str(disk, sizeof(disk), "document.querySelector('button[data-act="
	    "st-part-label]').dataset.arg");
	js_str(idx, sizeof(idx), "document.querySelector('button[data-act="
	    "st-part-label]').dataset.value");
	run("document.querySelector('button[data-act=st-part-label]').click()");
	wait_js("document.querySelector('form[data-form=st-part-label] "
	    "input[name=label]')", 5);
	run("const f = document.querySelector('form[data-form=st-part-label]');"
	    " f.label.value = 'lab0'; f.requestSubmit();");
	queued_run();
	snprintf(cmd, sizeof(cmd), "grep -q '^gpart modify -i %s -l lab0 %s$' "
	    "storage.log", idx, disk);
	host_tool(cmd, "the partition is not labelled");
	dock_closed();
	click_when("button[data-act=st-part-resize]", 10);
	wait_js("document.querySelector('form[data-form=st-part-resize] "
	    "input[name=size]')", 5);
	run("const f = document.querySelector('form[data-form=st-part-resize]"
	    "'); f.size.value = ''; f.requestSubmit();");
	queued_run();
	snprintf(cmd, sizeof(cmd), "grep -q '^gpart resize -i %s -a 1m %s$' "
	    "storage.log", idx, disk);
	host_tool(cmd, "the partition is not resized");
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_forms_storage);
ATF_TC_HEAD(pwa_forms_storage, tc)
{

	atf_tc_set_md_var(tc, "descr", "Storage's boxes submitted: properties, a clone, a pool's devices, gpart's partitions");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_storage, tc)
{

	prologue(tc, 2);
	part_forms_storage();
}
ATF_TC_CLEANUP(pwa_forms_storage, tc)
{

	browser_stop();
}

/*
 * The System tab's resource limit, a line added to rctl.conf; and a
 * GEOM class's command from Storage (geom a stand-in here), GELI's
 * passphrase given it by a file of its own, gone after.
 */
static void
part_forms_system(void)
{
	FILE	*fp;

	ATF_REQUIRE((fp = fopen("tools/geom", "w")) != NULL);
	fprintf(fp, "#!/bin/sh\necho \"geom $*\" >> geom.log\n"
	    "[ \"$3\" = -J ] && echo \"pass=$(cat \"$4\")\" >> geom.log\n"
	    "exit 0\n");
	fclose(fp);
	ATF_REQUIRE(chmod("tools/geom", 0755) == 0);
	run("document.querySelector('button.tab[data-arg=system]').click()");
	wait_js("document.querySelector('form[data-form=sv-rctl] "
	    "select[name=resource]')", 20);
	run("const f = document.querySelector('form[data-form=sv-rctl]'); "
	    "f.subject.value = 'user'; f.other.value = 'www'; "
	    "f.resource.value = 'maxproc'; f.action.value = 'deny'; "
	    "f.amount.value = '100'; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^user:www:maxproc:deny=100$' root/etc/rctl.conf",
	    "the limit is not in rctl.conf");
	dock_closed();
	run("document.querySelector('button.tab[data-arg=storage]').click()");
	click_when("button[data-act=sv-show][data-arg=storage][data-value='1']",
	    10);
	wait_js("document.querySelector('form[data-form=sv-geom] "
	    "input[name=sub]')", 20);
	run("const f = document.querySelector('form[data-form=sv-geom]'); "
	    "f.class.value = 'mirror'; f.sub.value = 'label'; f.words.value = "
	    "'-v gm0 ada8 ada9'; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^geom mirror label -v gm0 ada8 ada9$' geom.log",
	    "geom mirror label is not run");
	dock_closed();
	run("const f = document.querySelector('form[data-form=sv-geom]'); "
	    "f.class.value = 'eli'; f.sub.value = 'init'; f.words.value = "
	    "'-e AES-XTS ada9'; f.pass.value = 'correct horse'; "
	    "f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^geom eli init -J .* -e AES-XTS ada9$' geom.log && "
	    "grep -qx 'pass=correct horse' geom.log", "geli init is not given "
	    "its passphrase");
	ATF_CHECK(js_true("![...document.querySelectorAll('.dock .op')].some("
	    "o => o.textContent.includes('correct horse'))"));
	dock_closed();
	/* Where the tools are the agent's directory's, one not there is
	 * not the system's: refused, here with what only reads. */
	ATF_REQUIRE(unlink("tools/geom") == 0);
	run("const f = document.querySelector('form[data-form=sv-geom]'); "
	    "f.class.value = 'mirror'; f.sub.value = 'status'; f.words.value = "
	    "''; f.pass.value = ''; f.requestSubmit();");
	queued_run();
	host_tool("grep -q 'geom mirror status: the host has no geom(8)' "
	    "arcana-agent.out", "the system's geom is run in the tools' "
	    "place");
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_underlay_scope);
ATF_TC_HEAD(pwa_underlay_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "Overlay Quality charts require a "
	    "known remote underlay");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_underlay_scope, tc)
{

	prologue(tc, 1);
	put("wg.peers.wg0", "wg0\txTIBA5rboUvnH4htodjb6e697QjLERt1NAB4"
	    "mZqp8Dg=\t(none)\t192.0.2.9:51820\t10.9.9.2/32\t0\t0\t0\t0\n");
	run("window.scope = undefined; const fetch0 = window.fetch; "
	    "window.fetch = (u, o) => { const path = String(u.url || u); "
	    "if (!path.endsWith('/arcana-probe:probes/read')) "
	    "return fetch0(u, o); const now = new Date().toISOString(); "
	    "const target = { id: 'ul-wg0', address: '198.51.100.12', "
	    "state: 'up', sample: [{time: now, delay: '10.0', ipdv: '1.0', "
	    "loss: '0.0'}] }; if (scope !== undefined) "
	    "target['local-only'] = scope; return Promise.resolve(new Response("
	    "JSON.stringify({'arcana-probe:output': {probing: true, "
	    "target: [target]}}), {headers: "
	    "{'Content-Type': 'application/yang-data+json'}})); };");
	click_when("button[data-act=select-network]", 10);
	click_when(".netsect button.tab[data-arg=overlay]", 10);
	click_when("button[data-act=ov-sub][data-arg=quality]", 10);
	wait_js("document.querySelector('table.tq tbody').textContent."
	    "includes('Probe scope unknown')", 25);
	click_when("table.tq button[data-act=tq-pick]", 5);
	wait_js("document.querySelectorAll('.tq-detail .tq-chart').length === 3",
	    10);
	ATF_CHECK(js_true("!document.querySelector('.tq-detail path.tq2')"));
	run("window.scope = false;");
	wait_js("document.querySelector('table.tq .tq-cell.st-up') && "
	    "document.querySelector('.tq-detail path.tq2')", 20);
	run("window.scope = true;");
	wait_js("document.querySelector('table.tq tbody').textContent."
	    "includes('Local only') && !document.querySelector("
	    "'.tq-detail path.tq2')", 20);
}
ATF_TC_CLEANUP(pwa_underlay_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_boot_environments);
ATF_TC_HEAD(pwa_boot_environments, tc)
{

	atf_tc_set_md_var(tc, "descr", "System boot environments require "
	    "typed confirmation to delete an inactive environment");
	atf_tc_set_md_var(tc, "timeout", "90");
}
ATF_TC_BODY(pwa_boot_environments, tc)
{

	prologue(tc, 1);
	run("window.beJobs = []; const fetch0 = window.fetch; "
	    "window.fetch = (u, o) => { const path = String(u.url || u); "
	    "const response = (obj, status = 200) => Promise.resolve("
	    "new Response(JSON.stringify(obj), {status, headers: "
	    "{'Content-Type': 'application/yang-data+json'}})); "
	    "if (path.endsWith('/arcana-system:system/read')) "
	    "return response({'arcana-system:output': "
	    "{'boot-environments-available': true, 'boot-environment': "
	    "[['running', 'N', '/'], ['next', 'R', '-'], ['once', 'T', '-'], "
	    "['mounted', '-', '/mnt/other'], ['idle', '-', '-']].map("
	    "([name, active, mountpoint]) => "
	    "({name, active, mountpoint, used: '1M', created: '2026-12-01'}))"
	    "}}); const body = o && String(o.body); "
	    "if (body?.includes('\"boot-environment\"')) { beJobs.push(body); "
	    "return response({'ietf-restconf:errors': {error: "
	    "[{'error-message': 'Fixture captured boot environment job'}]}}, "
	    "503); } return fetch0(u, o); };");
	host_tab("system");
	wait_js("document.querySelector('button[data-act=sv-be-delete]"
	    "[data-arg=idle]')", 15);
	ATF_CHECK(js_true("document.querySelectorAll("
	    "'button[data-act=sv-be-delete]').length === 1"));
	ATF_CHECK(js_true("document.querySelectorAll("
	    "'form[data-form=sv-be-rename] option').length === 1 && "
	    "document.querySelector('form[data-form=sv-be-rename] option')"
	    ".value === 'idle'"));
	click_when("button[data-act=sv-be-delete][data-arg=idle]", 5);
	wait_js("document.querySelector('.modal input[name=typed]')", 5);
	run("const f = document.querySelector('form[data-form=confirm]'); "
	    "f.typed.value = 'other'; f.requestSubmit();");
	wait_js("document.querySelector('.modal').textContent."
	    "includes('Type idle to confirm')", 5);
	ATF_CHECK(js_true("beJobs.length === 0"));
	run("const f = document.querySelector('form[data-form=confirm]'); "
	    "f.typed.value = 'idle'; f.requestSubmit();");
	queued_run();
	wait_js("beJobs.length === 1 && beJobs[0].includes('\"destroy\"') "
	    "&& beJobs[0].includes('\"idle\"')", 15);
}
ATF_TC_CLEANUP(pwa_boot_environments, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_forms_system);
ATF_TC_HEAD(pwa_forms_system, tc)
{

	atf_tc_set_md_var(tc, "descr", "A resource limit and GEOM's commands submitted from their forms");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_system, tc)
{

	prologue(tc, 2);
	part_forms_system();
}
ATF_TC_CLEANUP(pwa_forms_system, tc)
{

	browser_stop();
}

/*
 * The Mail tab's form with its smart host and policy, rendered into
 * smtpd.conf by the host; and a table written whole, its entries
 * before gone.
 */
static void
part_forms_mail(void)
{

	host_tab("mail");
	/* No smtpd.conf yet: Arcana's own tables, one started whole. */
	click_when("button[data-act=ml-table][data-arg=aliases]", 20);
	wait_js("document.querySelector('form[data-form=ml-table] "
	    "textarea[name=text]')", 10);
	run("const f = document.querySelector('form[data-form=ml-table]'); "
	    "f.text.value = 'abuse: root\\nroot: ops@example.org\\n'; "
	    "f.requestSubmit();");
	queued_run();
	host_tool("grep -qx 'abuse: root' smtpd.d/aliases && grep -qx 'root: "
	    "ops@example.org' smtpd.d/aliases", "the table is not written "
	    "whole");
	dock_closed();
	click_when("button[data-act=ml-conf]", 20);
	wait_js("document.querySelector('form[data-form=ml-conf] "
	    "input[name=relay_host]')", 10);
	run("const f = document.querySelector('form[data-form=ml-conf]'); "
	    "f.listeners.value = 'localhost'; f.domains.value = 'example.org'; "
	    "f.aliases.checked = true; f.relay_host.value = 'smtp.example.net'; "
	    "f.relay_port.value = '587'; f.relay_proto.value = 'smtp+tls'; "
	    "f.relay_auth.checked = true; f.mail_from.value = '@example.org'; "
	    "f.max_size.value = '35M'; f.max_rcpt.value = '50'; "
	    "f.bounce_warn.value = '1h,4h'; f.check_rdns.checked = true; "
	    "f.queue_compression.checked = true; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^action \"relay\" relay host "
	    "smtp+tls://relay@smtp.example.net:587 auth <secrets> mail-from "
	    "\"@example.org\"$' smtpd.conf", "the smart host is not in "
	    "smtpd.conf");
	ATF_CHECK(system("grep -q '^smtp max-message-size 35M$' smtpd.conf && "
	    "grep -q '^smtp max-rcpt 50$' smtpd.conf && grep -q '^bounce "
	    "warn-interval 1h,4h$' smtpd.conf && grep -q '^queue compression$' "
	    "smtpd.conf") == 0);
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_forms_mail);
ATF_TC_HEAD(pwa_forms_mail, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Mail tab's smart host and policy, and a table written whole");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_mail, tc)
{

	prologue(tc, 2);
	part_forms_mail();
}
ATF_TC_CLEANUP(pwa_forms_mail, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_mail_host_scope);
ATF_TC_HEAD(pwa_mail_host_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "A Mail job refreshes its own host, "
	    "keeping drafts and focus on another host");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_mail_host_scope, tc)
{

	prologue(tc, 2);
	run("const send = window.fetch; "
	    "const s = window.mailScope = {hosts:{}, finish:{}, jobs:{}, "
	    "reads:0, domain:'lab2.example.test'}; "
	    "s.field = () => document.querySelector('form[data-form=ml-conf] "
	    "[name=domains]'); s.summary = () => document.querySelector("
	    "'.mailview dl.kv')?.textContent || ''; "
	    "fetch('/restconf/data/arcana-console:hosts').then(r => r.json())"
	    ".then(j => { for (const h of j['arcana-console:hosts'].host) "
	    "s.hosts[h.id] = h.name; }); "
	    "const json = (body, status = 200) => new Response("
	    "JSON.stringify(body), {status, headers:"
	    "{'Content-Type':'application/yang-data+json'}}); "
	    "window.fetch = (u, o) => { const p = new URL(u.url || u, "
	    "location.href).pathname; const id = p.match(/host=([^/]+)/)?.[1]; "
	    "const host = s.hosts[id]; "
	    "if (p.endsWith('/arcana-smtpd:smtpd/read')) { "
	    "if (host === 'lab2') { s.reads++; "
	    "if (s.hold) return new Promise(() => {}); "
	    "if (s.fail) return Promise.resolve(json({'ietf-restconf:errors': "
	    "{error:[{'error-tag':'operation-failed', "
	    "'error-message':'fixture Mail read failed'}]}}, 503)); } "
	    "return Promise.resolve(json({'arcana-smtpd:output': "
	    "{installed:true, running:true, enabled:true, queue_max:10, "
	    "spec:JSON.stringify({listeners:[{on:'localhost'}], "
	    "domains:[host === 'lab2' ? s.domain : 'lab.example.test']})}})); } "
	    "if (p.endsWith('/arcana-jobs:submit')) { "
	    "s.jobs[host] = JSON.parse(o.body)['arcana-jobs:input'].change[0]; "
	    "return Promise.resolve(json({'arcana-jobs:output':"
	    "{id:[host === 'lab' ? '4242' : '4243']}})); } "
	    "if (p.endsWith('/arcana-jobs:jobs/job=4242/read') || "
	    "p.endsWith('/arcana-jobs:jobs/job=4243/read')) "
	    "return new Promise(resolve => { s.finish[host] = () => resolve("
	    "json({'arcana-jobs:output':{state:'done', ok:true}})); }); "
	    "return send(u, o); };");
	wait_js("Object.values(mailScope.hosts).includes('lab') && "
	    "Object.values(mailScope.hosts).includes('lab2')", 10);
	host_open("lab");
	host_tab("mail");
	wait_js("mailScope.summary().includes('lab.example.test')", 10);
	run("const f = document.querySelector('form[data-form=ml-watch]'); "
	    "f.max.value = '15'; f.requestSubmit()");
	queued_run();
	wait_js("mailScope.finish.lab", 10);
	ATF_REQUIRE(js_true("mailScope.jobs.lab.smtpd.verb === 'watch'"));

	host_open("lab2");
	host_tab("mail");
	wait_js("mailScope.summary().includes('lab2.example.test')", 10);
	click_when("button[data-act=ml-conf]", 10);
	run("const s = mailScope; s.editor = s.field(); "
	    "s.editor.value = 'draft.example.test'; s.editor.focus(); "
	    "s.editor.setSelectionRange(3, 3); s.before = s.reads; "
	    "s.hold = true; "
	    "document.querySelector('.dock:not(.open) > header')?.click(); "
	    "s.editor.focus(); s.finish.lab();");
	wait_js("[...document.querySelectorAll('.dock .op.o-ok')].some(o => "
	    "o.querySelector('.s')?.textContent === 'lab' && "
	    "o.querySelector('.t')?.textContent.endsWith('limit set'))",
	    10);
	ATF_REQUIRE_MSG(js_true("mailScope.reads === mailScope.before && "
	    "mailScope.field() === mailScope.editor && document.activeElement "
	    "=== mailScope.editor && mailScope.editor.selectionStart === 3 && "
	    "mailScope.editor.value === 'draft.example.test'"),
	    "another host's Mail completion discarded the draft or focus");

	/* A job on the selected host sends the draft and rereads the Mail view. */
	run("mailScope.hold = false; mailScope.editor.form.requestSubmit()");
	queued_run();
	wait_js("mailScope.finish.lab2", 10);
	ATF_REQUIRE(js_true("mailScope.jobs.lab2.smtpd.verb === 'conf' && "
	    "JSON.parse(mailScope.jobs.lab2.smtpd.text).domains[0] === "
	    "'draft.example.test'"));
	run("mailScope.domain = 'draft.example.test'; mailScope.finish.lab2()");
	wait_js("mailScope.reads > mailScope.before && "
	    "mailScope.summary().includes('draft.example.test')", 10);

	/* Refresh and the retry after a failed read both use the selected host. */
	run("mailScope.fail = true; "
	    "document.querySelector('.hostbar button[data-act=refresh]').click()");
	wait_js("document.querySelector('button[data-act=ml-retry]') && "
	    "document.querySelector('main').textContent.includes("
	    "'fixture Mail read failed')", 10);
	run("mailScope.fail = false; mailScope.domain = 'retry.example.test'; "
	    "document.querySelector('button[data-act=ml-retry]').click()");
	wait_js("!document.querySelector('button[data-act=ml-retry]') && "
	    "mailScope.summary().includes('retry.example.test')", 10);
}
ATF_TC_CLEANUP(pwa_mail_host_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_mail_relay_long_jail);
ATF_TC_HEAD(pwa_mail_relay_long_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "Mail and Relay send the complete jail "
	    "name in reads, edits, installs and relay monitor jobs");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_mail_relay_long_jail, tc)
{
	char	name[256];
	FILE	*fp;

	prologue(tc, 1);
	/* Add two running jails to the fake inventory, distinct at byte 255. */
	memset(name, 'j', sizeof(name) - 2);
	name[sizeof(name) - 1] = '\0';
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	name[sizeof(name) - 2] = 'x';
	fprintf(fp, "%s 51 inherit /jails/long-a\n", name);
	name[sizeof(name) - 2] = 'y';
	fprintf(fp, "%s 52 inherit /jails/long-b\n", name);
	ATF_REQUIRE(fclose(fp) == 0);

	/* Let the usual jail read supply the picker, but keep jobs in Chromium. */
	run("const send = window.fetch; const s = window.longJail = "
	    "{x:'j'.repeat(254) + 'x', y:'j'.repeat(254) + 'y', "
	    "reads:{ml:[], rl:[]}, jobs:[], missing:false}; "
	    "s.picker = tab => document.querySelector('select[data-input=' + "
	    "tab + '-where]'); s.pick = (tab, name) => { const p = s.picker(tab); "
	    "s.before = s.reads[tab].length; p.value = name; "
	    "p.dispatchEvent(new Event('input', {bubbles:true})); }; "
	    "const reply = (mod, body) => Promise.resolve(new Response("
	    "JSON.stringify({[mod + ':output']:body}), "
	    "{headers:{'Content-Type':'application/yang-data+json'}})); "
	    "window.fetch = (u, o) => { const p = new URL(u.url || u, "
	    "location.href).pathname; const mail = p.endsWith("
	    "'/arcana-smtpd:smtpd/read'); if (mail || p.endsWith("
	    "'/arcana-speeder:speeder/read')) { "
	    "const mod = mail ? 'arcana-smtpd' : 'arcana-speeder'; "
	    "const jail = JSON.parse(o.body)[mod + ':input'].jail || ''; "
	    "s.reads[mail ? 'ml' : 'rl'].push(jail); "
	    "const installed = !s.missing; "
	    "return reply(mod, mail ? {installed, jail, "
	    "spec:JSON.stringify({listeners:[{on:'localhost'}], "
	    "domains:['mail.example.test']})} : {installed, jail, "
	    "role:'client', flags:'-c -l127.0.0.1:18000 -r192.0.2.60:19000', "
	    "listen:'127.0.0.1:18000', remote:'192.0.2.60:19000'}); } "
	    "if (p.endsWith('/arcana-jobs:submit')) { const ids = []; "
	    "for (const c of JSON.parse(o.body)['arcana-jobs:input'].change) { "
	    "s.jobs.push(c); ids.push(String(5000 + s.jobs.length)); } "
	    "return reply('arcana-jobs', {id:ids}); } "
	    "if (p.includes('/arcana-jobs:jobs/job=500') && p.endsWith('/read')) "
	    "return reply('arcana-jobs', {state:'done', ok:true}); "
	    "return send(u, o); };");
	host_tab("jails");
	host_tab("mail");
	wait_js("[...longJail.picker('ml').options].some(o => "
	    "o.value === longJail.x) && [...longJail.picker('ml').options]"
	    ".some(o => o.value === longJail.y)", 20);
	run("longJail.pick('ml', longJail.x)");
	wait_js("longJail.reads.ml.length > longJail.before && "
	    "document.querySelector('section.mailview')", 10);
	ATF_CHECK_MSG(js_true("longJail.picker('ml').value === longJail.x && "
	    "longJail.reads.ml.at(-1) === longJail.x"),
	    "Mail read did not keep the first full jail name");
	click_when("button[data-act=ml-conf]", 10);
	run("const f = document.querySelector('form[data-form=ml-conf]'); "
	    "f.domains.value = 'draft.example.test'; f.requestSubmit()");
	queued_run();
	wait_js("longJail.jobs.length === 1", 10);
	ATF_CHECK_MSG(js_true("longJail.jobs[0].smtpd.jail === longJail.x && "
	    "JSON.parse(longJail.jobs[0].smtpd.text).domains[0] === "
	    "'draft.example.test'"), "Mail edit named the wrong jail");
	run("longJail.missing = true; longJail.pick('ml', longJail.y)");
	wait_js("longJail.reads.ml.length > longJail.before && "
	    "document.querySelector('button[data-act=ml-install]')", 10);
	ATF_CHECK_MSG(js_true("longJail.picker('ml').value === longJail.y && "
	    "longJail.reads.ml.at(-1) === longJail.y"),
	    "Mail read did not keep the second full jail name");
	click_when("button[data-act=ml-install]", 10);
	queued_run();
	wait_js("longJail.jobs.length === 2", 10);
	ATF_CHECK_MSG(js_true("longJail.jobs[1]['pkg-install'].jail === "
	    "longJail.y && longJail.jobs[1]['pkg-install'].packages[0] === "
	    "'opensmtpd'"), "Mail install named the wrong jail");

	run("longJail.missing = false");
	host_tab("relay");
	wait_js("document.querySelector('section.relayview')", 10);
	run("longJail.pick('rl', longJail.x)");
	wait_js("longJail.reads.rl.length > longJail.before && "
	    "document.querySelector('section.relayview')", 10);
	ATF_CHECK_MSG(js_true("longJail.picker('rl').value === longJail.x && "
	    "longJail.reads.rl.at(-1) === longJail.x"),
	    "Relay read did not keep the first full jail name");
	click_when("button[data-act=rl-conf]", 10);
	run("const f = document.querySelector('form[data-form=rl-conf]'); "
	    "f.remote.value = '192.0.2.61:19000'; f.requestSubmit()");
	queued_run();
	wait_js("longJail.jobs.length === 3", 10);
	ATF_CHECK_MSG(js_true("longJail.jobs[2].speeder.jail === longJail.x && "
	    "longJail.jobs[2].speeder.args.includes('remote=192.0.2.61:19000') "
	    "&& !longJail.jobs[2].safe"), "Relay edit named the wrong jail");
	click_when("button[data-act=rl-compare]", 10);
	run("const f = document.querySelector('form[data-form=rl-compare]'); "
	    "f.tunnel.value = '198.51.100.61'; f.requestSubmit()");
	queued_run();
	wait_js("longJail.jobs.length === 5", 10);
	ATF_CHECK_MSG(js_true("longJail.jobs.slice(3).every(c => "
	    "c.monitor.jail === longJail.x) && "
	    "longJail.jobs[3].monitor.args.includes('name=fec-raw') && "
	    "longJail.jobs[4].monitor.args.includes('name=fec-tunnel')"),
	    "Relay comparison monitors named the wrong jail");
	run("longJail.missing = true; longJail.pick('rl', longJail.y)");
	wait_js("longJail.reads.rl.length > longJail.before && "
	    "document.querySelector('button[data-act=rl-install]')", 10);
	ATF_CHECK_MSG(js_true("longJail.picker('rl').value === longJail.y && "
	    "longJail.reads.rl.at(-1) === longJail.y"),
	    "Relay read did not keep the second full jail name");
	click_when("button[data-act=rl-install]", 10);
	queued_run();
	wait_js("longJail.jobs.length === 6", 10);
	ATF_CHECK_MSG(js_true("longJail.jobs[5]['pkg-install'].jail === "
	    "longJail.y && longJail.jobs[5]['pkg-install'].packages[0] === "
	    "'udpspeeder'"), "Relay install named the wrong jail");
}
ATF_TC_CLEANUP(pwa_mail_relay_long_jail, tc)
{

	browser_stop();
}

/*
 * BIRD's whole file from its box: a line more, parsed by bird and put
 * in place, the file before kept beside.
 */
static void
part_forms_bird(void)
{

	host_tabs();
	host_tab("bird");
	click_when("button[data-act=bird-file]", 20);
	wait_js("document.querySelector('form[data-form=bird-file] "
	    "textarea[name=text]') && document.querySelector('form[data-form="
	    "bird-file] textarea').value.includes('protocol')", 10);
	run("const f = document.querySelector('form[data-form=bird-file]'); "
	    "f.text.value += '\\n# kept by the lab\\n'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=bird-file]')", 20);
	host_tool("grep -qx '# kept by the lab' bird/bird.conf && ! grep -q "
	    "'kept by the lab' bird/bird.conf.arcana-old", "the whole file is "
	    "not written");
	ATF_CHECK(system("grep -q '^protocol' bird/bird.conf") == 0);
}

ATF_TC_WITH_CLEANUP(pwa_forms_bird);
ATF_TC_HEAD(pwa_forms_bird, tc)
{

	atf_tc_set_md_var(tc, "descr", "BIRD's whole configuration saved from its box");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_bird, tc)
{

	prologue(tc, 1);
	part_forms_bird();
}
ATF_TC_CLEANUP(pwa_forms_bird, tc)
{

	browser_stop();
}

/*
 * NACM's defaults and a rule-list from their forms, saved by the
 * confirmed commit; the host's own read back with them, and over
 * RESTCONF as the host has them.
 */
static void
part_forms_nacm(void)
{

	run("document.querySelector('button[data-act=tab][data-arg=security]')"
	    ".click()");
	wait_js("document.querySelector('form[data-form=nacm-defaults] "
	    "select[name=write]')", 30);
	run("const f = document.querySelector('form[data-form=nacm-defaults]');"
	    " f.read.value = 'permit'; f.write.value = 'permit'; f.exec.value "
	    "= 'permit'; f.requestSubmit();");
	run("const f = document.querySelector('form[data-form=nacm-rl]'); "
	    "f.name.value = 'auditors'; f.groups.value = 'audit, ops'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.nacm-rl h4')].some(h => h."
	    "textContent.includes('auditors'))", 10);
	click_when("button[data-act=nacm-save]", 10);
	wait_js("document.body.textContent.includes('Saved: the host holds "
	    "every request to the new rules')", 30);
	wait_js("!document.querySelector('button[data-act=nacm-save]') && "
	    "[...document.querySelectorAll('.nacm-rl h4')].some(h => h."
	    "textContent.includes('auditors')) && document.querySelector("
	    "'form[data-form=nacm-defaults] select[name=write]').value === "
	    "'permit'", 20);
	run("window.nacmHost = null; fetch('/restconf/data/arcana-fleet:fleet')"
	    ".then(r => r.json()).then(j => fetch('/restconf/data/arcana-fleet:"
	    "fleet/host=' + j['arcana-fleet:fleet'].host[0].id + '/"
	    "ietf-netconf-acm:nacm')).then(r => r.json()).then(j => { "
	    "window.nacmHost = j; });");
	wait_js("window.nacmHost !== null", 20);
	ATF_CHECK(js_true("(n => n['write-default'] === 'permit' && n["
	    "'rule-list'].some(l => l.name === 'auditors' && l.group.join() "
	    "=== 'audit,ops'))(window.nacmHost['ietf-netconf-acm:nacm'])"));
}

ATF_TC_WITH_CLEANUP(pwa_forms_nacm);
ATF_TC_HEAD(pwa_forms_nacm, tc)
{

	atf_tc_set_md_var(tc, "descr", "NACM's defaults and a rule-list saved from their forms");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_nacm, tc)
{

	prologue(tc, 1);
	part_forms_nacm();
}
ATF_TC_CLEANUP(pwa_forms_nacm, tc)
{

	browser_stop();
}

/* A file's text as a JavaScript string, quoted; the caller frees it. */
static char *
js_file(const char *path)
{
	ucl_object_t	*o;
	char		 buf[16384], *q;
	size_t		 n;
	FILE		*fp;

	ATF_REQUIRE((fp = fopen(path, "r")) != NULL);
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	fclose(fp);
	buf[n] = '\0';
	o = ucl_object_fromstring(buf);
	q = (char *)ucl_object_emit(o, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(o);
	ATF_REQUIRE(q != NULL);
	return (q);
}

/*
 * Settings, the console's CA: another CA imported, its certificate and
 * key pasted, staged as the next one; discarded again.
 */
static void
part_forms_ca(void)
{
	char	*cert, *key, *script;

	ATF_REQUIRE(system("openssl req -x509 -newkey ec -pkeyopt "
	    "ec_paramgen_curve:P-256 -nodes -keyout imp.key -out imp.pem -days "
	    "30 -subj '/CN=lab import CA' -addext "
	    "basicConstraints=critical,CA:TRUE -addext "
	    "keyUsage=critical,keyCertSign,cRLSign 2>/dev/null") == 0);
	cert = js_file("imp.pem");
	key = js_file("imp.key");
	go("/#/settings/aaa/keys");
	click_when("button[data-act=set-tab][data-arg=ca]", 20);
	wait_js("document.querySelector('form[data-form=ca-import] "
	    "textarea[name=cert]')", 20);
	ATF_REQUIRE(asprintf(&script, "const f = document.querySelector('form"
	    "[data-form=ca-import]'); f.cert.value = %s; f.key.value = %s; "
	    "f.requestSubmit();", cert, key) != -1);
	run(script);
	free(script);
	free(cert);
	free(key);
	wait_js("document.querySelector('#ca-next') && document.querySelector("
	    "'#ca-next').textContent.includes('CN=lab import CA')", 20);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=ca-import]"
	    "') || document.querySelector('form[data-form=ca-import]').key"
	    ".value === ''"));
	click_when("button[data-act=ca-discard]", 10);
	wait_js("!document.querySelector('#ca-next')", 20);
}

ATF_TC_WITH_CLEANUP(pwa_forms_ca);
ATF_TC_HEAD(pwa_forms_ca, tc)
{

	atf_tc_set_md_var(tc, "descr", "Another CA for the console imported from its form, then discarded");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_forms_ca, tc)
{

	prologue(tc, 0);
	part_forms_ca();
}
ATF_TC_CLEANUP(pwa_forms_ca, tc)
{

	browser_stop();
}

/* Read the saved SD-WAN document until the requested change is visible. */
static void
sd_doc_read(const char *condition)
{
	char expr[1024];

	run("window.sdDoc = null; window.sdReadPending = false;");
	snprintf(expr, sizeof(expr), "(() => { if (window.sdDoc && (%s)) "
	    "return true; if (!window.sdReadPending) { window.sdReadPending = "
	    "true; fetch('/restconf/data/arcana-console:sdwan/document', "
	    "{cache: 'no-store'}).then(r => r.ok ? r.json() : null)"
	    ".catch(() => null).then(j => { window.sdDoc = j; "
	    "window.sdReadPending = false; }); } return false; })()", condition);
	wait_js(expr, 20);
}

/*
 * SD-WAN's boxes that change the document, each kept and the document
 * read back: a security policy, a function policy's entries, a group
 * of a remote end point; a list for the policies; an identity issued,
 * its configuration shown once.
 */
static void
part_forms_sdwan(void)
{
	char	doc[2048];

	run("document.querySelector('button[data-act=select-sdwan]').click()");
	click_when("button[data-act=sd-tab][data-arg=document]", 20);
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')", 10);
	run("document.querySelector('button[data-act=sd-example]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"office\"')", 10);
	run("const t = document.querySelector('form[data-form=sd-doc] "
	    "textarea'); t.value = t.value.replaceAll('\"vtnet2\"', '\"lo0\"')"
	    ".replace('\"geneve\"', '\"gif\"').replace(', \"fd00:64::/64\"', "
	    "'');");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "keep]').click()");
	wait_js("/version [0-9]+/.test((document.querySelector('section."
	    "sdwan .notice') || {}).textContent)", 20);
	/* A security policy, new, of one function policy. */
	click_when("button[data-act=sd-tab][data-arg=security]", 10);
	click_when("button[data-act=sd-secpol-add]", 20);
	wait_js("document.querySelector('form[data-form=sd-secpol] "
	    "input[name=fp0]')", 5);
	/* The form can close before a slow save reaches the console. */
	run("const fetch0 = window.fetch; window.fetch = function (u, o) { "
	    "if (o?.method === 'PUT' && String(u).endsWith('sdwan/document')) { "
	    "window.fetch = fetch0; return new Promise(ok => setTimeout(ok, "
	    "2000)).then(() => fetch0.call(this, u, o)); } "
	    "return fetch0.apply(this, arguments); };");
	run("const f = document.querySelector('form[data-form=sd-secpol]'); "
	    "f.name.value = 'lab-guard'; const c = [...f.querySelectorAll("
	    "'input[name^=fp]')].find(i => i.value === 'guard-dnf'); "
	    "c.checked = true; f.rate.value = '1000000'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-secpol]')", 20);
	sd_doc_read("JSON.stringify(window.sdDoc).includes('\"lab-guard\"')");
	js_str(doc, sizeof(doc), "JSON.stringify(window.sdDoc).slice(0, 2000)");
	ATF_CHECK_MSG(js_true("JSON.stringify(window.sdDoc).includes("
	    "'lab-guard')"), "the security policy is not kept: %s", doc);
	ATF_CHECK(js_true("(s => s && s['function-policies'].join() === "
	    "'guard-dnf' && Number(s['rate-limit']) === 1000000)(JSON.parse("
	    "JSON.stringify(window.sdDoc).match(/\\{[^{}]*\"name\":"
	    "\"lab-guard\"[^{}]*\\}/)?.[0] || 'null'))"));
	/* A function policy's Block list, an entry more. */
	click_when("button[data-act=sd-sfp-edit][data-arg=guard-ippf]", 20);
	wait_js("document.querySelector('form[data-form=sd-sfp] "
	    "textarea[name=block]')", 5);
	run("const f = document.querySelector('form[data-form=sd-sfp]'); "
	    "f.block.value += '\\ndav4=198.51.100.0/24'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-sfp]')", 20);
	sd_doc_read("JSON.stringify(window.sdDoc).includes('\"198.51.100.0/24\"')");
	ATF_CHECK_MSG(js_true("JSON.stringify(window.sdDoc).includes("
	    "'198.51.100.0/24') && JSON.stringify(window.sdDoc).includes("
	    "'192.0.2.0/24')"), "the function policy's entry is not kept");
	/* A list for the policies, pasted. */
	click_when("button[data-act=sd-list-add]", 20);
	wait_js("document.querySelector('form[data-form=sd-list] "
	    "textarea[name=text]')", 5);
	run("const f = document.querySelector('form[data-form=sd-list]'); "
	    "f.name.value = 'lab-block'; f.text.value = '192.0.2.99/32\\n"
	    "bad.example.org\\n'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-list]')", 20);
	run("window.sdLists = null; fetch('/restconf/data/arcana-console:sdwan/"
	    "lists').then(r => r.json()).then(j => { window.sdLists = j; });");
	wait_js("window.sdLists !== null", 20);
	js_str(doc, sizeof(doc), "JSON.stringify(window.sdLists).slice(0, 2000)");
	ATF_CHECK_MSG(js_true("JSON.stringify(window.sdLists).includes("
	    "'lab-block') && JSON.stringify(window.sdLists).includes("
	    "'bad.example.org')"), "the list is not kept: %s", doc);
	/* A group of the remote end point's identities. */
	click_when("button[data-act=sd-tab][data-arg=identities]", 10);
	click_when("button[data-act=sd-group-add]", 20);
	wait_js("document.querySelector('form[data-form=sd-group] "
	    "select[name=at]')", 5);
	run("const f = document.querySelector('form[data-form=sd-group]'); "
	    "f.name.value = 'contractors'; f.zone.value = 'staff'; "
	    "f.pool.value = ''; f.reach.value = 'staff'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-group]')", 20);
	sd_doc_read("JSON.stringify(window.sdDoc).includes('\"contractors\"')");
	ATF_CHECK_MSG(js_true("JSON.stringify(window.sdDoc).includes("
	    "'\"contractors\"')"), "the group is not kept");
	ATF_CHECK(js_true("(g => g && g.zone === 'staff' && g.reach.join() "
	    "=== 'staff')(JSON.parse(JSON.stringify(window.sdDoc).match(/\\{[^{}]"
	    "*\"name\":\"contractors\"[^{}]*\\}/)?.[0] || 'null'))"));
	/* An identity, issued: refused in a zone the service has not,
	 * which the refusal names with the service; then issued, its
	 * configuration shown once. */
	click_when("button[data-act=sd-ident-add]", 20);
	wait_js("document.querySelector('form[data-form=sd-identity] "
	    "input[name=name]')", 5);
	run("const f = document.querySelector('form[data-form=sd-identity]'); "
	    "f.name.value = 'bob'; f.zone.value = 'nowhere'; f.group.value = "
	    "''; f.requestSubmit();");
	wait_js("document.querySelector('.modal .err') && document."
	    "querySelector('.modal .err').textContent.includes('the zone is "
	    "one of service')", 20);
	js_str(doc, sizeof(doc), "document.querySelector('.modal .err')"
	    ".textContent");
	ATF_CHECK_MSG(strstr(doc, "of service office's") != NULL, "the "
	    "refusal names another service: %s", doc);
	run("const f = document.querySelector('form[data-form=sd-identity]'); "
	    "f.zone.value = 'staff'; f.requestSubmit();");
	wait_js("document.querySelector('.modal textarea[readonly]') && "
	    "document.querySelector('.modal textarea[readonly]').value."
	    "includes('[Interface]')", 20);
	click_when("button[data-act=sd-config-done]", 5);
	wait_js("[...document.querySelectorAll('section.sdwan table.sd tbody "
	    "tr')].some(tr => tr.textContent.includes('bob'))", 20);
}

ATF_TC_WITH_CLEANUP(pwa_forms_sdwan);
ATF_TC_HEAD(pwa_forms_sdwan, tc)
{

	atf_tc_set_md_var(tc, "descr", "SD-WAN's boxes submitted and the document read back: a security policy, a function policy, a list, a group, an identity");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_forms_sdwan, tc)
{

	need_fibs(2);
	prologue(tc, 2);
	part_forms_sdwan();
}
ATF_TC_CLEANUP(pwa_forms_sdwan, tc)
{

	browser_stop();
}

/*
 * BIRD as BMP has it (RFC 7854), to the station of FIB argv[2] on port
 * argv[1]: its Initiation, two peers up, IPv4 announcements before and
 * after the import policy, the second peer down (reason 4); a second
 * later a withdrawal and one more announcement; then connected still.
 */
static const char bmp_script[] =
    "import socket, struct, sys, time\n"
    "def msg(t, body):\n"
    "    return struct.pack('!BIB', 3, 6 + len(body), t) + body\n"
    "def pph(peer, asn, flags=0):\n"
    "    return struct.pack('!BBQ', 0, flags, 0) + "
    "socket.inet_aton(peer).rjust(16, b'\\0') + struct.pack('!I', asn) + "
    "socket.inet_aton(peer) + struct.pack('!II', 0, 0)\n"
    "def pfx(p):\n"
    "    a, l = p.split('/')\n"
    "    return bytes([int(l)]) + socket.inet_aton(a)[:(int(l) + 7) // 8]\n"
    "def update(wd=None, ann=None, path=(), nh=None):\n"
    "    w = pfx(wd) if wd else b''\n"
    "    a = b''\n"
    "    if ann:\n"
    "        a = bytes([0x40, 1, 1, 0, 0x40, 2, 2 + 4 * len(path), 2, "
    "len(path)]) + b''.join(struct.pack('!I', x) for x in path) + "
    "bytes([0x40, 3, 4]) + socket.inet_aton(nh)\n"
    "    body = struct.pack('!H', len(w)) + w + struct.pack('!H', len(a)) "
    "+ a + (pfx(ann) if ann else b'')\n"
    "    return b'\\xff' * 16 + struct.pack('!HB', 19 + len(body), 2) + "
    "body\n"
    "s = socket.socket()\n"
    "s.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_SETFIB', 0x1014), "
    "int(sys.argv[2]))\n"
    "s.connect(('127.0.0.1', int(sys.argv[1])))\n"
    "a, b = '10.10.0.2', '198.51.100.7'\n"
    "up = socket.inet_aton('10.10.0.1').rjust(16, b'\\0') + "
    "struct.pack('!HH', 179, 40000)\n"
    "m = msg(4, struct.pack('!HH', 1, 10) + b'BIRD 3.4.0' + "
    "struct.pack('!HH', 2, 6) + b'edge-a')\n"
    "m += msg(3, pph(a, 65010) + up) + msg(3, pph(b, 64999) + up)\n"
    "m += msg(0, pph(a, 65010) + update(ann='10.2.0.0/16', "
    "path=(65010, 65002), nh=a))\n"
    "m += msg(0, pph(a, 65010) + update(ann='10.1.0.0/24', path=(65010,), "
    "nh=a))\n"
    "m += msg(0, pph(a, 65010, 0x40) + update(ann='10.1.0.0/24', "
    "path=(65010,), nh=a))\n"
    "m += msg(2, pph(b, 64999) + bytes([4]))\n"
    "s.sendall(m)\n"
    "time.sleep(1.5)\n"
    "s.sendall(msg(0, pph(a, 65010) + update(wd='10.2.0.0/16')) + "
    "msg(0, pph(a, 65010) + update(ann='10.3.0.0/24', path=(65010, 65003), "
    "nh=a)))\n"
    "time.sleep(600)\n";

/*
 * Route monitoring (PLAN-SDN-YANG 5.6.2) with a peer: the office
 * service's form turns it on, four updates kept; applied, its BIRD
 * instance (sw1, FIB 1) has a station on the agent, which the Paths
 * tab shows as BGP routes with no peer yet (none before the apply).
 * BMP sent to it as BIRD would: the peers with their AS, up or down,
 * their counts; the updates newest first, kept to four; both tables
 * sorted by a column picked, and filtered.
 */
static void
part_sdwan_bmp(void)
{
	char	 port[16], doc[2048];
	char	*argv[5];
	int	 ok;

	if (access("/usr/local/bin/python3", X_OK) != 0)
		atf_tc_skip("no python3 to send BMP");
	run("document.querySelector('button[data-act=select-sdwan]').click()");
	click_when("button[data-act=sd-tab][data-arg=document]", 20);
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')", 10);
	run("document.querySelector('button[data-act=sd-example]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"office\"')", 10);
	run("const t = document.querySelector('form[data-form=sd-doc] "
	    "textarea'); t.value = t.value.replaceAll('\"vtnet2\"', '\"lo0\"')"
	    ".replace('\"geneve\"', '\"gif\"').replace(', \"fd00:64::/64\"', "
	    "'');");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "keep]').click()");
	wait_js("/version [0-9]+/.test((document.querySelector('section."
	    "sdwan .notice') || {}).textContent)", 20);
	/* Not monitored yet: no station, so no BGP routes on Paths. */
	click_when("button[data-act=sd-tab][data-arg=paths]", 10);
	wait_js("document.querySelectorAll('.sd-path').length === 2", 30);
	usleep(2500000);
	ATF_CHECK_MSG(js_true("!document.querySelector('.sd-bmp')"), "BGP "
	    "routes shown with no station");
	/* BGP with the subscriber at hq's UNI, by the end point's form:
	 * the service's BIRD instance on lab. */
	click_when("button[data-act=sd-tab][data-arg=overview]", 10);
	click_when("button[data-act=sd-swvc]", 20);
	run("[...document.querySelectorAll('button[data-act=sd-ep-edit]')]"
	    ".find(b => b.dataset.arg === 'hq').click()");
	wait_js("document.querySelector('form[data-form=sd-ep] input[name="
	    "bgp_as]')", 15);
	run("const f = document.querySelector('form[data-form=sd-ep]'); "
	    "f.bgp_as.value = '65010'; f.bgp_nb.value = '10.10.0.2'; "
	    "f.bgp_fam.value = 'ipv4'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-ep]')", 20);
	ok = -1;
	for (int i = 0; i < 100 && ok != 0; i++)
		if ((ok = system("grep -q 10.10.0.2 data/l3nm.json")) != 0)
			usleep(100000);
	ATF_REQUIRE_MSG(ok == 0, "the UNI's BGP is not kept");
	/* Turned on by the service's form, four updates kept: after the
	 * end point's save, the version it made the next one's. */
	usleep(1500000);
	click_when("button[data-act=sd-swvc-edit]", 20);
	wait_js("document.querySelector('form[data-form=sd-swvc] input[name="
	    "rm_on]')", 5);
	/*
	 * The document read again after the keep answered late, as on a
	 * busy machine: after the plan the Edges tab asks meanwhile, which
	 * is then of the document before; the page asks again, and no
	 * loader stays where Deploy would be.
	 */
	run("window.fetch0 = window.fetch; window.docLate = 0; window.fetch = "
	    "function (u, o) { const p = window.fetch0.apply(this, arguments); "
	    "return String(u).endsWith('sdwan/document') && (!o || !o.method || "
	    "o.method === 'GET') ? p.then(r => new Promise(ok => setTimeout(() "
	    "=> { ok(r); window.docLate++; }, 3000))) : p; };");
	run("const f = document.querySelector('form[data-form=sd-swvc]'); "
	    "f.rm_on.checked = true; f.rm_kept.value = '4'; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-swvc]')", 20);
	ok = -1;
	for (int i = 0; i < 100 && ok != 0; i++)
		if ((ok = system("grep -Eq '\"updates-kept\": *4' "
		    "data/l3nm.json")) != 0)
			usleep(100000);
	ATF_REQUIRE_MSG(ok == 0, "route monitoring is not kept");
	/* Applied: the station, BIRD's file naming it. */
	click_when("button[data-act=sd-tab][data-arg=edges]", 10);
	wait_js("window.docLate > 0", 15);
	usleep(500000);
	run("window.fetch = window.fetch0;");
	/* The plan, made and its edits' warnings read from the hosts: as
	 * long as the machine takes. */
	deploy_wait(NULL, 60);
	run("document.querySelector('button[data-act=sd-apply-ask]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	wait_js("(document.querySelector('.sd-applied h3') || {}).textContent"
	    "?.startsWith('Last apply') && document.querySelector("
	    "'button[data-act=sd-apply-ask]').disabled", 60);
	js_str(doc, sizeof(doc), "document.querySelector('.sd-applied')"
	    ".textContent.slice(0, 2000)");
	ATF_REQUIRE_MSG(js_true("document.querySelector('.sd-applied h3')"
	    ".textContent.startsWith('Last apply: done')"), "%s", doc);
	snprintf(port, sizeof(port), "%d", harness_bmp_port + 1);
	snprintf(doc, sizeof(doc), "grep -q 'station address ip 127.0.0.1 "
	    "port %s;' sdwan-bird-sw1.conf", port);
	ATF_CHECK_MSG(system(doc) == 0, "BIRD's file names no station on "
	    "port %s", port);
	/* The empty state: the tables, their headings, no peer yet. */
	click_when("button[data-act=sd-tab][data-arg=paths]", 10);
	wait_js("document.querySelector('.sd-bmp h3') && document."
	    "querySelector('.sd-bmp h3').textContent.startsWith('BGP routes') "
	    "&& document.querySelector('.sd-bmp tbody').textContent.includes("
	    "'No BGP peer heard yet')", 30);
	ATF_CHECK(js_true("[...document.querySelectorAll('.sd-bmp th[data-arg="
	    "sd-bmp]')].map(t => t.textContent).join('|') === 'Service|Edge|"
	    "Peer|AS|State|Since|Announced|Withdrawn|Accepted|Last update' && "
	    "[...document.querySelectorAll('.sd-bmp th[data-arg=sd-bmpu]')]"
	    ".map(t => t.textContent).join('|') === 'Time|Service|Edge|Peer|"
	    "RIB-in|Action|Prefix|Next hop|AS path' && document.querySelectorAll("
	    "'.sd-bmp table')[1].textContent.includes('No update yet')"));
	run("document.querySelector('.sd-bmp').scrollIntoView()");
	shot("9-sdwan-bmp-empty");
	/* BIRD's messages, from the instance's FIB. */
	ATF_REQUIRE((argv[0] = strdup("/usr/local/bin/python3")) != NULL);
	put("bmp.py", bmp_script);
	argv[1] = (char *)(uintptr_t)"bmp.py";
	argv[2] = port;
	argv[3] = (char *)(uintptr_t)"1";
	argv[4] = NULL;
	(void)spawn_server(argv, "bmp.out");
	free(argv[0]);
	/* The peers: each a row an edge, its address, AS and state; the
	 * first peer's counts, the second's down with its reason. */
	run("window.bmpRows = (k) => [...document.querySelectorAll('.sd-bmp "
	    "table')[k].querySelectorAll('tbody tr')].map(r => [...r.cells]"
	    ".map(c => c.textContent));");
	/* Each edge's view arrives on its own poll. */
	wait_js("window.bmpRows(0).length === 4 && (rs => rs.length === 8 && "
	    "['lab', 'lab2'].every(e => rs.some(r => r[2] === e && r[6] === "
	    "'10.3.0.0/24')))(window.bmpRows(1))", 30);
	js_str(doc, sizeof(doc), "JSON.stringify(window.bmpRows(0))."
	    "slice(0, 2000)");
	ATF_CHECK_MSG(js_true("(rs => rs.length === 4 && ['lab', 'lab2']."
	    "every(e => rs.some(r => r[0] === 'office' && r[1] === e && r[2] "
	    "=== '10.10.0.2' && r[3] === '65010' && r[4] === 'up' && r[6] === "
	    "'3' && r[7] === '1' && r[8] === '1' && r[9] !== 'none yet') && "
	    "rs.some(r => r[1] === e && r[2] === '198.51.100.7' && r[3] === "
	    "'64999' && r[4] === 'down reason 4' && r[9] === 'none yet')))("
	    "window.bmpRows(0))"), "the peers: %s", doc);
	/* The updates: kept to four an edge, newest first; the
	 * withdrawal and the latest announcement before the two of a
	 * second earlier, received and accepted; the first announcement
	 * gone. */
	js_str(doc, sizeof(doc), "JSON.stringify(window.bmpRows(1))."
	    "slice(0, 2000)");
	ATF_CHECK_MSG(js_true("(rs => rs.length === 8 && !rs.some(r => r[5] "
	    "=== 'announce' && r[6] === '10.2.0.0/16') && rs.slice(0, 4)"
	    ".every(r => r[6] !== '10.1.0.0/24') && rs.slice(4).every(r => "
	    "r[6] === '10.1.0.0/24' && r[5] === 'announce' && r[7] === "
	    "'10.10.0.2' && r[8] === '65010') && rs.some(r => r[4] === "
	    "'accepted') && rs.some(r => r[5] === 'withdraw' && r[6] === "
	    "'10.2.0.0/16' && r[8] === '') && rs.some(r => r[0] && r[1] === "
	    "'office' && r[3] === '10.10.0.2' && r[4] === 'received' && r[6] "
	    "=== '10.3.0.0/24' && r[8] === '65010 65003') && rs[0][0] >= "
	    "rs[7][0])(window.bmpRows(1))"), "the updates: %s", doc);
	run("document.querySelector('.sd-bmp').scrollIntoView()");
	shot("9-sdwan-bmp");
	/* Sorted by a column picked: the peers by AS, then the other way;
	 * the updates by prefix. */
	run("document.querySelector('.sd-bmp th[data-arg=sd-bmp][data-value="
	    "\"3\"]').click()");
	wait_js("document.querySelector('.sd-bmp th[data-arg=sd-bmp][data-value="
	    "\"3\"]').classList.contains('asc') && window.bmpRows(0)[0][3] === "
	    "'64999' && window.bmpRows(0)[3][3] === '65010'", 10);
	run("document.querySelector('.sd-bmp th[data-arg=sd-bmp][data-value="
	    "\"3\"]').click()");
	wait_js("document.querySelector('.sd-bmp th[data-arg=sd-bmp][data-value="
	    "\"3\"]').classList.contains('desc') && window.bmpRows(0)[0][3] === "
	    "'65010' && window.bmpRows(0)[3][3] === '64999'", 10);
	run("document.querySelector('.sd-bmp th[data-arg=sd-bmpu][data-value="
	    "\"6\"]').click()");
	wait_js("document.querySelector('.sd-bmp th[data-arg=sd-bmpu]"
	    "[data-value=\"6\"]').classList.contains('asc') && (rs => rs."
	    "length === 8 && rs.slice(0, 4).every(r => r[6] === '10.1.0.0/24') "
	    "&& rs.slice(6).every(r => r[6] === '10.3.0.0/24'))(window."
	    "bmpRows(1))", 10);
	/* Filtered: by the second peer's AS, its rows alone and no update;
	 * by a prefix, its updates alone and no peer; then all again. */
	run("const i = document.querySelector('section.sdwan input[data-input="
	    "filter]'); i.value = '64999'; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("(rs => rs.length === 2 && rs.every(r => r[2] === "
	    "'198.51.100.7'))(window.bmpRows(0)) && window.bmpRows(1).length "
	    "=== 1 && window.bmpRows(1)[0][0].includes('nothing matches')", 10);
	run("const i = document.querySelector('section.sdwan input[data-input="
	    "filter]'); i.value = '10.3.0.0'; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("(rs => rs.length === 2 && rs.every(r => r[6] === "
	    "'10.3.0.0/24'))(window.bmpRows(1)) && window.bmpRows(0).length "
	    "=== 1 && window.bmpRows(0)[0][0].includes('nothing matches')", 10);
	run("const i = document.querySelector('section.sdwan input[data-input="
	    "filter]'); i.value = ''; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("window.bmpRows(0).length === 4 && window.bmpRows(1).length "
	    "=== 8", 10);
	/* Another tab's tables are not filtered by it. */
	run("const i = document.querySelector('section.sdwan input[data-input="
	    "filter]'); i.value = 'nothing-here'; i.dispatchEvent(new Event("
	    "'input', { bubbles: true }));");
	wait_js("window.bmpRows(0).length === 1", 10);
	click_when("button[data-act=sd-tab][data-arg=edges]", 10);
	click_when("button[data-act=sd-tab][data-arg=paths]", 10);
	wait_js("document.querySelector('section.sdwan input[data-input="
	    "filter]')?.value === '' && document.querySelector('.sd-bmp') && "
	    "window.bmpRows(0).length === 4", 20);
}

/*
 * A vnet jail's own rules logged on an edge (the agent's record of the
 * jail's routing socket, by the stand-ins): the Security section's
 * record says the jail in its Jail column, picked by the jail's select
 * (a jail, the hosts' own) and found by the filter; the Security Event
 * Notification of it says the jail too.
 */
static void
part_sdwan_record_jail(void)
{
	int	i;

	/* SENs kept: told to someone. */
	run("window.unset = false; fetch('/restconf/data/arcana-console:"
	    "settings', { method: 'PATCH', headers: { 'Content-Type': "
	    "'application/yang-data+json', 'X-Arcana': '1' }, body: "
	    "JSON.stringify({ 'arcana-console:settings': { 'mail-sen': "
	    "'soc@example.org' } }) }).then(r => { window.unset = r.ok; });");
	wait_js("window.unset", 10);
	run("document.querySelector('button[data-act=select-sdwan]').click()");
	click_when("button[data-act=sd-tab][data-arg=document]", 20);
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')", 10);
	run("document.querySelector('button[data-act=sd-example]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"office\"')", 10);
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "keep]').click()");
	wait_js("/version [0-9]+/.test((document.querySelector('section."
	    "sdwan .notice') || {}).textContent)", 20);
	/* The hosts' events read once (a first read tells nothing). */
	usleep(2500000);
	if (!harness_record_jail())
		atf_tc_skip("no python3 to hand a socket over");
	/* The record read as the tab opens: opened until the entry is
	 * there. */
	for (i = 0; i < 40; i++) {
		click_when("button[data-act=sd-tab][data-arg=security]", 10);
		usleep(1000000);
		if (js_true("[...document.querySelectorAll('table.sd-record "
		    "tbody tr')].some(tr => tr.querySelector('td.sd-jail')?."
		    "textContent === 'gw' && tr.textContent.includes('security "
		    "svc1 g-mbsf unencrypted'))") && js_true("[...document."
		    "querySelectorAll('table.sd-sen tbody td.sd-jail')].some(td => "
		    "td.textContent === 'gw')"))
			break;
	}
	ATF_CHECK_MSG(i < 40, "no record entry or SEN of the jail shown");
	ATF_CHECK(js_true("[...document.querySelectorAll('table.sd-record "
	    "thead th')].some(th => th.textContent === 'Jail') && document."
	    "querySelector('select[data-input=srj-jail] option[value=gw]')"));
	/* The jail picked: its entries alone. */
	run("const s = document.querySelector('select[data-input=srj-jail]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('select[data-input=srj-jail]').value "
	    "=== 'gw' && [...document.querySelectorAll('table.sd-record tbody "
	    "tr')].length > 0 && [...document.querySelectorAll('table.sd-record "
	    "tbody tr')].every(tr => tr.querySelector('td.sd-jail')?.textContent "
	    "=== 'gw')", 10);
	shot("9-sdwan-record-jail");
	/* The hosts' own: none of the jail's. */
	run("const s = document.querySelector('select[data-input=srj-jail]'); "
	    "s.value = '-'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("document.querySelector('select[data-input=srj-jail]').value "
	    "=== '-' && ![...document.querySelectorAll('table.sd-record tbody "
	    "td.sd-jail')].some(td => td.textContent === 'gw')", 10);
	/* Every one again, the filter typed: the jail's name finds its
	 * entries (the Jail column is filtered too). */
	run("const s = document.querySelector('select[data-input=srj-jail]'); "
	    "s.value = ''; s.dispatchEvent(new Event('input', { bubbles: "
	    "true })); const f = document.querySelector('input[data-input="
	    "sd-record-filter]'); f.value = 'gw'; f.dispatchEvent(new Event("
	    "'input', { bubbles: true }))");
	wait_js("[...document.querySelectorAll('table.sd-record tbody tr')]"
	    ".length > 0 && [...document.querySelectorAll('table.sd-record "
	    "tbody tr')].every(tr => tr.querySelector('td.sd-jail')?.textContent "
	    "=== 'gw')", 10);
	/* Sorted by the Jail column, as every table is. */
	run("[...document.querySelectorAll('table.sd-record thead th')].find("
	    "th => th.textContent === 'Jail').click()");
	wait_js("document.querySelector('table.sd-record thead th.asc')?."
	    "textContent === 'Jail'", 10);
}

/*
 * SSL inspection as MEF 138's MBSF bound to a zone (ssl-inspection.md,
 * phase 2): the example kept, an MBSF made by the function policy's
 * form and bound by the security policy's form to guard, which the
 * staff zone's standard policy names; deployed: the edge's CA issued
 * from the fleet's root, SSLproxy's form compiled for the zone (its
 * prefixes, the UNIs' interface), sslproxy.conf and the fwd rules on
 * the host, SSLproxy in the service's table, enabled; the tab shows
 * the binding in place of the form.
 */
static void
part_sdwan_inspect(void)
{
	char	doc[2048];
	int	i;

	/* The console's prefix list of clients never opened. */
	put("data/prefix-lists.json", "{\"lists\":{\"guests\":{\"description\":"
	    "\"\",\"prefixes\":[\"192.0.2.128/25\"]}}}");
	run("document.querySelector('button[data-act=select-sdwan]').click()");
	click_when("button[data-act=sd-tab][data-arg=document]", 20);
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')", 10);
	run("document.querySelector('button[data-act=sd-example]').click()");
	wait_js("document.querySelector('form[data-form=sd-doc] textarea')"
	    ".value.includes('\"office\"')", 10);
	run("const t = document.querySelector('form[data-form=sd-doc] "
	    "textarea'); t.value = t.value.replaceAll('\"vtnet2\"', '\"lo0\"')"
	    ".replace('\"geneve\"', '\"gif\"').replace(', \"fd00:64::/64\"', "
	    "'');");
	run("document.querySelector('form[data-form=sd-doc] button[value="
	    "keep]').click()");
	wait_js("/version [0-9]+/.test((document.querySelector('section."
	    "sdwan .notice') || {}).textContent)", 20);
	/* The MBSF, by its form. */
	click_when("button[data-act=sd-tab][data-arg=security]", 10);
	click_when("button[data-act=sd-sfp-add]", 20);
	wait_js("document.querySelector('form[data-form=sd-sfp] "
	    "select[name=function]') && document.querySelector('form[data-form="
	    "sd-sfp] select[name=pass_lists] option[value=guests]')", 10);
	run("const f = document.querySelector('form[data-form=sd-sfp]'); "
	    "f.id.value = 'guard-mbsf'; f.function.value = 'mbsf'; "
	    "f.function.dispatchEvent(new Event('input', { bubbles: true })); "
	    "f.block.value = 'tls1.0\\ntls1.1'; f.nomatch.value = 'allow'; "
	    "f.plain.value = 'block'; f.pass.value = 'bank.example'; "
	    "f.pass_dst.value = '203.0.113.0/24'; f.pass_ports.value = "
	    "'8443'; f.pass_clients.value = '10.1.0.9/32'; f.pass_lists."
	    "querySelector('option[value=guests]').selected = true; "
	    "f.cat_pinned.checked = true; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-sfp]')", 20);
	/* Bound: guard names it, the staff zone's standard policy guard. */
	click_when("button[data-act=sd-secpol-edit]", 20);
	wait_js("document.querySelector('form[data-form=sd-secpol] "
	    "input[name^=fp][value=guard-mbsf]')", 5);
	run("const f = document.querySelector('form[data-form=sd-secpol]'); "
	    "f.querySelector('input[name^=fp][value=guard-mbsf]').checked = "
	    "true; f.requestSubmit();");
	wait_js("!document.querySelector('form[data-form=sd-secpol]')", 20);
	sd_doc_read("(window.sdDoc['arcana-console:document'] || window.sdDoc)."
	    "swvcs?.[0]?.security_policies?.some(p => "
	    "p['function-policies']?.includes('guard-mbsf'))");
	js_str(doc, sizeof(doc), "JSON.stringify(window.sdDoc).slice(0, 2000)");
	ATF_REQUIRE_MSG(js_true("JSON.stringify(window.sdDoc).includes("
	    "'guard-mbsf')"), "the MBSF is not kept: %s", doc);
	ATF_CHECK_MSG(js_true("(() => { const f = (window.sdDoc["
	    "'arcana-console:document'] || window.sdDoc).swvcs[0]."
	    "security_function_policies.find(p => p.id === 'guard-mbsf'); "
	    "return JSON.stringify(f['pass-client-lists']) === '[\"guests\"]' "
	    "&& JSON.stringify(f['pass-categories']) === '[\"pinned\"]' "
	    "&& f['pass-ports'][0] === 8443; })()"),
	    "the MBSF's never-opened list is not kept: %s", doc);
	/* Deployed. */
	click_when("button[data-act=sd-tab][data-arg=edges]", 10);
	deploy_wait(NULL, 60);
	run("document.querySelector('button[data-act=sd-apply-ask]').click()");
	wait_js("document.querySelector('form[data-form=confirm]')", 5);
	run("document.querySelector('form[data-form=confirm]').requestSubmit();");
	wait_js("(document.querySelector('.sd-applied h3') || {}).textContent"
	    "?.startsWith('Last apply') && document.querySelector("
	    "'button[data-act=sd-apply-ask]').disabled", 90);
	js_str(doc, sizeof(doc), "document.querySelector('.sd-applied')"
	    ".textContent.slice(0, 2000)");
	ATF_REQUIRE_MSG(js_true("document.querySelector('.sd-applied h3')"
	    ".textContent.startsWith('Last apply: done')"), "%s", doc);
	/* The host: its CA from the fleet's root, the form compiled. */
	ATF_CHECK(access("ssl.d/ca.crt", F_OK) == 0 &&
	    access("data/inspection-roots.json", F_OK) == 0);
	ATF_CHECK_MSG(system("grep -q \"^# SD-WAN service office's MBSF "
	    "guard-mbsf (MEF 138), in routing table 1\\.$\" sslproxy.conf && "
	    "grep -q '^MinSSLProto tls12$' sslproxy.conf && grep -q "
	    "'^VerifyPeer yes$' sslproxy.conf && grep -q '^Pass to sni "
	    "bank.example$' sslproxy.conf") == 0, "sslproxy.conf is not the "
	    "MBSF's");
	/* What it never opens (phase 3): the category ticked, not the
	 * updates; the destination, port and clients (the guests list's
	 * written out by the console) skipped before the fwd. */
	ATF_CHECK_MSG(system("grep -q '^Pass to sni mtalk.google.com$' sslproxy.conf "
	    "&& ! grep -q os-updates sslproxy.conf && grep -q '^add 7 set 26 "
	    "skipto 8 tcp from 10.1.0.9/32,192.0.2.128/25 to not me 443 in recv "
	    "lo0 // sslproxy:pass$' ssl.d/fwd.rules && grep -q '^add 7 set 26 "
	    "skipto 8 tcp from 0.0.0.0/0 to 203.0.113.0/24 443 in recv lo0 // "
	    "sslproxy:pass$' ssl.d/fwd.rules && grep -q '^add 7 set 26 skipto 8 "
	    "tcp from 0.0.0.0/0 to not me 8443 in recv lo0 ip4 // "
	    "sslproxy:pass$' ssl.d/fwd.rules") == 0, "the MBSF's never-opened "
	    "list is not on the host");
	ATF_CHECK_MSG(system("grep -q '^add 7 set 26 fwd 127.0.0.1,8443 tcp from "
	    "0.0.0.0/0 to not me 443 in recv lo0 ip4 // sslproxy:https$' "
	    "ssl.d/fwd.rules && grep -q '^add 7 set 26 reset log logdst rtsock "
	    "logamount 1000 tcp from 0.0.0.0/0 to not me 80 in recv lo0 ip4 // "
	    "security office guard-mbsf unencrypted sslproxy:http$' "
	    "ssl.d/fwd.rules") == 0, "the fwd rules are not the staff zone's");
	ATF_CHECK(system("grep -q '^arcana_sslproxy_fib=\"1\"$' rc.conf && "
	    "grep -q '^arcana_sslproxy_enable=\"YES\"$' rc.conf") == 0);
	for (i = 0; i < 300 && system("grep -q 'ipfw -q set swap 26 27' "
	    "ipfw.log") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the fwd rules are not loaded");
	/* The tab: the binding, not the form. */
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("document.querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = [...s.options].find(o => o.textContent === 'lab').value; "
	    "s.dispatchEvent(new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=tls]", 10);
	wait_js("document.querySelector('.ssl-bound') && document.querySelector("
	    "'.ssl-bound').textContent.includes('guard-mbsf') && document."
	    "querySelector('.ssl-zones').textContent.includes('staff') && document."
	    "querySelector('.ssl-bound-pass').textContent.includes("
	    "'203.0.113.0/24') && !document.querySelector('.ssl-bound-pass')"
	    ".textContent.includes('updates') && "
	    "!document.querySelector('form[data-form=ssl-conf]')", 30);
	ATF_CHECK(js_true("document.querySelector('a.help').getAttribute('href')"
	    ".endsWith('sections/security.html#ssl-inspection')"));
	shot("9x-security-tls-bound");
}

ATF_TC_WITH_CLEANUP(pwa_sdwan_inspect);
ATF_TC_HEAD(pwa_sdwan_inspect, tc)
{

	atf_tc_set_md_var(tc, "descr", "SD-WAN's MBSF bound to a zone by the function and security policies' forms, its never-opened list with a prefix list of clients, deployed: the edge's CA, SSLproxy's form for the zone and its Pass and skipto rules, sslproxy.conf and the fwd rules on the host, the binding on the SSL inspection tab");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_sdwan_inspect, tc)
{

	need_fibs(2);
	prologue(tc, 2);
	part_sdwan_inspect();
}
ATF_TC_CLEANUP(pwa_sdwan_inspect, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_sdwan_bmp);
ATF_TC_HEAD(pwa_sdwan_bmp, tc)
{

	atf_tc_set_md_var(tc, "descr", "SD-WAN's route monitoring: turned on by the service's form, applied, BMP sent to the agent's station, the BGP routes' peers and updates shown, sorted and filtered");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_sdwan_bmp, tc)
{

	need_fibs(2);
	/* Its own stations' ports, apart from the other cases' agents. */
	harness_bmp_port = free_port();
	prologue(tc, 2);
	part_sdwan_bmp();
}
ATF_TC_CLEANUP(pwa_sdwan_bmp, tc)
{

	browser_stop();
}

/*
 * A host's long run (PLAN-SDN-YANG 5.6.3): three days before today of
 * the host, an interface and a probe target fed into the agent's
 * archive by the arch harness before it starts, the host's with six
 * hours missing; the host's and the interfaces' step set to 10 s
 * through the history settings, so that the agent archives points of
 * its own while the case runs.  Drawn on the host's Monitoring tab:
 * over the day, the week (the six hours a gap at their place), the
 * hour (the agent's own points, of its step) and all the class
 * keeps, each series given as many points as its plot is wide; the
 * interfaces as a table to pick one from, sorted and filtered; the
 * probes' target; nothing in the last hour of them said so.
 */
static void
part_archive(const atf_tc_t *tc)
{
	char		 cmd[MAXPATHLEN + 64], expr[1024], doc[1024];
	const char	*arch;
	time_t		 now, day0, t, gap0, gap1;
	FILE		*fp;

	arch = locate(tc, "../../../usr.sbin/arcana-agent/tests/arch", "arch",
	    "/usr/local/tests/arcana/arcana-agent/arch");
	if (access(arch, X_OK) != 0)
		atf_tc_skip("no arch harness at %s", arch);
	now = time(NULL);
	/* Fed up to a UTC midnight at least two hours past, so that the
	 * last hour holds none of it at any time of day. */
	day0 = now - now % 86400;
	if (now - day0 < 2 * 3600)
		day0 -= 86400;
	gap0 = day0 - 2 * 86400 + 6 * 3600;
	gap1 = gap0 + 6 * 3600;
	ATF_REQUIRE((fp = fopen("feed.txt", "w")) != NULL);
	for (t = day0 - 3 * 86400; t < day0; t += 60)
		if (t < gap0 || t >= gap1)
			fprintf(fp, "host host %jd %.1f 1.5 2000000000 0 "
			    "1000000 500000 2000000 1000000\n", (intmax_t)t,
			    20 + 10 * sin((double)t / 7200));
	for (t = day0 - 3 * 86400; t < day0; t += 60)
		fprintf(fp, "interface igb9 %jd 1000000 250000\n", (intmax_t)t);
	for (t = day0 - 3 * 86400; t < day0; t += 60)
		fprintf(fp, "probe hq-path/ef %jd 12.5 0.4 0.01 11 14 0.005 "
		    "0.005 6.25 6.25 60 59\n", (intmax_t)t);
	fclose(fp);
	/* The agent's directory, archive beside its history.conf. */
	snprintf(cmd, sizeof(cmd), "'%s' feed \"$PWD/archive\" < feed.txt",
	    arch);
	ATF_REQUIRE_MSG(system(cmd) == 0, "the arch harness feeds nothing");
	prologue(tc, 1);

	/* A point every 10 s of the host and its interfaces, set as any
	 * of the history's settings, sampled every 2 s. */
	run("window.archSet = false; fetch('/restconf/data/arcana-console:"
	    "hosts').then(r => r.json()).then(j => Promise.all(j['arcana-"
	    "console:hosts'].host.map(s => fetch('/restconf/ds/ietf-"
	    "datastores:candidate/arcana-fleet:fleet/host=' + s.id + "
	    "'/arcana-history:history', { method: 'PUT', headers: { "
	    "'Content-Type': 'application/yang-data+json', 'X-Arcana': '1' }, "
	    "body: JSON.stringify({ 'arcana-history:history': { sampling: { "
	    "step: 2, keep: 720, hold: 0, enabled: true }, limits: { cpu: 0, "
	    "memory: 0, swap: 0, storage: 0 }, rule: [], archive: { enabled: "
	    "true, budget: 128, class: [{ name: 'host', step: 10 }, { name: "
	    "'interface', step: 10 }] } } }) }).then(() => fetch('/restconf/"
	    "data/arcana-fleet:fleet/host=' + s.id + '/ietf-netconf:commit', "
	    "{ method: 'POST', headers: { 'Content-Type': 'application/yang-"
	    "data+json', 'X-Arcana': '1' }, body: '{}' }))))).then(() => { "
	    "window.archSet = true; });");
	wait_js("window.archSet", 20);
	for (int i = 0; i < 100 && system("grep -q '^class=host:10' "
	    "history.conf") != 0; i++)
		usleep(100000);
	ATF_REQUIRE_MSG(system("grep -q '^class=host:10' history.conf && "
	    "grep -q '^class=interface:10' history.conf") == 0, "the archive's "
	    "steps are not in history.conf");

	host_tabs();
	host_tab("utilization");
	/* The day, the host's five plots; what the archive holds, a class
	 * a row, the host's three days fed and today. */
	run("window.archPlots = () => document.querySelector('section.arch "
	    ".arch-plots'); window.archCaps = () => [...document."
	    "querySelectorAll('section.arch .arch-plots figcaption b')].map(b "
	    "=> b.textContent); window.archRows = (c) => [...document."
	    "querySelectorAll('section.arch table.' + c + ' tbody tr')].map(r "
	    "=> [...r.cells].map(c => c.textContent));");
	wait_js("window.archPlots() && +window.archPlots().dataset.points > 0 "
	    "&& window.archRows('arch-classes').length === 6", 30);
	js_str(doc, sizeof(doc), "JSON.stringify([window.archCaps(), window."
	    "archRows('arch-classes')]).slice(0, 1000)");
	ATF_CHECK_MSG(js_true("window.archCaps().join('|') === 'CPU|Load|"
	    "Memory|Network|Disks' && document.querySelector('button[data-act="
	    "arch-range][data-arg=\"86400\"].on') && document.querySelector("
	    "'button[data-act=arch-class][data-arg=host].on') && window."
	    "archRows('arch-classes').some(r => r[0] === 'host' && r[1] === "
	    "'10 s' && r[2] === '30 d' && +r[3] >= 3) && window.archRows("
	    "'arch-classes').some(r => r[0] === 'probe' && r[1] === '60 s' && "
	    "r[2] === '7 d' && r[3] === '3')"), "%s", doc);
	/* The first request estimates the width. Wait for the archive to
	 * redraw with the width measured after the plots appear. */
	wait_js("(d => (w => Math.abs(+d.asked - w) <= Math.max("
	    "+d.asked / 4, 2) && +d.step % 10 === 0 && 86400 / +d.step <= "
	    "+d.asked + 1 && +d.points <= +d.asked + 1)(document.querySelector("
	    "'section.arch figure.uplot svg').getBoundingClientRect().width))("
	    "window.archPlots().dataset)", 20);
	run("document.querySelector('section.arch').scrollIntoView()");
	shot("7v-archive-day");

	/* The week: the six hours fed none of are a gap in the CPU's
	 * line, where they are, not drawn across. */
	click_when("button[data-act=arch-range][data-arg='604800']", 10);
	wait_js("document.querySelector('button[data-act=arch-range][data-arg="
	    "\"604800\"].on') && window.archPlots() && +window.archPlots()."
	    "dataset.to - +window.archPlots().dataset.from === 604800", 20);
	snprintf(expr, sizeof(expr), "(d => { const x = (t) => 300 * (1 - "
	    "(+d.to - t) / (+d.to - +d.from)); const segs = document."
	    "querySelector('section.arch figure.uplot path.line')."
	    "getAttribute('d').split('M').slice(1).map(s => s.trim().split("
	    "/[ LH]+/).map(Number)); const tol = 300 * 2 * +d.step / 604800 "
	    "+ 1; return (segs.length >= 2 && segs.some((s, i) => i + 1 < "
	    "segs.length && Math.abs(s[s.length - 2] - x(%jd)) <= tol && "
	    "Math.abs(segs[i + 1][0] - x(%jd)) <= tol)); })(window.archPlots()"
	    ".dataset)", (intmax_t)gap0, (intmax_t)gap1);
	js_str(doc, sizeof(doc), "document.querySelector('section.arch figure."
	    "uplot path.line').getAttribute('d').slice(0, 1000)");
	ATF_CHECK_MSG(js_true(expr), "no gap where nothing was kept: %s", doc);
	shot("7v-archive-week");

	/* The hour: the agent's own points, of its 10 s merged into as
	 * many as the plot is wide, as it archives them. */
	for (int i = 0; i < 30; i++) {
		click_when("button[data-act=arch-range][data-arg='21600']", 10);
		click_when("button[data-act=arch-range][data-arg='3600']", 10);
		usleep(3000000);
		if (js_true("window.archPlots() && document.querySelector("
		    "'button[data-act=arch-range][data-arg=\"3600\"].on') && "
		    "+window.archPlots().dataset.points >= 3"))
			break;
	}
	js_str(doc, sizeof(doc), "JSON.stringify(window.archPlots()?.dataset)");
	ATF_CHECK_MSG(js_true("(d => +d.points >= 3 && +d.step === Math.ceil("
	    "Math.ceil(3601 / +d.asked) / 10) * 10)(window.archPlots()."
	    "dataset)"), "the agent's own points, a multiple of its 10 s: %s",
	    doc);

	/* All the class keeps: the host's 30 days. */
	click_when("button[data-act=arch-range][data-arg='0']", 10);
	wait_js("document.querySelector('button[data-act=arch-range][data-arg="
	    "\"0\"].on').textContent === 'all 30 d' && window.archPlots() && "
	    "+window.archPlots().dataset.to - +window.archPlots().dataset.from "
	    "=== 30 * 86400", 20);

	/* The classes' table sorted by size, and filtered. */
	click_when("section.arch table.arch-classes th[data-value='4']", 10);
	wait_js("document.querySelector('section.arch table.arch-classes "
	    "th[data-value=\"4\"]').classList.contains('asc')", 10);
	run("const i = document.querySelector('section.arch input[data-input="
	    "filter]'); i.value = 'probe'; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("window.archRows('arch-classes').length === 1 && window."
	    "archRows('arch-classes')[0][0] === 'probe'", 10);
	run("const i = document.querySelector('section.arch input[data-input="
	    "filter]'); i.value = ''; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("window.archRows('arch-classes').length === 6", 10);

	/* The interfaces over the hour: the agent's own, the one fed days
	 * ago not among them; over the week it is, filtered to, picked and
	 * drawn. */
	click_when("button[data-act=arch-range][data-arg='3600']", 10);
	click_when("button[data-act=arch-class][data-arg=interface]", 10);
	wait_js("document.querySelector('button[data-act=arch-class][data-arg="
	    "interface].on') && window.archRows('arch-series').length >= 1 && "
	    "window.archCaps().length === 1 && window.archCaps()[0]."
	    "startsWith('Network · ')", 30);
	ATF_CHECK(js_true("!window.archRows('arch-series').some(r => r[0] === "
	    "'igb9')"));
	click_when("button[data-act=arch-range][data-arg='604800']", 10);
	wait_js("window.archRows('arch-series').some(r => r[0] === 'igb9' && "
	    "r[1].includes('b/s'))", 20);
	run("const i = document.querySelector('section.arch input[data-input="
	    "filter]'); i.value = 'igb9'; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	wait_js("window.archRows('arch-series').length === 1", 10);
	click_when("section.arch table.arch-series tr[data-arg='igb9']", 10);
	wait_js("document.querySelector('section.arch table.arch-series "
	    "tr.on[data-arg=\"igb9\"]') && window.archCaps()[0] === 'Network "
	    "· igb9' && +window.archPlots().dataset.points > 0", 20);
	shot("7v-archive-interface");
	run("const i = document.querySelector('section.arch input[data-input="
	    "filter]'); i.value = ''; i.dispatchEvent(new Event('input', "
	    "{ bubbles: true }));");
	/* Sorted by what came in: the fed one's 8 Mb/s against lo0's. */
	click_when("section.arch table.arch-series th[data-value='1']", 10);
	wait_js("document.querySelector('section.arch table.arch-series "
	    "th[data-value=\"1\"]').classList.contains('asc')", 10);

	/* The probes: nothing in the last hour, said so; the week's
	 * target, its delay of 12.5 ms. */
	click_when("button[data-act=arch-range][data-arg='3600']", 10);
	click_when("button[data-act=arch-class][data-arg=probe]", 10);
	wait_js("document.querySelector('section.arch .arch-empty') && "
	    "document.querySelector('section.arch .arch-empty').textContent."
	    "includes('Nothing archived of Probes in the last hour') && "
	    "!window.archPlots()", 20);
	shot("7v-archive-empty");
	click_when("button[data-act=arch-range][data-arg='604800']", 10);
	wait_js("window.archRows('arch-series').length === 1 && window."
	    "archRows('arch-series')[0][0] === 'hq-path/ef' && window."
	    "archCaps().join('|') === 'Delay · hq-path/ef|Delay each way · "
	    "hq-path/ef|Delay variation · hq-path/ef|Loss · hq-path/ef'", 20);
	js_str(doc, sizeof(doc), "document.querySelector('section.arch "
	    ".arch-plots').textContent.slice(0, 600)");
	ATF_CHECK_MSG(js_true("document.querySelector('section.arch "
	    ".arch-plots figcaption span').textContent === 'avg 12.5 ms · "
	    "peak 14.0 ms' && window.archRows('arch-series')[0][3] === "
	    "'1.00%'"), "%s", doc);
	shot("7v-archive-probe");

	/* The sampling set by its own form, below: the archive's settings
	 * are put back with it, not to their defaults. */
	run("const f = document.querySelector('section.usampling form["
	    "data-form=usage-set]'); f.step.value = '3'; f.requestSubmit();");
	for (int i = 0; i < 200 && system("grep -q '^step=3$' history.conf") !=
	    0; i++)
		usleep(100000);
	ATF_CHECK_MSG(system("grep -q '^step=3$' history.conf && grep -q "
	    "'^class=host:10' history.conf && grep -q '^class=interface:10' "
	    "history.conf") == 0, "the archive's settings are lost when the "
	    "sampling is set");
}

/* history.conf's lines as sh's test cond says, waited for (the file
 * is written at the first commit). */
static bool
hist_wait(const char *cond, int seconds)
{
	char	cmd[1024];
	int	i;

	snprintf(cmd, sizeof(cmd), "{ %s; } 2>/dev/null", cond);
	for (i = 0; i < seconds * 10 && system(cmd) != 0; i++)
		usleep(100000);
	return (system(cmd) == 0);
}

/*
 * The archive's settings set by their form on the Monitoring tab:
 * refused as the agent refuses them, written in history.conf, the
 * archive's state as they are, kept by the sampling's form, a step
 * emptied to its default, off, and shown again after a reload.
 */
static void
part_archive_form(const atf_tc_t *tc)
{
	char	doc[1024];

	prologue(tc, 1);
	host_tabs();
	host_tab("utilization");
	run("window.af = () => document.querySelector('section.uarchive "
	    "form[data-form=usage-arch]'); window.archRows = () => [...document."
	    "querySelectorAll('section.arch table.arch-classes tbody tr')]."
	    "map(r => [...r.cells].map(c => c.textContent)); window.toastHas = "
	    "(s) => [...document.querySelectorAll('.toast')].some(t => "
	    "t.textContent.includes(s));");
	wait_js("window.af() && window.archRows().length === 6", 30);
	/* As the agent has them unless set: on, 128 MiB, each class's
	 * default its placeholder. */
	js_str(doc, sizeof(doc), "(f => JSON.stringify([f.enabled.checked, "
	    "f.budget.value, f['step-host'].value, f['step-host'].placeholder, "
	    "f['keep-host'].placeholder, f['keep-probe'].placeholder]))("
	    "window.af())");
	ATF_CHECK_MSG(strcmp(doc, "[true,\"128\",\"\",\"60\",\"30\",\"7\"]") ==
	    0, "the archive's form as the agent has it: %s", doc);
	ATF_CHECK(js_true("window.af().querySelectorAll('fieldset.uarch-class')"
	    ".length === 6 && window.af().querySelector('small.help')."
	    "textContent.includes('fsync(2)')"));
	shot("7v-archive-form");

	/* Out of the agent's ranges: refused on the page, nothing sent. */
	run("const f = window.af(); f.budget.value = '1048577'; "
	    "f.requestSubmit();");
	wait_js("window.toastHas('The archive\\'s budget is 1 to 1048576 MiB')",
	    10);
	run("const f = window.af(); f.budget.value = '256'; "
	    "f['step-host'].value = '5'; f.requestSubmit();");
	wait_js("window.toastHas('The archive\\'s host: a point every 10 to "
	    "3600 seconds')", 10);
	run("const f = window.af(); f['step-host'].value = ''; "
	    "f['step-interface'].value = '3601'; f.requestSubmit();");
	wait_js("window.toastHas('The archive\\'s interface: a point every')",
	    10);
	run("const f = window.af(); f['step-interface'].value = ''; "
	    "f['keep-disk'].value = '0'; f.requestSubmit();");
	wait_js("window.toastHas('The archive\\'s disk: kept 1 to 3660 days')",
	    10);
	run("const f = window.af(); f['keep-disk'].value = ''; "
	    "f['keep-probe'].value = '3661'; f.requestSubmit();");
	wait_js("window.toastHas('The archive\\'s probe: kept 1 to 3660 days')",
	    10);
	run("const f = window.af(); f['keep-probe'].value = '2.5'; "
	    "f.requestSubmit();");
	usleep(1000000);
	ATF_CHECK_MSG(system("! grep -q '^class=' history.conf 2>/dev/null "
	    "&& ! grep -q '^budget=256' history.conf 2>/dev/null") == 0,
	    "a refused archive setting was sent");

	/* Set: in history.conf, and the archive's state so. */
	run("const f = window.af(); f.budget.value = '256'; "
	    "f['step-host'].value = '30'; f['keep-host'].value = '60'; "
	    "f['step-probe'].value = '20'; f['keep-probe'].value = '14'; "
	    "f['keep-disk'].value = '3'; f.requestSubmit();");
	ATF_CHECK_MSG(hist_wait("grep -qx 'budget=256' history.conf && "
	    "grep -qx 'archive=yes' history.conf && grep -qx "
	    "'class=host:30:60' history.conf && grep -qx 'class=probe:20:14' "
	    "history.conf && grep -qx 'class=disk:0:3' history.conf && ! grep "
	    "-q '^class=interface' history.conf", 30), "the archive's settings "
	    "are not in history.conf");
	wait_js("window.toastHas('Archive set')", 20);
	wait_js("window.archRows().some(r => r[0] === 'host' && r[1] === "
	    "'30 s' && r[2] === '60 d') && window.archRows().some(r => r[0] "
	    "=== 'probe' && r[1] === '20 s' && r[2] === '14 d') && window."
	    "archRows().some(r => r[0] === 'disk' && r[1] === '60 s' && r[2] "
	    "=== '3 d') && document.querySelector('section.arch "
	    ".arch-budget').textContent.includes('256')", 30);
	js_str(doc, sizeof(doc), "(f => JSON.stringify([f.budget.value, "
	    "f['step-host'].value, f['keep-host'].value, f['step-disk'].value, "
	    "f['keep-disk'].value]))(window.af())");
	ATF_CHECK_MSG(strcmp(doc, "[\"256\",\"30\",\"60\",\"\",\"3\"]") == 0,
	    "the archive's form after its save: %s", doc);
	shot("7v-archive-form-set");

	/* The sampling set by its own form keeps them. */
	run("const f = document.querySelector('section.usampling form["
	    "data-form=usage-set]'); f.step.value = '3'; f.requestSubmit();");
	ATF_CHECK_MSG(hist_wait("grep -qx 'step=3' history.conf", 30),
	    "the sampling is not set");
	ATF_CHECK_MSG(system("grep -qx 'budget=256' history.conf && grep -qx "
	    "'class=host:30:60' history.conf && grep -qx 'class=probe:20:14' "
	    "history.conf && grep -qx 'class=disk:0:3' history.conf") == 0,
	    "the archive's settings are lost when the sampling is set");

	/* Off, the host's step emptied to its default; the sampling kept,
	 * and all of it shown again after a reload. */
	wait_js("window.af() && window.af()['step-host'].value === '30' && "
	    "document.querySelector('section.usampling form[data-form="
	    "usage-set]').step.value === '3'", 20);
	run("const f = window.af(); f.enabled.checked = false; "
	    "f['step-host'].value = ''; f.requestSubmit();");
	ATF_CHECK_MSG(hist_wait("grep -qx 'archive=no' history.conf && grep "
	    "-qx 'class=host:0:60' history.conf", 30), "the archive is not "
	    "off in history.conf");
	ATF_CHECK(system("grep -qx 'step=3' history.conf && grep -qx "
	    "'class=probe:20:14' history.conf") == 0);
	run("window.before = 1; location.reload();");
	wait_js("window.before === undefined && document.querySelector("
	    "'section.uarchive form[data-form=usage-arch]')", 30);
	run("window.af = () => document.querySelector('section.uarchive "
	    "form[data-form=usage-arch]');");
	js_str(doc, sizeof(doc), "(f => JSON.stringify([f.enabled.checked, "
	    "f.budget.value, f['step-host'].value, f['keep-host'].value, "
	    "f['step-probe'].value, f['keep-probe'].value, f['keep-disk']."
	    "value, f['step-jail'].value]))(window.af())");
	ATF_CHECK_MSG(strcmp(doc, "[false,\"256\",\"\",\"60\",\"20\",\"14\","
	    "\"3\",\"\"]") == 0, "the archive's form after a reload: %s", doc);
	ATF_CHECK(js_true("document.querySelector('section.usampling form["
	    "data-form=usage-set]').step.value === '3'"));
}

ATF_TC_WITH_CLEANUP(pwa_archive_form);
ATF_TC_HEAD(pwa_archive_form, tc)
{

	atf_tc_set_md_var(tc, "descr", "The archive's settings by their form on the Monitoring tab: out-of-range values refused, the settings in history.conf and the archive's state, kept by the sampling's form, a step emptied, off, and shown again after a reload");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_archive_form, tc)
{

	part_archive_form(tc);
}
ATF_TC_CLEANUP(pwa_archive_form, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_archive);
ATF_TC_HEAD(pwa_archive, tc)
{

	atf_tc_set_md_var(tc, "descr", "A host's long run from its agent's archive: fed days and the agent's own points drawn over a day, a week with its gap, an hour and the class's retention; points for the plot's width; interfaces picked from a sorted, filtered table; a probe target; the empty state");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(pwa_archive, tc)
{

	part_archive(tc);
}
ATF_TC_CLEANUP(pwa_archive, tc)
{

	browser_stop();
}

/* Keep navigation and jobs real through the browser's RESTCONF boundary. */
static void
vm_fixture(bool read_only)
{

	run("const s = window.vmFixture = {ids:{}, rows:{}, images:{}, "
	    "roles:{}, hold:{}, errors:{}, unsupported:{}, pending:[], delivered:0, "
	    "reads:[], jobs:[], uris:{}, seenURIs:{}}; "
	    "s.json = (body, status = 200) => new Response(JSON.stringify(body), "
	    "{status, headers:{'Content-Type':'application/yang-data+json'}}); "
	    "s.track = (r,seen) => { const text = r.text.bind(r); "
	    "r.text = async () => { const body = await text(); "
	    "setTimeout(seen, 0); return body; }; return r; }; "
	    "s.delay = r => new Promise(resolve => s.pending.push(() => "
	    "resolve(s.track(r,() => s.delivered++)))); "
	    "s.error = message => s.json({'ietf-restconf:errors':{error:[{"
	    "'error-type':'application','error-tag':'operation-failed',"
	    "'error-message':message}]}}, 503); "
	    "s.image = name => ({name,jail:'amd64-build',version:'15.0-RELEASE',"
	    "arch:'amd64',size:4,bytes:'4294967296',sha256:'b'.repeat(64),"
	    "state:'ready'}); "
	    "s.vm = (name, state, image) => ({name,state,image,cpus:2,"
	    "memory:1024,booted:state !== 'unknown','disk-bytes':'4294967296'}); "
	    "s.rows.lab = [s.vm('parked','stopped','first-image'), "
	    "s.vm('awake','running','first-image'), "
	    "{...s.vm('booting','running','first-image'),booted:false}, "
	    "s.vm('uncertain','unknown','first-image')]; "
	    "const incomplete = s.vm('incomplete','stopped','first-image'); "
	    "delete incomplete['disk-bytes']; s.rows.lab.push(incomplete); "
	    "s.images.lab = [s.image('first-image'), "
	    "{...s.image('unfinished-image'),state:'building'}]; "
	    "s.rows.lab2 = []; s.images.lab2 = []; "
	    "s.text = () => document.querySelector('main')?.textContent || ''; "
	    "s.vmState = name => [...document.querySelectorAll("
	    "'table[aria-label=\"Virtual machines\"] tbody tr')].find("
	    "r => r.cells[0].textContent === name)?.cells; "
	    "s.control = (act, name) => { const b = document.querySelector("
	    "`button[data-act=vm-${act}][data-arg=${name}]`); "
	    "return b && !b.disabled; }; "
	    "s.review = () => document.querySelector('form[data-form=confirm]'); "
	    "s.preview = (i,kind,verb,...args) => { const r = s.jobs[i], "
	    "change = r?.changes?.[0], payload = change?.[kind]; "
	    "return r?.op === 'dry-run' && r.host === 'lab' && "
	    "r.method === 'POST' && r.path === '/restconf/data/arcana-fleet:fleet/"
	    "host=' + s.ids.lab + '/arcana-jobs:dry-run' && "
	    "r.changes.length === 1 && Object.keys(change).join() === kind && "
	    "payload.verb === verb && payload.args.length === args.length && "
	    "args.every(a => payload.args.includes(a)) && !('jail' in payload); }; "
	    "s.submitted = i => { const a = s.jobs[i], b = s.jobs[i+1]; "
	    "return b?.op === 'submit' && b.host === 'lab' && b.method === 'POST' "
	    "&& b.path === a.path.replace(/dry-run$/, 'submit') && "
	    "JSON.stringify(b.changes) === JSON.stringify(a.changes); }; "
	    "s.job = (op,path,host,method,input) => { "
	    "const changes = input?.['arcana-jobs:input']?.change; "
	    "s.jobs.push({op,path,host,method,changes}); "
	    "if (op === 'dry-run') { const r = s.json({'arcana-jobs:output':{step:"
	    "[{id:0,parent:-1,kind:'daemon',label:'Fixture preview',"
	    "status:s.refuse ? 'failed' : 'ok'}],...(s.refuse ? "
	    "{note:['would fail: fixture preflight refused']} : {})}}); "
	    "return s.holdPreview ? s.delay(r) : r; } "
	    "if (host !== 'lab' || !changes?.[0]) "
	    "return s.error('Unexpected virtualization job'); "
	    "const c = changes[0], args = c.bhyve?.args || c.poudriere?.args; "
	    "const field = key => args?.find(a => a.startsWith(key+'='))"
	    "?.slice(key.length+1); const name = field('name'); "
	    "const row = s.rows.lab.find(v => v.name === name); "
	    "switch (c.bhyve?.verb || c.poudriere?.verb) { "
	    "case 'create': s.rows.lab.push({...s.vm(name,'stopped',field('image')), "
	    "cpus:Number(field('cpus')),memory:Number(field('memory')),booted:false}); "
	    "break; "
	    "case 'start': if (row) row.state='running'; break; "
	    "case 'stop': if (row) row.state='stopped'; break; "
	    "case 'remove': s.rows.lab=s.rows.lab.filter(v=>v.name!==name); break; "
	    "case 'image': s.images.lab.push({...s.image(name),jail:field('jail'), "
	    "size:Number(field('size')),bytes:String(Number(field('size'))*2**30)}); "
	    "break; } "
	    "return s.json({'arcana-jobs:output':{id:[String(4240+s.jobs.length)]}}); "
	    "}; "
	    "s.refreshHosts = () => { const b = document.createElement('button'); "
	    "b.dataset.act = 'servers-again'; document.body.append(b); "
	    "b.click(); b.remove(); };");
	if (read_only)
		run("vmFixture.roles = {lab:'operator',lab2:'viewer'};");
	run("const send = window.fetch, s = vmFixture; "
	    "window.fetch = async (u,o) => { const p = new URL(u.url || u, "
	    "location.href).pathname; "
	    "if (p === '/restconf/data/arcana-console:hosts') { "
	    "const r = await send(u,o); if (!r.ok) return r; "
	    "const body = await r.json(); "
	    "const hosts = body['arcana-console:hosts'].host; "
	    "for (const h of hosts) { s.ids[h.name] = h.id; "
	    "h.role = s.roles[h.name] || h.role; h.uri = s.uris[h.name] || h.uri; } "
	    "return s.track(s.json(body),() => { for (const h of hosts) "
	    "s.seenURIs[h.name] = h.uri; }); } "
	    "const match = p.match(/\\/arcana-builder:builder\\/(bhyve|images)$/); "
	    "const op = p.match(/\\/arcana-jobs:(dry-run|submit)$/)?.[1]; "
	    "const id = p.match(/host=([^/]+)/)?.[1]; "
	    "const host = Object.keys(s.ids).find(n => s.ids[n] === id); "
	    "if (!match && !op && !/\\/arcana-jobs:jobs\\/job=42[0-9][0-9]"
	    "\\/read$/.test(p)) return send(u,o); "
	    "const input = o?.body ? JSON.parse(o.body) : undefined; "
	    "if (match) { const type = match[1], key = host + '/' + type; "
	    "s.reads.push({path:p,host,type,method:o?.method,input}); "
	    "const rows = (type === 'bhyve' ? s.rows : s.images)[host]; "
	    "const r = s.unsupported[key] ? s.json({'ietf-restconf:errors':{"
	    "error:[{'error-type':'application','error-tag':'invalid-value',"
	    "'error-message':\"the host's modules have no action arcana-builder:\" "
	    "+ type}]}},404) : s.errors[key] ? s.error(s.errors[key]) : rows?.length ? "
	    "s.json({'arcana-builder:output':{[type === 'bhyve' ? 'vm' : "
	    "'image']:rows}}) : new Response(null,{status:204}); "
	    "return s.hold[key] ? s.delay(r) : r; } "
	    "if (op) return s.job(op,p,host,o?.method,input); "
	    "return s.json({'arcana-jobs:output':{state:'done',ok:true}}); "
	    "}; s.refreshHosts();");
	wait_js("vmFixture.ids.lab", 10);
}

ATF_TC_WITH_CLEANUP(pwa_virtualization_inventory);
ATF_TC_HEAD(pwa_virtualization_inventory, tc)
{

	atf_tc_set_md_var(tc, "descr", "Device virtualization reads the "
	    "selected host, handles empty inventories and read failures, and "
	    "discards an earlier host's late reply");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_virtualization_inventory, tc)
{

	prologue(tc, 2);
	vm_fixture(false);
	wait_js("vmFixture.ids.lab2", 10);
	run("vmFixture.hold['lab/images'] = true;");
	host_open("lab");
	host_tab("virtualization");
	wait_js("vmFixture.text().includes('parked') && "
	    "vmFixture.pending.length === 1", 10);
	ATF_CHECK(js_true("location.hash === '#/hosts/' + vmFixture.ids.lab + "
	    "'/virtualization'"));
	host_open("lab2");
	host_tab("virtualization");
	wait_js("/no (managed )?(virtual machines|guests)/i.test(vmFixture.text()) "
	    "&& /no (published )?(disk )?images/i.test(vmFixture.text())", 10);
	run("vmFixture.pending.shift()();");
	wait_js("vmFixture.delivered === 1", 10);
	ATF_CHECK_MSG(js_true("vmFixture.reads.length >= 4 && "
	    "vmFixture.reads.every(r => r.host && r.method === 'POST' && "
	    "r.path === '/restconf/data/arcana-fleet:fleet/host=' + "
	    "vmFixture.ids[r.host] + '/arcana-builder:builder/' + r.type && "
	    "r.input && Object.keys(r.input).join() === 'arcana-builder:input' && "
	    "Object.keys(r.input['arcana-builder:input']).length === 0)"),
	    "virtualization inventory requests must use host-mounted actions");
	ATF_CHECK_MSG(js_true("!/parked|first-image/.test(vmFixture.text())"),
	    "switching to an empty host kept another host's inventory");

	run("vmFixture.errors['lab2/bhyve'] = 'Fixture guest read failed';");
	click_when(".hostbar button[data-act=refresh]", 10);
	wait_js("vmFixture.text().includes('Fixture guest read failed')", 10);
	ATF_CHECK_MSG(js_true("!/parked|first-image/.test(vmFixture.text()) && "
	    "vmFixture.jobs.length === 0"), "a read failure exposed stale data");

	run("vmFixture.unsupported['lab2/bhyve'] = true;");
	click_when(".hostbar button[data-act=refresh]", 10);
	wait_js("/update the agent/i.test(vmFixture.text()) && "
	    "/needs a newer arcana-agent/i.test(vmFixture.text())", 10);
	ATF_CHECK_MSG(js_true("!/fixture guest read failed/i.test(vmFixture.text()) "
	    "&& !document.querySelector('form[data-form=vm-create]')"),
	    "an older agent's unsupported action was treated as a usable inventory");
}
ATF_TC_CLEANUP(pwa_virtualization_inventory, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_virtualization_roles);
ATF_TC_HEAD(pwa_virtualization_roles, tc)
{

	atf_tc_set_md_var(tc, "descr", "Host operators and viewers can read "
	    "virtualization inventory with all mutation controls unavailable");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_virtualization_roles, tc)
{
	unsigned int i;

	prologue(tc, 2);
	vm_fixture(true);
	run("const s = vmFixture; "
	    "s.rows.lab2 = [s.vm('viewer-vm','stopped','second-image')]; "
	    "s.images.lab2 = [s.image('second-image')];");
	for (i = 0; i < 2; i++) {
		host_open(i == 0 ? "lab" : "lab2");
		host_tab("virtualization");
		wait_js(i == 0 ? "vmFixture.text().includes('first-image') && "
		    "vmFixture.text().includes('parked')" :
		    "vmFixture.text().includes('second-image') && "
		    "vmFixture.text().includes('viewer-vm')", 10);
		ATF_CHECK_MSG(js_true("![...document.querySelectorAll("
		    "'form[data-form=vm-create] button, "
		    "form[data-form=vm-build] button, button[data-act=vm-start], "
		    "button[data-act=vm-stop], button[data-act=vm-remove]')]"
		    ".some(b => !b.disabled)"), "%s could mutate a VM host",
		    i == 0 ? "operator" : "viewer");
	}
}
ATF_TC_CLEANUP(pwa_virtualization_roles, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_virtualization_jobs);
ATF_TC_HEAD(pwa_virtualization_jobs, tc)
{

	atf_tc_set_md_var(tc, "descr", "Virtualization previews typed host jobs "
	    "and requires review, hard-off consent and typed removal consent");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_virtualization_jobs, tc)
{

	prologue(tc, 1);
	vm_fixture(false);
	host_tab("virtualization");
	wait_js("document.querySelector('#vm-image option[value=first-image]') "
	    "&& vmFixture.text().includes('incomplete')", 10);
	shot("virtualization");
	phone(true);
	ATF_CHECK_MSG(js_true("innerWidth === 390 && "
	    "document.documentElement.scrollWidth <= innerWidth + 1 && "
	    "document.querySelector('.virtualization').scrollWidth <= "
	    "document.querySelector('.virtualization').clientWidth + 1"),
	    "virtualization overflows a phone-width viewport");
	shot("virtualization-phone");
	phone(false);
	ATF_CHECK_MSG(js_true("!document.querySelector("
	    "'#vm-image option[value=unfinished-image]')"),
	    "a guest could be created from an unpublished image");
	ATF_CHECK_MSG(js_true("[['awake','Running','Observed'], "
	    "['booting','Running','Not observed'], "
	    "['parked','Stopped','Observed previously']].every(([name,state,boot]) "
	    "=> { const cells = vmFixture.vmState(name); "
	    "return cells?.[1].textContent === state && cells[2].textContent "
	    "=== boot; })"), "boot evidence was conflated with runtime state");
	ATF_REQUIRE_MSG(js_true("vmFixture.control('start','parked') && "
	    "vmFixture.control('remove','parked') && "
	    "!vmFixture.control('stop','parked') && "
	    "vmFixture.control('stop','awake') && "
	    "!vmFixture.control('start','awake') && "
	    "!vmFixture.control('remove','awake') && "
	    "['uncertain','incomplete'].every(n => ['start','stop','remove']"
	    ".every(a => !vmFixture.control(a,n)))"),
	    "guest controls did not follow the observed VM states");

	/* A refusal can arrive in an HTTP 200 dry-run reply. */
	run("vmFixture.refuse = true;");
	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("document.body.textContent.includes('fixture preflight refused')",
	    10);
	ATF_CHECK_MSG(js_true("vmFixture.preview(0,'bhyve','start','name=parked') "
	    "&& vmFixture.jobs.length === 1 && !vmFixture.review() && "
	    "!document.querySelector('button[data-act=queue-run]')"),
	    "a refused start became a pending change");

	/* Review sends the same job through the normal activity queue. */
	run("vmFixture.refuse = false;");
	if (!js_true("document.querySelector('button[data-act=queue].on')"))
		click_when("button[data-act=queue]", 10);
	run("const f = document.querySelector('form[data-form=vm-create]'); "
	    "document.querySelector('#vm-name').value = 'new-vm'; "
	    "document.querySelector('#vm-image').value = 'first-image'; "
	    "document.querySelector('#vm-cpus').value = '3'; "
	    "document.querySelector('#vm-memory').value = '1536'; "
	    "f.requestSubmit();");
	wait_js("vmFixture.review()?.textContent.includes('new-vm')", 10);
	ATF_CHECK_MSG(js_true("vmFixture.preview(1,'bhyve','create','name=new-vm',"
	    "'image=first-image','cpus=3','memory=1536') && "
	    "vmFixture.jobs.length === 2 && "
	    "!document.querySelector('button[data-act=queue-run]')"),
	    "creating a VM skipped review or sent the wrong job arguments");
	click_when("form[data-form=confirm] button.primary", 10);
	wait_js("document.querySelector('button[data-act=queue-run]')", 10);
	ATF_CHECK_EQ(2, js_num("vmFixture.jobs.length"));
	queued_run();
	wait_js("vmFixture.control('start','new-vm')", 10);
	ATF_CHECK(js_true("vmFixture.submitted(1)"));
	if (js_true("document.querySelector('button[data-act=queue].on')"))
		click_when("button[data-act=queue]", 10);

	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("vmFixture.review()?.textContent.includes('parked')", 10);
	ATF_CHECK(js_true("vmFixture.preview(3,'bhyve','start','name=parked')"));
	click_when("form[data-form=confirm] button.primary", 10);
	wait_js("vmFixture.control('stop','parked')", 10);
	ATF_CHECK(js_true("vmFixture.submitted(3)"));

	click_when("button[data-act=vm-stop][data-arg=awake]", 10);
	wait_js("vmFixture.review()?.textContent.includes('awake')", 10);
	ATF_CHECK_MSG(js_true("vmFixture.preview(5,'bhyve','stop','name=awake') "
	    "&& vmFixture.jobs.length === 6 && "
	    "/immediately powers off|hard power.off/i.test("
	    "vmFixture.review().textContent) && "
	    "/unsaved data/i.test(vmFixture.review().textContent)"),
	    "stopping a running VM needs explicit hard power-off consent");
	click_when("form[data-form=confirm] button.danger", 10);
	wait_js("vmFixture.control('remove','awake')", 10);
	ATF_CHECK(js_true("vmFixture.submitted(5)"));

	click_when("button[data-act=vm-remove][data-arg=awake]", 10);
	wait_js("vmFixture.review()?.querySelector('input[name=typed]')", 10);
	ATF_CHECK_MSG(js_true("vmFixture.preview(7,'bhyve','remove','name=awake') "
	    "&& /delet(e|es|ed|ion).*disk/i.test(vmFixture.review().textContent)"),
	    "removal review did not identify the guest disk consequence");
	run("const f = vmFixture.review(); "
	    "f.typed.value = 'other-vm'; f.requestSubmit();");
	wait_js("vmFixture.review().textContent.includes('Type awake to confirm')",
	    10);
	ATF_CHECK_EQ(8, js_num("vmFixture.jobs.length"));
	run("const f = vmFixture.review(); f.typed.value = 'awake'; "
	    "f.requestSubmit();");
	wait_js("vmFixture.jobs.length === 9 && "
	    "document.querySelector('table[aria-label=\"Virtual machines\"]') && "
	    "![...document.querySelectorAll('.virtualization table tr')].some("
	    "r => r.cells[0]?.textContent.trim() === 'awake')", 10);
	ATF_CHECK(js_true("vmFixture.submitted(7)"));

	run("const f = document.querySelector('form[data-form=vm-build]'); "
	    "document.querySelector('#vm-build-jail').value = 'amd64-build'; "
	    "document.querySelector('#vm-build-name').value = 'another-image'; "
	    "document.querySelector('#vm-build-size').value = '6'; "
	    "f.requestSubmit();");
	wait_js("vmFixture.review()?.textContent.includes('another-image')", 10);
	ATF_CHECK(js_true("vmFixture.preview(9,'poudriere','image',"
	    "'jail=amd64-build','name=another-image','size=6') && "
	    "vmFixture.jobs.length === 10"));
	click_when("form[data-form=confirm] button.primary", 10);
	wait_js("document.querySelector('#vm-image option[value=another-image]')",
	    10);
	ATF_CHECK(js_true("vmFixture.submitted(9)"));
}
ATF_TC_CLEANUP(pwa_virtualization_jobs, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_virtualization_review_scope);
ATF_TC_HEAD(pwa_virtualization_review_scope, tc)
{

	atf_tc_set_md_var(tc, "descr", "An in-flight VM preview cannot offer "
	    "a review or queue a change after refresh or a host switch");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_virtualization_review_scope, tc)
{

	prologue(tc, 2);
	vm_fixture(false);
	wait_js("vmFixture.ids.lab2", 10);
	run("const s = vmFixture; s.holdPreview = true; "
	    "s.rows.lab2 = [s.vm('parked','stopped','second-image')]; "
	    "s.images.lab2 = [s.image('second-image')];");
	host_open("lab");
	host_tab("virtualization");
	if (!js_true("document.querySelector('button[data-act=queue].on')"))
		click_when("button[data-act=queue]", 10);
	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("vmFixture.pending.length === 1", 10);
	run("vmFixture.before = vmFixture.reads.length;");
	click_when(".hostbar button[data-act=refresh]", 10);
	wait_js("vmFixture.reads.length > vmFixture.before && "
	    "vmFixture.control('start','parked')", 10);
	run("vmFixture.pending.shift()();");
	wait_js("vmFixture.delivered === 1", 10);
	ATF_CHECK_MSG(js_true("!vmFixture.review() && "
	    "!document.querySelector('button[data-act=queue-run]') && "
	    "vmFixture.jobs.length === 1"),
	    "a preview from before refresh could still queue a VM change");

	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("vmFixture.pending.length === 1", 10);
	host_open("lab2");
	host_tab("virtualization");
	wait_js("document.querySelector('#vm-image option[value=second-image]') "
	    "&& vmFixture.control('start','parked')", 10);
	run("vmFixture.pending.shift()();");
	wait_js("vmFixture.delivered === 2", 10);
	ATF_CHECK_MSG(js_true("!vmFixture.review() && "
	    "!document.querySelector('button[data-act=queue-run]') && "
	    "vmFixture.jobs.length === 2 && vmFixture.jobs.every("
	    "j => j.host === 'lab' && j.op === 'dry-run')"),
	    "another host with the same VM name inherited the review");
}
ATF_TC_CLEANUP(pwa_virtualization_review_scope, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_virtualization_host_identity);
ATF_TC_HEAD(pwa_virtualization_host_identity, tc)
{

	atf_tc_set_md_var(tc, "descr", "A changed host URI invalidates VM "
	    "consent and queued work even while the host ID stays the same");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_virtualization_host_identity, tc)
{

	prologue(tc, 1);
	vm_fixture(false);
	host_tab("virtualization");
	if (!js_true("document.querySelector('button[data-act=queue].on')"))
		click_when("button[data-act=queue]", 10);
	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("vmFixture.review()?.textContent.includes('parked')", 10);
	run("const s = vmFixture; s.originalId = s.ids.lab; "
	    "s.uris.lab = 'unix:/arcana-fixture-host-one.sock'; s.refreshHosts();");
	wait_js("vmFixture.seenURIs.lab === vmFixture.uris.lab", 10);
	ATF_CHECK(js_true("vmFixture.originalId === vmFixture.ids.lab"));
	if (js_true("!!vmFixture.review()"))
		run("vmFixture.review().requestSubmit();");
	ATF_CHECK_MSG(js_true("vmFixture.jobs.length === 1 && "
	    "!document.querySelector('button[data-act=queue-run]')"),
	    "a review issued for the old URI still queued a VM change");
	if (js_true("!!document.querySelector('button[data-act=queue-clear]')"))
		click_when("button[data-act=queue-clear]", 10);

	/* A fresh review on the changed host is eligible to queue. */
	click_when("button[data-act=vm-start][data-arg=parked]", 10);
	wait_js("vmFixture.review()?.textContent.includes('parked')", 10);
	click_when("form[data-form=confirm] button.primary", 10);
	wait_js("document.querySelector('button[data-act=queue-run]')", 10);
	run("vmFixture.uris.lab = 'unix:/arcana-fixture-host-two.sock'; "
	    "vmFixture.refreshHosts();");
	wait_js("vmFixture.seenURIs.lab === vmFixture.uris.lab", 10);
	click_when("button[data-act=queue-run]", 10);
	wait_js("/host details or administrator access changed/i.test("
	    "document.body.textContent) || vmFixture.jobs.length > 2", 10);
	ATF_CHECK_MSG(js_true("vmFixture.originalId === vmFixture.ids.lab && "
	    "vmFixture.jobs.length === 2 && vmFixture.jobs.every(j => "
	    "j.op === 'dry-run' && j.host === 'lab')"),
	    "a queued VM action submitted after the host URI changed");
	ATF_REQUIRE_MSG(js_true("document.querySelector('button[data-act=queue-run]') "
	    "&& document.querySelector('.dock').textContent.includes("
	    "'Start parked')"), "the refused queue entry must remain visible");
	click_when("button[data-act=queue-to-wf]", 10);
	wait_js("/before creating a workflow from the queue/i.test("
	    "document.body.textContent)", 10);
	ATF_CHECK_MSG(js_true("document.querySelector('button[data-act=queue-run]') "
	    "&& location.hash.endsWith('/virtualization') && "
	    "vmFixture.jobs.length === 2"),
	    "a queued virtualization change escaped its review through a workflow");
}
ATF_TC_CLEANUP(pwa_virtualization_host_identity, tc)
{

	browser_stop();
}

/*
 * The Builder's make.conf: a new one, a jail's, written in
 * poudriere.d by its form; changed again from its button.
 */
static void
part_forms_builder(void)
{

	click_when("button.bldnode[data-act=select-builder]", 10);
	wait_js("document.querySelector('select[data-input=bld-host]')", 10);
	run("const s = document.querySelector('select[data-input=bld-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	wait_js("document.querySelector('.bldpage button[data-arg=config]')", 20);
	click_when("button[data-act=bld-tab][data-arg=bulk]", 10);
	click_when("button[data-act=bld-mc-new]", 10);
	wait_js("document.querySelector('form[data-form=bld-makeconf] "
	    "input[name=name]')", 10);
	run("const f = document.querySelector('form[data-form=bld-makeconf]'); "
	    "f.name.value = '150amd64'; f.text.value = 'DEFAULT_VERSIONS+= "
	    "ssl=openssl\\n'; f.requestSubmit();");
	queued_run();
	host_tool("grep -qx 'DEFAULT_VERSIONS+= ssl=openssl' "
	    "pe/poudriere.d/150amd64-make.conf", "the jail's make.conf is not "
	    "written");
	dock_closed();
	click_when("ul.bldmc button[data-arg='150amd64']", 20);
	wait_js("document.querySelector('form[data-form=bld-makeconf] "
	    "textarea[name=text]') && document.querySelector('form[data-form="
	    "bld-makeconf]').text.value.includes('ssl=openssl')", 10);
	run("const f = document.querySelector('form[data-form=bld-makeconf]'); "
	    "f.text.value += 'OPTIONS_UNSET+= DOCS\\n'; f.requestSubmit();");
	queued_run();
	host_tool("grep -qx 'OPTIONS_UNSET+= DOCS' "
	    "pe/poudriere.d/150amd64-make.conf && grep -qx 'DEFAULT_VERSIONS+= "
	    "ssl=openssl' pe/poudriere.d/150amd64-make.conf", "the make.conf "
	    "is not changed");
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_forms_builder);
ATF_TC_HEAD(pwa_forms_builder, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Builder's make.conf written and changed from its form");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_forms_builder, tc)
{

	prologue(tc, 2);
	part_forms_builder();
}
ATF_TC_CLEANUP(pwa_forms_builder, tc)
{

	browser_stop();
}

/*
 * The Builder in a jail of the host's: gw (a stand-in, jroot) picked in
 * Runs in, its own poudriere beneath its root.  Not made for it at
 * first (no children.max, its mounts not allowed): the page says what to
 * set in its jail.conf.  With them, a build jail made from the form and
 * net/bird3 built from the build form: the jail's poudriere run there
 * (jexec), its log and poudriere.d beneath the jail's root, the host's
 * untouched.
 */
static void
part_builder_jail(void)
{
	char	dir[MAXPATHLEN], buf[4096];
	int	i;

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	/* jexec, in the jail as far as a stand-in goes: a path the jail has
	 * (./ from its root) is its own, its root the working directory. */
	snprintf(buf, sizeof(buf), "#!/bin/sh\necho \"jexec $*\" >> "
	    "%s/jexec.log\nr=$(awk -v j=\"$1\" '$2 == j { print $4 }' "
	    "%s/jails)\n[ -n \"$r\" ] || exit 1\nshift\nn=0\nfor a; do case "
	    "\"$a\" in /*) [ -e \"$r$a\" ] && a=$r$a ;; ./*) [ -e "
	    "\"$r/${a#./}\" ] && a=$r/${a#./} ;; esac; set -- \"$@\" \"$a\"; "
	    "n=$((n+1)); done\nshift $n\ncd \"$r\" || exit 1\nexec \"$@\"\n",
	    dir, dir);
	put("fake-jexec", buf);
	ATF_REQUIRE(chmod("fake-jexec", 0755) == 0);
	/* The jail's poudriere and what it keeps, as jset writes it. */
	snprintf(buf, sizeof(buf), "mkdir -p jroot%s/pe/poudriere.d && "
	    "printf 'NO_ZFS=yes\\n' > jroot%s/pe/poudriere.conf", dir, dir);
	ATF_REQUIRE(system(buf) == 0);
	snprintf(buf, sizeof(buf), "#!/bin/sh\necho \"poudriere $*\" >> "
	    "%s/jroot/poudriere.log\ne=%s/jroot%s/pe/poudriere.d\ncmd=$1; "
	    "shift\ncase $cmd in\njail) verb=$1; shift; n=; v=\n\twhile "
	    "getopts yj:v:a:m:K:bBt: o; do case $o in j) n=$OPTARG;; v) "
	    "v=$OPTARG;; esac; done\n\tcase $verb in\n\t-c) mkdir -p "
	    "$e/jails/$n; echo $v > $e/jails/$n/version; echo 1792200000 > "
	    "$e/jails/$n/timestamp; echo \"[00:00:01] Created $n in the "
	    "jail\" ;;\n\tesac ;;\nbulk) echo \"[00:00:00] Building: $*\"; "
	    "echo '[00:00:01] Built 1 packages' ;;\nesac\nexit 0\n", dir, dir,
	    dir);
	put("jroot/fake-poudriere", buf);
	ATF_REQUIRE(chmod("jroot/fake-poudriere", 0755) == 0);
	click_when("button.bldnode[data-act=select-builder]", 10);
	wait_js("document.querySelector('select[data-input=bld-host]')", 10);
	run("const s = document.querySelector('select[data-input=bld-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	wait_js("document.querySelector('select[data-input=bld-where] "
	    "option[value=gw]')", 20);
	run("const s = document.querySelector('select[data-input=bld-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	/* Not made for it: what to set, shown. */
	wait_js("document.querySelector('.bld-unfit') && document."
	    "querySelector('.bld-unfit').textContent.includes('children.max') "
	    "&& document.querySelector('.bld-unfit').textContent.includes("
	    "'allow.mount.nullfs') && document.querySelector('.bldwhere')."
	    "textContent.includes('in jail gw')", 20);
	shot("9w-builder-jail-unfit");
	/* Set in its jail.conf, the jail started again: read anew. */
	snprintf(buf, sizeof(buf), "gw 4 new %s/jroot 16.0-CURRENT "
	    "children.max=20 enforce_statfs=1 allow.mount=1 allow.mount.devfs=1 "
	    "allow.mount.nullfs=1 allow.mount.procfs=1 allow.mount.fdescfs=1 "
	    "allow.chflags=1 allow.raw_sockets=1 allow.socket_af=1 "
	    "allow.sysvipc=1\n", dir);
	put("jails", buf);
	run("const s = document.querySelector('select[data-input=bld-where]'); "
	    "s.value = 'gw'; s.dispatchEvent(new Event('input', { bubbles: "
	    "true }))");
	wait_js("!document.querySelector('.bld-unfit') && document."
	    "querySelector('.bldwhere') && document.querySelector("
	    "'button[data-act=bld-new][data-arg=jail]')", 20);
	/* A build jail, made by the jail's poudriere. */
	click_when("button[data-act=bld-new][data-arg=jail]", 10);
	wait_js("document.querySelector('form[data-form=bld-jail]')", 10);
	run("const f = document.querySelector('form[data-form=bld-jail]'); "
	    "f.name.value = '150amd64'; f.version.value = '15.1-RELEASE'; "
	    "f.requestSubmit();");
	queued_run();
	wait_js("document.querySelector('table.bldjails tr[data-jail="
	    "\"150amd64\"]') && [...document.querySelectorAll('li.bldrun')]."
	    "some(l => l.textContent.includes('jail -c -j 150amd64 -v "
	    "15.1-RELEASE') && l.textContent.includes('done'))", 30);
	dock_closed();
	/* net/bird3 built there, from the build form. */
	click_when("button[data-act=bld-tab][data-arg=bulk]", 10);
	wait_js("document.querySelector('form[data-form=bld-bulk] "
	    "select[name=jail] option[value=\"150amd64\"]')", 10);
	run("const f = document.querySelector('form[data-form=bld-bulk]'); "
	    "f.jail.value = '150amd64'; f.origins.value = 'net/bird3'; "
	    "f.requestSubmit();");
	queued_run();
	for (i = 0; i < 300 && system("grep -q '^poudriere bulk -j 150amd64 "
	    "net/bird3$' jroot/poudriere.log 2>/dev/null") != 0; i++)
		usleep(100000);
	ATF_CHECK_MSG(i < 300, "the jail's poudriere did not build");
	wait_js("[...document.querySelectorAll('li.bldrun')].some(l => l."
	    "textContent.includes('bulk -j 150amd64 net/bird3') && l."
	    "textContent.includes('done'))", 30);
	snprintf(buf, sizeof(buf), "test -f jroot%s/pe/poudriere.d/jails/"
	    "150amd64/version && ! test -e pe/poudriere.d/jails/150amd64 && "
	    "grep -q '^jexec 4 ./fake-poudriere bulk -j 150amd64 net/bird3$' "
	    "jexec.log && ! grep -qs 'bulk -j 150amd64 net/bird3$' "
	    "poudriere.log", dir);
	ATF_CHECK_MSG(system(buf) == 0, "not built by the jail's poudriere, "
	    "beneath its root alone");
	dock_closed();
	shot("9x-builder-jail");
}

ATF_TC_WITH_CLEANUP(pwa_builder_jail);
ATF_TC_HEAD(pwa_builder_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "The Builder in a jail picked in Runs in: a jail not made for poudriere shown with what to set in its jail.conf; with the parameters, a build jail and a build of net/bird3 from the forms, run by the jail's own poudriere, its files beneath the jail's root");
	atf_tc_set_md_var(tc, "timeout", "150");
}
ATF_TC_BODY(pwa_builder_jail, tc)
{

	prologue(tc, 2);
	part_builder_jail();
}
ATF_TC_CLEANUP(pwa_builder_jail, tc)
{

	browser_stop();
}

/*
 * A jail made from a base snapshot by its form: its dataset cloned from
 * it, beside the base's, mounted at its path; then taken away with its
 * dataset named.
 */
static void
part_forms_jails(void)
{
	FILE	*fp;

	/* The stand-in has every dataset asked of it: not the new one. */
	ATF_REQUIRE(rename("fake-zfs", "fake-zfs.all") == 0);
	ATF_REQUIRE((fp = fopen("fake-zfs", "w")) != NULL);
	fprintf(fp, "#!/bin/sh\n[ \"$*\" = 'list -H -o name tank/www2' ] && "
	    "{ echo \"zfs $*\" >> storage.log; exit 1; }\n"
	    "[ \"$*\" = 'get -H -o value mountpoint tank/www2' ] && "
	    "{ echo /jails/www2; exit 0; }\n"
	    "exec \"$(dirname \"$0\")/fake-zfs.all\" \"$@\"\n");
	fclose(fp);
	ATF_REQUIRE(chmod("fake-zfs", 0755) == 0);
	click_when("button.tab[data-arg=jails]", 10);
	click_when("button[data-act=jm-new]", 10);
	wait_js("document.querySelector('form[data-form=jm-new] "
	    "select[name=snapshot] option[value=\"tank/data@a\"]')", 20);
	run("const f = document.querySelector('form[data-form=jm-new]'); "
	    "f.name.value = 'www2'; f.snapshot.value = 'tank/data@a'; "
	    "f.querySelector('input[name=copy][value=clone]').checked = true; "
	    "f.path.value = '/jails/www2'; f.start.checked = false; "
	    "f.requestSubmit();");
	queued_run();
	host_tool("test -e etc/jail.conf.d/www2.conf", "the jail's file is not "
	    "written");
	host_tool("grep -q 'zfs clone .*tank/data@a tank/www2' storage.log",
	    "the jail's dataset is not cloned from the snapshot");
	ATF_CHECK(system("grep -q 'path = \"/jails/www2\";' "
	    "etc/jail.conf.d/www2.conf") == 0);
	dock_closed();
	run("document.querySelector('button[data-act=jm-files]').click()");
	click_when("button[data-act=jm-rm][data-arg=www2]", 20);
	wait_js("document.querySelector('form[data-form=jm-remove] "
	    "input[name=ds]')", 5);
	run("const f = document.querySelector('form[data-form=jm-remove]'); "
	    "f.ds.value = 'tank/www2'; f.requestSubmit();");
	queued_run();
	host_tool("grep -q '^zfs destroy -r tank/www2$' storage.log && test ! "
	    "-e etc/jail.conf.d/www2.conf", "the jail and its dataset are not "
	    "taken away");
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_forms_jails);
ATF_TC_HEAD(pwa_forms_jails, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail made from a base snapshot by its form, its dataset cloned");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_forms_jails, tc)
{

	prologue(tc, 1);
	part_forms_jails();
}
ATF_TC_CLEANUP(pwa_forms_jails, tc)
{

	browser_stop();
}

/*
 * How many jobs of pkg in jails run at once, from the Jobs tab: the
 * commit said saved, and the host's arcana-jobs read back with it.
 */
static void
part_forms_lanes(void)
{

	click_when("button.tab[data-arg=jobs]", 10);
	wait_js("document.querySelector('form[data-form=jobs-lanes] "
	    "input[name=lanes]')", 20);
	run("const f = document.querySelector('form[data-form=jobs-lanes]'); "
	    "f.lanes.value = '3'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('pkg in jails, 3 at once'))", 30);
	run("window.lanes = null; fetch('/restconf/data/arcana-fleet:fleet')"
	    ".then(r => r.json()).then(j => fetch('/restconf/data/arcana-fleet:"
	    "fleet/host=' + j['arcana-fleet:fleet'].host[0].id + '/"
	    "arcana-jobs:jobs/lanes')).then(r => r.json()).then(j => { "
	    "window.lanes = j; });");
	wait_js("window.lanes !== null", 20);
	ATF_CHECK(js_true("Number(window.lanes['arcana-jobs:lanes']) === 3"));
}

ATF_TC_WITH_CLEANUP(pwa_forms_lanes);
ATF_TC_HEAD(pwa_forms_lanes, tc)
{

	atf_tc_set_md_var(tc, "descr", "The lanes of pkg in jails set from the Jobs tab, committed and read back");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_forms_lanes, tc)
{

	prologue(tc, 1);
	part_forms_lanes();
}
ATF_TC_CLEANUP(pwa_forms_lanes, tc)
{

	browser_stop();
}

/*
 * A jail made from a generated form (PLAN-SDN-YANG 4.8.3): the Jails
 * tab's "New jail (from its model)" draws arcana-jails' jail from the
 * module the console describes; sent without its key, said at the field
 * and not sent; filled (its name, two parameters as entries of the list
 * param), committed, and the host's jail.conf.d has the jail.  Then
 * from System's Models: the module's jails as a table, the jail's entry
 * read into the same form, its key fixed, a parameter changed and saved.
 */
static void
part_yform_jail(void)
{

	click_when("button.tab[data-arg=jails]", 10);
	click_when("button[data-act=yf-new]", 10);
	wait_js("document.querySelector('form[data-form=ymf] input[name=name]')",
	    30);
	/* Configuration alone: a jail's state is not a field. */
	ATF_CHECK(js_true("!document.querySelector('form[data-form=ymf] "
	    "[name=state]') && !document.querySelector('form[data-form=ymf] "
	    "[name=jid]')"));
	ATF_CHECK(js_true("document.querySelector('form[data-form=ymf] "
	    "input[type=checkbox][name=boot]')"));
	/* The key left out: said at its field, nothing sent. */
	run("document.querySelector('form[data-form=ymf]').requestSubmit();");
	wait_js("[...document.querySelectorAll('form[data-form=ymf] .yf-err')]"
	    ".some(e => e.textContent.includes('key'))", 10);
	click_when("form[data-form=ymf] button[data-act=yf-add][data-arg=param]",
	    10);
	wait_js("document.querySelector('form[data-form=ymf] "
	    "input[name=\\'param/0/name\\']')", 10);
	click_when("form[data-form=ymf] button[data-act=yf-add][data-arg=param]",
	    10);
	wait_js("document.querySelector('form[data-form=ymf] "
	    "input[name=\\'param/1/name\\']')", 10);
	run("const f = document.querySelector('form[data-form=ymf]'); "
	    "const q = n => f.querySelector('[name=\"' + n + '\"]'); "
	    "q('name').value = 'yfjail'; "
	    "q('param/0/name').value = 'path'; "
	    "q('param/0/value').value = '/jails/yfjail'; "
	    "q('param/1/name').value = 'host.hostname'; "
	    "q('param/1/value').value = 'yf.example.org';");
	shot("4h-yform-jail");
	run("document.querySelector('form[data-form=ymf]').requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Created and committed'))", 60);
	host_tool("grep -qx 'yfjail {' etc/jail.conf.d/yfjail.conf && grep -Eq "
	    "'path = \"?/jails/yfjail\"?;' etc/jail.conf.d/yfjail.conf && grep "
	    "-Eq 'host.hostname = \"?yf.example.org\"?;' "
	    "etc/jail.conf.d/yfjail.conf",
	    "the jail made from the generated form is not in its file");
	ATF_CHECK(js_true("!document.querySelector('form[data-form=ymf]')"));

	/* Its entry from System's Models, read into the form. */
	click_when("button.tab[data-arg=system]", 10);
	click_when("button[data-act=tab][data-arg=\\'system/models\\']", 10);
	click_when("button[data-act=yf-mod][data-arg=arcana-jails]", 30);
	wait_js("document.querySelector('button[data-act=yf-edit][data-arg="
	    "\\'arcana-jails|/arcana-jails:jails/jail|yfjail\\']')", 30);
	shot("4h-yform-models");
	click_when("button[data-act=yf-edit][data-arg=\\'arcana-jails|"
	    "/arcana-jails:jails/jail|yfjail\\']", 30);
	wait_js("(f => f && f.querySelector('[name=name]').value === 'yfjail' "
	    "&& f.querySelector('[name=name]').readOnly && [...f."
	    "querySelectorAll('textarea')].some(t => t.value === "
	    "'yf.example.org'))(document.querySelector('form[data-form=ymf]'))",
	    30);
	run("const f = document.querySelector('form[data-form=ymf]'); "
	    "const t = [...f.querySelectorAll('textarea')].find(t => t.value "
	    "=== 'yf.example.org'); t.value = 'yf2.example.org'; "
	    "f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Saved and committed'))", 60);
	host_tool("grep -Eq 'host.hostname = \"?yf2.example.org\"?;' "
	    "etc/jail.conf.d/yfjail.conf && grep -Eq 'path = \"?/jails/yfjail"
	    "\"?;' etc/jail.conf.d/yfjail.conf", "the jail's entry edited by its "
	    "generated form is not saved in its file");
}

ATF_TC_WITH_CLEANUP(pwa_yform_jail);
ATF_TC_HEAD(pwa_yform_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail made from the form arcana-jails' module generates, committed and found in its file; edited from System's Models");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_yform_jail, tc)
{

	prologue(tc, 1);
	part_yform_jail();
}
ATF_TC_CLEANUP(pwa_yform_jail, tc)
{

	browser_stop();
}

/*
 * An SD-WAN instance's form from its model: from System's Models,
 * arcana-sdwan's dnsmasq instance made new, its form (spec) the fields
 * dhcp-form says, the rendered text (conf, state) none of them; filled
 * (a UNI addressed by DHCP), committed, and the host's dnsmasq file
 * rendered by the agent from it; its entry read back into the form,
 * the lease changed and saved, the file rendered again.
 */
static void
part_yform_sdwan(void)
{

	click_when("button.tab[data-arg=system]", 10);
	click_when("button[data-act=tab][data-arg=\\'system/models\\']", 10);
	click_when("button[data-act=yf-mod][data-arg=arcana-sdwan]", 30);
	click_when("button[data-act=yf-new][data-arg=\\'arcana-sdwan|"
	    "/arcana-sdwan:sdwan/dhcp-instance\\']", 30);
	wait_js("document.querySelector('form[data-form=ymf] input[name=name]') "
	    "&& document.querySelector('form[data-form=ymf] "
	    "[name=\\'spec/service\\']')", 30);
	/* The text rendered is state: not a field. */
	ATF_CHECK(js_true("!document.querySelector('form[data-form=ymf] "
	    "[name=conf]')"));
	click_when("form[data-form=ymf] button[data-act=yf-add][data-arg="
	    "\\'spec/unis\\']", 10);
	wait_js("document.querySelector('form[data-form=ymf] "
	    "[name=\\'spec/unis/0/ipv4/prefix\\']')", 10);
	run("const f = document.querySelector('form[data-form=ymf]'); "
	    "const q = n => f.querySelector('[name=\"' + n + '\"]'); "
	    "q('name').value = 'yfdhcp'; q('fib').value = '0'; "
	    "q('host').value = 'edge-a'; "
	    "q('spec/service').value = 'acme'; q('spec/fib').value = '0'; "
	    "q('spec/unis/0/id').value = 'uni-hq'; "
	    "q('spec/unis/0/interface').value = 'lo0'; "
	    "q('spec/unis/0/ipv4/mode').value = 'dhcp'; "
	    "q('spec/unis/0/ipv4/prefix').value = '10.77.0.0/24'; "
	    "q('spec/unis/0/ipv4/provider').value = '10.77.0.1'; "
	    "q('spec/unis/0/ipv4/lease').value = '2h';");
	shot("4h-yform-sdwan");
	run("document.querySelector('form[data-form=ymf]').requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Created and committed'))", 60);
	host_tool("grep -qx 'interface=lo0' sdwan-dhcp-yfdhcp.conf && grep -qx "
	    "'dhcp-range=set:lo0,10.77.0.2,10.77.0.254,255.255.255.0,2h' "
	    "sdwan-dhcp-yfdhcp.conf && grep -qx 'dhcp-option=tag:lo0,option:"
	    "router,10.77.0.1' sdwan-dhcp-yfdhcp.conf && grep -q 'SD-WAN "
	    "service acme at edge-a' sdwan-dhcp-yfdhcp.conf",
	    "dnsmasq's file is not rendered from the instance's form");

	/* Its entry, read into the same form; the lease changed. */
	click_when("button[data-act=yf-edit][data-arg=\\'arcana-sdwan|"
	    "/arcana-sdwan:sdwan/dhcp-instance|yfdhcp\\']", 30);
	wait_js("(f => f && f.querySelector('[name=name]').value === 'yfdhcp' "
	    "&& f.querySelector('[name=\\'spec/unis/0/ipv4/prefix\\']').value "
	    "=== '10.77.0.0/24')(document.querySelector('form[data-form=ymf]'))",
	    30);
	ATF_CHECK(js_true("!document.querySelector('form[data-form=ymf] "
	    "[name=conf]')"));
	run("const f = document.querySelector('form[data-form=ymf]'); "
	    "f.querySelector('[name=\\'spec/unis/0/ipv4/lease\\']').value = "
	    "'4h'; f.requestSubmit();");
	wait_js("[...document.querySelectorAll('.toast')].some(t => t."
	    "textContent.includes('Saved and committed'))", 60);
	host_tool("grep -qx 'dhcp-range=set:lo0,10.77.0.2,10.77.0.254,"
	    "255.255.255.0,4h' sdwan-dhcp-yfdhcp.conf", "dnsmasq's file is not "
	    "rendered again from the form changed");
}

ATF_TC_WITH_CLEANUP(pwa_yform_sdwan);
ATF_TC_HEAD(pwa_yform_sdwan, tc)
{

	atf_tc_set_md_var(tc, "descr", "An SD-WAN dnsmasq instance made from arcana-sdwan's form (spec as the module says it), committed and its file rendered by the agent; edited and rendered again");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_yform_sdwan, tc)
{

	prologue(tc, 1);
	part_yform_sdwan();
}
ATF_TC_CLEANUP(pwa_yform_sdwan, tc)
{

	browser_stop();
}

/*
 * A jail started and stopped from its card: jail(8) run, and the host's
 * jails (./jails, which the agent's libjail reads) say it runs, then
 * not; no stand-in of the page's reads.
 */
static void
part_jail_runs(void)
{

	click_when("button.tab[data-arg=jails]", 10);
	wait_js("document.querySelector('#j-web.s-stopped') && document."
	    "querySelector('#j-gw.s-running')", 20);
	click_when("#j-web button[data-act=start]", 10);
	queued_run();
	host_tool("grep -q '^web [0-9]* inherit /jails/web$' jails",
	    "web is not running after its start");
	wait_js("document.querySelector('#j-web.s-running')", 20);
	click_when("#j-web button[data-act=stop]", 10);
	click_when(".modal button.primary", 5);
	queued_run();
	host_tool("! grep -q '^web ' jails", "web still runs after its stop");
	wait_js("document.querySelector('#j-web.s-stopped')", 20);
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_jail_runs);
ATF_TC_HEAD(pwa_jail_runs, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail started and stopped from its card, the host's own read saying it runs and then not");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_jail_runs, tc)
{

	prologue(tc, 1);
	part_jail_runs();
}
ATF_TC_CLEANUP(pwa_jail_runs, tc)
{

	browser_stop();
}

/*
 * A running jail's base to pkgbase from its Packages: refused at first,
 * as the jail may not set files' flags (allow.chflags=0, as the kernel
 * says of it); the page asks, and once approved allows it on the
 * running jail alone (live, not kept, not in safe mode) and runs the
 * conversion again, which is through.
 */
static void
part_jail_base(void)
{
	FILE	*fp;
	int	 i;

	ATF_REQUIRE(mkdir("wroot", 0755) == 0);
	ATF_REQUIRE(mkdir("wroot/etc", 0755) == 0);
	put("wroot/etc/rc.conf", "hostname=\"web\"\n");
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	fprintf(fp, "web 21 inherit %s/wroot 16.0-RELEASE "
	    "allow.chflags=0\n", cwd);
	fclose(fp);
	/* What the page sends, to see the allow it asks of the agent. */
	run("window.sent = []; const fs0 = window.fetch; window.fetch = "
	    "function (u, o) { if (o && o.body) window.sent.push(String(o."
	    "body)); return fs0.call(this, u, o); };");
	click_when("button[data-act=refresh]", 10);
	click_when("button.tab[data-arg=packages]", 10);
	click_when("button[data-act=pkg-target][data-arg=web]", 20);
	click_when("button[data-act=jail-base][data-arg=convert]", 20);
	wait_js("document.querySelector('form[data-form=jail-base]')", 5);
	run("document.querySelector('form[data-form=jail-base]')"
	    ".requestSubmit()");
	queued_run();
	/* Refused before pkg runs: the page asks. */
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('.modal').textContent.includes("
	    "'allow.chflags=0')", 30);
	ATF_CHECK(system("grep -q -- '-j web install' pkg.log") != 0);
	ATF_CHECK(system("test -e pkgbase.web") != 0);
	click_when(".modal button.primary", 5);
	/* allow.chflags on the running jail, and the conversion again. */
	host_tool("grep -q '^web 21 .* allow.chflags=1$' jails",
	    "allow.chflags is not set on the running jail");
	ATF_CHECK(system("grep -q chflags etc/jail.conf") != 0);
	/* Sent at once, the queue or not: live, not kept, not safe. */
	ATF_CHECK(js_true("window.sent.some(b => b.includes('\"jail-allow\"') "
	    "&& b.includes('allow.chflags=1') && b.includes('\"live\":true') "
	    "&& b.includes('\"persist\":false') && !b.includes('\"safe\"'))"));
	/* The conversion again once the allow is through: into the queue,
	 * which is on here. */
	for (i = 0; i < 200 && system("grep -q -- '-j web install' pkg.log") !=
	    0; i++) {
		run("const b = document.querySelector('button[data-act="
		    "queue-run]'); if (b) b.click();");
		usleep(100000);
	}
	host_tool("grep -q -- '^-j web install -r arcana-base -y "
	    "FreeBSD-set-base-jail$' pkg.log && test -e pkgbase.web",
	    "the conversion did not run again once allowed");
	host_tool("test -s wroot/var/backups/etc-before-pkgbase.tar && "
	    "test ! -e wroot/usr/local/etc/pkg/repos/arcana-base.conf",
	    "the conversion is not through");
	click_when("button.tab[data-arg=jobs]", 10);
	wait_js("document.querySelectorAll('table.jobs tr.j-done').length >= 2"
	    " && document.querySelector('table.jobs tr.j-failed')", 20);
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_jail_base);
ATF_TC_HEAD(pwa_jail_base, tc)
{

	atf_tc_set_md_var(tc, "descr", "A running jail's base to pkgbase from its Packages: refused for allow.chflags=0, allowed on the running jail alone once approved, and converted");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_jail_base, tc)
{

	prologue(tc, 1);
	part_jail_base();
}
ATF_TC_CLEANUP(pwa_jail_base, tc)
{

	browser_stop();
}

/*
 * A running jail without pkg of its own (web, wroot): the Packages tab
 * says so; with a pkg(7) before -j it says to bootstrap by hand, no
 * button; with one that takes -j, Bootstrap pkg pressed, a job: pkg -j
 * web bootstrap -y run, pkg beneath the jail's root, the notice gone.
 */
static void
part_pkg_bootstrap(void)
{
	FILE	*fp;

	ATF_REQUIRE(mkdir("wroot", 0755) == 0);
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	fprintf(fp, "web 21 inherit %s/wroot 16.0-CURRENT\n", cwd);
	fclose(fp);
	/* The harness's pkg(7) is one before cad99ff75342: no -j in its
	 * usage. */
	click_when("button[data-act=refresh]", 10);
	click_when("button.tab[data-arg=packages]", 10);
	click_when("button[data-act=pkg-target][data-arg=web]", 20);
	wait_js("document.querySelector('.notice.pkg-bootstrap')", 20);
	ATF_CHECK(js_true("document.querySelector('.notice.pkg-bootstrap')"
	    ".textContent.includes('takes no -j') && !document.querySelector("
	    "'.notice.pkg-bootstrap button[data-act=pkg-bootstrap]')"));
	/* One that takes it: offered, in the Install box too. */
	ATF_REQUIRE(system("printf '# Usage: pkg [-46d] [-j jail] [-r rootdir] "
	    "bootstrap [-fy]\\n' >> fake-pkg") == 0);
	run("document.querySelector('button[data-act=pkg-target][data-arg=\"\"]')"
	    "?.click()");
	click_when("button[data-act=pkg-target][data-arg=web]", 20);
	wait_js("document.querySelector('.notice.pkg-bootstrap "
	    "button[data-act=pkg-bootstrap]')", 20);
	click_when("button[data-act=pkg-install]", 5);
	wait_js("document.querySelector('form[data-form=pkg-install] "
	    ".notice.pkg-bootstrap button[data-act=pkg-bootstrap]')", 5);
	shot("pkg-bootstrap");
	run("document.querySelector('form[data-form=pkg-install] "
	    "button[data-act=pkg-bootstrap]').click()");
	queued_run();
	host_tool("grep -q -- '^-j web bootstrap -y$' pkg.log && test -x "
	    "wroot/usr/local/sbin/pkg", "pkg was not bootstrapped in web");
	/* Read again once done: pkg there, nothing said. */
	wait_js("!document.querySelector('.notice.pkg-bootstrap') && document."
	    "querySelector('button[data-act=pkg-target][data-arg=web].on')", 30);
	dock_closed();
}

/*
 * Every other Install button for a jail without pkg (gw, ./jroot), once
 * the host's pkg(7) takes -j (pkg -j gw install -y would bootstrap pkg
 * there by itself, which the agent refuses): the Security section's
 * Suricata, SSL inspection's SSLproxy, Mail's OpenSMTPD and the Relay's
 * UDPspeeder each give way to the notice and Bootstrap pkg; nothing is
 * installed.  Pressed on the Relay: pkg -j gw bootstrap -y, a job, pkg
 * then beneath the jail's root, and the Relay's Install button back.
 */
/*
 * gw picked in the page's Where (select data-input=input), again while
 * the page has it otherwise (a read that comes after puts it back),
 * until expr holds; what the page shows said when it times out.
 */
static void
pick_gw(const char *input, const char *expr, int seconds)
{
	char	text[2048], set[512];
	int	i;

	snprintf(set, sizeof(set), "const s = document.querySelector("
	    "'select[data-input=%s]'); if (s && s.value !== 'gw' && [...s."
	    "options].some(o => o.value === 'gw')) { s.value = 'gw'; s."
	    "dispatchEvent(new Event('input', { bubbles: true })); }", input);
	for (i = 0; i < busy_secs(seconds) * 10; i++) {
		if (js_true(expr))
			return;
		if (i % 10 == 0)
			run(set);
		usleep(100000);
	}
	js_str(text, sizeof(text), "document.body.innerText.replace(/\\s+/g, "
	    "' ').slice(0, 1800)");
	atf_tc_fail("timed out waiting for %s; the page shows: %s", expr, text);
}

static void
part_pkg_bootstrap_installs(void)
{
	const char	*boot = "document.querySelector('.notice.pkg-bootstrap "
	    "button[data-act=pkb-go][data-value=gw]')";
	char		 js[1024];

	ATF_REQUIRE(system("rm -f jroot/usr/local/sbin/pkg && printf '# Usage: "
	    "pkg [-46d] [-j jail] [-r rootdir] bootstrap [-fy]\\n' >> "
	    "fake-pkg") == 0);
	click_when("button[data-act=refresh]", 10);
	/* The Security section's IDS in gw: Suricata is not there. */
	click_when("button.secnode[data-act=select-security]", 10);
	wait_js("location.hash.startsWith('#/security/') && document."
	    "querySelector('select[data-input=sec-host]')", 10);
	run("const s = document.querySelector('select[data-input=sec-host]'); "
	    "s.value = s.options[s.options.length - 1].value; s.dispatchEvent("
	    "new Event('input', { bubbles: true }))");
	click_when("button[data-act=sec-tab][data-arg=ids]", 10);
	wait_js("document.querySelector('select[data-input=sec-where]') && "
	    "[...document.querySelector('select[data-input=sec-where]')."
	    "options].some(o => o.value === 'gw')", 20);
	snprintf(js, sizeof(js), "document.querySelector('.sec-missing') && "
	    "document.querySelector('.sec-missing').textContent.includes("
	    "'Suricata') && %s && !document.querySelector('button[data-act="
	    "sec-install]')", boot);
	pick_gw("sec-where", js, 30);
	ATF_CHECK(js_true("document.querySelector('.notice.pkg-bootstrap')"
	    ".textContent.includes('would bootstrap it there by itself')"));
	shot("pkg-bootstrap-security");
	/* SSL inspection in gw. */
	click_when("button[data-act=sec-tab][data-arg=tls]", 10);
	wait_js("document.querySelector('select[data-input=ssl-where] "
	    "option[value=gw]')", 20);
	snprintf(js, sizeof(js), "document.querySelector('.sec-missing') && "
	    "document.querySelector('.sec-missing').textContent.includes("
	    "'in jail gw') && %s && !document.querySelector('button[data-act="
	    "ssl-install]')", boot);
	pick_gw("ssl-where", js, 30);
	/* Mail in gw. */
	host_open(NULL);
	host_tab("mail");
	wait_js("document.querySelector('select[data-input=ml-where] "
	    "option[value=gw]')", 20);
	snprintf(js, sizeof(js), "document.querySelector('.sec-missing') && "
	    "document.querySelector('.sec-missing').textContent.includes("
	    "'in jail gw') && %s && !document.querySelector('button[data-act="
	    "ml-install]')", boot);
	pick_gw("ml-where", js, 30);
	/* The Relay in gw: Bootstrap pkg pressed there. */
	host_tab("relay");
	wait_js("document.querySelector('select[data-input=rl-where] "
	    "option[value=gw]')", 20);
	snprintf(js, sizeof(js), "document.querySelector('.sec-missing') && "
	    "document.querySelector('.sec-missing').textContent.includes("
	    "'in jail gw') && %s && !document.querySelector('button[data-act="
	    "rl-install]')", boot);
	pick_gw("rl-where", js, 30);
	shot("pkg-bootstrap-relay");
	run("document.querySelector('.notice.pkg-bootstrap button[data-act="
	    "pkb-go]').click()");
	queued_run();
	host_tool("grep -q -- '^-j gw bootstrap -y$' pkg.log && test -x "
	    "jroot/usr/local/sbin/pkg", "pkg was not bootstrapped in gw");
	/* Its jails read again: pkg there, the Install button back. */
	click_when("button[data-act=refresh]", 10);
	wait_js("!document.querySelector('.notice.pkg-bootstrap') && "
	    "document.querySelector('button[data-act=rl-install]')", 30);
	/* Nothing was installed in gw by any of them. */
	ATF_CHECK(system("grep -q -- '-j gw install' pkg.log") != 0);
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_bootstrap_installs);
ATF_TC_HEAD(pwa_pkg_bootstrap_installs, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail without pkg, the host's pkg(7) taking -j: the Security section's, SSL inspection's, Mail's and the Relay's Install buttons give way to the notice and Bootstrap pkg; pressed, pkg -j gw bootstrap -y runs, pkg is then beneath the jail's root and the Install button back; nothing installed");
	atf_tc_set_md_var(tc, "timeout", "180");
}
ATF_TC_BODY(pwa_pkg_bootstrap_installs, tc)
{

	prologue(tc, 1);
	part_pkg_bootstrap_installs();
}
ATF_TC_CLEANUP(pwa_pkg_bootstrap_installs, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_pkg_bootstrap);
ATF_TC_HEAD(pwa_pkg_bootstrap, tc)
{

	atf_tc_set_md_var(tc, "descr", "A jail without pkg: the Packages tab says so; with a pkg(7) before -j the way by hand, no button; with one that takes -j, Bootstrap pkg (in the Install box too) runs pkg -j web bootstrap -y, pkg then beneath the jail's root and the notice gone");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_pkg_bootstrap, tc)
{

	prologue(tc, 1);
	part_pkg_bootstrap();
}
ATF_TC_CLEANUP(pwa_pkg_bootstrap, tc)
{

	browser_stop();
}

/*
 * The host lab opened again, its list read with it (what its agent
 * says of its kernel), and back to its SSL inspection tab, until cond
 * holds there.
 */
static void
tls_again(const char *cond)
{
	char	expr[1024];
	int	i;

	snprintf(expr, sizeof(expr), "document.querySelector('.sslview') && "
	    "(%s)", cond);
	for (i = 0; i < 20; i++) {
		run("document.querySelector('.tree [data-act=select-devices]')"
		    ".click()");
		wait_js("document.querySelector('table.devices tr[data-act="
		    "select-server]')", 10);
		run("[...document.querySelectorAll('table.devices tr[data-act="
		    "select-server]')].find(e => e.textContent.includes('lab'))"
		    ".click()");
		usleep(1000000);
		click_when("button.secnode[data-act=select-security]", 10);
		wait_js("document.querySelector('select[data-input=sec-host]')",
		    10);
		run("const s = document.querySelector('select[data-input="
		    "sec-host]'); s.value = [...s.options].find(o => o."
		    "textContent === 'lab').value; s.dispatchEvent(new Event("
		    "'input', { bubbles: true }))");
		click_when("button[data-act=sec-tab][data-arg=tls]", 10);
		usleep(1000000);
		if (js_true(expr))
			return;
	}
	wait_js(expr, 1);
}

/*
 * SSL inspection's IPv6 fwd rules on a host whose
 * net.inet6.ip6.redirect is 0: a kernel of main before fb9969ca61ca
 * (main-n291000) noted beside the rules; one built after it from
 * elsewhere, of the same osreldate, may predate it, said dimmer; one
 * built before it, older. Main from the fix and osreldate 1600032
 * suppress the notice.
 */
static void
part_tls_fwd6(void)
{

	part_sslinspect();
	wait_js("(() => { const n = document.querySelector('.sslview "
	    ".kern-fwd6'); return n && n.dataset.fix === 'before' && n."
	    "textContent.includes('predates FreeBSD main fb9969ca61ca') && n."
	    "textContent.includes('IPv6 fwd rules'); })()", 30);
	shot("tls-fwd6");
	/* Built before it, not from main: older. */
	put("kern.version", "FreeBSD 16.0-CURRENT #2: Wed Nov 18 23:00:00 +0330 "
	    "2026\n    root@builder:/usr/obj/usr/src/amd64.amd64/sys/LAB\n");
	tls_again("document.querySelector('.sslview .kern-fwd6')?.dataset.fix "
	    "=== 'before'");
	/* Main from the fix on: nothing. */
	put("kern.version", "FreeBSD 16.0-CURRENT #0 main-n291371-fb9969ca61ca: "
	    "Thu Nov 19 10:00:00 UTC 2026\n");
	tls_again("!document.querySelector('.sslview .kern-fwd6') && document."
	    "querySelector('.sslview .ssl-ca')");
	/* At 1600031 a build date after the fix leaves the result unknown. */
	put("kern.version", "FreeBSD 16.0-CURRENT #3: Sat Nov 28 13:10:00 UTC "
	    "2026\n    root@builder:/usr/obj/usr/src/amd64.amd64/sys/LAB\n");
	tls_again("(() => { const n = document.querySelector('.sslview "
	    ".kern-fwd6'); return n && n.dataset.fix === 'unknown' && n."
	    "textContent.includes('may predate') && n.textContent.includes("
	    "'#3: Sat Nov 28'); })()");
	/* The first osreldate after the fix identifies it on its own. */
	put("kern.osreldate", "1600032\n");
	tls_again("!document.querySelector('.sslview .kern-fwd6') && document."
	    "querySelector('.sslview .ssl-ca')");
}

ATF_TC_WITH_CLEANUP(pwa_security_tls_fwd6);
ATF_TC_HEAD(pwa_security_tls_fwd6, tc)
{

	atf_tc_set_md_var(tc, "descr", "SSL inspection's IPv6 fwd rules with net.inet6.ip6.redirect at 0: a kernel before FreeBSD main fb9969ca61ca noted beside the rules (by its main-n count, or by its build date), one that may be said dimmer, none for a kernel from the fix on");
	atf_tc_set_md_var(tc, "timeout", "240");
}
ATF_TC_BODY(pwa_security_tls_fwd6, tc)
{

	/* Read by the agent from its start: main before the fix, IPv6
	 * redirects off. */
	put("kern.osreldate", "1600031\n");
	put("net.inet6.ip6.redirect", "0\n");
	put("kern.version", "FreeBSD 16.0-CURRENT #0 main-n291000-0123456789ab: "
	    "Mon Nov 16 10:00:00 UTC 2026\n    root@builder:/usr/obj/usr/src/"
	    "amd64.amd64/sys/GENERIC\n");
	prologue(tc, 2);
	part_tls_fwd6();
}
ATF_TC_CLEANUP(pwa_security_tls_fwd6, tc)
{

	browser_stop();
}

ATF_TC_WITH_CLEANUP(pwa_sdwan_fwd6_jail);
ATF_TC_HEAD(pwa_sdwan_fwd6_jail, tc)
{

	atf_tc_set_md_var(tc, "descr", "the SD-WAN plan uses each jail's own "
	    "IPv6 redirect setting for the forwarding warning");
}
ATF_TC_BODY(pwa_sdwan_fwd6_jail, tc)
{

	put("kern.osreldate", "1600031\n");
	put("net.inet6.ip6.redirect", "1\n");
	put("kern.version", "FreeBSD 16.0-CURRENT #0 main-n291000-0123456789ab: "
	    "Mon Nov 16 10:00:00 UTC 2026\n");
	prologue(tc, 1);
	run("fetch('/restconf/data/arcana-console:hosts').then(r => r.json())"
	    ".then(j => { window.fwdSid = j['arcana-console:hosts'].host[0].id;"
	    " })");
	wait_js("window.fwdSid", 10);
	run("const fetch0 = window.fetch; window.fwdJails = []; "
	    "const reply = (body) => Promise.resolve(new Response("
	    "JSON.stringify(body), {headers: {'Content-Type': "
	    "'application/yang-data+json'}})); "
	    "window.fetch = (u, o) => { const path = String(u); "
	    "if (path.includes('arcana-console:sdwan/plan')) { "
	    "const changes = ['gw', 'other', 'ipv4'].map(jail => ({"
	    "server: window.fwdSid + '/' + jail, name: 'lab/' + jail, "
	    "key: 'rules', change: 'make', make: [{kind: 'rules', text: "
	    "'fwd ' + (jail === 'ipv4' ? '192.0.2.1' : '2001:db8::1') + "
	    "' ip from any to any'}]})); "
	    "return reply({'arcana-console:plan': {changes}}); } "
	    "if (path.includes('arcana-sysctl:sysctl/read')) { "
	    "const input = JSON.parse(o.body)['arcana-sysctl:input']; "
	    "if (input?.prefix === 'net.inet6.ip6.redirect') { "
	    "fwdJails.push(input.jail); return reply({'arcana-sysctl:output': "
	    "{value: [{name: input.prefix, type: 'int', value: "
	    "input.jail === 'gw' ? '0' : '1'}]}}); } } return fetch0(u, o); };");
	click_when("button[data-act=select-sdwan]", 20);
	click_when("button[data-act=sd-tab][data-arg=edges]", 10);
	wait_js("document.querySelector('section.sdwan .kern-fwd6')"
	    "?.textContent.includes('jail gw on lab')", 20);
	ATF_CHECK(js_true("[...new Set(fwdJails)].sort().join(',') === "
	    "'gw,other' && document.querySelectorAll('section.sdwan "
	    ".kern-fwd6').length === 1"));
}
ATF_TC_CLEANUP(pwa_sdwan_fwd6_jail, tc)
{

	browser_stop();
}

/*
 * A pkg upgrade in a running jail that may not set files' flags: pkg
 * refuses, as it says it; the page asks, and once approved allows it
 * on the running jail alone and runs the same upgrade again, which is
 * through.
 */
static void
part_jail_pkg_chflags(void)
{
	FILE	*fp;
	int	 i;

	ATF_REQUIRE(mkdir("wroot", 0755) == 0);
	ATF_REQUIRE((fp = fopen("jails", "a")) != NULL);
	fprintf(fp, "web 21 inherit %s/wroot 16.0-RELEASE "
	    "allow.chflags=0\n", cwd);
	fclose(fp);
	run("window.sent = []; const fs0 = window.fetch; window.fetch = "
	    "function (u, o) { if (o && o.body) window.sent.push(String(o."
	    "body)); return fs0.call(this, u, o); };");
	click_when("button[data-act=refresh]", 10);
	click_when("button.tab[data-arg=packages]", 10);
	click_when("button[data-act=pkg-target][data-arg=web]", 20);
	click_when("button[data-act=pkg-mode][data-arg='1']", 20);
	wait_js("document.querySelector('form[data-form=packages] input"
	    "[name=\"p:aria2\"]') && document.querySelector('button[value=go]:"
	    "not([disabled])')", 20);
	run("const f = document.querySelector('form[data-form=packages]'); "
	    "f.querySelector('input[name=\"p:aria2\"]').checked = true; "
	    "f.requestSubmit(f.querySelector('button[value=go]'));");
	wait_js("document.querySelector('form[data-form=confirm]')", 10);
	run("document.querySelector('form[data-form=confirm]').requestSubmit()");
	queued_run();
	/* pkg refused: the page asks. */
	wait_js("document.querySelector('form[data-form=confirm]') && "
	    "document.querySelector('.modal').textContent.includes("
	    "'Allow it on the running jail now')", 30);
	shot("4k-chflags-ask");
	ATF_CHECK(system("grep -q -- '^-j web upgrade' pkg.log") == 0);
	ATF_CHECK(system("grep -q '^aria2-' pending") == 0);
	click_when(".modal button.primary", 5);
	host_tool("grep -q '^web 21 .* allow.chflags=1$' jails",
	    "allow.chflags is not set on the running jail");
	ATF_CHECK(system("grep -q chflags etc/jail.conf") != 0);
	ATF_CHECK(js_true("window.sent.some(b => b.includes('\"jail-allow\"') "
	    "&& b.includes('allow.chflags=1') && b.includes('\"live\":true') "
	    "&& b.includes('\"persist\":false') && !b.includes('\"safe\"'))"));
	/* The same upgrade again, through. */
	for (i = 0; i < 200 && system("grep -q '^aria2-' pending") == 0; i++) {
		run("const b = document.querySelector('button[data-act="
		    "queue-run]'); if (b) b.click();");
		usleep(100000);
	}
	ATF_CHECK_MSG(i < 200, "the upgrade did not run again once allowed");
	ATF_CHECK(system("test $(grep -c -- '^-j web upgrade' pkg.log) -ge 2")
	    == 0);
	dock_closed();
}

ATF_TC_WITH_CLEANUP(pwa_jail_pkg_chflags);
ATF_TC_HEAD(pwa_jail_pkg_chflags, tc)
{

	atf_tc_set_md_var(tc, "descr", "A pkg upgrade in a running jail refused for allow.chflags, allowed on the running jail alone once approved, and run again");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pwa_jail_pkg_chflags, tc)
{

	prologue(tc, 1);
	part_jail_pkg_chflags();
}
ATF_TC_CLEANUP(pwa_jail_pkg_chflags, tc)
{

	browser_stop();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, pwa_map_fleet);
	ATF_TP_ADD_TC(tp, pwa_map_poll_burst);
	ATF_TP_ADD_TC(tp, pwa_map_steady);
	ATF_TP_ADD_TC(tp, pwa_map_inventory_burst);
	ATF_TP_ADD_TC(tp, pwa_map_discovery);
	ATF_TP_ADD_TC(tp, pwa_flows_security);
	ATF_TP_ADD_TC(tp, pwa_security_jail);
	ATF_TP_ADD_TC(tp, pwa_security_rules_jail);
	ATF_TP_ADD_TC(tp, pwa_security_tls);
	ATF_TP_ADD_TC(tp, pwa_security_tls_jail);
	ATF_TP_ADD_TC(tp, pwa_sdwan_record_jail);
	ATF_TP_ADD_TC(tp, pwa_plugins_netpaths);
	ATF_TP_ADD_TC(tp, pwa_plugins_wg);
	ATF_TP_ADD_TC(tp, pwa_storage_relay);
	ATF_TP_ADD_TC(tp, pwa_relay_host_scope);
	ATF_TP_ADD_TC(tp, pwa_relay_jail_scope);
	ATF_TP_ADD_TC(tp, pwa_mail_jail_scope);
	ATF_TP_ADD_TC(tp, pwa_plugins_netmap);
	ATF_TP_ADD_TC(tp, pwa_hosts);
	ATF_TP_ADD_TC(tp, pwa_agent_downgrade);
	ATF_TP_ADD_TC(tp, pwa_transport_switch);
	ATF_TP_ADD_TC(tp, pwa_notify_cases);
	ATF_TP_ADD_TC(tp, pwa_notify_inventory);
	ATF_TP_ADD_TC(tp, pwa_notify_inventory_removed);
	ATF_TP_ADD_TC(tp, pwa_settings_failed_draft);
	ATF_TP_ADD_TC(tp, pwa_hostile);
	ATF_TP_ADD_TC(tp, pwa_route_late);
	ATF_TP_ADD_TC(tp, pwa_flows_wf);
	ATF_TP_ADD_TC(tp, pwa_nettab_ifaces);
	ATF_TP_ADD_TC(tp, pwa_route_early);
	ATF_TP_ADD_TC(tp, pwa_flows_sdwan);
	ATF_TP_ADD_TC(tp, pwa_sdwan_bmp);
	ATF_TP_ADD_TC(tp, pwa_sdwan_inspect);
	ATF_TP_ADD_TC(tp, pwa_archive);
	ATF_TP_ADD_TC(tp, pwa_archive_form);
	ATF_TP_ADD_TC(tp, pwa_firewall_host);
	ATF_TP_ADD_TC(tp, pwa_firewall_rules);
	ATF_TP_ADD_TC(tp, pwa_plugins_bird);
	ATF_TP_ADD_TC(tp, pwa_storage_kernel);
	ATF_TP_ADD_TC(tp, pwa_settings_launcher);
	ATF_TP_ADD_TC(tp, pwa_token_expiry);
	ATF_TP_ADD_TC(tp, pwa_shell);
	ATF_TP_ADD_TC(tp, pwa_nettab_phone);
	ATF_TP_ADD_TC(tp, pwa_storage_certs);
	ATF_TP_ADD_TC(tp, pwa_plugins_hosts);
	ATF_TP_ADD_TC(tp, pwa_storage_procs);
	ATF_TP_ADD_TC(tp, pwa_plugins_netdraw);
	ATF_TP_ADD_TC(tp, pwa_firewall_files);
	ATF_TP_ADD_TC(tp, pwa_plugins_safefuse);
	ATF_TP_ADD_TC(tp, pwa_plugins_ipsec);
	ATF_TP_ADD_TC(tp, pwa_firewall_apply);
	ATF_TP_ADD_TC(tp, pwa_map_full);
	ATF_TP_ADD_TC(tp, pwa_storage_zfs);
	ATF_TP_ADD_TC(tp, pwa_host_gaps);
	ATF_TP_ADD_TC(tp, pwa_service_inventory_move);
	ATF_TP_ADD_TC(tp, pwa_storage_dma);
	ATF_TP_ADD_TC(tp, pwa_flows_builder);
	ATF_TP_ADD_TC(tp, pwa_nettab_kinds);
	ATF_TP_ADD_TC(tp, pwa_routes_selection);
	ATF_TP_ADD_TC(tp, pwa_routes_long_search);
	ATF_TP_ADD_TC(tp, pwa_storage_system);
	ATF_TP_ADD_TC(tp, pwa_system_jail);
	ATF_TP_ADD_TC(tp, pwa_cron_jail);
	ATF_TP_ADD_TC(tp, pwa_firewall_safe);
	ATF_TP_ADD_TC(tp, pwa_firewall_objects);
	ATF_TP_ADD_TC(tp, pwa_storage_mail);
	ATF_TP_ADD_TC(tp, pwa_flows_netstore);
	ATF_TP_ADD_TC(tp, pwa_map_draw);
	ATF_TP_ADD_TC(tp, pwa_pair_camera);
	ATF_TP_ADD_TC(tp, pwa_pair_crop);
	ATF_TP_ADD_TC(tp, pwa_pair_fallback);
	ATF_TP_ADD_TC(tp, pwa_pair_absent);
	ATF_TP_ADD_TC(tp, pwa_pair_error);
	ATF_TP_ADD_TC(tp, pwa_pair_foreign);
	ATF_TP_ADD_TC(tp, pwa_pair_device);
	ATF_TP_ADD_TC(tp, pwa_flows_trouble);
	ATF_TP_ADD_TC(tp, pwa_pad);
	ATF_TP_ADD_TC(tp, pwa_rail_keys);
	ATF_TP_ADD_TC(tp, pwa_cplug);
	ATF_TP_ADD_TC(tp, pwa_cplug_data);
	ATF_TP_ADD_TC(tp, pwa_routes);
	ATF_TP_ADD_TC(tp, pwa_streams);
	ATF_TP_ADD_TC(tp, pwa_page_stream);
	ATF_TP_ADD_TC(tp, pwa_follow);
	ATF_TP_ADD_TC(tp, pwa_service_told);
	ATF_TP_ADD_TC(tp, pwa_service_jail);
	ATF_TP_ADD_TC(tp, pwa_terminal);
	ATF_TP_ADD_TC(tp, pwa_terminal_mapped);
	ATF_TP_ADD_TC(tp, pwa_tabs);
	ATF_TP_ADD_TC(tp, pwa_unreached);
	ATF_TP_ADD_TC(tp, pwa_cfgfiles);
	ATF_TP_ADD_TC(tp, pwa_nacm);
	ATF_TP_ADD_TC(tp, pwa_ra);
	ATF_TP_ADD_TC(tp, pwa_feeds);
	ATF_TP_ADD_TC(tp, pwa_mapgpu);
	ATF_TP_ADD_TC(tp, pwa_mesh);
	ATF_TP_ADD_TC(tp, pwa_scale);
	ATF_TP_ADD_TC(tp, pwa_ra_lists);
	ATF_TP_ADD_TC(tp, pwa_ra_jail);
	ATF_TP_ADD_TC(tp, pwa_crashes);
	ATF_TP_ADD_TC(tp, pwa_nas_jail);
	ATF_TP_ADD_TC(tp, pwa_netstore_forms);
	ATF_TP_ADD_TC(tp, pwa_l2_forms);
	ATF_TP_ADD_TC(tp, pwa_aaa_forms);
	ATF_TP_ADD_TC(tp, pwa_if_forms);
	ATF_TP_ADD_TC(tp, pwa_address_job);
	ATF_TP_ADD_TC(tp, pwa_ipsec_base);
	ATF_TP_ADD_TC(tp, pwa_ipsec_ikeless);
	ATF_TP_ADD_TC(tp, pwa_console_forms);
	ATF_TP_ADD_TC(tp, pwa_macdo_paths);
	ATF_TP_ADD_TC(tp, pwa_pkg_selected);
	ATF_TP_ADD_TC(tp, pwa_pkg_feedback);
	ATF_TP_ADD_TC(tp, pwa_pkg_busy_scope);
	ATF_TP_ADD_TC(tp, pwa_pkg_vulnerable);
	ATF_TP_ADD_TC(tp, pwa_forms_storage);
	ATF_TP_ADD_TC(tp, pwa_underlay_scope);
	ATF_TP_ADD_TC(tp, pwa_boot_environments);
	ATF_TP_ADD_TC(tp, pwa_forms_system);
	ATF_TP_ADD_TC(tp, pwa_forms_mail);
	ATF_TP_ADD_TC(tp, pwa_mail_host_scope);
	ATF_TP_ADD_TC(tp, pwa_mail_relay_long_jail);
	ATF_TP_ADD_TC(tp, pwa_forms_bird);
	ATF_TP_ADD_TC(tp, pwa_forms_nacm);
	ATF_TP_ADD_TC(tp, pwa_forms_ca);
	ATF_TP_ADD_TC(tp, pwa_forms_sdwan);
	ATF_TP_ADD_TC(tp, pwa_forms_builder);
	ATF_TP_ADD_TC(tp, pwa_virtualization_inventory);
	ATF_TP_ADD_TC(tp, pwa_virtualization_roles);
	ATF_TP_ADD_TC(tp, pwa_virtualization_jobs);
	ATF_TP_ADD_TC(tp, pwa_virtualization_review_scope);
	ATF_TP_ADD_TC(tp, pwa_virtualization_host_identity);
	ATF_TP_ADD_TC(tp, pwa_builder_jail);
	ATF_TP_ADD_TC(tp, pwa_forms_jails);
	ATF_TP_ADD_TC(tp, pwa_forms_lanes);
	ATF_TP_ADD_TC(tp, pwa_yform_jail);
	ATF_TP_ADD_TC(tp, pwa_yform_sdwan);
	ATF_TP_ADD_TC(tp, pwa_jail_runs);
	ATF_TP_ADD_TC(tp, pwa_jail_base);
	ATF_TP_ADD_TC(tp, pwa_pkg_bootstrap);
	ATF_TP_ADD_TC(tp, pwa_pkg_bootstrap_installs);
	ATF_TP_ADD_TC(tp, pwa_security_tls_fwd6);
	ATF_TP_ADD_TC(tp, pwa_sdwan_fwd6_jail);
	ATF_TP_ADD_TC(tp, pwa_jail_pkg_chflags);
	return (atf_no_error());
}
