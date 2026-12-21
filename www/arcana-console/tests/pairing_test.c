/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "harness.h"

#define	DEVICE	"/api/auth/device/"
#define	FORM	"Content-Type: application/x-www-form-urlencoded\r\n"
#define	TOKENS	"/restconf/data/arcana-console:tokens"
#define	FLEET	"/restconf/data/arcana-fleet:fleet"

struct device {
	char	code[10];
	char	body[160];
};

static void
pair_spawn(const atf_tc_t *tc)
{
	const char	*bin;
	char		*argv[4], *program;
	FILE		*fp;
	pid_t		 pid;

	bin = locate(tc, "../arcana-console", "arcana-console",
	    "/usr/local/sbin/arcana-console");
	ATF_REQUIRE((program = strdup(bin)) != NULL);
	argv[0] = program;
	argv[1] = __DECONST(char *, "-c");
	argv[2] = __DECONST(char *, "web.conf");
	argv[3] = NULL;
	pid = spawn_server(argv, "console.out");
	ATF_REQUIRE((fp = fopen("console.pid", "w")) != NULL);
	fprintf(fp, "%d\n", (int)pid);
	fclose(fp);
	free(program);
	wait_for("k.sock");
}

static void
pair_config(const atf_tc_t *tc, bool clustered, const char *origin)
{
	char		cwd[MAXPATHLEN], conf[5 * MAXPATHLEN];

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE(mkdir("data", 0700) == 0);
	ATF_REQUIRE(mkdir("www", 0700) == 0);
	snprintf(conf, sizeof(conf), "server { listen = [ \"unix:%s/k.sock\" ]; "
	    "root = \"%s/www\"; }\n"
	    "origin = \"%s\"; rp_id = \"" RP_ID "\";\n"
	    "datadir = \"%s/data\"; cookie_secure = false;\n"
	    "password_full = true; local_agent = \"\"; update_check = false;\n",
	    cwd, cwd, origin, cwd);
	if (clustered) {
		size_t n = strlen(conf);

		snprintf(conf + n, sizeof(conf) - n,
		    "cluster { self = \"a\"; listen = \"unix:%s/cl.sock\"; "
		    "nodes { a { uri = \"unix:%s/cl.sock\"; } } }\n", cwd, cwd);
	}
	put("web.conf", conf);
	pair_spawn(tc);
	if (!clustered)
		wait_for("data/setup-token");
	send_xjg = true;
	origin_hdr = origin;
}

static void
pair_console(const atf_tc_t *tc)
{

	pair_config(tc, false, ORIGIN);
}

static void
pair_owner(void)
{
	struct resp	 r;
	FILE		*fp;
	char		 setup[128], body[320];

	ATF_REQUIRE((fp = fopen("data/setup-token", "r")) != NULL);
	ATF_REQUIRE(fgets(setup, sizeof(setup), fp) != NULL);
	fclose(fp);
	setup[strcspn(setup, "\n")] = '\0';
	snprintf(body, sizeof(body), "{\"setup_token\":\"%s\",\"user\":\"owner\","
	    "\"password\":\"a synthetic test password\"}", setup);
	http("POST", "/api/auth/setup/password", body, &r);
	explicit_bzero(body, sizeof(body));
	explicit_bzero(setup, sizeof(setup));
	ATF_REQUIRE_EQ(200, r.status);
	ATF_REQUIRE(cookie[0] != '\0');
	resp_free(&r);
}

static void
pair_device(struct device *d, const char *request, const char *client)
{
	struct resp	 r;
	const char	*secret, *code;
	char		 complete[40];

	http("POST", DEVICE "start", request, &r);
	ATF_REQUIRE_EQ(200, r.status);
	secret = jstr(&r, "device_code");
	code = jstr(&r, "user_code");
	ATF_REQUIRE(secret != NULL && strlen(secret) == 64 &&
	    strspn(secret, "0123456789abcdef") == 64);
	ATF_REQUIRE(code != NULL && strlen(code) == 9 && code[4] == '-');
	strlcpy(d->code, code, sizeof(d->code));
	snprintf(d->body, sizeof(d->body), "{\"client\":\"%s\","
	    "\"device_code\":\"%s\"}", client, secret);
	ATF_CHECK_STREQ("300", jstr(&r, "expires_in"));
	ATF_CHECK_STREQ("5", jstr(&r, "interval"));
	ATF_CHECK_STREQ("/pair", jstr(&r, "verification_uri"));
	snprintf(complete, sizeof(complete), "/pair?code=%s", d->code);
	ATF_CHECK_STREQ(complete, jstr(&r, "verification_uri_complete"));
	ATF_CHECK(strcasestr(r.head, "cache-control: no-store") != NULL);
	resp_free(&r);
}

static void
pair_poll(const struct device *d, const char *error)
{
	struct resp	r;

	http("POST", DEVICE "poll", d->body, &r);
	ATF_REQUIRE_EQ(400, r.status);
	ATF_CHECK_STREQ(error, jstr(&r, "error"));
	resp_free(&r);
}

/* Only the signed-in owner's entry form may use the camera. */
static void
pair_no_camera(const struct resp *r)
{

	ATF_CHECK(strcasestr(r->head, "camera=()") != NULL);
	ATF_CHECK(strcasestr(r->head, "camera=(self)") == NULL);
	ATF_CHECK(strstr(r->body, "/pair.js") == NULL);
	ATF_CHECK(strstr(r->body, "<video") == NULL);
}

static void
pair_review(const struct device *d, const char *item, const char *choice,
    char *out, size_t cap)
{
	struct resp	 r;
	const char	*nonce;
	char		 path[40], shown[80];

	snprintf(path, sizeof(path), "/pair?code=%s", d->code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, d->code) != NULL);
	ATF_CHECK(strstr(r.body, "name=\"review\"") == NULL);
	ATF_CHECK(strcasestr(r.head, "referrer-policy: no-referrer") != NULL);
	ATF_CHECK(strcasestr(r.head, "camera=(self)") != NULL);
	ATF_CHECK(strcasestr(r.head, "camera=()") == NULL);
	ATF_CHECK(strcasestr(r.head, "microphone=()") != NULL);
	ATF_CHECK(strcasestr(r.head, "script-src 'self'") != NULL);
	ATF_CHECK(strstr(r.body, "src=\"/pair.js\" data-origin=\"" ORIGIN) != NULL);
	ATF_CHECK(strstr(r.body, "Scan QR code") != NULL);
	resp_free(&r);
	snprintf(path, sizeof(path), "/pair?compare=%s", d->code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, item) != NULL);
	pair_no_camera(&r);
	ATF_CHECK(strstr(r.body, "<dt>Console origin</dt><dd>" ORIGIN) != NULL);
	snprintf(shown, sizeof(shown),
	    "<dt>Short code to compare</dt><dd><strong>%s</strong></dd>",
	    d->code);
	ATF_CHECK(strstr(r.body, shown) != NULL);
	nonce = strstr(r.body, "name=\"review\" value=\"");
	ATF_REQUIRE(nonce != NULL);
	nonce += strlen("name=\"review\" value=\"");
	ATF_REQUIRE(strspn(nonce, "0123456789abcdef") == 64);
	snprintf(out, cap, "code=%s&review=%.64s&decision=%s", d->code, nonce,
	    choice);
	resp_free(&r);
}

/* The server advertises five seconds between device polls. */
static void
pair_interval(void)
{
	struct timespec	 delay = { .tv_sec = 5, .tv_nsec = 100000000 };

	ATF_REQUIRE(nanosleep(&delay, NULL) == 0);
}

#define	PAIR_TC(name, description)					\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", description);			\
	atf_tc_set_md_var(tc, "timeout", "60");				\
}									\
ATF_TC_CLEANUP(name, tc)							\
{									\
	stop();								\
}

PAIR_TC(deck, "Browser-approved Deck grants are read-only, revocable and "
    "redeemed only once, and never approved by an untrusted origin")
ATF_TC_BODY(deck, tc)
{
	struct device		 d;
	struct resp		 r;
	struct ucl_parser	*parser;
	ucl_object_t		*disk, *stored;
	const ucl_object_t	*list, *row;
	const char		*id, *value;
	unsigned char		*expired;
	char			 form[160], path[160], token[70];
	int64_t			 expires;
	time_t			 now;

	pair_console(tc);
	http("GET", "/pair", NULL, &r);
	EXPECT(&r, 401);
	ATF_CHECK(strstr(r.body, "Sign in to Arcana") != NULL);
	pair_no_camera(&r);
	resp_free(&r);
	http("POST", DEVICE "start", "{\"client\":\"deck\",\"scope\":\"write\"}",
	    &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);
	http("POST", DEVICE "start", "{\"client\":\"agent\",\"client\":\"deck\"}",
	    &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);

	pair_device(&d, "{\"client\":\"deck\"}", "deck");
	pair_interval();
	pair_poll(&d, "authorization_pending");
	pair_owner();
	pair_review(&d, "Read-only access", "approve", form, sizeof(form));

	send_xjg = false;
	origin_hdr = "https://other.invalid";
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 403);
	resp_free(&r);
	origin_hdr = ORIGIN;
	snprintf(path, sizeof(path), "code=%s&decision=approve", d.code);
	http_with("POST", "/pair", FORM, path, &r);
	EXPECT(&r, 400);
	resp_free(&r);
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, "Pairing approved") != NULL);
	resp_free(&r);
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 400);
	resp_free(&r);

	pair_interval();
	http("POST", DEVICE "poll", d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_CHECK_STREQ("deck", jstr(&r, "client"));
	ATF_CHECK_STREQ("Bearer", jstr(&r, "token_type"));
	ATF_CHECK_STREQ("read", jstr(&r, "scope"));
	value = jstr(&r, "access_token");
	ATF_REQUIRE(value != NULL && strncmp(value, "arcr_", 5) == 0 &&
	    strlen(value) == 69);
	strlcpy(token, value, sizeof(token));
	resp_free(&r);
	pair_poll(&d, "expired_token");
	parser = ucl_parser_new(0);
	ATF_REQUIRE(parser != NULL);
	ATF_REQUIRE(ucl_parser_add_file(parser, "data/tokens.json"));
	disk = ucl_parser_get_object(parser);
	ucl_parser_free(parser);
	stored = (ucl_object_t *)(uintptr_t)ucl_array_find_index(
	    ucl_object_lookup(disk, "tokens"), 0);
	ATF_REQUIRE(stored != NULL);
	now = time(NULL);
	expires = ucl_object_toint(ucl_object_lookup(stored, "expires"));
	ATF_CHECK(expires > now && expires <= now + 8 * 3600);
	ATF_CHECK_STREQ("", ucl_object_tostring(ucl_object_lookup(stored,
	    "paired-tenant")));
	ATF_CHECK(strlen(ucl_object_tostring(ucl_object_lookup(stored,
	    "hash"))) == 64);

	http_bearer("GET", FLEET, token, NULL, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	http_bearer("POST", TOKENS "/create", token, "{}", &r);
	ATF_CHECK(r.status == 401 || r.status == 403);
	resp_free(&r);
	http_bearer("GET", "/pair", token, NULL, &r);
	EXPECT(&r, 401);
	pair_no_camera(&r);
	resp_free(&r);
	http("GET", TOKENS, NULL, &r);
	EXPECT(&r, 200);
	list = ucl_object_lookup(ucl_object_lookup(r.json, "arcana-console:tokens"),
	    "token");
	row = ucl_array_find_index(list, 0);
	id = ucl_object_tostring(ucl_object_lookup(row, "id"));
	ATF_REQUIRE(id != NULL);
	ATF_CHECK_STREQ("Paired Arcana Deck", ucl_object_tostring(
	    ucl_object_lookup(row, "name")));
	ATF_CHECK(strstr(r.body, token) == NULL);
	snprintf(path, sizeof(path), TOKENS "/token=%s", id);
	resp_free(&r);
	http("DELETE", path, NULL, &r);
	EXPECT(&r, 204);
	resp_free(&r);
	http_bearer("GET", FLEET, token, NULL, &r);
	ATF_CHECK(r.status == 401 || r.status == 403);
	resp_free(&r);

	/* Install the same test fixture with its persisted expiry past. */
	ATF_REQUIRE(ucl_object_replace_key(stored, ucl_object_fromint(now - 1),
	    "expires", 0, false));
	expired = ucl_object_emit(disk, UCL_EMIT_JSON_COMPACT);
	ATF_REQUIRE(expired != NULL);
	ATF_CHECK(strstr((const char *)expired, token) == NULL);
	put("data/expired.json", (const char *)expired);
	ATF_REQUIRE(rename("data/expired.json", "data/tokens.json") == 0);
	free(expired);
	ucl_object_unref(disk);
	http_bearer("GET", FLEET, token, NULL, &r);
	ATF_CHECK(r.status == 401 || r.status == 403);
	resp_free(&r);
	explicit_bzero(token, sizeof(token));
	explicit_bzero(d.body, sizeof(d.body));
}

PAIR_TC(limits, "Invalid, denied, cancelled and throttled requests remain "
    "separate and multiple begins cannot displace a pending pairing")
ATF_TC_BODY(limits, tc)
{
	struct device	 d[4];
	struct resp	 r;
	char		 form[160], oversized[2049 + 1];

	pair_console(tc);
	memset(oversized, 'x', sizeof(oversized) - 1);
	oversized[sizeof(oversized) - 1] = '\0';
	http("POST", DEVICE "start", oversized, &r);
	ATF_REQUIRE_EQ(413, r.status);
	resp_free(&r);
	http("POST", DEVICE "poll", "{\"client\":\"deck\"}", &r);
	ATF_REQUIRE_EQ(400, r.status);
	ATF_CHECK_STREQ("invalid_request", jstr(&r, "error"));
	resp_free(&r);
	for (size_t i = 0; i < nitems(d); i++)
		pair_device(&d[i], "{\"client\":\"deck\"}", "deck");
	ATF_CHECK(strcmp(d[0].code, d[1].code) != 0);
	http("POST", DEVICE "start", "{\"client\":\"deck\"}", &r);
	ATF_REQUIRE_EQ(429, r.status);
	resp_free(&r);
	pair_poll(&d[0], "slow_down");
	pair_owner();
	pair_review(&d[0], "Arcana Deck", "deny", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_poll(&d[0], "access_denied");
	for (size_t i = 0; i < 2; i++) {
		http("POST", DEVICE "cancel", d[1].body, &r);
		ATF_REQUIRE_EQ(200, r.status);
		resp_free(&r);
	}
	pair_poll(&d[1], "expired_token");

	pair_review(&d[2], "Arcana Deck", "approve", form, sizeof(form));
	http("POST", "/api/auth/logout", NULL, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	cookie[0] = '\0';
	http("POST", "/api/auth/login/password", "{\"user\":\"owner\","
	    "\"password\":\"a synthetic test password\"}", &r);
	ATF_REQUIRE_EQ(200, r.status);
	resp_free(&r);
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 400);
	resp_free(&r);
	pair_review(&d[2], "Arcana Deck", "approve", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	http("POST", "/api/auth/logout", NULL, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_interval();
	pair_poll(&d[2], "access_denied");
	pair_poll(&d[2], "expired_token");
}

PAIR_TC(agent, "A host's exact CA enrollment scope is reviewed independently "
    "and cannot be redeemed as Deck access")
ATF_TC_BODY(agent, tc)
{
	struct device	 d;
	struct resp	 r;
	char		 wrong[160], form[160], path[40];
	const char	*value;

	/* Exercise HTML escaping of both the origin and the requested name. */
	pair_config(tc, false, ORIGIN "/<&>");
	http("POST", DEVICE "start", "{\"client\":\"agent\",\"name\":\"test\","
	    "\"host\":\"bad/path\",\"port\":4310}", &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);
	pair_device(&d, "{\"client\":\"agent\",\"name\":\"scope<&>\","
	    "\"host\":\"192.0.2.17\",\"port\":4311}", "agent");
	pair_owner();
	http("GET", "/pair", NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, "data-origin=\"" ORIGIN
	    "/&lt;&amp;&gt;\"") != NULL);
	resp_free(&r);
	snprintf(path, sizeof(path), "/pair?compare=%s", d.code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, "<dt>Console origin</dt><dd>" ORIGIN
	    "/&lt;&amp;&gt;</dd>") != NULL);
	ATF_CHECK(strstr(r.body, "scope&lt;&amp;&gt;") != NULL);
	ATF_CHECK(strstr(r.body, "192.0.2.17") != NULL);
	ATF_CHECK(strstr(r.body, "4311") != NULL);
	resp_free(&r);
	pair_review(&d, "One-time CA enrollment", "approve", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	value = strstr(d.body, ",");
	ATF_REQUIRE(value != NULL);
	snprintf(wrong, sizeof(wrong), "{\"client\":\"deck\"%s", value);
	http("POST", DEVICE "poll", wrong, &r);
	ATF_REQUIRE_EQ(400, r.status);
	ATF_CHECK_STREQ("expired_token", jstr(&r, "error"));
	resp_free(&r);
	pair_interval();
	http("POST", DEVICE "poll", d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_CHECK_STREQ("agent", jstr(&r, "client"));
	value = jstr(&r, "enrol_token");
	ATF_CHECK(value != NULL && strncmp(value, "arce1_", 6) == 0);
	ATF_CHECK(jstr(&r, "access_token") == NULL);
	resp_free(&r);
	pair_poll(&d, "expired_token");
	ATF_CHECK(access("data/tokens.json", F_OK) == -1);
}

PAIR_TC(browser_restart, "A signed-out browser preserves only the short code "
    "for manual comparison, and console restart retires pending and approved requests")
ATF_TC_BODY(browser_restart, tc)
{
	struct device	 pending, approved;
	struct resp	 r;
	char		 form[160], path[40], link[64];

	pair_console(tc);
	pair_device(&pending, "{\"client\":\"deck\"}", "deck");
	pair_device(&approved, "{\"client\":\"deck\"}", "deck");

	snprintf(path, sizeof(path), "/pair?code=%s", approved.code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 401);
	ATF_CHECK(strstr(r.body, "target=\"_blank\"") != NULL);
	snprintf(link, sizeof(link), "href=\"%s\">Continue after signing in",
	    path);
	ATF_CHECK(strstr(r.body, link) != NULL);
	ATF_CHECK(strstr(r.body, "name=\"review\"") == NULL);
	ATF_CHECK(strstr(r.body, "Requested access") == NULL);
	resp_free(&r);

	snprintf(path, sizeof(path), "/pair?compare=%s", approved.code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 401);
	ATF_CHECK(strstr(r.body, link) != NULL);
	ATF_CHECK(strstr(r.body, "name=\"review\"") == NULL);
	resp_free(&r);

	pair_owner();
	pair_review(&approved, "Read-only access", "approve", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	console_stop();
	pair_spawn(tc);
	pair_poll(&approved, "expired_token");
	pair_poll(&pending, "expired_token");
	ATF_CHECK(access("data/tokens.json", F_OK) == -1);
}

PAIR_TC(cluster, "A configured cluster refuses both device clients before "
    "allocating a challenge")
ATF_TC_BODY(cluster, tc)
{
	static const char *const verbs[] = { "start", "poll", "cancel" };
	static const char *const clients[] = {
		"{\"client\":\"deck\"}",
		"{\"client\":\"agent\",\"name\":\"test\",\"host\":\"192.0.2.17\","
		    "\"port\":4311}",
	};
	struct resp	 r;
	char		 path[40];

#ifndef ARCANA_CLUSTER
	atf_tc_skip("console build has no cluster support");
#endif
	pair_config(tc, true, ORIGIN);
	for (size_t i = 0; i < nitems(verbs); i++) {
		snprintf(path, sizeof(path), DEVICE "%s", verbs[i]);
		for (size_t j = 0; j < nitems(clients); j++) {
			http("POST", path, clients[j], &r);
			ATF_REQUIRE_EQ(404, r.status);
			ATF_CHECK_STREQ("unsupported", jstr(&r, "error"));
			ATF_CHECK(jstr(&r, "device_code") == NULL);
			resp_free(&r);
		}
	}
	http("GET", "/pair", NULL, &r);
	EXPECT(&r, 404);
	pair_no_camera(&r);
	ATF_CHECK(strstr(r.body, "unavailable on a clustered console") != NULL);
	resp_free(&r);
	ATF_CHECK(access("data/tokens.json", F_OK) == -1);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, deck);
	ATF_TP_ADD_TC(tp, limits);
	ATF_TP_ADD_TC(tp, agent);
	ATF_TP_ADD_TC(tp, browser_restart);
	ATF_TP_ADD_TC(tp, cluster);
	return (atf_no_error());
}
