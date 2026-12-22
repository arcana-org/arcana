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
#define	REMEMBER	"{\"client\":\"deck\",\"remember_version\":1}"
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
	if (strcmp(atf_tc_get_ident(tc), "management") == 0 ||
	    strcmp(atf_tc_get_ident(tc), "remember") == 0)
		put("data/servers.json", "{\"servers\":[{\"id\":\"0123ac01\","
		    "\"name\":\"lab\",\"uri\":\"unix:/nonexistent/arcana.sock\"},"
		    "{\"id\":\"0123ac02\",\"tenant\":\"other\",\"name\":\"lab2\","
		    "\"uri\":\"unix:/nonexistent/other.sock\"}]}");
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
pair_begin(struct device *d, const char *request, const char *client,
    const char *token)
{
	struct resp	 r;
	const char	*secret, *code;
	char		 complete[40];

	if (token == NULL)
		http("POST", DEVICE "start", request, &r);
	else
		http_bearer("POST", DEVICE "start", token, request, &r);
	ATF_REQUIRE_EQ(200, r.status);
	secret = jstr(&r, "device_code");
	code = jstr(&r, "user_code");
	ATF_REQUIRE(secret != NULL && strlen(secret) == 64 &&
	    strspn(secret, "0123456789abcdef") == 64);
	ATF_REQUIRE(code != NULL && strlen(code) == 9 && code[4] == '-');
	strlcpy(d->code, code, sizeof(d->code));
	snprintf(d->body, sizeof(d->body), "{\"client\":\"%s\","
	    "\"device_code\":\"%s\"}", client, secret);
	if (strstr(request, "remember_version") != NULL)
		ATF_CHECK_STREQ("1", jstr(&r, "remember_version"));
	else
		ATF_CHECK(jstr(&r, "remember_version") == NULL);
	ATF_CHECK_STREQ("300", jstr(&r, "expires_in"));
	ATF_CHECK_STREQ("5", jstr(&r, "interval"));
	ATF_CHECK_STREQ("/pair", jstr(&r, "verification_uri"));
	snprintf(complete, sizeof(complete), "/pair?code=%s", d->code);
	ATF_CHECK_STREQ(complete, jstr(&r, "verification_uri_complete"));
	ATF_CHECK(strcasestr(r.head, "cache-control: no-store") != NULL);
	resp_free(&r);
}

static void
pair_device(struct device *d, const char *request, const char *client)
{

	pair_begin(d, request, client, NULL);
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
	const char	*base = strncmp(origin_hdr, "https:", 6) == 0 ?
	    "https://localhost:8443" : ORIGIN;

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
	snprintf(shown, sizeof(shown), "src=\"/pair.js\" data-origin=\"%s", base);
	ATF_CHECK(strstr(r.body, shown) != NULL);
	ATF_CHECK(strstr(r.body, "Scan QR code") != NULL);
	resp_free(&r);
	snprintf(path, sizeof(path), "/pair?compare=%s", d->code);
	http("GET", path, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, item) != NULL);
	if (strcmp(item, "Remember this Deck") == 0) {
		ATF_CHECK(strstr(r.body, "value=\"read\" selected") != NULL);
		ATF_CHECK(strstr(r.body, "value=\"0\" selected") != NULL);
		ATF_CHECK(strstr(r.body, "without further approval") != NULL);
	} else {
		ATF_CHECK(strstr(r.body, "name=\"scope\"") == NULL);
		ATF_CHECK(strstr(r.body, "name=\"days\"") == NULL);
	}
	if (strcmp(item, "Start one jail service") == 0) {
		ATF_CHECK(strstr(r.body, "<dd>lab</dd>") != NULL);
		ATF_CHECK(strstr(r.body, "<dd>0123ac01</dd>") != NULL);
		ATF_CHECK(strstr(r.body, "<dd>gw</dd>") != NULL);
		ATF_CHECK(strstr(r.body, "<dd>deckprobe</dd>") != NULL);
		ATF_CHECK(strstr(r.body, "Allows one Start") != NULL);
	}
	pair_no_camera(&r);
	snprintf(shown, sizeof(shown), "<dt>Console origin</dt><dd>%s", base);
	ATF_CHECK(strstr(r.body, shown) != NULL);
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
	/* The ordinary fixture is HTTP. Only legacy pairing may use it. */
	http("POST", DEVICE "start", REMEMBER, &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);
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

	snprintf(path, sizeof(path), "%s&scope=write&days=30", form);
	http_with("POST", "/pair", FORM, path, &r);
	EXPECT(&r, 400);
	resp_free(&r);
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
	ATF_CHECK(jstr(&r, "remember_version") == NULL);
	ATF_CHECK(jstr(&r, "remembered") == NULL);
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

PAIR_TC(remember, "Only the owner selects the Deck scope and fixed lifetime; "
    "discovery survives restart and revocation ends write sessions")
ATF_TC_BODY(remember, tc)
{
	static const char dry[] = FLEET "/host=0123ac01/arcana-jobs:dry-run";
	static const char preview[] = "{\"arcana-jobs:input\":{\"change\":["
	    "{\"service-action\":{\"jail\":\"gw\",\"service\":\"deckprobe\","
	    "\"action\":\"start\"}}]}}";
	static const char *const invalid[] = {
		"{\"client\":\"deck\",\"remember_version\":2}",
		"{\"client\":\"deck\",\"remember_version\":\"1\"}",
		"{\"client\":\"deck\",\"remember_version\":1,\"days\":30}",
		"{\"client\":\"deck\",\"remember_version\":1,\"scope\":\"write\"}"
	};
	static const char *const bad[] = {
		"", "&scope=write", "&days=7", "&scope=admin&days=1",
		"&scope=read&days=31", "&scope=read&scope=write&days=1",
		"&scope=write&days=0&days=1"
	};
	static const int days[] = { 0, 1, 7, 30 };
	struct device d[nitems(days)];
	char token[nitems(days)][70], id[nitems(days)][17];
	int64_t expires[nitems(days)];
	char form[160], body[200], path[160];
	char owner[sizeof(cookie)], login[sizeof(cookie)];
	int unavailable;
	struct resp r;
	const char *v, *scope;
	time_t before;

	pair_config(tc, false, "https://localhost:8443");
	pair_owner();
	for (size_t i = 0; i < nitems(invalid); i++) {
		http("POST", DEVICE "start", invalid[i], &r);
		ATF_REQUIRE_EQ(400, r.status);
		resp_free(&r);
	}
	pair_device(&d[0], REMEMBER, "deck");
	pair_review(&d[0], "Remember this Deck", "deny", form, sizeof(form));
	strlcat(form, "&days=30&scope=write", sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_poll(&d[0], "access_denied");
	/* Denied requests retain their slot until cancellation or expiry. */
	http("POST", DEVICE "cancel", d[0].body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	resp_free(&r);
	pair_poll(&d[0], "expired_token");
	for (size_t i = 0; i < nitems(days); i++) {
		pair_device(&d[i], REMEMBER, "deck");
		pair_review(&d[i], "Remember this Deck", "approve", form, sizeof(form));
		if (i == 0) {
			for (size_t j = 0; j < nitems(bad); j++) {
				snprintf(body, sizeof(body), "%s%s", form, bad[j]);
				http_with("POST", "/pair", FORM, body, &r);
				ATF_REQUIRE_EQ(400, r.status);
				resp_free(&r);
			}
		}
		scope = i % 2 ? "write" : "read";
		snprintf(body, sizeof(body), "%s&scope=%s&days=%d", form, scope, days[i]);
		http_with("POST", "/pair", FORM, body, &r);
		EXPECT(&r, 200);
		resp_free(&r);
	}
	pair_interval();
	before = time(NULL);
	for (size_t i = 0; i < nitems(days); i++) {
		int ttl = days[i] ? days[i] * 86400 : 8 * 3600;

		http("POST", DEVICE "poll", d[i].body, &r);
		ATF_REQUIRE_EQ(200, r.status);
		ATF_CHECK_STREQ("1", jstr(&r, "remember_version"));
		ATF_CHECK_STREQ(days[i] ? "true" : "false", jstr(&r, "remembered"));
		ATF_CHECK_STREQ(i % 2 ? "write" : "read", jstr(&r, "scope"));
		v = jstr(&r, "device_id");
		ATF_REQUIRE(v != NULL && strlen(v) == 16 &&
		    strspn(v, "0123456789abcdef") == 16);
		strlcpy(id[i], v, sizeof(id[i]));
		v = jstr(&r, "access_token");
		ATF_REQUIRE(v != NULL && strlen(v) == 69 &&
		    strncmp(v, i % 2 ? "arcw_" : "arcr_", 5) == 0);
		strlcpy(token[i], v, sizeof(token[i]));
		ATF_REQUIRE((v = jstr(&r, "expires_in")) != NULL);
		ATF_CHECK_EQ(atoi(v), ttl);
		ATF_REQUIRE((v = jstr(&r, "expires")) != NULL);
		expires[i] = atoll(v);
		ATF_CHECK(expires[i] >= before + ttl && expires[i] <= time(NULL) + ttl);
		resp_free(&r);
		pair_poll(&d[i], "expired_token");
	}
	console_stop();
	pair_spawn(tc);
	cookie[0] = '\0';
	for (size_t i = 0; i < nitems(days); i++) {
		http_bearer("GET", DEVICE "capabilities", token[i], NULL, &r);
		ATF_REQUIRE_EQ(200, r.status);
		ATF_CHECK_STREQ("1", jstr(&r, "remember_version"));
		ATF_CHECK_STREQ(id[i], jstr(&r, "device_id"));
		ATF_CHECK_STREQ(days[i] ? "true" : "false", jstr(&r, "remembered"));
		ATF_CHECK_STREQ(i % 2 ? "write" : "read", jstr(&r, "scope"));
		ATF_CHECK_STREQ(i % 2 ? "true" : "false", jstr(&r, "jobs_write"));
		ATF_CHECK_STREQ("true", jstr(&r, "fleet_read"));
		ATF_CHECK_STREQ("false", jstr(&r, "preview"));
		ATF_CHECK_STREQ("false", jstr(&r, "submit"));
		ATF_CHECK_STREQ("false", jstr(&r, "lookup"));
		ATF_REQUIRE((v = jstr(&r, "expires")) != NULL);
		ATF_CHECK_EQ(atoll(v), expires[i]);
		ATF_CHECK(strstr(r.body, token[i]) == NULL);
		resp_free(&r);
		http_bearer("GET", FLEET, token[i], NULL, &r);
		EXPECT(&r, 200);
		resp_free(&r);
		http_bearer("POST", DEVICE "preview", token[i], "{}", &r);
		ATF_CHECK_EQ(401, r.status);
		resp_free(&r);
	}
	http_bearer("POST", DEVICE "start", token[3],
	    "{\"client\":\"deck-management\",\"host\":\"0123ac01\","
	    "\"jail\":\"gw\",\"service\":\"deckprobe\",\"action\":\"start\"}", &r);
	ATF_CHECK_EQ(400, r.status);
	resp_free(&r);
	http("POST", "/api/auth/login/password", "{\"user\":\"owner\","
	    "\"password\":\"a synthetic test password\"}", &r);
	ATF_REQUIRE_EQ(200, r.status);
	resp_free(&r);
	/* The synthetic host has no agent. Only a writer may reach it. */
	http("POST", dry, preview, &r);
	ATF_REQUIRE_MSG(r.status == 502 || r.status == 503,
	    "unreachable fixture returned %d", r.status);
	unavailable = r.status;
	resp_free(&r);
	http_bearer("POST", dry, token[2], preview, &r);
	ATF_CHECK(r.status == 401 || r.status == 403);
	resp_free(&r);
	http_bearer("POST", dry, token[3], preview, &r);
	ATF_CHECK_EQ(unavailable, r.status);
	resp_free(&r);
	strlcpy(owner, cookie, sizeof(owner));
	http("GET", TOKENS, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK(strstr(r.body, "Remembered Arcana Deck") != NULL);
	ATF_CHECK(strstr(r.body, id[3]) != NULL && strstr(r.body, token[3]) == NULL);
	resp_free(&r);
	for (size_t i = 2; i < 4; i++) {
		cookie[0] = '\0';
		snprintf(body, sizeof(body), "{\"token\":\"%s\"}", token[i]);
		http("POST", "/api/auth/login/token", body, &r);
		ATF_REQUIRE_EQ(i == 3 ? 200 : 401, r.status);
		resp_free(&r);
	}
	strlcpy(login, cookie, sizeof(login));
	http("GET", FLEET, NULL, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	strlcpy(cookie, owner, sizeof(cookie));
	snprintf(path, sizeof(path), TOKENS "/token=%s", id[3]);
	http("DELETE", path, NULL, &r);
	EXPECT(&r, 204);
	resp_free(&r);
	strlcpy(cookie, login, sizeof(cookie));
	http("GET", FLEET, NULL, &r);
	ATF_CHECK_EQ(401, r.status);
	resp_free(&r);
	http_bearer("GET", DEVICE "capabilities", token[3], NULL, &r);
	ATF_CHECK_EQ(401, r.status);
	ATF_CHECK_STREQ("invalid_token", jstr(&r, "error"));
	resp_free(&r);
	http_bearer("GET", DEVICE "capabilities", token[1], NULL, &r);
	ATF_CHECK_EQ(200, r.status);
	resp_free(&r);
	explicit_bzero(token, sizeof(token));
}

PAIR_TC(remember_binding, "A remembered write grant fails closed on changed "
    "origin, owner identity, tenant or expiration")
ATF_TC_BODY(remember_binding, tc)
{
	static const char *const keys[] = {
		"paired-origin", "maker_id", "paired-tenant", "expires"
	};
	struct ucl_parser *parser;
	ucl_object_t *doc, *entry;
	struct resp r;
	struct device d;
	const char *v;
	unsigned char *json;
	char form[160], token[70];

	pair_config(tc, false, "https://localhost:8443");
	pair_owner();
	pair_device(&d, REMEMBER, "deck");
	pair_review(&d, "Remember this Deck", "approve", form, sizeof(form));
	strlcat(form, "&days=7&scope=write", sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_interval();
	http("POST", DEVICE "poll", d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_REQUIRE((v = jstr(&r, "access_token")) != NULL);
	strlcpy(token, v, sizeof(token));
	resp_free(&r);
	console_stop();
	ATF_REQUIRE(rename("data/tokens.json", "original.json") == 0);
	for (size_t i = 0; i < nitems(keys); i++) {
		ATF_REQUIRE((parser = ucl_parser_new(0)) != NULL);
		ATF_REQUIRE(ucl_parser_add_file(parser, "original.json"));
		doc = ucl_parser_get_object(parser);
		ucl_parser_free(parser);
		entry = (ucl_object_t *)(uintptr_t)ucl_array_find_index(
		    ucl_object_lookup(doc, "tokens"), 0);
		ATF_REQUIRE(entry != NULL);
		if (strcmp(keys[i], "expires") == 0) {
			time_t past = time(NULL) - 1;

			ATF_REQUIRE(ucl_object_replace_key(entry,
			    ucl_object_fromint(past - 7 * 86400), "created", 0, false));
			ATF_REQUIRE(ucl_object_replace_key(entry,
			    ucl_object_fromint(past), "expires", 0, false));
		} else
			ATF_REQUIRE(ucl_object_replace_key(entry,
			    ucl_object_fromstring("other"), keys[i], 0, false));
		json = ucl_object_emit(doc, UCL_EMIT_JSON_COMPACT);
		ATF_REQUIRE(json != NULL);
		ATF_CHECK(strstr((const char *)json, token) == NULL);
		put("data/tokens.json", (const char *)json);
		free(json);
		ucl_object_unref(doc);
		pair_spawn(tc);
		http_bearer("GET", DEVICE "capabilities", token, NULL, &r);
		ATF_CHECK_EQ(401, r.status);
		resp_free(&r);
		http_bearer("GET", FLEET, token, NULL, &r);
		ATF_CHECK_EQ(401, r.status);
		resp_free(&r);
		console_stop();
	}
	explicit_bzero(token, sizeof(token));
}

PAIR_TC(management, "A separate owner review binds a short-lived service "
    "grant to the original Deck with a fixed Start target")
ATF_TC_BODY(management, tc)
{
	static const char request[] = "{\"client\":\"deck-management\","
	    "\"host\":\"0123ac01\",\"jail\":\"gw\",\"service\":\"deckprobe\","
	    "\"action\":\"start\"}";
	struct device d;
	struct resp r;
	char form[160], parent[70], grant[70], path[160];
	const char *value;
	time_t before;

	pair_console(tc);
	pair_owner();
	http("POST", DEVICE "start", request, &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);
	pair_device(&d, "{\"client\":\"deck\"}", "deck");
	pair_review(&d, "Read-only access", "approve", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_interval();
	http("POST", DEVICE "poll", d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_REQUIRE((value = jstr(&r, "access_token")) != NULL);
	strlcpy(parent, value, sizeof(parent));
	resp_free(&r);
	http_bearer("GET", DEVICE "capabilities", parent, NULL, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_CHECK_STREQ("read", jstr(&r, "scope"));
	ATF_CHECK(jstr(&r, "jobs_write") == NULL);
	ATF_CHECK(jstr(&r, "remember_version") == NULL);
	ATF_CHECK_STREQ("false", jstr(&r, "submit"));
	resp_free(&r);
	http_bearer("POST", DEVICE "start", parent,
	    "{\"client\":\"deck-management\",\"host\":\"0123ac01\","
	    "\"jail\":\"gw\",\"service\":\"deckprobe\",\"action\":\"stop\"}", &r);
	ATF_REQUIRE_EQ(400, r.status);
	resp_free(&r);

	pair_begin(&d, "{\"client\":\"deck-management\",\"host\":\"0123ac02\","
	    "\"jail\":\"gw\",\"service\":\"deckprobe\",\"action\":\"start\"}",
	    "deck-management", parent);
	snprintf(path, sizeof(path), "/pair?compare=%s", d.code);
	http("GET", path, NULL, &r);
	ATF_REQUIRE_EQ(403, r.status);
	ATF_CHECK(strstr(r.body, "lab2") == NULL);
	resp_free(&r);
	http("POST", DEVICE "cancel", d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	resp_free(&r);
	pair_poll(&d, "expired_token");
	pair_begin(&d, request, "deck-management", parent);
	pair_review(&d, "Start one jail service", "deny", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	http_bearer("POST", DEVICE "poll", parent, d.body, &r);
	ATF_REQUIRE_EQ(400, r.status);
	ATF_CHECK_STREQ("access_denied", jstr(&r, "error"));
	resp_free(&r);
	before = time(NULL);
	pair_begin(&d, request, "deck-management", parent);
	pair_review(&d, "Start one jail service", "approve", form, sizeof(form));
	http_with("POST", "/pair", FORM, form, &r);
	EXPECT(&r, 200);
	resp_free(&r);
	pair_interval();
	pair_poll(&d, "access_denied");
	http_bearer("POST", DEVICE "poll", parent, d.body, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_REQUIRE((value = jstr(&r, "access_token")) != NULL &&
	    strncmp(value, "arcm_", 5) == 0 && strlen(value) == 69);
	strlcpy(grant, value, sizeof(grant));
	ATF_REQUIRE(jstr(&r, "expires") != NULL);
	ATF_CHECK(atoll(jstr(&r, "expires")) >= before + 300);
	ATF_CHECK(atoll(jstr(&r, "expires")) <= time(NULL) + 300);
	resp_free(&r);
	pair_poll(&d, "expired_token");
	http_bearer("GET", DEVICE "capabilities", grant, NULL, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_CHECK_STREQ("service-start", jstr(&r, "scope"));
	ATF_CHECK_STREQ("", jstr(&r, "tenant"));
	ATF_CHECK_STREQ("0123ac01", jstr(&r, "host"));
	ATF_CHECK_STREQ("gw", jstr(&r, "jail"));
	ATF_CHECK_STREQ("deckprobe", jstr(&r, "service"));
	ATF_CHECK_STREQ("start", jstr(&r, "action"));
	ATF_CHECK_STREQ("false", jstr(&r, "fleet_read"));
	ATF_CHECK_STREQ("true", jstr(&r, "preview"));
	ATF_CHECK_STREQ("false", jstr(&r, "submit"));
	ATF_CHECK(strstr(r.body, grant) == NULL);
	ATF_CHECK_STREQ("true", jstr(&r, "lookup"));
	resp_free(&r);
	static const char *const ops[] = { "preview", "submit", "lookup" };
	static const char id[] =
	    "{\"submission_id\":\"0123456789abcdef0123456789abcdef\"}";

	for (size_t i = 0; i < nitems(ops); i++) {
		snprintf(path, sizeof(path), DEVICE "%s", ops[i]);
		http_bearer("POST", path, parent, id, &r);
		ATF_CHECK_EQ(401, r.status);
		resp_free(&r);
		http_bearer("POST", path, grant, "{\"host\":\"0123ac02\"}", &r);
		ATF_CHECK_EQ(400, r.status);
		resp_free(&r);
	}
	http_bearer("POST", DEVICE "submit", grant, id, &r);
	ATF_CHECK_EQ(409, r.status);
	resp_free(&r);
	http_bearer("POST", DEVICE "preview", grant, id, &r);
	ATF_CHECK_EQ(503, r.status);
	ATF_CHECK_STREQ("temporarily_unavailable", jstr(&r, "error"));
	resp_free(&r);
	http_bearer("POST", DEVICE "preview", grant, id, &r);
	ATF_CHECK_EQ(409, r.status);
	resp_free(&r);
	for (size_t i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), FLEET "/host=0123ac01/"
		    "arcana-jobs:%s", i == 0 ? "dry-run" : "submit");
		http_bearer("POST", path, grant, "{}", &r);
		ATF_CHECK(r.status == 401 || r.status == 403);
		resp_free(&r);
		http_bearer("POST", path, parent, "{}", &r);
		ATF_CHECK(r.status == 401 || r.status == 403);
		resp_free(&r);
	}
	http_bearer("GET", FLEET, grant, NULL, &r);
	ATF_CHECK(r.status == 401 || r.status == 403);
	resp_free(&r);
	http_bearer("GET", DEVICE "capabilities", parent, NULL, &r);
	ATF_REQUIRE_EQ(200, r.status);
	ATF_CHECK_STREQ("read", jstr(&r, "scope"));
	resp_free(&r);
	http("GET", TOKENS, NULL, &r);
	EXPECT(&r, 200);
	value = jstr(&r, "arcana-console:tokens.token.0.id");
	ATF_REQUIRE(value != NULL);
	snprintf(path, sizeof(path), TOKENS "/token=%s", value);
	resp_free(&r);
	http("DELETE", path, NULL, &r);
	EXPECT(&r, 204);
	resp_free(&r);
	http_bearer("GET", DEVICE "capabilities", grant, NULL, &r);
	ATF_REQUIRE_EQ(401, r.status);
	resp_free(&r);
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
	static const char *const verbs[] = { "start", "poll", "cancel",
	    "preview", "submit", "lookup" };
	static const char *const clients[] = {
		REMEMBER,
		"{\"client\":\"deck-management\"}",
		"{\"client\":\"deck\"}",
		("{\"client\":\"agent\",\"name\":\"test\",\"host\":\"192.0.2.17\","
		    "\"port\":4311}"),
	};
	struct resp	 r;
	char		 path[40];

#ifndef ARCANA_CLUSTER
	atf_tc_skip("console build has no cluster support");
#endif
	pair_config(tc, true, ORIGIN);
	http("GET", DEVICE "capabilities", NULL, &r);
	ATF_REQUIRE_EQ(404, r.status);
	resp_free(&r);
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
	ATF_TP_ADD_TC(tp, remember);
	ATF_TP_ADD_TC(tp, remember_binding);
	ATF_TP_ADD_TC(tp, management);
	ATF_TP_ADD_TC(tp, limits);
	ATF_TP_ADD_TC(tp, agent);
	ATF_TP_ADD_TC(tp, browser_restart);
	ATF_TP_ADD_TC(tp, cluster);
	return (atf_no_error());
}
