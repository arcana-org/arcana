/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * A device asks on this console and an owner approves in a browser.
 * Pending requests belong to the HTTP loop and do not outlive its process.
 * Management grants stay on this loop too, separate from API tokens.
 */

#include <sys/param.h>

#include <openssl/evp.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <errno.h>
#include "console.h"
#include "yqueue.h"
#include "ymodel.h"

#define	PAIR_URI	"/pair"
#define	PAIR_TTL	300
#define	PAIR_INTERVAL	5
#define	PAIR_MAX_POLL	30
#define	PAIR_MAX	64
#define	PAIR_PEER_MAX	4
#define	PAIR_STARTS	8
#define	PAIR_WINDOW	60
#define	PAIR_HASH_SIZE	32
#define	PAIR_SECRET_SIZE	65
#define	PAIR_CODE_SIZE	10

enum pair_client { PAIR_NONE, PAIR_DECK, PAIR_AGENT, PAIR_MANAGE, PAIR_GRANT };
enum pair_status { PAIR_PENDING, PAIR_APPROVED, PAIR_DENIED };

struct deck_review {
	char id[33];
	char code[33];
	uint64_t generation;
	uint32_t jid;
	int64_t expires;
};

struct pairing {
	struct deck_access deck;
	struct deck_review start;
	uint8_t endpoint[PAIR_HASH_SIZE];
	enum pair_client	client;
	enum pair_status	status;
	time_t			expires;
	time_t			next_poll;
	int			interval;
	uint8_t			device_hash[PAIR_HASH_SIZE];
	char			parent[17];
	char			owner[USER_ID_LEN];
	char			jail[65];
	char			service[65];
	int64_t			until;
	char			code[PAIR_CODE_SIZE];
	char			peer[80];
	char			name[65];
	char			host[254];
	int64_t			port;
	uint8_t			review_hash[PAIR_HASH_SIZE];
	struct sbind		browser;
	bool			reviewed;
	char			tenant[USER_NAME_LEN];
};

struct pair_rate {
	char	peer[80];
	time_t	until;
	size_t	starts;
};

struct pair_issue {
	struct task	 task;
	struct principal owner;
	struct deck_access deck;
	char		 tenant[USER_NAME_LEN];
	time_t		 deadline;
	ucl_object_t	*output;
};

static struct pairing	pairings[PAIR_MAX];
static struct pair_rate	rates[PAIR_MAX];
static struct pair_rate	starts;
static const char	alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

static void
pair_put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, false);
}

static int
pair_error(struct http_request *req, int status, const char *error)
{
	ucl_object_t	*o;

	o = ucl_object_typed_new(UCL_OBJECT);
	pair_put(o, "error", ucl_object_fromstring(error));
	return (reply_json(req, status, o));
}

static time_t
pair_now(void)
{
	struct timespec now;

	return (clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? now.tv_sec : -1);
}

static void
pair_sweep(time_t now)
{
	struct pairing	*p;

	for (size_t i = 0; i < nitems(pairings); i++) {
		p = &pairings[i];
		if (p->client != PAIR_NONE && now >= p->expires)
			explicit_bzero(p, sizeof(*p));
	}
}

static bool
pair_hash(const char *s, uint8_t *hash)
{

	return (EVP_Digest(s, PAIR_SECRET_SIZE - 1, hash, NULL,
	    EVP_sha256(), NULL) == 1);
}

static bool
pair_secret(char *secret, uint8_t *hash)
{
	static const char digits[] = "0123456789abcdef";
	uint8_t	raw[PAIR_HASH_SIZE];

	arc4random_buf(raw, sizeof(raw));
	for (size_t i = 0; i < nitems(raw); i++) {
		secret[2 * i] = digits[raw[i] >> 4];
		secret[2 * i + 1] = digits[raw[i] & 15];
	}
	explicit_bzero(raw, sizeof(raw));
	secret[PAIR_SECRET_SIZE - 1] = '\0';
	return (pair_hash(secret, hash));
}

static bool
pair_hex(const char *s)
{

	return (s != NULL && strlen(s) == PAIR_SECRET_SIZE - 1 &&
	    strspn(s, "0123456789abcdef") == PAIR_SECRET_SIZE - 1);
}

static struct pairing *
pair_by_code(const char *code)
{
	struct pairing	*p;

	for (size_t i = 0; i < nitems(pairings); i++) {
		p = &pairings[i];
		if (p->client != PAIR_NONE && strcmp(p->code, code) == 0)
			return (p);
	}
	return (NULL);
}

static struct pairing *
pair_by_secret(enum pair_client client, const char *s)
{
	struct pairing	*p;
	uint8_t	hash[PAIR_HASH_SIZE];

	if (!pair_hash(s, hash))
		return (NULL);
	for (size_t i = 0; i < nitems(pairings); i++) {
		p = &pairings[i];
		if (p->client == client && timingsafe_bcmp(p->device_hash,
		    hash, sizeof(hash)) == 0)
			return (p);
	}
	return (NULL);
}

static bool
pair_code(const char *s, char *code)
{
	size_t	i, n;
	char	c;

	if (s == NULL)
		return (false);
	n = strlen(s);
	if (n != PAIR_CODE_SIZE - 1 && n != PAIR_CODE_SIZE - 2)
		return (false);
	for (i = 0; i < PAIR_CODE_SIZE - 1; i++) {
		if (i == 4) {
			if (n == PAIR_CODE_SIZE - 1 && *s++ != '-')
				return (false);
			code[i] = '-';
			continue;
		}
		c = *s++;
		if (c >= 'a' && c <= 'z')
			c -= 'a' - 'A';
		if (c == '\0' || strchr(alphabet, c) == NULL)
			return (false);
		code[i] = c;
	}
	code[i] = '\0';
	return (true);
}

static struct pairing *
pair_slot(const char *peer, time_t now)
{
	struct pairing		*slot = NULL;
	struct pair_rate	*rate = NULL, *old = NULL;
	size_t			 active = 0;

	for (size_t i = 0; i < nitems(pairings); i++) {
		if (pairings[i].client == PAIR_NONE)
			slot = &pairings[i];
		else if (strcmp(pairings[i].peer, peer) == 0)
			active++;
	}
	if (slot == NULL || active >= PAIR_PEER_MAX)
		return (NULL);
	if (now >= starts.until) {
		starts.until = now + PAIR_WINDOW;
		starts.starts = 0;
	}
	if (starts.starts >= PAIR_MAX)
		return (NULL);
	for (size_t i = 0; i < nitems(rates); i++) {
		if (now >= rates[i].until)
			old = &rates[i];
		else if (strcmp(rates[i].peer, peer) == 0)
			rate = &rates[i];
	}
	if (rate == NULL && (rate = old) != NULL) {
		strlcpy(rate->peer, peer, sizeof(rate->peer));
		rate->until = now + PAIR_WINDOW;
		rate->starts = 0;
	}
	if (rate == NULL || rate->starts >= PAIR_STARTS)
		return (NULL);
	rate->starts++;
	starts.starts++;
	return (slot);
}

/* This API has small typed objects and rejects extra fields, duplicates,
 * embedded NUL bytes and implicit casts. */
static ucl_object_t *
pair_input(struct http_request *req)
{
	struct ucl_parser	*p;
	ucl_object_t		*o = NULL;
	char			 buf[DEVICE_PAIR_BODY_MAX];
	const char		*type;
	size_t			 len;

	if (req->http_body == NULL || (len = req->http_body->length) == 0 ||
	    len > sizeof(buf) || !http_request_header(req, "content-type",
	    &type) || (strcasecmp(type, "application/json") != 0 &&
	    strncasecmp(type, "application/json;", 17) != 0))
		return (NULL);
	if (http_body_read(req, buf, len) != (ssize_t)len)
		return (NULL);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	if (p != NULL && memchr(buf, '\0', len) == NULL &&
	    ucl_parser_add_chunk_full(p, (const uint8_t *)buf, len, 0,
	    UCL_DUPLICATE_ERROR, UCL_PARSE_UCL))
		o = ucl_parser_get_object(p);
	if (p != NULL)
		ucl_parser_free(p);
	explicit_bzero(buf, len);
	explicit_bzero(req->http_body->data, len);
	if (o != NULL && ucl_object_type(o) != UCL_OBJECT) {
		ucl_object_unref(o);
		o = NULL;
	}
	return (o);
}

static const char *
pair_string(const ucl_object_t *o, const char *key)
{
	const ucl_object_t	*v;
	const char		*s;
	size_t			 len;

	v = ucl_object_lookup(o, key);
	if (v == NULL || ucl_object_type(v) != UCL_STRING)
		return (NULL);
	s = ucl_object_tolstring(v, &len);
	if (s == NULL || memchr(s, '\0', len) != NULL)
		return (NULL);
	return (s);
}

static enum pair_client
pair_client(const ucl_object_t *o)
{
	const char	*s;

	s = pair_string(o, "client");
	if (s != NULL && strcmp(s, "deck") == 0)
		return (PAIR_DECK);
	if (s != NULL && strcmp(s, "deck-management") == 0)
		return (PAIR_MANAGE);
	if (s != NULL && strcmp(s, "agent") == 0)
		return (PAIR_AGENT);
	return (PAIR_NONE);
}

/* The first contract covers only Start in one named jail. */
static bool
deck_name(const char *s)
{
	static const char chars[] =
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.";

	return (s != NULL && *s != '\0' && *s != '-' && *s != '.' &&
	    strlen(s) <= 64 && s[strspn(s, chars)] == '\0' &&
	    strspn(s, "0123456789") != strlen(s));
}

static bool
deck_request(struct http_request *req, const ucl_object_t *in, struct pairing *p)
{
	const char *host, *jail, *service, *action;

	host = pair_string(in, "host");
	jail = pair_string(in, "jail");
	service = pair_string(in, "service");
	action = pair_string(in, "action");
	if (in->len != 5 || host == NULL || strlen(host) != 8 ||
	    strspn(host, "0123456789abcdef") != 8 || !deck_name(jail) ||
	    !deck_name(service) || action == NULL || strcmp(action, "start") != 0)
		return (false);
	strlcpy(p->host, host, sizeof(p->host));
	strlcpy(p->jail, jail, sizeof(p->jail));
	strlcpy(p->service, service, sizeof(p->service));
	config_refresh();
	return (token_deck_kind(req, p->parent, p->owner, &p->until, NULL) ==
	    TOKEN_READ);
}

static bool deck_endpoint(const char *, const char *, uint8_t *);

static bool
deck_allowed(const struct pairing *p, const struct principal *who,
    const char *tenant)
{
	const struct server *s;
	const char *maker, *uid;
	uint8_t endpoint[PAIR_HASH_SIZE];

	s = server_find(p->host);
	return (s != NULL && deck_endpoint(s->uri, s->peer_name, endpoint) &&
	    memcmp(endpoint, p->endpoint, sizeof(endpoint)) == 0 &&
	    strcmp(s->tenant != NULL ? s->tenant : "",
	    tenant) == 0 && strcmp(who->uid, p->owner) == 0 &&
	    token_maker_of(p->parent, &maker, &uid) == TOKEN_READ &&
	    strcmp(uid, p->owner) == 0 && strcmp(who->name, maker) == 0 &&
	    user_console(maker) == CROLE_OWNER &&
	    strcmp(user_tenant(maker), tenant) == 0 &&
	    principal_host(who, p->host) == ROLE_ADMIN &&
	    time(NULL) < p->until);
}

static ucl_object_t *
deck_caps(const struct pairing *p, int64_t until, bool write)
{
	ucl_object_t *out;

	out = ucl_object_typed_new(UCL_OBJECT);
	pair_put(out, "client", ucl_object_fromstring(p ? "deck-management" :
	    "deck"));
	pair_put(out, "scope", ucl_object_fromstring(p ? "service-start" :
	    write ? "write" : "read"));
	pair_put(out, "expires", ucl_object_fromint(until));
	pair_put(out, "fleet_read", ucl_object_frombool(p == NULL));
	pair_put(out, "preview", ucl_object_frombool(p && !*p->start.id));
	pair_put(out, "submit", ucl_object_frombool(p && *p->start.code &&
	    time(NULL) < p->start.expires));
	pair_put(out, "lookup", ucl_object_frombool(p != NULL));
	if (p != NULL) {
		pair_put(out, "tenant", ucl_object_fromstring(p->tenant));
		pair_put(out, "host", ucl_object_fromstring(p->host));
		pair_put(out, "jail", ucl_object_fromstring(p->jail));
		pair_put(out, "service", ucl_object_fromstring(p->service));
		pair_put(out, "action", ucl_object_fromstring("start"));
	}
	return (out);
}

static struct pairing *
deck_auth(struct http_request *req)
{
	struct pairing *p;
	const char *v;
	time_t now;

	if ((now = pair_now()) == -1)
		return (NULL);
	pair_sweep(now);
	if (!http_request_header(req, "authorization", &v) ||
	    strncmp(v, "Bearer arcm_", 12) != 0 || !pair_hex(v + 12) ||
	    (p = pair_by_secret(PAIR_GRANT, v + 12)) == NULL ||
	    !sbind_ok(&p->browser) ||
	    !deck_allowed(p, &p->browser.who, p->tenant))
		return (NULL);
	return (p);
}

#define DECK_WARNING "start-enabled-jail-service"

/* Only the loop touches grants. A worker owns its copy until completion. */
struct deck_call {
	struct task task;
	struct pairing scope;
	const char *op;
	const char *outcome;
};

static bool
deck_hex(const char *s)
{
	return (s != NULL && strlen(s) == 32 &&
	    strspn(s, "0123456789abcdef") == 32);
}

static bool
deck_endpoint(const char *uri, const char *peer, uint8_t *digest)
{
	char *key;
	int n;
	bool ok;

	if (uri == NULL || (n = asprintf(&key, "%s%c%s", uri, 0,
	    peer ? peer : "")) < 0)
		return (false);
	ok = EVP_Digest(key, n, digest, NULL, EVP_sha256(), NULL) == 1;
	free(key);
	return (ok);
}

static bool
deck_current(const struct pairing *p, const struct principal *who)
{
	struct principal parent = { .kind = P_RTOKEN };
	uint8_t endpoint[PAIR_HASH_SIZE];
	char *uri, *peer;
	bool ok;

	strlcpy(parent.name, p->parent, sizeof(parent.name));
	if (!principal_host_endpoint(&parent, p->host, ROLE_VIEWER, &uri, &peer))
		return (false);
	free(uri);
	free(peer);
	if (!principal_host_endpoint(who, p->host, ROLE_ADMIN, &uri, &peer))
		return (false);
	ok = deck_endpoint(uri, peer, endpoint) &&
	    memcmp(endpoint, p->endpoint, sizeof(endpoint)) == 0;
	free(uri);
	free(peer);
	return (ok && time(NULL) < p->until && pair_now() < p->expires);
}

static int
deck_run(struct task *task)
{
	struct deck_call *w = (struct deck_call *)task;
	struct pairing *p = &w->scope;
	struct deck_review *r = &p->start;
	struct arcana_services_reviewed_start_input in = {
	    .operation = w->op, .owner_id = p->owner, .tenant = p->tenant,
	    .host = p->host, .jail = p->jail, .service = p->service,
	    .submission_id = r->id };
	struct arcana_services_reviewed_start_output out = { 0 };
	const struct cbl_ynode *rpc;
	cbl_yarena *a;
	cbl_conn *conn;
	cbl_tls *tls;
	char *uri, *peer, why[160];
	uint8_t endpoint[PAIR_HASH_SIZE];
	int error, status = 502;
	bool preview = strcmp(w->op, "preview") == 0;
	bool submit = strcmp(w->op, "submit") == 0;

	if (preview || submit) {
		in.has_expires = true;
		in.expires = submit ? r->expires : p->until;
	}
	if (submit) {
		in.review = r->code;
		in.has_generation = in.has_jid = true;
		in.generation = r->generation;
		in.jid = r->jid;
		in.accept = DECK_WARNING;
	}
	if ((rpc = yq_top("arcana-services", "reviewed-start")) == NULL ||
	    !principal_host_endpoint(&task->who, p->host, ROLE_ADMIN, &uri, &peer))
		return (403);
	if (!deck_endpoint(uri, peer, endpoint) ||
	    memcmp(endpoint, p->endpoint, sizeof(endpoint)) != 0 ||
	    !deck_current(p, &task->who) || (a = cbl_yarena_new()) == NULL)
		goto done;
	if (hosts_connect(uri, peer, &conn, &tls) != NULL)
		goto arena;
	if (!deck_current(p, &task->who)) {
		hosts_release(uri, peer, conn, tls, true);
		status = 403;
		goto arena;
	}
	error = yq_call_wait(conn, NULL, NULL, rpc, &in, &out, a, 55000,
	    why, sizeof(why));
	hosts_release(uri, peer, conn, tls, error == 0);
	if (error != 0 || out.outcome == NULL) {
		if (!submit && (error == ESTALE || error == EALREADY))
			status = 409;
		goto arena;
	}
	if (preview) {
		if (strcmp(out.outcome, "enabled-stopped") != 0 ||
		    !deck_hex(out.review) || out.warning == NULL ||
		    strcmp(out.warning, DECK_WARNING) != 0 ||
		    !out.has_jid || !out.jid || !out.has_generation ||
		    !out.generation || !out.has_expires ||
		    out.expires > in.expires || out.expires <= (uint64_t)time(NULL))
			goto arena;
		strlcpy(r->code, out.review, sizeof(r->code));
		r->generation = out.generation;
		r->jid = out.jid;
		r->expires = out.expires;
		w->outcome = "enabled-stopped";
	} else if (strcmp(out.outcome, "acknowledged") == 0)
		w->outcome = "acknowledged";
	else if (strcmp(out.outcome, "refused") == 0)
		w->outcome = "refused";
	else if (!submit && strcmp(out.outcome, "not-found") == 0)
		w->outcome = "not-found";
	else
		w->outcome = "unknown";
	status = 0;
arena:
	cbl_yarena_free(a);
done:
	free(uri);
	free(peer);
	return (status);
}

void
api_device_service_free(struct http_request *req)
{
	struct deck_call *w = req->hdlr_extra;

	if (w != NULL && task_finished(&w->task)) {
		task_destroy(&w->task);
		explicit_bzero(w, sizeof(*w));
		free(w);
		req->hdlr_extra = NULL;
	}
}

static int
deck_result(struct http_request *req, struct pairing *p, struct deck_call *w)
{
	struct deck_review *r = &w->scope.start;
	ucl_object_t *out;
	char generation[24];

	if (!task_finished(&w->task))
		return (WEB_RETRY);
	if (w->task.result != 0) {
		if (strcmp(w->op, "submit") == 0)
			return (pair_error(req, 502, "lookup_required"));
		if (w->task.result == 409)
			return (pair_error(req, 409, "review_unavailable"));
		return (pair_error(req, 503, "temporarily_unavailable"));
	}
	out = ucl_object_typed_new(UCL_OBJECT);
	if (strcmp(w->op, "preview") == 0) {
		p->start = *r;
		snprintf(generation, sizeof(generation), "%ju",
		    (uintmax_t)r->generation);
		pair_put(out, "review", ucl_object_fromstring(r->code));
		pair_put(out, "generation", ucl_object_fromstring(generation));
		pair_put(out, "jid", ucl_object_fromint(r->jid));
		pair_put(out, "expires", ucl_object_fromint(r->expires));
		pair_put(out, "warning", ucl_object_fromstring(DECK_WARNING));
	}
	pair_put(out, "submission_id", ucl_object_fromstring(r->id));
	pair_put(out, "outcome", ucl_object_fromstring(w->outcome));
	return (reply_json(req, 200, out));
}

static bool
deck_accept(const struct deck_review *r, const ucl_object_t *in,
    const char *id)
{
	const ucl_object_t *jid, *expires, *approve;
	const char *code, *accept, *gen;
	char generation[24];

	snprintf(generation, sizeof(generation), "%ju", (uintmax_t)r->generation);
	jid = ucl_object_lookup(in, "jid");
	expires = ucl_object_lookup(in, "expires");
	approve = ucl_object_lookup(in, "approve");
	code = pair_string(in, "review");
	accept = pair_string(in, "accept");
	gen = pair_string(in, "generation");
	return (in->len == 7 && *r->code && strcmp(id, r->id) == 0 &&
	    deck_hex(code) && timingsafe_bcmp(code, r->code, 32) == 0 &&
	    accept && strcmp(accept, DECK_WARNING) == 0 &&
	    gen && strcmp(gen, generation) == 0 &&
	    jid && ucl_object_type(jid) == UCL_INT && ucl_object_toint(jid) == r->jid &&
	    expires && ucl_object_type(expires) == UCL_INT &&
	    ucl_object_toint(expires) == r->expires && time(NULL) < r->expires &&
	    approve && ucl_object_type(approve) == UCL_BOOLEAN &&
	    ucl_object_toboolean(approve));
}

int
api_device_service(struct http_request *req)
{
	struct deck_call *w = req->hdlr_extra;
	struct pairing *p;
	ucl_object_t *in;
	const char *op, *id;

	if (cluster_on())
		return (pair_error(req, 404, "unsupported"));
	config_refresh();
	if ((p = deck_auth(req)) == NULL)
		return (pair_error(req, 401, "invalid_token"));
	if (w != NULL)
		return (deck_result(req, p, w));
	if ((in = pair_input(req)) == NULL)
		return (pair_error(req, 400, "invalid_request"));
	op = strrchr(req->path, '/') + 1;
	id = pair_string(in, "submission_id");
	if (!deck_hex(id) || (strcmp(op, "submit") != 0 && in->len != 1)) {
		ucl_object_unref(in);
		return (pair_error(req, 400, "invalid_request"));
	}
	if ((strcmp(op, "preview") == 0 && *p->start.id) ||
	    (strcmp(op, "submit") == 0 && !deck_accept(&p->start, in, id))) {
		ucl_object_unref(in);
		return (pair_error(req, 409, "review_required"));
	}
	w = xcalloc(1, sizeof(*w));
	w->op = strcmp(op, "preview") == 0 ? "preview" :
	    strcmp(op, "submit") == 0 ? "submit" : "lookup";
	w->scope = *p;
	strlcpy(w->scope.start.id, id, sizeof(w->scope.start.id));
	ucl_object_unref(in);
	/* One preview and one dispatch per grant, even on lost replies. */
	if (strcmp(op, "preview") == 0)
		p->start = w->scope.start;
	if (strcmp(op, "submit") == 0)
		explicit_bzero(p->start.code, sizeof(p->start.code));
	req->hdlr_extra = w;
	task_create(&w->task, deck_run);
	task_bind_request(&w->task, req);
	task_bind_principal(&w->task, &p->browser.who);
	http_request_sleep(req);
	task_run_host(&w->task);
	return (WEB_RETRY);
}


int
api_device_capabilities(struct http_request *req)
{
	struct pairing *p;
	struct deck_access access;
	ucl_object_t *out;
	char id[17], owner[USER_ID_LEN];
	int64_t until;

	if (cluster_on())
		return (pair_error(req, 404, "unsupported"));
	config_refresh();
	if (token_deck_kind(req, id, owner, &until, &access) != TOKEN_NONE) {
		out = deck_caps(NULL, until, access.write);
		if (access.v1) {
			pair_put(out, "remember_version", ucl_object_fromint(1));
			pair_put(out, "device_id", ucl_object_fromstring(id));
			pair_put(out, "remembered", ucl_object_frombool(access.days != 0));
			pair_put(out, "jobs_write", ucl_object_frombool(access.write));
		}
		return (reply_json(req, 200, out));
	}
	if ((p = deck_auth(req)) == NULL)
		return (pair_error(req, 401, "invalid_token"));
	return (reply_json(req, 200, deck_caps(p, p->until, false)));
}

/*
 * Replace a consumed challenge with a fresh hash in a disjoint namespace.
 * Its original deadline never slides on redemption or discovery.
 */
static int
deck_grant(struct http_request *req, struct pairing *slot, struct pairing *p)
{
	ucl_object_t *out;
	char token[70] = "arcm_";

	if (!deck_allowed(p, &p->browser.who, p->tenant))
		return (pair_error(req, 400, "access_denied"));
	if (!pair_secret(token + 5, p->device_hash)) {
		explicit_bzero(token, sizeof(token));
		return (pair_error(req, 503, "temporarily_unavailable"));
	}
	p->client = PAIR_GRANT;
	explicit_bzero(p->code, sizeof(p->code));
	*slot = *p;
	out = deck_caps(p, p->until, false);
	pair_put(out, "access_token", ucl_object_fromstring(token));
	explicit_bzero(token, sizeof(token));
	pair_put(out, "token_type", ucl_object_fromstring("Bearer"));
	return (reply_json(req, 200, out));
}

int
api_device_start(struct http_request *req)
{
	struct pairing		*p, pending = { 0 };
	const ucl_object_t	*port;
	const char		*name, *host;
	ucl_object_t		*in, *out;
	char			 secret[PAIR_SECRET_SIZE], uri[40];
	time_t			 now;

	if (cluster_on())
		return (pair_error(req, 404, "unsupported"));
	if ((in = pair_input(req)) == NULL)
		return (pair_error(req, 400, "invalid_request"));
	pending.client = pair_client(in);
	if (pending.client == PAIR_AGENT) {
		port = ucl_object_lookup(in, "port");
		name = pair_string(in, "name");
		host = pair_string(in, "host");
		if (in->len != 4 || port == NULL ||
		    ucl_object_type(port) != UCL_INT ||
		    !enrol_target_valid(name, host, ucl_object_toint(port))) {
			ucl_object_unref(in);
			return (pair_error(req, 400, "invalid_request"));
		}
		for (const unsigned char *c = (const unsigned char *)name;
		    *c != '\0'; c++) {
			if (*c < 0x20 || *c >= 0x7f) {
				ucl_object_unref(in);
				return (pair_error(req, 400, "invalid_request"));
			}
		}
		strlcpy(pending.name, name, sizeof(pending.name));
		strlcpy(pending.host, host, sizeof(pending.host));
		pending.port = ucl_object_toint(port);
	} else if (pending.client == PAIR_MANAGE) {
		if (!deck_request(req, in, &pending)) {
			ucl_object_unref(in);
			return (pair_error(req, 400, "invalid_request"));
		}
		pending.until = MIN(pending.until, time(NULL) + PAIR_TTL);
	} else if (pending.client == PAIR_DECK && in->len == 2) {
		const ucl_object_t *v = ucl_object_lookup(in, "remember_version");

		if (v == NULL || ucl_object_type(v) != UCL_INT ||
		    ucl_object_toint(v) != 1 || cfg.origin == NULL ||
		    strncmp(cfg.origin, "https://", 8) != 0) {
			ucl_object_unref(in);
			return (pair_error(req, 400, "invalid_request"));
		}
		pending.deck.v1 = true;
	} else if (pending.client != PAIR_DECK || in->len != 1) {
		ucl_object_unref(in);
		return (pair_error(req, 400, "invalid_request"));
	}
	ucl_object_unref(in);
	if ((now = pair_now()) == -1)
		return (pair_error(req, 503, "temporarily_unavailable"));
	pair_sweep(now);
	(void)web_peer(req, pending.peer, sizeof(pending.peer));
	if ((p = pair_slot(pending.peer, now)) == NULL) {
		http_response_header(req, "retry-after", "60");
		return (pair_error(req, 429, "temporarily_unavailable"));
	}
	if (!pair_secret(secret, pending.device_hash)) {
		explicit_bzero(secret, sizeof(secret));
		return (pair_error(req, 503, "temporarily_unavailable"));
	}
	for (unsigned int attempt = 0; ; attempt++) {
		if (attempt == PAIR_MAX) {
			explicit_bzero(secret, sizeof(secret));
			return (pair_error(req, 503, "temporarily_unavailable"));
		}
		for (size_t i = 0; i < PAIR_CODE_SIZE - 1; i++)
			pending.code[i] = i == 4 ? '-' :
			    alphabet[arc4random_uniform(sizeof(alphabet) - 1)];
		if (pair_by_code(pending.code) == NULL)
			break;
	}
	pending.interval = PAIR_INTERVAL;
	pending.expires = now + PAIR_TTL;
	pending.next_poll = now + PAIR_INTERVAL;
	*p = pending;
	out = ucl_object_typed_new(UCL_OBJECT);
	pair_put(out, "device_code", ucl_object_fromstring(secret));
	explicit_bzero(secret, sizeof(secret));
	if (p->client == PAIR_DECK && p->deck.v1)
		pair_put(out, "remember_version", ucl_object_fromint(1));
	pair_put(out, "user_code", ucl_object_fromstring(p->code));
	pair_put(out, "verification_uri", ucl_object_fromstring(PAIR_URI));
	snprintf(uri, sizeof(uri), PAIR_URI "?code=%s", p->code);
	pair_put(out, "verification_uri_complete", ucl_object_fromstring(uri));
	pair_put(out, "expires_in", ucl_object_fromint(PAIR_TTL));
	pair_put(out, "interval", ucl_object_fromint(PAIR_INTERVAL));
	return (reply_json(req, 200, out));
}

/* An enrolled host is handed an ordinary short-lived, single-use CA
 * enrolment token. It is never issued an API token. */
static int
pair_agent(struct http_request *req, const struct pairing *p)
{
	ucl_object_t	*grant, *out;
	char		 why[256];
	int		 status;

	if (principal_console_current_tenant(&p->browser.who, NULL,
	    p->tenant) != CROLE_OWNER)
		return (pair_error(req, 400, "access_denied"));
	status = enrol_token_pair(p->name, p->host, p->port, &grant, why,
	    sizeof(why));
	if (status != 0)
		return (pair_error(req, status < 500 ? 400 : 503,
		    status < 500 ? "access_denied" : "temporarily_unavailable"));
	out = ucl_object_typed_new(UCL_OBJECT);
	pair_put(out, "client", ucl_object_fromstring("agent"));
	pair_put(out, "enrol_token", ucl_object_fromstring(ucl_str(grant, "token")));
	ucl_object_unref(grant);
	return (reply_json(req, 200, out));
}

static int
pair_issue_run(struct task *task)
{
	struct pair_issue	*issue = (struct pair_issue *)task;
	char			 why[256];

	return (tokens_pair_create(&issue->owner, issue->tenant,
	    issue->deadline, &issue->deck, &issue->output, why, sizeof(why)));
}

void
api_device_poll_free(struct http_request *req)
{
	struct pair_issue *issue = req->hdlr_extra;

	if (issue != NULL && task_finished(&issue->task)) {
		task_destroy(&issue->task);
		ucl_object_unref(issue->output);
		free(issue);
		req->hdlr_extra = NULL;
	}
}

static int
pair_issue_result(struct http_request *req, struct pair_issue *issue)
{
	ucl_object_t	*out;
	int		 status;

	if (!task_finished(&issue->task))
		return (WEB_RETRY);
	status = issue->task.result;
	if (status != 0)
		return (pair_error(req, status < 500 ? 400 : 503,
		    status == 410 ? "expired_token" :
		    status < 500 ? "access_denied" : "temporarily_unavailable"));
	tokens_saved();
	out = ucl_object_typed_new(UCL_OBJECT);
	pair_put(out, "client", ucl_object_fromstring("deck"));
	pair_put(out, "access_token", ucl_object_fromstring(ucl_str(issue->output,
	    "token")));
	pair_put(out, "token_type", ucl_object_fromstring("Bearer"));
	pair_put(out, "scope", ucl_object_fromstring(issue->deck.write ?
	    "write" : "read"));
	if (issue->deck.v1) {
		pair_put(out, "remember_version", ucl_object_fromint(1));
		pair_put(out, "remembered", ucl_object_frombool(issue->deck.days != 0));
		pair_put(out, "device_id", ucl_object_fromstring(ucl_str(
		    issue->output, "id")));
		pair_put(out, "expires", ucl_object_ref(ucl_object_lookup(
		    issue->output, "expires")));
		pair_put(out, "expires_in", ucl_object_ref(ucl_object_lookup(
		    issue->output, "expires_in")));
	}
	return (reply_json(req, 200, out));
}

static const char *
pair_request(const ucl_object_t *in, enum pair_client *client)
{
	const char	*secret;

	if (in == NULL || in->len != 2 ||
	    (*client = pair_client(in)) == PAIR_NONE)
		return (NULL);
	secret = pair_string(in, "device_code");
	return (pair_hex(secret) ? secret : NULL);
}

int
api_device_poll(struct http_request *req)
{
	struct pairing		*p, approved;
	struct pair_issue	*issue;
	ucl_object_t		*in;
	enum pair_client	 client;
	const char		*secret;
	time_t			 now;

	if (cluster_on())
		return (pair_error(req, 404, "unsupported"));
	if ((issue = req->hdlr_extra) != NULL)
		return (pair_issue_result(req, issue));
	in = pair_input(req);
	if ((secret = pair_request(in, &client)) == NULL) {
		ucl_object_unref(in);
		return (pair_error(req, 400, "invalid_request"));
	}
	if ((now = pair_now()) == -1) {
		ucl_object_unref(in);
		return (pair_error(req, 503, "temporarily_unavailable"));
	}
	pair_sweep(now);
	p = pair_by_secret(client, secret);
	ucl_object_unref(in);
	if (p == NULL)
		return (pair_error(req, 400, "expired_token"));
	if (client == PAIR_MANAGE) {
		char id[17], owner[USER_ID_LEN];
		int64_t until;

		config_refresh();
		if (token_deck_kind(req, id, owner, &until, NULL) != TOKEN_READ ||
		    strcmp(p->parent, id) != 0 || strcmp(p->owner, owner) != 0)
			return (pair_error(req, 400, "access_denied"));
	}
	if (p->status == PAIR_DENIED)
		return (pair_error(req, 400, "access_denied"));
	if (now < p->next_poll) {
		p->interval = MIN(PAIR_MAX_POLL, p->interval + PAIR_INTERVAL);
		p->next_poll = now + p->interval;
		return (pair_error(req, 400, "slow_down"));
	}
	p->next_poll = now + p->interval;
	if (p->status == PAIR_PENDING)
		return (pair_error(req, 400, "authorization_pending"));

	/* Consume before minting. Even if a reply is lost, its original
	 * device code cannot issue another credential. */
	approved = *p;
	explicit_bzero(p, sizeof(*p));
	config_refresh();
	if (!sbind_ok(&approved.browser) ||
	    user_console(approved.browser.who.name) != CROLE_OWNER ||
	    strcmp(user_tenant(approved.browser.who.name), approved.tenant) != 0)
		return (pair_error(req, 400, "access_denied"));
	if (approved.client == PAIR_MANAGE)
		return (deck_grant(req, p, &approved));
	if (approved.client == PAIR_AGENT)
		return (pair_agent(req, &approved));

	issue = xcalloc(1, sizeof(*issue));
	issue->owner = approved.browser.who;
	issue->deck = approved.deck;
	strlcpy(issue->tenant, approved.tenant, sizeof(issue->tenant));
	issue->deadline = approved.expires;
	req->hdlr_extra = issue;
	task_create(&issue->task, pair_issue_run);
	task_bind_request(&issue->task, req);
	task_bind_principal(&issue->task, &issue->owner);
	http_request_sleep(req);
	task_run(&issue->task);
	return (WEB_RETRY);
}

int
api_device_cancel(struct http_request *req)
{
	struct pairing	*p;
	ucl_object_t	*in, *out;
	enum pair_client client;
	const char	*secret;
	time_t		 now;

	if (cluster_on())
		return (pair_error(req, 404, "unsupported"));
	in = pair_input(req);
	if ((secret = pair_request(in, &client)) == NULL) {
		ucl_object_unref(in);
		return (pair_error(req, 400, "invalid_request"));
	}
	if ((now = pair_now()) != -1) {
		pair_sweep(now);
		if ((p = pair_by_secret(client, secret)) != NULL)
			explicit_bzero(p, sizeof(*p));
	}
	ucl_object_unref(in);
	out = ucl_object_typed_new(UCL_OBJECT);
	pair_put(out, "ok", ucl_object_frombool(true));
	return (reply_json(req, 200, out));
}

static void
pair_escape(FILE *f, const char *s)
{

	for (; *s != '\0'; s++) {
		switch (*s) {
		case '&': fputs("&amp;", f); break;
		case '<': fputs("&lt;", f); break;
		case '>': fputs("&gt;", f); break;
		case '"': fputs("&quot;", f); break;
		case '\'': fputs("&#39;", f); break;
		default: fputc(*s, f); break;
		}
	}
}

static int
pair_page(struct http_request *req, int status, const char *message,
    const char *prefill, const struct pairing *p, const char *nonce)
{
	FILE		*f;
	char		*body = NULL;
	size_t		 len;
	bool		 scan;

	scan = req->method == HTTP_METHOD_GET && p == NULL &&
	    ((status == 200 && message == NULL) || status == 400);
	if ((f = open_memstream(&body, &len)) == NULL) {
		http_response(req, 503, NULL, 0);
		return (WEB_OK);
	}
	fputs("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
	    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
	    "<meta name=\"theme-color\" content=\"#0f1216\">"
	    "<title>Pair a device · Arcana</title>", f);
	/* A no-referrer form POST carries Origin: null in browsers. Send
	 * only the origin on the review page, never its path or query. */
	if (p != NULL)
		fputs("<meta name=\"referrer\" content=\"strict-origin\">", f);
	if (scan) {
		fputs("<script defer src=\"/pair.js\" data-origin=\"", f);
		pair_escape(f, cfg.origin);
		fputs("\"></script>", f);
	}
	fputs("<link rel=\"stylesheet\" href=\"/pair.css\">"
	    "</head><body><main><a class=\"brand\" href=\"/\" "
	    "aria-label=\"Arcana console\"><svg viewBox=\"0 0 24 24\" "
	    "aria-hidden=\"true\"><path d=\"M3 3h7v7H3zM14 3h7v7h-7z"
	    "M3 14h7v7H3zM14 14h7v7h-7z\"/></svg>ARCANA</a>"
	    "<section aria-labelledby=\"title\">", f);
	if (status == 200 && message != NULL) {
		bool approved = strcmp(message, "Pairing approved") == 0;

		fprintf(f, "<div class=\"outcome %s\"><svg viewBox=\"0 0 24 24\""
		    " aria-hidden=\"true\"><path d=\"%s\"/></svg></div>",
		    approved ? "success" : "denied", approved ?
		    "M5 12l4 4L19 6" : "M6 6l12 12M18 6L6 18");
		fputs("<h1 id=\"title\" role=\"status\">", f);
		pair_escape(f, message);
		fputs("</h1><p>", f);
		fputs(approved ? "Return to your device to finish connecting." :
		    "No access was granted. You can close this tab.", f);
		fputs("</p><a class=\"primary\" href=\"/\">Back to console</a>"
		    "<a class=\"secondary\" href=\"/pair\">Pair another device</a>", f);
	} else if (p != NULL) {
		fputs("<h1 id=\"title\">", f);
		fputs(p->client == PAIR_MANAGE ? "Review Deck service access" :
		    p->client == PAIR_DECK ? "Pair Arcana Deck?" :
		    "Enroll this FreeBSD host?", f);
		fputs("</h1><p>Check that the console and code match your device. "
		    "Deny this request if you didn’t start it.</p>"
		    "<dl class=\"compare\"><dt>Console origin</dt><dd>", f);
		pair_escape(f, cfg.origin);
		fputs("</dd><dt>Short code to compare</dt><dd><strong>", f);
		pair_escape(f, p->code);
		fputs("</strong></dd></dl><dl class=\"details\">"
		    "<dt>Requested access</dt><dd>", f);
		if (p->client == PAIR_MANAGE) {
			const struct server *s = server_find(p->host);

			fputs("Start one jail service</dd><dt>Tenant</dt><dd>", f);
			pair_escape(f, *p->tenant ? p->tenant : "Console fleet");
			fputs("</dd><dt>Host</dt><dd>", f);
			pair_escape(f, s->name);
			fputs("</dd><dt>Host ID</dt><dd>", f);
			pair_escape(f, p->host);
			fputs("</dd><dt>Jail</dt><dd>", f);
			pair_escape(f, p->jail);
			fputs("</dd><dt>Service</dt><dd>", f);
			pair_escape(f, p->service);
			fputs("</dd><dt>Signed-in owner</dt><dd>", f);
			pair_escape(f, p->browser.who.name);
			fprintf(f, "</dd><dt>Expires in</dt><dd>%jd seconds"
			    "</dd></dl><p class=\"note\">Separate from read access. "
			    "Allows one Start after confirmation on Deck. Signing out or "
			    "revoking the paired token ends this grant.</p>",
			    (intmax_t)MAX(0, p->until - time(NULL)));
		} else if (p->client == PAIR_DECK) {
			fputs(p->deck.v1 ? "Arcana Deck" :
			    "Read-only access to your hosts for 8 hours", f);
			fputs("</dd><dt>Tenant</dt><dd>", f);
			pair_escape(f, p->tenant[0] != '\0' ? p->tenant :
			    "Console fleet");
			fputs("</dd><dt>Signed-in owner</dt><dd>", f);
			pair_escape(f, p->browser.who.name);
			if (p->deck.v1)
				fputs("</dd></dl><p class=\"note\">Remember only a Deck "
				    "you trust. Revoke it in Settings → API tokens.</p>", f);
			else
				fputs("</dd></dl><p class=\"note\">Revoke access in "
				    "Settings → API tokens → Paired Arcana Deck.</p>", f);
		} else {
			fputs("One-time CA enrollment</dd><dt>Host name</dt><dd>", f);
			pair_escape(f, p->name);
			fputs("</dd><dt>Address</dt><dd>", f);
			pair_escape(f, p->host);
			fprintf(f, "</dd><dt>Port</dt><dd>%jd</dd></dl>",
			    (intmax_t)p->port);
		}
		fprintf(f, "<form class=\"decision\" action=\"" PAIR_URI "\" method=\"post\">"
		    "<input type=\"hidden\" name=\"code\" value=\"%s\">"
		    "<input type=\"hidden\" name=\"review\" value=\"%s\">",
		    p->code, nonce);
		if (p->client == PAIR_DECK && p->deck.v1)
			fputs("<label class=\"remember\">Access"
			    "<select name=\"scope\" autocomplete=\"off\" "
			    "aria-describedby=\"write-warning\">"
			    "<option value=\"read\" selected>Read only</option>"
			    "<option value=\"write\">Read and write</option>"
			    "</select></label>"
			    "<span class=\"remember\" id=\"write-warning\">"
			    "<strong>Read and write</strong> lets anyone with the "
			    "token sign in and run jobs on your hosts within your "
			    "permissions without further approval.</span>"
			    "<label class=\"remember\">Remember this Deck"
			    "<select name=\"days\" autocomplete=\"off\">"
			    "<option value=\"0\" selected>No — temporary (8 hours)</option>"
			    "<option value=\"1\">For 1 day</option>"
			    "<option value=\"7\">For 7 days</option>"
			    "<option value=\"30\">For 30 days</option>"
			    "</select></label>", f);
		fputs("<button class=\"deny\" name=\"decision\" value=\"deny\">"
		    "Deny pairing</button><button class=\"primary\" name=\"decision\" "
		    "value=\"approve\">Approve pairing</button></form>"
		    "<a class=\"secondary\" href=\"" PAIR_URI "\">Enter another code</a>",
		    f);
	} else {
		fputs("<svg class=\"devices\" viewBox=\"0 0 184 64\" aria-hidden=\"true\">"
		    "<rect x=\"7\" y=\"11\" width=\"61\" height=\"38\" rx=\"6\"/>"
		    "<path d=\"M8 40h59M37 49v7m-13 0h27M31 25l5 5 9-10\"/>"
		    "<rect x=\"122\" y=\"16\" width=\"57\" height=\"33\" rx=\"12\"/>"
		    "<rect x=\"136\" y=\"21\" width=\"29\" height=\"23\" rx=\"3\"/>"
		    "<path d=\"M126 32h6m-3-3v6m42-5h.2m2.8 5h.2\"/>"
		    "<path class=\"signal\" d=\"M81 31h.1m9 0h.1m9 0h.1m9 0h.1\"/>"
		    "</svg><h1 id=\"title\">Pair a device</h1>", f);
		if (message != NULL) {
			fputs("<p class=\"alert\" role=\"alert\">", f);
			pair_escape(f, message);
			fputs("</p>", f);
		}
		if (status == 401) {
			fputs("<p>Sign in as a console owner in the new tab. "
			    "Then return here to compare the code on your device.</p>"
			    "<a class=\"primary\" href=\"/\" target=\"_blank\" "
			    "rel=\"noopener noreferrer\">Sign in to Arcana"
			    "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">"
			    "<path d=\"M6 18L18 6M7 6h11v11\"/></svg></a>"
			    "<a class=\"secondary\" href=\"" PAIR_URI, f);
			if (prefill != NULL) {
				fputs("?code=", f);
				pair_escape(f, prefill);
			}
			fputs("\">Continue after signing in</a>", f);
		} else if (status == 200 || status == 400) {
			fputs("<p>Use the code shown on Arcana Deck or in "
			    "<code>arcana-enrol</code> to review the request.</p>", f);
			if (scan)
				fputs("<button type=\"button\" id=\"scan\" hidden "
				    "aria-haspopup=\"dialog\"><svg viewBox=\"0 0 24 24\" "
				    "aria-hidden=\"true\"><path d=\"M3 8V3h5m8 0h5v5"
				    "M3 16v5h5m8 0h5v-5M7 7h3v3H7zM14 7h3v3h-3z"
				    "M7 14h3v3H7zM14 14h3v3h-3z\"/></svg>"
				    "Scan QR code</button>"
				    "<p id=\"scan-status\" role=\"status\"></p>"
				    "<dialog aria-labelledby=\"scan-title\">"
				    "<h2 id=\"scan-title\">Scan QR code</h2>"
				    "<div class=\"preview\"><video muted playsinline "
				    "aria-hidden=\"true\"></video></div>"
				    "<p id=\"guide\" role=\"status\"></p>"
				    "<button type=\"button\" id=\"torch\" hidden "
				    "aria-pressed=\"false\">Flashlight</button>"
				    "<button type=\"button\" id=\"cancel\" autofocus>"
				    "Cancel</button></dialog>", f);
			fputs("<form action=\"" PAIR_URI "\" method=\"get\">"
			    "<label for=\"code\">Device code</label>"
			    "<input id=\"code\" name=\"compare\" placeholder=\"ABCD-EFGH\""
			    " maxlength=\"9\" autocapitalize=\"characters\" autocomplete=\"off\""
			    " spellcheck=\"false\" required aria-describedby=\"hint\" value=\"", f);
			if (prefill != NULL)
				pair_escape(f, prefill);
			fputs("\"><small id=\"hint\">Codes expire after 5 minutes. "
			    "The hyphen is optional.</small>"
			    "<button class=\"primary\">Compare code</button></form>", f);
		} else
			fputs("<a class=\"primary\" href=\"/\">Back to console</a>", f);
	}
	fputs("</section><footer><svg viewBox=\"0 0 24 24\" aria-hidden=\"true\">"
	    "<rect x=\"5\" y=\"10\" width=\"14\" height=\"11\" rx=\"2\"/>"
	    "<path d=\"M8 10V7a4 4 0 0 1 8 0v3\"/></svg>", f);
	pair_escape(f, cfg.origin);
	fputs("</footer></main></body></html>", f);
	if (fclose(f) != 0) {
		free(body);
		http_response(req, 503, NULL, 0);
		return (WEB_OK);
	}
	req->pair_scanner = scan;
	http_response_header(req, "content-type", "text/html; charset=utf-8");
	http_response_header(req, "cache-control", "no-store");
	http_response(req, status, body, len);
	free(body);
	return (WEB_OK);
}

/* Only unreserved fields emitted by the owner review form are accepted. */
static bool
pair_form(struct http_request *req, char *code, uint8_t *hash, bool *approve,
    int *days, int *scope)
{
	char		 buf[160], *fields, *field;
	const char	*type;
	bool		 have_code = false, have_nonce = false, have_decision = false;
	size_t		 len;

	if (req->http_body == NULL || (len = req->http_body->length) == 0 ||
	    len >= sizeof(buf) || !http_request_header(req, "content-type",
	    &type) || strcmp(type, "application/x-www-form-urlencoded") != 0 ||
	    http_body_read(req, buf, len) != (ssize_t)len)
		return (false);
	buf[len] = '\0';
	if (strlen(buf) != len)
		return (false);
	fields = buf;
	while ((field = strsep(&fields, "&")) != NULL) {
		if (!have_code && strncmp(field, "code=", 5) == 0) {
			if (!pair_code(field + 5, code))
				return (false);
			have_code = true;
		} else if (!have_nonce && strncmp(field, "review=", 7) == 0) {
			if (!pair_hex(field + 7) || !pair_hash(field + 7, hash))
				return (false);
			have_nonce = true;
		} else if (*scope == TOKEN_NONE && strncmp(field, "scope=", 6) == 0) {
			if (strcmp(field + 6, "read") == 0)
				*scope = TOKEN_READ;
			else if (strcmp(field + 6, "write") == 0)
				*scope = TOKEN_WRITE;
			else
				return (false);
		} else if (*days == -1 && strncmp(field, "days=", 5) == 0) {
			if (strcmp(field + 5, "0") == 0)
				*days = 0;
			else if (strcmp(field + 5, "1") == 0)
				*days = 1;
			else if (strcmp(field + 5, "7") == 0)
				*days = 7;
			else if (strcmp(field + 5, "30") == 0)
				*days = 30;
			else
				return (false);
		} else if (!have_decision &&
		    strncmp(field, "decision=", 9) == 0) {
			*approve = strcmp(field + 9, "approve") == 0;
			if (!*approve && strcmp(field + 9, "deny") != 0)
				return (false);
			have_decision = true;
		} else
			return (false);
	}
	return (have_code && have_nonce && have_decision);
}

int
api_pair(struct http_request *req)
{
	struct pairing	*p;
	struct sbind	 browser;
	const char	*input, *tenant;
	char		 code[PAIR_CODE_SIZE], secret[PAIR_SECRET_SIZE];
	uint8_t		 hash[PAIR_HASH_SIZE];
	time_t		 now;
	bool		 approve, mutate;
	int		 days = -1, scope = TOKEN_NONE;

	if (cluster_on())
		return (pair_page(req, 404,
		    "Device pairing is unavailable on a clustered console.",
		    NULL, NULL, NULL));
	config_refresh();
	mutate = req->method == HTTP_METHOD_POST;
	if (!session_valid(req)) {
		input = NULL;
		if (!mutate && !http_argument_get_string(req, "code", &input))
			(void)http_argument_get_string(req, "compare", &input);
		return (pair_page(req, 401, NULL, pair_code(input, code) ?
		    code : NULL, NULL, NULL));
	}
	if (req_console(req) != CROLE_OWNER || session_by_token(req))
		return (pair_page(req, 403,
		    "Sign in as an owner with access to console settings.",
		    NULL, NULL, NULL));
	if (!guard_current(req, mutate))
		return (WEB_OK);
	sbind_make(req, &browser);
	if (browser.who.kind != P_USER || browser.who.uid[0] == '\0')
		return (pair_page(req, 403, "A console owner must sign in.",
		    NULL, NULL, NULL));
	if ((now = pair_now()) == -1)
		return (pair_page(req, 503, "Pairing is temporarily unavailable.",
		    NULL, NULL, NULL));
	pair_sweep(now);
	tenant = req_tenant(req);
	if (!mutate) {
		if (!http_argument_get_string(req, "compare", &input)) {
			input = NULL;
			(void)http_argument_get_string(req, "code", &input);
			return (pair_page(req, 200, NULL, pair_code(input, code) ?
			    code : NULL, NULL, NULL));
		}
		if (!pair_code(input, code) || (p = pair_by_code(code)) == NULL ||
		    p->status != PAIR_PENDING)
			return (pair_page(req, 400, "Check the code on your device."
			    " If the console restarted, start a new pairing there.",
			    NULL, NULL, NULL));
		if (p->client == PAIR_MANAGE) {
			const struct server *s = server_find(p->host);

			if (s == NULL || !deck_endpoint(s->uri, s->peer_name,
			    p->endpoint))
				return (pair_page(req, 403, "Service access unavailable.",
				    NULL, NULL, NULL));
		}
		if (p->client == PAIR_MANAGE &&
		    !deck_allowed(p, &browser.who, tenant))
			return (pair_page(req, 403, "Service access unavailable.",
			    NULL, NULL, NULL));
		if (p->client == PAIR_AGENT && !enrol_pair_enabled())
			return (pair_page(req, 409, "CA enrollment is unavailable.",
			    NULL, NULL, NULL));
		if (!pair_secret(secret, p->review_hash))
			return (pair_page(req, 503,
			    "Pairing is temporarily unavailable.", NULL, NULL, NULL));
		strlcpy(p->tenant, tenant, sizeof(p->tenant));
		p->browser = browser;
		p->reviewed = true;
		pair_page(req, 200, NULL, NULL, p, secret);
		explicit_bzero(secret, sizeof(secret));
		return (WEB_OK);
	}
	if (!pair_form(req, code, hash, &approve, &days, &scope) ||
	    (days >= 0) != (scope != TOKEN_NONE) ||
	    (p = pair_by_code(code)) == NULL || p->status != PAIR_PENDING ||
	    (days >= 0) != (p->client == PAIR_DECK && p->deck.v1) ||
	    !p->reviewed || timingsafe_bcmp(p->review_hash, hash, sizeof(hash)) !=
	    0 || timingsafe_bcmp(p->browser.hash, browser.hash,
	    sizeof(browser.hash)) != 0 || strcmp(p->browser.who.uid,
	    browser.who.uid) != 0 || strcmp(p->tenant, tenant) != 0)
		return (pair_page(req, 400, "Compare the code again before deciding.",
		    NULL, NULL, NULL));
	if (approve && p->client == PAIR_MANAGE &&
	    !deck_allowed(p, &browser.who, tenant))
		return (pair_page(req, 403, "Service access unavailable.",
		    NULL, NULL, NULL));
	p->reviewed = false;
	explicit_bzero(p->review_hash, sizeof(p->review_hash));
	p->status = approve ? PAIR_APPROVED : PAIR_DENIED;
	if (approve && days >= 0) {
		p->deck.days = days;
		p->deck.write = scope == TOKEN_WRITE;
	}
	if (p->client == PAIR_MANAGE)
		audit_add("device-pairing", approve ? "approve" : "deny",
		    "deck-service-start", "browser", PAIR_URI, browser.who.name,
		    "Tenant %s host %s jail %s service %s until %jd",
		    p->tenant, p->host, p->jail, p->service, (intmax_t)p->until);
	else if (p->client == PAIR_DECK)
		audit_add("device-pairing", approve ? "approve" : "deny",
		    p->deck.write ? "deck-write" : "deck-read", "browser",
		    PAIR_URI, browser.who.name,
		    "Tenant: %s, remembered days: %d",
		    p->tenant[0] != '\0' ? p->tenant : "console fleet", p->deck.days);
	else
		audit_add("device-pairing", approve ? "approve" : "deny",
		    "agent-enrollment", "browser", PAIR_URI, browser.who.name,
		    "Host: %s, address: %s, port: %jd", p->name, p->host,
		    (intmax_t)p->port);
	return (pair_page(req, 200, approve ? "Pairing approved" :
	    "Pairing denied", NULL, NULL, NULL));
}
