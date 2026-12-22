/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * API tokens: for a program to use the console without a passkey.  A
 * token is made in a session, shown once, and kept only as its SHA-256
 * with a name, its kind, when it was made and when it was last used
 * (tokens.json in the data directory).  Sent as
 *
 *	Authorization: Bearer arcr_<64 hex digits>	(reads)
 *	Authorization: Bearer arcw_<64 hex digits>	(reads and writes)
 *
 * a read token opens what a GET opens and nothing else.  A write token
 * also changes things: queues jobs, updates hosts and the console; the
 * session's CSRF checks are not needed, since a browser never sends a
 * bearer token by itself.  Neither opens the console's own settings,
 * sign-in, push, the enrolment tokens that let a host join, or, for a
 * change, the tokens and the CA: a token cannot make another, add a
 * passkey or change what repository is built as root.  What a write
 * token does is audited under its name and id.  Deleted, a token opens
 * nothing at once, in every worker: the file is read again whenever it
 * changed.  A token keeps who made it (the user's name and id): it
 * reaches no more than its maker may now, a host at a time (users.c's
 * principal_host()), the console's nodes by its maker's role and tenant
 * (cnodes.c's table, which says what a token reads and changes), and
 * nothing once the maker is gone; one made before tokens kept a maker
 * is the built-in owner's.  To a host it is said as token-read, a read
 * token, or as its maker, a write one (users.c's principal_nacm()).
 */

#include <sys/param.h>
#include <sys/stat.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>

#include "console.h"

#define	TOKENS_FILE	"tokens.json"
#define	TOKENS_LOCK	"tokens.lock"
#define	TOKENS_MAX	32
#define	TOKEN_PREFIX	"arcr_"		/* a read token */
#define	TOKEN_WPREFIX	"arcw_"		/* a write token */
#define	TOKEN_LEN	(sizeof(TOKEN_PREFIX) + 64)
#define	TOKEN_PAIR_TTL	(8 * 60 * 60)
#define	TOKEN_SAVE	60	/* s between two writes of when one was used */

struct token {
	char		id[17];		/* the hash's first 8 bytes, in hex */
	uint8_t		hash[32];
	char		name[65];
	time_t		created;
	time_t		last;
	time_t		written;
	int64_t		expires;
	bool		paired;
	bool		deck_v1;
	bool		write;
	char		tenant[USER_NAME_LEN];
	char		maker[USER_NAME_LEN];	/* "": the built-in owner */
	char		maker_id[USER_ID_LEN];	/* "": not checked */
};

static struct token	tokens[TOKENS_MAX];
static int		ntokens;
static struct timespec	tokens_mtime;
static time_t		usage_queued;
static bool		usage_pending;

/* Both the loop cache and background writers must reject malformed
 * or expired grants. Only legacy unlimited tokens lack all three keys. */
static bool
valid_deadline(const ucl_object_t *e)
{
	const ucl_object_t *expiry = ucl_object_lookup(e, "expires");
	const ucl_object_t *api = ucl_object_lookup(e, "api-expiring");
	bool paired = ucl_object_lookup(e, "paired-tenant") != NULL;

	if (expiry == NULL)
		return (!paired && api == NULL);
	if (ucl_object_type(expiry) != UCL_INT ||
	    ucl_object_toint(expiry) <= time(NULL))
		return (false);
	if (paired)
		return (api == NULL);
	return (api != NULL && ucl_object_type(api) == UCL_BOOLEAN &&
	    ucl_object_toboolean(api));
}

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

static void
digest(const char *s, uint8_t *md)
{
	unsigned int	len;

	EVP_Digest(s, strlen(s), md, &len, EVP_sha256(), NULL);
}

static void
hex(const uint8_t *b, size_t n, char *out)
{
	size_t	i;

	for (i = 0; i < n; i++)
		snprintf(out + 2 * i, 3, "%02x", b[i]);
}

static bool
deck_valid(const ucl_object_t *e)
{
	const char *origin;
	int64_t created, expires, ttl;

	/* Never downgrade an installation-key draft to bearer-only access. */
	if (ucl_object_lookup(e, "paired-device") != NULL)
		return (false);
	if (ucl_object_lookup(e, "paired-origin") == NULL)
		return (ucl_object_lookup(e, "paired-tenant") == NULL ||
		    !ucl_flag(e, "write"));
	origin = ucl_str(e, "paired-origin");
	created = ucl_object_toint(ucl_object_lookup(e, "created"));
	expires = ucl_object_toint(ucl_object_lookup(e, "expires"));
	if (ucl_str(e, "paired-tenant") == NULL || origin == NULL ||
	    cfg.origin == NULL || strcmp(origin, cfg.origin) != 0 ||
	    created <= 0 || expires <= created)
		return (false);
	ttl = expires - created;
	return (ttl == TOKEN_PAIR_TTL || ttl == 86400 || ttl == 7 * 86400 ||
	    ttl == 30 * 86400);
}

static int
tokens_stat(struct stat *sb)
{
	char	path[MAXPATHLEN];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, TOKENS_FILE);
	return (stat(path, sb));
}

/* A peer's list takes effect, keeping newer local use of its live tokens. */
void
tokens_refresh(void)
{
	struct token		 previous[TOKENS_MAX];
	struct stat		 sb;
	ucl_object_t		*o;
	const ucl_object_t	*e, *expires;
	ucl_object_iter_t	 it;
	const char		*h, *n;
	unsigned int		 b;
	int			 k, count;

	if (tokens_stat(&sb) == -1) {
		if (ntokens != 0)
			cyang_changed("tokens");
		ntokens = 0;
		memset(&tokens_mtime, 0, sizeof(tokens_mtime));
		return;
	}
	if (sb.st_mtim.tv_sec == tokens_mtime.tv_sec &&
	    sb.st_mtim.tv_nsec == tokens_mtime.tv_nsec)
		return;
	cyang_changed("tokens");
	tokens_mtime = sb.st_mtim;
	count = ntokens;
	memcpy(previous, tokens, (size_t)count * sizeof(previous[0]));
	ntokens = 0;
	if ((o = store_load(TOKENS_FILE)) == NULL)
		return;
	it = NULL;
	while ((e = ucl_object_iterate(ucl_object_lookup(o, "tokens"), &it,
	    true)) != NULL && ntokens < TOKENS_MAX) {
		if ((h = ucl_object_tostring(ucl_object_lookup(e, "hash"))) ==
		    NULL || strlen(h) != 64)
			continue;
		for (k = 0; k < 32; k++) {
			if (sscanf(h + 2 * k, "%2x", &b) != 1)
				break;
			tokens[ntokens].hash[k] = (uint8_t)b;
		}
		if (k < 32)
			continue;
		hex(tokens[ntokens].hash, 8, tokens[ntokens].id);
		n = ucl_object_tostring(ucl_object_lookup(e, "name"));
		snprintf(tokens[ntokens].name, sizeof(tokens[ntokens].name),
		    "%s", n != NULL ? n : "");
		tokens[ntokens].created = ucl_object_toint(ucl_object_lookup(e,
		    "created"));
		tokens[ntokens].last = tokens[ntokens].written =
		    ucl_object_toint(ucl_object_lookup(e, "last"));
		for (int i = 0; i < count; i++)
			if (memcmp(tokens[ntokens].hash, previous[i].hash,
			    sizeof(previous[i].hash)) == 0) {
				tokens[ntokens].last = MAX(tokens[ntokens].last,
				    previous[i].last);
				break;
			}
		expires = ucl_object_lookup(e, "expires");
		/* Existing paired grants have expires and paired-tenant.
		 * An unmarked deadline must never become an ordinary token. */
		tokens[ntokens].paired = ucl_object_lookup(e,
		    "paired-tenant") != NULL;
		if (!valid_deadline(e))
			continue;
		tokens[ntokens].expires = ucl_object_toint(expires);
		if (!deck_valid(e))
			continue;
		tokens[ntokens].deck_v1 = ucl_object_lookup(e,
		    "paired-origin") != NULL;
		tokens[ntokens].tenant[0] = '\0';
		if (tokens[ntokens].paired &&
		    ((n = ucl_str(e, "paired-tenant")) == NULL ||
		    !name_copy(tokens[ntokens].tenant,
		    sizeof(tokens[ntokens].tenant), n)))
			continue;
		tokens[ntokens].write = ucl_flag(e, "write");
		/* A maker whose name or id would not fit is no one: the
		 * token then reaches nothing (users.c). */
		tokens[ntokens].maker[0] = tokens[ntokens].maker_id[0] = '\0';
		if (ucl_str(e, "maker") != NULL && (!name_copy(
		    tokens[ntokens].maker, sizeof(tokens[ntokens].maker),
		    ucl_str(e, "maker")) || (ucl_str(e, "maker_id") != NULL &&
		    !name_copy(tokens[ntokens].maker_id,
		    sizeof(tokens[ntokens].maker_id), ucl_str(e, "maker_id"))))) {
			snprintf(tokens[ntokens].maker,
			    sizeof(tokens[ntokens].maker), "-");
			snprintf(tokens[ntokens].maker_id,
			    sizeof(tokens[ntokens].maker_id), "-");
		}
		ntokens++;
	}
	ucl_object_unref(o);
}

void
tokens_saved(void)
{

	tokens_refresh();
	acl_publish();
}

void
tokens_usage_done(void)
{

	usage_pending = false;
}

/* Pass only the hashes and timestamps to the background writer. */
static void
token_used(struct token *t, bool force)
{
	ucl_object_t	*used;
	time_t		 now;
	char		 hash[65];

	now = time(NULL);
	t->last = MAX(t->last, now);
	if (usage_pending || (!force && now - usage_queued < TOKEN_SAVE))
		return;
	used = ucl_object_typed_new(UCL_OBJECT);
	for (int i = 0; i < ntokens; i++) {
		if (tokens[i].last <= tokens[i].written)
			continue;
		hex(tokens[i].hash, sizeof(tokens[i].hash), hash);
		put(used, hash, ucl_object_fromint(tokens[i].last));
	}
	if (used->len == 0) {
		ucl_object_unref(used);
		return;
	}
	usage_queued = now;
	usage_pending = true;
	cyang_tokens_used(used);
}

static bool
token_live(const struct token *t)
{

	if (t->expires != 0 && t->expires <= time(NULL))
		return (false);
	return (!t->paired || (!cluster_on() &&
	    t->maker[0] != '\0' && t->maker_id[0] != '\0' &&
	    user_console(t->maker) == CROLE_OWNER &&
	    strcmp(user_id(t->maker), t->maker_id) == 0 &&
	    strcmp(user_tenant(t->maker), t->tenant) == 0));
}

/* The request's bearer token, if one of ours; NULL else. */
static struct token *
token_of(struct http_request *req)
{
	const char	*v;
	uint8_t		 h[32];
	int		 i;

	if (!http_request_header(req, "authorization", &v) ||
	    strncmp(v, "Bearer ", 7) != 0)
		return (NULL);
	v += 7;
	if ((strncmp(v, TOKEN_PREFIX, strlen(TOKEN_PREFIX)) != 0 &&
	    strncmp(v, TOKEN_WPREFIX, strlen(TOKEN_WPREFIX)) != 0) ||
	    strlen(v) != strlen(TOKEN_PREFIX) + 64)
		return (NULL);
	tokens_refresh();
	digest(v, h);
	for (i = 0; i < ntokens; i++)
		if (timingsafe_bcmp(tokens[i].hash, h, sizeof(h)) == 0 &&
		    tokens[i].write == (strncmp(v, TOKEN_WPREFIX,
		    strlen(TOKEN_WPREFIX)) == 0) && token_live(&tokens[i]))
			return (&tokens[i]);
	return (NULL);
}

/* Discovery accepts both paired kinds. Only TOKEN_READ sponsors a review. */
int
token_deck_kind(struct http_request *req, char id[17], char owner[USER_ID_LEN],
    int64_t *expires, struct deck_access *access)
{
	struct token *t;

	if ((t = token_of(req)) == NULL || !t->paired)
		return (TOKEN_NONE);
	strlcpy(id, t->id, 17);
	strlcpy(owner, t->maker_id, USER_ID_LEN);
	*expires = t->expires;
	if (access != NULL) {
		access->v1 = t->deck_v1;
		access->write = t->write;
		/* Only validated v1 lifetimes have a remembered duration. */
		access->days = t->deck_v1 ? (t->expires - t->created) / 86400 : 0;
	}
	token_used(t, false);
	return (t->write ? TOKEN_WRITE : TOKEN_READ);
}

/*
 * What the request's bearer token may do: TOKEN_NONE (no token of
 * ours), TOKEN_READ or TOKEN_WRITE.  Its use is noted.
 */
int
token_kind(struct http_request *req)
{
	struct token	*t;

	if ((t = token_of(req)) == NULL)
		return (TOKEN_NONE);
	token_used(t, false);
	return (t->write ? TOKEN_WRITE : TOKEN_READ);
}

/*
 * A write token typed to sign in with (auth.c): its name, and its id
 * into id; NULL when it is not one of ours, or reads only.
 */
const char *
token_login(const char *v, char *id, size_t idlen)
{
	uint8_t	 h[32];
	int	 i;

	if (strncmp(v, TOKEN_WPREFIX, strlen(TOKEN_WPREFIX)) != 0 ||
	    strlen(v) != strlen(TOKEN_WPREFIX) + 64)
		return (NULL);
	tokens_refresh();
	digest(v, h);
	for (i = 0; i < ntokens; i++)
		if (tokens[i].write && token_live(&tokens[i]) &&
		    timingsafe_bcmp(tokens[i].hash, h, sizeof(h)) == 0) {
			snprintf(id, idlen, "%s", tokens[i].id);
			token_used(&tokens[i], true);
			return (tokens[i].name);
		}
	return (NULL);
}

/* What the token of id is: TOKEN_NONE when there is none. */
int
token_kind_of(const char *id)
{
	int	i;

	tokens_refresh();
	for (i = 0; i < ntokens; i++)
		if (strcmp(tokens[i].id, id) == 0 && token_live(&tokens[i]))
			return (tokens[i].write ? TOKEN_WRITE : TOKEN_READ);
	return (TOKEN_NONE);
}

/* What the token of id is, its maker's name and id into *makerp and
 * *midp ("" none): TOKEN_NONE when there is none.  On the loop. */
int
token_maker_of(const char *id, const char **makerp, const char **midp)
{
	int	i;

	*makerp = *midp = "";
	tokens_refresh();
	for (i = 0; i < ntokens; i++)
		if (strcmp(tokens[i].id, id) == 0 && token_live(&tokens[i])) {
			*makerp = tokens[i].maker;
			*midp = tokens[i].maker_id;
			return (tokens[i].write ? TOKEN_WRITE : TOKEN_READ);
		}
	return (TOKEN_NONE);
}

/* The tokens as the threads judge by them (users.c). The periodic ACL
 * snapshot also advances the generation when a token expires. */
ucl_object_t *
tokens_acl(void)
{
	ucl_object_t	*o, *e;
	int		 i;

	tokens_refresh();
	o = ucl_object_typed_new(UCL_OBJECT);
	for (i = 0; i < ntokens; i++) {
		if (tokens[i].expires != 0 && tokens[i].expires <= time(NULL))
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "kind", ucl_object_fromstring(tokens[i].write ?
		    "write" : "read"));
		put(e, "maker", ucl_object_fromstring(tokens[i].maker));
		put(e, "maker_id", ucl_object_fromstring(tokens[i].maker_id));
		if (tokens[i].expires != 0)
			put(e, "expires", ucl_object_fromint(tokens[i].expires));
		if (tokens[i].paired)
			put(e, "paired-tenant",
			    ucl_object_fromstring(tokens[i].tenant));
		put(o, tokens[i].id, e);
	}
	return (o);
}

static const ucl_object_t *
stored_token(const ucl_object_t *doc, const char *id)
{
	const ucl_object_t	*e;
	ucl_object_iter_t	 it = NULL;
	const char		*hash;

	if (strlen(id) != 16)
		return (NULL);
	while ((e = ucl_object_iterate(ucl_object_lookup(doc, "tokens"),
	    &it, true)) != NULL) {
		hash = ucl_str(e, "hash");
		if (hash != NULL && strlen(hash) == 64 && strncasecmp(hash, id,
		    16) == 0)
			return (e);
	}
	return (NULL);
}

/* From a task, check the saved token without touching the loop's cache. */
bool
token_write_kept(const char *id)
{
	ucl_object_t	*doc;
	const ucl_object_t *e;
	bool		 found;

	doc = store_load(TOKENS_FILE);
	e = stored_token(doc, id);
	found = ucl_flag(e, "write") && valid_deadline(e) && deck_valid(e) &&
	    (!cluster_on() || ucl_object_lookup(e, "paired-tenant") == NULL);
	ucl_object_unref(doc);
	return (found);
}

/*
 * The request's bearer token as whom it acts for: P_RTOKEN or P_WTOKEN
 * with its id; false when it carries none of ours.
 */
bool
token_principal(struct http_request *req, struct principal *p)
{
	struct token	*t;

	if ((t = token_of(req)) == NULL)
		return (false);
	memset(p, 0, sizeof(*p));
	p->kind = t->write ? P_WTOKEN : P_RTOKEN;
	(void)name_copy(p->name, sizeof(p->name), t->id);
	return (true);
}

/* Whether the write token of id is still there. */
bool
token_alive(const char *id)
{
	int	i;

	tokens_refresh();
	for (i = 0; i < ntokens; i++)
		if (tokens[i].write && strcmp(tokens[i].id, id) == 0 &&
		    token_live(&tokens[i]))
			return (true);
	return (false);
}

/* Who a write token's request is, for the audit trail; NULL else. */
const char *
token_who(struct http_request *req)
{
	static char	 who[sizeof(((struct token *)0)->name) + 16];
	struct token	*t;

	if ((t = token_of(req)) == NULL || !t->write)
		return (NULL);
	snprintf(who, sizeof(who), "API token %s (%s)", t->id, t->name);
	return (who);
}

/* Take the lock before reading the latest token list. */
static int
tokens_open(struct store_lock *lock, ucl_object_t **docp, char *why, size_t len)
{

	if (!store_lock_take(lock, TOKENS_LOCK)) {
		snprintf(why, len, "could not lock the tokens");
		return (503);
	}
	if ((*docp = store_load_list(TOKENS_FILE, "tokens")) == NULL) {
		store_lock_give(lock);
		snprintf(why, len, "the saved tokens could not be read");
		return (500);
	}
	return (0);
}

static ucl_object_t *
tokens_change(struct http_request *req)
{
	struct principal	 p;
	ucl_object_t		*change;

	req_principal(req, &p);
	change = ucl_object_typed_new(UCL_OBJECT);
	put(change, "author", principal_record(&p));
	return (change);
}

static bool
tokens_authorized(const ucl_object_t *change, struct principal *p,
    struct store_lock *lock)
{

	return (principal_of_record(ucl_object_lookup(change, "author"), p) &&
	    principal_console_current(p, lock) == CROLE_OWNER);
}

ucl_object_t *
tokens_yang_create(struct http_request *req, const ucl_object_t *in)
{
	ucl_object_t	*change;
	const char	*value;

	change = tokens_change(req);
	if ((value = ucl_str(in, "name")) != NULL)
		put(change, "name", ucl_object_fromstring(value));
	if ((value = ucl_str(in, "kind")) != NULL)
		put(change, "kind", ucl_object_fromstring(value));
	if (ucl_object_lookup(in, "lifetime") != NULL)
		put(change, "lifetime", ucl_object_copy(ucl_object_lookup(in,
		    "lifetime")));
	return (change);
}

static ucl_object_t *
tokens_prune(ucl_object_t *doc)
{
	const ucl_object_t	*list, *e, *expires;
	ucl_object_t		*kept;
	ucl_object_iter_t	 it = NULL;
	time_t			 now;

	now = time(NULL);
	list = ucl_object_lookup(doc, "tokens");
	kept = ucl_object_typed_new(UCL_ARRAY);
	while ((e = ucl_object_iterate(list, &it, true)) != NULL) {
		expires = ucl_object_lookup(e, "expires");
		if (expires != NULL && ucl_object_type(expires) == UCL_INT &&
		    ucl_object_toint(expires) <= now)
			continue;
		ucl_array_append(kept, ucl_object_ref(e));
	}
	ucl_object_replace_key(doc, kept, "tokens", 0, false);
	return (kept);
}

static int
tokens_issue(const ucl_object_t *change, const char *tenant,
    time_t deadline, const struct deck_access *deck, ucl_object_t **out,
    char *why, size_t len)
{
	struct store_lock	 lock;
	struct principal	 maker;
	struct timespec		 now;
	ucl_object_t		*doc, *e, *list;
	const char		*name, *kind;
	char			 value[TOKEN_LEN], hash[65], label[65];
	uint8_t			 raw[32];
	bool			 write;
	int			 rc;
	const ucl_object_t	*ttl;
	int64_t			 created, expires = 0;

	ttl = ucl_object_lookup(change, "lifetime");
	if (ttl != NULL && (ucl_object_type(ttl) != UCL_INT ||
	    ucl_object_toint(ttl) < 1 || ucl_object_toint(ttl) > 31536000)) {
		snprintf(why, len, "lifetime must be 1 to 31536000 seconds");
		return (400);
	}
	name = ucl_str(change, "name");
	kind = ucl_str(change, "kind");
	if (name == NULL || name[0] == '\0' || strlen(name) > 64) {
		snprintf(why, len, "a token has a name of 1 to 64 characters");
		return (400);
	}
	if (kind != NULL && strcmp(kind, "read") != 0 && strcmp(kind,
	    "write") != 0) {
		snprintf(why, len, "a token's kind is read or write");
		return (400);
	}
	if ((rc = tokens_open(&lock, &doc, why, len)) != 0)
		return (rc);
	list = tokens_prune(doc);
	if (!principal_of_record(ucl_object_lookup(change, "author"), &maker) ||
	    principal_console_current_tenant(&maker, &lock, tenant) !=
	    CROLE_OWNER) {
		snprintf(why, len, "a token is made by a console owner, whose "
		    "reach it never exceeds");
		rc = 403;
	} else if (tenant != NULL && (clock_gettime(CLOCK_MONOTONIC,
	    &now) != 0 || now.tv_sec >= deadline)) {
		snprintf(why, len, "the pairing request expired");
		rc = 410;
	} else if (ucl_array_size(list) >= TOKENS_MAX) {
		snprintf(why, len, "%d tokens at most: delete one first",
		    TOKENS_MAX);
		rc = 409;
	} else {
		write = deck != NULL ? deck->write :
		    kind != NULL && strcmp(kind, "write") == 0;
		arc4random_buf(raw, sizeof(raw));
		memcpy(value, write ? TOKEN_WPREFIX : TOKEN_PREFIX,
		    strlen(TOKEN_PREFIX));
		hex(raw, sizeof(raw), value + strlen(TOKEN_PREFIX));
		digest(value, raw);
		hex(raw, sizeof(raw), hash);
		explicit_bzero(raw, sizeof(raw));

		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "hash", ucl_object_fromstring(hash));
		if (deck != NULL && deck->v1) {
			snprintf(label, sizeof(label), "%s Arcana Deck · %.16s",
			    deck->days ? "Remembered" : "Paired", hash);
			name = label;
		}
		put(e, "name", ucl_object_fromstring(name));
		created = time(NULL);
		put(e, "created", ucl_object_fromint(created));
		put(e, "last", ucl_object_fromint(0));
		put(e, "write", ucl_object_frombool(write));
		put(e, "maker", ucl_object_fromstring(maker.name));
		put(e, "maker_id", ucl_object_fromstring(maker.uid));
		if (tenant != NULL) {
			expires = created + (deck->days ? deck->days * 86400 :
			    TOKEN_PAIR_TTL);
			put(e, "expires", ucl_object_fromint(expires));
			if (deck->v1)
				put(e, "paired-origin", ucl_object_fromstring(cfg.origin));
			put(e, "paired-tenant", ucl_object_fromstring(tenant));
		} else if (ttl != NULL) {
			expires = created + ucl_object_toint(ttl);
			put(e, "expires", ucl_object_fromint(expires));
			put(e, "api-expiring", ucl_object_frombool(true));
		}
		ucl_array_append(list, e);
		if (store_lock_save(&lock, TOKENS_FILE, doc) != 0) {
			snprintf(why, len, "the token could not be written");
			rc = 500;
		} else {
			*out = ucl_object_typed_new(UCL_OBJECT);
			put(*out, "id", ucl_object_fromlstring(hash, 16));
			put(*out, "token", ucl_object_fromstring(value));
			if (deck != NULL) {
				put(*out, "expires", ucl_object_fromint(expires));
				put(*out, "expires_in", ucl_object_fromint(expires - created));
			} else if (expires != 0)
				put(*out, "expires", yang_time(expires));
		}
		explicit_bzero(value, sizeof(value));
	}
	store_lock_give(&lock);
	ucl_object_unref(doc);
	return (rc);
}

int
tokens_create(const ucl_object_t *change, ucl_object_t **out, char *why,
    size_t len)
{

	return (tokens_issue(change, NULL, 0, NULL, out, why, len));
}

int
tokens_pair_create(const struct principal *owner, const char *tenant,
    time_t deadline, const struct deck_access *deck, ucl_object_t **out,
    char *why, size_t len)
{
	ucl_object_t	*change;
	int		 rc;

	if (tenant == NULL || deck == NULL || (!deck->v1 && deck->write) ||
	    (deck->days != 0 &&
	    (!deck->v1 || (deck->days != 1 && deck->days != 7 &&
	    deck->days != 30))))
		return (400);
	change = ucl_object_typed_new(UCL_OBJECT);
	put(change, "author", principal_record(owner));
	put(change, "name", ucl_object_fromstring("Paired Arcana Deck"));
	put(change, "kind", ucl_object_fromstring(deck->write ? "write" : "read"));
	rc = tokens_issue(change, tenant, deadline, deck, out, why, len);
	ucl_object_unref(change);
	return (rc);
}

/* A use can update an existing token, without changing its permissions. */
static bool
tokens_apply_usage(ucl_object_t *doc, const ucl_object_t *used)
{
	const ucl_object_t	*e, *v;
	ucl_object_iter_t	 it = NULL;
	const char		*hash;
	char			 key[65];
	int64_t			 at;
	bool			 dirty = false;

	while ((e = ucl_object_iterate(ucl_object_lookup(doc, "tokens"), &it,
	    true)) != NULL) {
		if ((hash = ucl_str(e, "hash")) == NULL || strlen(hash) != 64)
			continue;
		for (size_t i = 0; i < sizeof(key) - 1; i++)
			key[i] = tolower((unsigned char)hash[i]);
		key[sizeof(key) - 1] = '\0';
		if ((v = ucl_object_lookup(used, key)) == NULL)
			continue;
		at = ucl_object_toint(v);
		if (at > ucl_object_toint(ucl_object_lookup(e, "last"))) {
			ucl_object_replace_key((ucl_object_t *)(uintptr_t)e,
			    ucl_object_fromint(at), "last", 0, false);
			dirty = true;
		}
	}
	return (dirty);
}

/* A deletion applies to all named tokens in a single save. */
static int
tokens_remove(ucl_object_t *doc, const ucl_object_t *ids, char *why, size_t len)
{
	const ucl_object_t	*e;
	ucl_object_t		*kept;
	ucl_object_iter_t	 it = NULL;
	const char		*hash;
	char			 id[17];

	while ((e = ucl_object_iterate(ids, &it, true)) != NULL)
		if (stored_token(doc, ucl_object_key(e)) == NULL) {
			snprintf(why, len, "no such token");
			return (404);
		}
	it = NULL;
	kept = ucl_object_typed_new(UCL_ARRAY);
	while ((e = ucl_object_iterate(ucl_object_lookup(doc, "tokens"), &it,
	    true)) != NULL) {
		hash = ucl_str(e, "hash");
		if (hash != NULL && strlen(hash) == 64) {
			for (size_t i = 0; i < sizeof(id) - 1; i++)
				id[i] = tolower((unsigned char)hash[i]);
			id[sizeof(id) - 1] = '\0';
			if (ucl_object_lookup(ids, id) != NULL)
				continue;
		}
		ucl_array_append(kept, ucl_object_ref(e));
	}
	ucl_object_replace_key(doc, kept, "tokens", 0, false);
	return (0);
}

int
tokens_save(const ucl_object_t *change, char *why, size_t len)
{
	struct store_lock	 lock;
	struct principal	 actor;
	ucl_object_t		*doc;
	const ucl_object_t	*used, *ids, *e;
	ucl_object_iter_t	 it = NULL;
	bool			 save = false;
	int			 rc;

	if ((rc = tokens_open(&lock, &doc, why, len)) != 0)
		return (rc);
	used = ucl_object_lookup(change, "used");
	ids = ucl_object_lookup(change, "remove");
	if (used != NULL)
		save = tokens_apply_usage(doc, used);
	else if (!tokens_authorized(change, &actor, &lock)) {
		snprintf(why, len, "the caller can no longer remove tokens");
		rc = 403;
	} else {
		rc = tokens_remove(doc, ids, why, len);
		save = rc == 0;
	}
	if (save && store_lock_save(&lock, TOKENS_FILE, doc) != 0) {
		snprintf(why, len, "the tokens could not be written");
		rc = 500;
	}
	store_lock_give(&lock);
	ucl_object_unref(doc);
	if (rc == 0 && ids != NULL)
		while ((e = ucl_object_iterate(ids, &it, true)) != NULL)
			log_msg(LOG_NOTICE, "token %s deleted", ucl_object_key(e));
	return (rc);
}

/* ---- arcana-console's tokens (cyang.c) ------------------------------- */

/* arcana-console:tokens's value: each token, never its value. */
ucl_object_t *
tokens_yang(void)
{
	ucl_object_t	*o, *a, *e;
	int		 i;

	tokens_refresh();
	a = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < ntokens; i++) {
		if (tokens[i].expires != 0 && tokens[i].expires <= time(NULL))
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "id", ucl_object_fromstring(tokens[i].id));
		put(e, "name", ucl_object_fromstring(tokens[i].name));
		put(e, "kind", ucl_object_fromstring(tokens[i].write ?
		    "write" : "read"));
		put(e, "created", yang_time(tokens[i].created));
		if (tokens[i].expires != 0)
			put(e, "expires", yang_time(tokens[i].expires));
		if (tokens[i].last != 0)
			put(e, "last-used", yang_time(tokens[i].last));
		ucl_array_append(a, e);
	}
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "token", a);
	return (o);
}

/* The create action alone makes a token. An edit can only delete. */
int
tokens_yang_changes(struct http_request *req, const ucl_object_t *was,
    const ucl_object_t *now, ucl_object_t **changes, char *why, size_t len)
{
	const ucl_object_t	*old, *new, *e, *f;
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*ids;
	const char		*id, *kind;

	old = ucl_object_lookup(was, "token");
	new = ucl_object_lookup(now, "token");
	while ((e = ucl_object_iterate(new, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if ((f = cyang_entry(old, "id", id)) == NULL) {
			snprintf(why, len, "a token is made by the create "
			    "action, its value said once");
			return (400);
		}
		kind = ucl_str(e, "kind");
		if (strcmp(ucl_str(f, "name"), ucl_str(e, "name")) != 0 ||
		    strcmp(ucl_str(f, "kind"), kind != NULL ? kind : "read")
		    != 0) {
			snprintf(why, len, "a token's name and kind are kept: "
			    "make another");
			return (400);
		}
	}
	ids = ucl_object_typed_new(UCL_OBJECT);
	it = NULL;
	while ((f = ucl_object_iterate(old, &it, true)) != NULL) {
		id = ucl_str(f, "id");
		if (cyang_entry(new, "id", id) == NULL)
			put(ids, id, ucl_object_frombool(true));
	}
	if (ids->len == 0) {
		ucl_object_unref(ids);
		return (0);
	}
	*changes = tokens_change(req);
	put(*changes, "remove", ids);
	return (0);
}
