/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Updates: the console asks the release feed, in a task thread, for the
 * newest version, remembers the answer for a while, and tells the UI
 * when a newer one exists.  It does not replace itself: the console runs
 * unprivileged, and how it is updated depends on how it was installed
 * (the package, or the container image); the UI says which.
 */

#include <sys/param.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <fetch.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "console.h"
#include "console_version.h"
#include "yhostjson.h"

#define	UPDATE_CACHE	(6 * 60 * 60)
#define	UPDATE_MAX	(64 * 1024)
#define	NOTES_CACHE	(5 * 60)

struct check {
	struct task	 task;
	char		 latest[64];
	char		 url[512];
	char		 error[256];
	const char	*feed;
};

struct update_wait {
	TAILQ_ENTRY(update_wait) link;
	struct http_request	*req;
};

static struct check *checking;
static TAILQ_HEAD(, update_wait) update_waiters =
    TAILQ_HEAD_INITIALIZER(update_waiters);

static struct {
	char		 latest[64];
	char		 url[512];
	char		 error[256];
	time_t		 checked;
	const char	*feed;
} cache;

static bool
source_same(const char *a, const char *b)
{

	return (a == NULL || b == NULL ? a == b : strcmp(a, b) == 0);
}

static void
update_cache_refresh(void)
{

	if (source_same(cache.feed, cfg.update_url))
		return;
	memset(&cache, 0, sizeof(cache));
	cache.feed = cfg.update_url;
}

/* Is version a newer than b?  "v1.2.3" and "1.2.3" compare as numbers. */
static int
newer(const char *a, const char *b)
{
	char	*ea, *eb;
	long	x, y;

	if (*a == 'v')
		a++;
	if (*b == 'v')
		b++;
	for (;;) {
		x = strtol(a, &ea, 10);
		y = strtol(b, &eb, 10);
		if (x != y)
			return (x > y);
		if (*ea != '.' || *eb != '.')
			return (0);
		a = ea + 1;
		b = eb + 1;
	}
}

/* In a task thread: the release feed's newest tag. */
static int
check_run(struct task *t)
{
	struct check		*c;
	struct ucl_parser	*p;
	ucl_object_t		*o;
	const char		*tag, *url;
	FILE			*fp;
	char			*buf;
	size_t			 len, n;

	c = (struct check *)t;
	/* Bound the wait for a feed that takes the connection and stalls. */
	fetchTimeout = 30;
	if ((fp = fetchGetURL(c->feed, "")) == NULL) {
		snprintf(c->error, sizeof(c->error), "%s", fetchLastErrString);
		return (WEB_OK);
	}
	if ((buf = malloc(UPDATE_MAX)) == NULL) {
		fclose(fp);
		snprintf(c->error, sizeof(c->error), "out of memory");
		return (WEB_OK);
	}
	for (len = 0; len < UPDATE_MAX - 1; len += n)
		if ((n = fread(buf + len, 1, UPDATE_MAX - 1 - len, fp)) == 0)
			break;
	buf[len] = '\0';
	fclose(fp);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	o = NULL;
	if (ucl_parser_add_string(p, buf, len))
		o = ucl_parser_get_object(p);
	ucl_parser_free(p);
	free(buf);
	tag = o != NULL ? ucl_str(o, "tag_name") : NULL;
	url = o != NULL ? ucl_str(o, "html_url") : NULL;
	if (tag == NULL || !isdigit((unsigned char)tag[*tag == 'v']))
		snprintf(c->error, sizeof(c->error), "%s: no release tag in "
		    "the answer", c->feed);
	else {
		strlcpy(c->latest, tag, sizeof(c->latest));
		strlcpy(c->url, url != NULL ? url : "", sizeof(c->url));
	}
	if (o != NULL)
		ucl_object_unref(o);
	return (WEB_OK);
}

static int
reply(struct http_request *req)
{
	ucl_object_t	*o;

	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_fromstring(ARCW_VERSION), "current",
	    0, false);
	ucl_object_insert_key(o, ucl_object_frombool(cache.feed != NULL),
	    "enabled", 0, false);
	if (cache.latest[0] != '\0') {
		ucl_object_insert_key(o, ucl_object_fromstring(cache.latest),
		    "latest", 0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(cache.url),
		    "url", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(newer(cache.latest,
		    ARCW_VERSION)), "newer", 0, false);
	}
	if (cache.error[0] != '\0')
		ucl_object_insert_key(o, ucl_object_fromstring(cache.error),
		    "error", 0, false);
	if (cache.checked != 0)
		ucl_object_insert_key(o, ucl_object_fromint(cache.checked),
		    "checked", 0, false);
	return (reply_json(req, 200, o));
}

void
api_update_free(struct http_request *req)
{
	struct update_wait	*w;

	if ((w = req->hdlr_extra) == NULL)
		return;
	TAILQ_REMOVE(&update_waiters, w, link);
	req->hdlr_extra = NULL;
	free(w);
}

static void
check_done(struct task *task)
{
	struct check		*c;
	struct http_request	*req;

	c = (struct check *)task;
	config_refresh();
	update_cache_refresh();
	if (source_same(cache.feed, c->feed)) {
		cache.checked = time(NULL);
		strlcpy(cache.error, c->error, sizeof(cache.error));
		if (c->latest[0] != '\0') {
			strlcpy(cache.latest, c->latest, sizeof(cache.latest));
			strlcpy(cache.url, c->url, sizeof(cache.url));
		}
	}
	task_destroy(task);
	free(c);
	checking = NULL;
	while (!TAILQ_EMPTY(&update_waiters)) {
		req = TAILQ_FIRST(&update_waiters)->req;
		api_update_free(req);
		http_request_wakeup(req);
	}
}

/* GET arcana-console's update: the newest release against this one. */
int
api_update(struct http_request *req)
{
	struct update_wait	*w;
	struct check		*c;

	if (!guard(req, false))
		return (WEB_OK);
	update_cache_refresh();
	if (cache.feed == NULL || time(NULL) - cache.checked < UPDATE_CACHE)
		return (reply(req));
	w = xcalloc(1, sizeof(*w));
	w->req = req;
	req->hdlr_extra = w;
	TAILQ_INSERT_TAIL(&update_waiters, w, link);
	http_request_sleep(req);
	/* libfetch shares its timeout and last error across threads. */
	if (checking == NULL) {
		c = checking = xcalloc(1, sizeof(*c));
		/* Settings keep the captured URL alive through edits. */
		c->feed = cache.feed;
		task_create(&c->task, check_run);
		task_bind_callback(&c->task, check_done);
		task_run(&c->task);
	}
	return (WEB_RETRY);
}

/* ---- What is new in the repository ---------------------------------- */

struct notes_source {
	char		 sid[9];
	char		*uri, *peer;
	const char	*repo, *ref, *key;
};

/* The cached answer belongs to one host and one repository configuration. */
static struct {
	struct notes_source	 source;
	ucl_object_t		*ans;
	time_t			 at;
} notes;

struct notes_read {
	struct task		 task;
	TAILQ_ENTRY(notes_read) link;
	struct http_request	*queued;
	struct notes_source	 source;
	ucl_object_t		*ans;
	char			 why[512];
	bool			 started;
};

/* An Agent's fetch rewrites its Git cache. Start one notes read at a time. */
static TAILQ_HEAD(, notes_read) notes_reads =
    TAILQ_HEAD_INITIALIZER(notes_reads);

static bool
notes_source_matches(const struct notes_source *source, const struct server *s)
{

	return (strcmp(source->sid, s->id) == 0 &&
	    strcmp(source->uri, s->uri) == 0 &&
	    source_same(source->peer, s->peer_name) &&
	    source_same(source->repo, cfg.agent_source) &&
	    source_same(source->ref, cfg.agent_ref) &&
	    source_same(source->key, cfg.agent_ssh_key));
}

static int
notes_read_run(struct task *task)
{
	struct notes_read	*w = (struct notes_read *)task;
	struct notes_source	*source = &w->source;
	cbl_conn		*conn;
	cbl_tls			*tls;
	char			*uri, *peer;
	bool			 same;
	int			 error;

	if (!principal_host_endpoint(&task->who, source->sid, ROLE_VIEWER,
	    &uri, &peer))
		return (404);
	same = strcmp(source->uri, uri) == 0 && source_same(source->peer, peer);
	free(uri);
	free(peer);
	if (!same)
		return (409);
	if (hosts_connect(source->uri, source->peer, &conn, &tls) != NULL)
		return (502);
	error = yh_source_log(conn, source->repo, source->ref, NULL,
	    source->key, 100, &w->ans, w->why, sizeof(w->why));
	hosts_release(source->uri, source->peer, conn, tls,
	    error == 0 || error == EPERM);
	return (error == 0 && w->ans != NULL ? 0 : 502);
}

/* Release the next reader when the task ends or a queued request leaves. */
static void
notes_read_leave(struct notes_read *w)
{
	bool head;

	if (w->queued == NULL)
		return;
	head = TAILQ_FIRST(&notes_reads) == w;
	TAILQ_REMOVE(&notes_reads, w, link);
	w->queued = NULL;
	if (head && (w = TAILQ_FIRST(&notes_reads)) != NULL)
		http_request_wakeup(w->queued);
}

void
api_update_notes_free(struct http_request *req)
{
	struct notes_read *w = req->hdlr_extra;

	if (w == NULL || (w->started && !task_finished(&w->task)))
		return;
	notes_read_leave(w);
	if (w->started)
		task_destroy(&w->task);
	ucl_object_unref(w->ans);
	free(w->source.uri);
	free(w->source.peer);
	free(w);
	req->hdlr_extra = NULL;
}

/* Is version b named in subject s, as "<component> <b>" and no more? */
static bool
names_version(const char *s, const char *component, const char *b)
{
	const char	*p;
	char		 key[96];
	size_t		 n;

	if (s == NULL || b == NULL || b[0] == '\0')
		return (false);
	snprintf(key, sizeof(key), "%s %s", component, b[0] == 'v' ? b + 1 : b);
	n = strlen(key);
	for (p = s; (p = strstr(p, key)) != NULL; p++)
		if ((p == s || !isalnum((unsigned char)p[-1])) && !isdigit(
		    (unsigned char)p[n]) && p[n] != '.')
			return (true);
	return (false);
}

/*
 * GET update-notes?component=console|agent&from=VERSION[&to=VERSION]:
 * what is new in the repository since the version running, for the
 * update boxes and the What's new tab.  The host the console runs on
 * (reached by its local socket), else the first, reads the
 * repository's latest commits and tags (source-log); the tags with
 * messages are the release notes, when any is newer than the version;
 * else the commits are, each marked new when it came after the one
 * that brought the version (its subject names "<component> <version>",
 * as every commit that bumps one does), and that one marked here.
 * With to, only what is up to the version named.  The host's answer
 * is kept five minutes, unless fresh is asked.
 */
static int
notes_reply(struct http_request *req, const struct server *s)
{
	ucl_object_t		*out, *list, *n;
	const ucl_object_t	*e, *tagl, *logl;
	ucl_object_iter_t	 it;
	const char		*comp, *from, *to;
	char			*v;
	int			 ntags;
	bool			 usetags, before_from, after_to;

	comp = "console";
	if (http_argument_get_string(req, "component", &v) && strcmp(v,
	    "agent") == 0)
		comp = "agent";
	from = to = NULL;
	if (http_argument_get_string(req, "from", &v) && v[0] != '\0')
		from = v;
	if (http_argument_get_string(req, "to", &v) && v[0] != '\0')
		to = v;
	list = ucl_object_typed_new(UCL_ARRAY);
	tagl = ucl_object_lookup(notes.ans, "tags");
	logl = ucl_object_lookup(notes.ans, "log");
	/* The tags with messages: the release notes, when any is newer. */
	ntags = 0;
	usetags = false;
	it = NULL;
	while ((e = ucl_object_iterate(tagl, &it, true)) != NULL) {
		if (ucl_str(e, "name") == NULL || ucl_str(e, "message") == NULL ||
		    ucl_str(e, "message")[0] == '\0')
			continue;
		ntags++;
		if (from == NULL || newer(ucl_str(e, "name"), from))
			usetags = true;
	}
	if (usetags) {
		it = NULL;
		while ((e = ucl_object_iterate(tagl, &it, true)) != NULL) {
			const char	*name = ucl_str(e, "name");

			if (name == NULL || ucl_str(e, "message") == NULL ||
			    ucl_str(e, "message")[0] == '\0')
				continue;
			n = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(n, ucl_object_fromstring(name), "id", 0,
			    false);
			ucl_object_insert_key(n, ucl_object_fromint(ucl_object_toint(
			    ucl_object_lookup(e, "time"))), "when", 0, false);
			ucl_object_insert_key(n, ucl_object_fromstring(name), "title",
			    0, false);
			ucl_object_insert_key(n, ucl_object_fromstring(ucl_str(e,
			    "message")), "body", 0, false);
			ucl_object_insert_key(n, ucl_object_frombool((from == NULL ||
			    newer(name, from)) && (to == NULL || !newer(name, to))),
			    "new", 0, false);
			ucl_object_insert_key(n, ucl_object_frombool(from != NULL &&
			    !newer(name, from) && !newer(from, name)), "here", 0,
			    false);
			ucl_array_append(list, n);
		}
	} else {
		/* The commits: new until the one that brought the version. */
		before_from = true;
		after_to = to == NULL;
		it = NULL;
		while ((e = ucl_object_iterate(logl, &it, true)) != NULL) {
			const char	*subj = ucl_str(e, "subject");
			bool		 here;

			if (ucl_str(e, "commit") == NULL || subj == NULL)
				continue;
			if (!after_to && names_version(subj, comp, to))
				after_to = true;
			here = before_from && from != NULL && names_version(subj,
			    comp, from);
			if (here)
				before_from = false;
			n = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(n, ucl_object_fromstring(ucl_str(e,
			    "commit")), "id", 0, false);
			ucl_object_insert_key(n, ucl_object_fromint(ucl_object_toint(
			    ucl_object_lookup(e, "time"))), "when", 0, false);
			ucl_object_insert_key(n, ucl_object_fromstring(subj), "title",
			    0, false);
			ucl_object_insert_key(n, ucl_object_fromstring(ucl_str(e,
			    "body") != NULL ? ucl_str(e, "body") : ""), "body", 0,
			    false);
			ucl_object_insert_key(n, ucl_object_frombool(before_from &&
			    after_to), "new", 0, false);
			ucl_object_insert_key(n, ucl_object_frombool(here), "here", 0,
			    false);
			ucl_array_append(list, n);
		}
	}
	out = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(out, ucl_object_fromstring(comp), "component", 0,
	    false);
	if (from != NULL)
		ucl_object_insert_key(out, ucl_object_fromstring(from), "from", 0,
		    false);
	if (to != NULL)
		ucl_object_insert_key(out, ucl_object_fromstring(to), "to", 0,
		    false);
	ucl_object_insert_key(out, ucl_object_fromstring(usetags ? "tags" :
	    "commits"), "kind", 0, false);
	ucl_object_insert_key(out, ucl_object_fromint(ntags), "tags", 0, false);
	if (ucl_str(notes.ans, "commit") != NULL)
		ucl_object_insert_key(out, ucl_object_fromstring(ucl_str(notes.ans,
		    "commit")), "head", 0, false);
	ucl_object_insert_key(out, ucl_object_fromstring(s->name), "host", 0,
	    false);
	ucl_object_insert_key(out, ucl_object_fromint(notes.at), "read", 0,
	    false);
	ucl_object_insert_key(out, ucl_object_fromstring(notes.source.repo),
	    "source", 0, false);
	ucl_object_insert_key(out, list, "notes", 0, false);
	return (reply_json(req, 200, out));
}

int
api_update_notes(struct http_request *req)
{
	struct notes_read	*w = req->hdlr_extra;
	const struct server	*s, *pick;
	char			*v;
	bool			 fresh;

	if (!guard(req, false))
		return (WEB_OK);
	if (w != NULL && w->started) {
		if (!task_finished(&w->task)) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		notes_read_leave(w);
		if ((s = server_find(w->source.sid)) == NULL || w->task.result ==
		    404)
			return (reply_error(req, 404, "not_found", "no such server"));
		if (!host_allowed(req, s->id, false, false))
			return (WEB_OK);
		if (!notes_source_matches(&w->source, s) || w->task.result == 409)
			return (reply_error(req, 409, "source", "the host or "
			    "repository changed while reading release notes"));
		if (w->task.result != 0)
			return (reply_error(req, 502, "source", "%s: %s", s->name,
			    w->why[0] != '\0' ? w->why : ucl_str(w->ans,
			    "host_keys") != NULL ? "its SSH host key is to be "
			    "confirmed by hand first (Build agent here)" :
			    "the host did not answer"));
		ucl_object_unref(notes.ans);
		free(notes.source.uri);
		free(notes.source.peer);
		notes.ans = ucl_object_ref(w->ans);
		notes.source = w->source;
		w->source = (struct notes_source){0};
		notes.at = time(NULL);
		return (notes_reply(req, s));
	}
	if (cfg.agent_source == NULL)
		return (reply_error(req, 409, "source", "agent_source in "
		    "web.conf names no repository"));
	/* Prefer the local socket among hosts this user can read. */
	pick = NULL;
	for (int i = 0; (s = server_at(i)) != NULL; i++) {
		if (!host_role_ok(req, s->id, false, false))
			continue;
		if (pick == NULL)
			pick = s;
		if (strncmp(s->uri, "unix:", 5) == 0) {
			pick = s;
			break;
		}
	}
	if (pick == NULL)
		return (reply_error(req, 409, "server", "no server to read the "
		    "repository through: add the host the console runs on"));
	fresh = http_argument_get_string(req, "fresh", &v) && v[0] != '\0';
	if (!fresh && notes.ans != NULL && time(NULL) - notes.at <= NOTES_CACHE &&
	    notes_source_matches(&notes.source, pick)) {
		if (w != NULL)
			notes_read_leave(w);
		return (notes_reply(req, pick));
	}
	if (w == NULL) {
		w = xcalloc(1, sizeof(*w));
		req->hdlr_extra = w;
		w->queued = req;
		TAILQ_INSERT_TAIL(&notes_reads, w, link);
	}
	http_request_sleep(req);
	if (w != TAILQ_FIRST(&notes_reads))
		return (WEB_RETRY);
	strlcpy(w->source.sid, pick->id, sizeof(w->source.sid));
	w->source.uri = xstrdup(pick->uri);
	w->source.peer = pick->peer_name != NULL ? xstrdup(pick->peer_name) : NULL;
	/* Settings keep old strings alive. Capture all three on the loop. */
	w->source.repo = cfg.agent_source;
	w->source.ref = cfg.agent_ref;
	w->source.key = cfg.agent_ssh_key;
	w->started = true;
	task_create(&w->task, notes_read_run);
	task_bind_request(&w->task, req);
	task_run(&w->task);
	return (WEB_RETRY);
}
