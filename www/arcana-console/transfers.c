/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * A snapshot sent from one host to another, the console carrying the
 * bytes: a zfs-send stream from the one, a zfs-receive stream to the
 * other, both on the connections the console shares with them.  What
 * comes from the sender is passed on, and the room it took is given
 * back to the sender only once the receiver took it, so the two go as
 * fast as the slower and nothing piles up here.
 *
 *	transfers/start {"from", "snapshot", "since", "recursive",
 *	    "to", "dataset"}: one begun, its id said.
 *	transfers: each with its state (running, done, failed,
 *	    cancelled, interrupted), bytes, error, started and ended.
 *	transfers/transfer=<id>/stop: one running stopped.
 *
 * (arcana-console's, cyang.c.)
 *
 * A transfer has a thread of its own in the worker that began it, and
 * outlives the request.  What each has done is kept in transfers.json,
 * written as it goes, so that every worker lists them and one that
 * the console's restart cut is said to be; a stop asked of another
 * worker is a mark in that file, which the thread looks for.  The
 * same as arcana-console's transfers (cyang.c), begun and stopped by
 * its actions.
 */

#include <sys/param.h>
#include <sys/queue.h>
#include <sys/stat.h>

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "console.h"
#include "ystream.h"

#define	XF_FILE		"transfers.json"
#define	XF_LOCK		"transfers.lock"
#define	XF_KEEP		32	/* the last of them listed */
#define	XF_RUNNING_MAX	4

enum { XF_RUNNING, XF_DONE, XF_FAILED, XF_CANCELLED, XF_INTERRUPTED };
static const char *const xf_states[] = { "running", "done", "failed",
    "cancelled", "interrupted" };

struct xfchunk {
	STAILQ_ENTRY(xfchunk)	 next;
	unsigned char		*p;
	size_t			 len, took;
};

/* One end: the sender's stream or the receiver's. */
struct xfside {
	struct relay		*r;
	cbl_stream		*s;
	bool			 opened, hclosed, closed;
	int			 code;
	char			 why[256];
};

struct relay {
	pthread_mutex_t		 lock;
	pthread_cond_t		 wake;
	STAILQ_HEAD(, xfchunk)	 chunks;
	struct xfside		 from, to;
	/* What the transfer is. */
	uint32_t		 id;
	char			 from_sid[9], to_sid[9];
	char			 from_uri[256], to_uri[256];
	char			 from_peer[256], to_peer[256];	/* "" none */
	char			 snapshot[256], since[256], dataset[256];
	bool			 recursive;
	uint64_t		 bytes;
	time_t			 started;
};

static pthread_mutex_t	xf_slots_lock = PTHREAD_MUTEX_INITIALIZER;
static int		xf_running;

/* A key set: what it was is let go, inserting would keep both. */
static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	(void)ucl_object_delete_key(o, key);
	ucl_object_insert_key(o, v, key, 0, true);
}

/* The latest document. An unreadable file must not be replaced. */
static ucl_object_t *
xf_load(void)
{
	struct stat		 sb;
	char			 path[MAXPATHLEN];
	ucl_object_t		*top;
	const ucl_object_t	*list;

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, XF_FILE);
	if (stat(path, &sb) == 0)
		top = S_ISREG(sb.st_mode) ? store_load(XF_FILE) : NULL;
	else if (errno == ENOENT && lstat(path, &sb) == -1 && errno == ENOENT)
		top = ucl_object_typed_new(UCL_OBJECT);
	else
		top = NULL;
	if (top == NULL)
		return (NULL);
	list = ucl_object_lookup(top, "transfers");
	if (ucl_object_type(top) != UCL_OBJECT ||
	    (list != NULL && ucl_object_type(list) != UCL_ARRAY)) {
		ucl_object_unref(top);
		return (NULL);
	}
	if (list == NULL)
		put(top, "transfers", ucl_object_typed_new(UCL_ARRAY));
	return (top);
}

static ucl_object_t *
xf_entry(ucl_object_t *top, uint32_t id)
{
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*e;

	while ((e = (ucl_object_t *)(uintptr_t)ucl_object_iterate(
	    ucl_object_lookup(top, "transfers"), &it, true)) != NULL)
		if (ucl_object_toint(ucl_object_lookup(e, "id")) == id)
			return (e);
	return (NULL);
}

static bool
xf_is_running(const ucl_object_t *e)
{
	const char	*s;

	return ((s = ucl_str(e, "state")) != NULL && strcmp(s, "running") == 0);
}

static void
xf_status(ucl_object_t *e, const struct relay *r, int state, const char *error,
    time_t ended)
{

	put(e, "state", ucl_object_fromstring(xf_states[state]));
	put(e, "bytes", ucl_object_fromint((int64_t)r->bytes));
	if (error != NULL)
		put(e, "error", ucl_object_fromstring(error));
	if (ended != 0)
		put(e, "ended", ucl_object_fromint(ended));
}

/* Save progress or an ending without replacing a stop from a peer. */
static int
xf_record(const struct relay *r, int state, const char *error, time_t ended,
    bool *cancel)
{
	struct store_lock	 lock;
	ucl_object_t		*top, *e;
	int			 rc = -1;

	if (!store_lock_take(&lock, XF_LOCK))
		return (-1);
	top = xf_load();
	if ((e = xf_entry(top, r->id)) != NULL && xf_is_running(e)) {
		if (cancel != NULL)
			*cancel = ucl_flag(e, "cancel");
		rc = 0;
		if (state != XF_RUNNING || ((cancel == NULL || !*cancel) &&
		    (uint64_t)ucl_object_toint(ucl_object_lookup(e, "bytes")) !=
		    r->bytes)) {
			xf_status(e, r, state, error, ended);
			rc = store_lock_save(&lock, XF_FILE, top);
			if (rc == 0)
				cyang_changed("transfers");
		}
	}
	ucl_object_unref(top);
	store_lock_give(&lock);
	return (rc);
}

static void
xf_free(struct relay *r)
{
	struct xfchunk	*q;

	while ((q = STAILQ_FIRST(&r->chunks)) != NULL) {
		STAILQ_REMOVE_HEAD(&r->chunks, next);
		free(q->p);
		free(q);
	}
	pthread_cond_destroy(&r->wake);
	pthread_mutex_destroy(&r->lock);
	free(r);
	pthread_mutex_lock(&xf_slots_lock);
	xf_running--;
	pthread_mutex_unlock(&xf_slots_lock);
}

/* The callbacks, on the loop that runs the shared connections. */
static void
side_open(cbl_stream *s __unused, cbl_msg *accept __unused, int error,
    void *arg)
{
	struct xfside	*x = arg;

	pthread_mutex_lock(&x->r->lock);
	x->opened = error == 0;
	if (error != 0) {
		x->closed = true;
		x->code = error;
		snprintf(x->why, sizeof(x->why), "refused: %s",
		    strerror(error));
	}
	pthread_cond_signal(&x->r->wake);
	pthread_mutex_unlock(&x->r->lock);
}

static void
side_hclose(cbl_stream *s __unused, void *arg)
{
	struct xfside	*x = arg;

	pthread_mutex_lock(&x->r->lock);
	x->hclosed = true;
	pthread_cond_signal(&x->r->wake);
	pthread_mutex_unlock(&x->r->lock);
}

static void
side_close(cbl_stream *s __unused, int code, const char *text, void *arg)
{
	struct xfside	*x = arg;

	pthread_mutex_lock(&x->r->lock);
	x->closed = true;
	if (code != 0 && x->code == 0) {
		x->code = code;
		snprintf(x->why, sizeof(x->why), "%s", text != NULL &&
		    text[0] != '\0' ? text : strerror(code));
	}
	pthread_cond_signal(&x->r->wake);
	pthread_mutex_unlock(&x->r->lock);
}

static void
side_writable(cbl_stream *s __unused, size_t credit __unused, void *arg)
{
	struct xfside	*x = arg;

	pthread_mutex_lock(&x->r->lock);
	pthread_cond_signal(&x->r->wake);
	pthread_mutex_unlock(&x->r->lock);
}

/* What the sender sent, kept until the receiver has it. */
static void
from_data(cbl_stream *s, cbl_msg *data, void *arg)
{
	struct xfside			*x = arg;
	struct arcana_stream_chunk	 d;
	struct xfchunk			*c;
	cbl_yarena			*a;

	if ((a = cbl_yarena_new()) == NULL) {
		(void)cbl_stream_reset(s, ENOMEM);
		return;
	}
	if (ys_chunk(data, &d, a) != 0) {
		cbl_yarena_free(a);
		(void)cbl_stream_reset(s, EBADMSG);
		return;
	}
	if ((c = calloc(1, sizeof(*c))) == NULL || (c->p = malloc(d.data.len +
	    1)) == NULL) {
		free(c);
		cbl_yarena_free(a);
		(void)cbl_stream_reset(s, ENOMEM);
		return;
	}
	memcpy(c->p, d.data.p, d.data.len);
	c->len = d.data.len;
	c->took = cbl_msg_len(data);
	cbl_yarena_free(a);
	pthread_mutex_lock(&x->r->lock);
	STAILQ_INSERT_TAIL(&x->r->chunks, c, next);
	pthread_cond_signal(&x->r->wake);
	pthread_mutex_unlock(&x->r->lock);
}

static const struct cbl_stream_cbs from_cbs = {
	.on_open = side_open,
	.on_data = from_data,
	.on_hclose = side_hclose,
	.on_close = side_close,
};

static const struct cbl_stream_cbs to_cbs = {
	.on_open = side_open,
	.on_hclose = side_hclose,
	.on_close = side_close,
	.on_writable = side_writable,
};

/* A stream opened on conn: the send's from, the receive's to. */
static int
xf_open(struct relay *r, cbl_conn *conn, bool send)
{
	struct arcana_stream_open	 rq;
	const char			*names[2];

	memset(&rq, 0, sizeof(rq));
	if (send) {
		names[0] = r->snapshot;
		names[1] = r->since;
		rq.name.v = names;
		rq.name.n = r->since[0] != '\0' ? 2 : 1;
		rq.has_recursive = true;
		rq.recursive = r->recursive;
	} else {
		names[0] = r->dataset;
		rq.name.v = names;
		rq.name.n = 1;
	}
	/* The sender's room comes back by hand, as the receiver takes. */
	return (ys_open(conn, send ? YS_ZFS_SEND : YS_ZFS_RECEIVE, &rq,
	    YS_WINDOW, send ? CBL_SF_MANUAL_CREDIT : 0, send ? &from_cbs : &to_cbs, send ?
	    (void *)&r->from : (void *)&r->to, send ? &r->from.s : &r->to.s));
}

/* Did another worker ask for a stop?  Looked at once in a while. */
static bool
xf_cancelled(struct relay *r)
{
	bool	cancel;

	cancel = false;
	xf_record(r, XF_RUNNING, NULL, 0, &cancel);
	return (cancel);
}

static void *
xf_run(void *arg)
{
	struct relay		*r = arg;
	struct xfchunk		*q;
	struct timespec		 until;
	cbl_conn		*fconn, *tconn;
	char			 why[300];
	time_t			 looked;
	int			 state, error;

	fconn = tconn = NULL;
	why[0] = '\0';
	state = XF_FAILED;
	if (hosts_shared(r->from_uri, r->from_peer[0] != '\0' ? r->from_peer :
	    NULL, &fconn) != NULL) {
		snprintf(why, sizeof(why), "the sending host does not answer");
		fconn = NULL;
		goto out;
	}
	if (hosts_shared(r->to_uri, r->to_peer[0] != '\0' ? r->to_peer : NULL,
	    &tconn) != NULL) {
		snprintf(why, sizeof(why), "the receiving host does not "
		    "answer");
		tconn = NULL;
		goto out;
	}
	/* The receiver first: what is sent has somewhere to go. */
	pthread_mutex_lock(&r->lock);
	if (xf_open(r, tconn, false) != 0) {
		pthread_mutex_unlock(&r->lock);
		snprintf(why, sizeof(why), "the receiving host refused");
		goto out;
	}
	cbl_stream_ref(r->to.s);
	while (!r->to.opened && !r->to.closed)
		pthread_cond_wait(&r->wake, &r->lock);
	if (r->to.closed) {
		snprintf(why, sizeof(why), "%s", r->to.why);
		pthread_mutex_unlock(&r->lock);
		goto out;
	}
	if (xf_open(r, fconn, true) != 0) {
		pthread_mutex_unlock(&r->lock);
		snprintf(why, sizeof(why), "the sending host refused");
		goto out;
	}
	cbl_stream_ref(r->from.s);
	looked = time(NULL);
	error = 0;
	for (;;) {
		while (STAILQ_EMPTY(&r->chunks) && !r->from.hclosed &&
		    !r->from.closed && !r->to.closed) {
			clock_gettime(CLOCK_REALTIME, &until);
			until.tv_sec += 1;
			(void)pthread_cond_timedwait(&r->wake, &r->lock, &until);
			if (time(NULL) - looked >= 2)
				break;
		}
		/* The sender or the receiver ended badly: both go. */
		if ((r->from.closed && r->from.code != 0) || (r->to.closed &&
		    !r->from.hclosed) || r->to.code != 0) {
			snprintf(why, sizeof(why), "%s", r->from.code != 0 ?
			    r->from.why : r->to.why[0] != '\0' ? r->to.why :
			    "the receiving host stopped");
			break;
		}
		if (time(NULL) - looked >= 2) {
			pthread_mutex_unlock(&r->lock);
			looked = time(NULL);
			if (xf_cancelled(r))
				error = ECANCELED;
			pthread_mutex_lock(&r->lock);
			if (error != 0)
				break;
			continue;
		}
		if ((q = STAILQ_FIRST(&r->chunks)) == NULL) {
			if (!r->from.hclosed)
				continue;
			/* All was sent: the receiver says how it ended. */
			pthread_mutex_unlock(&r->lock);
			(void)cbl_stream_half_close(r->to.s);
			pthread_mutex_lock(&r->lock);
			while (!r->to.closed)
				pthread_cond_wait(&r->wake, &r->lock);
			if (r->to.code == 0)
				state = XF_DONE;
			else
				snprintf(why, sizeof(why), "%s", r->to.why);
			break;
		}
		STAILQ_REMOVE_HEAD(&r->chunks, next);
		pthread_mutex_unlock(&r->lock);
		while ((error = ys_send(r->to.s, q->p, q->len)) == EAGAIN) {
			pthread_mutex_lock(&r->lock);
			while (!r->to.closed && cbl_stream_credit(r->to.s) == 0)
				pthread_cond_wait(&r->wake, &r->lock);
			error = r->to.closed ? EPIPE : 0;
			pthread_mutex_unlock(&r->lock);
			if (error != 0)
				break;
		}
		/* Taken: the sender has its room back. */
		if (error == 0) {
			(void)cbl_stream_consumed(r->from.s, q->took);
			r->bytes += q->len;
		}
		free(q->p);
		free(q);
		pthread_mutex_lock(&r->lock);
		if (error != 0) {
			snprintf(why, sizeof(why), "%s", r->to.why[0] != '\0' ?
			    r->to.why : strerror(error));
			break;
		}
	}
	if (error == ECANCELED)
		state = XF_CANCELLED;
	pthread_mutex_unlock(&r->lock);
	/* What is still open goes. */
	if (state != XF_DONE) {
		if (!r->from.closed)
			(void)cbl_stream_reset(r->from.s, ECANCELED);
		if (!r->to.closed)
			(void)cbl_stream_reset(r->to.s, ECANCELED);
	} else if (!r->from.closed)
		(void)cbl_stream_close(r->from.s, 0, NULL);
out:
	/* Until a stream is closed, its callbacks still look at r. */
	pthread_mutex_lock(&r->lock);
	for (int k = 0; k < 2; k++) {
		struct xfside	*x = k == 0 ? &r->from : &r->to;

		while (x->s != NULL && !x->closed) {
			clock_gettime(CLOCK_REALTIME, &until);
			until.tv_sec += 10;
			if (pthread_cond_timedwait(&r->wake, &r->lock,
			    &until) == ETIMEDOUT)
				break;
		}
	}
	pthread_mutex_unlock(&r->lock);
	if (r->from.s != NULL)
		cbl_stream_rele(r->from.s);
	if (r->to.s != NULL)
		cbl_stream_rele(r->to.s);
	if (fconn != NULL)
		hosts_shared_done(fconn, true);
	if (tconn != NULL)
		hosts_shared_done(tconn, true);
	if (xf_record(r, state, why[0] != '\0' ? why : NULL, time(NULL),
	    NULL) != 0)
		thread_log(LOG_WARNING, "transfer %u: could not save its ending",
		    r->id);
	thread_log(LOG_NOTICE, "transfer %u %s: %s to %s%s%s", r->id,
	    xf_states[state], r->snapshot, r->dataset, why[0] != '\0' ? ": " :
	    "", why);
	xf_free(r);
	return (NULL);
}

/* What the console's restart cut: interrupted, once, at start. */
void
transfers_init(void)
{
	struct store_lock	 lock;
	ucl_object_t		*top;
	ucl_object_iter_t	 it;
	ucl_object_t		*o;
	bool			 changed;

	if (cluster_on() || !store_lock_take(&lock, XF_LOCK))
		return;
	top = xf_load();
	changed = false;
	it = NULL;
	while ((o = (ucl_object_t *)(uintptr_t)ucl_object_iterate(
	    ucl_object_lookup(top, "transfers"), &it, true)) != NULL) {
		if (xf_is_running(o)) {
			put(o, "state", ucl_object_fromstring("interrupted"));
			put(o, "ended", ucl_object_fromint(time(NULL)));
			changed = true;
		}
	}
	if (changed && store_lock_save(&lock, XF_FILE, top) != 0)
		log_msg(LOG_WARNING, "could not mark interrupted transfers");
	ucl_object_unref(top);
	store_lock_give(&lock);
}

static bool
name_ok(const char *s, bool snap)
{
	const char	*at;

	if (s == NULL || s[0] == '\0' || s[0] == '-' || strlen(s) > 255)
		return (false);
	at = strchr(s, '@');
	if (snap != (at != NULL))
		return (false);
	for (; *s != '\0'; s++)
		if (!isalnum((unsigned char)*s) && strchr("_.:/-@", *s) ==
		    NULL)
			return (false);
	return (true);
}

/* Whether the request may read both hosts of transfer t. */
static bool
seen(struct http_request *req, const ucl_object_t *t)
{
	const char	*from, *to;

	return ((from = ucl_str(t, "from")) != NULL && (to = ucl_str(t,
	    "to")) != NULL && host_role_ok(req, from, false, false) &&
	    host_role_ok(req, to, false, false));
}

struct transfer_read {
	struct task	 task;
	ucl_object_t	*doc;
};

static int
transfer_read_run(struct task *task)
{
	struct transfer_read	*r = (struct transfer_read *)task;

	r->doc = xf_load();
	return (WEB_OK);
}

bool
transfers_read(struct http_request *req)
{
	struct transfer_read	*r = req->transfer_read;

	if (r != NULL && task_finished(&r->task))
		return (true);
	http_request_sleep(req);
	if (r == NULL) {
		r = xcalloc(1, sizeof(*r));
		req->transfer_read = r;
		task_create(&r->task, transfer_read_run);
		task_bind_request(&r->task, req);
		task_run(&r->task);
	}
	return (false);
}

void
transfers_read_free(struct http_request *req)
{
	struct transfer_read	*r = req->transfer_read;

	if (r == NULL || !task_finished(&r->task))
		return;
	task_destroy(&r->task);
	ucl_object_unref(r->doc);
	free(r);
	req->transfer_read = NULL;
}

static int
xf_host_ok(const struct principal *p, const char *sid, char *why, size_t len)
{

	if (!principal_may_now(p, sid, ROLE_VIEWER)) {
		snprintf(why, len, "no such server");
		return (404);
	}
	if (!principal_may_now(p, sid, ROLE_OPERATOR)) {
		snprintf(why, len, "a viewer of this host may not change it");
		return (403);
	}
	return (0);
}

/* Keep the oldest running transfers as well as the newest history. */
static bool
xf_trim(ucl_object_t *top)
{
	const ucl_object_t	*list, *e;
	ucl_object_t		*keep;
	ucl_object_iter_t	 it = NULL;
	size_t			 count, extra;

	list = ucl_object_lookup(top, "transfers");
	count = ucl_array_size(list);
	if (count <= XF_KEEP)
		return (true);
	extra = count - XF_KEEP;
	keep = ucl_object_typed_new(UCL_ARRAY);
	while ((e = ucl_object_iterate(list, &it, true)) != NULL) {
		if (extra != 0 && !xf_is_running(e))
			extra--;
		else
			ucl_array_append(keep, ucl_object_copy(e));
	}
	if (extra != 0) {
		ucl_object_unref(keep);
		return (false);
	}
	put(top, "transfers", keep);
	return (true);
}

static int
xf_commit(const struct store_lock *lock, const ucl_object_t *top,
    uint64_t generation, char *why, size_t len)
{

	if (generation != acl_generation()) {
		snprintf(why, len, "access changed while checking the transfer");
		return (409);
	}
	if (store_lock_save(lock, XF_FILE, top) != 0) {
		snprintf(why, len, "%s could not be written", XF_FILE);
		return (500);
	}
	cyang_changed("transfers");
	return (0);
}

static int
xf_stop(const struct store_lock *lock, ucl_object_t *top,
    const struct principal *p, uint32_t id, uint64_t generation, char *why,
    size_t len)
{
	ucl_object_t	*e;
	const char	*from, *to;
	int		 status;

	e = xf_entry(top, id);
	if (!xf_is_running(e) || (from = ucl_str(e, "from")) == NULL ||
	    (to = ucl_str(e, "to")) == NULL ||
	    !principal_may_now(p, from, ROLE_VIEWER) ||
	    !principal_may_now(p, to, ROLE_VIEWER)) {
		snprintf(why, len, "no such transfer running");
		return (404);
	}
	if ((status = xf_host_ok(p, from, why, len)) != 0 ||
	    (status = xf_host_ok(p, to, why, len)) != 0)
		return (status);
	if (ucl_flag(e, "cancel"))
		return (0);
	put(e, "cancel", ucl_object_frombool(true));
	return (xf_commit(lock, top, generation, why, len));
}

/* Make a saved entry before a stream can be opened on either host. */
static int
xf_start(const struct store_lock *lock, ucl_object_t *top,
    const struct principal *p, const ucl_object_t *in, uint64_t generation,
    ucl_object_t **out, char *why, size_t len)
{
	struct hostref		 fs, ts;
	struct principal	 actor;
	struct relay		*r;
	ucl_object_t		*list, *e;
	const char		*from, *to, *snap, *since, *ds;
	pthread_t		 tid;
	uint32_t		 id;
	int			 status;

	from = ucl_str(in, "from");
	to = ucl_str(in, "to");
	snap = ucl_str(in, "snapshot");
	since = ucl_str(in, "since");
	ds = ucl_str(in, "dataset");
	if (from == NULL || to == NULL || !host_ref(from, fs.uri,
	    sizeof(fs.uri), fs.peer, sizeof(fs.peer), fs.name,
	    sizeof(fs.name)) || !host_ref(to, ts.uri, sizeof(ts.uri), ts.peer,
	    sizeof(ts.peer), ts.name, sizeof(ts.name))) {
		snprintf(why, len, "no such server");
		return (404);
	}
	if ((status = xf_host_ok(p, from, why, len)) != 0 ||
	    (status = xf_host_ok(p, to, why, len)) != 0)
		return (status);
	if (strcmp(from, to) == 0) {
		snprintf(why, len, "two hosts: on one, replicate the snapshot");
		return (400);
	}
	if (!name_ok(snap, true) || (since != NULL && since[0] != '\0' &&
	    !name_ok(since, true)) || !name_ok(ds, false) || strchr(ds, '/') ==
	    NULL) {
		snprintf(why, len, "a snapshot, dataset@name, and a dataset "
		    "under a pool to receive it");
		return (400);
	}
	if ((r = calloc(1, sizeof(*r))) == NULL) {
		snprintf(why, len, "out of memory");
		return (500);
	}
	pthread_mutex_lock(&xf_slots_lock);
	if (xf_running >= XF_RUNNING_MAX) {
		pthread_mutex_unlock(&xf_slots_lock);
		free(r);
		snprintf(why, len, "%d transfers at most, at once",
		    XF_RUNNING_MAX);
		return (409);
	}
	xf_running++;
	pthread_mutex_unlock(&xf_slots_lock);
	pthread_mutex_init(&r->lock, NULL);
	pthread_cond_init(&r->wake, NULL);
	STAILQ_INIT(&r->chunks);
	r->from.r = r->to.r = r;
	do {
		id = arc4random() & 0x7fffffff;
	} while (id == 0 || xf_entry(top, id) != NULL);
	r->id = id;
	strlcpy(r->from_sid, from, sizeof(r->from_sid));
	strlcpy(r->to_sid, to, sizeof(r->to_sid));
	strlcpy(r->from_uri, fs.uri, sizeof(r->from_uri));
	strlcpy(r->to_uri, ts.uri, sizeof(r->to_uri));
	strlcpy(r->from_peer, fs.peer, sizeof(r->from_peer));
	strlcpy(r->to_peer, ts.peer, sizeof(r->to_peer));
	strlcpy(r->snapshot, snap, sizeof(r->snapshot));
	if (since != NULL)
		strlcpy(r->since, since, sizeof(r->since));
	strlcpy(r->dataset, ds, sizeof(r->dataset));
	r->recursive = ucl_flag(in, "recursive");
	r->started = time(NULL);

	e = ucl_object_typed_new(UCL_OBJECT);
	put(e, "id", ucl_object_fromint(r->id));
	put(e, "from", ucl_object_fromstring(r->from_sid));
	put(e, "snapshot", ucl_object_fromstring(r->snapshot));
	if (r->since[0] != '\0')
		put(e, "since", ucl_object_fromstring(r->since));
	put(e, "recursive", ucl_object_frombool(r->recursive));
	put(e, "to", ucl_object_fromstring(r->to_sid));
	put(e, "dataset", ucl_object_fromstring(r->dataset));
	put(e, "started", ucl_object_fromint(r->started));
	put(e, "worker", ucl_object_fromint((int64_t)getpid()));
	xf_status(e, r, XF_RUNNING, NULL, 0);
	list = (ucl_object_t *)(uintptr_t)ucl_object_lookup(top, "transfers");
	ucl_array_append(list, e);
	if (!xf_trim(top)) {
		snprintf(why, len, "the transfer history is full of running "
		    "transfers");
		xf_free(r);
		return (409);
	}
	if ((status = xf_commit(lock, top, generation, why, len)) != 0) {
		xf_free(r);
		return (status);
	}
	actor = *p;
	actor.need = ROLE_OPERATOR;
	if (hosts_thread_as(&tid, xf_run, r, &actor) != 0) {
		xf_status(xf_entry(top, id), r, XF_FAILED, "no thread for it",
		    time(NULL));
		if (store_lock_save(lock, XF_FILE, top) == 0)
			cyang_changed("transfers");
		else
			log_msg(LOG_WARNING, "transfer %u: could not save its "
			    "failed start", id);
		xf_free(r);
		snprintf(why, len, "no thread for it");
		return (500);
	}
	(void)pthread_detach(tid);
	*out = ucl_object_typed_new(UCL_OBJECT);
	put(*out, "id", ucl_object_fromint(id));
	return (0);
}

/* Starts and stops from RESTCONF, in an ordered task. */
int
transfers_save(const ucl_object_t *changes, ucl_object_t **out, char *why,
    size_t len)
{
	struct store_lock	 lock;
	struct principal	 p;
	ucl_object_t		*top;
	const ucl_object_t	*in;
	uint64_t		 generation;
	int			 status;

	if (!store_lock_take(&lock, XF_LOCK)) {
		snprintf(why, len, "could not lock the transfers");
		return (503);
	}
	hosts_acting(&p);
	generation = acl_generation();
	top = NULL;
	if (principal_console_writer(&p, &lock) < CROLE_OPERATOR) {
		snprintf(why, len, "the caller can no longer change transfers");
		status = 403;
	} else if ((top = xf_load()) == NULL) {
		snprintf(why, len, "cannot read %s", XF_FILE);
		status = 500;
	} else if ((in = ucl_object_lookup(changes, "start")) != NULL) {
		generation = (uint64_t)ucl_object_toint(ucl_object_lookup(
		    changes, "acl"));
		status = xf_start(&lock, top, &p, in, generation, out, why, len);
	} else {
		status = xf_stop(&lock, top, &p, (uint32_t)ucl_object_toint(
		    ucl_object_lookup(changes, "stop")), generation, why, len);
	}
	ucl_object_unref(top);
	store_lock_give(&lock);
	return (status);
}

/* ---- arcana-console's transfers (cyang.c) ---------------------------- */

/* arcana-console:transfers's value: each, its times RFC 6991's. */
ucl_object_t *
transfers_yang(struct http_request *req)
{
	static const char *const keep[] = { "from", "snapshot", "since",
	    "to", "dataset", "state", "error", NULL };
	ucl_object_t		*arr, *e, *o;
	const ucl_object_t	*top, *t, *v;
	ucl_object_iter_t	 it;
	size_t			 k;

	top = req->transfer_read->doc;
	arr = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while (top != NULL && (t = ucl_object_iterate(ucl_object_lookup(top,
	    "transfers"), &it, true)) != NULL) {
		if (!seen(req, t))
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "id", ucl_object_fromint(ucl_object_toint(
		    ucl_object_lookup(t, "id"))));
		for (k = 0; keep[k] != NULL; k++)
			if (ucl_str(t, keep[k]) != NULL && ucl_str(t,
			    keep[k])[0] != '\0')
				put(e, keep[k], ucl_object_fromstring(ucl_str(t,
				    keep[k])));
		put(e, "recursive", ucl_object_frombool(ucl_flag(t,
		    "recursive")));
		put(e, "bytes", ucl_object_fromint(ucl_object_toint(
		    ucl_object_lookup(t, "bytes"))));
		if ((v = ucl_object_lookup(t, "started")) != NULL)
			put(e, "started", yang_time((double)ucl_object_toint(v)));
		if ((v = ucl_object_lookup(t, "ended")) != NULL)
			put(e, "ended", yang_time((double)ucl_object_toint(v)));
		if (ucl_flag(t, "cancel"))
			put(e, "cancel", ucl_object_frombool(true));
		ucl_array_append(arr, e);
	}
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "transfer", arr);
	return (o);
}
