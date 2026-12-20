/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The console as the receiver of a host's configured subscription (RFC
 * 8639 section 2.5) over HTTPS-notif (draft-ietf-netconf-https-notif):
 * an agent GETs /api/notif/<host>/capabilities once and POSTs each
 * record, RFC 8040's notification JSON, to
 * /api/notif/<host>/relay-notification.  The agent shows its own
 * certificate from the console's CA: a request is taken when the
 * certificate verifies, names the host's role and the host (its
 * peer_name, or the host of its URI), on a TLS listener (server { }
 * with certfile); it is refused on a plain one.  Or, as notif_auth of
 * web.conf says, the agent sends the token the console handed the host
 * in its subscription document (Authorization: Bearer; arcana-notif's
 * leaf in the https-receiver), which the console keeps hashed in the
 * host's record (servers.c), made anew by each POST of
 * arcana-console's hosts/host=<id>/subscription-token: then a plain listener, TLS
 * ended before it, takes the records too.  The records are kept
 * as the host's, in notif/<host>.jsonl of the data directory, a record
 * a line, so that they outlive a restart of the console: one received
 * again after a replay (the same record, the same event time) is kept
 * once.  arcana-console's hosts/host=<id>/notifications reads them;
 * hosts/host=<id>/subscription says what to put in the host's
 * candidate for the console to be its receiver (the endpoints under
 * notif_base of web.conf, the origin by default), which RESTCONF's PUT
 * of /ietf-subscribed-notifications:subscriptions and
 * ietf-netconf:commit send it.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "console.h"

#define	NOTIF_DIR	"notif"
#define	NOTIF_MAX	(2 * 1024 * 1024)	/* a host's file; then halved */
#define	NOTIF_LINE_MAX	(256 * 1024)
#define	NOTIF_READ	500			/* records read at most */
#define	ROLE_AGENT	"urn:arcana:role:agent"
#define	CAPS	"{\"ietf-https-notif-transport:receiver-capabilities\":" \
		"{\"receiver-capability\":[\"urn:ietf:capability:" \
		"https-notif-receiver:encoding:json\"]}}"

/* The host's id from /api/notif/<id>/...;
 * false: none there. */
static bool
host_of(const char *path, const char *prefix, char *id, size_t len)
{
	const char	*p;
	size_t		 n;

	if (strncmp(path, prefix, strlen(prefix)) != 0)
		return (false);
	p = path + strlen(prefix);
	n = strcspn(p, "/");
	if (n == 0 || n >= len || n != strspn(p, "0123456789abcdef"))
		return (false);
	memcpy(id, p, n);
	id[n] = '\0';
	return (true);
}

/* Whether the certificate says the host's role, among its SAN URIs. */
static bool
cert_is_agent(X509 *x)
{
	GENERAL_NAMES	*v;
	GENERAL_NAME	*g;
	const char	*s;
	bool		 ok = false;

	if ((v = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL)) == NULL)
		return (false);
	for (int i = 0; !ok && i < sk_GENERAL_NAME_num(v); i++) {
		g = sk_GENERAL_NAME_value(v, i);
		if (g->type != GEN_URI)
			continue;
		s = (const char *)ASN1_STRING_get0_data(g->d.uniformResourceIdentifier);
		ok = s != NULL && (size_t)ASN1_STRING_length(
		    g->d.uniformResourceIdentifier) == strlen(ROLE_AGENT) &&
		    strncmp(s, ROLE_AGENT, strlen(ROLE_AGENT)) == 0;
	}
	GENERAL_NAMES_free(v);
	return (ok);
}

/*
 * The agent of host id, as notif_auth says: by its certificate,
 * verified by the console's CA (web.c), of the host's role, and named
 * as the host is known (its peer_name, else the host of its URI); by
 * the token the console handed it, against the hash kept; or by
 * either, the bearer deciding where a request carries one.  On
 * failure the reply has been sent.
 */
static bool
agent_of(struct http_request *req, const char *id)
{
	const struct server	*s;
	X509			*x;
	const char		*v;
	char			 host[256];
	bool			 ok, bearer;

	if ((s = server_find(id)) == NULL) {
		reply_error(req, 404, "not_found", "no such host");
		return (false);
	}
	bearer = http_request_header(req, "authorization", &v) &&
	    strncmp(v, "Bearer ", 7) == 0;
	if (strcmp(cfg.notif_auth, "token") == 0 || (bearer &&
	    strcmp(cfg.notif_auth, "either") == 0)) {
		if (!bearer || !servers_notif_token_check(id, v + 7)) {
			log_msg(LOG_WARNING, "notif: a record for %s with %s "
			    "token", s->name, bearer ? "another" : "no");
			reply_error(req, 401, "token", "a receiver is reached "
			    "with the host's token, Authorization: Bearer");
			return (false);
		}
		return (true);
	}
	if ((x = web_peer_cert(req)) == NULL) {
		reply_error(req, 401, "certificate", "a receiver is reached "
		    "over TLS with the host's certificate from the console's CA");
		return (false);
	}
	host[0] = '\0';
	if (s->peer_name != NULL)
		snprintf(host, sizeof(host), "%s", s->peer_name);
	else if (strncmp(s->uri, "tcp://", 6) == 0 || strncmp(s->uri,
	    "sctp://", 7) == 0) {
		const char	*h = strstr(s->uri, "://") + 3, *e;

		if (*h == '[' && (e = strchr(h, ']')) != NULL)
			snprintf(host, sizeof(host), "%.*s", (int)(e - h - 1),
			    h + 1);
		else
			snprintf(host, sizeof(host), "%.*s", (int)strcspn(h,
			    ":/"), h);
	}
	ok = cert_is_agent(x) && host[0] != '\0' && (X509_check_host(x, host,
	    0, 0, NULL) == 1 || X509_check_ip_asc(x, host, 0) == 1);
	X509_free(x);
	if (!ok) {
		log_msg(LOG_WARNING, "notif: a record for %s from a certificate "
		    "not the host's%s", s->name, host[0] == '\0' ? " (the host "
		    "has no peer_name, and its URI no host)" : "");
		reply_error(req, 403, "certificate", "the certificate is not "
		    "this host's");
		return (false);
	}
	return (true);
}

static void
notif_path(char *buf, size_t len, const char *id)
{

	snprintf(buf, len, "%s/" NOTIF_DIR "/%s.jsonl", cfg.datadir, id);
}

/* GET /api/notif/<host>/capabilities: JSON is what the console takes. */
int
api_notif_capabilities(struct http_request *req)
{
	char	id[17];

	if (!host_of(req->path, "/api/notif/", id, sizeof(id)) ||
	    !agent_of(req, id))
		return (WEB_OK);
	http_response_header(req, "content-type",
	    "application/yang-data+json");
	http_response_header(req, "cache-control", "no-store");
	http_response(req, 200, CAPS, strlen(CAPS));
	return (WEB_OK);
}

static int
record_pread(int fd, char *buf, size_t len, off_t off)
{
	ssize_t	n;

	do {
		n = pread(fd, buf, len, off);
	} while (n == -1 && errno == EINTR);
	if (n == -1)
		return (errno);
	return ((size_t)n == len ? 0 : EIO);
}

static bool
record_same(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_size == b->st_size &&
	    timespeccmp(&a->st_mtim, &b->st_mtim, ==) &&
	    timespeccmp(&a->st_ctim, &b->st_ctim, ==));
}

static int
record_append(int fd, const char *json, size_t len, bool separator, off_t end)
{
	struct stat	 sb;
	struct iovec	 iov[3];
	char		 nl = '\n';
	ssize_t		 n;
	int		 error, niov = 0;

	if (separator)
		iov[niov++] = (struct iovec){ .iov_base = &nl, .iov_len = 1 };
	if (len != 0) {
		iov[niov++] = (struct iovec){ .iov_base = __DECONST(void *, json),
		    .iov_len = len };
		iov[niov++] = (struct iovec){ .iov_base = &nl, .iov_len = 1 };
	}
	do {
		n = writev(fd, iov, niov);
	} while (n == -1 && errno == EINTR);
	if (n == (ssize_t)len + (len != 0) + separator)
		return (0);
	error = n == -1 ? errno : EIO;
	if (n > 0 && (fstat(fd, &sb) == -1 || sb.st_size != end + n ||
	    ftruncate(fd, end) == -1))
		thread_log(LOG_ERR, "could not trim a short notification append");
	return (error);
}

/* Publish the newer lines and the new record together. */
static int
record_compact(const char *path, const struct stat *sb, const char *tail,
    size_t kept, const char *json, size_t len, bool separator)
{
	struct stat	 now;
	char		 tmp[MAXPATHLEN];
	ssize_t		 n;
	int		 fd, error;

	if (snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path) >= (int)sizeof(tmp))
		return (ENAMETOOLONG);
	if ((fd = mkostemp(tmp, O_CLOEXEC)) == -1)
		return (errno);
	do {
		n = write(fd, tail, kept);
	} while (n == -1 && errno == EINTR);
	if (n == -1)
		error = errno;
	else if ((size_t)n != kept)
		error = EIO;
	else if ((error = record_append(fd, json, len, separator, (off_t)kept)) ==
	    0 &&
	    (fchown(fd, sb->st_uid, sb->st_gid) == -1 ||
	    fchmod(fd, sb->st_mode & ALLPERMS) == -1 || fsync(fd) == -1))
		error = errno;
	if (close(fd) == -1 && error == 0)
		error = errno;
	if (error == 0) {
		if (lstat(path, &now) == -1)
			error = errno;
		else if (!record_same(sb, &now))
			error = EAGAIN;
		else if (rename(tmp, path) == -1)
			error = errno;
	}
	if (error != 0)
		(void)unlink(tmp);
	return (error);
}

/*
 * Keep the record as a line, suppressing a repeat of the last one. An
 * interrupted append may have left a record without its separator.
 * Set kept only when a new record was written successfully.
 */
static int
record_keep(const char *id, const char *json, size_t len, bool *kept)
{
	struct stat	 sb, now;
	char		 path[MAXPATHLEN], dir[MAXPATHLEN], *buf = NULL;
	const char	*last, *nl;
	off_t		 off;
	size_t		 n, last_end, added;
	bool		 separator = false;
	int		 fd, error = 0;

	*kept = false;
	snprintf(dir, sizeof(dir), "%s/" NOTIF_DIR, cfg.datadir);
	notif_path(path, sizeof(path), id);
	(void)mkdir(dir, 0700);
	if ((fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600)) ==
	    -1)
		return (errno);
	if (fstat(fd, &sb) == -1) {
		error = errno;
		goto out;
	}
	if (sb.st_size > 0) {
		n = (size_t)MIN(sb.st_size, (off_t)NOTIF_MAX);
		off = sb.st_size - (off_t)n;
		if ((buf = malloc(n)) == NULL) {
			error = ENOMEM;
			goto out;
		}
		if ((error = record_pread(fd, buf, n, off)) != 0)
			goto out;
		separator = buf[n - 1] != '\n';
		last_end = separator ? n : n - 1;
		nl = memrchr(buf, '\n', last_end);
		if (nl != NULL || off == 0) {
			last = nl != NULL ? nl + 1 : buf;
			if ((size_t)(buf + last_end - last) == len &&
			    memcmp(last, json, len) == 0)
				len = 0;
		}
		added = separator + len + (len != 0);
		if (added == 0)
			goto out;
		if (sb.st_size > NOTIF_MAX - (off_t)added &&
		    (nl = memchr(buf + n / 2, '\n', n - n / 2)) != NULL) {
			nl++;
			error = record_compact(path, &sb, nl,
			    (size_t)(buf + n - nl), json, len, separator);
			goto out;
		}
	}
	if (fstat(fd, &now) == -1)
		error = errno;
	else if (!record_same(&sb, &now))
		error = EAGAIN;
	else
		error = record_append(fd, json, len, separator, sb.st_size);
out:
	*kept = error == 0 && len != 0;
	free(buf);
	close(fd);
	return (error);
}

/* Parse the saved records in the newest physical lines, in file order. */
static ucl_object_t *
records_read(const char *id, uint64_t after)
{
	struct ucl_parser	*p;
	ucl_object_t		*top, *arr, *o, *record;
	char			*recent[NOTIF_READ] = {0}, *line = NULL;
	char			 path[MAXPATHLEN];
	FILE			*fp;
	size_t			 cap = 0, slot;
	uint64_t		 total = 0, first;
	ssize_t			 len;

	notif_path(path, sizeof(path), id);
	if ((fp = fopen(path, "r")) != NULL) {
		while ((len = getline(&line, &cap, fp)) > 0) {
			if (line[len - 1] == '\n')
				line[len - 1] = '\0';
			slot = total++ % nitems(recent);
			free(recent[slot]);
			recent[slot] = line;
			line = NULL;
			cap = 0;
		}
		fclose(fp);
		free(line);
	}

	arr = ucl_object_typed_new(UCL_ARRAY);
	first = total > nitems(recent) ? total - nitems(recent) : 0;
	for (uint64_t n = MAX(first, after); n < total; n++) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		o = ucl_parser_add_string(p, recent[n % nitems(recent)], 0) ?
		    ucl_parser_get_object(p) : NULL;
		ucl_parser_free(p);
		if (o == NULL)
			continue;
		record = ucl_object_ref(ucl_object_lookup(o,
		    "ietf-restconf:notification"));
		if (record != NULL) {
			ucl_object_insert_key(record, ucl_object_fromint(
			    (int64_t)(n + 1)), "n", 0, false);
			ucl_array_append(arr, record);
		}
		ucl_object_unref(o);
	}
	for (size_t i = 0; i < nitems(recent); i++)
		free(recent[i]);
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, arr, "records", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint((int64_t)total), "last",
	    0, false);
	return (top);
}

struct event_log {
	const char	*kind;
	uint64_t	 number;
	int		 priority;
};

static const char *
event_string(const ucl_object_t *o, const char *key)
{
	const ucl_object_t	*v;
	const char		*s;
	size_t			 len;

	v = ucl_object_lookup(o, key);
	if (v == NULL || ucl_object_type(v) != UCL_STRING)
		return (NULL);
	s = ucl_object_tolstring(v, &len);
	return (s != NULL && strlen(s) == len ? s : NULL);
}

static bool
event_flag(const ucl_object_t *o, const char *key, bool value)
{
	const ucl_object_t	*v;

	v = ucl_object_lookup(o, key);
	return (v != NULL && ucl_object_type(v) == UCL_BOOLEAN &&
	    ucl_object_toboolean(v) == value);
}

static int
event_priority(const ucl_object_t *e, const char *kind, int priority)
{
	const ucl_object_t	*d;
	const char		*s, *state;

	if (strcmp(kind, "sdwan-fault") == 0) {
		d = ucl_object_lookup(e, "fault");
		s = event_string(d, "severity");
		state = event_string(d, "state");
		if ((state != NULL && strcmp(state, "cleared") == 0) ||
		    (s != NULL && strcmp(s, "Cleared") == 0))
			return (LOG_NOTICE);
		if (s != NULL && strcmp(s, "Critical") == 0)
			return (LOG_CRIT);
		if (s != NULL && strcmp(s, "Major") == 0)
			return (LOG_ERR);
	} else if (strcmp(kind, "job") == 0) {
		if (event_flag(ucl_object_lookup(e, "job"), "ok", false))
			return (LOG_ERR);
	} else if (strcmp(kind, "threshold") == 0 ||
	    strcmp(kind, "monitor-threshold") == 0) {
		d = ucl_object_lookup(e, strcmp(kind, "threshold") == 0 ?
		    "threshold" : "monitor");
		if (event_flag(d, "over", true))
			return (LOG_WARNING);
	} else if (strcmp(kind, "sdwan-tunnel") == 0 ||
	    strcmp(kind, "monitor") == 0) {
		state = event_string(ucl_object_lookup(e, "tunnel"), "state");
		if (state != NULL && strcmp(state, "down") == 0)
			return (LOG_WARNING);
	}
	return (priority);
}

/* Only fixed event kinds and a uint64 can leave the notification. */
static void
event_summary(const ucl_object_t *body, struct event_log *msg)
{
	static const struct {
		const char	*kind;
		int		 priority;
	} kinds[] = {
		{ "address-add", LOG_INFO },
		{ "address-del", LOG_INFO },
		{ "conf", LOG_INFO },
		{ "crash", LOG_ERR },
		{ "device", LOG_INFO },
		{ "jail-state", LOG_INFO },
		{ "job", LOG_INFO },
		{ "kmsg", LOG_INFO },
		{ "link", LOG_INFO },
		{ "link-del", LOG_INFO },
		{ "monitor", LOG_NOTICE },
		{ "monitor-threshold", LOG_NOTICE },
		{ "neigh", LOG_INFO },
		{ "neigh-del", LOG_INFO },
		{ "procs", LOG_INFO },
		{ "route-add", LOG_INFO },
		{ "route-del", LOG_INFO },
		{ "routes", LOG_INFO },
		{ "sdwan-altmark", LOG_INFO },
		{ "sdwan-block", LOG_WARNING },
		{ "sdwan-fault", LOG_WARNING },
		{ "sdwan-ids", LOG_WARNING },
		{ "sdwan-key", LOG_INFO },
		{ "sdwan-security", LOG_WARNING },
		{ "sdwan-tunnel", LOG_NOTICE },
		{ "service-state", LOG_INFO },
		{ "threshold", LOG_NOTICE },
		{ "undo-failed", LOG_ALERT },
		{ "zfs", LOG_INFO },
	};
	static const char	 prefix[] = "arcana-events:";
	const ucl_object_t	*e;
	const char		*kind, *number;
	uint64_t		 n;

	e = ucl_object_lookup(ucl_object_lookup(body,
	    "ietf-restconf:notification"), "arcana-events:event");
	kind = event_string(e, "kind");
	number = event_string(e, "number");
	if (kind == NULL || number == NULL || number[0] == '\0' ||
	    number[strspn(number, "0123456789")] != '\0')
		return;
	errno = 0;
	n = strtoull(number, NULL, 10);
	if (errno == ERANGE)
		return;
	if (strncmp(kind, prefix, sizeof(prefix) - 1) == 0)
		kind += sizeof(prefix) - 1;
	for (size_t i = 0; i < nitems(kinds); i++) {
		if (strcmp(kind, kinds[i].kind) != 0)
			continue;
		msg->kind = kinds[i].kind;
		msg->number = n;
		msg->priority = event_priority(e, msg->kind, kinds[i].priority);
		break;
	}
}

struct notif_work {
	struct task		 task;
	struct http_request	*req;
	char			 id[17];
	uint64_t		 after;
	unsigned char		*json;
	ucl_object_t		*view;
	struct event_log	 event;
	int			 error;
	bool			 io_done, ready;
	STAILQ_ENTRY(notif_work) link;
};

static STAILQ_HEAD(, notif_work) notif_queue =
    STAILQ_HEAD_INITIALIZER(notif_queue);
static pthread_mutex_t	notif_done_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t	notif_done_cond = PTHREAD_COND_INITIALIZER;

static void	notif_start(struct notif_work *);

static int
notif_run(struct task *task)
{
	struct notif_work	*w = (struct notif_work *)task;
	bool			 kept;

	if (w->json != NULL) {
		w->error = record_keep(w->id, (const char *)w->json,
		    strlen((const char *)w->json), &kept);
		if (w->error != 0)
			thread_log(LOG_ERR, "notif/%s.jsonl: %s", w->id,
			    strerror(w->error));
		else if (kept && w->event.kind != NULL)
			syslog(LOG_LOCAL0 | w->event.priority,
			    "arcana-event host=%s number=%ju kind=%s",
			    w->id, (uintmax_t)w->event.number, w->event.kind);
	} else
		w->view = records_read(w->id, w->after);

	pthread_mutex_lock(&notif_done_lock);
	w->io_done = true;
	pthread_cond_signal(&notif_done_cond);
	pthread_mutex_unlock(&notif_done_lock);
	return (WEB_OK);
}

static void
notif_free(struct notif_work *w)
{

	free(w->json);
	ucl_object_unref(w->view);
	free(w);
}

static void
notif_done(struct task *task)
{
	struct notif_work	*w = (struct notif_work *)task;
	struct notif_work	*next;

	task_destroy(task);
	STAILQ_REMOVE_HEAD(&notif_queue, link);
	w->ready = true;
	if (w->req != NULL)
		http_request_wakeup(w->req);
	else
		notif_free(w);
	if ((next = STAILQ_FIRST(&notif_queue)) != NULL)
		notif_start(next);
}

static void
notif_start(struct notif_work *w)
{

	task_create(&w->task, notif_run);
	task_bind_callback(&w->task, notif_done);
	task_run(&w->task);
}

/* The head owns the journal until its result can be sent. */
static int
notif_queue_request(struct http_request *req, struct notif_work *w,
    const char *id)
{

	strlcpy(w->id, id, sizeof(w->id));
	w->req = req;
	req->hdlr_extra = w;
	http_request_sleep(req);
	STAILQ_INSERT_TAIL(&notif_queue, w, link);
	if (STAILQ_FIRST(&notif_queue) == w)
		notif_start(w);
	return (WEB_RETRY);
}

void
api_notif_free(struct http_request *req)
{
	struct notif_work	*w = req->hdlr_extra;

	if (w == NULL)
		return;
	req->hdlr_extra = NULL;
	w->req = NULL;
	if (w->ready)
		notif_free(w);
	else if (w->json == NULL && STAILQ_FIRST(&notif_queue) != w) {
		STAILQ_REMOVE(&notif_queue, w, notif_work, link);
		notif_free(w);
	}
}

/* Finish accepted writes once the HTTP loop has shut down. */
void
notif_quiesce(void)
{
	struct notif_work	*w;

	while ((w = STAILQ_FIRST(&notif_queue)) != NULL) {
		pthread_mutex_lock(&notif_done_lock);
		while (!w->io_done)
			pthread_cond_wait(&notif_done_cond, &notif_done_lock);
		pthread_mutex_unlock(&notif_done_lock);
		STAILQ_REMOVE_HEAD(&notif_queue, link);
		if ((w = STAILQ_FIRST(&notif_queue)) != NULL)
			notif_start(w);
	}
}

/* POST /api/notif/<host>/relay-notification: a record kept. */
int
api_notif_relay(struct http_request *req)
{
	struct notif_work	*w = req->hdlr_extra;
	ucl_object_t		*body;
	unsigned char		*json;
	char			 id[17];

	if (w != NULL) {
		if (!w->ready) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		if (w->error != 0)
			return (reply_error(req, 500, "store",
			    "the record could not be kept"));
		http_response(req, 204, NULL, 0);
		return (WEB_OK);
	}
	if (!host_of(req->path, "/api/notif/", id, sizeof(id)) ||
	    !agent_of(req, id))
		return (WEB_OK);
	if ((body = read_json(req)) == NULL || ucl_object_lookup(body,
	    "ietf-restconf:notification") == NULL) {
		if (body != NULL)
			ucl_object_unref(body);
		return (reply_error(req, 400, "invalid", "a record is "
		    "{\"ietf-restconf:notification\": {\"eventTime\": ..., "
		    "...}}"));
	}
	/* As the console writes it: one line, the same each time. */
	json = ucl_object_emit(body, UCL_EMIT_JSON_COMPACT);
	if (json == NULL || strlen((char *)json) > NOTIF_LINE_MAX) {
		ucl_object_unref(body);
		free(json);
		return (reply_error(req, 413, "invalid", "too long a record"));
	}
	w = xcalloc(1, sizeof(*w));
	w->json = json;
	if (cfg.event_syslog)
		event_summary(body, &w->event);
	ucl_object_unref(body);
	return (notif_queue_request(req, w, id));
}

/*
 * GET hosts/host=<id>/notifications[?after=n]: the records kept, the
 * newest NOTIF_READ at most, each with its number (its line's, from 1
 * since the file began), those after n alone: {"records": [{"n":, ...
 * the record}], "last": n}.
 */
int
api_notifications(struct http_request *req)
{
	struct notif_work	*w = req->hdlr_extra;
	ucl_object_t		*view;
	char			 id[17];
	const char		*v;

	if (!server_capture(req, id, sizeof(id)))
		return (reply_error(req, 404, "not_found", "no such host"));
	if (!guard(req, false) || !host_allowed(req, id, false, false)) {
		api_notif_free(req);
		return (WEB_OK);
	}
	if (w != NULL) {
		if (!w->ready) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		view = w->view;
		w->view = NULL;
		api_notif_free(req);
		return (reply_json(req, 200, view));
	}
	w = xcalloc(1, sizeof(*w));
	if (http_argument_get_string(req, "after", &v) == WEB_OK)
		w->after = strtoull(v, NULL, 10);
	return (notif_queue_request(req, w, id));
}

/*
 * The subscriptions container to put in the host id's candidate for the
 * console to be its receiver, as RESTCONF's PUT takes it: the NETCONF
 * stream, every event, replayed to the console when it was away; the
 * receiver instance the console's endpoints for the host, with its
 * token where one is given; with the PUT's and the commit's paths, and
 * notif_auth.  NULL: web.conf names no https base.
 */
static ucl_object_t *
subscription_doc(const char *id, const char *token)
{
	ucl_object_t	*top, *subs, *sub, *rcvs, *rcv, *insts, *inst, *https,
			*ep, *list, *doc;
	const char	*base;
	char		 uri[512];

	if ((base = cfg.notif_base != NULL ? cfg.notif_base : cfg.origin) ==
	    NULL || strncmp(base, "https://", 8) != 0)
		return (NULL);
	sub = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(sub, ucl_object_fromint(1), "id", 0, false);
	ucl_object_insert_key(sub, ucl_object_fromstring("NETCONF"), "stream",
	    0, false);
	list = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(list, ucl_object_typed_new(UCL_NULL));
	ucl_object_insert_key(sub, list, "configured-replay", 0, false);
	rcv = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(rcv, ucl_object_fromstring("console"), "name", 0,
	    false);
	ucl_object_insert_key(rcv, ucl_object_fromstring("console"),
	    "ietf-subscribed-notif-receivers:receiver-instance-ref", 0, false);
	list = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(list, rcv);
	rcvs = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(rcvs, list, "receiver", 0, false);
	ucl_object_insert_key(sub, rcvs, "receivers", 0, false);
	list = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(list, sub);
	subs = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(subs, list, "subscription", 0, false);
	https = ucl_object_typed_new(UCL_OBJECT);
	snprintf(uri, sizeof(uri), "%s/api/notif/%s/capabilities", base, id);
	ep = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(ep, ucl_object_fromstring(uri), "uri", 0, false);
	ucl_object_insert_key(https, ep, "capabilities-endpoint", 0, false);
	snprintf(uri, sizeof(uri), "%s/api/notif/%s/relay-notification", base,
	    id);
	ep = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(ep, ucl_object_fromstring(uri), "uri", 0, false);
	ucl_object_insert_key(https, ep, "relay-notification-endpoint", 0,
	    false);
	if (token != NULL)
		ucl_object_insert_key(https, ucl_object_fromstring(token),
		    "arcana-notif:token", 0, false);
	inst = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(inst, ucl_object_fromstring("console"), "name", 0,
	    false);
	ucl_object_insert_key(inst, https,
	    "ietf-https-notif-transport:https-receiver", 0, false);
	list = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(list, inst);
	insts = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(insts, list, "receiver-instance", 0, false);
	ucl_object_insert_key(subs, insts,
	    "ietf-subscribed-notif-receivers:receiver-instances", 0, false);
	doc = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(doc, subs,
	    "ietf-subscribed-notifications:subscriptions", 0, false);
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, doc, "candidate", 0, false);
	snprintf(uri, sizeof(uri), "/restconf/ds/ietf-datastores:candidate/"
	    "arcana-fleet:fleet/host=%s/ietf-subscribed-notifications:"
	    "subscriptions", id);
	ucl_object_insert_key(top, ucl_object_fromstring(uri), "put", 0, false);
	snprintf(uri, sizeof(uri), "/restconf/data/arcana-fleet:fleet/host=%s/"
	    "ietf-netconf:commit", id);
	ucl_object_insert_key(top, ucl_object_fromstring(uri), "commit", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromstring(cfg.notif_auth),
	    "notif_auth", 0, false);
	return (top);
}

/*
 * GET hosts/host=<id>/subscription: the document, without a token
 * (the console keeps none to show): "token" says whether the host has
 * one.  POST hosts/host=<id>/subscription-token: a new token made for
 * the host, the one before forgotten, and the document with it, the
 * once it is shown; the receiver takes it as notif_auth allows.
 */
int
api_subscription(struct http_request *req)
{
	const struct server	*s;
	ucl_object_t		*top;
	char			 id[17];

	if (!server_capture(req, id, sizeof(id)) ||
	    (s = server_find(id)) == NULL)
		return (reply_error(req, 404, "not_found", "no such host"));
	if (!guard(req, false) || !host_allowed(req, id, false, false))
		return (WEB_OK);
	if ((top = subscription_doc(id, NULL)) == NULL)
		return (reply_error(req, 409, "config", "web.conf names no "
		    "https origin (or notif_base) the hosts reach the console "
		    "by"));
	ucl_object_insert_key(top, ucl_object_frombool(s->notif_token != NULL),
	    "token", 0, false);
	return (reply_json(req, 200, top));
}

int
api_subscription_token(struct http_request *req)
{
	ucl_object_t	*top;
	char		 id[17], token[65];
	int		 error;

	if (!server_capture(req, id, sizeof(id)) ||
	    server_find(id) == NULL)
		return (reply_error(req, 404, "not_found", "no such host"));
	if (!guard(req, true) || !host_allowed(req, id, true, false))
		return (WEB_OK);
	error = servers_notif_token_new(req, id, token, sizeof(token));
	if (error == SERVERS_DNS_WAIT)
		return (WEB_RETRY);
	if (error != 0)
		return (reply_error(req, error == ENOENT ? 404 : 500,
		    error == ENOENT ? "not_found" : "store", error == ENOENT ?
		    "no such host" : "the token could not be kept"));
	top = subscription_doc(id, token);
	explicit_bzero(token, sizeof(token));
	if (top == NULL)
		return (reply_error(req, 409, "config", "web.conf names no "
		    "https origin (or notif_base) the hosts reach the console "
		    "by"));
	log_msg(LOG_NOTICE, "server %s: a new receiver token", id);
	return (reply_json(req, 200, top));
}
