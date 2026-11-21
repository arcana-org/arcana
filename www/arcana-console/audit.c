/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The audit trail (MEF 118.1 §13.1): an Audit Event for each
 * Policy Action the console applies or sees applied, and for each
 * change to the Policies, kept in the data directory one a line, oldest
 * first.  Each carries what [R65] lists: the Policy applied, how, where,
 * who or what triggered it, the Event that did, the Policy Action, why,
 * and when.  [R66] asks it to be tamper-proof, hard or costly to alter:
 * each line carries an HMAC-SHA256, under a key of the console's own
 * that no reader is given, of the one before's and its own, so a line
 * changed, taken away or put in breaks the chain from there on, and
 * the read says where.  Workers append under flock(2).
 */

#include <sys/param.h>
#include <sys/file.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <ucl.h>

#include "console.h"

#define	AUDIT_FILE	"sdwan-audit.jsonl"
#define	AUDIT_KEY	"sdwan-audit.key"
#define	AUDIT_KEY_LEN	32
#define	AUDIT_READ	500		/* events in a read, newest */
#define	AUDIT_LINE	4096

static int
audit_key_read(const char *path, uint8_t key[AUDIT_KEY_LEN])
{
	size_t	 off;
	ssize_t	 n;
	int	 fd, error;

	if ((fd = open(path, O_RDONLY | O_CLOEXEC)) == -1)
		return (-1);
	for (off = 0; off < AUDIT_KEY_LEN; off += (size_t)n) {
		do {
			n = read(fd, key + off, AUDIT_KEY_LEN - off);
		} while (n == -1 && errno == EINTR);
		if (n <= 0)
			break;
	}
	error = n == 0 ? EIO : errno;
	(void)close(fd);
	errno = error;
	return (off == AUDIT_KEY_LEN ? 0 : -1);
}

/* Publish a complete key without replacing one that won the race. */
static int
audit_key_create(const char *path, uint8_t key[AUDIT_KEY_LEN])
{
	char	 tmp[MAXPATHLEN];
	size_t	 off;
	ssize_t	 n;
	int	 fd, error, rc;

	if (snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path) >= (int)sizeof(tmp)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	if ((fd = mkostemp(tmp, O_CLOEXEC)) == -1)
		return (-1);
	arc4random_buf(key, AUDIT_KEY_LEN);
	for (off = 0; off < AUDIT_KEY_LEN; off += (size_t)n) {
		do {
			n = write(fd, key + off, AUDIT_KEY_LEN - off);
		} while (n == -1 && errno == EINTR);
		if (n == 0)
			errno = EIO;
		if (n <= 0)
			break;
	}
	rc = off == AUDIT_KEY_LEN ? fsync(fd) : -1;
	error = errno;
	if (close(fd) == -1 && rc == 0) {
		error = errno;
		rc = -1;
	}
	if (rc == 0) {
		rc = link(tmp, path);
		if (rc == -1 && errno == EEXIST)
			rc = audit_key_read(path, key);
		error = errno;
	}
	(void)unlink(tmp);
	errno = error;
	return (rc);
}

/* Only an empty trail may start with a new key. The trail is locked. */
static int
audit_key(uint8_t key[AUDIT_KEY_LEN], bool create)
{
	char	path[MAXPATHLEN];
	int	fd, error, rc;

	if (snprintf(path, sizeof(path), "%s/%s", cfg.datadir, AUDIT_KEY) >=
	    (int)sizeof(path)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	if (audit_key_read(path, key) == -1 && (!create || errno != ENOENT ||
	    audit_key_create(path, key) == -1))
		return (-1);
	if (!create)
		return (0);
	/* Keep the directory entry before the first event can be synced. */
	if ((fd = open(cfg.datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1)
		return (-1);
	rc = fsync(fd);
	error = errno;
	(void)close(fd);
	errno = error;
	return (rc);
}

/* HMAC-SHA256 of the one before's and a line's text, in hex. */
static void
mac(const uint8_t key[AUDIT_KEY_LEN], const char *prev, const char *body,
    char out[65])
{
	uint8_t		 md[EVP_MAX_MD_SIZE];
	unsigned int	 len;
	char		*both;
	int		 i;

	if (asprintf(&both, "%s\n%s", prev, body) == -1) {
		out[0] = '\0';
		return;
	}
	len = 0;
	(void)HMAC(EVP_sha256(), key, AUDIT_KEY_LEN, (const uint8_t *)both,
	    strlen(both), md, &len);
	free(both);
	for (i = 0; i < 32 && (unsigned int)i < len; i++)
		snprintf(out + 2 * i, 3, "%02x", md[i]);
	out[64] = '\0';
}

/* A string as a JSON string's inside: quotes, backslashes and controls
 * escaped. */
static void
jesc(struct buf *b, const char *s)
{

	for (; s != NULL && *s != '\0'; s++) {
		if (*s == '"' || *s == '\\')
			buf_appendf(b, "\\%c", *s);
		else if ((unsigned char)*s < 0x20)
			buf_appendf(b, "\\u%04x", (unsigned char)*s);
		else
			buf_append(b, s, 1);
	}
}

/* The last line's seq and hash, read from the open file's end. */
static void
last_of(int fd, int64_t *seqp, char hash[65])
{
	char		 buf[AUDIT_LINE + 1], *p, *h;
	off_t		 end, from;
	ssize_t		 n;

	*seqp = 0;
	snprintf(hash, 65, "%s", "");
	if ((end = lseek(fd, 0, SEEK_END)) <= 0)
		return;
	from = end > AUDIT_LINE ? end - AUDIT_LINE : 0;
	if ((n = pread(fd, buf, (size_t)(end - from), from)) <= 0)
		return;
	buf[n] = '\0';
	while (n > 0 && buf[n - 1] == '\n')
		buf[--n] = '\0';
	p = (p = strrchr(buf, '\n')) != NULL ? p + 1 : buf;
	if (strncmp(p, "{\"seq\":", 7) == 0)
		*seqp = strtoll(p + 7, NULL, 10);
	if ((h = strstr(p, ",\"hash\":\"")) != NULL && strlen(h + 9) >= 64)
		snprintf(hash, 65, "%.64s", h + 9);
}

struct audit_entry {
	STAILQ_ENTRY(audit_entry) next;
	struct buf	*fields;
	time_t		 when;
	uint64_t	 ticket;
};

static pthread_mutex_t audit_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t audit_cond = PTHREAD_COND_INITIALIZER;
static STAILQ_HEAD(, audit_entry) audit_queue =
    STAILQ_HEAD_INITIALIZER(audit_queue);
static pthread_t audit_thread;
static uint64_t audit_submitted;
static _Atomic uint64_t audit_written;
static bool audit_stopping;

bool
audit_done(uint64_t ticket)
{

	return (atomic_load(&audit_written) >= ticket);
}

static uint64_t
audit_latest(void)
{
	uint64_t ticket;

	pthread_mutex_lock(&audit_lock);
	ticket = audit_submitted;
	pthread_mutex_unlock(&audit_lock);
	return (ticket);
}

static void
audit_wait(uint64_t ticket)
{

	pthread_mutex_lock(&audit_lock);
	while (!audit_done(ticket))
		pthread_cond_wait(&audit_cond, &audit_lock);
	pthread_mutex_unlock(&audit_lock);
}

/* Append one event, in queue order. Other console processes use flock. */
static void
audit_write(const struct audit_entry *entry)
{
	struct buf	*b;
	struct stat	 st;
	struct tm	 tm;
	uint8_t		 key[AUDIT_KEY_LEN];
	char		 path[MAXPATHLEN], prev[65], hash[65], *body;
	char		 when[32];
	int64_t		 seq;
	int		 fd;

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, AUDIT_FILE);
	if ((fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600)) ==
	    -1) {
		log_msg(LOG_ERR, "audit: %s: %s", path, strerror(errno));
		return;
	}
	if (flock(fd, LOCK_EX) == -1 || fstat(fd, &st) == -1) {
		log_msg(LOG_ERR, "audit: %s: %s", path, strerror(errno));
		close(fd);
		return;
	}
	if (audit_key(key, st.st_size == 0) == -1) {
		log_msg(LOG_ERR, "audit: no key: %s", strerror(errno));
		close(fd);
		explicit_bzero(key, sizeof(key));
		return;
	}
	last_of(fd, &seq, prev);
	gmtime_r(&entry->when, &tm);
	strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", &tm);
	b = buf_alloc(512);
	buf_appendf(b, "{\"seq\":%jd,\"t\":%jd,\"when\":\"%s\"",
	    (intmax_t)seq + 1, (intmax_t)entry->when, when);
	buf_append(b, entry->fields->data, entry->fields->offset);
	buf_appendf(b, ",\"prev\":\"%s\"", prev);
	/* What the hash covers, then the line with it. */
	if ((body = strndup((char *)b->data, b->offset)) == NULL) {
		log_msg(LOG_ERR, "audit: out of memory");
		goto out;
	}
	mac(key, prev, body, hash);
	free(body);
	buf_appendf(b, ",\"hash\":\"%s\"}\n", hash);
	if (write(fd, b->data, b->offset) != (ssize_t)b->offset)
		log_msg(LOG_ERR, "audit: %s: %s", path, strerror(errno));
	if (fsync(fd) == -1)
		log_msg(LOG_ERR, "audit: sync %s: %s", path, strerror(errno));
out:
	(void)flock(fd, LOCK_UN);
	close(fd);
	buf_free(b);
	explicit_bzero(key, sizeof(key));
}

static void *
audit_writer(void *arg)
{
	struct audit_entry *entry;

	(void)arg;
	pthread_mutex_lock(&audit_lock);
	for (;;) {
		while ((entry = STAILQ_FIRST(&audit_queue)) == NULL &&
		    !audit_stopping)
			pthread_cond_wait(&audit_cond, &audit_lock);
		if (entry == NULL)
			break;
		STAILQ_REMOVE_HEAD(&audit_queue, next);
		pthread_mutex_unlock(&audit_lock);
		audit_write(entry);
		pthread_mutex_lock(&audit_lock);
		atomic_store(&audit_written, entry->ticket);
		buf_free(entry->fields);
		free(entry);
		pthread_cond_broadcast(&audit_cond);
		pthread_mutex_unlock(&audit_lock);
		web_wake();
		pthread_mutex_lock(&audit_lock);
	}
	pthread_mutex_unlock(&audit_lock);
	return (NULL);
}

int
audit_init(void)
{

	return (pthread_create(&audit_thread, NULL, audit_writer, NULL));
}

void
audit_quiesce(void)
{

	pthread_mutex_lock(&audit_lock);
	audit_stopping = true;
	pthread_cond_broadcast(&audit_cond);
	pthread_mutex_unlock(&audit_lock);
	(void)pthread_join(audit_thread, NULL);
}

/*
 * Copy the caller's event before queueing it. HTTP replies wait for the
 * append on the loop. Other threads can wait here as they did for fsync.
 */
void
audit_add(const char *event, const char *action, const char *policy,
    const char *how, const char *where, const char *who, const char *fmt, ...)
{
	struct audit_entry	*entry;
	struct buf		*b;
	va_list			 ap;
	char			*why;
	uint64_t		 ticket;

	entry = xcalloc(1, sizeof(*entry));
	entry->when = time(NULL);
	entry->fields = b = buf_alloc(512);
	va_start(ap, fmt);
	if (vasprintf(&why, fmt, ap) == -1)
		why = NULL;
	va_end(ap);
	buf_appendf(b, ",\"event\":\"");
	jesc(b, event);
	buf_appendf(b, "\",\"action\":\"");
	jesc(b, action);
	buf_appendf(b, "\",\"policy\":\"");
	jesc(b, policy);
	buf_appendf(b, "\",\"how\":\"");
	jesc(b, how);
	buf_appendf(b, "\",\"where\":\"");
	jesc(b, where);
	buf_appendf(b, "\",\"who\":\"");
	jesc(b, who);
	buf_appendf(b, "\",\"why\":\"");
	jesc(b, why);
	/* Each node of a cluster keeps a trail of its own: whose it is. */
	if (cluster_self() != NULL) {
		buf_appendf(b, "\",\"node\":\"");
		jesc(b, cluster_self());
	}
	buf_appendf(b, "\"");
	free(why);
	pthread_mutex_lock(&audit_lock);
	if (audit_stopping) {
		pthread_mutex_unlock(&audit_lock);
		buf_free(b);
		free(entry);
		return;
	}
	ticket = entry->ticket = ++audit_submitted;
	STAILQ_INSERT_TAIL(&audit_queue, entry, next);
	pthread_cond_broadcast(&audit_cond);
	pthread_mutex_unlock(&audit_lock);
	if (!web_audit_defer(ticket))
		audit_wait(ticket);
}

/*
 * The trail read and its chain checked: the newest events first (at
 * most AUDIT_READ, those the filter keeps), whether the whole is
 * intact, and the first line where it is not.
 */
static ucl_object_t *
audit_read(const char *filter, bool *intactp, int64_t *brokenp,
    int64_t *countp)
{
	struct ucl_parser	*p;
	ucl_object_t		*all, *o, *out;
	struct stat		 st;
	FILE			*fp;
	uint8_t			 key[AUDIT_KEY_LEN];
	char			 path[MAXPATHLEN], prev[65], want[65], *line;
	char			*h, *body;
	size_t			 cap;
	ssize_t			 n;
	int64_t			 seq, k;

	*intactp = true;
	*brokenp = 0;
	*countp = 0;
	all = ucl_object_typed_new(UCL_ARRAY);
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, AUDIT_FILE);
	if ((fp = fopen(path, "r")) == NULL) {
		*intactp = errno == ENOENT;
		return (all);
	}
	if (flock(fileno(fp), LOCK_SH) == -1 || fstat(fileno(fp), &st) == -1) {
		*intactp = false;
		fclose(fp);
		return (all);
	}
	if (st.st_size == 0) {
		fclose(fp);
		return (all);
	}
	if (audit_key(key, false) == -1)
		*intactp = false;
	snprintf(prev, sizeof(prev), "%s", "");
	line = NULL;
	cap = 0;
	seq = 0;
	while ((n = getline(&line, &cap, fp)) > 0) {
		if (line[n - 1] == '\n')
			line[--n] = '\0';
		seq++;
		(*countp)++;
		/* Its own hash, of the one before's and of what is
		 * before its hash; its seq the next. */
		h = strstr(line, ",\"hash\":\"");
		if (*intactp && (h == NULL || strncmp(line, "{\"seq\":", 7) != 0 ||
		    strtoll(line + 7, NULL, 10) != seq || strlen(h + 9) < 66 ||
		    strncmp(strstr(line, ",\"prev\":\"") != NULL ? strstr(line,
		    ",\"prev\":\"") + 9 : "", prev, strlen(prev)) != 0)) {
			*intactp = false;
			*brokenp = seq;
		}
		if (*intactp) {
			body = strndup(line, (size_t)(h - line));
			mac(key, prev, body, want);
			free(body);
			if (strncmp(h + 9, want, 64) != 0) {
				*intactp = false;
				*brokenp = seq;
			}
		}
		if (h != NULL && strlen(h + 9) >= 64)
			snprintf(prev, sizeof(prev), "%.64s", h + 9);
		if (filter != NULL && filter[0] != '\0' && strcasestr(line,
		    filter) == NULL)
			continue;
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_string(p, line, 0) && (o =
		    ucl_parser_get_object(p)) != NULL) {
			ucl_object_delete_key(o, "prev");
			ucl_object_delete_key(o, "hash");
			ucl_array_append(all, o);
		}
		ucl_parser_free(p);
	}
	if (ferror(fp))
		*intactp = false;
	free(line);
	(void)flock(fileno(fp), LOCK_UN);
	fclose(fp);
	explicit_bzero(key, sizeof(key));
	/* Newest first, the last AUDIT_READ. */
	out = ucl_object_typed_new(UCL_ARRAY);
	for (k = (int64_t)ucl_array_size(all) - 1; k >= 0 && (int64_t)
	    ucl_array_size(out) < AUDIT_READ; k--)
		ucl_array_append(out, ucl_object_copy(ucl_array_find_index(all,
		    (unsigned int)k)));
	ucl_object_unref(all);
	return (out);
}

struct audit_view {
	struct task	 task;
	char		*filter;
	ucl_object_t	*events;
	uint64_t	 ticket;
	int64_t		 broken, count;
	bool		 intact, csv;
};

static int
audit_view_run(struct task *task)
{
	struct audit_view *view = (struct audit_view *)task;

	audit_wait(view->ticket);
	view->events = audit_read(view->filter, &view->intact, &view->broken,
	    &view->count);
	return (WEB_OK);
}

/*
 * GET arcana-console's sdwan/audit[?q=]: the audit trail, newest first,
 * with whether its chain is intact and where it broke; q keeps the
 * events with it anywhere in them.  As CSV where Accept says text/csv.
 */
int
api_sdwan_audit(struct http_request *req)
{
	struct audit_view	*view;
	ucl_object_t		*out;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	struct buf		*b;
	char			*q;

	if (!guard(req, false))
		return (WEB_OK);
	if ((view = req->hdlr_extra) == NULL) {
		view = xcalloc(1, sizeof(*view));
		req->hdlr_extra = view;
		q = NULL;
		if (http_argument_get_string(req, "q", &q) && q != NULL)
			view->filter = xstrdup(q);
		view->csv = want_csv(req);
		view->ticket = audit_latest();
		task_create(&view->task, audit_view_run);
		task_bind_request(&view->task, req);
		http_request_sleep(req);
		task_run(&view->task);
		return (WEB_RETRY);
	}
	if (!task_finished(&view->task)) {
		http_request_sleep(req);
		return (WEB_RETRY);
	}
	if (!view->csv) {
		out = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(out, ucl_object_frombool(view->intact),
		    "intact", 0, false);
		ucl_object_insert_key(out, view->broken > 0 ?
		    ucl_object_fromint(view->broken) :
		    ucl_object_typed_new(UCL_NULL), "broken_at", 0, false);
		ucl_object_insert_key(out, ucl_object_fromint(view->count),
		    "count", 0, false);
		ucl_object_insert_key(out, ucl_object_ref(view->events),
		    "events", 0, false);
		return (reply_json(req, 200, out));
	}
	b = buf_alloc(4096);
	buf_appendf(b, "seq,when,event,action,policy,how,where,who,why\n");
	it = NULL;
	while ((e = ucl_object_iterate(view->events, &it, true)) != NULL) {
		static const char *const k[] = { "when", "event", "action",
		    "policy", "how", "where", "who", "why" };
		const char	*v;
		size_t		 i, j;

		buf_appendf(b, "%jd", (intmax_t)ucl_object_toint(
		    ucl_object_lookup(e, "seq")));
		for (i = 0; i < nitems(k); i++) {
			v = ucl_object_lookup(e, k[i]) != NULL ?
			    ucl_object_tostring_forced(ucl_object_lookup(e, k[i])) :
			    "";
			buf_appendf(b, ",\"");
			for (j = 0; v[j] != '\0'; j++) {
				if (v[j] == '"')
					buf_appendf(b, "\"\"");
				else
					buf_append(b, &v[j], 1);
			}
			buf_appendf(b, "\"");
		}
		buf_appendf(b, "\n");
	}
	http_response_header(req, "content-type", "text/csv; charset=utf-8");
	http_response_header(req, "content-disposition", "attachment; "
	    "filename=\"sdwan-audit.csv\"");
	http_response(req, 200, b->data, b->offset);
	buf_free(b);
	return (WEB_OK);
}

void
api_sdwan_audit_free(struct http_request *req)
{
	struct audit_view *view = req->hdlr_extra;

	if (view == NULL || !task_finished(&view->task))
		return;
	task_destroy(&view->task);
	ucl_object_unref(view->events);
	free(view->filter);
	free(view);
	req->hdlr_extra = NULL;
}
