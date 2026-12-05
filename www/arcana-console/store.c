/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Small JSON documents in the data directory, read and written with
 * libucl, replaced atomically.
 */

#include <sys/file.h>
#include <sys/param.h>
#include <sys/stat.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "console.h"

#define	STORE_LOCK_TTL_MS	30000
#define	STORE_LOCK_WAIT_MS	10000

/* A missing document is successful with no object. */
int
store_read(const char *name, ucl_object_t **doc)
{
	struct ucl_parser	*p;
	struct stat		 sb;
	char			 path[MAXPATHLEN];
	int			 fd;

	*doc = NULL;
	if (snprintf(path, sizeof(path), "%s/%s", cfg.datadir, name) >=
	    (int)sizeof(path))
		return (-1);
	if (stat(path, &sb) == -1) {
		if (errno == ENOENT && lstat(path, &sb) == -1 && errno == ENOENT)
			return (0);
		return (-1);
	}
	if (!S_ISREG(sb.st_mode) || (fd = open(path, O_RDONLY | O_CLOEXEC |
	    O_NONBLOCK)) == -1)
		return (-1);
	if (fstat(fd, &sb) == -1 || !S_ISREG(sb.st_mode)) {
		close(fd);
		return (-1);
	}
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO);
	if (p == NULL) {
		close(fd);
		return (-1);
	}
	if (ucl_parser_add_fd(p, fd))
		*doc = ucl_parser_get_object(p);
	else
		thread_log(LOG_ERR, "%s: %s", path, ucl_parser_get_error(p));
	ucl_parser_free(p);
	close(fd);
	return (*doc != NULL ? 0 : -1);
}

/* The document, or NULL if absent or unreadable. */
ucl_object_t *
store_load(const char *name)
{
	ucl_object_t	*doc;

	(void)store_read(name, &doc);
	return (doc);
}

/* A request keeps its worker's saved view until it replies or leaves. */
struct store_snapshot {
	struct task	 task;
	ucl_object_t	*(*load)(void);
	ucl_object_t	*value;
};

static int
snapshot_run(struct task *task)
{
	struct store_snapshot	*s = (struct store_snapshot *)task;

	s->value = s->load();
	return (WEB_OK);
}

bool
store_snapshot_read(struct http_request *req, struct store_snapshot **slot,
    ucl_object_t *(*load)(void))
{
	struct store_snapshot	*s = *slot;

	if (s != NULL && task_finished(&s->task))
		return (true);
	http_request_sleep(req);
	if (s == NULL) {
		s = xcalloc(1, sizeof(*s));
		s->load = load;
		*slot = s;
		task_create(&s->task, snapshot_run);
		task_bind_request(&s->task, req);
		task_run(&s->task);
	}
	return (false);
}

/* The loop borrows the value once store_snapshot_read() has succeeded. */
const ucl_object_t *
store_snapshot_value(const struct store_snapshot *s)
{

	return (s != NULL ? s->value : NULL);
}

void
store_snapshot_free(struct store_snapshot **slot)
{
	struct store_snapshot	*s = *slot;

	if (s == NULL || !task_finished(&s->task))
		return;
	task_destroy(&s->task);
	ucl_object_unref(s->value);
	free(s);
	*slot = NULL;
}

/* Open an object for merging, initializing a missing object or member. */
static ucl_object_t *
store_load_container(const char *name, const char *key, ucl_type_t type)
{
	const ucl_object_t	*member;
	ucl_object_t		*doc, *empty;

	if (store_read(name, &doc) != 0)
		return (NULL);
	if (doc == NULL && (doc = ucl_object_typed_new(UCL_OBJECT)) == NULL)
		return (NULL);
	if (ucl_object_type(doc) != UCL_OBJECT)
		goto invalid;
	if (key != NULL) {
		member = ucl_object_lookup(doc, key);
		if (member == NULL) {
			if ((empty = ucl_object_typed_new(type)) == NULL)
				goto invalid;
			if (!ucl_object_insert_key(doc, empty, key, 0, true)) {
				ucl_object_unref(empty);
				goto invalid;
			}
		} else if (ucl_object_type(member) != type)
			goto invalid;
	}
	return (doc);
invalid:
	ucl_object_unref(doc);
	return (NULL);
}

ucl_object_t *
store_load_map(const char *name, const char *key)
{

	return (store_load_container(name, key, UCL_OBJECT));
}

ucl_object_t *
store_load_list(const char *name, const char *key)
{

	return (store_load_container(name, key, UCL_ARRAY));
}

/*
 * The writes under way, each from its temporary to its rename: a stop
 * waits for them (store_quiesce()).  The SD-WAN manager saves its state
 * every few seconds, an fsync each time, and a worker that exited in
 * the middle left the temporary behind at every stop.
 */
static pthread_rwlock_t	writing = PTHREAD_RWLOCK_INITIALIZER;

static int	store_write1(const char *, const void *, size_t);

/* A document as it is to be, written here: to a temporary, renamed. */
int
store_write(const char *name, const void *body, size_t len)
{
	int	rc;

	pthread_rwlock_rdlock(&writing);
	rc = store_write1(name, body, len);
	pthread_rwlock_unlock(&writing);
	return (rc);
}

/* The worker stopping: the writes under way end, no other begins. */
void
store_quiesce(void) __no_lock_analysis
{

	pthread_rwlock_wrlock(&writing);
}

static int
store_write1(const char *name, const void *body, size_t len)
{
	char		 path[MAXPATHLEN], tmp[MAXPATHLEN], *p;
	const char	*step;
	ssize_t		 w;
	int		 fd, e;

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, name);
	snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
	/* runs/7.json, sessions/<hash>.json: their directory first. */
	if ((p = strrchr(path, '/')) != NULL && strchr(name, '/') != NULL) {
		*p = '\0';
		(void)mkdir(path, 0700);
		*p = '/';
	}
	if ((fd = mkstemp(tmp)) == -1) {
		thread_log(LOG_ERR, "mkstemp %s: %s", tmp, strerror(errno));
		return (-1);
	}
	w = len > 0 ? write(fd, body, len) : 0;
	/* A short write sets no errno: a full disk, as a rule. */
	if (w >= 0 && w != (ssize_t)len)
		errno = ENOSPC;
	if (w != (ssize_t)len)
		step = "write";
	else if (fchmod(fd, 0600) == -1)
		step = "fchmod";
	else if (fsync(fd) == -1)
		step = "fsync";
	else if (close(fd) == -1)
		step = "close";
	else
		step = NULL;
	if (step != NULL) {
		e = errno;
		/*
		 * EBADF: another thread closed fd, a number that was not its
		 * own, and it may be a third's by now: not closed again
		 * here.  Which step and which number, for finding the other.
		 */
		if (e != EBADF && strcmp(step, "close") != 0)
			(void)close(fd);
		thread_log(LOG_ERR, "writing %s: %s(%d): %s", path, step, fd,
		    strerror(e));
		unlink(tmp);
		return (-1);
	}
	if (rename(tmp, path) == -1) {
		thread_log(LOG_ERR, "writing %s: %s", path, strerror(errno));
		unlink(tmp);
		return (-1);
	}
	return (0);
}

/* Remove the document here. */
int
store_unlink(const char *name)
{
	char	path[MAXPATHLEN];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, name);
	return (unlink(path) == -1 && errno != ENOENT ? -1 : 0);
}

/* A document taken away: here, or through the cluster from every node. */
static int
remove_document(const char *name, const struct cluster_fence *fence)
{

	if (cluster_on())
		return (cluster_save(name, NULL, 0, true, fence));
	return (store_unlink(name));
}

int
store_remove(const char *name)
{

	return (remove_document(name, NULL));
}

/* A document saved: here, or through the cluster to every node. */
int
store_save_fenced(const char *name, const ucl_object_t *o,
    const struct cluster_fence *fence)
{
	unsigned char	*json;
	int		 rc;

	if ((json = ucl_object_emit(o, UCL_EMIT_JSON)) == NULL)
		return (-1);
	rc = cluster_on() ? cluster_save(name, json, strlen((char *)json),
	    false, fence) : store_write(name, json, strlen((char *)json));
	free(json);
	return (rc);
}

int
store_save(const char *name, const ucl_object_t *o)
{

	return (store_save_fenced(name, o, NULL));
}

/* Serialize access to a store in this node's data directory. */
int
store_local_lock(const char *name)
{
	char	path[MAXPATHLEN];
	int	fd;

	if (snprintf(path, sizeof(path), "%s/%s", cfg.datadir, name) >=
	    (int)sizeof(path))
		return (-1);
	if ((fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600)) == -1)
		return (-1);
	while (flock(fd, LOCK_EX) == -1) {
		if (errno == EINTR)
			continue;
		close(fd);
		return (-1);
	}
	return (fd);
}

/* Serialize local writers, then wait for the cluster's latest write. */
bool
store_lock_take(struct store_lock *lock, const char *name)
{
	const char	*self;
	int		 fd;

	lock->fence.has_accounts = false;
	if ((fd = store_local_lock(name)) == -1)
		return (false);
	self = cluster_self();
	snprintf(lock->holder, sizeof(lock->holder), "%s/store/%08x%08x",
	    self != NULL ? self : "", arc4random(), arc4random());
	if (!cluster_lock_as(name, lock->holder, STORE_LOCK_TTL_MS,
	    STORE_LOCK_WAIT_MS, &lock->fence.token)) {
		close(fd);
		return (false);
	}
	lock->fence.name = name;
	lock->fence.holder = lock->holder;
	lock->fd = fd;
	return (true);
}

void
store_lock_give(struct store_lock *lock)
{

	cluster_unlock_as(lock->fence.name, lock->fence.holder);
	close(lock->fd);
}

int
store_lock_save(const struct store_lock *lock, const char *name,
    const ucl_object_t *o)
{
	const struct cluster_fence *fence = &lock->fence;

	if (!cluster_lock_held(fence->name, fence->holder, fence->token))
		return (-1);
	return (store_save_fenced(name, o, fence));
}

int
store_lock_remove(const struct store_lock *lock, const char *name)
{
	const struct cluster_fence *fence = &lock->fence;

	if (!cluster_lock_held(fence->name, fence->holder, fence->token))
		return (-1);
	return (remove_document(name, fence));
}

/*
 * One of store_save's temporaries: <name>.json.XXXXXX, the six of
 * mkstemp(3) letters and digits, not all small letters (as an admin's
 * x.json.backup is), beside the store it was to replace.
 */
static bool
is_temp(const char *dir, const char *n)
{
	char	path[MAXPATHLEN];
	size_t	len, i;
	bool	mixed;

	len = strlen(n);
	if (len < 12 || n[len - 7] != '.' || strncmp(n + len - 12, ".json",
	    5) != 0)
		return (false);
	mixed = false;
	for (i = len - 6; i < len; i++) {
		if (!isalnum((unsigned char)n[i]))
			return (false);
		if (!islower((unsigned char)n[i]))
			mixed = true;
	}
	snprintf(path, sizeof(path), "%s/%.*s", dir, (int)(len - 7), n);
	return (mixed && access(path, F_OK) == 0);
}

static void
sweep_dir(const char *dir)
{
	DIR		*d;
	struct dirent	*e;
	char		 path[MAXPATHLEN];

	if ((d = opendir(dir)) == NULL)
		return;
	while ((e = readdir(d)) != NULL) {
		if (e->d_type != DT_REG || !is_temp(dir, e->d_name))
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
		if (unlink(path) == 0)
			thread_log(LOG_NOTICE, "%s: a write cut short, taken away",
			    path);
	}
	closedir(d);
}

/*
 * The temporaries of writes a stop cut short, between the write and the
 * rename: at start, when nothing else writes.
 */
void
store_sweep(void)
{
	char	path[MAXPATHLEN];

	sweep_dir(cfg.datadir);
	snprintf(path, sizeof(path), "%s/runs", cfg.datadir);
	sweep_dir(path);
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, SESSIONS_DIR);
	sweep_dir(path);
	snprintf(path, sizeof(path), "%s/plugin-store", cfg.datadir);
	sweep_dir(path);
}
