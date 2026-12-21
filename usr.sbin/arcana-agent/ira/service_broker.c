/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Hold the reviewed prison in a separate, single-threaded process.
 * The agent retains only its control socket. The protocol has two
 * messages, a fixed target followed by a single Start or EOF.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "collect.h"
#include "service_guard.h"

#define REVIEW_FD	3
#define REVIEW_TTL	60
#define WARNING		"start-enabled-jail-service"
#define RECEIPTS	"arcana-service-start"

struct target {
	char peer[256];
	char user[128];
	char owner[64];
	char tenant[128];
	char host[9];
	char jail[65];
	char service[65];
	char id[33];
	int jid;
	uint64_t generation;
	time_t expires;
	time_t deadline;
};

/* Accessed only under change_lock. No request or arena pointers retained. */
static struct pending {
	struct target target;
	char review[33];
	int fd;
} pending[8];
static uint64_t generation;

static time_t
seconds_left(const struct target *t)
{
	struct timespec ts;
	time_t now = time(NULL);

	if (now < 0 || clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return (0);
	return (MIN(t->deadline - ts.tv_sec, t->expires - now));
}

static int
directory(bool create)
{
	int base, fd, error;
	struct stat st;

	base = open("/var/db", O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (base == -1)
		return (-1);
	if (create) {
		if (mkdirat(base, RECEIPTS, 0700) == -1 && errno != EEXIST)
			goto fail;
		if (fsync(base) == -1)
			goto fail;
	}
	fd = openat(base, RECEIPTS, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd == -1)
		goto fail;
	close(base);
	if (fstat(fd, &st) == -1 || st.st_uid != 0 || (st.st_mode & 077)) {
		close(fd);
		errno = EACCES;
		return (-1);
	}
	return (fd);
fail:
	error = errno;
	close(base);
	errno = error;
	return (-1);
}

static struct service_submission
submission(const struct target *t)
{
	return ((struct service_submission){ .console = t->peer,
	    .tenant = t->tenant, .owner = t->owner, .host = t->host,
	    .id = t->id });
}

static int
receive(int fd, void *data, size_t len, int timeout)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };

	if (timeout <= 0 || poll(&p, 1, timeout * 1000) != 1 ||
	    (p.revents & POLLIN) == 0)
		return (-1);
	return (recv(fd, data, len, MSG_TRUNC) == (ssize_t)len ? 0 : -1);
}

static bool
send_byte(int fd, char value)
{
	return (send(fd, &value, 1, MSG_NOSIGNAL) == 1);
}

/* No host file or command path comes from the peer. */
int
service_review_child(void)
{
	struct service_guard *g = NULL;
	struct service_submission s;
	struct service_review r;
	struct target t;
	enum service_outcome result;
	int dir, error;
	char op;

	if (geteuid() != 0 || receive(REVIEW_FD, &t, sizeof(t), 5) != 0 ||
	    !memchr(t.peer, 0, sizeof(t.peer)) ||
	    !memchr(t.tenant, 0, sizeof(t.tenant)) ||
	    !memchr(t.owner, 0, sizeof(t.owner)) ||
	    !memchr(t.host, 0, sizeof(t.host)) ||
	    !memchr(t.id, 0, sizeof(t.id)) ||
	    !memchr(t.jail, 0, sizeof(t.jail)) || !valid_jail(t.jail) ||
	    !memchr(t.service, 0, sizeof(t.service)) || !valid_service(t.service) ||
	    seconds_left(&t) <= 0 || seconds_left(&t) > REVIEW_TTL)
		return (1);
	r = (struct service_review){ .jail = t.jail, .service = t.service,
	    .warnings = WARNING, .jid = t.jid, .generation = t.generation,
	    .deadline = t.deadline };
	if (service_guard_open(&g, &r) != 0)
		return (1);
	if (!send_byte(REVIEW_FD, 'P') ||
	    receive(REVIEW_FD, &op, 1, (int)seconds_left(&t)) != 0 ||
	    op != 'S' || seconds_left(&t) <= 0 || (dir = directory(true)) == -1) {
		service_guard_close(&g);
		return (1);
	}
	s = submission(&t);
	error = service_submit(dir, &s, &g, &r, &result);
	close(dir);
	if (error != 0)
		return (1);
	return (send_byte(REVIEW_FD, result == SERVICE_ACKNOWLEDGED ? 'A' :
	    result == SERVICE_REFUSED ? 'R' : 'U') ? 0 : 1);
}

static void *
reap(void *arg)
{
	pid_t pid = (pid_t)(intptr_t)arg;

	while (waitpid(pid, NULL, 0) == -1 && errno == EINTR)
		continue;
	return (NULL);
}

static int
launch(const struct target *t)
{
	const char *const argv[] = { opts.own_bin, "--service-review-child", NULL };
	const char *const env[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin",
	    "LC_ALL=C", NULL };
	posix_spawn_file_actions_t actions;
	pthread_t tid;
	pid_t pid;
	int pair[2], error;
	char reply;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
		return (-1);
	if (posix_spawn_file_actions_init(&actions) != 0)
		goto fail;
	error = posix_spawn_file_actions_adddup2(&actions, pair[1], REVIEW_FD);
	if (!error)
		error = posix_spawn_file_actions_addclosefrom_np(&actions, REVIEW_FD + 1);
	for (int i = 0; !error && i < 3; i++)
		error = posix_spawn_file_actions_addopen(&actions, i,
		    "/dev/null", O_RDWR, 0);
	if (!error)
		error = agent_spawn(&pid, opts.own_bin, &actions, NULL,
		    __DECONST(char **, argv), __DECONST(char **, env));
	posix_spawn_file_actions_destroy(&actions);
	if (error != 0)
		goto fail;
	close(pair[1]);
	if (pthread_create(&tid, NULL, reap, (void *)(intptr_t)pid) != 0) {
		close(pair[0]);
		(void)reap((void *)(intptr_t)pid);
		return (-1);
	}
	pthread_detach(tid);
	if (send(pair[0], t, sizeof(*t), MSG_NOSIGNAL) != sizeof(*t) ||
	    receive(pair[0], &reply, 1, 20) != 0 || reply != 'P' ||
	    seconds_left(t) <= 0) {
		close(pair[0]);
		return (-1);
	}
	return (pair[0]);
fail:
	close(pair[0]);
	close(pair[1]);
	return (-1);
}

static bool
copy(char *out, size_t cap, const char *value)
{
	return (value != NULL && strlcpy(out, value, cap) < cap);
}

static bool
matches(const struct target *a, const struct target *b)
{
	return (strcmp(a->peer, b->peer) == 0 && strcmp(a->user, b->user) == 0 &&
	    strcmp(a->owner, b->owner) == 0 && strcmp(a->tenant, b->tenant) == 0 &&
	    strcmp(a->host, b->host) == 0 && strcmp(a->jail, b->jail) == 0 &&
	    strcmp(a->service, b->service) == 0 && strcmp(a->id, b->id) == 0);
}

int
service_review_rpc(const char *peer, const char *user,
    const struct arcana_services_reviewed_start_input *in,
    struct arcana_services_reviewed_start_output *out, cbl_yarena *a)
{
	struct pending *p, *slot = NULL;
	struct target t = { 0 };
	struct service_submission s;
	struct timespec ts;
	enum service_outcome result;
	time_t now;
	char *code, reply;
	int dir, error;
	bool submit, lookup;

	if (opts.root != NULL)
		return (EOPNOTSUPP);
	if (!copy(t.peer, sizeof(t.peer), peer) || !*t.peer ||
	    !copy(t.user, sizeof(t.user), user) || !*t.user ||
	    !copy(t.owner, sizeof(t.owner), in->owner_id) || !*t.owner ||
	    !copy(t.tenant, sizeof(t.tenant), in->tenant) ||
	    !copy(t.host, sizeof(t.host), in->host) || strlen(t.host) != 8 ||
	    strspn(t.host, "0123456789abcdef") != 8 ||
	    !copy(t.id, sizeof(t.id), in->submission_id) || strlen(t.id) != 32 ||
	    strspn(t.id, "0123456789abcdef") != 32 ||
	    !copy(t.jail, sizeof(t.jail), in->jail) || !valid_jail(t.jail) ||
	    !copy(t.service, sizeof(t.service), in->service) ||
	    !valid_service(t.service) || in->operation == NULL)
		return (EINVAL);
	submit = strcmp(in->operation, "submit") == 0;
	lookup = strcmp(in->operation, "lookup") == 0;
	if (!lookup && !submit && strcmp(in->operation, "preview") != 0)
		return (EINVAL);
	if (!submit && (in->review || in->accept || in->has_generation ||
	    in->has_jid))
		return (EINVAL);
	if (lookup && in->has_expires)
		return (EINVAL);
	if (!submit) {
		s = submission(&t);
		dir = directory(false);
		if (dir == -1 && errno != ENOENT)
			return (EIO);
		error = dir == -1 ? ENOENT : service_lookup(dir, &s, t.jail,
		    t.service, &result);
		if (dir >= 0)
			close(dir);
		if (error != 0 && error != ENOENT)
			return (error);
		if (!lookup) {
			if (error == 0)
				return (EALREADY);
		} else {
			out->outcome = error == ENOENT ? "not-found" :
			    result == SERVICE_ACKNOWLEDGED ? "acknowledged" :
			    result == SERVICE_REFUSED ? "refused" : "unknown";
			return (0);
		}
	}
	if (!in->has_expires || (now = time(NULL)) < 0 ||
	    in->expires <= (uint64_t)now || in->expires > (uint64_t)now + 300 ||
	    clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return (ESTALE);
	for (size_t i = 0; i < nitems(pending); i++) {
		p = &pending[i];
		if (*p->review && seconds_left(&p->target) <= 0) {
			close(p->fd);
			memset(p, 0, sizeof(*p));
		}
		if (!*p->review) {
			slot = p;
			continue;
		}
		if (!matches(&p->target, &t))
			continue;
		if (!submit)
			return (EALREADY);
		if (!in->review || strcmp(p->review, in->review) != 0 ||
		    !in->has_generation || in->generation != p->target.generation ||
		    !in->has_jid || in->jid != (uint32_t)p->target.jid ||
		    !in->accept || strcmp(in->accept, WARNING) != 0 ||
		    in->expires != (uint64_t)p->target.expires)
			return (ESTALE);
		dir = p->fd;
		memset(p, 0, sizeof(*p));
		out->outcome = "unknown";
		if (send_byte(dir, 'S') && receive(dir, &reply, 1, 50) == 0) {
			if (reply == 'A')
				out->outcome = "acknowledged";
			else if (reply == 'R')
				out->outcome = "refused";
		}
		close(dir);
		return (0);
	}
	if (submit || slot == NULL)
		return (submit ? ESTALE : EBUSY);
	if ((code = cbl_yarena_alloc(a, sizeof(slot->review))) == NULL)
		return (ENOMEM);
	while (generation == 0)
		arc4random_buf(&generation, sizeof(generation));
	t.generation = generation;
	t.expires = MIN((time_t)in->expires, now + REVIEW_TTL);
	t.deadline = ts.tv_sec + (t.expires - now);
	if ((t.jid = jail_getid(t.jail)) <= 0)
		return (ENOENT);
	if ((slot->fd = launch(&t)) == -1)
		return (ESTALE);
	slot->target = t;
	snprintf(slot->review, sizeof(slot->review), "%08x%08x%08x%08x",
	    arc4random(), arc4random(), arc4random(), arc4random());
	out->review = memcpy(code, slot->review, sizeof(slot->review));
	out->has_generation = out->has_jid = out->has_expires = true;
	out->generation = t.generation;
	out->jid = t.jid;
	out->expires = t.expires;
	out->warning = WARNING;
	out->outcome = "enabled-stopped";
	return (0);
}
