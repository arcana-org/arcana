/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Review and start one enabled, stopped jail service. Only the isolated
 * helper may hold the inheritable jail descriptor. Each check runs in a
 * child attached through that descriptor, never by resolving a JID again.
 * A review does not keep a process in the jail while awaiting consent.
 */
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "service_guard.h"

struct service_guard {
	int		fd;
	int		jid;
	uint64_t	generation;
	time_t		deadline;
	char		jail[MAXHOSTNAMELEN];
	char		service[65];
	char		warnings[];
};

static bool
current(time_t deadline)
{
	struct timespec now;

	return (clock_gettime(CLOCK_MONOTONIC, &now) == 0 &&
	    now.tv_sec < deadline);
}

static bool
clean(const struct execres *r)
{

	return (!r->cancelled && !r->timedout && !r->truncated &&
	    !r->stalled && r->errlen == 0);
}

/* After attachment, run service(8) locally. Never supply -j here. */
static int
check(const struct service_guard *g, bool start)
{
	struct work w;
	struct execres r;
	char answer[96];
	char *argv[] = { __DECONST(char *, PATH_SERVICE_BIN),
	    __DECONST(char *, g->service), NULL, NULL };
	int n, error;

	work_init(&w);
	error = ESTALE;
	n = snprintf(answer, sizeof(answer), "%s is not running.\n", g->service);
	argv[2] = __DECONST(char *, "enabled");
	exec_set_limit(JAIL_READ_SEC);
	if (run_read(&w, argv, &r) != 0 || !clean(&r) || r.outlen != 0 ||
	    w.oom || work_oom_seen())
		goto out;
	argv[2] = __DECONST(char *, "status");
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_expect_one(&w, argv, &r, answer) != 1 || !clean(&r) ||
	    n <= 0 || (size_t)n >= sizeof(answer) || r.outlen != (size_t)n ||
	    r.out == NULL || memcmp(r.out, answer, r.outlen) != 0 ||
	    w.oom || work_oom_seen() ||
	    !service_process_absent(&w, g->service) ||
	    w.oom || work_oom_seen() || !current(g->deadline))
		goto out;
	error = 0;
	if (start) {
		argv[2] = __DECONST(char *, "start");
		exec_set_limit(30);
		if (run_exec(&w, argv, &r) != 0 || !clean(&r))
			error = EIO;
	}
out:
	work_free(&w);
	return (error);
}

/* The kernel rejects a dead descriptor even after reuse of its JID. */
static int
inspect(const struct service_guard *g, bool start)
{
	char name[MAXHOSTNAMELEN] = "";
	int fd = g->fd, status;
	struct iovec iov[] = {
		{ __DECONST(char *, "desc"), sizeof("desc") }, { &fd, sizeof(fd) },
		{ __DECONST(char *, "name"), sizeof("name") }, { name, sizeof(name) }
	};
	pid_t pid, waited;

	if (!current(g->deadline) ||
	    jail_get(iov, nitems(iov), JAIL_USE_DESC) != g->jid ||
	    strcmp(name, g->jail) != 0)
		return (ESTALE);
	if ((pid = fork()) == -1)
		return (errno);
	if (pid == 0) {
		/*
		 * pwd_chroot_chdir() refuses even a close-on-exec host
		 * directory. Leave only stdio and the jail descriptor.
		 */
		if (g->fd > 3 && close_range(3, g->fd - 1, 0) == -1)
			_exit(ESTALE);
		closefrom(g->fd + 1);
		if (jail_attach_jd(g->fd) == -1 || close(g->fd) == -1 ||
		    chdir("/") == -1)
			_exit(ESTALE);
		_exit(check(g, start));
	}
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited == -1 && errno == EINTR);
	if (waited == -1 || !WIFEXITED(status))
		return (EIO);
	return (WEXITSTATUS(status));
}

void
service_guard_close(struct service_guard **gp)
{
	struct service_guard *g = *gp;

	if (g == NULL)
		return;
	*gp = NULL;
	close(g->fd);
	free(g);
}

int
service_guard_open(struct service_guard **gp, const struct service_review *r)
{
	struct service_guard *g;
	char name[MAXHOSTNAMELEN];
	int fd = -1, jid, error;
	struct iovec iov[] = {
		{ __DECONST(char *, "name"), sizeof("name") }, { name, sizeof(name) },
		{ __DECONST(char *, "desc"), sizeof("desc") }, { &fd, sizeof(fd) }
	};

	if (*gp != NULL || r == NULL || r->jid <= 0 || r->generation == 0 ||
	    r->jail == NULL || *r->jail == '\0' ||
	    strlcpy(name, r->jail, sizeof(name)) >= sizeof(name) ||
	    r->service == NULL || !valid_service(r->service) ||
	    r->warnings == NULL || strlen(r->warnings) > 4096 ||
	    !current(r->deadline))
		return (EINVAL);
	jid = jail_get(iov, nitems(iov), JAIL_GET_DESC);
	if (jid == -1)
		return (errno);
	if (fd < 3 || jid != r->jid || fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
		if (fd >= 0)
			close(fd);
		return (ESTALE);
	}
	g = malloc(sizeof(*g) + strlen(r->warnings) + 1);
	if (g == NULL) {
		close(fd);
		return (ENOMEM);
	}
	g->fd = fd;
	g->jid = jid;
	g->generation = r->generation;
	g->deadline = r->deadline;
	strlcpy(g->jail, r->jail, sizeof(g->jail));
	strlcpy(g->service, r->service, sizeof(g->service));
	strcpy(g->warnings, r->warnings);
	*gp = g;
	if ((error = inspect(g, false)) != 0)
		service_guard_close(gp);
	return (error);
}

/*
 * The caller serializes mutations and must record the submission before
 * entering here. Consume even on disagreement or an uncertain child exit.
 */
int
service_guard_start(struct service_guard **gp, const struct service_review *r)
{
	struct service_guard *g = *gp;
	int error;

	if (g == NULL)
		return (ENOENT);
	error = ESTALE;
	if (r != NULL && r->generation == g->generation && r->jid == g->jid &&
	    r->deadline == g->deadline && r->jail != NULL &&
	    strcmp(r->jail, g->jail) == 0 && r->service != NULL &&
	    strcmp(r->service, g->service) == 0 && r->warnings != NULL &&
	    strcmp(r->warnings, g->warnings) == 0)
		error = inspect(g, true);
	service_guard_close(gp);
	return (error);
}
