/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/proc.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <dirent.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <libutil.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "service_guard.h"

static enum {
	OK, DEAD, RENAMED, ATTACH_FAIL, DISABLED, RUNNING, GARBAGE, STDERR_OUT,
	TIMED_OUT, TRUNCATED, PROCESS, UNJAILED, NO_SNAPSHOT, BAD_PROBE, LOST
} fault;
static int descriptor, opens, hostdir = -1;
static bool attached;
static int *calls;
static char dir[MAXPATHLEN], metadata[2 * MAXPATHLEN];
struct opts opts = { .rc_dirs = dir, .rc_subr = "/etc/rc.subr" };

int
step_begin(struct work *w __unused, uint8_t type __unused,
    const char *what __unused, const char *fmt __unused, ...)
{
	return (0);
}

void
step_end(struct work *w __unused, int step __unused, bool ok __unused,
    const char *fmt __unused, ...)
{
}

void
logmsg(int level __unused, const char *fmt __unused, ...)
{
	_exit(99);
}

void
live_rele(struct live *live)
{
	if (live != NULL)
		_exit(99);
}

int
jail_get(struct iovec *iov, unsigned int n, int flags)
{
	if (n != 4)
		abort();
	if (flags == JAIL_GET_DESC) {
		if (strcmp(iov[1].iov_base, "lab") != 0)
			abort();
		opens++;
		descriptor = open("/dev/null", O_RDONLY);
		*(int *)iov[3].iov_base = descriptor;
	} else {
		if (flags != JAIL_USE_DESC || *(int *)iov[1].iov_base != descriptor)
			abort();
		if (fault == DEAD)
			return (-1);
		strlcpy(iov[3].iov_base, fault == RENAMED ? "other" : "lab",
		    iov[3].iov_len);
	}
	return (7);
}

int
jail_attach_jd(int fd)
{
	/* FreeBSD refuses attachment with a host directory still open. */
	if (hostdir >= 0 && fcntl(hostdir, F_GETFD) != -1)
		return (-1);
	if (fd != descriptor || fcntl(fd, F_GETFD) != FD_CLOEXEC)
		_exit(99);
	attached = true;
	return (fault == ATTACH_FAIL ? -1 : 0);
}

struct kinfo_proc *
kinfo_getallproc(int *n)
{
	struct kinfo_proc *kp;

	if (fault == NO_SNAPSHOT)
		return (NULL);
	kp = calloc(2, sizeof(*kp));
	if (kp == NULL)
		_exit(99);
	*n = 2;
	kp[0].ki_pid = getpid();
	kp[0].ki_flag = fault == UNJAILED ? 0 : P_JAILED;
	kp[1].ki_flag = P_JAILED;
	kp[1].ki_jid = fault == PROCESS ? 0 : 11;
	strlcpy(kp[1].ki_comm, "deckprobe", sizeof(kp[1].ki_comm));
	return (kp);
}

bool
valid_service(const char *name)
{
	return (strcmp(name, "deckprobe") == 0);
}

char *const *
scope_jexec(struct work *w __unused, char *const argv[])
{
	return (argv);
}

char **
helper_argv(struct work *w __unused, const char *verb __unused,
    size_t n __unused, const char *const words[] __unused)
{
	_exit(99);
}

void
exec_set_limit(int seconds)
{
	if (seconds <= 0)
		_exit(99);
}

static void
command(char *const argv[], const char *verb)
{
	if (!attached || fcntl(descriptor, F_GETFD) != -1 ||
	    strcmp(argv[0], PATH_SERVICE_BIN) != 0 ||
	    strcmp(argv[1], "deckprobe") != 0 || strcmp(argv[2], verb) != 0 ||
	    argv[3] != NULL)
		_exit(99);
}

int
run_read(struct work *w __unused, char *const argv[], struct execres *r)
{
	memset(r, 0, sizeof(*r));
	if (strcmp(argv[0], "/bin/sh") == 0) {
		r->out = fault == BAD_PROBE ? "unknown" : metadata;
		r->outlen = strlen(r->out);
		return (0);
	}
	command(argv, "enabled");
	return (fault == DISABLED);
}

int
run_read_expect_one(struct work *w __unused, char *const argv[],
    struct execres *r, const char *answer __unused)
{
	command(argv, "status");
	memset(r, 0, sizeof(*r));
	r->out = fault == GARBAGE ? "error" : "deckprobe is not running.\n";
	r->outlen = strlen(r->out);
	r->timedout = fault == TIMED_OUT;
	r->truncated = fault == TRUNCATED;
	r->errlen = fault == STDERR_OUT;
	return (fault == RUNNING ? 0 : 1);
}

int
run_exec(struct work *w __unused, char *const argv[], struct execres *r)
{
	command(argv, "start");
	__atomic_fetch_add(calls, 1, __ATOMIC_RELAXED);
	if (fault == LOST)
		_exit(1);
	memset(r, 0, sizeof(*r));
	return (0);
}

static struct service_review
fixture(void)
{
	struct timespec ts;
	int fd;

	ATF_REQUIRE(getcwd(dir, sizeof(dir)) != NULL);
	fd = open("deckprobe", O_WRONLY | O_CREAT | O_EXCL, 0700);
	ATF_REQUIRE(fd >= 0);
	close(fd);
	snprintf(metadata, sizeof(metadata), "%s/test.pid\n/sbin/deckprobe\n\n\n",
	    dir);
	calls = mmap(NULL, sizeof(*calls), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	ATF_REQUIRE(calls != MAP_FAILED);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
	return ((struct service_review){ .jail = "lab", .service = "deckprobe",
	    .warnings = "start", .generation = 42, .jid = 7,
	    .deadline = ts.tv_sec + 60 });
}

ATF_TC_WITHOUT_HEAD(once);
ATF_TC_BODY(once, tc)
{
	struct service_review r = fixture();
	struct service_guard *g = NULL;

	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_REQUIRE_EQ(0, *calls);
	ATF_REQUIRE_EQ(0, service_guard_start(&g, &r));
	ATF_CHECK_EQ(1, opens);
	ATF_CHECK_EQ(ENOENT, service_guard_start(&g, &r));
	ATF_CHECK_EQ(1, *calls);
	ATF_CHECK_EQ(-1, fcntl(descriptor, F_GETFD));
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	fault = LOST;
	ATF_CHECK(service_guard_start(&g, &r) != 0);
	ATF_CHECK_EQ(ENOENT, service_guard_start(&g, &r));
	ATF_CHECK_EQ(2, *calls);
}

ATF_TC_WITHOUT_HEAD(drift);
ATF_TC_BODY(drift, tc)
{
	struct service_review r = fixture(), changed;
	struct service_guard *g = NULL;
	int fd;

	for (int i = DEAD; i < LOST; i++) {
		fault = OK;
		ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
		fault = i;
		ATF_CHECK_EQ_MSG(ESTALE, service_guard_start(&g, &r),
		    "fault %d", i);
		ATF_CHECK(g == NULL);
		ATF_CHECK_EQ(-1, fcntl(descriptor, F_GETFD));
	}
	fault = OK;
	for (int i = 0; i < 6; i++) {
		ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
		changed = r;
		switch (i) {
		case 0: changed.generation++; break;
		case 1: changed.jid++; break;
		case 2: changed.jail = ""; break;
		case 3: changed.service = "other"; break;
		case 4: changed.warnings = "start,extra"; break;
		case 5: changed.deadline++; break;
		}
		ATF_CHECK_EQ(ESTALE, service_guard_start(&g, &changed));
		ATF_CHECK(g == NULL);
	}
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	fd = open("test.pid", O_WRONLY | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE(fd >= 0);
	close(fd);
	ATF_CHECK_EQ(ESTALE, service_guard_start(&g, &r));
	ATF_CHECK_EQ(ESTALE, service_guard_open(&g, &r));
	ATF_CHECK(g == NULL);
	r.deadline = 0;
	ATF_CHECK_EQ(EINVAL, service_guard_open(&g, &r));
	ATF_CHECK_EQ(0, *calls);
}

static const struct service_submission submission = {
	.console = "console1", .tenant = "", .owner = "owner1",
	.host = "1234abcd", .id = "abcdef0123456789abcdef0123456789"
};

static int
journal(void)
{
	int fd;

	ATF_REQUIRE(mkdir("claims", 0700) == 0);
	fd = open("claims", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(fd >= 0);
	hostdir = fd;
	return (fd);
}

ATF_TC_WITHOUT_HEAD(reconcile);
ATF_TC_BODY(reconcile, tc)
{
	struct service_review r = fixture();
	struct service_submission s = submission;
	struct service_guard *g = NULL;
	enum service_outcome result;
	int dfd = journal();

	ATF_REQUIRE_EQ(ENOENT, service_lookup(dfd, &s, r.jail, r.service, &result));
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_REQUIRE_EQ(0, service_submit(dfd, &s, &g, &r, &result));
	ATF_REQUIRE_EQ(SERVICE_ACKNOWLEDGED, result);
	ATF_REQUIRE(g == NULL);
	close(dfd);
	dfd = open("claims", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dfd >= 0);
	ATF_REQUIRE_EQ(0, service_lookup(dfd, &s, r.jail, r.service, &result));
	ATF_CHECK_EQ(SERVICE_ACKNOWLEDGED, result);
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_REQUIRE_EQ(0, service_submit(dfd, &s, &g, &r, &result));
	ATF_CHECK_EQ(SERVICE_ACKNOWLEDGED, result);
	ATF_CHECK(g == NULL);
	ATF_CHECK_EQ(1, *calls);
	ATF_CHECK_EQ(ENOENT, service_lookup(dfd, &s, "other", r.service, &result));
	ATF_CHECK_EQ(ENOENT, service_lookup(dfd, &s, r.jail, "other", &result));
	s.owner = "owner2";
	ATF_CHECK_EQ(ENOENT, service_lookup(dfd, &s, r.jail, r.service, &result));
	s = submission;
	s.tenant = "other";
	ATF_CHECK_EQ(ENOENT, service_lookup(dfd, &s, r.jail, r.service, &result));
	s = submission;
	s.host = "1234abce";
	ATF_CHECK_EQ(ENOENT, service_lookup(dfd, &s, r.jail, r.service, &result));
	s = submission;
	s.id = "../not-an-id";
	ATF_CHECK_EQ(EINVAL, service_lookup(dfd, &s, r.jail, r.service, &result));
	s = submission;
	r.warnings = "changed";
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_CHECK_EQ(EEXIST, service_submit(dfd, &s, &g, &r, &result));
	ATF_CHECK(g == NULL);
	ATF_CHECK_EQ(1, *calls);
	close(dfd);
}

ATF_TC_WITHOUT_HEAD(uncertain);
ATF_TC_BODY(uncertain, tc)
{
	struct service_review r = fixture();
	struct service_submission s = submission;
	struct service_guard *g = NULL;
	enum service_outcome result;
	int dfd = journal(), status;
	pid_t pid;

	ATF_REQUIRE((pid = fork()) != -1);
	if (pid == 0) {
		if (service_guard_open(&g, &r) != 0)
			_exit(1);
		fault = LOST;
		_exit(service_submit(dfd, &s, &g, &r, &result) == 0 &&
		    result == SERVICE_UNKNOWN ? 0 : 1);
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_REQUIRE_EQ(1, *calls);
	ATF_REQUIRE_EQ(0, service_lookup(dfd, &s, r.jail, r.service, &result));
	ATF_CHECK_EQ(SERVICE_UNKNOWN, result);
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_REQUIRE_EQ(0, service_submit(dfd, &s, &g, &r, &result));
	ATF_CHECK_EQ(SERVICE_UNKNOWN, result);
	ATF_CHECK_EQ(1, *calls);
	s.id = "11111111111111111111111111111111";
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	fault = RUNNING;
	ATF_REQUIRE_EQ(0, service_submit(dfd, &s, &g, &r, &result));
	ATF_CHECK_EQ(SERVICE_REFUSED, result);
	ATF_REQUIRE_EQ(0, service_lookup(dfd, &s, r.jail, r.service, &result));
	ATF_CHECK_EQ(SERVICE_REFUSED, result);
	ATF_CHECK_EQ(1, *calls);
	close(dfd);
}

ATF_TC_WITHOUT_HEAD(damaged);
ATF_TC_BODY(damaged, tc)
{
	struct service_review r = fixture();
	struct service_guard *g = NULL;
	enum service_outcome result;
	int dfd = journal(), fd;
	struct dirent *de;
	DIR *d;

	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_REQUIRE_EQ(0, service_submit(dfd, &submission, &g, &r, &result));
	ATF_REQUIRE((d = opendir("claims")) != NULL);
	while ((de = readdir(d)) != NULL && de->d_name[0] == '.')
		continue;
	ATF_REQUIRE(de != NULL);
	fd = openat(dfd, de->d_name, O_WRONLY | O_NOFOLLOW);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, ftruncate(fd, 2));
	close(fd);
	closedir(d);
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_CHECK_EQ(EIO, service_submit(dfd, &submission, &g, &r, &result));
	ATF_CHECK_EQ(SERVICE_UNKNOWN, result);
	ATF_CHECK_EQ(1, *calls);
	ATF_REQUIRE_EQ(0, fchmod(dfd, 0755));
	ATF_REQUIRE_EQ(0, service_guard_open(&g, &r));
	ATF_CHECK_EQ(EACCES, service_submit(dfd, &submission, &g, &r, &result));
	ATF_CHECK(g == NULL);
	ATF_CHECK_EQ(1, *calls);
	close(dfd);
}

ATF_TC_WITHOUT_HEAD(concurrent);
ATF_TC_BODY(concurrent, tc)
{
	struct service_review r = fixture();
	struct service_guard *g = NULL;
	enum service_outcome result;
	int dfd = journal(), gate[2], ready[2], status;
	pid_t pids[8];
	char byte;

	ATF_REQUIRE(pipe(gate) == 0);
	ATF_REQUIRE(pipe(ready) == 0);
	for (size_t i = 0; i < nitems(pids); i++) {
		ATF_REQUIRE((pids[i] = fork()) != -1);
		if (pids[i] == 0) {
			close(ready[0]);
			close(gate[1]);
			if (service_guard_open(&g, &r) != 0 ||
			    write(ready[1], "x", 1) != 1 ||
			    read(gate[0], &byte, 1) != 0)
				_exit(1);
			_exit(service_submit(dfd, &submission, &g, &r,
			    &result) == 0 && g == NULL ? 0 : 1);
		}
	}
	close(ready[1]);
	close(gate[0]);
	for (size_t i = 0; i < nitems(pids); i++)
		ATF_REQUIRE_EQ(1, read(ready[0], &byte, 1));
	close(ready[0]);
	close(gate[1]);
	for (size_t i = 0; i < nitems(pids); i++) {
		ATF_REQUIRE_EQ(pids[i], waitpid(pids[i], &status, 0));
		ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	ATF_CHECK_EQ(1, *calls);
	ATF_REQUIRE_EQ(0, service_lookup(dfd, &submission, r.jail, r.service,
	    &result));
	ATF_CHECK_EQ(SERVICE_ACKNOWLEDGED, result);
	close(dfd);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, concurrent);
	ATF_TP_ADD_TC(tp, reconcile);
	ATF_TP_ADD_TC(tp, uncertain);
	ATF_TP_ADD_TC(tp, damaged);
	ATF_TP_ADD_TC(tp, once);
	ATF_TP_ADD_TC(tp, drift);
	return (atf_no_error());
}
