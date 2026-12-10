/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * An operator on the host selects the test program and case. A request
 * supplies only a profile identifier and the name of a running jail.
 * A fresh image of the agent resolves and attaches by non-owning jail
 * descriptor. A disappearing jail cannot redirect the run to a reused JID.
 */
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/procctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"

#define PROFILE_LIMIT   60              /* wall-clock seconds */
#define PROFILE_USER    65534
#define PROFILE_TIMEOUT 124
#define PROFILE_ERROR   125

static bool
letter_or_digit(char c)
{
	return ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));
}

bool
testprofile_id_valid(const char *s)
{
	size_t i;

	if (s == NULL || !letter_or_digit(s[0]))
		return (false);
	for (i = 1; s[i] != '\0'; i++)
		if (i >= 40 || (!letter_or_digit(s[i]) && s[i] != '_' &&
		    s[i] != '-'))
			return (false);
	return (true);
}

/* Literal path components and case names only. Reject glob patterns,
 * flags, empty components, and traversal, including inside a filter. */
static bool
literal_path(const char *p, size_t n)
{
	size_t i, start;

	for (i = start = 0; i <= n; i++) {
		if (i == n || p[i] == '/') {
			if (i == start || p[start] == '.' || p[start] == '-')
				return (false);
			start = i + 1;
		} else if (!letter_or_digit(p[i]) &&
		    !(p[i] >= 'A' && p[i] <= 'Z') && strchr("._-", p[i]) == NULL)
			return (false);
	}
	return (true);
}

static bool
selection_valid(const char *file, const char *test)
{
	const char *colon, *base;

	if (!(strncmp(file, "/usr/tests/", 11) == 0 ||
	    strncmp(file, "/usr/local/tests/", 17) == 0) ||
	    (base = strrchr(file, '/')) == NULL || strcmp(base, "/Kyuafile") != 0 ||
	    !literal_path(file + 1, strlen(file + 1)))
		return (false);
	colon = strchr(test, ':');
	return (colon != NULL && literal_path(test, (size_t)(colon - test)) &&
	    strchr(colon + 1, '/') == NULL &&
	    literal_path(colon + 1, strlen(colon + 1)));
}

/* Pin each path component. Refuse to trust a directory or file that
 * non-root can replace. The only writable configuration lives on the host. */
static int
trusted_open(int parent, const char *name, bool directory, int *result)
{
	struct stat sb;
	int error, fd;

	fd = openat(parent, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
	    O_CLOEXEC | (directory ? O_DIRECTORY : 0));
	if (fd == -1)
		return (errno);
	if (fstat(fd, &sb) != 0)
		error = errno;
	else if (sb.st_uid != 0 || (sb.st_mode & 022) != 0 ||
	    !(directory ? S_ISDIR(sb.st_mode) : S_ISREG(sb.st_mode)))
		error = EPERM;
	else {
		*result = fd;
		return (0);
	}
	close(fd);
	return (error);
}

#define DEVELOPER_MODE_FILE "developer-mode"

static pthread_mutex_t mode_lock = PTHREAD_MUTEX_INITIALIZER;

static int
config_dir(int *result)
{
	static const char *const dirs[] = { "/", "usr", "local", "etc", "arcana" };
	int dir, fd, error;

	dir = AT_FDCWD;
	for (size_t i = 0; i < nitems(dirs); i++) {
		error = trusted_open(dir, dirs[i], true, &fd);
		if (dir != AT_FDCWD)
			close(dir);
		if (error != 0)
			return (error);
		dir = fd;
	}
	*result = dir;
	return (0);
}

static bool
mode_at(int dir)
{
	struct stat sb;

	return (fstatat(dir, DEVELOPER_MODE_FILE, &sb, AT_SYMLINK_NOFOLLOW) == 0 &&
	    S_ISREG(sb.st_mode) && sb.st_uid == 0 && (sb.st_mode & ALLPERMS) ==
	    0600 && sb.st_size == 0);
}

bool
developer_mode_enabled(void)
{
	bool enabled;
	int dir;

	if (config_dir(&dir) != 0)
		return (false);
	enabled = mode_at(dir);
	close(dir);
	return (enabled);
}

int
developer_mode_set(bool enabled)
{
	int dir, error, fd;

	if (geteuid() != 0)
		return (EPERM);
	pthread_mutex_lock(&mode_lock);
	error = config_dir(&dir);
	if (error != 0)
		goto out;
	if (enabled && !mode_at(dir)) {
		fd = openat(dir, DEVELOPER_MODE_FILE, O_WRONLY | O_CREAT |
		    O_EXCL | O_CLOEXEC, 0600);
		if (fd == -1)
			error = errno;
		else {
			if (fchmod(fd, 0600) != 0) {
				error = errno;
				(void)unlinkat(dir, DEVELOPER_MODE_FILE, 0);
			}
			close(fd);
		}
	} else if (!enabled && unlinkat(dir, DEVELOPER_MODE_FILE, 0) != 0 &&
	    errno != ENOENT)
		error = errno;
	close(dir);
out:
	pthread_mutex_unlock(&mode_lock);
	return (error);
}

static int
profile_parse(char *buf, char **file, char **test)
{
	char *first, *second, *end;

	first = buf;
	if ((second = strchr(first, '\n')) == NULL)
		return (EINVAL);
	*second++ = '\0';
	if ((end = strchr(second, '\n')) != NULL) {
		if (end[1] != '\0')
			return (EINVAL);
		*end = '\0';
	}
	if (strncmp(first, "kyuafile=", sizeof("kyuafile=") - 1) != 0 ||
	    strncmp(second, "case=", 5) != 0)
		return (EINVAL);
	*file = first + sizeof("kyuafile=") - 1;
	*test = second + 5;
	return (selection_valid(*file, *test) ? 0 : EINVAL);
}

static int
profile_read(const char *jail, const char *id, char *buf, size_t size,
    char **file, char **test)
{
	char name[48];
	size_t used;
	ssize_t n;
	int dir, fd, error;

	if ((error = config_dir(&dir)) != 0)
		return (error);
	error = trusted_open(dir, "test-profiles", true, &fd);
	close(dir);
	if (error != 0)
		return (error);
	error = trusted_open(fd, jail, true, &dir);
	close(fd);
	if (error != 0)
		return (error);
	snprintf(name, sizeof(name), "%s.conf", id);
	error = trusted_open(dir, name, false, &fd);
	close(dir);
	if (error != 0)
		return (error);
	used = 0;
	while (used < size - 1) {
		n = read(fd, buf + used, size - 1 - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (n < 0)
				error = errno;
			break;
		}
		used += (size_t)n;
	}
	close(fd);
	if (error != 0)
		return (error);
	if (used == size - 1 || memchr(buf, '\0', used) != NULL)
		return (EINVAL);
	buf[used] = '\0';
	return (profile_parse(buf, file, test));
}

/*
 * jail_get(JAIL_GET_DESC) produces an inheritable descriptor carrying the
 * caller's credentials. Acquire it only in the single-threaded helper,
 * which closes it before starting another process.
 */
static int
attach_named(const char *jail)
{
	int fd = -1, error;
	struct iovec iov[] = {
		{ __DECONST(char *, "name"), sizeof("name") },
		{ __DECONST(char *, jail), strlen(jail) + 1 },
		{ __DECONST(char *, "desc"), sizeof("desc") }, { &fd, sizeof(fd) }
	};

	if (jail_get(iov, nitems(iov), JAIL_GET_DESC) == -1)
		return (errno);
	error = jail_attach_jd(fd) == -1 ? errno : 0;
	close(fd);
	return (error);
}

static int
launch(const char *jail, const char *file, const char *test, int out, pid_t *pid)
{
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attrs;
	sigset_t def, mask;
	int error;
	const char *const argv[] = { opts.own_bin, "--test-profile-child",
	    jail, file, test, NULL };
	const char *const env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };

	if ((error = posix_spawn_file_actions_init(&actions)) != 0)
		return (error);
	if ((error = posix_spawnattr_init(&attrs)) != 0)
		goto freeactions;
	sigfillset(&def);
	sigdelset(&def, SIGKILL);
	sigdelset(&def, SIGSTOP);
	sigemptyset(&mask);
	if ((error = posix_spawnattr_setsigdefault(&attrs, &def)) != 0 ||
	    (error = posix_spawnattr_setsigmask(&attrs, &mask)) != 0 ||
	    (error = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGDEF |
	    POSIX_SPAWN_SETSIGMASK)) != 0 ||
	    (error = posix_spawn_file_actions_adddup2(&actions, out, 1)) != 0 ||
	    (error = posix_spawn_file_actions_adddup2(&actions, out, 2)) != 0 ||
	    (error = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null",
	    O_RDONLY, 0)) != 0 ||
	    (error = posix_spawn_file_actions_addclosefrom_np(&actions, 3)) != 0)
		goto freeattrs;
	error = posix_spawn(pid, opts.own_bin, &actions, &attrs,
	    __DECONST(char **, argv), __DECONST(char **, env));
freeattrs:
	posix_spawnattr_destroy(&attrs);
freeactions:
	posix_spawn_file_actions_destroy(&actions);
	return (error);
}

static int64_t
millis(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return ((int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
}

static void
kill_descendants(pid_t pid)
{
	struct procctl_reaper_kill k = { .rk_sig = SIGKILL };

	(void)procctl(P_PID, pid, PROC_REAP_KILL, &k);
}

static void
stop_helper(pid_t pid)
{
	struct procctl_reaper_status info;

	/* A setup failure before reaper acquisition has no descendants. */
	if (procctl(P_PID, pid, PROC_REAP_STATUS, &info) == 0 &&
	    (info.rs_flags & REAPER_STATUS_OWNED) != 0)
		kill_descendants(pid);
	(void)kill(pid, SIGKILL);
}

/* Clean up as the test UID, inside the jail, after reaping descendants. */
static int
clean_tmp(char *tmp)
{
	char *paths[] = { tmp, NULL };
	FTS *tree;
	FTSENT *entry;
	int error = 0;

	if ((tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV,
	    NULL)) == NULL)
		return (-1);
	while ((entry = fts_read(tree)) != NULL) {
		if (entry->fts_info == FTS_D)
			continue;
		if ((entry->fts_info == FTS_DP ? rmdir(entry->fts_accpath) :
		    unlink(entry->fts_accpath)) != 0)
			error = -1;
	}
	if (fts_close(tree) != 0)
		error = -1;
	return (error);
}

int
testprofile_child(const char *jail, const char *file, const char *test)
{
	char tmp[] = "/tmp/arcana-test.XXXXXXXX", home[96], temp[96];
	const char *const env[] = {
	    "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
	    "LC_ALL=C", home, temp, NULL };
	const char *const argv[] = { "kyua", "-c", "none", "--logfile=/dev/null",
	    "debug", "-k", file, test, NULL };
	struct rlimit core = { 0, 0 }, fsize = { 16 * 1024 * 1024, 16 * 1024 * 1024 };
	int nnp = PROC_NO_NEW_PRIVS_ENABLE, status, error, code = PROFILE_ERROR;
	int64_t deadline;
	pid_t child, got;

	if (!valid_jail(jail) || !selection_valid(file, test))
		return (PROFILE_ERROR);
	closefrom(3);
	if ((error = attach_named(jail)) != 0) {
		dprintf(2, "attach to running jail: %s\n", strerror(error));
		return (PROFILE_ERROR);
	}
	if (chdir("/") != 0 || procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_CTL,
	    &nnp) != 0 || setgroups(0, NULL) != 0 || setresgid(PROFILE_USER,
	    PROFILE_USER, PROFILE_USER) != 0 || setresuid(PROFILE_USER,
	    PROFILE_USER, PROFILE_USER) != 0 ||
	    setrlimit(RLIMIT_CORE, &core) != 0 || setrlimit(RLIMIT_FSIZE, &fsize) != 0 ||
	    procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0) {
		dprintf(2, "prepare unprivileged test: %s\n", strerror(errno));
		return (PROFILE_ERROR);
	}
	umask(077);
	if (mkdtemp(tmp) == NULL) {
		dprintf(2, "create private test directory: %s\n", strerror(errno));
		return (PROFILE_ERROR);
	}
	snprintf(home, sizeof(home), "HOME=%s", tmp);
	snprintf(temp, sizeof(temp), "TMPDIR=%s", tmp);
	if (chdir(tmp) != 0 || (child = fork()) == -1) {
		dprintf(2, "start test: %s\n", strerror(errno));
		goto cleanup;
	}
	if (child == 0) {
		execve("/usr/bin/kyua", __DECONST(char **, argv),
		    __DECONST(char **, env));
		dprintf(2, "execute /usr/bin/kyua: %s\n", strerror(errno));
		_exit(PROFILE_ERROR);
	}
	deadline = millis() + PROFILE_LIMIT * 1000;
	for (;;) {
		got = waitpid(child, &status, WNOHANG);
		if (got == child) {
			code = WIFEXITED(status) ? WEXITSTATUS(status) :
			    128 + WTERMSIG(status);
			break;
		}
		if (got == -1 && errno != EINTR)
			break;
		if (millis() >= deadline) {
			code = PROFILE_TIMEOUT;
			break;
		}
		usleep(50000);
	}
	kill_descendants(getpid());
	while (waitpid(-1, NULL, 0) > 0 || errno == EINTR)
		continue;
cleanup:
	if (chdir("/") != 0 || clean_tmp(tmp) != 0) {
		dprintf(2, "could not remove test working directory\n");
		if (code == 0)
			code = PROFILE_ERROR;
	}
	return (code);
}

/* Drain fairly even after truncation so a noisy test cannot block on its
 * output pipe or starve the timeout check. */
static int
drain(int fd, char *text, size_t limit, size_t *used, bool *truncated)
{
	char buf[4096];
	ssize_t n;
	size_t keep;

	for (int i = 0; i < 16; i++) {
		n = read(fd, buf, sizeof(buf));
		if (n == 0 || (n == -1 && errno == EAGAIN))
			return (0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return (errno);
		}
		keep = MIN((size_t)n, limit - *used);
		memcpy(text + *used, buf, keep);
		*used += keep;
		if (keep != (size_t)n)
			*truncated = true;
	}
	return (0);
}

int
testprofile_run(const char *jail, const char *profile, char *text, size_t len,
    size_t *used, int *code, bool *timed_out, bool *truncated, char *err, size_t errlen)
{
	char buf[1024], *file, *test;
	struct pollfd pfd;
	int pipes[2], flags, status, error = 0;
	int64_t deadline;
	pid_t pid, got;

	*used = 0;
	*code = -1;
	*timed_out = *truncated = false;
	if (jail == NULL || !valid_jail(jail) || !testprofile_id_valid(profile)) {
		snprintf(err, errlen, "a running jail name and valid profile ID are required");
		return (EINVAL);
	}
	if (!developer_mode_enabled())
		goto disabled;
	if ((error = profile_read(jail, profile, buf, sizeof(buf), &file,
	    &test)) != 0) {
		snprintf(err, errlen, "cannot load test profile %s: %s", profile,
		    strerror(error));
		return (error);
	}
	if (pipe2(pipes, O_CLOEXEC) != 0) {
		error = errno;
		goto fail;
	}
	flags = fcntl(pipes[0], F_GETFL);
	if (flags == -1 || fcntl(pipes[0], F_SETFL, flags | O_NONBLOCK) == -1)
		error = errno;
	pthread_mutex_lock(&mode_lock);
	if (error == 0 && !developer_mode_enabled()) {
		pthread_mutex_unlock(&mode_lock);
		close(pipes[0]);
		close(pipes[1]);
		goto disabled;
	}
	if (error == 0)
		error = launch(jail, file, test, pipes[1], &pid);
	pthread_mutex_unlock(&mode_lock);
	close(pipes[1]);
	if (error != 0) {
		close(pipes[0]);
		goto fail;
	}
	pfd = (struct pollfd){ .fd = pipes[0], .events = POLLIN };
	len = MIN(len, TESTPROFILE_OUTPUT_MAX);
	deadline = millis() + (PROFILE_LIMIT + 5) * 1000;
	for (;;) {
		if (millis() >= deadline) {
			*timed_out = true;
			break;
		}
		if (poll(&pfd, 1, 100) == -1 && errno != EINTR) {
			error = errno;
			break;
		}
		if ((error = drain(pipes[0], text, len, used, truncated)) != 0)
			break;
		got = waitpid(pid, &status, WNOHANG);
		if (got == pid) {
			(void)drain(pipes[0], text, len, used, truncated);
			if (WIFEXITED(status) && WEXITSTATUS(status) == PROFILE_TIMEOUT)
				*timed_out = true;
			else if (WIFEXITED(status) && WEXITSTATUS(status) == PROFILE_ERROR) {
				error = EIO;
				snprintf(err, errlen, "test runner setup or cleanup failed; see job output");
			} else
				*code = WIFEXITED(status) ? WEXITSTATUS(status) :
				    128 + WTERMSIG(status);
			close(pipes[0]);
			return (error);
		}
		if (got == -1 && errno != EINTR) {
			error = errno;
			close(pipes[0]);
			goto fail;
		}
	}
	stop_helper(pid);
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
		continue;
	close(pipes[0]);
	if (*timed_out)
		return (0);
fail:
	snprintf(err, errlen, "run test in jail %s: %s", jail, strerror(error));
	return (error);
disabled:
	snprintf(err, errlen, "Developer Mode is disabled on this agent");
	return (EPERM);
}
