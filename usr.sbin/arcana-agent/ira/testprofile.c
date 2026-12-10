/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * An operator on the host selects the test program and case. A request
 * selects the host or a profile in a running jail.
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
#define PROFILE_SUITE_LIMIT 3600
#define PROFILE_USER    65534
#define PROFILE_TIMEOUT 124
#define PROFILE_ERROR   125
#define PROFILE_OPTIONS_MAX 4096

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

bool
testprofile_on_host(const char *s)
{

	return (s != NULL && strcmp(s, TESTPROFILE_HOST_TARGET) == 0);
}

bool
testprofile_operation_valid(const char *operation)
{
	static const char *const operations[] = {
	    "debug", "list", "config", "test", "prepare", "report", "report-junit"
	};

	if (operation == NULL)
		return (true);
	for (size_t i = 0; i < nitems(operations); i++)
		if (strcmp(operation, operations[i]) == 0)
			return (true);
	return (false);
}

static const char *const config_keys[] = {
    "parallelism", "architecture", "platform", "unprivileged_user",
    "test_suites.FreeBSD.allow_network_access",
    "test_suites.FreeBSD.allow_devfs_side_effects",
    "test_suites.FreeBSD.allow_sysctl_side_effects",
    "test_suites.FreeBSD.disks", "test_suites.FreeBSD.fibs"
};

static bool
list_option(const char *text, bool disks)
{
	char copy[256], *entry, *rest;
	bool any = false;

	if (strlcpy(copy, text, sizeof(copy)) >= sizeof(copy))
		return (false);
	rest = copy;
	while ((entry = strsep(&rest, " ")) != NULL) {
		if (*entry == '\0')
			continue;
		if (disks) {
			if (strncmp(entry, "/dev/", 5) != 0 || entry[5] == '.' ||
			    entry[5] == '\0' ||
			    entry[5 + strspn(entry + 5, "abcdefghijklmnopqrstuvwxyz"
			    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")] != '\0')
				return (false);
		} else if (strlen(entry) > 5 ||
		    entry[strspn(entry, "0123456789")] != '\0')
			return (false);
		any = true;
	}
	return (any);
}

bool
testprofile_options_valid(const char *const options[], size_t count,
    bool unrestricted)
{
	static const char identifier[] = "abcdefghijklmnopqrstuvwxyz"
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
	const char *eq, *why;
	unsigned int seen = 0;
	size_t key, len;

	if (count > nitems(config_keys))
		return (false);
	for (size_t i = 0; i < count; i++) {
		if (options[i] == NULL || (eq = strchr(options[i], '=')) == NULL)
			return (false);
		len = (size_t)(eq - options[i]);
		for (key = 0; key < nitems(config_keys); key++)
			if (len == strlen(config_keys[key]) &&
			    memcmp(options[i], config_keys[key], len) == 0)
				break;
		if (key == nitems(config_keys) || (!unrestricted && key != 0) ||
		    (seen & (1u << key)) != 0)
			return (false);
		seen |= 1u << key;
		eq++;
		switch (key) {
		case 0:
			(void)strtonum(eq, 1, 32, &why);
			if (why != NULL || *eq == '+' || *eq == '-' ||
			    *eq < '0' || *eq > '9')
				return (false);
			break;
		case 1: case 2: case 3:
			len = strspn(eq, identifier);
			if (len == 0 || len > 64 || eq[len] != '\0')
				return (false);
			break;
		case 4: case 5: case 6:
			if (strcmp(eq, "true") != 0 && strcmp(eq, "false") != 0)
				return (false);
			break;
		case 7: case 8:
			if (!list_option(eq, key == 7))
				return (false);
			break;
		}
	}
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

bool
testprofile_selection_valid(const char *test)
{
	const char *colon;
	size_t len;

	if (test == NULL || *test == '\0')
		return (true);
	if ((len = strlen(test)) > 255)
		return (false);
	colon = strchr(test, ':');
	if (colon == NULL)
		return (literal_path(test, len));
	return (literal_path(test, (size_t)(colon - test)) &&
	    strchr(colon + 1, '/') == NULL &&
	    literal_path(colon + 1, strlen(colon + 1)));
}

static bool
selection_valid(const char *file, const char *test)
{
	const char *base;

	return ((strncmp(file, "/usr/tests/", 11) == 0 ||
	    strncmp(file, "/usr/local/tests/", 17) == 0) &&
	    (base = strrchr(file, '/')) != NULL && strcmp(base, "/Kyuafile") == 0 &&
	    literal_path(file + 1, strlen(file + 1)) &&
	    testprofile_selection_valid(test));
}

/* Intersect a request with the scope provisioned in the profile. */
static bool
within_selection(const char *scope, const char *test)
{
	size_t n = strlen(scope);

	return (n == 0 || strcmp(scope, test) == 0 ||
	    (strchr(scope, ':') == NULL && strncmp(scope, test, n) == 0 &&
	    (test[n] == '/' || test[n] == ':')));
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

/* Walk a fixed or previously validated path, with no writable components. */
static int
trusted_host_file(const char *path)
{
	char buf[PATH_MAX], *name, *rest;
	int dir, fd, error;

	if (path[0] != '/' || strlcpy(buf, path + 1, sizeof(buf)) >= sizeof(buf))
		return (EINVAL);
	if ((error = trusted_open(AT_FDCWD, "/", true, &dir)) != 0)
		return (error);
	rest = buf;
	while ((name = strsep(&rest, "/")) != NULL) {
		error = trusted_open(dir, name, rest != NULL, &fd);
		close(dir);
		if (error != 0)
			return (error);
		dir = fd;
	}
	close(dir);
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

static int
options_read(char text[PROFILE_OPTIONS_MAX], const char *values[], size_t *count)
{
	char *line, *rest;
	size_t used = 0;
	ssize_t n;
	int dir, fd, error;

	*count = 0;
	if ((error = config_dir(&dir)) != 0)
		return (error);
	error = trusted_open(dir, "kyua-options", false, &fd);
	close(dir);
	if (error != 0)
		return (error == ENOENT ? 0 : error);
	while (used < PROFILE_OPTIONS_MAX - 1) {
		n = read(fd, text + used, PROFILE_OPTIONS_MAX - 1 - used);
		if (n == -1 && errno == EINTR)
			continue;
		if (n <= 0) {
			if (n == -1)
				error = errno;
			break;
		}
		used += (size_t)n;
	}
	close(fd);
	if (error != 0)
		return (error);
	if (used == PROFILE_OPTIONS_MAX - 1 || memchr(text, '\0', used) != NULL)
		return (EINVAL);
	text[used] = '\0';
	rest = text;
	while ((line = strsep(&rest, "\n")) != NULL && line[0] != '\0') {
		if (*count >= nitems(config_keys))
			return (EINVAL);
		values[(*count)++] = line;
	}
	return ((rest == NULL && testprofile_options_valid(values, *count, true)) ?
	    0 : EINVAL);
}

int
testprofile_settings(struct work *w, bool save, const char *const input[],
    size_t ninput, const char *const **values, size_t *count)
{
	char text[PROFILE_OPTIONS_MAX];
	const char *settings[nitems(config_keys)], **out;
	size_t n, used = 0, len;
	int dir, error;

	if (save && !testprofile_options_valid(input, ninput, true))
		return (EINVAL);
	if (save) {
		for (size_t i = 0; i < ninput; i++) {
			len = strlen(input[i]);
			if (used + len + 1 >= sizeof(text))
				return (E2BIG);
			memcpy(text + used, input[i], len);
			text[used + len] = '\n';
			used += len + 1;
		}
		pthread_mutex_lock(&mode_lock);
		if ((error = config_dir(&dir)) == 0) {
			if (!mode_at(dir))
				error = EPERM;
			else if (scope_replace(w, TESTPROFILE_SETTINGS_FILE, text,
			    used, 0600, NULL) != 0)
				error = errno;
			close(dir);
		}
		pthread_mutex_unlock(&mode_lock);
		if (error != 0)
			return (error);
	}
	if ((error = options_read(text, settings, &n)) != 0)
		return (error);
	out = wcalloc(w, n + 1, sizeof(*out));
	for (size_t i = 0; i < n; i++)
		out[i] = wstrdup(w, settings[i]);
	*values = out;
	*count = n;
	return (0);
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
profile_parse(char *buf, char **file, char **test, const char **config,
    bool *overrides)
{
	char *line;

	*file = *test = NULL;
	*config = "none";
	*overrides = false;
	while ((line = strsep(&buf, "\n")) != NULL) {
		if (*line == '\0' && buf == NULL)
			break;
		if (strncmp(line, "kyuafile=", 9) == 0 && *file == NULL)
			*file = line + 9;
		else if (strncmp(line, "case=", 5) == 0 && *test == NULL)
			*test = line + 5;
		else if (strcmp(line, "config=system") == 0 &&
		    strcmp(*config, "none") == 0)
			*config = "/etc/kyua/kyua.conf";
		else if (strcmp(line, "allow-overrides=yes") == 0 && !*overrides)
			*overrides = true;
		else
			return (EINVAL);
	}
	if (*file == NULL || *test == NULL || !selection_valid(*file, *test))
		return (EINVAL);
	return (0);
}

static int
profile_read(const char *jail, const char *id, char *buf, size_t size,
    char **file, char **test, const char **config, bool *overrides)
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
	return (profile_parse(buf, file, test, config, overrides));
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
launch(const char *jail, const char *file, const char *test,
    const char *operation, const char *config, const char *const options[],
    size_t count, int out, pid_t *pid)
{
	posix_spawn_file_actions_t actions;
	posix_spawnattr_t attrs;
	sigset_t def, mask;
	int error;
	const char *argv[8 + nitems(config_keys)] = { opts.own_bin,
	    "--test-profile-child", jail, file, test, operation, config };
	const char *const env[] = { "PATH=/usr/bin:/bin", "LC_ALL=C", NULL };

	for (size_t i = 0; i < count; i++)
		argv[7 + i] = options[i];
	argv[7 + count] = NULL;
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

/*
 * The supervisor remains outside the test processes' environment. Kill
 * descendants after each phase, including when a test process forks.
 */
static int
kyua_run(const char *const argv[], const char *const env[], int64_t deadline)
{
	pid_t child, got;
	int status, code = PROFILE_ERROR;

	if ((child = fork()) == -1)
		return (PROFILE_ERROR);
	if (child == 0) {
		execve("/usr/bin/kyua", __DECONST(char **, argv),
		    __DECONST(char **, env));
		dprintf(2, "execute /usr/bin/kyua: %s\n", strerror(errno));
		_exit(PROFILE_ERROR);
	}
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
	return (code);
}

static int
kyua_profile(const char *file, const char *test, const char *operation,
    const char *config, const char *const options[], size_t count,
    const char *dir, const char *const env[])
{
	const char *argv[16 + 2 * nitems(config_keys)];
	char results[128];
	int code, reported;
	size_t base, n;
	int64_t deadline;
	bool debug, report;

	debug = strcmp(operation, "debug") == 0;
	report = strcmp(operation, "report") == 0 ||
	    strcmp(operation, "report-junit") == 0;
	deadline = millis() + (debug ? PROFILE_LIMIT : PROFILE_SUITE_LIMIT) * 1000;
	snprintf(results, sizeof(results), "%s/results.db", dir);
	n = 0;
	argv[n++] = "kyua";
	argv[n++] = "--logfile=/dev/null";
	argv[n++] = "-c";
	argv[n++] = config;
	for (size_t i = 0; i < count; i++) {
		argv[n++] = "-v";
		argv[n++] = options[i];
	}
	base = n;
	argv[n++] = report ? "test" : operation;
	if (strcmp(operation, "config") == 0) {
		for (size_t i = 0; i < nitems(config_keys); i++)
			argv[n++] = config_keys[i];
	} else {
		argv[n++] = "-k";
		argv[n++] = file;
		if (report || strcmp(operation, "test") == 0) {
			argv[n++] = "-r";
			argv[n++] = results;
		}
		if (*test != '\0' && strcmp(operation, "prepare") != 0)
			argv[n++] = test;
	}
	argv[n] = NULL;
	code = kyua_run(argv, env, deadline);
	/* Kyua returns 1 for configuration keys left undefined. */
	if (code == 1 && strcmp(operation, "config") == 0)
		return (0);
	if (!report || code > 1)
		return (code);
	/* Preserve the result of the run even when reporting failed tests. */
	n = base;
	argv[n++] = operation;
	argv[n++] = "-r";
	argv[n++] = results;
	if (strcmp(operation, "report") == 0)
		argv[n++] = "--verbose";
	argv[n] = NULL;
	dprintf(STDOUT_FILENO, "\nKyua %s\n", operation);
	reported = kyua_run(argv, env, deadline);
	return (reported != 0 ? reported : code);
}

int
testprofile_child(const char *jail, const char *file, const char *test,
    const char *operation, const char *config, const char *const options[],
    size_t count)
{
	char tmp[] = "/tmp/arcana-test.XXXXXXXX", home[96], temp[96];
	const char *const env[] = {
	    "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
	    "LC_ALL=C", home, temp, NULL };
	struct rlimit core = { 0, 0 }, fsize = { 16 * 1024 * 1024, 16 * 1024 * 1024 };
	int nnp = PROC_NO_NEW_PRIVS_ENABLE, error, code = PROFILE_ERROR;
	bool host = testprofile_on_host(jail);

	if ((!host && !valid_jail(jail)) || !selection_valid(file, test) ||
	    !testprofile_operation_valid(operation) ||
	    (strcmp(operation, "debug") == 0 && strchr(test, ':') == NULL) ||
	    (strcmp(config, "none") != 0 &&
	    strcmp(config, "/etc/kyua/kyua.conf") != 0))
		return (PROFILE_ERROR);
	if (!testprofile_options_valid(options, count, true))
		return (PROFILE_ERROR);
	closefrom(3);
	if (host) {
		if (geteuid() != 0 || strncmp(file, "/usr/tests/", 11) != 0)
			return (PROFILE_ERROR);
		error = trusted_host_file(file);
		if (error == 0 && strcmp(config, "none") != 0)
			error = trusted_host_file(config);
		if (error != 0) {
			dprintf(2, "open trusted host test configuration: %s\n",
			    strerror(error));
			return (PROFILE_ERROR);
		}
	} else if ((error = attach_named(jail)) != 0) {
		dprintf(2, "attach to running jail: %s\n", strerror(error));
		return (PROFILE_ERROR);
	}
	if (chdir("/") != 0 || setgroups(0, NULL) != 0 || (!host &&
	    (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_CTL, &nnp) != 0 ||
	    setresgid(PROFILE_USER, PROFILE_USER, PROFILE_USER) != 0 ||
	    setresuid(PROFILE_USER, PROFILE_USER, PROFILE_USER) != 0)) ||
	    setrlimit(RLIMIT_CORE, &core) != 0 ||
	    (!host && setrlimit(RLIMIT_FSIZE, &fsize) != 0) ||
	    procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0) {
		dprintf(2, "prepare Kyua runner: %s\n", strerror(errno));
		return (PROFILE_ERROR);
	}
	umask(077);
	if (mkdtemp(tmp) == NULL) {
		dprintf(2, "create private test directory: %s\n", strerror(errno));
		return (PROFILE_ERROR);
	}
	snprintf(home, sizeof(home), "HOME=%s", tmp);
	snprintf(temp, sizeof(temp), "TMPDIR=%s", tmp);
	if (chdir(tmp) == 0)
		code = kyua_profile(file, test, operation, config, options, count,
		    tmp, env);
	else
		dprintf(2, "start test: %s\n", strerror(errno));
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
drain(int fd, struct live *live, char *text, size_t limit, size_t *used,
    bool *truncated)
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
		live_put(live, buf, (size_t)n);
		keep = MIN((size_t)n, limit - *used);
		memcpy(text + *used, buf, keep);
		*used += keep;
		if (keep != (size_t)n)
			*truncated = true;
	}
	return (0);
}

int
testprofile_run(const char *jail, const char *profile, const char *operation,
    const char *selection, const char *const options[], size_t count,
    struct live *live, char *text, size_t len, size_t *used, int *code,
    bool *timed_out, bool *truncated, char *err, size_t errlen)
{
	char buf[1024], *file, *test, saved[PROFILE_OPTIONS_MAX];
	const char *chosen;
	const char *merged[nitems(config_keys)];
	size_t nmerged = 0, keylen, j;
	bool overrides, host = testprofile_on_host(jail);
	const char *config;
	struct pollfd pfd;
	int pipes[2], flags, status, error = 0;
	int64_t deadline;
	pid_t pid, got;

	*used = 0;
	*code = -1;
	*timed_out = *truncated = false;
	if ((!host && (jail == NULL || !valid_jail(jail))) ||
	    !testprofile_id_valid(profile)) {
		snprintf(err, errlen, "choose the host or a running jail and a valid profile");
		return (EINVAL);
	}
	if (!testprofile_operation_valid(operation))
		return (EINVAL);
	if (operation == NULL)
		operation = "debug";
	if (!developer_mode_enabled())
		goto disabled;
	if (host && strcmp(profile, "base") == 0) {
		file = __DECONST(char *, "/usr/tests/Kyuafile");
		test = __DECONST(char *, "");
		config = "none";
		overrides = true;
	} else if ((error = profile_read(jail, profile, buf, sizeof(buf), &file,
	    &test, &config, &overrides)) != 0) {
		snprintf(err, errlen, "cannot load test profile %s: %s", profile,
		    strerror(error));
		return (error);
	}
	chosen = test;
	if (selection != NULL && *selection != '\0') {
		if (!testprofile_selection_valid(selection) ||
		    !within_selection(test, selection) ||
		    strcmp(operation, "config") == 0 ||
		    strcmp(operation, "prepare") == 0) {
			snprintf(err, errlen, "selection is outside this profile or operation");
			return (EINVAL);
		}
		chosen = selection;
	}
	if (!testprofile_options_valid(options, count, overrides)) {
		snprintf(err, errlen, "this profile does not permit the requested Kyua overrides");
		return (EPERM);
	}
	if (host && overrides) {
		if ((error = options_read(saved, merged, &nmerged)) != 0) {
			snprintf(err, errlen, "read saved Kyua options: %s", strerror(error));
			return (error);
		}
		for (size_t i = 0; i < count; i++) {
			keylen = (size_t)(strchr(options[i], '=') - options[i]) + 1;
			for (j = 0; j < nmerged; j++)
				if (strncmp(merged[j], options[i], keylen) == 0)
					break;
			if (j == nmerged)
				nmerged++;
			merged[j] = options[i];
		}
		if (strcmp(config, "none") == 0) {
			for (j = 0; j < nmerged; j++)
				if (strncmp(merged[j], "unprivileged_user=", 18) == 0)
					break;
			if (j == nmerged)
				merged[nmerged++] = "unprivileged_user=nobody";
		}
		options = merged;
		count = nmerged;
	}
	if (strcmp(operation, "debug") == 0 && strchr(chosen, ':') == NULL) {
		snprintf(err, errlen, "debug requires a single program:case");
		return (EINVAL);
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
		error = launch(jail, file, chosen, operation, config, options, count,
		    pipes[1], &pid);
	pthread_mutex_unlock(&mode_lock);
	close(pipes[1]);
	if (error != 0) {
		close(pipes[0]);
		goto fail;
	}
	pfd = (struct pollfd){ .fd = pipes[0], .events = POLLIN };
	len = MIN(len, TESTPROFILE_OUTPUT_MAX);
	deadline = millis() + (5 + (strcmp(operation, "debug") == 0 ?
	    PROFILE_LIMIT : PROFILE_SUITE_LIMIT)) * 1000;
	for (;;) {
		if (millis() >= deadline) {
			*timed_out = true;
			break;
		}
		if (poll(&pfd, 1, 100) == -1 && errno != EINTR) {
			error = errno;
			break;
		}
		if ((error = drain(pipes[0], live, text, len, used, truncated)) != 0)
			break;
		got = waitpid(pid, &status, WNOHANG);
		if (got == pid) {
			(void)drain(pipes[0], live, text, len, used, truncated);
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
	snprintf(err, errlen, "run test on %s: %s", host ? "the host" : jail,
	    strerror(error));
	return (error);
disabled:
	snprintf(err, errlen, "Developer Mode is disabled on this agent");
	return (EPERM);
}
