/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * A VM has an agent-private writable disk and a disk receipt. An intent
 * naming a new kernel VM is durable before the detached waiter starts.
 * The waiter owns the bhyve monitor's process descriptor and serves
 * observations and stop requests through the VM directory's socket.
 * An interrupted intent requires proof of what happened before the
 * agent will touch the instance or disk again.
 */

#include <sys/param.h>
#include <sys/file.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "agent.h"
#include "bhyve.h"
#include "pd_image.h"

#define	VM_DIR		"vms"
#define	VM_DISK		"disk.raw"
#define	VM_RECORD	"record"
#define	VM_SOCKET	"control"
#define	VM_SERIAL	"serial.log"
#define	VM_FIRMWARE	"BHYVE_UEFI.fd"
#define	VM_PREFIX	"arcana-bhyve-"
#define	VM_NAME_LEN	32
#define	VM_TOKEN_LEN	(sizeof(VM_PREFIX) - 1 + 32)
#define	VM_MAX		8
#define	VM_CPUS_MAX	4
#define	VM_MEM_MIN	256
#define	VM_MEM_MAX	4096
#define	VM_LOG_MAX	65536
#define	VM_VERSION	1
#define	VM_POLL_MS	100
#define	VM_CHECKS	50

enum vm_phase { VM_STOPPED = 1, VM_INTENT };
enum vm_state { VM_IDLE, VM_LIVE, VM_UNKNOWN };

struct vm_record {
	uint32_t	version;
	uint32_t	phase;
	uint32_t	cpus;
	uint32_t	memory;
	char		name[VM_NAME_LEN + 1];
	char		image[VM_NAME_LEN + 1];
	char		token[VM_TOKEN_LEN + 1];
	dev_t		disk_dev;
	ino_t		disk_ino;
	off_t		disk_size;
	struct timespec	disk_mtime;
	struct timespec	disk_ctime;
	uint8_t		booted;
};

struct vm_command {
	char	token[VM_TOKEN_LEN + 1];
	char	op;
};

struct serial_capture {
	size_t	 kept;
	size_t	 used;
	bool	 overflow;
	bool	 banner;
	bool	 booted;
	char	 line[256];
};

static bool
alnum_ascii(char c)
{

	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9'));
}

static bool
vm_name(const char *s)
{
	size_t i;

	if (s == NULL || !alnum_ascii(s[0]))
		return (false);
	for (i = 1; s[i] != '\0'; i++)
		if (i >= VM_NAME_LEN ||
		    (!alnum_ascii(s[i]) && s[i] != '-' && s[i] != '_'))
			return (false);
	return (true);
}

static bool
vm_token(const char *s)
{

	return (strlen(s) == VM_TOKEN_LEN &&
	    strncmp(s, VM_PREFIX, sizeof(VM_PREFIX) - 1) == 0 &&
	    strspn(s + sizeof(VM_PREFIX) - 1, "0123456789abcdef") == 32);
}

static bool
vm_number(const char *s, unsigned min, unsigned max, uint32_t *out)
{
	unsigned long n;

	if (s == NULL || s[0] == '\0' || strlen(s) > 4 ||
	    strspn(s, "0123456789") != strlen(s))
		return (false);
	n = strtoul(s, NULL, 10);
	if (n < min || n > max)
		return (false);
	*out = n;
	return (true);
}

static const char *
vm_args(const struct arc_job_spec *sp, struct vm_record *m)
{
	const char *name, *image, *cpus, *memory, *p;
	size_t i;
	bool create;

	name = image = cpus = memory = NULL;
	if (sp->jail != NULL && sp->jail[0] != '\0')
		return ("bhyve is managed only on the agent's host");
	if (sp->safe)
		return ("bhyve jobs require ordinary mode");
	if (sp->verb == NULL)
		return ("bhyve expects create, start, stop or remove");
	create = strcmp(sp->verb, "create") == 0;
	if (!create && strcmp(sp->verb, "start") != 0 &&
	    strcmp(sp->verb, "stop") != 0 && strcmp(sp->verb, "remove") != 0)
		return ("bhyve expects create, start, stop or remove");
	for (i = 0; i < sp->names.n; i++) {
		p = sp->names.v[i];
		if (strncmp(p, "name=", 5) == 0 && name == NULL)
			name = p + 5;
		else if (create && strncmp(p, "image=", 6) == 0 && image == NULL)
			image = p + 6;
		else if (create && strncmp(p, "cpus=", 5) == 0 && cpus == NULL)
			cpus = p + 5;
		else if (create && strncmp(p, "memory=", 7) == 0 && memory == NULL)
			memory = p + 7;
		else
			return ("unknown or duplicate bhyve argument");
	}
	if (!vm_name(name))
		return ("invalid bhyve VM name");
	(void)strlcpy(m->name, name, sizeof(m->name));
	if (create) {
		if (!vm_name(image))
			return ("bhyve create requires a valid image name");
		if (!vm_number(cpus, 1, VM_CPUS_MAX, &m->cpus))
			return ("bhyve create requires cpus from 1 to 4");
		if (!vm_number(memory, VM_MEM_MIN, VM_MEM_MAX, &m->memory))
			return ("bhyve create requires memory from 256 to 4096 MiB");
		(void)strlcpy(m->image, image, sizeof(m->image));
	}
	return (NULL);
}

const char *
bhyve_check(const struct arc_job_spec *sp)
{
	struct vm_record m;

	return (vm_args(sp, &m));
}

char *
bhyve_title(const struct arc_job_spec *sp)
{
	struct vm_record m;
	char *title;

	if (vm_args(sp, &m) != NULL ||
	    asprintf(&title, "bhyve %s %s", sp->verb, m.name) == -1)
		return (NULL);
	return (title);
}

static bool
private_file(const struct stat *sb)
{

	return (S_ISREG(sb->st_mode) && sb->st_uid == geteuid() &&
	    sb->st_nlink == 1 && (sb->st_mode & ACCESSPERMS) == 0600);
}

static int
private_dir(int parent, const char *name)
{
	struct stat sb;
	int fd;

	fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC);
	if (fd == -1)
		return (-1);
	if (fstat(fd, &sb) == 0 && sb.st_uid == geteuid() &&
	    (sb.st_mode & ACCESSPERMS) == 0700)
		return (fd);
	close(fd);
	errno = EPERM;
	return (-1);
}

static int
vm_root(struct work *w, bool create, char path[MAXPATHLEN])
{
	char base[MAXPATHLEN], *end;
	int parent, fd;

	(void)sdwan_conf_path(VM_DIR, path, MAXPATHLEN);
	end = strrchr(path, '/');
	if (end == NULL)
		(void)strlcpy(base, ".", sizeof(base));
	else if (end == path)
		(void)strlcpy(base, "/", sizeof(base));
	else {
		(void)strlcpy(base, path, sizeof(base));
		base[end - path] = '\0';
	}
	parent = scope_dirfd(w, base);
	if (parent == -1)
		return (-1);
	if (create && mkdirat(parent, VM_DIR, 0700) == 0)
		(void)fsync(parent);
	fd = private_dir(parent, VM_DIR);
	close(parent);
	return (fd);
}

static int
write_all(int fd, const void *data, size_t len)
{
	const char *p;
	ssize_t n;

	p = data;
	while (len > 0) {
		n = write(fd, p, len);
		if (n == -1 && errno == EINTR)
			continue;
		if (n <= 0)
			return (-1);
		p += n;
		len -= n;
	}
	return (0);
}

static void
new_token(char token[VM_TOKEN_LEN + 1])
{
	static const char hex[] = "0123456789abcdef";
	unsigned char random[16];
	char *p;
	size_t i;

	arc4random_buf(random, sizeof(random));
	p = stpcpy(token, VM_PREFIX);
	for (i = 0; i < sizeof(random); i++) {
		*p++ = hex[random[i] >> 4];
		*p++ = hex[random[i] & 0xf];
	}
	*p = '\0';
}

static int
save_record(int dir, const struct vm_record *m)
{
	char temporary[1 + VM_TOKEN_LEN + 1];
	int fd, rc;

	temporary[0] = '.';
	new_token(temporary + 1);
	fd = openat(dir, temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC |
	    O_NOFOLLOW, 0600);
	if (fd == -1)
		return (-1);
	rc = write_all(fd, m, sizeof(*m));
	if (rc == 0)
		rc = fsync(fd);
	close(fd);
	if (rc == 0)
		rc = renameat(dir, temporary, dir, VM_RECORD);
	if (rc == 0)
		rc = fsync(dir);
	if (rc != 0)
		(void)unlinkat(dir, temporary, 0);
	return (rc);
}

static int
read_record(int dir, const char *name, struct vm_record *m)
{
	struct stat sb;
	ssize_t n;
	int fd;

	fd = openat(dir, VM_RECORD, O_RDONLY | O_CLOEXEC | O_NOFOLLOW |
	    O_NONBLOCK);
	if (fd == -1)
		return (-1);
	n = -1;
	if (fstat(fd, &sb) == 0 && private_file(&sb) &&
	    sb.st_size == sizeof(*m))
		n = pread(fd, m, sizeof(*m), 0);
	close(fd);
	if (n != sizeof(*m) || m->version != VM_VERSION ||
	    (m->phase != VM_STOPPED && m->phase != VM_INTENT) ||
	    m->cpus == 0 || m->cpus > VM_CPUS_MAX ||
	    m->memory < VM_MEM_MIN || m->memory > VM_MEM_MAX ||
	    m->disk_size <= 0 || m->booted > 1 ||
	    m->name[VM_NAME_LEN] != '\0' || !vm_name(m->name) ||
	    (name != NULL && strcmp(name, m->name) != 0) ||
	    m->image[VM_NAME_LEN] != '\0' || !vm_name(m->image) ||
	    m->token[VM_TOKEN_LEN] != '\0' ||
	    (m->token[0] == '\0' ? m->phase != VM_STOPPED :
	    !vm_token(m->token)))
		return (-1);
	return (0);
}

static void
disk_receipt(struct vm_record *m, const struct stat *sb)
{

	m->disk_dev = sb->st_dev;
	m->disk_ino = sb->st_ino;
	m->disk_size = sb->st_size;
	m->disk_mtime = sb->st_mtim;
	m->disk_ctime = sb->st_ctim;
}

static bool
disk_identity(const struct vm_record *m, const struct stat *sb)
{

	return (private_file(sb) && m->disk_dev == sb->st_dev &&
	    m->disk_ino == sb->st_ino && m->disk_size == sb->st_size);
}

static int
vm_disk(int dir, const struct vm_record *m, bool stopped)
{
	struct stat sb;
	int fd;

	fd = openat(dir, VM_DISK, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd == -1)
		return (-1);
	if (fstat(fd, &sb) == 0 && disk_identity(m, &sb) &&
	    (!stopped || (timespeccmp(&m->disk_mtime, &sb.st_mtim, ==) &&
	    timespeccmp(&m->disk_ctime, &sb.st_ctim, ==))))
		return (fd);
	close(fd);
	return (-1);
}

static int
copy_disk(struct work *w, int src, int dst, off_t bytes, const char *expected)
{
	static const unsigned char zero[65536];
	unsigned char buf[sizeof(zero)], sum[EVP_MAX_MD_SIZE];
	char hex[65];
	EVP_MD_CTX *ctx;
	off_t off;
	ssize_t n;
	unsigned int len;
	int rc;

	ctx = EVP_MD_CTX_new();
	rc = -1;
	if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
		goto done;
	for (off = 0; off < bytes; off += n) {
		if (w->cancel)
			goto done;
		n = read(src, buf, MIN(bytes - off, (off_t)sizeof(buf)));
		if (n == -1 && errno == EINTR) {
			n = 0;
			continue;
		}
		if (n <= 0 || EVP_DigestUpdate(ctx, buf, n) != 1)
			goto done;
		if (memcmp(buf, zero, n) == 0) {
			if (lseek(dst, n, SEEK_CUR) == -1)
				goto done;
		} else if (write_all(dst, buf, n) != 0)
			goto done;
	}
	if (read(src, buf, 1) != 0 || EVP_DigestFinal_ex(ctx, sum, &len) != 1 ||
	    len != 32)
		goto done;
	for (unsigned int i = 0; i < len; i++)
		(void)snprintf(hex + 2 * i, 3, "%02x", sum[i]);
	if (strcmp(hex, expected) == 0 && ftruncate(dst, bytes) == 0)
		rc = fsync(dst);
done:
	EVP_MD_CTX_free(ctx);
	return (rc);
}

static int
vm_count(int root)
{
	struct dirent *de;
	DIR *dir;
	int fd, n;

	fd = openat(root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd == -1)
		return (-1);
	dir = fdopendir(fd);
	if (dir == NULL) {
		close(fd);
		return (-1);
	}
	n = 0;
	errno = 0;
	while ((de = readdir(dir)) != NULL)
		if (vm_name(de->d_name))
			n++;
	if (errno != 0)
		n = -1;
	closedir(dir);
	return (n);
}

static int
vm_create(struct work *w, int root, struct vm_record *m, const char **errp)
{
	char temporary[1 + VM_TOKEN_LEN + 1], expected[65];
	struct stat sb;
	off_t bytes;
	int dir, src, dst, rc, n;

	n = root == -1 ? 0 : vm_count(root);
	if (n < 0 || n >= VM_MAX) {
		*errp = "managed bhyve VM limit reached or inventory unavailable";
		return (-1);
	}
	if (root != -1 &&
	    (fstatat(root, m->name, &sb, AT_SYMLINK_NOFOLLOW) == 0 ||
	    errno != ENOENT)) {
		*errp = "bhyve VM name is already in use";
		return (-1);
	}
	src = pd_image_open(w, m->image, &bytes, expected, errp);
	if (src == -1)
		return (-1);
	if (w->dry) {
		close(src);
		return (0);
	}
	rc = -1;
	temporary[0] = '.';
	new_token(temporary + 1);
	if (mkdirat(root, temporary, 0700) != 0) {
		*errp = "cannot stage a private bhyve disk";
		goto done;
	}
	dir = private_dir(root, temporary);
	if (dir == -1) {
		*errp = "cannot open the staged bhyve directory";
		goto clean_dir;
	}
	dst = openat(dir, VM_DISK, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600);
	*errp = "cannot verify and publish the private bhyve disk";
	if (dst == -1)
		goto clean;
	if (copy_disk(w, src, dst, bytes, expected) != 0 ||
	    fstat(dst, &sb) != 0) {
		close(dst);
		goto clean;
	}
	close(dst);
	disk_receipt(m, &sb);
	m->version = VM_VERSION;
	m->phase = VM_STOPPED;
	if (save_record(dir, m) != 0 ||
	    renameat2(root, temporary, root, m->name, AT_RENAME_NOREPLACE) != 0)
		goto clean;
	rc = fsync(root);
	if (rc == 0)
		*errp = NULL;
	close(dir);
	goto done;
clean:
	(void)unlinkat(dir, VM_DISK, 0);
	(void)unlinkat(dir, VM_RECORD, 0);
	close(dir);
clean_dir:
	(void)unlinkat(root, temporary, AT_REMOVEDIR);
done:
	close(src);
	return (rc);
}

/* The vmm directory exists while the kernel has VM devices to expose. */
static bool
control_ready(const char *devices, bool fake)
{
	struct stat sb;
	int fd, root;
	bool ok;

	root = open(devices, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (root == -1)
		return (false);
	fd = openat(root, "vmmctl", O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	close(root);
	if (fd == -1)
		return (false);
	ok = fstat(fd, &sb) == 0 &&
	    (fake ? S_ISREG(sb.st_mode) : S_ISCHR(sb.st_mode));
	close(fd);
	return (ok);
}

static int
device_dir(const char *devices)
{
	int fd, root, error;

	root = open(devices, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (root == -1)
		return (-1);
	fd = openat(root, "vmm", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	error = errno;
	close(root);
	errno = error;
	return (fd);
}

/* A name assigned by the kernel must be a device. Isolated fixtures
 * use a separate development device directory and a tool override. */
static int
device(const char *devices, const char *token, bool fake)
{
	struct stat sb;
	int dir, rc;

	dir = device_dir(devices);
	if (dir == -1)
		return (errno == ENOENT && control_ready(devices, fake) ? 0 : -1);
	if (fstatat(dir, token, &sb, AT_SYMLINK_NOFOLLOW) == -1)
		rc = errno == ENOENT ? 0 : -1;
	else
		rc = (fake ? S_ISREG(sb.st_mode) : S_ISCHR(sb.st_mode)) ? 1 : -1;
	close(dir);
	return (rc);
}

static int
endpoint(void)
{

	return (socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    0));
}

static struct sockaddr_un
control_address(void)
{
	struct sockaddr_un addr = {
		.sun_len = sizeof(addr),
		.sun_family = AF_UNIX,
		.sun_path = VM_SOCKET,
	};

	return (addr);
}

static bool
our_peer(int fd)
{
	uid_t uid;
	gid_t gid;

	return (getpeereid(fd, &uid, &gid) == 0 && uid == geteuid());
}

static bool
readable(int fd, int ms)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	return (poll(&pfd, 1, ms) == 1 && (pfd.revents & POLLIN) != 0);
}

static char
contact(int dir, const char *token, char op)
{
	struct sockaddr_un addr;
	struct vm_command cmd = { .op = op };
	char reply;
	int fd;

	fd = endpoint();
	if (fd == -1)
		return ('?');
	addr = control_address();
	(void)strlcpy(cmd.token, token, sizeof(cmd.token));
	reply = '?';
	if (connectat(dir, fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
	    our_peer(fd) &&
	    send(fd, &cmd, sizeof(cmd), MSG_NOSIGNAL) == sizeof(cmd) &&
	    readable(fd, VM_POLL_MS))
		if (recv(fd, &reply, 1, 0) != 1)
			reply = '?';
	close(fd);
	return (reply);
}

static enum vm_state
vm_state(int dir, const struct vm_record *m, const char *devices, bool fake,
    bool *booted)
{
	char reply;
	int present;

	*booted = false;
	present = m->token[0] == '\0' ? 0 : device(devices, m->token, fake);
	if (m->phase == VM_STOPPED) {
		if (present != 0)
			return (VM_UNKNOWN);
		*booted = m->booted;
		return (VM_IDLE);
	}
	if (present != 1)
		return (VM_UNKNOWN);
	reply = contact(dir, m->token, 'q');
	*booted = reply == 'b';
	return (reply == 'b' || reply == 'r' ? VM_LIVE : VM_UNKNOWN);
}

static bool
use_fake(void)
{
	char path[MAXPATHLEN];

	return (geteuid() != 0 && opts.tools_dir != NULL &&
	    opts.tools_dir[0] == '/' && opts.dev_dir[0] == '/' &&
	    realpath(opts.dev_dir, path) != NULL && strcmp(path, "/dev") != 0 &&
	    strncmp(path, "/dev/", 5) != 0);
}

static bool
trusted_file(const char *path, bool executable, bool fake)
{
	struct stat sb;

	return (lstat(path, &sb) == 0 && S_ISREG(sb.st_mode) &&
	    (sb.st_uid == 0 || (fake && sb.st_uid == geteuid())) &&
	    (sb.st_mode & 022) == 0 && sb.st_size > 0 &&
	    access(path, executable ? X_OK : R_OK) == 0);
}

static const char *
launch_files_error(int dir)
{
	struct stat sb;

	if (fstatat(dir, VM_SOCKET, &sb, AT_SYMLINK_NOFOLLOW) == 0 ||
	    errno != ENOENT)
		return ("bhyve control path is already in use");
	if (fstatat(dir, VM_SERIAL, &sb, AT_SYMLINK_NOFOLLOW) == 0)
		return (private_file(&sb) ? NULL :
		    "bhyve serial capture is unverified");
	return (errno == ENOENT ? NULL : "bhyve serial capture is unverified");
}

/*
 * Exec this program anew so the waiter and bhyve inherit neither the
 * daemon's address space nor its descriptors. Zero means the waiter
 * detached, one means the helper did not launch it, and minus one
 * leaves its launch ambiguous.
 */
static int
spawn_waiter(char *path, const char *binary, const char *firmware,
    const char *devices, const char *token, bool fake)
{
	const char *const empty_env[] = {
		"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LANG=C", NULL
	};
	const char *const argv[] = { opts.own_bin, "--scope-helper", "0",
	    "bhyve-wait", path, binary, firmware, devices, token,
	    fake ? "fixture" : "vmm", NULL };
	posix_spawn_file_actions_t actions;
	pid_t pid;
	int error, status;

	error = posix_spawn_file_actions_init(&actions);
	if (error != 0)
		return (1);
	error = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO,
	    "/dev/null", O_RDONLY, 0);
	if (error == 0)
		error = posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO,
		    "/dev/null", O_WRONLY, 0);
	if (error == 0)
		error = posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO,
		    STDERR_FILENO);
	if (error == 0)
		error = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
	if (error == 0)
		error = posix_spawn(&pid, opts.own_bin, &actions, NULL,
		    __DECONST(char *const *, argv),
		    __DECONST(char *const *, empty_env));
	posix_spawn_file_actions_destroy(&actions);
	if (error != 0)
		return (1);
	while (waitpid(pid, &status, 0) == -1)
		if (errno != EINTR)
			return (-1);
	return (WIFEXITED(status) ? WEXITSTATUS(status) != 0 : -1);
}

static int
vm_start(struct work *w, int dir, const char *base, struct vm_record *m,
    const char *devices, bool fake, const char **errp)
{
	struct vm_record current, previous;
	char path[MAXPATHLEN];
	const char *binary, *firmware, *entry;
	bool booted;
	int disk, i, launched;

	if (fake) {
		binary = wfmt(w, "%s/bhyve", opts.tools_dir);
		firmware = wfmt(w, "%s/%s", opts.tools_dir, VM_FIRMWARE);
	} else {
#ifndef __amd64__
		*errp = "offline bhyve guests require an amd64 host";
		return (-1);
#endif
		binary = "/usr/sbin/bhyve";
		firmware = "/usr/local/share/uefi-firmware/" VM_FIRMWARE;
	}
	if (!trusted_file(binary, true, fake) ||
	    !trusted_file(firmware, false, fake) || opts.own_bin == NULL) {
		*errp = "bhyve and trusted BHYVE_UEFI.fd firmware are required";
		return (-1);
	}
	entry = wfmt(w, "%s/%s", base, m->name);
	if (realpath(entry, path) == NULL || strpbrk(path, ",\n\r") != NULL ||
	    strpbrk(firmware, ",\n\r") != NULL) {
		*errp = "invalid bhyve disk or firmware path";
		return (-1);
	}
	if ((*errp = launch_files_error(dir)) != NULL)
		return (-1);
	previous = *m;
	new_token(m->token);
	if (!control_ready(devices, fake) ||
	    device(devices, m->token, fake) != 0) {
		*errp = "bhyve vmm control is unavailable or the name is in use";
		return (-1);
	}
	if (w->dry)
		return (0);
	m->phase = VM_INTENT;
	if (save_record(dir, m) != 0) {
		*errp = "cannot publish the bhyve launch intent";
		return (-1);
	}
	launched = spawn_waiter(path, binary, firmware, devices, m->token, fake);
	if (launched != 0) {
		*errp = "cannot start the bhyve supervisor";
		if (launched == 1 && launch_files_error(dir) == NULL &&
		    device(devices, m->token, fake) == 0 &&
		    (disk = vm_disk(dir, &previous, true)) != -1) {
			close(disk);
			if (save_record(dir, &previous) != 0)
				*errp = "cannot restore the stopped bhyve receipt";
		}
		return (-1);
	}
	for (i = 0; i < VM_CHECKS && !w->cancel; i++) {
		if (read_record(dir, m->name, &current) != 0 ||
		    current.phase == VM_STOPPED)
			break;
		if (vm_state(dir, &current, devices, fake, &booted) == VM_LIVE)
			return (0);
		(void)poll(NULL, 0, VM_POLL_MS);
	}
	*errp = "bhyve launch did not produce a verified running VM";
	return (-1);
}

static int
vm_stop(struct work *w, int dir, const struct vm_record *m,
    const char *devices, bool fake, const char **errp)
{
	struct vm_record current;
	bool booted;
	int i;

	if (contact(dir, m->token, 's') != 'y') {
		*errp = "the bhyve supervisor refused the stop";
		return (-1);
	}
	for (i = 0; i < VM_CHECKS && !w->cancel; i++) {
		if (read_record(dir, m->name, &current) == 0 &&
		    strcmp(current.token, m->token) == 0 &&
		    vm_state(dir, &current, devices, fake, &booted) == VM_IDLE)
			return (0);
		(void)poll(NULL, 0, VM_POLL_MS);
	}
	*errp = "bhyve stop did not produce a verified stopped VM";
	return (-1);
}

static bool
removable(int dir)
{
	struct dirent *de;
	struct stat sb;
	DIR *dp;
	int fd;
	bool clean;

	fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd == -1)
		return (false);
	dp = fdopendir(fd);
	if (dp == NULL) {
		close(fd);
		return (false);
	}
	clean = true;
	for (;;) {
		errno = 0;
		de = readdir(dp);
		if (de == NULL) {
			clean = errno == 0;
			break;
		}
		if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
			continue;
		if ((strcmp(de->d_name, VM_DISK) != 0 &&
		    strcmp(de->d_name, VM_RECORD) != 0 &&
		    strcmp(de->d_name, VM_SERIAL) != 0) ||
		    fstatat(fd, de->d_name, &sb, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !private_file(&sb)) {
			clean = false;
			break;
		}
	}
	closedir(dp);
	return (clean);
}

static int
vm_remove(int root, int dir, const char *name, const char **errp)
{
	char retired[1 + VM_TOKEN_LEN + 1];

	if (!removable(dir)) {
		*errp = "the bhyve directory contains unverified files";
		return (-1);
	}
	retired[0] = '.';
	new_token(retired + 1);
	if (renameat2(root, name, root, retired, AT_RENAME_NOREPLACE) != 0 || fsync(root) != 0 ||
	    (unlinkat(dir, VM_SERIAL, 0) != 0 && errno != ENOENT) ||
	    unlinkat(dir, VM_DISK, 0) != 0 ||
	    unlinkat(dir, VM_RECORD, 0) != 0 || fsync(dir) != 0 ||
	    unlinkat(root, retired, AT_REMOVEDIR) != 0 || fsync(root) != 0) {
		*errp = "cannot finish removing the private bhyve disk";
		return (-1);
	}
	return (0);
}

int
do_bhyve_job(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct vm_record m = { 0 };
	char base[MAXPATHLEN];
	const char *devices;
	char name[VM_NAME_LEN + 1];
	enum vm_state state;
	bool booted, create, fake, stop;
	int dir, disk, rc, root, step;

	if ((*errp = vm_args(sp, &m)) != NULL)
		return (-1);
	step = step_begin(w, STEP_DAEMON, "bhyve", "%s %s", sp->verb, m.name);
	create = strcmp(sp->verb, "create") == 0;
	rc = -1;
	root = vm_root(w, create && !w->dry, base);
	if ((root == -1 && !(create && w->dry && errno == ENOENT)) ||
	    (root != -1 && flock(root,
	    (w->dry ? LOCK_SH : LOCK_EX) | LOCK_NB) != 0)) {
		*errp = "private bhyve state is unavailable or busy";
		goto done;
	}
	if (create) {
		rc = vm_create(w, root, &m, errp);
		goto done;
	}
	dir = private_dir(root, m.name);
	if (dir == -1) {
		*errp = "no verified bhyve VM of that name";
		goto done;
	}
	(void)strlcpy(name, m.name, sizeof(name));
	if (read_record(dir, name, &m) != 0) {
		*errp = "invalid bhyve VM receipt";
		goto close_dir;
	}
	devices = opts.dev_dir;
	fake = use_fake();
	stop = strcmp(sp->verb, "stop") == 0;
	state = vm_state(dir, &m, devices, fake, &booted);
	if (state != (stop ? VM_LIVE : VM_IDLE)) {
		*errp = state == VM_UNKNOWN ? "unverified bhyve VM state" :
		    stop ? "the bhyve VM is already stopped" :
		    "the bhyve VM must be stopped";
		goto close_dir;
	}
	disk = vm_disk(dir, &m, !stop);
	if (disk == -1) {
		*errp = "private bhyve disk does not match its receipt";
		goto close_dir;
	}
	close(disk);
	if (stop)
		rc = w->dry ? 0 : vm_stop(w, dir, &m, devices, fake, errp);
	else if (strcmp(sp->verb, "start") == 0)
		rc = vm_start(w, dir, base, &m, devices, fake, errp);
	else if (w->dry) {
		if (removable(dir))
			rc = 0;
		else
			*errp = "the bhyve directory contains unverified files";
	} else
		rc = vm_remove(root, dir, m.name, errp);
close_dir:
	close(dir);
done:
	if (root != -1)
		close(root);
	if (rc != 0 || !work_dry(w, step))
		step_end(w, step, rc == 0, "%s", rc == 0 ? "done" : *errp);
	return (rc);
}

ucl_object_t *
bhyve_list(struct work *w)
{
	struct vm_record m;
	struct dirent *de;
	ucl_object_t *list, *item;
	DIR *dp;
	char base[MAXPATHLEN];
	const char *devices;
	enum vm_state state;
	bool booted, fake;
	int root, dir, disk;

	list = ucl_object_typed_new(UCL_ARRAY);
	if (list == NULL || w->jail != NULL)
		return (list);
	root = vm_root(w, false, base);
	if (root == -1)
		return (list);
	dp = fdopendir(root);
	if (dp == NULL) {
		close(root);
		return (list);
	}
	devices = opts.dev_dir;
	fake = use_fake();
	while ((de = readdir(dp)) != NULL) {
		if (!vm_name(de->d_name))
			continue;
		item = ucl_object_typed_new(UCL_OBJECT);
		if (item == NULL)
			break;
		ucl_object_insert_key(item, ucl_object_fromstring(de->d_name),
		    "name", 0, false);
		state = VM_UNKNOWN;
		booted = false;
		dir = private_dir(root, de->d_name);
		if (dir != -1) {
			if (read_record(dir, de->d_name, &m) == 0) {
				state = vm_state(dir, &m, devices, fake, &booted);
				disk = vm_disk(dir, &m, state == VM_IDLE);
				if (disk == -1) {
					state = VM_UNKNOWN;
					booted = false;
				} else
					close(disk);
				ucl_object_insert_key(item,
				    ucl_object_fromstring(m.image), "image", 0, false);
				ucl_object_insert_key(item,
				    ucl_object_fromint(m.cpus), "cpus", 0, false);
				ucl_object_insert_key(item,
				    ucl_object_fromint(m.memory), "memory", 0, false);
				ucl_object_insert_key(item,
				    ucl_object_fromint(m.disk_size), "disk_bytes", 0, false);
			}
			close(dir);
		}
		ucl_object_insert_key(item, ucl_object_fromstring(state == VM_IDLE ?
		    "stopped" : state == VM_LIVE ? "running" : "unknown"),
		    "state", 0, false);
		ucl_object_insert_key(item, ucl_object_frombool(booted), "booted",
		    0, false);
		ucl_array_append(list, item);
	}
	closedir(dp);
	return (list);
}

static int
console_pty(int *slave)
{
	char name[MAXPATHLEN];
	int master;

	master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (master == -1)
		return (-1);
	if (fcntl(master, F_SETFL, O_NONBLOCK) == 0 &&
	    grantpt(master) == 0 && unlockpt(master) == 0 &&
	    ptsname_r(master, name, sizeof(name)) == 0 &&
	    (*slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC)) != -1)
		return (master);
	close(master);
	return (-1);
}

static void
capture_serial(int master, int log, struct serial_capture *c)
{
	char buf[4096];
	size_t i, keep;
	ssize_t n;
	int batch;

	for (batch = 0; batch < 4; batch++) {
		n = read(master, buf, sizeof(buf));
		if (n <= 0)
			return;
		keep = MIN((size_t)n, VM_LOG_MAX - c->kept);
		if (keep != 0) {
			if (write_all(log, buf, keep) == 0)
				c->kept += keep;
			else
				c->kept = VM_LOG_MAX;
		}
		for (i = 0; i < (size_t)n && !c->booted; i++) {
			if (buf[i] == '\r' || buf[i] == '\n') {
				c->line[c->used] = '\0';
				if (!c->overflow &&
				    strncmp(c->line, "FreeBSD/amd64 (", 15) == 0 &&
				    strstr(c->line, ") (ttyu0)") != NULL)
					c->banner = true;
				c->used = 0;
				c->overflow = false;
			} else if (c->used < sizeof(c->line) - 1) {
				c->line[c->used++] = buf[i];
				if (c->banner && c->used == 6 &&
				    memcmp(c->line, "login:", 6) == 0)
					c->booted = true;
			} else
				c->overflow = true;
		}
	}
}

static bool
device_matches(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_rdev == b->st_rdev &&
	    (a->st_mode & S_IFMT) == (b->st_mode & S_IFMT));
}

static int
device_pin(const char *devices, const char *token, bool fake)
{
	struct stat sb;
	int dir, fd;

	dir = device_dir(devices);
	if (dir == -1)
		return (-1);
	fd = openat(dir, token, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	close(dir);
	if (fd != -1 && (fstat(fd, &sb) != 0 ||
	    !(fake ? S_ISREG(sb.st_mode) : S_ISCHR(sb.st_mode)))) {
		close(fd);
		return (-1);
	}
	return (fd);
}

static bool
device_bound(int pin, const char *devices, const char *token)
{
	struct stat pinned, current;
	int dir;
	bool same;

	if (pin == -1 || fstat(pin, &pinned) != 0)
		return (false);
	dir = device_dir(devices);
	if (dir == -1)
		return (false);
	same = fstatat(dir, token, &current, AT_SYMLINK_NOFOLLOW) == 0 &&
	    device_matches(&pinned, &current);
	close(dir);
	return (same);
}

static void
respond(int listener, int proc, const char *token, bool ready, bool booted,
    bool *stopping)
{
	struct vm_command cmd;
	int peer;
	char reply;

	peer = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (peer == -1)
		return;
	if (!our_peer(peer) || !readable(peer, VM_POLL_MS / 2) ||
	    recv(peer, &cmd, sizeof(cmd), MSG_TRUNC) != sizeof(cmd) ||
	    cmd.token[VM_TOKEN_LEN] != '\0' || strcmp(cmd.token, token) != 0) {
		close(peer);
		return;
	}
	reply = '?';
	if (ready && !*stopping) {
		if (cmd.op == 'q')
			reply = booted ? 'b' : 'r';
		else if (cmd.op == 's' && pdkill(proc, SIGTERM) == 0) {
			*stopping = true;
			reply = 'y';
		}
	}
	(void)send(peer, &reply, 1, MSG_NOSIGNAL);
	close(peer);
}

static pid_t
launch_monitor(const char **args, int *proc, int slave)
{
	struct sigaction sa = { .sa_handler = SIG_DFL };
	pid_t pid;

#ifdef PD_NOWAITPID
	pid = pdfork(proc, PD_CLOEXEC | PD_NOWAITPID);
#else
	pid = pdfork(proc, PD_CLOEXEC);
#endif
	if (pid != 0)
		return (pid);
	(void)sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)sigaction(SIGCHLD, &sa, NULL);
	(void)sigaction(SIGHUP, &sa, NULL);
	(void)sigaction(SIGPIPE, &sa, NULL);
	if (dup2(slave, STDIN_FILENO) == -1 ||
	    dup2(slave, STDOUT_FILENO) == -1)
		_exit(126);
	closefrom(3);
	execv(args[0], __DECONST(char *const *, args));
	_exit(127);
}

static bool
reap_monitor(pid_t child, int proc)
{
	int status;

#ifdef PD_NOWAITPID
	int rc;

	(void)child;
	do {
		rc = pdwait(proc, &status, WEXITED, NULL, NULL);
	} while (rc == -1 && errno == EINTR);
	return (rc == 0);
#else
	pid_t rc;

	(void)proc;
	do {
		rc = waitpid(child, &status, 0);
	} while (rc == -1 && errno == EINTR);
	return (rc == child);
#endif
}

static bool
unlink_control(int dir, const struct stat *bound)
{
	struct stat sb;

	return (fstatat(dir, VM_SOCKET, &sb, AT_SYMLINK_NOFOLLOW) == 0 &&
	    device_matches(bound, &sb) && unlinkat(dir, VM_SOCKET, 0) == 0);
}

/* A detached waiter may still fail before pdfork has made a monitor.
 * Retire only the socket it bound, and keep the intent on uncertainty. */
static void
failed_before_launch(int dir, struct vm_record *m, const struct stat *bound,
    const char *devices, bool fake)
{
	struct vm_record current;
	int disk;

	if (read_record(dir, m->name, &current) != 0 ||
	    current.phase != VM_INTENT || strcmp(current.token, m->token) != 0 ||
	    device(devices, m->token, fake) != 0 ||
	    (disk = vm_disk(dir, &current, true)) == -1)
		return;
	close(disk);
	if (unlink_control(dir, bound)) {
		current.phase = VM_STOPPED;
		(void)save_record(dir, &current);
	}
}

static void
wait_for_monitor(int dir, int disk, int master, int log, int listener,
    pid_t child, int proc, struct vm_record *m, const struct stat *bound,
    const char *devices, bool fake)
{
	struct serial_capture serial = { 0 };
	struct pollfd events[3];
	struct stat sb, path_sb;
	struct timespec born, now;
	int i, pin;
	bool exited, ready, stopping;

	pin = -1;
	stopping = false;
	(void)clock_gettime(CLOCK_MONOTONIC, &born);
	born.tv_nsec += 200000000;
	if (born.tv_nsec >= 1000000000) {
		born.tv_sec++;
		born.tv_nsec -= 1000000000;
	}
	events[0] = (struct pollfd) { .fd = listener, .events = POLLIN };
	events[1] = (struct pollfd) { .fd = master, .events = POLLIN };
	events[2] = (struct pollfd) { .fd = proc };
	exited = false;
	for (;;) {
		if (poll(events, nitems(events), VM_POLL_MS) < 0) {
			if (errno != EINTR)
				break;
			continue;
		}
		if ((events[2].revents & POLLHUP) != 0) {
			exited = reap_monitor(child, proc);
			break;
		}
		if ((events[2].revents & (POLLERR | POLLNVAL)) != 0)
			break;
		if (events[1].revents & POLLIN)
			capture_serial(master, log, &serial);
		if (pin == -1 && device(devices, m->token, fake) == 1)
			pin = device_pin(devices, m->token, fake);
		if (events[0].revents & POLLIN) {
			(void)clock_gettime(CLOCK_MONOTONIC, &now);
			ready = timespeccmp(&now, &born, >=) &&
			    device_bound(pin, devices, m->token);
			respond(listener, proc, m->token, ready, serial.booted,
			    &stopping);
		}
	}
	capture_serial(master, log, &serial);
	close(proc);
	if (pin != -1)
		close(pin);
	if (!exited)
		return;
	for (i = 0; i < VM_CHECKS && device(devices, m->token, fake) == 1; i++)
		(void)poll(NULL, 0, VM_POLL_MS);
	if (device(devices, m->token, fake) != 0 || fsync(disk) != 0 ||
	    fstat(disk, &sb) != 0 || !disk_identity(m, &sb) ||
	    fstatat(dir, VM_DISK, &path_sb, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !disk_identity(m, &path_sb))
		return;
	/* The socket cannot receive another request after a stopped receipt
	 * becomes visible. A subsequent launch uses its own new kernel name. */
	if (!unlink_control(dir, bound))
		return;
	disk_receipt(m, &sb);
	m->phase = VM_STOPPED;
	m->booted = serial.booted;
	(void)save_record(dir, m);
}

/* The internal helper receives only local launch arguments. No PID is
 * accepted from a job, a receipt or the control socket. */
int
bhyve_wait(int argc, char **argv)
{
	struct sockaddr_un addr;
	struct vm_record m;
	struct stat bound, sb;
	sigset_t none;
	char diskarg[MAXPATHLEN], romarg[MAXPATHLEN], cpus[8], memory[8];
	const char *args[] = { NULL, "-M", "-o", "monitor.no_reboot=true", "-A",
	    "-H", "-P", "-c", cpus, "-m", memory, "-s", "0,hostbridge",
	    "-s", diskarg, "-s", "31,lpc", "-l", romarg, "-l", "com1,stdio",
	    NULL, NULL };
	bool fake;
	int dir, disk, listener, log, master, slave, n, proc;
	pid_t child, waiter;

	if (argc != 6 || !vm_token(argv[4]))
		return (2);
	fake = strcmp(argv[5], "fixture") == 0;
	if ((fake && (geteuid() == 0 || argv[3][0] != '/' ||
	    realpath(argv[3], diskarg) == NULL || strcmp(diskarg, "/dev") == 0 ||
	    strncmp(diskarg, "/dev/", 5) == 0)) ||
	    (!fake && strcmp(argv[5], "vmm") != 0))
		return (2);
	n = snprintf(diskarg, sizeof(diskarg), "3,ahci-hd,%s/%s", argv[0],
	    VM_DISK);
	if (n < 0 || n >= (int)sizeof(diskarg))
		return (2);
	n = snprintf(romarg, sizeof(romarg), "bootrom,%s", argv[2]);
	if (n < 0 || n >= (int)sizeof(romarg))
		return (2);
	dir = private_dir(AT_FDCWD, argv[0]);
	if (dir == -1)
		return (1);
	if (read_record(dir, NULL, &m) != 0 || m.phase != VM_INTENT ||
	    strcmp(m.token, argv[4]) != 0 || device(argv[3], m.token, fake) != 0 ||
	    !trusted_file(argv[1], true, fake) || !trusted_file(argv[2], false, fake) ||
	    (disk = vm_disk(dir, &m, true)) == -1)
		return (1);
	(void)umask(077);
	if (launch_files_error(dir) != NULL ||
	    (master = console_pty(&slave)) == -1)
		return (1);
	log = openat(dir, VM_SERIAL, O_WRONLY | O_CREAT | O_NOFOLLOW |
	    O_CLOEXEC | O_NONBLOCK, 0600);
	if (log == -1 || fstat(log, &sb) != 0 || !private_file(&sb))
		return (1);
	listener = endpoint();
	addr = control_address();
	if (listener == -1 ||
	    bindat(dir, listener, (struct sockaddr *)&addr, sizeof(addr)) != 0)
		return (1);
	if (fstatat(dir, VM_SOCKET, &bound, AT_SYMLINK_NOFOLLOW) != 0 ||
	    !S_ISSOCK(bound.st_mode) || bound.st_uid != geteuid())
		return (1);
	if (listen(listener, 4) != 0 || (waiter = fork()) == -1) {
		(void)unlink_control(dir, &bound);
		return (1);
	}
	if (waiter != 0)
		return (0);
	if (setsid() == -1 || ftruncate(log, 0) != 0) {
		failed_before_launch(dir, &m, &bound, argv[3], fake);
		_exit(1);
	}
	(void)sigemptyset(&none);
	(void)sigprocmask(SIG_SETMASK, &none, NULL);
	(void)snprintf(cpus, sizeof(cpus), "%u", m.cpus);
	(void)snprintf(memory, sizeof(memory), "%uM", m.memory);
	args[0] = argv[1];
	args[nitems(args) - 2] = m.token;
	child = launch_monitor(args, &proc, slave);
	close(slave);
	if (child == -1) {
		failed_before_launch(dir, &m, &bound, argv[3], fake);
		_exit(1);
	}
	wait_for_monitor(dir, disk, master, log, listener, child, proc, &m,
	    &bound, argv[3], fake);
	_exit(0);
}
