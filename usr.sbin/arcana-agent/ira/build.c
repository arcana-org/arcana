/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * arcana-agent built from a git repository, for the console to hand to
 * the other hosts.  The tree is cloned afresh into the build directory,
 * shallow, its submodules too (a submodule pinned at a commit no branch
 * ends at any more fetched whole: submodules_mend()), and built there
 * with make(1); as root, git, make and ssh-keygen run as
 * the build user, _arcanabuild (--build-user), so what a repository's
 * makefiles do is done without privilege.  Nothing is installed: the
 * program goes back in the reply, compressed (zprog.c).
 *
 * What the build user makes is the build user's, and what it built is
 * signed by the console and run as root on every host: so it is a user
 * nothing else is (build_user_ok(): not root, not nobody, whose
 * processes are every daemon's, none of its own running, no home of
 * its own).  The port or the root daemon supplies the default
 * account.  The build directory
 * is its alone, 0700, the deploy key in it; root opens nothing there by
 * name: the directory pinned (O_DIRECTORY | O_NOFOLLOW, owner and mode
 * checked), every name beneath it a component at a time with
 * O_NOFOLLOW (open_beneath()), the program and id_ed25519.pub fstat'ed
 * (a regular file of the build user's, one link) and read through that
 * descriptor, the program's SHA-256 logged before it goes back.
 *
 * The console's own update installs the whole tree, and make install
 * runs as root in the build user's tree: before it does, the tree is
 * held to the commit fetched (tree_unchanged(): no process of the
 * build user's left, git as the build user saying HEAD is that commit
 * and nothing of it changed, no file changed since the fetch but
 * beneath an object directory), so the makefiles root runs are the
 * commit's.  What an object directory holds is still the build's
 * (docs/TODO.md: the install staged by the build user instead).
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/user.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <ucl.h>

#include "agent.h"
#include "agent_version.h"
#include "zprog.h"

#define	VERSION_PREFIX	"arcana-agent "
#define	MAX_ARGS	20
#define	PUB_MAX		4096		/* a .pub's line, and more */
#define	BUILD_USER_ID	863		/* the port's UID and GID */

/* What fetching a tree came to, when it did not come to a tree. */
/* How git reaches a repository over SSH; ssh false when it does not. */
struct gitssh {
	bool		 ssh;
	const char	*cmd;		/* core.sshCommand=…, or NULL */
	const char	*name, *host, *port;
	const char	*key;		/* this host's, or the one named */
};

struct fetched {
	const char	*error;
	const char	*commit;	/* what was fetched, when it was */
	const char	*host_keys;	/* for a person to confirm */
	const char	*deploy_key;	/* this host's, for the server */
	struct {
		const char *const	*v;
		size_t			 n;
	} fingerprints;
};

static int	run_as(struct work *, bool, const char *const *,
		    struct execres *);
static bool	valid_source(const char *);
static bool	valid_ref(const char *);

/* What git clone takes: a URL or a path, and never an option. */
static bool
valid_source(const char *s)
{

	if (s[0] == '\0' || s[0] == '-')
		return (false);
	for (; *s != '\0'; s++)
		if (!isgraph((unsigned char)*s))
			return (false);
	return (true);
}

static bool
valid_ref(const char *s)
{

	if (s[0] == '-')
		return (false);
	for (; *s != '\0'; s++)
		if (!isalnum((unsigned char)*s) && strchr("._/-", *s) == NULL)
			return (false);
	return (true);
}

/* Drop the Agent's user and group credentials before running build tools. */
static int
run_as_capture(struct work *w, bool unpriv, const char *const *argv,
    struct execres *res, bool build)
{
	struct passwd	 pwd, *pw;
	char		 buf[1024], gid[32], *full[MAX_ARGS + 9];
	int		 n, i, error;

	n = 0;
	if (unpriv) {
		error = getpwnam_r(opts.build_user, &pwd, buf, sizeof(buf), &pw);
		if (error != 0 || pw == NULL || pw->pw_gid == 0) {
			memset(res, 0, sizeof(*res));
			res->status = -1;
			res->err = wfmt(w, "cannot use the primary group of %s: %s",
			    opts.build_user, error != 0 ? strerror(error) :
			    pw == NULL ? "user missing" : "group is wheel");
			res->errlen = strlen(res->err);
			return (-1);
		}
		snprintf(gid, sizeof(gid), "%ju", (uintmax_t)pw->pw_gid);
		full[n++] = (char *)(uintptr_t)"/usr/sbin/chroot";
		full[n++] = (char *)(uintptr_t)"-u";
		full[n++] = (char *)(uintptr_t)opts.build_user;
		full[n++] = (char *)(uintptr_t)"-g";
		full[n++] = gid;
		full[n++] = (char *)(uintptr_t)"-G";
		full[n++] = gid;
		full[n++] = (char *)(uintptr_t)"/";
	}
	for (i = 0; argv[i] != NULL && i < MAX_ARGS; i++)
		full[n++] = (char *)(uintptr_t)argv[i];
	full[n] = NULL;
	return (build ? run_exec_build(w, full, res) : run_exec(w, full, res));
}

static int
run_as(struct work *w, bool unpriv, const char *const *argv,
    struct execres *res)
{

	return (run_as_capture(w, unpriv, argv, res, false));
}

/*
 * A repository reached over SSH, as "ssh://[user@]host[:port]/path" or
 * "[user@]host:path": its server's name as known_hosts has it, "host"
 * or "[host]:port", with the host and port apart.  False for the rest:
 * a path, or another scheme.
 */
static bool
ssh_source(struct work *w, const char *source, const char **namep,
    const char **hostp, const char **portp)
{
	const char	*p, *at, *end;
	char		*host, *colon;

	*portp = NULL;
	if (strncmp(source, "ssh://", 6) == 0) {
		p = source + 6;
		end = p + strcspn(p, "/");
		at = memchr(p, '@', (size_t)(end - p));
		if (at != NULL)
			p = at + 1;
		host = wstrndup(w, p, (size_t)(end - p));
		if ((colon = strrchr(host, ':')) != NULL && strchr(colon,
		    ']') == NULL) {
			*colon = '\0';
			*portp = colon + 1;
		}
	} else {
		if (strstr(source, "://") != NULL || source[0] == '/' ||
		    source[0] == '.')
			return (false);
		end = source + strcspn(source, ":/");
		if (*end != ':')
			return (false);
		at = memchr(source, '@', (size_t)(end - source));
		p = at != NULL ? at + 1 : source;
		host = wstrndup(w, p, (size_t)(end - p));
	}
	if (host[0] == '\0' || host[0] == '-')
		return (false);
	*hostp = host;
	*namep = *portp != NULL ? wfmt(w, "[%s]:%s", host, *portp) : host;
	return (true);
}

/* known_hosts lines for name and nobody else, a few of them, in ASCII. */
static bool
valid_host_keys(const char *keys, const char *name)
{
	const char	*p, *nl;
	size_t		 nlen;
	int		 lines;

	nlen = strlen(name);
	lines = 0;
	for (p = keys; *p != '\0'; p = *nl != '\0' ? nl + 1 : nl) {
		nl = p + strcspn(p, "\n");
		if (nl == p)
			continue;
		if (++lines > 8 || strncmp(p, name, nlen) != 0 || p[nlen] != ' ')
			return (false);
		for (; p < nl; p++)
			if (*p < 0x20 || *p > 0x7e)
				return (false);
	}
	return (lines > 0);
}

/*
 * The key lines for name in what ssh-keyscan printed: it also prints
 * the server's banner as comments, on standard output in some versions.
 */
static const char *
key_lines(struct work *w, const char *out, size_t len, const char *name)
{
	const char	*p, *nl, *end;
	char		*buf;
	size_t		 nlen, n;

	buf = wmalloc(w, len + 2);
	nlen = strlen(name);
	n = 0;
	end = out + len;
	for (p = out; p < end; p = nl + 1) {
		if ((nl = memchr(p, '\n', (size_t)(end - p))) == NULL)
			nl = end;
		if ((size_t)(nl - p) > nlen && strncmp(p, name, nlen) == 0 &&
		    p[nlen] == ' ') {
			memcpy(buf + n, p, (size_t)(nl - p));
			n += (size_t)(nl - p);
			buf[n++] = '\n';
		}
		if (nl == end)
			break;
	}
	buf[n] = '\0';
	return (buf);
}

/* Does a process of uid's run (the agent's own aside)?  NULL, or which. */
static const char *
user_procs(struct work *w, uid_t uid)
{
	struct kinfo_proc	*kp;
	size_t			 sz, i;
	int			 mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_UID;
	mib[3] = (int)uid;
	sz = 0;
	if (sysctl(mib, 4, NULL, &sz, NULL, 0) == -1)
		return (wfmt(w, "kern.proc.uid: %s", strerror(errno)));
	kp = wmalloc(w, sz + sizeof(*kp));
	if (sysctl(mib, 4, kp, &sz, NULL, 0) == -1)
		return (wfmt(w, "kern.proc.uid: %s", strerror(errno)));
	for (i = 0; i < sz / sizeof(*kp); i++)
		if (kp[i].ki_pid != getpid())
			return (wfmt(w, "%s, pid %d", wtext(w, kp[i].ki_comm),
			    (int)kp[i].ki_pid));
	return (NULL);
}

/* Install the same service account as the port on a source or binary upgrade. */
static const char *
create_build_user(struct work *w)
{
	struct passwd	 pwd, *pw;
	struct group	 grp, *gr;
	struct execres	 res;
	char		 buf[1024];
	const char	*user = opts.build_user;
	const char	*id = wfmt(w, "%d", BUILD_USER_ID);
	const char	*const add_group[] = { "/usr/sbin/pw", "groupadd", user,
	    "-C", "/dev/null", "-g", id, NULL };
	const char	*const add_user[] = { "/usr/sbin/pw", "useradd", user,
	    "-C", "/dev/null", "-u", id, "-g", user, "-d", "/nonexistent",
	    "-s", "/usr/sbin/nologin", "-c", "Arcana agent builds", "-w", "no",
	    NULL };
	int		 error;

	if ((error = getpwnam_r(user, &pwd, buf, sizeof(buf), &pw)) != 0)
		return (wfmt(w, "checking the build user: %s", strerror(error)));
	if (pw != NULL)
		return (NULL);
	if ((error = getpwuid_r(BUILD_USER_ID, &pwd, buf, sizeof(buf), &pw)) != 0)
		return (wfmt(w, "checking build UID %s: %s", id, strerror(error)));
	if (pw != NULL)
		return (wfmt(w, "build UID %s belongs to %s", id, pw->pw_name));
	if ((error = getgrnam_r(user, &grp, buf, sizeof(buf), &gr)) != 0)
		return (wfmt(w, "checking the build group: %s", strerror(error)));
	if (gr != NULL && (gr->gr_gid != BUILD_USER_ID || gr->gr_mem[0] != NULL))
		return (wfmt(w, "the existing %s group must have GID %s and no "
		    "additional members", user, id));
	if (gr == NULL && run_as(w, false, add_group, &res) != 0)
		return (wtext(w, exec_error(w, &res, "pw groupadd")));
	if (run_as(w, false, add_user, &res) != 0)
		return (wtext(w, exec_error(w, &res, "pw useradd")));
	logmsg(LOG_NOTICE, "created build account %s (UID and GID %s)", user,
	    id);
	return (NULL);
}

void
build_user_init(void)
{
	struct work	 w;
	const char	*why;

	if (geteuid() != 0 || opts.build_user_set)
		return;
	work_init(&w);
	if ((why = create_build_user(&w)) != NULL)
		logmsg(LOG_WARNING, "cannot prepare the build account %s: %s",
		    opts.build_user, why);
	work_free(&w);
}

/* Return the dedicated build user's entry, or why it is unsuited. */
static const char *
build_user_ok(struct work *w, struct passwd *pwp, char *buf, size_t len)
{
	struct passwd		*pw;
	const char		*why;
	int			 error;

	if ((error = getpwnam_r(opts.build_user, pwp, buf, len, &pw)) != 0)
		return (wfmt(w, "cannot look up build user %s: %s", opts.build_user,
		    strerror(error)));
	if (pw == NULL)
		return (wfmt(w, "no user %s to build as: %s", opts.build_user,
		    opts.build_user_set ? "the account named by --build-user is "
		    "missing" : "see the Agent startup log for account setup"));
	/* nobody by its name, or by its number (65534, the system's). */
	if (pw->pw_uid == 0 || pw->pw_uid == 65534 ||
	    strcmp(pw->pw_name, "nobody") == 0)
		return (wfmt(w, "%s is no user to build as: %s; builds run as "
		    "a user of their own (pw useradd _arcanabuild, "
		    "docs/UPDATING.md)", opts.build_user, pw->pw_uid == 0 ?
		    "it is root" : "nobody's processes are every daemon's"));
	if (pw->pw_gid == 0)
		return (wfmt(w, "%s has wheel as its primary group: builds use a "
		    "dedicated group", opts.build_user));
	if (strcmp(pw->pw_dir, "/nonexistent") != 0 && strcmp(pw->pw_dir,
	    "/var/empty") != 0 && strcmp(pw->pw_dir, opts.build_dir) != 0)
		return (wfmt(w, "%s has a home of its own, %s: a user that "
		    "builds owns nothing but the build directory (-d "
		    "/nonexistent)", opts.build_user, pw->pw_dir));
	if ((why = user_procs(w, pw->pw_uid)) != NULL)
		return (wfmt(w, "%s runs other processes (%s): builds run as a "
		    "user nothing else is", opts.build_user, why));
	return (NULL);
}

/*
 * The build directory, pinned: a directory, not a link, owned by uid
 * and written by nobody else.  -1 and errno.
 */
static int
build_dirfd(uid_t uid)
{
	struct stat	sb;
	int		fd;

	if ((fd = open(opts.build_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC)) == -1)
		return (-1);
	if (fstat(fd, &sb) == -1 || sb.st_uid != uid || (sb.st_mode &
	    (S_IWGRP | S_IWOTH)) != 0) {
		close(fd);
		errno = EPERM;
		return (-1);
	}
	return (fd);
}

/*
 * rel, a path beneath the directory dfd, opened a component at a time,
 * none of them a link, nor . or ..; the last with flags.  -1 and errno.
 */
static int
open_beneath(int dfd, const char *rel, int flags)
{
	char	 buf[PATH_MAX], *p, *c, *next;
	int	 fd, nfd;

	if (strlcpy(buf, rel, sizeof(buf)) >= sizeof(buf)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	if ((fd = dup(dfd)) == -1)
		return (-1);
	for (p = buf; (c = strsep(&p, "/")) != NULL; ) {
		if (c[0] == '\0' || strcmp(c, ".") == 0 || strcmp(c, "..") ==
		    0) {
			close(fd);
			errno = EINVAL;
			return (-1);
		}
		next = p;
		nfd = openat(fd, c, next != NULL ? O_RDONLY | O_DIRECTORY |
		    O_NOFOLLOW | O_CLOEXEC : flags | O_NOFOLLOW | O_CLOEXEC);
		close(fd);
		if (nfd == -1)
			return (-1);
		fd = nfd;
	}
	return (fd);
}

/* Whom the build directory's files are: the build user's as root, the
 * daemon's own else. */
static uid_t
build_uid(bool unpriv)
{
	struct passwd	*pw;

	if (!unpriv)
		return (geteuid());
	return ((pw = getpwnam(opts.build_user)) != NULL ? pw->pw_uid :
	    (uid_t)-1);
}

/*
 * A regular file of uid's, one link, at most max bytes, beneath the
 * build directory, read whole through the descriptor that names it:
 * w's, *lenp long.  NULL and errno.
 */
static uint8_t *
read_beneath(struct work *w, int dfd, const char *rel, uid_t uid, size_t max,
    size_t *lenp)
{
	struct stat	 sb;
	uint8_t		*p;
	size_t		 off;
	ssize_t		 r;
	int		 fd;

	if ((fd = open_beneath(dfd, rel, O_RDONLY | O_NONBLOCK)) == -1)
		return (NULL);
	if (fstat(fd, &sb) == -1 || !S_ISREG(sb.st_mode) || sb.st_uid != uid ||
	    sb.st_nlink != 1 || sb.st_size <= 0 || (size_t)sb.st_size > max) {
		close(fd);
		errno = EPERM;
		return (NULL);
	}
	p = wmalloc(w, (size_t)sb.st_size + 1);
	for (off = 0; off < (size_t)sb.st_size; off += (size_t)r)
		if ((r = read(fd, p + off, (size_t)sb.st_size - off)) <= 0)
			break;
	close(fd);
	if (off != (size_t)sb.st_size) {
		errno = EIO;
		return (NULL);
	}
	p[off] = '\0';
	*lenp = off;
	return (p);
}

/* Is there a file at rel beneath the build directory, no link on the
 * way? */
static bool
beneath(bool unpriv, const char *rel)
{
	int	dfd, fd;

	if ((dfd = build_dirfd(build_uid(unpriv))) == -1)
		return (false);
	fd = open_beneath(dfd, rel, O_RDONLY | O_NONBLOCK);
	close(dfd);
	if (fd == -1)
		return (false);
	close(fd);
	return (true);
}

/*
 * A name of the build directory written whole: the directory is one
 * the build user writes in, so a name that is there, or put there
 * meanwhile, a link above all, is not written through.
 */
static int
write_text(const char *name, const char *text)
{
	FILE	*fp;
	int	 dfd, fd;

	if ((dfd = open(opts.build_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
	    O_CLOEXEC)) == -1)
		return (-1);
	(void)unlinkat(dfd, name, 0);
	fd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0644);
	close(dfd);
	if (fd == -1)
		return (-1);
	if ((fp = fdopen(fd, "w")) == NULL) {
		close(fd);
		return (-1);
	}
	fputs(text, fp);
	if (text[0] != '\0' && text[strlen(text) - 1] != '\n')
		fputc('\n', fp);
	return (fclose(fp) == 0 ? 0 : -1);
}

/*
 * Ask the server for its host keys and hand them to the client with
 * their fingerprints, for a person to confirm: nothing is trusted here.
 */
static void
offer_host_keys(struct work *w, bool unpriv, const char *name,
    const char *host, const char *port, struct fetched *rsp)
{
	struct execres	 res;
	const char	*argv[MAX_ARGS], **fps, *p, *nl;
	char		*scan;
	size_t		 nf;
	int		 n;

	n = 0;
	argv[n++] = opts.keyscan_bin;
	argv[n++] = "-q";
	argv[n++] = "-T";
	argv[n++] = "10";
	if (port != NULL) {
		argv[n++] = "-p";
		argv[n++] = port;
	}
	argv[n++] = "-t";
	argv[n++] = "ed25519,ecdsa,rsa";
	argv[n++] = "--";
	argv[n++] = host;
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0 || res.outlen == 0) {
		rsp->error = wfmt(w, "%s did not give its SSH host keys: is it "
		    "reachable from this host?", name);
		return;
	}
	rsp->host_keys = key_lines(w, res.out, res.outlen, name);
	if (!valid_host_keys(rsp->host_keys, name)) {
		rsp->host_keys = NULL;
		rsp->error = wfmt(w, "%s gave no host keys that can be kept",
		    name);
		return;
	}
	scan = wfmt(w, "%s/scan", opts.build_dir);
	if (write_text("scan", rsp->host_keys) == 0) {
		n = 0;
		argv[n++] = opts.keygen_bin;
		argv[n++] = "-l";
		argv[n++] = "-f";
		argv[n++] = scan;
		argv[n] = NULL;
		if (run_as(w, unpriv, argv, &res) == 0) {
			fps = wcalloc(w, 9, sizeof(*fps));
			nf = 0;
			for (p = res.out; p < res.out + res.outlen && nf < 8;
			    p = nl + 1) {
				if ((nl = memchr(p, '\n', (size_t)(res.out +
				    res.outlen - p))) == NULL)
					nl = res.out + res.outlen;
				if (nl > p)
					fps[nf++] = wtext(w, wstrndup(w, p,
					    (size_t)(nl - p)));
				if (nl == res.out + res.outlen)
					break;
			}
			rsp->fingerprints.v = fps;
			rsp->fingerprints.n = nf;
		}
		(void)unlink(scan);
	}
}

/*
 * What git said, all of it that says something: its last line alone is
 * "and the repository exists.", the end of its advice, and the reason
 * is in the lines before.
 */
static const char *
git_error(struct work *w, const struct execres *res)
{
	const char	*p, *nl, *end;
	char		*out;
	size_t		 n, len;

	/* Each line kept grows by one: ": " for its newline. */
	out = wmalloc(w, 2 * res->errlen + 64);
	n = (size_t)sprintf(out, "git failed (status %d)", res->status);
	end = res->err + res->errlen;
	for (p = res->err; p < end; p = nl + 1) {
		if ((nl = memchr(p, '\n', (size_t)(end - p))) == NULL)
			nl = end;
		/* ssh ends its lines with a carriage return too. */
		len = (size_t)(nl - p);
		while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' '))
			len--;
		/* Not the progress line, and not the advice. */
		if (len > 0 && strncmp(p, "Cloning into", 12) != 0 &&
		    strncmp(p, "Please make sure", 16) != 0 &&
		    strncmp(p, "and the repository exists", 25) != 0) {
			n += (size_t)sprintf(out + n, "%s%.*s", n > 0 ? ": " :
			    "", (int)len, p);
		}
		if (nl == end)
			break;
	}
	out[n] = '\0';
	return (wtext(w, out));
}

/*
 * Over SSH, git runs ssh as the build user, who has no known hosts and
 * no key.  Both are kept in the build directory: the host keys a person
 * confirmed, never one taken on trust, and a key of this host's own for
 * the server to allow.  g says what git is given for it.  False, with rsp told why,
 * when it cannot be reached yet.
 */
static bool
git_ssh(struct work *w, const char *source, const char *accepted,
    const char *sshkey, bool unpriv, struct gitssh *g, struct fetched *rsp)
{
	struct execres	 res;
	struct stat	 sb;
	const char	*argv[MAX_ARGS], *name, *host, *port, *sshcmd;
	char		*kh, *key, *pub;
	char		 line[1024];
	uint8_t		*text;
	size_t		 len;
	bool		 ssh, own;
	int		 n, s, dfd, fd;

	sshcmd = NULL;
	ssh = ssh_source(w, source, &name, &host, &port);
	if (ssh) {
		kh = wfmt(w, "%s/known_hosts", opts.build_dir);
		key = wfmt(w, "%s/id_ed25519", opts.build_dir);
		if (sshkey != NULL && sshkey[0] != '\0') {
			/* A key the administrator keeps on this host. */
			/* It goes into a command git gives to sh(1). */
			if (sshkey[0] != '/' || sshkey[strspn(sshkey,
			    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
			    "0123456789._/-")] != '\0') {
				rsp->error = "the SSH key is an absolute path "
				    "of letters, digits and . _ / -";
				return (false);
			}
			argv[0] = "/bin/test";
			argv[1] = "-r";
			argv[2] = sshkey;
			argv[3] = NULL;
			if (run_as(w, unpriv, argv, &res) != 0) {
				rsp->error = wfmt(w, "the SSH key %s is not "
				    "there, or not readable by %s, whom git "
				    "runs as", sshkey, unpriv ? opts.build_user :
				    "the agent");
				return (false);
			}
			key = wstrdup(w, sshkey);
		}
		pub = wfmt(w, "%s.pub", key);
		own = sshkey == NULL || sshkey[0] == '\0';
		dfd = -1;
		if (own && ((dfd = build_dirfd(build_uid(unpriv))) == -1 ||
		    faccessat(dfd, "id_ed25519", F_OK, AT_SYMLINK_NOFOLLOW) ==
		    -1)) {
			if (dfd == -1) {
				rsp->error = wfmt(w, "%s: not the build user's "
				    "own directory: %s", opts.build_dir,
				    strerror(errno));
				return (false);
			}
			close(dfd);
			dfd = -1;
			n = 0;
			argv[n++] = opts.keygen_bin;
			argv[n++] = "-q";
			argv[n++] = "-t";
			argv[n++] = "ed25519";
			argv[n++] = "-N";
			argv[n++] = "";
			argv[n++] = "-C";
			argv[n++] = "arcana-build";
			argv[n++] = "-f";
			argv[n++] = key;
			argv[n] = NULL;
			if (run_as(w, unpriv, argv, &res) != 0) {
				rsp->error = wtext(w, exec_error(w, &res,
				    "ssh-keygen"));
				return (false);
			}
		}
		if (dfd != -1)
			close(dfd);
		/* This host's: the build user's, read through the pinned
		 * directory; one named, the administrator's, not through a
		 * link either. */
		text = NULL;
		if (own && (dfd = build_dirfd(build_uid(unpriv))) != -1) {
			text = read_beneath(w, dfd, "id_ed25519.pub",
			    build_uid(unpriv), PUB_MAX, &len);
			close(dfd);
		} else if (!own && (fd = open(pub, O_RDONLY | O_NOFOLLOW |
		    O_NONBLOCK | O_CLOEXEC)) != -1) {
			if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) &&
			    (len = (size_t)read(fd, line, sizeof(line) - 1)) <
			    sizeof(line)) {
				line[len] = '\0';
				text = (uint8_t *)wstrdup(w, line);
			}
			close(fd);
		}
		if (text != NULL) {
			text[strcspn((char *)text, "\n")] = '\0';
			rsp->deploy_key = wtext(w, (char *)text);
		}
		if (accepted != NULL && accepted[0] != '\0') {
			s = step_begin(w, STEP_FILE, "write", "%s", kh);
			if (!valid_host_keys(accepted, name) || write_text(
			    "known_hosts", accepted) == -1) {
				step_end(w, s, false, "not host keys of %s",
				    name);
				rsp->error = wfmt(w, "those are not host keys "
				    "of %s that can be kept", name);
				return (false);
			}
			step_end(w, s, true, "the host keys of %s, as "
			    "confirmed", name);
		}
		/* Known already?  ssh-keygen -F finds the server's lines. */
		n = 0;
		argv[n++] = opts.keygen_bin;
		argv[n++] = "-F";
		argv[n++] = name;
		argv[n++] = "-f";
		argv[n++] = kh;
		argv[n] = NULL;
		if (access(kh, R_OK) == -1 || run_as(w, unpriv, argv,
		    &res) != 0 || res.outlen == 0) {
			offer_host_keys(w, unpriv, name, host, port, rsp);
			if (rsp->host_keys != NULL)
				rsp->error = wfmt(w, "this host does not know "
				    "the SSH host key of %s: confirm it", name);
			return (false);
		}
		sshcmd = wfmt(w, "core.sshCommand=ssh -i %s -o IdentitiesOnly="
		    "yes -o UserKnownHostsFile=%s -o GlobalKnownHostsFile="
		    "/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes",
		    key, kh);
	}
	g->ssh = ssh;
	g->cmd = sshcmd;
	g->name = ssh ? name : NULL;
	g->host = ssh ? host : NULL;
	g->port = ssh ? port : NULL;
	g->key = ssh ? key : NULL;
	return (true);
}

/*
 * What a fetch needs first: a source and a ref it can take, a build
 * user nothing else is (as root, or when one is named), and the build
 * directory, the build user's alone, 0700.
 */
static bool
fetch_ready(struct work *w, const char *source, const char *ref,
    bool unpriv, struct fetched *rsp)
{
	struct passwd	 pwd;
	const char	*why;
	char		 buf[1024];
	int		 s;

	memset(&pwd, 0, sizeof(pwd));
	if (!valid_source(source)) {
		rsp->error = "not a repository git clone can take";
		return (false);
	}
	if (ref != NULL && !valid_ref(ref)) {
		rsp->error = "not a branch or tag name";
		return (false);
	}
	if (unpriv || opts.build_user_set) {
		s = step_begin(w, STEP_LIB, "getpwnam(3)", "%s, the build user",
		    opts.build_user);
		if ((why = build_user_ok(w, &pwd, buf, sizeof(buf))) != NULL) {
			step_end(w, s, false, "%s", why);
			rsp->error = why;
			return (false);
		}
		step_end(w, s, true, "uid %u, no process, no home",
		    (unsigned)pwd.pw_uid);
	}
	s = step_begin(w, STEP_FILE, "mkdir", "%s", opts.build_dir);
	if (mkdir_mode(opts.build_dir, 0700) == -1 && errno != EEXIST) {
		step_end(w, s, false, "%s", strerror(errno));
		rsp->error = wfmt(w, "%s: %s", opts.build_dir, strerror(errno));
		return (false);
	}
	/* The build user's alone, its deploy key in it: one of a release
	 * before was nobody's and 0755. */
	if ((unpriv && lchown(opts.build_dir, pwd.pw_uid, pwd.pw_gid) == -1) ||
	    lchmod(opts.build_dir, 0700) == -1) {
		step_end(w, s, false, "%s", strerror(errno));
		rsp->error = wfmt(w, "%s: %s", opts.build_dir, strerror(errno));
		return (false);
	}
	step_end(w, s, true, "%s0700", unpriv ? wfmt(w, "%s's, ",
	    opts.build_user) : "");
	return (true);
}

const char *
source_build_check(const struct arc_job_spec *sp)
{
	const char *name = sp->kernconf;
	size_t len;

	if (name == NULL || (len = strlen(name)) == 0 || len > 64 ||
	    !isalnum((unsigned char)name[0]) ||
	    name[strspn(name, "abcdefghijklmnopqrstuvwxyz"
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")] != '\0')
		return ("enter one kernel configuration name, such as GENERIC-NODEBUG");
	if (sp->has_parallelism && (sp->parallelism == 0 ||
	    sp->parallelism > 128))
		return ("parallelism must be between 1 and 128");
	return (NULL);
}

static const char *
source_build(struct work *w, const struct arc_job_spec *sp)
{
	static const char *const phases[] = { "buildworld", "buildkernel", "packages" };
	struct fetched setup = {0};
	struct stat sb;
	struct execres res;
	const char *objects, *repository, *error = NULL;
	const char *mkdir_argv[] = { "/bin/mkdir", "-p", "--", NULL, NULL, NULL };
	const char *argv[] = { "/usr/bin/env", NULL, "GIT_CONFIG_COUNT=1",
	    "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=/usr/src",
	    opts.make_bin, "-C", "/usr/src", NULL, NULL, NULL, NULL, NULL };
	unsigned int parallel = sp->has_parallelism ? sp->parallelism : 1;
	bool unpriv = geteuid() == 0;
	int rc, step;

	if (!w->dry && !developer_mode_enabled())
		return ("Developer Mode is disabled on this agent");
	if (!w->dry && (stat("/usr/src/Makefile", &sb) == -1 ||
	    !S_ISREG(sb.st_mode)))
		return ("/usr/src does not contain a FreeBSD source checkout");
	if (!w->dry && !fetch_ready(w, "/usr/src", NULL, unpriv, &setup))
		return (setup.error);
	objects = wfmt(w, "%s/freebsd-obj", opts.build_dir);
	repository = wfmt(w, "%s/freebsd-packages", opts.build_dir);
	mkdir_argv[3] = objects;
	mkdir_argv[4] = repository;
	if (run_as(w, unpriv && !w->dry, mkdir_argv, &res) != 0)
		return (wtext(w, exec_error(w, &res, "prepare build directories")));
	exec_set_home(w, objects);
	argv[1] = wfmt(w, "MAKEOBJDIRPREFIX=%s", objects);
	argv[8] = wfmt(w, "-j%u", parallel);
	argv[9] = wfmt(w, "KERNCONF=%s", sp->kernconf);
	argv[10] = wfmt(w, "REPODIR=%s", repository);
	for (size_t i = 0; i < nitems(phases); i++) {
		if (w->cancel || changes_stopping()) {
			error = "build stopped before the next stage";
			break;
		}
		argv[11] = phases[i];
		step = step_begin(w, STEP_DAEMON, phases[i], "FreeBSD source build");
		exec_set_limit(24 * 60 * 60);
		exec_set_watch(60 * 60);
		rc = run_as(w, unpriv && !w->dry, argv, &res);
		if (rc != 0 || res.cancelled || res.timedout)
			error = wtext(w, exec_error(w, &res, phases[i]));
		step_end(w, step, error == NULL, "%s",
		    error != NULL ? error : w->dry ? "planned" : "finished");
		if (error != NULL)
			break;
	}
	exec_set_watch(0);
	exec_set_home(w, NULL);
	if (error == NULL) {
		step = step_begin(w, STEP_FILE, "Package repository", "%s", repository);
		step_end(w, step, true, NULL);
	}
	return (error);
}

const char *
source_build_run(struct work *w, const struct arc_job_spec *sp)
{
	const char *error;

	if (w->dry)
		return (source_build(w, sp));
	if (pthread_mutex_trylock(&build_lock) != 0)
		return ("another Arcana source operation is active");
	error = source_build(w, sp);
	pthread_mutex_unlock(&build_lock);
	return (error);
}

/* A commit as git prints it: forty (or sixty-four) hex digits. */
static const char *
commit_of(struct work *w, const char *out, size_t len)
{
	size_t	n;

	for (n = 0; n < len && n < 64 && isxdigit((unsigned char)out[n]); n++)
		;
	return (n == 40 || n == 64 ? wstrndup(w, out, n) : NULL);
}

/*
 * The submodules a shallow clone left without their pinned commits,
 * fetched whole: a commit pinned that is no longer a branch's tip is
 * not advertised, and a server refuses it to a shallow fetch ("does not
 * allow request for unadvertised object"), though it is in the
 * branch's history.  Each submodule git submodule status says is not
 * at its commit is updated again with its history whole (every branch
 * the server shows, its default's among them); true when there was one
 * and every one is at its commit now, else false, and why in *errp
 * when a commit is in none of that history, the submodule and the
 * commit named.  git runs as the build user, sshcmd as the clone had
 * it; nothing of the tree is opened by root.
 */
static bool
submodules_mend(struct work *w, const char *src, const char *sshcmd,
    bool unpriv, const char **errp)
{
	struct execres	 res;
	const char	*argv[MAX_ARGS], *path, *commit;
	char		*text, *line, *p;
	int		 n, s;
	bool		 mended = false;

	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = src;
	argv[n++] = "submodule";
	argv[n++] = "status";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0 || res.out == NULL)
		return (false);
	text = wstrndup(w, res.out, res.outlen);
	for (p = text; (line = strsep(&p, "\n")) != NULL; ) {
		/* " <commit> <path> (<describe>)", '-' not checked out, '+'
		 * another commit, 'U' a conflict. */
		if (line[0] == '\0' || line[0] == ' ')
			continue;
		commit = wstrndup(w, line + 1, strcspn(line + 1, " "));
		path = line + 1 + strlen(commit);
		path += strspn(path, " ");
		path = wstrndup(w, path, strcspn(path, " "));
		if (*path == '\0' || strstr(path, "..") != NULL)
			continue;
		mended = true;
		s = step_begin(w, STEP_DAEMON, "submodule", "%s at %s, fetched "
		    "whole", path, commit);
		/* fetch's --depth at its greatest is --unshallow: what the
		 * shallow clone fetched made whole, or cloned whole when it
		 * fetched none. */
		n = 0;
		argv[n++] = opts.git_bin;
		if (sshcmd != NULL) {
			argv[n++] = "-c";
			argv[n++] = sshcmd;
		}
		argv[n++] = "-C";
		argv[n++] = src;
		argv[n++] = "submodule";
		argv[n++] = "update";
		argv[n++] = "--init";
		argv[n++] = "--depth";
		argv[n++] = "2147483647";
		argv[n++] = "--";
		argv[n++] = path;
		argv[n] = NULL;
		if (run_as(w, unpriv, argv, &res) != 0) {
			*errp = wfmt(w, "submodule %s: commit %s, which the tree "
			    "pins, is in none of the history its repository "
			    "shows, fetched whole: %s", path, commit,
			    git_error(w, &res));
			step_end(w, s, false, "%s", *errp);
			return (false);
		}
		step_end(w, s, true, NULL);
	}
	return (mended);
}

/*
 * A fresh clone of the repository in the build directory, with this
 * host's config.mk in it.  False with f->error when there is none; over
 * SSH that may be for want of a person: f then has the server's host
 * keys to confirm, or this host's key to allow there.  A submodule the
 * shallow clone could not have at its pinned commit is fetched whole
 * (submodules_mend()).
 */
static bool
tree_fetch(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, bool unpriv, char **srcp,
    struct fetched *rsp)
{
	struct execres	 res;
	struct gitssh	 g;
	const char	*argv[MAX_ARGS], *name, *host, *port, *sshcmd;
	char		*src, *conf, *key;
	bool		 ssh;
	int		 n;

	memset(rsp, 0, sizeof(*rsp));
	if (!fetch_ready(w, source, ref, unpriv, rsp))
		return (false);
	src = wfmt(w, "%s/src", opts.build_dir);

	n = 0;
	argv[n++] = "/bin/rm";
	argv[n++] = "-rf";
	argv[n++] = "--";
	argv[n++] = src;
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "rm"));
		return (false);
	}
	if (!git_ssh(w, source, accepted, sshkey, unpriv, &g, rsp))
		return (false);
	ssh = g.ssh;
	sshcmd = g.cmd;
	name = g.name;
	host = g.host;
	port = g.port;
	key = wstrdup(w, g.key != NULL ? g.key : "");
	n = 0;
	argv[n++] = opts.git_bin;
	if (sshcmd != NULL) {
		argv[n++] = "-c";
		argv[n++] = sshcmd;
	}
	argv[n++] = "clone";
	argv[n++] = "--depth";
	argv[n++] = "1";
	/* cblink, a submodule, comes with the tree. */
	argv[n++] = "--recurse-submodules";
	argv[n++] = "--shallow-submodules";
	if (ref != NULL && ref[0] != '\0') {
		argv[n++] = "--branch";
		argv[n++] = ref;
	}
	argv[n++] = "--";
	argv[n++] = source;
	argv[n++] = src;
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		const char	*why = NULL;

		rsp->error = git_error(w, &res);
		/* The tree there, a submodule not: fetched whole. */
		if (submodules_mend(w, src, sshcmd, unpriv, &why))
			goto cloned;
		if (why != NULL) {
			rsp->error = why;
			return (false);
		}
		if (!ssh || res.err == NULL)
			return (false);
		/*
		 * The server showing another key than the one confirmed is
		 * not something to pass over: say so, and offer the new
		 * keys for a person to judge.
		 */
		if (memmem(res.err, res.errlen, "verification failed",
		    19) != NULL || memmem(res.err, res.errlen,
		    "IDENTIFICATION HAS CHANGED", 26) != NULL) {
			offer_host_keys(w, unpriv, name, host, port, rsp);
			rsp->error = wfmt(w, "THE SSH HOST KEY OF %s HAS "
			    "CHANGED since it was confirmed: someone may be "
			    "in between, or the server was reinstalled", name);
		} else if (memmem(res.err, res.errlen, "Permission denied (",
		    19) != NULL)
			/* Which key it was, and who chose it: told apart. */
			rsp->error = sshkey != NULL && sshkey[0] != '\0' ?
			    wfmt(w, "%s refused the key %s, the one named for "
			    "this build; its public half has to be allowed "
			    "there for this repository. %s", name, key,
			    git_error(w, &res)) : wfmt(w, "%s refused the key "
			    "%s, this host's own: no other key was named for "
			    "this build (the console's Settings, SSH key for "
			    "git; arcanactl -i). Its public half has to be "
			    "allowed there for this repository, or a key that "
			    "is allowed named. %s", name, key, git_error(w,
			    &res));
		return (false);
	}

cloned:
	/* Which commit it is, for whoever asks what was built. */
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = src;
	argv[n++] = "rev-parse";
	argv[n++] = "HEAD";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) == 0 && res.out != NULL)
		rsp->commit = commit_of(w, res.out, res.outlen);

	/* This host's settings for the build, where it has any. */
	if (access(opts.build_conf, R_OK) == 0) {
		conf = wfmt(w, "%s/config.mk", src);
		n = 0;
		argv[n++] = "/bin/cp";
		argv[n++] = opts.build_conf;
		argv[n++] = conf;
		argv[n] = NULL;
		if (run_as(w, unpriv, argv, &res) != 0) {
			rsp->error = wtext(w, exec_error(w, &res, "cp"));
			return (false);
		}
	}

	*srcp = src;
	return (true);
}

static const char *
built_agent_version(struct work *w, const char *prog, bool unpriv)
{
	struct execres res;
	const char *const argv[] = { prog, "-V", NULL };
	const char *nl;

	if (run_as(w, unpriv, argv, &res) != 0 || res.outlen <=
	    strlen(VERSION_PREFIX) || strncmp(res.out, VERSION_PREFIX,
	    strlen(VERSION_PREFIX)) != 0)
		return (NULL);
	nl = memchr(res.out, '\n', res.outlen);
	return (wstrndup(w, res.out + strlen(VERSION_PREFIX),
	    (nl != NULL ? (size_t)(nl - res.out) : res.outlen) -
	    strlen(VERSION_PREFIX)));
}

static int
agent_build(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, struct build_rsp *rsp)
{
	struct fetched	 f;
	struct execres	 res;
	unsigned char	 md[EVP_MAX_MD_SIZE];
	const char	*argv[MAX_ARGS], *nl, *rel;
	char		*src, *objdir, *prog, *sha, real[PATH_MAX];
	uint8_t		*bin, *z;
	size_t		 off, zlen;
	unsigned int	 i, mdlen;
	bool		 unpriv;
	int		 dfd, n, s;

	rsp->has_ok = true;
	rsp->ok = false;
	unpriv = geteuid() == 0;
	if (!tree_fetch(w, source, ref, accepted, sshkey, unpriv, &src, &f)) {
		rsp->error = f.error;
		rsp->host_keys = f.host_keys;
		rsp->deploy_key = f.deploy_key;
		rsp->fingerprints.v = f.fingerprints.v;
		rsp->fingerprints.n = f.fingerprints.n;
		return (0);
	}

	/*
	 * cblink, the submodule, first: cblink-gen makes the agent's
	 * arcana.h from the spec.  A tree without it builds with the
	 * cblink installed, as the top-level make does.
	 */
	if (beneath(unpriv, "src/cblink/share/cblink/cblink.mk")) {
		n = 0;
		argv[n++] = opts.make_bin;
		argv[n++] = "-C";
		argv[n++] = src;
		argv[n++] = "cblink-build";
		argv[n] = NULL;
		if (run_as(w, unpriv, argv, &res) != 0) {
			rsp->error = wtext(w, exec_error(w, &res,
			    "make cblink-build"));
			return (0);
		}
	}
	/* jailconf, the submodule: libjailconf, which the agent links. */
	n = 0;
	argv[n++] = opts.make_bin;
	argv[n++] = "-C";
	argv[n++] = src;
	argv[n++] = "jailconf-build";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res,
		    "make jailconf-build"));
		return (0);
	}
	/*
	 * ipfeeds, the submodule: libipfeeds, which the agent links.  A
	 * tree without it builds with the libipfeeds installed, as the
	 * top-level make does.
	 */
	if (beneath(unpriv, "src/ipfeeds/lib/libipfeeds/ipfeeds.h")) {
		argv[3] = "ipfeeds-build";
		if (run_as(w, unpriv, argv, &res) != 0) {
			rsp->error = wtext(w, exec_error(w, &res,
			    "make ipfeeds-build"));
			return (0);
		}
	}
	/* stamp, the submodule: libstamp, the prober's STAMP sender. */
	argv[3] = "stamp-build";
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "make stamp-build"));
		return (0);
	}
	/* The library the agent links, then the agent; no tests. */
	n = 0;
	argv[n++] = opts.make_bin;
	argv[n++] = "-C";
	argv[n++] = wfmt(w, "%s/lib/libvarconf", src);
	argv[n++] = "MK_TESTS=no";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "make libvarconf"));
		return (0);
	}
	argv[2] = wfmt(w, "%s/usr.sbin/arcana-agent", src);
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "make arcana-agent"));
		return (0);
	}
	n = 3;
	argv[n++] = "-V";
	argv[n++] = ".OBJDIR";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0 || res.outlen < 2) {
		rsp->error = wtext(w, exec_error(w, &res, "make -V .OBJDIR"));
		return (0);
	}
	nl = memchr(res.out, '\n', res.outlen);
	objdir = wstrndup(w, res.out, nl != NULL ? (size_t)(nl - res.out) :
	    res.outlen);
	prog = wfmt(w, "%s/arcana-agent", objdir);

	/*
	 * Where make says it is, the build user's word: beneath the build
	 * directory or nowhere, opened through the directory root pinned,
	 * no link followed, a regular file of the build user's with one
	 * link (not one of root's linked in), read through that
	 * descriptor.
	 */
	s = step_begin(w, STEP_FILE, "read", "%s", prog);
	rel = NULL;
	if (strncmp(prog, opts.build_dir, strlen(opts.build_dir)) == 0 &&
	    prog[strlen(opts.build_dir)] == '/')
		rel = prog + strlen(opts.build_dir) + 1;
	else if (realpath(opts.build_dir, real) != NULL && strncmp(prog, real,
	    strlen(real)) == 0 && prog[strlen(real)] == '/')
		rel = prog + strlen(real) + 1;
	bin = NULL;
	off = 0;
	if (rel != NULL && (dfd = build_dirfd(build_uid(unpriv))) != -1) {
		bin = read_beneath(w, dfd, rel, build_uid(unpriv),
		    ZPROG_MAX_PROGRAM, &off);
		close(dfd);
	} else if (rel == NULL)
		errno = EXDEV;
	if (bin == NULL || EVP_Digest(bin, off, md, &mdlen, EVP_sha256(),
	    NULL) != 1) {
		step_end(w, s, false, "%s", bin != NULL ? "no digest" : errno ==
		    EXDEV ? "not beneath the build directory" : errno == EPERM ?
		    "not a regular file of the build user's, alone, of a size "
		    "an update carries" : strerror(errno));
		rsp->error = wfmt(w, "%s: no program to send back", prog);
		return (0);
	}
	sha = wmalloc(w, 2 * mdlen + 1);
	for (i = 0; i < mdlen; i++)
		snprintf(sha + 2 * i, 3, "%02x", md[i]);
	step_end(w, s, true, "%zu bytes, SHA-256 %s", off, sha);
	logmsg(LOG_NOTICE, "built %s: %zu bytes, SHA-256 %s", prog, off, sha);

	/* What it says it is. */
	if ((rsp->agent_version = built_agent_version(w, prog, unpriv)) == NULL) {
		rsp->error = "what was built does not run as arcana-agent";
		return (0);
	}
	s = step_begin(w, STEP_LIB, "deflate(3)", "%zu bytes to gzip", off);
	if (zprog_deflate(bin, off, &z, &zlen) != 0) {
		step_end(w, s, false, "failed");
		rsp->error = "the program cannot be compressed";
		return (0);
	}
	wadopt(w, z);
	if (zlen > ZPROG_MAX_BINARY) {
		step_end(w, s, false, "%zu bytes, past what an update carries",
		    zlen);
		rsp->error = "the program does not compress into what an "
		    "update carries";
		return (0);
	}
	step_end(w, s, true, "%zu bytes", zlen);
	rsp->binary.p = z;
	rsp->binary.len = zlen;
	rsp->program_size = (uint32_t)off;
	rsp->sha256 = sha;
	rsp->commit = f.commit;
	rsp->ok = true;
	return (0);
}

/*
 * The tree in src as it was fetched at commit, at fetched: no process
 * of the build user's left to change it; HEAD that commit, nothing of
 * it modified and nothing new git does not ignore (git as the build
 * user); no file changed since but beneath an object directory (obj)
 * or git's own.  NULL, or why not.
 */
static const char *
tree_unchanged(struct work *w, const char *src, const char *commit,
    const struct timespec *fetched, bool unpriv)
{
	struct execres	 res;
	const char	*argv[MAX_ARGS], *why;
	char		*paths[2];
	FTS		*fts;
	FTSENT		*e;
	int		 n;

	if (unpriv && (why = user_procs(w, build_uid(true))) != NULL)
		return (wfmt(w, "%s still runs a process (%s)", opts.build_user,
		    why));
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = src;
	argv[n++] = "rev-parse";
	argv[n++] = "HEAD";
	argv[n] = NULL;
	if (commit == NULL || run_as(w, unpriv, argv, &res) != 0 ||
	    res.out == NULL || (why = commit_of(w, res.out, res.outlen)) ==
	    NULL || strcmp(why, commit) != 0)
		return (wfmt(w, "the tree is not at %s, the commit fetched",
		    commit != NULL ? commit : "(none)"));
	n = 3;
	argv[n++] = "status";
	argv[n++] = "--porcelain";
	argv[n++] = "--ignore-submodules=none";
	argv[n++] = "--untracked-files=all";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0)
		return (wtext(w, exec_error(w, &res, "git status")));
	if (res.outlen > 0)
		return (wfmt(w, "the tree is not the commit fetched: %s",
		    wtext(w, wstrndup(w, res.out, MIN(res.outlen, 512)))));
	/* What git ignores too: a file changed since it was fetched. */
	paths[0] = (char *)(uintptr_t)src;
	paths[1] = NULL;
	if ((fts = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV,
	    NULL)) == NULL)
		return (wfmt(w, "%s: %s", src, strerror(errno)));
	why = NULL;
	while (why == NULL && (e = fts_read(fts)) != NULL) {
		if (e->fts_level > 0 && (strcmp(e->fts_name, "obj") == 0 ||
		    strcmp(e->fts_name, ".git") == 0)) {
			if (e->fts_info == FTS_D)
				(void)fts_set(fts, e, FTS_SKIP);
			continue;
		}
		if (e->fts_info == FTS_D || e->fts_info == FTS_DP)
			continue;
		if (e->fts_statp == NULL || e->fts_info == FTS_NS ||
		    e->fts_info == FTS_ERR || e->fts_info == FTS_DNR)
			why = wfmt(w, "%s: %s", e->fts_path, strerror(
			    e->fts_errno));
		else if (timespeccmp(&e->fts_statp->st_mtim, fetched, >) ||
		    timespeccmp(&e->fts_statp->st_ctim, fetched, >))
			why = wfmt(w, "%s changed since the tree was fetched",
			    wtext(w, e->fts_path));
	}
	(void)fts_close(fts);
	return (why);
}

/* Leave room for linkers and other services on the build host. */
static unsigned int
console_build_jobs(void)
{
	uint64_t	 free_mib;
	size_t		 len;
	long		 cpus;
	unsigned int	 free_pages;

	cpus = sysconf(_SC_NPROCESSORS_ONLN);
	len = sizeof(free_pages);
	if (cpus < 2 || sysctlbyname("vm.stats.vm.v_free_count", &free_pages,
	    &len, NULL, 0) != 0)
		return (1);
	free_mib = (uint64_t)free_pages * getpagesize() / (1024 * 1024);
	if (free_mib <= 2048)
		return (1);
	return (MAX(1, MIN((uint64_t)cpus, (free_mib - 2048) / 768)));
}

/*
 * The whole tree built and installed on this host from the repository,
 * for the console to update itself where it runs: make as the build
 * user, then, the tree held to the commit fetched (tree_unchanged()),
 * make install as the daemon.  The caller restarts the console's
 * service once the reply has left.
 */
static int
console_update(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, bool agent_only,
    const char *expected,
    struct build_rsp *rsp)
{
	struct fetched	 f;
	struct execres	 res;
	struct timespec	 fetched;
	const char	*argv[MAX_ARGS], *why;
	char		*src;
	bool		 unpriv;
	int		 n, s;

	rsp->has_ok = true;
	rsp->ok = false;
	unpriv = geteuid() == 0;
	if (!tree_fetch(w, source, ref, accepted, sshkey, unpriv, &src, &f)) {
		rsp->error = f.error;
		rsp->host_keys = f.host_keys;
		rsp->deploy_key = f.deploy_key;
		rsp->fingerprints.v = f.fingerprints.v;
		rsp->fingerprints.n = f.fingerprints.n;
		return (0);
	}
	if (expected != NULL && (f.commit == NULL ||
	    strcmp(expected, f.commit) != 0)) {
		rsp->error = "the checked commit changed before the build";
		return (0);
	}
	(void)clock_gettime(CLOCK_REALTIME, &fetched);
	n = 0;
	argv[n++] = opts.make_bin;
	argv[n++] = "-C";
	argv[n++] = src;
	argv[n++] = "MK_TESTS=no";
	if (agent_only)
		argv[n++] = "WITHOUT_CONSOLE=yes";
	argv[n] = wfmt(w, "-j%u", console_build_jobs());
	argv[n + 1] = NULL;
	if (run_as_capture(w, unpriv, argv, &res, true) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "make"));
		return (0);
	}
	if (agent_only) {
		const char *const obj[] = { opts.make_bin, "-C",
		    wfmt(w, "%s/usr.sbin/arcana-agent", src),
		    "WITHOUT_CONSOLE=yes", "-V", ".OBJDIR", NULL };
		const char *prog;

		if (run_as(w, unpriv, obj, &res) != 0 || res.outlen < 2) {
			rsp->error = wtext(w, exec_error(w, &res, "make -V .OBJDIR"));
			return (0);
		}
		prog = wfmt(w, "%.*s/arcana-agent",
		    (int)strcspn(res.out, "\n"), res.out);
		rsp->agent_version = built_agent_version(w, prog, unpriv);
		if (rsp->agent_version == NULL ||
		    agent_version_cmp(rsp->agent_version, ARCANA_AGENT_VERSION) < 0) {
			rsp->error = "the source did not build a supported Agent "
			    "version at least as new as the running Agent";
			return (0);
		}
	}
	/* What root's make install reads: the commit's, as fetched. */
	s = step_begin(w, STEP_FILE, "check", "%s at %s", src, f.commit !=
	    NULL ? f.commit : "(none)");
	if ((why = tree_unchanged(w, src, f.commit, &fetched, unpriv)) !=
	    NULL) {
		step_end(w, s, false, "%s", why);
		rsp->error = wfmt(w, "not installed: %s", why);
		return (0);
	}
	step_end(w, s, true, "as fetched");
	argv[n++] = "install";
	argv[n] = NULL;
	if (run_as_capture(w, false, argv, &res, true) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "make install"));
		return (0);
	}
	rsp->commit = f.commit;
	rsp->ok = true;
	return (0);
}

/*
 * The commit at the head of the repository's branch, as git ls-remote
 * tells it: whether there is anything new to build, without building.
 */
static int
source_head(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey,
    struct build_rsp *rsp)
{
	struct fetched	 f;
	struct gitssh	 g;
	struct execres	 res;
	const char	*argv[MAX_ARGS];
	bool		 unpriv;
	int		 n;

	rsp->has_ok = true;
	rsp->ok = false;
	unpriv = geteuid() == 0;
	memset(&f, 0, sizeof(f));
	if (!fetch_ready(w, source, ref, unpriv, &f) || !git_ssh(w, source,
	    accepted, sshkey, unpriv, &g, &f)) {
		rsp->error = f.error;
		rsp->host_keys = f.host_keys;
		rsp->deploy_key = f.deploy_key;
		rsp->fingerprints.v = f.fingerprints.v;
		rsp->fingerprints.n = f.fingerprints.n;
		return (0);
	}
	n = 0;
	argv[n++] = opts.git_bin;
	if (g.cmd != NULL) {
		argv[n++] = "-c";
		argv[n++] = g.cmd;
	}
	argv[n++] = "ls-remote";
	argv[n++] = "--";
	argv[n++] = source;
	argv[n++] = ref != NULL && ref[0] != '\0' ? ref : "HEAD";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = git_error(w, &res);
		return (0);
	}
	if (res.out == NULL || (rsp->commit = commit_of(w, res.out,
	    res.outlen)) == NULL) {
		rsp->error = wfmt(w, "%s has no %s", source, ref != NULL &&
		    ref[0] != '\0' ? ref : "HEAD");
		return (0);
	}
	rsp->ok = true;
	return (0);
}

/*
 * What git printed, a record a line ended by 0x1e and its fields apart
 * by 0x1f, as a JSON list: of commits, each commit, time, subject and
 * body; of tags, each name, time and message.
 */
static const char *
records_json(struct work *w, const char *out, size_t len, bool commits)
{
	ucl_object_t	*arr, *o;
	unsigned char	*json;
	const char	*text;
	char		*copy, *p, *rec, *f[4];
	int		 i;

	arr = ucl_object_typed_new(UCL_ARRAY);
	copy = out != NULL ? wstrndup(w, out, len) : wstrdup(w, "");
	for (p = copy; (rec = strsep(&p, "\036")) != NULL;) {
		if (rec[0] == '\n')
			rec++;
		for (i = 0; i < 4; i++)
			f[i] = strsep(&rec, "\037");
		if (f[0] == NULL || f[0][0] == '\0' || f[1] == NULL || f[2] ==
		    NULL)
			continue;
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(f[0]), commits ?
		    "commit" : "name", 0, false);
		ucl_object_insert_key(o, ucl_object_fromint(strtoll(f[1], NULL,
		    10)), "time", 0, false);
		if (commits) {
			ucl_object_insert_key(o, ucl_object_fromstring(f[2]),
			    "subject", 0, false);
			ucl_object_insert_key(o, ucl_object_fromstring(f[3] != NULL ?
			    f[3] : ""), "body", 0, false);
		} else
			ucl_object_insert_key(o, ucl_object_fromstring(f[2]),
			    "message", 0, false);
		ucl_array_append(arr, o);
	}
	json = ucl_object_emit(arr, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(arr);
	text = wstrdup(w, json != NULL ? (const char *)json : "[]");
	free(json);
	return (text);
}

/*
 * What is new in the repository's branch, for the update boxes and
 * the What's new tab: a bare clone without the files (blob:none),
 * kept in the build directory as log.git and fetched again each time
 * from the repository named now, over SSH as the builds fetch; then its latest commits, newest
 * first, each its hash, time, subject and body, and its tags with
 * their messages, the release notes where there are any.  Nothing is
 * built.
 */
static int
source_log(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, uint32_t count,
    struct source_log_rsp *rsp)
{
	struct fetched	 f;
	struct gitssh	 g;
	struct execres	 res;
	const char	*argv[MAX_ARGS], *dir, *refname;
	char		 num[16];
	bool		 unpriv;
	int		 n;

	rsp->has_ok = true;
	rsp->ok = false;
	unpriv = geteuid() == 0;
	memset(&f, 0, sizeof(f));
	if (!fetch_ready(w, source, ref, unpriv, &f) || !git_ssh(w, source,
	    accepted, sshkey, unpriv, &g, &f)) {
		rsp->error = f.error;
		rsp->host_keys = f.host_keys;
		rsp->deploy_key = f.deploy_key;
		rsp->fingerprints.v = f.fingerprints.v;
		rsp->fingerprints.n = f.fingerprints.n;
		return (0);
	}
	dir = wfmt(w, "%s/log.git", opts.build_dir);
	refname = ref != NULL && ref[0] != '\0' ? ref : "HEAD";
	if (!beneath(unpriv, "log.git/HEAD")) {
		n = 0;
		argv[n++] = opts.git_bin;
		if (g.cmd != NULL) {
			argv[n++] = "-c";
			argv[n++] = g.cmd;
		}
		argv[n++] = "clone";
		argv[n++] = "--bare";
		argv[n++] = "--filter=blob:none";
		argv[n++] = "--single-branch";
		if (ref != NULL && ref[0] != '\0') {
			argv[n++] = "--branch";
			argv[n++] = ref;
		}
		argv[n++] = "--";
		argv[n++] = source;
		argv[n++] = dir;
		argv[n] = NULL;
		if (run_as(w, unpriv, argv, &res) != 0) {
			rsp->error = git_error(w, &res);
			return (0);
		}
	}
	/*
	 * The clone stays; the repository named may not: origin is set to
	 * it each time, else a clone made from an earlier source would go
	 * on fetching from there.
	 */
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = dir;
	argv[n++] = "config";
	argv[n++] = "remote.origin.url";
	argv[n++] = source;
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = git_error(w, &res);
		return (0);
	}
	n = 0;
	argv[n++] = opts.git_bin;
	if (g.cmd != NULL) {
		argv[n++] = "-c";
		argv[n++] = g.cmd;
	}
	argv[n++] = "-C";
	argv[n++] = dir;
	argv[n++] = "fetch";
	argv[n++] = "--filter=blob:none";
	argv[n++] = "--force";
	argv[n++] = "--tags";
	argv[n++] = "origin";
	argv[n++] = refname;
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = git_error(w, &res);
		return (0);
	}
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = dir;
	argv[n++] = "rev-parse";
	argv[n++] = "FETCH_HEAD";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0 || res.out == NULL || (rsp->commit =
	    commit_of(w, res.out, res.outlen)) == NULL) {
		rsp->error = wfmt(w, "%s has no %s", source, refname);
		return (0);
	}
	snprintf(num, sizeof(num), "%u", count > 0 ? count : 100);
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = dir;
	argv[n++] = "log";
	argv[n++] = "--format=%H%x1f%ct%x1f%s%x1f%b%x1e";
	argv[n++] = "-n";
	argv[n++] = num;
	argv[n++] = "FETCH_HEAD";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = git_error(w, &res);
		return (0);
	}
	rsp->log = records_json(w, res.out, res.outlen, true);
	n = 0;
	argv[n++] = opts.git_bin;
	argv[n++] = "-C";
	argv[n++] = dir;
	argv[n++] = "for-each-ref";
	argv[n++] = "--sort=-creatordate";
	argv[n++] = "--format=%(refname:short)\037%(creatordate:unix)\037"
	    "%(contents)\036";
	argv[n++] = "refs/tags";
	argv[n] = NULL;
	if (run_as(w, unpriv, argv, &res) != 0) {
		rsp->error = git_error(w, &res);
		return (0);
	}
	rsp->tags = records_json(w, res.out, res.outlen, false);
	rsp->ok = true;
	return (0);
}

/* The builds, with the build directory as the home of what they run. */
int
do_agent_build(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, struct build_rsp *rsp)
{
	int	rc;

	exec_set_home(w, opts.build_dir);
	rc = agent_build(w, source, ref, accepted, sshkey, rsp);
	exec_set_home(w, NULL);
	return (rc);
}

int
do_source_head(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, struct build_rsp *rsp)
{
	int	rc;

	exec_set_home(w, opts.build_dir);
	rc = source_head(w, source, ref, accepted, sshkey, rsp);
	exec_set_home(w, NULL);
	return (rc);
}

int
do_source_log(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, uint32_t count,
    struct source_log_rsp *rsp)
{
	int	rc;

	exec_set_home(w, opts.build_dir);
	rc = source_log(w, source, ref, accepted, sshkey, count, rsp);
	exec_set_home(w, NULL);
	return (rc);
}

int
do_console_update(struct work *w, const char *source, const char *ref,
    const char *accepted, const char *sshkey, bool agent_only,
    const char *expected,
    struct build_rsp *rsp)
{
	int	rc;

	exec_set_home(w, opts.build_dir);
	rc = console_update(w, source, ref, accepted, sshkey, agent_only,
	    expected, rsp);
	exec_set_home(w, NULL);
	return (rc);
}

