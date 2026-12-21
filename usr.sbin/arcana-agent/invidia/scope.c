/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: the network of a jail that has one of its own (vnet), worked
 * on from the host.  Nothing is installed in the jail: there is no
 * agent in it.
 *
 * A request names the jail, and from then on what the request runs is
 * run for that jail:
 *
 *   ifconfig, route, netstat, sockstat, ngctl
 *		the host's own programs, with their -j: they attach to
 *		the jail themselves, and need nothing in it.
 *   sysrc	the host's, with -j and the jail's number: the jail's own
 *		rc.conf is where its network is kept for its next start.
 *		Never -R with the jail's root: sysrc(8) runs the jail's
 *		/bin/sh by chroot(8), as the host's root, when no running
 *		jail has that path, which the jail's root can see to; -j
 *		has jexec(8) alone, and fails when the jail is gone.
 *   birdc, bird, wg, dnsmasq, local-unbound, openssl
 *		the jail's own programs, through jexec(8): the daemon in
 *		the jail is the jail's version, and so must be what
 *		parses its configuration and speaks to it.
 *   pgrep, kill
 *		the jail's own too, for a daemon's pid file there: they
 *		see the jail's processes alone.
 *
 * What the daemon reads in its own process, the interfaces with their
 * counters, is read for a jail by this same program run again as a
 * helper (-Q), which attaches to the jail first.
 *
 * Files in a jail are the jail's: its root user can make any name
 * there a link to anywhere.  They are opened beneath the jail's root
 * and never through a link that leads out of it.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <net/if.h>
#include <net/pfkeyv2.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>

#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "../luxuria/bhyve.h"
#include "../luxuria/ipsec_socket.h"

/*
 * Have w work in the jail named, when one is: it must be running and
 * have a network of its own.  jail_getv(3) says: jid 4, vnet new, path
 * /usr/jails/gateway.
 */
int
scope_enter(struct work *w, const char *jail, const char **errp)
{

	return (scope_enter_jail(w, jail, errp, true));
}

/* The same; with vnet false, a jail without a network of its own too. */
int
scope_enter_jail(struct work *w, const char *jail, const char **errp,
    bool vnet)
{
	struct jinfo	ji;

	w->jail = NULL;
	w->jid = 0;
	w->jroot = NULL;
	if (jail == NULL || jail[0] == '\0')
		return (0);
	if (jail_named(w, jail, &ji) < 0) {
		*errp = vnet ? wfmt(w, "the jail %s is not running: its "
		    "network is there only while it runs", jail) : wfmt(w,
		    "the jail %s is not running", jail);
		return (-1);
	}
	if (ji.path[0] != '/') {
		*errp = wfmt(w, "jail_getv(3) did not say where the jail %s "
		    "is", jail);
		return (-1);
	}
	if (vnet && !ji.vnet) {
		*errp = wfmt(w, "the jail %s has no network of its own (vnet): "
		    "its addresses are the host's, and are managed there",
		    jail);
		return (-1);
	}
	w->jid = ji.jid;
	w->jail = ji.name;
	w->jroot = ji.path;
	return (0);
}

/* Check that a rollback still targets the jail it originally changed. */
int
undo_jail_scope(struct work *w, const char *job, const char **errp)
{
	struct jinfo	ji;

	if (w->jail != NULL && (jail_named(w, w->jail, &ji) < 0 ||
	    ji.jid != w->jid || strcmp(ji.path, w->jroot) != 0)) {
		*errp = wfmt(w, "jail %s changed during the %s", w->jail, job);
		return (-1);
	}
	return (0);
}

/*
 * argv as it is run for the jail w works in; argv itself when w works
 * on the host, or the program is none that has to do with a network.
 */
char *const *
scope_argv(struct work *w, char *const argv[])
{
	char	**v;
	size_t	  n, i, k;

	if (w->jail == NULL)
		return (argv);
	/*
	 * run_exec() scopes what it runs itself: one scoped already by its
	 * caller is left as it is, not told the jail twice.
	 */
	if (argv[0] != NULL && argv[1] != NULL && ((strcmp(argv[1], "-j") ==
	    0 && (argv[0] == opts.ifconfig_bin || argv[0] == opts.netstat_bin ||
	    argv[0] == opts.ngctl_bin || argv[0] == opts.sysrc_bin))))
		return (argv);
	for (n = 0; argv[n] != NULL; n++)
		;
	v = wcalloc(w, n + 4, sizeof(*v));
	k = 0;
	if (argv[0] == opts.ifconfig_bin || argv[0] == opts.netstat_bin ||
	    argv[0] == opts.ngctl_bin || argv[0] == opts.sysrc_bin) {
		v[k++] = argv[0];
		v[k++] = (char *)(uintptr_t)"-j";
		v[k++] = wfmt(w, "%d", w->jid);
		i = 1;
	} else if (argv[0] == opts.birdc_bin || argv[0] == opts.bird_bin ||
	    argv[0] == opts.wg_bin ||
	    argv[0] == opts.ipfw_bin ||
	    argv[0] == opts.swanctl_bin || argv[0] == opts.sysctl_bin ||
	    argv[0] == opts.ifmcstat_bin) {
		/* The jail's own: ipfw(8), sysctl(8) and ifmcstat(8) have no
		 * way to name a jail, and what they tell is its vnet's. */
		v[k++] = (char *)(uintptr_t)opts.jexec_bin;
		v[k++] = wfmt(w, "%d", w->jid);
		i = 0;
	} else
		return (argv);
	for (; i < n; i++)
		v[k++] = argv[i];
	v[k] = NULL;
	return (v);
}

/*
 * argv run in the jail w works in, by jexec(8), whatever the program:
 * for one this daemon has no option of its own for (arp, ndp), which
 * scope_argv() does not know.  argv itself on the host.
 */
char *const *
scope_jexec(struct work *w, char *const argv[])
{
	char	**v;
	size_t	  n, i;

	if (w->jail == NULL)
		return (argv);
	for (n = 0; argv[n] != NULL; n++)
		;
	v = wcalloc(w, n + 3, sizeof(*v));
	v[0] = (char *)(uintptr_t)opts.jexec_bin;
	v[1] = wfmt(w, "%d", w->jid);
	for (i = 0; i < n; i++)
		v[2 + i] = argv[i];
	v[2 + n] = NULL;
	return (v);
}

/*
 * The pid in a pid file of the host's, or of w's jail, while prog's
 * process is there; 0 for none.  A jail's is asked of the jail's own
 * pgrep(1), by jexec(8): it reads the file as the jail sees it, through
 * no link out of it, and finds the jail's processes alone, so that a
 * number the jail's root wrote there names none of the host's.
 */
pid_t
scope_pidfile(struct work *w, const char *path, const char *prog)
{
	struct execres	 res;
	char		*argv[6];
	long		 pid;

	if (w->jail == NULL)
		return (pidfile_of(path, prog));
	argv[0] = (char *)(uintptr_t)"/bin/pgrep";
	argv[1] = (char *)(uintptr_t)"-F";
	argv[2] = (char *)(uintptr_t)path;
	argv[3] = (char *)(uintptr_t)"-f";
	argv[4] = (char *)(uintptr_t)prog;
	argv[5] = NULL;
	exec_set_limit(JAIL_READ_SEC);
	if (run_exec(w, scope_jexec(w, argv), &res) != 0 || res.out == NULL)
		return (0);
	pid = strtol(res.out, NULL, 10);
	return (pid > 1 ? (pid_t)pid : 0);
}

/*
 * prog's process of a pid file stopped, as pid_stop() stops it: the
 * host's from here, a jail's by the jail's own kill(1) (jexec), which
 * signals none but the jail's processes.
 */
void
scope_pid_stop(struct work *w, const char *path, const char *prog,
    int wait_ms)
{
	struct execres	 res;
	char		*argv[4];
	pid_t		 pid;
	int		 i;

	if ((pid = scope_pidfile(w, path, prog)) == 0)
		return;
	if (w->jail == NULL) {
		pid_stop(pid, prog, wait_ms);
		return;
	}
	argv[0] = (char *)(uintptr_t)"/bin/kill";
	argv[1] = (char *)(uintptr_t)"-TERM";
	argv[2] = wfmt(w, "%d", (int)pid);
	argv[3] = NULL;
	exec_set_limit(JAIL_READ_SEC);
	(void)run_exec(w, scope_jexec(w, argv), &res);
	for (i = 0; i < wait_ms / 100 && scope_pidfile(w, path, prog) == pid;
	    i++)
		usleep(100000);
	if (scope_pidfile(w, path, prog) != pid)
		return;
	argv[1] = (char *)(uintptr_t)"-KILL";
	exec_set_limit(JAIL_READ_SEC);
	(void)run_exec(w, scope_jexec(w, argv), &res);
}

/*
 * The helper's argv for a verb and its n words: this program again,
 * told the jail w works in, or 0 for the host.
 */
char **
helper_argv(struct work *w, const char *verb, size_t n,
    const char *const words[])
{
	char	**v;
	size_t	  i;

	v = wcalloc(w, n + 5, sizeof(*v));
	v[0] = (char *)(uintptr_t)opts.helper_bin;
	v[1] = (char *)(uintptr_t)"--scope-helper";
	v[2] = wfmt(w, "%d", w->jail != NULL ? w->jid : 0);
	v[3] = (char *)(uintptr_t)verb;
	for (i = 0; i < n; i++)
		v[4 + i] = (char *)(uintptr_t)words[i];
	v[4 + n] = NULL;
	return (v);
}

/*
 * A jail's name and whether it has a network of its own ("new"), by
 * its number; -1 when it is not there.
 */
int
jail_jid_name(int jid, char *name, size_t nlen, char *vnet, size_t vlen)
{
	char	js[16], nb[MAXHOSTNAMELEN], vb[16];

	snprintf(js, sizeof(js), "%d", jid);
	if (jail_getv(0, "jid", js, "name", nb, "vnet", vb, NULL) == -1)
		return (-1);
	strlcpy(name, nb, nlen);
	strlcpy(vnet, vb, vlen);
	return (0);
}

/* The jail after jid, by number (0 for the first); 0 when none. */
int
jail_next(int jid)
{
	char	ls[16], js[16];
	int	next;

	snprintf(ls, sizeof(ls), "%d", jid);
	js[0] = '\0';
	if ((next = jail_getv(0, "lastjid", ls, "jid", js, NULL)) == -1)
		return (0);
	return (next);
}

static int	helper_socket_st(int, const char *, const char *, int *);

/*
 * A socket in a jail's own network: the helper attaches to the jail,
 * makes it there with verb (and word), and hands it over on a socket
 * that is its standard output.  -1 when it could not.
 */
static int
helper_socket(int jid, const char *verb, const char *word)
{

	return (helper_socket_st(jid, verb, word, NULL));
}

/* The same; *stp the helper's exit status (-1 where it did not exit),
 * when asked: what it says by it where it hands nothing over. */
static int
helper_socket_st(int jid, const char *verb, const char *word, int *stp)
{
	static char *const		 noenv[] = { NULL };
	posix_spawn_file_actions_t	 fa;
	struct msghdr			 msg;
	struct cmsghdr			*cm;
	struct iovec			 iov;
	struct pollfd			 pfd;
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(sizeof(int))];
	}				 cbuf;
	char				 js[16], one, *argv[6];
	pid_t				 pid;
	int				 sp[2], fd, rc, status;
	bool				 heard;

	if (stp != NULL)
		*stp = -1;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == -1)
		return (-1);
	snprintf(js, sizeof(js), "%d", jid);
	argv[0] = (char *)(uintptr_t)opts.helper_bin;
	argv[1] = (char *)(uintptr_t)"--scope-helper";
	argv[2] = js;
	argv[3] = (char *)(uintptr_t)verb;
	argv[4] = (char *)(uintptr_t)word;
	argv[5] = NULL;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
	    O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, sp[1], STDOUT_FILENO);
	rc = agent_spawn(&pid, argv[0], &fa, NULL, argv, noenv);
	posix_spawn_file_actions_destroy(&fa);
	close(sp[1]);
	if (rc != 0) {
		close(sp[0]);
		return (-1);
	}
	fd = -1;
	pfd.fd = sp[0];
	pfd.events = POLLIN;
	if ((heard = poll(&pfd, 1, 5000) == 1)) {
		memset(&msg, 0, sizeof(msg));
		iov.iov_base = &one;
		iov.iov_len = 1;
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf.buf;
		msg.msg_controllen = sizeof(cbuf.buf);
		if (recvmsg(sp[0], &msg, MSG_CMSG_CLOEXEC) == 1 &&
		    (cm = CMSG_FIRSTHDR(&msg)) != NULL && cm->cmsg_level ==
		    SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
		    cm->cmsg_len == CMSG_LEN(sizeof(int)))
			memcpy(&fd, CMSG_DATA(cm), sizeof(int));
	}
	close(sp[0]);
	/* Nothing handed over: killed, unless its status is asked and it
	 * ended (its end closed) rather than kept us waiting. */
	if (fd == -1 && (stp == NULL || !heard))
		(void)kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
		;
	if (stp != NULL)
		*stp = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
	return (fd);
}

/*
 * A number of a jail's own network (net.*), as the helper attached to
 * it reads it (its sysctl-int): for a caller with no work, the probes'
 * worker.  0, or -1 when it could not be read.
 */
int
helper_sysctl_int(int jid, const char *name, int *vp)
{
	static char *const		 noenv[] = { NULL };
	posix_spawn_file_actions_t	 fa;
	struct pollfd			 pfd;
	char				 js[16], buf[32], *argv[6], *end;
	pid_t				 pid;
	ssize_t				 n;
	size_t				 len;
	long				 v;
	int				 pp[2], rc, status;

	if (pipe2(pp, O_CLOEXEC) == -1)
		return (-1);
	snprintf(js, sizeof(js), "%d", jid);
	argv[0] = (char *)(uintptr_t)opts.helper_bin;
	argv[1] = (char *)(uintptr_t)"--scope-helper";
	argv[2] = js;
	argv[3] = (char *)(uintptr_t)"sysctl-int";
	argv[4] = (char *)(uintptr_t)name;
	argv[5] = NULL;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
	    O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, pp[1], STDOUT_FILENO);
	rc = agent_spawn(&pid, argv[0], &fa, NULL, argv, noenv);
	posix_spawn_file_actions_destroy(&fa);
	close(pp[1]);
	if (rc != 0) {
		close(pp[0]);
		return (-1);
	}
	len = 0;
	n = -1;
	pfd.fd = pp[0];
	pfd.events = POLLIN;
	while (len < sizeof(buf) - 1 && poll(&pfd, 1, 5000) == 1 && (n =
	    read(pp[0], buf + len, sizeof(buf) - 1 - len)) > 0)
		len += (size_t)n;
	buf[len] = '\0';
	close(pp[0]);
	/* Not ended within 5 s, or more than a number: not waited for. */
	if (n != 0)
		(void)kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
		;
	errno = 0;
	v = strtol(buf, &end, 10);
	if (len == 0 || errno != 0 || (*end != '\n' && *end != '\0') ||
	    v < INT_MIN || v > INT_MAX || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return (-1);
	*vp = (int)v;
	return (0);
}

/* A netlink(4) socket in a jail's own network, told of what is
 * watched. */
int
helper_netlink(int jid)
{

	return (helper_socket(jid, "route-socket", NULL));
}

/* A raw ICMP or ICMPv6 socket of FIB fib in a jail's own network, its
 * FIB set there: probes sent from there, as the jail's routing tables
 * have them, and the replies that come in on that FIB's interfaces. */
int
helper_icmp_socket(int jid, int af, int fib)
{
	char	word[32];

	snprintf(word, sizeof(word), "%s:%d", af == AF_INET ? "inet" :
	    "inet6", fib);
	return (helper_socket(jid, "icmp-socket", word));
}

/* The raw socket ipfw(8) asks its firewall on (IP_FW3), in a jail's own
 * network: the firewall it reaches is the jail's (gula/altmark.c). */
int
helper_ipfw_socket(int jid)
{

	return (helper_socket(jid, "ipfw-socket", NULL));
}

/* A BMP station's listener of FIB fib on port, in a jail's own network
 * (gula/bmp.c). */
int
helper_bmp_socket(int jid, int fib, int port)
{
	char	word[32];

	snprintf(word, sizeof(word), "%d:%d", fib, port);
	return (helper_socket(jid, "bmp-socket", word));
}

/* A PF_KEY socket (RFC 2367) in a jail's own network: its SAs, not
 * the host's (invidia/pfkey.c). */
int
helper_pfkey_socket(int jid)
{

	return (helper_socket(jid, "pfkey-socket", NULL));
}

/* A stream socket connected, in a jail, to its unix socket at path (as
 * the jail has it): a daemon's command socket there. */
int
helper_unix_socket(int jid, const char *path)
{

	return (helper_socket(jid, "unix-socket", path));
}

/*
 * Connect to the local VICI event socket.  For a jail, even the first
 * lookup of the socket belongs in the helper, after jail_attach(2).
 * SCM_RIGHTS preserves O_NONBLOCK and helper_socket_st uses MSG_CMSG_CLOEXEC.
 */
int
ipsec_event_socket(int jid, const char *path)
{
	struct sockaddr_un	sun;
	struct stat		before, after;
	int			fd, error;

	if (jid < 0 || path == NULL || path[0] != '/') {
		errno = EINVAL;
		return (-1);
	}
	memset(&sun, 0, sizeof(sun));
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	if (jid > 0)
		return (helper_socket_st(jid, "ipsec-event-socket", path, NULL));
	if (lstat(path, &before) == -1)
		return (-1);
	if (!S_ISSOCK(before.st_mode)) {
		errno = ENOTSOCK;
		return (-1);
	}
	sun.sun_family = AF_UNIX;
	sun.sun_len = sizeof(sun);
	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd == -1)
		return (-1);
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1 ||
	    lstat(path, &after) == -1)
		error = errno;
	else if (!S_ISSOCK(after.st_mode) || before.st_dev != after.st_dev ||
	    before.st_ino != after.st_ino)
		error = ESTALE;
	else
		return (fd);
	close(fd);
	errno = error;
	return (-1);
}

/*
 * A routing socket in a vnet jail's own network, made only where its
 * ipfw has a rule that logs there (logdst rtsock): the record's of that
 * jail (gula/record.c).  -1 when none is made, *none true where it is
 * not wanted (no such rule, or no ipfw in the jail) rather than failed.
 */
int
helper_rtsock_socket(int jid, bool *none)
{
	int	fd, st;

	st = -1;
	fd = helper_socket_st(jid, "rtsock-socket", NULL, &st);
	*none = fd == -1 && st == 3;
	return (fd);
}

/* The helper's side: fd handed over on its standard output. */
static int
fd_send(int fd)
{
	struct msghdr	 msg;
	struct cmsghdr	*cm;
	struct iovec	 iov;
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(sizeof(int))];
	}		 cbuf;
	char		 one = '1';

	memset(&msg, 0, sizeof(msg));
	memset(&cbuf, 0, sizeof(cbuf));
	iov.iov_base = &one;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf.buf;
	msg.msg_controllen = sizeof(cbuf.buf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	return (sendmsg(STDOUT_FILENO, &msg, 0) == 1 ? 0 : 1);
}

/* Lines written into a stream of the daemon's, each given on. */
struct lines {
	void	(*fn)(const char *, void *);
	void	*arg;
	char	*buf;
	size_t	 len, cap;
};

static int
lines_write(void *cookie, const char *data, int n)
{
	struct lines	*l = cookie;
	char		*nl;
	size_t		 k;

	if (l->len + (size_t)n + 1 > l->cap) {
		l->cap = (l->len + (size_t)n + 1) * 2;
		if ((l->buf = realloc(l->buf, l->cap)) == NULL)
			return (-1);
	}
	memcpy(l->buf + l->len, data, (size_t)n);
	l->len += (size_t)n;
	while ((nl = memchr(l->buf, '\n', l->len)) != NULL) {
		*nl = '\0';
		l->fn(l->buf, l->arg);
		k = (size_t)(nl - l->buf) + 1;
		memmove(l->buf, nl + 1, l->len - k);
		l->len -= k;
	}
	return (n);
}

/*
 * What the helper's verb prints, a line at a time to fn: of the host's
 * own stack read here, by the daemon itself, as it is written; of a
 * jail's, or when the helper is another program (-H), by the helper.
 */
int
helper_lines(struct work *w, const char *verb, size_t n,
    const char *const words[], void (*fn)(const char *, void *), void *arg)
{
	struct lines	 l;
	FILE		*fp;
	int		 step, rc;

	if (w->jail != NULL || !opts.helper_self)
		return (run_exec_lines(w, helper_argv(w, verb, n, words), fn,
		    arg));
	step = step_begin(w, STEP_LIB, strncmp(verb, "pcb-", 4) == 0 ?
	    "sysctl(3)" : "netlink(4)", "%s %s", verb, n > 0 ? words[0] : "");
	memset(&l, 0, sizeof(l));
	l.fn = fn;
	l.arg = arg;
	if ((fp = fwopen(&l, lines_write)) == NULL) {
		step_end(w, step, false, "fwopen");
		return (-1);
	}
	/* Line by line: each is given on when it is whole. */
	(void)setvbuf(fp, NULL, _IOLBF, 0);
	if ((strcmp(verb, "routes") == 0 || strcmp(verb, "route-snapshot") ==
	    0) && n == 4)
		rc = route_list(fp, atoi(words[0]), (uint32_t)strtoul(words[1],
		    NULL, 10), strcmp(words[2], "-") != 0 ? words[2] : NULL,
		    strcmp(words[3], "-") != 0 ? words[3] : NULL,
		    strcmp(verb, "route-snapshot") == 0);
	else if (strcmp(verb, "route-filter") == 0 && n == 3)
		rc = route_list(fp, atoi(words[0]), (uint32_t)strtoul(words[1],
		    NULL, 10), words[2], NULL, false);
	else if (strcmp(verb, "route-get") == 0 && n == 2)
		rc = route_lookup(fp, words[0], (uint32_t)strtoul(words[1],
		    NULL, 10));
	else if (strcmp(verb, "route-addrs") == 0 && n == 0)
		rc = addr_lines(fp);
	else if (strcmp(verb, "route-neighs") == 0 && n == 2)
		rc = neigh_list(fp, atoi(words[0]), strcmp(words[1], "-") != 0 ?
		    words[1] : NULL);
	else if (strncmp(verb, "pcb-", 4) == 0 && n == 1)
		rc = pcb_list(fp, strcmp(verb, "pcb-socks") == 0, atoi(
		    words[0]));
	else
		rc = 2;
	fclose(fp);
	free(l.buf);
	step_end(w, step, rc == 0, NULL);
	return (rc == 0 ? 0 : -1);
}

/* The old routes command reserves "-" for the absence of a filter. */
int
helper_route_lines(struct work *w, uint8_t family, uint32_t fib,
    const char *filter, void (*fn)(const char *, void *), void *arg)
{
	const char	*words[4];

	words[0] = family == ARC_NET_FAMILY_INET ? "4" : family ==
	    ARC_NET_FAMILY_INET6 ? "6" : "0";
	words[1] = wfmt(w, "%u", fib);
	words[2] = filter != NULL && filter[0] != '\0' ? filter : "-";
	words[3] = "-";
	if (filter != NULL && strcmp(filter, "-") == 0)
		return (helper_lines(w, "route-filter", 3, words, fn, arg));
	return (helper_lines(w, "routes", nitems(words), words, fn, arg));
}

/*
 * Why a program of the jail's own did not run, when the jail has no
 * such program: said so, rather than as jexec says it.  NULL otherwise.
 */
const char *
scope_missing(struct work *w, const struct execres *res, const char *prog,
    const char *package)
{

	if (w->jail == NULL || res->err == NULL || strstr(res->err,
	    "execvp") == NULL)
		return (NULL);
	/* No package: the base system's, which the jail's does not have. */
	if (package == NULL)
		return (wfmt(w, "the jail %s has no %s: it is the jail's own "
		    "base system's that is run there", w->jail, prog));
	return (wfmt(w, "the jail %s has no %s: it is the jail's own that is "
	    "run there (pkg -j %s install %s)", w->jail, prog, w->jail,
	    package));
}

/*
 * A directory of the host, or of the jail w works in: opened beneath
 * the jail's root, whatever links the jail has put on the way.
 */
int
scope_dirfd(struct work *w, const char *dir)
{
	int	root, fd;

	if (w->jail == NULL)
		return (open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
	if ((root = open(w->jroot, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1)
		return (-1);
	dir += strspn(dir, "/");
	fd = openat(root, dir[0] != '\0' ? dir : ".", O_RDONLY | O_DIRECTORY |
	    O_CLOEXEC | O_RESOLVE_BENEATH);
	close(root);
	return (fd);
}

/* path as its directory, opened, and the name in it; -1 for no such. */
int
scope_open_dir(struct work *w, const char *path, const char **basep)
{
	const char	*slash;
	char		*dir;

	if ((slash = strrchr(path, '/')) != NULL && slash[1] == '\0') {
		errno = EINVAL;
		return (-1);
	}
	/* A bare name is in the scope's own directory: the host's current
	 * one (a test's), or the jail's root. */
	if (slash == NULL) {
		*basep = path;
		return (scope_dirfd(w, "."));
	}
	dir = slash == path ? wstrdup(w, "/") : wstrndup(w, path,
	    (size_t)(slash - path));
	*basep = slash + 1;
	return (scope_dirfd(w, dir));
}

/*
 * A file of the host or of w's jail, whole; NULL, with errno, for none.
 * A caller taking a snapshot with metadata needs the file itself.
 */
char *
scope_slurp_stat(struct work *w, const char *path, size_t *lenp,
    struct stat *sb)
{
	struct stat	 before, after;
	const char	*base;
	char		*buf;
	size_t		 len, off;
	ssize_t		 n;
	int		 dfd, fd, e;

	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (NULL);
	/* Not blocking: a FIFO in its place is not waited on. */
	fd = openat(dfd, base, O_RDONLY | O_NONBLOCK | O_CLOEXEC |
	    (w->jail != NULL || sb != NULL ? O_NOFOLLOW : 0));
	e = errno;
	close(dfd);
	errno = e;
	if (fd == -1)
		return (NULL);
	if (fstat(fd, &before) == -1)
		goto fail;
	if (!S_ISREG(before.st_mode) || before.st_size < 0 ||
	    before.st_size > ARC_MAX_JSON) {
		errno = EFBIG;
		goto fail;
	}
	len = (size_t)before.st_size;
	buf = wmalloc(w, len + 1);
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = read(fd, buf + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n == -1)
			goto fail;
		if (n == 0)
			break;
	}
	if (fstat(fd, &after) == -1)
		goto fail;
	/* A rollback snapshot must not keep a partial or changing file. */
	if (off != len || before.st_size != after.st_size ||
	    timespeccmp(&before.st_mtim, &after.st_mtim, !=) ||
	    timespeccmp(&before.st_ctim, &after.st_ctim, !=)) {
		errno = EAGAIN;
		goto fail;
	}
	close(fd);
	buf[len] = '\0';
	if (lenp != NULL)
		*lenp = len;
	if (sb != NULL)
		*sb = after;
	return (buf);
fail:
	e = errno;
	close(fd);
	errno = e;
	return (NULL);
}

char *
scope_slurp(struct work *w, const char *path, size_t *lenp)
{

	return (scope_slurp_stat(w, path, lenp, NULL));
}

/*
 * A file of the host or of w's jail opened, created with mode where it
 * is not, beneath the jail's root and never through a link: for a host
 * program to write to (tar's -f -), which is given no path there.
 * flags are open(2)'s; -1 with errno for none.
 */
int
scope_open(struct work *w, const char *path, int flags, mode_t mode)
{
	const char	*base;
	int		 dfd, fd, e;

	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	fd = openat(dfd, base, flags | O_NOFOLLOW | O_CLOEXEC, mode);
	e = errno;
	close(dfd);
	errno = e;
	return (fd);
}

/*
 * A file of the host or of w's jail opened to read, through the links
 * on its way as the jail sees them (/var/audit/current is one, to
 * /var/audit/<its trail>): an absolute one from the jail's root, none
 * out of it.  -1 with errno for none.
 */
int
scope_open_read(struct work *w, const char *path)
{
	const char	*base;
	char		 link[PATH_MAX], *dir;
	ssize_t		 n;
	int		 dfd, fd, e, hops;

	if (w->jail == NULL)
		return (open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC));
	for (hops = 0; hops < 8; hops++) {
		if ((dfd = scope_open_dir(w, path, &base)) == -1)
			return (-1);
		fd = openat(dfd, base, O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
		    O_CLOEXEC | O_RESOLVE_BENEATH);
		if (fd != -1 || (errno != EMLINK && errno != ELOOP)) {
			e = errno;
			close(dfd);
			errno = e;
			return (fd);
		}
		n = readlinkat(dfd, base, link, sizeof(link) - 1);
		e = errno;
		close(dfd);
		if (n <= 0) {
			errno = n == 0 ? ENOENT : e;
			return (-1);
		}
		link[n] = '\0';
		/* Relative: from the link's own directory. */
		if (link[0] != '/') {
			dir = wstrndup(w, path, (size_t)(base - path));
			path = wfmt(w, "%s%s", dir, link);
		} else
			path = wstrdup(w, link);
	}
	errno = ELOOP;
	return (-1);
}

/*
 * Is a file there, of the host or beneath w's jail's root (never by a
 * link out of it), and, with exec, may it be run?  A jail's program is
 * looked for as the jail has it: the daemon run there is the jail's.
 */
bool
scope_access(struct work *w, const char *path, bool exec)
{
	struct stat	 sb;
	const char	*base;
	int		 dfd, r;

	if (w->jail == NULL)
		return (access(path, exec ? X_OK : R_OK) == 0);
	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (false);
	r = fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW);
	close(dfd);
	return (r == 0 && (exec ? S_ISREG(sb.st_mode) && (sb.st_mode & 0111) !=
	    0 : S_ISREG(sb.st_mode) || S_ISDIR(sb.st_mode)));
}

/* A file of the host or of w's jail opened to read as a stream, as
 * scope_open_read() opens it; NULL with errno for none. */
FILE *
scope_fopen(struct work *w, const char *path)
{
	FILE	*fp;
	int	 fd, e;

	if ((fd = scope_open_read(w, path)) == -1)
		return (NULL);
	/* Read as a file is, blocking. */
	(void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
	if ((fp = fdopen(fd, "r")) == NULL) {
		e = errno;
		close(fd);
		errno = e;
	}
	return (fp);
}

/*
 * A signal to a process of w's jail, sent from inside the jail (its
 * kill(1), by jexec(8)), so that a pid its root put in a file names
 * none of the host's; on the host, kill(2).  0, or -1.
 */
int
scope_kill(struct work *w, pid_t pid, int sig)
{
	struct execres	 res;
	char		*argv[4];

	if (w->jail == NULL) {
		/* A dry run's: the signal said, not sent. */
		if (w->dry && work_dry(w, step_begin(w, STEP_LIB, "kill(2)",
		    "signal %d to %d", sig, (int)pid)))
			return (0);
		return (kill(pid, sig));
	}
	argv[0] = (char *)(uintptr_t)"/bin/kill";
	argv[1] = wfmt(w, "-%d", sig);
	argv[2] = wfmt(w, "%d", (int)pid);
	argv[3] = NULL;
	return (run_exec(w, scope_jexec(w, argv), &res) == 0 ? 0 : -1);
}

/* pid_stop() of a process of w's jail, by scope_kill(). */
void
scope_stop(struct work *w, pid_t pid, const char *prog, int wait_ms)
{
	int	i;

	if (w->jail == NULL) {
		pid_stop(pid, prog, wait_ms);
		return;
	}
	if (!pid_is(pid, prog))
		return;
	(void)scope_kill(w, pid, SIGTERM);
	for (i = 0; i < wait_ms / 20 && pid_is(pid, prog); i++)
		usleep(20000);
	if (pid_is(pid, prog))
		(void)scope_kill(w, pid, SIGKILL);
}

/*
 * dir and the directories above it made, as mkdir -p makes them, of the
 * host or beneath w's jail's root: a link on the way is not followed,
 * so no directory is made out of the jail.  0, or -1 with errno.
 */
int
scope_mkdirs(struct work *w, const char *dir)
{
	char	*p, *c, *next;
	int	 fd, nfd, e;

	/* A dry run's: said, not made (struct work). */
	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, "mkdir", "-p %s%s%s",
	    dir, w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail : "")))
		return (0);
	if ((fd = scope_dirfd(w, "/")) == -1)
		return (-1);
	p = wstrdup(w, dir);
	for (c = p + strspn(p, "/"); *c != '\0'; c = next) {
		next = c + strcspn(c, "/");
		if (*next == '/')
			*next++ = '\0';
		if (mkdirat(fd, c, 0755) == 0)
			(void)fchmodat(fd, c, 0755, AT_SYMLINK_NOFOLLOW);
		else if (errno != EEXIST)
			break;
		nfd = openat(fd, c, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC | O_RESOLVE_BENEATH);
		e = errno;
		close(fd);
		errno = e;
		if ((fd = nfd) == -1)
			return (-1);
		next += strspn(next, "/");
	}
	e = errno;
	close(fd);
	errno = e;
	return (*c != '\0' ? -1 : 0);
}

static bool
same_file_version(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_size == b->st_size &&
	    timespeccmp(&a->st_mtim, &b->st_mtim, ==) &&
	    timespeccmp(&a->st_ctim, &b->st_ctim, ==));
}

/*
 * text in base's place in the directory dfd: written beside it, synced,
 * moved over it and the directory synced, so that it is whole or as it
 * was, after a crash too.  A file there keeps its owner, and its mode
 * when mode is 0 (a new one is 0600 then); with keep, the file as it
 * was stays beside it under that name.  0, or -1 with errno.
 */
static int
replace_at(int dfd, const char *base, const char *text, size_t len,
    mode_t mode, const char *keep, const struct stat *before)
{
	struct stat	 sb;
	char		 tmp[NAME_MAX + 1], backup[NAME_MAX + 1];
	size_t		 off;
	ssize_t		 n;
	int		 fd, e;
	bool		 there;

	there = fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW) == 0 &&
	    S_ISREG(sb.st_mode);
	if (mode == 0 && before == NULL)
		mode = there ? sb.st_mode & 07777 : 0600;
	snprintf(tmp, sizeof(tmp), ".%.200s.%08x", base, arc4random());
	if ((fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
	    O_CLOEXEC, 0600)) == -1)
		return (-1);
	for (off = 0; off < len; off += (size_t)n) {
		do {
			n = write(fd, text + off, len - off);
		} while (n == -1 && errno == EINTR);
		if (n == 0)
			errno = EIO;
		if (n <= 0)
			break;
	}
	/* A guarded replacement must retain the original ownership. */
	if (off < len || (there && fchown(fd, sb.st_uid, sb.st_gid) == -1 &&
	    (before != NULL || errno != EPERM)) || fchmod(fd, mode) == -1 ||
	    fsync(fd) == -1) {
		e = errno;
		close(fd);
		(void)unlinkat(dfd, tmp, 0);
		errno = e;
		return (-1);
	}
	close(fd);
	if (keep != NULL) {
		snprintf(backup, sizeof(backup), ".%.200s.%08x.old", base,
		    arc4random());
		if (linkat(dfd, base, dfd, backup, 0) == 0) {
			int	rc;

			rc = renameat(dfd, backup, dfd, keep);
			e = errno;
			/* rename can leave both names when they share an inode. */
			(void)unlinkat(dfd, backup, 0);
			errno = e;
			if (rc == -1)
				goto fail;
		} else if (errno != ENOENT)
			goto fail;
	}
	/* A zero mode records an absent path. Publish without replacing. */
	if (before != NULL && before->st_mode == 0) {
		if (linkat(dfd, tmp, dfd, base, 0) == -1)
			goto fail;
		(void)unlinkat(dfd, tmp, 0);
		(void)fsync(dfd);
		return (0);
	}
	if (before != NULL && (fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW) !=
	    0 || !same_file_version(before, &sb))) {
		errno = ESTALE;
		goto fail;
	}
	if (renameat(dfd, tmp, dfd, base) == -1)
		goto fail;
	(void)fsync(dfd);
	return (0);
fail:
	e = errno;
	(void)unlinkat(dfd, tmp, 0);
	errno = e;
	return (-1);
}

/*
 * Put text in a file's place, there or in w's jail, as replace_at()
 * does: whole or as it was, its owner kept, mode its mode (0: the one it
 * has).  With keep, the file as it was stays beside it under that name.
 */
static int
scope_replace_version(struct work *w, const char *path, const char *text,
    size_t len, mode_t mode, const char *keep, const struct stat *before)
{
	const char	*base;
	int		 dfd, rc, e;

	/* A dry run's: the write said, nothing written. */
	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, "write", "%s%s%s, "
	    "%zu bytes", path, w->jail != NULL ? " in " : "", w->jail != NULL ?
	    w->jail : "", len)))
		return (0);
	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	rc = replace_at(dfd, base, text, len, mode, keep, before);
	e = errno;
	close(dfd);
	errno = e;
	return (rc);
}

int
scope_replace(struct work *w, const char *path, const char *text, size_t len,
    mode_t mode, const char *keep)
{

	return (scope_replace_version(w, path, text, len, mode, keep, NULL));
}

/* A checked save with an explicit mode, including a file first created. */
int
scope_replace_guarded(struct work *w, const char *path, const char *text,
    size_t len, mode_t mode, const struct stat *before)
{

	return (scope_replace_version(w, path, text, len, mode, NULL, before));
}

/* Only remove the file that was read, even if its name is replaced. */
int
scope_unlink_checked(struct work *w, const char *path, const struct stat *before)
{
	struct stat	 sb;
	const char	*base;
	int		 dfd, fd, rc, e;

	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	rc = -1;
	if (fd != -1 && fstat(fd, &sb) == 0) {
		if (!same_file_version(before, &sb))
			errno = ESTALE;
		else if (w->dry)
			rc = 0;
		else
			rc = funlinkat(dfd, base, fd, 0);
	}
	e = errno;
	if (fd != -1)
		close(fd);
	close(dfd);
	errno = e;
	return (rc);
}

/* Recheck the read version immediately before publishing the new file. */
int
scope_replace_checked(struct work *w, const char *path, const char *text,
    size_t len, const struct stat *before)
{

	return (scope_replace_guarded(w, path, text, len,
	    before->st_mode & ALLPERMS, before));
}

/*
 * The same for a file of the host's alone, by a caller with no work
 * (rcarcana.c's undo, the commits' files put back, the SAs' state).
 */
int
file_replace(const char *path, const char *text, size_t len, mode_t mode)
{
	const char	*slash;
	char		 dir[PATH_MAX];
	int		 dfd, rc, e;

	/* A bare name is the current directory's (a test's). */
	if ((slash = strrchr(path, '/')) != NULL && slash[1] == '\0') {
		errno = EINVAL;
		return (-1);
	}
	(void)snprintf(dir, sizeof(dir), "%.*s", slash == NULL ? 1 : slash ==
	    path ? 1 : (int)(slash - path), slash == NULL ? "." : path);
	if ((dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1)
		return (-1);
	rc = replace_at(dfd, slash != NULL ? slash + 1 : path, text, len, mode,
	    NULL, NULL);
	e = errno;
	close(dfd);
	errno = e;
	return (rc);
}

/* A file taken away, in the scope; 0, or -1 with errno. */
int
scope_unlink(struct work *w, const char *path)
{
	const char	*base;
	int		 dfd, rc;

	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, "remove", "%s%s%s",
	    path, w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail :
	    "")))
		return (0);
	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	rc = unlinkat(dfd, base, 0);
	close(dfd);
	return (rc);
}

/* Move a file's name in its directory, or with to NULL take it away. */
int
scope_rename(struct work *w, const char *path, const char *from,
    const char *to)
{
	const char	*base;
	int		 dfd, rc, e;

	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, to != NULL ?
	    "rename" : "remove", "%s%s%s%s%s", from, to != NULL ? " to " : "",
	    to != NULL ? to : "", w->jail != NULL ? " in " : "", w->jail != NULL ?
	    w->jail : "")))
		return (0);
	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (-1);
	rc = to != NULL ? renameat(dfd, from, dfd, to) : unlinkat(dfd, from, 0);
	e = errno;
	close(dfd);
	errno = e;
	return (rc);
}

/*
 * The helper: this program run as "arcana-agent -Q jid what name arg".
 * It attaches to the jail, asks what the daemon would have asked in
 * its own process, prints the answer and ends.
 */
int
scope_helper(int argc, char **argv)
{
	char	*out;
	int	 jid;

	if (argc < 2)
		return (2);
	jid = atoi(argv[0]);
	if (jid > 0 && jail_attach(jid) == -1) {
		fprintf(stderr, "arcana-agent: jail_attach(%d): %s\n", jid,
		    strerror(errno));
		return (1);
	}
	if (strcmp(argv[1], "probe-addresses") == 0 && argc == 2) {
		struct ifaddrs	*list, *a;
		const void	*addr;
		char		 buf[INET6_ADDRSTRLEN];
		int		 af;

		if (getifaddrs(&list) != 0)
			return (1);
		for (a = list; a != NULL; a = a->ifa_next) {
			if (a->ifa_addr == NULL)
				continue;
			af = a->ifa_addr->sa_family;
			if (af == AF_INET)
				addr = &((struct sockaddr_in *)(void *)
				    a->ifa_addr)->sin_addr;
			else if (af == AF_INET6)
				addr = &((struct sockaddr_in6 *)(void *)
				    a->ifa_addr)->sin6_addr;
			else
				continue;
			if (inet_ntop(af, addr, buf, sizeof(buf)) == NULL ||
			    puts(buf) == EOF) {
				freeifaddrs(list);
				return (1);
			}
		}
		freeifaddrs(list);
		return (fflush(stdout) == 0 ? 0 : 1);
	}
	/* The routing tables, through netlink(4). */
	if (strncmp(argv[1], "route", 5) == 0)
		return (route_helper(argc - 1, argv + 1));
	if (strncmp(argv[1], "pcb-", 4) == 0)
		return (pcb_helper(argc - 1, argv + 1));
	if (strcmp(argv[1], "carp-set") == 0 || strcmp(argv[1], "carp-get") ==
	    0 || strcmp(argv[1], "carp-address") == 0)
		return (carp_helper(argc - 1, argv + 1));
	if (strcmp(argv[1], "zfs-pipe") == 0)
		return (zfs_pipe(argc - 1, argv + 1));
	/* Of the host's alone: what outlives a request, out of the
	 * daemon's process. */
	if (jid == 0 && strcmp(argv[1], "run-wait") == 0)
		return (run_wait(argc - 1, argv + 1));
	if (strcmp(argv[0], "0") == 0 && strcmp(argv[1], "bhyve-wait") == 0)
		return (bhyve_wait(argc - 2, argv + 2));
	if (jid == 0 && strcmp(argv[1], "service-detach") == 0)
		return (service_detach(argc - 1, argv + 1));
	if (jid == 0 && strcmp(argv[1], "service-replace") == 0)
		return (service_replace(argc - 1, argv + 1));
	/* An entry of cron's run now, as its user, in the jail attached
	 * to when there is one (cron.c). */
	if (strcmp(argv[1], "cron-run") == 0)
		return (cron_run_helper(argc - 1, argv + 1));
	/* cron's next runs in a time zone of its own (cron.c). */
	if (jid == 0 && strcmp(argv[1], "cron-next") == 0)
		return (cron_next_helper(argc - 1, argv + 1));
	/* A debugger on a core, as nobody (crashes.c). */
	if (jid == 0 && strcmp(argv[1], "debug-as-nobody") == 0)
		return (debug_as_nobody(argc - 1, argv + 1));
	/* The jail's rc.d scripts, each enabled or not (services.c). */
	if (strcmp(argv[1], "rc-scripts") == 0)
		return (rc_scripts_helper(argc - 1, argv + 1));
	/* A service's processes and pidfile, the jail's (services.c). */
	if (strcmp(argv[1], "rc-stale") == 0)
		return (rc_stale_helper(jid, argc - 1, argv + 1));
	/* Whether pkg's repository answers from the jail (packages.c). */
	if (strcmp(argv[1], "repo-reach") == 0)
		return (repo_reach_helper(argc - 1, argv + 1));
	/* The jail's models served on standard input, its LNE root. */
	if (strcmp(argv[1], "lne-serve") == 0 && argc == 2)
		return (lne_serve());
	/* A raw ICMP socket of the jail's network, for the probes: in
	 * the FIB asked for (family:fib), as the jail's net.fibs has it. */
	if (strcmp(argv[1], "icmp-socket") == 0 && argc == 3) {
		char	fam[8];
		int	af, fd, fib;

		if (sscanf(argv[2], "%7[a-z0-9]:%d", fam, &fib) != 2 || fib <
		    0 || (strcmp(fam, "inet") != 0 && strcmp(fam, "inet6") !=
		    0))
			return (2);
		af = strcmp(fam, "inet6") == 0 ? AF_INET6 : AF_INET;
		if ((fd = socket(af, SOCK_RAW, af == AF_INET ? IPPROTO_ICMP :
		    IPPROTO_ICMPV6)) == -1) {
			fprintf(stderr, "socket: %s\n", strerror(errno));
			return (1);
		}
		if (setsockopt(fd, SOL_SOCKET, SO_SETFIB, &fib, sizeof(fib)) ==
		    -1) {
			fprintf(stderr, "fib %d: %s\n", fib, strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	/* A BMP station's listener, its FIB's, for gula/bmp.c. */
	if (strcmp(argv[1], "bmp-socket") == 0 && argc == 3) {
		int	fd, fib, port;

		if (sscanf(argv[2], "%d:%d", &fib, &port) != 2 || fib < 0 ||
		    port < 1 || port > 65535)
			return (2);
		if ((fd = bmp_listen(fib, port)) == -1) {
			fprintf(stderr, "bmp-socket: %s\n", strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	/* The jail's SAD and SPD's socket, for PF_KEY. */
	if (strcmp(argv[1], "pfkey-socket") == 0 && argc == 2) {
		int	fd;

		if ((fd = socket(PF_KEY, SOCK_RAW, PF_KEY_V2)) == -1) {
			fprintf(stderr, "socket: %s\n", strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	if (strcmp(argv[1], "ipsec-event-socket") == 0 && argc == 3 &&
	    jid > 0) {
		int	fd, rc;

		if ((fd = ipsec_event_socket(0, argv[2])) == -1)
			return (1);
		rc = fd_send(fd);
		close(fd);
		return (rc);
	}
	/* A unix socket of the jail's connected to: the path as the jail
	 * has it, which reaches nothing out of it. */
	if (strcmp(argv[1], "unix-socket") == 0 && argc == 3 && jid > 0) {
		struct sockaddr_un	sun;
		int			fd;

		memset(&sun, 0, sizeof(sun));
		sun.sun_family = AF_UNIX;
		if (argv[2][0] != '/' || strlcpy(sun.sun_path, argv[2],
		    sizeof(sun.sun_path)) >= sizeof(sun.sun_path))
			return (2);
		if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1 ||
		    connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) {
			fprintf(stderr, "%s: %s\n", argv[2], strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	/* The name of an interface of the jail's, by its index. */
	if (strcmp(argv[1], "if-name") == 0 && argc == 3) {
		char		name[IFNAMSIZ];
		unsigned long	index;
		char		*end;

		index = strtoul(argv[2], &end, 10);
		if (*end != '\0' || index == 0 || index > UINT_MAX)
			return (2);
		if (if_indextoname((unsigned)index, name) == NULL)
			return (1);
		printf("%s\n", name);
		return (0);
	}
	/* The jail's routing socket, where its ipfw logs there; 3 where
	 * no rule does (nothing wanted). */
	if (strcmp(argv[1], "rtsock-socket") == 0 && argc == 2 && jid > 0) {
		int	fd;

		if (rtsock_logged() != 1)
			return (3);
		if ((fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC)) == -1) {
			fprintf(stderr, "socket: %s\n", strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	if (strncmp(argv[1], "nat64lsn-", 9) == 0)
		return (nat64_helper(argc - 1, argv + 1));
	/* The jail's firewall's socket, for IP_FW3. */
	if (strcmp(argv[1], "ipfw-socket") == 0 && argc == 2) {
		int	fd;

		if ((fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)) == -1) {
			fprintf(stderr, "socket: %s\n", strerror(errno));
			return (1);
		}
		return (fd_send(fd));
	}
	/* A number of the network's, as the jail's own network has it. */
	if (strcmp(argv[1], "sysctl-int") == 0 && argc == 3 &&
	    strncmp(argv[2], "net.", 4) == 0) {
		int	v;
		size_t	len;

		len = sizeof(v);
		if (sysctlbyname(argv[2], &v, &len, NULL, 0) == -1) {
			fprintf(stderr, "%s: %s\n", argv[2], strerror(errno));
			return (1);
		}
		printf("%d\n", v);
		return (0);
	}
	if (argc != 4)
		return (2);
	if ((out = ifq_text(argv[1], strcmp(argv[2], "-") == 0 ? NULL :
	    argv[2], strcmp(argv[3], "-") == 0 ? NULL : argv[3])) == NULL)
		return (1);
	fputs(out, stdout);
	return (0);
}
