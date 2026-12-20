/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The jail system calls for the tests, preloaded (LD_PRELOAD) into the
 * agent they start: jail_get(2), jail_set(2) and jail_remove(2) of the
 * jails in the file FAKEJAIL names, one jail a line,
 *
 *	name jid vnet path [osrelease] [parameter=value ...]
 *
 * as "gw 4 new /tmp/t/jroot 16.0-CURRENT allow.chflags=0
 * host.hostname=gw.example.org ip4.addr=10.0.0.4": jails nobody made,
 * there for the agent alone.  libjail(3) is the host's, and asks these,
 * so what it says of a jail (jail_getv, jail_getid, jailparam_get) is
 * the file's: a parameter the line does not give is what a jail has of
 * nothing, 0 or empty.  A jail not in it, or no file, is not running;
 * a walk by lastjid goes through the file's, by their jids.  An update
 * of one (jailparam_set with JAIL_UPDATE, as jail -m) writes what it
 * sets on its line, a boolean as 1 or 0; jail_remove takes its line
 * out.  Without FAKEJAIL, or without the file for a walk, the kernel
 * answers: the list of every jail stays the host's.  A jail made
 * (JAIL_CREATE) is the kernel's; nothing else reaches a jail of the
 * host's while FAKEJAIL is set.
 *
 * And kqueue(2)'s EVFILT_JAIL of the file's jails, while FAKEJAIL is
 * set, as ira/jailwatch.c reads them: a watch of jail 0 for
 * NOTE_JAIL_CHILD is told each jail the file gains (NOTE_JAIL_CHILD, its
 * jid in data), and a watch of one of the file's jails (refused, ESRCH,
 * when the file has none of that jid) is told when its line goes
 * (NOTE_JAIL_REMOVE, with the watch's udata), once.  The file is read
 * again every FK_EVERY ms while kevent(2) waits for events on that
 * kqueue, the kernel's events of it given as they come; every other
 * kqueue is the kernel's alone.  A jail whose line goes and comes back
 * between two reads is not seen to.
 *
 * And if_nametoindex(3): the interfaces FAKEIFS names, separated by
 * spaces, are there when the host has none of the name, so that the
 * tests' documents may name a host's network card (vtnet0) on a host
 * whose cards are called otherwise.
 * FAKE_IPSEC_IOCTL instead isolates a single scope-helper invocation:
 * its only interface is ipsec7 and its datagram socket is /dev/null.
 *
 * And sysctl(3)'s reads of the values FAKESYSCTL names, as
 * "net.add_addr_allfibs=0 kern.hostname=lab" (separated by spaces): the
 * value given, not the host's, which may be set otherwise than the
 * kernel's default the tests' plans are made for, or name the machine
 * the tests run on.  A number is an int, or a long where the caller's
 * room or the number asks it (hw.physmem); anything else a string.
 * gethostname(3) and uname(3)'s node name answer kern.hostname's.
 * kern.msgbuf, the kernel's messages, is the file FAKEMSGBUF names
 * while it is there (a crash the kernel said, for the cores' tests).  The
 * format, description and everything else are the kernel's; a write
 * goes to the kernel.
 *
 * And time(3) stepped by the seconds in the file FAKETIME names (read
 * again a second on at most, by the monotonic clock), as a step of the
 * wall clock would: the monotonic clock is the kernel's.
 *
 * And ipfw's IP_FW3 socket option, when FAKEIPFW names a file: the raw
 * socket ipfw(8) asks with (AF_INET, SOCK_RAW, IPPROTO_RAW) is a
 * descriptor of /dev/null, and on it IP_FW_XGET answers the rules of
 * the file, one a line,
 *
 *	number set packets bytes comment ...
 *
 * as "9 30 100 8000 am 0.0 out 0 sw1/a-b": a count rule of that number
 * in that set with those counters, the rest its comment (O_NOP), the
 * file read anew at each question; IP_FW_TABLE_XSWAP writes "swap set
 * first second" and the wall clock's milliseconds at the end of
 * FAKEIPFW.log.  Any other IP_FW3 opcode is refused (EOPNOTSUPP).
 *
 * With FAKEROUTEDUMP set, netlink route dumps fail with ENOMEM.
 *
 * And, for the mapped logins' cases: getpwnam_r(3) and getpwent(3) of
 * the accounts in FAKEPASSWD's file (master.passwd(5) lines) when it is
 * there; getpeereid(3)'s uid FAKEPEERUID's; utmpx(5)'s active database
 * (setutxdb, getutxent) FAKEUTX's file of "user line pid" lines.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>

#include <net/if.h>
#include <net/if_ipsec.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <netinet6/ip_fw_nat64.h>
#include <arpa/inet.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <ifaddrs.h>
#include <libutil.h>
#include <paths.h>
#include <pthread.h>
#include <pthread_np.h>
#include <pwd.h>
#include <private/ucl/ucl.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <utmpx.h>

/* A line's fields: name, jid, vnet, path, osrelease, then key=value. */
#define	FJ_POS		5
#define	FJ_FIELDS	64
#define	FJ_LINE		(MAXPATHLEN + 4096)

/* One jail of the file: its line, split in place. */
struct fj {
	char	 line[FJ_LINE];
	char	*f[FJ_FIELDS];
	int	 n;			/* fields, FJ_POS at least */
	int	 jid;
};

typedef int	jail_iov_fn(struct iovec *, unsigned int, int);
typedef int	jail_remove_fn(int);

static char	empty[] = "";

/* The real system call's wrapper, libc's. */
static void *
real(const char *name)
{
	void	*fn;

	if ((fn = dlsym(RTLD_NEXT, name)) == NULL)
		errno = ENOSYS;
	return (fn);
}

/* A real test process, with the jail membership the fixture assigns it. */
struct kinfo_proc *
kinfo_getproc(pid_t pid)
{
	struct kinfo_proc *(*getproc)(pid_t);
	struct kinfo_proc	*kp;
	const char		*path;
	FILE			*fp;
	int			 p, jid;

	if ((getproc = (struct kinfo_proc *(*)(pid_t))real("kinfo_getproc")) ==
	    NULL || (kp = getproc(pid)) == NULL)
		return (NULL);
	path = getenv("FAKEPROCJIDS");
	if (path != NULL && (fp = fopen(path, "re")) != NULL) {
		while (fscanf(fp, "%d %d", &p, &jid) == 2)
			if (p == pid) {
				kp->ki_jid = jid;
				break;
			}
		fclose(fp);
	}
	return (kp);
}

int
modfind(const char *name)
{
	const char	*fixture;
	int		(*fn)(const char *);

	fixture = getenv("FAKENGIPFW");
	if (fixture != NULL && strcmp(name, "ng_ipfw") == 0)
		return (access(fixture, F_OK) == 0 ? 1 : -1);
	fn = (int (*)(const char *))real("modfind");
	return (fn != NULL ? fn(name) : -1);
}

/* The message the kernel gives back in errmsg, when asked for one. */
static void
iov_errmsg(struct iovec *iov, unsigned int niov, const char *msg)
{
	unsigned int	i;

	for (i = 0; i + 1 < niov; i += 2)
		if (iov[i].iov_base != NULL && strcmp(iov[i].iov_base,
		    "errmsg") == 0 && iov[i + 1].iov_base != NULL &&
		    iov[i + 1].iov_len > 0)
			strlcpy(iov[i + 1].iov_base, msg, iov[i + 1].iov_len);
}

/* A line split: false for a comment or one without name and jid. */
static bool
fj_split(struct fj *j)
{
	char	*p, *s;
	int	 n;

	if (j->line[0] == '#')
		return (false);
	j->line[strcspn(j->line, "\n")] = '\0';
	n = 0;
	p = j->line;
	while (n < FJ_FIELDS && (s = strsep(&p, " \t")) != NULL)
		if (s[0] != '\0') {
			/* No release, its parameters at once. */
			if (n == FJ_POS - 1 && strchr(s, '=') != NULL)
				j->f[n++] = empty;
			if (n < FJ_FIELDS)
				j->f[n++] = s;
		}
	if (n < 2)
		return (false);
	while (n < FJ_POS)
		j->f[n++] = empty;
	j->n = n;
	j->jid = (int)strtol(j->f[1], NULL, 10);
	return (true);
}

/*
 * Every jail of the file, in js (*nj of them, at most max); false
 * without the file.
 */
static bool
fj_read(const char *file, struct fj *js, int max, int *nj)
{
	FILE	*fp;

	*nj = 0;
	if ((fp = fopen(file, "r")) == NULL)
		return (false);
	while (*nj < max && fgets(js[*nj].line, FJ_LINE, fp) != NULL)
		if (fj_split(&js[*nj]))
			(*nj)++;
	fclose(fp);
	return (true);
}

/* The file again, from js: a new one put in its place. */
static int
fj_write(const char *file, struct fj *js, int nj)
{
	FILE	*fp;
	char	 tmp[MAXPATHLEN];
	int	 i, k;

	snprintf(tmp, sizeof(tmp), "%s.fj%d", file, (int)getpid());
	if ((fp = fopen(tmp, "w")) == NULL)
		return (-1);
	for (i = 0; i < nj; i++) {
		if (js[i].n == 0)
			continue;
		for (k = 0; k < js[i].n; k++) {
			/* An empty release written as one would not be read. */
			if (k == FJ_POS - 1 && js[i].f[k][0] == '\0') {
				if (js[i].n == FJ_POS)
					break;
				continue;
			}
			fprintf(fp, "%s%s", k == 0 ? "" : " ", js[i].f[k]);
		}
		fputc('\n', fp);
	}
	if (fclose(fp) != 0 || rename(tmp, file) != 0) {
		unlink(tmp);
		return (-1);
	}
	return (0);
}

/* The value the line gives the parameter, or NULL. */
static const char *
fj_value(const struct fj *j, const char *name)
{
	static const char	*pos[FJ_POS] = { "name", "jid", "vnet",
				    "path", "osrelease" };
	size_t			 n;
	int			 i;

	for (i = 0; i < FJ_POS; i++)
		if (strcmp(name, pos[i]) == 0)
			return (i == FJ_POS - 1 && j->f[i][0] == '\0' ? NULL :
			    j->f[i]);
	n = strlen(name);
	for (i = FJ_POS; i < j->n; i++)
		if (strncmp(j->f[i], name, n) == 0 && j->f[i][n] == '=')
			return (j->f[i] + n + 1);
	return (NULL);
}

/* A value as the kernel's integer: booleans and jailsys words too. */
static bool
fj_int(const char *s, long *v)
{
	char	*end;

	if (strcmp(s, "true") == 0 || strcmp(s, "new") == 0)
		*v = 1;
	else if (strcmp(s, "false") == 0 || strcmp(s, "disable") == 0)
		*v = 0;
	else if (strcmp(s, "inherit") == 0)
		*v = 2;
	else {
		errno = 0;
		*v = strtol(s, &end, 10);
		return (s[0] != '\0' && *end == '\0' && errno == 0);
	}
	return (true);
}

/* The addresses of ip4.addr or ip6.addr, as the kernel's array. */
static int
fj_addrs(const char *s, int af, void *buf, size_t len, size_t *need)
{
	char	 copy[1024], *p, *a;
	size_t	 el = af == AF_INET ? sizeof(struct in_addr) :
		    sizeof(struct in6_addr);

	*need = 0;
	if (s == NULL)
		return (0);
	snprintf(copy, sizeof(copy), "%s", s);
	for (p = copy; (a = strsep(&p, ",")) != NULL; ) {
		if (a[0] == '\0')
			continue;
		if (buf != NULL && *need + el <= len &&
		    inet_pton(af, a, (char *)buf + *need) != 1)
			return (-1);
		*need += el;
	}
	return (0);
}

/* One parameter of the jail into the caller's buffer, as jail_get(2). */
static int
fj_get_one(const struct fj *j, struct iovec *v, const char *name)
{
	const char	*s;
	size_t		 need;
	long		 n;
	int		 af;

	s = fj_value(j, name);
	if (strcmp(name, "dying") == 0 && s == NULL)
		s = "0";
	af = strcmp(name, "ip4.addr") == 0 ? AF_INET :
	    strcmp(name, "ip6.addr") == 0 ? AF_INET6 : 0;
	if (af != 0) {
		if (fj_addrs(s, af, v->iov_base, v->iov_len, &need) == -1)
			return (EINVAL);
		if (v->iov_base != NULL && need > v->iov_len)
			return (EINVAL);
		v->iov_len = need;
		return (0);
	}
	if (v->iov_base == NULL || v->iov_len == 0)
		return (0);
	if (s == NULL) {
		/* Not on the line: what a new jail has, nothing. */
		memset(v->iov_base, 0, v->iov_len);
		return (0);
	}
	if ((v->iov_len == sizeof(int) || v->iov_len == sizeof(long)) &&
	    fj_int(s, &n)) {
		if (v->iov_len == sizeof(int))
			*(int *)v->iov_base = (int)n;
		else
			*(long *)v->iov_base = n;
		return (0);
	}
	if (strlen(s) + 1 > v->iov_len)
		return (EINVAL);
	strcpy(v->iov_base, s);
	return (0);
}

/*
 * The key of a call, as the kernel takes it: lastjid (a walk), a jid
 * not 0, else the name.  The index of its name in iov, or -1.
 */
static int
fj_key(struct iovec *iov, unsigned int niov, long *after, int *jid,
    const char **name)
{
	unsigned int	i;
	int		ki = -1, ji = -1, ni = -1;

	*after = -1;
	*jid = 0;
	*name = NULL;
	for (i = 0; i + 1 < niov; i += 2) {
		if (iov[i].iov_base == NULL)
			continue;
		if (strcmp(iov[i].iov_base, "lastjid") == 0 &&
		    iov[i + 1].iov_len == sizeof(int) &&
		    iov[i + 1].iov_base != NULL) {
			*after = *(int *)iov[i + 1].iov_base;
			ki = (int)i;
		} else if (strcmp(iov[i].iov_base, "jid") == 0 &&
		    iov[i + 1].iov_len == sizeof(int) &&
		    iov[i + 1].iov_base != NULL &&
		    *(int *)iov[i + 1].iov_base != 0)
			ji = (int)i;
		else if (strcmp(iov[i].iov_base, "name") == 0 &&
		    iov[i + 1].iov_base != NULL && iov[i + 1].iov_len > 0)
			ni = (int)i;
	}
	if (ki >= 0)
		return (ki);
	if (ji >= 0) {
		*jid = *(int *)iov[ji + 1].iov_base;
		return (ji);
	}
	if (ni >= 0) {
		*name = iov[ni + 1].iov_base;
		return (ni);
	}
	return (-1);
}

/* The file's jail the key names; -1 if none. */
static int
fj_find(struct fj *js, int nj, long after, int jid, const char *name)
{
	int	i, best = -1;

	for (i = 0; i < nj; i++) {
		if (after >= 0) {
			if (js[i].jid > after && (best < 0 ||
			    js[i].jid < js[best].jid))
				best = i;
		} else if (jid != 0 ? js[i].jid == jid :
		    strcmp(js[i].f[0], name) == 0)
			return (i);
	}
	return (best);
}

/* The jails of the file, when FAKEJAIL names one: room for them. */
static struct fj *
fj_all(int *max)
{
	*max = 64;
	return (calloc((size_t)*max, sizeof(struct fj)));
}

int
jail_get(struct iovec *iov, unsigned int niov, int flags)
{
	jail_iov_fn	*fn;
	struct fj	*js;
	const char	*file, *name;
	char		 msg[128];
	long		 after;
	unsigned int	 i;
	int		 nj, max, k, jid, ki, e;

	if ((file = getenv("FAKEJAIL")) == NULL ||
	    (ki = fj_key(iov, niov, &after, &jid, &name)) < 0 ||
	    (flags & (JAIL_USE_DESC | JAIL_AT_DESC)) != 0) {
		if ((fn = (jail_iov_fn *)real("jail_get")) == NULL)
			return (-1);
		return (fn(iov, niov, flags));
	}
	if ((js = fj_all(&max)) == NULL)
		return (-1);
	if (!fj_read(file, js, max, &nj) && after >= 0) {
		/* No file: the host's jails, for a walk. */
		free(js);
		if ((fn = (jail_iov_fn *)real("jail_get")) == NULL)
			return (-1);
		return (fn(iov, niov, flags));
	}
	if ((k = fj_find(js, nj, after, jid, name)) < 0) {
		if (after >= 0)
			snprintf(msg, sizeof(msg), "no jail after %ld", after);
		else if (jid != 0)
			snprintf(msg, sizeof(msg), "jail %d not found", jid);
		else
			snprintf(msg, sizeof(msg), "jail \"%s\" not found",
			    name);
		iov_errmsg(iov, niov, msg);
		free(js);
		errno = ENOENT;
		return (-1);
	}
	for (i = 0; i + 1 < niov; i += 2) {
		if ((int)i == ki || iov[i].iov_base == NULL ||
		    strcmp(iov[i].iov_base, "errmsg") == 0 ||
		    strcmp(iov[i].iov_base, "lastjid") == 0)
			continue;
		if ((e = fj_get_one(&js[k], &iov[i + 1], iov[i].iov_base)) !=
		    0) {
			snprintf(msg, sizeof(msg), "%s: no room for its value",
			    (char *)iov[i].iov_base);
			iov_errmsg(iov, niov, msg);
			free(js);
			errno = e;
			return (-1);
		}
	}
	jid = js[k].jid;
	free(js);
	return (jid);
}

/* The parameter set on the line: replaced, or added at its end. */
static void
fj_put(struct fj *j, const char *name, const char *value, char *store,
    size_t len)
{
	static const char	*pos[FJ_POS] = { "name", "jid", "vnet",
				    "path", "osrelease" };
	size_t			 n;
	int			 i;

	snprintf(store, len, "%s", value);
	for (i = 0; i < FJ_POS; i++)
		if (strcmp(name, pos[i]) == 0) {
			j->f[i] = store;
			return;
		}
	snprintf(store, len, "%s=%s", name, value);
	n = strlen(name);
	for (i = FJ_POS; i < j->n; i++)
		if (strncmp(j->f[i], name, n) == 0 && j->f[i][n] == '=') {
			j->f[i] = store;
			return;
		}
	if (j->n < FJ_FIELDS)
		j->f[j->n++] = store;
}

static bool
fj_addr_list(const struct iovec *v, int af, char *text, size_t len)
{
	const unsigned char	*data = v->iov_base;
	size_t			 size, i, used;

	size = af == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr);
	if (v->iov_len % size != 0)
		return (false);
	text[0] = '\0';
	for (i = used = 0; i < v->iov_len; i += size) {
		if (i != 0) {
			if (used + 1 >= len)
				return (false);
			text[used++] = ',';
		}
		if (inet_ntop(af, data + i, text + used, len - used) == NULL)
			return (false);
		used += strlen(text + used);
	}
	return (true);
}

int
jail_set(struct iovec *iov, unsigned int niov, int flags)
{
	jail_iov_fn	*fn;
	struct fj	*js;
	const char	*file, *name, *pn, *dot;
	char		 store[FJ_FIELDS][256], pname[128], msg[128];
	long		 after;
	unsigned int	 i;
	int		 nj, max, k, jid, ki, ns, af;

	/* Not one of the file's: the kernel's, a jail made among them. */
	js = NULL;
	if ((file = getenv("FAKEJAIL")) == NULL ||
	    (ki = fj_key(iov, niov, &after, &jid, &name)) < 0 ||
	    after >= 0 || (js = fj_all(&max)) == NULL ||
	    !fj_read(file, js, max, &nj) ||
	    (k = fj_find(js, nj, -1, jid, name)) < 0) {
		if (js != NULL && file != NULL && (flags & JAIL_CREATE) == 0) {
			/* An update of a jail not there: never the host's. */
			free(js);
			snprintf(msg, sizeof(msg), "jail not found");
			iov_errmsg(iov, niov, msg);
			errno = ENOENT;
			return (-1);
		}
		free(js);
		if ((fn = (jail_iov_fn *)real("jail_set")) == NULL)
			return (-1);
		return (fn(iov, niov, flags));
	}
	if ((flags & JAIL_UPDATE) == 0 || (flags & JAIL_ATTACH) != 0) {
		free(js);
		snprintf(msg, sizeof(msg), "%s", (flags & JAIL_UPDATE) == 0 ?
		    "jail exists" : "a fake jail cannot be attached to");
		iov_errmsg(iov, niov, msg);
		errno = (flags & JAIL_UPDATE) == 0 ? EEXIST : EPERM;
		return (-1);
	}
	for (i = 0, ns = 0; i + 1 < niov && ns < FJ_FIELDS; i += 2) {
		pn = iov[i].iov_base;
		if ((int)i == ki || pn == NULL || strcmp(pn, "errmsg") == 0)
			continue;
		af = strcmp(pn, "ip4.addr") == 0 ? AF_INET :
		    strcmp(pn, "ip6.addr") == 0 ? AF_INET6 : 0;
		if (af != 0) {
			if (!fj_addr_list(&iov[i + 1], af, pname, sizeof(pname))) {
				free(js);
				errno = EINVAL;
				return (-1);
			}
			fj_put(&js[k], pn, pname, store[ns++], sizeof(store[0]));
		} else if (iov[i + 1].iov_base == NULL) {
			/* A boolean: set by its name, unset by its "no" one. */
			dot = strrchr(pn, '.');
			dot = dot == NULL ? pn : dot + 1;
			if (strncmp(dot, "no", 2) == 0) {
				snprintf(pname, sizeof(pname), "%.*s%s",
				    (int)(dot - pn), pn, dot + 2);
				fj_put(&js[k], pname, "0", store[ns++],
				    sizeof(store[0]));
			} else
				fj_put(&js[k], pn, "1", store[ns++],
				    sizeof(store[0]));
		} else if (iov[i + 1].iov_len == sizeof(int)) {
			snprintf(pname, sizeof(pname), "%d",
			    *(int *)iov[i + 1].iov_base);
			fj_put(&js[k], pn, pname, store[ns++],
			    sizeof(store[0]));
		} else
			fj_put(&js[k], pn, iov[i + 1].iov_base, store[ns++],
			    sizeof(store[0]));
	}
	if (fj_write(file, js, nj) == -1) {
		free(js);
		return (-1);
	}
	jid = js[k].jid;
	free(js);
	return (jid);
}

int
jail_remove(int jid)
{
	jail_remove_fn	*fn;
	struct fj	*js;
	const char	*file;
	int		 nj, max, k;

	if ((file = getenv("FAKEJAIL")) == NULL) {
		if ((fn = (jail_remove_fn *)real("jail_remove")) == NULL)
			return (-1);
		return (fn(jid));
	}
	if ((js = fj_all(&max)) == NULL)
		return (-1);
	if (jid <= 0 || !fj_read(file, js, max, &nj) ||
	    (k = fj_find(js, nj, -1, jid, NULL)) < 0) {
		/* Not the file's: never the host's either. */
		free(js);
		errno = EINVAL;
		return (-1);
	}
	js[k].n = 0;
	k = fj_write(file, js, nj);
	free(js);
	return (k);
}

/* ---- EVFILT_JAIL ----------------------------------------------- */

#define	FK_EVERY	200	/* ms, the file read again */
#define	FK_MAX		64

typedef int	kevent_fn(int, const struct kevent *, int, struct kevent *,
		    int, const struct timespec *);

static pthread_mutex_t	fk_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int	fk_kq = -1;	/* the kqueue watching, or -1 */
static int		fk_known[FK_MAX];	/* the file's jids, last read */
static int		fk_nknown;
static struct {
	int	 jid;
	void	*udata;
} fk_watch[FK_MAX];			/* jails watched for removal */
static int		fk_nwatch;

/* The file's jids, in jids (max at most); how many. */
static int
fk_jids(const char *file, int *jids, int max)
{
	struct fj	*js;
	int		 nj, m, i, n;

	if ((js = fj_all(&m)) == NULL)
		return (0);
	n = 0;
	if (fj_read(file, js, m, &nj))
		for (i = 0; i < nj && n < max; i++)
			jids[n++] = js[i].jid;
	free(js);
	return (n);
}

static bool
fk_in(const int *jids, int n, int jid)
{
	int	i;

	for (i = 0; i < n; i++)
		if (jids[i] == jid)
			return (true);
	return (false);
}

/* A watch asked: jail 0's for its children, or a jail's.  0, or an
 * errno. */
static int
fk_add(const char *file, int kq, const struct kevent *c)
{
	int	jids[FK_MAX], n, i;

	if ((c->flags & EV_DELETE) != 0)
		return (0);
	n = fk_jids(file, jids, FK_MAX);
	if (c->ident == 0) {
		fk_kq = kq;
		memcpy(fk_known, jids, sizeof(jids[0]) * (size_t)n);
		fk_nknown = n;
		return (0);
	}
	if (!fk_in(jids, n, (int)c->ident))
		return (ESRCH);
	for (i = 0; i < fk_nwatch; i++)
		if (fk_watch[i].jid == (int)c->ident)
			break;
	if (i == fk_nwatch) {
		if (fk_nwatch == FK_MAX)
			return (ENOMEM);
		fk_nwatch++;
	}
	fk_watch[i].jid = (int)c->ident;
	fk_watch[i].udata = c->udata;
	if (!fk_in(fk_known, fk_nknown, (int)c->ident) && fk_nknown < FK_MAX)
		fk_known[fk_nknown++] = (int)c->ident;
	return (0);
}

/* What the file says happened since it was read last: a watched jail
 * gone first, then a jail made; at most nev of them. */
static int
fk_events(const char *file, struct kevent *ev, int nev)
{
	int	jids[FK_MAX], n, i, k, out;

	n = fk_jids(file, jids, FK_MAX);
	out = 0;
	for (i = 0; i < fk_nknown && out < nev; ) {
		if (fk_in(jids, n, fk_known[i])) {
			i++;
			continue;
		}
		for (k = 0; k < fk_nwatch; k++)
			if (fk_watch[k].jid == fk_known[i])
				break;
		if (k < fk_nwatch) {
			EV_SET(&ev[out], fk_known[i], EVFILT_JAIL, 0,
			    NOTE_JAIL_REMOVE, 0, fk_watch[k].udata);
			out++;
			fk_watch[k] = fk_watch[--fk_nwatch];
		}
		fk_known[i] = fk_known[--fk_nknown];
	}
	for (i = 0; i < n && out < nev; i++) {
		if (fk_in(fk_known, fk_nknown, jids[i]) || fk_nknown == FK_MAX)
			continue;
		fk_known[fk_nknown++] = jids[i];
		EV_SET(&ev[out], 0, EVFILT_JAIL, 0, NOTE_JAIL_CHILD, jids[i],
		    NULL);
		out++;
	}
	return (out);
}

/*
 * Control only the service watcher's process-start input. The host sees
 * the test's own subprocesses start too. Keep real process/file events
 * and timers and let the fixture wait for a completed fallback pass.
 */
enum { SW_REARM = 1, SW_STARTED, SW_RECHECK, SW_HOT, SW_PIDDIR };

static atomic_int sw_kq = -1;
static _Thread_local bool sw_hot, sw_rechecked, sw_vnode, sw_dir_due;

static void
sw_mark(const char *path)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd != -1) {
		(void)write(fd, "settled\n", 8);
		close(fd);
	}
}

static bool	pause_once(const char *, const char *, const char *);

/* Witness the fixture POST after the relay has authenticated and parsed it. */
unsigned char *
ucl_object_emit(const ucl_object_t *obj, enum ucl_emitter type)
{
	unsigned char	*(*emit)(const ucl_object_t *, enum ucl_emitter);
	unsigned char	*json;

	emit = (unsigned char *(*)(const ucl_object_t *, enum ucl_emitter))
	    real("ucl_object_emit");
	if (emit == NULL)
		return (NULL);
	json = emit(obj, type);
	if (json != NULL && getenv("FAKE_HOST_NOTIF_READ") != NULL &&
	    strstr((const char *)json, "\"lab:shutdown\":\"queued\"") != NULL)
		sw_mark("host-notif-relay.serialized");
	return (json);
}

struct lws_context;
void	lws_context_destroy(struct lws_context *);

void
lws_context_destroy(struct lws_context *context)
{
	void	(*destroy)(struct lws_context *);

	destroy = (void (*)(struct lws_context *))real("lws_context_destroy");
	if (destroy == NULL)
		return;
	destroy(context);
	if (getenv("FAKE_HOST_NOTIF_READ") != NULL &&
	    access("host-notif-shutdown.armed", F_OK) == 0)
		sw_mark("host-notif-shutdown.closed");
}

/* Unavailable STAMP and slow saved notification files in the lab. */
FILE *
fopen(const char *path, const char *mode)
{
	FILE *(*fn)(const char *, const char *);
	const char *pair;

	pair = getenv("FAKE_STAMP_READ");
	if (pair != NULL && strcmp(path, pair) == 0 &&
	    access("stamp-read.refuse", F_OK) == 0) {
		sw_mark("stamp-read.refused");
		errno = EIO;
		return (NULL);
	}
	if (getenv("FAKE_HOST_NOTIF_READ") != NULL &&
	    strstr(path, "/notif/") != NULL && strcmp(mode, "r") == 0 &&
	    pause_once("host-notif-read.hold", "read.started", "read.release"))
		sw_mark("read.finished");
	fn = (FILE *(*)(const char *, const char *))real("fopen");
	return (fn != NULL ? fn(path, mode) : NULL);
}

/* A lower kernel allocation ceiling, introduced while the Agent runs. */
int
getdtablesize(void)
{
	int (*fn)(void);

	if (getenv("FAKESERVICEWATCHPRESSURE") != NULL &&
	    strcmp(getprogname(), "arcana-agent") == 0 &&
	    access("svc-watch.lower-ceiling", F_OK) == 0)
		return (48);
	fn = (int (*)(void))real("getdtablesize");
	return (fn != NULL ? fn() : -1);
}

/* Report the settled pass even when there is no descriptor left to open. */
static void
sw_fd_report(void)
{
	struct kinfo_file *files;
	struct rlimit	 limit;
	char		 line[128];
	int		 i, n, open, watched, target, len;

	if (getrlimit(RLIMIT_NOFILE, &limit) == -1 ||
	    (files = kinfo_getfile(getpid(), &n)) == NULL)
		return;
	open = watched = target = 0;
	for (i = 0; i < n; i++) {
		if (files[i].kf_fd < 0)
			continue;
		open++;
		if (strstr(files[i].kf_path, "/run/fdwatch") != NULL)
			watched++;
		if (strstr(files[i].kf_path, "/run/fdwatch64.pid") != NULL)
			target++;
	}
	free(files);
	len = snprintf(line, sizeof(line), "svc-watch open=%d limit=%ju "
	    "pidfiles=%d target=%d\n", open, (uintmax_t)limit.rlim_cur, watched,
	    target);
	if (len > 0 && (size_t)len < sizeof(line))
		(void)write(STDERR_FILENO, line, (size_t)len);
}

static bool
sw_queue(int kq, const struct kevent *changes, int n)
{

	if (getenv("FAKESERVICEWATCH") == NULL)
		return (false);
	if (n == 3 && changes[0].filter == EVFILT_USER &&
	    changes[0].ident == SW_REARM && changes[1].filter == EVFILT_USER &&
	    changes[1].ident == SW_STARTED && changes[2].filter == EVFILT_TIMER &&
	    changes[2].ident == SW_RECHECK && changes[2].data == 15000)
		atomic_store(&sw_kq, kq);
	return (atomic_load(&sw_kq) == kq);
}

static int
sw_kevent(kevent_fn *fn, int kq, const struct kevent *changes, int n,
    struct kevent *events, int nev, const struct timespec *timeout)
{
	static const struct timespec slice = { .tv_nsec = 50000000 };
	bool dir_due = false;
	bool ticks = getenv("FAKESERVICEWATCH_TICKS") != NULL;
	FILE *fp;
	long count;
	int i, rc;

	if (n == 1 && changes[0].filter == EVFILT_USER &&
	    changes[0].ident == SW_STARTED &&
	    (changes[0].fflags & NOTE_TRIGGER) != 0 &&
	    unlink("svc-watch.allow-start") == -1)
		return (0);
	if (n == 1 && changes[0].filter == EVFILT_VNODE &&
	    (changes[0].flags & EV_ADD) != 0 &&
	    access("svc-watch.refuse-vnode", F_OK) == 0) {
		sw_mark("svc-watch.vnode-refused");
		errno = ENOSPC;
		return (-1);
	}
	if (n == 1 && changes[0].filter == EVFILT_TIMER &&
	    changes[0].ident == SW_PIDDIR && (changes[0].flags & EV_ADD) != 0 &&
	    access("svc-watch.refuse-dir-timer", F_OK) == 0) {
		sw_mark("svc-watch.dir-timer-refused");
		errno = ENOSPC;
		return (-1);
	}
	if (n == 0 && nev > 0) {
		if (sw_rechecked) {
			sw_rechecked = false;
			sw_mark("svc-watch.rechecked");
		}
		if (sw_dir_due) {
			sw_vnode = sw_dir_due = false;
			if (getenv("FAKESERVICEWATCHPRESSURE") != NULL)
				sw_fd_report();
			else
				sw_mark("svc-watch.vnode-settled");
		}
	}
	/*
	 * A retry test supplies the relative timer's expiration counts.
	 * Keep all other events on the actual service watcher's kqueue.
	 */
	if (ticks && n == 3 && changes[2].filter == EVFILT_TIMER &&
	    changes[2].ident == SW_RECHECK)
		return (fn(kq, changes, n - 1, events, nev, timeout));
	if (ticks && n == 0 && nev > 0) {
		do {
			rc = fn(kq, changes, n, events, nev, &slice);
			if (rc >= 0 && rc < nev &&
			    (fp = fopen("svc-watch.ticks", "re")) != NULL) {
				if (fscanf(fp, "%ld", &count) == 1 && count > 0) {
					EV_SET(&events[rc], SW_RECHECK, EVFILT_TIMER,
					    0, 0, count, NULL);
					rc++;
				}
				fclose(fp);
				(void)unlink("svc-watch.ticks");
			}
		} while (rc == 0);
	} else
		rc = fn(kq, changes, n, events, nev, timeout);
	if (rc >= 0 && n == 1 && changes[0].filter == EVFILT_TIMER &&
	    changes[0].ident == SW_HOT) {
		if ((changes[0].flags & EV_ADD) != 0)
			sw_hot = true;
		if ((changes[0].flags & EV_DELETE) != 0 && sw_hot) {
			sw_hot = false;
			sw_mark("svc-watch.hot-drained");
		}
	}
	for (i = 0; i < rc; i++) {
		if (events[i].filter == EVFILT_TIMER && events[i].ident == SW_RECHECK)
			sw_rechecked = true;
		if (events[i].filter == EVFILT_VNODE &&
		    unlink("svc-watch.await-vnode") == 0)
			sw_vnode = true;
		if (events[i].filter == EVFILT_TIMER && events[i].ident == SW_PIDDIR)
			dir_due = true;
	}
	/* The root replacement case creates a new directory entry. */
	sw_dir_due |= dir_due && sw_vnode;
	return (rc);
}


int
kevent(int kq, const struct kevent *changelist, int nchanges,
    struct kevent *eventlist, int nevents, const struct timespec *timeout)
{
	kevent_fn		*fn;
	struct kevent		*rest;
	struct timespec		 slice, now, end;
	const char		*file;
	int			 i, n, r, e;
	bool			 jail;

	if ((fn = (kevent_fn *)real("kevent")) == NULL)
		return (-1);
	if (sw_queue(kq, changelist, nchanges))
		return (sw_kevent(fn, kq, changelist, nchanges, eventlist,
		    nevents, timeout));
	if ((file = getenv("FAKEJAIL")) == NULL)
		return (fn(kq, changelist, nchanges, eventlist, nevents,
		    timeout));
	/* A denied watch of the parent must prevent safe creation. */
	if (nchanges == 1 && changelist[0].filter == EVFILT_PROC &&
	    changelist[0].ident == (uintptr_t)getppid() &&
	    (changelist[0].fflags & NOTE_EXIT) != 0 &&
	    access("deny-parent-watch", F_OK) == 0) {
		errno = EPERM;
		return (-1);
	}
	for (jail = false, i = 0; i < nchanges; i++)
		jail |= changelist[i].filter == EVFILT_JAIL;
	if (!jail && kq != fk_kq)
		return (fn(kq, changelist, nchanges, eventlist, nevents,
		    timeout));
	if (jail) {
		/* The jail watches the file's, the others the kernel's. */
		if ((rest = calloc((size_t)nchanges, sizeof(*rest))) == NULL)
			return (-1);
		n = 0;
		e = 0;
		pthread_mutex_lock(&fk_lock);
		for (i = 0; i < nchanges; i++)
			if (changelist[i].filter != EVFILT_JAIL)
				rest[n++] = changelist[i];
			else if (e == 0)
				e = fk_add(file, kq, &changelist[i]);
		pthread_mutex_unlock(&fk_lock);
		r = n > 0 ? fn(kq, rest, n, NULL, 0, NULL) : 0;
		free(rest);
		if (e != 0) {
			errno = e;
			return (-1);
		}
		if (r == -1)
			return (-1);
	} else if (nchanges > 0 && fn(kq, changelist, nchanges, NULL, 0,
	    NULL) == -1)
		return (-1);
	if (nevents <= 0)
		return (0);
	if (timeout != NULL) {
		(void)clock_gettime(CLOCK_MONOTONIC, &end);
		end.tv_sec += timeout->tv_sec;
		end.tv_nsec += timeout->tv_nsec;
		if (end.tv_nsec >= 1000000000) {
			end.tv_sec++;
			end.tv_nsec -= 1000000000;
		}
	}
	for (;;) {
		pthread_mutex_lock(&fk_lock);
		n = fk_events(file, eventlist, nevents);
		pthread_mutex_unlock(&fk_lock);
		if (n > 0)
			return (n);
		slice.tv_sec = 0;
		slice.tv_nsec = FK_EVERY * 1000000L;
		if (timeout != NULL) {
			(void)clock_gettime(CLOCK_MONOTONIC, &now);
			if (timespeccmp(&now, &end, >=))
				return (0);
			timespecsub(&end, &now, &now);
			if (timespeccmp(&now, &slice, <))
				slice = now;
		}
		if ((r = fn(kq, NULL, 0, eventlist, nevents, &slice)) != 0)
			return (r);
	}
}

static unsigned int
fake_if_index(const char *ifname)
{
	const char	*list, *p;
	unsigned int	 idx;
	size_t		 n;

	if (ifname != NULL && (list = getenv("FAKEIFS")) != NULL) {
		n = strlen(ifname);
		for (p = list, idx = 0; *(p += strspn(p, " ")) != '\0';
		    p += strcspn(p, " ")) {
			idx++;
			if (n > 0 && strncmp(p, ifname, n) == 0 && (p[n] == ' ' ||
			    p[n] == '\0'))
				return (10000 + idx);
		}
	}
	errno = ENXIO;
	return (0);
}

/* Check the preload on an invocation without an interface query first. */
static void __attribute__((constructor))
ipsec_probe(void)
{
	const char	*mode;

	mode = getenv("FAKE_IPSEC_IOCTL");
	if (mode != NULL && strcmp(mode, "probe") == 0)
		_exit(73);
}

/* The host's interface, or one FAKEIFS names: an index past the host's. */
unsigned int
if_nametoindex(const char *ifname)
{
	static unsigned int reads;
	unsigned int	(*realf)(const char *);
	unsigned int	 idx;
	const char	*mode;

	if ((mode = getenv("FAKE_IPSEC_IOCTL")) != NULL) {
		if (strcmp(ifname, "ipsec7") != 0 ||
		    strcmp(mode, "missing") == 0) {
			errno = ENXIO;
			return (0);
		}
		return (strcmp(mode, "index") == 0 && reads++ != 0 ? 18 : 17);
	}
	if ((realf = (unsigned int (*)(const char *))dlsym(RTLD_NEXT,
	    "if_nametoindex")) != NULL && (idx = realf(ifname)) != 0)
		return (idx);
	return (fake_if_index(ifname));
}

/* The live fields kept by the console tests' stand-in for ifconfig(8). */
static bool
fake_if_value(const char *dir, const char *name, const char *field, char *buf,
    size_t len)
{
	char	path[PATH_MAX];
	FILE	*fp;
	bool	 read;

	snprintf(path, sizeof(path), "%s/%s.%s", dir, name, field);
	if ((fp = fopen(path, "re")) == NULL)
		return (false);
	read = fgets(buf, len, fp) != NULL;
	fclose(fp);
	if (read)
		buf[strcspn(buf, "\n")] = '\0';
	return (read);
}

static int ipsec_fd = -1;

/* Even an unsuccessful query may have touched its output buffer. */
static int
ipsec_ioctl(const char *mode, int fd, unsigned long request, struct ifreq *ifr)
{
	const char	*field;
	uint32_t	 reqid;

	if (fd < 0 || fd != ipsec_fd || ifr == NULL ||
	    strncmp(ifr->ifr_name, "ipsec7", IFNAMSIZ) != 0) {
		errno = ENXIO;
		return (-1);
	}
	switch (request) {
	case SIOCGIFMTU:
		field = "mtu";
		ifr->ifr_mtu = 1380;
		break;
	case SIOCGIFFIB:
		field = "fib";
		ifr->ifr_fib = strcmp(mode, "zero") == 0 ? 0 : 1;
		break;
	case SIOCGTUNFIB:
		field = "tunnelfib";
		ifr->ifr_fib = strcmp(mode, "zero") == 0 ? 0 : 2;
		break;
	case IPSECGREQID:
		field = "reqid";
		if (ifr->ifr_data == NULL) {
			errno = EFAULT;
			return (-1);
		}
		reqid = strcmp(mode, "unbound") == 0 ? 0 : 77;
		memcpy(ifr->ifr_data, &reqid, sizeof(reqid));
		break;
	default:
		errno = ENOTTY;
		return (-1);
	}
	if (strcmp(mode, field) == 0) {
		errno = EIO;
		return (-1);
	}
	return (0);
}

int
ioctl(int fd, unsigned long request, ...)
{
	typedef int ioctl_fn(int, unsigned long, ...);
	ioctl_fn	*real;
	struct ifreq	*ifr;
	const char	*dir, *mode;
	void		*arg;
	va_list		 ap;
	char		 buf[256];

	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);
	if ((mode = getenv("FAKE_IPSEC_IOCTL")) != NULL)
		return (ipsec_ioctl(mode, fd, request, arg));
	real = (ioctl_fn *)dlsym(RTLD_NEXT, "ioctl");
	if (real == NULL) {
		errno = ENOSYS;
		return (-1);
	}
	dir = getenv("FAKEIFSTATE");
	if (dir == NULL || arg == NULL || (request != SIOCGIFMTU &&
	    request != SIOCGIFFIB && request != SIOCGTUNFIB &&
	    request != SIOCGIFDESCR))
		return (real(fd, request, arg));
	ifr = arg;
	if (fake_if_index(ifr->ifr_name) == 0 && !fake_if_value(dir,
	    ifr->ifr_name, "present", buf, sizeof(buf)))
		return (real(fd, request, arg));
	switch (request) {
	case SIOCGIFMTU:
		ifr->ifr_mtu = fake_if_value(dir, ifr->ifr_name, "mtu", buf,
		    sizeof(buf)) ? atoi(buf) : 1500;
		return (0);
	case SIOCGIFFIB:
		ifr->ifr_fib = fake_if_value(dir, ifr->ifr_name, "fib", buf,
		    sizeof(buf)) ? atoi(buf) : 0;
		return (0);
	case SIOCGTUNFIB:
		if (!fake_if_value(dir, ifr->ifr_name, "tunnelfib", buf,
		    sizeof(buf))) {
			errno = ENOTTY;
			return (-1);
		}
		ifr->ifr_fib = atoi(buf);
		return (0);
	case SIOCGIFDESCR:
		if (!fake_if_value(dir, ifr->ifr_name, "description", buf,
		    sizeof(buf)))
			buf[0] = '\0';
		if (ifr->ifr_buffer.length >= strlen(buf) + 1)
			strlcpy(ifr->ifr_buffer.buffer, buf,
			    ifr->ifr_buffer.length);
		ifr->ifr_buffer.length = strlen(buf) + 1;
		return (0);
	}
	return (real(fd, request, arg));
}

typedef int	sysctl_fn(const int *, u_int, void *, size_t *, const void *,
		    size_t);
typedef int	sysctlbyname_fn(const char *, void *, size_t *, const void *,
		    size_t);

/* The value FAKESYSCTL gives name, as its text; false if none. */
static bool
fake_value(const char *name, char *buf, size_t buflen)
{
	const char	*p;
	size_t		 n, len, vl;

	if (name == NULL || (p = getenv("FAKESYSCTL")) == NULL)
		return (false);
	n = strlen(name);
	for (; *(p += strspn(p, " ")) != '\0'; p += len) {
		len = strcspn(p, " ");
		if (len > n && strncmp(p, name, n) == 0 && p[n] == '=') {
			vl = len - n - 1;
			if (vl >= buflen)
				vl = buflen - 1;
			memcpy(buf, p + n + 1, vl);
			buf[vl] = '\0';
			return (true);
		}
	}
	return (false);
}

/*
 * A read answered with text v, as the kernel answers it: a number as an
 * int, or a long where the caller's room is a long's or the number does
 * not fit an int; anything else a string with its NUL.
 */
static int
fake_read(const char *v, void *oldp, size_t *oldlenp)
{
	char		*end;
	long		 l;
	int		 i;
	size_t		 need;

	l = strtol(v, &end, 10);
	if (*v == '\0' || *end != '\0') {
		need = strlen(v) + 1;
		if (oldp != NULL) {
			if (*oldlenp < need) {
				errno = ENOMEM;
				return (-1);
			}
			memcpy(oldp, v, need);
		}
		*oldlenp = need;
		return (0);
	}
	if ((oldp != NULL && *oldlenp >= sizeof(l)) || l > INT_MAX ||
	    l < INT_MIN) {
		if (oldp != NULL) {
			if (*oldlenp < sizeof(l)) {
				errno = ENOMEM;
				return (-1);
			}
			memcpy(oldp, &l, sizeof(l));
		}
		*oldlenp = sizeof(l);
		return (0);
	}
	i = (int)l;
	if (oldp != NULL) {
		if (*oldlenp < sizeof(i)) {
			errno = ENOMEM;
			return (-1);
		}
		memcpy(oldp, &i, sizeof(i));
	}
	*oldlenp = sizeof(i);
	return (0);
}

/* The name FAKESYSCTL gives a value whose numbers are mib's. */
static bool
fake_mib(const int *mib, u_int miblen, char *val, size_t vallen)
{
	const char	*list, *p, *eq;
	char		 name[128];
	int		 oid[CTL_MAXNAME];
	size_t		 n, len;

	if ((list = getenv("FAKESYSCTL")) == NULL)
		return (false);
	for (p = list; *(p += strspn(p, " ")) != '\0'; p += len) {
		len = strcspn(p, " ");
		if ((eq = memchr(p, '=', len)) == NULL || (size_t)(eq - p) >=
		    sizeof(name))
			continue;
		memcpy(name, p, (size_t)(eq - p));
		name[eq - p] = '\0';
		n = nitems(oid);
		if (sysctlnametomib(name, oid, &n) == 0 && n == miblen &&
		    memcmp(oid, mib, n * sizeof(*oid)) == 0)
			return (fake_value(name, val, vallen));
	}
	return (false);
}

int
sysctl(const int *mib, u_int miblen, void *oldp, size_t *oldlenp,
    const void *newp, size_t newlen)
{
	static sysctl_fn	*realf;
	char			 v[256];

	/* Not the kernel's own nodes (CTL_SYSCTL): sysctlnametomib(3)
	 * asks by them. */
	if (newp == NULL && oldlenp != NULL && miblen > 0 &&
	    mib[0] != CTL_SYSCTL && fake_mib(mib, miblen, v, sizeof(v)))
		return (fake_read(v, oldp, oldlenp));
	if (realf == NULL && (realf = (sysctl_fn *)dlsym(RTLD_NEXT,
	    "sysctl")) == NULL) {
		errno = ENOSYS;
		return (-1);
	}
	return (realf(mib, miblen, oldp, oldlenp, newp, newlen));
}

/* kern.msgbuf from FAKEMSGBUF's file, as the kernel gives it: its
 * length asked first, then its bytes; false while there is no file. */
static bool
fake_msgbuf(void *oldp, size_t *oldlenp)
{
	struct stat	 sb;
	const char	*f;
	ssize_t		 n;
	int		 fd;

	if ((f = getenv("FAKEMSGBUF")) == NULL || (fd = open(f, O_RDONLY |
	    O_CLOEXEC)) == -1)
		return (false);
	if (fstat(fd, &sb) == -1) {
		close(fd);
		return (false);
	}
	if (oldp == NULL) {
		*oldlenp = (size_t)sb.st_size;
		close(fd);
		return (true);
	}
	n = read(fd, oldp, MIN(*oldlenp, (size_t)sb.st_size));
	close(fd);
	if (n < 0)
		return (false);
	*oldlenp = (size_t)n;
	return (true);
}

int
sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
    const void *newp, size_t newlen)
{
	static sysctlbyname_fn	*realf;
	char			 v[256];

	if (newp == NULL && oldlenp != NULL && fake_value(name, v, sizeof(v)))
		return (fake_read(v, oldp, oldlenp));
	if (newp == NULL && oldlenp != NULL && strcmp(name, "kern.msgbuf") ==
	    0 && fake_msgbuf(oldp, oldlenp))
		return (0);
	if (realf == NULL && (realf = (sysctlbyname_fn *)dlsym(RTLD_NEXT,
	    "sysctlbyname")) == NULL) {
		errno = ENOSYS;
		return (-1);
	}
	return (realf(name, oldp, oldlenp, newp, newlen));
}

/* The host's name, or the one FAKESYSCTL gives kern.hostname. */
int
gethostname(char *name, size_t namelen)
{
	int		(*realf)(char *, size_t);
	char		 v[256];
	size_t		 n;

	if (fake_value("kern.hostname", v, sizeof(v))) {
		n = strlen(v);
		if (n >= namelen) {
			errno = ENAMETOOLONG;
			return (-1);
		}
		memcpy(name, v, n + 1);
		return (0);
	}
	if ((realf = (int (*)(char *, size_t))dlsym(RTLD_NEXT,
	    "gethostname")) == NULL) {
		errno = ENOSYS;
		return (-1);
	}
	return (realf(name, namelen));
}

int	__xuname(int, void *);	/* libc's, behind uname(3) */

/* uname(3)'s, its node name kern.hostname's where FAKESYSCTL gives it.
 * libc's uname() is __xuname() with the struct's field length. */
int
__xuname(int namesize, void *namebuf)
{
	int		(*realf)(int, void *);
	char		 v[256];
	int		 rc;

	if ((realf = (int (*)(int, void *))dlsym(RTLD_NEXT, "__xuname")) ==
	    NULL) {
		errno = ENOSYS;
		return (-1);
	}
	if ((rc = realf(namesize, namebuf)) == 0 &&
	    fake_value("kern.hostname", v, sizeof(v)) && namesize > 0)
		/* Each field namesize bytes, the node name the second. */
		(void)strlcpy((char *)namebuf + namesize, v, (size_t)namesize);
	return (rc);
}

/* time(3), fixed or offset by a fixture's file. */
time_t
time(time_t *tp)
{
	static time_t	 step, read_at = -1;
	struct timespec	 ts, mono;
	const char	*file;
	char		 buf[32];
	FILE		*fp;
	time_t		 t;

	(void)clock_gettime(CLOCK_REALTIME, &ts);
	t = ts.tv_sec;
	if ((file = getenv("FAKETIME_FIXED")) != NULL) {
		if ((fp = fopen(file, "re")) != NULL) {
			if (fgets(buf, sizeof(buf), fp) != NULL)
				t = (time_t)strtoll(buf, NULL, 10);
			fclose(fp);
		}
	} else if ((file = getenv("FAKETIME")) != NULL) {
		(void)clock_gettime(CLOCK_MONOTONIC, &mono);
		if (read_at < 0 || mono.tv_sec != read_at) {
			read_at = mono.tv_sec;
			if ((fp = fopen(file, "re")) != NULL) {
				if (fgets(buf, sizeof(buf), fp) != NULL)
					step = (time_t)strtoll(buf, NULL, 10);
				fclose(fp);
			}
		}
		t += step;
	}
	if (tp != NULL)
		*tp = t;
	return (t);
}

ssize_t
send(int fd, const void *buf, size_t len, int flags)
{
	typedef ssize_t send_fn(int, const void *, size_t, int);
	struct sockaddr_storage addr;
	struct nlmsghdr hdr;
	send_fn *realf;
	const char *refuse;
	socklen_t addrlen = sizeof(addr);

	if (getenv("FAKEROUTEDUMP") != NULL && len >= sizeof(hdr)) {
		memcpy(&hdr, buf, sizeof(hdr));
		if (hdr.nlmsg_type == RTM_GETROUTE &&
		    (hdr.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP &&
		    getsockname(fd, (struct sockaddr *)&addr, &addrlen) == 0 &&
		    addr.ss_family == AF_NETLINK) {
			errno = ENOMEM;
			return (-1);
		}
	}
	refuse = getenv("FAKEPROBEREFUSE");
	addrlen = sizeof(addr);
	if (refuse != NULL && getpeername(fd, (struct sockaddr *)&addr,
	    &addrlen) == 0 && addr.ss_family == AF_INET) {
		const struct sockaddr_in *peer = (const void *)&addr;

		if (peer->sin_addr.s_addr == htonl(INADDR_LOOPBACK) &&
		    ntohs(peer->sin_port) == atoi(refuse)) {
			errno = ECONNREFUSED;
			return (-1);
		}
	}
	if ((realf = (send_fn *)real("send")) == NULL)
		return (-1);
	return (realf(fd, buf, len, flags));
}

/* ---- ipfw's IP_FW3, FAKEIPFW's ------------------------------------- */

#define	FW_RULES	256

typedef int	socket_fn(int, int, int);
typedef int	getsockopt_fn(int, int, int, void *, socklen_t *);
typedef int	setsockopt_fn(int, int, int, const void *, socklen_t);

static int	fw_fd = -1;	/* the raw socket stood in for */
static int	probe_fd = -1;	/* the test's echo socket */

int
socket(int domain, int type, int protocol)
{
	socket_fn	*realf;
	const char	*mode;
	int		 fd;

	if ((mode = getenv("FAKE_IPSEC_IOCTL")) != NULL) {
		if ((domain != AF_INET && domain != AF_INET6) ||
		    type != (SOCK_DGRAM | SOCK_CLOEXEC) || protocol != 0 ||
		    strcmp(mode, "socket") == 0 ||
		    (domain == AF_INET && strcmp(mode, "inet6") == 0)) {
			errno = EAFNOSUPPORT;
			return (-1);
		}
		ipsec_fd = open(_PATH_DEVNULL, O_RDWR | O_CLOEXEC);
		return (ipsec_fd);
	}
	if (getenv("FAKEIPFW") != NULL && domain == AF_INET &&
	    (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) == SOCK_RAW &&
	    protocol == IPPROTO_RAW) {
		if ((fd = open("/dev/null", O_RDWR | ((type & SOCK_CLOEXEC) !=
		    0 ? O_CLOEXEC : 0))) != -1)
			fw_fd = fd;
		return (fd);
	}
	if ((realf = (socket_fn *)real("socket")) == NULL)
		return (-1);
	if (getenv("FAKEPROBE") != NULL && domain == AF_INET &&
	    (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) == SOCK_RAW &&
	    protocol == IPPROTO_ICMP) {
		probe_fd = realf(domain, SOCK_DGRAM |
		    (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)), 0);
		return (probe_fd);
	}
	return (realf(domain, type, protocol));
}

ssize_t
sendto(int fd, const void *buf, size_t len, int flags,
    const struct sockaddr *to, socklen_t tolen)
{
	typedef ssize_t sendto_fn(int, const void *, size_t, int,
	    const struct sockaddr *, socklen_t);
	sendto_fn *realf;
	FILE *log;

	if (fd == probe_fd && getenv("FAKEPROBE") != NULL) {
		if ((log = fopen("probe.echo", "a")) == NULL)
			return (-1);
		fputs("echo\n", log);
		fclose(log);
		return ((ssize_t)len);
	}
	if ((realf = (sendto_fn *)real("sendto")) == NULL)
		return (-1);
	return (realf(fd, buf, len, flags, to, tolen));
}

/*
 * Keep libc's syslog(3), including its formatting and reconnects, but
 * send its datagrams to the Console fixture's socket.
 */
int	_connect(int, const struct sockaddr *, socklen_t);

int
_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	typedef int connect_fn(int, const struct sockaddr *, socklen_t);
	struct sockaddr_un	 sun;
	connect_fn		*realf;
	const char		*path;

	if ((realf = (connect_fn *)real("_connect")) == NULL)
		return (-1);
	path = getenv("FAKE_EVENT_SYSLOG");
	if (path == NULL || addr == NULL || len != sizeof(sun) ||
	    addr->sa_family != AF_UNIX || strncmp(
	    ((const struct sockaddr_un *)addr)->sun_path, _PATH_LOG,
	    sizeof(sun.sun_path)) != 0)
		return (realf(fd, addr, len));

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	sun.sun_len = sizeof(sun);
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path)) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	return (realf(fd, (const struct sockaddr *)&sun, sizeof(sun)));
}

/*
 * IP_FW_XGET of the file's rules: the header, the rule list's TLV, and
 * each rule's TLV with its counters (IPFW_CFG_GET_COUNTERS) and its
 * body, a comment and a count, as the kernel lays them out.
 */
static int
fw_xget(void *buf, socklen_t *lenp)
{
	ipfw_cfg_lheader	*cfg = buf;
	ipfw_obj_ctlv		*ctlv;
	ipfw_obj_tlv		*tlv;
	struct ip_fw_bcounter	*cnt;
	struct ip_fw_rule	*r;
	ipfw_insn		*cmd;
	FILE			*fp;
	char			 line[512], *cm;
	unsigned long		 num, set;
	unsigned long long	 pk, by;
	size_t			 need, at, clen, rlen;
	uint32_t		 first, last, nr;
	int			 n;

	if (*lenp < sizeof(*cfg) + sizeof(*ctlv)) {
		errno = EINVAL;
		return (-1);
	}
	first = cfg->start_rule;
	last = cfg->end_rule != 0 ? cfg->end_rule : UINT32_MAX;
	need = at = sizeof(*cfg) + sizeof(*ctlv);
	nr = 0;
	if ((fp = fopen(getenv("FAKEIPFW"), "re")) != NULL) {
		while (nr < FW_RULES && fgets(line, sizeof(line), fp) != NULL) {
			line[strcspn(line, "\n")] = '\0';
			if (sscanf(line, "%lu %lu %llu %llu %n", &num, &set, &pk,
			    &by, &n) != 4 || num < first || num > last)
				continue;
			cm = line + n;
			/* The comment, NUL-ended, in whole words of 4. */
			clen = (strlen(cm) + 1 + 3) / 4;
			rlen = roundup2(sizeof(*r) - sizeof(ipfw_insn) +
			    (1 + clen + 1) * sizeof(ipfw_insn), 8);
			need += sizeof(*tlv) + sizeof(*cnt) + rlen;
			if (need > *lenp)
				continue;
			tlv = (ipfw_obj_tlv *)(void *)((char *)buf + at);
			memset(tlv, 0, sizeof(*tlv) + sizeof(*cnt) + rlen);
			tlv->type = IPFW_TLV_RULE_ENT;
			tlv->length = (uint32_t)(sizeof(*tlv) + sizeof(*cnt) +
			    rlen);
			cnt = (struct ip_fw_bcounter *)(void *)(tlv + 1);
			cnt->size = sizeof(*cnt);
			cnt->pcnt = pk;
			cnt->bcnt = by;
			r = (struct ip_fw_rule *)(cnt + 1);
			r->rulenum = (uint32_t)num;
			r->set = (uint8_t)set;
			r->act_ofs = (uint16_t)(1 + clen);
			r->cmd_len = (uint16_t)(1 + clen + 1);
			cmd = r->cmd;
			cmd->opcode = O_NOP;
			cmd->len = (uint8_t)(1 + clen);
			memcpy(cmd + 1, cm, strlen(cm) + 1);
			cmd += 1 + clen;
			cmd->opcode = O_COUNT;
			cmd->len = 1;
			at += tlv->length;
			nr++;
		}
		fclose(fp);
	}
	cfg->size = (uint32_t)need;
	if (need > *lenp) {
		errno = ENOMEM;
		return (-1);
	}
	ctlv = (ipfw_obj_ctlv *)(cfg + 1);
	memset(ctlv, 0, sizeof(*ctlv));
	ctlv->head.type = IPFW_TLV_RULE_LIST;
	ctlv->head.length = (uint32_t)(at - sizeof(*cfg));
	ctlv->count = nr;
	cfg->set_mask = ~0u;
	*lenp = (socklen_t)at;
	return (0);
}

static int
fw_lsn(void *val, socklen_t *lenp)
{
	ipfw_obj_lheader	*h = val;
	ipfw_obj_header		*oh = val;
	ipfw_obj_data		*od;
	ipfw_nat64lsn_cfg	*c;
	ipfw_nat64lsn_stg_v1	*g;
	struct ipfw_nat64lsn_stats *stats;
	FILE			*f;
	char			 mode[20];

	if ((f = fopen(getenv("FAKEIPFW"), "re")) == NULL)
		return (-1);
	if (fscanf(f, "%19s", mode) != 1)
		mode[0] = '\0';
	fclose(f);
	if (h->opheader.opcode == IP_FW_NAT64LSN_LIST) {
		if (*lenp < sizeof(*h) + 2 * sizeof(*c))
			return (-1);
		h->count = 2;
		h->objsize = sizeof(*c);
		c = (ipfw_nat64lsn_cfg *)(h + 1);
		strlcpy(c->name, "demo", sizeof(c->name));
		c->set = 1;
		c->plen4 = 28;
		inet_pton(AF_INET, "192.0.2.0", &c->prefix4);
		c[1] = c[0];
		c[1].set = strcmp(mode, "duplicate") == 0;
		*lenp = sizeof(*h) + 2 * sizeof(*c);
	} else if (*lenp < sizeof(*oh) || oh->ntlv.set != 1 ||
	    strcmp(oh->ntlv.name, "demo") != 0)
		return (-1);
	else if (oh->opheader.opcode == IP_FW_NAT64LSN_STATS) {
		if (*lenp < sizeof(*oh) + sizeof(ipfw_obj_ctlv) + sizeof(*stats))
			return (-1);
		stats = (void *)((ipfw_obj_ctlv *)(oh + 1) + 1);
		stats->screated = strcmp(mode, "used") == 0;
	} else {
		od = (void *)(oh + 1);
		if (*lenp < sizeof(*oh) + sizeof(*od) + sizeof(*g) ||
		    od->head.type != IPFW_TLV_OBJDATA)
			return (-1);
		od->head.length = sizeof(*od) + sizeof(*g);
		g = (ipfw_nat64lsn_stg_v1 *)(od + 1);
		g->next.index = 0xff;
		g->count = strcmp(mode, "active") == 0;
		*lenp = sizeof(*oh) + od->head.length;
	}
	if (strcmp(mode, "short") == 0)
		(*lenp)--;
	return (0);
}

int
getsockopt(int s, int level, int name, void *val, socklen_t *lenp)
{
	getsockopt_fn	*realf;
	ip_fw3_opheader	*op = val;

	if (fw_fd != -1 && s == fw_fd && level == IPPROTO_IP &&
	    name == IP_FW3) {
		if (val == NULL || lenp == NULL || *lenp < sizeof(*op)) {
			errno = EINVAL;
			return (-1);
		}
		if (op->opcode == IP_FW_NAT64LSN_LIST ||
		    op->opcode == IP_FW_NAT64LSN_STATS ||
		    op->opcode == IP_FW_NAT64LSN_LIST_STATES)
			return (fw_lsn(val, lenp));
		if (op->opcode == IP_FW_XGET)
			return (fw_xget(val, lenp));
		errno = EOPNOTSUPP;
		return (-1);
	}
	if ((realf = (getsockopt_fn *)real("getsockopt")) == NULL)
		return (-1);
	return (realf(s, level, name, val, lenp));
}

int
setsockopt(int s, int level, int name, const void *val, socklen_t len)
{
	setsockopt_fn		*realf;
	const ipfw_obj_header	*oh = val;
	const ipfw_obj_ntlv	*second;
	struct timespec		 ts;
	char			 log[MAXPATHLEN];
	FILE			*fp;

	if (fw_fd != -1 && s == fw_fd && level == IPPROTO_IP &&
	    name == IP_FW3) {
		if (val == NULL || len < sizeof(oh->opheader)) {
			errno = EINVAL;
			return (-1);
		}
		if (oh->opheader.opcode != IP_FW_TABLE_XSWAP ||
		    len < sizeof(*oh) + sizeof(*second)) {
			errno = EOPNOTSUPP;
			return (-1);
		}
		second = (const ipfw_obj_ntlv *)(oh + 1);
		(void)clock_gettime(CLOCK_REALTIME, &ts);
		snprintf(log, sizeof(log), "%s.log", getenv("FAKEIPFW"));
		if ((fp = fopen(log, "ae")) != NULL) {
			fprintf(fp, "swap %u %.*s %.*s %jd\n", oh->ntlv.set,
			    (int)strnlen(oh->ntlv.name, sizeof(oh->ntlv.name)),
			    oh->ntlv.name, (int)strnlen(second->name,
			    sizeof(second->name)), second->name,
			    (intmax_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
			fclose(fp);
		}
		return (0);
	}
	if ((realf = (setsockopt_fn *)real("setsockopt")) == NULL)
		return (-1);
	return (realf(s, level, name, val, len));
}

/* ---- Accounts, peers and utmpx, for the mapped logins' cases -------- */

typedef int	getpwnam_r_fn(const char *, struct passwd *, char *, size_t,
		    struct passwd **);
typedef struct passwd *getpwent_fn(void);
typedef void	pwent_fn(void);
typedef int	getpeereid_fn(int, uid_t *, gid_t *);
typedef int	setutxdb_fn(int, const char *);
typedef struct utmpx *getutxent_fn(void);
typedef void	endutxent_fn(void);

/*
 * A master.passwd(5) line of FAKEPASSWD's file into pw, its strings in
 * buf: name:password:uid:gid:class:change:expire:gecos:home:shell.
 */
static bool
pw_line(char *line, struct passwd *pw, char *buf, size_t len)
{
	char	*f[10], *p;
	size_t	 used, k, n;
	int	 i;

	line[strcspn(line, "\n")] = '\0';
	for (i = 0; i < 10 && (p = strsep(&line, ":")) != NULL; i++)
		f[i] = p;
	if (i != 10)
		return (false);
	memset(pw, 0, sizeof(*pw));
	used = 0;
	for (k = 0; k < 10; k++) {
		n = strlen(f[k]) + 1;
		if (used + n > len)
			return (false);
		memcpy(buf + used, f[k], n);
		f[k] = buf + used;
		used += n;
	}
	pw->pw_name = f[0];
	pw->pw_passwd = f[1];
	pw->pw_uid = (uid_t)strtoul(f[2], NULL, 10);
	pw->pw_gid = (gid_t)strtoul(f[3], NULL, 10);
	pw->pw_class = f[4];
	pw->pw_change = (time_t)strtoll(f[5], NULL, 10);
	pw->pw_expire = (time_t)strtoll(f[6], NULL, 10);
	pw->pw_gecos = f[7];
	pw->pw_dir = f[8];
	pw->pw_shell = f[9];
	return (true);
}

/*
 * getpwnam_r(3): with FAKEPASSWD naming a file that is there, a name of
 * the file's is its line's; any other the system's.  So a case's
 * accounts (an expired one, one of uid 0, one whose shell is nologin)
 * are stand-ins, and no account of the host is made or changed.
 */
int
getpwnam_r(const char *name, struct passwd *pw, char *buf, size_t len,
    struct passwd **res)
{
	getpwnam_r_fn	*realf;
	const char	*file;
	char		 line[1024];
	FILE		*fp;

	if ((file = getenv("FAKEPASSWD")) != NULL && (fp = fopen(file,
	    "re")) != NULL) {
		while (fgets(line, sizeof(line), fp) != NULL)
			if (strncmp(line, name, strlen(name)) == 0 &&
			    line[strlen(name)] == ':' && pw_line(line, pw,
			    buf, len)) {
				fclose(fp);
				*res = pw;
				return (0);
			}
		fclose(fp);
	}
	if ((realf = (getpwnam_r_fn *)real("getpwnam_r")) == NULL)
		return (ENOSYS);
	return (realf(name, pw, buf, len, res));
}

static FILE	*pw_fp;

/* setpwent(3), getpwent(3), endpwent(3): FAKEPASSWD's file's lines
 * alone when it is there, else the system's. */
void
setpwent(void)
{
	pwent_fn	*realf;
	const char	*file;

	if (pw_fp != NULL)
		fclose(pw_fp);
	pw_fp = NULL;
	if ((file = getenv("FAKEPASSWD")) != NULL && (pw_fp = fopen(file,
	    "re")) != NULL)
		return;
	if ((realf = (pwent_fn *)real("setpwent")) != NULL)
		realf();
}

struct passwd *
getpwent(void)
{
	static struct passwd	 pw;
	static char		 buf[1024];
	getpwent_fn		*realf;
	char			 line[1024];

	if (pw_fp != NULL) {
		while (fgets(line, sizeof(line), pw_fp) != NULL)
			if (pw_line(line, &pw, buf, sizeof(buf)))
				return (&pw);
		return (NULL);
	}
	if ((realf = (getpwent_fn *)real("getpwent")) == NULL)
		return (NULL);
	return (realf());
}

void
endpwent(void)
{
	pwent_fn	*realf;

	if (pw_fp != NULL) {
		fclose(pw_fp);
		pw_fp = NULL;
		return;
	}
	if ((realf = (pwent_fn *)real("endpwent")) != NULL)
		realf();
}

/* getpeereid(3): the uid FAKEPEERUID says, so that the agent's own user
 * on its socket is another local account (PEER_LOCAL). */
int
getpeereid(int fd, uid_t *uid, gid_t *gid)
{
	getpeereid_fn	*realf;
	const char	*v;
	int		 rc;

	if ((realf = (getpeereid_fn *)real("getpeereid")) == NULL)
		return (-1);
	rc = realf(fd, uid, gid);
	if (rc == 0 && (v = getenv("FAKEPEERUID")) != NULL)
		*uid = (uid_t)strtoul(v, NULL, 10);
	return (rc);
}

/*
 * utmpx(5)'s active database, when FAKEUTX names a file: its lines,
 * "user line pid", each a USER_PROCESS, as a stand-in login writes
 * them (login(1) itself writes the system's, as root alone may).
 */
static FILE	*utx_fp;

int
setutxdb(int type, const char *file)
{
	setutxdb_fn	*realf;
	const char	*fake;

	if (utx_fp != NULL)
		fclose(utx_fp);
	utx_fp = NULL;
	if (type == UTXDB_ACTIVE && file == NULL && (fake =
	    getenv("FAKEUTX")) != NULL) {
		if ((utx_fp = fopen(fake, "re")) == NULL &&
		    (utx_fp = fopen(_PATH_DEVNULL, "re")) == NULL)
			return (-1);
		return (0);
	}
	if ((realf = (setutxdb_fn *)real("setutxdb")) == NULL)
		return (-1);
	return (realf(type, file));
}

struct utmpx *
getutxent(void)
{
	static struct utmpx	 u;
	getutxent_fn		*realf;
	char			 line[256], user[64], tty[64];
	long			 pid;

	if (utx_fp != NULL) {
		while (fgets(line, sizeof(line), utx_fp) != NULL)
			if (sscanf(line, "%63s %63s %ld", user, tty, &pid) ==
			    3) {
				memset(&u, 0, sizeof(u));
				u.ut_type = USER_PROCESS;
				u.ut_pid = (pid_t)pid;
				(void)strlcpy(u.ut_user, user,
				    sizeof(u.ut_user));
				(void)strlcpy(u.ut_line, tty, sizeof(u.ut_line));
				return (&u);
			}
		return (NULL);
	}
	if ((realf = (getutxent_fn *)real("getutxent")) == NULL)
		return (NULL);
	return (realf());
}

void
endutxent(void)
{
	endutxent_fn	*realf;

	if (utx_fp != NULL) {
		fclose(utx_fp);
		utx_fp = NULL;
		return;
	}
	if ((realf = (endutxent_fn *)real("endutxent")) != NULL)
		realf();
}

/* A console test holds one name's lookup until it has tried another
 * request. Answer with a documentation address, without a DNS query. */
int
getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
    struct addrinfo **result)
{
	typedef int resolver(const char *, const char *, const struct addrinfo *,
	    struct addrinfo **);
	resolver	*real;
	FILE		*fp;
	int		 i;

	real = (resolver *)dlsym(RTLD_NEXT, "getaddrinfo");
	if (real == NULL)
		return (EAI_SYSTEM);
	if (getenv("FAKE_HOST_DNS") != NULL && host != NULL && service == NULL &&
	    strcmp(host, "hold-dns.invalid") == 0) {
		if ((fp = fopen("dns.started", "we")) != NULL)
			fclose(fp);
		for (i = 0; i < 300 && access("dns.release", F_OK) == -1; i++)
			usleep(20000);
		host = "192.0.2.31";
	}
	return (real(host, service, hints, result));
}

static bool
file_is(int fd, const char *name, bool prefix)
{
	struct kinfo_file	 kf = { .kf_structsize = sizeof(kf) };
	const char		*base;

	if (fcntl(fd, F_KINFO, &kf) == -1 || (base = strrchr(kf.kf_path,
	    '/')) == NULL)
		return (false);
	base++;
	return (prefix ? strncmp(base, name, strlen(name)) == 0 :
	    strcmp(base, name) == 0);
}

static bool
pause_once(const char *hold, const char *started, const char *release)
{
	int	marker;

	if (unlink(hold) == -1)
		return (false);
	marker = open(started, O_WRONLY | O_CREAT, 0600);
	if (marker != -1)
		close(marker);
	for (int i = 0; i < 600 && access(release, F_OK) == -1; i++)
		usleep(20000);
	return (true);
}

/* Each overlapping saved-read lookup waits, and records its arrival. */
static void
pause_reads(void)
{
	int	fd;

	fd = open("read.started", O_WRONLY | O_APPEND | O_CREAT, 0600);
	if (fd != -1) {
		(void)write(fd, "\n", 1);
		close(fd);
	}
	for (int i = 0; i < 600 && access("read.release", F_OK) == -1; i++)
		usleep(20000);
}

/* Exercise the normal plugin file read after its inventory is warm. */
char *
realpath(const char *path, char *resolved)
{
	char		*(*resolve)(const char *, char *);
	const char	*dir, *ext;
	size_t		 len;
	int		 fd;

	resolve = (char *(*)(const char *, char *))real("realpath");
	if (resolve == NULL)
		return (NULL);
	if ((dir = getenv("FAKE_CPLUG_READ")) != NULL &&
	    (ext = strrchr(path, '.')) != NULL && strcmp(ext, ".css") == 0 &&
	    (len = strlen(dir)) > 0 && strncmp(path, dir, len) == 0 &&
	    path[len] == '/' && access("asset-reads.hold", F_OK) == 0) {
		fd = open("asset-reads.paths", O_WRONLY | O_APPEND | O_CREAT, 0600);
		if (fd != -1) {
			(void)dprintf(fd, "%s\n", path + len + 1);
			close(fd);
		}
		pause_reads();
	}
	return (resolve(path, resolved));
}

/* A one-shot short notification write, including in a compacted file. */
static bool
notif_append_fault(int fd, const char *marker)
{
	struct kinfo_file	 kf = { .kf_structsize = sizeof(kf) };

	if (getenv("FAKE_HOST_NOTIF_READ") == NULL ||
	    access(marker, F_OK) == -1 || fcntl(fd, F_KINFO, &kf) == -1 ||
	    strstr(kf.kf_path, "/data/notif/") == NULL ||
	    strstr(kf.kf_path, ".jsonl") == NULL)
		return (false);
	return (unlink(marker) == 0);
}

ssize_t
write(int fd, const void *buf, size_t len)
{
	ssize_t	(*emit)(int, const void *, size_t);

	emit = (ssize_t (*)(int, const void *, size_t))real("write");
	if (emit == NULL)
		return (-1);
	if (len > 8 && notif_append_fault(fd, "notif-append.short"))
		return (emit(fd, buf, 8));
	if (len == 1 && *(const char *)buf == '\n' &&
	    notif_append_fault(fd, "notif-append.separator")) {
		errno = ENOSPC;
		return (-1);
	}
	return (emit(fd, buf, len));
}

ssize_t
writev(int fd, const struct iovec *iov, int niov)
{
	struct iovec	 short_iov;
	ssize_t		(*emit)(int, const struct iovec *, int);

	emit = (ssize_t (*)(int, const struct iovec *, int))real("writev");
	if (emit == NULL)
		return (-1);
	if (niov > 0 && iov[0].iov_len > 8 &&
	    notif_append_fault(fd, "notif-append.short")) {
		short_iov = iov[0];
		short_iov.iov_len = 8;
		return (emit(fd, &short_iov, 1));
	}
	if (niov > 1 && iov[niov - 1].iov_len == 1 &&
	    *(const char *)iov[niov - 1].iov_base == '\n' &&
	    notif_append_fault(fd, "notif-append.separator"))
		return (emit(fd, iov, niov - 1));
	return (emit(fd, iov, niov));
}

static _Thread_local int plugin_save_lock = -1;

/* A plugin writer reads its state after checking the owner's accounts. */
int
stat(const char *path, struct stat *sb)
{
	const char	*base, *hold, *plugin;
	int		(*getstat)(const char *, struct stat *);

	if ((getstat = (int (*)(const char *, struct stat *))real("stat")) ==
	    NULL)
		return (-1);
	if (plugin_save_lock != -1 && (base = strrchr(path, '/')) != NULL &&
	    strcmp(base + 1, "console-plugins.json") == 0) {
		int fd = plugin_save_lock;

		plugin_save_lock = -1;
		if (file_is(fd, "console-plugins.lock", false))
			pause_once("plugin-save.hold", "plugin-save.started",
			    "plugin-save.release");
	}
	if (getenv("FAKE_SDWAN_STATE_READ") != NULL &&
	    (base = strrchr(path, '/')) != NULL &&
	    strcmp(base + 1, "sdwan-state.json") == 0)
		pause_once("state-read.hold", "state-read.started",
		    "state-read.release");
	hold = NULL;
	base = strrchr(path, '/');
	if (base != NULL && getenv("FAKE_RUN_READ") != NULL) {
		if (strcmp(base + 1, "runs.json") == 0)
			hold = "run-index.hold";
		else if (strcmp(base + 1, "77.json") == 0)
			hold = "run-trace.hold";
	}
	if (base != NULL && getenv("FAKE_TRANSFER_READ") != NULL &&
	    strcmp(base + 1, "transfers.json") == 0)
		hold = "transfer-read.hold";
	if (base != NULL && getenv("FAKE_PREFIX_LIST_READ") != NULL &&
	    strcmp(base + 1, "prefix-lists.json") == 0)
		hold = "prefix-read.hold";
	if (base != NULL && getenv("FAKE_CONFIG_DOC_READ") != NULL) {
		if (strcmp(base + 1, "feeds.json") == 0)
			hold = "feed-definitions.hold";
		else if (strcmp(base + 1, "feeds-state.json") == 0) {
			if (access("feed-overlap.hold", F_OK) == 0)
				pause_reads();
			else
				hold = "feed-state.hold";
		} else if (strcmp(base + 1, "templates.json") == 0 &&
		    access("feed-roots.count", F_OK) == 0) {
			int fd;

			fd = open("feed-roots.count", O_WRONLY | O_APPEND |
			    O_CLOEXEC);
			if (fd != -1) {
				(void)write(fd, "\n", 1);
				close(fd);
			}
		}
	}
	if (base != NULL && getenv("FAKE_CONFIG_DOC_READ") != NULL &&
	    strcmp(base + 1, "workflows.json") == 0) {
		FILE *fp;
		struct stat saved;
		uintmax_t inode;
		int fd;

		hold = "workflow-read.hold";
		if (access("workflow-read.count", F_OK) == 0) {
			fd = open("workflow-read.count", O_WRONLY | O_APPEND |
			    O_CLOEXEC);
			if (fd != -1) {
				(void)write(fd, "\n", 1);
				close(fd);
			}
		}
		if ((fp = fopen("workflow-publish.hold", "r")) != NULL) {
			if (fscanf(fp, "%ju", &inode) == 1 &&
			    getstat(path, &saved) == 0 &&
			    (uintmax_t)saved.st_ino != inode)
				hold = "workflow-publish.hold";
			fclose(fp);
		}
	}
	if (base != NULL && getenv("FAKE_CONFIG_DOC_READ") != NULL) {
		if (strcmp(base + 1, "labels.json") == 0)
			hold = "labels-read.hold";
		else if (strcmp(base + 1, "templates.json") == 0)
			hold = "templates-read.hold";
		else if (strcmp(base + 1, "settings.json") == 0) {
			char where = pthread_main_np() != 0 ? 'L' : 'W';
			int fd;

			fd = open("settings-stat.count", O_WRONLY | O_APPEND |
			    O_CLOEXEC);
			if (fd != -1) {
				(void)write(fd, &where, 1);
				close(fd);
			}
			/* Capture the old metadata before suspending the first
			 * observation. Later worker reads can be held as a group. */
			if (access("settings-read.overlap", F_OK) == 0 &&
			    where == 'W')
				pause_reads();
			if (access("settings-read.hold", F_OK) == 0) {
				int rc = getstat(path, sb);
				int saved = errno;

				if (pause_once("settings-read.hold", "read.started",
				    "read.release")) {
					fd = open("read.finished", O_WRONLY | O_CREAT,
					    0600);
					if (fd != -1)
						close(fd);
					errno = saved;
					return (rc);
				}
			}
		}
	}
	if (base != NULL && getenv("FAKE_CONFIG_DOC_READ") != NULL &&
	    strcmp(base + 1, "settings.json") == 0) {
		FILE		*fp;
		struct stat	 saved;
		uintmax_t	 inode;

		if ((fp = fopen("settings-publish.hold", "r")) != NULL) {
			if (fscanf(fp, "%ju", &inode) == 1 &&
			    getstat(path, &saved) == 0 &&
			    (uintmax_t)saved.st_ino != inode)
				hold = "settings-publish.hold";
			fclose(fp);
		}
	}
	if ((plugin = getenv("FAKE_CPLUG_READ")) != NULL) {
		if (strcmp(path, plugin) == 0) {
			struct stat seen;
			uintmax_t inode;
			FILE *fp;

			if (access("plugin-state-captured.hold", F_OK) == 0) {
				int rc = getstat(path, sb);
				int saved = errno;

				if (pause_once("plugin-state-captured.hold",
				    "read.started", "read.release")) {
					errno = saved;
					return (rc);
				}
			}
			if ((fp = fopen("plugin-state-publish.hold", "r")) != NULL) {
				if (fscanf(fp, "%ju", &inode) == 1 &&
				    getstat(path, &seen) == 0 &&
				    (uintmax_t)seen.st_ino != inode)
					hold = "plugin-state-publish.hold";
				fclose(fp);
			}
			if (access("plugin-overlap.hold", F_OK) == 0)
				pause_reads();
			else if (hold == NULL)
				hold = "plugin-read.hold";
		} else if (base != NULL && strcmp(base + 1, "transfers.json") == 0)
			pause_once("plugin-root.hold", "plugin-root.started",
			    "plugin-root.release");
	}
	if (hold != NULL && pause_once(hold, "read.started", "read.release")) {
		int fd;

		fd = open("read.finished", O_WRONLY | O_CREAT, 0600);
		if (fd != -1)
			close(fd);
	}
	return (getstat(path, sb));
}

/* A Console host call initializes its trace lock before checking access. */
int
pthread_mutex_init(pthread_mutex_t *lock, const pthread_mutexattr_t *attr)
{
	int	(*init)(pthread_mutex_t *, const pthread_mutexattr_t *);

	init = (int (*)(pthread_mutex_t *, const pthread_mutexattr_t *))
	    real("pthread_mutex_init");
	if (init == NULL)
		return (ENOSYS);
	if (getenv("FAKE_HOST_MOVE_READ") != NULL &&
	    strcmp(getprogname(), "arcana-console") == 0 &&
	    pthread_main_np() == 0)
		pause_once("move-read.hold", "move-read.started",
		    "move-read.release");
	return (init(lock, attr));
}

/* Pause the Agent's interface read for a plan with a DHCP uplink. */
int
getifaddrs(struct ifaddrs **list)
{
	int	(*addrs)(struct ifaddrs **);

	if ((addrs = (int (*)(struct ifaddrs **))real("getifaddrs")) == NULL)
		return (-1);
	if (getenv("FAKE_SDWAN_PLAN_READ") != NULL)
		pause_once("plan-read.hold", "plan-read.started",
		    "plan-read.release");
	return (addrs(list));
}

/* The Agent scans its state directory for keys during the SD-WAN read. */
DIR *
opendir(const char *path)
{
	DIR	*(*open_dir)(const char *);

	if ((open_dir = (DIR *(*)(const char *))real("opendir")) == NULL)
		return (NULL);
	if (getenv("FAKE_SDWAN_RECORD_READ") != NULL && strcmp(path, ".") == 0)
		pause_once("record-read.hold", "plan-read.started",
		    "plan-read.release");
	return (open_dir(path));
}

/* Hold the cluster setup token's temporary file open before publication. */
int
fchmod(int fd, mode_t mode)
{
	int	(*chmod_fd)(int, mode_t);

	if ((chmod_fd = (int (*)(int, mode_t))real("fchmod")) == NULL)
		return (-1);
	if (getenv("FAKE_CLUSTER_SETUP_SAVE") != NULL &&
	    access("setup-save.hold", F_OK) == 0 &&
	    file_is(fd, "setup-token.", true))
		pause_once("setup-save.hold", "setup-save.started",
		    "setup-save.release");
	return (chmod_fd(fd, mode));
}

/* Refuse the ownership change of a sparse rc.conf temporary file. */
int
fchown(int fd, uid_t owner, gid_t group)
{
	int	(*chown_fd)(int, uid_t, gid_t);

	if (getenv("FAKE_SPARSE_RC_REPLACE") != NULL &&
	    file_is(fd, ".rc.conf.", true) && unlink("refuse-sparse-chown") == 0) {
		errno = EPERM;
		return (-1);
	}
	chown_fd = (int (*)(int, uid_t, gid_t))real("fchown");
	if (chown_fd == NULL)
		return (-1);
	return (chown_fd(fd, owner, group));
}

/* Pause the fixture Agent after the rotation starts turning its keys. */
int
rename(const char *from, const char *to)
{
	int		(*rename_file)(const char *, const char *);
	const char	*base;
	size_t		 len;

	rename_file = (int (*)(const char *, const char *))real("rename");
	if (rename_file == NULL)
		return (-1);
	if (getenv("FAKE_SDWAN_REKEY_PAIR") != NULL &&
	    access("rekey-pair.hold", F_OK) == 0) {
		base = strrchr(to, '/');
		base = base != NULL ? base + 1 : to;
		len = strlen(base);
		if (strncmp(base, "sdwan-key-", sizeof("sdwan-key-") - 1) == 0 &&
		    len >= sizeof("-prev.pem") - 1 && strcmp(base + len -
		    (sizeof("-prev.pem") - 1), "-prev.pem") == 0)
			pause_once("rekey-pair.hold", "rekey-pair.started",
			    "rekey-pair.release");
	}
	return (rename_file(from, to));
}

/* A sparse rc.conf replacement may be published even if it reports EIO. */
int
renameat(int fromdir, const char *from, int todir, const char *to)
{
	int	(*rename_file)(int, const char *, int, const char *);
	int	 rc;

	rename_file = (int (*)(int, const char *, int, const char *))
	    real("renameat");
	if (rename_file == NULL)
		return (-1);
	rc = rename_file(fromdir, from, todir, to);
	if (rc == 0 && getenv("FAKE_SPARSE_RC_REPLACE") != NULL &&
	    strcmp(to, "rc.conf") == 0 && strncmp(from, ".rc.conf.", 9) == 0 &&
	    unlink("refuse-sparse-unset") == 0) {
		errno = EIO;
		return (-1);
	}
	return (rc);
}

/* Interpose state saves before the atomic rename. */
int
fsync(int fd)
{
	static struct stat	 failed;
	static int		 failed_fd = -1;
	struct stat		 st;
	const char		*fail, *leaked, *snapshot;
	int			 marker;
	int			(*sync)(int);

	if ((sync = (int (*)(int))real("fsync")) == NULL)
		return (-1);
	if (getenv("FAKE_IPSEC_OVERLAY_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
	    unlinkat(fd, "alias-during-sync", 0) == 0) {
		marker = openat(fd, "arcana.route.77.conf",
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
		if (marker == -1)
			return (-1);
		(void)write(marker, "# external\n", 11);
		close(marker);
	}
	if (getenv("FAKE_IPSEC_OVERLAY_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
	    unlinkat(fd, "reserve-during-sync", 0) == 0) {
		marker = open("swanctl/arcana-routes/77.conf",
		    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
		if (marker == -1)
			return (-1);
		(void)write(marker, "# external\n", 11);
		close(marker);
	}
	if (getenv("FAKE_IPSEC_OVERLAY_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
	    unlinkat(fd, "fail-overlay-sync", 0) == 0) {
		errno = EIO;
		return (-1);
	}
	if (getenv("FAKE_IPSEC_CLONE_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
		bool plan, receipt;

		plan = faccessat(fd, "arcana.route.77.vici", F_OK, 0) == 0;
		receipt = faccessat(fd, ".arcana.clone.77", F_OK, 0) == 0;
		if ((receipt && unlinkat(fd, plan ? "fail-clone-boot-sync" :
		    "fail-clone-create-sync", 0) == 0) ||
		    (!plan && !receipt &&
		    unlinkat(fd, "fail-clone-remove-sync", 0) == 0)) {
			errno = EIO;
			return (-1);
		}
		if (!plan && !receipt &&
		    unlinkat(fd, "replace-clone-during-sync", 0) == 0) {
			marker = openat(fd, ".arcana.clone.77",
			    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
			if (marker == -1)
				return (-1);
			(void)write(marker, "# external\n", 11);
			close(marker);
			errno = EIO;
			return (-1);
		}
	}
	if (getenv("FAKE_IPSEC_INTENT_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) {
		bool saved;

		saved = faccessat(fd, ".arcana.intent.77", F_OK, 0) == 0;
		if (unlinkat(fd, saved ? "fail-address-intent-sync" :
		    "fail-address-intent-revoke-sync", 0) == 0) {
			errno = EIO;
			return (-1);
		}
	}
	if (getenv("FAKE_IPSEC_CHECKPOINT_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
	    faccessat(fd, "fail-address-checkpoint-sync", F_OK, 0) == 0) {
		const char prefix[] = "# arcana address 2 ";
		char text[sizeof(prefix) - 1];
		ssize_t n;

		marker = openat(fd, ".arcana.address.77",
		    O_RDONLY | O_NOFOLLOW);
		if (marker != -1) {
			n = read(marker, text, sizeof(text));
			close(marker);
			if (n == (ssize_t)sizeof(text) &&
			    memcmp(text, prefix, sizeof(text)) == 0 &&
			    unlinkat(fd, "fail-address-checkpoint-sync", 0) == 0) {
				errno = EIO;
				return (-1);
			}
		}
	}
	if (getenv("FAKE_IPSEC_WATCH_SYNC") != NULL &&
	    fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
	    faccessat(fd, "ipsec-watch.conf", F_OK, 0) == 0 &&
	    unlinkat(fd, "fail-watch-directory-sync", 0) == 0) {
		errno = EIO;
		return (-1);
	}
	if (getenv("FAKE_SPARSE_RC_REPLACE") != NULL &&
	    file_is(fd, ".rc.conf.", true) &&
	    unlink("edit-sparse-during-save") == 0) {
		const char line[] = "ifconfig_edge0_alias9=\"inet 192.0.2.99/24\"\n";
		int boot;

		boot = open("edge-root/etc/rc.conf", O_WRONLY | O_APPEND);
		if (boot != -1) {
			(void)write(boot, line, sizeof(line) - 1);
			close(boot);
		}
	}
	if (getenv("FAKE_SDWAN_STATE_SAVE") != NULL &&
	    access("state-save.hold", F_OK) == 0 &&
	    file_is(fd, "sdwan-state.json.", true))
		pause_once("state-save.hold", "state-save.started",
		    "state-save.release");
	if (getenv("FAKE_SDWAN_PIN_SAVE") != NULL &&
	    access("pin-save.hold", F_OK) == 0 &&
	    file_is(fd, "sdwan-pins.json.new", false))
		pause_once("pin-save.hold", "pin-save.started", "pin-save.release");
	if (getenv("FAKE_CLUSTER_ACCOUNT_SAVE") != NULL &&
	    access("account-save.hold", F_OK) == 0 &&
	    file_is(fd, "users.json.", true))
		pause_once("account-save.hold", "account-save.started",
		    "account-save.release");
	if (getenv("FAKE_CLUSTER_LABEL_SAVE") != NULL &&
	    access("label-save.fail", F_OK) == 0 &&
	    file_is(fd, "labels.json.", true)) {
		errno = EIO;
		return (-1);
	}
	snapshot = getenv("FAKE_CLUSTER_SNAPSHOT_RELOAD");
	if (snapshot != NULL &&
	    access("snapshot-stage.hold", F_OK) == 0 &&
	    file_is(fd, snapshot, true))
		pause_once("snapshot-stage.hold", "snapshot-stage.started",
		    "snapshot-stage.release");
	if (getenv("FAKE_FEED_SAVE") != NULL && access("feed-save.fail", F_OK)
	    == 0 && file_is(fd, "save-failure.json.", true)) {
		errno = EIO;
		return (-1);
	}
	fail = leaked = NULL;
	if (getenv("FAKE_AGENT_FEED_SAVE") != NULL &&
	    file_is(fd, ".feed_drop.", true)) {
		fail = "agent-feed-save.fail";
		leaked = "agent-feed-save.leaked";
	} else if (getenv("FAKE_JAIL_CONF_SAVE") != NULL &&
	    (file_is(fd, ".jail.conf.arcana-check.", true) ||
	    file_is(fd, "..jail.conf.arcana-check.", true))) {
		fail = "jail-conf-save.fail";
		leaked = "jail-conf-save.leaked";
	}
	if (fail != NULL) {
		if (failed_fd != -1 && failed_fd != fd &&
		    fstat(failed_fd, &st) == 0 && st.st_dev == failed.st_dev &&
		    st.st_ino == failed.st_ino) {
			marker = open(leaked,
			    O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
			if (marker != -1)
				close(marker);
		}
		if (access(fail, F_OK) == 0 && fstat(fd, &failed) == 0) {
			failed_fd = fd;
			errno = EIO;
			return (-1);
		}
	}
	return (sync(fd));
}

/* Pause before taking the Console's local SD-WAN lease lock. */
int
flock(int fd, int op)
{
	int	 marker, rc;
	int	(*lock)(int, int);

	if ((lock = (int (*)(int, int))real("flock")) == NULL)
		return (-1);
	if (op == (LOCK_EX | LOCK_NB) && getenv("FAKE_SDWAN_LEASE") != NULL &&
	    access("state-lease.hold", F_OK) == 0 && file_is(fd, "sdwan.lock",
	    false))
		pause_once("state-lease.hold", "state-lease.started",
		    "state-lease.release");
	if (op == LOCK_EX && getenv("FAKE_CLUSTER_SNAPSHOT_RELOAD") != NULL &&
	    access("snapshot-host.hold", F_OK) == 0 &&
	    file_is(fd, "servers.lock", false))
		pause_once("snapshot-host.hold", "snapshot-host.started",
		    "snapshot-host.release");
	if (op == LOCK_SH && getenv("FAKE_SDWAN_NOTICE_READ") != NULL &&
	    (file_is(fd, "sdwan-sen.jsonl", false) || file_is(fd,
	    "sdwan-san.jsonl", false))) {
		marker = open("notice-read.started", O_WRONLY | O_CREAT |
		    O_CLOEXEC, 0600);
		if (marker != -1)
			close(marker);
	}
	rc = lock(fd, op);
	/* Only the writer holds this lock. Its later state stat is after
	 * it has captured the account fence. */
	if (rc == 0 && op == LOCK_EX &&
	    getenv("FAKE_CLUSTER_PLUGIN_SAVE") != NULL &&
	    access("plugin-save.hold", F_OK) == 0 &&
	    file_is(fd, "console-plugins.lock", false))
		plugin_save_lock = fd;
	return (rc);
}

/*
 * Refuse one strdup of a fixture mountpoint on the sampler's thread,
 * after getmntinfo has supplied it to the bookkeeping path.
 */
static _Thread_local const char *fail_mount_strdup;

char *
strdup(const char *word)
{
	static char *(*real)(const char *);

	if (fail_mount_strdup != NULL && strcmp(word, fail_mount_strdup) == 0) {
		fail_mount_strdup = NULL;
		fputs("fakegetmntinfo: refused storage bookkeeping strdup\n", stderr);
		errno = ENOMEM;
		return (NULL);
	}
	if (real == NULL)
		real = dlsym(RTLD_NEXT, "strdup");
	return (real(word));
}

/*
 * With FAKEMNTINFO, a file of one line: an absolute mountpoint to report
 * at 95% used, "empty" for an inventory containing only devfs, or "fail"
 * for an I/O error. An "oom " prefix refuses the sampler's first copy of
 * that mountpoint. Without FAKEMNTINFO, getmntinfo is the host's.
 */
int
getmntinfo(struct statfs **mnt, int flags)
{
	static int		(*real)(struct statfs **, int);
	static _Thread_local struct statfs fs;
	const char		*file;
	FILE			*fp;
	char			 line[MNAMELEN], *name;

	if ((file = getenv("FAKEMNTINFO")) == NULL) {
		if (real == NULL)
			real = dlsym(RTLD_NEXT, "getmntinfo");
		return (real(mnt, flags));
	}
	if ((fp = fopen(file, "r")) == NULL)
		return (0);
	if (fgets(line, sizeof(line), fp) == NULL)
		line[0] = '\0';
	fclose(fp);
	line[strcspn(line, "\n")] = '\0';
	memset(&fs, 0, sizeof(fs));
	fail_mount_strdup = NULL;
	name = strncmp(line, "oom ", 4) == 0 ? line + 4 : line;
	if (name[0] == '/') {
		strlcpy(fs.f_fstypename, "ufs", sizeof(fs.f_fstypename));
		strlcpy(fs.f_mntonname, name, sizeof(fs.f_mntonname));
		if (name != line)
			fail_mount_strdup = fs.f_mntonname;
		fs.f_flags = MNT_LOCAL;
		fs.f_blocks = 100;
		fs.f_bfree = fs.f_bavail = 5;
	} else if (strcmp(line, "empty") == 0) {
		strlcpy(fs.f_fstypename, "devfs", sizeof(fs.f_fstypename));
	} else {
		errno = EIO;
		return (0);
	}
	*mnt = &fs;
	return (1);
}
