/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * UDPspeeder's FEC relay, a plugin: speederv2 (net/udpspeeder), run by
 * Arcana's own rc script, arcana_relay (share/rc.d), under daemon(8)
 * with the words of its flags, of the host or of a jail.  The read says
 * how each relay is set and what it did: the flags (the key never), the
 * redundant packets it adds for each group size (as it logged them at
 * its start), and, given --report, the packets and bytes each way with
 * the overhead the FEC added, read from its lines in syslog (daemon -S:
 * daemon.notice, /var/log/messages).  The job writes the flags from
 * words checked one by one (rc.subr hands them to a shell), changes the
 * ratios of a running relay through its --fifo without dropping the
 * tunnel, and starts, stops and enables it.  A safe change is undone,
 * on the host or in the jail it was made in: the rc.conf variables and
 * whether it ran, put back there (ira/jobs.c).  The history's rates are
 * read from the host's log and from each running jail's, beneath its
 * root, a jail's relay told by its jail's name before its tag.
 *
 * Several relays: each a profile of arcana_relay, run as "service
 * arcana_relay <verb> <name>" under rc.subr's name arcana_relay_<name>,
 * so its variables are that name's (arcana_relay_<name>_flags, _fib,
 * _user, _svcj) and so is its syslog tag.  A job names one with
 * profile=<name>; without, it is the relay of arcana_relay_flags.  The
 * rc script also runs it alongside profiles when arcana_relay_plain is
 * set.  The port's own rc script, speederv2, runs the admin's relay
 * (speederv2_flags): read and reported here, never changed.  A relay
 * Arcana made under that script's name before (speederv2_<name>_*) is
 * moved to arcana_relay's at its next conf.
 *
 * Each relay may run in a service jail of rc.subr's own (rc.conf(5)'s
 * <name>_svcj, the jail svcj-<name>), held to the addresses of
 * <name>_svcj_ipaddrs: the ones it listens at and sends from.  A jail's
 * parameters are its own from its start, so a change of them is a stop
 * under the old and a start, not a restart in the jail.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <ucl.h>

#include "agent.h"
#include "varconf.h"

#define	SPEEDER		"speederv2"	/* the program; the port's service */
#define	RELAY		"arcana_relay"	/* Arcana's service: its relays */
#define	RELAY_PLAIN	RELAY "_plain"	/* run the unnamed one with profiles */
#define	RELAY_RC_DIR	"/usr/local/etc/rc.conf.d"
#define	TAIL_BYTES	(256 * 1024)	/* of the log, read from its end */
#define	LOG_LINES	20		/* its own, said back */
#define	SERIES_MAX	240		/* intervals of the overhead kept */
#define	FLAGS_MAX	1024
#define	KEY_MAX		64
#define	PROFILE_MAX	32
#define	JADDRS_MAX	8		/* a service jail's addresses */
#define	SVCJ_OPTIONS	"net_basic"	/* its sockets, of both families */

/* The words of speederv2_flags, read or to be written. */
struct sflags {
	const char	*role;		/* "client", "server", or NULL */
	const char	*listen;
	const char	*remote;
	const char	*fec;
	const char	*fifo;
	const char	*key;
	int		 mode, mtu, timeout, report;	/* -1: not given */
	const char	*extra;		/* the other words, as they were */
};

/* A conf's service jail: <name>_svcj and <name>_svcj_ipaddrs. */
struct sjail {
	int		 on;		/* 1, 0, or -1: kept as it is */
	const char	*ipaddrs;	/* by spaces; "" none; NULL kept */
};

struct relay_listen {
	struct in6_addr	 addr;
	int		 family, port;
};

/* The options passed on as extra words, each taking one value or none. */
static const struct {
	const char	*name;
	bool		 value;
} extras[] = {
	{ "-j", true }, { "--jitter", true }, { "-i", true },
	{ "--interval", true }, { "--random-drop", true },
	{ "--disable-obscure", true }, { "--disable-checksum", true },
	{ "-q", true }, { "--queue-len", true }, { "--decode-buf", true },
	{ "--delay-capacity", true }, { "--disable-fec", true },
	{ "--sock-buf", true }, { "--out-addr", true },
	{ "--log-level", true }, { "--log-position", false },
};

static const char *
bin(struct work *w)
{
	const char	*p;

	return ((p = tool(w, SPEEDER)) != NULL ? p : opts.speederv2_bin);
}

/*
 * Words a shell takes as they are: rc.subr expands the flags unquoted
 * (and evaluates the command it builds), so nothing else is let in.
 */
static bool
word_ok(const char *s, size_t max)
{
	size_t	n;

	if (s == NULL || (n = strlen(s)) == 0 || n > max)
		return (false);
	return (strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789._:,/[]@%+=-") == n);
}

/* host:port, [v6]:port: what -l, -r and --out-addr take. */
static bool
hostport_ok(const char *s)
{
	const char	*c;
	long		 port;
	char		*end;

	if (!word_ok(s, 80) || (c = strrchr(s, ':')) == NULL || c == s)
		return (false);
	if (s[0] == '[' && c[-1] != ']')
		return (false);
	errno = 0;
	port = strtol(c + 1, &end, 10);
	return (errno == 0 && *end == '\0' && port >= 0 && port <= 65535 &&
	    strspn(s, "0123456789abcdefABCDEF.:[]") == strlen(s));
}

/* x:y[,x:y...]: x 1 or more, y 0 or more, x + y 254 at most. */
static bool
fec_ok(const char *s)
{
	const char	*p;
	char		*end;
	long		 x, y;

	if (!word_ok(s, 400) || strspn(s, "0123456789:,") != strlen(s))
		return (false);
	for (p = s; *p != '\0'; p = *end == ',' ? end + 1 : end) {
		x = strtol(p, &end, 10);
		if (end == p || *end != ':')
			return (false);
		p = end + 1;
		y = strtol(p, &end, 10);
		if (end == p || (*end != ',' && *end != '\0') || x < 1 || y < 0 ||
		    x + y > 254)
			return (false);
		if (*end == ',' && end[1] == '\0')
			return (false);
	}
	return (true);
}

static int
num_in(const char *s, int lo, int hi)
{
	char	*end;
	long	 v;

	if (s == NULL || *s == '\0')
		return (-1);
	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || *end != '\0' || v < lo || v > hi)
		return (-1);
	return ((int)v);
}

/* Put IPv4 and IPv4-mapped IPv6 in the same address representation. */
static struct relay_listen
listen_parse(const char *s)
{
	struct relay_listen	 ep = { .family = AF_UNSPEC };
	struct in_addr		 a4;
	const char		*sep;
	char			 host[INET6_ADDRSTRLEN];
	size_t			 len;

	if (s == NULL)
		return (ep);
	sep = strrchr(s, ':');
	ep.port = num_in(sep != NULL ? sep + 1 : s, 0, 65535);
	if (sep == NULL)
		return (ep);
	len = sep - s;
	if (len >= 2 && s[0] == '[' && s[len - 1] == ']') {
		s++;
		len -= 2;
	}
	if (len == 0 || len >= sizeof(host))
		return (ep);
	memcpy(host, s, len);
	host[len] = '\0';
	if (inet_pton(AF_INET6, host, &ep.addr) == 1) {
		ep.family = AF_INET6;
		if (IN6_IS_ADDR_V4MAPPED(&ep.addr)) {
			memset(ep.addr.s6_addr, 0, 12);
			ep.family = AF_INET;
		}
	} else if (inet_aton(host, &a4) != 0) {
		memset(ep.addr.s6_addr, 0, 12);
		memcpy(&ep.addr.s6_addr[12], &a4, sizeof(a4));
		ep.family = AF_INET;
	}
	return (ep);
}

static bool
listen_overlap(const char *a, const char *b)
{
	struct relay_listen	 ea, eb;
	bool			 any_a, any_b;

	ea = listen_parse(a);
	eb = listen_parse(b);
	if (ea.port <= 0 || ea.port != eb.port)
		return (false);
	if (ea.family == AF_UNSPEC || eb.family == AF_UNSPEC)
		return (true);
	any_a = IN6_IS_ADDR_UNSPECIFIED(&ea.addr);
	any_b = IN6_IS_ADDR_UNSPECIFIED(&eb.addr);
	/* An IPv6 wildcard can also accept IPv4 via a dual-stack socket. */
	if ((ea.family == AF_INET6 && any_a) ||
	    (eb.family == AF_INET6 && any_b))
		return (true);
	return (ea.family == eb.family && (any_a || any_b ||
	    memcmp(&ea.addr, &eb.addr, sizeof(ea.addr)) == 0));
}

/* The flags' words into f; what is not understood kept in extra. */
static void
flags_parse(struct work *w, const char *flags, struct sflags *f)
{
	char		*s, *word, *last, *val;
	const char	*opt;

	memset(f, 0, sizeof(*f));
	f->mode = f->mtu = f->timeout = f->report = -1;
	f->extra = "";
	if (flags == NULL)
		return;
	s = wstrdup(w, flags);
	for (word = strtok_r(s, " \t", &last); word != NULL;
	    word = strtok_r(NULL, " \t", &last)) {
		if (strcmp(word, "-c") == 0) {
			f->role = "client";
			continue;
		}
		if (strcmp(word, "-s") == 0) {
			f->role = "server";
			continue;
		}
		if (strcmp(word, "--disable-color") == 0)
			continue;
		/* -l, -r, -f and -k take their value joined or apart. */
		opt = NULL;
		val = NULL;
		if (word[0] == '-' && strchr("lrfk", word[1]) != NULL &&
		    word[1] != '\0') {
			opt = wstrndup(w, word, 2);
			val = word[2] != '\0' ? word + 2 : NULL;
		} else if (strcmp(word, "--fec") == 0 || strcmp(word, "--key") ==
		    0 || strcmp(word, "--mode") == 0 || strcmp(word, "--mtu") == 0
		    || strcmp(word, "--timeout") == 0 || strcmp(word, "--report")
		    == 0 || strcmp(word, "--fifo") == 0)
			opt = word;
		if (opt == NULL) {
			f->extra = f->extra[0] != '\0' ? wfmt(w, "%s %s", f->extra,
			    word) : wstrdup(w, word);
			continue;
		}
		if (val == NULL)
			val = strtok_r(NULL, " \t", &last);
		if (val == NULL)
			break;
		if (strcmp(opt, "-l") == 0)
			f->listen = wstrdup(w, val);
		else if (strcmp(opt, "-r") == 0)
			f->remote = wstrdup(w, val);
		else if (strcmp(opt, "-f") == 0 || strcmp(opt, "--fec") == 0)
			f->fec = wstrdup(w, val);
		else if (strcmp(opt, "-k") == 0 || strcmp(opt, "--key") == 0)
			f->key = wstrdup(w, val);
		else if (strcmp(opt, "--mode") == 0)
			f->mode = atoi(val);
		else if (strcmp(opt, "--mtu") == 0)
			f->mtu = atoi(val);
		else if (strcmp(opt, "--timeout") == 0)
			f->timeout = atoi(val);
		else if (strcmp(opt, "--report") == 0)
			f->report = atoi(val);
		else if (strcmp(opt, "--fifo") == 0)
			f->fifo = wstrdup(w, val);
	}
}

/* The flags written back from f, in the order speederv2's help gives. */
static const char *
flags_of(struct work *w, const struct sflags *f)
{
	const char	*s;

	s = wfmt(w, "%s -l%s -r%s", strcmp(f->role, "server") == 0 ? "-s" :
	    "-c", f->listen, f->remote);
	if (f->key != NULL)
		s = wfmt(w, "%s -k %s", s, f->key);
	if (f->mode >= 0)
		s = wfmt(w, "%s --mode %d", s, f->mode);
	if (f->mtu >= 0)
		s = wfmt(w, "%s --mtu %d", s, f->mtu);
	if (f->fec != NULL)
		s = wfmt(w, "%s -f%s", s, f->fec);
	if (f->timeout >= 0)
		s = wfmt(w, "%s --timeout %d", s, f->timeout);
	if (f->report > 0)
		s = wfmt(w, "%s --report %d", s, f->report);
	if (f->fifo != NULL)
		s = wfmt(w, "%s --fifo %s", s, f->fifo);
	if (f->extra != NULL && f->extra[0] != '\0')
		s = wfmt(w, "%s %s", s, f->extra);
	return (s);
}

/* The extra words: each an option of the list, with its value. */
static const char *
extra_check(struct work *w, const char *extra)
{
	char		*s, *word, *last;
	size_t		 i;

	s = wstrdup(w, extra);
	for (word = strtok_r(s, " ", &last); word != NULL;
	    word = strtok_r(NULL, " ", &last)) {
		for (i = 0; i < nitems(extras); i++)
			if (strcmp(word, extras[i].name) == 0)
				break;
		if (i == nitems(extras))
			return (wfmt(w, "extra: %s is not an option passed on "
			    "(jitter, interval, queue-len, sock-buf, out-addr, "
			    "log-level and the like)", wvis(w, word)));
		if (extras[i].value && ((word = strtok_r(NULL, " ", &last)) ==
		    NULL || !word_ok(word, 80)))
			return (wfmt(w, "extra: %s takes one value, letters, "
			    "digits and . : , / alone", extras[i].name));
	}
	return (NULL);
}

/*
 * Each relay's variables are its rc.subr name's: arcana_relay for the
 * plain one, arcana_relay_<profile> for one of several, speederv2 for
 * the admin's.
 */
static const char *
var_of(struct work *w, const char *name, const char *what)
{

	return (wfmt(w, "%s_%s", name, what));
}

/* A profile's rc.subr name, or the plain relay's (prof NULL). */
static const char *
name_of(struct work *w, const char *prof)
{

	return (prof == NULL ? RELAY : wfmt(w, RELAY "_%s", prof));
}

static const char *
flags_dir(struct work *w)
{

	if (w->jail == NULL && opts.root != NULL)
		return (wfmt(w, "%s%s", opts.root, RELAY_RC_DIR));
	return (RELAY_RC_DIR);
}

static int
flags_file(struct work *w, const char *path, struct vc_file *file,
    const char **errp)
{
	const char	*text;
	size_t		 len;
	int		 step;

	step = step_begin(w, STEP_FILE, "read", "%s", path);
	text = scope_slurp(w, path, &len);
	if (text == NULL && errno == ENOENT) {
		text = "";
		len = 0;
	}
	if (text == NULL || vc_parse(file, VC_SH, text, len, NULL, 0) == -1) {
		/* The parser may quote file content in its diagnostics. */
		if (errp != NULL)
			*errp = wfmt(w, "%s: %s", path, strerror(errno));
		step_end(w, step, false, NULL);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* sysrc's output may contain a key, including a previous value. */
static int
legacy_flags_read(struct work *w, const char *var, const char **value,
    const char **errp)
{
	const char	*unused;
	int		 rc;

	exec_set_secret(true);
	rc = rc_read(w, var, value, &unused);
	exec_set_secret(false);
	if (rc != 0 && errp != NULL)
		*errp = wfmt(w, "could not read %s from rc.conf", var);
	return (rc);
}

static int
flags_value(struct work *w, const struct vc_file *file, const char *path,
    const char *name, const char **value, const char **errp)
{
	const struct vc_assign	*a;
	const char		*var;

	*value = NULL;
	var = var_of(w, name, "flags");
	if (!vc_settled(file, var)) {
		if (errp != NULL)
			*errp = wfmt(w, "%s: %s is not a literal assignment",
			    path, var);
		return (-1);
	}
	if ((a = vc_get(file, var)) == NULL)
		return (legacy_flags_read(w, var, value, errp));
	*value = wstrdup(w, a->value);
	return (0);
}

static int
relay_value(struct work *w, const char *name, const char *key,
    const char **value, const char **errp)
{
	struct vc_file	 file;
	const struct vc_assign *a;
	const char	*path, *var;
	int		 rc;

	*value = NULL;
	path = wfmt(w, "%s/" RELAY, flags_dir(w));
	if (flags_file(w, path, &file, errp) != 0)
		return (-1);
	var = var_of(w, name, key);
	if (strcmp(key, "flags") == 0)
		rc = flags_value(w, &file, path, name, value, errp);
	else if (!vc_settled(&file, var)) {
		if (errp != NULL)
			*errp = wfmt(w, "%s: %s is not a literal assignment",
			    path, var);
		rc = -1;
	} else if ((a = vc_get(&file, var)) != NULL) {
		*value = wstrdup(w, a->value);
		rc = 0;
	} else
		rc = rc_read(w, var, value, errp);
	vc_free(&file);
	return (rc);
}

static int
flags_read(struct work *w, const char *name, const char **value,
    const char **errp)
{

	return (relay_value(w, name, "flags", value, errp));
}

/* Writes to the ordinary rc.conf stack cannot replace this override. */
static int
relay_writable(struct work *w, const char *name, const char *key,
    const char **errp)
{
	struct vc_file file;
	const char *path, *var;
	bool ok;

	path = wfmt(w, "%s/" RELAY, flags_dir(w));
	if (flags_file(w, path, &file, errp) != 0)
		return (-1);
	var = var_of(w, name, key);
	ok = vc_settled(&file, var) && vc_get(&file, var) == NULL;
	vc_free(&file);
	if (!ok)
		*errp = wfmt(w, "%s overrides %s", path, var);
	return (ok ? 0 : -1);
}

static int
legacy_flags_unset(struct work *w, const char *var, const char **errp)
{
	int	 rc;

	exec_set_secret(true);
	rc = rc_unset(w, var);
	exec_set_secret(false);
	if (rc != 0 && errp != NULL)
		*errp = wfmt(w, "could not remove %s from rc.conf", var);
	return (rc);
}

/* Put new flags in place before removing the legacy copy. When deleting,
 * remove the legacy copy first so the old flags cannot take effect again. */
static int
flags_set(struct work *w, const char *name, const char *flags,
    const char **errp)
{
	struct vc_file	 file;
	const char	*dir, *path, *var, *old;
	char		 cwd[PATH_MAX];
	int		 rc, step;
	bool		 write;

	dir = flags_dir(w);
	if (dir[0] != '/') {
		if (getcwd(cwd, sizeof(cwd)) == NULL) {
			*errp = strerror(errno);
			return (-1);
		}
		dir = wfmt(w, "%s/%s", cwd, dir);
	}
	path = wfmt(w, "%s/" RELAY, dir);
	var = var_of(w, name, "flags");
	if (legacy_flags_read(w, var, &old, errp) != 0 ||
	    flags_file(w, path, &file, errp) != 0)
		return (-1);
	write = flags != NULL || vc_get(&file, var) != NULL;
	rc = flags != NULL ? vc_set(&file, var, flags, NULL, 0) :
	    vc_unset(&file, var, NULL, 0);
	if (rc == -1)
		*errp = wfmt(w, "%s: %s: %s", path, var, strerror(errno));
	if (rc == 0 && flags == NULL && old != NULL)
		rc = legacy_flags_unset(w, var, errp);
	if (rc == 0 && write) {
		step = step_begin(w, STEP_FILE, "write relay flags", "%s (0600)",
		    path);
		if (scope_mkdirs(w, dir) == -1 || scope_replace(w, path,
		    file.text, file.len, 0600, NULL) == -1) {
			*errp = wfmt(w, "%s: %s", path, strerror(errno));
			rc = -1;
		}
		step_end(w, step, rc == 0, rc == 0 ? NULL : "%s", *errp);
	}
	vc_free(&file);
	if (rc == 0 && flags != NULL && old != NULL)
		rc = legacy_flags_unset(w, var, errp);
	return (rc);
}

/* rc.subr's checkyesno: yes, true, on or 1, in any case. */
static bool
yes(const char *v)
{

	return (v != NULL && (strcasecmp(v, "yes") == 0 || strcasecmp(v,
	    "true") == 0 || strcasecmp(v, "on") == 0 || strcmp(v, "1") == 0));
}

static bool
same_setting(const char *a, const char *b)
{

	return (a == b || (a != NULL && b != NULL && strcmp(a, b) == 0));
}

/* Record each override before attempting to write it. */
static int
relay_setting(struct work *w, const char *name, const char *value,
    struct speeder_was *was, const char **errp)
{
	const char	*effective, *before;

	if (was != NULL) {
		if (rc_read_override(w, name, &effective, &before, errp) != 0)
			return (-1);
		if (same_setting(before, value))
			return (0);
		if (was->nsettings == nitems(was->settings)) {
			*errp = "too many relay settings to restore";
			return (-1);
		}
		was->settings[was->nsettings++] = (struct speeder_setting) {
		    .name = name, .before = before, .after = value,
		};
		was->attempted = true;
	}
	return (rc_restore_value(w, name, value, errp));
}

/*
 * svcj_ipaddrs= as rc.subr takes it: each address of the list by commas
 * an IPv4 or an IPv6 one, given by spaces; "" for none.  NULL when one
 * is not an address.
 */
static const char *
jaddrs_of(struct work *w, const char *list)
{
	unsigned char	 buf[sizeof(struct in6_addr)];
	const char	*out;
	char		*s, *p, *a;
	size_t		 n;

	if (*list == '\0')
		return ("");
	out = "";
	s = wstrdup(w, list);
	for (n = 0, p = s; (a = strsep(&p, ",")) != NULL; n++) {
		if (n == JADDRS_MAX || (inet_pton(AF_INET, a, buf) != 1 &&
		    inet_pton(AF_INET6, a, buf) != 1))
			return (NULL);
		out = wfmt(w, "%s%s%s", out, *out != '\0' ? " " : "", a);
	}
	return (out);
}

/* Whether a conf moves the relay: its service jail taken or left, or a
 * jailed one's addresses changed. */
static int
svcj_moves(struct work *w, const char *name, const struct sjail *j,
    bool *moves, const char **errp)
{
	const char	*ips, *value;
	bool		 was, now;

	*moves = false;
	if (j->on == -1 && j->ipaddrs == NULL)
		return (0);
	if (rc_read(w, var_of(w, name, "svcj"), &value, errp) != 0)
		return (-1);
	was = yes(value);
	now = j->on == -1 ? was : j->on == 1;
	*moves = was != now;
	if (!*moves && now && j->ipaddrs != NULL) {
		if (rc_read(w, var_of(w, name, "svcj_ipaddrs"), &ips, errp) != 0)
			return (-1);
		*moves = strcmp(ips != NULL ? ips : "", j->ipaddrs) != 0;
	}
	return (0);
}

/*
 * The relay's service jail written: on, with the admin's options or
 * else its sockets of both families; off, its variables unset; its
 * addresses when given.
 */
static int
svcj_set(struct work *w, const char *name, const struct sjail *j,
    struct speeder_was *was, const char **errp)
{
	const char	*v;

	if (j->on == 0) {
		if (relay_setting(w, var_of(w, name, "svcj"), NULL, was,
		    errp) != 0 || relay_setting(w, var_of(w, name,
		    "svcj_options"), NULL, was, errp) != 0)
			return (-1);
		return (relay_setting(w, var_of(w, name, "svcj_ipaddrs"),
		    NULL, was, errp));
	}
	if (j->on == 1) {
		if (relay_setting(w, var_of(w, name, "svcj"), "YES", was,
		    errp) != 0 ||
		    rc_read(w, var_of(w, name, "svcj_options"), &v, errp) != 0)
			return (-1);
		if ((v == NULL || *v == '\0') && relay_setting(w, var_of(w,
		    name, "svcj_options"), SVCJ_OPTIONS, was, errp) != 0)
			return (-1);
	}
	if (j->ipaddrs == NULL)
		return (0);
	return (relay_setting(w, var_of(w, name, "svcj_ipaddrs"),
	    *j->ipaddrs == '\0' ? NULL : j->ipaddrs, was, errp));
}

/* A profile's name: letters, digits and _, as the rc script takes. */
static bool
profile_ok(const char *s)
{
	size_t	i;

	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_')
			return (false);
	return (i > 0 && i <= PROFILE_MAX);
}

static bool
listed(const char **v, size_t n, const char *prof)
{
	size_t	i;

	for (i = 0; i < n; i++)
		if (strcmp(v[i], prof) == 0)
			return (true);
	return (false);
}

/* <svc>_profiles, its names one by one. A safe group needs the full list. */
static const char **
profiles_split(struct work *w, const char *value, size_t *np, bool strict)
{
	const char	**v;
	char		 *list, *p, *word;
	size_t		  n;

	*np = 0;
	if (value == NULL)
		return (NULL);
	list = wstrdup(w, value);
	v = wcalloc(w, strlen(list) / 2 + 2, sizeof(*v));
	for (n = 0, p = list; (word = strsep(&p, " \t")) != NULL; ) {
		if (*word == '\0')
			continue;
		if (!profile_ok(word)) {
			if (strict)
				return (NULL);
			continue;
		}
		if (!strict || !listed(v, n, word))
			v[n++] = word;
	}
	*np = n;
	return (v);
}

static const char **
profiles_get(struct work *w, const char *svc, const char **listp,
    size_t *np)
{

	*listp = rc_get(w, var_of(w, svc, "profiles"));
	return (profiles_split(w, *listp, np, false));
}

/* <svc>_profiles written with prof added (add) or taken out. */
static int
profiles_put(struct work *w, const char *svc, const char *prof, bool add,
    struct speeder_was *was, const char **errp)
{
	const char	**v, *list, *out, *key;
	size_t		  n, i;

	key = var_of(w, svc, "profiles");
	if (rc_read(w, key, &list, errp) != 0)
		return (-1);
	v = profiles_split(w, list, &n, false);
	if (add == listed(v, n, prof))
		return (0);
	out = "";
	for (i = 0; i < n; i++)
		if (strcmp(v[i], prof) != 0)
			out = wfmt(w, "%s%s%s", out, *out != '\0' ? " " : "", v[i]);
	if (add)
		out = wfmt(w, "%s%s%s", out, *out != '\0' ? " " : "", prof);
	return (relay_setting(w, key, *out == '\0' ? NULL : out, was, errp));
}

/*
 * Is the port's own rc script, speederv2, in the scope's rc.d
 * directories?  Then the admin's relay is reported.  Whether its text
 * names speederv2_profiles (a script of the admin's own that ran
 * several) says how a relay made under it before is stopped.
 */
static bool
port_script(struct work *w, bool *profiles)
{
	char	*dirs, *p, *d, *text;
	bool	 there;

	there = false;
	*profiles = false;
	dirs = wstrdup(w, opts.rc_dirs);
	for (p = dirs; !there && (d = strsep(&p, ":")) != NULL; )
		if (*d != '\0' && (text = scope_slurp(w, wfmt(w, "%s/" SPEEDER,
		    d), NULL)) != NULL) {
			there = true;
			*profiles = strstr(text, SPEEDER "_profiles") != NULL;
		}
	return (there);
}

/*
 * A service told in the scope: "service <svc> one<verb> [<profile>]".
 * Select the unnamed Arcana relay explicitly because the rc script
 * can also act on the entire service.  0, or -1 with why when asked.
 */
static int
service_told(struct work *w, const char *svc, const char *prof,
    const char *verb, bool *running, const char **errp)
{
	struct execres	 res;
	char		*argv[5];
	int		 n, rc;

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.service_bin;
	argv[n++] = (char *)(uintptr_t)svc;
	argv[n++] = wfmt(w, "one%s", verb);
	if (prof != NULL)
		argv[n++] = (char *)(uintptr_t)prof;
	else if (strcmp(svc, RELAY) == 0)
		argv[n++] = (char *)(uintptr_t)"--plain";
	argv[n] = NULL;
	if (running != NULL) {
		rc = run_read(w, scope_jexec(w, argv), &res);
		*running = rc == 0;
		/* rc.subr reports a stopped daemon without stderr. */
		if (rc == 1 && res.errlen == 0)
			return (0);
	} else
		rc = run_exec(w, scope_jexec(w, argv), &res);
	if (rc == 0)
		return (0);
	if (errp != NULL) {
		*errp = wtext(w, exec_error(w, &res, wfmt(w, "service %s "
		    "one%s%s%s", svc, verb, prof != NULL ? " " : "", prof !=
		    NULL ? prof : "")));
	}
	return (-1);
}

/* One of Arcana's relays: the plain one (prof NULL) or a profile. */
static int
relay_told(struct work *w, const char *prof, const char *verb,
    const char **errp)
{

	return (service_told(w, RELAY, prof, verb, NULL, errp));
}

static bool
relay_running(struct work *w, const char *prof)
{

	return (relay_told(w, prof, "status", NULL) == 0);
}

static bool
enabled_of(struct work *w)
{

	return (yes(rc_get(w, RELAY "_enable")));
}

static bool
plain_alongside(struct work *w)
{
	const char *value;

	return (relay_value(w, RELAY, "plain", &value, NULL) == 0 && yes(value));
}

/* ---- The read --------------------------------------------------- */

/* The last bytes of the log, in the scope, from a line's start. */
static char *
log_tail(struct work *w, const char *path)
{
	const char	*base;
	struct stat	 st;
	char		*buf, *p;
	off_t		 from;
	ssize_t		 n;
	int		 dfd, fd;

	if ((dfd = scope_open_dir(w, path, &base)) == -1)
		return (NULL);
	fd = openat(dfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	close(dfd);
	if (fd == -1)
		return (NULL);
	if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) || (buf = wmalloc(w,
	    TAIL_BYTES + 1)) == NULL) {
		close(fd);
		return (NULL);
	}
	from = st.st_size > TAIL_BYTES ? st.st_size - TAIL_BYTES : 0;
	n = pread(fd, buf, TAIL_BYTES, from);
	close(fd);
	if (n < 0)
		return (NULL);
	buf[n] = '\0';
	p = buf;
	if (from > 0 && strchr(buf, '\n') != NULL)
		p = strchr(buf, '\n') + 1;
	return (p);
}

/* A line of the relay's: syslog's tag is the service's, " tag[". */
static bool
ours(const char *line, const char *tag)
{
	const char	*t;

	return ((t = strstr(line, tag)) != NULL && strchr(t, ':') != NULL);
}

/* The relay's own time at a line's start, [YYYY-mm-dd HH:MM:SS]. */
static time_t
line_time(const char *line)
{
	struct tm	 tm;
	const char	*p;

	if ((p = strstr(line, "]: [")) == NULL)
		return (-1);
	memset(&tm, 0, sizeof(tm));
	if (strptime(p + 4, "%Y-%m-%d %H:%M:%S", &tm) == NULL)
		return (-1);
	tm.tm_isdst = -1;
	return (mktime(&tm));
}

/* One way's counters: packets and bytes taken in plain and with FEC. */
struct way {
	unsigned long long	 opkt, obyte, fpkt, fbyte;
};

/* The four numbers that follow at, in order; false when not four. */
static bool
four(const char *at, struct way *wy)
{
	unsigned long long	 v[4];
	const char		*p;
	char			*end;
	int			 n;

	for (p = at, n = 0; n < 4 && *p != '\0'; ) {
		if (!isdigit((unsigned char)*p)) {
			p++;
			continue;
		}
		v[n++] = strtoull(p, &end, 10);
		p = end;
	}
	if (n < 4)
		return (false);
	wy->opkt = v[0];
	wy->obyte = v[1];
	wy->fpkt = v[2];
	wy->fbyte = v[3];
	return (true);
}

/* A report line, client's or server's: each way's counters. */
static bool
report_of(const char *line, struct way *up, struct way *down)
{
	const char	*a, *b;

	if (strstr(line, "[report]") == NULL || (a = strstr(line,
	    "client-->server:")) == NULL || (b = strstr(line,
	    "server-->client:")) == NULL)
		return (false);
	return (four(a + 16, up) && four(b + 16, down));
}

/* The FEC's overhead, per cent of the plain bytes, to a hundredth;
 * below -100 with none. */
static double
overhead(unsigned long long plain, unsigned long long fec)
{
	double	v;

	if (plain == 0)
		return (-1000);
	v = ((double)fec / (double)plain - 1) * 10000;
	return ((double)(long long)(v + (v >= 0 ? 0.5 : -0.5)) / 100);
}

static ucl_object_t *
way_json(const struct way *wy, const struct way *was, double secs)
{
	ucl_object_t	*o;
	double		 oh;

	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_fromint((int64_t)wy->opkt),
	    "plain_packets", 0, false);
	ucl_object_insert_key(o, ucl_object_fromint((int64_t)wy->obyte),
	    "plain_bytes", 0, false);
	ucl_object_insert_key(o, ucl_object_fromint((int64_t)wy->fpkt),
	    "fec_packets", 0, false);
	ucl_object_insert_key(o, ucl_object_fromint((int64_t)wy->fbyte),
	    "fec_bytes", 0, false);
	if ((oh = overhead(wy->obyte, wy->fbyte)) >= -100)
		ucl_object_insert_key(o, ucl_object_fromdouble(oh), "overhead",
		    0, false);
	/* The last interval, when the counters only grew in it. */
	if (was != NULL && secs > 0 && wy->obyte >= was->obyte && wy->fbyte >=
	    was->fbyte && wy->opkt >= was->opkt) {
		if ((oh = overhead(wy->obyte - was->obyte, wy->fbyte -
		    was->fbyte)) >= -100)
			ucl_object_insert_key(o, ucl_object_fromdouble(oh),
			    "overhead_now", 0, false);
		ucl_object_insert_key(o, ucl_object_fromdouble((double)(wy->obyte -
		    was->obyte) / secs), "plain_rate", 0, false);
		ucl_object_insert_key(o, ucl_object_fromdouble((double)(wy->fbyte -
		    was->fbyte) / secs), "fec_rate", 0, false);
	}
	return (o);
}

/* fec_inner_parameter=1:2,2:3,...: each group size and its redundancy. */
static ucl_object_t *
groups_of(struct work *w, const char *line)
{
	ucl_object_t	*arr, *pair;
	const char	*p;
	char		*end;
	long		 x, y;

	if ((p = strstr(line, "fec_inner_parameter=")) == NULL)
		return (NULL);
	arr = ucl_object_typed_new(UCL_ARRAY);
	for (p += 20; ; p = end + 1) {
		x = strtol(p, &end, 10);
		if (end == p || *end != ':')
			break;
		p = end + 1;
		y = strtol(p, &end, 10);
		if (end == p)
			break;
		pair = ucl_object_typed_new(UCL_ARRAY);
		ucl_array_append(pair, ucl_object_fromint(x));
		ucl_array_append(pair, ucl_object_fromint(y));
		ucl_array_append(arr, pair);
		if (*end != ',')
			break;
	}
	(void)w;
	return (arr);
}

/*
 * The log's lines of the relay: the groups it logged at its last start,
 * its last two reports since (the last interval between them), and its
 * last few lines.
 */
static void
log_read(struct work *w, ucl_object_t *top, const char *name)
{
	struct way	 up[2], down[2], u, d;
	ucl_object_t	*rep, *lines, *groups, *series, *row;
	const char	*last[LOG_LINES];
	char		*text, *line, *nl;
	time_t		 at[2];
	double		 secs;
	const char	*tag;
	int		 n, i, k;

	if ((text = log_tail(w, opts.speederv2_log)) == NULL)
		return;
	/* Its syslog tag is its rc.subr name (daemon -T). */
	tag = wfmt(w, " %s[", name);
	memset(up, 0, sizeof(up));
	memset(down, 0, sizeof(down));
	at[0] = at[1] = -1;
	groups = NULL;
	series = ucl_object_typed_new(UCL_ARRAY);
	n = k = 0;
	for (line = text; line != NULL && *line != '\0'; line = nl) {
		if ((nl = strchr(line, '\n')) != NULL)
			*nl++ = '\0';
		if (!ours(line, tag))
			continue;
		last[n % LOG_LINES] = line;
		n++;
		if (strstr(line, "fec_inner_parameter=") != NULL) {
			if (groups != NULL)
				ucl_object_unref(groups);
			groups = groups_of(w, line);
			/* Started again: its counters begin anew, and the
			 * intervals before are another run's. */
			k = 0;
			ucl_object_unref(series);
			series = ucl_object_typed_new(UCL_ARRAY);
		} else if (report_of(line, &u, &d)) {
			up[0] = up[1];
			down[0] = down[1];
			at[0] = at[1];
			up[1] = u;
			down[1] = d;
			at[1] = line_time(line);
			if (k < 2)
				k++;
			/* An interval of the history: the overhead each way,
			 * and the plain rates, between this report and the
			 * one before, while the counters only grew. */
			if (k == 2 && at[0] != -1 && at[1] > at[0] &&
			    up[1].obyte >= up[0].obyte && up[1].fbyte >=
			    up[0].fbyte && down[1].obyte >= down[0].obyte &&
			    down[1].fbyte >= down[0].fbyte) {
				double	span = difftime(at[1], at[0]);

				row = ucl_object_typed_new(UCL_ARRAY);
				ucl_array_append(row, ucl_object_fromint(at[1]));
				ucl_array_append(row, ucl_object_fromdouble(
				    overhead(up[1].obyte - up[0].obyte,
				    up[1].fbyte - up[0].fbyte)));
				ucl_array_append(row, ucl_object_fromdouble(
				    overhead(down[1].obyte - down[0].obyte,
				    down[1].fbyte - down[0].fbyte)));
				ucl_array_append(row, ucl_object_fromdouble(
				    (double)(up[1].obyte - up[0].obyte) / span));
				ucl_array_append(row, ucl_object_fromdouble(
				    (double)(down[1].obyte - down[0].obyte) /
				    span));
				ucl_array_append(series, row);
				if (ucl_array_size(series) > SERIES_MAX)
					ucl_object_unref(ucl_array_pop_first(
					    series));
			}
		}
	}
	if (groups != NULL)
		ucl_object_insert_key(top, groups, "fec_groups", 0, false);
	/* Each interval: its time, the overhead to the server and to the
	 * client (per cent, below -100 with nothing plain), the plain
	 * rates (bytes a second); the oldest first. */
	ucl_object_insert_key(top, series, "series", 0, false);
	if (k > 0) {
		secs = k == 2 && at[0] != -1 && at[1] != -1 ? difftime(at[1],
		    at[0]) : 0;
		rep = ucl_object_typed_new(UCL_OBJECT);
		if (at[1] != -1)
			ucl_object_insert_key(rep, ucl_object_fromint(at[1]),
			    "time", 0, false);
		if (secs > 0)
			ucl_object_insert_key(rep, ucl_object_fromdouble(secs),
			    "interval", 0, false);
		ucl_object_insert_key(rep, way_json(&up[1], k == 2 ? &up[0] :
		    NULL, secs), "client_to_server", 0, false);
		ucl_object_insert_key(rep, way_json(&down[1], k == 2 ? &down[0] :
		    NULL, secs), "server_to_client", 0, false);
		ucl_object_insert_key(top, rep, "report", 0, false);
	}
	lines = ucl_object_typed_new(UCL_ARRAY);
	for (i = n > LOG_LINES ? n - LOG_LINES : 0; i < n; i++)
		ucl_array_append(lines, ucl_object_fromstring(wvis(w, wstrndup(w,
		    last[i % LOG_LINES], 400))));
	ucl_object_insert_key(top, lines, "log", 0, false);
}

/* s with the key in it shown as <hidden>. */
static const char *
unkeyed(struct work *w, const char *s, const char *key)
{
	const char	*p, *out;

	if (key == NULL || *key == '\0')
		return (s);
	out = "";
	while ((p = strstr(s, key)) != NULL) {
		out = wfmt(w, "%s%.*s<hidden>", out, (int)(p - s), s);
		s = p + strlen(key);
	}
	return (wfmt(w, "%s%s", out, s));
}

static void
put_str(ucl_object_t *o, const char *key, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(v), key, 0, true);
}

static void
put_int(ucl_object_t *o, const char *key, int v)
{

	if (v >= 0)
		ucl_object_insert_key(o, ucl_object_fromint(v), key, 0, true);
}

/* Is its program there, in the scope? */
static bool
installed(struct work *w)
{
	const char	*base;
	int		 dfd, rc;

	if ((dfd = scope_open_dir(w, bin(w), &base)) == -1)
		return (false);
	rc = faccessat(dfd, base, X_OK, AT_EACCESS);
	close(dfd);
	return (rc == 0);
}

/* A relay's flags read into o, the key never: by its rc.subr name. */
static void
relay_json(struct work *w, ucl_object_t *top, const char *name,
    const char *flags)
{
	struct sflags	 f;
	const char	*v;

	if (flags != NULL && *flags != '\0') {
		flags_parse(w, flags, &f);
		put_str(top, "flags", unkeyed(w, flags, f.key));
		put_str(top, "role", f.role);
		put_str(top, "listen", f.listen);
		put_str(top, "remote", f.remote);
		put_str(top, "fec", f.fec);
		put_str(top, "fifo", f.fifo);
		put_int(top, "mode", f.mode);
		put_int(top, "mtu", f.mtu);
		put_int(top, "timeout", f.timeout);
		put_int(top, "report_every", f.report);
		ucl_object_insert_key(top, ucl_object_frombool(f.key != NULL),
		    "key", 0, false);
		if (f.extra[0] != '\0')
			put_str(top, "extra", unkeyed(w, f.extra, f.key));
	}
	if (strcmp(name, SPEEDER) != 0 &&
	    relay_value(w, name, "fib", &v, NULL) == 0 && v != NULL &&
	    v[strspn(v, "0123456789")] == '\0')
		put_int(top, "fib", num_in(v, 0, INT_MAX));
	/* Its service jail, rc.subr's svcj-<name>, and what it is let do. */
	if (yes(rc_get(w, var_of(w, name, "svcj")))) {
		ucl_object_insert_key(top, ucl_object_frombool(true), "svcj", 0,
		    false);
		put_str(top, "svcj_options", rc_get(w, var_of(w, name,
		    "svcj_options")));
		put_str(top, "svcj_ipaddrs", rc_get(w, var_of(w, name,
		    "svcj_ipaddrs")));
	}
	log_read(w, top, name);
}

void
do_speeder(struct work *w, struct json_rsp *rsp)
{
	struct vc_file	 file;
	ucl_object_t	*top, *list, *o;
	const char	**v, *names, *path, *name, *flags;
	char		*json;
	size_t		  n, i;
	bool		  port_profiles;

	rsp->has_ok = true;
	rsp->ok = false;
	path = wfmt(w, "%s/" RELAY, flags_dir(w));
	if (flags_file(w, path, &file, &rsp->error) != 0)
		return;
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_frombool(installed(w)),
	    "installed", 0, false);
	ucl_object_insert_key(top, ucl_object_frombool(enabled_of(w)),
	    "enabled", 0, false);
	/* Arcana's own rc script runs several: kept for the reader. */
	ucl_object_insert_key(top, ucl_object_frombool(true),
	    "profiles_supported", 0, false);
	v = profiles_get(w, RELAY, &names, &n);
	ucl_object_insert_key(top, ucl_object_frombool(relay_running(w, NULL)),
	    "running", 0, false);
	(void)flags_value(w, &file, path, RELAY, &flags, NULL);
	relay_json(w, top, RELAY, flags);
	if (n > 0) {
		list = ucl_object_typed_new(UCL_ARRAY);
		for (i = 0; i < n; i++) {
			o = ucl_object_typed_new(UCL_OBJECT);
			put_str(o, "name", v[i]);
			ucl_object_insert_key(o, ucl_object_frombool(
			    relay_running(w, v[i])), "running", 0, false);
			name = name_of(w, v[i]);
			(void)flags_value(w, &file, path, name, &flags, NULL);
			relay_json(w, o, name, flags);
			ucl_array_append(list, o);
		}
		ucl_object_insert_key(top, list, "profiles", 0, false);
	}
	vc_free(&file);
	/* The admin's relay, the port's own rc script's: read alone. */
	if (port_script(w, &port_profiles)) {
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_frombool(yes(rc_get(w,
		    SPEEDER "_enable"))), "enabled", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(service_told(w,
		    SPEEDER, NULL, "status", NULL, NULL) == 0), "running", 0,
		    false);
		(void)legacy_flags_read(w, SPEEDER "_flags", &flags, NULL);
		relay_json(w, o, SPEEDER, flags);
		ucl_object_insert_key(top, o, SPEEDER, 0, false);
	}
	put_str(top, "log_path", opts.speederv2_log);
	if (w->jail != NULL)
		put_str(top, "jail", w->jail);
	json = (char *)ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL) {
		rsp->error = "out of memory";
		return;
	}
	rsp->json = wstrdup(w, json);
	free(json);
	rsp->ok = true;
}

/* ---- For the history (gula/history.c) --------------------------- */

#define	RATES_MAX	16		/* relays told apart */
#define	RATES_READ	(64 * 1024)	/* of the log, a look at most */

/* Each relay's last report, its tag's, and the interval before it. */
static struct {
	char		 tag[48];
	struct way	 up, down;
	time_t		 at, span;
	double		 plain, added;
} rates[RATES_MAX];
static size_t	nrates;

#define	LOGS_MAX	32		/* logs read: the host's, the jails' */

/* How far each log is read: the host's (jail ""), each jail's. */
static struct {
	char		 jail[MAXHOSTNAMELEN];
	off_t		 off;
	ino_t		 ino;
} logs[LOGS_MAX];
static size_t	nlogs;

/* The tag of a relay's line, " arcana_relay[", " arcana_relay_<name>["
 * or the admin's " speederv2[", into tag; false for another's. */
static bool
tag_of(const char *line, char *tag, size_t len)
{
	static const char *const	 svcs[] = { " " RELAY, " " SPEEDER };
	const char			*p, *b;
	size_t				 i;

	for (i = 0; i < nitems(svcs); i++)
		for (p = line; (p = strstr(p, svcs[i])) != NULL; p++) {
			p++;
			b = p + strlen(svcs[i]) - 1;
			if (*b == '_')
				for (b++; isalnum((unsigned char)*b) || *b ==
				    '_'; b++)
					;
			if (*b == '[' && (size_t)(b - p) < len && strchr(b,
			    ':') != NULL) {
				memcpy(tag, p, (size_t)(b - p));
				tag[b - p] = '\0';
				return (true);
			}
		}
	return (false);
}

/* A report taken in: the rates of the interval since the one before,
 * when the counters only grew; else it begins anew. */
static void
rate_take(const char *tag, const struct way *up, const struct way *down,
    time_t at)
{
	size_t	i;
	double	secs, plain, fec;

	for (i = 0; i < nrates; i++)
		if (strcmp(rates[i].tag, tag) == 0)
			break;
	if (i == nrates) {
		if (nrates == RATES_MAX)
			return;
		memset(&rates[i], 0, sizeof(rates[i]));
		strlcpy(rates[i].tag, tag, sizeof(rates[i].tag));
		nrates++;
	}
	rates[i].plain = rates[i].added = 0;
	rates[i].span = 0;
	if (rates[i].at > 0 && at > rates[i].at && up->obyte >=
	    rates[i].up.obyte && up->fbyte >= rates[i].up.fbyte &&
	    down->obyte >= rates[i].down.obyte && down->fbyte >=
	    rates[i].down.fbyte) {
		secs = difftime(at, rates[i].at);
		plain = (double)(up->obyte - rates[i].up.obyte + down->obyte -
		    rates[i].down.obyte);
		fec = (double)(up->fbyte - rates[i].up.fbyte + down->fbyte -
		    rates[i].down.fbyte);
		rates[i].plain = plain / secs;
		rates[i].added = fec > plain ? (fec - plain) / secs : 0;
		rates[i].span = at - rates[i].at;
	}
	rates[i].up = *up;
	rates[i].down = *down;
	rates[i].at = at;
}

/* A log's place: the jail's (or the host's, ""), made at its first
 * look; LOGS_MAX when there is no room for another. */
static size_t
log_of(const char *jail)
{
	size_t	i;

	for (i = 0; i < nlogs; i++)
		if (strcmp(logs[i].jail, jail) == 0)
			return (i);
	if (nlogs == LOGS_MAX || strlen(jail) >= sizeof(logs[0].jail))
		return (LOGS_MAX);
	strlcpy(logs[nlogs].jail, jail, sizeof(logs[0].jail));
	logs[nlogs].off = -1;
	logs[nlogs].ino = 0;
	return (nlogs++);
}

/*
 * A log's reports taken in, read on from where the look before left
 * it, its end at the first look, and from its start again once it was
 * turned over; a jail's relays' tags behind its name ("web:arcana_relay").
 */
static void
rates_read(int fd, const struct stat *st, size_t k)
{
	struct way	 up, down;
	char		*buf, *line, *nl, tag[48], jtag[48];
	ssize_t		 n;
	time_t		 at;

	if (!S_ISREG(st->st_mode) || (buf = malloc(RATES_READ + 1)) == NULL)
		return;
	if (logs[k].off == -1 || st->st_ino != logs[k].ino || st->st_size <
	    logs[k].off)
		logs[k].off = logs[k].off == -1 ? st->st_size : 0;
	logs[k].ino = st->st_ino;
	/* Fallen behind: the last of it. */
	if (st->st_size - logs[k].off > RATES_READ)
		logs[k].off = st->st_size - RATES_READ;
	n = pread(fd, buf, RATES_READ, logs[k].off);
	if (n > 0) {
		buf[n] = '\0';
		/* The lines that are whole; the rest at the next. */
		if ((nl = strrchr(buf, '\n')) != NULL) {
			nl[1] = '\0';
			logs[k].off += nl + 1 - buf;
		}
		for (line = buf; nl != NULL && *line != '\0'; line = nl + 1) {
			nl = strchr(line, '\n');
			*nl = '\0';
			if (!tag_of(line, tag, sizeof(tag)) || !report_of(line,
			    &up, &down) || (at = line_time(line)) == -1)
				continue;
			if (logs[k].jail[0] != '\0')
				snprintf(jtag, sizeof(jtag), "%s:%s", logs[k].jail,
				    tag);
			rate_take(logs[k].jail[0] != '\0' ? jtag : tag, &up,
			    &down, at);
		}
	}
	free(buf);
}

/*
 * The relays of the host's log and of each running jail's, each by its
 * tag (a jail's behind the jail's name), with the rates of its last
 * interval while its last report is fresh (within two intervals and a
 * look, step), else none.  A jail's log is where the host's is, beneath
 * the jail's root, opened there without a link that leads out of it;
 * one that is the host's own (a jail whose root is the host's, a
 * nullfs mount of its /var/log) read once, as the host's.  Called by
 * the history's thread alone.
 */
size_t
speeder_rates(struct speeder_rate *v, size_t max, unsigned int step)
{
	struct stat	 st, hst;
	char		 last[16], name[MAXHOSTNAMELEN], path[MAXPATHLEN];
	const char	*rel;
	time_t		 now;
	size_t		 i, k;
	int		 fd, root, jid, nj;
	bool		 host;

	host = false;
	if ((fd = open(opts.speederv2_log, O_RDONLY | O_CLOEXEC)) != -1) {
		if (fstat(fd, &hst) == 0) {
			host = true;
			if ((k = log_of("")) != LOGS_MAX)
				rates_read(fd, &hst, k);
		}
		close(fd);
	}
	rel = opts.speederv2_log + strspn(opts.speederv2_log, "/");
	strlcpy(last, "0", sizeof(last));
	for (nj = 0; nj < LOGS_MAX * 4 && rel[0] != '\0'; nj++) {
		name[0] = path[0] = '\0';
		if ((jid = jail_getv(0, "lastjid", last, "name", name, "path",
		    path, NULL)) <= 0)
			break;
		snprintf(last, sizeof(last), "%d", jid);
		if (path[0] != '/' || strcmp(path, "/") == 0 || name[0] == '\0' ||
		    (root = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1)
			continue;
		fd = openat(root, rel, O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
		    O_CLOEXEC | O_RESOLVE_BENEATH);
		close(root);
		if (fd == -1)
			continue;
		if (fstat(fd, &st) == 0 && !(host && st.st_dev == hst.st_dev &&
		    st.st_ino == hst.st_ino) && (k = log_of(name)) != LOGS_MAX)
			rates_read(fd, &st, k);
		close(fd);
	}
	now = time(NULL);
	for (i = 0; i < nrates && i < max; i++) {
		strlcpy(v[i].tag, rates[i].tag, sizeof(v[i].tag));
		v[i].plain = v[i].added = 0;
		if (rates[i].span > 0 && now - rates[i].at <= 2 *
		    rates[i].span + (time_t)step) {
			v[i].plain = rates[i].plain;
			v[i].added = rates[i].added;
		}
	}
	return (i);
}

/* ---- The job ---------------------------------------------------- */

/* An argument name=value: its value, or NULL when it is not name's. */
static const char *
arg_of(const char *word, const char *name)
{
	size_t	n;

	n = strlen(name);
	return (strncmp(word, name, n) == 0 && word[n] == '=' ? word + n + 1 :
	    NULL);
}

/* The relay a job is for: its profile=, or NULL for the plain one. */
static const char *
profile_of(const struct arc_job_spec *sp)
{
	const char	*v;
	size_t		 i;

	for (i = 0; i < sp->names.n; i++)
		if ((v = arg_of(sp->names.v[i], "profile")) != NULL)
			return (v);
	return (NULL);
}

/* The job's words but profile=, how many. */
static size_t
words_of(const struct arc_job_spec *sp, const char **first)
{
	size_t	i, n;

	*first = NULL;
	for (i = n = 0; i < sp->names.n; i++)
		if (arg_of(sp->names.v[i], "profile") == NULL) {
			if (n++ == 0)
				*first = sp->names.v[i];
		}
	return (n);
}

/*
 * conf's arguments into f and j: the key kept from the flags before (old)
 * but given key= or nokey; the service jail kept but given svcj= or
 * svcj_ipaddrs=.  NULL, or what is wrong.
 */
static const char *
conf_of(struct work *w, const struct arc_job_spec *sp, const char *old,
    struct sflags *f, struct sjail *j)
{
	struct sflags	 was;
	const char	*a, *v, *e;
	size_t		 i;
	bool		 nokey, key;

	flags_parse(w, old, &was);
	memset(f, 0, sizeof(*f));
	f->mode = f->mtu = f->timeout = f->report = -1;
	f->extra = "";
	j->on = -1;
	j->ipaddrs = NULL;
	nokey = key = false;
	for (i = 0; i < sp->names.n; i++) {
		a = sp->names.v[i];
		if (arg_of(a, "profile") != NULL)
			continue;
		if (strcmp(a, "nokey") == 0)
			nokey = true;
		else if ((v = arg_of(a, "svcj")) != NULL) {
			if (strcmp(v, "yes") != 0 && strcmp(v, "no") != 0)
				return ("svcj is yes or no: the relay in a "
				    "service jail of its own, or not");
			j->on = strcmp(v, "yes") == 0;
		} else if ((v = arg_of(a, "svcj_ipaddrs")) != NULL) {
			if ((j->ipaddrs = jaddrs_of(w, v)) == NULL)
				return ("svcj_ipaddrs is up to 8 addresses by "
				    "commas: 192.0.2.1,127.0.0.1,2001:db8::1");
		}
		else if ((v = arg_of(a, "role")) != NULL) {
			if (strcmp(v, "client") != 0 && strcmp(v, "server") != 0)
				return ("role is client or server");
			f->role = v;
		} else if ((v = arg_of(a, "listen")) != NULL) {
			if (!hostport_ok(v))
				return ("listen is an address and a port: "
				    "127.0.0.1:51821, [::1]:51821");
			f->listen = v;
		} else if ((v = arg_of(a, "remote")) != NULL) {
			if (!hostport_ok(v))
				return ("remote is an address and a port: "
				    "192.0.2.1:14350, [2001:db8::1]:14350");
			f->remote = v;
		} else if ((v = arg_of(a, "mode")) != NULL) {
			if ((f->mode = num_in(v, 0, 1)) < 0)
				return ("mode is 0 or 1");
		} else if ((v = arg_of(a, "mtu")) != NULL) {
			if ((f->mtu = num_in(v, 100, 2000)) < 0)
				return ("mtu is 100 to 2000");
		} else if ((v = arg_of(a, "fec")) != NULL) {
			if (!fec_ok(v))
				return ("fec is x:y or x1:y1,x2:y2,...: y redundant "
				    "packets for x, x 1 or more, x + y 254 at most");
			f->fec = v;
		} else if ((v = arg_of(a, "timeout")) != NULL) {
			if ((f->timeout = num_in(v, 0, 1000)) < 0)
				return ("timeout is 0 to 1000 ms");
		} else if ((v = arg_of(a, "report")) != NULL) {
			if ((f->report = num_in(v, 0, 3600)) < 0)
				return ("report is 0 (none) to 3600 s");
		} else if ((v = arg_of(a, "fifo")) != NULL) {
			if (*v != '\0' && (*v != '/' || !word_ok(v, 200) ||
			    strstr(v, "/../") != NULL))
				return ("fifo is a path: /var/run/speederv2/fifo");
			f->fifo = *v != '\0' ? v : NULL;
		} else if ((v = arg_of(a, "key")) != NULL) {
			if (!word_ok(v, KEY_MAX))
				return ("a key is 64 characters at most: letters, "
				    "digits and . _ : , / @ % + = -");
			f->key = v;
			key = true;
		} else if ((v = arg_of(a, "extra")) != NULL) {
			if (*v != '\0' && (e = extra_check(w, v)) != NULL)
				return (e);
			f->extra = v;
		} else
			return (wfmt(w, "conf takes role=, listen=, remote=, "
			    "mode=, mtu=, fec=, timeout=, report=, fifo=, key=, "
			    "nokey, extra=, svcj=, svcj_ipaddrs= and profile=, "
			    "not %s", wvis(w, wstrndup(w, a, 40))));
	}
	if (f->role == NULL || f->listen == NULL || f->remote == NULL)
		return ("conf needs role=, listen= and remote=");
	if (j->on == 0 && j->ipaddrs != NULL && *j->ipaddrs != '\0')
		return ("svcj=no takes no svcj_ipaddrs: they are the jail's");
	if (!key && !nokey)
		f->key = was.key;
	if (nokey)
		f->key = NULL;
	if (strlen(flags_of(w, f)) > FLAGS_MAX)
		return ("the flags are 1024 characters at most");
	return (NULL);
}

const char *
speeder_check(const struct arc_job_spec *sp)
{
	static _Thread_local char	 errbuf[300];
	struct work			 cw;
	struct sflags			 f;
	struct sjail			 j;
	const char			*e, *prof, *word;
	size_t				 i, n, np;

	if (sp->verb == NULL)
		return ("a speeder job has a verb: conf, fec, enable, disable, "
		    "start, stop, restart, remove");
	if (sp->has_fib && strcmp(sp->verb, "conf") != 0)
		return ("fib is available with speeder conf");
	for (i = np = 0; i < sp->names.n; i++)
		if ((prof = arg_of(sp->names.v[i], "profile")) != NULL) {
			if (!profile_ok(prof))
				return ("a profile is 32 letters, digits and _ at "
				    "most");
			np++;
		}
	if (np > 1)
		return ("one profile= at most");
	prof = profile_of(sp);
	n = words_of(sp, &word);
	if ((strcmp(sp->verb, "enable") == 0 || strcmp(sp->verb, "disable") ==
	    0) && prof != NULL)
		return ("enable and disable are the service's, every relay's: "
		    "no profile=");
	if (strcmp(sp->verb, "remove") == 0)
		return (prof != NULL && n == 0 ? NULL : "remove takes "
		    "profile=<name> alone");
	if (strcmp(sp->verb, "conf") == 0) {
		work_init(&cw);
		e = conf_of(&cw, sp, NULL, &f, &j);
		if (e != NULL) {
			snprintf(errbuf, sizeof(errbuf), "%s", e);
			e = errbuf;
		}
		work_free(&cw);
		return (e);
	}
	if (strcmp(sp->verb, "fec") == 0)
		return (n == 1 && fec_ok(word) ? NULL : "fec takes the ratios: "
		    "x:y or x1:y1,x2:y2,..., x 1 or more, x + y 254 at most");
	if (strcmp(sp->verb, "enable") == 0 || strcmp(sp->verb, "disable") ==
	    0 || strcmp(sp->verb, "start") == 0 || strcmp(sp->verb, "stop") ==
	    0 || strcmp(sp->verb, "restart") == 0)
		return (n == 0 ? NULL : "enable, disable, start, stop and "
		    "restart take no words but profile=");
	return ("a speeder job is conf, fec, enable, disable, start, stop, "
	    "restart or remove");
}

/* What the job is, the key never in it. */
char *
speeder_title(const struct arc_job_spec *sp)
{
	const char	*role, *listen, *remote, *v, *who, *word;
	size_t		 i;
	char		*t, *out;
	int		 rc;

	who = SPEEDER;
	if ((v = profile_of(sp)) != NULL && asprintf(&t, SPEEDER " %s", v) !=
	    -1)
		who = t;
	else
		t = NULL;
	rc = -1;
	if (strcmp(sp->verb, "conf") == 0) {
		role = listen = remote = "";
		for (i = 0; i < sp->names.n; i++) {
			if ((v = arg_of(sp->names.v[i], "role")) != NULL)
				role = v;
			else if ((v = arg_of(sp->names.v[i], "listen")) != NULL)
				listen = v;
			else if ((v = arg_of(sp->names.v[i], "remote")) != NULL)
				remote = v;
		}
		rc = asprintf(&out, "%s: conf, a %s from %s to %s", who, role,
		    listen, remote);
	} else if (strcmp(sp->verb, "fec") == 0 && words_of(sp, &word) == 1)
		rc = asprintf(&out, "%s: fec %s", who, word);
	else
		rc = asprintf(&out, "%s: %s", who, sp->verb);
	free(t);
	return (rc == -1 ? NULL : out);
}

/* The ratios sent to the running relay by its fifo: "fec x:y,...". */
static int
fifo_send(struct work *w, const char *fifo, const char *fec,
    const char **errp)
{
	const char	*base, *cmd;
	ssize_t		 n;
	int		 dfd, fd, step;

	cmd = wfmt(w, "fec %s\n", fec);
	step = step_begin(w, STEP_FILE, fifo, "write(2) \"fec %s\" "
	    "to the relay's fifo", fec);
	fd = -1;
	if ((dfd = scope_open_dir(w, fifo, &base)) != -1) {
		fd = openat(dfd, base, O_WRONLY | O_NONBLOCK | O_CLOEXEC |
		    O_NOFOLLOW);
		close(dfd);
	}
	if (fd == -1) {
		*errp = wfmt(w, "%s: %s", fifo, strerror(errno));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	n = write(fd, cmd, strlen(cmd));
	close(fd);
	if (n != (ssize_t)strlen(cmd)) {
		*errp = wfmt(w, "%s: %s", fifo, n == -1 ? strerror(errno) :
		    "written in part");
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/*
 * A relay Arcana made under the port's script's name before, as
 * speederv2_<prof>: its variables unset and its name taken out of
 * speederv2_profiles, stopped first where a script of the admin's own
 * ran it under that name (the port's ignores the profile, so it is not
 * told: it would stop the admin's relay).  Then written as
 * arcana_relay_<prof>.
 */
static void
migrate(struct work *w, const char *prof)
{
	const char	*old, *e, *var, *flags;
	bool		 profiles;

	old = wfmt(w, SPEEDER "_%s", prof);
	var = var_of(w, old, "flags");
	if (legacy_flags_read(w, var, &flags, NULL) != 0 || flags == NULL)
		return;
	if (port_script(w, &profiles) && profiles)
		(void)service_told(w, SPEEDER, prof, "stop", NULL, NULL);
	if (legacy_flags_unset(w, var, NULL) != 0)
		return;
	rc_unset(w, var_of(w, old, "user"));
	rc_unset(w, var_of(w, old, "svcj"));
	rc_unset(w, var_of(w, old, "svcj_options"));
	rc_unset(w, var_of(w, old, "svcj_ipaddrs"));
	(void)profiles_put(w, SPEEDER, prof, false, NULL, &e);
}

/*
 * Every relay of the service enabled or disabled: arcana_relay_enable
 * set, then each listed profile and the unnamed relay, when configured
 * to run, started or stopped.
 */
static int
enable_all(struct work *w, bool on, struct speeder_was *was,
    const char **errp)
{
	const char	**v, *names, *value, *profile;
	size_t		  n, nrelays, i;
	bool		  running;

	value = on ? "YES" : "NO";
	if (was == NULL || was->enable == NULL ||
	    strcmp(was->enable, value) != 0) {
		if (was != NULL) {
			was->enable_to = value;
			was->attempted = true;
		}
		if (rc_set(w, RELAY "_enable", "=", value, errp) != 0)
			return (-1);
	}
	v = NULL;
	n = 0;
	if (was == NULL) {
		v = profiles_get(w, RELAY, &names, &n);
		nrelays = n + (n == 0 || plain_alongside(w));
	} else
		nrelays = was->nrelays;
	for (i = 0; i < nrelays; i++) {
		if (was != NULL) {
			profile = was->relays[i].profile;
			running = was->relays[i].running;
		} else {
			profile = i < n ? v[i] : NULL;
			running = relay_running(w, profile);
		}
		if (running == on)
			continue;
		if (was != NULL) {
			was->relays[i].attempted = true;
			was->live_attempted = was->attempted = true;
		}
		if (relay_told(w, profile, on ? "start" : "stop", errp) != 0)
			return (-1);
	}
	return (0);
}

static int
relay_flags_put(struct work *w, const char *name, const char *flags,
    struct speeder_was *was, const char **errp)
{

	if (was != NULL) {
		was->flags_to = flags;
		was->flags_attempted = was->attempted = true;
	}
	return (flags_set(w, name, flags, errp));
}

static int
relay_action(struct work *w, const char *profile, const char *verb,
    struct speeder_was *was, const char **errp)
{

	if (was != NULL)
		was->live_attempted = was->attempted = true;
	return (relay_told(w, profile, verb, errp));
}

/* Preserve a live or boot-enabled unnamed relay when adding a profile. */
static int
plain_preserve(struct work *w, bool *preserve, const char **errp)
{
	const char	*flags, *profiles, *plain, *enabled;
	char		*dirs, *p, *d, *script;
	bool		 running;

	*preserve = false;
	if (rc_read(w, RELAY "_profiles", &profiles, errp) != 0 ||
	    relay_value(w, RELAY, "plain", &plain, errp) != 0)
		return (-1);
	if (profiles != NULL && *profiles != '\0')
		return (0);
	if (flags_read(w, RELAY, &flags, errp) != 0)
		return (-1);
	if (flags == NULL || *flags == '\0')
		return (0);
	if (rc_read(w, RELAY "_enable", &enabled, errp) != 0 ||
	    service_told(w, RELAY, NULL, "status", &running, errp) != 0)
		return (-1);
	if (!yes(enabled) && !running)
		return (0);
	/* A first profile would suppress the existing relay on the old rc script. */
	dirs = wstrdup(w, opts.rc_dirs);
	for (p = dirs; (d = strsep(&p, ":")) != NULL; ) {
		if (*d == '\0' || (script = scope_slurp(w, wfmt(w, "%s/" RELAY,
		    d), NULL)) == NULL)
			continue;
		if (strstr(script, "checkyesno " RELAY_PLAIN) != NULL) {
			*preserve = !yes(plain);
			return (*preserve ? relay_writable(w, RELAY, "plain",
			    errp) : 0);
		}
		break;
	}
	*errp = "install the Arcana relay rc script with unnamed coexistence "
	    "before adding the first profile";
	return (-1);
}

/* Compare a configuration with a listener in the same service. */
static int
relay_listen_overlap(struct work *w, const char *name, const char *listen,
    bool *overlap, const char **errp)
{
	struct sflags	 f;
	const char	*flags;

	if (flags_read(w, name, &flags, errp) != 0)
		return (-1);
	flags_parse(w, flags, &f);
	*overlap = listen_overlap(listen, f.listen);
	return (0);
}

static int
plain_listen_check(struct work *w, const char *prof, const char *listen,
    bool coexist, const char **errp)
{
	const char	**v, *profiles, *name, *enabled, *default_enable, *plain;
	size_t		  i, n;
	bool		  overlap, running;

	if (!coexist) {
		if (relay_value(w, RELAY, "plain", &plain, errp) != 0)
			return (-1);
		if (!yes(plain))
			return (0);
	}
	if (prof != NULL) {
		if (relay_listen_overlap(w, RELAY, listen, &overlap, errp) != 0)
			return (-1);
		if (!overlap)
			return (0);
		*errp = wfmt(w, "listen %s overlaps the unnamed relay listener",
		    listen);
		return (-1);
	}
	if (relay_value(w, RELAY, "profiles", &profiles, errp) != 0 ||
	    relay_value(w, RELAY, "enable", &default_enable, errp) != 0)
		return (-1);
	v = profiles_split(w, profiles, &n, false);
	for (i = 0; i < n; i++) {
		name = name_of(w, v[i]);
		if (relay_listen_overlap(w, name, listen, &overlap, errp) != 0)
			return (-1);
		if (!overlap)
			continue;
		if (relay_value(w, name, "enable", &enabled, errp) != 0)
			return (-1);
		if (!yes(enabled != NULL && *enabled != '\0' ? enabled :
		    default_enable)) {
			if (service_told(w, RELAY, v[i], "status", &running,
			    errp) != 0)
				return (-1);
			if (!running)
				continue;
		}
		*errp = wfmt(w, "listen %s overlaps relay profile %s", listen,
		    v[i]);
		return (-1);
	}
	return (0);
}

int
do_speeder_job(struct work *w, const struct arc_job_spec *sp,
    struct speeder_was *was, const char **errp)
{
	struct sflags	 f;
	struct sjail	 j;
	const char	*old, *e, *prof, *name, *word, *profiles;
	long		 nfibs;
	bool		 running, moves, preserve;

	if (strcmp(sp->verb, "enable") == 0 || strcmp(sp->verb, "disable") ==
	    0)
		return (enable_all(w, strcmp(sp->verb, "enable") == 0, was,
		    errp));
	if (sp->has_fib) {
		nfibs = sysctl_int_here(w, "net.fibs");
		if (nfibs < 1) {
			*errp = "could not read net.fibs for the relay";
			return (-1);
		}
		if (sp->fib >= (unsigned long)nfibs) {
			*errp = wfmt(w, "FIB %u is unavailable: net.fibs is %ld",
			    sp->fib, nfibs);
			return (-1);
		}
	}
	prof = profile_of(sp);
	name = name_of(w, prof);
	if ((sp->has_fib || strcmp(sp->verb, "remove") == 0) &&
	    relay_writable(w, name, "fib", errp) != 0)
		return (-1);
	running = was != NULL ? was->running : relay_running(w, prof);
	if (strcmp(sp->verb, "conf") == 0) {
		if (flags_read(w, name, &old, errp) != 0)
			return (-1);
		if ((e = conf_of(w, sp, old, &f, &j)) != NULL) {
			*errp = e;
			return (-1);
		}
		/* Out of the jail it runs in, by the variables that made it,
		 * before they change. */
		if (svcj_moves(w, name, &j, &moves, errp) != 0)
			return (-1);
		preserve = false;
		if (prof != NULL && plain_preserve(w, &preserve, errp) != 0)
			return (-1);
		if (plain_listen_check(w, prof, f.listen, preserve ||
		    (prof == NULL && running), errp) != 0)
			return (-1);
		if (running && moves && relay_action(w, prof, "stop", was,
		    errp) != 0)
			return (-1);
		if (relay_flags_put(w, name, flags_of(w, &f), was, errp) != 0)
			return (-1);
		if (svcj_set(w, name, &j, was, errp) != 0)
			return (-1);
		if (sp->has_fib && relay_setting(w, var_of(w, name, "fib"),
		    wfmt(w, "%u", sp->fib), was, errp) != 0)
			return (-1);
		if (prof != NULL) {
			if (preserve && relay_setting(w, RELAY_PLAIN, "YES", was,
			    errp) != 0)
				return (-1);
			if (profiles_put(w, RELAY, prof, true, was, errp) != 0)
				return (-1);
			if (was != NULL)
				was->migrate = true;
			else
				migrate(w, prof);
		}
		/* Taken where it runs; else at its next start. */
		if (!running)
			return (0);
		if (was != NULL) {
			was->stop_before_restore = moves;
			was->reload = !moves;
		}
		return (relay_action(w, prof, moves ? "start" : "restart", was,
		    errp));
	}
	if (strcmp(sp->verb, "remove") == 0) {
		if (running && relay_action(w, prof, "stop", was, errp) != 0)
			return (-1);
		if (relay_flags_put(w, name, NULL, was, errp) != 0 ||
		    relay_setting(w, var_of(w, name, "user"), NULL, was,
		    errp) != 0 || relay_setting(w, var_of(w, name, "enable"),
		    NULL, was, errp) != 0 || relay_setting(w, var_of(w, name,
		    "fib"), NULL, was, errp) != 0)
			return (-1);
		j.on = 0;
		j.ipaddrs = NULL;
		if (svcj_set(w, name, &j, was, errp) != 0)
			return (-1);
		return (profiles_put(w, RELAY, prof, false, was, errp));
	}
	if (strcmp(sp->verb, "fec") == 0) {
		if (flags_read(w, name, &old, errp) != 0)
			return (-1);
		if (old == NULL || *old == '\0') {
			*errp = wfmt(w, "%s is not set: configure the relay "
			    "first", var_of(w, name, "flags"));
			return (-1);
		}
		flags_parse(w, old, &f);
		if (f.role == NULL || f.listen == NULL || f.remote == NULL) {
			*errp = wfmt(w, "%s says no role, listen or remote: "
			    "configure the relay again", var_of(w, name, "flags"));
			return (-1);
		}
		words_of(sp, &word);
		f.fec = word;
		if (relay_flags_put(w, name, flags_of(w, &f), was, errp) != 0)
			return (-1);
		/* A running relay takes them by its fifo, the tunnel kept;
		 * without one, by a restart. */
		if (!running)
			return (0);
		if (was != NULL) {
			was->live_attempted = was->attempted = true;
			was->reload = true;
		}
		if (f.fifo != NULL)
			return (fifo_send(w, f.fifo, f.fec, errp));
		return (relay_told(w, prof, "restart", errp));
	}
	if (prof == NULL && !plain_alongside(w)) {
		if (rc_read(w, RELAY "_profiles", &profiles, errp) != 0)
			return (-1);
		if (profiles != NULL && *profiles != '\0') {
			*errp = "relay service action requires a profile name";
			return (-1);
		}
	}
	if (strcmp(sp->verb, "stop") == 0 && !running)
		return (0);
	return (relay_action(w, prof, strcmp(sp->verb, "start") == 0 &&
	    running ? "restart" : sp->verb, was, errp));
}

/* ---- Safe mode (ira/jobs.c) -------------------------------------- */

/* All profiles share the boot switch but have independent live state. */
static int
speeder_group_snap(struct work *w, struct speeder_was *was,
    const char **errp)
{
	const char	**profiles, *effective;
	size_t		  i, n;

	if (rc_read_override(w, RELAY "_enable", &effective, &was->enable,
	    errp) != 0 || rc_read(w, RELAY "_profiles", &was->profiles,
	    errp) != 0)
		return (-1);
	profiles = profiles_split(w, was->profiles, &n, true);
	if (n == 0 && was->profiles != NULL && was->profiles[0] != '\0') {
		*errp = "could not determine the configured relay profiles";
		return (-1);
	}
	was->nrelays = n + (n == 0 || plain_alongside(w));
	was->relays = wcalloc(w, was->nrelays, sizeof(*was->relays));
	for (i = 0; i < was->nrelays; i++) {
		if (i < n)
			was->relays[i].profile = profiles[i];
		if (service_told(w, RELAY, was->relays[i].profile, "status",
		    &was->relays[i].running, errp) != 0)
			return (-1);
	}
	return (0);
}

static int
speeder_scope_check(struct work *w, const char **errp)
{
	struct jinfo	ji;

	if (w->jail != NULL && (jail_named(w, w->jail, &ji) < 0 ||
	    ji.jid != w->jid || strcmp(ji.path, w->jroot) != 0)) {
		*errp = wfmt(w, "jail %s changed during the safe relay job",
		    w->jail);
		return (-1);
	}
	return (0);
}

static int
relay_setting_back(struct work *w, const struct speeder_setting *setting,
    const char **errp)
{
	const char	*effective, *override;

	if (rc_read_override(w, setting->name, &effective, &override,
	    errp) != 0)
		return (-1);
	if (same_setting(override, setting->before))
		return (0);
	if (!same_setting(override, setting->after)) {
		*errp = wfmt(w, "%s changed during the safe relay job",
		    setting->name);
		return (-1);
	}
	return (rc_restore_value(w, setting->name, setting->before, errp));
}

static int
speeder_group_back(struct work *w, const struct speeder_was *was,
    const char **errp)
{
	const struct speeder_relay_state *relay;
	struct speeder_setting		 enable;
	const char	*e, *profiles;
	size_t		 i;
	int		 rc;
	bool		 running;

	*errp = NULL;
	if (was->enable_to != NULL) {
		enable = (struct speeder_setting) {
		    .name = RELAY "_enable", .before = was->enable,
		    .after = was->enable_to,
		};
		(void)relay_setting_back(w, &enable, errp);
	}
	if (!was->live_attempted)
		return (*errp == NULL ? 0 : -1);
	/* The list must still describe the group that was changed. */
	e = NULL;
	if (rc_read(w, RELAY "_profiles", &profiles, &e) != 0 ||
	    !same_setting(profiles, was->profiles)) {
		if (*errp == NULL)
			*errp = e != NULL ? e : RELAY "_profiles changed during "
			    "the safe relay job";
		return (-1);
	}
	for (i = 0; i < was->nrelays; i++) {
		relay = &was->relays[i];
		if (!relay->attempted)
			continue;
		rc = service_told(w, RELAY, relay->profile, "status", &running,
		    &e);
		if (rc == 0 && running != relay->running)
			rc = relay_told(w, relay->profile, relay->running ?
			    "start" : "stop", &e);
		if (rc != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp == NULL ? 0 : -1);
}

/* Save the target's live state before any command can change it. */
int
speeder_snap(struct work *w, const struct arc_job_spec *sp,
    struct speeder_was *was, const char **errp)
{
	bool		 edits_flags, has_profiles;

	if (strcmp(sp->verb, "enable") == 0 || strcmp(sp->verb, "disable") ==
	    0)
		return (speeder_group_snap(w, was, errp));
	was->profile = profile_of(sp);
	edits_flags = strcmp(sp->verb, "conf") == 0 ||
	    strcmp(sp->verb, "fec") == 0 || strcmp(sp->verb, "remove") == 0;
	if (edits_flags && flags_read(w, name_of(w, was->profile),
	    &was->flags, errp) != 0)
		return (-1);
	if (rc_read(w, RELAY "_profiles", &was->profiles, errp) != 0)
		return (-1);
	has_profiles = was->profiles != NULL && was->profiles[0] != '\0';
	if (has_profiles && was->profile == NULL && !edits_flags &&
	    !plain_alongside(w)) {
		*errp = "safe relay service action requires a profile name";
		return (-1);
	}
	if (!has_profiles && was->profile != NULL && !edits_flags) {
		*errp = "safe relay service action requires a configured "
		    "profile list";
		return (-1);
	}
	return (service_told(w, RELAY, was->profile, "status", &was->running,
	    errp));
}

static int
relay_flags_back(struct work *w, const struct speeder_was *was,
    const char **errp)
{
	const char	*name, *current;

	name = name_of(w, was->profile);
	if (flags_read(w, name, &current, errp) != 0)
		return (-1);
	if (same_setting(current, was->flags))
		return (0);
	if (!same_setting(current, was->flags_to)) {
		*errp = wfmt(w, "%s flags changed during the safe relay job",
		    name);
		return (-1);
	}
	return (flags_set(w, name, was->flags, errp));
}

static int
relay_live_back(struct work *w, const char *profile, const char *expected,
    bool want_running, bool reload, const char **errp)
{
	const char	*profiles;
	bool		 running;

	if (rc_read(w, RELAY "_profiles", &profiles, errp) != 0)
		return (-1);
	if (!same_setting(profiles, expected)) {
		*errp = RELAY "_profiles changed during the safe relay job";
		return (-1);
	}
	if (service_told(w, RELAY, profile, "status", &running, errp) != 0)
		return (-1);
	if (running != want_running)
		return (relay_told(w, profile, want_running ? "start" : "stop",
		    errp));
	return (running && reload ? relay_told(w, profile, "restart", errp) :
	    0);
}

int
speeder_back(struct work *w, const struct speeder_was *was,
    const char **errp)
{
	const struct speeder_setting	*s;
	const char			*e, *profiles;
	size_t				 i;

	*errp = NULL;
	if (!was->attempted)
		return (0);
	if (speeder_scope_check(w, errp) != 0)
		return (-1);
	if (was->relays != NULL)
		return (speeder_group_back(w, was, errp));
	if (was->stop_before_restore) {
		profiles = was->profiles;
		for (i = 0; i < was->nsettings; i++)
			if (strcmp(was->settings[i].name, RELAY "_profiles") ==
			    0)
				profiles = was->settings[i].after;
		(void)relay_live_back(w, was->profile, profiles, false, false,
		    errp);
	}
	/* Restore each setting even when another restore was refused. */
	if (was->flags_attempted && relay_flags_back(w, was, &e) != 0 &&
	    *errp == NULL)
		*errp = e;
	for (i = was->nsettings; i > 0; i--) {
		s = &was->settings[i - 1];
		if (relay_setting_back(w, s, &e) != 0 && *errp == NULL)
			*errp = e;
	}
	if (*errp != NULL)
		return (-1);
	if (!was->live_attempted)
		return (0);
	return (relay_live_back(w, was->profile, was->profiles, was->running,
	    was->reload, errp));
}

const char *
speeder_confirm(struct work *w, const struct speeder_was *was)
{
	const char	*e;

	if (was->migrate) {
		if (speeder_scope_check(w, &e) != 0)
			return (e);
		migrate(w, was->profile);
	}
	return (NULL);
}
