/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The firewall, ipfw(8).  What it has is read from ipfw itself: every
 * rule with its set and its counters, the tables, the NAT instances.
 *
 * It is changed in two ways.  At once: a rule added to, or deleted
 * from, what the kernel has now.  And kept: the rules are a file of
 * ipfw's own commands, one a line, which is what the host loads when it
 * starts (rc.conf's firewall_type) and what "apply" makes the whole
 * ruleset without a gap: the file's rules go into set 1 while it is
 * disabled, and set 1 is then swapped with set 0, so that the packets
 * see the old rules or the new ones and never half of either.  In safe
 * mode the old rules wait in set 1, disabled, and are swapped back
 * unless the change is confirmed: a ruleset that cuts the console off
 * takes itself back.  Set 1 is Arcana's staging set: Apply refuses to
 * empty it while it holds a rule, or an object its ledger (the kept
 * file's .set1) does not name, unless warning ipfw-set1 is accepted.
 *
 * Aliases: a name for what rules say again and again, written $name in
 * a rule.  An address list is an ipfw table of its name, the rule
 * saying table(name), so that changing the list changes the table and
 * no rule; a port list or a single value (an interface, an address) is
 * written into each rule that names it.  The kept file stays ipfw's own
 * commands, which the host loads at boot as they are: an alias is a
 * comment line, "#arcana alias name kind value", and a rule written
 * with aliases is its own comment line, "#arcana add number words",
 * before the rule as ipfw reads it, written again whenever an alias it
 * names changes.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <ucl.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "agent.h"
#include "ipfw_input.h"
#include "collect.h"

#define	IPFW_FILE_MAX	(1024 * 1024)
#define	IPFW_RULES_MAX	20000
#define	IPFW_TABLE_ROWS	500	/* of one table, and no more are sent */
#define	IPFW_WORDS	120
#define	IPFW_DYN_MAX	3000	/* dynamic rules in a reply, at most */
#define	ALIAS_MAX	256

/* An alias, $name in a rule. */
struct alias {
	char		 name[33];
	char		 kind[8];	/* addr, ports, value */
	char		*value;		/* addr: the entries, a space between */
};

static size_t	aliases_of(struct work *, const char *, struct alias *,
		    size_t);
static char	*text_expand(struct work *, const char *, const char **);

static pthread_mutex_t	file_lock = PTHREAD_MUTEX_INITIALIZER;

static void
put(ucl_object_t *o, const char *key, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(v), key, 0,
		    false);
}

static const char *
sha_hex(struct work *w, const char *data, size_t len)
{
	unsigned char	md[EVP_MAX_MD_SIZE];
	unsigned int	mdlen, i;
	char		*hex;

	if (EVP_Digest(data, len, md, &mdlen, EVP_sha256(), NULL) != 1)
		return ("");
	hex = wcalloc(w, mdlen * 2 + 1, 1);
	for (i = 0; i < mdlen; i++)
		snprintf(hex + i * 2, 3, "%02x", md[i]);
	return (hex);
}

/* The kept rules' file, in the jail whose firewall it is when one is. */
static char *
file_read(struct work *w, size_t *lenp)
{
	char	*text;

	*lenp = 0;
	text = scope_slurp(w, opts.ipfw_rules, lenp);
	if (text != NULL && *lenp > IPFW_FILE_MAX) {
		*lenp = 0;
		errno = EFBIG;
		return (NULL);
	}
	return (text);
}

/*
 * What rc.d/ipfw loads a module for at boot before the kept rules, by
 * the rc.conf variable that says so: each a kept rule needs is set.
 * One set already, or no longer needed, is left as it is.
 */
static int
file_modules(struct work *w, const char *text, size_t len,
    struct ipfw_job_change *change, const char **errp)
{
	static const struct {
		const char	*word, *var;
	} need[] = {
		{ "nat", "firewall_nat_enable" },
		{ "nat64lsn", "firewall_nat64_enable" },
		{ "nat64stl", "firewall_nat64_enable" },
		{ "nat64clat", "firewall_nat64_enable" },
		{ "nptv6", "firewall_nptv6_enable" },
		{ "tcp-setmss", "firewall_pmod_enable" },
		{ "pipe", "dummynet_enable" },
		{ "queue", "dummynet_enable" },
		{ "sched", "dummynet_enable" },
	};
	bool		 set[nitems(need)];
	const char	*v, *e;
	char		*copy, *line, *p, *t;
	size_t		 k;

	memset(set, 0, sizeof(set));
	copy = wstrndup(w, text, len);
	while ((line = strsep(&copy, "\n")) != NULL) {
		if (line[strspn(line, " \t")] == '#')
			continue;
		for (p = line; (t = strsep(&p, " \t")) != NULL; )
			for (k = 0; k < nitems(need); k++)
				if (strcmp(t, need[k].word) == 0)
					set[k] = true;
	}
	if (change != NULL)
		change->modules = wcalloc(w, nitems(need),
		    sizeof(*change->modules));
	for (k = 0; k < nitems(need); k++) {
		if (!set[k])
			continue;
		if (change == NULL)
			v = rc_get(w, need[k].var);
		else if (rc_read(w, need[k].var, &v, errp) != 0)
			return (-1);
		if (v != NULL && strcasecmp(v, "YES") == 0)
			continue;
		if (change != NULL) {
			struct rc_boot_setting *s;

			s = &change->modules[change->nmodules];
			if (rc_boot_prepare(w, s, need[k].var, errp) != 0)
				return (-1);
			/* sysrc can fail after changing its file. */
			change->nmodules++;
			if (rc_boot_write(w, s, need[k].var, "YES",
			    "firewall module change", errp) != 0)
				return (-1);
		} else {
			e = NULL;
			(void)rc_set(w, need[k].var, "=", "YES", &e);
		}
	}
	return (0);
}

static int
file_write_tracked(struct work *w, const char *text, size_t len,
    struct ipfw_job_change *change, const char **errp)
{
	const char	*path, *slash, *backup;

	path = opts.ipfw_rules;
	/* A dry run's: the kept file said, not written. */
	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, "write", "%s%s%s, "
	    "%zu bytes, the one before kept beside", opts.ipfw_rules,
	    w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail : "",
	    len)))
		return (file_modules(w, text, len, change, errp));
	slash = strrchr(path, '/');
	if (w->jail == NULL && slash != NULL && slash != path)
		(void)mkdir_mode(wstrndup(w, path, (size_t)(slash - path)), 0755);
	backup = wfmt(w, "%s.arcana-old", slash != NULL ? slash + 1 : path);
	if (scope_replace(w, path, text, len, 0600, backup) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	if (change != NULL)
		change->kept = text;
	return (file_modules(w, text, len, change, errp));
}

static int
file_write(struct work *w, const char *text, size_t len, const char **errp)
{

	return (file_write_tracked(w, text, len, NULL, errp));
}

/* A word of a rule: what ipfw's own words are made of, and no more. */
static bool
word_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 255)
		return (false);
	/* An alias: $ and its name, a word of its own. */
	if (s[0] == '$') {
		for (i = 1; s[i] != '\0'; i++)
			if (!isalnum((unsigned char)s[i]) && s[i] != '_')
				return (false);
		return (i > 1 && i <= 33 && !isdigit((unsigned char)s[1]));
	}
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && strchr("._:/,-{}!()=+*@"
		    "<>[]%~^&|#", s[i]) == NULL)
			return (false);
	return (true);
}

static bool
number_ok(const char *s)
{
	char	*end;
	long	 v;

	if (s == NULL || !isdigit((unsigned char)s[0]))
		return (false);
	v = strtol(s, &end, 10);
	return (*end == '\0' && v >= 1 && v <= 65534);
}

/*
 * Text made by appending, a memstream's: nothing is cut short, however
 * long aliases make it.  ms_close(): the text in w's arena, its length
 * in *lenp; NULL when memory ran out.
 */
struct ms {
	FILE	*fp;
	char	*buf;
	size_t	 len;
};

static bool
ms_open(struct ms *m)
{

	m->buf = NULL;
	m->len = 0;
	return ((m->fp = open_memstream(&m->buf, &m->len)) != NULL);
}

static char *
ms_close(struct work *w, struct ms *m, size_t *lenp)
{
	char	*s = NULL;

	if (fclose(m->fp) == 0 && m->buf != NULL) {
		s = wcalloc(w, m->len + 1, 1);
		memcpy(s, m->buf, m->len);
		if (lenp != NULL)
			*lenp = m->len;
	}
	free(m->buf);
	return (s);
}

/*
 * A line of the kept file as a rule: its number, and where its words
 * begin; false for what is not "add <number> ...".
 */
static bool
kept_rule(const char *line, long *nump, const char **restp)
{
	const char	*p;
	char		*end;

	p = line + strspn(line, " \t");
	if (strncmp(p, "add", 3) != 0 || (p[3] != ' ' && p[3] != '\t'))
		return (false);
	p += 3 + strspn(p + 3, " \t");
	if (!isdigit((unsigned char)*p))
		return (false);
	*nump = strtol(p, &end, 10);
	if (*end != ' ' && *end != '\t')
		return (false);
	/* ipfw's numbers are 1 to 65535: past it, no rule of ours. */
	if (*nump < 1 || *nump > 65535)
		return (false);
	end += strspn(end, " \t");
	/*
	 * "add N set S ...": a set of the rule's own, as a script that
	 * stages its rules in a set writes them.  The kept rules are set
	 * 0's once applied (Apply loads them into set 1 and swaps), so the
	 * rule's words begin after it.
	 */
	if (strncmp(end, "set", 3) == 0 && (end[3] == ' ' || end[3] == '\t')) {
		char	*after;

		p = end + 3 + strspn(end + 3, " \t");
		if (isdigit((unsigned char)*p)) {
			(void)strtol(p, &after, 10);
			if (*after == ' ' || *after == '\t')
				end = after + strspn(after, " \t");
		}
	}
	*restp = end;
	return (true);
}

static const char *apply_drift(struct work *, const char *, const char **);
static bool	alias_name_ok(const char *);
static bool	src_rule(const char *, long *, const char **);
static bool	prefix_ok(const char *);
static bool	prefix_equal(const char *, const char *);
static size_t	split(struct work *, const char *, const char **, size_t);
static int	ipfw_norm(struct work *, int, const long *, const char *const *,
		    const char **, const char **);

/*
 * Is there a firewall to ask?  ipfw in the kernel; or another program
 * in ipfw's place, which is how the tests run and answers for itself.
 */
static bool
have(void)
{

	return (kmod_loaded("ipfw") || strcmp(opts.ipfw_bin, "/sbin/ipfw") !=
	    0);
}

/* On, in the network looked at: a jail's is its own, read inside it. */
static bool
enabled(struct work *w)
{
	static const char *const name[] = { "net.inet.ip.fw.enable" };
	struct execres	res;
	int		v;
	size_t		len;

	if (w->jail != NULL)
		return (run_exec(w, helper_argv(w, "sysctl-int", 1, name),
		    &res) == 0 && res.out != NULL && atoi(res.out) != 0);
	len = sizeof(v);
	return (sysctlbyname(name[0], &v, &len, NULL, 0) == 0 && v != 0);
}

/*
 * A number of ipfw's sysctls in the network looked at: a jail's read
 * inside it; the host's from the kernel, or from the sysctl(8) the
 * tests give in its place.  -1 when there is none of that name.
 */
long
sysctl_int_here(struct work *w, const char *name)
{
	const char *const words[] = { name };
	struct execres	res;
	char		*argv[4], *out, *end;
	long		 v;
	int		 iv;
	size_t		 len;

	if (w->jail == NULL && strcmp(opts.sysctl_bin, "/sbin/sysctl") == 0) {
		len = sizeof(iv);
		return (sysctlbyname(name, &iv, &len, NULL, 0) == 0 && iv >= 0 ?
		    iv : -1);
	}
	argv[0] = (char *)(uintptr_t)opts.sysctl_bin;
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)name;
	argv[3] = NULL;
	if (run_read(w, w->jail != NULL ? helper_argv(w, "sysctl-int", 1,
	    words) : argv, &res) != 0 || res.out == NULL)
		return (-1);
	out = wstrndup(w, res.out, res.outlen);
	v = strtol(out, &end, 10);
	return (end == out || v < 0 ? -1 : v);
}

/*
 * What Apply needs of the kernel's sysctls, set to 1, and why; one of
 * tables only when the kept rules have a table.
 */
static const struct {
	const char	*name;
	bool		 tables;
	const char	*why;
} apply_needs[] = {
	{ "net.inet.ip.fw.dyn_keep_states", false, "the old rules are "
	    "deleted once the new ones are in, and with 0 the kernel drops "
	    "the states they made with them: connections they let through "
	    "meet the new rules as new ones, and a stateful ruleset cuts "
	    "them. With 1 the states stay until they expire." },
	{ "net.inet.ip.fw.tables_sets", true, "the kept rules' tables are "
	    "made in set 1, beside the running ones of the same names, and "
	    "swapped in with the rules, as SD-WAN's are made in its own set. "
	    "With 0 a table's name is one for every set: making it again "
	    "fails as it exists, and a swap leaves the tables where they "
	    "are." },
};

/*
 * Has the kept text a table: one made, one a rule looks in, or a
 * nat64stl's?  Comments, and what follows a rule's //, are not looked at.
 */
static bool
uses_tables(struct work *w, const char *text)
{
	char	*copy, *p, *line, *c;

	if (text == NULL)
		return (false);
	copy = wstrdup(w, text);
	for (p = copy; (line = strsep(&p, "\n")) != NULL; ) {
		line += strspn(line, " \t");
		if (line[0] == '#')
			continue;
		if ((c = strstr(line, "//")) != NULL)
			*c = '\0';
		if (strncmp(line, "table ", 6) == 0 || strstr(line, " table ") !=
		    NULL || strstr(line, "table(") != NULL || strstr(line,
		    " lookup ") != NULL || strstr(line, " table4 ") != NULL ||
		    strstr(line, " table6 ") != NULL)
			return (true);
	}
	return (false);
}

/* What the read says of them: each with its value now, and if needed. */
static ucl_object_t *
needs_json(struct work *w, bool tables)
{
	ucl_object_t	*arr, *o;
	size_t		 i;
	long		 v;

	arr = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < nitems(apply_needs); i++) {
		o = ucl_object_typed_new(UCL_OBJECT);
		put(o, "name", apply_needs[i].name);
		if ((v = sysctl_int_here(w, apply_needs[i].name)) >= 0)
			ucl_object_insert_key(o, ucl_object_fromint(v), "value",
			    0, false);
		ucl_object_insert_key(o, ucl_object_fromint(1), "want", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_frombool(
		    !apply_needs[i].tables || tables), "needed", 0, false);
		put(o, "why", apply_needs[i].why);
		ucl_array_append(arr, o);
	}
	return (arr);
}

/* Why Apply cannot go on with the kernel's sysctls as they are; NULL. */
static const char *
needs_unmet(struct work *w, const char *text)
{
	struct ms	 m;
	const char	*out;
	size_t		 i;
	long		 v;
	int		 n;
	bool		 tables;

	tables = uses_tables(w, text);
	if (!ms_open(&m))
		return ("out of memory");
	n = 0;
	for (i = 0; i < nitems(apply_needs); i++) {
		if (apply_needs[i].tables && !tables)
			continue;
		if ((v = sysctl_int_here(w, apply_needs[i].name)) == 1)
			continue;
		if (v < 0)
			fprintf(m.fp, "Apply needs %s=1, which this kernel "
			    "does not have: %s ", apply_needs[i].name,
			    apply_needs[i].why);
		else
			fprintf(m.fp, "Apply needs %s=1, and it is %ld: %s ",
			    apply_needs[i].name, v, apply_needs[i].why);
		n++;
	}
	if (n > 0)
		fprintf(m.fp, "Set %s%s at once and in sysctl.conf, then apply "
		    "again; nothing was written or loaded.", n > 1 ? "them" :
		    "it", w->jail != NULL ? " in the jail" : "");
	if ((out = ms_close(w, &m, NULL)) == NULL)
		return ("out of memory");
	return (n > 0 ? out : NULL);
}

/* Run ipfw with the words; 0, or -1 and why. */
static int
ipfw(struct work *w, const char **errp, int quiet, ...)
{
	struct execres	 res;
	va_list		 ap;
	char		*argv[IPFW_WORDS + 4];
	const char	*a;
	int		 n;

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.ipfw_bin;
	if (quiet)
		argv[n++] = (char *)(uintptr_t)"-q";
	va_start(ap, quiet);
	while ((a = va_arg(ap, const char *)) != NULL && n < IPFW_WORDS + 2)
		argv[n++] = (char *)(uintptr_t)a;
	va_end(ap);
	argv[n] = NULL;
	if (run_exec(w, scope_argv(w, argv), &res) != 0) {
		if (errp != NULL) {
			*errp = scope_missing(w, &res, "ipfw", NULL);
			if (*errp == NULL)
				*errp = wtext(w, exec_error(w, &res, "ipfw"));
		}
		return (-1);
	}
	return (0);
}

/* --- dummynet, read ---------------------------------------------------- */

/* "10.000 Mbit/s" as bits a second; 0 for no limit. */
static int64_t
dn_bw(const char *s)
{
	double	v;
	char	unit[16];

	if (sscanf(s, "%lf %15s", &v, unit) != 2)
		return (0);
	if (strncmp(unit, "Gbit", 4) == 0)
		v *= 1e9;
	else if (strncmp(unit, "Mbit", 4) == 0)
		v *= 1e6;
	else if (strncmp(unit, "Kbit", 4) == 0)
		v *= 1e3;
	return ((int64_t)(v + .5));
}

/* A mask of 32 bits as its prefix's length, -1 when it is none. */
static int
dn_prefix(unsigned long m)
{
	int	n;

	for (n = 0; n < 32 && (m & (0x80000000UL >> n)) != 0; n++)
		;
	return ((m << n & 0xffffffffUL) == 0 ? n : -1);
}

/* "mask:  0x00 0xffffff00/0x0000 -> 0x00000000/0x0000" */
static ucl_object_t *
dn_mask(const char *line)
{
	ucl_object_t	*m;
	unsigned long	 proto, src, sp, dst, dp;

	if (sscanf(line, " mask: 0x%lx 0x%lx/0x%lx -> 0x%lx/0x%lx", &proto,
	    &src, &sp, &dst, &dp) != 5)
		return (NULL);
	m = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(m, ucl_object_fromint(dn_prefix(src)), "src",
	    0, false);
	ucl_object_insert_key(m, ucl_object_fromint(dn_prefix(dst)), "dst",
	    0, false);
	ucl_object_insert_key(m, ucl_object_fromint((int64_t)sp), "src_port",
	    0, false);
	ucl_object_insert_key(m, ucl_object_fromint((int64_t)dp), "dst_port",
	    0, false);
	ucl_object_insert_key(m, ucl_object_fromint((int64_t)proto), "proto",
	    0, false);
	return (m);
}

/* "00001:  10.000 Mbit/s   20 ms burst 0": a link's figures, into o. */
static bool
dn_link(const char *line, ucl_object_t *o)
{
	const char	*p, *ms;
	char		*end;
	long		 num;

	num = strtol(line, &end, 10);
	if (end == line || *end != ':')
		return (false);
	p = end + 1;
	p += strspn(p, " ");
	ucl_object_insert_key(o, ucl_object_fromint(num), "num", 0, false);
	if (strncmp(p, "unlimited", 9) == 0)
		ucl_object_insert_key(o, ucl_object_fromint(0), "bw", 0, false);
	else
		ucl_object_insert_key(o, ucl_object_fromint(dn_bw(p)), "bw", 0,
		    false);
	if ((ms = strstr(p, " ms")) != NULL) {
		while (ms > p && ms[-1] >= '0' && ms[-1] <= '9')
			ms--;
		ucl_object_insert_key(o, ucl_object_fromint(strtol(ms, NULL,
		    10)), "delay", 0, false);
	}
	if ((ms = strstr(p, "burst ")) != NULL)
		ucl_object_insert_key(o, ucl_object_fromint(strtoll(ms + 6,
		    NULL, 10)), "burst", 0, false);
	return (true);
}

/* "q00001  50 sl.plr 0.01 0 flows (64 buckets) sched 1 weight 10 ...":
 * a flowset's figures, into o. */
static void
dn_flowset(const char *line, ucl_object_t *o)
{
	const char	*p;

	p = line + 1 + strspn(line + 1, "0123456789");
	p += strspn(p, " ");
	if (strstr(p, " KB") != NULL && strstr(p, " KB") < strstr(p, "flows"))
		ucl_object_insert_key(o, ucl_object_fromint(strtol(p, NULL,
		    10) * 1024), "bytes", 0, false);
	else
		ucl_object_insert_key(o, ucl_object_fromint(strtol(p, NULL,
		    10)), "slots", 0, false);
	if ((p = strstr(line, "plr ")) != NULL)
		ucl_object_insert_key(o, ucl_object_fromdouble(strtod(p + 4,
		    NULL)), "plr", 0, false);
	if ((p = strstr(line, " sched ")) != NULL)
		ucl_object_insert_key(o, ucl_object_fromint(strtol(p + 7, NULL,
		    10)), "sched", 0, false);
	if ((p = strstr(line, " weight ")) != NULL)
		ucl_object_insert_key(o, ucl_object_fromint(strtol(p + 8, NULL,
		    10)), "weight", 0, false);
	if ((p = strstr(line, " pri ")) != NULL)
		ucl_object_insert_key(o, ucl_object_fromint(strtol(p + 5, NULL,
		    10)), "pri", 0, false);
}

/*
 * The pipes, schedulers and queues of dummynet, as objects: ipfw pipe,
 * sched and queue show, read.  A pipe's own scheduler and queue (65536
 * and on) are its own, not shown apart.
 */
static ucl_object_t *
dn_read(struct work *w)
{
	static const char *const kinds[] = { "pipe", "sched", "queue" };
	struct execres	 res;
	ucl_object_t	*top, *arr, *cur, *m;
	char		*argv[4], *text, *p, *line, *t;
	size_t		 k;

	top = ucl_object_typed_new(UCL_OBJECT);
	for (k = 0; k < nitems(kinds); k++) {
		arr = ucl_object_typed_new(UCL_ARRAY);
		argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
		argv[1] = (char *)(uintptr_t)kinds[k];
		argv[2] = (char *)(uintptr_t)"show";
		argv[3] = NULL;
		cur = NULL;
		if (run_exec(w, scope_argv(w, argv), &res) == 0 && res.out !=
		    NULL) {
			text = wstrndup(w, res.out, res.outlen);
			p = text;
			while ((line = strsep(&p, "\n")) != NULL) {
				t = line + strspn(line, " \t");
				if (k < 2 && line[0] >= '0' && line[0] <= '9') {
					cur = ucl_object_typed_new(UCL_OBJECT);
					if (!dn_link(line, cur)) {
						ucl_object_unref(cur);
						cur = NULL;
						continue;
					}
					ucl_array_append(arr, cur);
				} else if (k == 2 && line[0] == 'q') {
					cur = ucl_object_typed_new(UCL_OBJECT);
					ucl_object_insert_key(cur,
					    ucl_object_fromint(strtol(line + 1,
					    NULL, 10)), "num", 0, false);
					dn_flowset(line, cur);
					ucl_array_append(arr, cur);
				} else if (cur == NULL)
					continue;
				else if (k == 0 && line[0] == 'q')
					dn_flowset(line, cur);
				else if (k == 1 && strncmp(t, "sched ", 6) == 0) {
					t = strstr(t, " type ");
					if (t != NULL)
						ucl_object_insert_key(cur,
						    ucl_object_fromlstring(t + 6,
						    strcspn(t + 6, " ")), "type",
						    0, false);
				} else if (strncmp(t, "mask:", 5) == 0) {
					if ((m = dn_mask(t)) != NULL)
						ucl_object_insert_key(cur, m,
						    "mask", 0, true);
				} else if (k == 1 && strncmp(t, "Children "
				    "flowsets:", 18) == 0) {
					ucl_object_t	*ch;
					char		*q, *e;

					ch = ucl_object_typed_new(UCL_ARRAY);
					for (q = t + 18; *q != '\0'; q = e) {
						long	v;

						v = strtol(q, &e, 10);
						if (e == q)
							break;
						ucl_array_append(ch,
						    ucl_object_fromint(v));
					}
					ucl_object_insert_key(cur, ch,
					    "queues", 0, true);
				} else if (strncmp(t, "RED ", 4) == 0 ||
				    strncmp(t, "GRED ", 5) == 0)
					ucl_object_insert_key(cur,
					    ucl_object_fromstring(t), "red", 0,
					    true);
				else if (k == 1 && line[0] == ' ' &&
				    isupper((unsigned char)t[0]) && strncmp(t,
				    "Children", 8) != 0)
					/* FQ_CODEL target 5ms ...: its own. */
					ucl_object_insert_key(cur,
					    ucl_object_fromstring(t), "params", 0,
					    true);
			}
		}
		ucl_object_insert_key(top, arr, k == 0 ? "pipes" : k == 1 ?
		    "scheds" : "queues", 0, false);
	}
	return (top);
}

/* {"loaded","enabled","rules":[...],"tables","nat","kept","other",...} */
int
do_ipfw(struct work *w, struct net_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *rules, *o, *kept, *other, *arr, *rc;
	unsigned char	*json;
	const ucl_object_t *co;
	ucl_object_iter_t it;
	char		*argv[5], *text, *p, *line, *t, *end;
	const char	*rest, *v;
	size_t		 len;
	long		 num;
	int		 n;
	bool		 disabled, loaded;

	rsp->has_ok = true;
	rsp->ok = false;
	top = ucl_object_typed_new(UCL_OBJECT);
	rules = ucl_object_typed_new(UCL_ARRAY);
	loaded = have();
	ucl_object_insert_key(top, ucl_object_frombool(loaded), "loaded", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_frombool(loaded && (enabled(w) ||
	    !kmod_loaded("ipfw"))), "enabled", 0, false);
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-S";
	argv[2] = (char *)(uintptr_t)"show";
	argv[3] = NULL;
	if (loaded && run_exec_max(w, scope_argv(w, argv), &res, 16 * 1024 *
	    1024) == 0) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		p = text;
		n = 0;
		while ((line = strsep(&p, "\n")) != NULL && n < IPFW_RULES_MAX) {
			/* "# DISABLED " before one whose set is off. */
			disabled = strncmp(line, "# DISABLED ", 11) == 0;
			if (disabled)
				line += 11;
			if (!isdigit((unsigned char)line[0]))
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			num = strtol(line, &end, 10);
			ucl_object_insert_key(o, ucl_object_fromint(num), "num",
			    0, false);
			t = end + strspn(end, " ");
			ucl_object_insert_key(o, ucl_object_fromint(strtoll(t,
			    &end, 10)), "pkts", 0, false);
			t = end + strspn(end, " ");
			ucl_object_insert_key(o, ucl_object_fromint(strtoll(t,
			    &end, 10)), "bytes", 0, false);
			t = end + strspn(end, " ");
			if (strncmp(t, "set ", 4) == 0) {
				ucl_object_insert_key(o, ucl_object_fromint(
				    strtol(t + 4, &end, 10)), "set", 0, false);
				t = end + strspn(end, " ");
			} else
				ucl_object_insert_key(o, ucl_object_fromint(0),
				    "set", 0, false);
			put(o, "text", t);
			if (disabled)
				ucl_object_insert_key(o, ucl_object_frombool(
				    true), "disabled", 0, false);
			ucl_array_append(rules, o);
			n++;
		}
	}
	ucl_object_insert_key(top, rules, "rules", 0, false);
	/*
	 * The dynamic rules, as ipfw -D show has them: the connections
	 * the stateful rules let through, each with the rule that made
	 * it, its counters and how long it still lives.
	 */
	arr = ucl_object_typed_new(UCL_ARRAY);
	argv[1] = (char *)(uintptr_t)"-D";
	argv[2] = (char *)(uintptr_t)"show";
	argv[3] = NULL;
	if (loaded && run_exec_max(w, scope_argv(w, argv), &res, 8 * 1024 *
	    1024) == 0) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		p = text;
		n = 0;
		while ((line = strsep(&p, "\n")) != NULL) {
			if (!isdigit((unsigned char)line[0]))
				continue;
			if (++n > IPFW_DYN_MAX)
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(o, ucl_object_fromint(strtol(
			    line, &end, 10)), "num", 0, false);
			t = end + strspn(end, " ");
			ucl_object_insert_key(o, ucl_object_fromint(strtoll(t,
			    &end, 10)), "pkts", 0, false);
			t = end + strspn(end, " ");
			ucl_object_insert_key(o, ucl_object_fromint(strtoll(t,
			    &end, 10)), "bytes", 0, false);
			t = end + strspn(end, " ");
			if (*t == '(') {
				ucl_object_insert_key(o, ucl_object_fromint(
				    strtol(t + 1, &end, 10)), "ttl", 0, false);
				t = end + strcspn(end, " ");
				t += strspn(t, " ");
			}
			/* STATE, PARENT or LIMIT, and then the flow. */
			if (isupper((unsigned char)*t)) {
				end = t + strcspn(t, " ");
				put(o, "kind", wstrndup(w, t, (size_t)(end -
				    t)));
				t = end + strspn(end, " ");
			}
			put(o, "flow", t);
			ucl_array_append(arr, o);
		}
		ucl_object_insert_key(top, ucl_object_fromint(n), "dynamic_total",
		    0, false);
	}
	ucl_object_insert_key(top, arr, "dynamic", 0, false);
	/* The tables, by name, and the NAT instances as they were made. */
	arr = ucl_object_typed_new(UCL_ARRAY);
	argv[1] = (char *)(uintptr_t)"table";
	argv[2] = (char *)(uintptr_t)"all";
	argv[3] = (char *)(uintptr_t)"info";
	argv[4] = NULL;
	if (loaded && run_exec(w, scope_argv(w, argv), &res) == 0) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		p = text;
		o = NULL;
		while ((line = strsep(&p, "\n")) != NULL) {
			if (strncmp(line, "--- table(", 10) == 0) {
				line += 10;
				t = strstr(line, "), set(");
				line[strcspn(line, ")")] = '\0';
				o = ucl_object_typed_new(UCL_OBJECT);
				put(o, "name", line);
				/* Its set: with tables_sets=1, its own. */
				if (t != NULL && strtol(t + 7, NULL, 10) > 0)
					ucl_object_insert_key(o,
					    ucl_object_fromint(strtol(t + 7,
					    NULL, 10)), "set", 0, false);
				ucl_array_append(arr, o);
			} else if (o != NULL && strstr(line, "kindex") !=
			    NULL && (t = strstr(line, " type: ")) != NULL) {
				t += 7;
				t[strcspn(t, ", ")] = '\0';
				put(o, "type", t);
			} else if (o != NULL && (t = strstr(line, " items: ")) !=
			    NULL)
				ucl_object_insert_key(o, ucl_object_fromint(
				    strtol(t + 8, NULL, 10)), "items", 0, false);
		}
		/* What each holds: a key a line, and its value. */
		it = NULL;
		while ((co = ucl_object_iterate(arr, &it, true)) != NULL) {
			ucl_object_t	*ents, *e;
			char		*lv[7];
			int		 cnt, k;

			o = (ucl_object_t *)(uintptr_t)co;
			k = 0;
			lv[k++] = argv[0];
			if (ucl_object_lookup(o, "set") != NULL) {
				lv[k++] = (char *)(uintptr_t)"set";
				lv[k++] = wfmt(w, "%jd", (intmax_t)
				    ucl_object_toint(ucl_object_lookup(o,
				    "set")));
			}
			lv[k++] = (char *)(uintptr_t)"table";
			lv[k++] = (char *)(uintptr_t)ucl_object_tostring(
			    ucl_object_lookup(o, "name"));
			lv[k++] = (char *)(uintptr_t)"list";
			lv[k] = NULL;
			ents = ucl_object_typed_new(UCL_ARRAY);
			cnt = 0;
			if (run_exec(w, scope_argv(w, lv), &res) == 0 &&
			    res.out != NULL) {
				text = wstrndup(w, res.out, res.outlen);
				p = text;
				while ((line = strsep(&p, "\n")) != NULL) {
					if (line[0] == '\0' || line[0] == '-')
						continue;
					if (cnt++ >= IPFW_TABLE_ROWS)
						continue;
					e = ucl_object_typed_new(UCL_OBJECT);
					t = line + strcspn(line, " ");
					if (*t != '\0')
						*t++ = '\0';
					put(e, "key", line);
					put(e, "value", t);
					ucl_array_append(ents, e);
				}
			}
			ucl_object_insert_key(o, ents, "entries", 0, false);
			/* What info counted, when the list was cut short. */
			if (ucl_object_toint(ucl_object_lookup(o, "items")) >
			    cnt)
				cnt = (int)ucl_object_toint(ucl_object_lookup(o,
				    "items"));
			(void)ucl_object_delete_key(o, "items");
			ucl_object_insert_key(o, ucl_object_fromint(cnt),
			    "count", 0, false);
		}
		argv[2] = (char *)(uintptr_t)"all";
		/* The threat feeds' tables, each with its feed. */
		feeds_mark(w, arr);
	}
	ucl_object_insert_key(top, arr, "tables", 0, false);
	arr = ucl_object_typed_new(UCL_ARRAY);
	argv[1] = (char *)(uintptr_t)"nat";
	argv[2] = (char *)(uintptr_t)"show";
	argv[3] = (char *)(uintptr_t)"config";
	if (loaded && kmod_loaded("ipfw_nat") && run_exec(w, scope_argv(w,
	    argv), &res) == 0) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		p = text;
		while ((line = strsep(&p, "\n")) != NULL)
			if (line[0] != '\0')
				ucl_array_append(arr, ucl_object_fromstring(
				    line));
	}
	ucl_object_insert_key(top, arr, "nat", 0, false);
	/* The pipes and queues of dummynet, as ipfw shows them. */
	arr = ucl_object_typed_new(UCL_ARRAY);
	argv[1] = (char *)(uintptr_t)"pipe";
	argv[2] = (char *)(uintptr_t)"show";
	argv[3] = NULL;
	if (loaded && (kmod_loaded("dummynet") || strcmp(opts.ipfw_bin,
	    "/sbin/ipfw") != 0) && run_exec(w, scope_argv(w,
	    argv), &res) == 0) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		p = text;
		while ((line = strsep(&p, "\n")) != NULL)
			if (line[0] != '\0')
				ucl_array_append(arr, ucl_object_fromstring(
				    line));
	}
	ucl_object_insert_key(top, arr, "pipes", 0, false);
	/* And as objects, for QoS by forms. */
	if (loaded && (kmod_loaded("dummynet") || strcmp(opts.ipfw_bin,
	    "/sbin/ipfw") != 0))
		ucl_object_insert_key(top, dn_read(w), "qos", 0, false);
	/* Whether a rule with log writes a line to the security log. */
	{
		int	vb;
		size_t	vl;

		vl = sizeof(vb);
		if (loaded && sysctlbyname("net.inet.ip.fw.verbose", &vb, &vl,
		    NULL, 0) == 0)
			ucl_object_insert_key(top, ucl_object_frombool(vb !=
			    0), "verbose", 0, false);
	}

	/* What is kept: its rules, and its lines that are not rules. */
	kept = ucl_object_typed_new(UCL_ARRAY);
	other = ucl_object_typed_new(UCL_ARRAY);
	pthread_mutex_lock(&file_lock);
	text = file_read(w, &len);
	pthread_mutex_unlock(&file_lock);
	/*
	 * The sysctls Apply needs, each with its value now and whether
	 * these kept rules need it; and the modules of ipfw's objects, as
	 * a file, a module or built in.
	 */
	if (loaded) {
		ucl_object_insert_key(top, needs_json(w, uses_tables(w, text)),
		    "tunables", 0, false);
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_frombool(kmod_loaded(
		    "ipfw_nat")), "ipfw_nat", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(kmod_loaded(
		    "ipfw_nat64")), "ipfw_nat64", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(kmod_loaded(
		    "ipfw_nptv6")), "ipfw_nptv6", 0, false);
		ucl_object_insert_key(o, ucl_object_frombool(kmod_loaded(
		    "dummynet")), "dummynet", 0, false);
		ucl_object_insert_key(top, o, "modules", 0, false);
	}
	/* The aliases, an address list with its entries. */
	{
		struct alias	al[ALIAS_MAX];
		size_t		nal, i;

		nal = aliases_of(w, text, al, nitems(al));
		arr = ucl_object_typed_new(UCL_ARRAY);
		for (i = 0; i < nal; i++) {
			o = ucl_object_typed_new(UCL_OBJECT);
			put(o, "name", al[i].name);
			put(o, "kind", al[i].kind);
			put(o, "value", al[i].value);
			ucl_array_append(arr, o);
		}
		ucl_object_insert_key(top, arr, "aliases", 0, false);
	}
	{
		const char	*src = NULL;
		long		 srcnum = -1;

		p = text;
		while (p != NULL && (line = strsep(&p, "\n")) != NULL) {
			line += strspn(line, " \t");
			/* A rule's own words, its aliases in them. */
			if (src_rule(line, &srcnum, &src))
				continue;
			if (line[0] == '\0' || line[0] == '#')
				continue;
			if (kept_rule(line, &num, &rest)) {
				o = ucl_object_typed_new(UCL_OBJECT);
				ucl_object_insert_key(o, ucl_object_fromint(num),
				    "num", 0, false);
				put(o, "text", rest);
				if (src != NULL && srcnum == num)
					put(o, "source", src);
				ucl_array_append(kept, o);
			} else
				ucl_array_append(other, ucl_object_fromstring(
				    line));
			src = NULL;
			srcnum = -1;
		}
	}
	/*
	 * Each kept rule as ipfw writes it back (ipfw -n, the kernel not
	 * asked): "norm", what the kernel's listing of it would say, for
	 * the panel to set beside the kernel's own without a difference of
	 * wording.  Where ipfw stops at one, those after have none.
	 */
	{
		const ucl_object_t	*ko;
		ucl_object_iter_t	 kit;
		const char		**texts, **out, *e;
		long			*nums;
		int			 nk, k;

		nk = (int)ucl_array_size(kept);
		nums = wcalloc(w, (size_t)nk + 1, sizeof(*nums));
		texts = wcalloc(w, (size_t)nk + 1, sizeof(*texts));
		out = wcalloc(w, (size_t)nk + 1, sizeof(*out));
		k = 0;
		kit = NULL;
		while ((ko = ucl_object_iterate(kept, &kit, true)) != NULL &&
		    k < nk) {
			nums[k] = (long)ucl_object_toint(ucl_object_lookup(ko,
			    "num"));
			texts[k] = ucl_object_tostring(ucl_object_lookup(ko,
			    "text"));
			if (texts[k] == NULL)
				texts[k] = "";
			k++;
		}
		if (nk > 0)
			(void)ipfw_norm(w, nk, nums, texts, out, &e);
		k = 0;
		kit = NULL;
		while ((ko = ucl_object_iterate(kept, &kit, true)) != NULL &&
		    k < nk) {
			if (out[k] != NULL)
				put((ucl_object_t *)(uintptr_t)ko, "norm", out[k]);
			k++;
		}
	}
	ucl_object_insert_key(top, kept, "kept", 0, false);
	ucl_object_insert_key(top, other, "other", 0, false);
	ucl_object_insert_key(top, ucl_object_frombool(text != NULL), "file", 0,
	    false);
	put(top, "path", opts.ipfw_rules);
	/* A vnet jail's own rc.conf, its firewall loaded at its start
	 * (rc.d/ipfw is nojailvnet). */
	rc = ucl_object_typed_new(UCL_OBJECT);
	if ((v = rc_get(w, "firewall_enable")) != NULL)
		put(rc, "firewall_enable", v);
	if ((v = rc_get(w, "firewall_type")) != NULL)
		put(rc, "firewall_type", v);
	if ((v = rc_get(w, "firewall_script")) != NULL)
		put(rc, "firewall_script", v);
	ucl_object_insert_key(top, rc, "rc", 0, false);
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL || strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = "the firewall's rules are more than a reply "
		    "carries";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/*
 * Has ipfw anything against the text?  It reads it without doing it
 * (ipfw -n), from a file beside the kept one.
 */
static const char *
file_wrong(struct work *w, const char *text, size_t len)
{
	struct execres	 res;
	char		*argv[5], *tmp;
	const char	*e;
	int		 fd;

	if (w->jail != NULL || !have())
		return (NULL);
	tmp = wfmt(w, "%s.arcana-check", opts.ipfw_rules);
	if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
	    O_NOFOLLOW, 0600)) == -1)
		return (NULL);
	if (write(fd, text, len) != (ssize_t)len) {
		close(fd);
		(void)unlink(tmp);
		return (NULL);
	}
	close(fd);
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)"-q";
	argv[3] = tmp;
	argv[4] = NULL;
	e = NULL;
	if (run_exec(w, argv, &res) != 0)
		e = wtext(w, exec_error(w, &res, "ipfw"));
	(void)unlink(tmp);
	return (e);
}

/* sysrc -n of a variable, in the jail whose firewall it is; "" none. */
static const char *
rc_value(struct work *w, const char *var)
{
	struct execres	 res;
	char		*argv[5];

	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-i";
	argv[2] = (char *)(uintptr_t)"-n";
	argv[3] = (char *)(uintptr_t)var;
	argv[4] = NULL;
	if (run_exec(w, scope_argv(w, argv), &res) == 0 && res.out != NULL)
		return (wstrndup(w, res.out, strcspn(res.out, "\n")));
	return ("");
}

/* A shell word of the script taken as it is, its quotes and the
 * backslashes before ( ) taken off: what ipfw is given. */
static size_t
unshell(char *q)
{
	char	*r, *t, quote;

	quote = '\0';
	for (r = t = q; *r != '\0'; r++) {
		if (quote == '\0' && (*r == '"' || *r == '\'')) {
			quote = *r;
			continue;
		}
		if (quote != '\0' && *r == quote) {
			quote = '\0';
			continue;
		}
		if (quote == '\0' && *r == '\\' && r[1] != '\0') {
			*t++ = *++r;
			continue;
		}
		*t++ = *r;
	}
	*t = '\0';
	return ((size_t)(t - q));
}

/*
 * What a line of the firewall's script asks of ipfw, without ipfw and
 * its options: the line begins with ipfw (or its path) or a variable
 * holding it ($fwcmd, ${cmd}); NULL for a line of the shell's own.
 */
static bool
ipfw_word(const char *q)
{
	static const char *const words[] = { "add", "table", "pipe", "queue",
	    "sched", "nat", "nat64lsn", "nat64stl", "nat64clat", "nptv6",
	    "flush", "set", "delete" };
	size_t	i, n;

	n = strcspn(q, " \t");
	for (i = 0; i < nitems(words); i++)
		if (n == strlen(words[i]) && strncmp(q, words[i], n) == 0)
			return (true);
	return (false);
}

static char *
script_ipfw(char *q)
{
	char	*tok, *after;
	size_t	 n, i;
	bool	 func;

	n = strcspn(q, " \t");
	tok = q;
	/* A function of the script's own in ipfw's place (fw add ...): a
	 * name, then ipfw's words. */
	func = n > 0 && (isalpha((unsigned char)tok[0]) || tok[0] == '_');
	for (i = 0; func && i < n; i++)
		if (!isalnum((unsigned char)tok[i]) && tok[i] != '_')
			func = false;
	after = q + n;
	after += strspn(after, " \t");
	if (func && !ipfw_word(after))
		func = false;
	/* The shell's own commands are not a function standing for ipfw. */
	if (func && ((n == 4 && strncmp(tok, "echo", 4) == 0) || (n == 6 &&
	    (strncmp(tok, "printf", 6) == 0 || strncmp(tok, "logger", 6) ==
	    0)) || (n == 4 && strncmp(tok, "test", 4) == 0) || (n == 5 &&
	    strncmp(tok, "local", 5) == 0)))
		func = false;
	/* ipfw, a path to it, or a variable: not an assignment. */
	if (!func && (memchr(tok, '=', n) != NULL || !((n == 4 && strncmp(tok,
	    "ipfw", 4) == 0) || (tok[0] == '/' && n > 5 && strncmp(tok + n - 5,
	    "/ipfw", 5) == 0) || (tok[0] == '$' && n > 1))))
		return (NULL);
	q += n;
	q += strspn(q, " \t");
	/* A variable may be ipfw with its options already: what follows
	 * must be ipfw's words, not a shell's. */
	while (q[0] == '-' && q[1] != '\0' && strchr(" \t", q[2]) != NULL &&
	    strchr("qfnN", q[1]) != NULL)
		q += 2 + strspn(q + 2, " \t");
	if (tok[0] == '$' && strncmp(q, "add", 3) != 0 && strncmp(q, "table",
	    5) != 0 && strncmp(q, "pipe", 4) != 0 && strncmp(q, "queue", 5) !=
	    0 && strncmp(q, "sched", 5) != 0 && strncmp(q, "nat", 3) != 0 &&
	    strncmp(q, "flush", 5) != 0 && strncmp(q, "set", 3) != 0 &&
	    strncmp(q, "delete", 6) != 0)
		return (NULL);
	return (q);
}

/* A script's variables, as its assignments set them. */
struct shvar {
	char		 name[64];
	const char	*value;		/* NULL: set by what is not known here */
};
#define	SHVARS	128

/*
 * NAME=value at the head of a line: true, the name and the value as the
 * shell would take it (one word, or quoted), into *namep and *valp.
 */
static bool
sh_assignment(struct work *w, const char *q, char *name, size_t nlen,
    char **valp)
{
	const char	*v, *e;
	size_t		 n;

	n = 0;
	if (!isalpha((unsigned char)q[0]) && q[0] != '_')
		return (false);
	while (isalnum((unsigned char)q[n]) || q[n] == '_')
		n++;
	if (q[n] != '=' || n >= nlen)
		return (false);
	memcpy(name, q, n);
	name[n] = '\0';
	v = q + n + 1;
	if (*v == '"' || *v == '\'') {
		if ((e = strchr(v + 1, *v)) == NULL)
			return (false);
		*valp = wstrndup(w, v + 1, (size_t)(e - v - 1));
	} else
		*valp = wstrndup(w, v, strcspn(v, " \t;"));
	return (true);
}

/*
 * The line with $NAME and ${NAME} put in from vars; *unknownp true when
 * one is not known (a variable set by what is not read here, a $1).
 */
static char *
sh_subst(struct work *w, const char *q, const struct shvar *vars, int nv,
    bool *unknownp)
{
	char		*out, name[64];
	const char	*p, *val;
	size_t		 cap, len, n;
	int		 i;
	bool		 brace;

	cap = strlen(q) + 1;
	for (i = 0; i < nv; i++)
		if (vars[i].value != NULL)
			cap += strlen(vars[i].value) * 8;
	out = wcalloc(w, cap + 1, 1);
	len = 0;
	for (p = q; *p != '\0' && len < cap;) {
		if (p[0] != '$') {
			out[len++] = *p++;
			continue;
		}
		brace = p[1] == '{';
		n = 0;
		while (n < sizeof(name) - 1 && (isalnum((unsigned char)p[1 +
		    brace + n]) || p[1 + brace + n] == '_'))
			n++;
		if (n == 0 || (brace && p[1 + brace + n] != '}')) {
			if (unknownp != NULL)
				*unknownp = true;
			out[len++] = *p++;
			continue;
		}
		memcpy(name, p + 1 + brace, n);
		name[n] = '\0';
		val = NULL;
		for (i = nv - 1; i >= 0 && val == NULL; i--)
			if (strcmp(vars[i].name, name) == 0)
				val = vars[i].value;
		if (val == NULL) {
			if (unknownp != NULL)
				*unknownp = true;
			n += 1 + brace + (brace ? 1 : 0);
			memcpy(out + len, p, n < cap - len ? n : cap - len);
			len += n;
			p += n;
			continue;
		}
		len += strlcpy(out + len, val, cap - len);
		p += 1 + brace + n + (brace ? 1 : 0);
	}
	out[len < cap ? len : cap] = '\0';
	return (out);
}

/* Does the line open (1) or close (-1) a block of the shell's? */
static int
sh_block(const char *q)
{
	static const char *const open[] = { "if", "case", "for", "while",
	    "until" };
	static const char *const close[] = { "fi", "esac", "done" };
	size_t	i, n;

	n = strcspn(q, " \t;");
	for (i = 0; i < nitems(open); i++)
		if (n == strlen(open[i]) && strncmp(q, open[i], n) == 0)
			return (1);
	for (i = 0; i < nitems(close); i++)
		if (n == strlen(close[i]) && strncmp(q, close[i], n) == 0)
			return (-1);
	return (0);
}

/*
 * The file the host, or the jail, loads now as its firewall, as kept
 * rules: the script rc.conf's firewall_script names when it is one of
 * the host's own, its ipfw commands taken out of it (the shell's own
 * lines left in as comments); else the file firewall_type names, when
 * it names a file and not a kind of rc.firewall's own.  What applying
 * does itself (flush, set, delete, an option alone) is left in as a
 * comment, and the options before a command (-q, -f) taken off it.
 */
static const char *
rc_ruleset(struct work *w, const char **pathp, const char **errp)
{
	static const char	 note[] = "# left out, applying does it: ";
	static const char	 shnote[] = "# left out, the script's own: ";
	char			*text, *out, *p, *line, *q, *c;
	const char		*type, *script, *file, *rest;
	size_t			 len, n, o;
	long			 num;
	int			 step, e;
	bool			 sh;

	script = rc_value(w, "firewall_script");
	type = rc_value(w, "firewall_type");
	sh = script[0] == '/' && strcmp(script, "/etc/rc.firewall") != 0;
	if (sh)
		file = script;
	else if (type[0] == '/')
		file = type;
	else {
		*errp = type[0] != '\0' ? wfmt(w, "firewall_script is %s and "
		    "firewall_type %s, one of rc.firewall's own rulesets: there "
		    "is no file of rules the firewall loads", script[0] != '\0' ?
		    script : "/etc/rc.firewall", type) : wfmt(w, "rc.conf sets no "
		    "firewall_script of its own nor a firewall_type file: there "
		    "is no file of rules the firewall loads");
		return (NULL);
	}
	*pathp = file;
	if (strcmp(file, opts.ipfw_rules) == 0) {
		*errp = wfmt(w, "%s is %s already: the kept rules are what the "
		    "firewall loads", sh ? "firewall_script" : "firewall_type",
		    file);
		return (NULL);
	}
	step = step_begin(w, STEP_FILE, "read", "%s", file);
	text = scope_slurp(w, file, &len);
	e = errno;
	step_end(w, step, text != NULL, text != NULL ? NULL : "%s",
	    strerror(e));
	if (text == NULL) {
		*errp = wfmt(w, "%s: %s", file, strerror(e));
		return (NULL);
	}
	if (len > IPFW_FILE_MAX) {
		*errp = wfmt(w, "%s: too large for a ruleset", file);
		return (NULL);
	}
	/* A script's lines continued by a backslash, joined. */
	if (sh)
		for (c = text; (c = strstr(c, "\\\n")) != NULL;) {
			n = 2 + strspn(c + 2, " \t");
			if (c > text && (c[-1] == ' ' || c[-1] == '\t'))
				memmove(c, c + n, strlen(c + n) + 1);
			else {
				c[0] = ' ';
				memmove(c + 1, c + n, strlen(c + n) + 1);
			}
		}
	/*
	 * Written on a stream: a variable put in makes a line longer.  The
	 * script's assignments are kept (NAME=value, the variables known
	 * by then put in), so that "cmd=\"ipfw -q add\"" and "$cmd 00010
	 * allow ..." read as the rule they make; a line naming a variable
	 * that is not known is left out, said so.  A rule the script adds
	 * inside an if, case or loop is taken, and said so above it.
	 */
	{
		static const char	 varnote[] = "# left out, a variable "
		    "not known here: ";
		struct shvar	*vars;
		FILE		*fp;
		char		*buf, name[64], *val, *sub;
		size_t		 blen;
		int		 nvars, depth, i;
		bool		 unknown, said;

		vars = wcalloc(w, SHVARS, sizeof(*vars));
		nvars = depth = 0;
		said = false;
		buf = NULL;
		blen = 0;
		if ((fp = open_memstream(&buf, &blen)) == NULL) {
			*errp = wfmt(w, "open_memstream: %s", strerror(errno));
			return (NULL);
		}
		p = text;
		while ((line = strsep(&p, "\n")) != NULL) {
			if (p == NULL && line[0] == '\0')
				break;
			q = line + strspn(line, " \t");
			if (q[0] == '\0' || q[0] == '#') {
				if (sh && q[0] == '#' && q[1] == '!')
					continue;
				fprintf(fp, "%s\n", line);
				continue;
			}
			if (sh) {
				if (sh_block(q) != 0) {
					depth += sh_block(q);
					if (depth < 0)
						depth = 0;
					said = false;
				}
				if (sh_assignment(w, q, name, sizeof(name), &val)) {
					unknown = false;
					val = sh_subst(w, val, vars, nvars, &unknown);
					if (strstr(val, "$(") != NULL || strchr(val,
					    '`') != NULL || unknown)
						val = NULL;
					for (i = 0; i < nvars; i++)
						if (strcmp(vars[i].name, name) == 0)
							break;
					if (i == nvars && nvars < SHVARS)
						nvars++;
					if (i < SHVARS) {
						strlcpy(vars[i].name, name,
						    sizeof(vars[i].name));
						vars[i].value = val;
					}
					fprintf(fp, "%s%s\n", shnote, q);
					continue;
				}
				unknown = false;
				sub = sh_subst(w, q, vars, nvars, &unknown);
				if ((c = script_ipfw(sub)) == NULL) {
					/* The shell's own: kept, as a comment. */
					fprintf(fp, "%s%s\n", shnote, q);
					continue;
				}
				if (unknown) {
					fprintf(fp, "%s%s\n", varnote, q);
					continue;
				}
				if (depth > 0 && !said) {
					fprintf(fp, "# taken from inside the script's "
					    "if, case or loop above: it may add these "
					    "only at times\n");
					said = true;
				}
				q = c;
				q[unshell(q)] = '\0';
			}
			/* ipfw -q add …: the options are applying's. */
			while ((q[0] == '-' && (q[1] == 'q' || q[1] == 'f') &&
			    (q[2] == ' ' || q[2] == '\t')))
				q += 2 + strspn(q + 2, " \t");
			/*
			 * A set of the script's own, as a script that stages
			 * its rules in a set and swaps them in writes them:
			 * applying stages the kept rules itself.  "set N
			 * table|nat64…|nptv6 …" is that object's command,
			 * kept without the set (applying gives it set 1, then
			 * set 0); "add N set S …" the rule without it.
			 */
			{
				char	*t = q, *after;

				if (strncmp(t, "set", 3) == 0 && (t[3] == ' ' ||
				    t[3] == '\t')) {
					t += 3 + strspn(t + 3, " \t");
					if (isdigit((unsigned char)*t)) {
						(void)strtol(t, &after, 10);
						after += strspn(after, " \t");
						if ((strncmp(after, "table ", 6) == 0 ||
						    strncmp(after, "nat64", 5) == 0 ||
						    strncmp(after, "nptv6 ", 6) == 0) &&
						    strstr(after, " all ") == NULL)
							q = after;
					}
				}
				if (kept_rule(q, &num, &rest) && rest != q &&
				    strstr(q, " set ") != NULL &&
				    strstr(q, " set ") < rest) {
					q = wfmt(w, "add %05ld %s", num, wstrdup(w,
					    rest));
				}
			}
			/* Left out: the line as it is written. */
			if (strncmp(q, "flush", 5) == 0 || strncmp(q, "set ",
			    4) == 0 || strncmp(q, "delete ", 7) == 0 ||
			    q[0] == '-') {
				fprintf(fp, "%s%s\n", note, line + strspn(line,
				    " \t"));
				continue;
			}
			fprintf(fp, "%s\n", q);
		}
		if (fclose(fp) != 0 || buf == NULL) {
			free(buf);
			*errp = "out of memory";
			return (NULL);
		}
		out = wstrdup(w, buf);
		free(buf);
	}
	(void)n;
	(void)o;
	return (out);
}

/* The kept rules read, or put in place: as fstab is. */
int
do_ipfw_rules(struct work *w, const struct ipfw_rules_req *rq,
    struct ipfw_rules_rsp *rsp)
{
	const char	*sha, *bad, *e, *rq_text;
	char		*old, *copy, *p, *line;
	size_t		 oldlen, len;
	int		 step, n;

	rsp->has_ok = true;
	rsp->ok = false;
	rq_text = rq->conf_text;
	pthread_mutex_lock(&file_lock);
	step = step_begin(w, STEP_FILE, "read", "%s", opts.ipfw_rules);
	old = file_read(w, &oldlen);
	step_end(w, step, old != NULL || errno == ENOENT, old != NULL ? NULL :
	    "%s", strerror(errno));
	if (old == NULL && errno != ENOENT) {
		rsp->error = wfmt(w, "%s: %s", opts.ipfw_rules, strerror(
		    errno));
		goto out;
	}
	if (old == NULL)
		old = wstrdup(w, "");
	sha = sha_hex(w, old, oldlen);
	rsp->conf_text = wtext(w, old);
	rsp->sha256 = sha;
	if (rq->from_rc) {
		e = NULL;
		if ((p = (char *)(uintptr_t)rc_ruleset(w, &rsp->rc_file,
		    &e)) == NULL) {
			rsp->error = e;
			goto out;
		}
		rsp->conf_text = wtext(w, p);
		rsp->ok = true;
		goto out;
	}
	if (rq->conf_text == NULL) {
		rsp->ok = true;
		goto out;
	}
	if (rq->sha256 == NULL || strcmp(rq->sha256, sha) != 0) {
		rsp->error = "the file is not the one this was made from: "
		    "somebody changed it meanwhile.  Read it again";
		goto out;
	}
	len = strlen(rq->conf_text);
	if (len > IPFW_FILE_MAX || (len > 0 && rq->conf_text[len - 1] !=
	    '\n')) {
		rsp->error = len > IPFW_FILE_MAX ? "too large for a ruleset" :
		    "the last line has to end as the others do";
		goto out;
	}
	/* Rules written with aliases, as ipfw is to read them. */
	{
		const char	*xe = NULL;
		char		*x;

		if ((x = text_expand(w, rq->conf_text, &xe)) == NULL) {
			rsp->error = xe;
			goto out;
		}
		rq_text = x;
		len = strlen(x);
	}
	if (len > IPFW_FILE_MAX) {
		rsp->error = len > IPFW_FILE_MAX ? "too large for a ruleset" :
		    "the last line has to end as the others do";
		goto out;
	}
	/* The sets are the agent's to swap: a line does not name one. */
	copy = wstrdup(w, rq_text);
	p = copy;
	n = 0;
	while ((line = strsep(&p, "\n")) != NULL) {
		n++;
		line += strspn(line, " \t");
		if (strncmp(line, "set ", 4) == 0 || strncmp(line, "flush",
		    5) == 0 || strncmp(line, "delete ", 7) == 0 || line[0] ==
		    '-') {
			rsp->error = wfmt(w, "line %d: the kept rules are "
			    "what there is to be, add and table and nat "
			    "lines: no set, flush, delete or option, which "
			    "applying them does", n);
			goto out;
		}
	}
	if ((bad = file_wrong(w, rq_text, len)) != NULL) {
		rsp->error = bad;
		goto out;
	}
	if (rq->dry_run) {
		rsp->ok = true;
		goto out;
	}
	step = step_begin(w, STEP_FILE, "write", "%s",
	    opts.ipfw_rules);
	e = NULL;
	if (file_write(w, rq_text, len, &e) != 0) {
		rsp->error = e;
		step_end(w, step, false, "%s", e);
		goto out;
	}
	step_end(w, step, true, "the one before it is kept as %s.arcana-old",
	    opts.ipfw_rules);
	rsp->conf_text = wtext(w, wstrdup(w, rq_text));
	rsp->sha256 = sha_hex(w, rq_text, len);
	rsp->ok = true;
out:
	pthread_mutex_unlock(&file_lock);
	return (0);
}

/* Is the verb one of what ipfw has beside its rules? */
static bool
object_verb(const char *verb)
{
	static const char *const verbs[] = { "table", "nat", "nat64lsn",
	    "nat64stl", "nat64clat", "nptv6", "pipe", "queue", "sched" };
	size_t	i;

	for (i = 0; i < nitems(verbs); i++)
		if (strcmp(verb, verbs[i]) == 0)
			return (true);
	return (false);
}

/* What is wrong with the job, or NULL. */
const char *
ipfw_check(const struct arc_job_spec *sp)
{
	const char	*verb;
	size_t		 i;

	verb = sp->verb != NULL ? sp->verb : "";
	if (strcmp(verb, "add") == 0 || strcmp(verb, "managed-add") == 0) {
		if (strcmp(verb, "managed-add") == 0 &&
		    (!sp->safe || !sp->live || !sp->persist))
			return ("managed-add requires a live safe job with "
			    "persistence (-s ipfw managed-add)");
		if (sp->names.n < 2 || sp->names.n > IPFW_WORDS ||
		    !number_ok(sp->names.v[0]))
			return ("a rule is its number, 1 to 65534, and then "
			    "its words");
		for (i = 1; i < sp->names.n; i++)
			if (!word_ok(sp->names.v[i]))
				return ("a rule's words are ipfw's: letters, "
				    "digits and . _ : / , - { } ! ( ) = and "
				    "the like, with no quotes and nothing a "
				    "shell would read");
		if (strcmp(sp->names.v[1], "set") == 0)
			return ("a rule is not given a set here: the sets "
			    "are how the kept rules are applied");
		if (!sp->live && !sp->persist)
			return ("say live, persist or both");
	} else if (strcmp(verb, "replace") == 0) {
		if (sp->names.n < 3 || sp->names.n > IPFW_WORDS + 1 ||
		    !number_ok(sp->names.v[0]) || !number_ok(sp->names.v[1]))
			return ("a rule replaced is named by its number, then "
			    "the new one's number, 1 to 65534, and its words");
		for (i = 2; i < sp->names.n; i++)
			if (!word_ok(sp->names.v[i]))
				return ("a rule's words are ipfw's: letters, "
				    "digits and . _ : / , - { } ! ( ) = [ ] and "
				    "the like, with no quotes: ipfw is given them "
				    "without a shell");
		if (strcmp(sp->names.v[2], "set") == 0)
			return ("a rule is not given a set here: the sets "
			    "are how the kept rules are applied");
		if (!sp->live && !sp->persist)
			return ("say live, persist or both");
		if (sp->safe)
			return ("a rule replaced is not put back by itself: "
			    "apply the kept rules in safe mode instead");
		/* The old rule's words, to tell it from another of its
		 * number: one line, ipfw's words or aliases. */
		if (sp->text != NULL && (strlen(sp->text) > 4096 ||
		    strcspn(sp->text, "\n\r#") != strlen(sp->text)))
			return ("the old rule's words are one line, with no #");
	} else if (strcmp(verb, "delete") == 0) {
		if (sp->names.n < 1 || sp->names.n > IPFW_WORDS ||
		    !number_ok(sp->names.v[0]))
			return ("name the rule to delete by its number, and by "
			    "its words when the number has several");
		for (i = 1; i < sp->names.n; i++)
			if (!word_ok(sp->names.v[i]))
				return ("a rule's words are ipfw's: letters, "
				    "digits and . _ : / , - { } ! ( ) = and "
				    "the like, with no quotes");
		if (!sp->live && !sp->persist)
			return ("say live, persist or both");
		if (sp->safe)
			return ("a rule deleted is not put back by itself: "
			    "apply the kept rules in safe mode instead");
	} else if (strcmp(verb, "renumber") == 0) {
		if (sp->names.n < 2 || sp->names.n % 2 != 0 || sp->names.n > 64)
			return ("renumber takes pairs of numbers, from and to, "
			    "up to 32 of them");
		for (i = 0; i < sp->names.n; i++)
			if (!number_ok(sp->names.v[i]))
				return ("a rule's number is 1 to 65534");
		for (i = 0; i + 1 < sp->names.n; i += 2)
			if (strcmp(sp->names.v[i], sp->names.v[i + 1]) == 0)
				return ("a rule renumbered gets another number");
		if (!sp->live && !sp->persist)
			return ("say live, persist or both");
		if (sp->safe)
			return ("rules renumbered are not put back by themselves");
	} else if (strcmp(verb, "alias") == 0) {
		if (sp->names.n < 2 || !alias_name_ok(sp->names.v[0]))
			return ("an alias is its name (letters, digits, _), and "
			    "addr, ports or value with what it is, or delete");
		if (strcmp(sp->names.v[1], "delete") == 0) {
			if (sp->names.n != 2)
				return ("an alias deleted is named alone");
		} else if (strcmp(sp->names.v[1], "addr") == 0) {
			if (sp->names.n < 3)
				return ("an address list has an address or a "
				    "network at least");
			for (i = 2; i < sp->names.n; i++)
				if (!prefix_ok(sp->names.v[i]))
					return ("an address list is of addresses "
					    "and networks (10.0.0.0/8, "
					    "2001:db8::/32)");
		} else if (strcmp(sp->names.v[1], "ports") == 0) {
			if (sp->names.n != 3 || strspn(sp->names.v[2],
			    "0123456789,-") != strlen(sp->names.v[2]))
				return ("a port list is ports and ranges with "
				    "commas between: 80,443,8000-8080");
		} else if (strcmp(sp->names.v[1], "value") == 0) {
			if (sp->names.n != 3 || !word_ok(sp->names.v[2]) ||
			    sp->names.v[2][0] == '$')
				return ("a value is one word of ipfw's: an "
				    "interface, an address, a number");
		} else
			return ("an alias is addr, ports or value");
		if (sp->safe)
			return ("an alias is not taken back by itself");
	} else if (strcmp(verb, "apply") == 0 || strcmp(verb, "enable") == 0 ||
	    strcmp(verb, "disable") == 0) {
		if (sp->names.n != 0)
			return ("apply, enable and disable take nothing");
	} else if (strcmp(verb, "zero") == 0) {
		if (sp->names.n > 1 || (sp->names.n == 1 && !number_ok(
		    sp->names.v[0])))
			return ("zero takes a rule's number, or nothing");
		if (sp->safe)
			return ("counters cleared are not brought back");
	} else if (object_verb(verb)) {
		/*
		 * What a rule names and is not one: a table and what is
		 * in it, a NAT instance, a pipe.  The words are ipfw's.
		 */
		if (sp->names.n < 2 || sp->names.n > IPFW_WORDS)
			return ("name it, and say what to do with it: table "
			    "T46 add 10.0.0.1, nat 1 config if em0, pipe 1 "
			    "config bw 10Mbit/s");
		for (i = 0; i < sp->names.n; i++)
			if (!word_ok(sp->names.v[i]))
				return ("the words are ipfw's: letters, "
				    "digits and . _ : / , - and the like");
		if (strcmp(sp->names.v[0], "all") == 0)
			return ("one at a time: not all of them at once");
		if (strcmp(verb, "nat64lsn") == 0)
			return (nat64_check(sp));
		/* A table's entry added or deleted, or a table made, is
		 * taken back by the host (ipfw_table_undo()); one entry a
		 * job, so that the undo is exactly the change. */
		if (sp->safe && !(strcmp(verb, "table") == 0 &&
		    ((strcmp(sp->names.v[1], "add") == 0 && (sp->names.n == 3 ||
		    sp->names.n == 4)) || (strcmp(sp->names.v[1], "delete") ==
		    0 && sp->names.n == 3) || strcmp(sp->names.v[1], "create") ==
		    0)))
			return ("it is not taken back by itself: in safe mode a "
			    "table's entry is added or deleted one a job, or a "
			    "table made");
	} else
		return ("an ipfw job is add, managed-add, delete, renumber, alias, apply, "
		    "enable, disable, zero, or table, nat, nat64lsn, nat64stl, "
		    "nat64clat, nptv6, pipe, queue, sched with their words");
	return (NULL);
}

char *
ipfw_title(const struct arc_job_spec *sp)
{
	char	*t, *all;
	size_t	 i, len;

	len = 16;
	for (i = 0; i < sp->names.n; i++)
		len += strlen(sp->names.v[i]) + 1;
	if ((all = calloc(1, len)) == NULL)
		return (NULL);
	for (i = 0; i < sp->names.n; i++) {
		strlcat(all, " ", len);
		strlcat(all, sp->names.v[i], len);
	}
	if (asprintf(&t, "ipfw %s%s%s", sp->verb != NULL ? sp->verb : "?", all,
	    strcmp(sp->verb != NULL ? sp->verb : "", "add") == 0 || strcmp(
	    sp->verb != NULL ? sp->verb : "", "delete") == 0 || strcmp(
	    sp->verb != NULL ? sp->verb : "", "renumber") == 0 ? sp->live &&
	    sp->persist ? " (now, and kept)" : sp->persist ? " (kept)" :
	    " (now)" : sp->persist ? " (kept)" : "") == -1)
		t = NULL;
	free(all);
	return (t);
}

/* ---- The kernel's rules, one by one --------------------------------- */

/*
 * The kept rules become set 0's: Apply swaps them in there, and a rule
 * added now goes there.  The other sets are not touched here: SD-WAN's
 * own, the rules Apply holds back in set 1, the default rule's 31.
 * ipfw has no name for one rule among several of a number, so a rule
 * is picked by its number and its words; a change at a number is one
 * script of ipfw's, its rules checked first by ipfw -n, and the
 * number's rules are put back as they were listed when the kernel
 * refuses a line of it after all.
 */
#define	SCRIPT_MAX	(4 * 1024 * 1024)	/* a ruleset, for ipfw -n */
#define	SCRIPT_OVERHEAD	64
#define	SCRIPT_RULE_OVERHEAD 24

struct liverule {
	long		 num;
	const char	*text;	/* exact listing for identity and order */
	const char	*input;	/* syntax for ipfw to read again */
};

static const char *
rule_input(struct work *w, const char *text)
{
	char	*copy;

	if (strstr(text, "extension header:") == NULL)
		return (text);
	copy = wstrdup(w, text);
	return (ipfw_ext6_input(copy) ? copy : NULL);
}

/*
 * Set 0's rules of a number, or of every number (0) but the default.
 * How many, or -1 when ipfw could not be asked.
 */
static int
live_rules(struct work *w, long num, struct liverule **outp)
{
	struct liverule	*v, *nv;
	struct execres	 res;
	char		*argv[5], *text, *p, *line, *end;
	long		 set;
	int		 n, cap;

	*outp = NULL;
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-S";
	argv[2] = (char *)(uintptr_t)"list";
	argv[3] = num > 0 ? wfmt(w, "%ld", num) : NULL;
	argv[4] = NULL;
	n = run_read_max(w, scope_argv(w, argv), &res, 16 * 1024 * 1024);
	if (res.truncated)
		return (-1);
	if (n != 0) {
		/* A number with no rule is not a failure. */
		if (num > 0 && ((res.err != NULL && strstr(res.err,
		    "does not exist") != NULL) || (res.out != NULL &&
		    strstr(res.out, "does not exist") != NULL)))
			return (0);
		return (-1);
	}
	text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	cap = 16;
	v = wcalloc(w, (size_t)cap, sizeof(*v));
	n = 0;
	p = text;
	while ((line = strsep(&p, "\n")) != NULL) {
		if (strncmp(line, "# DISABLED ", 11) == 0)
			line += 11;
		if (!isdigit((unsigned char)line[0]))
			continue;
		if (n == cap) {
			nv = wcalloc(w, (size_t)cap * 2, sizeof(*nv));
			memcpy(nv, v, (size_t)n * sizeof(*v));
			v = nv;
			cap *= 2;
		}
		v[n].num = strtol(line, &end, 10);
		end += strspn(end, " ");
		set = 0;
		if (strncmp(end, "set ", 4) == 0) {
			set = strtol(end + 4, &end, 10);
			end += strspn(end, " ");
		}
		/* A number out of ipfw's range (a jail's ipfw says what its
		 * root has it say) is no rule: renumber() indexes by it. */
		if (set != 0 || v[n].num < 1 || v[n].num >= 65535 ||
		    (num > 0 && v[n].num != num))
			continue;
		v[n].text = end;
		if ((v[n].input = rule_input(w, end)) == NULL)
			return (-1);
		n++;
	}
	*outp = v;
	return (n);
}

/*
 * Rules as ipfw writes them back, read by ipfw -n, which asks nothing
 * of the kernel: out[i] the words of rule nums[i] texts[i].  0 when ipfw
 * took every one; -1 and why when it stopped at one.
 */
static int
ipfw_norm(struct work *w, int n, const long *nums, const char *const *texts,
    const char **out, const char **errp)
{
	struct execres	 res;
	struct ms	 m;
	char		*in, *argv[4], *t, *p, *line;
	size_t		 len, off;
	int		 i, k, rc;

	for (i = 0; i < n; i++)
		out[i] = NULL;
	if (n == 0)
		return (0);
	len = 1;
	for (i = 0; i < n; i++) {
		/* A script's # begins a comment: not a rule's words. */
		if (strchr(texts[i], '#') != NULL || strchr(texts[i], '\n') !=
		    NULL) {
			*errp = wfmt(w, "rule %ld has a # in its words, which "
			    "ipfw reads as a comment in a script", nums[i]);
			return (-1);
		}
		len += strlen(texts[i]) + SCRIPT_RULE_OVERHEAD;
	}
	if (len > SCRIPT_MAX) {
		*errp = "too many rules to check at once";
		return (-1);
	}
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (-1);
	}
	for (i = 0; i < n; i++)
		fprintf(m.fp, "add %ld %s\n", nums[i], texts[i]);
	if ((in = ms_close(w, &m, &off)) == NULL) {
		*errp = "out of memory";
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)"/dev/stdin";
	argv[3] = NULL;
	exec_set_stdin(in, off);
	rc = run_read_max(w, scope_argv(w, argv), &res, 2 * SCRIPT_MAX);
	if (res.truncated) {
		*errp = "ipfw -n output was truncated";
		return (-1);
	}
	t = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	k = 0;
	for (p = t; (line = strsep(&p, "\n")) != NULL && k < n;) {
		if (!isdigit((unsigned char)line[0]))
			continue;
		line += strspn(line, "0123456789");
		out[k++] = line + strspn(line, " ");
	}
	if (rc != 0 || k < n) {
		*errp = res.errlen > 0 ? wtext(w, wstrndup(w, res.err,
		    strcspn(res.err, "\n"))) : rc == 0 ? wfmt(w, "ipfw -n wrote "
		    "back %d of the %d rules", k, n) : wtext(w, exec_error(w,
		    &res, "ipfw -n"));
		return (-1);
	}
	return (0);
}

/* ipfw reading its commands, a line each, from the script (ipfw -q). */
static int
ipfw_script(struct work *w, const char *script, const char **errp)
{
	struct execres	 res;
	char		*argv[4];

	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-q";
	argv[2] = (char *)(uintptr_t)"/dev/stdin";
	argv[3] = NULL;
	exec_set_stdin(script, strlen(script));
	if (run_exec(w, scope_argv(w, argv), &res) != 0) {
		*errp = scope_missing(w, &res, "ipfw", NULL);
		if (*errp == NULL)
			*errp = res.errlen > 0 ? wtext(w, wstrndup(w, res.err,
			    strcspn(res.err, "\n"))) : wtext(w, exec_error(w,
			    &res, "ipfw"));
		return (-1);
	}
	return (0);
}

/*
 * Which of a number's rules lv is the one of these words: the same
 * text, or the same once ipfw -n has written them. A rollback needs
 * that match. A requested edit can use the only rule of a number when
 * it has no usable words. Return -1 with the reason if no rule matches.
 */
static int
live_pick(struct work *w, long num, const struct liverule *lv, int nl,
    const char *words, bool exact, const char **errp)
{
	const char	*nw, *e;
	int		 i;

	if (nl <= 0) {
		*errp = wfmt(w, "there is no rule %ld now", num);
		return (-1);
	}
	if (words != NULL && words[0] != '\0') {
		for (i = 0; i < nl; i++)
			if (strcmp(lv[i].text, words) == 0)
				return (i);
		/* Words ipfw reads, and none of the rules: not this one. */
		if (ipfw_norm(w, 1, &num, &words, &nw, &e) == 0) {
			for (i = 0; i < nl; i++)
				if (strcmp(lv[i].text, nw) == 0)
					return (i);
			*errp = wfmt(w, "%s rule %ld now has these words: "
			    "nothing was changed", nl == 1 ? "the" : "no",
			    num);
			if (nl == 1)
				*errp = wfmt(w, "rule %ld now is \"%s\", not "
				    "these words: nothing was changed", num,
				    lv[0].text);
			return (-1);
		}
		if (exact) {
			*errp = e;
			return (-1);
		}
	}
	/* No words, or words ipfw cannot read here (aliases): the only
	 * rule of the number. */
	if (nl == 1)
		return (0);
	*errp = words != NULL && words[0] != '\0' ? wfmt(w, "%d rules %ld "
	    "now, none of them these words: nothing was changed", nl, num) :
	    wfmt(w, "%d rules %ld now: say which, by its words; nothing was "
	    "changed", nl, num);
	return (-1);
}

/* lv's rules as an ipfw script's add lines, at num. */
static size_t
add_lines(char *buf, size_t len, long num, const struct liverule *lv,
    int nl, int skip)
{
	size_t	off;
	int	i;

	off = 0;
	for (i = 0; i < nl; i++)
		if (i != skip)
			off += (size_t)snprintf(buf + off, len > off ? len - off :
			    0, "add %ld %s\n", num, lv[i].input);
	return (off);
}

/*
 * At num, set 0's rules lv become lv but drop (-1: none dropped), and
 * words are added at to (words NULL: none).  Checked whole by ipfw -n
 * first; then one script: the number deleted, the others added again,
 * the new one last.  If the kernel refuses a line after all, the
 * number's rules are put back as they were listed.
 */
static int
live_redo(struct work *w, long num, const struct liverule *lv, int nl,
    int drop, long to, const char *words, const char **errp)
{
	long		*nums;
	const char	**texts, **out, *e, *e2;
	char		*script, *back;
	size_t		 len, off;
	int		 i, n;

	nums = wcalloc(w, (size_t)nl + 2, sizeof(*nums));
	texts = wcalloc(w, (size_t)nl + 2, sizeof(*texts));
	out = wcalloc(w, (size_t)nl + 2, sizeof(*out));
	n = 0;
	len = SCRIPT_OVERHEAD;
	for (i = 0; i < nl; i++) {
		len += strlen(lv[i].text) + SCRIPT_RULE_OVERHEAD;
		if (i == drop)
			continue;
		nums[n] = num;
		texts[n++] = lv[i].input;
	}
	if (words != NULL) {
		nums[n] = to;
		texts[n++] = words;
		len += strlen(words) + SCRIPT_RULE_OVERHEAD;
	}
	if (ipfw_norm(w, n, nums, texts, out, &e) != 0) {
		*errp = wfmt(w, "ipfw does not take %s, so nothing was "
		    "changed: %s", words != NULL ? "the rule" : "the rules left",
		    e);
		return (-1);
	}
	if (len > SCRIPT_MAX) {
		*errp = wfmt(w, "rule %ld has too many rules to change at once",
		    num);
		return (-1);
	}
	script = wcalloc(w, len, 1);
	off = 0;
	if (nl > 0)
		off += (size_t)snprintf(script, len, "set 0 delete %ld\n", num);
	off += add_lines(script + off, len - off, num, lv, nl, drop);
	if (words != NULL)
		off += (size_t)snprintf(script + off, len - off, "add %ld %s\n",
		    to, words);
	if (ipfw_script(w, script, &e) == 0)
		return (0);
	if (nl == 0) {
		*errp = wfmt(w, "ipfw did not take it: %s", e);
		return (-1);
	}
	/* As they were: the number emptied, its rules added again. */
	back = wcalloc(w, len, 1);
	off = (size_t)snprintf(back, len, "set 0 delete %ld\n", num);
	(void)add_lines(back + off, len - off, num, lv, nl, -1);
	if (ipfw_script(w, back, &e2) != 0)
		*errp = wtext(w, wfmt(w, "ipfw did not take it: %s; and rule "
		    "%ld could not be put back as it was (%s): its rules were: "
		    "%s", e, num, e2, back + strcspn(back, "\n") + 1));
	else
		*errp = wtext(w, wfmt(w, "ipfw did not take it: %s; rule %ld "
		    "was put back as it was", e, num));
	return (-1);
}

/*
 * Set 0's rules of from moved to to, which has none: added there first,
 * then from deleted, so there is no moment without them; if the kernel
 * refuses a line, to is emptied again and from is as it was.
 */
static int
live_move(struct work *w, long from, long to, const struct liverule *lv,
    int nl, const char **errp)
{
	long		*nums;
	const char	**texts, **out, *e, *e2;
	char		*script;
	size_t		 len, off;
	int		 i;

	nums = wcalloc(w, (size_t)nl + 1, sizeof(*nums));
	texts = wcalloc(w, (size_t)nl + 1, sizeof(*texts));
	out = wcalloc(w, (size_t)nl + 1, sizeof(*out));
	len = 64;
	for (i = 0; i < nl; i++) {
		nums[i] = to;
		texts[i] = lv[i].input;
		len += strlen(lv[i].text) + 24;
	}
	if (ipfw_norm(w, nl, nums, texts, out, &e) != 0) {
		*errp = wfmt(w, "ipfw does not take rule %ld at %ld, so nothing "
		    "was changed: %s", from, to, e);
		return (-1);
	}
	if (len > SCRIPT_MAX) {
		*errp = wfmt(w, "rule %ld has too many rules to move at once",
		    from);
		return (-1);
	}
	script = wcalloc(w, len, 1);
	off = add_lines(script, len, to, lv, nl, -1);
	(void)snprintf(script + off, len - off, "set 0 delete %ld\n", from);
	if (ipfw_script(w, script, &e) == 0)
		return (0);
	if (ipfw_script(w, wfmt(w, "set 0 delete %ld\n", to), &e2) != 0)
		*errp = wtext(w, wfmt(w, "ipfw did not take it: %s; and %ld, "
		    "where rule %ld was being copied, could not be emptied "
		    "again (%s): look at both", e, to, from, e2));
	else
		*errp = wtext(w, wfmt(w, "ipfw did not take it: %s; rule %ld "
		    "is as it was", e, from));
	return (-1);
}

/* ---- The kept rules, one by one -------------------------------------- */

/* The kept file's lines, in order; how many.  NULL text: none. */
static int
kept_lines(struct work *w, char *text, char ***linesp)
{
	char	**v, *p, *line;
	int	  n, cap;

	n = 0;
	cap = 1;
	for (p = text; p != NULL && *p != '\0'; p++)
		if (*p == '\n')
			cap++;
	v = wcalloc(w, (size_t)cap + 1, sizeof(*v));
	p = text;
	while (p != NULL && *p != '\0' && (line = strsep(&p, "\n")) != NULL &&
	    n < cap)
		v[n++] = line;
	*linesp = v;
	return (n);
}

/*
 * The kept rule of a number with these words: its line's place among
 * lines, and the place of its own words' line just before it (-1 for
 * none).  *atp -1 when the number has no kept rule.  The same words, as
 * kept or as their own, or the same once ipfw -n has written both, or
 * the number's only rule; -1 and why when several are kept and it
 * cannot be told which.
 */
static int
kept_pick(struct work *w, char **lines, int nlines, long num,
    const char *words, int *atp, int *srcp, const char **errp)
{
	const char	*rest, *nw, *e, *at_rest[64], **out;
	long		 n, nums[64];
	int		 i, at[64], nat;

	*atp = *srcp = -1;
	nat = 0;
	for (i = 0; i < nlines && nat < (int)nitems(at); i++)
		if (kept_rule(lines[i], &n, &rest) && n == num) {
			at_rest[nat] = rest;
			at[nat++] = i;
		}
	if (nat == 0)
		return (0);
#define	SRC_OF(k)	(at[k] > 0 && src_rule(lines[at[k] - 1], &n, &rest) && \
	    n == num ? at[k] - 1 : -1)
	if (words != NULL && words[0] != '\0') {
		for (i = 0; i < nat; i++)
			if (strcmp(at_rest[i], words) == 0 || (SRC_OF(i) >= 0 &&
			    src_rule(lines[SRC_OF(i)], &n, &rest) && strcmp(rest,
			    words) == 0))
				goto found;
		/* As ipfw writes them: words and the kept lines alike. */
		out = wcalloc(w, (size_t)nat + 1, sizeof(*out));
		for (i = 0; i < nat; i++)
			nums[i] = num;
		if (ipfw_norm(w, 1, &num, &words, &nw, &e) == 0 &&
		    ipfw_norm(w, nat, nums, at_rest, out, &e) == 0) {
			for (i = 0; i < nat; i++)
				if (strcmp(out[i], nw) == 0)
					goto found;
			/* Words ipfw reads, and none of the kept rules. */
			*errp = wfmt(w, "no kept rule %ld has these words: "
			    "nothing was changed", num);
			return (-1);
		}
	}
	if (nat == 1) {
		i = 0;
		goto found;
	}
	*errp = words != NULL && words[0] != '\0' ? wfmt(w, "%d kept rules "
	    "%ld, none of them these words: nothing was changed", nat, num) :
	    wfmt(w, "%d kept rules %ld: say which, by its words; nothing was "
	    "changed", nat, num);
	return (-1);
found:
	*atp = at[i];
	*srcp = SRC_OF(i);
#undef	SRC_OF
	return (0);
}

/*
 * One kept rule of a number taken out of the kept file, picked as
 * kept_pick does, with its own words' line; with dry, only whether it
 * can be told.  0 when the number has no kept rule too.
 */
static int
kept_drop_one(struct work *w, long num, const char *words, bool dry,
    const char **errp)
{
	char	*old, *out, **lines;
	size_t	 oldlen, len;
	int	 nl, i, at, src, rc;

	pthread_mutex_lock(&file_lock);
	if ((old = file_read(w, &oldlen)) == NULL) {
		rc = errno == ENOENT ? 0 : -1;
		if (rc != 0)
			*errp = wfmt(w, "%s: %s", opts.ipfw_rules,
			    strerror(errno));
		pthread_mutex_unlock(&file_lock);
		return (rc);
	}
	nl = kept_lines(w, old, &lines);
	if (kept_pick(w, lines, nl, num, words, &at, &src, errp) != 0) {
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	if (at < 0 || dry) {
		pthread_mutex_unlock(&file_lock);
		return (0);
	}
	out = wcalloc(w, oldlen + 2, 1);
	len = 0;
	for (i = 0; i < nl; i++)
		if (i != at && i != src)
			len += (size_t)snprintf(out + len, oldlen + 2 - len,
			    "%s\n", lines[i]);
	rc = file_write(w, out, len, errp);
	pthread_mutex_unlock(&file_lock);
	return (rc);
}

/*
 * The kept rules of one number given another, which has none (with
 * their own words' lines); their place in the file moves with the
 * number, so the file stays in the order of the numbers.
 */
static char *
kept_renumber(struct work *w, char *text, long from, long to,
    const char **errp)
{
	struct ms	 m;
	char		*out, **lines, *moved;
	const char	*rest;
	size_t		 mlen;
	long		 n;
	int		 nl, i;
	bool		 put;
	nl = kept_lines(w, text, &lines);
	for (i = 0; i < nl; i++)
		if (kept_rule(lines[i], &n, &rest) && n == to) {
			*errp = wfmt(w, "kept rule %ld is there already: it is "
			    "moved first", to);
			return (NULL);
		}
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (NULL);
	}
	for (i = 0; i < nl; i++) {
		if (src_rule(lines[i], &n, &rest) && n == from)
			fprintf(m.fp, "#arcana add %05ld %s\n", to, rest);
		else if (kept_rule(lines[i], &n, &rest) && n == from)
			fprintf(m.fp, "add %05ld %s\n", to, rest);
	}
	if ((moved = ms_close(w, &m, &mlen)) == NULL || !ms_open(&m)) {
		*errp = "out of memory";
		return (NULL);
	}
	put = mlen == 0;
	for (i = 0; i < nl; i++) {
		if ((src_rule(lines[i], &n, &rest) || kept_rule(lines[i], &n,
		    &rest)) && n == from)
			continue;
		if (!put && (kept_rule(lines[i], &n, &rest) || src_rule(
		    lines[i], &n, &rest)) && n > to) {
			fputs(moved, m.fp);
			put = true;
		}
		fprintf(m.fp, "%s\n", lines[i]);
	}
	if (!put)
		fputs(moved, m.fp);
	if ((out = ms_close(w, &m, NULL)) == NULL)
		*errp = "out of memory";
	return (out);
}

/*
 * The kept file with a rule put in at its number, or the rules of a
 * number taken out.  0, or -1 and why.
 */
static int
kept_change_src(struct work *w, long num, const char *rule, const char *src,
    long remove, const char *was, bool preview_add, struct ipfw_job_change *change,
    const char **errp)
{
	struct ms	 m;
	char		*old, *out, *p, *line, **lines;
	const char	*rest;
	size_t		 oldlen, len;
	long		 n;
	bool		 done;
	int		 rc;

	pthread_mutex_lock(&file_lock);
	old = file_read(w, &oldlen);
	if (old == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s: %s", opts.ipfw_rules, strerror(errno));
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	if (old == NULL)
		old = wstrdup(w, "");
	if (remove != 0) {
		int	nl, i, at, source;

		nl = kept_lines(w, old, &lines);
		if (kept_pick(w, lines, nl, remove, was, &at, &source, errp) !=
		    0) {
			pthread_mutex_unlock(&file_lock);
			return (-1);
		}
		out = wcalloc(w, oldlen + 2, 1);
		len = 0;
		for (i = 0; i < nl; i++)
			if (i != at && i != source)
				len += (size_t)snprintf(out + len, oldlen + 2 -
				    len, "%s\n", lines[i]);
		old = out;
		oldlen = len;
	}
	/*
	 * The first rule kept, with no rule kept yet: the kernel's rules
	 * are kept first, so that applying the kept rules keeps what the
	 * host runs with, and does not take it all away for the one.
	 */
	done = rule == NULL;
	if (rule != NULL && have()) {
		struct liverule	*lv;
		int		 nl, i;
		bool		 any = false;

		for (p = old; !any && p != NULL && *p != '\0';) {
			line = p;
			p = strchr(p, '\n');
			if (p != NULL)
				*p++ = '\0';
			any = kept_rule(line, &n, &rest);
			if (p != NULL)
				p[-1] = '\n';
		}
		nl = any ? 0 : live_rules(w, 0, &lv);
		if (nl < 0) {
			*errp = "ipfw could not provide the live rules for the "
			    "initial kept ruleset";
			pthread_mutex_unlock(&file_lock);
			return (-1);
		}
		if (!any && (nl > 0 || preview_add)) {
			const char	*nr, *e;
			char		*seed;
			size_t		 soff;
			int		 same = -1;

			/* The live add appends after its peers. During preview
			 * that copy does not exist in the listing yet. */
			if (!preview_add && nl > 0) {
				for (i = nl - 1; i >= 0; i--)
					if (lv[i].num == num &&
					    strcmp(lv[i].text, rule) == 0) {
						same = i;
						break;
					}
				if (same < 0 && ipfw_norm(w, 1, &num, &rule,
				    &nr, &e) == 0)
					for (i = nl - 1; i >= 0; i--)
						if (lv[i].num == num &&
						    strcmp(lv[i].text, nr) == 0) {
							same = i;
							break;
						}
			}
			if (!ms_open(&m)) {
				*errp = "out of memory";
				pthread_mutex_unlock(&file_lock);
				return (-1);
			}
			fprintf(m.fp, "%s%s# The kernel's rules when the first "
			    "rule was kept, by Arcana: the kept rules are the "
			    "whole ruleset once applied.\n", old, oldlen > 0 &&
			    old[oldlen - 1] != '\n' ? "\n" : "");
			for (i = 0; i < nl; i++) {
				if (i == same && src != NULL)
					fprintf(m.fp, "#arcana add %05ld %s\n",
					    num, src);
				fprintf(m.fp, "add %05ld %s\n", lv[i].num,
				    i == same ? rule : lv[i].input);
			}
			done = same >= 0;
			if ((seed = ms_close(w, &m, &soff)) == NULL) {
				*errp = "out of memory";
				pthread_mutex_unlock(&file_lock);
				return (-1);
			}
			old = seed;
			oldlen = soff;
		}
	}
	if (!ms_open(&m)) {
		*errp = "out of memory";
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	p = old;
	while (p != NULL && *p != '\0' && (line = strsep(&p, "\n")) != NULL) {
		/* A rule's own words go with it when it is deleted. */
		if (src_rule(line, &n, &rest) && rule == NULL && n == num)
			continue;
		if (kept_rule(line, &n, &rest) || src_rule(line, &n, &rest)) {
			/* Deleted: every line of the number goes. */
			if (rule == NULL && n == num)
				continue;
			/* Added: before the first of a higher number. */
			if (!done && n > num) {
				if (src != NULL)
					fprintf(m.fp, "#arcana add %05ld %s\n",
					    num, src);
				fprintf(m.fp, "add %05ld %s\n", num, rule);
				done = true;
			}
		}
		fprintf(m.fp, "%s\n", line);
	}
	if (!done) {
		if (src != NULL)
			fprintf(m.fp, "#arcana add %05ld %s\n", num, src);
		fprintf(m.fp, "add %05ld %s\n", num, rule);
	}
	if ((out = ms_close(w, &m, &len)) == NULL) {
		*errp = "out of memory";
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	rc = file_write_tracked(w, out, len, change, errp);
	pthread_mutex_unlock(&file_lock);
	return (rc);
}

/* ---- Aliases --------------------------------------------------------- */


static bool
alias_name_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || isdigit((unsigned char)s[0]) ||
	    strlen(s) > 32)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_')
			return (false);
	return (true);
}

/* "#arcana add 01000 words": a rule's own words, aliases and all. */
static bool
src_rule(const char *line, long *nump, const char **restp)
{
	const char	*p = line + strspn(line, " \t");

	if (strncmp(p, "#arcana ", 8) != 0)
		return (false);
	return (kept_rule(p + 8, nump, restp));
}

/* The aliases of the kept text; an address list's entries from its
 * table's lines. */
static size_t
aliases_of(struct work *w, const char *text, struct alias *a, size_t max)
{
	char	*copy, *p, *line, *sp, *k[4];
	size_t	 n = 0, i;
	int	 nk;

	if (text == NULL)
		return (0);
	copy = wstrdup(w, text);
	for (p = copy; (line = strsep(&p, "\n")) != NULL && n < max; ) {
		line += strspn(line, " \t");
		if (strncmp(line, "#arcana alias ", 14) != 0)
			continue;
		sp = line + 14;
		for (nk = 0; nk < 3 && (k[nk] = strsep(&sp, " \t")) != NULL;
		    nk++)
			if (*k[nk] == '\0')
				nk--;
		if (nk < 2 || !alias_name_ok(k[0]))
			continue;
		memset(&a[n], 0, sizeof(a[n]));
		strlcpy(a[n].name, k[0], sizeof(a[n].name));
		strlcpy(a[n].kind, k[1], sizeof(a[n].kind));
		a[n].value = wstrdup(w, nk > 2 ? k[2] : "");
		if (sp != NULL && strcmp(a[n].kind, "addr") != 0)
			a[n].value = wfmt(w, "%s %s", a[n].value, sp);
		n++;
	}
	/* An address list: what its table's lines add. */
	copy = wstrdup(w, text);
	for (p = copy; (line = strsep(&p, "\n")) != NULL; ) {
		char	tn[64], ad[80];

		line += strspn(line, " \t");
		if (sscanf(line, "table %63s add %79s", tn, ad) != 2)
			continue;
		for (i = 0; i < n; i++)
			if (strcmp(a[i].kind, "addr") == 0 && strcmp(a[i].name,
			    tn) == 0)
				a[i].value = a[i].value[0] == '\0' ? wstrdup(w,
				    ad) : wfmt(w, "%s %s", a[i].value, ad);
	}
	return (n);
}

/*
 * A rule's words with its aliases put in: $list as table(list), $ports
 * and $value as what they are.  NULL with why in *errp for one that
 * there is not.
 */
static const char **
expand(struct work *w, const struct alias *a, size_t na,
    const char *const *words, size_t nw, const char **errp)
{
	const char	**out;
	size_t		  i, k;

	out = wcalloc(w, nw + 1, sizeof(*out));
	for (i = 0; i < nw; i++) {
		if (words[i][0] != '$') {
			out[i] = words[i];
			continue;
		}
		for (k = 0; k < na && strcmp(a[k].name, words[i] + 1) != 0; k++)
			;
		if (k == na) {
			*errp = wfmt(w, "%s: there is no such alias", words[i]);
			return (NULL);
		}
		out[i] = strcmp(a[k].kind, "addr") == 0 ? wfmt(w, "table(%s)",
		    a[k].name) : a[k].value;
	}
	return (out);
}

static bool
uses_alias(const char *const *words, size_t n)
{
	size_t	i;

	for (i = 0; i < n; i++)
		if (words[i][0] == '$')
			return (true);
	return (false);
}

static char *
join(struct work *w, const char *const *words, size_t n)
{
	size_t	 i, len = 1;
	char	*s;

	for (i = 0; i < n; i++)
		len += strlen(words[i]) + 1;
	s = wcalloc(w, len, 1);
	for (i = 0; i < n; i++) {
		if (i > 0)
			strlcat(s, " ", len);
		strlcat(s, words[i], len);
	}
	return (s);
}

/* A rule's text split into its words, in the arena. */
static size_t
split(struct work *w, const char *text, const char **v, size_t max)
{
	char	*c = wstrdup(w, text), *x;
	size_t	 n = 0;

	while ((x = strsep(&c, " \t")) != NULL && n < max)
		if (*x != '\0')
			v[n++] = x;
	return (n);
}

/* The aliases kept now. */
static size_t
aliases_now(struct work *w, struct alias *a, size_t max)
{
	char	*text;
	size_t	 len;

	pthread_mutex_lock(&file_lock);
	text = file_read(w, &len);
	pthread_mutex_unlock(&file_lock);
	return (aliases_of(w, text, a, max));
}

/*
 * The kept text with every rule of its own words written again from
 * them, as its aliases say now; a rule written with aliases and no
 * line of its own words given one.  NULL with why in *errp.
 */
static char *
text_expand(struct work *w, const char *text, const char **errp)
{
	struct alias	 a[ALIAS_MAX];
	struct ms	 m;
	const char	*v[IPFW_WORDS], **e, *rest;
	char		*copy, *p, *line, *out;
	size_t		 na, nv;
	long		 num, pend = -1;
	int		 ln = 0;

	na = aliases_of(w, text, a, nitems(a));
	/* An alias expanded makes a line as long as it likes. */
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (NULL);
	}
	copy = wstrdup(w, text);
	for (p = copy; p != NULL && *p != '\0' &&
	    (line = strsep(&p, "\n")) != NULL; ) {
		ln++;
		if (src_rule(line, &num, &rest)) {
			nv = split(w, rest, v, nitems(v));
			if ((e = expand(w, a, na, v, nv, errp)) == NULL) {
				*errp = wfmt(w, "line %d: %s", ln, *errp);
				(void)ms_close(w, &m, NULL);
				return (NULL);
			}
			fprintf(m.fp, "%s\nadd %05ld %s\n", line, num,
			    join(w, e, nv));
			pend = num;
			continue;
		}
		if (kept_rule(line, &num, &rest)) {
			/* The one its own words were just written again. */
			if (num == pend) {
				pend = -1;
				continue;
			}
			pend = -1;
			nv = split(w, rest, v, nitems(v));
			if (uses_alias(v, nv)) {
				if ((e = expand(w, a, na, v, nv, errp)) == NULL) {
					*errp = wfmt(w, "line %d: %s", ln, *errp);
					(void)ms_close(w, &m, NULL);
					return (NULL);
				}
				fprintf(m.fp, "#arcana add %05ld %s\nadd %05ld "
				    "%s\n", num, rest, num, join(w, e, nv));
				continue;
			}
		} else
			pend = -1;
		fprintf(m.fp, "%s\n", line);
	}
	if ((out = ms_close(w, &m, NULL)) == NULL)
		*errp = "out of memory";
	return (out);
}

/*
 * The named objects ipfw keeps a set each of, by kind: the NAT64 and
 * NPTv6 instances when their module is in the kernel (or ipfw is a
 * test's), the tables last, as a nat64stl holds tables of its own.
 */
static const struct {
	const char	*kind, *mod;
} set_objs[] = {
	{ "nat64lsn", "ipfw_nat64" },
	{ "nat64stl", "ipfw_nat64" },
	{ "nat64clat", "ipfw_nat64" },
	{ "nptv6", "ipfw_nptv6" },
	{ "table", NULL },
};

/* One of set 1's that the kernel would not destroy, and why. */
struct kept_obj {
	const char	*what;		/* "nat64lsn NAT64" */
	const char	*why;
};

#define	SET1_OBJS	256	/* of set 1's objects, looked at */
#define	SET1_ACCEPT	"ipfw-set1"	/* what Apply's flush asks accepted */

/*
 * Set 1's named objects, "<kind> <name>" each in v, max at most; how
 * many: by ipfw set 1 <kind> all list (a table's info), SIZE_MAX if a complete
 * inventory was requested and a listing failed or exceeded its bound.
 */
static size_t
set1_objects(struct work *w, const char **v, size_t max, bool complete)
{
	struct execres	 res;
	char		*argv[7], *text, *p, *line, *name;
	const char	*kind;
	size_t		 k, kl, n;
	bool		 fake;

	fake = strcmp(opts.ipfw_bin, "/sbin/ipfw") != 0;
	n = 0;
	for (k = 0; k < nitems(set_objs); k++) {
		kind = set_objs[k].kind;
		kl = strlen(kind);
		if (set_objs[k].mod != NULL && !fake &&
		    !kmod_loaded(set_objs[k].mod))
			continue;
		argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
		argv[1] = (char *)(uintptr_t)"set";
		argv[2] = (char *)(uintptr_t)"1";
		argv[3] = (char *)(uintptr_t)kind;
		argv[4] = (char *)(uintptr_t)"all";
		argv[5] = (char *)(uintptr_t)(strcmp(kind, "table") == 0 ?
		    "info" : "list");
		argv[6] = NULL;
		if (run_read(w, argv, &res) != 0 || res.truncated) {
			if (complete)
				return (SIZE_MAX);
			continue;
		}
		if (res.out == NULL)
			continue;
		text = wstrndup(w, res.out, res.outlen);
		for (p = text; (line = strsep(&p, "\n")) != NULL; ) {
			/* "--- table(T), set(1) ---"; "set 1 nat64lsn N". */
			if (strncmp(line, "--- table(", 10) == 0 && strcmp(kind,
			    "table") == 0) {
				name = line + 10;
				name[strcspn(name, ")")] = '\0';
			} else if (strncmp(line, "set 1 ", 6) == 0 &&
			    strncmp(line + 6, kind, kl) == 0 && line[6 + kl] ==
			    ' ') {
				name = line + 7 + kl;
				name[strcspn(name, " ")] = '\0';
			} else
				continue;
			if (!word_ok(name) || n == max) {
				if (complete)
					return (SIZE_MAX);
				continue;
			}
			v[n++] = wfmt(w, "%s %s", kind, name);
		}
	}
	return (n);
}

/*
 * The ledger of what Arcana left in set 1: the objects set1_clean()
 * could not destroy, "<kind> <name>" a line, beside the kept rules; so
 * that Apply knows them from the admin's.  Written whole each time.
 */
static const char *
ledger_path(struct work *w)
{

	return (wfmt(w, "%s.set1", opts.ipfw_rules));
}

static void
ledger_write(struct work *w, const char *text)
{

	if (text[0] == '\0') {
		if (scope_unlink(w, ledger_path(w)) == -1 && errno != ENOENT)
			logmsg(LOG_WARNING, "%s: %s", ledger_path(w),
			    strerror(errno));
		return;
	}
	if (scope_replace(w, ledger_path(w), text, strlen(text), 0600,
	    NULL) == -1)
		logmsg(LOG_WARNING, "%s: %s", ledger_path(w), strerror(errno));
}

/* Is "<kind> <name>" one Arcana left in set 1, by the ledger? */
static bool
ledger_has(const char *ledger, const char *what)
{
	const char	*p;
	size_t		 n;

	n = strlen(what);
	for (p = ledger; p != NULL && (p = strstr(p, what)) != NULL; p += n)
		if ((p == ledger || p[-1] == '\n') && p[n] == '\n')
			return (true);
	return (false);
}

static bool
accepted(const struct arc_job_spec *sp, const char *warning)
{

	for (size_t i = 0; sp != NULL && i < sp->accept.n; i++)
		if (sp->accept.v[i] != NULL && strcmp(sp->accept.v[i],
		    warning) == 0)
			return (true);
	return (false);
}

/*
 * Set 1 is Arcana's staging set: Apply loads the kept rules there and
 * swaps it with set 0, and empties it before and after; at rest it
 * holds nothing of Arcana's but the objects of its ledger.  A rule
 * there, or another object, is the admin's, and would be lost to the
 * flush: refused, named, unless the warning ipfw-set1 is accepted.
 * NULL when there is nothing of another's, or it is accepted.
 */
static const char *
set1_others(struct work *w, const struct arc_job_spec *sp)
{
	struct execres	 res;
	const char	*objs[SET1_OBJS], *ledger, *rules, *others;
	char		*argv[6], *text, *p, *line;
	size_t		 n, i, nr, no;

	rules = others = "";
	nr = no = 0;
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-S";
	argv[2] = (char *)(uintptr_t)"set";
	argv[3] = (char *)(uintptr_t)"1";
	argv[4] = (char *)(uintptr_t)"list";
	argv[5] = NULL;
	if (run_read(w, argv, &res) != 0 || res.truncated)
		return ("could not inventory set 1 rules before apply");
	if (res.out != NULL) {
		text = wstrndup(w, res.out, res.outlen);
		for (p = text; (line = strsep(&p, "\n")) != NULL; ) {
			if (strncmp(line, "# DISABLED ", 11) == 0)
				line += 11;
			if (!isdigit((unsigned char)line[0]) || nr++ >= 8)
				continue;
			rules = wfmt(w, "%s%s%.*s", rules, nr > 1 ? ", " : "",
			    (int)strcspn(line, " "), line);
		}
	}
	if ((ledger = scope_slurp(w, ledger_path(w), NULL)) == NULL)
		ledger = "";
	n = set1_objects(w, objs, nitems(objs), true);
	if (n == SIZE_MAX)
		return ("could not inventory set 1 objects before apply");
	for (i = 0; i < n; i++)
		if (!ledger_has(ledger, objs[i]) && no++ < 8)
			others = wfmt(w, "%s%s%s", others, no > 1 ? ", " : "",
			    objs[i]);
	if ((nr == 0 && no == 0) || accepted(sp, SET1_ACCEPT))
		return (NULL);
	return (wfmt(w, "set 1 is Arcana's staging set, which Apply empties, "
	    "and it holds what Arcana did not put there: %s%s%s%s%s%s%s. "
	    "Nothing was changed. Move them to another set (ipfw set move 1 "
	    "to N, ipfw set 1 table T swap ...), or accept %s to have Apply "
	    "delete them", nr > 0 ? wfmt(w, "%zu rule%s (", nr, nr > 1 ? "s" :
	    "") : "", rules, nr > 8 ? ", ..." : "", nr > 0 ? ")" : "", nr > 0 &&
	    no > 0 ? "; " : "", others, no > 8 ? ", ..." : "", SET1_ACCEPT));
}

/*
 * Set 1's named objects destroyed, one by one by name.  A swap moves
 * them with their set as it moves the rules, so the objects of the old
 * rules stay in set 1 once those are deleted, and a load that makes
 * one of the same name there again fails.  One the kernel refuses (a
 * rule uses it still: EBUSY) stays, in the ledger; up to max of those
 * are put in kept with why, and how many returned.  A step says what
 * went and stayed.
 */
static size_t
set1_clean(struct work *w, struct kept_obj *kept, size_t max)
{
	struct ms	 gone, stay;
	const char	*objs[SET1_OBJS], *e, *ledger;
	char		*g, *s, *kind, *name;
	size_t		 i, nobj, n, ngone;
	int		 step;

	if (!ms_open(&gone))
		return (0);
	if (!ms_open(&stay)) {
		(void)ms_close(w, &gone, NULL);
		return (0);
	}
	n = ngone = 0;
	ledger = "";
	nobj = set1_objects(w, objs, nitems(objs), false);
	for (i = 0; i < nobj; i++) {
		kind = wstrdup(w, objs[i]);
		name = strchr(kind, ' ');
		*name++ = '\0';
		e = NULL;
		if (ipfw(w, &e, true, "set", "1", kind, name, "destroy",
		    NULL) == 0) {
			fprintf(gone.fp, "%s%s", ngone++ > 0 ? ", " : "",
			    objs[i]);
			continue;
		}
		fprintf(stay.fp, "%s%s", n > 0 ? ", " : "", objs[i]);
		ledger = wfmt(w, "%s%s\n", ledger, objs[i]);
		if (n < max) {
			kept[n].what = objs[i];
			kept[n].why = e != NULL ? e : "ipfw refused it";
		}
		n++;
	}
	if (!w->dry)
		ledger_write(w, ledger);
	g = ms_close(w, &gone, NULL);
	s = ms_close(w, &stay, NULL);
	if (ngone > 0 || n > 0) {
		step = step_begin(w, STEP_DAEMON, "set 1's objects",
		    NULL);
		step_end(w, step, true, "%s%s%s%s%s", ngone > 0 ? "destroyed " :
		    "", ngone > 0 && g != NULL ? g : "", ngone > 0 && n > 0 ?
		    "; " : "", n > 0 ? "kept, as a rule uses them still: " : "",
		    n > 0 && s != NULL ? s : "");
	}
	return (MIN(n, max));
}

/* Does the load make one of that kind and name ("nat64lsn N") in set 1? */
static bool
load_makes(struct work *w, const char *load, const char *what)
{
	char	*copy, *p, *line;
	size_t	 l;

	l = strlen(what);
	copy = wstrdup(w, load);
	for (p = copy; (line = strsep(&p, "\n")) != NULL; )
		if (strncmp(line, "set 1 ", 6) == 0 && strncmp(line + 6, what,
		    l) == 0 && strncmp(line + 6 + l, " create", 7) == 0)
			return (true);
	return (false);
}

/* Read what the target boots, including the service's rc.conf.d files. */
static const char *
boot_owner(struct work *w, bool *custom, const char **errp)
{
	const char	*script, *type;

	if (rc_read_service(w, "ipfw", "firewall_script", &script, errp) != 0 ||
	    rc_read_service(w, "ipfw", "firewall_type", &type, errp) != 0)
		return (NULL);
	if (script == NULL || script[0] == '\0')
		script = "/etc/rc.firewall";
	*custom = strcmp(script, "/etc/rc.firewall") == 0 ?
	    type != NULL && type[0] == '/' && strcmp(type, opts.ipfw_rules) != 0 :
	    strcmp(script, ipfw_boot_script(w)) != 0;
	return (wfmt(w, "firewall_script=%s%s%s", script,
	    type != NULL && type[0] != '\0' ? ", firewall_type=" : "",
	    type != NULL ? type : ""));
}

/*
 * The kept rules as the whole ruleset: into set 1, disabled, and then
 * in set 0's place.  With hold the rules that were there stay in set
 * 1 until ipfw_settle() says which of the two it is to be.  What Apply
 * needs of the kernel's sysctls is asked first, and nothing is done
 * without it; nor while set 1 holds the admin's (set1_others()); set
 * 1's objects are destroyed before and after.
 */
static int
apply(struct work *w, const struct arc_job_spec *sp, bool hold,
    const char **errp)
{
	struct execres	 res;
	struct ms	 m;
	struct kept_obj	 kept[16];
	char		*text, *p, *line, *load, *tmp, *argv[4];
	const char	*rest, *cleanup, *owner, *diff;
	const char	*booterr, *staging;
	bool		 custom;
	size_t		 len, n, nk, i;
	long		 num;
	int		 fd, rc, step;

	if ((owner = boot_owner(w, &custom, errp)) == NULL)
		return (-1);
	pthread_mutex_lock(&file_lock);
	text = file_read(w, &len);
	pthread_mutex_unlock(&file_lock);
	if (text == NULL) {
		*errp = wfmt(w, "%s: there are no kept rules to apply: %s: %s",
		    owner, opts.ipfw_rules, strerror(errno));
		return (-1);
	}
	if ((*errp = needs_unmet(w, text)) != NULL) {
		*errp = wfmt(w, "%s: %s", owner, *errp);
		return (-1);
	}
	diff = apply_drift(w, text, errp);
	if (*errp != NULL) {
		*errp = wfmt(w, "%s: cannot compare set 0: %s", owner, *errp);
		return (-1);
	}
	if (diff == NULL)
		diff = "numbered set 0 rules match the kept rules";
	step = step_begin(w, STEP_DAEMON, "firewall boot", "%s", owner);
	step_end(w, step, true, "%s: %s", owner, diff);
	booterr = NULL;
	if (custom && !accepted(sp, "ipfw-custom-boot"))
		booterr = wfmt(w, "%s: Apply replaces set 0 while boot uses "
		    "a custom policy. Review the rules and objects, then "
		    "accept ipfw-custom-boot. %s", owner, diff);
	/* What ipfw is to read: the file's lines, each in set 1. */
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (-1);
	}
	p = text;
	while ((line = strsep(&p, "\n")) != NULL) {
		line += strspn(line, " \t");
		if (line[0] == '\0' || line[0] == '#')
			continue;
		if (kept_rule(line, &num, &rest))
			fprintf(m.fp, "add %05ld set 1 %s\n", num, rest);
		else if (strncmp(line, "table ", 6) == 0 || strncmp(line,
		    "nat64", 5) == 0 || strncmp(line, "nptv6 ", 6) == 0)
			fprintf(m.fp, "set 1 %s\n", line);
		else
			fprintf(m.fp, "%s\n", line);
	}
	if ((load = ms_close(w, &m, &n)) == NULL) {
		*errp = "out of memory";
		return (-1);
	}
	if (n == 0) {
		*errp = "the kept rules are empty: applied, they would leave "
		    "the firewall with its last rule alone";
		return (-1);
	}
	/* Set 1 is emptied and filled while nothing looks at it: once it
	 * is known to hold nothing of the admin's, or that is accepted. */
	staging = set1_others(w, sp);
	if (booterr != NULL || staging != NULL) {
		*errp = booterr == NULL ? staging : staging == NULL ? booterr :
		    wfmt(w, "%s. %s", booterr, staging);
		return (-1);
	}
	if (w->dry) {
		(void)work_dry(w, step_begin(w, STEP_DAEMON, "apply",
		    "stage the kept file in set 1 and swap it with set 0"));
		return (0);
	}
	if (ipfw(w, errp, true, "set", "disable", "1", NULL) != 0)
		return (-1);
	if (ipfw(w, errp, true, "-f", "set", "1", "flush", NULL) != 0)
		return (-1);
	nk = set1_clean(w, kept, nitems(kept));
	for (i = 0; i < nk; i++)
		if (load_makes(w, load, kept[i].what)) {
			*errp = wfmt(w, "set 1's %s could not be destroyed "
			    "(%s), and the kept rules make one of that name in "
			    "set 1, which the kernel refuses while it is there. "
			    "Nothing was loaded: set 0, the running rules, is as "
			    "it was. Delete the rule that still uses it (ipfw -S "
			    "show lists them), or give the kept one another "
			    "name.", kept[i].what, kept[i].why);
			return (-1);
		}
	tmp = wfmt(w, "%s.arcana-load", opts.ipfw_rules);
	step = step_begin(w, STEP_FILE, "write", "%s", tmp);
	if (w->jail != NULL) {
		if (scope_replace(w, tmp, load, n, 0600, NULL) != 0) {
			*errp = wfmt(w, "%s: %s", tmp, strerror(errno));
			step_end(w, step, false, "%s", *errp);
			return (-1);
		}
	} else if ((fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC |
	    O_NOFOLLOW, 0600)) == -1 || write(fd, load, n) != (ssize_t)n) {
		*errp = wfmt(w, "%s: %s", tmp, strerror(errno));
		step_end(w, step, false, "%s", *errp);
		if (fd != -1)
			close(fd);
		return (-1);
	} else
		close(fd);
	step_end(w, step, true, NULL);
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"-q";
	argv[2] = tmp;
	argv[3] = NULL;
	rc = run_exec(w, scope_argv(w, argv), &res);
	if (rc != 0)
		*errp = wtext(w, exec_error(w, &res, "ipfw"));
	(void)scope_unlink(w, tmp);
	/* The feeds' tables would move away with set 0 during the swap. */
	if (rc != 0 || feeds_fill_set1(w, errp) != 0) {
		if (ipfw(w, &cleanup, true, "-f", "set", "1", "flush", NULL) == 0)
			(void)set1_clean(w, NULL, 0);
		else
			*errp = wfmt(w, "%s. Could not clear staged rules (%s)",
			    *errp, cleanup);
		return (-1);
	}
	if (ipfw(w, errp, true, "set", "swap", "0", "1", NULL) != 0)
		return (-1);
	if (!hold && (*errp = ipfw_settle(w, true)) != NULL)
		return (-1);
	return (0);
}

/*
 * After an apply that held the old rules back in set 1: keep the new
 * ones and drop the old, or swap the old ones in again.  Either way the
 * rules then in set 1 go, and the objects they used after them.
 */
const char *
ipfw_settle(struct work *w, bool keep)
{
	const char	*e;

	if (!keep && ipfw(w, &e, true, "set", "swap", "0", "1", NULL) != 0)
		return (wfmt(w, "Could not restore the previous firewall rules "
		    "(%s)", e));
	if (ipfw(w, &e, true, "-f", "delete", "set", "1", NULL) != 0)
		return (wfmt(w, "The %s firewall rules are active in set 0. "
		    "Could not delete the %s rules from set 1 (%s)",
		    keep ? "new" : "previous", keep ? "previous" : "unconfirmed",
		    e));
	(void)set1_clean(w, NULL, 0);
	return (NULL);
}

/* A line that is not a rule, at the head of the kept file, once. */
static int
kept_line(struct work *w, const char *line, struct ipfw_job_change *change,
    const char **errp)
{
	char	*old, *out, *p, *l;
	size_t	 len;
	int	 rc;

	pthread_mutex_lock(&file_lock);
	old = file_read(w, &len);
	if (old == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s: %s", opts.ipfw_rules, strerror(errno));
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	if (old == NULL)
		old = wstrdup(w, "");
	/*
	 * An object configured again ("pipe 1 config ..."): its line
	 * before, which the kept file would do after the new one, goes.
	 */
	{
		char	k[32], n[32], c[16], *nl, *keep;
		size_t	klen;

		klen = 0;
		if (sscanf(line, "%31s %31s %15s", k, n, c) == 3 &&
		    strcmp(c, "config") == 0)
			klen = strlen(k) + strlen(n) + strlen(c) + 3;
		keep = wcalloc(w, len + 1, 1);
		p = wstrdup(w, old);
		while ((l = strsep(&p, "\n")) != NULL) {
			if (strcmp(l + strspn(l, " \t"), line) == 0) {
				pthread_mutex_unlock(&file_lock);
				return (0);
			}
			nl = l + strspn(l, " \t");
			if (klen > 0 && strncmp(nl, wfmt(w, "%s %s %s ", k, n,
			    c), klen) == 0)
				continue;
			if (p != NULL || l[0] != '\0') {
				strlcat(keep, l, len + 1);
				if (p != NULL)
					strlcat(keep, "\n", len + 1);
			}
		}
		old = keep;
	}
	/*
	 * Before the rules, a rule may name what the line makes; after the
	 * object lines already there, in the order they were given (one
	 * configured is made first).
	 */
	{
		const char	*q, *at, *t;

		at = old;
		for (q = old; *q != '\0'; q = *t == '\n' ? t + 1 : t) {
			t = q + strcspn(q, "\n");
			l = wstrndup(w, q, (size_t)(t - q));
			l += strspn(l, " \t");
			if (strncmp(l, "add ", 4) == 0)
				break;
			if (l[0] != '\0' && l[0] != '#')
				at = *t == '\n' ? t + 1 : t;
		}
		out = wfmt(w, "%.*s%s%s\n%s", (int)(at - old), old, at > old &&
		    at[-1] != '\n' ? "\n" : "", line, at);
	}
	rc = file_write_tracked(w, out, strlen(out), change, errp);
	pthread_mutex_unlock(&file_lock);
	return (rc);
}

/* ipfw prints a full mask even for a single IP or MAC address. */
static bool
table_key_equal(const char *left, const char *right)
{
	size_t	i;

	if (strcmp(left, right) == 0 || prefix_equal(left, right))
		return (true);
	if (strlen(left) < 17 || strlen(right) < 17 ||
	    strncasecmp(left, right, 17) != 0 ||
	    (left[17] != '\0' && strcmp(left + 17, "/48") != 0) ||
	    (right[17] != '\0' && strcmp(right + 17, "/48") != 0))
		return (false);
	for (i = 0; i < 17; i++)
		if (i % 3 == 2 ? left[i] != ':' :
		    !isxdigit((unsigned char)left[i]))
			return (false);
	return (true);
}

/*
 * Lines of the kept file that what was just undone had made, taken out:
 * an object deleted (destroy, delete) takes all its lines, a table
 * flushed its entries, an entry deleted its own.  words is the
 * command, verb first: "table T destroy", "nat 1 delete", "table T
 * delete 10.0.0.1".  0 also when it had none.
 */
static int
kept_forget(struct work *w, const char *const words[], size_t n,
    struct ipfw_job_change *change, const char **errp)
{
	char	*old, *out, *p, *l, *obj, *entry;
	size_t	 len, olen, elen;
	bool	 drop, any;
	int	 rc;

	if (n < 3)
		return (0);
	obj = wfmt(w, "%s %s ", words[0], words[1]);
	olen = strlen(obj);
	entry = NULL;
	elen = 0;
	if (strcmp(words[2], "flush") == 0)
		entry = wfmt(w, "%sadd ", obj);
	else if (strcmp(words[0], "table") == 0 && strcmp(words[2],
	    "delete") == 0 && n > 3)
		entry = wfmt(w, "%sadd ", obj);
	else if (strcmp(words[2], "destroy") != 0 && strcmp(words[2],
	    "delete") != 0)
		return (0);
	if (entry != NULL)
		elen = strlen(entry);
	pthread_mutex_lock(&file_lock);
	if ((old = file_read(w, &len)) == NULL) {
		rc = 0;
		if (errno != ENOENT) {
			*errp = wfmt(w, "%s: %s", opts.ipfw_rules,
			    strerror(errno));
			rc = -1;
		}
		pthread_mutex_unlock(&file_lock);
		return (rc);
	}
	out = wcalloc(w, len + 1, 1);
	p = wstrdup(w, old);
	any = false;
	while ((l = strsep(&p, "\n")) != NULL) {
		const char	*t = l + strspn(l, " \t");

		if (entry == NULL)
			drop = strncmp(t, obj, olen) == 0;
		else {
			drop = strncmp(t, entry, elen) == 0;
			if (drop && strcmp(words[2], "delete") == 0) {
				const char	*key;

				t += elen;
				t += strspn(t, " \t");
				key = wstrndup(w, t, strcspn(t, " \t"));
				drop = table_key_equal(key, words[3]);
			}
		}
		if (drop) {
			any = true;
			continue;
		}
		if (p != NULL || l[0] != '\0') {
			strlcat(out, l, len + 1);
			if (p != NULL)
				strlcat(out, "\n", len + 1);
		}
	}
	rc = any ? file_write_tracked(w, out, strlen(out), change, errp) : 0;
	pthread_mutex_unlock(&file_lock);
	return (rc);
}

/*
 * A rule deleted: of its number, the one of the words given, now and
 * where it is kept; with no words, the number's only rule.  Which, on
 * each side, is told before anything is touched.
 */
static int
delete_one(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct liverule	*lv;
	const char	*words, *error;
	long		 num;
	int		 nl, i, rc;

	num = strtol(sp->names.v[0], NULL, 10);
	words = sp->names.n > 1 ? join(w, (const char *const *)(uintptr_t)
	    (sp->names.v + 1), sp->names.n - 1) : NULL;
	if (sp->persist && kept_drop_one(w, num, words, true, errp) != 0)
		return (-1);
	nl = 0;
	lv = NULL;
	i = -1;
	if (sp->live) {
		if ((nl = live_rules(w, num, &lv)) < 0) {
			*errp = "ipfw could not be asked for the rules";
			return (-1);
		}
		if (nl == 0 && !sp->persist) {
			*errp = wfmt(w, "there is no rule %ld now", num);
			return (-1);
		}
		if (nl > 0 && (i = live_pick(w, num, lv, nl, words, false,
		    errp)) < 0)
			return (-1);
	}
	if (sp->live && nl > 0 && live_redo(w, num, lv, nl, i, 0, NULL, errp) !=
	    0)
		return (-1);
	if (!sp->persist || kept_drop_one(w, num, words, false, errp) == 0)
		return (0);
	if (nl > 0) {
		/* Restore the order of rules sharing this number. */
		if (nl == 1)
			rc = live_redo(w, num, NULL, 0, -1, num, lv[0].input,
			    &error);
		else
			rc = live_redo(w, num, lv, nl, -1, 0, NULL, &error);
		*errp = rc == 0 ? wfmt(w, "%s (live deletion undone)", *errp) :
		    wfmt(w, "%s. Live rollback failed with %s", *errp, error);
	}
	return (-1);
}

/*
 * Rules given other numbers, pairs of from and to in the order given
 * (the farthest first, when a run of them makes room for another).
 * Planned whole first: each to must be free, now and kept, by the time
 * it is reached, and each from be there; nothing is touched otherwise.
 */
static int
renumber(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct move {
		long		 from, to;
		struct liverule	*rules;
		int		 count;
	}		*moves, *move;
	struct liverule	*lv;
	uint8_t		*live_at, *kept_at;
	char		*text, **lines;
	const char	*rest, *error;
	size_t		 i, len, count;
	long		 from, to, n;
	int		 nl, k;
	bool		 restored, kept_changed;

	text = NULL;
	kept_changed = false;
	count = sp->names.n / 2;
	moves = wcalloc(w, count, sizeof(*moves));
	live_at = wcalloc(w, 65536, 1);
	kept_at = wcalloc(w, 65536, 1);
	if (sp->live) {
		if ((nl = live_rules(w, 0, &lv)) < 0) {
			*errp = "ipfw could not be asked for the rules";
			return (-1);
		}
		for (k = 0; k < nl; k++)
			live_at[lv[k].num] = 1;
	}
	if (sp->persist) {
		pthread_mutex_lock(&file_lock);
		text = file_read(w, &len);
		if (text == NULL && errno != ENOENT) {
			*errp = wfmt(w, "%s: %s", opts.ipfw_rules, strerror(errno));
			pthread_mutex_unlock(&file_lock);
			return (-1);
		}
		pthread_mutex_unlock(&file_lock);
		nl = kept_lines(w, text != NULL ? wstrdup(w, text) : NULL,
		    &lines);
		for (k = 0; k < nl; k++)
			if (kept_rule(lines[k], &n, &rest) && n > 0 && n < 65536)
				kept_at[n] = 1;
	}
	for (i = 0; i < count; i++) {
		from = moves[i].from = strtol(sp->names.v[2 * i], NULL, 10);
		to = moves[i].to = strtol(sp->names.v[2 * i + 1], NULL, 10);
		if (!live_at[from] && !kept_at[from]) {
			*errp = wfmt(w, "there is no rule %ld to move: nothing "
			    "was changed", from);
			return (-1);
		}
		if (live_at[to] || kept_at[to]) {
			*errp = wfmt(w, "%ld has a rule by the time %ld is moved "
			    "there: nothing was changed", to, from);
			return (-1);
		}
		live_at[to] = live_at[from];
		kept_at[to] = kept_at[from];
		if (kept_at[from]) {
			if ((text = kept_renumber(w, text, from, to, errp)) ==
			    NULL)
				return (-1);
			kept_changed = true;
		}
		live_at[from] = kept_at[from] = 0;
	}
	for (i = 0; sp->live && i < count; i++) {
		move = &moves[i];
		nl = live_rules(w, move->from, &move->rules);
		if (nl < 0) {
			*errp = "ipfw could not be asked for the rules";
			goto rollback;
		}
		if (nl > 0 && live_move(w, move->from, move->to, move->rules,
		    nl, errp) != 0)
			goto rollback;
		move->count = nl;
	}
	if (kept_changed) {
		pthread_mutex_lock(&file_lock);
		k = file_write(w, text, strlen(text), errp);
		pthread_mutex_unlock(&file_lock);
		if (k != 0)
			goto rollback;
	}
	return (0);
rollback:
	restored = true;
	while (i > 0) {
		move = &moves[--i];
		if (move->count == 0)
			continue;
		if (live_move(w, move->to, move->from, move->rules, move->count,
		    &error) != 0) {
			*errp = wfmt(w, "%s. Rollback failed with %s", *errp,
			    error);
			restored = false;
			break;
		}
	}
	if (restored && sp->live)
		*errp = wfmt(w, "%s (earlier live moves undone)", *errp);
	return (-1);
}

/* Restore the rules of one number, in their original order. */
static int
restore_number(struct work *w, long num, const struct liverule *lv, int nl,
    bool clear, const char **errp)
{
	char	*script;
	size_t	 len, off;
	int	 i;

	len = 64;
	for (i = 0; i < nl; i++)
		len += strlen(lv[i].text) + 24;
	if (len > SCRIPT_MAX) {
		*errp = wfmt(w, "too many rules to restore at number %ld", num);
		return (-1);
	}
	script = wcalloc(w, len, 1);
	off = clear ? (size_t)snprintf(script, len, "set 0 delete %ld\n",
	    num) : 0;
	(void)add_lines(script + off, len - off, num, lv, nl, -1);
	return (ipfw_script(w, script, errp));
}

/* Replace one live rule and publish the complete kept rules in one write. */
static int
replace(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct liverule		*lv, *dest;
	const char		**words, *dest_error, *old_error;
	char			*rule, *src;
	size_t			 i, nw;
	long			 old, to;
	int			 nl, ndest, k;

	words = (const char **)(uintptr_t)(sp->names.v + 1);
	nw = sp->names.n - 1;
	src = NULL;
	/* $aliases put in, the rule's own words kept beside. */
	if (uses_alias(words + 1, nw - 1)) {
		struct alias	a[ALIAS_MAX];
		const char	**ex;
		size_t		na;

		na = aliases_now(w, a, nitems(a));
		if ((ex = expand(w, a, na, words + 1, nw - 1, errp)) == NULL)
			return (-1);
		src = join(w, words + 1, nw - 1);
		words = wcalloc(w, nw + 1, sizeof(*words));
		words[0] = sp->names.v[1];
		for (i = 1; i < nw; i++)
			words[i] = ex[i - 1];
	}
	old = strtol(sp->names.v[0], NULL, 10);
	to = strtol(sp->names.v[1], NULL, 10);
	lv = dest = NULL;
	nl = ndest = 0;
	rule = join(w, words + 1, nw - 1);
	/* Which rule of the old number, on each side, before anything is
	 * touched: the one of the words it had (text), or its only one. */
	if (sp->persist && kept_drop_one(w, old, sp->text, true, errp) != 0)
		return (-1);
	if (sp->live) {
		if ((nl = live_rules(w, old, &lv)) < 0) {
			*errp = "ipfw could not be asked for the rules";
			return (-1);
		}
		k = -1;
		if (nl > 0 && (k = live_pick(w, old, lv, nl, sp->text, false,
		    errp)) < 0)
			return (-1);
		if (sp->persist && to != old &&
		    (ndest = live_rules(w, to, &dest)) < 0) {
			*errp = "ipfw could not be asked for the destination rules";
			return (-1);
		}
		if (live_redo(w, old, lv, nl, k, to, rule, errp) != 0)
			return (-1);
	}
	if (!sp->persist || kept_change_src(w, to, rule, src, old, sp->text,
	    false, NULL, errp) == 0)
		return (0);
	if (sp->live) {
		dest_error = old_error = NULL;
		if (to != old)
			(void)restore_number(w, to, dest, ndest, true, &dest_error);
		if (to == old || nl > 0)
			(void)restore_number(w, old, lv, nl, to == old || nl > 1,
			    &old_error);
		if (dest_error != NULL)
			*errp = wfmt(w, "%s. Rollback of rule %ld failed with %s",
			    *errp, to, dest_error);
		if (old_error != NULL)
			*errp = wfmt(w, "%s. Rollback of rule %ld failed with %s",
			    *errp, old, old_error);
		if (dest_error == NULL && old_error == NULL)
			*errp = wfmt(w, "%s (live replacement undone)", *errp);
	}
	return (-1);
}

/* Parse a numeric address and optional prefix length. */
static int
prefix_parse(const char *s, unsigned char a[16], int *bits)
{
	char		buf[64], *slash;
	const char	*error;
	int		af, max;

	if (strlcpy(buf, s, sizeof(buf)) >= sizeof(buf))
		return (AF_UNSPEC);
	if ((slash = strchr(buf, '/')) != NULL)
		*slash++ = '\0';
	if (inet_pton(AF_INET, buf, a) == 1)
		af = AF_INET;
	else if (inet_pton(AF_INET6, buf, a) == 1)
		af = AF_INET6;
	else
		return (AF_UNSPEC);
	max = af == AF_INET ? 32 : 128;
	*bits = max;
	if (slash != NULL) {
		*bits = (int)strtonum(slash, 0, max, &error);
		if (error != NULL)
			return (AF_UNSPEC);
	}
	return (af);
}

static bool
prefix_ok(const char *s)
{
	unsigned char	a[16];
	int		bits;

	return (prefix_parse(s, a, &bits) != AF_UNSPEC);
}

/* Compare network keys as ipfw lists them, ignoring host bits. */
static bool
prefix_equal(const char *left, const char *right)
{
	unsigned char	a[16], b[16];
	int		af, lbits, rbits, bytes, rest;

	af = prefix_parse(left, a, &lbits);
	if (af == AF_UNSPEC || prefix_parse(right, b, &rbits) != af ||
	    lbits != rbits)
		return (false);
	bytes = lbits / 8;
	rest = lbits % 8;
	return (memcmp(a, b, (size_t)bytes) == 0 && (rest == 0 ||
	    ((a[bytes] ^ b[bytes]) >> (8 - rest)) == 0));
}

/*
 * alias name kind value...: set, kind addr (the entries), ports ("80,443")
 * or value (one word); alias name delete.  Kept as a line of the kept
 * file; an address list as its table's lines too.  The rules that name
 * it are written again, and in the kernel the table made again and
 * those rules replaced, as a table's change is made now.
 */
static int
alias_job(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct alias	 a[ALIAS_MAX];
	struct ms	 m;
	const char	*name, *kind, *rest, *v[IPFW_WORDS], **e;
	char		*text, *copy, *p, *line, *out, *val;
	size_t		 len, na, nv, i, k;
	long		 num;
	bool		 del, addr, named;
	struct {
		long		 num;
		char		*rule;
		const char	*was;	/* as it was put in before, or NULL */
	}		 redo[512];
	size_t		 nredo = 0;

	name = sp->names.v[0];
	kind = sp->names.v[1];
	del = strcmp(kind, "delete") == 0;
	addr = strcmp(kind, "addr") == 0;
	pthread_mutex_lock(&file_lock);
	text = file_read(w, &len);
	if (text == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s: %s", opts.ipfw_rules, strerror(errno));
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	if (text == NULL)
		text = wstrdup(w, "");
	/* A rule that names it: deleted, it would name none. */
	if (del) {
		copy = wstrdup(w, text);
		for (p = copy; (line = strsep(&p, "\n")) != NULL; ) {
			if (!src_rule(line, &num, &rest))
				continue;
			nv = split(w, rest, v, nitems(v));
			for (i = 0; i < nv; i++)
				if (v[i][0] == '$' && strcmp(v[i] + 1, name) ==
				    0) {
					pthread_mutex_unlock(&file_lock);
					*errp = wfmt(w, "rule %ld names $%s: it is "
					    "not deleted while a rule names it",
					    num, name);
					return (-1);
				}
		}
	}
	val = del || addr ? NULL : join(w, (const char *const *)(uintptr_t)
	    (sp->names.v + 2), sp->names.n - 2);
	/* The file again: the alias's lines out, its new ones in at the
	 * head; an address list's table made there too. */
	if (!ms_open(&m)) {
		pthread_mutex_unlock(&file_lock);
		*errp = "out of memory";
		return (-1);
	}
	if (!del) {
		fprintf(m.fp, "#arcana alias %s %s%s%s\n", name, kind,
		    val != NULL ? " " : "", val != NULL ? val : "");
		if (addr) {
			fprintf(m.fp, "table %s create type addr\n", name);
			for (i = 2; i < sp->names.n; i++)
				fprintf(m.fp, "table %s add %s\n", name,
				    sp->names.v[i]);
		}
	}
	copy = wstrdup(w, text);
	for (p = copy; p != NULL && *p != '\0' && (line = strsep(&p, "\n")) !=
	    NULL; ) {
		const char	*t = line + strspn(line, " \t");
		char		 an[40];

		if (sscanf(t, "#arcana alias %39s", an) == 1 && strcmp(an,
		    name) == 0)
			continue;
		/* Its table's lines, when it is (or was) an address list. */
		if (strncmp(t, "table ", 6) == 0 && strncmp(t + 6, name,
		    strlen(name)) == 0 && t[6 + strlen(name)] == ' ') {
			na = aliases_of(w, text, a, nitems(a));
			for (k = 0; k < na; k++)
				if (strcmp(a[k].name, name) == 0 && strcmp(
				    a[k].kind, "addr") == 0)
					break;
			if (k < na || addr)
				continue;
		}
		fprintf(m.fp, "%s\n", line);
	}
	if ((out = ms_close(w, &m, NULL)) == NULL) {
		pthread_mutex_unlock(&file_lock);
		*errp = "out of memory";
		return (-1);
	}
	/* The rules that name it, written again from their own words. */
	if ((out = text_expand(w, out, errp)) == NULL) {
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	if (file_write(w, out, strlen(out), errp) != 0) {
		pthread_mutex_unlock(&file_lock);
		return (-1);
	}
	pthread_mutex_unlock(&file_lock);
	/* Now too, as a table's or a NAT's change is: the table made
	 * again, the rules that name it replaced. */
	if (del)
		return (0);
	if (addr) {
		(void)ipfw(w, NULL, true, "table", name, "create", "type",
		    "addr", NULL);
		if (ipfw(w, errp, true, "table", name, "flush", NULL) != 0)
			return (-1);
		for (i = 2; i < sp->names.n; i++)
			if (ipfw(w, errp, true, "table", name, "add",
			    sp->names.v[i], NULL) != 0)
				return (-1);
		return (0);
	}
	na = aliases_of(w, out, a, nitems(a));
	copy = wstrdup(w, out);
	for (p = copy; (line = strsep(&p, "\n")) != NULL && nredo <
	    nitems(redo); ) {
		if (!src_rule(line, &num, &rest))
			continue;
		nv = split(w, rest, v, nitems(v));
		named = false;
		for (i = 0; i < nv; i++)
			named = named || (v[i][0] == '$' && strcmp(v[i] + 1,
			    name) == 0);
		if (!named || (e = expand(w, a, na, v, nv, errp)) == NULL)
			continue;
		redo[nredo].num = num;
		redo[nredo].rule = join(w, e, nv);
		redo[nredo].was = NULL;
		/* Its words as the file had them put in before: the rule
		 * the kernel has now, to be told from another of its
		 * number. */
		{
			char		**ol;
			const char	 *orest, *krest;
			long		  on, kn;
			int		  nol, j;

			nol = kept_lines(w, wstrdup(w, text), &ol);
			for (j = 0; j + 1 < nol; j++)
				if (src_rule(ol[j], &on, &orest) && on == num &&
				    strcmp(orest, rest) == 0 && kept_rule(ol[j + 1],
				    &kn, &krest) && kn == num) {
					redo[nredo].was = krest;
					break;
				}
		}
		nredo++;
	}
	/* Now too: each rule that names it, in the kernel, is put in again
	 * from its words; one that is not loaded now stays so. */
	for (i = 0; i < nredo; i++) {
		struct liverule	*lv;
		int		 nl, pick;

		if ((nl = live_rules(w, redo[i].num, &lv)) <= 0)
			continue;
		if ((pick = live_pick(w, redo[i].num, lv, nl, redo[i].was,
		    false, errp)) < 0 || live_redo(w, redo[i].num, lv, nl, pick,
		    redo[i].num, redo[i].rule, errp) != 0)
			return (-1);
	}
	return (0);
}

/*
 * A safe add changes one line in the ordered, counter-free listing.
 * Keep all sets here, including the default rule and disabled sets.
 */
struct ipfw_add_plan {
	const char	*before, *after, *owner;
	const char	*peers, *words;
	int		 npeers;
	const char	*path, *include;
	struct stat	 version;
};

const char *
ipfw_ordered_rules(struct work *w)
{
	static const char orphaned[] =
	    " count ip from any to any not // orphaned dynamic states counter\n";
	struct execres	 r;
	char		*argv[] = { (char *)(uintptr_t)opts.ipfw_bin,
	    (char *)(uintptr_t)"-S", (char *)(uintptr_t)"list", NULL };
	const char	*line, *next;
	char		*end;
	long		 num, prev, set;
	bool		 orphan;

	if (run_read_max(w, argv, &r, 16 * 1024 * 1024) != 0 || r.truncated ||
	    r.errlen != 0 || r.outlen == 0 || r.out[r.outlen - 1] != '\n' ||
	    memchr(r.out, '\0', r.outlen) != NULL)
		return (NULL);
	/* Even an exit of zero and a whole last line can be a short read.
	 * A complete listing ends with the default rule in set 31. */
	prev = 0;
	for (line = r.out; *line != '\0'; line = next) {
		next = strchr(line, '\n') + 1;
		if (strncmp(line, "# DISABLED ", 11) == 0)
			line += 11;
		if (!isdigit((unsigned char)*line))
			return (NULL);
		num = strtol(line, &end, 10);
		if (num < 1 || num > 65535 || num < prev ||
		    strncmp(end, " set ", 5) != 0 ||
		    !isdigit((unsigned char)end[5]))
			return (NULL);
		set = strtol(end + 5, &end, 10);
		if (set < 0 || set > 31 || *end != ' ' || end + 1 >= next - 1 ||
		    (num == 65535 && set != 31))
			return (NULL);
		/* The kernel's orphaned-state counter can precede the default. */
		if (num == 65535) {
			orphan = (size_t)(next - end) == sizeof(orphaned) - 1 &&
			    memcmp(end, orphaned, sizeof(orphaned) - 1) == 0;
			if (orphan != (*next != '\0') ||
			    (orphan && prev == 65535))
				return (NULL);
		}
		prev = num;
	}
	return (prev == 65535 ? wstrndup(w, r.out, r.outlen) : NULL);
}

#define	MANAGED_HEADER	"# arcana-managed-ipfw-v1\n"

/* A pre-existing, operator-selected ipfw command file, never shell text. */
static const char *
managed_prepare(struct work *w, struct ipfw_add_plan *p, long num,
    const char **live)
{
	char		*text, *copy, *line;
	const char	*rest, *want;
	long		 n;
	size_t		 len;
	int		 step;

	p->path = wfmt(w, "%s.managed", opts.ipfw_rules);
	text = scope_slurp_stat(w, p->path, &len, &p->version);
	if (text == NULL || len > IPFW_FILE_MAX || strlen(text) != len ||
	    strncmp(text, MANAGED_HEADER, sizeof(MANAGED_HEADER) - 1) != 0 ||
	    text[len - 1] != '\n' || p->version.st_nlink != 1 ||
	    (p->version.st_mode & 0022) != 0)
		return (wfmt(w, "managed include %s needs the Arcana header, "
		    "one regular file and no group or other write access",
		    p->path));
	copy = wstrdup(w, text + sizeof(MANAGED_HEADER) - 1);
	while ((line = strsep(&copy, "\n")) != NULL) {
		if (line[0] == '\0')
			continue;
		if (!kept_rule(line, &n, &rest) || n == 65535 ||
		    strcmp(line, wfmt(w, "add %05ld %s", n, rest)) != 0)
			return ("managed include contains an unexpected command");
		want = wfmt(w, "%05ld set 0 %s\n", n, rest);
		if (live[n] == NULL || strcmp(live[n], want) != 0)
			return (wfmt(w, "managed include drift at rule %ld", n));
		live[n] = NULL;	/* A second occurrence is also drift. */
	}
	if ((rest = rule_input(w, p->words)) == NULL)
		return ("unrecognized IPv6 extension header in parsed rule");
	p->include = wfmt(w, "%sadd %05ld %s\n", text, num, rest);
	if (strlen(p->include) > IPFW_FILE_MAX)
		return ("managed include would be too large");
	step = step_begin(w, STEP_FILE, "managed include", "%s", p->path);
	step_end(w, step, true, "append rule %ld to %s after confirmation",
	    num, p->path);
	return (NULL);
}

/*
 * An individual add does not apply the old snapshot. Compare its numbered
 * lines with the listing already used for the proposed insertion, without
 * feeding either ruleset to the parser. Only Apply needs normalized drift.
 */
static const char *
preview_drift(struct work *w, const char *live, char *kept)
{
	const char	*words, *end, *line;
	char		*entry, *p;
	long		 num, n;
	size_t		 len;

	for (line = live; *line != '\0'; line = end + 1) {
		end = strchr(line, '\n');
		if (strncmp(line, "# DISABLED ", 11) == 0)
			line += 11;
		n = strtol(line, &p, 10);
		if (n == 65535 || strncmp(p, " set 0 ", 7) != 0)
			continue;
		p += 7;
		len = (size_t)(end - p);
		if (strnstr(p, "extension header:", len) != NULL) {
			p = wstrndup(w, p, len);
			if (!ipfw_ext6_input(p))
				return (wfmt(w, "unknown extension at rule %ld", n));
			len = strlen(p);
		}
		do {
			entry = strsep(&kept, "\n");
			if (entry == NULL)
				return (wfmt(w, "text drift at live rule %ld", n));
		} while (!kept_rule(entry, &num, &words));
		if (num != n || strlen(words) != len || memcmp(words, p, len) != 0)
			return (wfmt(w, "text drift at live rule %ld, kept rule %ld",
			    n, num));
	}
	while ((entry = strsep(&kept, "\n")) != NULL)
		if (kept_rule(entry, &num, &words))
			return (wfmt(w, "text drift at kept rule %ld", num));
	return ("numbered set 0 rule text matches in order");
}

/*
 * The ordered listing has no disabled marker for a set with no rules.
 * Each set except the reserved one appears in ipfw set show.
 */
static const char *
add_set_ready(struct work *w)
{
	const char	*argv[] = { opts.ipfw_bin, "set", "show", NULL };
	struct execres	 res;
	const char	*err;
	char		*text, *word;
	uint32_t	 seen = 0, enabled = 0, bit;
	int		 state = -1;
	long		 n;

	if (run_read_max(w, __DECONST(char **, argv), &res, 512) == 0 &&
	    !res.truncated &&
	    res.errlen == 0 && res.outlen > 0 &&
	    res.out[res.outlen - 1] == '\n' &&
	    memchr(res.out, '\0', res.outlen) == NULL) {
		text = wstrndup(w, res.out, res.outlen);
		while ((word = strsep(&text, " \n")) != NULL) {
			if (*word == '\0')
				continue;
			if (strcmp(word, "enable") == 0 ||
			    strcmp(word, "disable") == 0) {
				state = strcmp(word, "enable") == 0;
				continue;
			}
			if (state == -1 || !isdigit((unsigned char)word[0]))
				break;
			n = strtonum(word, 0, 30, &err);
			if (err != NULL)
				break;
			bit = UINT32_C(1) << n;
			if ((seen & bit) != 0)
				break;
			seen |= bit;
			if (state)
				enabled |= bit;
		}
		if (word == NULL && seen == UINT32_C(0x7fffffff))
			return ((enabled & 1) != 0 ? NULL :
			    "live IPFW set 0 is disabled");
	}
	return ("could not verify the enabled state of live IPFW set 0");
}

/* A same-number rollback has to replay the existing peers verbatim. */
static const char *
preflight_add_peers(struct work *w, const struct ipfw_add_plan *p, long num)
{
	const char	*peer, *end, **input, **text, **out, *err;
	long		*nums;
	size_t		 len;
	int		 i;

	if (p->npeers == 0)
		return (NULL);
	input = wcalloc(w, p->npeers, sizeof(*input));
	text = wcalloc(w, p->npeers, sizeof(*text));
	out = wcalloc(w, p->npeers, sizeof(*out));
	nums = wcalloc(w, p->npeers, sizeof(*nums));
	peer = p->peers;
	/* live_redo also keeps space for the original rules and the
	 * new rule, in case it has to restore the whole group. */
	len = SCRIPT_OVERHEAD + strlen(p->words) + SCRIPT_RULE_OVERHEAD;
	for (i = 0; i < p->npeers; i++) {
		peer = strchr(peer, ' ') + (sizeof(" set 0 ") - 1);
		end = strchr(peer, '\n');
		len += (size_t)(end - peer) + SCRIPT_RULE_OVERHEAD;
		if (len > SCRIPT_MAX)
			return ("too many same-number rules to replay; choose an "
			    "unused number");
		text[i] = wstrndup(w, peer, end - peer);
		if ((input[i] = rule_input(w, text[i])) == NULL)
			return ("cannot replay a same-number rule; choose an unused "
			    "number");
		nums[i] = num;
		peer = end + 1;
	}
	if (ipfw_norm(w, p->npeers, nums, input, out, &err) != 0)
		return (wfmt(w, "cannot replay same-number rules: %s; choose an "
		    "unused number", err));
	for (i = 0; i < p->npeers; i++)
		if (strcmp(text[i], out[i]) != 0)
			return ("same-number rule changes when replayed; choose an "
			    "unused number");
	return (NULL);
}

/* The parser's wording is what a subsequent -S list must show. */
static const char *
plan_add(struct work *w, struct ipfw_add_plan *p, long num,
    const struct execres *parsed, bool managed, bool safe)
{
	const char	*line, *next, *at, *words, *e, *add, *diff, **live;
	char		*end, *text;
	size_t		 pos, len;
	long		 n, previous;
	bool		 custom;
	int		 step;

	if (parsed->truncated || parsed->outlen == 0 ||
	    memchr(parsed->out, '\0', parsed->outlen) != NULL)
		return ("ipfw -n did not return the parsed rule");
	text = wstrndup(w, parsed->out, parsed->outlen);
	if (strtol(text, &end, 10) != num || *end != ' ')
		return ("ipfw -n returned an unexpected rule number");
	words = end + strspn(end, " ");
	end = strchr(words, '\n');
	if (end != NULL && end[1] == '\0')
		*end = '\0';
	if (*words == '\0' || strpbrk(words, "\r\n#") != NULL)
		return ("ipfw -n did not return one rule");
	p->words = words;
	if ((p->owner = boot_owner(w, &custom, &e)) == NULL)
		return (e);
	step = step_begin(w, STEP_DAEMON, "firewall boot", "%s", p->owner);
	step_end(w, step, true, "%s%s", p->owner, custom ?
	    " (custom policy, the kept file may not be loaded)" : "");
	if (managed && !custom)
		return ("managed-add requires a custom boot policy");
	if ((e = add_set_ready(w)) != NULL)
		return (e);
	if ((p->before = ipfw_ordered_rules(w)) == NULL)
		return ("incomplete or unreadable ordered live rules before the add");
	previous = 0;
	pos = 1;
	live = managed ? wcalloc(w, 65536, sizeof(*live)) : NULL;
	at = p->before;
	for (line = p->before; *line != '\0'; line = next) {
		next = strchr(line, '\n') + 1;
		if (strncmp(line, "# DISABLED ", 11) == 0) {
			line += 11;
			(void)strtol(line, &end, 10);
			if (strncmp(end, " set 0 ", 7) == 0)
				return ("live IPFW set 0 is disabled");
		}
		n = strtol(line, &end, 10);
		if (managed) {
			live[n] = previous == n ? NULL : rule_input(w,
			    wstrndup(w, line, next - line));
		}
		previous = n;
		if (managed && n == num)
			return ("managed-add needs an unused rule number");
		if (safe && n == num) {
			if (strncmp(end, " set 0 ", 7) == 0) {
				if (p->npeers++ == 0)
					p->peers = line;
			} else if (p->npeers != 0)
				return ("rollback would reorder rules across "
				    "sets; choose an unused number");
		}
		if (n <= num) {
			pos++;
			at = next;
		}
	}
	if (safe && (e = preflight_add_peers(w, p, num)) != NULL)
		return (e);
	add = wfmt(w, "%05ld set 0 %s", num, words);
	p->after = wfmt(w, "%.*s%s\n%s", (int)(at - p->before), p->before,
	    add, at);
	step = step_begin(w, STEP_DAEMON, "ordered live delta", NULL);
	step_end(w, step, true, "insert at position %zu: %s", pos, add);
	if (w->dry && custom && (text = file_read(w, &len)) != NULL) {
		diff = strlen(text) != len ? "cannot compare binary content" :
		    preview_drift(w, p->before, text);
		step = step_begin(w, STEP_DAEMON, "kept rules", NULL);
		step_end(w, step, true, "%s (snapshot syntax not checked here)",
		    diff);
	}
	return (managed ? managed_prepare(w, p, num, live) : NULL);
}

static const char *
verify_add(struct work *w, const struct ipfw_add_plan *p, bool undo)
{
	const char	*now;

	if ((now = ipfw_ordered_rules(w)) == NULL)
		return ("could not read the live rules for verification");
	if (strcmp(now, undo ? p->before : p->after) != 0)
		return ("ordered live rules differ from the expected result");
	return (NULL);
}

const char *
ipfw_add_confirm(struct work *w, const struct ipfw_job_change *change)
{
	const struct ipfw_add_plan	*p = change->add;
	const char			*e, *owner;
	bool				 custom;

	if ((e = verify_add(w, p, false)) != NULL || p->path == NULL)
		return (e);
	if ((owner = boot_owner(w, &custom, &e)) == NULL)
		return (e);
	if (!custom || strcmp(owner, p->owner) != 0)
		return ("firewall boot configuration changed before confirmation");
	if (scope_replace_checked(w, p->path, p->include, strlen(p->include),
	    &p->version) != 0)
		return (wfmt(w, "managed include changed or could not be "
		    "written: %s", strerror(errno)));
	return (NULL);
}

const char *
ipfw_add_undo(struct work *w, const struct ipfw_job_change *change, long num)
{
	const struct ipfw_add_plan *p = change->add;
	struct liverule	*lv;
	const char	*e, *peer, *want;
	int		 n, i;

	if (p == NULL)
		return (ipfw_unadd(w, num, change->rule));
	if ((n = live_rules(w, num, &lv)) < 0)
		return (wfmt(w, "ipfw could not read the live rules for %ld",
		    num));
	/* The only removable copy is the one appended after all peers.
	 * It can already be gone, including after a no-op add. */
	peer = p->peers;
	for (i = 0; i < p->npeers && i < n; i++) {
		want = wfmt(w, "%05ld set 0 %s\n", num, lv[i].text);
		if (strncmp(peer, want, strlen(want)) != 0)
			break;
		peer += strlen(want);
	}
	if (i != p->npeers || n > i + 1 ||
	    (n == i + 1 && strcmp(lv[i].text, p->words) != 0))
		return (wfmt(w, "rule %ld changed during the job; nothing "
		    "was deleted", num));
	/* live_rules() returns only set 0. Replaying those peers after
	 * a change in another set could move them across a newer rule. */
	if (n == i)
		return (verify_add(w, p, true));
	if ((e = verify_add(w, p, false)) != NULL ||
	    live_redo(w, num, lv, n, i, 0, NULL, &e) != 0)
		return (e);
	return (w->dry ? NULL : verify_add(w, p, true));
}

/*
 * A non-quiet add reports the native key and value. A later list can
 * already show somebody else's replacement, so never adopt its value.
 * With no reply only the requested words can authorize an inverse.
 */
static int
table_added(struct work *w, const struct arc_job_spec *sp,
    const struct execres *res, struct ipfw_job_change *change, const char **errp)
{
	const char	*observed, *requested;
	char		*line, *key, *value;
	int		 rc;

	requested = sp->names.v[2];
	key = NULL;
	change->table_value = sp->names.n == 4 ? sp->names.v[3] : "0";
	if (res->truncated || (res->outlen > 0 &&
	    memchr(res->out, '\0', res->outlen) != NULL)) {
		*errp = "incomplete ipfw table add result";
		return (-1);
	}
	if (res->outlen > 0) {
		line = wstrndup(w, res->out, res->outlen);
		if (line[res->outlen - 1] == '\n')
			line[res->outlen - 1] = '\0';
		if (strncmp(line, "added: ", 7) != 0 ||
		    strchr(line, '\n') != NULL) {
			*errp = "unexpected ipfw table add result";
			return (-1);
		}
		value = line + 7;
		key = strsep(&value, " \t");
		if (!word_ok(key) || value == NULL || *value == '\0') {
			*errp = "incomplete ipfw table add result";
			return (-1);
		}
		if (!table_key_equal(key, requested)) {
			*errp = "unexpected key in ipfw table add result";
			return (-1);
		}
		change->table_value = value;
	}
	rc = ipfw_table_entry(w, sp->names.v[0], key != NULL ? key : requested,
	    &observed, errp);
	if (rc < 0)
		return (-1);
	if (rc == 1) {
		*errp = "could not find the added table entry";
		return (-1);
	}
	if (strcmp(observed, change->table_value) != 0) {
		*errp = "the table entry changed before verification";
		return (-1);
	}
	change->table_key = key != NULL ? key : requested;
	return (0);
}

/*
 * Do the job.  *heldp says an apply left the old rules to be settled.
 * change tracks completed safe rule, table and firewall switch changes.
 */
int
do_ipfw_job(struct work *w, const struct arc_job_spec *sp,
    struct ipfw_job_change *change, bool *heldp, const char **errp)
{
	const char	*verb, *undo_error, *argvv[IPFW_WORDS + 4];
	struct execres	 res;
	char		*rule, *argv[IPFW_WORDS + 6];
	size_t		 i, len;
	int		 n, rc;
	bool		 on;

	*heldp = false;
	if ((*errp = ipfw_check(sp)) != NULL)
		return (-1);
	verb = sp->verb;
	(void)argvv;
	if (strcmp(verb, "alias") == 0)
		return (alias_job(w, sp, errp));
	if (strcmp(verb, "add") == 0 || strcmp(verb, "managed-add") == 0) {
		struct ipfw_add_plan *plan = NULL;
		bool		  managed = strcmp(verb, "managed-add") == 0;
		const char	**words = (const char **)(uintptr_t)sp->names.v;
		char		 *src = NULL;
		long		  num;

		/* $aliases put in, the rule's own words kept beside. */
		if (uses_alias(words + 1, sp->names.n - 1)) {
			struct alias	a[ALIAS_MAX];
			const char	**e;
			size_t		na;

			na = aliases_now(w, a, nitems(a));
			if ((e = expand(w, a, na, words + 1, sp->names.n - 1,
			    errp)) == NULL)
				return (-1);
			src = join(w, words + 1, sp->names.n - 1);
			words = wcalloc(w, sp->names.n + 1, sizeof(*words));
			words[0] = sp->names.v[0];
			for (i = 1; i < sp->names.n; i++)
				words[i] = e[i - 1];
		}
		num = strtol(sp->names.v[0], NULL, 10);
		rule = join(w, words + 1, sp->names.n - 1);
		if (sp->live || w->dry) {
			n = 0;
			argv[n++] = (char *)(uintptr_t)opts.ipfw_bin;
			argv[n++] = (char *)(uintptr_t)"-q";
			argv[n++] = (char *)(uintptr_t)"add";
			for (i = 0; i < sp->names.n; i++)
				argv[n++] = (char *)(uintptr_t)words[i];
			argv[n] = NULL;
			if (w->dry || change != NULL) {
				argv[1] = (char *)(uintptr_t)"-n";
				if (run_read(w, argv, &res) != 0) {
					*errp = wtext(w, exec_error(w, &res,
					    "ipfw -n"));
					return (-1);
				}
				argv[1] = (char *)(uintptr_t)"-q";
				if (sp->live) {
					plan = wcalloc(w, 1, sizeof(*plan));
					if ((*errp = plan_add(w, plan, num, &res,
					    managed, sp->safe)) != NULL)
						return (-1);
				}
			}
			if (sp->live && run_exec(w, argv, &res) != 0) {
				*errp = scope_missing(w, &res, "ipfw", NULL);
				if (*errp == NULL)
					*errp = wtext(w, exec_error(w, &res,
					    "ipfw"));
				return (-1);
			}
			if (change != NULL) {
				change->add = plan;
				change->rule = rule;
				change->live = true;
				if ((*errp = verify_add(w, plan, false)) != NULL)
					return (-1);
			}
		}
		if (managed)
			return (0);
		if (!sp->persist || kept_change_src(w, num, rule, src, 0, NULL,
		    w->dry && sp->live, change, errp) == 0)
			return (0);
		/* Safe jobs undo all completed steps at their outer boundary. */
		if (!w->dry && change == NULL && sp->live &&
		    (undo_error = ipfw_unadd(w, num, rule)) != NULL)
			*errp = wfmt(w, "%s. Live rollback failed (%s)", *errp,
			    undo_error);
		return (-1);
	}
	if (strcmp(verb, "replace") == 0)
		return (replace(w, sp, errp));
	if (strcmp(verb, "delete") == 0)
		return (delete_one(w, sp, errp));
	if (strcmp(verb, "renumber") == 0)
		return (renumber(w, sp, errp));
	if (strcmp(verb, "apply") == 0) {
		if (apply(w, sp, sp->safe, errp) != 0)
			return (-1);
		*heldp = sp->safe;
		return (0);
	}
	if (strcmp(verb, "nat64lsn") == 0 &&
	    strcmp(sp->names.v[1], "create") == 0) {
		if ((*errp = nat64_create(w, sp, change)) != NULL)
			return (-1);
		if (!sp->persist)
			return (0);
		rule = wfmt(w, "nat64lsn %s", join(w, sp->names.v, sp->names.n));
		return (kept_line(w, rule, change, errp));
	}
	if (object_verb(verb)) {
		n = 0;
		argv[n++] = (char *)(uintptr_t)opts.ipfw_bin;
		/* Quiet table adds update existing entries in ipfw(8). */
		if (!sp->safe)
			argv[n++] = (char *)(uintptr_t)"-q";
		argv[n++] = (char *)(uintptr_t)verb;
		len = strlen(verb) + 2;
		for (i = 0; i < sp->names.n; i++) {
			argv[n++] = (char *)(uintptr_t)sp->names.v[i];
			len += strlen(sp->names.v[i]) + 1;
		}
		argv[n] = NULL;
		if (run_exec(w, scope_argv(w, argv), &res) != 0) {
			*errp = scope_missing(w, &res, "ipfw", NULL);
			if (*errp == NULL)
				*errp = wtext(w, exec_error(w, &res, "ipfw"));
			return (-1);
		}
		/* dummynet says "x is invalid parameter" (on standard
		 * output, with -q too), leaves it out and exits 0: what it
		 * says is its failure. */
		if ((strcmp(verb, "pipe") == 0 || strcmp(verb, "sched") == 0 ||
		    strcmp(verb, "queue") == 0) && (res.outlen > 0 ||
		    res.errlen > 0)) {
			const char	*said;

			said = res.outlen > 0 ? res.out : res.err;
			*errp = wtext(w, wfmt(w, "ipfw %s: %s", verb, wstrndup(w,
			    said, strcspn(said, "\n"))));
			return (-1);
		}
		if (change != NULL)
			change->live = true;
		if (change != NULL && strcmp(sp->names.v[1], "add") == 0 &&
		    table_added(w, sp, &res, change, errp) != 0)
			return (-1);
		if (!sp->persist)
			return (0);
		/* Undone: so are the kept lines it had made. */
		if (strcmp(sp->names.v[1], "destroy") == 0 ||
		    strcmp(sp->names.v[1], "delete") == 0 ||
		    strcmp(sp->names.v[1], "flush") == 0) {
			argvv[0] = verb;
			for (i = 0; i < sp->names.n && i < IPFW_WORDS + 2; i++)
				argvv[i + 1] = sp->names.v[i];
			rc = kept_forget(w, argvv, i + 1, change, errp);
		} else {
			/* Kept: the same words, a line of the kept file. */
			rule = wcalloc(w, len, 1);
			strlcpy(rule, verb, len);
			for (i = 0; i < sp->names.n; i++) {
				strlcat(rule, " ", len);
				strlcat(rule, sp->names.v[i], len);
			}
			rc = kept_line(w, rule, change, errp);
		}
		return (rc);
	}
	if (strcmp(verb, "zero") == 0)
		return (sp->names.n == 1 ? ipfw(w, errp, true, "zero",
		    sp->names.v[0], NULL) : ipfw(w, errp, true, "zero", NULL));
	/* On or off, now; and what the next boot does, kept. */
	on = strcmp(verb, "enable") == 0;
	if (ipfw(w, errp, true, on ? "enable" : "disable", "firewall", NULL) !=
	    0)
		return (-1);
	if (change != NULL)
		change->live = on != change->was_on;
	if (sp->persist && rc_boot_write(w, change != NULL ?
	    &change->boot_enable : NULL, "firewall_enable", on ? "YES" : "NO",
	    "firewall switch", errp) != 0)
		return (-1);
	if (sp->persist && on && rc_boot_write(w, change != NULL ?
	    &change->boot_type : NULL, "firewall_type", opts.ipfw_rules,
	    "firewall switch", errp) != 0)
		return (-1);
	return (0);
}

/*
 * Read the exact key, or check for any entry when key is NULL.
 * 0 if found, 1 if absent, -1 if the listing could not be verified.
 */
int
ipfw_table_entry(struct work *w, const char *table, const char *key,
    const char **valuep, const char **errp)
{
	struct execres	 res;
	char		*argv[6], *text, *line, *k, *v;
	const char	*header;

	*valuep = NULL;
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"table";
	argv[2] = (char *)(uintptr_t)table;
	argv[3] = (char *)(uintptr_t)"list";
	argv[4] = NULL;
	if (run_read_max(w, scope_argv(w, argv), &res, IPFW_FILE_MAX) != 0) {
		*errp = scope_missing(w, &res, "ipfw", NULL);
		if (*errp == NULL)
			*errp = wtext(w, exec_error(w, &res, "ipfw table list"));
		return (-1);
	}
	if (res.truncated) {
		*errp = "ipfw table list was truncated";
		return (-1);
	}
	if (res.outlen > 0 && memchr(res.out, '\0', res.outlen) != NULL) {
		*errp = "unreadable ipfw table list";
		return (-1);
	}
	header = wfmt(w, "--- table(%s), set(0) ---", table);
	text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	while ((line = strsep(&text, "\n")) != NULL) {
		line += strspn(line, " \t");
		if (*line == '\0' || strcmp(line, header) == 0)
			continue;
		if (strncmp(line, "--- table(", 10) == 0) {
			*errp = "unexpected table in ipfw listing";
			return (-1);
		}
		if (key == NULL)
			return (0);
		k = strsep(&line, " \t");
		v = line != NULL ? line + strspn(line, " \t") : NULL;
		if (v == NULL || *v == '\0') {
			*errp = "unreadable ipfw table entry";
			return (-1);
		}
		if (!table_key_equal(k, key))
			continue;
		if (*valuep != NULL) {
			*errp = "ambiguous ipfw table entry";
			return (-1);
		}
		*valuep = wstrdup(w, v);
	}
	return (*valuep == NULL ? 1 : 0);
}

/*
 * A safe table change taken back, in the kernel: an entry added is
 * deleted, one deleted added again with the value it had (value), a
 * table made destroyed.  The kept file is put back by the job's undo.
 * NULL, or why it could not be.
 */
const char *
ipfw_table_undo(struct work *w, const struct arc_job_spec *sp,
    const struct ipfw_job_change *change)
{
	const char	*e, *t, *op, *current, *key, *value;
	int		 rc;

	e = NULL;
	t = sp->names.v[0];
	op = sp->names.v[1];
	value = change->table_value;
	key = strcmp(op, "create") == 0 ? NULL : sp->names.v[2];
	if (change->table_key != NULL)
		key = change->table_key;
	rc = ipfw_table_entry(w, t, key, &current, &e);
	if (rc < 0)
		return (e);
	if (key == NULL) {
		if (rc == 0)
			return ("the created table is no longer empty");
		(void)ipfw(w, &e, false, "table", t, "destroy", NULL);
	} else if (value == NULL)
		return ("could not verify the table entry for rollback");
	else if (rc == 0 && strcmp(current, value) != 0)
		return ("the table entry changed after the job ran");
	else if (strcmp(op, "add") == 0) {
		if (rc == 1 && change->table_key == NULL)
			return ("could not verify the added key for rollback");
		if (rc == 0)
			(void)ipfw(w, &e, false, "table", t, "delete", key, NULL);
	} else if (strcmp(op, "delete") == 0) {
		if (rc == 1)
			(void)ipfw(w, &e, false, "table", t, "add", key, value,
			    NULL);
	} else
		e = "not a table change that is taken back";
	return (e);
}

/* Remove the live rule by the words actually sent to ipfw. */
const char *
ipfw_unadd(struct work *w, long num, const char *rule)
{
	struct liverule	*lv;
	const char	*e;
	int		 nl, k;

	e = NULL;
	nl = live_rules(w, num, &lv);
	if (nl < 0)
		return (wfmt(w, "ipfw could not read the live rules for %ld",
		    num));
	if (nl > 0 && (k = live_pick(w, num, lv, nl, rule, true, &e)) >= 0) {
		/* An add follows earlier identical rules of this number. */
		for (int i = nl - 1; i > k; i--)
			if (strcmp(lv[i].text, lv[k].text) == 0) {
				k = i;
				break;
			}
		(void)live_redo(w, num, lv, nl, k, 0, NULL, &e);
	}
	return (e);
}

/*
 * Packets followed by the kernel itself: ipfw:::rule-matched, the
 * probe ipfw fires with the rule that decided each packet, told to
 * dtrace(1).  Only those of one address, for a few seconds or packets:
 * a predicate on the address's own words, as the kernel holds it.
 */
#define	FW_TRACE_SECONDS	10
#define	FW_TRACE_PACKETS	100

static const char *const verdicts[] = { "pass", "deny", "divert", "tee",
    "dummynet", "netgraph", "ngtee", "nat", "reass", "nat64" };

/* "a == x" for the address's 32-bit words at p. */
static void
words_match(FILE *fp, const char *p, const uint32_t *w, int n)
{
	int	i;

	fputc('(', fp);
	for (i = 0; i < n; i++)
		fprintf(fp, "%s((uint32_t *)%s)[%d] == %uU", i > 0 ? " && " :
		    "", p, i, w[i]);
	fputc(')', fp);
}

/* The jail's interfaces, but lo0, which every network has its own of. */
static void
trace_ifs(struct work *w, FILE *fp)
{
	static const char *const words[] = { "-", "-" };
	struct execres		 res;
	struct ucl_parser	*p;
	ucl_object_t		*top;
	const ucl_object_t	*i;
	ucl_object_iter_t	 it;
	const char		*name;
	bool			 some;

	some = false;
	top = NULL;
	if (run_exec(w, helper_argv(w, "interfaces", 2, words), &res) == 0 &&
	    res.out != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
		if (ucl_parser_add_chunk(p, (const unsigned char *)res.out,
		    res.outlen))
			top = ucl_parser_get_object(p);
		ucl_parser_free(p);
	}
	fputs(" && args[4]->ifp != NULL && (", fp);
	it = NULL;
	while (top != NULL && (i = ucl_object_iterate(ucl_object_lookup(top,
	    "interfaces"), &it, true)) != NULL) {
		name = ucl_object_tostring(ucl_object_lookup(i, "name"));
		if (name == NULL || strcmp(name, "lo0") == 0 ||
		    name[strspn(name, "abcdefghijklmnopqrstuvwxyz"
		    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")] != '\0')
			continue;
		fprintf(fp, "%sstringof(args[4]->ifp->if_xname) == \"%s\"",
		    some ? " || " : "", name);
		some = true;
	}
	/* A jail with none of its own sees none. */
	fputs(some ? ")" : "0)", fp);
	if (top != NULL)
		ucl_object_unref(top);
}

int
do_fw_trace(struct work *w, const char *address, uint32_t seconds,
    uint32_t packets, struct json_rsp *rsp)
{
	struct execres	 res;
	unsigned char	 a[16];
	uint32_t	 wd[4];
	char		*script, *json, *line, *next, *argv[5], *f[12],
			 path[64];
	size_t		 len, n;
	FILE		*fp;
	int		 af, nw, i, sfd, rc;

	rsp->has_ok = true;
	rsp->ok = false;
	if (inet_pton(AF_INET, address, a) == 1) {
		af = AF_INET;
		nw = 1;
	} else if (inet_pton(AF_INET6, address, a) == 1) {
		af = AF_INET6;
		nw = 4;
	} else {
		rsp->error = "the address to follow is an IPv4 or IPv6 address";
		return (0);
	}
	memcpy(wd, a, (size_t)nw * 4);
	if (seconds == 0)
		seconds = FW_TRACE_SECONDS;
	if (packets == 0)
		packets = FW_TRACE_PACKETS;
	script = NULL;
	if ((fp = open_memstream(&script, &len)) == NULL) {
		rsp->error = "out of memory";
		return (0);
	}
	fprintf(fp, "#pragma D option quiet\n"
	    "int n;\nuint64_t start;\n"
	    "ipfw:::rule-matched\n/arg1 == %d && (", af);
	words_match(fp, "arg2", wd, nw);
	fputs(" || ", fp);
	words_match(fp, "arg3", wd, nw);
	fputc(')', fp);
	if (w->jail != NULL)
		trace_ifs(w, fp);
	/* Not one more than asked for: the next would be told before the
	 * clause that ends it. */
	fprintf(fp, " && n < %u/\n{\n\tn++;\n", packets);
	fprintf(fp, "\tprintf(\"P %%d %%d %%s %%s %%d %%d %%d %%d %%s %%d\\n\", "
	    "(timestamp - %s) / 1000000, arg0,\n"
	    "\t    %s((%s *)arg2), %s((%s *)arg3),\n"
	    "\t    args[4]->f_id.proto, args[4]->f_id.src_port,\n"
	    "\t    args[4]->f_id.dst_port, args[5]->rulenum,\n"
	    "\t    args[4]->ifp != NULL ? stringof(args[4]->ifp->if_xname) : "
	    "\"-\",\n\t    (args[4]->flags & 0x00400000) != 0);\n}\n"
	    "ipfw:::rule-matched\n/n >= %u/\n{\n\texit(0);\n}\n"
	    "tick-%us\n{\n\texit(0);\n}\n"
	    "BEGIN\n{\n\tstart = timestamp;\n}\n", "start",
	    af == AF_INET ? "inet_ntoa" : "inet_ntoa6", af == AF_INET ?
	    "in_addr_t" : "struct in6_addr", af == AF_INET ? "inet_ntoa" :
	    "inet_ntoa6", af == AF_INET ? "in_addr_t" : "struct in6_addr",
	    packets, seconds);
	if (fclose(fp) != 0 || script == NULL) {
		free(script);
		rsp->error = "out of memory";
		return (0);
	}
	/* A script with its declarations is read from a file (-s). */
	snprintf(path, sizeof(path), "%s/arcana-fw-trace.XXXXXX", tmp_dir());
	if ((sfd = mkstemp(path)) == -1 || write(sfd, script, len) !=
	    (ssize_t)len) {
		if (sfd != -1) {
			close(sfd);
			unlink(path);
		}
		free(script);
		rsp->error = "cannot write the script for dtrace";
		return (0);
	}
	close(sfd);
	free(script);
	argv[0] = (char *)(uintptr_t)tool(w, "dtrace");
	argv[1] = (char *)(uintptr_t)"-q";
	argv[2] = (char *)(uintptr_t)"-s";
	argv[3] = path;
	argv[4] = NULL;
	rc = run_exec(w, argv, &res);
	unlink(path);
	if (rc != 0) {
		rsp->error = res.err != NULL && strstr(res.err,
		    "does not match any probes") != NULL ? "the kernel has no "
		    "ipfw:::rule-matched probe here: dtraceall(4) and ipfw(4) "
		    "are to be loaded" : wtext(w, exec_error(w, &res, "dtrace"));
		return (0);
	}
	json = NULL;
	if ((fp = open_memstream(&json, &len)) == NULL) {
		rsp->error = "out of memory";
		return (0);
	}
	fputs("{\"packets\":[", fp);
	n = 0;
	for (line = (char *)(uintptr_t)(res.out != NULL ? res.out : "");
	    line != NULL && *line != '\0'; line = next) {
		if ((next = strchr(line, '\n')) != NULL)
			*next++ = '\0';
		for (i = 0; i < 12 && (f[i] = strsep(&line, " ")) != NULL; i++)
			;
		/* P ms verdict src dst proto sport dport rule if in */
		if (i != 11 || strcmp(f[0], "P") != 0)
			continue;
		fprintf(fp, "%s{\"ms\":%s,\"verdict\":\"%s\",\"family\":\"%s\","
		    "\"source\":\"%s\",\"destination\":\"%s\",\"proto\":%s,"
		    "\"sport\":%s,\"dport\":%s,\"rule\":%s,\"interface\":\"%s\","
		    "\"direction\":\"%s\"}", n++ > 0 ? "," : "", f[1],
		    (size_t)atoi(f[2]) < nitems(verdicts) ? verdicts[atoi(f[2])] :
		    "?", af == AF_INET ? "inet" : "inet6", f[3], f[4], f[5],
		    f[6], f[7], f[8], f[9], strcmp(f[10], "1") == 0 ? "in" :
		    "out");
	}
	fprintf(fp, "],\"seconds\":%u,\"limit\":%u}", seconds, packets);
	if (fclose(fp) != 0 || json == NULL) {
		free(json);
		rsp->error = "out of memory";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/*
 * The kept rules by a commit of arcana-firewall (Y-3): the host boots
 * them by Arcana's own script beside them (firewall_script, through
 * Arcana's rc.conf file), never by the admin's, which stays as it is.
 * The first commit is a migration: what it writes must load what the
 * kernel has now, rule for rule.  A commit loads nothing: Apply does.
 */

/* Arcana's boot script: the kept file's name, .sh for .rules. */
const char *
ipfw_boot_script(struct work *w)
{
	const char	*r = opts.ipfw_rules;
	size_t		 n = strlen(r);

	if (n > 6 && strcmp(r + n - 6, ".rules") == 0)
		return (wfmt(w, "%.*s.sh", (int)(n - 6), r));
	return (wfmt(w, "%s.sh", r));
}

/*
 * Does rc.conf boot the firewall by Arcana's script already?  As rc(8)
 * reads it, Arcana's rc.conf file with the others (a jail's: its own).
 */
bool
ipfw_on_script(struct work *w)
{
	struct rca	 x;
	const char	*v;
	char		 err[128];
	bool		 on;

	if (w->jail != NULL)
		return (strcmp(rc_value(w, "firewall_script"),
		    ipfw_boot_script(w)) == 0);
	if (rca_open(&x, "ipfw", err, sizeof(err)) != 0)
		return (false);
	on = (v = rca_get(&x, "firewall_script")) != NULL && strcmp(v,
	    ipfw_boot_script(w)) == 0;
	rca_close(&x);
	return (on);
}

/*
 * The kernel's set 0 rules but its last (65535): numbers and words as
 * ipfw -S show writes them; how many, or -1 and why.
 */
static int
kernel_rules(struct work *w, long **nump, const char ***textp,
    const char **errp)
{
	struct net_rsp		 r;
	struct ucl_parser	*p;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	ucl_object_t		*top;
	const char		**t;
	long			*nv;
	int			 n;

	memset(&r, 0, sizeof(r));
	(void)do_ipfw(w, &r);
	if (!r.ok) {
		*errp = r.error != NULL ? r.error : "ipfw said nothing";
		return (-1);
	}
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	top = ucl_parser_add_string(p, r.json, 0) ? ucl_parser_get_object(p) :
	    NULL;
	ucl_parser_free(p);
	if (top == NULL) {
		*errp = "ipfw's rules could not be read";
		return (-1);
	}
	n = (int)ucl_array_size(ucl_object_lookup(top, "rules"));
	nv = wcalloc(w, (size_t)n + 1, sizeof(*nv));
	t = wcalloc(w, (size_t)n + 1, sizeof(*t));
	n = 0;
	it = NULL;
	while ((e = ucl_object_iterate(ucl_object_lookup(top, "rules"), &it,
	    true)) != NULL) {
		if (ucl_object_toint(ucl_object_lookup(e, "set")) != 0 ||
		    ucl_object_toint(ucl_object_lookup(e, "num")) >= 65535 ||
		    ucl_object_tostring(ucl_object_lookup(e, "text")) == NULL)
			continue;
		nv[n] = (long)ucl_object_toint(ucl_object_lookup(e, "num"));
		t[n] = rule_input(w, wstrdup(w, ucl_object_tostring(
		    ucl_object_lookup(e, "text"))));
		if (t[n++] == NULL) {
			*errp = "unrecognized IPv6 extension header in live rules";
			ucl_object_unref(top);
			return (-1);
		}
	}
	ucl_object_unref(top);
	*nump = nv;
	*textp = t;
	return (n);
}

/* The numbered add lines of the file Apply would stage. */
static int
text_rules(struct work *w, const char *text, long **nump,
    const char ***textp)
{
	const char	**t, *rest;
	char		*copy, *line;
	long		*nv, num;
	int		 n, max;

	max = 1;
	for (const char *c = text; *c != '\0'; c++)
		if (*c == '\n')
			max++;
	nv = wcalloc(w, (size_t)max, sizeof(*nv));
	t = wcalloc(w, (size_t)max, sizeof(*t));
	n = 0;
	copy = wstrdup(w, text);
	while ((line = strsep(&copy, "\n")) != NULL)
		if (line[0] != '#' && kept_rule(line, &num, &rest) &&
		    n < max) {
			nv[n] = num;
			t[n++] = rest;
		}
	*nump = nv;
	*textp = t;
	return (n);
}

static int
strpcmp(const void *a, const void *b)
{

	return (strcmp(*(const char *const *)a, *(const char *const *)b));
}

/* Preserve evaluation order among rules sharing a five-digit number. */
static int
rule_number_cmp(const void *a, const void *b)
{

	return (strncmp(*(const char *const *)a, *(const char *const *)b, 5));
}

/* Each rule as "number words", ipfw -n's wording, sorted. */
static const char **
normed(struct work *w, int n, const long *nums, const char *const *texts,
    const char **errp)
{
	const char	**out, **v;

	out = wcalloc(w, (size_t)n + 1, sizeof(*out));
	v = wcalloc(w, (size_t)n + 1, sizeof(*v));
	if (n > 0 && ipfw_norm(w, n, nums, texts, out, errp) != 0)
		return (NULL);
	for (int i = 0; i < n; i++)
		v[i] = wfmt(w, "%05ld %s", nums[i], out[i] != NULL ? out[i] :
		    texts[i]);
	if (mergesort(v, (size_t)n, sizeof(*v), rule_number_cmp) != 0) {
		*errp = "could not sort the numbered rules";
		return (NULL);
	}
	return (v);
}

/*
 * What differs between the rules text would load and the kernel's set
 * 0 now, by ipfw -n's wording: NULL when they are the same (or could
 * not be told: *errp says why), else what is in one alone.
 */
static const char *
rules_differ(struct work *w, const char *text, int nk, const long *kn,
    const char **kt, const char **errp)
{
	const char	**ft, **kv, **fv, *order;
	long		*fn;
	struct ms	 m;
	int		 nf, i, j, c, said;

	nf = text_rules(w, text, &fn, &ft);
	if ((kv = normed(w, nk, kn, kt, errp)) == NULL ||
	    (fv = normed(w, nf, fn, ft, errp)) == NULL)
		return (NULL);
	order = NULL;
	if (nk == nf)
		for (i = 0; i < nk; i++)
			if (strcmp(kv[i], fv[i]) != 0) {
				order = wfmt(w, "rule order differs: live %s, "
				    "kept %s", kv[i], fv[i]);
				break;
			}
	qsort(kv, (size_t)nk, sizeof(*kv), strpcmp);
	qsort(fv, (size_t)nf, sizeof(*fv), strpcmp);
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (NULL);
	}
	said = 0;
	for (i = j = 0; i < nk || j < nf; ) {
		c = i == nk ? 1 : j == nf ? -1 : strcmp(kv[i], fv[j]);
		if (c == 0) {
			i++;
			j++;
			continue;
		}
		if (said++ < 8)
			fprintf(m.fp, "%s%s %s", said > 1 ? "; " : "", c < 0 ?
			    "loaded now, not in the kept rules:" :
			    "in the kept rules, not loaded now:", c < 0 ?
			    kv[i] : fv[j]);
		if (c < 0)
			i++;
		else
			j++;
	}
	if (said > 8)
		fprintf(m.fp, "; and %d more", said - 8);
	if (said == 0) {
		(void)ms_close(w, &m, NULL);
		return (order);
	}
	return (ms_close(w, &m, NULL));
}

/* Apply reads just the rules, including when previewing the job. */
static const char *
apply_drift(struct work *w, const char *text, const char **errp)
{
	struct liverule	 *lv;
	const char	**words;
	long		 *nums;
	int		  i, n;

	*errp = NULL;
	if ((n = live_rules(w, 0, &lv)) < 0) {
		*errp = "ipfw could not list the live rules";
		return (NULL);
	}
	words = wcalloc(w, (size_t)n + 1, sizeof(*words));
	nums = wcalloc(w, (size_t)n + 1, sizeof(*nums));
	for (i = 0; i < n; i++) {
		nums[i] = lv[i].num;
		words[i] = lv[i].input;
	}
	return (rules_differ(w, text, n, nums, words, errp));
}

const char *
ipfw_differs(struct work *w, const char *text, const char **errp)
{
	const char	**words;
	long		*nums;
	int		 n;

	*errp = NULL;
	if ((text = text_expand(w, text, errp)) == NULL ||
	    (n = kernel_rules(w, &nums, &words, errp)) < 0)
		return (NULL);
	return (rules_differ(w, text, n, nums, words, errp));
}

/*
 * The migration (its dry run, from-rc's): the kept rules made of what
 * the host boots now, *fromp where from.  The admin's own script
 * (firewall_script, not rc.firewall) or the file rc.firewall loads
 * (firewall_type), or the kept file where an older Arcana pointed
 * firewall_type at it; booted by rc.firewall, its own rules (the
 * loopback's, IPv6's) as the kernel has them before.
 */
int
ipfw_migration(struct work *w, const char **textp, const char **fromp,
    const char **errp)
{
	const char	*src, *path, *e, *script, **kt, *rest;
	struct ms	 m;
	char		*x, *copy, *line;
	long		*kn, num;
	size_t		 len;
	int		 nk, added;
	bool		*have;

	*fromp = NULL;
	if (ipfw_on_script(w)) {
		pthread_mutex_lock(&file_lock);
		x = file_read(w, &len);
		pthread_mutex_unlock(&file_lock);
		*textp = x != NULL ? x : "";
		*fromp = wfmt(w, "%s: the host boots its firewall by Arcana's "
		    "script already", opts.ipfw_rules);
		return (0);
	}
	path = NULL;
	e = NULL;
	if ((src = rc_ruleset(w, &path, &e)) != NULL)
		*fromp = path;
	else if (strcmp(rc_value(w, "firewall_type"), opts.ipfw_rules) == 0) {
		pthread_mutex_lock(&file_lock);
		x = file_read(w, &len);
		pthread_mutex_unlock(&file_lock);
		src = x != NULL ? x : "";
		*fromp = wfmt(w, "%s, which rc.firewall loads by firewall_type",
		    opts.ipfw_rules);
	} else {
		/*
		 * rc.conf loads no file: Arcana's kept rules, what jobs kept
		 * with its aliases and objects, where they are those loaded
		 * now; else the kernel's alone.
		 */
		const char	*d, *de = NULL;

		pthread_mutex_lock(&file_lock);
		x = file_read(w, &len);
		pthread_mutex_unlock(&file_lock);
		if (x != NULL && len > 0 && (d = ipfw_differs(w, x, &de)) ==
		    NULL && de == NULL) {
			src = x;
			*fromp = wfmt(w, "%s, Arcana's kept rules, those loaded "
			    "now (rc.conf loads nothing of its own: %s)",
			    opts.ipfw_rules, e != NULL ? e : "no file");
		} else {
			src = "";
			*fromp = wfmt(w, "nothing rc.conf loads (%s)", e != NULL ?
			    e : "no file");
		}
	}
	script = rc_value(w, "firewall_script");
	if (script[0] != '\0' && strcmp(script, "/etc/rc.firewall") != 0) {
		*textp = src;
		return (0);
	}
	/* rc.firewall's own: the kernel's rules the file has not. */
	if ((nk = kernel_rules(w, &kn, &kt, errp)) < 0)
		return (-1);
	have = wcalloc(w, (size_t)nk + 1, sizeof(*have));
	copy = wstrdup(w, src);
	while ((line = strsep(&copy, "\n")) != NULL)
		if (kept_rule(line, &num, &rest))
			for (int i = 0; i < nk; i++)
				if (kn[i] == num)
					have[i] = true;
	if (!ms_open(&m)) {
		*errp = "out of memory";
		return (-1);
	}
	added = 0;
	for (int i = 0; i < nk; i++) {
		if (have[i])
			continue;
		if (added++ == 0)
			fprintf(m.fp, "# rc.firewall's own, as the kernel has "
			    "them:\n");
		fprintf(m.fp, "add %05ld %s\n", kn[i], kt[i]);
	}
	fputs(src, m.fp);
	if (src[0] != '\0' && src[strlen(src) - 1] != '\n')
		fputc('\n', m.fp);
	if ((*textp = ms_close(w, &m, NULL)) == NULL) {
		*errp = "out of memory";
		return (-1);
	}
	if (added > 0)
		*fromp = wfmt(w, "%s, with rc.firewall's own %d rules as the "
		    "kernel has them", *fromp, added);
	return (0);
}

/* What a confirmed commit's undo puts back: every file as it was. */
static struct rca	fw_undo;
static bool		fw_undo_set;

/*
 * text checked by ipfw -n and put in place of the kept rules, nothing
 * loaded; the host's first commit moves its boot to Arcana's script
 * (firewall_script by rca_*), refused, nothing written, unless text
 * loads the rules the kernel has now.  *notep what was migrated, when
 * it was.  0; -1 and *errp; 1, rca's refusal said on req.
 */
int
ipfw_kept_commit(struct work *w, cbl_req *req, const char *text,
    const char **notep, const char **errp)
{
	struct ipfw_rules_req	 rq;
	struct ipfw_rules_rsp	 rsp;
	struct rca		 rc;
	const char		*sha, *bad, *diff, *script, *from, *mt, *x;
	char			 err[256], *body;
	size_t			 len;
	bool			 migrate;
	int			 fd, rcerr;

	*notep = NULL;
	*errp = NULL;
	migrate = w->jail == NULL && !ipfw_on_script(w);
	/*
	 * Set 0's alone: a rule's own set (a staging script's) is taken
	 * off as Apply loads it (kept_rule()), and set, flush and delete
	 * lines are refused by do_ipfw_rules().  ipfw -n of the whole file
	 * before anything is written.
	 */
	if ((x = text_expand(w, text, errp)) == NULL)
		return (-1);
	if ((bad = file_wrong(w, x, strlen(x))) != NULL) {
		*errp = bad;
		return (-1);
	}
	from = NULL;
	if (migrate) {
		if ((diff = ipfw_differs(w, text, errp)) != NULL) {
			*errp = wfmt(w, "the first commit moves the host's boot "
			    "to Arcana's script, and the rules it would load "
			    "are not those loaded now: %s.  Read from-rc, the "
			    "migration, and commit what it says", diff);
			return (-1);
		}
		if (*errp != NULL)
			return (-1);
		if (ipfw_migration(w, &mt, &from, errp) != 0)
			return (-1);
	}
	memset(&rc, 0, sizeof(rc));
	script = ipfw_boot_script(w);
	if (w->jail == NULL) {
		err[0] = '\0';
		if ((rcerr = rca_open(&rc, "ipfw", err, sizeof(err))) != 0) {
			*errp = wfmt(w, "rc.conf: %s", err[0] != '\0' ? err :
			    strerror(rcerr));
			return (-1);
		}
		if (rca_keep(&rc, opts.ipfw_rules) != 0 || (migrate &&
		    rca_keep(&rc, script) != 0)) {
			rca_close(&rc);
			*errp = "out of memory";
			return (-1);
		}
	}
	/* Its sha256 what it is made from: the file as it is now. */
	pthread_mutex_lock(&file_lock);
	body = file_read(w, &len);
	sha = sha_hex(w, body != NULL ? body : "", body != NULL ? len : 0);
	pthread_mutex_unlock(&file_lock);
	memset(&rq, 0, sizeof(rq));
	memset(&rsp, 0, sizeof(rsp));
	rq.conf_text = text;
	rq.sha256 = sha;
	(void)do_ipfw_rules(w, &rq, &rsp);
	if (!rsp.ok) {
		if (w->jail == NULL)
			rca_close(&rc);
		*errp = rsp.error;
		return (-1);
	}
	if (migrate) {
		const char	*sh;
		char		*s;

		/* The one text of it (cfgfiles.c). */
		if ((s = ipfw_script_text(opts.ipfw_rules)) == NULL) {
			*errp = "out of memory";
			rca_close(&rc);
			return (-1);
		}
		sh = wadopt(w, s);
		if ((fd = open(script, O_WRONLY | O_CREAT | O_TRUNC |
		    O_CLOEXEC | O_NOFOLLOW, 0700)) == -1 || write(fd, sh,
		    strlen(sh)) != (ssize_t)strlen(sh) || fchmod(fd, 0700) ==
		    -1) {
			*errp = wfmt(w, "%s: %s", script, strerror(errno));
			if (fd != -1)
				close(fd);
			rca_undo(&rc);
			rca_close(&rc);
			return (-1);
		}
		close(fd);
		err[0] = '\0';
		if ((rcerr = rca_set(&rc, "firewall_script", script, err,
		    sizeof(err))) != 0 || (rcerr = rca_write(&rc, req, err,
		    sizeof(err))) != 0) {
			rca_undo(&rc);
			rca_close(&rc);
			if (rcerr == EEXIST)
				return (1);
			*errp = wfmt(w, "rc.conf: %s", err[0] != '\0' ? err :
			    strerror(rcerr));
			return (-1);
		}
		*notep = wfmt(w, "migrated from %s: the host boots the kept "
		    "rules by %s (firewall_script) from now on; its own "
		    "firewall files are as they were", from != NULL ? from :
		    "?", script);
	}
	if (w->jail == NULL) {
		if (fw_undo_set)
			rca_close(&fw_undo);
		fw_undo = rc;
		fw_undo_set = true;
	}
	return (0);
}

/*
 * A confirmed commit's undo (its time up, or cancelled): every file it
 * changed as it was, the kept rules, Arcana's script and rc.conf's;
 * was, the kept rules before, for a jail's.  It loaded nothing.
 */
int
ipfw_kept_undo(struct work *w, const char *was, const char **errp)
{
	struct ipfw_rules_req	 rq;
	struct ipfw_rules_rsp	 rsp;
	char			*body;
	size_t			 len;

	if (w->jail == NULL && fw_undo_set) {
		pthread_mutex_lock(&file_lock);
		rca_undo(&fw_undo);
		pthread_mutex_unlock(&file_lock);
		rca_close(&fw_undo);
		fw_undo_set = false;
		return (0);
	}
	pthread_mutex_lock(&file_lock);
	body = file_read(w, &len);
	pthread_mutex_unlock(&file_lock);
	memset(&rq, 0, sizeof(rq));
	memset(&rsp, 0, sizeof(rsp));
	rq.conf_text = was != NULL ? was : "";
	rq.sha256 = sha_hex(w, body != NULL ? body : "", body != NULL ? len :
	    0);
	(void)do_ipfw_rules(w, &rq, &rsp);
	if (!rsp.ok)
		*errp = rsp.error;
	return (rsp.ok ? 0 : -1);
}
