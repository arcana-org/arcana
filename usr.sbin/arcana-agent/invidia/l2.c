/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Bridges, if_bridge(4), and geneve(4) tunnels: what they are, read
 * from what ifconfig(8) says of them, which is the same on a host and
 * in a jail with a network of its own; and changed with ifconfig, every
 * word checked.
 *
 * A bridge's member is in a VLAN untagged (an access port), carries
 * VLANs tagged (a trunk), or both; its place in the spanning tree, the
 * role and the state bridgestp(4) gave it, is read with it.  A member
 * of a bridge takes no address here: its addresses belong on the
 * bridge.  One that has some is shown with them.
 */

#include <sys/param.h>
#include <sys/time.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <ctype.h>
#include <errno.h>
#include <err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ucl.h>

#include "agent.h"
#include "geneve_store.h"

#define	L2_WORDS	96

static void
put(ucl_object_t *o, const char *key, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(v), key, 0,
		    false);
}

static void
putn(ucl_object_t *o, const char *key, const char *v)
{

	if (v != NULL)
		ucl_object_insert_key(o, ucl_object_fromint(strtoll(v, NULL,
		    10)), key, 0, false);
}

static void
putb(ucl_object_t *o, const char *key, bool v)
{

	ucl_object_insert_key(o, ucl_object_frombool(v), key, 0, false);
}

/* The words of a line, in place; how many. */
static int
words(char *line, char **v, int max)
{
	char	*p, *t;
	int	 n;

	n = 0;
	p = line;
	while (n < max && (t = strsep(&p, " \t")) != NULL)
		if (*t != '\0')
			v[n++] = t;
	return (n);
}

/* "flags=143<LEARNING,DISCOVER>" as ["learning","discover"]. */
static ucl_object_t *
flags_of(struct work *w, const char *word)
{
	ucl_object_t	*a;
	char		*s, *p, *t, *c;

	a = ucl_object_typed_new(UCL_ARRAY);
	if ((s = strchr(word, '<')) == NULL)
		return (a);
	p = wstrdup(w, s + 1);
	p[strcspn(p, ">")] = '\0';
	while ((t = strsep(&p, ",")) != NULL) {
		if (*t == '\0')
			continue;
		for (c = t; *c != '\0'; c++)
			*c = (char)tolower((unsigned char)*c);
		ucl_array_append(a, ucl_object_fromstring(t));
	}
	return (a);
}

static bool
has_flag(const ucl_object_t *flags, const char *name)
{
	const ucl_object_t	*o;
	ucl_object_iter_t	 it;

	it = NULL;
	while ((o = ucl_object_iterate(flags, &it, true)) != NULL)
		if (strcmp(ucl_object_tostring(o), name) == 0)
			return (true);
	return (false);
}

/* The value after "key: " in text, to the next comma or line's end. */
static const char *
after(struct work *w, const char *text, const char *key)
{
	const char	*p;
	size_t		 n;

	if ((p = strstr(text, key)) == NULL)
		return (NULL);
	p += strlen(key);
	n = strcspn(p, ",\n");
	return (wstrndup(w, p, n));
}

/*
 * One interface's part of ifconfig's output as a bridge, or NULL when
 * it is none.  addrs is what addresses each interface has, by name.
 */
static ucl_object_t *
bridge_of(struct work *w, const char *name, char *block,
    const ucl_object_t *addrs)
{
	ucl_object_t	*b, *members, *m, *fl;
	char		*p, *line, *v[L2_WORDS];
	const char	*tagged, *pvid;
	int		 n, i;
	bool		 is;

	b = ucl_object_typed_new(UCL_OBJECT);
	members = ucl_object_typed_new(UCL_ARRAY);
	m = NULL;
	is = false;
	put(b, "name", name);
	p = block;
	while ((line = strsep(&p, "\n")) != NULL) {
		n = words(line, v, L2_WORDS);
		if (n == 0)
			continue;
		if (strcmp(v[0], "id") == 0 && n >= 8 && strcmp(v[2],
		    "priority") == 0) {
			is = true;
			put(b, "id", v[1]);
			putn(b, "priority", v[3]);
			putn(b, "hellotime", v[5]);
			putn(b, "fwddelay", v[7]);
			continue;
		}
		if (!is)
			continue;
		if (strcmp(v[0], "maxage") == 0) {
			for (i = 0; i + 1 < n; i += 2)
				if (strcmp(v[i], "proto") == 0)
					put(b, "proto", v[i + 1]);
				else
					putn(b, v[i], v[i + 1]);
		} else if (strcmp(v[0], "root") == 0 && n >= 9) {
			put(b, "root", v[2]);
			putn(b, "root_priority", v[4]);
			putn(b, "root_cost", v[6]);
			putn(b, "root_port", v[8]);
		} else if (strcmp(v[0], "bridge") == 0 && n >= 2 && strncmp(
		    v[1], "flags=", 6) == 0) {
			fl = flags_of(w, v[1]);
			putb(b, "vlanfilter", has_flag(fl, "vlanfilter"));
			putb(b, "defqinq", has_flag(fl, "defqinq"));
			ucl_object_unref(fl);
			for (i = 2; i < n; i++)
				if (strncmp(v[i], "defuntagged=", 12) == 0)
					putn(b, "defuntagged", v[i] + 12);
		} else if (strcmp(v[0], "member:") == 0 && n >= 2) {
			m = ucl_object_typed_new(UCL_OBJECT);
			put(m, "name", v[1]);
			fl = flags_of(w, n >= 3 ? v[2] : "");
			putb(m, "stp", has_flag(fl, "stp"));
			ucl_object_insert_key(m, fl, "flags", 0, false);
			if (ucl_object_lookup(addrs, v[1]) != NULL)
				ucl_object_insert_key(m, ucl_object_ref(
				    ucl_object_lookup(addrs, v[1])),
				    "addresses", 0, false);
			ucl_array_append(members, m);
		} else if (m != NULL && (line[0] == '\0' || isspace(
		    (unsigned char)line[0]) || v[0] > line)) {
			/* More of the member: words and their values. */
			pvid = tagged = NULL;
			for (i = 0; i < n; i++) {
				if (i + 1 >= n)
					break;
				if (strcmp(v[i], "port") == 0)
					putn(m, "port", v[++i]);
				else if (strcmp(v[i], "priority") == 0)
					putn(m, "priority", v[++i]);
				else if (strcmp(v[i], "path") == 0 && i + 2 <
				    n) {
					putn(m, "cost", v[i + 2]);
					i += 2;
				} else if (strcmp(v[i], "proto") == 0)
					put(m, "proto", v[++i]);
				else if (strcmp(v[i], "role") == 0)
					put(m, "role", v[++i]);
				else if (strcmp(v[i], "state") == 0)
					put(m, "state", v[++i]);
				else if (strcmp(v[i], "ifmaxaddr") == 0)
					putn(m, "maxaddr", v[++i]);
				else if (strcmp(v[i], "vlan") == 0 && i + 2 <
				    n) {
					put(m, "vlanproto", v[i + 2]);
					i += 2;
				} else if (strcmp(v[i], "untagged") == 0)
					pvid = v[++i];
				else if (strcmp(v[i], "tagged") == 0)
					tagged = v[++i];
			}
			if (pvid != NULL)
				putn(m, "untagged", pvid);
			if (tagged != NULL)
				put(m, "tagged", tagged);
			if (pvid != NULL || tagged != NULL)
				put(m, "mode", tagged != NULL ? "trunk" :
				    "access");
		} else
			m = NULL;
	}
	if (!is) {
		ucl_object_unref(members);
		ucl_object_unref(b);
		return (NULL);
	}
	if (ucl_object_lookup(b, "id") != NULL && ucl_object_lookup(b,
	    "root") != NULL)
		putb(b, "is_root", strcmp(ucl_object_tostring(
		    ucl_object_lookup(b, "id")), ucl_object_tostring(
		    ucl_object_lookup(b, "root"))) == 0);
	ucl_object_insert_key(b, members, "members", 0, false);
	return (b);
}

/*
 * The addresses a bridge has learned, and behind which member each
 * is: "ifconfig bridge0 addr" prints "02:00:00:00:00:01 Vlan1 em0 1193
 * flags=0<>" for each.
 */
#define	L2_LEARNED	500

static void
learned(struct work *w, ucl_object_t *b, const char *name)
{
	struct execres	 res;
	ucl_object_t	*arr, *o;
	char		*argv[4], *text, *p, *line, *v[L2_WORDS];
	int		 n, total;

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)name;
	argv[2] = (char *)(uintptr_t)"addr";
	argv[3] = NULL;
	arr = ucl_object_typed_new(UCL_ARRAY);
	total = 0;
	if (run_exec(w, scope_argv(w, argv), &res) == 0 && res.out != NULL) {
		text = wstrndup(w, res.out, res.outlen);
		p = text;
		while ((line = strsep(&p, "\n")) != NULL) {
			n = words(line, v, L2_WORDS);
			if (n < 4 || strchr(v[0], ':') == NULL)
				continue;
			if (total++ >= L2_LEARNED)
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			put(o, "mac", v[0]);
			if (strncmp(v[1], "Vlan", 4) == 0)
				putn(o, "vlan", v[1] + 4);
			put(o, "member", v[2]);
			putn(o, "expire", v[3]);
			if (n > 4 && strstr(v[4], "STATIC") != NULL)
				putb(o, "static", true);
			if (n > 4 && strstr(v[4], "STICKY") != NULL)
				putb(o, "sticky", true);
			ucl_array_append(arr, o);
		}
	}
	ucl_object_insert_key(b, arr, "learned", 0, false);
	ucl_object_insert_key(b, ucl_object_fromint(total), "learned_total",
	    0, false);
}

/* The same for a geneve tunnel. */
static ucl_object_t *
geneve_of(struct work *w, const char *name, const char *block)
{
	ucl_object_t	*g;
	const char	*v, *p;

	if ((v = after(w, block, "geneve mode: ")) == NULL)
		return (NULL);
	g = ucl_object_typed_new(UCL_OBJECT);
	put(g, "name", name);
	put(g, "mode", v);
	if ((v = after(w, block, "identifier (vni): ")) != NULL && isdigit(
	    (unsigned char)v[0]))
		putn(g, "id", v);
	put(g, "local", after(w, block, "\t\tlocal: "));
	put(g, "remote", after(w, block, "\t\tremote: "));
	put(g, "group", after(w, block, "\t\tgroup: "));
	put(g, "dev", after(w, block, ", dev: "));
	put(g, "portrange", after(w, block, "portrange: "));
	put(g, "ttl", after(w, block, ", ttl: "));
	put(g, "df", after(w, block, ", df: "));
	putb(g, "dscpinherit", strstr(block, ", dscp: inherit") != NULL);
	putb(g, "external", strstr(block, "externally controlled") != NULL);
	if ((p = strstr(block, "ftable mode: ")) != NULL)
		putb(g, "learn", strncmp(p + 13, "learning", 8) == 0);
	if ((v = after(w, block, ", count: ")) != NULL)
		putn(g, "count", v);
	if ((v = after(w, block, ", max: ")) != NULL)
		putn(g, "maxaddr", v);
	if ((v = after(w, block, ", timeout: ")) != NULL)
		putn(g, "timeout", v);
	putb(g, "up", strstr(block, "<UP") != NULL || strstr(block, ",UP") !=
	    NULL);
	return (g);
}

/*
 * {"bridges":[...]} or {"geneves":[...]}, from one run of ifconfig -av,
 * in the jail whose network is asked for when one is.
 */
int
do_l2(struct work *w, bool geneve, struct net_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *arr, *addrs, *list, *o;
	unsigned char	*json;
	char		*argv[3], *text, *p, *line, *name, *block, *q, *next;
	char		*wv[L2_WORDS], *copy;
	const char	*bname;
	int		 pass, n;

	rsp->has_ok = true;
	rsp->ok = false;
	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	/* -v: a geneve tunnel's ttl, df and table are said only so. */
	argv[1] = (char *)(uintptr_t)"-av";
	argv[2] = NULL;
	/* run_exec() runs it in w's jail: -j once. */
	if (run_read(w, argv, &res) != 0) {
		rsp->error = scope_missing(w, &res, "ifconfig", NULL);
		if (rsp->error == NULL)
			rsp->error = wtext(w, exec_error(w, &res, "ifconfig"));
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	arr = ucl_object_typed_new(UCL_ARRAY);
	addrs = ucl_object_typed_new(UCL_OBJECT);
	/* First who has which addresses, then the bridges and tunnels. */
	for (pass = 0; pass < 2; pass++) {
		text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
		for (p = text; p != NULL && *p != '\0'; p = next) {
			/* An interface's part: to the next line at the edge. */
			for (q = p; (q = strchr(q, '\n')) != NULL; q++)
				if (q[1] != '\t' && q[1] != ' ' && q[1] !=
				    '\0')
					break;
			next = q != NULL ? q + 1 : NULL;
			if (q != NULL)
				*q = '\0';
			name = p;
			if ((block = strchr(p, ':')) == NULL)
				continue;
			*block++ = '\0';
			if (pass == 1) {
				bname = wstrdup(w, name);
				o = geneve ? geneve_of(w, bname, block) :
				    bridge_of(w, bname, block, addrs);
				if (o != NULL && !geneve)
					learned(w, o, bname);
				if (o != NULL)
					ucl_array_append(arr, o);
				continue;
			}
			list = NULL;
			copy = wstrdup(w, block);
			while ((line = strsep(&copy, "\n")) != NULL) {
				n = words(line, wv, L2_WORDS);
				if (n < 2 || (strcmp(wv[0], "inet") != 0 &&
				    strcmp(wv[0], "inet6") != 0))
					continue;
				/* Its own link-local address is no setting. */
				if (strncmp(wv[1], "fe80:", 5) == 0)
					continue;
				if (list == NULL)
					list = ucl_object_typed_new(UCL_ARRAY);
				ucl_array_append(list, ucl_object_fromstring(
				    wv[1]));
			}
			if (list != NULL)
				ucl_object_insert_key(addrs, list, name, 0,
				    true);
		}
	}
	ucl_object_unref(addrs);
	ucl_object_insert_key(top, arr, geneve ? "geneves" : "bridges", 0,
	    false);
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL) {
		rsp->error = "out of memory";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/* The bridge name is a member of, or NULL. */
const char *
bridge_holding(struct work *w, const char *ifname)
{
	struct net_rsp	 rsp;
	struct ucl_parser	*p;
	const ucl_object_t	*b, *m;
	ucl_object_t		*o;
	ucl_object_iter_t	 it, mit;
	const char		*found;

	memset(&rsp, 0, sizeof(rsp));
	if (do_l2(w, false, &rsp) != 0 || !rsp.ok || rsp.json == NULL)
		return (NULL);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	o = ucl_parser_add_string(p, rsp.json, 0) ? ucl_parser_get_object(p) :
	    NULL;
	ucl_parser_free(p);
	found = NULL;
	it = NULL;
	while (found == NULL && (b = ucl_object_iterate(ucl_object_lookup(o,
	    "bridges"), &it, true)) != NULL) {
		mit = NULL;
		while ((m = ucl_object_iterate(ucl_object_lookup(b, "members"),
		    &mit, true)) != NULL)
			if (strcmp(ucl_object_tostring(ucl_object_lookup(m,
			    "name")), ifname) == 0)
				found = wstrdup(w, ucl_object_tostring(
				    ucl_object_lookup(b, "name")));
	}
	if (o != NULL)
		ucl_object_unref(o);
	return (found);
}

static bool
ifname_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || s[0] == '-' || strlen(s) > 15)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && strchr("._", s[i]) ==
		    NULL)
			return (false);
	return (true);
}

static bool
number_ok(const char *s, long lo, long hi)
{
	char	*end;
	long	 v;

	if (s == NULL || !isdigit((unsigned char)s[0]))
		return (false);
	v = strtol(s, &end, 10);
	return (*end == '\0' && v >= lo && v <= hi);
}

/* none, all, or numbers and ranges of them with commas between. */
static bool
vlans_ok(const char *s)
{
	char	*copy, *p, *t, *dash;

	if (s == NULL || s[0] == '\0' || strlen(s) > 400)
		return (false);
	if (strcmp(s, "none") == 0 || strcmp(s, "all") == 0)
		return (true);
	if ((copy = strdup(s)) == NULL)
		return (false);
	p = copy;
	while ((t = strsep(&p, ",")) != NULL) {
		if ((dash = strchr(t, '-')) != NULL)
			*dash++ = '\0';
		if (!number_ok(t, 1, 4094) || (dash != NULL && (!number_ok(dash,
		    1, 4094) || atoi(dash) < atoi(t)))) {
			free(copy);
			return (false);
		}
	}
	free(copy);
	return (true);
}

static bool
addr_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 64)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isxdigit((unsigned char)s[i]) && strchr(".:%", s[i]) ==
		    NULL && !isalnum((unsigned char)s[i]))
			return (false);
	return (strchr(s, '.') != NULL || strchr(s, ':') != NULL);
}

static const char *const bridge_flags[] = { "stp", "edge", "autoedge", "ptp",
    "autoptp", "learn", "discover", "sticky", "private", "span", "qinq" };
static const struct {
	const char	*name;
	long		 lo, hi;
} bridge_sets[] = {
	{ "priority", 0, 61440 }, { "hellotime", 1, 2 }, { "fwddelay", 4, 30 },
	{ "maxage", 6, 40 }, { "holdcnt", 1, 10 }, { "maxaddr", 0, 1000000 },
	{ "timeout", 0, 1000000 }, { "defuntagged", 1, 4094 },
}, bridge_ifsets[] = {
	{ "ifpriority", 0, 240 }, { "ifpathcost", 0, 200000000 },
	{ "ifmaxaddr", 0, 1000000 },
};

/* Six bytes of hex, : between them. */
static bool
mac_ok(const char *s)
{
	unsigned int	b[6];
	char		end;

	return (s != NULL && strlen(s) <= 17 && sscanf(s,
	    "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3], &b[4],
	    &b[5], &end) == 6);
}

/*
 * The words ifconfig is given after the bridge's name, for the job; or
 * NULL and why not.  n is how many there are.
 */
static const char *
bridge_words(const struct arc_job_spec *sp, const char **out, int *np)
{
	const char *const	*a;
	const char		*verb;
	size_t			 na, i;
	int			 n;

	a = sp->names.v;
	na = sp->names.n;
	verb = sp->verb != NULL ? sp->verb : "";
	n = 0;
	if (!ifname_ok(sp->interface))
		return ("name the bridge");
	if ((strcmp(verb, "addm") == 0 || strcmp(verb, "deletem") == 0) &&
	    na == 1 && ifname_ok(a[0])) {
		out[n++] = verb;
		out[n++] = a[0];
	} else if (strcmp(verb, "access") == 0 && na == 2 && ifname_ok(a[0]) &&
	    number_ok(a[1], 1, 4094)) {
		out[n++] = "ifuntagged";
		out[n++] = a[0];
		out[n++] = a[1];
		out[n++] = "iftagged";
		out[n++] = a[0];
		out[n++] = "none";
	} else if (strcmp(verb, "trunk") == 0 && (na == 2 || na == 3) &&
	    ifname_ok(a[0]) && vlans_ok(a[1]) && (na == 2 || number_ok(a[2], 1,
	    4094))) {
		out[n++] = "iftagged";
		out[n++] = a[0];
		out[n++] = a[1];
		if (na == 3) {
			out[n++] = "ifuntagged";
			out[n++] = a[0];
			out[n++] = a[2];
		} else {
			out[n++] = "-ifuntagged";
			out[n++] = a[0];
		}
	} else if (strcmp(verb, "deladdr") == 0 && na == 1) {
		/* An address it learned, or one set, forgotten. */
		if (!mac_ok(a[0]))
			return ("an address is six bytes of hex, "
			    "00:11:22:33:44:55");
		out[n++] = "deladdr";
		out[n++] = a[0];
	} else if (strcmp(verb, "static") == 0 && na == 2 && ifname_ok(a[0])) {
		/* An address kept behind a member, never learned again
		 * elsewhere. */
		if (!mac_ok(a[1]))
			return ("an address is six bytes of hex, "
			    "00:11:22:33:44:55");
		out[n++] = "static";
		out[n++] = a[0];
		out[n++] = a[1];
	} else if (strcmp(verb, "flush") == 0 && na == 0) {
		/* What it learned, not what was set. */
		out[n++] = "flush";
	} else if (strcmp(verb, "vlanfilter") == 0 && na == 1 && (strcmp(a[0],
	    "on") == 0 || strcmp(a[0], "off") == 0)) {
		out[n++] = a[0][1] == 'n' ? "vlanfilter" : "-vlanfilter";
	} else if (strcmp(verb, "flag") == 0 && na == 2 && ifname_ok(a[0])) {
		for (i = 0; i < nitems(bridge_flags); i++)
			if (strcmp(a[1] + (a[1][0] == '-'), bridge_flags[i]) ==
			    0)
				break;
		if (i == nitems(bridge_flags))
			return ("a member's flag is one of stp, edge, autoedge, "
			    "ptp, autoptp, learn, discover, sticky, private, "
			    "span, qinq, with - before it to take it away");
		out[n++] = a[1];
		out[n++] = a[0];
	} else if (strcmp(verb, "set") == 0 && na == 2) {
		if (strcmp(a[0], "proto") == 0) {
			if (strcmp(a[1], "stp") != 0 && strcmp(a[1], "rstp") !=
			    0)
				return ("the spanning tree is stp or rstp");
		} else {
			for (i = 0; i < nitems(bridge_sets); i++)
				if (strcmp(a[0], bridge_sets[i].name) == 0)
					break;
			if (i == nitems(bridge_sets) || !number_ok(a[1],
			    bridge_sets[i].lo, bridge_sets[i].hi))
				return ("set one of proto, priority, "
				    "hellotime, fwddelay, maxage, holdcnt, "
				    "maxaddr, timeout, defuntagged, to a "
				    "value it can have");
		}
		out[n++] = a[0];
		out[n++] = a[1];
	} else if (strcmp(verb, "ifset") == 0 && na == 3 && ifname_ok(a[0])) {
		if (strcmp(a[1], "ifvlanproto") == 0) {
			if (strcmp(a[2], "802.1q") != 0 && strcmp(a[2],
			    "802.1ad") != 0)
				return ("a VLAN protocol is 802.1q or 802.1ad");
		} else {
			for (i = 0; i < nitems(bridge_ifsets); i++)
				if (strcmp(a[1], bridge_ifsets[i].name) == 0)
					break;
			if (i == nitems(bridge_ifsets) || !number_ok(a[2],
			    bridge_ifsets[i].lo, bridge_ifsets[i].hi))
				return ("set one of ifpriority, ifpathcost, "
				    "ifmaxaddr, ifvlanproto of a member, to a "
				    "value it can have");
		}
		out[n++] = a[1];
		out[n++] = a[0];
		out[n++] = a[2];
	} else
		return ("a bridge job is addm or deletem and a member; access, "
		    "a member and a VLAN; trunk, a member, its VLANs and "
		    "perhaps the untagged one; vlanfilter on or off; flag, a "
		    "member and a flag; set, or ifset and a member, with "
		    "what to set and its value");
	*np = n;
	return (NULL);
}

static const struct {
	const char	*opt, *word;
} geneve_opts[] = {
	{ "id", "geneveid" }, { "local", "genevelocal" },
	{ "remote", "geneveremote" }, { "group", "genevegroup" },
	{ "dev", "genevedev" }, { "localport", "genevelocalport" },
	{ "remoteport", "geneveremoteport" }, { "ttl", "genevettl" },
	{ "df", "genevedf" }, { "maxaddr", "genevemaxaddr" },
	{ "timeout", "genevetimeout" },
};

/* The same for a geneve tunnel: after its name, or after "create". */
static const char *
geneve_words(struct work *w, const struct arc_job_spec *sp, const char **out,
    int *np)
{
	const char *const	*a;
	const char		*verb, *o, *v;
	size_t			 na, i, k;
	int			 n;
	bool			 create;

	a = sp->names.v;
	na = sp->names.n;
	verb = sp->verb != NULL ? sp->verb : "";
	n = 0;
	if (!ifname_ok(sp->interface) || strncmp(sp->interface, "geneve", 6) !=
	    0)
		return ("name the tunnel: geneve and a number");
	if (strcmp(verb, "flush") == 0 && na <= 1 && (na == 0 || strcmp(a[0],
	    "all") == 0)) {
		out[n++] = na == 1 ? "geneveflushall" : "geneveflush";
		*np = n;
		return (NULL);
	}
	create = strcmp(verb, "create") == 0;
	if ((!create && strcmp(verb, "set") != 0) || na % 2 != 0 || na == 0 ||
	    na > 30)
		return ("a geneve job is create or set, with options and "
		    "their values in pairs, or flush");
	/* The mode is of a new one only, and comes before the rest. */
	for (i = 0; i < na; i += 2)
		if (strcmp(a[i], "mode") == 0) {
			if (!create)
				return ("a tunnel's mode is given when it is "
				    "made, and stays");
			if (strcmp(a[i + 1], "l2") != 0 && strcmp(a[i + 1],
			    "l3") != 0)
				return ("the mode is l2 or l3");
			out[n++] = "genevemode";
			out[n++] = a[i + 1];
		}
	for (i = 0; i < na; i += 2) {
		o = a[i];
		v = a[i + 1];
		if (strcmp(o, "mode") == 0)
			continue;
		if (strcmp(o, "learn") == 0 || strcmp(o, "external") == 0 ||
		    strcmp(o, "dscpinherit") == 0) {
			if (strcmp(v, "on") != 0 && strcmp(v, "off") != 0)
				return ("learn, external and dscpinherit are "
				    "on or off");
			out[n++] = wfmt(w, "%sgeneve%s", v[1] == 'n' ? "" :
			    "-", o);
			continue;
		}
		if (strcmp(o, "portrange") == 0) {
			char	*lo, *hi;

			lo = wstrdup(w, v);
			if ((hi = strchr(lo, '-')) == NULL)
				return ("a port range is two ports with - "
				    "between");
			*hi++ = '\0';
			if (!number_ok(lo, 1, 65535) || !number_ok(hi, 1,
			    65535) || atoi(hi) < atoi(lo))
				return ("a port range is two ports with - "
				    "between");
			out[n++] = "geneveportrange";
			out[n++] = lo;
			out[n++] = hi;
			continue;
		}
		for (k = 0; k < nitems(geneve_opts); k++)
			if (strcmp(o, geneve_opts[k].opt) == 0)
				break;
		if (k == nitems(geneve_opts))
			return ("a geneve option is one of mode, id, local, "
			    "remote, group, dev, localport, remoteport, "
			    "portrange, ttl, df, maxaddr, timeout, learn, "
			    "external, dscpinherit");
		if ((strcmp(o, "id") == 0 && !number_ok(v, 0, 16777215)) ||
		    ((strcmp(o, "local") == 0 || strcmp(o, "remote") == 0 ||
		    strcmp(o, "group") == 0) && !addr_ok(v)) || (strcmp(o,
		    "dev") == 0 && !ifname_ok(v)) || ((strcmp(o, "localport")
		    == 0 || strcmp(o, "remoteport") == 0) && !number_ok(v, 1,
		    65535)) || (strcmp(o, "ttl") == 0 && strcmp(v, "inherit")
		    != 0 && !number_ok(v, 0, 255)) || (strcmp(o, "df") == 0 &&
		    strcmp(v, "set") != 0 && strcmp(v, "unset") != 0 &&
		    strcmp(v, "inherit") != 0) || ((strcmp(o, "maxaddr") == 0 ||
		    strcmp(o, "timeout") == 0) && !number_ok(v, 0, 100000000)))
			return (wfmt(w, "%s is not a value %s can have", v,
			    o));
		out[n++] = geneve_opts[k].word;
		out[n++] = v;
	}
	*np = n;
	return (NULL);
}

enum geneve_step {
	GV_SET_TUNFIB = 1, GV_SET_FIB = 2, GV_SET_MTU = 4, GV_SET_INET = 8,
	GV_SET_INET6 = 16, GV_SET_OUTER = 32, GV_SET_UP = 64
};
#define	GV_ADDRESSES (GV_SET_INET | GV_SET_INET6)

enum geneve_field {
	GV_ID, GV_LOCAL, GV_REMOTE, GV_FIB, GV_TUNFIB, GV_MTU, GV_INET,
	GV_INET6, GV_FIELDS
};

struct geneve_stage {
	const char	*value[GV_FIELDS];
	int		 af;
	uint32_t	 id;
	struct if_change link;
};

static const char *const stage_keys[GV_FIELDS] = {
	"id", "local", "remote", "fib", "tunnelfib", "mtu", "inet", "inet6"
};
_Static_assert(2 * GV_FIELDS == GENEVE_RECEIPT_WORDS,
    "Geneve receipt must store all stage arguments");

static bool
geneve_unicast(int af, const char *word, void *bytes)
{
	struct in_addr	*v4;
	struct in6_addr	*v6;
	uint32_t	 n;

	if (inet_pton(af, word, bytes) != 1)
		return (false);
	if (af == AF_INET) {
		v4 = bytes;
		n = ntohl(v4->s_addr);
		return (n != INADDR_ANY && n != INADDR_BROADCAST &&
		    !IN_MULTICAST(n));
	}
	v6 = bytes;
	return (!IN6_IS_ADDR_UNSPECIFIED(v6) && !IN6_IS_ADDR_MULTICAST(v6) &&
	    !IN6_IS_ADDR_LINKLOCAL(v6) && !IN6_IS_ADDR_V4MAPPED(v6));
}

static bool
geneve_inner_addr(int af, const char *cidr)
{
	struct in6_addr	 raw;
	char		 text[INET6_ADDRSTRLEN];
	const char	*slash;

	slash = strchr(cidr, '/');
	if (slash == NULL || (size_t)(slash - cidr) >= sizeof(text) ||
	    strcmp(slash, af == AF_INET ? "/31" : "/127") != 0)
		return (false);
	memcpy(text, cidr, slash - cidr);
	text[slash - cidr] = '\0';
	return (geneve_unicast(af, text, &raw));
}

static bool
geneve_unit(const char *name)
{

	return (ifname_ok(name) && strncmp(name, "geneve", 6) == 0 &&
	    name[6] != '\0' && name[6 + strspn(name + 6, "0123456789")] == '\0');
}

static const char *
geneve_stage_parse(const struct arc_job_spec *sp, struct geneve_stage *plan)
{
	struct in6_addr	 local, remote;
	const char	*name;
	size_t		 i, field, n;

	name = sp->interface;
	if (!geneve_unit(name))
		return ("staging requires a numbered Geneve interface");
	if (!sp->safe)
		return ("Geneve stage requires a timed safe job");
	memset(plan, 0, sizeof(*plan));
	if (sp->names.n != 2 * GV_FIELDS)
		return ("Geneve stage needs id, local, remote, fib, tunnelfib, "
		    "mtu, inet and inet6 once each");
	for (i = 0; i < sp->names.n; i += 2) {
		for (field = 0; field < GV_FIELDS; field++)
			if (strcmp(sp->names.v[i], stage_keys[field]) == 0)
				break;
		if (field == GV_FIELDS || plan->value[field] != NULL)
			return ("unexpected or repeated Geneve stage option");
		plan->value[field] = sp->names.v[i + 1];
	}
	if (!number_ok(plan->value[GV_ID], 0, 16777215) ||
	    !number_ok(plan->value[GV_FIB], 0, 65535) ||
	    !number_ok(plan->value[GV_TUNFIB], 0, 65535) ||
	    !number_ok(plan->value[GV_MTU], 1280, 65535))
		return ("invalid VNI, FIB, tunnel FIB or dual-stack MTU");
	plan->af = strchr(plan->value[GV_LOCAL], ':') != NULL ?
	    AF_INET6 : AF_INET;
	n = plan->af == AF_INET ? sizeof(struct in_addr) : sizeof(local);
	if (!geneve_unicast(plan->af, plan->value[GV_LOCAL], &local) ||
	    !geneve_unicast(plan->af, plan->value[GV_REMOTE], &remote) ||
	    memcmp(&local, &remote, n) == 0)
		return ("Geneve needs distinct unicast endpoints of one family");
	if (!geneve_inner_addr(AF_INET, plan->value[GV_INET]) ||
	    !geneve_inner_addr(AF_INET6, plan->value[GV_INET6]))
		return ("Geneve inner addresses must be an IPv4 /31 and IPv6 /127");
	plan->id = (uint32_t)atoi(plan->value[GV_ID]);
	plan->link.fib = atoi(plan->value[GV_FIB]);
	plan->link.tunnelfib = atoi(plan->value[GV_TUNFIB]);
	plan->link.mtu = (unsigned int)atoi(plan->value[GV_MTU]);
	return (NULL);
}

/* What is wrong with the job, or NULL: said before it is queued. */
const char *
l2_check(const struct arc_job_spec *sp)
{
	struct work	 w;
	struct geneve_stage plan;
	const char	*out[L2_WORDS], *e;
	int		 n;

	if (sp->kind == ARC_JOB_KIND_GENEVE && sp->verb != NULL) {
		if (strcmp(sp->verb, "stage") == 0)
			return (geneve_stage_parse(sp, &plan));
		if (strcmp(sp->verb, "destroy") == 0)
			return (sp->safe && sp->names.n == 0 &&
			    geneve_unit(sp->interface) ? NULL :
			    "Geneve destroy requires a numbered managed tunnel "
			    "and a timed safe job with no other arguments");
	}
	if (sp->names.n > 32)
		return ("too many words");
	work_init(&w);
	e = sp->kind == ARC_JOB_KIND_BRIDGE ? bridge_words(sp, out, &n) :
	    geneve_words(&w, sp, out, &n);
	/* Said after the work's memory goes: only fixed words are kept. */
	if (e != NULL && sp->kind == ARC_JOB_KIND_GENEVE && strstr(e,
	    " is not a value ") != NULL)
		e = "an option has a value it cannot have";
	work_free(&w);
	return (e);
}

char *
l2_title(const struct arc_job_spec *sp)
{
	char	*t, *all;
	size_t	 i, len;

	len = 64;
	for (i = 0; i < sp->names.n; i++)
		len += strlen(sp->names.v[i]) + 1;
	if ((all = calloc(1, len)) == NULL)
		return (NULL);
	for (i = 0; i < sp->names.n; i++) {
		strlcat(all, " ", len);
		strlcat(all, sp->names.v[i], len);
	}
	if (asprintf(&t, "%s %s%s%s", sp->interface != NULL ? sp->interface :
	    "?", sp->verb != NULL ? sp->verb : "?", all, sp->persist ?
	    " (kept)" : "") == -1)
		t = NULL;
	free(all);
	return (t);
}

static int
l2_rc_read(struct work *w, const char *name, struct l2_change *change,
    const char **value, const char **errp)
{

	if (change == NULL) {
		*value = rc_get(w, name);
		return (0);
	}
	if (rc_read(w, name, value, errp) != 0)
		return (-1);
	if (!rc_value_ok(*value)) {
		*errp = wfmt(w, "%s cannot be put back through sysrc", name);
		return (-1);
	}
	return (0);
}

static int
l2_rc_set(struct work *w, const char *name, const char *op, const char *value,
    const char *before, struct l2_change *change, const char **errp)
{
	struct rc_boot_setting	*saved;
	const char		*raw, *ignored;

	if (change == NULL) {
		(void)rc_set(w, name, op, value, &ignored);
		return (0);
	}
	if (strcmp(op, "=") == 0 && rc_same(before, value))
		return (0);
	if (w->dry)
		return (rc_set(w, name, op, value, errp));
	if (change->nsaved == nitems(change->saved)) {
		*errp = "too many bridge or tunnel boot settings";
		return (-1);
	}
	saved = &change->saved[change->nsaved];
	if (rc_boot_prepare(w, saved, name, errp) != 0)
		return (-1);
	if (saved->before != NULL && !rc_same(saved->before, before)) {
		*errp = wfmt(w, "%s changed before the boot setting was saved",
		    name);
		return (-1);
	}
	if (strcmp(op, "+=") == 0) {
		if (rc_read_raw(w, name, &raw, errp) != 0)
			return (-1);
		if (!rc_same(raw, before) || !rc_value_ok(raw)) {
			*errp = wfmt(w, "%s cannot be put back through sysrc "
			    "after appending", name);
			return (-1);
		}
		value = rc_list_append(w, raw, value);
	}
	change->nsaved++;
	return (rc_boot_write(w, saved, name, value, "bridge or tunnel change",
	    errp));
}

/*
 * Keep the interface's words in place of those that set the same
 * thing, including the same member when a word takes one.
 */
static int
keep(struct work *w, const char *ifname, const char **add, int nadd,
    bool create, struct l2_change *change, const char **errp)
{
	static const struct {
		const char	*word;
		int		 args;
		bool		 member;
	} known[] = {
		{ "addm", 1, true }, { "deletem", 1, true },
		{ "ifuntagged", 2, true }, { "-ifuntagged", 1, true },
		{ "iftagged", 2, true }, { "vlanfilter", 0, false },
		{ "-vlanfilter", 0, false }, { "proto", 1, false },
		{ "priority", 1, false }, { "hellotime", 1, false },
		{ "fwddelay", 1, false }, { "maxage", 1, false },
		{ "holdcnt", 1, false }, { "maxaddr", 1, false },
		{ "timeout", 1, false }, { "defuntagged", 1, false },
		{ "ifpriority", 2, true }, { "ifpathcost", 2, true },
		{ "ifmaxaddr", 2, true }, { "ifvlanproto", 2, true },
		{ "geneveportrange", 2, false }, { "static", 2, false },
		{ "deladdr", 1, false }, { "flush", 0, false },
	};
	const char	*cur, *var, *base, *out[256], *tok[256];
	char		*copy, *p, *t;
	size_t		 len;
	size_t		 k;
	int		 ntok, nout, i, j, args;
	bool		 member, drop;

	var = wfmt(w, "ifconfig_%s", rc_ifname(w, ifname));
	if (l2_rc_read(w, var, change, &cur, errp) != 0)
		return (-1);
	copy = wstrdup(w, cur != NULL ? cur : "");
	ntok = 0;
	p = copy;
	while (ntok < 250 && (t = strsep(&p, " \t")) != NULL)
		if (*t != '\0')
			tok[ntok++] = t;
	if (change != NULL && p != NULL)
		goto too_long;
	nout = 0;
	for (i = 0; i < ntok; i += 1 + args) {
		/* How many words belong to this one, and whose it is. */
		args = 0;
		member = false;
		base = tok[i] + (tok[i][0] == '-');
		for (k = 0; k < nitems(known); k++)
			if (strcmp(tok[i], known[k].word) == 0) {
				args = known[k].args;
				member = known[k].member;
				break;
			}
		if (k == nitems(known)) {
			for (k = 0; k < nitems(bridge_flags); k++)
				if (strcmp(base, bridge_flags[k]) == 0) {
					args = 1;
					member = true;
				}
			if (strncmp(base, "geneve", 6) == 0 && strcmp(base,
			    "genevelearn") != 0 && strcmp(base,
			    "geneveexternal") != 0 && strcmp(base,
			    "genevedscpinherit") != 0)
				args = 1;
		}
		if (i + args >= ntok + (args == 0))
			args = ntok - i - 1;
		drop = false;
		for (j = 0; j < nadd && !drop; j++) {
			const char *nb = add[j] + (add[j][0] == '-');

			/* A static address: gone when it is set again, or
			 * taken away; others are left. */
			if (strcmp(base, "static") == 0) {
				if (i + 2 < ntok && ((strcmp(add[j], "static") ==
				    0 && j + 2 < nadd && strcasecmp(add[j + 2],
				    tok[i + 2]) == 0) || (strcmp(add[j],
				    "deladdr") == 0 && j + 1 < nadd &&
				    strcasecmp(add[j + 1], tok[i + 2]) == 0)))
					drop = true;
				continue;
			}

			/* add[] is words and their values, one after another:
			 * only a word of ifconfig's can match one. */
			if (strcmp(nb, base) != 0 && !(strcmp(base, "addm") ==
			    0 && strcmp(nb, "deletem") == 0) && !(strcmp(base,
			    "iftagged") == 0 && strcmp(nb, "iftagged") == 0))
				continue;
			if (member && (j + 1 >= nadd || args < 1 || strcmp(
			    add[j + 1], tok[i + 1]) != 0))
				continue;
			drop = true;
		}
		for (j = 0; !drop && j <= args && nout < 250; j++)
			out[nout++] = tok[i + j];
	}
	/* What takes something away is not itself kept. */
	for (j = 0; j < nadd && nout < 250; ) {
		args = 0;
		for (k = 0; k < nitems(known); k++)
			if (strcmp(add[j], known[k].word) == 0)
				args = known[k].args;
		if (k == nitems(known) && args == 0) {
			base = add[j] + (add[j][0] == '-');
			for (k = 0; k < nitems(bridge_flags); k++)
				if (strcmp(base, bridge_flags[k]) == 0)
					args = 1;
			if (strncmp(base, "geneve", 6) == 0 && strcmp(base,
			    "genevelearn") != 0 && strcmp(base,
			    "geneveexternal") != 0 && strcmp(base,
			    "genevedscpinherit") != 0 && strcmp(base,
			    "geneveportrange") != 0 && strncmp(base,
			    "geneveflush", 11) != 0)
				args = 1;
		}
		if (strcmp(add[j], "deletem") != 0 && add[j][0] != '-' &&
		    strncmp(add[j], "geneveflush", 11) != 0 && strcmp(add[j],
		    "deladdr") != 0 && strcmp(add[j], "flush") != 0)
			for (i = 0; i <= args && j + i < nadd && nout < 250;
			    i++)
				out[nout++] = add[j + i];
		j += 1 + args;
	}
	if (change != NULL && (j < nadd || nout == 250))
		goto too_long;
	t = wcalloc(w, 4096, 1);
	for (i = 0; i < nout; i++) {
		if (i > 0)
			strlcat(t, " ", 4096);
		len = strlcat(t, out[i], 4096);
		if (change != NULL && len >= 4096)
			goto too_long;
	}
	if (l2_rc_set(w, var, "=", t, cur, change, errp) != 0)
		return (-1);
	if (!create)
		return (0);
	if (l2_rc_read(w, "cloned_interfaces", change, &cur, errp) != 0)
		return (-1);
	return (l2_rc_set(w, "cloned_interfaces", "+=", ifname, cur, change,
	    errp));

too_long:
	*errp = wfmt(w, "%s has too many words or is too long to update", var);
	return (-1);
}

static int
l2_ifconfig(struct work *w, const char *name, const char *const out[], int n,
    bool create, struct execres *res, const char **errp)
{
	char	*argv[L2_WORDS + 4];
	int	 i, k;

	k = 0;
	argv[k++] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[k++] = (char *)(uintptr_t)name;
	if (create)
		argv[k++] = (char *)(uintptr_t)"create";
	for (i = 0; i < n; i++)
		argv[k++] = (char *)(uintptr_t)out[i];
	argv[k] = NULL;
	if (run_exec(w, argv, res) == 0)
		return (0);
	*errp = scope_missing(w, res, "ifconfig", NULL);
	/* RSTP's hello time is fixed. */
	if (*errp == NULL && res->err != NULL && strstr(res->err,
	    "BRDGSHT") != NULL && strstr(res->err, "not permitted") != NULL)
		*errp = "the hello time is set in the legacy STP alone: "
		    "set proto stp first (RSTP's is 2 seconds)";
	if (*errp == NULL)
		*errp = wtext(w, exec_error(w, res, "ifconfig"));
	return (-1);
}

/* The mode belongs to create, and the rest can be applied afterwards. */
static const char *
geneve_take_mode(const char **out, int *n)
{
	const char	*mode;
	int		 i, k;

	mode = NULL;
	for (i = k = 0; i < *n; i++) {
		if (strcmp(out[i], "genevemode") == 0 && i + 1 < *n)
			mode = out[++i];
		else
			out[k++] = out[i];
	}
	*n = k;
	return (mode);
}

static int
geneve_make(struct work *w, const char **name, const char *mode,
    struct l2_change *change, const char **errp)
{
	struct execres	 res;
	const char	*args[] = { "genevemode", mode };
	const char	*made;

	if (l2_ifconfig(w, *name, args, mode != NULL ? nitems(args) : 0,
	    true, &res, errp) != 0)
		return (-1);
	if (w->dry)
		return (0);
	if (strcmp(*name, "geneve") == 0) {
		made = wstrndup(w, res.out, strcspn(res.out, "\n"));
		if (!ifname_ok(made) || strncmp(made, "geneve", 6) != 0 ||
		    made[6] == '\0' || made[6 +
		    strspn(made + 6, "0123456789")] != '\0') {
			*errp = "ifconfig did not identify the Geneve tunnel";
			return (-1);
		}
		*name = made;
	}
	change->created = *name;
	return (0);
}

/* A flag set to its current value needs no live command or inverse. */
static int
bridge_change_needed(struct work *w, const struct arc_job_spec *sp,
    bool *needed, const char **errp)
{
	struct execres	 res;
	ucl_object_t	*flags;
	const char	*flag, *member, *value, *end;
	char		*argv[3], *text, *line, *v[L2_WORDS];
	int		 n;
	bool		 enabled;

	*needed = true;
	if (strcmp(sp->verb, "vlanfilter") == 0) {
		flag = "vlanfilter";
		member = NULL;
		enabled = strcmp(sp->names.v[0], "on") == 0;
	} else if (strcmp(sp->verb, "flag") == 0) {
		member = sp->names.v[0];
		enabled = sp->names.v[1][0] != '-';
		flag = sp->names.v[1] + (enabled ? 0 : 1);
		/* Span ports are added and deleted as ports. */
		if (strcmp(flag, "span") == 0)
			return (0);
		if (strcmp(flag, "learn") == 0)
			flag = "learning";
	} else
		return (0);

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)sp->interface;
	argv[2] = NULL;
	if (run_read(w, argv, &res) == 0 && res.out != NULL && !res.truncated) {
		text = wstrdup(w, res.out);
		while ((line = strsep(&text, "\n")) != NULL) {
			n = words(line, v, nitems(v));
			if (member == NULL && n >= 2 &&
			    strcmp(v[0], "bridge") == 0)
				value = v[1];
			else if (member != NULL && n >= 3 &&
			    strcmp(v[0], "member:") == 0 &&
			    strcmp(v[1], member) == 0)
				value = v[2];
			else
				continue;
			if (strncmp(value, "flags=", 6) != 0 ||
			    (end = strchr(value, '<')) == NULL ||
			    strchr(end + 1, '>') == NULL)
				break;
			flags = flags_of(w, value);
			*needed = has_flag(flags, flag) != enabled;
			ucl_object_unref(flags);
			return (0);
		}
	}
	*errp = wfmt(w, "could not read the current %s flag of %s", flag,
	    member != NULL ? member : sp->interface);
	return (-1);
}

static const char *
geneve_scope(struct work *w)
{
	struct jinfo	 ji;
	long		 jailed;

	if (w->jail != NULL) {
		if (jail_named(w, w->jail, &ji) < 0 || ji.jid != w->jid ||
		    !ji.vnet || ji.dying || strcmp(ji.path, w->jroot) != 0)
			return ("Geneve VNET scope changed or is no longer running");
		return (NULL);
	}
	jailed = sysctl_int_here(w, "security.jail.jailed");
	if (jailed == 0 || (jailed == 1 &&
	    sysctl_int_here(w, "security.jail.vnet") == 1))
		return (NULL);
	return ("Geneve requires the host or a VNET jail");
}

static int
geneve_ifconfig(struct work *w, const char *name, const char *const args[],
    int n, bool create, struct execres *res, const char **errp)
{

	if ((*errp = geneve_scope(w)) != NULL)
		return (-1);
	return (l2_ifconfig(w, name, args, n, create, res, errp));
}

static bool
geneve_owned(struct work *w, const char *name, const struct l2_change *change)
{
	char		 descr[256];
	unsigned int	 index, mtu;
	int		 fib, tfib;

	if (geneve_scope(w) != NULL || !if_index_read(w, name, &index) ||
	    index != change->geneve_index || index == 0)
		return (false);
	if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
	return (mtu != 0 && strcmp(descr, change->geneve_tag) == 0 &&
	    if_index_read(w, name, &index) && index == change->geneve_index);
}

static bool
geneve_end_matches(int af, const char *actual, const char *expected)
{
	unsigned char	 a[16], e[16];
	char		 buf[INET6_ADDRSTRLEN];
	const char	*end;

	if (actual == NULL)
		return (false);
	if (af == AF_INET6) {
		if (*actual++ != '[' || (end = strchr(actual, ']')) == NULL ||
		    strcmp(end + 1, ":6081") != 0)
			return (false);
	} else if ((end = strchr(actual, ':')) == NULL ||
	    strcmp(end, ":6081") != 0)
		return (false);
	if ((size_t)(end - actual) >= sizeof(buf))
		return (false);
	memcpy(buf, actual, end - actual);
	buf[end - actual] = '\0';
	return (inet_pton(af, buf, a) == 1 && inet_pton(af, expected, e) == 1 &&
	    memcmp(a, e, af == AF_INET ? 4 : 16) == 0);
}

static bool
geneve_config_matches(struct work *w, const char *name,
    const struct geneve_stage *plan, bool configured)
{
	const char	*argv[] = { opts.ifconfig_bin, "-v", name, NULL };
	const ucl_object_t *id;
	ucl_object_t	*g;
	struct execres	 res;
	const char	*mode;
	bool		 same;

	if (run_read_max(w, __DECONST(char **, argv), &res, ARC_MAX_JSON) != 0 ||
	    res.truncated || res.errlen != 0 || res.outlen == 0 ||
	    res.out[res.outlen - 1] != '\n' ||
	    memchr(res.out, '\0', res.outlen) != NULL ||
	    (g = geneve_of(w, name, res.out)) == NULL)
		return (false);
	mode = ucl_object_tostring(ucl_object_lookup(g, "mode"));
	id = ucl_object_lookup(g, "id");
	same = mode != NULL && strcmp(mode, "l3") == 0 &&
	    ucl_object_lookup(g, "group") == NULL &&
	    !ucl_object_toboolean(ucl_object_lookup(g, "external"));
	if (configured) {
		same = same && id != NULL && ucl_object_toint(id) == plan->id &&
		    geneve_end_matches(plan->af, ucl_object_tostring(
		    ucl_object_lookup(g, "local")), plan->value[GV_LOCAL]) &&
		    geneve_end_matches(plan->af, ucl_object_tostring(
		    ucl_object_lookup(g, "remote")), plan->value[GV_REMOTE]);
	} else {
		same = same && id == NULL && ucl_object_lookup(g, "local") ==
		    NULL && ucl_object_lookup(g, "remote") == NULL;
	}
	ucl_object_unref(g);
	return (same);
}

static bool
geneve_address_matches(int af, const char *address, int prefix, const char *cidr)
{
	unsigned char	 actual[16], wanted[16];
	char		 addr[INET6_ADDRSTRLEN];
	const char	*end;

	end = strchr(cidr, '/');
	if (prefix != (af == AF_INET ? 31 : 127))
		return (false);
	strlcpy(addr, cidr, (size_t)(end - cidr) + 1);
	return (inet_pton(af, address, actual) == 1 &&
	    inet_pton(af, addr, wanted) == 1 &&
	    memcmp(actual, wanted, af == AF_INET ? 4 : 16) == 0);
}

/* Exactly the planned pair, with an optional automatically added
 * link-local IPv6 address. Never undo an interface with foreign aliases. */
static bool
geneve_stage_addresses(struct work *w, const char *name,
    const struct geneve_stage *plan, unsigned int allowed, bool complete)
{
	struct in6_addr		 ll;
	ucl_object_t		*iface;
	const ucl_object_t	*list, *addr, *plen;
	ucl_object_iter_t	 it = NULL;
	const char		*family, *value;
	char			 text[INET6_ADDRSTRLEN];
	size_t			 len;
	bool			 have4 = false, have6 = false, linklocal = false;
	bool			 ok = false;
	int			 prefix;

	if (if_snapshot(w, name, &iface) != 0 || iface == NULL)
		return (false);
	list = ucl_object_lookup(iface, "addresses");
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY)
		goto out;
	while ((addr = ucl_object_iterate(list, &it, true)) != NULL) {
		family = ucl_object_tostring(ucl_object_lookup(addr, "family"));
		value = ucl_object_tostring(ucl_object_lookup(addr, "address"));
		plen = ucl_object_lookup(addr, "prefixlen");
		if (family == NULL || value == NULL || plen == NULL ||
		    ucl_object_type(plen) != UCL_INT)
			goto out;
		prefix = (int)ucl_object_toint(plen);
		if (strcmp(family, "inet") == 0 && !have4 &&
		    (allowed & GV_SET_INET) != 0 &&
		    geneve_address_matches(AF_INET, value, prefix,
		    plan->value[GV_INET])) {
			have4 = true;
			continue;
		}
		if (strcmp(family, "inet6") != 0)
			goto out;
		if (!have6 && (allowed & GV_SET_INET6) != 0 &&
		    geneve_address_matches(AF_INET6, value, prefix,
		    plan->value[GV_INET6])) {
			have6 = true;
			continue;
		}
		len = strcspn(value, "%");
		if (linklocal || prefix != 64 || len >= sizeof(text))
			goto out;
		strlcpy(text, value, len + 1);
		if (inet_pton(AF_INET6, text, &ll) != 1 ||
		    !IN6_IS_ADDR_LINKLOCAL(&ll))
			goto out;
		linklocal = true;
	}
	ok = !complete || (have4 && have6);
out:
	ucl_object_unref(iface);
	return (ok);
}

static const char *
geneve_boot_conflicts(struct work *w, const char *name)
{
	static const char *const settings[] = { "create_args_%s", "ifconfig_%s",
	    "ifconfig_%s_ipv6", "ifconfig_%s_descr" };
	const char	*raw, *err, *key;
	char		*list, *item;
	size_t		 i;

	if (rc_read(w, "cloned_interfaces", &raw, &err) != 0)
		return (err);
	if (raw != NULL) {
		list = wstrdup(w, raw);
		while ((item = strsep(&list, " \t")) != NULL)
			if (strcmp(item, name) == 0)
				return ("Geneve has an existing cloned_interfaces boot owner");
	}
	for (i = 0; i < nitems(settings); i++) {
		key = wfmt(w, settings[i], name);
		if (rc_read(w, key, &raw, &err) != 0)
			return (err);
		if (raw != NULL && raw[0] != '\0')
			return (wfmt(w, "Geneve has existing boot setting %s", key));
	}
	return (NULL);
}

static bool
geneve_stage_matches(struct work *w, const char *name,
    const struct geneve_stage *plan, const struct l2_change *change,
    bool raised)
{
	char		 descr[256];
	unsigned int	 mtu;
	int		 fib, tfib;
	bool		 up;

	if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
	return (mtu == plan->link.mtu && fib == plan->link.fib &&
	    tfib == plan->link.tunnelfib && if_is_up(w, name, &up) &&
	    up == raised && (!raised || (if_link(w, name, &up) && up)) &&
	    geneve_config_matches(w, name, plan, true) &&
	    geneve_stage_addresses(w, name, plan, GV_ADDRESSES, true) &&
	    geneve_owned(w, name, change));
}

static int
geneve_stage_live(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change, const char **errp)
{
	static const char *const create[] = { "genevemode", "l3" };
	static const char *const down[] = { "down" };
	static const char *const up[] = { "up" };
	struct geneve_stage	 plan;
	struct execres		 res;
	const char		*name, *mark[2], *conf[6], *inet[3], *inet6[3];
	const char		*mtu_cmd[2], *fib_cmd[2], *tfib_cmd[2];
	unsigned int		 index, mtu;
	int			 fib, tfib;
	long			 nfibs;
	bool			 raised;
	char			 descr[256];

	name = sp->interface;
	if ((*errp = geneve_scope(w)) != NULL ||
	    (*errp = geneve_stage_parse(sp, &plan)) != NULL)
		return (-1);
	if (sp->persist && (*errp = geneve_boot_conflicts(w, name)) != NULL)
		return (-1);
	nfibs = sysctl_int_here(w, "net.fibs");
	if (plan.link.fib >= nfibs || plan.link.tunnelfib >= nfibs) {
		*errp = "could not verify both FIBs in the target network stack";
		return (-1);
	}
	if (!if_index_read(w, name, &index) || index != 0) {
		*errp = "Geneve name is occupied or its absence could not be verified";
		return (-1);
	}
	if (geneve_ifconfig(w, name, create, nitems(create), true, &res, errp) != 0)
		return (-1);
	mark[0] = "description";
	mark[1] = w->dry ? "arcana-geneve-(new tag)" :
	    wfmt(w, "arcana-geneve-%08x%08x%08x%08x", arc4random(),
	    arc4random(), arc4random(), arc4random());
	if (!w->dry && (!if_index_read(w, name, &change->geneve_index) ||
	    change->geneve_index == 0 || !geneve_config_matches(w, name, &plan,
	    false))) {
		*errp = "Geneve creation could not be verified; inspect the clone";
		return (-1);
	}
	change->geneve_tag = mark[1];
	if (geneve_ifconfig(w, name, mark, nitems(mark), false, &res, errp) != 0) {
		if (!w->dry && geneve_owned(w, name, change))
			change->created = name;
		return (-1);
	}
	if (!w->dry && !geneve_owned(w, name, change)) {
		*errp = "Geneve clone identity could not be verified";
		return (-1);
	}
	if (!w->dry) {
		if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
		if (mtu == 0 || fib < 0 || tfib < 0 ||
		    strcmp(descr, change->geneve_tag) != 0) {
			*errp = "could not read the fresh Geneve clone settings";
			return (-1);
		}
		change->created = name;
		change->geneve_original.mtu = mtu;
		change->geneve_original.fib = fib;
		change->geneve_original.tunnelfib = tfib;
	}
	/* A preview has only described the clone. Use the same argv as
	 * live operation so the generic existing-interface check cannot
	 * mistake the planned clone for a missing interface. */
	tfib_cmd[0] = "tunnelfib";
	tfib_cmd[1] = plan.value[GV_TUNFIB];
	fib_cmd[0] = "fib";
	fib_cmd[1] = plan.value[GV_FIB];
	mtu_cmd[0] = "mtu";
	mtu_cmd[1] = plan.value[GV_MTU];
	change->geneve_steps |= GV_SET_TUNFIB;
	if (geneve_ifconfig(w, name, tfib_cmd, nitems(tfib_cmd), false, &res,
	    errp) != 0)
		return (-1);
	change->geneve_steps |= GV_SET_FIB;
	if (geneve_ifconfig(w, name, fib_cmd, nitems(fib_cmd), false, &res,
	    errp) != 0)
		return (-1);
	change->geneve_steps |= GV_SET_MTU;
	if (geneve_ifconfig(w, name, mtu_cmd, nitems(mtu_cmd), false, &res,
	    errp) != 0)
		return (-1);
	if (!w->dry) {
		if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
		if (mtu != plan.link.mtu || fib != plan.link.fib ||
		    tfib != plan.link.tunnelfib || !geneve_owned(w, name, change) ||
		    !geneve_config_matches(w, name, &plan, false)) {
			*errp = "Geneve MTU and both FIBs did not read back before addressing";
			return (-1);
		}
	}
	change->geneve_fixed = !w->dry;
	/*
	 * SIOCSIFADDR may set IFF_UP. Leave the VNI and endpoints unset
	 * so nothing can forward while the inner addresses are installed.
	 */
	inet[0] = "inet";
	inet[1] = plan.value[GV_INET];
	inet[2] = "alias";
	inet6[0] = "inet6";
	inet6[1] = plan.value[GV_INET6];
	inet6[2] = "alias";
	change->geneve_steps |= GV_SET_INET;
	if (geneve_ifconfig(w, name, inet, nitems(inet), false, &res, errp) != 0)
		return (-1);
	change->geneve_steps |= GV_SET_INET6;
	if (geneve_ifconfig(w, name, inet6, nitems(inet6), false, &res,
	    errp) != 0 || geneve_ifconfig(w, name, down, nitems(down), false,
	    &res, errp) != 0)
		return (-1);
	if (!w->dry && (!geneve_owned(w, name, change) ||
	    !if_is_up(w, name, &raised) || raised ||
	    !geneve_stage_addresses(w, name, &plan, GV_ADDRESSES, true))) {
		*errp = "both inner addresses must read back on the down Geneve clone";
		return (-1);
	}
	conf[0] = "geneveid";
	conf[1] = plan.value[GV_ID];
	conf[2] = "genevelocal";
	conf[3] = plan.value[GV_LOCAL];
	conf[4] = "geneveremote";
	conf[5] = plan.value[GV_REMOTE];
	change->geneve_steps |= GV_SET_OUTER;
	if (geneve_ifconfig(w, name, conf, nitems(conf), false, &res, errp) != 0)
		return (-1);
	if (!w->dry && !geneve_stage_matches(w, name, &plan, change, false)) {
		*errp = "Geneve configuration did not read back before bring-up";
		return (-1);
	}
	change->geneve_steps |= GV_SET_UP;
	if (geneve_ifconfig(w, name, up, nitems(up), false, &res, errp) != 0)
		return (-1);
	if (!w->dry && !geneve_stage_matches(w, name, &plan, change, true)) {
		*errp = "Geneve did not read back as an operational configured link";
		return (-1);
	}
	change->geneve_ready = !w->dry;
	return (0);
}

static bool
geneve_partial_matches(struct work *w, const char *name,
    const struct geneve_stage *plan, const struct l2_change *change)
{
	const struct if_change *orig = &change->geneve_original;
	char		 descr[256];
	unsigned int	 mtu, steps;
	int		 fib, tfib;
	bool		 up;

	steps = change->geneve_steps;
	if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
	if (change->geneve_fixed) {
		if (mtu != plan->link.mtu || fib != plan->link.fib ||
		    tfib != plan->link.tunnelfib)
			return (false);
	} else if ((mtu != orig->mtu &&
	    ((steps & GV_SET_MTU) == 0 || mtu != plan->link.mtu)) ||
	    (fib != orig->fib &&
	    ((steps & GV_SET_FIB) == 0 || fib != plan->link.fib)) ||
	    (tfib != orig->tunnelfib &&
	    ((steps & GV_SET_TUNFIB) == 0 || tfib != plan->link.tunnelfib)))
		return (false);
	if (!if_is_up(w, name, &up) ||
	    (up && (steps & (GV_ADDRESSES | GV_SET_UP)) == 0) ||
	    !geneve_stage_addresses(w, name, plan, steps, false))
		return (false);
	if (geneve_config_matches(w, name, plan, false))
		return (true);
	return ((steps & GV_SET_OUTER) != 0 &&
	    (!up || (steps & GV_SET_UP) != 0) &&
	    geneve_config_matches(w, name, plan, true));
}

static void
geneve_receipt_spec(struct arc_job_spec *sp, const char *name,
    const struct geneve_receipt *receipt)
{

	memset(sp, 0, sizeof(*sp));
	sp->kind = ARC_JOB_KIND_GENEVE;
	sp->has_kind = true;
	sp->verb = "stage";
	sp->safe = true;
	sp->persist = receipt->mode == GENEVE_RECEIPT_BOOT;
	sp->interface = name;
	sp->names.v = receipt->args;
	sp->names.n = GENEVE_RECEIPT_WORDS;
}

static const char *
geneve_publish(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change, const struct stat *previous)
{
	struct geneve_stage	 plan;
	struct geneve_receipt	 next = { 0 };
	const char		*err;
	size_t			 i;

	if ((err = geneve_stage_parse(sp, &plan)) != NULL)
		return (err);
	if (sp->persist &&
	    (err = geneve_boot_conflicts(w, sp->interface)) != NULL)
		return (err);
	if ((err = geneve_scope(w)) != NULL)
		return (err);
	if (!geneve_stage_matches(w, sp->interface, &plan, change, true))
		return ("Geneve changed before its configuration could be kept");
	next.mode = sp->persist ? GENEVE_RECEIPT_BOOT : GENEVE_RECEIPT_LIVE;
	next.index = change->geneve_index;
	strlcpy(next.tag, change->geneve_tag, sizeof(next.tag));
	for (i = 0; i < GV_FIELDS; i++) {
		next.args[2 * i] = stage_keys[i];
		next.args[2 * i + 1] = plan.value[i];
	}
	next.args[GV_ID * 2 + 1] = wfmt(w, "%u", plan.id);
	next.args[GV_MTU * 2 + 1] = wfmt(w, "%u", plan.link.mtu);
	next.args[GV_FIB * 2 + 1] = wfmt(w, "%d", plan.link.fib);
	next.args[GV_TUNFIB * 2 + 1] = wfmt(w, "%d", plan.link.tunnelfib);
	if ((err = geneve_receipt_save(w, sp->interface, &next, previous)) != NULL)
		return (err);
	{
		struct geneve_receipt readback;

		if (geneve_receipt_read(w, sp->interface, &readback) != 0 ||
		    readback.mode != next.mode || readback.index != next.index ||
		    strcmp(readback.tag, next.tag) != 0)
			return ("managed Geneve receipt did not read back");
		for (i = 0; i < nitems(next.args); i++)
			if (strcmp(next.args[i], readback.args[i]) != 0)
				return ("managed Geneve boot arguments changed");
	}
	return (NULL);
}

static const char *
geneve_retire_ready(struct work *w, const char *name,
    const struct geneve_receipt *receipt, bool *absent)
{
	struct arc_job_spec	 plan_spec;
	struct geneve_stage	 plan;
	struct l2_change	 identity = {
	    .geneve_index = receipt->index,
	    .geneve_tag = receipt->tag
	};
	const char		*err;
	unsigned int		 index, mtu;
	int			 fib, tfib;
	char			 descr[256];

	if ((err = geneve_scope(w)) != NULL)
		return (err);
	if (!if_index_read(w, name, &index))
		return ("could not read the managed Geneve clone identity");
	*absent = index == 0;
	if (*absent)
		return (NULL);
	if (!geneve_owned(w, name, &identity))
		return ("managed Geneve identity changed; removal refused");
	geneve_receipt_spec(&plan_spec, name, receipt);
	if (geneve_stage_parse(&plan_spec, &plan) != NULL ||
	    !geneve_config_matches(w, name, &plan, true))
		return ("managed Geneve endpoints or mode changed");
	if_current(w, name, &mtu, &fib, &tfib, descr, sizeof(descr));
	if (mtu != plan.link.mtu || fib != plan.link.fib ||
	    tfib != plan.link.tunnelfib)
		return ("managed Geneve MTU or FIB settings changed");
	if (!if_removal_idle(w, name, index))
		return ("managed Geneve must be idle, down and unnumbered in all FIBs");
	return (NULL);
}

static int
geneve_retire_prepare(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change, const char **errp)
{
	static const char *const destroy[] = { "destroy" };
	struct execres		 res;
	struct geneve_receipt	*receipt;
	const char		*name = sp->interface;
	bool			 absent;

	receipt = wcalloc(w, 1, sizeof(*receipt));
	if (geneve_receipt_read(w, name, receipt) != 0) {
		*errp = "could not read a valid receipt for the managed Geneve";
		return (-1);
	}
	if ((*errp = geneve_retire_ready(w, name, receipt, &absent)) != NULL)
		return (-1);
	if (w->dry && !absent && geneve_ifconfig(w, name, destroy, nitems(destroy),
	    false, &res, errp) != 0)
		return (-1);
	change->geneve_retiring = receipt;
	return (0);
}

static const char *
geneve_retire_finish(struct work *w, const char *name,
    const struct geneve_receipt *pending)
{
	static const char *const destroy[] = { "destroy" };
	struct geneve_receipt	 current;
	struct execres		 res;
	const char		*err;
	unsigned int		 index;
	bool			 absent;

	if (geneve_receipt_read(w, name, &current) != 0 ||
	    current.version.st_dev != pending->version.st_dev ||
	    current.version.st_ino != pending->version.st_ino ||
	    current.version.st_size != pending->version.st_size ||
	    timespeccmp(&current.version.st_mtim, &pending->version.st_mtim,
	    !=) || timespeccmp(&current.version.st_ctim,
	    &pending->version.st_ctim, !=))
		return ("managed Geneve receipt changed before confirmation");
	if ((err = geneve_retire_ready(w, name, &current, &absent)) != NULL)
		return (err);
	/*
	 * Stop boot recreation before attempting destruction. A failed
	 * destroy keeps the retiring receipt so the same clone can be
	 * verified again without ever reviving it at boot.
	 */
	if (current.mode != GENEVE_RECEIPT_RETIRING) {
		current.mode = GENEVE_RECEIPT_RETIRING;
		if ((err = geneve_receipt_save(w, name, &current,
		    &pending->version)) != NULL)
			return (err);
		if (geneve_receipt_read(w, name, &current) != 0 ||
		    current.mode != GENEVE_RECEIPT_RETIRING ||
		    current.index != pending->index ||
		    strcmp(current.tag, pending->tag) != 0)
			return ("Geneve retirement state did not read back");
	}
	if ((err = geneve_retire_ready(w, name, &current, &absent)) != NULL)
		return (err);
	if (!absent && geneve_ifconfig(w, name, destroy, nitems(destroy), false,
	    &res, &err) != 0)
		return (err);
	if (!if_index_read(w, name, &index) || index != 0)
		return ("could not verify the managed Geneve clone was removed");
	return (geneve_receipt_remove(w, name, &current.version));
}

const char *
l2_geneve_confirm(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change)
{
	const char	*err;
	struct geneve_receipt existing;

	if (change->geneve_retiring != NULL)
		return (geneve_retire_finish(w, sp->interface,
		    change->geneve_retiring));
	err = geneve_publish(w, sp, change, NULL);
	/* An error after publication can leave a receipt on disk. Avoid
	 * removing the clone behind a receipt whose fate is uncertain. */
	if (err != NULL && geneve_receipt_read(w, sp->interface, &existing) != 1)
		change->created = NULL;
	return (err);
}

static const char *
geneve_restore_one(struct work *w, const char *name,
    const struct geneve_receipt *receipt)
{
	struct arc_job_spec	 sp;
	struct geneve_stage	 plan;
	struct l2_change	 change = { 0 };
	struct geneve_receipt	 observed;
	const char		*err, *undo_error;
	unsigned int		 index;

	geneve_receipt_spec(&sp, name, receipt);
	if ((err = geneve_stage_parse(&sp, &plan)) != NULL)
		return (err);
	if ((err = geneve_boot_conflicts(w, name)) != NULL)
		return (err);
	if (!if_index_read(w, name, &index))
		return ("could not inspect the Geneve name");
	if (index != 0) {
		change.geneve_index = receipt->index;
		change.geneve_tag = receipt->tag;
		return (geneve_stage_matches(w, name, &plan, &change, true) ?
		    NULL : "refusing to adopt an existing Geneve interface");
	}
	if (geneve_stage_live(w, &sp, &change, &err) == 0)
		err = geneve_publish(w, &sp, &change, &receipt->version);
	/* With an updated receipt, even a failed fsync may have
	 * transferred ownership to the file. */
	if (err != NULL && change.created != NULL &&
	    geneve_receipt_read(w, name, &observed) == 0 &&
	    observed.index == receipt->index &&
	    strcmp(observed.tag, receipt->tag) == 0 &&
	    l2_undo_live(w, &sp, &change, &undo_error) != 0)
		warnx("%s: %s", name, undo_error);
	return (err);
}

int
geneve_boot(void)
{
	size_t n, i;
	const char **names, *err;
	int			 result = 0;
	long			 jailed;
	struct work		 inventory;

	work_init(&inventory);
	jailed = sysctl_int_here(&inventory, "security.jail.jailed");

	if (jailed != 0 && (jailed != 1 ||
	    sysctl_int_here(&inventory, "security.jail.vnet") != 1)) {
		warnx("Geneve boot requires the host or a VNET jail");
		work_free(&inventory);
		return (1);
	}
	err = geneve_receipt_list(&inventory, &names, &n);
	if (err != NULL) {
		warnx("%s", err);
		work_free(&inventory);
		return (1);
	}
	for (i = 0; i < n; i++) {
		struct geneve_receipt	receipt;
		struct work		w;
		int		 lock, rc;

		work_init(&w);
		lock = geneve_lifecycle_lock(&w, false);
		if (lock == -1)
			err = "managed Geneve operation is busy or its lock is unsafe";
		else {
			err = NULL;
			rc = geneve_receipt_read(&w, names[i], &receipt);
			if (rc < 0)
				err = "unreadable boot receipt";
			else if (rc == 0 && receipt.mode == GENEVE_RECEIPT_BOOT)
				err = geneve_restore_one(&w, names[i], &receipt);
			close(lock);
		}
		if (err != NULL) {
			warnx("%s: %s", names[i], err);
			result = 1;
		}
		work_free(&w);
	}
	work_free(&inventory);
	return (result);
}

/* Do the job and record the stages a safe job can take back. */
static int
l2_execute(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change, const char **errp)
{
	struct execres	 res;
	const char	*out[L2_WORDS], *name, *member, *mode, *e, *var, *cur;
	char		*copy, *p, *t;
	int		 n, rc;
	bool		 create, live_needed, member_up, up;

	if (sp->kind == ARC_JOB_KIND_GENEVE && sp->verb != NULL) {
		if (strcmp(sp->verb, "stage") == 0) {
			struct geneve_receipt existing;

			if (geneve_receipt_read(w, sp->interface, &existing) != 1) {
				*errp = "managed Geneve receipt already exists or could not be read";
				return (-1);
			}
			if ((*errp = geneve_receipt_space(w)) != NULL)
				return (-1);
			return (geneve_stage_live(w, sp, change, errp));
		}
		if (strcmp(sp->verb, "destroy") == 0)
			return (geneve_retire_prepare(w, sp, change, errp));
	}
	e = sp->kind == ARC_JOB_KIND_BRIDGE ? bridge_words(sp, out, &n) :
	    geneve_words(w, sp, out, &n);
	if (e != NULL) {
		*errp = e;
		return (-1);
	}
	name = sp->interface;
	create = sp->kind == ARC_JOB_KIND_GENEVE && strcmp(sp->verb,
	    "create") == 0;
	/* A boot read must be available before changing the live interface. */
	if (change != NULL && sp->persist && !w->dry) {
		var = create ? "cloned_interfaces" :
		    wfmt(w, "ifconfig_%s", rc_ifname(w, name));
		exec_set_secret(true);
		rc = rc_read_raw(w, var, &cur, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}
	live_needed = true;
	if (change != NULL && sp->kind == ARC_JOB_KIND_BRIDGE &&
	    bridge_change_needed(w, sp, &live_needed, errp) != 0)
		return (-1);
	member = sp->kind == ARC_JOB_KIND_BRIDGE && strcmp(sp->verb, "addm") ==
	    0 ? sp->names.v[0] : NULL;
	member_up = false;
	if (change != NULL && member != NULL && !if_is_up(w, member,
	    &member_up)) {
		*errp = wfmt(w, "could not read whether bridge member %s is up",
		    member);
		return (-1);
	}
	/* A new tunnel must be up before its addresses are applied. */
	if (create && n < L2_WORDS)
		out[n++] = "up";
	mode = NULL;
	if (create && change != NULL) {
		mode = geneve_take_mode(out, &n);
		if (geneve_make(w, &name, mode, change, errp) != 0)
			return (-1);
	}
	if (live_needed) {
		if (l2_ifconfig(w, name, out, n, create && change == NULL, &res,
		    errp) != 0)
			return (-1);
		if (change != NULL && !create && !w->dry)
			change->bridge_live = true;
	}
	if (member != NULL && !member_up) {
		static const char *const raise[] = { "up" };

		rc = l2_ifconfig(w, member, raise, nitems(raise), false, &res,
		    change != NULL ? errp : &e);
		if (change != NULL) {
			change->member_raised = !w->dry && (rc == 0 ||
			    !if_is_up(w, member, &up) || up);
			if (rc != 0)
				return (-1);
		}
	}
	if (!sp->persist)
		return (0);
	if (member != NULL) {
		var = wfmt(w, "ifconfig_%s", rc_ifname(w, member));
		if (l2_rc_read(w, var, change, &cur, errp) != 0)
			return (-1);
		copy = wstrdup(w, cur != NULL ? cur : "");
		for (p = copy; (t = strsep(&p, " \t")) != NULL; )
			if (strcmp(t, "up") == 0)
				break;
		if (t == NULL && l2_rc_set(w, var, "=", cur != NULL &&
		    cur[0] != '\0' ? wfmt(w, "%s up", cur) : "up", cur, change,
		    errp) != 0)
			return (-1);
	}
	if (create && change == NULL)
		mode = geneve_take_mode(out, &n);
	if (mode != NULL) {
		var = wfmt(w, "create_args_%s", rc_ifname(w, name));
		if (l2_rc_read(w, var, change, &cur, errp) != 0 ||
		    l2_rc_set(w, var, "=", wfmt(w, "genevemode %s", mode), cur,
		    change, errp) != 0)
			return (-1);
	}
	return (keep(w, name, out, n, create, change, errp));
}

int
do_l2_job(struct work *w, const struct arc_job_spec *sp,
    struct l2_change *change, const char **errp)
{
	struct geneve_receipt receipt;
	bool	 stage, retire;
	int	 lock, rc;

	if (change != NULL)
		memset(change, 0, sizeof(*change));
	if (sp->kind != ARC_JOB_KIND_GENEVE || sp->verb == NULL ||
	    !geneve_unit(sp->interface))
		return (l2_execute(w, sp, change, errp));
	stage = strcmp(sp->verb, "stage") == 0;
	retire = strcmp(sp->verb, "destroy") == 0;
	lock = -1;
	if (!w->dry && (stage || retire || sp->persist)) {
		lock = geneve_lifecycle_lock(w, !retire);
		if (lock == -1 && (stage || retire || errno != ENOENT)) {
			*errp = "managed Geneve operation is busy or its lock is unsafe";
			return (-1);
		}
		if (lock != -1 && change != NULL) {
			change->geneve_locked = true;
			change->geneve_lock = lock;
		}
	}
	if (sp->persist && !stage && !retire &&
	    geneve_receipt_read(w, sp->interface, &receipt) != 1) {
		*errp = "a managed Geneve receipt owns persistence for this interface";
		rc = -1;
	} else
		rc = l2_execute(w, sp, change, errp);
	if (lock != -1 && change == NULL)
		close(lock);
	return (rc);
}

int
l2_undo_live(struct work *w, const struct arc_job_spec *sp,
    const struct l2_change *change, const char **errp)
{
	struct execres		 res;
	struct arc_job_spec	 back;
	const char		*nv[2], *out[L2_WORDS], *e;
	int			 n, rc;

	if (change->created != NULL) {
		static const char *const destroy[] = { "destroy" };

		struct geneve_stage plan;
		unsigned int index;

		if (change->geneve_tag == NULL)
			return (l2_ifconfig(w, change->created, destroy,
			    nitems(destroy), false, &res, errp));
		if (!geneve_owned(w, change->created, change)) {
			*errp = "Geneve clone identity changed; inspect the live interface";
			return (-1);
		}
		if (geneve_stage_parse(sp, &plan) != NULL ||
		    (change->geneve_ready ?
		    !geneve_stage_matches(w, change->created, &plan, change,
		    true) : !geneve_partial_matches(w, change->created, &plan,
		    change))) {
			*errp = "Geneve configuration changed before rollback";
			return (-1);
		}
		if (geneve_ifconfig(w, change->created, destroy, nitems(destroy),
		    false, &res, errp) != 0)
			return (-1);
		if (!w->dry && (!if_index_read(w, change->created, &index) ||
		    index != 0)) {
			*errp = "Geneve rollback could not verify removal";
			return (-1);
		}
		return (0);
	}
	rc = 0;
	if (change->bridge_live) {
		back = *sp;
		back.names.v = nv;
		nv[0] = sp->names.n > 0 ? sp->names.v[0] : NULL;
		nv[1] = sp->names.n > 1 ? sp->names.v[1] : NULL;
		if (strcmp(sp->verb, "addm") == 0)
			back.verb = "deletem";
		else if (strcmp(sp->verb, "deletem") == 0)
			back.verb = "addm";
		else if (strcmp(sp->verb, "vlanfilter") == 0)
			nv[0] = sp->names.v[0][1] == 'n' ? "off" : "on";
		else if (strcmp(sp->verb, "flag") == 0)
			nv[1] = sp->names.v[1][0] == '-' ? sp->names.v[1] + 1 :
			    wfmt(w, "-%s", sp->names.v[1]);
		else if (strcmp(sp->verb, "static") == 0) {
			back.verb = "deladdr";
			nv[0] = sp->names.v[1];
			back.names.n = 1;
		}
		e = bridge_words(&back, out, &n);
		if (e != NULL) {
			*errp = e;
			rc = -1;
		} else
			rc = l2_ifconfig(w, sp->interface, out, n, false, &res,
			    errp);
	}
	if (change->member_raised && do_if_state(w, sp->names.v[0], false,
	    &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}
