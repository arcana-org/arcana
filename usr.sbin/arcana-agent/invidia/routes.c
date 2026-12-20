/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: static routes, added and deleted through netlink(4) by the
 * helper (nlroute.c), whose words the trace keeps.  The table itself
 * is read the same way (network.c).  A change is made live, and when asked also
 * kept in rc.conf, or kept there alone: a route is kept in static_routes,
 * or in ipv6_static_routes, by the name it is given, or by one made of
 * its destination; one rc.conf keeps already, by any name, is found by
 * its destination and table.
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <ucl.h>

#include "agent.h"

/*
 * A destination: "default", a network or host address with or without
 * a prefix length.  0.0.0.0/0 and ::/0 are the defaults of their
 * families.  Sets the family and what route(8) is given.
 */
static bool
parse_dest(struct work *w, const char *s, int *afp, const char **destp)
{
	unsigned char	 raw[16];
	const char	*slash, *errstr;
	char		*addr;
	int		 plen, max;

	if (strcmp(s, "default") == 0) {
		*afp = AF_UNSPEC;
		*destp = "default";
		return (true);
	}
	slash = strchr(s, '/');
	addr = slash != NULL ? wstrndup(w, s, (size_t)(slash - s)) :
	    wstrdup(w, s);
	if (inet_pton(AF_INET, addr, raw) == 1) {
		*afp = AF_INET;
		max = 32;
	} else if (inet_pton(AF_INET6, addr, raw) == 1) {
		*afp = AF_INET6;
		max = 128;
	} else
		return (false);
	plen = max;
	if (slash != NULL) {
		plen = (int)strtonum(slash + 1, 0, max, &errstr);
		if (errstr != NULL)
			return (false);
	}
	*destp = plen == 0 ? "default" : slash != NULL ? wfmt(w, "%s/%d", addr,
	    plen) : addr;
	return (true);
}

/* The name rc.conf knows the route to dest by when none is given:
 * arc_10_77_0_0_16. */
static char *
route_name(struct work *w, const char *dest, uint32_t fib)
{
	char	*name, *p;

	name = fib != 0 ? wfmt(w, "arc_%s_fib%u", dest, fib) : wfmt(w, "arc_%s",
	    dest);
	for (p = name; *p != '\0'; p++)
		if (!isalnum((unsigned char)*p))
			*p = '_';
	return (name);
}

/*
 * A route as rc.conf keeps it: route_<name> (ipv6_route_<name>) is what
 * rc.d/routing gives route(8), whoever wrote it, so its words are read
 * as route(8) reads them: the destination and gateway where they stand,
 * -gateway, -iface, -fib and the rest by their flags.
 */
struct kept {
	const char	*name;
	const char	*value;
	const char	*dest;		/* as parse_dest() gives it */
	const char	*gw;		/* an address or an interface, or NULL */
	const char	*kind;		/* gateway, interface, blackhole, reject */
	uint32_t	 fib;
};

/* route(8)'s flags that take a word after them. */
static bool
kept_flag_arg(const char *f)
{
	static const char *const with[] = { "-fib", "-gateway", "-ifa",
	    "-prefsrc", "-dst", "-ifp", "-metric", "-weight", "-mtu", "-netmask", "-prefixlen",
	    "-expire", "-hopcount", "-sendpipe", "-recvpipe", "-ssthresh",
	    "-rtt", "-rttvar", "-genmask", "-label" };
	size_t	i;

	for (i = 0; i < nitems(with); i++)
		if (strcmp(f, with[i]) == 0)
			return (true);
	return (false);
}

/* Convert a contiguous numeric route(8) mask into a prefix length. */
static int
kept_mask_len(int af, const char *mask)
{
	unsigned char	 bytes[sizeof(struct in6_addr)];
	int		 i, len, max;
	bool		 zero;

	if (inet_pton(af, mask, bytes) != 1)
		return (-1);
	max = af == AF_INET ? 32 : 128;
	len = 0;
	zero = false;
	for (i = 0; i < max; i++) {
		if ((bytes[i / 8] & (0x80 >> (i % 8))) == 0)
			zero = true;
		else if (zero)
			return (-1);
		else
			len++;
	}
	return (len);
}

static bool
kept_parse(struct work *w, const char *name, const char *value,
    struct kept *k)
{
	char		*copy, *it, *word, *arg;
	const char	*dest, *first, *e, *mask, *prefix;
	bool		 iface;
	int		 af, len;

	memset(k, 0, sizeof(*k));
	k->name = name;
	k->value = value;
	k->kind = "gateway";
	first = mask = prefix = NULL;
	iface = false;
	copy = wstrdup(w, value);
	for (it = copy; (word = strsep(&it, " \t")) != NULL; ) {
		if (*word == '\0')
			continue;
		if (word[0] != '-') {
			if (first == NULL)
				first = word;
			else if (k->gw == NULL)
				k->gw = word;
			else if (mask == NULL)
				mask = word;
			else
				return (false);
			continue;
		}
		if (strcmp(word, "-iface") == 0 || strcmp(word,
		    "-interface") == 0)
			iface = true;
		else if (strcmp(word, "-blackhole") == 0)
			k->kind = "blackhole";
		else if (strcmp(word, "-reject") == 0)
			k->kind = "reject";
		if (!kept_flag_arg(word))
			continue;
		arg = NULL;
		while (it != NULL && (arg = strsep(&it, " \t")) != NULL &&
		    *arg == '\0')
			;
		if (arg == NULL || *arg == '\0')
			return (false);
		if (strcmp(word, "-fib") == 0) {
			k->fib = (uint32_t)strtonum(arg, 0, 65535, &e);
			if (e != NULL)
				return (false);
		} else if (strcmp(word, "-gateway") == 0)
			k->gw = arg;
		else if (strcmp(word, "-dst") == 0 && first == NULL)
			first = arg;
		else if (strcmp(word, "-netmask") == 0 && mask == NULL)
			mask = arg;
		else if (strcmp(word, "-prefixlen") == 0 && prefix == NULL)
			prefix = arg;
		else if (strcmp(word, "-dst") == 0 ||
		    strcmp(word, "-netmask") == 0 || strcmp(word, "-prefixlen") == 0)
			return (false);
	}
	if (first == NULL || !parse_dest(w, first, &af, &dest))
		return (false);
	if (mask != NULL || prefix != NULL) {
		/* Refuse statements with two independent masks. Their order
		 * can affect route(8), and rename must identify one route. */
		if (af == AF_UNSPEC || strchr(first, '/') != NULL ||
		    (mask != NULL && prefix != NULL))
			return (false);
		if (mask != NULL)
			len = kept_mask_len(af, mask);
		else {
			len = (int)strtonum(prefix, 0, af == AF_INET ? 32 : 128, &e);
			if (e != NULL)
				return (false);
		}
		if (len < 0)
			return (false);
		dest = len == 0 ? "default" : wfmt(w, "%s/%d", first, len);
	}
	k->dest = dest;
	if (iface && k->gw != NULL)
		k->kind = "interface";
	if (strcmp(k->kind, "blackhole") == 0 || strcmp(k->kind, "reject") == 0)
		k->gw = NULL;
	return (true);
}

/*
 * parse_dest() has normalized defaults and prefix lengths. Compare the
 * numeric address so that a compressed IPv6 spelling cannot hide a
 * second match. Keep the original route words for rc.conf.
 */
static bool
same_dest(struct work *w, const char *a, const char *b)
{
	unsigned char	 addr[2][sizeof(struct in6_addr)];
	const char	*prefix[2], *s, *slash;
	int		 af, i;

	if (strcmp(a, b) == 0)
		return (true);
	af = strchr(a, ':') != NULL ? AF_INET6 : AF_INET;
	for (i = 0; i < 2; i++) {
		s = i == 0 ? a : b;
		slash = strchr(s, '/');
		if (slash != NULL) {
			prefix[i] = slash + 1;
			s = wstrndup(w, s, (size_t)(slash - s));
		} else
			prefix[i] = af == AF_INET6 ? "128" : "32";
		if (inet_pton(af, s, addr[i]) != 1)
			return (false);
	}
	return (strcmp(prefix[0], prefix[1]) == 0 &&
	    memcmp(addr[0], addr[1], af == AF_INET6 ?
	    sizeof(struct in6_addr) : sizeof(struct in_addr)) == 0);
}

/*
 * The route rc.conf keeps to dest in table fib, of the family pfx says
 * ("" or "ipv6_"), by whatever name: its name in *k.  None: false.
 */
static bool
kept_find(struct work *w, const char *pfx, const char *dest, uint32_t fib,
    struct kept *k)
{
	const char	*list, *v;
	char		*copy, *it, *name;

	if ((list = rc_get(w, wfmt(w, "%sstatic_routes", pfx))) == NULL)
		return (false);
	copy = wstrdup(w, list);
	for (it = copy; (name = strsep(&it, " \t")) != NULL; ) {
		if (*name == '\0' || (v = rc_get(w, wfmt(w, "%sroute_%s", pfx,
		    name))) == NULL)
			continue;
		if (kept_parse(w, name, v, k) && k->fib == fib &&
		    same_dest(w, k->dest, dest))
			return (true);
	}
	return (false);
}

/*
 * Name-only changes select one boot entry, never the first of several
 * routes to the same destination. A literal /0 still names its family.
 */
static int
route_rename(struct work *w, const char *dest, int af, uint32_t fib,
    const char *name, const char **errp)
{
	struct kept	 k, match = { 0 };
	const char	*list, *words, *v, *prefix, *selected, *entries, *key;
	char		*copy, *it, *word;
	int		 i;

	if (name == NULL || name[0] == '\0') {
		*errp = "a boot route rename needs a name";
		return (-1);
	}
	selected = entries = key = NULL;
	for (i = 0; i < 2; i++) {
		if (af != AF_UNSPEC && af != (i == 0 ? AF_INET : AF_INET6))
			continue;
		list = i == 0 ? "static_routes" : "ipv6_static_routes";
		prefix = i == 0 ? "route_" : "ipv6_route_";
		if (rc_read(w, list, &words, errp) != 0)
			return (-1);
		if (words == NULL)
			continue;
		copy = wstrdup(w, words);
		for (it = copy; (word = strsep(&it, " \t")) != NULL; ) {
			if (*word == '\0')
				continue;
			if (rc_read(w, wfmt(w, "%s%s", prefix, word), &v,
			    errp) != 0)
				return (-1);
			if (v == NULL)
				continue;
			if (!kept_parse(w, word, v, &k)) {
				*errp = wfmt(w, "cannot identify the destination "
				    "of %s%s", prefix, word);
				return (-1);
			}
			if (k.fib != fib || !same_dest(w, k.dest, dest))
				continue;
			if (selected != NULL) {
				*errp = wfmt(w, "multiple boot routes to %s in FIB "
				    "%u; specify a unique destination", dest, fib);
				return (-1);
			}
			match = k;
			selected = list;
			entries = words;
			key = prefix;
		}
	}
	if (selected == NULL) {
		*errp = wfmt(w, "rc.conf keeps no route to %s in FIB %u", dest,
		    fib);
		return (-1);
	}
	return (rc_rename_listed(w, selected, entries, key, match.name, name,
	    match.value, errp));
}

/*
 * The name of an interface of a kind that is cloned, with its unit:
 * one not there yet may be made by the same apply (a tunnel before
 * its routes), and the kernel refuses a route by it otherwise.
 */
static bool
ifname_cloneable(const char *s)
{
	static const char *const kinds[] = { "gre", "gif", "wg", "geneve",
	    "vxlan", "vlan", "ipsec", "tun", "lo", "epair", "bridge", "ng" };
	size_t	i, k;

	if (s == NULL || strlen(s) > 15)
		return (false);
	for (k = 0; k < nitems(kinds); k++) {
		i = strlen(kinds[k]);
		if (strncmp(s, kinds[k], i) == 0 && isdigit((unsigned char)s[i]))
			break;
	}
	if (k == nitems(kinds))
		return (false);
	for (; s[i] != '\0'; i++)
		if (!isdigit((unsigned char)s[i]) && s[i] != 'a' && s[i] != 'b')
			return (false);
	return (true);
}

static bool	listed_in(struct work *, const char *, const char *);

/* The value sysrc writes for a literal list and one name. */
static const char *
route_list_after(struct work *w, const char *list, const char *op,
    const char *name)
{
	char	*copy, *it, *word, *result, *p;
	size_t	 n;

	if (list == NULL)
		list = "";
	if (op[0] == '+') {
		if (*list == '\0')
			return (name);
		if (listed_in(w, list, name))
			return (list + (*list == ' '));
		return (wfmt(w, "%s %s", list + (*list == ' '), name));
	}
	copy = wstrdup(w, list);
	result = wcalloc(w, strlen(list) + 1, 1);
	p = result;
	for (it = copy; (word = strsep(&it, " ")) != NULL; ) {
		if (*word == '\0' || strcmp(word, name) == 0)
			continue;
		if (p != result)
			*p++ = ' ';
		n = strlen(word);
		memcpy(p, word, n);
		p += n;
	}
	return (result);
}

/* Save the intended assignment before sysrc can write it and fail. */
static int
route_rc_write(struct work *w, struct route_change *change, const char *name,
    const char *op, const char *value, const char **errp)
{
	struct route_boot_setting *boot = NULL;
	const char	*assigned, *before, *effective, *list;
	size_t		 i;
	int		 rc;

	assigned = value;
	if (change != NULL) {
		for (i = 0; i < change->attempted; i++)
			if (strcmp(change->boot[i].saved.key, name) == 0)
				break;
		if (i == nitems(change->boot)) {
			*errp = "the route would change too many boot variables";
			return (-1);
		}
		if (rc_read_raw_override(w, name, &effective, &before, errp) != 0)
			return (-1);
		if (i < change->attempted &&
		    !rc_same(before, change->boot[i].assigned)) {
			*errp = wfmt(w, "%s changed during the route boot edit", name);
			return (-1);
		}
		if (op != NULL && op[0] != '=') {
			list = before;
			if (before == NULL && effective != NULL &&
			    rc_read_raw(w, name, &list, errp) != 0)
				return (-1);
			if (!rc_value_ok(list)) {
				*errp = wfmt(w, "%s cannot be put back through sysrc",
				    name);
				return (-1);
			}
			assigned = route_list_after(w, list, op, value);
		}
		if (!rc_value_ok(before) || !rc_value_ok(assigned)) {
			*errp = wfmt(w, "%s cannot be put back through sysrc", name);
			return (-1);
		}
		if (!w->dry) {
			boot = &change->boot[i];
			if (i == change->attempted) {
				boot->saved.key = name;
				boot->saved.value = before;
				change->attempted++;
			}
			boot->previous = boot->assigned;
			boot->assigned = assigned;
		}
	}
	if (op != NULL)
		rc = rc_set(w, name, op, value, errp);
	else if ((rc = rc_unset(w, name)) != 0)
		*errp = wfmt(w, "could not unset %s", name);
	if (rc == 0 && boot != NULL)
		boot->previous = NULL;
	return (rc);
}

/* Restore only the assignments still owned by the job. */
int
route_undo_boot(struct work *w, const struct route_change *change,
    const char **errp)
{
	const struct route_boot_setting *boot;
	const char	*e;
	size_t		 i;

	*errp = NULL;
	for (i = change->attempted; i > 0; i--) {
		boot = &change->boot[i - 1];
		if (rc_restore_raw_override(w, &boot->saved, boot->assigned,
		    boot->previous, "route boot edit", &e) != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp == NULL ? 0 : -1);
}

/* Remove a named route from the boot list and unset its variable. */
static int
route_rc_forget(struct work *w, struct route_change *change, const char *pfx,
    const char *list, const char *name, const char **errp)
{
	const char	*ignored, **ep;
	int		 rc;

	ep = change != NULL ? errp : &ignored;
	if (route_rc_write(w, change, list, "-=", name, ep) != 0 &&
	    change != NULL)
		return (-1);
	rc = route_rc_write(w, change, wfmt(w, "%sroute_%s", pfx, name),
	    NULL, NULL, ep);
	return (change != NULL ? rc : 0);
}

struct route_query {
	const char	*destination;
	uint32_t	 fib;
	uint32_t	 metric;
	int		 af;
};

struct route_multipath {
	struct route_query	  query;
	const char		**gateways;
	size_t			  ngateways;
};

struct route_scan {
	void		(*visit)(const ucl_object_t *, const char *, uint32_t,
			    void *);
	void		 *arg;
	int		  prefixlen;
	uint32_t	  metric;
	bool		  complete;
	bool		  bad;
};

static void
route_scan_line(const char *line, void *arg)
{
	struct route_scan		*s = arg;
	struct ucl_parser		*p;
	ucl_object_t			*o;
	const ucl_object_t		*prefixlen, *metric, *gateway;
	const char			*gw;
	int64_t				 cost;

	if (s->bad)
		return;
	if (s->complete) {
		s->bad = true;
		return;
	}
	if (strncmp(line, "#total ", 7) == 0) {
		s->complete = true;
		return;
	}
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	o = p != NULL && ucl_parser_add_chunk(p, (const unsigned char *)line,
	    strlen(line)) ? ucl_parser_get_object(p) : NULL;
	if (p != NULL)
		ucl_parser_free(p);
	if (o == NULL) {
		s->bad = true;
		return;
	}
	prefixlen = ucl_object_lookup(o, "prefixlen");
	metric = ucl_object_lookup(o, "metric");
	gateway = ucl_object_lookup(o, "gateway");
	if (prefixlen == NULL || ucl_object_type(prefixlen) != UCL_INT ||
	    metric == NULL || ucl_object_type(metric) != UCL_INT ||
	    (cost = ucl_object_toint(metric)) < 0 || cost > UINT32_MAX ||
	    gateway == NULL || (gw = ucl_object_tostring(gateway)) == NULL)
		s->bad = true;
	else if (ucl_object_toint(prefixlen) == s->prefixlen &&
	    (s->metric == 0 || cost == s->metric))
		s->visit(o, gw, (uint32_t)cost, s->arg);
	ucl_object_unref(o);
}

/* Of the routes covering this address, only one prefix of this length
 * can match. The delete selector's zero metric matches any metric. */
static bool
route_scan(struct work *w, const struct route_query *q, const char *verb,
    void (*visit)(const ucl_object_t *, const char *, uint32_t, void *),
    void *arg)
{
	struct route_scan	 s = {
		.visit = visit,
		.arg = arg,
		.metric = q->metric,
	};
	const char		*slash, *words[4];

	slash = strchr(q->destination, '/');
	s.prefixlen = slash != NULL ? atoi(slash + 1) : q->af == AF_INET ?
	    32 : 128;
	words[0] = q->af == AF_INET ? "4" : "6";
	words[1] = wfmt(w, "%u", q->fib);
	words[2] = strcmp(verb, "route-snapshot") == 0 ? wfmt(w, "%d",
	    s.prefixlen) : "-";
	words[3] = slash != NULL ? wstrndup(w, q->destination,
	    (size_t)(slash - q->destination)) : q->destination;
	return (helper_lines(w, verb, nitems(words), words,
	    route_scan_line, &s) == 0 && s.complete && !s.bad);
}

struct route_matches {
	const struct route_multipath	*route;
	unsigned char			*counts;
};

static void
route_count_path(const ucl_object_t *o __unused, const char *gw,
    uint32_t cost __unused, void *arg)
{
	struct route_matches		*m = arg;
	const struct route_multipath	*r = m->route;
	size_t				 i, len;

	/* Include scoped addresses when checking for ambiguity. */
	len = strcspn(gw, "%");
	for (i = 0; i < r->ngateways; i++)
		if (strlen(r->gateways[i]) == len &&
		    strncmp(r->gateways[i], gw, len) == 0 &&
		    m->counts[i] < 2)
			m->counts[i]++;
}

static unsigned char *
route_matches(struct work *w, const struct route_multipath *r,
    const char **errp)
{
	struct route_matches	 m = { .route = r };

	m.counts = wcalloc(w, r->ngateways, sizeof(*m.counts));
	if (!route_scan(w, &r->query, "routes", route_count_path, &m)) {
		*errp = wfmt(w, "the kernel did not list its nexthops for %s "
		    "in FIB %u", r->query.destination, r->query.fib);
		return (NULL);
	}
	return (m.counts);
}

/* Roll back each path whose gateway and metric still select it alone. */
int
route_undo_multipath(struct work *w, const struct route_multipath *r,
    const char **errp)
{
	const struct route_query *q = &r->query;
	struct route_more	 more = { .metric = q->metric };
	const unsigned char	*counts;
	const char		*e;
	size_t			 i;
	int			 rc;

	counts = w->dry ? NULL : route_matches(w, r, errp);
	if (!w->dry && counts == NULL)
		return (-1);
	rc = 0;
	for (i = 0; i < r->ngateways; i++) {
		if (counts != NULL && counts[i] == 0)
			continue;
		if (counts != NULL && counts[i] > 1)
			e = wfmt(w, "multiple nexthops now match %s via %s "
			    "in FIB %u", q->destination, r->gateways[i], q->fib);
		else if (do_route(w, q->destination, r->gateways[i], true,
		    q->fib, &more, false, &e) == 0 ||
		    strstr(e, "there is no such route") != NULL)
			continue;
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}

struct route_found {
	struct work		*w;
	const char		*gateway;
	const char		*interface;
	const char		*restore_gateway;
	struct route_more	 more;
	size_t			 n;
	bool			 incomplete;
};

static void
route_save_path(const ucl_object_t *o, const char *gw, uint32_t metric,
    void *arg)
{
	struct route_found	*f = arg;
	const ucl_object_t	*v;
	const char		*ifname, *s;

	v = ucl_object_lookup(o, "interface-name");
	ifname = v != NULL ? ucl_object_tostring(v) : NULL;
	if ((f->gateway != NULL && strcmp(f->gateway, gw) != 0) ||
	    (f->interface != NULL && (ifname == NULL ||
	    strcmp(f->interface, ifname) != 0)))
		return;
	if (++f->n != 1)
		return;
	if ((v = ucl_object_lookup(o, "path-details-missing")) != NULL &&
	    ucl_object_toboolean(v)) {
		f->incomplete = true;
		return;
	}
	/* A route of an interface is restored by the interface's name. */
	if (strncmp(gw, "link#", 5) == 0)
		gw = ifname;
	if (gw != NULL && gw[0] != '\0')
		f->restore_gateway = wstrdup(f->w, gw);
	f->more.metric = metric;
	v = ucl_object_lookup(o, "weight");
	if (v != NULL && ucl_object_toint(v) != 1)
		f->more.weight = (uint32_t)ucl_object_toint(v);
	v = ucl_object_lookup(o, "source");
	if (v != NULL && (s = ucl_object_tostring(v)) != NULL &&
	    s[0] != '\0' && strcmp(s, "-") != 0)
		f->more.source = wstrdup(f->w, s);
}

/* The route dump writes numeric gateways in their canonical spelling. */
static const char *
route_gateway_text(struct work *w, const char *gw, int af)
{
	char		 text[INET6_ADDRSTRLEN];
	unsigned char	 raw[16];
	const char	*zone, *addr;

	zone = strchr(gw, '%');
	addr = zone != NULL ? wstrndup(w, gw, (size_t)(zone - gw)) : gw;
	if (inet_pton(af, addr, raw) != 1 ||
	    inet_ntop(af, raw, text, sizeof(text)) == NULL)
		return (gw);
	return (zone != NULL ? wfmt(w, "%s%s", text, zone) : wstrdup(w, text));
}

/* Save the one path that the kernel's delete selector can remove. */
static int
route_snapshot(struct work *w, const struct route_query *q, const char *gw,
    int gaf, bool iface, struct route_change *change, const char **errp)
{
	struct route_found	f = { .w = w };
	const char		*reason;

	if (gw != NULL && gw[0] != '\0') {
		if (iface)
			f.interface = gw;
		else
			f.gateway = route_gateway_text(w, gw, gaf);
	}
	if (!route_scan(w, q, "route-snapshot", route_save_path, &f))
		reason = "the kernel did not list its routes";
	else if (f.n == 0)
		reason = wfmt(w, "no route to %s in FIB %u matches",
		    q->destination, q->fib);
	else if (f.n > 1)
		reason = wfmt(w, "%s in FIB %u has %zu ways matching the "
		    "delete", q->destination, q->fib, f.n);
	else if (f.incomplete)
		reason = "the kernel did not identify the selected nexthop";
	else if (f.restore_gateway == NULL)
		reason = wfmt(w, "%s in FIB %u has no gateway or interface to "
		    "add it back by", q->destination, q->fib);
	else {
		change->deleted_destination = q->destination;
		change->deleted_gateway = f.restore_gateway;
		change->deleted_more = f.more;
		return (0);
	}
	*errp = wfmt(w, "not changed: it could not be put back: %s", reason);
	return (-1);
}

/* Apply a route change and, for a safe job, record what took effect. */
int
do_route_tracked(struct work *w, const char *destination, const char *gateway,
    bool remove, uint32_t fib, const struct route_more *more, bool persist,
    struct route_change *change, const char **errp)
{
	static const struct route_more	none;
	struct route_multipath *multipath = NULL;
	struct route_query query;
	struct execres	 res;
	unsigned char	 raw[16];
	struct kept	 k;
	const char	*dest, *name, *old, *list, *e, *mods, *pfx, *var, *value,
			*words[7];
	bool		 iface, added;
	int		 af, gaf, n, rc;

	if (change != NULL)
		memset(change, 0, sizeof(*change));
	if (more == NULL)
		more = &none;

	if (!parse_dest(w, destination, &af, &dest)) {
		*errp = wfmt(w, "%s is not a destination: default, or an "
		    "address with or without a prefix length", destination);
		return (-1);
	}
	if (more->rc_only && !persist) {
		*errp = "a route kept in rc.conf alone is one to keep: say so";
		return (-1);
	}
	if (more->name != NULL && more->name[0] != '\0' &&
	    (!rc_name_ok(more->name) || strlen(more->name) > 64)) {
		*errp = wfmt(w, "%s cannot name a route in rc.conf: letters, "
		    "digits and _, not first a digit, 64 at most", more->name);
		return (-1);
	}
	if (more->rc_only && !remove && (gateway == NULL ||
	    gateway[0] == '\0')) {
		if (more->metric != 0 || more->weight != 0 ||
		    (more->source != NULL && more->source[0] != '\0')) {
			*errp = "a route rename takes only a name";
			return (-1);
		}
		return (route_rename(w, dest, af, fib, more->name, errp));
	}
	iface = false;
	gaf = AF_UNSPEC;
	if (gateway != NULL && strchr(gateway, ',') != NULL) {
		/*
		 * Several gateways, each with its share after an @: one
		 * route with as many next hops (ECMP).
		 */
		char	 addr[INET6_ADDRSTRLEN], *copy, *it, *one, *at;
		size_t	 cap, i;
		int	 n1;

		if (remove) {
			*errp = "one way of a route is deleted by its gateway; "
			    "all of them without one";
			return (-1);
		}
		if (persist) {
			*errp = "rc.conf keeps a route of one gateway: a route "
			    "of several is not kept from here";
			return (-1);
		}
		copy = wstrdup(w, gateway);
		if (change != NULL) {
			for (cap = 1, it = copy; *it != '\0'; it++)
				if (*it == ',')
					cap++;
			multipath = wcalloc(w, 1, sizeof(*multipath));
			multipath->gateways = wcalloc(w, cap,
			    sizeof(*multipath->gateways));
		}
		for (it = copy; (one = strsep(&it, ",")) != NULL; ) {
			if ((at = strchr(one, '@')) != NULL) {
				*at++ = '\0';
				n1 = (int)strtonum(at, 1, 255, &e);
				if (e != NULL || n1 == 0) {
					*errp = wfmt(w, "%s: a share is from "
					    "1 to 255", at);
					return (-1);
				}
			}
			n1 = inet_pton(AF_INET, one, raw) == 1 ? AF_INET :
			    inet_pton(AF_INET6, one, raw) == 1 ? AF_INET6 :
			    AF_UNSPEC;
			if (n1 == AF_UNSPEC) {
				*errp = wfmt(w, "%s is not an address: each "
				    "of several gateways is one", one);
				return (-1);
			}
			if (gaf == AF_UNSPEC)
				gaf = n1;
			if (multipath == NULL)
				continue;
			if (inet_ntop(n1, raw, addr, sizeof(addr)) == NULL) {
				*errp = wfmt(w, "could not read gateway %s", one);
				return (-1);
			}
			for (i = 0; i < multipath->ngateways; i++)
				if (strcmp(multipath->gateways[i], addr) == 0) {
					*errp = wfmt(w, "gateway %s is listed "
					    "more than once", addr);
					return (-1);
				}
			multipath->gateways[multipath->ngateways++] =
			    wstrdup(w, addr);
		}
	} else if (gateway != NULL && gateway[0] != '\0') {
		const char	*zone;

		if (inet_pton(AF_INET, gateway, raw) == 1)
			gaf = AF_INET;
		else if (inet_pton(AF_INET6, gateway, raw) == 1)
			gaf = AF_INET6;
		/* A link-local gateway with its zone, fe80::1%em0, as route(8)
		 * and a router advertisement give it. */
		else if ((zone = strchr(gateway, '%')) != NULL && zone > gateway
		    && inet_pton(AF_INET6, wstrndup(w, gateway, (size_t)(zone -
		    gateway)), raw) == 1 && IN6_IS_ADDR_LINKLOCAL((struct in6_addr *)
		    raw) && if_exists(w, zone + 1))
			gaf = AF_INET6;
		else if (if_exists(w, gateway) || ifname_cloneable(gateway))
			/* One not there yet (a tunnel the same apply makes) is
			 * the kernel's to refuse, by the helper. */
			iface = true;
		else {
			*errp = wfmt(w, "%s is neither an address nor an "
			    "interface of this host", gateway);
			return (-1);
		}
	} else if (!remove) {
		*errp = "a route needs a gateway: an address or an interface";
		return (-1);
	}
	/* "default" alone is IPv4's, unless the gateway says otherwise. */
	if (af == AF_UNSPEC)
		af = gaf == AF_INET6 ? AF_INET6 : AF_INET;
	/*
	 * What tells one route to a destination from another: its cost,
	 * its share among those of one cost, and the address of this
	 * host that is sent from.  mods is the same for rc.conf.
	 */
	mods = "";
	if (more->source != NULL && more->source[0] != '\0') {
		if (inet_pton(af, more->source, raw) != 1) {
			*errp = wfmt(w, "%s is no address of the route's "
			    "family to send from", more->source);
			return (-1);
		}
		mods = wfmt(w, " -ifa %s", more->source);
	}
	if (more->metric != 0)
		mods = wfmt(w, "%s -metric %u", mods, more->metric);
	if (more->weight != 0)
		mods = wfmt(w, "%s -weight %u", mods, more->weight);
	/*
	 * Asked of the kernel by the helper, through netlink(4): the
	 * destination, its gateway or its interface, the table, the
	 * cost, and for a new one its share and where it sends from.
	 */
	n = 0;
	words[n++] = strcmp(dest, "default") != 0 ? dest : af == AF_INET ?
	    "0.0.0.0/0" : "::/0";
	words[n++] = !iface && gateway != NULL && gateway[0] != '\0' ?
	    gateway : "-";
	words[n++] = iface ? gateway : "-";
	words[n++] = wfmt(w, "%u", fib);
	words[n++] = wfmt(w, "%u", more->metric);
	if (!remove) {
		words[n++] = wfmt(w, "%u", more->weight);
		words[n++] = more->source != NULL && more->source[0] !=
		    '\0' ? more->source : "-";
	}
	added = false;
	list = af == AF_INET ? "static_routes" : "ipv6_static_routes";
	if (change != NULL && persist) {
		exec_set_secret(true);
		rc = rc_read_raw(w, list, &e, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}
	query = (struct route_query){ .destination = words[0], .fib = fib,
	    .metric = more->metric, .af = af };
	if (change != NULL && remove && !more->rc_only && !w->dry &&
	    route_snapshot(w, &query, gateway, gaf, iface, change, errp) != 0)
		return (-1);
	if (multipath != NULL) {
		const unsigned char	*counts;
		size_t			 i;

		multipath->query = query;
		if (!w->dry) {
			counts = route_matches(w, multipath, errp);
			if (counts == NULL)
				return (-1);
			for (i = 0; i < multipath->ngateways; i++)
				if (counts[i] != 0) {
					*errp = wfmt(w, "cannot distinguish a "
					    "new nexthop via %s from one "
					    "already in FIB %u",
					    multipath->gateways[i], fib);
					return (-1);
				}
		}
		change->multipath = multipath;
	}
	if (more->rc_only)
		;	/* the kernel's table as it is */
	else if (run_exec(w, helper_argv(w, remove ? "route-del" : "route-add",
	    (size_t)n, words), &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "route"));
		/* One there already (set by hand, say) is kept all the same
		 * when that is asked. */
		if (remove || !persist || strstr(*errp, "there already") == NULL)
			return (-1);
	} else {
		added = !remove;
		if (change != NULL && !w->dry)
			change->live = true;
	}
	if (!persist)
		return (0);
	pfx = af == AF_INET ? "" : "ipv6_";
	/* Kept already by some name: the one it goes on by, unless another
	 * is given. */
	old = kept_find(w, pfx, dest, fib, &k) ? k.name : NULL;
	name = more->name != NULL && more->name[0] != '\0' ? more->name :
	    old != NULL ? old : route_name(w, dest, fib);
	/*
	 * A default route is rc.conf's defaultrouter, of its table's own
	 * past the first (rc.d/routing); one by an interface, or with a
	 * cost, share or source, goes among the static routes as route(8)
	 * takes it, as every other route does, route_<name> being what
	 * rc(8) gives route add.
	 */
	if (strcmp(dest, "default") == 0 && !iface && mods[0] == '\0') {
		var = wfmt(w, "%sdefaultrouter%s", pfx, fib != 0 ? wfmt(w,
		    "_fib%u", fib) : "");
		if (remove) {
			rc = route_rc_write(w, change, var, NULL, NULL,
			    change != NULL ? errp : &e);
			return (change != NULL ? rc : 0);
		}
		if (route_rc_write(w, change, var, "=", gateway, errp) != 0) {
			if (added && change == NULL) {
				e = NULL;
				(void)do_route(w, destination, gateway, true, fib,
				    more, false, &e);
			}
			return (-1);
		}
		/* Kept by a name before: that goes, the variable says it. */
		if (old != NULL)
			return (route_rc_forget(w, change, pfx, list, old, errp));
		return (0);
	}
	if (remove)
		return (route_rc_forget(w, change, pfx, list, name, errp));
	/* A name is one route's: another's is not taken over. */
	if (old == NULL || strcmp(old, name) != 0) {
		const char	*v;
		struct kept	 other;

		if ((v = rc_get(w, wfmt(w, "%sroute_%s", pfx, name))) != NULL &&
		    (!kept_parse(w, name, v, &other) || other.fib != fib ||
		    !same_dest(w, other.dest, dest))) {
			*errp = wfmt(w, "rc.conf keeps another route by the name "
			    "%s: %s", name, v);
			if (added && change == NULL) {
				e = NULL;
				(void)do_route(w, destination, gateway, true,
				    fib, more, false, &e);
			}
			return (-1);
		}
	}
	var = wfmt(w, "%sroute_%s", pfx, name);
	value = wfmt(w, "%s%s %s%s%s%s", dest, iface ? " -iface" : "", gateway,
	    fib != 0 ? " -fib " : "", fib != 0 ? wfmt(w, "%u", fib) : "", mods);
	if (route_rc_write(w, change, var, "=", value, errp) != 0 ||
	    route_rc_write(w, change, list, "+=", name, errp) != 0) {
		/* Not kept: not left half done either. */
		if (added && change == NULL) {
			e = NULL;
			(void)do_route(w, destination, gateway, true, fib, more,
			    false, &e);
		}
		return (-1);
	}
	/* Renamed: the old name goes. */
	if (old != NULL && strcmp(old, name) != 0)
		return (route_rc_forget(w, change, pfx, list, old, errp));
	return (0);
}

int
do_route(struct work *w, const char *destination, const char *gateway,
    bool remove, uint32_t fib, const struct route_more *more, bool persist,
    const char **errp)
{

	return (do_route_tracked(w, destination, gateway, remove, fib, more,
	    persist, NULL, errp));
}

static void
kput(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

/* Is name one of the words of list? */
static bool
listed_in(struct work *w, const char *list, const char *name)
{
	char	*copy, *it, *word;

	copy = wstrdup(w, list != NULL ? list : "");
	for (it = copy; (word = strsep(&it, " \t")) != NULL; )
		if (strcmp(word, name) == 0)
			return (true);
	return (false);
}

/*
 * The routes rc.conf keeps, for a reader: of each family, each name
 * static_routes lists with its route_<name> read as route(8) would,
 * those it lists that have no variable ("missing"), and the variables
 * of routes it does not list ("listed" false: rc.d/routing leaves
 * them); and the default routers, of each table.  sysrc(8) -a says
 * them all at once, of the host or of the jail worked in.
 */
int
do_kept_routes(struct work *w, struct net_rsp *rsp)
{
	static const char *const pfxs[] = { "", "ipv6_" };
	struct execres	 res;
	struct kept	 k;
	ucl_object_t	*top, *routes, *defs, *o, *vars;
	const ucl_object_t *v;
	unsigned char	*json;
	const char	*val, *e, *rest;
	char		*argv[3], *copy, *it, *line, *colon, *name;
	size_t		 i, plen;
	uint32_t	 fib;

	rsp->has_ok = true;
	rsp->ok = false;
	argv[0] = (char *)(uintptr_t)opts.sysrc_bin;
	argv[1] = (char *)(uintptr_t)"-a";
	argv[2] = NULL;
	if (run_exec(w, argv, &res) != 0 || res.out == NULL) {
		rsp->error = wtext(w, exec_error(w, &res, "sysrc"));
		return (0);
	}
	/* "name: value" a line. */
	vars = ucl_object_typed_new(UCL_OBJECT);
	copy = wstrdup(w, res.out);
	for (it = copy; (line = strsep(&it, "\n")) != NULL; ) {
		if ((colon = strstr(line, ": ")) == NULL)
			continue;
		*colon = '\0';
		if (rc_name_ok(line))
			kput(vars, line, ucl_object_fromstring(colon + 2));
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	routes = ucl_object_typed_new(UCL_ARRAY);
	defs = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < nitems(pfxs); i++) {
		const char	*fam = i == 0 ? "inet" : "inet6";
		const char	*list = i == 0 ? "static_routes" :
				    "ipv6_static_routes";
		ucl_object_iter_t it2 = NULL;

		/* Listed, in their order. */
		v = ucl_object_lookup(vars, list);
		copy = wstrdup(w, v != NULL ? ucl_object_tostring(v) : "");
		for (it = copy; (name = strsep(&it, " \t")) != NULL; ) {
			if (*name == '\0' || !rc_name_ok(name))
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			kput(o, "name", ucl_object_fromstring(name));
			kput(o, "family", ucl_object_fromstring(fam));
			kput(o, "list", ucl_object_fromstring(list));
			kput(o, "variable", ucl_object_fromstring(wfmt(w,
			    "%sroute_%s", pfxs[i], name)));
			kput(o, "listed", ucl_object_frombool(true));
			v = ucl_object_lookup(vars, wfmt(w, "%sroute_%s",
			    pfxs[i], name));
			if (v == NULL)
				kput(o, "missing", ucl_object_frombool(true));
			else {
				val = ucl_object_tostring(v);
				kput(o, "value", ucl_object_fromstring(val));
				if (kept_parse(w, name, val, &k)) {
					kput(o, "destination",
					    ucl_object_fromstring(k.dest));
					if (k.gw != NULL)
						kput(o, "gateway",
						    ucl_object_fromstring(k.gw));
					kput(o, "kind",
					    ucl_object_fromstring(k.kind));
					kput(o, "fib", ucl_object_fromint(
					    k.fib));
				}
			}
			ucl_array_append(routes, o);
		}
		/* Variables of routes the list does not name. */
		plen = strlen(wfmt(w, "%sroute_", pfxs[i]));
		while ((v = ucl_object_iterate(vars, &it2, true)) != NULL) {
			const char *key = ucl_object_key(v);

			if (strncmp(key, wfmt(w, "%sroute_", pfxs[i]),
			    plen) != 0)
				continue;
			name = wstrdup(w, key + plen);
			v = ucl_object_lookup(vars, list);
			if (v != NULL && listed_in(w, ucl_object_tostring(v), name))
				continue;
			v = ucl_object_lookup(vars, key);
			o = ucl_object_typed_new(UCL_OBJECT);
			kput(o, "name", ucl_object_fromstring(name));
			kput(o, "family", ucl_object_fromstring(fam));
			kput(o, "list", ucl_object_fromstring(list));
			kput(o, "variable", ucl_object_fromstring(key));
			kput(o, "listed", ucl_object_frombool(false));
			val = ucl_object_tostring(v);
			kput(o, "value", ucl_object_fromstring(val));
			if (kept_parse(w, name, val, &k)) {
				kput(o, "destination",
				    ucl_object_fromstring(k.dest));
				if (k.gw != NULL)
					kput(o, "gateway",
					    ucl_object_fromstring(k.gw));
				kput(o, "kind", ucl_object_fromstring(k.kind));
				kput(o, "fib", ucl_object_fromint(k.fib));
			}
			ucl_array_append(routes, o);
		}
		/* defaultrouter, and defaultrouter_fib<N> of the others. */
		it2 = NULL;
		while ((v = ucl_object_iterate(vars, &it2, true)) != NULL) {
			const char *key = ucl_object_key(v);
			const char *base = wfmt(w, "%sdefaultrouter", pfxs[i]);

			if (strncmp(key, base, strlen(base)) != 0)
				continue;
			rest = key + strlen(base);
			if (*rest == '\0')
				fib = 0;
			else if (strncmp(rest, "_fib", 4) == 0) {
				fib = (uint32_t)strtonum(rest + 4, 0, 65535, &e);
				if (e != NULL)
					continue;
			} else
				continue;
			val = ucl_object_tostring(v);
			if (val == NULL || *val == '\0' || strcasecmp(val,
			    "NO") == 0)
				continue;
			o = ucl_object_typed_new(UCL_OBJECT);
			kput(o, "variable", ucl_object_fromstring(key));
			kput(o, "family", ucl_object_fromstring(fam));
			kput(o, "fib", ucl_object_fromint(fib));
			kput(o, "gateway", ucl_object_fromstring(val));
			ucl_array_append(defs, o);
		}
	}
	ucl_object_unref(vars);
	kput(top, "routes", routes);
	kput(top, "defaults", defs);
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL || strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = "rc.conf keeps more routes than a reply carries";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}
