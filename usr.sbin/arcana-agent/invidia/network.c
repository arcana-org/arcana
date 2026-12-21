/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The host's network tables, as netstat(1) and sockstat(1) print them
 * with --libxo json.  One address family is the program's own output;
 * both families are two runs, one per family (netstat -o needs one),
 * with the second's entries appended to the first's array.
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>

#include "agent.h"

static int	run_kind(struct work *, uint8_t, uint8_t, uint32_t,
		    struct execres *);
static ucl_object_t *parse(const char *, size_t);
static const char *array_path(uint8_t);
static int	routes_scan(struct work *, uint8_t, const char *, uint32_t,
		    uint32_t, struct net_rsp *);

/* The program for kind, for one family (never ARC_NET_FAMILY_ALL). */
static int
run_kind(struct work *w, uint8_t kind, uint8_t family, uint32_t fib,
    struct execres *res)
{
	char	*argv[11];
	int	 i;

	i = 0;
	{
		argv[i++] = (char *)(uintptr_t)opts.netstat_bin;
		argv[i++] = (char *)(uintptr_t)"--libxo";
		argv[i++] = (char *)(uintptr_t)"json";
		argv[i++] = (char *)(uintptr_t)(kind == ARC_NET_KIND_NEXTHOPS ?
		    "-onW" : kind == ARC_NET_KIND_NHGROUPS ? "-OnW" : "-nW");
		argv[i++] = (char *)(uintptr_t)"-f";
		argv[i++] = (char *)(uintptr_t)(family == ARC_NET_FAMILY_INET ?
		    "inet" : "inet6");
		if (fib != 0 && kind != ARC_NET_KIND_CONNECTIONS) {
			argv[i++] = (char *)(uintptr_t)"-F";
			argv[i++] = wfmt(w, "%u", fib);
		}
	}
	argv[i] = NULL;
	/* The whole table, not the 256 KB a trace step keeps. */
	return (run_exec_max(w, argv, res, ARC_MAX_JSON));
}

static ucl_object_t *
parse(const char *s, size_t len)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;

	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	o = NULL;
	if (ucl_parser_add_chunk(p, (const unsigned char *)s, len))
		o = ucl_parser_get_object(p);
	ucl_parser_free(p);
	return (o);
}

/* Where the entries of each kind live, to join two families' output. */
static const char *
array_path(uint8_t kind)
{

	switch (kind) {
	case ARC_NET_KIND_NHGROUPS:
		return ("statistics.route-nhgrp-information.nhgrp-table."
		    "rt-family");
	case ARC_NET_KIND_NEXTHOPS:
		return ("statistics.route-nhop-information.nhop-table."
		    "rt-family");
	case ARC_NET_KIND_CONNECTIONS:
		return ("statistics.socket");
	default:
		return ("sockstat.socket");
	}
}

/*
 * The routing tables, read by the helper through netlink(4), a route
 * a line as a JSON object (nlroute.c).  Nothing of a table is kept but
 * the rows wanted, up to ROUTES_MAX of them, so one of any size is
 * read; the reply says how many routes the table has and whether more
 * were wanted than are sent.  Its shape is that of netstat(1)'s libxo
 * document, the tables of two families in one array.
 */
#define	ROUTES_MAX	2000

struct scan {
	FILE		*out;
	size_t		 max;		/* rows kept at most */
	uint64_t	 skip;		/* of those wanted, left out first */
	uint64_t	 total;
	size_t		 kept;
	bool		 six;		/* the family being read */
	bool		 open;		/* its array is */
	bool		 some;		/* and has a row */
	bool		 truncated;
};

static void
scan_family(struct scan *sc)
{

	if (sc->open)
		fputs("]},", sc->out);
	fprintf(sc->out, "{\"address-family\":\"%s\",\"rt-entry\":[", sc->six ?
	    "Internet6" : "Internet");
	sc->open = true;
	sc->some = false;
}

static void
scan_line(const char *line, void *arg)
{
	struct scan	*sc;

	sc = arg;
	if (strncmp(line, "#total ", 7) == 0) {
		sc->total = strtoull(line + 7, NULL, 10);
		return;
	}
	if (strcmp(line, "#family 6") == 0) {
		sc->six = true;
		scan_family(sc);
		return;
	}
	if (line[0] != '{')
		return;
	/* Read on from where a reply before this one ended. */
	if (sc->skip > 0) {
		sc->skip--;
		return;
	}
	if (sc->kept == sc->max) {
		sc->truncated = true;
		return;
	}
	if (!sc->open)
		scan_family(sc);
	fprintf(sc->out, "%s%s", sc->some ? "," : "", line);
	sc->some = true;
	sc->kept++;
}

static int
routes_scan(struct work *w, uint8_t family, const char *filter, uint32_t fib,
    uint32_t offset, struct net_rsp *rsp)
{
	struct scan	 sc;
	char		*json;
	size_t		 len;
	int		 rc;

	memset(&sc, 0, sizeof(sc));
	sc.max = ROUTES_MAX;
	sc.skip = offset;
	sc.six = family == ARC_NET_FAMILY_INET6;
	json = NULL;
	if ((sc.out = open_memstream(&json, &len)) == NULL) {
		rsp->error = "cannot build the reply";
		return (0);
	}
	fputs("{\"statistics\":{\"route-information\":{\"route-table\":{"
	    "\"rt-family\":[", sc.out);
	rc = helper_route_lines(w, family, fib, filter, scan_line, &sc);
	if (!sc.open)
		scan_family(&sc);
	fputs("]}]}}}}", sc.out);
	if (fclose(sc.out) != 0 || json == NULL || rc != 0) {
		free(json);
		rsp->error = "the kernel did not list its routes";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->has_total = true;
	rsp->total = sc.total;
	rsp->truncated = sc.truncated;
	rsp->ok = true;
	return (0);
}

/* A row of the connections, sockets or neighbours, into the array. */
struct pscan {
	FILE		*out;
	bool		 some;
	uintmax_t	 total;
};

static void
pcb_line(const char *line, void *arg)
{
	struct pscan	*ps = arg;

	if (strncmp(line, "#total ", 7) == 0)
		ps->total = strtoumax(line + 7, NULL, 10);
	if (line[0] != '{')
		return;
	fprintf(ps->out, "%s%s", ps->some ? "," : "", line);
	ps->some = true;
}

/*
 * The connections or the sockets, read from the kernel (pcb.c), in the
 * shape netstat and sockstat give them with --libxo json; or the
 * neighbours, through netlink (nlroute.c), with their total.
 */
static int
pcb_scan(struct work *w, uint8_t kind, uint8_t family, const char *filter,
    struct net_rsp *rsp)
{
	struct pscan	 ps;
	const char	*words[2];
	char		*json;
	size_t		 len;
	int		 rc;

	json = NULL;
	memset(&ps, 0, sizeof(ps));
	if ((ps.out = open_memstream(&json, &len)) == NULL) {
		rsp->error = "cannot build the reply";
		return (0);
	}
	fputs(kind == ARC_NET_KIND_SOCKETS ? "{\"sockstat\":{\"socket\":[" :
	    kind == ARC_NET_KIND_NEIGHBOURS ? "{\"neighbours\":[" :
	    "{\"statistics\":{\"socket\":[", ps.out);
	words[0] = family == ARC_NET_FAMILY_INET ? "4" : family ==
	    ARC_NET_FAMILY_INET6 ? "6" : "0";
	words[1] = filter != NULL && filter[0] != '\0' ? filter : "-";
	if (kind == ARC_NET_KIND_NEIGHBOURS) {
		rc = helper_lines(w, "route-neighs", 2, words, pcb_line, &ps);
		fprintf(ps.out, "],\"total\":%ju}", ps.total);
	} else {
		rc = helper_lines(w, kind == ARC_NET_KIND_SOCKETS ?
		    "pcb-socks" : "pcb-conns", 1, words, pcb_line, &ps);
		fputs("]}}", ps.out);
	}
	if (fclose(ps.out) != 0 || json == NULL || rc != 0) {
		free(json);
		rsp->error = "the kernel did not list them";
		return (0);
	}
	if (strlen(json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = wfmt(w, "more than the %d bytes a reply carries: "
		    "they come in parts", ARC_MAX_JSON);
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/*
 * IGMP's and MLD's state, as ifmcstat(8) prints it: an interface's name
 * at the start of a line; under it, tab-indented, its "inet" and
 * "inet6" addresses, an "igmpv3 rv 2 qi 125 qri 100 uri 3" or "mldv2
 * flags=2<USEALLOW> rv 2 qi 125 qri 10000 uri 3" line of the version it
 * speaks, and each "group 224.0.0.1 mode exclude" with, deeper, its
 * "mcast-macaddr" and its "source"s.  And the kernel's settings of
 * both, by sysctl(8): the jail's own in a vnet jail.
 */
static const char *const mcast_settings[] = {
	"net.inet.igmp.default_version", "net.inet.igmp.v1enable",
	"net.inet.igmp.v2enable", "net.inet.igmp.legacysupp",
	"net.inet.igmp.sendlocal", "net.inet.igmp.sendra",
	"net.inet6.mld.v1enable", "net.inet6.mld.v2enable",
	"net.inet6.mld.use_allow",
};

/* "igmpv3 rv 2 qi 125 qri 100 uri 3" (or mldv2 with flags) into o. */
static void
mcast_proto(ucl_object_t *o, const char *line, int skip)
{
	char	*copy, *it, *word, *key;
	char	 buf[256];

	snprintf(buf, sizeof(buf), "%s", line);
	copy = buf;
	ucl_object_insert_key(o, ucl_object_fromint(atoi(line + skip)),
	    "version", 0, false);
	key = NULL;
	for (it = copy; (word = strsep(&it, " \t")) != NULL; ) {
		if (word[0] == '\0')
			continue;
		if (strncmp(word, "flags=", 6) == 0) {
			char	*lt = strchr(word, '<'), *gt;

			if (lt != NULL && (gt = strchr(lt, '>')) != NULL) {
				*gt = '\0';
				ucl_object_insert_key(o, ucl_object_fromstring(
				    lt + 1), "flags", 0, true);
			}
			continue;
		}
		if (key != NULL) {
			ucl_object_insert_key(o, ucl_object_fromint(atoi(word)),
			    key, 0, true);
			key = NULL;
		} else if (strcmp(word, "rv") == 0 || strcmp(word, "qi") == 0 ||
		    strcmp(word, "qri") == 0 || strcmp(word, "uri") == 0)
			key = word;
	}
}

static int
do_multicast(struct work *w, struct net_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *ifs, *ifo, *groups, *g, *settings;
	unsigned char	*json;
	char		*argv[3], *copy, *it, *line, *p, *q;
	const char	*family;
	size_t		 i, n;

	rsp->has_ok = true;
	rsp->ok = false;
	argv[0] = (char *)(uintptr_t)opts.ifmcstat_bin;
	argv[1] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		rsp->error = wtext(w, exec_error(w, &res, "ifmcstat"));
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	ifs = ucl_object_typed_new(UCL_ARRAY);
	ifo = groups = g = NULL;
	family = "inet";
	copy = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	for (it = copy; (line = strsep(&it, "\n")) != NULL; ) {
		if (line[0] == '\0')
			continue;
		if (line[0] != '\t') {
			/* "vtnet0:": an interface. */
			if ((p = strchr(line, ':')) == NULL)
				continue;
			*p = '\0';
			ifo = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(ifo, ucl_object_fromstring(line),
			    "name", 0, true);
			groups = ucl_object_typed_new(UCL_ARRAY);
			ucl_object_insert_key(ifo, groups, "groups", 0, false);
			ucl_array_append(ifs, ifo);
			g = NULL;
			continue;
		}
		if (ifo == NULL)
			continue;
		p = line + strspn(line, "\t");
		if (strncmp(p, "inet6 ", 6) == 0)
			family = "inet6";
		else if (strncmp(p, "inet ", 5) == 0)
			family = "inet";
		else if (strncmp(p, "igmpv", 5) == 0) {
			ucl_object_t	*o = ucl_object_typed_new(UCL_OBJECT);

			mcast_proto(o, p, 5);
			ucl_object_replace_key(ifo, o, "igmp", 0, true);
		} else if (strncmp(p, "mldv", 4) == 0) {
			ucl_object_t	*o = ucl_object_typed_new(UCL_OBJECT);

			mcast_proto(o, p, 4);
			ucl_object_replace_key(ifo, o, "mld", 0, true);
		} else if (strncmp(p, "group ", 6) == 0) {
			/* "group ff02::1%vtnet0 scopeid 0x1 mode exclude" */
			g = ucl_object_typed_new(UCL_OBJECT);
			q = p + 6;
			n = strcspn(q, " %");
			ucl_object_insert_key(g, ucl_object_fromstring(family),
			    "family", 0, false);
			ucl_object_insert_key(g, ucl_object_fromlstring(q, n),
			    "group", 0, true);
			if ((q = strstr(p, " mode ")) != NULL)
				ucl_object_insert_key(g, ucl_object_fromstring(q +
				    6), "mode", 0, true);
			ucl_object_insert_key(g, ucl_object_typed_new(UCL_ARRAY),
			    "sources", 0, false);
			ucl_array_append(groups, g);
		} else if (g != NULL && strncmp(p, "mcast-macaddr ", 14) == 0)
			ucl_object_replace_key(g, ucl_object_fromstring(p + 14),
			    "lladdr", 0, true);
		else if (g != NULL && strncmp(p, "source ", 7) == 0) {
			q = p + 7;
			n = strcspn(q, " %");
			ucl_array_append((ucl_object_t *)(uintptr_t)
			    ucl_object_lookup(g, "sources"),
			    ucl_object_fromlstring(q, n));
		}
	}
	ucl_object_insert_key(top, ifs, "interfaces", 0, false);
	/* The kernel's settings, as its own sysctl(8) says them there. */
	settings = ucl_object_typed_new(UCL_ARRAY);
	{
		char	*sv[nitems(mcast_settings) + 3];

		sv[0] = (char *)(uintptr_t)opts.sysctl_bin;
		sv[1] = (char *)(uintptr_t)"-e";
		for (i = 0; i < nitems(mcast_settings); i++)
			sv[i + 2] = (char *)(uintptr_t)mcast_settings[i];
		sv[i + 2] = NULL;
		if (run_exec(w, sv, &res) == 0 && res.out != NULL) {
			copy = wstrndup(w, res.out, res.outlen);
			for (it = copy; (line = strsep(&it, "\n")) != NULL; ) {
				ucl_object_t	*s;

				if ((p = strchr(line, '=')) == NULL)
					continue;
				*p = '\0';
				s = ucl_object_typed_new(UCL_OBJECT);
				ucl_object_insert_key(s, ucl_object_fromstring(
				    line), "name", 0, true);
				ucl_object_insert_key(s, ucl_object_fromstring(
				    p + 1), "value", 0, true);
				ucl_array_append(settings, s);
			}
		}
	}
	ucl_object_insert_key(top, settings, "settings", 0, false);
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL || strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = "more multicast state than a reply carries";
		return (0);
	}
	rsp->json = wstrdup(w, (char *)json);
	free(json);
	rsp->ok = true;
	return (0);
}

int
do_network(struct work *w, uint8_t kind, uint8_t family, const char *filter,
    uint32_t fib, uint32_t offset, struct net_rsp *rsp)
{
	struct execres		 res, res6;
	ucl_object_t		*o, *o6, *dst, *e;
	const ucl_object_t	*src;
	ucl_object_iter_t	 it;
	unsigned char		*json;
	bool			 ok4, ok6;

	/* The interfaces are read here, not printed by a program. */
	if (kind == ARC_NET_KIND_INTERFACES)
		return (do_interfaces(w, family, rsp));
	if (kind == ARC_NET_KIND_NETGRAPH)
		return (do_netgraph(w, rsp));
	if (kind == ARC_NET_KIND_WIREGUARD)
		return (do_wireguard(w, rsp));
	if (kind == ARC_NET_KIND_BIRD)
		return (do_bird(w, rsp));
	if (kind == ARC_NET_KIND_IPSEC)
		return (do_ipsec(w, rsp));
	if (kind == ARC_NET_KIND_MULTICAST)
		return (do_multicast(w, rsp));
	if (kind == ARC_NET_KIND_BIRD_ROUTES)
		return (do_bird_routes(w, filter, rsp));
	if (kind == ARC_NET_KIND_BIRD_OSPF)
		return (do_bird_ospf(w, filter, rsp));
	if (kind == ARC_NET_KIND_KEPT_ROUTES)
		return (do_kept_routes(w, rsp));
	if (kind == ARC_NET_KIND_BRIDGES || kind == ARC_NET_KIND_GENEVE)
		return (do_l2(w, kind == ARC_NET_KIND_GENEVE, rsp));
	if (kind == ARC_NET_KIND_IPFW)
		return (do_ipfw(w, rsp));
	rsp->has_ok = true;
	rsp->ok = false;
	if (kind == ARC_NET_KIND_ROUTES)
		return (routes_scan(w, family, filter, fib, offset, rsp));
	if (kind == ARC_NET_KIND_CONNECTIONS || kind == ARC_NET_KIND_SOCKETS ||
	    kind == ARC_NET_KIND_NEIGHBOURS)
		return (pcb_scan(w, kind, family, filter, rsp));
	if (family != ARC_NET_FAMILY_ALL) {
		if (run_kind(w, kind, family, fib, &res) != 0) {
			rsp->error = wtext(w, exec_error(w, &res,
			    kind == ARC_NET_KIND_SOCKETS ? "sockstat" :
			    "netstat"));
			return (0);
		}
		if (res.truncated) {
			rsp->error = wfmt(w, "the table is larger than the %d "
			    "bytes a reply carries; narrow it to one family or "
			    "ask the host directly", ARC_MAX_JSON);
			return (0);
		}
		rsp->json = wtext(w, res.out);
		rsp->ok = true;
		return (0);
	}

	/* Both families: a run each; a family the kernel lacks is skipped. */
	ok4 = run_kind(w, kind, ARC_NET_FAMILY_INET, fib, &res) == 0;
	ok6 = run_kind(w, kind, ARC_NET_FAMILY_INET6, fib, &res6) == 0;
	if (!ok4 && !ok6) {
		rsp->error = wtext(w, exec_error(w, &res,
		    kind == ARC_NET_KIND_SOCKETS ? "sockstat" : "netstat"));
		return (0);
	}
	if ((ok4 && res.truncated) || (ok6 && res6.truncated)) {
		rsp->error = wfmt(w, "the table is larger than the %d bytes a "
		    "reply carries; ask for one family", ARC_MAX_JSON);
		return (0);
	}
	o = ok4 ? parse(res.out, res.outlen) : NULL;
	o6 = ok6 ? parse(res6.out, res6.outlen) : NULL;
	if (o == NULL && o6 == NULL) {
		rsp->error = "the program's output is not JSON";
		return (0);
	}
	if (o != NULL && o6 != NULL) {
		dst = (ucl_object_t *)(uintptr_t)ucl_object_lookup_path(o,
		    array_path(kind));
		src = ucl_object_lookup_path(o6, array_path(kind));
		it = NULL;
		while (dst != NULL && ucl_object_type(dst) == UCL_ARRAY &&
		    (e = (ucl_object_t *)(uintptr_t)ucl_object_iterate(src, &it,
		    true)) != NULL)
			ucl_array_append(dst, ucl_object_ref(e));
		if (dst == NULL) {
			/* Nothing on the inet side: take the inet6 document. */
			ucl_object_unref(o);
			o = o6;
			o6 = NULL;
		}
	} else if (o == NULL) {
		o = o6;
		o6 = NULL;
	}
	if (o6 != NULL)
		ucl_object_unref(o6);
	json = ucl_object_emit(o, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(o);
	if (json == NULL) {
		rsp->error = "cannot build the reply";
		return (0);
	}
	if (strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = wfmt(w, "the tables are larger than the %d bytes "
		    "a reply carries", ARC_MAX_JSON);
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/* A lookup prints one route, or no line if there is no route. */
struct best_route {
	ucl_object_t	*obj;
	bool		 invalid;
};

static void
best_line(const char *line, void *arg)
{
	struct best_route	*best;

	best = arg;
	if (best->invalid)
		return;
	if (best->obj != NULL || line[0] != '{') {
		best->invalid = true;
		return;
	}
	best->obj = parse(line, strlen(line));
	best->invalid = best->obj == NULL ||
	    ucl_object_lookup(best->obj, "interface") == NULL;
}

/* The covering routes end with the helper's total for the table. */
struct cands {
	ucl_object_t	*arr;
	size_t		 max;
	bool		 complete, invalid;
};

static void
cand_line(const char *line, void *arg)
{
	struct cands	*c;
	ucl_object_t	*o;
	const char	*n;

	c = arg;
	if (!c->complete && strncmp(line, "#total ", 7) == 0) {
		n = line + 7;
		c->complete = *n != '\0' &&
		    n[strspn(n, "0123456789")] == '\0';
		if (!c->complete)
			c->invalid = true;
		return;
	}
	if (c->complete || line[0] != '{') {
		c->invalid = true;
		return;
	}
	if (ucl_array_size(c->arr) >= c->max)
		return;
	o = parse(line, strlen(line));
	if (o != NULL && ucl_object_lookup(o, "destination") != NULL)
		ucl_array_append(c->arr, o);
	else {
		if (o != NULL)
			ucl_object_unref(o);
		c->invalid = true;
	}
}

/*
 * The route to an address: what the kernel says it would use, and
 * every route of the table the address is in, the most
 * specific first being the same and the rest what would be used in
 * its place.
 */
#define	CANDIDATES_MAX	64

int
do_route_lookup(struct work *w, const char *address, uint32_t fib,
    struct json_rsp *rsp)
{
	struct best_route	 best = { 0 };
	struct cands		 cands = { 0 };
	ucl_object_t		*top;
	unsigned char		*json;
	const char		*words[4];
	uint8_t			 raw[16];
	int			 af;

	rsp->has_ok = true;
	rsp->ok = false;
	if (inet_pton(AF_INET, address, raw) == 1)
		af = AF_INET;
	else if (inet_pton(AF_INET6, address, raw) == 1)
		af = AF_INET6;
	else {
		rsp->error = wfmt(w, "%s is not an IPv4 or IPv6 address",
		    address);
		return (0);
	}
	/* No route is an answer too: nothing is said, and best stays out. */
	words[0] = address;
	words[1] = wfmt(w, "%u", fib);
	if (helper_lines(w, "route-get", 2, words, best_line, &best) != 0 ||
	    best.invalid) {
		if (best.obj != NULL)
			ucl_object_unref(best.obj);
		rsp->error = wfmt(w, "cannot look up the route in FIB %u", fib);
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_fromstring(address), "address", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromstring(af == AF_INET ?
	    "inet" : "inet6"), "family", 0, false);
	ucl_object_insert_key(top, ucl_object_fromint(fib), "fib", 0, false);
	if (best.obj != NULL)
		ucl_object_insert_key(top, best.obj, "best", 0, false);
	cands.arr = ucl_object_typed_new(UCL_ARRAY);
	cands.max = CANDIDATES_MAX;
	words[0] = "0";
	words[1] = wfmt(w, "%u", fib);
	words[2] = "-";
	words[3] = address;
	ucl_object_insert_key(top, cands.arr, "candidates", 0, false);
	if (helper_lines(w, "routes", 4, words, cand_line, &cands) != 0 ||
	    !cands.complete || cands.invalid) {
		ucl_object_unref(top);
		rsp->error = wfmt(w, "cannot list covering routes in FIB %u",
		    fib);
		return (0);
	}

	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL) {
		rsp->error = "cannot build the reply";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}


/*
 * One round of traceroute(8) to an address: a probe a hop, numeric, a
 * second's wait.  " 3  10.0.0.1  0.312 ms !H" or " 4  *", a line a hop;
 * the first, "traceroute to …", goes to standard error.
 */
int
do_traceroute(struct work *w, const char *address,
    struct json_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *hops, *h;
	unsigned char	*json;
	char		*argv[10], *text, *line, *p, *tok, *last;
	uint8_t		 raw[16];
	int		 af, ttl;

	rsp->has_ok = true;
	rsp->ok = false;
	if (inet_pton(AF_INET, address, raw) == 1)
		af = AF_INET;
	else if (inet_pton(AF_INET6, address, raw) == 1)
		af = AF_INET6;
	else {
		rsp->error = wfmt(w, "%s is not an IPv4 or IPv6 address",
		    address);
		return (0);
	}
	argv[0] = af == AF_INET ? (char *)(uintptr_t)opts.traceroute_bin :
	    wfmt(w, "%s6", opts.traceroute_bin);
	argv[1] = (char *)(uintptr_t)"-n";
	argv[2] = (char *)(uintptr_t)"-q";
	argv[3] = (char *)(uintptr_t)"1";
	argv[4] = (char *)(uintptr_t)"-w";
	argv[5] = (char *)(uintptr_t)"1";
	argv[6] = (char *)(uintptr_t)"-m";
	argv[7] = (char *)(uintptr_t)"30";
	argv[8] = (char *)(uintptr_t)address;
	argv[9] = NULL;
	if (run_exec(w, argv, &res) != 0 && res.outlen == 0) {
		rsp->error = wtext(w, exec_error(w, &res, "traceroute"));
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_fromstring(address), "address", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromstring(af == AF_INET ?
	    "inet" : "inet6"), "family", 0, false);
	hops = ucl_object_typed_new(UCL_ARRAY);
	text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	last = NULL;
	p = text;
	while ((line = strsep(&p, "\n")) != NULL) {
		if ((tok = strsep(&line, " \t")) != NULL && tok[0] == '\0')
			while (line != NULL && (tok = strsep(&line, " \t")) !=
			    NULL && tok[0] == '\0')
				;
		if (tok == NULL || (ttl = atoi(tok)) <= 0)
			continue;
		h = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(h, ucl_object_fromint(ttl), "ttl", 0,
		    false);
		while (line != NULL && (tok = strsep(&line, " \t")) != NULL) {
			if (tok[0] == '\0' || strcmp(tok, "ms") == 0)
				continue;
			if (strcmp(tok, "*") == 0) {
				if (ucl_object_lookup(h, "lost") == NULL)
					ucl_object_insert_key(h,
					    ucl_object_frombool(true), "lost", 0,
					    true);
			}
			else if (tok[0] == '!')
				ucl_object_insert_key(h, ucl_object_fromstring(
				    tok), "note", 0, true);
			else if (inet_pton(af, tok, raw) == 1) {
				if (ucl_object_lookup(h, "address") == NULL)
					ucl_object_insert_key(h,
					    ucl_object_fromstring(tok), "address",
					    0, true);
				last = tok;
			} else if (isdigit((unsigned char)tok[0]) &&
			    ucl_object_lookup(h, "rtt") == NULL)
				ucl_object_insert_key(h, ucl_object_fromdouble(
				    strtod(tok, NULL)), "rtt", 0, true);
		}
		if (ucl_object_lookup(h, "address") == NULL &&
		    ucl_object_lookup(h, "lost") == NULL)
			ucl_object_insert_key(h, ucl_object_frombool(true),
			    "lost", 0, true);
		ucl_array_append(hops, h);
	}
	ucl_object_insert_key(top, hops, "hops", 0, false);
	ucl_object_insert_key(top, ucl_object_frombool(last != NULL &&
	    strcmp(last, address) == 0), "reached", 0, false);
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/* key=value's value in a word of ping's ("icmp_seq=3"), or NULL. */
static const char *
ping_word(const char *line, const char *key)
{
	const char	*p;
	size_t		 n;

	n = strlen(key);
	for (p = line; (p = strstr(p, key)) != NULL; p += n)
		if ((p == line || p[-1] == ' ' || p[-1] == ',') && p[n] == '=')
			return (p + n + 1);
	return (NULL);
}

/*
 * ping(8) of an address: count requests a second apart, size bytes of
 * data each, a second's wait for each reply; from source, in FIB fib
 * (setfib(1)) when has_fib, and from the jail w works in (its own ping
 * and setfib, by jexec).  "64 bytes from 10.0.0.1: icmp_seq=0 ttl=64
 * time=0.045 ms" a reply (IPv6's "16 bytes from ::1, icmp_seq=0 hlim=64
 * time=0.068 ms"); the statistics' two lines at the end.
 */
int
do_ping(struct work *w, const char *address, unsigned int count,
    unsigned int size, const char *source, bool has_fib, unsigned int fib,
    bool df, struct json_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *replies, *notes, *o;
	unsigned char	*json;
	const char	*ping, *setfib, *v, *e;
	char		*argv[22], *text, *line, *from;
	uint8_t		 raw[16];
	double		 a, b, c, d;
	unsigned int	 tx, rx;
	int		 af, n, status;

	rsp->has_ok = true;
	rsp->ok = false;
	if (inet_pton(AF_INET, address, raw) == 1)
		af = AF_INET;
	else if (inet_pton(AF_INET6, address, raw) == 1)
		af = AF_INET6;
	else {
		rsp->error = wfmt(w, "%s is not an IPv4 or IPv6 address",
		    address);
		return (0);
	}
	if (source != NULL && source[0] != '\0' && inet_pton(af, source,
	    raw) != 1) {
		rsp->error = wfmt(w, "the source %s is no %s address", source,
		    af == AF_INET ? "IPv4" : "IPv6");
		return (0);
	}
	if (count < 1 || count > 10 || size > 8972) {
		rsp->error = "1 to 10 requests, of 8972 bytes at most";
		return (0);
	}
	if ((ping = tool(w, "ping")) == NULL) {
		rsp->error = "the host has no ping";
		return (0);
	}
	n = 0;
	if (has_fib) {
		if ((setfib = tool(w, "setfib")) == NULL) {
			rsp->error = "the host has no setfib";
			return (0);
		}
		argv[n++] = (char *)(uintptr_t)setfib;
		argv[n++] = (char *)(uintptr_t)"-F";
		argv[n++] = wfmt(w, "%u", fib);
	}
	argv[n++] = (char *)(uintptr_t)ping;
	argv[n++] = (char *)(uintptr_t)(af == AF_INET ? "-4" : "-6");
	if (df) {
		argv[n++] = (char *)(uintptr_t)"-D";
		if (af == AF_INET6) {
			/* Request path MTU notifications and print them. */
			argv[n++] = (char *)(uintptr_t)"-u";
			argv[n++] = (char *)(uintptr_t)"-v";
		}
	}
	argv[n++] = (char *)(uintptr_t)"-n";
	argv[n++] = (char *)(uintptr_t)"-c";
	argv[n++] = wfmt(w, "%u", count);
	argv[n++] = (char *)(uintptr_t)"-s";
	argv[n++] = wfmt(w, "%u", size);
	argv[n++] = (char *)(uintptr_t)"-W";
	argv[n++] = (char *)(uintptr_t)"1000";
	if (source != NULL && source[0] != '\0') {
		argv[n++] = (char *)(uintptr_t)"-S";
		argv[n++] = (char *)(uintptr_t)source;
	}
	argv[n++] = (char *)(uintptr_t)address;
	argv[n] = NULL;
	/* A second a request, and some for the last reply. */
	exec_set_limit((int)count + 5);
	/* No reply is ping's exit status 2, and still its statistics. */
	status = run_read(w, scope_jexec(w, argv), &res);
	if (status != 0 && (status != 2 || res.outlen == 0)) {
		rsp->error = wtext(w, exec_error(w, &res, "ping"));
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_fromstring(address), "address", 0,
	    false);
	ucl_object_insert_key(top, ucl_object_fromstring(af == AF_INET ?
	    "ipv4" : "ipv6"), "family", 0, false);
	if (df)
		ucl_object_insert_key(top, ucl_object_frombool(true),
		    "dont_fragment", 0, false);
	replies = ucl_object_typed_new(UCL_ARRAY);
	notes = ucl_object_typed_new(UCL_ARRAY);
	text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	while ((line = strsep(&text, "\n")) != NULL) {
		if (line[0] == '\0' || strncmp(line, "PING", 4) == 0 ||
		    strncmp(line, "--- ", 4) == 0 || strncmp(line, "Request "
		    "timeout", 15) == 0)
			continue;
		if (sscanf(line, "%u packets transmitted, %u packets received",
		    &tx, &rx) == 2) {
			ucl_object_insert_key(top, ucl_object_fromint(tx),
			    "transmitted", 0, false);
			ucl_object_insert_key(top, ucl_object_fromint(rx),
			    "received", 0, false);
			if ((v = strstr(line, "% packet loss")) != NULL) {
				for (e = v; e > line && (isdigit((unsigned char)
				    e[-1]) || e[-1] == '.'); e--)
					;
				ucl_object_insert_key(top, ucl_object_fromdouble(
				    strtod(e, NULL)), "loss", 0, false);
			}
			continue;
		}
		if (strncmp(line, "round-trip ", 11) == 0 && (v = strchr(line,
		    '=')) != NULL && sscanf(v + 1, " %lf/%lf/%lf/%lf", &a, &b,
		    &c, &d) == 4) {
			ucl_object_insert_key(top, ucl_object_fromdouble(a),
			    "rtt_min", 0, false);
			ucl_object_insert_key(top, ucl_object_fromdouble(b),
			    "rtt_avg", 0, false);
			ucl_object_insert_key(top, ucl_object_fromdouble(c),
			    "rtt_max", 0, false);
			ucl_object_insert_key(top, ucl_object_fromdouble(d),
			    "rtt_stddev", 0, false);
			continue;
		}
		if ((v = ping_word(line, "icmp_seq")) != NULL && (from =
		    strstr(line, " bytes from ")) != NULL) {
			o = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(o, ucl_object_fromint(strtol(v,
			    NULL, 10)), "sequence", 0, false);
			ucl_object_insert_key(o, ucl_object_fromint(strtol(line,
			    NULL, 10)), "bytes", 0, false);
			/* "10.0.0.1: icmp_seq", "::1, icmp_seq": an IPv6
			 * address has colons of its own. */
			from += 12;
			n = (int)strcspn(from, ", ");
			if (af == AF_INET && n > 0 && from[n - 1] == ':')
				n--;
			ucl_object_insert_key(o, ucl_object_fromstring_common(
			    from, (size_t)n, 0), "from", 0, false);
			if ((v = ping_word(line, "ttl")) != NULL || (v =
			    ping_word(line, "hlim")) != NULL)
				ucl_object_insert_key(o, ucl_object_fromint(
				    strtol(v, NULL, 10)), "ttl", 0, false);
			if ((v = ping_word(line, "time")) != NULL)
				ucl_object_insert_key(o, ucl_object_fromdouble(
				    strtod(v, NULL)), "rtt", 0, false);
			ucl_array_append(replies, o);
			continue;
		}
		/*
		 * Verbose ping6 also prints unrelated ICMPv6 packets.
		 * Keep only the kernel notification ping checked against
		 * this destination, never a raw Packet Too Big report.
		 */
		if (df && af == AF_INET6 &&
		    strncmp(line, "new path MTU (", 14) != 0)
			continue;
		ucl_array_append(notes, ucl_object_fromstring(line));
	}
	/* What it said on its standard error: no route, a bad source. */
	if (res.errlen > 0) {
		text = wstrndup(w, res.err, res.errlen);
		while ((line = strsep(&text, "\n")) != NULL)
			if (line[0] != '\0')
				ucl_array_append(notes, ucl_object_fromstring(
				    line));
	}
	ucl_object_insert_key(top, replies, "reply", 0, false);
	ucl_object_insert_key(top, notes, "note", 0, false);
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

#define	RESOLV_CONF	"/etc/resolv.conf"
#define	UNBOUND_CONF	"/var/unbound/unbound.conf"
#define	UNBOUND_FWD	"/var/unbound/forward.conf"

/* A file of the host's (under --root's root), or a jail's own path,
 * which scope.c opens beneath the jail's root. */
static const char *
rooted(struct work *w, const char *path)
{

	if (w->jail != NULL || opts.root == NULL)
		return (path);
	return (wfmt(w, "%s%s", opts.root, path));
}

/* A line's words after its keyword, each into arr. */
static void
words_into(ucl_object_t *arr, char *rest)
{
	char	*t;

	while ((t = strsep(&rest, " \t")) != NULL)
		if (t[0] != '\0' && t[0] != '#' && t[0] != ';')
			ucl_array_append(arr, ucl_object_fromstring(t));
		else if (t[0] == '#' || t[0] == ';')
			break;
}

/*
 * The DNS resolvers configured where w works, the host or a jail's
 * files beneath its root: resolv.conf(5)'s nameservers, search list
 * (or domain) and options; and where it names a resolver on this
 * host's loopback, local-unbound(8)'s forwarders, as local-unbound-setup
 * writes them in forward.conf.  Only read.
 */
int
do_resolvers(struct work *w, struct json_rsp *rsp)
{
	ucl_object_t	*top, *ns, *search, *opt, *fwd, *notes;
	const ucl_object_t *x;
	ucl_object_iter_t it;
	unsigned char	*json;
	char		*text, *line, *kw, *v;
	size_t		 len;
	bool		 loop, tls;
	int		 step;

	rsp->has_ok = true;
	rsp->ok = false;
	top = ucl_object_typed_new(UCL_OBJECT);
	ns = ucl_object_typed_new(UCL_ARRAY);
	search = ucl_object_typed_new(UCL_ARRAY);
	opt = ucl_object_typed_new(UCL_ARRAY);
	fwd = ucl_object_typed_new(UCL_ARRAY);
	notes = ucl_object_typed_new(UCL_ARRAY);
	step = step_begin(w, STEP_FILE, "read", "%s%s%s", RESOLV_CONF,
	    w->jail != NULL ? " in " : "", w->jail != NULL ? w->jail : "");
	errno = 0;
	if ((text = scope_slurp(w, rooted(w, RESOLV_CONF), &len)) == NULL) {
		step_end(w, step, false, "%s", strerror(errno));
		ucl_array_append(notes, ucl_object_fromstring(wfmt(w, "%s: %s",
		    RESOLV_CONF, errno == ENOENT ? "not there: the resolver "
		    "asks 127.0.0.1" : strerror(errno))));
		text = wstrdup(w, "");
	} else
		step_end(w, step, true, NULL);
	while ((line = strsep(&text, "\n")) != NULL) {
		line += strspn(line, " \t");
		if ((kw = strsep(&line, " \t")) == NULL || kw[0] == '\0' ||
		    kw[0] == '#' || kw[0] == ';' || line == NULL)
			continue;
		if (strcmp(kw, "nameserver") == 0)
			words_into(ns, line);
		else if (strcmp(kw, "search") == 0 || strcmp(kw, "domain") ==
		    0) {
			/* The last of them is what the resolver takes. */
			ucl_object_unref(search);
			search = ucl_object_typed_new(UCL_ARRAY);
			words_into(search, line);
		} else if (strcmp(kw, "options") == 0)
			words_into(opt, line);
	}
	loop = false;
	it = NULL;
	while ((x = ucl_object_iterate(ns, &it, true)) != NULL)
		if (strcmp(ucl_object_tostring(x), "127.0.0.1") == 0 ||
		    strcmp(ucl_object_tostring(x), "::1") == 0)
			loop = true;
	/* None named: the resolver asks this host's own. */
	if (ucl_array_size(ns) == 0)
		loop = true;
	tls = false;
	if (loop && scope_access(w, rooted(w, UNBOUND_CONF), false)) {
		ucl_object_insert_key(top, ucl_object_frombool(true),
		    "local_unbound", 0, false);
		step = step_begin(w, STEP_FILE, "read", "%s", UNBOUND_FWD);
		errno = 0;
		if ((text = scope_slurp(w, rooted(w, UNBOUND_FWD), &len)) == NULL) {
			step_end(w, step, false, "%s", strerror(errno));
			ucl_array_append(notes, ucl_object_fromstring(wfmt(w,
			    "%s: %s", UNBOUND_FWD, errno == ENOENT ? "not "
			    "there: local-unbound asks the root servers itself" :
			    strerror(errno))));
			text = wstrdup(w, "");
		} else
			step_end(w, step, true, NULL);
		while ((line = strsep(&text, "\n")) != NULL) {
			line += strspn(line, " \t");
			if (strncmp(line, "forward-addr:", 13) == 0) {
				/* "192.0.2.53@853#dns.example": the # its TLS name. */
				v = line + 13 + strspn(line + 13, " \t");
				v[strcspn(v, " \t")] = '\0';
				if (v[0] != '\0')
					ucl_array_append(fwd,
					    ucl_object_fromstring(v));
			} else if (strncmp(line, "forward-tls-upstream:", 21) ==
			    0) {
				v = line + 21 + strspn(line + 21, " \t");
				v[strcspn(v, " \t#")] = '\0';
				tls = strcmp(v, "yes") == 0;
			}
		}
		ucl_object_insert_key(top, ucl_object_frombool(tls),
		    "forward_tls", 0, false);
	} else
		ucl_object_insert_key(top, ucl_object_frombool(false),
		    "local_unbound", 0, false);
	ucl_object_insert_key(top, ns, "nameserver", 0, false);
	ucl_object_insert_key(top, search, "search", 0, false);
	ucl_object_insert_key(top, opt, "option", 0, false);
	ucl_object_insert_key(top, fwd, "forwarder", 0, false);
	ucl_object_insert_key(top, notes, "note", 0, false);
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
