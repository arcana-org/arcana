/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <net/pfkeyv2.h>
#include <netinet/in.h>
#include <netipsec/ipsec.h>

#include <arpa/inet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_guard.h"

#define	GUARD_FIBS	64
#define	GUARD_SAS	4096
#define	GUARD_POLICIES	4096
#define	GUARD_ROUTES	32768
#define	GUARD_ROUTE_LINE	1024

struct guard_addr {
	unsigned char	 address[sizeof(struct in6_addr)];
	uint32_t	 scope;
	uint16_t	 port;
	sa_family_t	 family;
};

struct guard_sa {
	struct guard_addr src, dst;
	uint32_t	  spi, reqid, replay, flags;
	uint16_t	  sport, dport;
	uint8_t		  mode, state, ealg, aalg;
	bool		  natt;
};

struct guard_policy {
	struct guard_addr src, dst, tsrc, tdst;
	uint32_t	  id, priority;
	uint16_t	  type, reqid;
	uint8_t		  splen, dplen, proto, dir, scope, rproto, mode, level;
};

struct guard_route {
	const char	*line;
	int		 fib, family;
};

struct ipsec_guard {
	struct guard_sa	 in, out, *sas;
	struct guard_policy *policies;
	struct guard_route *routes;
	const char	*jail, *root;
	size_t		 nsas, npolicies, nroutes;
	unsigned	 reqid;
	int		 jid, fibs;
};

struct guard_read {
	struct ipsec_guard *snapshot;
	struct work	   *work;
	struct guard_addr   local, remote;
	size_t		    sas_cap, policies_cap, routes_cap;
	const char	   *error;
};

static bool
guard_scope(struct work *w)
{
	struct jinfo	 ji;

	if (w->oom)
		return (false);
	if (w->jail == NULL)
		return (w->jid == 0 && w->jroot == NULL);
	return (w->jail[0] != '\0' && w->jid > 0 && w->jroot != NULL &&
	    w->jroot[0] == '/' && jail_named(w, w->jail, &ji) >= 0 &&
	    ji.vnet && !ji.dying && ji.jid == w->jid && ji.path != NULL &&
	    strcmp(ji.path, w->jroot) == 0 && !w->oom);
}

static bool
guard_addr(struct guard_addr *addr, const struct sockaddr_storage *ss)
{
	const struct sockaddr_in	*sin;
	const struct sockaddr_in6	*sin6;

	addr->family = ss->ss_family;
	switch (ss->ss_family) {
	case AF_INET:
		sin = (const struct sockaddr_in *)(const void *)ss;
		if (ss->ss_len != sizeof(*sin))
			return (false);
		memcpy(addr->address, &sin->sin_addr, sizeof(sin->sin_addr));
		addr->port = sin->sin_port;
		return (true);
	case AF_INET6:
		sin6 = (const struct sockaddr_in6 *)(const void *)ss;
		if (ss->ss_len != sizeof(*sin6))
			return (false);
		memcpy(addr->address, &sin6->sin6_addr, sizeof(sin6->sin6_addr));
		addr->scope = sin6->sin6_scope_id;
		addr->port = sin6->sin6_port;
		return (true);
	default:
		return (false);
	}
}

static bool
guard_host(const struct guard_addr *a, const struct guard_addr *b)
{

	return (a->family == b->family && a->scope == b->scope &&
	    memcmp(a->address, b->address, sizeof(a->address)) == 0);
}

static bool
guard_endpoints(struct guard_read *r, const char *local, const char *remote)
{
	int	af;

	if (local == NULL || remote == NULL)
		return (local == NULL && remote == NULL);
	af = strchr(local, ':') == NULL ? AF_INET : AF_INET6;
	r->local.family = r->remote.family = af;
	return (inet_pton(af, local, r->local.address) == 1 &&
	    inet_pton(af, remote, r->remote.address) == 1 &&
	    !guard_host(&r->local, &r->remote));
}

/* The dump supplies ESP only. Keep the attributes which identify an SA. */
static void
guard_sa(const struct pfkey_sa *sa, void *arg)
{
	struct guard_read	*r = arg;
	struct ipsec_guard	*g = r->snapshot;
	struct guard_sa		 row, *target;

	if (r->error != NULL || r->work->oom)
		return;
	memset(&row, 0, sizeof(row));
	if (!guard_addr(&row.src, &sa->src) || !guard_addr(&row.dst, &sa->dst) ||
	    row.src.family != row.dst.family || sa->spi == 0 ||
	    sa->state > SADB_SASTATE_MAX || sa->mode > IPSEC_MODE_TUNNEL ||
	    (sa->natt ? (sa->sport == 0 || sa->dport == 0) :
	    (sa->sport != 0 || sa->dport != 0))) {
		r->error = "cannot verify complete ESP SA identities";
		return;
	}
	row.spi = sa->spi;
	row.reqid = sa->reqid;
	row.replay = sa->replay;
	row.flags = sa->flags;
	row.sport = sa->sport;
	row.dport = sa->dport;
	row.mode = sa->mode;
	row.state = sa->state;
	row.ealg = sa->ealg;
	row.aalg = sa->aalg;
	row.natt = sa->natt;
	if (sa->reqid != g->reqid) {
		if (g->nsas == GUARD_SAS) {
			r->error = "too many ESP SAs to verify";
			return;
		}
		g->sas = wgrow(r->work, g->sas, g->nsas, &r->sas_cap,
		    sizeof(*g->sas));
		memcpy(&g->sas[g->nsas++], &row, sizeof(row));
		return;
	}
	if (guard_host(&row.src, &r->remote) && guard_host(&row.dst, &r->local))
		target = &g->in;
	else if (guard_host(&row.src, &r->local) && guard_host(&row.dst,
	    &r->remote))
		target = &g->out;
	else
		target = NULL;
	if (target == NULL || target->spi != 0 || row.mode != IPSEC_MODE_TUNNEL ||
	    row.state != SADB_SASTATE_MATURE || row.ealg == SADB_EALG_NONE) {
		r->error = "unexpected ESP SA for the selected IPsec reqid";
		return;
	}
	memcpy(target, &row, sizeof(row));
}

static bool
guard_pair(const struct ipsec_guard *g)
{

	if (g->in.spi == 0 || g->out.spi == 0)
		return (g->in.spi == 0 && g->out.spi == 0);
	return (g->in.spi != g->out.spi && g->in.aalg == g->out.aalg &&
	    g->in.ealg == g->out.ealg && g->in.natt == g->out.natt &&
	    g->in.sport == g->out.dport && g->in.dport == g->out.sport);
}

/* The PF_KEY view exposes one request. Decline chains it cannot describe. */
static void
guard_policy(const struct pfkey_sp *sp, void *arg)
{
	struct guard_read	*r = arg;
	struct ipsec_guard	*g = r->snapshot;
	struct guard_policy	 row;
	unsigned		 bits;

	if (r->error != NULL || r->work->oom)
		return;
	memset(&row, 0, sizeof(row));
	if (sp->nreq < 0 || sp->nreq > 1 ||
	    (sp->type == IPSEC_POLICY_IPSEC) != (sp->nreq == 1) ||
	    sp->type > IPSEC_POLICY_BYPASS || sp->id == 0 ||
	    (sp->scope != IPSEC_POLICYSCOPE_GLOBAL &&
	    sp->scope != IPSEC_POLICYSCOPE_IFNET &&
	    sp->scope != IPSEC_POLICYSCOPE_PCB) ||
	    (sp->dir != IPSEC_DIR_INBOUND && sp->dir != IPSEC_DIR_OUTBOUND) ||
	    !guard_addr(&row.src, &sp->src) || !guard_addr(&row.dst, &sp->dst) ||
	    row.src.family != row.dst.family) {
		r->error = "cannot verify complete IPsec policy identities";
		return;
	}
	bits = row.src.family == AF_INET ? 32 : 128;
	if (sp->splen > bits || sp->dplen > bits || (sp->nreq == 1 &&
	    (sp->rproto == 0 || sp->level > IPSEC_LEVEL_UNIQUE ||
	    (sp->mode != IPSEC_MODE_TRANSPORT && sp->mode != IPSEC_MODE_TUNNEL))) ||
	    ((sp->mode == IPSEC_MODE_TUNNEL || sp->tsrc.ss_len != 0 ||
	    sp->tdst.ss_len != 0) &&
	    (!guard_addr(&row.tsrc, &sp->tsrc) ||
	    !guard_addr(&row.tdst, &sp->tdst) ||
	    row.tsrc.family != row.tdst.family))) {
		r->error = "cannot verify complete IPsec policy selectors";
		return;
	}
	if (sp->nreq == 1 && sp->scope == IPSEC_POLICYSCOPE_GLOBAL &&
	    sp->reqid == g->reqid) {
		r->error = "a global IPsec policy uses the selected reqid";
		return;
	}
	if (g->npolicies == GUARD_POLICIES) {
		r->error = "too many IPsec policies to verify";
		return;
	}
	row.id = sp->id;
	row.priority = sp->priority;
	row.type = sp->type;
	row.reqid = sp->reqid;
	row.splen = sp->splen;
	row.dplen = sp->dplen;
	row.proto = sp->proto;
	row.dir = sp->dir;
	row.scope = sp->scope;
	row.rproto = sp->rproto;
	row.mode = sp->mode;
	row.level = sp->level;
	g->policies = wgrow(r->work, g->policies, g->npolicies,
	    &r->policies_cap, sizeof(*g->policies));
	memcpy(&g->policies[g->npolicies++], &row, sizeof(row));
}

static int
sa_order(const void *av, const void *bv)
{
	const struct guard_sa	*a = av, *b = bv;

	if (a->spi != b->spi)
		return (a->spi < b->spi ? -1 : 1);
	if (a->dst.family != b->dst.family)
		return (a->dst.family - b->dst.family);
	if (a->dst.scope != b->dst.scope)
		return (a->dst.scope < b->dst.scope ? -1 : 1);
	return (memcmp(a->dst.address, b->dst.address, sizeof(a->dst.address)));
}

static int
policy_order(const void *av, const void *bv)
{
	const struct guard_policy	*a = av, *b = bv;

	return (a->id < b->id ? -1 : a->id != b->id);
}

static int
route_order(const void *av, const void *bv)
{
	const struct guard_route	*a = av, *b = bv;

	if (a->fib != b->fib)
		return (a->fib - b->fib);
	if (a->family != b->family)
		return (a->family - b->family);
	return (strcmp(a->line, b->line));
}

static bool
guard_identities(struct ipsec_guard *g)
{
	size_t	i;

	if (g->nsas > 1)
		qsort(g->sas, g->nsas, sizeof(*g->sas), sa_order);
	for (i = 0; i < g->nsas; i++) {
		if ((i > 0 && sa_order(&g->sas[i - 1], &g->sas[i]) == 0) ||
		    (g->in.spi != 0 && sa_order(&g->in, &g->sas[i]) == 0) ||
		    (g->out.spi != 0 && sa_order(&g->out, &g->sas[i]) == 0))
			return (false);
	}
	if (g->npolicies > 1)
		qsort(g->policies, g->npolicies, sizeof(*g->policies), policy_order);
	for (i = 1; i < g->npolicies; i++)
		if (policy_order(&g->policies[i - 1], &g->policies[i]) == 0)
			return (false);
	return (true);
}

static bool
route_uint(const ucl_object_t *o, const char *key, uint32_t *value)
{
	const ucl_object_t	*v;
	int64_t			 n;

	v = ucl_object_lookup(o, key);
	if (v == NULL || v->next != NULL || ucl_object_type(v) != UCL_INT)
		return (false);
	n = ucl_object_toint(v);
	if (n < 0 || n > UINT32_MAX)
		return (false);
	*value = (uint32_t)n;
	return (true);
}

static const char *
route_string(const ucl_object_t *o, const char *key)
{
	const ucl_object_t	*v;

	v = ucl_object_lookup(o, key);
	return (v != NULL && v->next == NULL && ucl_object_type(v) == UCL_STRING
	    ? ucl_object_tostring(v) : NULL);
}

static bool
route_address(const char *text, int family, uint32_t bits)
{
	unsigned char	 ip[sizeof(struct in6_addr)];
	char		 addr[INET6_ADDRSTRLEN + IF_NAMESIZE + 8], *slash, *zone;
	const char	*err;

	if (strcmp(text, "default") == 0)
		return (bits == 0);
	if (bits == 0 || strlcpy(addr, text, sizeof(addr)) >= sizeof(addr))
		return (false);
	slash = strchr(addr, '/');
	if (slash != NULL) {
		*slash++ = '\0';
		if (*slash == '\0' || slash[strspn(slash, "0123456789")] != '\0' ||
		    strtonum(slash, 1, 128, &err) != bits || err != NULL)
			return (false);
	} else if (bits != (family == AF_INET ? 32U : 128U))
		return (false);
	zone = strchr(addr, '%');
	if (zone != NULL) {
		if (family != AF_INET6 || zone[1] == '\0')
			return (false);
		*zone = '\0';
	}
	return (inet_pton(family, addr, ip) == 1);
}

struct route_table {
	char		destination[INET6_ADDRSTRLEN + IF_NAMESIZE + 8];
	size_t		total;
	uint32_t	paths, path, nhop;
	int		fib, family;
};

static bool
route_row(struct route_table *t, const ucl_object_t *o, char *line)
{
	const char	*dst, *expire, *err;
	char		 suffix[40], *field;
	uint32_t	 fib, bits, nhop, number, path, paths;

	dst = route_string(o, "destination");
	if (dst == NULL || !route_uint(o, "fib", &fib) ||
	    fib != (uint32_t)t->fib || !route_uint(o, "prefixlen", &bits) ||
	    bits > (t->family == AF_INET ? 32U : 128U) ||
	    !route_address(dst, t->family, bits) ||
	    !route_uint(o, "nhop", &nhop) || !route_uint(o, "metric", &number) ||
	    !route_uint(o, "weight", &number) ||
	    route_string(o, "interface-name") == NULL ||
	    route_string(o, "flags") == NULL ||
	    route_string(o, "gateway") == NULL ||
	    ucl_object_lookup(o, "path-details-missing") != NULL)
		return (false);
	path = paths = 1;
	if (ucl_object_lookup(o, "path") != NULL ||
	    ucl_object_lookup(o, "paths") != NULL) {
		if (!route_uint(o, "path", &path) ||
		    !route_uint(o, "paths", &paths) || paths < 2 ||
		    paths > GUARD_ROUTES || path == 0 || path > paths)
			return (false);
	}
	if (t->path < t->paths) {
		if (path != t->path + 1 || paths != t->paths || nhop != t->nhop ||
		    strcmp(dst, t->destination) != 0)
			return (false);
	} else {
		if (path != 1 || strlcpy(t->destination, dst,
		    sizeof(t->destination)) >= sizeof(t->destination))
			return (false);
		t->total++;
	}
	t->path = path;
	t->paths = paths;
	t->nhop = nhop;
	if (ucl_object_lookup(o, "expire-time") != NULL) {
		expire = route_string(o, "expire-time");
		field = strstr(line, ",\"expire-time\":");
		if (expire == NULL || *expire == '\0' ||
		    expire[strspn(expire, "0123456789")] != '\0' ||
		    strtonum(expire, 1, UINT32_MAX, &err) == 0 || err != NULL ||
		    field == NULL)
			return (false);
		snprintf(suffix, sizeof(suffix), ",\"expire-time\":\"%s\"}", expire);
		if (strcmp(field, suffix) != 0)
			return (false);
		field[0] = '}';
		field[1] = '\0';
	}
	return (true);
}

static bool
route_line(struct route_table *t, char *line)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	size_t			 len;
	bool			 ok;

	len = strlen(line);
	if (len < 2 || len > GUARD_ROUTE_LINE || line[0] != '{' ||
	    line[len - 1] != '}')
		return (false);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	if (p == NULL)
		return (false);
	o = ucl_parser_add_chunk(p, (const unsigned char *)line, len) ?
	    ucl_parser_get_object(p) : NULL;
	ok = o != NULL && ucl_object_type(o) == UCL_OBJECT &&
	    route_row(t, o, line);
	if (o != NULL)
		ucl_object_unref(o);
	ucl_parser_free(p);
	return (ok);
}

static bool
guard_routes(struct guard_read *r, int fib)
{
	struct ipsec_guard	*g = r->snapshot;
	struct work		*w = r->work;
	struct execres		 res;
	struct route_table	 t = { .fib = fib, .family = AF_INET };
	const char		*words[4], *err, *total;
	char			*text, *line, **argv;
	int64_t			 reported;

	words[0] = "0";
	words[1] = wfmt(w, "%d", fib);
	words[2] = words[3] = "-";
	argv = helper_argv(w, "routes", nitems(words), words);
	if (w->oom)
		return (false);
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_private(w, argv, &res) != 0 || res.truncated ||
	    res.timedout || res.cancelled || res.stalled != 0 ||
	    res.errlen != 0 || res.out == NULL || res.outlen == 0 ||
	    res.out[res.outlen - 1] != '\n' || strlen(res.out) != res.outlen)
		return (false);
	text = wstrdup(w, res.out);
	while (!w->oom && (line = strsep(&text, "\n")) != NULL) {
		if (strcmp(line, "#family 6") == 0) {
			if (t.family != AF_INET || t.path != t.paths)
				return (false);
			t.family = AF_INET6;
			continue;
		}
		if (strncmp(line, "#total ", 7) == 0) {
			total = line + 7;
			reported = strtonum(total, 0, GUARD_ROUTES, &err);
			return (t.family == AF_INET6 && t.path == t.paths &&
			    err == NULL && *total != '\0' &&
			    total[strspn(total, "0123456789")] == '\0' &&
			    (size_t)reported == t.total && text != NULL &&
			    *text == '\0');
		}
		if (g->nroutes == GUARD_ROUTES || !route_line(&t, line))
			return (false);
		g->routes = wgrow(w, g->routes, g->nroutes, &r->routes_cap,
		    sizeof(*g->routes));
		g->routes[g->nroutes++] = (struct guard_route){
		    .line = line, .fib = fib, .family = t.family };
	}
	return (false);
}

const char *
ipsec_guard_read(struct work *w, unsigned reqid, const char *local,
    const char *remote, struct ipsec_guard **guard)
{
	struct guard_read	 r = { .work = w };
	struct ipsec_guard	*g;
	const char		*error;
	int			 fd, i, fibs;

	*guard = NULL;
	if (!guard_scope(w))
		return ("cannot verify the IPsec network scope");
	if (reqid == 0 || reqid > UINT16_MAX ||
	    !guard_endpoints(&r, local, remote))
		return ("cannot verify the selected IPsec reqid or endpoints");
	r.snapshot = g = wcalloc(w, 1, sizeof(*g));
	g->reqid = reqid;
	g->jid = w->jid;
	g->jail = wstrdup(w, w->jail);
	g->root = wstrdup(w, w->jroot);
	if (w->oom || helper_sysctl_int(w->jid, "net.fibs", &g->fibs) != 0 ||
	    g->fibs < 1 || g->fibs > GUARD_FIBS)
		return ("cannot verify the number of FIBs in the IPsec network");
	if (!guard_scope(w))
		return ("IPsec network scope changed during the snapshot");
	if ((fd = pfkey_open(w, &error)) == -1)
		return ("cannot read the IPsec kernel databases");
	if (pfkey_dump(w, fd, guard_sa, &r, &error) != 0 ||
	    pfkey_spddump(w, fd, guard_policy, &r, &error) != 0) {
		close(fd);
		return ("cannot read complete IPsec kernel databases");
	}
	close(fd);
	if (r.error != NULL)
		return (r.error);
	if (!guard_pair(g) || !guard_identities(g))
		return ("incomplete or ambiguous IPsec kernel identities");
	for (i = 0; i < g->fibs; i++)
		if (!guard_scope(w) || !guard_routes(&r, i))
			return ("cannot read complete routes in the IPsec network");
	if (!guard_scope(w) ||
	    helper_sysctl_int(w->jid, "net.fibs", &fibs) != 0 ||
	    fibs != g->fibs || !guard_scope(w))
		return ("IPsec network scope changed during the snapshot");
	if (g->nroutes > 1)
		qsort(g->routes, g->nroutes, sizeof(*g->routes), route_order);
	for (size_t j = 1; j < g->nroutes; j++)
		if (route_order(&g->routes[j - 1], &g->routes[j]) == 0)
			return ("ambiguous routes in the IPsec network");
	*guard = g;
	return (NULL);
}

bool
ipsec_guard_same(const struct ipsec_guard *a, const struct ipsec_guard *b)
{
	size_t	i;

	if (a == NULL || b == NULL || a->jid != b->jid || a->fibs != b->fibs ||
	    a->reqid != b->reqid || a->nsas != b->nsas ||
	    a->npolicies != b->npolicies || a->nroutes != b->nroutes)
		return (false);
	if (a->jid != 0 && (strcmp(a->jail, b->jail) != 0 ||
	    strcmp(a->root, b->root) != 0))
		return (false);
	if (a->in.spi != 0 && b->in.spi != 0 &&
	    (memcmp(&a->in, &b->in, sizeof(a->in)) != 0 ||
	    memcmp(&a->out, &b->out, sizeof(a->out)) != 0))
		return (false);
	for (i = 0; i < a->nsas; i++)
		if (memcmp(&a->sas[i], &b->sas[i], sizeof(*a->sas)) != 0)
			return (false);
	for (i = 0; i < a->npolicies; i++)
		if (memcmp(&a->policies[i], &b->policies[i], sizeof(*a->policies))
		    != 0)
			return (false);
	for (i = 0; i < a->nroutes; i++)
		if (route_order(&a->routes[i], &b->routes[i]) != 0)
			return (false);
	return (true);
}

bool
ipsec_guard_spis(const struct ipsec_guard *g, uint32_t inbound,
    uint32_t outbound)
{

	return (g != NULL && inbound != 0 && outbound != 0 &&
	    g->in.spi == inbound && g->out.spi == outbound);
}

static bool
policy_at(const struct guard_policy *p, unsigned index)
{

	return (p->scope == IPSEC_POLICYSCOPE_IFNET && p->priority == index);
}

static bool
zero_address(const struct guard_addr *a)
{
	static const unsigned char zero[sizeof(a->address)];

	return (memcmp(a->address, zero, sizeof(zero)) == 0);
}

/*
 * if_ipsec(4) installs one wildcard in/out policy per address family.
 * All four use the same outer endpoints, reversed for the inbound pair.
 */
bool
ipsec_guard_idle(const struct ipsec_guard *g, unsigned index, bool bound)
{
	const struct guard_addr		*local, *remote, *src, *dst;
	const struct guard_policy	*p;
	unsigned			 seen, slot;
	size_t				 i;
	bool				 inbound, owned;

	if (g == NULL || index == 0 || g->in.spi != 0 || g->out.spi != 0)
		return (false);
	local = remote = NULL;
	seen = 0;
	for (i = 0; i < g->npolicies; i++) {
		p = &g->policies[i];
		owned = policy_at(p, index);
		if (!owned && p->reqid != g->reqid)
			continue;
		if (!bound || !owned || p->reqid != g->reqid ||
		    p->type != IPSEC_POLICY_IPSEC || p->proto != IPSEC_ULPROTO_ANY ||
		    p->splen != 0 || p->dplen != 0 ||
		    !zero_address(&p->src) || !zero_address(&p->dst) ||
		    p->src.scope != 0 || p->dst.scope != 0 ||
		    p->src.port != 0 || p->dst.port != 0 ||
		    p->rproto != IPPROTO_ESP || p->mode != IPSEC_MODE_TUNNEL ||
		    p->level != IPSEC_LEVEL_UNIQUE || p->tsrc.port != 0 ||
		    p->tdst.port != 0 || zero_address(&p->tsrc) ||
		    zero_address(&p->tdst) || guard_host(&p->tsrc, &p->tdst))
			return (false);
		inbound = (p->dir == IPSEC_DIR_INBOUND);
		slot = (p->src.family == AF_INET ? 0 : 2) + (inbound ? 0 : 1);
		if ((seen & (1u << slot)) != 0)
			return (false);
		seen |= 1u << slot;
		src = inbound ? &p->tdst : &p->tsrc;
		dst = inbound ? &p->tsrc : &p->tdst;
		if (local == NULL) {
			local = src;
			remote = dst;
		} else if (!guard_host(local, src) || !guard_host(remote, dst))
			return (false);
	}
	return (seen == (bound ? 0xfu : 0));
}

bool
ipsec_guard_retired(const struct ipsec_guard *before,
    const struct ipsec_guard *after, unsigned index, bool bound)
{
	struct ipsec_guard	 a, b;
	const struct guard_policy *p;
	size_t			 i, j;

	if (!ipsec_guard_idle(before, index, bound) ||
	    !ipsec_guard_idle(after, index, false))
		return (false);
	if (!bound)
		return (ipsec_guard_same(before, after));

	/* Compare the rest of the snapshot, then skip the four sorted SPD rows. */
	a = *before;
	b = *after;
	a.npolicies = b.npolicies = 0;
	if (!ipsec_guard_same(&a, &b))
		return (false);
	j = 0;
	for (i = 0; i < before->npolicies; i++) {
		p = &before->policies[i];
		if (policy_at(p, index))
			continue;
		if (j == after->npolicies ||
		    memcmp(p, &after->policies[j], sizeof(*p)) != 0)
			return (false);
		j++;
	}
	return (j == after->npolicies);
}
