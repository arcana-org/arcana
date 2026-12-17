/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Operator-owned IKE connections.  The operator reserves one empty
 * include inside children, named by the fixed reqid.  Never parse or
 * rewrite the enclosing configuration or reload a daemon here.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <ucl.h>

#include "agent.h"
#include "ipsec_route.h"

struct tunnel {
	char	local[INET6_ADDRSTRLEN];
	char	remote[INET6_ADDRSTRLEN];
	int	af;
};

struct link_state {
	struct tunnel	ends;
	bool		running;
	unsigned	mtu;
	unsigned	fib;
	unsigned	tunnelfib;
};

struct ipsec_route_change {
	const char		*local, *remote;
	const char		*local_id, *remote_id;
	const char		*path;
	const char		*before;
	const char		*after;
	struct link_state	 old;
	struct link_state	 want;
	bool			 sync;
	bool			 attempted;
};

bool
ipsec_route(const struct arc_job_spec *sp)
{

	return (sp->verb != NULL && (strcmp(sp->verb, "route-add") == 0 ||
	    strcmp(sp->verb, "route-remove") == 0 ||
	    strcmp(sp->verb, "route-sync") == 0));
}

/* Explicit, aligned networks only. Never inherit broad default selectors. */
static int
network(const char *s)
{
	unsigned char	 addr[16];
	char		 buf[INET6_ADDRSTRLEN + 5], *prefix;
	const char	*err;
	int		 af, bits, i;

	if (s == NULL || strlcpy(buf, s, sizeof(buf)) >= sizeof(buf) ||
	    (prefix = strchr(buf, '/')) == NULL)
		return (AF_UNSPEC);
	*prefix++ = '\0';
	if (*prefix == '\0' || prefix[strspn(prefix, "0123456789")] != '\0')
		return (AF_UNSPEC);
	af = strchr(buf, ':') == NULL ? AF_INET : AF_INET6;
	bits = af == AF_INET ? 32 : 128;
	i = (int)strtonum(prefix, 1, bits, &err);
	if (err != NULL || inet_pton(af, buf, addr) != 1)
		return (AF_UNSPEC);
	for (; i < bits; i++)
		if ((addr[i / 8] & (0x80 >> (i % 8))) != 0)
			return (AF_UNSPEC);
	return (af);
}

/* Both default selectors must be spelled out on both sides. */
#define	TRANSIT	"0.0.0.0/0,::/0"

static bool
selectors(const char *local, const char *remote)
{
	int	af;

	if (local == NULL || remote == NULL)
		return (false);
	if (strcmp(local, TRANSIT) == 0)
		return (strcmp(remote, TRANSIT) == 0);
	af = network(local);
	return (af != AF_UNSPEC && network(remote) == af);
}

/* Compare network bits, independent of textual IPv6 compression. */
static bool
prefix_match(const char *a, const char *b, bool exact)
{
	char		 left[52], right[52], *p, *q;
	unsigned char	 x[16], y[16];
	int		 af, n, m, i;

	af = network(a);
	if (af == AF_UNSPEC || network(b) != af)
		return (false);
	strlcpy(left, a, sizeof(left));
	strlcpy(right, b, sizeof(right));
	p = strchr(left, '/');
	q = strchr(right, '/');
	*p++ = *q++ = '\0';
	n = atoi(p);
	m = atoi(q);
	if ((exact && n != m) || inet_pton(af, left, x) != 1 ||
	    inet_pton(af, right, y) != 1)
		return (false);
	for (i = 0; i < MIN(n, m); i++)
		if (((x[i / 8] ^ y[i / 8]) & (0x80 >> (i % 8))) != 0)
			return (false);
	return (true);
}

/* VICI's configured and negotiated TS must agree with the whole slot. */
static bool
exact_ts(const ucl_object_t *child, const char *key, const char *expected)
{
	const ucl_object_t	*list, *item;
	ucl_object_iter_t	 it;
	const char		*s;
	unsigned		 seen, bit;

	list = ucl_object_lookup(child, key);
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY)
		return (false);
	seen = 0;
	it = NULL;
	while ((item = ucl_object_iterate(list, &it, true)) != NULL) {
		if ((s = ucl_object_tostring(item)) == NULL)
			return (false);
		if (strcmp(expected, TRANSIT) == 0) {
			if (strcmp(s, "0.0.0.0/0") == 0)
				bit = 1;
			else if (strcmp(s, "::/0") == 0)
				bit = 2;
			else
				return (false);
		} else if (prefix_match(expected, s, true))
			bit = 1;
		else
			return (false);
		if ((seen & bit) != 0)
			return (false);
		seen |= bit;
	}
	return (seen == (strcmp(expected, TRANSIT) == 0 ? 3U : 1U));
}

/*
 * A reqid isn't negotiated.  A sibling is safe only if at least one
 * whole side cannot intersect.  An unknown or dynamic TS proves nothing.
 */
static bool
disjoint(const ucl_object_t *child, const char *key, const char *expected)
{
	const ucl_object_t	*list, *item;
	ucl_object_iter_t	 it;
	const char		*s;
	char			 buf[96], *p;

	if (strcmp(expected, TRANSIT) == 0)
		return (false);
	list = ucl_object_lookup(child, key);
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY ||
	    ucl_array_size(list) == 0)
		return (false);
	it = NULL;
	while ((item = ucl_object_iterate(list, &it, true)) != NULL) {
		s = ucl_object_tostring(item);
		if (s == NULL || strlcpy(buf, s, sizeof(buf)) >= sizeof(buf))
			return (false);
		if ((p = strchr(buf, '[')) != NULL)
			*p = '\0';
		if (network(buf) == AF_UNSPEC || prefix_match(expected, buf, false))
			return (false);
	}
	return (true);
}

static bool
separate(const ucl_object_t *child, const struct ipsec_route_change *r)
{

	return (disjoint(child, "local-ts", r->local) ||
	    disjoint(child, "remote-ts", r->remote));
}

static bool
matches_ts(const ucl_object_t *child, const struct ipsec_route_change *r)
{

	return (exact_ts(child, "local-ts", r->local) &&
	    exact_ts(child, "remote-ts", r->remote));
}

const char *
ipsec_route_check(const struct arc_job_spec *sp)
{
	const char	*ifn;

	ifn = sp->interface;
	if (ifn == NULL || strncmp(ifn, "ipsec", 5) != 0 ||
	    ifn[5] == '\0' || ifn[5 + strspn(ifn + 5, "0123456789")] != '\0' ||
	    strlen(ifn) >= IFNAMSIZ || !sp->has_reqid ||
	    sp->reqid < 1 || sp->reqid > 16383)
		return ("ipsec: name an ipsecN interface and reqid 1..16383");
	if (sp->persist || sp->pubkey != NULL || sp->local_cert != NULL ||
	    sp->remote_cert != NULL || sp->remote_ca != NULL ||
	    sp->local_id != NULL || sp->remote_id != NULL ||
	    sp->tunnel_local != NULL || sp->tunnel_remote != NULL ||
	    sp->ipsec_mode != NULL || sp->start_action != NULL)
		return ("ipsec: external IKE settings are not accepted");
	if (strcmp(sp->verb, "route-add") == 0) {
		if (!selectors(sp->local_ts, sp->remote_ts))
			return ("ipsec: specify two non-default CIDRs of one "
			    "family or " TRANSIT " on both sides");
	} else if (sp->local_ts != NULL || sp->remote_ts != NULL)
		return ("ipsec: selectors belong to route-add only");
	return (NULL);
}

static const char *
fragment(struct work *w, const struct arc_job_spec *sp, const char *marker,
    const char *local, const char *remote)
{

	return (wfmt(w, "%s%s {\n    mode = tunnel\n    policies = no\n"
	    "    reqid = %u\n    start_action = none\n    local_ts = %s\n"
	    "    remote_ts = %s\n}\n", marker, sp->child, sp->reqid, local,
	    remote));
}

/* Re-render and compare every byte, including comments and whitespace. */
static bool
managed(struct work *w, const struct arc_job_spec *sp, const char *marker,
    struct ipsec_route_change *r)
{
	char		 local[52], remote[52];
	const char	*p;

	p = strstr(r->before, "    local_ts = ");
	if (p == NULL || sscanf(p, " local_ts = %51s remote_ts = %51s",
	    local, remote) != 2 || !selectors(local, remote))
		return (false);
	r->local = wstrdup(w, local);
	r->remote = wstrdup(w, remote);
	return (strcmp(r->before, fragment(w, sp, marker, local, remote)) == 0);
}

static bool
address(int af, const char *s, char *dst)
{
	struct in6_addr	 a6;
	struct in_addr	 a4;
	uint32_t	 ip;

	if (s == NULL)
		return (false);
	if (af == AF_INET) {
		if (inet_pton(af, s, &a4) != 1)
			return (false);
		ip = ntohl(a4.s_addr);
		if ((ip >> 24) == 0 || (ip >> 24) == 127 ||
		    (ip >> 24) >= 224 || (ip >> 16) == 0xa9fe)
			return (false);
		return (inet_ntop(af, &a4, dst, INET6_ADDRSTRLEN) != NULL);
	}
	if (af != AF_INET6 || inet_pton(af, s, &a6) != 1 ||
	    IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_LOOPBACK(&a6) ||
	    IN6_IS_ADDR_MULTICAST(&a6) || IN6_IS_ADDR_LINKLOCAL(&a6) ||
	    IN6_IS_ADDR_V4MAPPED(&a6))
		return (false);
	return (inet_ntop(af, &a6, dst, INET6_ADDRSTRLEN) != NULL);
}

static bool
endpoints(struct tunnel *t, const char *local, const char *remote)
{

	if (local == NULL)
		return (false);
	t->af = strchr(local, ':') == NULL ? AF_INET : AF_INET6;
	return (address(t->af, local, t->local) &&
	    address(t->af, remote, t->remote) &&
	    strcmp(t->local, t->remote) != 0);
}

static bool
same(const struct tunnel *a, const struct tunnel *b)
{

	return (a->af == b->af && strcmp(a->local, b->local) == 0 &&
	    strcmp(a->remote, b->remote) == 0);
}

static const char *
field(const ucl_object_t *o, const char *name)
{
	const ucl_object_t *v;

	v = ucl_object_lookup(o, name);
	return (v == NULL ? NULL : ucl_object_tostring(v));
}

static bool
is(const ucl_object_t *o, const char *key, const char *val)
{
	const char *s;

	s = field(o, key);
	return (s != NULL && strcmp(s, val) == 0);
}

static bool
same_vnet(struct work *w)
{
	struct jinfo ji;

	return (w->jail == NULL || (jail_named(w, w->jail, &ji) >= 0 &&
	    ji.vnet && ji.jid == w->jid && strcmp(ji.path, w->jroot) == 0));
}

static ucl_object_t *
listing(struct work *w, const char *what, const char *event, const char *kids)
{
	struct execres	 res;
	ucl_object_t	*list;
	char		*argv[] = { (char *)(uintptr_t)opts.swanctl_bin,
	    (char *)(uintptr_t)what, (char *)(uintptr_t)"--pretty", NULL };

	if (!same_vnet(w) || run_read_private(w, argv, &res) != 0 ||
	    res.truncated ||
	    res.out == NULL || strlen(res.out) != res.outlen)
		return (NULL);
	list = ucl_object_typed_new(UCL_ARRAY);
	if (!ipsec_pretty(w, res.out, event, list, kids)) {
		ucl_object_unref(list);
		return (NULL);
	}
	return (list);
}

/* A second connection name alone does not separate IKE authentication. */
static const char *
identity(const ucl_object_t *c, const char *side)
{
	const ucl_object_t	*auth;
	const char		*s;

	auth = ucl_object_lookup(c, side);
	s = auth != NULL ? field(auth, "id") : NULL;
	return (s != NULL && s[0] != '\0' && strpbrk(s, "%*?") == NULL ?
	    s : NULL);
}

static bool
isolated(struct work *w, const ucl_object_t *list, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	const ucl_object_t	*c;
	const char		*local, *remote;
	ucl_object_iter_t	 it;

	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL)
		if (is(c, "name", sp->conn))
			break;
	if (c == NULL || (local = identity(c, "local-1")) == NULL ||
	    (remote = identity(c, "remote-1")) == NULL)
		return (false);
	if (r->local_id == NULL) {
		r->local_id = wstrdup(w, local);
		r->remote_id = wstrdup(w, remote);
	} else if (strcmp(r->local_id, local) != 0 ||
	    strcmp(r->remote_id, remote) != 0)
		return (false);
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		if (is(c, "name", sp->conn))
			continue;
		local = identity(c, "local-1");
		remote = identity(c, "remote-1");
		if ((local == NULL || strcasecmp(local, r->local_id) == 0) &&
		    (remote == NULL || strcasecmp(remote, r->remote_id) == 0))
			return (false);
	}
	return (true);
}

/* A reused name or reqid, even under another IKE, is ambiguous. */
static const char *
connections(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, bool add)
{
	ucl_object_t		*list;
	const ucl_object_t	*c, *child, *id;
	ucl_object_iter_t	 it, kt;
	unsigned		 parents, matches;
	bool			 ours, conflict;

	list = listing(w, "--list-conns", "list-conn event", "children");
	if (list == NULL)
		return ("cannot verify loaded strongSwan connections");
	if ((add || r->sync) && strcmp(r->local, TRANSIT) == 0 &&
	    !isolated(w, list, sp, r)) {
		ucl_object_unref(list);
		return ("dual-stack transit requires distinct, explicit IKE identities");
	}
	parents = matches = 0;
	conflict = false;
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		ours = is(c, "name", sp->conn);
		if (ours) {
			parents++;
			if (!is(c, "version", "IKEv2"))
				conflict = true;
		}
		kt = NULL;
		while ((child = ucl_object_iterate(ucl_object_lookup(c,
		    "children"), &kt, true)) != NULL) {
			id = ucl_object_lookup(child, "reqid");
			if (is(child, "name", sp->child)) {
				matches++;
				if (!ours || !is(child, "mode", "TUNNEL") ||
				    (r->sync && !matches_ts(child, r)) ||
				    (id != NULL && ucl_object_toint(id) != sp->reqid))
					conflict = true;
			} else if (ours && (add || r->sync) &&
			    !separate(child, r)) {
				ucl_object_unref(list);
				return ("overlapping or unknown sibling selectors, "
				    "use an isolated IKE connection");
			} else if (id != NULL && ucl_object_toint(id) == sp->reqid)
				conflict = true;
		}
	}
	ucl_object_unref(list);
	if (parents != 1 || conflict || matches > 1 || (add && matches != 0) ||
	    (r->sync && matches != 1))
		return ("expected one external IKEv2 connection and an "
		    "unambiguous child name and reqid");
	list = listing(w, "--list-pols", "list-policy event", "children");
	if (list == NULL)
		return ("cannot verify strongSwan trap policies");
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL)
		if (is(c, "child", sp->child) || ucl_object_toint(
		    ucl_object_lookup(c, "reqid")) == sp->reqid)
			conflict = true;
	ucl_object_unref(list);
	return (conflict ? "child or reqid used by a policy" : NULL);
}

/*
 * Events are only wakeups.  Accept overlapping rekeys for the same
 * endpoints.  Different installed pairs require a later, fresh read.
 */
static const char *
installed(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, struct tunnel *pair)
{
	struct tunnel		 ends;
	ucl_object_t		*list;
	const ucl_object_t	*c, *child, *id;
	ucl_object_iter_t	 it, kt;
	bool			 match, used;
	const char		*error;

	list = listing(w, "--list-sas", "list-sa event", "child-sas");
	if (list == NULL)
		return ("cannot verify installed strongSwan SAs");
	error = NULL;
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		kt = NULL;
		while ((child = ucl_object_iterate(ucl_object_lookup(c,
		    "children"), &kt, true)) != NULL) {
			id = ucl_object_lookup(child, "reqid");
			match = is(c, "name", sp->conn) &&
			    is(child, "name", sp->child);
			used = id != NULL && ucl_object_toint(id) == sp->reqid;
			if (!used && !match && !is(child, "name", sp->child)) {
				if (is(c, "name", sp->conn) &&
				    (r->sync || strcmp(sp->verb, "route-add") == 0) &&
				    !separate(child, r)) {
					error = "overlapping or unknown sibling SA";
					goto out;
				}
				continue;
			}
			if (!match || !used || pair == NULL ||
			    !is(child, "mode", "TUNNEL") ||
			    !is(child, "protocol", "ESP")) {
				error = "child or reqid in use by another or active SA";
				goto out;
			}
			if (!is(c, "state", "ESTABLISHED") ||
			    !is(child, "state", "INSTALLED"))
				continue;
			if ((r->local_id != NULL &&
			    (!is(c, "local-id", r->local_id) ||
			    !is(c, "remote-id", r->remote_id))) ||
			    !matches_ts(child, r) ||
			    !endpoints(&ends, field(c, "local-host"),
			    field(c, "remote-host")) || (pair->af != AF_UNSPEC &&
			    !same(pair, &ends))) {
				error = "ambiguous endpoints or unexpected installed selectors";
				goto out;
			}
			*pair = ends;
		}
	}
	if (pair != NULL && pair->af == AF_UNSPEC)
		error = "no matching installed ESP tunnel, endpoints left alone";
out:
	ucl_object_unref(list);
	return (error);
}

/*
 * Use the same VNET for addresses, reqid ownership and readback.  A
 * missing local address can otherwise give a successful no-op on FreeBSD.
 */
static const char *
link_read(struct work *w, const struct arc_job_spec *sp, struct link_state *ls,
    const struct tunnel *target)
{
	struct execres	 res;
	char		*argv[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)"-a", NULL };
	char		*text, *line, *p, *q, af[8], src[46], dst[46], extra;
	char		 addr[INET6_ADDRSTRLEN];
	bool		 current, local, found, bound, remote;
	unsigned	 id;

	memset(ls, 0, sizeof(*ls));
	if (!same_vnet(w) || run_read_private(w, argv, &res) != 0 ||
	    res.truncated ||
	    res.out == NULL || strlen(res.out) != res.outlen)
		return ("cannot verify interfaces");
	text = wstrdup(w, res.out);
	found = current = bound = local = remote = false;
	while ((line = strsep(&text, "\n")) != NULL) {
		if (*line == '\0')
			continue;
		if (*line != ' ' && *line != '\t') {
			p = strchr(line, ':');
			if (p == NULL)
				return ("incomplete interface listing");
			*p++ = '\0';
			current = strcmp(line, sp->interface) == 0;
			if (current) {
				if (found || (q = strstr(p, " mtu ")) == NULL ||
				    sscanf(q, " mtu %u", &ls->mtu) != 1 ||
				    ls->mtu == 0)
					return ("ambiguous ipsec interface");
				found = true;
				ls->running = strstr(p, "RUNNING") != NULL;
			}
			continue;
		}
		line += strspn(line, " \t");
		if (strncmp(line, "reqid:", 6) == 0) {
			if (sscanf(line, "reqid: %u %c", &id, &extra) != 1 ||
			    (current && (bound || id != sp->reqid)) ||
			    (!current && id == sp->reqid))
				return ("interface reqid mismatch or collision");
			if (current)
				bound = true;
		}
		if (target != NULL && target->af != AF_UNSPEC &&
		    sscanf(line, "%7s %45s", af, src) == 2 &&
		    (strcmp(af, "inet") == 0 || strcmp(af, "inet6") == 0) &&
		    address(target->af, src, addr)) {
			if (!current && strcmp(addr, target->local) == 0 &&
			    strstr(line, "tentative") == NULL &&
			    strstr(line, "duplicated") == NULL)
				local = true;
			if (strcmp(addr, target->remote) == 0)
				remote = true;
		}
		if (!current)
			continue;
		if (strncmp(line, "tunnel ", 7) == 0) {
			if (ls->ends.af != AF_UNSPEC ||
			    sscanf(line, "tunnel %7s %45s --> %45s %c", af,
			    src, dst, &extra) != 3 ||
			    !endpoints(&ls->ends, src, dst) ||
			    strcmp(af, ls->ends.af == AF_INET ? "inet" :
			    "inet6") != 0)
				return ("cannot read current tunnel endpoints");
		} else if ((strncmp(line, "fib:", 4) == 0 &&
		    sscanf(line, "fib: %u %c", &ls->fib, &extra) != 1) ||
		    (strncmp(line, "tunnelfib:", 10) == 0 &&
		    sscanf(line, "tunnelfib: %u %c", &ls->tunnelfib, &extra) != 1))
			return ("cannot read tunnel FIB");
	}
	if (!found || !bound)
		return ("expected an existing ipsec interface with this reqid");
	if (target != NULL && target->af != AF_UNSPEC && (!local || remote))
		return ("tunnel endpoints do not match local address ownership");
	return (NULL);
}

static bool
unchanged(const struct link_state *a, const struct link_state *b)
{

	return (a->mtu == b->mtu && a->fib == b->fib &&
	    a->tunnelfib == b->tunnelfib && same(&a->ends, &b->ends));
}

static const char *
set_ends(struct work *w, const struct arc_job_spec *sp,
    const struct link_state *target)
{
	struct execres		 res;
	struct link_state	 got;
	const struct tunnel	*t;
	const char		*e;
	char			*argv[7];
	int			 n;

	t = &target->ends;
	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[n++] = (char *)(uintptr_t)sp->interface;
	if (t->af == AF_UNSPEC)
		argv[n++] = (char *)(uintptr_t)"-tunnel";
	else {
		argv[n++] = (char *)(uintptr_t)(t->af == AF_INET ?
		    "inet" : "inet6");
		argv[n++] = (char *)(uintptr_t)"tunnel";
		argv[n++] = (char *)(uintptr_t)t->local;
		argv[n++] = (char *)(uintptr_t)t->remote;
	}
	argv[n] = NULL;
	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	if (run_exec(w, argv, &res) != 0)
		return ("ifconfig could not change the tunnel");
	if (w->dry)
		return (NULL);
	if ((e = link_read(w, sp, &got, NULL)) != NULL)
		return (e);
	if (target->ends.af != AF_UNSPEC && !got.running)
		return ("tunnel is not RUNNING, check local address ownership");
	return (unchanged(&got, target) ? NULL :
	    "tunnel readback differs (endpoints, MTU or FIB)");
}

static const char *
slot_read(struct work *w, const char *path, struct stat *sb)
{
	const char	*text;
	size_t		 len;

	text = scope_slurp_stat(w, path, &len, sb);
	if (text == NULL || sb->st_nlink != 1 || strlen(text) != len ||
	    (sb->st_mode & (S_IWGRP | S_IWOTH)) != 0)
		return (NULL);
	return (text);
}

static const char *
slot_write(struct work *w, const char *path, const char *text, struct stat *sb)
{
	const char	*got;

	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	if (scope_replace_checked(w, path, text, strlen(text), sb) != 0)
		return ("could not update reserved child include");
	if (w->dry)
		return (NULL);
	got = slot_read(w, path, sb);
	return (got != NULL && strcmp(got, text) == 0 ? NULL :
	    "child include readback differs");
}

static const char *
still_installed(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct tunnel	 now = { 0 };
	const char	*e;

	if ((e = installed(w, sp, r, &now)) != NULL)
		return (e);
	return (same(&now, &r->want.ends) ? NULL :
	    "installed endpoints changed, retry");
}

const char *
ipsec_route_run(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change **change)
{
	struct ipsec_route_change	*r;
	struct stat			 sb;
	struct link_state		 check;
	const char			*e, *marker, *conf, *json, *pub, *text;
	bool				 add;
	int				 step;

	if (!w->dry && !sp->safe)
		return ("ipsec: route changes require safe mode (-s)");
	ipsec_conn_files(w, sp->conn, &conf, &json, &pub);
	if (scope_access(w, conf, false) || errno != ENOENT ||
	    scope_access(w, json, false) || errno != ENOENT)
		return ("expected an external connection without an Arcana model");
	r = wcalloc(w, 1, sizeof(*r));
	add = strcmp(sp->verb, "route-add") == 0;
	r->sync = strcmp(sp->verb, "route-sync") == 0;
	r->path = wfmt(w, "%s/arcana-routes/%u.conf", opts.swanctl_dir,
	    sp->reqid);
	marker = wfmt(w, "# arcana route %s %s %s %u\n", sp->conn, sp->child,
	    sp->interface, sp->reqid);
	r->before = slot_read(w, r->path, &sb);
	if (r->before == NULL || (add ? strcmp(r->before, marker) != 0 :
	    !managed(w, sp, marker, r)))
		return ("missing, unsafe or changed reserved child include");
	if (add) {
		r->local = sp->local_ts;
		r->remote = sp->remote_ts;
	}
	if ((e = connections(w, sp, r, add)) != NULL)
		return (e);
	if (!r->sync) {
		if ((e = link_read(w, sp, &r->old, NULL)) != NULL ||
		    (e = installed(w, sp, r, NULL)) != NULL)
			return (e);
		r->after = add ? fragment(w, sp, marker, sp->local_ts,
		    sp->remote_ts) : marker;
		step = step_begin(w, STEP_FILE, "stage child",
		    "%s %s (owner reload required): %s", add ? "add" :
		    "remove", sp->child, add ? r->after : r->before);
		step_end(w, step, true, NULL);
		*change = r;
		r->attempted = true;
		return (slot_write(w, r->path, r->after, &sb));
	}
	r->after = r->before;
	if ((e = installed(w, sp, r, &r->want.ends)) != NULL ||
	    (e = link_read(w, sp, &r->old, &r->want.ends)) != NULL ||
	    (e = still_installed(w, sp, r)) != NULL)
		return (e);
	r->want.mtu = r->old.mtu;
	r->want.fib = r->old.fib;
	r->want.tunnelfib = r->old.tunnelfib;
	text = slot_read(w, r->path, &sb);
	if (text == NULL || strcmp(text, r->before) != 0)
		return ("child include changed before sync");
	if ((e = link_read(w, sp, &check, &r->want.ends)) != NULL)
		return (e);
	if (!unchanged(&check, &r->old))
		return ("interface changed before sync");
	*change = r;
	if (same(&r->old.ends, &r->want.ends))
		return (r->old.running ? NULL : "tunnel is not RUNNING");
	r->attempted = true;
	if ((e = set_ends(w, sp, &r->want)) != NULL || w->dry)
		return (e);
	return (still_installed(w, sp, r));
}

/* Confirmation and undo both require the original target and our result. */
const char *
ipsec_route_finish(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool confirm)
{
	struct ipsec_route_change current;
	struct link_state	 got;
	struct stat		 sb;
	const char		*text, *e;

	if (r == NULL || (!confirm && !r->attempted))
		return (NULL);
	current = *r;
	text = slot_read(w, r->path, &sb);
	if (!confirm && !r->sync && text != NULL && strcmp(text, r->before) == 0)
		return (NULL);
	if (text == NULL || strcmp(text, r->after) != 0)
		return ("child include changed, leaving it alone");
	if (!r->sync) {
		if (!confirm)
			return (slot_write(w, r->path, r->before, &sb));
		if ((e = link_read(w, sp, &got, NULL)) != NULL)
			return (e);
		if (strcmp(sp->verb, "route-add") == 0 &&
		    (e = connections(w, sp, &current, true)) != NULL)
			return (e);
		return (installed(w, sp, r, NULL));
	}
	if ((e = link_read(w, sp, &got, confirm ? &r->want.ends : NULL)) != NULL)
		return (e);
	if (!confirm && unchanged(&got, &r->old))
		return (!r->old.running || got.running ? NULL :
		    "original tunnel is no longer RUNNING");
	if (!unchanged(&got, &r->want))
		return ("interface changed, leaving it alone");
	if (!confirm)
		return (set_ends(w, sp, &r->old));
	if (!got.running)
		return ("tunnel is no longer RUNNING");
	if ((e = connections(w, sp, &current, false)) != NULL)
		return (e);
	return (still_installed(w, sp, r));
}
