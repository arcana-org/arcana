/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Operator-owned IKE connections. Use a reserved include or an explicit
 * conf.d extension of a verified parent, or stage an isolated transit
 * parent. Never rewrite sources, change credentials or reload a daemon.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <net/if_ipsec.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <openssl/evp.h>

#include <err.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <ucl.h>

#include "agent.h"
#include "ipsec_route.h"
#include "ipsec_address.h"
#include "ipsec_control.h"
#include "ipsec_guard.h"
#include "ipsec_notify.h"
#include "ipsec_inventory.h"
#include "ipsec_overlay.h"
#include "ipsec_sources.h"
#include "ipsec_watch_store.h"

struct tunnel {
	char	local[INET6_ADDRSTRLEN];
	char	remote[INET6_ADDRSTRLEN];
	int	af;
};

struct link_state {
	struct tunnel	ends;
	const char	*description;
	bool		 running;
	bool		 up;
	bool		 addressed;
	unsigned	 reqid;
	unsigned	 index;
	unsigned	 mtu;
	unsigned	 fib;
	unsigned	 tunnelfib;
};

enum operation {
	OP_NONE,
	OP_LOAD,
	OP_INITIATE,
	OP_STOP,
	OP_UNLOAD,
	OP_RETIRE
};

struct daemon_change {
	struct ipsec_daemon	 daemon;
	struct ipsec_guard	*guard;
	const char		*peers;
	const char		*scope;
	const char		*loaded;
	const char		*traps;
	uint32_t		 ike;
	uint32_t		 child;
	bool			 sent;
	bool			 uncertain;
};

enum intent_action {
	IPSEC_INTENT_NONE, IPSEC_INTENT_SAVE, IPSEC_INTENT_REVOKE,
	IPSEC_INTENT_REPLAY
};

struct ipsec_route_change {
	struct ipsec_overlay	*intent;
	const char		*intent_before, *intent_after;
	const char		*intent_names[3];
	enum intent_action	 intent_action;
	struct daemon_change		*control;
	struct ipsec_address_change	*addresses;
	enum operation			 op;
	bool				 numbering;
	struct ipsec_overlay	*overlay, *clone, *fence, *retirement;
	struct ipsec_sources	*sources;
	struct ipsec_watch_db	*registry;
	struct ipsec_watch_item	*entry;
	int			 watch_lock, plan_lock;
	const char		*binding;
	bool			 watch;
	bool			 unwatch;
	const char		*local, *remote;
	const char		*local_id, *remote_id;
	const char		*local_addr, *remote_addr;
	bool			 new_parent;
	bool			 managed_clone, clone_changed, clone_retire;
	const char		*clone_before, *fence_check, *fence_key;
	const char		*checkpoint_digest;
	unsigned		 checkpoint_step;
	const char		*retirement_before, *retirement_clone;
	bool			 retirement_published;
	bool			 fenced, fence_created;
	bool			 checkpoint_armed, address_retry;
	struct link_state	 clone_proof;
	unsigned		 boot_mtu, boot_fib, boot_tunnelfib;
	const char		*path;
	const char		*before;
	const char		*after;
	const char		*tag;
	struct link_state	 initial;
	struct link_state	 old;
	struct link_state	 want;
	bool			 sync;
	bool			 attempted;
	bool			 configured;
};

bool
ipsec_route_pending(const struct ipsec_route_change *r)
{

	return (r != NULL && ((r->overlay != NULL && !r->sync) ||
	    r->op == OP_STOP || r->op == OP_UNLOAD ||
	    r->watch || r->unwatch));
}

static bool
transit(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "route-transit") == 0);
}

static bool
preparing(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "route-prepare") == 0 ||
	    (transit(sp) && (sp->has_mtu || sp->has_fib || sp->has_tunnelfib)));
}

static bool
adding(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "route-add") == 0 ||
	    strcmp(sp->verb, "route-stage") == 0 || preparing(sp) || transit(sp));
}

static enum operation
operation(const struct arc_job_spec *sp)
{

	if (strcmp(sp->verb, "route-load") == 0)
		return (OP_LOAD);
	if (strcmp(sp->verb, "route-initiate") == 0)
		return (OP_INITIATE);
	if (strcmp(sp->verb, "route-stop") == 0)
		return (OP_STOP);
	if (strcmp(sp->verb, "route-unload") == 0)
		return (OP_UNLOAD);
	if (strcmp(sp->verb, "route-retire") == 0)
		return (OP_RETIRE);
	return (OP_NONE);
}

static bool
replaying(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "route-replay") == 0);
}

static bool
numbering(const struct arc_job_spec *sp)
{

	return (strcmp(sp->verb, "route-address") == 0 ||
	    strcmp(sp->verb, "route-unaddress") == 0 || replaying(sp));
}

bool
ipsec_route(const struct arc_job_spec *sp)
{

	return (sp->verb != NULL && (adding(sp) || numbering(sp) ||
	    operation(sp) != OP_NONE ||
	    strcmp(sp->verb, "route-remove") == 0 ||
	    strcmp(sp->verb, "route-watch") == 0 ||
	    strcmp(sp->verb, "route-unwatch") == 0 ||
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

/* The conservative disk grammar admits a single CIDR on either side. */
bool
ipsec_route_disjoint(const struct arc_job_spec *sp, const char *local,
    const char *remote)
{

	return (strcmp(sp->local_ts, TRANSIT) != 0 &&
	    network(local) != AF_UNSPEC && network(local) == network(remote) &&
	    (!prefix_match(sp->local_ts, local, false) ||
	    !prefix_match(sp->remote_ts, remote, false)));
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

static bool address(int, const char *, char *);

/* An initiator needs a concrete peer. A responder can instead bind a
 * concrete local address and accept one authenticated roaming peer. */
static bool
parent_parameters(const char *local, const char *remote, const char *lid,
    const char *rid)
{
	char	 a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
	int	 af;
	bool	 any_local, any_remote;

	if (local == NULL || remote == NULL || !ipsec_transit_id(lid) ||
	    !ipsec_transit_id(rid) || strcasecmp(lid, rid) == 0)
		return (false);
	any_local = strcmp(local, "%any") == 0;
	any_remote = strcmp(remote, "%any") == 0;
	if (any_local && any_remote)
		return (false);
	af = strchr(any_local ? remote : local, ':') == NULL ? AF_INET :
	    AF_INET6;
	return ((any_local || address(af, local, a)) &&
	    (any_remote || address(af, remote, b)) &&
	    (any_local || any_remote || strcmp(a, b) != 0));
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
	if (preparing(sp) && (!sp->has_mtu || sp->mtu < IPSEC_MTU_MIN ||
	    sp->mtu > IPSEC_MTU_MAX || !sp->has_fib || sp->fib > 65535 ||
	    !sp->has_tunnelfib || sp->tunnelfib > 65535 ||
	    (ifn[5] == '0' && ifn[6] != '\0')))
		return ("ipsec: creation requires a numbered interface, "
		    "MTU 1280..8192 and both FIBs");
	if (sp->persist && !(transit(sp) && preparing(sp)) &&
	    !(numbering(sp) && !replaying(sp)))
		return ("ipsec: persistence requires a new transit interface "
		    "or explicit interface addresses");
	if (sp->pubkey != NULL || sp->local_cert != NULL ||
	    sp->remote_cert != NULL || sp->remote_ca != NULL ||
	    (!transit(sp) && (sp->local_id != NULL || sp->remote_id != NULL ||
	    sp->tunnel_local != NULL || sp->tunnel_remote != NULL)) ||
	    sp->ipsec_mode != NULL || sp->start_action != NULL)
		return ("ipsec: external IKE settings are not accepted");
	if (adding(sp)) {
		if (strcasecmp(sp->conn, "include") == 0 ||
		    strcasecmp(sp->child, "include") == 0 ||
		    strcasecmp(sp->conn, sp->child) == 0)
			return ("ipsec: choose distinct, nonreserved names");
		if (!selectors(sp->local_ts, sp->remote_ts))
			return ("ipsec: specify two non-default CIDRs of one "
			    "family or " TRANSIT " on both sides");
		if (transit(sp) && (strcmp(sp->local_ts, TRANSIT) != 0 ||
		    !parent_parameters(sp->tunnel_local, sp->tunnel_remote,
		    sp->local_id, sp->remote_id)))
			return ("ipsec: transit requires explicit dual-stack "
			    "selectors, endpoints and distinct DNS-style IKE IDs");
	} else if (sp->local_ts != NULL || sp->remote_ts != NULL)
		return ("ipsec: selectors belong to a new child");
	if (replaying(sp))
		return (sp->names.n == 0 ? NULL :
		    "ipsec: route-replay uses only the saved addresses");
	if (numbering(sp)) {
		if (sp->names.n != 3 || sp->names.v == NULL)
			return ("ipsec: specify all three interface addresses");
		return (ipsec_address_check(sp->names.v[0], sp->names.v[1],
		    sp->names.v[2]));
	}
	return (NULL);
}

static const char *
fragment(struct work *w, const struct arc_job_spec *sp, const char *marker,
    const struct ipsec_route_change *r)
{
	const char	*head, *tail, *pad, *body;

	/* One private, checked publication owns both the child and its
	 * opt-in boot parameters. No shell or rc.conf text is evaluated. */
	if (r->boot_mtu != 0)
		marker = wfmt(w, "%s# arcana boot mtu %u fib %u tunnelfib %u\n",
		    marker, r->boot_mtu, r->boot_fib, r->boot_tunnelfib);
	if (r->managed_clone)
		marker = wfmt(w, "%s%s", marker, IPSEC_CLONE_MARKER);
	head = tail = pad = "";
	if (r->overlay != NULL) {
		head = r->new_parent ?
		    wfmt(w, "connections {\n    %s {\n"
		    "        version = 2\n        unique = keep\n"
		    "        local_addrs = %s\n        remote_addrs = %s\n"
		    "        local {\n            auth = pubkey\n"
		    "            id = %s\n        }\n"
		    "        remote {\n            auth = pubkey\n"
		    "            id = %s\n        }\n        children {\n",
		    sp->conn, r->local_addr, r->remote_addr, r->local_id,
		    r->remote_id) :
		    wfmt(w, "connections {\n    %s {\n        children {\n",
		    sp->conn);
		tail = "        }\n    }\n}\n";
		pad = "            ";
	}
	body = wfmt(w, "%s%s%s {\n%s    mode = tunnel\n%s    policies = no\n"
	    "%s    reqid = %u\n%s    start_action = none\n%s    local_ts = %s\n"
	    "%s    remote_ts = %s\n%s}\n%s", head, pad, sp->child, pad,
	    pad, pad, sp->reqid, pad, pad, r->local, pad, r->remote, pad, tail);
	if (ipsec_overlay_private(r->overlay))
		return (ipsec_overlay_encode(w, marker, body));
	return (wfmt(w, "%s%s", marker, body));
}

/* Re-render and compare every byte, including comments and whitespace. */
static bool
managed(struct work *w, const struct arc_job_spec *sp, const char *marker,
    struct ipsec_route_change *r)
{
	char		 local[52], remote[52], lid[254], rid[254];
	char		 a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN];
	const char	*p, *text;
	char		*copy;

	text = r->before;
	if (ipsec_overlay_private(r->overlay)) {
		copy = wstrdup(w, text);
		if (!ipsec_overlay_decode(copy))
			return (false);
		text = copy;
	}
	p = strstr(text, "    local_ts = ");
	if (p == NULL || sscanf(p, " local_ts = %51s remote_ts = %51s",
	    local, remote) != 2 || !selectors(local, remote))
		return (false);
	r->local = wstrdup(w, local);
	r->remote = wstrdup(w, remote);
	if ((p = strstr(text, "        version = 2\n")) != NULL) {
		if (r->overlay == NULL || strcmp(local, TRANSIT) != 0 ||
		    sscanf(p, " version = 2 unique = keep local_addrs = %45s "
		    "remote_addrs = %45s local { auth = pubkey id = %253s } "
		    "remote { auth = pubkey id = %253s", a, b, lid, rid) != 4 ||
		    !parent_parameters(a, b, lid, rid))
			return (false);
		r->new_parent = true;
		r->local_addr = wstrdup(w, a);
		r->remote_addr = wstrdup(w, b);
		r->local_id = wstrdup(w, lid);
		r->remote_id = wstrdup(w, rid);
	}
	if ((p = strstr(text, "# arcana boot")) != NULL) {
		if (!r->new_parent || sscanf(p, "# arcana boot mtu %4u "
		    "fib %5u tunnelfib %5u", &r->boot_mtu, &r->boot_fib,
		    &r->boot_tunnelfib) != 3 || r->boot_mtu < IPSEC_MTU_MIN ||
		    r->boot_mtu > IPSEC_MTU_MAX || r->boot_fib > 65535 ||
		    r->boot_tunnelfib > 65535)
			return (false);
	}
	r->managed_clone = strstr(text, IPSEC_CLONE_MARKER) != NULL;
	return ((!r->managed_clone || (r->new_parent &&
	    ipsec_overlay_private(r->overlay))) &&
	    strcmp(r->before, fragment(w, sp, marker, r)) == 0);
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

/* Other peers can have literal address identities. A validated address
 * cannot match the dedicated DNS identity. Never treat an unspecified
 * address or a pattern as evidence of a separate peer. */
bool
ipsec_distinct_id(const char *id, const char *dedicated)
{
	char	 buf[INET6_ADDRSTRLEN];

	if (id == NULL)
		return (false);
	if (ipsec_transit_id(id))
		return (strcasecmp(id, dedicated) != 0);
	return (address(strchr(id, ':') == NULL ? AF_INET : AF_INET6,
	    id, buf));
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
listing(struct work *w, const struct ipsec_route_change *r,
    const char *what, const char *event, const char *kids)
{
	struct execres	 res;
	ucl_object_t	*list;
	char		*argv[] = { (char *)(uintptr_t)opts.swanctl_bin,
	    (char *)(uintptr_t)what, (char *)(uintptr_t)"--pretty", NULL };

	if (r->control != NULL)
		return (ipsec_control_list(w, &r->control->daemon, what));
	if (!same_vnet(w))
		return (NULL);
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_private(w, argv, &res) != 0 || res.truncated ||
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
	return (s != NULL && s[0] != '\0' && strcmp(s, "0.0.0.0") != 0 &&
	    strcmp(s, "::") != 0 && strpbrk(s, "%*?^$/") == NULL ? s : NULL);
}

/* Missing identity data cannot prove that two parents are distinct. */
static bool
overlap(const struct ipsec_route_change *r, const char *local, const char *remote)
{

	return ((local == NULL || strcasecmp(local, r->local_id) == 0) &&
	    (remote == NULL || strcasecmp(remote, r->remote_id) == 0));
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
		if (overlap(r, local, remote))
			return (false);
	}
	return (true);
}

/* For an entire new IKE both peers must distinguish it from every
 * existing parent. A reqid by itself is local to one kernel. */
static bool
other_ike(const struct ipsec_route_change *r, const char *local,
    const char *remote)
{

	return (ipsec_distinct_id(local, r->local_id) &&
	    ipsec_distinct_id(remote, r->remote_id));
}

static bool
one_endpoint(const ucl_object_t *c, const char *key, const char *want)
{
	const ucl_object_t	*list, *v;
	const char		*s;
	char			 left[INET6_ADDRSTRLEN], right[INET6_ADDRSTRLEN];
	int			 af;

	list = ucl_object_lookup(c, key);
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY ||
	    ucl_array_size(list) != 1 || (v = ucl_array_find_index(list, 0)) ==
	    NULL || (s = ucl_object_tostring(v)) == NULL)
		return (false);
	if (strcmp(want, "%any") == 0)
		return (strcmp(s, want) == 0);
	af = strchr(want, ':') == NULL ? AF_INET : AF_INET6;
	return (address(af, want, left) && address(af, s, right) &&
	    strcmp(left, right) == 0);
}

static bool
loaded_parent(const ucl_object_t *c, const struct ipsec_route_change *r)
{
	const ucl_object_t	*local, *remote;

	local = ucl_object_lookup(c, "local-1");
	remote = ucl_object_lookup(c, "remote-1");
	return (is(c, "unique", "UNIQUE_KEEP") && local != NULL &&
	    remote != NULL && is(local, "class", "public key") &&
	    is(remote, "class", "public key") &&
	    is(local, "id", r->local_id) && is(remote, "id", r->remote_id) &&
	    one_endpoint(c, "local_addrs", r->local_addr) &&
	    one_endpoint(c, "remote_addrs", r->remote_addr));
}

static bool
reserved_name(const struct arc_job_spec *sp, const ucl_object_t *obj)
{
	const char	*name;

	name = field(obj, "name");
	return (name == NULL || strcasecmp(name, sp->conn) == 0 ||
	    strcasecmp(name, sp->child) == 0);
}

static const char *fingerprint(struct work *, const char *, const char *);

/* Pin unrelated loaded configuration and traps, even for inactive IKEs. */
static bool
preserved(struct work *w, const ucl_object_t *list, const char *skip,
    const char **pin)
{
	const ucl_object_t	*c;
	ucl_object_iter_t	 it;
	const char		*hash;
	char			*json;

	it = NULL;
	hash = "";
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		if (skip != NULL && is(c, "name", skip))
			continue;
		json = (char *)ucl_object_emit(c, UCL_EMIT_JSON_COMPACT);
		if (json == NULL)
			return (false);
		hash = fingerprint(w, hash, json);
		free(json);
		if (hash == NULL)
			return (false);
	}
	if (*pin == NULL)
		*pin = hash;
	return (strcmp(hash, *pin) == 0);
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

	list = listing(w, r, "--list-conns", "list-conn event", "children");
	if (list == NULL)
		return ("cannot verify loaded strongSwan connections");
	if (!r->new_parent && (r->binding != NULL || r->overlay != NULL ||
	    ((add || r->sync) && strcmp(r->local, TRANSIT) == 0)) &&
	    !isolated(w, list, sp, r)) {
		ucl_object_unref(list);
		return ("expected distinct, explicit IKE identities");
	}
	parents = matches = 0;
	conflict = r->control != NULL &&
	    !preserved(w, list, sp->conn, &r->control->loaded);
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		ours = is(c, "name", sp->conn);
		if (r->new_parent && (ucl_object_lookup(c, "local-2") != NULL ||
		    ucl_object_lookup(c, "remote-2") != NULL ||
		    (ours ? !r->sync || !loaded_parent(c, r) :
		    reserved_name(sp, c) || !other_ike(r, identity(c, "local-1"),
		    identity(c, "remote-1")))))
			conflict = true;
		if (ours) {
			parents++;
			if (!is(c, "version", "IKEv2"))
				conflict = true;
		}
		kt = NULL;
		while ((child = ucl_object_iterate(ucl_object_lookup(c,
		    "children"), &kt, true)) != NULL) {
			id = ucl_object_lookup(child, "reqid");
			if (r->new_parent && (ours ? !is(child, "name", sp->child) :
			    reserved_name(sp, child)))
				conflict = true;
			/* Current list-conns omits policies, start_action and
			 * reqid. Reject contradictory values if reported. */
			if (ours && r->new_parent &&
			    ((ucl_object_lookup(child, "policies") != NULL &&
			    !is(child, "policies", "no")) ||
			    (ucl_object_lookup(child, "start_action") != NULL &&
			    !is(child, "start_action", "none"))))
				conflict = true;
			if (is(child, "name", sp->child)) {
				matches++;
				if (!ours || !is(child, "mode", "TUNNEL") ||
				    ((r->sync || r->overlay != NULL) && !matches_ts(child, r)) ||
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
	if (parents != (r->new_parent && !r->sync ? 0U : 1U) ||
	    conflict || matches > 1 || (add && matches != 0) ||
	    (r->sync && matches != 1))
		return (r->new_parent ?
		    "cannot verify a distinct transit IKE, child and reqid" :
		    "expected one external IKEv2 connection and an "
		    "unambiguous child name and reqid");
	list = listing(w, r, "--list-pols", "list-policy event", "children");
	if (list == NULL)
		return ("cannot verify strongSwan trap policies");
	if (r->control != NULL && !preserved(w, list, NULL, &r->control->traps))
		conflict = true;
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL)
		if (is(c, "child", sp->child) || (r->new_parent &&
		    (is(c, "child", sp->conn) || is(c, "ike", sp->conn) ||
		    is(c, "ike", sp->child))) || ucl_object_toint(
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

	list = listing(w, r, "--list-sas", "list-sa event", "child-sas");
	if (list == NULL)
		return ("cannot verify installed strongSwan SAs");
	error = NULL;
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		/* An IKE_SA may outlive a configuration reload. Do not rely
		 * on distinct IDs in the loaded parents alone for transit. */
		if (r->new_parent && (is(c, "name", sp->conn) ?
		    (pair == NULL ||
		    ucl_object_toint(ucl_object_lookup(c, "version")) != 2 ||
		    !is(c, "local-id", r->local_id) ||
		    !is(c, "remote-id", r->remote_id)) :
		    reserved_name(sp, c) || !other_ike(r, field(c, "local-id"),
		    field(c, "remote-id")))) {
			error = "transit IKE name or identity in use by an active SA";
			goto out;
		}
		if (r->local_id != NULL && strcmp(r->local, TRANSIT) == 0 &&
		    !is(c, "name", sp->conn) && overlap(r, field(c, "local-id"),
		    field(c, "remote-id"))) {
			error = "overlapping IKE identities in active SAs";
			goto out;
		}
		kt = NULL;
		while ((child = ucl_object_iterate(ucl_object_lookup(c,
		    "children"), &kt, true)) != NULL) {
			id = ucl_object_lookup(child, "reqid");
			match = is(c, "name", sp->conn) &&
			    is(child, "name", sp->child);
			used = id != NULL && ucl_object_toint(id) == sp->reqid;
			if (r->new_parent && !match && (reserved_name(sp, child) ||
			    is(c, "name", sp->conn))) {
				error = "transit child name in use by an active SA";
				goto out;
			}
			if (!used && !match && !is(child, "name", sp->child)) {
				if (is(c, "name", sp->conn) &&
				    (r->sync || adding(sp)) &&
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
 * ifconfig omits a FIB both for zero and on ioctl failure. Require a
 * complete, independent read from the same VNET, even for a preview.
 * Compare the canonical reply so partial and overflowing numbers fail.
 */
static bool
link_verify(struct work *w, const struct arc_job_spec *sp, struct link_state *ls)
{
	struct execres	 res;
	const char	*err, *expected;
	char		*value, *rest;
	char		*argv[] = { (char *)(uintptr_t)opts.helper_bin,
	    (char *)(uintptr_t)"--scope-helper", wfmt(w, "%d", w->jid),
	    (char *)(uintptr_t)"ipsec-current", (char *)(uintptr_t)sp->interface,
	    (char *)(uintptr_t)"-", NULL };

	if (!same_vnet(w))
		return (false);
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_private(w, argv, &res) != 0 || res.truncated ||
	    res.out == NULL || res.outlen > 64 || strlen(res.out) != res.outlen ||
	    !same_vnet(w))
		return (false);
	rest = wstrdup(w, res.out);
	value = strsep(&rest, " ");
	if (rest == NULL)
		return (false);
	ls->index = (unsigned)strtonum(value, 1, UINT_MAX, &err);
	if (err != NULL)
		return (false);
	expected = wfmt(w, "%u %u %u %u %u", ls->index, ls->reqid, ls->mtu,
	    ls->fib, ls->tunnelfib);
	return (!w->oom && strcmp(res.out, expected) == 0);
}

enum link_query {
	LINK_BOUND, LINK_MISSING, LINK_CLONE, LINK_OPTIONAL, LINK_CONTROL
};

/*
 * Use the same VNET for addresses, reqid ownership and readback.  A
 * missing local address can otherwise give a successful no-op on FreeBSD.
 */
static const char *
link_scan(struct work *w, const struct arc_job_spec *sp, struct link_state *ls,
    const struct tunnel *target, enum link_query query)
{
	struct execres	 res;
	char		*argv[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)"-a", NULL };
	char		*text, *line, *p, *q, af[8], src[46], dst[46], extra;
	char		 addr[INET6_ADDRSTRLEN];
	bool		 current, local, found, bound, remote;
	unsigned	 id, flags;
	bool		 listed, need_id;

	memset(ls, 0, sizeof(*ls));
	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_private(w, argv, &res) != 0 || res.truncated ||
	    res.out == NULL || strlen(res.out) != res.outlen)
		return ("cannot verify interfaces");
	text = wstrdup(w, res.out);
	listed = need_id = false;
	found = current = bound = local = remote = false;
	while ((line = strsep(&text, "\n")) != NULL) {
		if (*line == '\0')
			continue;
		if (*line != ' ' && *line != '\t') {
			p = strchr(line, ':');
			if (p == NULL)
				return ("incomplete interface listing");
			*p++ = '\0';
			if (need_id)
				return ("missing IPsec interface reqid");
			listed = true;
			current = strcmp(line, sp->interface) == 0;
			need_id = query != LINK_BOUND &&
			    strncmp(line, "ipsec", 5) == 0 && line[5] != '\0' &&
			    line[5 + strspn(line + 5, "0123456789")] == '\0';
			if (current) {
				if (query == LINK_MISSING)
					return ("IPsec interface already exists");
				if (sscanf(p, " flags=%x", &flags) != 1)
					return ("cannot read IPsec interface flags");
				ls->up = (flags & IFF_UP) != 0;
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
			    (current && (bound ||
			    (query != LINK_CLONE && id != sp->reqid))) ||
			    (!current && id == sp->reqid))
				return ("interface reqid mismatch or collision");
			need_id = false;
			if (current) {
				ls->reqid = id;
				bound = true;
			}
		}
		if (target != NULL && target->af != AF_UNSPEC &&
		    sscanf(line, "%7s %45s", af, src) == 2 &&
		    (strcmp(af, "inet") == 0 || strcmp(af, "inet6") == 0) &&
		    address(target->af, src, addr)) {
			if (!current && strcmp(addr, target->local) == 0 &&
			    strstr(line, "tentative") == NULL &&
			    strstr(line, "duplicated") == NULL &&
			    strstr(line, "detached") == NULL) {
				if (query == LINK_CONTROL && local)
					return ("ambiguous local tunnel address");
				local = true;
			}
			if (strcmp(addr, target->remote) == 0)
				remote = true;
		}
		if (!current)
			continue;
		if (strncmp(line, "description: ", 13) == 0) {
			if (ls->description != NULL)
				return ("ambiguous interface description");
			ls->description = line + 13;
		} else if (strncmp(line, "inet ", 5) == 0 ||
		    strncmp(line, "inet6 ", 6) == 0) {
			ls->addressed = true;
		} else if (strncmp(line, "tunnel ", 7) == 0) {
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
	if (!same_vnet(w))
		return ("IPsec target VNET changed during interface read");
	if (!listed || need_id)
		return ("incomplete IPsec interface inventory");
	if (query == LINK_MISSING || (query == LINK_OPTIONAL && !found))
		return (NULL);
	if (!found || !bound)
		return ("expected an existing ipsec interface with this reqid");
	if (target != NULL && target->af != AF_UNSPEC &&
	    (remote || (!local && (query != LINK_CONTROL ||
	    target->local[0] != '\0'))))
		return ("tunnel endpoints do not match local address ownership");
	if (!link_verify(w, sp, ls))
		return ("cannot verify IPsec interface index, reqid, MTU or FIBs");
	return (NULL);
}

static const char *
link_read(struct work *w, const struct arc_job_spec *sp, struct link_state *ls,
    const struct tunnel *target)
{

	return (link_scan(w, sp, ls, target, LINK_BOUND));
}

static bool
unchanged(const struct link_state *a, const struct link_state *b)
{

	return (a->index == b->index && a->reqid == b->reqid &&
	    a->up == b->up && a->mtu == b->mtu && a->fib == b->fib &&
	    a->tunnelfib == b->tunnelfib && same(&a->ends, &b->ends));
}

static const char *binding(struct work *, const struct ipsec_route_change *,
    const char *);
static const char *sync_owner(struct work *, const struct arc_job_spec *,
    const struct ipsec_route_change *);
static const char *slot_read(struct work *, const char *, struct stat *);

/* Keep the stable plan lock with an ifconfig that outlives its Agent. */
static int
run_ifconfig(struct work *w, int lock, char *const argv[], struct execres *res)
{

	exec_set_fds(lock, -1);
	exec_set_limit(JAIL_READ_SEC);
	return (run_exec(w, argv, res));
}

static const char *
set_ends(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, const struct link_state *target)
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
	if (r->overlay != NULL &&
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL)
		return (e);
	if (r->binding != NULL) {
		const char *text, *pin;
		struct stat sb;

		text = slot_read(w, r->path, &sb);
		if (text == NULL || (pin = binding(w, r, text)) == NULL ||
		    strcmp(pin, r->binding) != 0)
			return ("IPsec watch root or child include changed");
	}
	if (target == &r->want && (e = sync_owner(w, sp, r)) != NULL)
		return (e);
	if (run_ifconfig(w, r->plan_lock, argv, &res) != 0)
		return ("ifconfig could not change the tunnel");
	if (w->dry)
		return (NULL);
	if ((e = link_read(w, sp, &got, NULL)) != NULL)
		return (e);
	/* A stale original may already have lost its local address. */
	if ((target == &r->want || target->running) && !got.running)
		return ("tunnel is not RUNNING, check local address ownership");
	return (unchanged(&got, target) ? NULL :
	    "tunnel readback differs (index, endpoints, MTU or FIB)");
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

/* Bind the registration to the root and slot before any program runs.
 * The second half pins the IKE identities and last verified endpoints. */
static const char *
fingerprint(struct work *w, const char *a, const char *b)
{
	unsigned char	 md[EVP_MAX_MD_SIZE];
	unsigned int	 len;
	const char	*value;
	char		*hex;
	size_t		 i;

	value = wfmt(w, "%zu:%s%zu:%s", strlen(a), a, strlen(b), b);
	if (EVP_Digest(value, strlen(value), md, &len, EVP_sha256(), NULL) !=
	    1 || len < 16 || w->oom)
		return (NULL);
	hex = wmalloc(w, 33);
	for (i = 0; i < 16; i++)
		snprintf(hex + 2 * i, 3, "%02x", md[i]);
	return (hex);
}

static const char *
binding(struct work *w, const struct ipsec_route_change *r, const char *slot)
{
	struct stat	 sb;
	const char	*root;

	root = "host";
	if (w->jail != NULL) {
		if (lstat(w->jroot, &sb) != 0 || !S_ISDIR(sb.st_mode))
			return (NULL);
		root = wfmt(w, "%s:%ju:%ju:%jd:%ld:%s", w->jail,
		    (uintmax_t)sb.st_dev, (uintmax_t)sb.st_ino,
		    (intmax_t)sb.st_birthtim.tv_sec, sb.st_birthtim.tv_nsec,
		    w->jroot);
	}
	/* Keep legacy registrations valid in place. A rename into or out
	 * of the strongSwan include requires new enrollment. */
	if (ipsec_overlay_private(r->overlay))
		root = wfmt(w, "%s:%s", root, ipsec_overlay_name(r->overlay));
	return (fingerprint(w, root, slot));
}

static bool
same_scope(const struct arc_job_spec *sp, const struct ipsec_watch_item *a)
{

	if (sp->jail == NULL || sp->jail[0] == '\0')
		return (a->jail == NULL);
	return (a->jail != NULL && strcmp(a->jail, sp->jail) == 0);
}

/* Watch and unwatch take effect on confirmation only. Keep the read
 * snapshot through the confirmation window for a checked publication. */
static const char *
registration(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, const struct ipsec_watch_item *follow)
{
	struct ipsec_watch_db	*db;
	struct ipsec_watch_item	*a;
	const char		*e;
	struct stat		 sb;
	size_t			 i;

	r->unwatch = strcmp(sp->verb, "route-unwatch") == 0;
	r->watch = strcmp(sp->verb, "route-watch") == 0;
	if (r->watch && opts.ipsec_watch_s == 0)
		return ("IPsec watches are disabled");
	/* Undoing a removal can also bring the interface up. */
	if (r->numbering && opts.ipsec_watch_s == 0)
		return ("IPsec endpoint reconciliation is disabled");
	if (!r->watch && !r->unwatch && !r->numbering && follow == NULL &&
	    lstat(opts.ipsec_watch_file, &sb) != 0 && errno == ENOENT)
		return (NULL);
	db = wcalloc(w, 1, sizeof(*db));
	if ((e = ipsec_watch_read(w, opts.ipsec_watch_file, db)) != NULL)
		return (e);
	/* A dedicated IKE reserves both names across both namespaces.
	 * Check all rows, even those after a matching follow registration. */
	for (i = 0; (transit(sp) || r->new_parent) && i < db->n; i++) {
		a = &db->items[i];
		if (!same_scope(sp, a) || (sp->reqid == a->reqid &&
		    strcmp(sp->interface, a->interface) == 0 &&
		    strcmp(sp->child, a->child) == 0 &&
		    strcmp(sp->conn, a->conn) == 0))
			continue;
		if (strcasecmp(sp->conn, a->conn) == 0 ||
		    strcasecmp(sp->conn, a->child) == 0 ||
		    strcasecmp(sp->child, a->conn) == 0 ||
		    strcasecmp(sp->child, a->child) == 0)
			return ("another IPsec watch uses this binding");
	}
	for (i = 0; i < db->n; i++) {
		a = &db->items[i];
		if (!same_scope(sp, a) || (sp->reqid != a->reqid &&
		    strcmp(sp->interface, a->interface) != 0 &&
		    strcmp(sp->child, a->child) != 0))
			continue;
		if (sp->reqid != a->reqid ||
		    strcmp(sp->interface, a->interface) != 0 ||
		    strcmp(sp->child, a->child) != 0 ||
		    strcmp(sp->conn, a->conn) != 0)
			return ("another IPsec watch uses this binding");
		/*
		 * Only numbering can inspect a pending row for a retry.
		 * The scoped checkpoint is verified after reading the plan.
		 * Every later read must see the same transaction and phase.
		 */
		if (r->numbering && r->entry != NULL &&
		    r->entry->pending != NULL) {
			if (a->pending == NULL ||
			    strcmp(a->pending, r->entry->pending) != 0 ||
			    (a->prepared == NULL) != (r->entry->prepared == NULL) ||
			    (a->prepared != NULL &&
			    strcmp(a->prepared, r->entry->prepared) != 0) ||
			    strcmp(a->digest, r->entry->digest) != 0 ||
			    db->device != r->registry->device ||
			    db->directory != r->registry->directory)
				return ("pending IPsec address change was replaced");
		} else if (a->pending != NULL && !r->unwatch &&
		    !(r->numbering && r->entry == NULL && (a->prepared != NULL ||
		    strcmp(sp->verb, "route-address") == 0)))
			return ("IPsec address change needs inspection before "
			    "revoking and renewing the watch");
		if (follow != NULL) {
			if (strcmp(a->digest, follow->digest) != 0)
				return ("IPsec watch changed");
			r->registry = db;
			r->entry = a;
			return (NULL);
		}
		if (r->numbering) {
			r->registry = db;
			r->entry = a;
			return (NULL);
		}
		if (!r->unwatch)
			return ("IPsec watch active, revoke with route-unwatch first");
		db->n--;
		memmove(a, a + 1, (db->n - i) * sizeof(*a));
		r->registry = db;
		return (NULL);
	}
	if (follow != NULL || r->unwatch || r->numbering)
		return ("no matching IPsec watch");
	if (r->watch) {
		if (db->n == IPSEC_WATCH_MAX)
			return ("too many IPsec watches");
		r->registry = db;
	}
	return (NULL);
}

/*
 * Pin the interface index and last verified pair. A replacement or
 * manual edit must stop updates even across agent restarts. Keep the
 * identities and addresses out of the registration file.
 */
static const char *
watch_pair(struct work *w, const struct ipsec_route_change *r,
    const struct tunnel *ends)
{
	const char	*ids, *pair;

	if (r->local_id == NULL || r->remote_id == NULL ||
	    (ids = fingerprint(w, r->local_id, r->remote_id)) == NULL ||
	    (pair = fingerprint(w, ends->local, ends->remote)) == NULL)
		return (NULL);
	return (fingerprint(w, wfmt(w, "%u:%s", r->old.index, ids), pair));
}

static const char *
register_item(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, const struct ipsec_watch_item *follow)
{
	struct ipsec_watch_item	*a;
	const char		*pin;

	if (follow != NULL) {
		pin = watch_pair(w, r, &r->old.ends);
		if (pin == NULL || strcmp(pin, follow->digest + 32) != 0)
			return ("IPsec watch identities or tunnel changed");
	}
	pin = watch_pair(w, r, &r->want.ends);
	if (pin == NULL)
		return ("IPsec watch requires explicit IKE identities");
	if (follow == NULL) {
		a = &r->registry->items[r->registry->n++];
		a->jail = w->jail;
		a->conn = sp->conn;
		a->child = sp->child;
		a->interface = sp->interface;
		a->reqid = sp->reqid;
	} else
		a = r->entry;
	a->digest = wfmt(w, "%s%s", r->binding, pin);
	return (NULL);
}

static const char *
save_watch(struct work *w, const struct ipsec_route_change *r)
{
	const char	*e;

	if (w->oom || work_oom_seen())
		return ("could not prepare IPsec watch");
	/* Both arming and releasing a numbering fence need a durable row. */
	e = ipsec_watch_save(w, opts.ipsec_watch_file, r->registry,
	    r->numbering);
	if (e == NULL && !w->dry && (r->watch || r->unwatch))
		ipsec_watch_wake();
	return (e);
}

/* Do not select a different management path because a file is unsafe. */
static bool
absent(struct work *w, const char *path)
{
	struct stat	 sb;
	const char	*base;
	int		 fd;
	bool		 missing;

	if ((fd = scope_open_dir(w, path, &base)) == -1)
		return (errno == ENOENT);
	missing = fstatat(fd, base, &sb, AT_SYMLINK_NOFOLLOW) == -1 &&
	    errno == ENOENT;
	close(fd);
	return (missing);
}

static const char *
external(struct work *w, const struct arc_job_spec *sp)
{
	const char	*conf, *json, *pub;

	ipsec_conn_files(w, sp->conn, &conf, &json, &pub);
	return (absent(w, conf) && absent(w, json) && absent(w, pub) ? NULL :
	    "expected an external connection without an Arcana model");
}

static const char *
include_path(struct work *w, const struct arc_job_spec *sp)
{

	return (wfmt(w, "%s/arcana-routes/%u.conf", opts.swanctl_dir,
	    sp->reqid));
}

/* Recheck the selected management path before applying or confirming
 * endpoints. A failed check must still permit an exact guarded inverse. */
static const char *
sync_owner(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	const char	*e;

	if ((e = external(w, sp)) != NULL)
		return (e);
	if (r->overlay == NULL) {
		if (!absent(w, wfmt(w, "%s/conf.d/" IPSEC_OVERLAY_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_TRANSIT_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_CLONE_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_ADDRESS_FENCE,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_RETIREMENT_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_ADDRESS_INTENT,
		    opts.swanctl_dir, sp->reqid)))
			return ("a conflicting IPsec overlay or clone receipt appeared");
		return (NULL);
	}
	if (!absent(w, include_path(w, sp)))
		return ("a reserved child include appeared during sync");
	return (ipsec_sources_check(w, r->overlay, r->sources));
}

#define	RETIREMENT_MARKER	"# arcana retire 1 "

static int
plan_lock(struct work *w, const struct ipsec_overlay *overlay, uint32_t reqid)
{
	const char *name;

	name = wfmt(w, ".arcana-address.%u.lock", reqid);
	return (w->oom ? -1 :
	    ipsec_binding_lock(ipsec_overlay_parent(w, overlay), name));
}

/* The private record holds the clone receipt and the unchanged plan.
 * Only recovery reads it as a plan, and then only to prove absence. */
static const char *
retirement_read(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	const char	*e, *proof, *end;

	if ((e = ipsec_overlay_retirement_read(w, r->overlay, sp->reqid,
	    &r->retirement, &r->retirement_before)) != NULL ||
	    r->retirement_before == NULL)
		return (e);
	if (r->op != OP_RETIRE)
		return ("IPsec retirement pending, inspect before proceeding");
	proof = strchr(r->retirement_before, '\n');
	if (strncmp(r->retirement_before, RETIREMENT_MARKER,
	    sizeof(RETIREMENT_MARKER) - 1) != 0 ||
	    proof == NULL || proof - r->retirement_before !=
	    sizeof(RETIREMENT_MARKER) - 1 + 32 ||
	    strncmp(++proof, "# arcana clone 1 ", 17) != 0 ||
	    (end = strchr(proof, '\n')) == NULL ||
	    strncmp(end + 1, "# arcana route ", 15) != 0)
		return ("invalid IPsec retirement record");
	r->retirement_published = r->before != NULL;
	if (r->retirement_published && strcmp(r->before, end + 1) != 0)
		return ("IPsec retirement record differs from the staged plan");
	r->before = end + 1;
	r->retirement_clone = wstrndup(w, proof, end + 1 - proof);
	return (w->oom ? "cannot allocate IPsec retirement record" : NULL);
}

/* route-add never migrates an operator's reserved include. All other
 * commands must resolve to a single, unambiguous management path. */
static const char *
load_child(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, const char *marker, struct stat *sb)
{
	const char	*path, *overlay, *e;
	bool		 stage;

	if ((e = external(w, sp)) != NULL)
		return (e);
	stage = adding(sp) && strcmp(sp->verb, "route-add") != 0;
	path = include_path(w, sp);
	overlay = wfmt(w, "%s/conf.d/" IPSEC_OVERLAY_NAME, opts.swanctl_dir,
	    sp->reqid);
	if (!absent(w, path)) {
		if (stage || !absent(w, overlay) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_TRANSIT_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_CLONE_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_ADDRESS_FENCE,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_RETIREMENT_NAME,
		    opts.swanctl_dir, sp->reqid)) ||
		    !absent(w, wfmt(w, "%s/conf.d/" IPSEC_ADDRESS_INTENT,
		    opts.swanctl_dir, sp->reqid)))
			return ("conflicting reserved child include or overlay");
		r->path = path;
		r->before = slot_read(w, path, sb);
		if (r->before == NULL || (adding(sp) ?
		    strcmp(r->before, marker) != 0 : !managed(w, sp, marker, r)))
			return ("missing, unsafe or changed reserved child include");
	} else {
		if (strcmp(sp->verb, "route-add") == 0)
			return ("missing, unsafe or changed reserved child include");
		if ((e = ipsec_overlay_read(w, sp->reqid,
		    transit(sp) || r->op == OP_RETIRE, &r->overlay, &r->before)) !=
		    NULL)
			return (e);
		if (r->overlay != NULL && (e = retirement_read(w, sp, r)) != NULL)
			return (e);
		if (r->overlay == NULL || (stage ? r->before != NULL :
		    r->before == NULL || !managed(w, sp, marker, r)))
			return ("missing, occupied or changed IPsec overlay");
		r->path = wfmt(w, "%s/conf.d/%s", opts.swanctl_dir,
		    ipsec_overlay_name(r->overlay));
		if (ipsec_overlay_private(r->overlay) &&
		    !(stage ? transit(sp) : r->new_parent))
			return ("dedicated transit plan required");
	}
	if (adding(sp)) {
		r->local = sp->local_ts;
		r->remote = sp->remote_ts;
		if (transit(sp)) {
			r->new_parent = true;
			r->managed_clone = preparing(sp);
			r->local_addr = sp->tunnel_local;
			r->remote_addr = sp->tunnel_remote;
			r->local_id = sp->local_id;
			r->remote_id = sp->remote_id;
			if (sp->persist) {
				r->boot_mtu = sp->mtu;
				r->boot_fib = sp->fib;
				r->boot_tunnelfib = sp->tunnelfib;
			}
		}
	}
	return (NULL);
}

/*
 * Check all routing tables inside the target VNET. Check the tag and
 * index again after the dump. A dump cannot exclude a concurrent edit.
 */
static bool
idle_link(struct work *w, const struct arc_job_spec *sp, unsigned index,
    bool bound)
{
	struct execres	 res;
	char		*argv[] = { (char *)(uintptr_t)opts.helper_bin,
	    (char *)(uintptr_t)"--scope-helper", wfmt(w, "%d", w->jid),
	    (char *)(uintptr_t)(bound ? "ipsec-idle" : "ipsec-unused"),
	    (char *)(uintptr_t)sp->interface,
	    wfmt(w, "%u", index), NULL };

	if (!same_vnet(w))
		return (false);
	exec_set_limit(JAIL_READ_SEC);
	return (run_read_private(w, argv, &res) == 0 && !res.truncated &&
	    res.out != NULL && res.outlen == 6 && !memcmp(res.out, "unused", 6) &&
	    same_vnet(w));
}

static bool
unbound(const struct link_state *link)
{

	return (!link->running && !link->up && !link->addressed &&
	    link->ends.af == AF_UNSPEC);
}

static const char *
owned_clone(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct link_state	 got;
	const char		*e;

	if (r->initial.index == 0 || !idle_link(w, sp, r->initial.index, false))
		return ("cannot verify that the new IPsec interface is unused");
	if ((e = link_scan(w, sp, &got, NULL, LINK_CLONE)) != NULL)
		return (e);
	if (!unbound(&got) || got.description == NULL ||
	    strcmp(got.description, r->tag) != 0 ||
	    (!unchanged(&got, &r->old) &&
	    (r->configured || !unchanged(&got, &r->initial))))
		return ("new IPsec interface changed, leaving it alone");
	return (NULL);
}

static const char *
clone_available(struct work *w, const struct arc_job_spec *sp)
{
	struct link_state	 now;
	int			 count;

	if (!same_vnet(w) || helper_sysctl_int(w->jid, "net.fibs", &count) != 0 ||
	    count < 1 || sp->fib >= (unsigned)count ||
	    sp->tunnelfib >= (unsigned)count)
		return ("cannot verify both IPsec FIBs in the selected VNET");
	return (link_scan(w, sp, &now, NULL, LINK_MISSING));
}

static bool delegated(struct work *, const struct ipsec_route_change *);

static const char *
clone_key(struct work *w, const struct ipsec_route_change *r, const char *plan)
{
	struct stat	dir, root;
	const char	*scope;
	int		dfd, fd;
	bool		ok;

	if (plan == NULL || (dfd = ipsec_overlay_dir(w, r->overlay)) == -1)
		return (NULL);
	fd = scope_dirfd(w, "/");
	ok = fd != -1 && fstat(fd, &root) == 0 && fstat(dfd, &dir) == 0;
	if (fd != -1)
		close(fd);
	close(dfd);
	if (!ok)
		return (NULL);
	/* The rc helper and a managing agent see the same scoped directories
	 * even when only the latter resolves an external jail name. */
	scope = wfmt(w, "%ju:%ju:%jd:%ld:%ju:%ju:%jd:%ld",
	    (uintmax_t)root.st_dev, (uintmax_t)root.st_ino,
	    (intmax_t)root.st_birthtim.tv_sec, root.st_birthtim.tv_nsec,
	    (uintmax_t)dir.st_dev, (uintmax_t)dir.st_ino,
	    (intmax_t)dir.st_birthtim.tv_sec, dir.st_birthtim.tv_nsec);
	return (w->oom ? NULL : fingerprint(w, scope, plan));
}

#define	ADDRESS_INTENT	"# arcana intent 1 "
#define	ADDRESS_INTENT_FMT	ADDRESS_INTENT "%s %s\n"

/* The record follows the exact scoped plan across clone restoration.
 * It confers no authority to load an IKE or number a clone at boot. */
static const char *
read_address_intent(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	const char	*e, *key, *tuple, *scope, *digest;
	char		*text, *stored_key;
	size_t		 i;
	bool		 numbered;

	numbered = numbering(sp);
	if ((e = ipsec_overlay_intent_read(w, r->overlay, sp->reqid, &r->intent,
	    &r->intent_before)) != NULL)
		return (e);
	/* Retirement withdraws intent before the plan. If the plan is
	 * gone, a surviving intent cannot belong to the interrupted step. */
	if (r->intent_before != NULL && (adding(sp) ||
	    (r->retirement_before != NULL && !r->retirement_published)))
		return ("orphaned IPsec address intent needs inspection");
	if (numbered) {
		if (replaying(sp))
			r->intent_action = IPSEC_INTENT_REPLAY;
		else if (sp->persist)
			r->intent_action = strcmp(sp->verb, "route-unaddress") == 0 ?
			    IPSEC_INTENT_REVOKE : IPSEC_INTENT_SAVE;
	}
	if (r->intent_before == NULL && r->intent_action == IPSEC_INTENT_NONE)
		return (NULL);
	if (!r->managed_clone || !ipsec_overlay_private(r->overlay))
		return ("IPsec address intent requires a managed private transit clone");
	scope = w->jail == NULL ? "host" : wfmt(w, "jail/%s", w->jail);
	key = clone_key(w, r, r->before);
	if (key == NULL || w->oom || (key = fingerprint(w, key, scope)) == NULL)
		return ("cannot scope IPsec address intent");
	if (r->intent_before != NULL) {
		if (strncmp(r->intent_before, ADDRESS_INTENT,
		    sizeof(ADDRESS_INTENT) - 1) != 0)
			return ("invalid IPsec address intent");
		text = wstrdup(w, r->intent_before + sizeof(ADDRESS_INTENT) - 1);
		if (w->oom)
			return ("cannot allocate IPsec address intent");
		stored_key = strsep(&text, " ");
		for (i = 0; i < nitems(r->intent_names); i++)
			r->intent_names[i] = strsep(&text, i == 2 ? "\n" : " ");
		if (text == NULL || *text != '\0' ||
		    ipsec_address_tuple(w, r->intent_names, &tuple) != NULL)
			return ("invalid IPsec address intent");
		digest = fingerprint(w, key, tuple);
		if (digest == NULL || strcmp(stored_key, digest) != 0)
			return ("IPsec address intent belongs to another plan or scope, "
			    "or the saved addresses changed");
		scope = wfmt(w, ADDRESS_INTENT_FMT, digest, tuple);
		if (w->oom || strcmp(scope, r->intent_before) != 0)
			return ("IPsec address intent is not canonical");
	} else if (r->intent_action != IPSEC_INTENT_SAVE)
		return ("no saved IPsec address intent");
	if (!numbered || replaying(sp))
		return (NULL);
	if ((e = ipsec_address_tuple(w, sp->names.v, &tuple)) != NULL)
		return (e);
	digest = fingerprint(w, key, tuple);
	if (digest == NULL)
		return ("cannot fingerprint IPsec address intent");
	r->intent_after = wfmt(w, ADDRESS_INTENT_FMT, digest, tuple);
	if (w->oom)
		return ("cannot allocate IPsec address intent");
	if (r->intent_before != NULL &&
	    strcmp(r->intent_before, r->intent_after) != 0)
		return ("saved IPsec address intent differs from the requested addresses");
	return (NULL);
}

static const char *
clone_record(struct work *w, const char *key, const struct link_state *link,
    bool retire)
{

	return (wfmt(w, "# arcana clone 1 %s %u %u %u %u %u %u %s\n",
	    key, (unsigned)retire, link->index, link->reqid, link->mtu,
	    link->fib, link->tunnelfib, link->description));
}

static const char *
clone_receipt(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, bool stage)
{
	struct link_state	*proof = &r->clone_proof;
	char			 digest[33], tag[40];
	const char		*e, *key, *record, *stored;
	uintmax_t		 index;
	unsigned		 retire;

	if ((e = ipsec_overlay_clone_read(w, r->overlay, sp->reqid, &r->clone,
	    &r->clone_before)) != NULL)
		return (e);
	if (stage || !r->managed_clone) {
		if (r->clone_before != NULL)
			return ("unexpected IPsec clone receipt");
		return (r->retirement_before == NULL ? NULL :
		    "unexpected IPsec retirement record");
	}
	if (r->retirement_published && r->clone_before == NULL)
		return ("IPsec retirement plan reappeared without its clone receipt");
	stored = r->retirement_clone != NULL ? r->retirement_clone : r->clone_before;
	if (r->clone_before != NULL && strcmp(r->clone_before, stored) != 0)
		return ("IPsec clone receipt differs from the retirement record");
	if (stored == NULL)
		return (strcmp(sp->verb, "route-remove") == 0 ? NULL :
		    "missing IPsec clone receipt");
	key = clone_key(w, r, r->before);
	if (key == NULL || sscanf(stored, "# arcana clone 1 %32s "
	    "%1u %10ju %5u %4u %5u %5u %39s", digest, &retire, &index,
	    &proof->reqid, &proof->mtu, &proof->fib, &proof->tunnelfib, tag) != 8 ||
	    strcmp(key, digest) != 0 || retire > 1 || index == 0 ||
	    index > UINT_MAX ||
	    proof->reqid != sp->reqid || proof->mtu < IPSEC_MTU_MIN ||
	    proof->mtu > IPSEC_MTU_MAX || proof->fib > 65535 ||
	    proof->tunnelfib > 65535 || strncmp(tag, "arcana-", 7) != 0 ||
	    strlen(tag) != 39 || strspn(tag + 7, "0123456789abcdef") != 32 ||
	    (r->boot_mtu != 0 && (proof->mtu != r->boot_mtu ||
	    proof->fib != r->boot_fib || proof->tunnelfib != r->boot_tunnelfib)))
		return ("changed or incomplete IPsec clone receipt");
	proof->index = (unsigned)index;
	proof->description = wstrdup(w, tag);
	r->clone_retire = retire != 0;
	record = clone_record(w, key, proof, r->clone_retire);
	return (!w->oom && strcmp(record, stored) == 0 ? NULL :
	    "invalid IPsec clone receipt");
}

static bool
clone_link_matches(const struct link_state *proof, const struct link_state *link)
{

	return (proof->index != 0 && proof->index == link->index &&
	    proof->reqid == link->reqid && proof->mtu == link->mtu &&
	    proof->fib == link->fib && proof->tunnelfib == link->tunnelfib &&
	    proof->description != NULL && link->description != NULL &&
	    strcmp(proof->description, link->description) == 0);
}

static const char *
clone_observed(struct work *w, const struct ipsec_route_change *r,
    const struct link_state *link)
{

	if (!r->managed_clone)
		return (NULL);
	if (!clone_link_matches(&r->clone_proof, link))
		return ("transit clone differs from its receipt");
	return (ipsec_overlay_finish(w, r->clone, true));
}

static const char *
clone_intent(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, const char *tag)
{
	const struct ipsec_route_change proposed = {
		.overlay = r->overlay, .before = r->after,
	};
	const char	*e, *key, *record;

	key = clone_key(w, r, r->before == NULL ? r->after : r->before);
	if (key == NULL || w->oom)
		return ("cannot scope IPsec clone receipt");
	if (r->before == NULL)
		r->clone_retire = delegated(w, &proposed);
	r->clone_proof = (struct link_state){
		.description = tag, .reqid = sp->reqid, .mtu = sp->mtu,
		.fib = sp->fib, .tunnelfib = sp->tunnelfib,
	};
	record = clone_record(w, key, &r->clone_proof, r->clone_retire);
	if (w->oom)
		return ("cannot allocate IPsec clone intent");
	e = ipsec_overlay_receipt_write(w, r->clone, record);
	if (e == NULL && !w->dry)
		r->clone_changed = true;
	return (e);
}

/* Undo the unverified transition first, then the last verified intent. */
static const char *
undo_clone_receipt(struct work *w, const struct ipsec_route_change *r)
{
	const char	*e;

	if (r->clone == NULL)
		return (NULL);
	e = ipsec_overlay_finish(w, r->clone, false);
	if (e == NULL && r->clone_changed)
		e = ipsec_overlay_receipt_write(w, r->clone, r->clone_before);
	return (e == NULL ? NULL :
	    wfmt(w, "IPsec clone receipt rollback incomplete: %s", e));
}

/* With extra arguments ifconfig can silently drop 'create' when a
 * competing creator wins the name. Issue a bare, exclusive create.
 * Refuse an unverifiable partial clone instead of destroying by name. */
static const char *
prepare_clone(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	struct execres		 res;
	struct link_state	 now;
	const char		*e, *key, *record;
	char			*name, *tag;
	char			*create[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)sp->interface, (char *)(uintptr_t)"create", NULL };
	char			*configure[] = { create[0], create[1],
	    (char *)(uintptr_t)"description", NULL, (char *)(uintptr_t)"reqid",
	    wfmt(w, "%u", sp->reqid), (char *)(uintptr_t)"mtu",
	    wfmt(w, "%u", sp->mtu), (char *)(uintptr_t)"fib",
	    wfmt(w, "%u", sp->fib), (char *)(uintptr_t)"tunnelfib",
	    wfmt(w, "%u", sp->tunnelfib), (char *)(uintptr_t)"down", NULL };

	name = create[1];
	tag = wfmt(w, "arcana-%08x%08x%08x%08x", arc4random(), arc4random(),
	    arc4random(), arc4random());
	configure[3] = tag;
	if ((e = clone_available(w, sp)) != NULL)
		return (e);
	if (w->oom || !same_vnet(w))
		return ("cannot prepare IPsec interface in this VNET");
	if (r->managed_clone && (e = clone_intent(w, sp, r, tag)) != NULL)
		return (e);
	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	if (run_ifconfig(w, r->plan_lock, create, &res) != 0) {
		/* The tool can fail after creation. An uncertain result never
		 * authorizes deletion or a claim that rollback succeeded. */
		if (!w->dry &&
		    link_scan(w, sp, &now, NULL, LINK_MISSING) != NULL) {
			r->attempted = true;
			r->tag = tag;
		}
		return ("could not create a new IPsec interface");
	}
	if (!w->dry) {
		r->attempted = true;
		r->tag = tag;
		e = link_scan(w, sp, &r->initial, NULL, LINK_CLONE);
		/* Until a reqid is set, a new interface may report zero
		 * or an automatically assigned ID outside the manual range. */
		if (e != NULL || !unbound(&r->initial) ||
		    (r->initial.reqid != 0 && r->initial.reqid <= 16383) ||
		    r->initial.description != NULL ||
		    !idle_link(w, sp, r->initial.index, false) ||
		    link_scan(w, sp, &now, NULL, LINK_CLONE) != NULL ||
		    !unchanged(&now, &r->initial) || !unbound(&now) ||
		    now.description != NULL)
			return (wfmt(w, "inspect %s: cannot verify fresh clone", name));
		r->old = r->initial;
		r->old.reqid = sp->reqid;
		r->old.mtu = sp->mtu;
		r->old.fib = sp->fib;
		r->old.tunnelfib = sp->tunnelfib;
	}
	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	if (run_ifconfig(w, r->plan_lock, configure, &res) != 0)
		return ("could not configure the new IPsec interface");
	if (w->dry)
		return (NULL);
	if ((e = link_read(w, sp, &now, NULL)) != NULL)
		return (e);
	if (!unchanged(&now, &r->old) || !unbound(&now) ||
	    now.description == NULL || strcmp(now.description, tag) != 0)
		return ("IPsec configuration did not take effect");
	r->configured = true;
	if (!r->managed_clone)
		return (NULL);
	key = clone_key(w, r, r->before == NULL ? r->after : r->before);
	if (key == NULL)
		return ("cannot scope IPsec clone receipt");
	r->clone_proof.index = now.index;
	record = clone_record(w, key, &r->clone_proof, r->clone_retire);
	return (w->oom ? "cannot allocate IPsec clone receipt" :
	    ipsec_overlay_receipt_write(w, r->clone, record));
}

static const char *
destroy_clone(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct execres		 res;
	struct link_state	 gone;
	const char		*e;
	char			*argv[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)sp->interface, (char *)(uintptr_t)"destroy", NULL };

	if (r->initial.index == 0)
		return (wfmt(w, "inspect %s, creation could not be verified",
		    sp->interface));
	if (!absent(w, include_path(w, sp)))
		return ("reserved child include appeared, leaving interface alone");
	if ((e = owned_clone(w, sp, r)) != NULL ||
	    (r->clone_changed &&
	    (e = ipsec_overlay_finish(w, r->clone, true)) != NULL) ||
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = sync_owner(w, sp, r)) != NULL)
		return (e);
	if (!same_vnet(w))
		return ("IPsec target VNET changed");
	if (run_ifconfig(w, r->plan_lock, argv, &res) != 0)
		return ("could not undo the new IPsec interface");
	if (w->dry)
		return (NULL);
	if (link_scan(w, sp, &gone, NULL, LINK_MISSING) != NULL)
		return ("cannot verify removal of the new IPsec interface");
	return (NULL);
}

static const char *
undo_clone(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct ipsec_route_change current;
	const char		*e;

	current = *r;
	if ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = ipsec_sources_check(w, r->overlay,
	    r->sources)) != NULL || (e = external(w, sp)) != NULL ||
	    (e = registration(w, sp, &current, NULL)) != NULL ||
	    (e = connections(w, sp, &current, true)) != NULL ||
	    (e = installed(w, sp, &current, NULL)) != NULL)
		return (e);
	return (destroy_clone(w, sp, r));
}

struct boot_item {
	struct arc_job_spec		spec;
	struct ipsec_route_change	route;
};

/* The rc script and this one-shot helper both refuse a shared-stack jail.
 * No VNET attachment, registration or daemon connection during boot. */
static bool
own_stack(void)
{
	size_t	 size;
	int	 value;

	size = sizeof(value);
	if (sysctlbyname("security.jail.jailed", &value, &size, NULL, 0) == -1 ||
	    size != sizeof(value))
		return (false);
	if (value == 0)
		return (true);
	return (value == 1 && sysctlbyname("security.jail.vnet", &value,
	    &size, NULL, 0) == 0 && size == sizeof(value) && value == 1);
}

/* A marker alone confers no authority. Validate the complete generated
 * IKE, the directory and the other source files just as at publication. */
static const char *
boot_plan(struct work *w, uint32_t id, struct boot_item *item)
{
	struct arc_job_spec		*sp;
	struct ipsec_route_change	*r;
	const char			*e, *marker;
	char				 conn[33], child[33], name[16];
	unsigned			 reqid;

	sp = &item->spec;
	r = &item->route;
	if ((e = ipsec_overlay_read(w, id, false, &r->overlay,
	    &r->before)) != NULL)
		return (e);
	if (r->before == NULL)
		return ("IPsec boot file disappeared");
	if (strstr(r->before, "# arcana boot") == NULL)
		return (NULL);
	if ((r->plan_lock = plan_lock(w, r->overlay, id)) == -1)
		return ("IPsec boot plan is busy or its lock is unsafe");
	if ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = ipsec_overlay_retirement_read(w, r->overlay, id,
	    &r->retirement, &r->retirement_before)) != NULL)
		return (e);
	if (r->retirement_before != NULL) {
		warnx("IPsec boot skipped reqid %u with a pending retirement", id);
		return (NULL);
	}
	if (sscanf(r->before, "# arcana route %32s %32s %15s %5u", conn,
	    child, name, &reqid) != 4 || reqid != id)
		return ("invalid IPsec boot marker");
	sp->kind = ARC_JOB_KIND_IPSEC;
	sp->verb = "route-transit";
	sp->conn = wstrdup(w, conn);
	sp->child = wstrdup(w, child);
	sp->interface = wstrdup(w, name);
	sp->has_reqid = sp->persist = sp->safe = true;
	sp->reqid = id;
	marker = wfmt(w, "# arcana route %s %s %s %u\n", conn, child, name, id);
	if (!managed(w, sp, marker, r) || !r->new_parent || r->boot_mtu == 0)
		return ("invalid or changed IPsec boot file");
	sp->local_ts = r->local;
	sp->remote_ts = r->remote;
	sp->tunnel_local = r->local_addr;
	sp->tunnel_remote = r->remote_addr;
	sp->local_id = r->local_id;
	sp->remote_id = r->remote_id;
	sp->has_mtu = sp->has_fib = sp->has_tunnelfib = true;
	sp->mtu = r->boot_mtu;
	sp->fib = r->boot_fib;
	sp->tunnelfib = r->boot_tunnelfib;
	if ((e = ipsec_check(sp)) != NULL ||
	    (e = clone_receipt(w, sp, r, false)) != NULL ||
	    (e = ipsec_sources_read(w, sp, r->overlay, r->local_id,
	    r->remote_id, true, &r->sources)) != NULL ||
	    (e = sync_owner(w, sp, r)) != NULL)
		return (e);
	return (NULL);
}

static const char *
restore_clones(struct work *w)
{
	struct boot_item		*items;
	struct ipsec_route_change	*r;
	struct arc_job_spec		*sp;
	uint32_t			 ids[IPSEC_BOOT_MAX];
	size_t				 n, i, j;
	const char			*e;
	bool				 left;

	if (!own_stack())
		return ("IPsec boot requires a private network stack");
	if ((e = ipsec_overlay_ids(w, ids, &n)) != NULL || n == 0)
		return (e);
	items = wcalloc(w, n, sizeof(*items));
	for (i = 0; i < n; i++)
		items[i].route.plan_lock = -1;
	for (i = 0; i < n; i++) {
		if ((e = boot_plan(w, ids[i], &items[i])) != NULL)
			goto done;
		if (items[i].route.boot_mtu == 0)
			continue;
		sp = &items[i].spec;
		for (j = 0; j < i; j++)
			if (items[j].route.boot_mtu != 0 &&
			    strcmp(items[j].spec.interface, sp->interface) == 0) {
				e = "two IPsec boot files claim one interface";
				goto done;
			}
		if ((e = clone_available(w, sp)) != NULL)
			goto done;
	}
	if (w->oom || work_oom_seen()) {
		e = "out of memory preparing IPsec boot";
		goto done;
	}
	for (i = 0; i < n; i++) {
		r = &items[i].route;
		if (r->boot_mtu == 0)
			continue;
		sp = &items[i].spec;
		if ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
		    (e = ipsec_overlay_finish(w, r->retirement, true)) != NULL ||
		    (e = sync_owner(w, sp, r)) != NULL ||
		    (e = prepare_clone(w, sp, r)) != NULL ||
		    (e = owned_clone(w, sp, r)) != NULL ||
		    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
		    (e = sync_owner(w, sp, r)) != NULL ||
		    (r->clone != NULL &&
		    (e = ipsec_overlay_finish(w, r->clone, true)) != NULL))
			break;
	}
	if (w->oom || work_oom_seen()) {
		w->oom = false;
		work_oom_clear();
		e = "out of memory restoring IPsec interfaces";
		if (i == n)
			i--;
	} else if (i == n) {
		e = NULL;
		goto done;
	}
	/* Only this invocation's down, unused and exactly tagged clones.
	 * Never consult a not-yet-started daemon or undo prior boot state. */
	left = false;
	for (j = i + 1; j != 0; j--) {
		r = &items[j - 1].route;
		if (r->attempted &&
		    destroy_clone(w, &items[j - 1].spec, r) != NULL) {
			left = true;
			continue;
		}
		if (undo_clone_receipt(w, r) != NULL)
			left = true;
	}
	if (left)
		e = "IPsec boot incomplete, inspect retained interfaces and clone receipts";
done:
	for (i = 0; i < n; i++)
		if (items[i].route.plan_lock >= 0)
			close(items[i].route.plan_lock);
	return (e);
}

int
ipsec_route_boot(void)
{
	struct work	 w;
	const char	*error;

	work_init(&w);
	error = restore_clones(&w);
	if (error != NULL)
		fprintf(stderr, "arcana-agent: %s\n", error);
	work_free(&w);
	return (error != NULL);
}

/* A pending job is invisible to any operator reload. Recheck each input
 * at confirmation and undo a partial publication only if still ours. */
static const char *
publish_child(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool confirm)
{
	struct ipsec_route_change	 current;
	struct link_state		 got;
	const char			*e;

	if (!confirm) {
		if (w->dry)
			(void)work_dry(w, step_begin(w, STEP_FILE, "cancel",
			    "discard pending IPsec overlay change"));
		/*
		 * Withdrawal removes the plan first. Restore the receipt
		 * first so a failed inverse cannot publish a plan without it.
		 */
		if (r->after == NULL && r->clone_before != NULL &&
		    ipsec_overlay_changed(r->overlay)) {
			e = undo_clone_receipt(w, r);
			if (e != NULL)
				return (e);
			e = ipsec_overlay_finish(w, r->clone, true);
			if (e != NULL)
				return (wfmt(w, "IPsec clone receipt rollback "
				    "incomplete: %s", e));
			if ((e = ipsec_overlay_finish(w, r->overlay, false)) != NULL)
				return (e);
		} else if ((e = ipsec_overlay_finish(w, r->overlay, false)) != NULL ||
		    (r->tag != NULL && (e = undo_clone(w, sp, r)) != NULL) ||
		    (e = undo_clone_receipt(w, r)) != NULL)
			return (e);
		return (ipsec_overlay_finish(w, r->intent, false));
	}
	current = *r;
	if ((e = external(w, sp)) != NULL ||
	    (e = registration(w, sp, &current, NULL)) != NULL ||
	    (e = connections(w, sp, &current, adding(sp))) != NULL ||
	    (e = installed(w, sp, &current, NULL)) != NULL ||
	    (e = link_scan(w, sp, &got, NULL, r->boot_mtu != 0 &&
	    r->old.index == 0 ? LINK_MISSING : LINK_BOUND)) != NULL)
		return (e);
	if (r->tag != NULL && ((e = owned_clone(w, sp, r)) != NULL ||
	    (e = clone_observed(w, r, &got)) != NULL))
		return (e);
	if (r->clone != NULL &&
	    (e = ipsec_overlay_finish(w, r->clone, true)) != NULL)
		return (e);
	if (!unchanged(&got, &r->old) || !absent(w, include_path(w, sp)))
		return ("interface or reserved include changed before confirmation");
	if ((e = ipsec_overlay_finish(w, r->retirement, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL ||
	    (e = ipsec_sources_check(w, r->overlay, r->sources)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL ||
	    (r->after == NULL && r->intent_before != NULL &&
	    (e = ipsec_overlay_apply(w, r->intent, NULL)) != NULL) ||
	    (e = ipsec_overlay_apply(w, r->overlay, r->after)) != NULL ||
	    (e = ipsec_sources_check(w, r->overlay,
	    r->sources)) != NULL || (e = external(w, sp)) != NULL)
		return (e);
	if (!absent(w, include_path(w, sp)))
		return ("a reserved include appeared during publication");
	if (r->tag != NULL && (e = owned_clone(w, sp, r)) != NULL)
		return (e);
	if (r->boot_mtu != 0 && r->old.index == 0 &&
	    (e = link_scan(w, sp, &got, NULL, LINK_MISSING)) != NULL)
		return (e);
	if ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL ||
	    (r->clone != NULL &&
	    (e = ipsec_overlay_finish(w, r->clone, true)) != NULL))
		return (e);
	return (r->after == NULL && r->clone_before != NULL ?
	    ipsec_overlay_receipt_write(w, r->clone, NULL) : NULL);
}

static const char *replay_check(struct work *, const struct arc_job_spec *,
    const struct ipsec_route_change *);

/* Number only a watched, installed pair. A stale watch is not authority
 * to bring an interface back up during undo. */
static const char *
address_owner(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct ipsec_route_change	current;
	struct link_state		got;
	const char			*e, *root, *pin;

	current = *r;
	if (r->managed_clone &&
	    ((e = link_read(w, sp, &got, NULL)) != NULL ||
	    (e = clone_observed(w, r, &got)) != NULL))
		return (e);
	if ((r->fence != NULL &&
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL) ||
	    (r->intent != NULL &&
	    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL))
		return (e);
	if (!r->old.running || !same(&r->old.ends, &r->want.ends))
		return ("watch has not reconciled the installed endpoints");
	if ((e = registration(w, sp, &current, NULL)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = sync_owner(w, sp, r)) != NULL ||
	    (e = connections(w, sp, &current, false)) != NULL ||
	    (e = still_installed(w, sp, r)) != NULL)
		return (e);
	root = binding(w, r, r->before);
	pin = watch_pair(w, r, &r->old.ends);
	if (root == NULL || pin == NULL || current.entry == NULL ||
	    r->entry == NULL || strcmp(current.entry->digest,
	    r->entry->digest) != 0 || strncmp(current.entry->digest,
	    root, 32) != 0 || strcmp(current.entry->digest + 32, pin) != 0 ||
	    !same_vnet(w))
		return ("watched interface, endpoints or overlay changed");
	return (replaying(sp) ? replay_check(w, sp, r) : NULL);
}

static const char *
address_scope(struct work *w, const struct ipsec_route_change *r)
{
	const struct ipsec_watch_item	*a = r->entry;
	const char			*scope;

	if (!r->managed_clone || r->clone_before == NULL || a->pending == NULL)
		return (NULL);
	scope = wfmt(w, "%zu:%s %ju %ju %d %s %s %s %s %s\n%s",
	    strlen(r->registry->path), r->registry->path,
	    (uintmax_t)r->registry->device, (uintmax_t)r->registry->directory,
	    w->jid, a->jail == NULL ? "-" : a->jail, a->conn, a->child,
	    a->digest, a->pending, r->clone_before);
	if (r->intent_action == IPSEC_INTENT_NONE && r->intent_before == NULL)
		return (scope);
	return (wfmt(w, "%s\nIPsec address intent %u\n%s", scope,
	    (unsigned)r->intent_action,
	    r->intent_before == NULL ? "-" : r->intent_before));
}

#define	ADDRESS_CHECKPOINT	"# arcana address 2 "
#define	ADDRESS_CHECKPOINT_FMT	ADDRESS_CHECKPOINT "%s %u %s\n"

struct address_run {
	const struct arc_job_spec	*spec;
	struct ipsec_route_change	*route;
};

static const char *
address_record(struct work *w, void *arg, unsigned phase)
{
	struct address_run	*run = arg;
	struct ipsec_route_change *r = run->route;
	const char		*e, *text, *proof;

	if ((e = address_owner(w, run->spec, r)) != NULL)
		return (e);
	text = r->fence_check;
	if (phase != 0) {
		proof = ipsec_address_checkpoint_proof(w, r->addresses,
		    address_scope(w, r));
		if (proof == NULL)
			return ("cannot fingerprint IPsec address checkpoint");
		text = wfmt(w, ADDRESS_CHECKPOINT_FMT, r->fence_key, phase,
		    proof);
	}
	if ((e = ipsec_overlay_receipt_write(w, r->fence, text)) != NULL)
		return (e);
	r->checkpoint_armed = phase != 0;
	return (phase == 0 ? address_owner(w, run->spec, r) : NULL);
}

/*
 * The host watch path is configurable. Anchor the live transition in the
 * scoped plan too, so it remains visible to an Agent with another watch file.
 * Do not record the addresses, peer identity, or raw registry path here.
 */
static const char *
address_fence(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	const char	*current, *key, *scope, *e, *record;
	char		 owner[33], proof[65];
	unsigned	 phase;

	if ((e = ipsec_overlay_fence_read(w, r->overlay, sp->reqid, &r->fence,
	    &current)) != NULL)
		return (e);
	r->fenced = current != NULL;
	if (r->managed_clone && (r->watch || r->numbering) && r->registry != NULL) {
		key = clone_key(w, r, r->before);
		scope = wfmt(w, "%ju %ju %zu:%s", (uintmax_t)r->registry->device,
		    (uintmax_t)r->registry->directory, strlen(r->registry->path),
		    r->registry->path);
		if (key == NULL || w->oom ||
		    (key = fingerprint(w, key, scope)) == NULL)
			return ("cannot scope the IPsec address fence");
		r->fence_key = key;
		r->fence_check = wfmt(w, "# arcana address 1 %s\n", key);
		if (w->oom)
			return ("cannot allocate the IPsec address fence");
	}
	if (!r->fenced)
		return (NULL);
	if (r->fence_check == NULL)
		return ("IPsec address change needs inspection before proceeding");
	if (strcmp(current, r->fence_check) == 0)
		return (NULL);
	if (sscanf(current, ADDRESS_CHECKPOINT "%32[0-9a-f] %1u %64[0-9a-f]",
	    owner, &phase, proof) != 3 || strlen(proof) != 64 || phase == 0 ||
	    strcmp(owner, r->fence_key) != 0)
		return ("IPsec address fence belongs to another watch registry or "
		    "has an invalid checkpoint");
	record = wfmt(w, ADDRESS_CHECKPOINT_FMT, owner, phase, proof);
	if (w->oom || strcmp(record, current) != 0)
		return ("invalid IPsec address checkpoint record");
	r->checkpoint_digest = wstrdup(w, proof);
	r->checkpoint_step = phase;
	r->checkpoint_armed = true;
	return (w->oom ? "cannot allocate IPsec address checkpoint" : NULL);
}

/*
 * A prepared suspension proves no mutating helper was started. A matching
 * safe retry replaces it directly with a fresh suspension, never opening
 * a window for the endpoint worker. Before starting even the first helper,
 * durably revoke that proof. A helper can outlive a killed agent, so an
 * unchanged interface alone cannot establish that it is safe to retry.
 */
static const char *
address_suspend(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r)
{
	const char	*e, *proof;
	int		 step;

	if (r->entry->prepared != NULL) {
		proof = ipsec_address_proof(w, r->addresses, address_scope(w, r));
		if (proof == NULL || strcmp(r->entry->prepared, proof) != 0)
			return ("prepared IPsec address change or original "
			    "state differs");
		step = step_begin(w, STEP_FILE, "retry",
		    "verified interrupted IPsec address preparation");
		step_end(w, step, true, NULL);
	}
	r->entry->pending = wfmt(w, "%08x%08x%08x%08x", arc4random(),
	    arc4random(), arc4random(), arc4random());
	if (r->entry->pending == NULL || w->oom)
		return ("cannot suspend IPsec watch for address change");
	if (r->managed_clone) {
		r->entry->prepared = ipsec_address_proof(w, r->addresses,
		    address_scope(w, r));
		if (r->entry->prepared == NULL)
			return ("cannot record prepared IPsec address change");
	}
	if ((e = save_watch(w, r)) != NULL || w->dry || !r->managed_clone)
		return (e);
	if ((e = address_owner(w, sp, r)) != NULL ||
	    (e = ipsec_address_unchanged(w, r->addresses, false)) != NULL ||
	    (e = registration(w, sp, r, NULL)) != NULL)
		return (e);
	r->entry->prepared = NULL;
	if ((e = save_watch(w, r)) != NULL)
		return (e);
	/* An existing record could be left by a failed directory sync. */
	e = ipsec_overlay_receipt_write(w, r->fence, r->fence_check);
	if (e == NULL) {
		r->fence_created = !r->fenced;
		r->fenced = true;
		r->checkpoint_armed = false;
	}
	return (e);
}

/* Re-read under the change lock to retain any unrelated registrations. */
static const char *
address_resume(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool verified)
{
	struct ipsec_route_change current = *r;
	const char *e;

	if ((r->fence != NULL &&
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL) ||
	    (r->intent != NULL &&
	    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL) ||
	    (e = registration(w, sp, &current, NULL)) != NULL)
		return (e);
	current.entry->pending = NULL;
	e = save_watch(w, &current);
	/* A job that never ran a helper cannot resolve an older interruption. */
	if (e == NULL && !w->dry && r->intent != NULL)
		e = ipsec_overlay_finish(w, r->intent, true);
	if (e == NULL && !w->dry && r->fenced && (verified || r->fence_created))
		e = ipsec_overlay_receipt_write(w, r->fence, NULL);
	if (e == NULL && !w->dry)
		ipsec_watch_wake();
	return (e);
}

/*
 * VICI load-conn has replacement semantics and no compare-and-swap.
 * Require an explicit exclusive writer for exactly one scoped overlay.
 * Only that agent process may operate on the parent it actually loaded.
 * Never infer ownership from a name, or recover it from list-conns, which
 * omits policies and the reqid. A dry run can race with publication.
 */
static pthread_mutex_t receipt_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
	struct ipsec_daemon	daemon;
	char			scope[33];
	unsigned		index, mtu, fib, tunnelfib;
	char			description[256];
	int			jid;
} receipt;

static const char *
owner_token(struct work *w, const char *plan)
{
	unsigned char	 md[EVP_MAX_MD_SIZE];
	unsigned int	 len;
	char		 hex[65];
	const char	*scope;
	size_t		 i;

	if (plan == NULL || EVP_Digest(plan, strlen(plan), md, &len,
	    EVP_sha256(), NULL) != 1 || len != 32)
		return (NULL);
	for (i = 0; i < len; i++)
		snprintf(hex + 2 * i, 3, "%02x", md[i]);
	scope = w->jail == NULL ? "host" : wfmt(w, "jail/%s", w->jail);
	return (wfmt(w, "%s:%s", scope, hex));
}

static bool
delegated(struct work *w, const struct ipsec_route_change *r)
{
	const char	*token;

	/* Watches and boot configuration use the system swanctl endpoint. */
	return (ipsec_overlay_private(r->overlay) && opts.ipsec_owner != NULL &&
	    opts.ipsec_vici != NULL &&
	    strcmp(opts.ipsec_vici, "/var/run/charon.vici") == 0 &&
	    same_vnet(w) && (w->jail != NULL || own_stack()) &&
	    (token = owner_token(w, r->before)) != NULL && !w->oom &&
	    strcmp(opts.ipsec_owner, token) == 0);
}

/*
 * Keep verified unload evidence separate from clone creation evidence.
 * A fresh load can carry the verified clone into this agent's control
 * sequence. Only that sequence can acquire the unload proof.
 */
struct clone_receipt {
	struct ipsec_daemon	daemon;
	struct tunnel		ends;
	char			scope[33];
	char			tag[40];
	unsigned		index, reqid, mtu, fib, tunnelfib;
	int			jid;
	bool			unloaded;
};

static struct clone_receipt created;

static bool
clone_match(const struct clone_receipt *proof,
    const struct ipsec_route_change *r, int jid)
{

	return (proof->index != 0 && proof->jid == jid &&
	    proof->index == r->old.index && proof->reqid == r->old.reqid &&
	    proof->mtu == r->old.mtu && proof->fib == r->old.fib &&
	    proof->tunnelfib == r->old.tunnelfib && !r->old.up &&
	    !r->old.addressed && r->old.description != NULL &&
	    strcmp(r->old.description, proof->tag) == 0 &&
	    strcmp(proof->scope, r->control->scope) == 0);
}

static bool
retire_match(const struct clone_receipt *proof,
    const struct ipsec_route_change *r, int jid)
{

	return (proof->unloaded && clone_match(proof, r, jid) &&
	    same(&proof->ends, &r->old.ends) &&
	    ipsec_daemon_same(&proof->daemon, &r->control->daemon));
}

static bool
retirable(struct work *w, const struct ipsec_route_change *r)
{
	bool ok;

	pthread_mutex_lock(&receipt_lock);
	ok = retire_match(&created, r, w->jid);
	pthread_mutex_unlock(&receipt_lock);
	return (ok);
}

/* Only public metadata is requested. Do not log the listing or accept a
 * wildcard, a certificate shared across SANs or an ambiguous private key. */
static bool
local_identity(struct work *w, const char *id)
{
	struct execres	 res;
	char		*argv[] = { (char *)(uintptr_t)opts.swanctl_bin,
	    (char *)(uintptr_t)"--list-certs", (char *)(uintptr_t)"--type",
	    (char *)(uintptr_t)"x509", (char *)(uintptr_t)"--uri",
	    wfmt(w, "unix://%s", opts.ipsec_vici), NULL };
	char		*text, *line;
	unsigned	 matches;
	bool		 san, key, before, after, cert;

	if (!same_vnet(w))
		return (false);
	exec_set_limit(JAIL_READ_SEC);
	if (run_read_private(w, argv, &res) != 0 || res.truncated ||
	    res.out == NULL || strlen(res.out) != res.outlen || !same_vnet(w))
		return (false);
	text = wstrdup(w, res.out);
	matches = 0;
	cert = san = key = before = after = false;
	while ((line = strsep(&text, "\n")) != NULL) {
		line += strspn(line, " \t");
		if (strncmp(line, "subject:", 8) == 0) {
			if (cert && san && key && before && after)
				matches++;
			cert = true;
			san = key = before = after = false;
		} else if (strncmp(line, "altNames:", 9) == 0) {
			line += 9;
			san = strcasecmp(line + strspn(line, " \t"), id) == 0;
		} else if (strncmp(line, "validity:", 9) == 0)
			before = strstr(line, "not before") != NULL &&
			    strstr(line, ", ok") != NULL;
		else if (strncmp(line, "not after ", 10) == 0)
			after = strstr(line, ", ok") != NULL;
		else if (strncmp(line, "pubkey:", 7) == 0)
			key = strstr(line, ", has private key") != NULL;
	}
	if (cert && san && key && before && after)
		matches++;
	return (matches == 1);
}

static uint32_t
unique_id(const ucl_object_t *o)
{
	const ucl_object_t *v;
	int64_t id;

	v = ucl_object_lookup(o, "uniqueid");
	if (v == NULL || ucl_object_type(v) != UCL_INT)
		return (0);
	id = ucl_object_toint(v);
	return (id > 0 && id <= UINT32_MAX ? (uint32_t)id : 0);
}

static uint32_t
spi(const ucl_object_t *o, const char *key)
{
	const char *s;

	s = field(o, key);
	if (s == NULL || strlen(s) != 8 ||
	    strspn(s, "0123456789abcdefABCDEF") != 8)
		return (0);
	return ((uint32_t)strtoul(s, NULL, 16));
}

/* Pin every unrelated IKE and child ID across the request. For the
 * target require one child, the same endpoints and both kernel SPIs. */
static bool
control_inventory(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, const struct ipsec_guard *guard,
    const struct tunnel *pair, uint32_t *ike)
{
	struct daemon_change	*dc = r->control;
	ucl_object_t		*list;
	const ucl_object_t	*c, *ch;
	ucl_object_iter_t	 it, kt;
	struct tunnel		 ends;
	const char		*peers;
	uint32_t		 id, child, tid, cid;
	bool			 ours, valid, any;

	list = listing(w, r, "--list-sas", "list-sa event", "child-sas");
	if (list == NULL)
		return (false);
	valid = false;
	peers = "";
	tid = cid = 0;
	it = NULL;
	while ((c = ucl_object_iterate(list, &it, true)) != NULL) {
		if (!is(c, "state", "ESTABLISHED") || (id = unique_id(c)) == 0 ||
		    field(c, "name") == NULL)
			goto out;
		ours = is(c, "name", sp->conn);
		if (ours) {
			if (pair == NULL || tid != 0 ||
			    (dc->ike != 0 && id != dc->ike) ||
			    (r->op == OP_INITIATE && !is(c, "initiator", "yes")) ||
			    !is(c, "local-id", r->local_id) ||
			    !is(c, "remote-id", r->remote_id) ||
			    !endpoints(&ends, field(c, "local-host"),
			    field(c, "remote-host")) || !same(pair, &ends))
				goto out;
			tid = id;
		} else if ((peers = fingerprint(w, peers, wfmt(w, "%u:%s",
		    id, field(c, "name")))) == NULL)
			goto out;
		kt = NULL;
		any = false;
		while ((ch = ucl_object_iterate(ucl_object_lookup(c,
		    "children"), &kt, true)) != NULL) {
			if (!is(ch, "state", "INSTALLED") ||
			    (child = unique_id(ch)) == 0 || field(ch, "name") == NULL)
				goto out;
			any = true;
			if (ours) {
				if (cid != 0 || !is(ch, "name", sp->child) ||
				    !matches_ts(ch, r) ||
				    !ipsec_guard_spis(guard, spi(ch, "spi-in"),
				    spi(ch, "spi-out")) ||
				    (dc->child != 0 && child != dc->child))
					goto out;
				cid = child;
			} else if ((peers = fingerprint(w, peers, wfmt(w,
			    "%u:%s", child, field(ch, "name")))) == NULL)
				goto out;
		}
		if (!any)
			goto out;
	}
	if ((pair != NULL) != (tid != 0 && cid != 0) ||
	    (dc->peers != NULL && strcmp(dc->peers, peers) != 0))
		goto out;
	dc->peers = peers;
	if (pair != NULL)
		dc->child = cid;
	*ike = tid;
	valid = true;
out:
	ucl_object_unref(list);
	return (valid);
}

static bool
same_daemon(struct work *w, const struct daemon_change *dc)
{
	struct ipsec_daemon d;

	return (ipsec_daemon_read(w, &d) && ipsec_daemon_same(&dc->daemon, &d));
}

static const char *
control_check(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool loaded, bool active, uint32_t *ike)
{
	struct ipsec_route_change current = *r;
	struct daemon_change	*dc = r->control;
	struct ipsec_guard	*g;
	struct tunnel		 pair = { 0 }, expected = { 0 };
	struct link_state	 got;
	const char		*e, *scope;

	current.sync = loaded;
	scope = binding(w, r, r->before);
	if (!delegated(w, r) || scope == NULL || strcmp(scope, dc->scope) != 0 ||
	    !same_daemon(w, dc))
		return ("exclusive IPsec control scope or daemon changed");
	expected.af = strchr(r->local_addr, ':') != NULL ||
	    strchr(r->remote_addr, ':') != NULL ? AF_INET6 : AF_INET;
	if ((strcmp(r->local_addr, "%any") != 0 && !address(expected.af,
	    r->local_addr, expected.local)) ||
	    (strcmp(r->remote_addr, "%any") != 0 && !address(expected.af,
	    r->remote_addr, expected.remote)))
		return ("invalid transit endpoints");
	if ((e = registration(w, sp, &current, NULL)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (r->fence != NULL &&
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL) ||
	    (e = sync_owner(w, sp, r)) != NULL ||
	    (e = connections(w, sp, &current, !loaded)) != NULL ||
	    (e = installed(w, sp, r, active ? &pair : NULL)) != NULL ||
	    (e = link_scan(w, sp, &got, active ? &pair :
	    (r->op == OP_INITIATE || r->op == OP_LOAD) ? &expected : NULL,
	    LINK_CONTROL)) != NULL ||
	    (e = clone_observed(w, r, &got)) != NULL)
		return (e);
	if (active && ((expected.local[0] != '\0' &&
	    strcmp(expected.local, pair.local) != 0) ||
	    (expected.remote[0] != '\0' &&
	    strcmp(expected.remote, pair.remote) != 0)))
		return ("installed addresses differ from fixed transit endpoints");
	if (got.up || got.addressed || !unchanged(&got, &r->old) ||
	    got.running != r->old.running ||
	    (got.description == NULL) != (r->old.description == NULL) ||
	    (got.description != NULL && (strlen(got.description) >=
	    sizeof(receipt.description) ||
	    strcmp(got.description, r->old.description) != 0)) ||
	    !idle_link(w, sp, got.index, true))
		return ("transit interface changed, in use or not down");
	if ((e = ipsec_guard_read(w, sp->reqid, active ? pair.local : NULL,
	    active ? pair.remote : NULL, &g)) != NULL)
		return (e);
	if (dc->guard != NULL && !ipsec_guard_same(dc->guard, g))
		return ("unrelated IPsec state, target SAs or routes changed");
	if (!control_inventory(w, sp, r, g, active ? &pair : NULL, ike) ||
	    !same_daemon(w, dc) || !same_vnet(w))
		return ("cannot verify IKE, child, daemon or kernel SPI ownership");
	if (dc->guard == NULL || active)
		dc->guard = g;
	return (NULL);
}

static enum ipsec_control_result
control_request(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, enum ipsec_control_action action)
{
	struct arc_job_spec spec = {
		.has_kind = true, .kind = ARC_JOB_KIND_IPSEC, .safe = true,
		.verb = "route-transit", .conn = sp->conn, .child = sp->child,
		.interface = sp->interface, .jail = sp->jail,
		.has_reqid = true, .reqid = sp->reqid,
		.tunnel_local = r->local_addr, .tunnel_remote = r->remote_addr,
		.local_id = r->local_id, .remote_id = r->remote_id,
		.local_ts = r->local, .remote_ts = r->remote,
	};

	return (ipsec_control(w, &spec, action,
	    action == IPSEC_TERMINATE ? r->control->ike : 0, &r->control->daemon));
}

static bool
claimed(struct work *w, const struct ipsec_route_change *r)
{
	bool ok;

	pthread_mutex_lock(&receipt_lock);
	ok = receipt.index == r->old.index && receipt.jid == w->jid &&
	    receipt.mtu == r->old.mtu && receipt.fib == r->old.fib &&
	    receipt.tunnelfib == r->old.tunnelfib &&
	    strcmp(receipt.description, r->old.description == NULL ?
	    "" : r->old.description) == 0 &&
	    strcmp(receipt.scope, r->control->scope) == 0 &&
	    ipsec_daemon_same(&receipt.daemon, &r->control->daemon);
	pthread_mutex_unlock(&receipt_lock);
	return (ok);
}

/* A saved tuple never grants daemon authority or adopts a loaded IKE. */
static bool
replay_claimed(struct work *w, const struct ipsec_route_change *r)
{
	const struct daemon_change	*dc = r->control;

	return (delegated(w, r) && dc != NULL && dc->scope != NULL &&
	    same_daemon(w, dc) && claimed(w, r));
}

static const char *
replay_check(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct ipsec_guard	*guard;
	const struct tunnel	*pair = &r->old.ends;
	const char		*e;
	uint32_t		 ike;

	if (!replay_claimed(w, r))
		return ("IPsec address replay requires a fresh verified route-load");
	if ((e = ipsec_guard_read(w, sp->reqid, pair->local, pair->remote,
	    &guard)) != NULL)
		return (e);
	if (!control_inventory(w, sp, r, guard, pair, &ike) ||
	    !replay_claimed(w, r))
		return ("cannot verify the installed IPsec child for address replay");
	r->control->ike = ike;
	return (NULL);
}

/* An acknowledgement alone is insufficient. A lost reply never
 * authorizes an inverse against an SA we cannot prove we initiated. */
static const char *
control_toggle(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool start)
{
	struct daemon_change	*dc = r->control;
	enum ipsec_control_result result;
	uint32_t		 ike;
	const char		*e;

	if (!claimed(w, r))
		return ("no matching IPsec load receipt");
	if ((e = control_check(w, sp, r, true, !start, &ike)) != NULL)
		return (e);
	if (!start && (ike == 0 || ike != dc->ike))
		return ("refusing to terminate a replacement IKE");
	result = control_request(w, sp, r, start ? IPSEC_INITIATE :
	    IPSEC_TERMINATE);
	if (result == IPSEC_CONTROL_UNSENT)
		return ("IPsec request not sent");
	dc->sent = dc->uncertain = true;
	e = control_check(w, sp, r, true, start, &ike);
	if (result != IPSEC_CONTROL_OK)
		return ("unverified IKE response, inspect daemon and kernel state");
	if (e != NULL)
		return (e);
	dc->ike = ike;
	dc->uncertain = false;
	return (NULL);
}

/* The inert record binds the exact plan and clone proof to the scoped
 * network stack, including the VNET ID visible to the VICI peer check. */
static const char *
retirement_record(struct work *w, const struct ipsec_route_change *r,
    const char *clone)
{
	const char	*scope, *digest;
	int		 jid;

	if (clone == NULL || (jid = ipsec_control_jid(w)) < 0 ||
	    (scope = binding(w, r, r->before)) == NULL)
		return (NULL);
	scope = wfmt(w, "%d:%s", jid, scope);
	digest = fingerprint(w, scope, clone);
	return (digest == NULL || w->oom ? NULL :
	    wfmt(w, RETIREMENT_MARKER "%s\n%s%s", digest, clone, r->before));
}

/* Recheck absence and unrelated state before touching the durable files. */
static const char *
retirement_check(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct ipsec_route_change current = *r;
	struct daemon_change	*dc = r->control;
	struct ipsec_guard	*guard;
	struct link_state	 got;
	const char		*e;
	uint32_t		 ike;

	if (!delegated(w, r) || !same_daemon(w, dc))
		return ("exclusive IPsec control scope or daemon changed");
	if ((e = registration(w, sp, &current, NULL)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->retirement, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->clone, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL ||
	    (e = sync_owner(w, sp, r)) != NULL ||
	    (e = link_scan(w, sp, &got, NULL, LINK_MISSING)) != NULL ||
	    (e = connections(w, sp, &current, true)) != NULL ||
	    (e = installed(w, sp, r, NULL)) != NULL ||
	    (e = ipsec_guard_read(w, sp->reqid, NULL, NULL, &guard)) != NULL)
		return (e);
	if (!ipsec_guard_idle(guard, r->clone_proof.index, false) ||
	    (dc->guard != NULL && !ipsec_guard_same(dc->guard, guard)) ||
	    !control_inventory(w, sp, r, guard, NULL, &ike) ||
	    !if_removal_absent(w, sp->interface, r->clone_proof.index) ||
	    !same_daemon(w, dc) || !same_vnet(w))
		return ("cannot verify retired IPsec clone, daemon and kernel state");
	dc->guard = guard;
	return (NULL);
}

/* Finish file cleanup without an interface mutation or a VICI command. */
static const char *
retirement_clear(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	const char *e;

	if ((e = retirement_check(w, sp, r)) != NULL)
		return (e);
	r->control->uncertain = true;
	if (r->retirement_before != NULL && r->intent_before != NULL &&
	    ((e = ipsec_overlay_receipt_write(w, r->intent, NULL)) != NULL ||
	    (e = retirement_check(w, sp, r)) != NULL))
		return (e);
	if (r->retirement_published &&
	    ((e = ipsec_overlay_apply(w, r->overlay, NULL)) != NULL ||
	    (e = retirement_check(w, sp, r)) != NULL))
		return (e);
	if (r->clone_before != NULL &&
	    ((e = ipsec_overlay_receipt_write(w, r->clone, NULL)) != NULL ||
	    (e = retirement_check(w, sp, r)) != NULL))
		return (e);
	if ((e = ipsec_overlay_receipt_write(w, r->retirement, NULL)) != NULL)
		return (e);
	r->control->uncertain = false;
	return (NULL);
}

/* Preserve the durable retirement record before withdrawing boot intent.
 * A failed confirmation after this point leaves the evidence for recovery. */
static const char *
retire_clone(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r)
{
	struct ipsec_route_change current = *r;
	struct daemon_change	*dc = r->control;
	struct ipsec_guard	*after;
	struct execres		 res;
	struct link_state	 got;
	uint32_t		 ike;
	const char		*e, *record;
	bool			 bound;
	int			 rc;
	char			*argv[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)"-n", (char *)(uintptr_t)sp->interface,
	    (char *)(uintptr_t)"destroy", NULL };

	bound = r->old.ends.af != AF_UNSPEC;
	if (r->plan_lock < 0 || !r->clone_retire || r->clone_before == NULL ||
	    !retirable(w, r) || !ipsec_guard_idle(dc->guard, r->old.index, bound))
		return ("missing proof of an idle transit clone");
	if ((e = control_check(w, sp, r, false, false, &ike)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL)
		return (e);
	record = retirement_record(w, r, r->clone_before);
	if (record == NULL || w->oom)
		return ("cannot record IPsec retirement");
	dc->uncertain = true;
	if ((e = ipsec_overlay_finish(w, r->intent, true)) != NULL ||
	    (e = ipsec_overlay_receipt_write(w, r->retirement, record)) != NULL ||
	    (r->intent_before != NULL &&
	    (e = ipsec_overlay_receipt_write(w, r->intent, NULL)) != NULL) ||
	    (e = ipsec_overlay_apply(w, r->overlay, NULL)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->retirement, true)) != NULL ||
	    (e = control_check(w, sp, r, false, false, &ike)) != NULL ||
	    (e = link_scan(w, sp, &got, NULL, LINK_CONTROL)) != NULL)
		return (e);
	if (w->oom || w->cancel || !same_vnet(w) || got.up || got.addressed ||
	    got.description == NULL || !unchanged(&got, &r->old) ||
	    strcmp(got.description, r->old.description) != 0 ||
	    got.running != r->old.running)
		return ("transit clone changed before retirement");
	pthread_mutex_lock(&receipt_lock);
	memset(&created, 0, sizeof(created));
	pthread_mutex_unlock(&receipt_lock);
	rc = run_ifconfig(w, r->plan_lock, argv, &res);
	if ((e = link_scan(w, sp, &got, NULL, LINK_MISSING)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = sync_owner(w, sp, r)) != NULL ||
	    (e = connections(w, sp, &current, true)) != NULL ||
	    (e = installed(w, sp, r, NULL)) != NULL ||
	    (e = ipsec_guard_read(w, sp->reqid, NULL, NULL, &after)) != NULL)
		return (e);
	if (!ipsec_guard_retired(dc->guard, after, r->old.index, bound) ||
	    !control_inventory(w, sp, r, after, NULL, &ike) ||
	    !same_daemon(w, dc) || !same_vnet(w) || rc != 0)
		return ("inspect the retired clone, daemon and kernel state");
	dc->guard = after;
	return (retirement_clear(w, sp, r));
}

static const char *
control_plan(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change *r, struct ipsec_route_change **change)
{
	struct daemon_change	*dc;
	const char		*e, *record;
	int			 step;

	if (!ipsec_overlay_private(r->overlay))
		return ("legacy transit file is in the strongSwan include, "
		    "withdraw and restage before targeted control");
	if (!delegated(w, r))
		return ("exclusive IPsec control requires the default socket, "
		    "approved scope and overlay");
	r->control = dc = wcalloc(w, 1, sizeof(*dc));
	dc->scope = binding(w, r, r->before);
	if (dc->scope == NULL)
		return ("cannot scope IPsec control");
	if (r->retirement_before != NULL) {
		record = retirement_record(w, r, r->retirement_clone);
		if (!r->clone_retire || record == NULL || w->oom ||
		    strcmp(record, r->retirement_before) != 0)
			return ("IPsec retirement record or network stack changed");
		if ((e = link_scan(w, sp, &r->old, NULL, LINK_MISSING)) != NULL)
			return (e);
	}
	if (!ipsec_daemon_read(w, &dc->daemon))
		return ("cannot pin the local strongSwan daemon");
	if (r->retirement_before != NULL) {
		if ((e = retirement_check(w, sp, r)) != NULL)
			return (e);
		step = step_begin(w, STEP_FILE, sp->verb, "%s, reqid %u",
		    sp->interface, sp->reqid);
		step_end(w, step, true, "on confirmation finish file-only retirement");
		*change = r;
		return (NULL);
	}
	if ((e = link_read(w, sp, &r->old, NULL)) != NULL ||
	    (e = clone_observed(w, r, &r->old)) != NULL)
		return (e);
	if (r->boot_mtu != 0 && (r->boot_mtu != r->old.mtu ||
	    r->boot_fib != r->old.fib || r->boot_tunnelfib != r->old.tunnelfib))
		return ("transit MTU or FIB differs from boot configuration");
	if (r->op == OP_LOAD) {
		if (!unbound(&r->old))
			return ("load requires a down, unbound interface");
	} else if (r->op == OP_RETIRE) {
		if (!r->clone_retire || r->clone_before == NULL || !retirable(w, r))
			return ("retirement requires the original clone and "
			    "a verified unload in this agent");
	} else if (!claimed(w, r))
		return ("no matching IPsec load receipt, refusing adoption");
	if (r->op == OP_INITIATE && strcmp(r->remote_addr, "%any") == 0)
		return ("a dynamic responder cannot initiate");
	if ((r->op == OP_LOAD || r->op == OP_INITIATE) &&
	    !local_identity(w, r->local_id))
		return ("cannot verify one current dedicated local identity");
	if ((e = control_check(w, sp, r, r->sync, r->op == OP_STOP,
	    &dc->ike)) != NULL)
		return (e);
	if (r->op == OP_RETIRE && !ipsec_guard_idle(dc->guard,
	    r->old.index, r->old.ends.af != AF_UNSPEC))
		return ("cannot verify the clone's interface policies");
	step = step_begin(w, STEP_DAEMON, sp->verb, "%s/%s on %s, reqid %u, %s",
	    sp->conn, sp->child, sp->interface, sp->reqid,
	    r->op == OP_RETIRE ? "on confirmation remove file and idle clone" :
	    r->op == OP_INITIATE ? "undo by verified IKE ID" :
	    "only on confirmation");
	*change = r;
	e = !w->dry && r->op == OP_INITIATE ? control_toggle(w, sp, r, true) :
	    NULL;
	step_end(w, step, e == NULL, "%s", e == NULL ? "verified" : e);
	return (e);
}

static const char *
control_finish(struct work *w, const struct arc_job_spec *sp,
    const struct ipsec_route_change *r, bool confirm)
{
	struct daemon_change	*dc = r->control;
	enum ipsec_control_result result;
	const char		*e;
	uint32_t		 ike;
	bool			 load;
	int			 step;

	if (w->dry) {
		step = step_begin(w, STEP_DAEMON, "undo", "%s",
		    r->op == OP_INITIATE ? "terminate verified new IKE by ID" :
		    "discard pending request");
		step_end(w, step, true, NULL);
		return (NULL);
	}
	if (dc->uncertain)
		return ("IPsec outcome uncertain, inspect before recovery");
	if (r->op == OP_RETIRE) {
		if (!confirm)
			return (NULL);
		return (r->retirement_before != NULL ?
		    retirement_clear(w, sp, r) : retire_clone(w, sp, r));
	}
	if (!confirm) {
		if (!dc->sent)
			return (NULL);
		if (r->op == OP_INITIATE)
			return (control_toggle(w, sp, r, false));
		return ("cannot reverse a published IPsec request");
	}
	if (r->op == OP_INITIATE)
		return (control_check(w, sp, r, true, true, &ike));
	if (r->op == OP_STOP)
		return (control_toggle(w, sp, r, false));
	load = r->op == OP_LOAD;
	if (load ? !local_identity(w, r->local_id) : !claimed(w, r))
		return ("IPsec identity or load receipt changed");
	if ((e = control_check(w, sp, r, !load, false, &ike)) != NULL)
		return (e);
	result = control_request(w, sp, r, load ? IPSEC_LOAD : IPSEC_UNLOAD);
	if (result == IPSEC_CONTROL_UNSENT)
		return ("IPsec request not sent");
	dc->sent = dc->uncertain = true;
	pthread_mutex_lock(&receipt_lock);
	memset(&receipt, 0, sizeof(receipt));
	created.unloaded = false;
	pthread_mutex_unlock(&receipt_lock);
	e = control_check(w, sp, r, load, false, &ike);
	if (result != IPSEC_CONTROL_OK)
		return ("unverified connection response, inspect daemon and kernel state");
	if (e != NULL)
		return (e);
	if (load) {
		pthread_mutex_lock(&receipt_lock);
		receipt.daemon = dc->daemon;
		receipt.mtu = r->old.mtu;
		receipt.fib = r->old.fib;
		receipt.tunnelfib = r->old.tunnelfib;
		if (r->old.description != NULL)
			strlcpy(receipt.description, r->old.description,
			    sizeof(receipt.description));
		receipt.index = r->old.index;
		receipt.jid = w->jid;
		strlcpy(receipt.scope, dc->scope, sizeof(receipt.scope));
		memset(&created, 0, sizeof(created));
		if (r->clone_retire) {
			strlcpy(created.scope, dc->scope, sizeof(created.scope));
			strlcpy(created.tag, r->clone_proof.description,
			    sizeof(created.tag));
			created.index = r->clone_proof.index;
			created.reqid = r->clone_proof.reqid;
			created.mtu = r->clone_proof.mtu;
			created.fib = r->clone_proof.fib;
			created.tunnelfib = r->clone_proof.tunnelfib;
			created.jid = w->jid;
		}
		pthread_mutex_unlock(&receipt_lock);
	} else {
		pthread_mutex_lock(&receipt_lock);
		if (clone_match(&created, r, w->jid)) {
			created.daemon = dc->daemon;
			created.ends = r->old.ends;
			created.unloaded = true;
		}
		pthread_mutex_unlock(&receipt_lock);
	}
	dc->uncertain = false;
	return (NULL);
}

static const char *
route_execute(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change **change, const struct ipsec_watch_item *follow,
    struct ipsec_route_change *r)
{
	struct stat			 sb;
	struct link_state		 check;
	struct arc_job_spec		 spec;
	const char			*e, *marker, *text;
	bool				 add;
	int				 step;

	if (!w->dry && !sp->safe)
		return ("ipsec: route changes require safe mode (-s)");
	r->op = operation(sp);
	r->numbering = numbering(sp);
	if (r->op != OP_NONE && opts.ipsec_owner == NULL)
		return ("exclusive IPsec control is disabled");
	if ((e = registration(w, sp, r, follow)) != NULL)
		return (e);
	/* Revocation operates on the host even for a stopped jail. Scope
	 * the lock by the registry's jail name and the interface, not JID. */
	if (!w->dry && r->registry != NULL) {
		const char *key = fingerprint(w, sp->jail == NULL ? "" :
		    sp->jail, sp->interface);

		if (key == NULL || w->oom ||
		    (r->watch_lock = ipsec_watch_lock(w, r->registry,
		    wfmt(w, ".arcana-watch.%s.lock", key))) == -1)
			return ("IPsec binding is busy or its watch lock is unsafe");
	}
	if (r->unwatch) {
		*change = r;
		return (w->dry ? save_watch(w, r) : NULL);
	}
	add = adding(sp);
	r->sync = r->watch || r->numbering ||
	    (r->op != OP_NONE && r->op != OP_LOAD && r->op != OP_RETIRE) ||
	    strcmp(sp->verb, "route-sync") == 0;
	marker = wfmt(w, "# arcana route %s %s %s %u\n", sp->conn, sp->child,
	    sp->interface, sp->reqid);
	if ((e = load_child(w, sp, r, marker, &sb)) != NULL)
		return (e);
	if ((r->op != OP_NONE || r->numbering) && !r->new_parent)
		return ("dedicated transit overlay required");
	/* Only the verified file identifies a previously staged parent. */
	if (r->new_parent && !transit(sp) &&
	    (e = registration(w, sp, r, follow)) != NULL)
		return (e);
	if (r->watch || follow != NULL) {
		r->binding = binding(w, r, r->before);
		if (r->binding == NULL || (follow != NULL &&
		    strncmp(r->binding, follow->digest, 32) != 0))
			return ("IPsec watch root or child include changed");
	}
	if (follow != NULL) {
		if (!same_vnet(w))
			return ("IPsec watch VNET changed");
		ipsec_notify_listen(w->jid);
	}
	if (r->op == OP_NONE && (e = connections(w, sp, r, add)) != NULL)
		return (e);
	if (r->overlay != NULL) {
		spec = *sp;
		spec.local_ts = r->local;
		spec.remote_ts = r->remote;
		if ((e = ipsec_sources_read(w, &spec, r->overlay,
		    r->local_id, r->remote_id, r->new_parent,
		    &r->sources)) != NULL)
			return (e);
	}
	if (r->overlay != NULL && (e = clone_receipt(w, sp, r, add)) != NULL)
		return (e);
	/* All overlays for the reqid serialize with boot and retirement
	 * even when the Agents use different watch registries. */
	if (!w->dry && r->overlay != NULL &&
	    (r->plan_lock = plan_lock(w, r->overlay, sp->reqid)) == -1)
		return ("IPsec binding is busy or its plan lock is unsafe");
	if (r->retirement != NULL &&
	    ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL ||
	    (e = ipsec_overlay_finish(w, r->retirement, true)) != NULL))
		return (e);
	/* Stop and unload must honor pending addressing in any registry.
	 * Load and initiate retain their down, idle restart path. The
	 * plan lock keeps both out until an outstanding helper exits. */
	if (r->overlay != NULL && (r->op == OP_NONE || r->op == OP_STOP ||
	    r->op == OP_UNLOAD || r->op == OP_RETIRE) &&
	    (e = address_fence(w, sp, r)) != NULL)
		return (e);
	if (r->numbering && sp->persist && r->overlay == NULL)
		return ("IPsec address intent requires a managed private transit clone");
	if (r->overlay != NULL && (r->numbering || !r->sync ||
	    r->op == OP_RETIRE) && (e = read_address_intent(w, sp, r)) != NULL)
		return (e);
	if (r->op != OP_NONE)
		return (control_plan(w, sp, r, change));
	if (replaying(sp) && (r->fenced || r->entry->pending != NULL))
		return ("IPsec address replay needs a clean verified address state");
	if (r->numbering && r->entry->pending != NULL &&
	    r->entry->prepared == NULL) {
		if (r->checkpoint_step == 0 ||
		    strcmp(sp->verb, "route-address") != 0)
			return ("IPsec address change needs inspection before "
			    "revoking and renewing the watch");
		r->address_retry = true;
	}
	if (!r->sync) {
		/* A failed boot may leave only the checked reservation.
		 * Require the same absence at publication, including the reqid. */
		if ((!preparing(sp) && (e = link_scan(w, sp, &r->old, NULL,
		    !add && r->boot_mtu != 0 ? LINK_OPTIONAL : LINK_BOUND)) !=
		    NULL) || (e = installed(w, sp, r, NULL)) != NULL)
			return (e);
		r->after = add ? fragment(w, sp, marker, r) :
		    r->overlay != NULL ? NULL : marker;
		if (w->dry && add && ipsec_overlay_private(r->overlay)) {
			const char *token = owner_token(w, r->after);

			if (token == NULL || w->oom)
				return ("cannot fingerprint the transit plan");
			step = step_begin(w, STEP_FILE, "transit plan",
			    "review before delegation, --ipsec-owner %s", token);
			step_end(w, step, true, NULL);
		}
		step = step_begin(w, STEP_FILE, "stage child",
		    "%s %s (%s): %s", add ? "add" : "remove", sp->child,
		    ipsec_overlay_private(r->overlay) ?
		    (add ? "targeted load required" : "staged plan only") :
		    "owner reload required", add ? r->after : r->before);
		step_end(w, step, true, NULL);
		*change = r;
		if (preparing(sp) && (e = prepare_clone(w, sp, r)) != NULL)
			return (e);
		r->attempted = true;
		if (r->overlay != NULL)
			return (w->dry ? ipsec_overlay_apply(w, r->overlay,
			    r->after) : NULL);
		return (slot_write(w, r->path, r->after, &sb));
	}
	r->after = r->before;
	if ((e = installed(w, sp, r, &r->want.ends)) != NULL ||
	    (e = link_read(w, sp, &r->old, &r->want.ends)) != NULL ||
	    (e = clone_observed(w, r, &r->old)) != NULL ||
	    (e = still_installed(w, sp, r)) != NULL)
		return (e);
	if (r->boot_mtu != 0 && (r->boot_mtu != r->old.mtu ||
	    r->boot_fib != r->old.fib || r->boot_tunnelfib != r->old.tunnelfib))
		return ("transit MTU or FIB differs from boot configuration");
	r->want.up = r->old.up;
	r->want.reqid = r->old.reqid;
	r->want.index = r->old.index;
	r->want.mtu = r->old.mtu;
	r->want.fib = r->old.fib;
	r->want.tunnelfib = r->old.tunnelfib;
	text = slot_read(w, r->path, &sb);
	if (text == NULL || strcmp(text, r->before) != 0)
		return ("child include changed before sync");
	if ((e = link_read(w, sp, &check, &r->want.ends)) != NULL ||
	    (e = clone_observed(w, r, &check)) != NULL)
		return (e);
	if (!unchanged(&check, &r->old))
		return ("interface changed before sync");
	if (r->fenced && r->watch && (r->old.up || r->old.addressed ||
	    check.addressed) && !same(&r->old.ends, &r->want.ends))
		return ("inspect the interrupted addresses before changing endpoints");
	if (r->numbering) {
		struct ipsec_address_link link = {
			.interface = sp->interface, .index = r->old.index,
			.tag = r->managed_clone ? r->clone_proof.description : NULL,
			.local = r->old.ends.local, .remote = r->old.ends.remote,
			.mtu = r->old.mtu, .reqid = sp->reqid,
			.fib = r->old.fib, .tunnelfib = r->old.tunnelfib,
			.plan_lock = r->plan_lock,
			.hide_addresses = replaying(sp),
		};
		struct address_run run = { .spec = sp, .route = r };
		bool remove = strcmp(sp->verb, "route-unaddress") == 0;
		const char *const *names = sp->names.v;

		if (replaying(sp)) {
			r->control = wcalloc(w, 1, sizeof(*r->control));
			if (w->oom || !delegated(w, r) ||
			    !ipsec_daemon_read(w, &r->control->daemon))
				return ("IPsec address replay requires a fresh "
				    "verified route-load");
			r->control->scope = binding(w, r, r->before);
			if (!replay_claimed(w, r))
				return ("IPsec address replay requires a fresh "
				    "verified route-load");
			names = r->intent_names;
		}
		if ((e = address_owner(w, sp, r)) != NULL ||
		    (e = ipsec_address_prepare(w, &link, names[0],
		    names[1], names[2], remove,
		    r->address_retry ? r->checkpoint_step : 0,
		    &r->addresses)) != NULL)
			return (e);
		if (r->address_retry) {
			const char *proof;

			proof = ipsec_address_checkpoint_proof(w, r->addresses,
			    address_scope(w, r));
			if (proof == NULL || strcmp(proof, r->checkpoint_digest) != 0)
				return ("IPsec address checkpoint or its transaction changed");
			step = step_begin(w, STEP_FILE, "retry",
			    "verified IPsec address checkpoint");
			step_end(w, step, true, NULL);
		} else if ((e = address_suspend(w, sp, r)) != NULL)
			return (e);
		if (w->dry && (r->intent_action == IPSEC_INTENT_SAVE ||
		    r->intent_action == IPSEC_INTENT_REVOKE)) {
			step = step_begin(w, STEP_FILE, "address intent", "%s",
			    remove ? "revoke IPsec address intent on confirmation" :
			    "save IPsec address intent on confirmation");
			step_end(w, step, true, NULL);
		}
		*change = r;
		r->attempted = true;
		if (!w->dry && (e = address_owner(w, sp, r)) != NULL)
			return (e);
		e = ipsec_address_apply(w, r->addresses,
		    r->managed_clone && !remove ? address_record : NULL, &run);
		return (e != NULL || w->dry ? e : address_owner(w, sp, r));
	}
	if (follow != NULL && (e = registration(w, sp, r, follow)) != NULL)
		return (e);
	if (r->binding != NULL &&
	    (e = register_item(w, sp, r, follow)) != NULL)
		return (e);
	if (w->dry && r->watch && (e = save_watch(w, r)) != NULL)
		return (e);
	*change = r;
	if (same(&r->old.ends, &r->want.ends))
		return (r->old.running ? NULL : "tunnel is not RUNNING");
	if (follow != NULL && !change_note(
	    "IPsec endpoint reconciliation on %s", sp->interface))
		return ("agent stopping");
	r->attempted = true;
	if ((e = set_ends(w, sp, r, &r->want)) != NULL || w->dry)
		return (e);
	return (still_installed(w, sp, r));
}

void
ipsec_route_release(struct ipsec_route_change *r)
{

	if (r == NULL)
		return;
	if (r->plan_lock != -1)
		close(r->plan_lock);
	if (r->watch_lock != -1)
		close(r->watch_lock);
	r->plan_lock = r->watch_lock = -1;
}

static const char *
route_run(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change **change, const struct ipsec_watch_item *follow)
{
	struct ipsec_route_change	*r;
	const char			*e;

	*change = NULL;
	r = wcalloc(w, 1, sizeof(*r));
	r->watch_lock = r->plan_lock = -1;
	e = route_execute(w, sp, change, follow, r);
	if (*change == NULL)
		ipsec_route_release(r);
	return (e);
}

const char *
ipsec_route_run(struct work *w, const struct arc_job_spec *sp,
    struct ipsec_route_change **change)
{

	return (route_run(w, sp, change, NULL));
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

	if (r == NULL)
		return (NULL);
	if (r->op != OP_NONE)
		return (control_finish(w, sp, r, confirm));
	if (!confirm && !r->attempted && !r->clone_changed &&
	    !ipsec_overlay_changed(r->clone))
		return (NULL);
	if (r->numbering) {
		if (w->dry)
			return (NULL);
		if (r->intent != NULL &&
		    (e = ipsec_overlay_finish(w, r->intent, true)) != NULL)
			return (e);
		if (ipsec_overlay_changed(r->fence))
			return ("IPsec address checkpoint publication uncertain, "
			    "inspect before recovery");
		if (r->fence != NULL &&
		    (e = ipsec_overlay_finish(w, r->fence, true)) != NULL)
			return (e);
		if (!confirm && !ipsec_address_attempted(r->addresses)) {
			if (!r->address_retry)
				return (address_resume(w, sp, r, false));
			return (r->checkpoint_armed ?
			    "IPsec address retry stopped, checkpoint retained" :
			    "IPsec address checkpoint invalidated, inspect before recovery");
		}
		/*
		 * Stripping our aliases can be safe after a lost SA, but
		 * never after the transaction itself has been replaced.
		 * Bringing the link up requires the installed child too.
		 */
		if (!confirm && strcmp(sp->verb, "route-unaddress") != 0) {
			current = *r;
			if (r->managed_clone &&
			    ((e = link_read(w, sp, &got, NULL)) != NULL ||
			    (e = clone_observed(w, r, &got)) != NULL))
				return (e);
			e = registration(w, sp, &current, NULL);
		} else
			e = address_owner(w, sp, r);
		/* Restore the old intent only with the original pending watch
		 * and fence still in place. If watch release was visible, the
		 * checks above refuse to reverse a potentially committed job. */
		if (e != NULL || (!confirm && r->checkpoint_armed &&
		    (e = ipsec_overlay_receipt_write(w, r->fence,
		    r->fence_check)) != NULL) ||
		    (!confirm && ipsec_overlay_changed(r->intent) &&
		    (e = ipsec_overlay_finish(w, r->intent, false)) != NULL) ||
		    (e = ipsec_address_finish(w, r->addresses, confirm)) != NULL)
			return (e);
		if (confirm) {
			if ((e = address_owner(w, sp, r)) != NULL)
				return (e);
			if (r->intent_action == IPSEC_INTENT_SAVE &&
			    r->intent_before == NULL)
				e = ipsec_overlay_apply(w, r->intent, r->intent_after);
			else if (r->intent_action == IPSEC_INTENT_REVOKE)
				e = ipsec_overlay_apply(w, r->intent, NULL);
			if (e != NULL)
				return (e);
		}
		return (address_resume(w, sp, r, true));
	}
	if (r->unwatch)
		return (save_watch(w, r));
	if (r->overlay != NULL) {
		if (!r->sync)
			return (publish_child(w, sp, r, confirm));
		if ((e = ipsec_overlay_finish(w, r->overlay, true)) != NULL)
			return (e);
	}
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
		if (!unchanged(&got, &r->old))
			return ("interface changed before confirmation");
		if (strcmp(sp->verb, "route-add") == 0 &&
		    ((e = sync_owner(w, sp, r)) != NULL ||
		    (e = connections(w, sp, &current, true)) != NULL))
			return (e);
		return (installed(w, sp, r, NULL));
	}
	if ((e = link_read(w, sp, &got, confirm ? &r->want.ends : NULL)) != NULL ||
	    (e = clone_observed(w, r, &got)) != NULL)
		return (e);
	if (!confirm && unchanged(&got, &r->old))
		return (!r->old.running || got.running ? NULL :
		    "original tunnel is no longer RUNNING");
	if (!unchanged(&got, &r->want))
		return ("interface changed, leaving it alone");
	if (!confirm)
		return (set_ends(w, sp, r, &r->old));
	if (!got.running)
		return ("tunnel is no longer RUNNING");
	if ((e = connections(w, sp, &current, false)) != NULL ||
	    (e = still_installed(w, sp, r)) != NULL)
		return (e);
	if ((e = sync_owner(w, sp, r)) != NULL)
		return (e);
	if (r->binding != NULL) {
		text = binding(w, r, r->before);
		if (text == NULL || strcmp(text, r->binding) != 0 ||
		    !same_vnet(w))
			return ("IPsec watch root changed");
	}
	return (r->registry != NULL ? save_watch(w, r) : NULL);
}

/* One authorized tick under change_lock. No user job is created or
 * confirmed here. A failed partial write takes the same guarded inverse. */
const char *
ipsec_route_follow(struct work *w, const struct ipsec_watch_item *item,
    bool *changed)
{
	struct arc_job_spec		 sp = { 0 };
	struct ipsec_route_change	*r;
	const char			*e, *undo;

	sp.kind = ARC_JOB_KIND_IPSEC;
	sp.verb = "route-sync";
	sp.conn = item->conn;
	sp.child = item->child;
	sp.interface = item->interface;
	sp.jail = item->jail;
	sp.has_reqid = true;
	sp.reqid = item->reqid;
	sp.safe = true;
	r = NULL;
	e = NULL;
	if ((e = ipsec_check(&sp)) != NULL ||
	    scope_enter(w, sp.jail, &e) != 0)
		return (e);
	e = route_run(w, &sp, &r, item);
	if (r == NULL || !r->attempted)
		goto out;
	*changed = true;
	if (e == NULL)
		e = ipsec_route_finish(w, &sp, r, true);
	if (w->oom || work_oom_seen()) {
		w->oom = false;
		work_oom_clear();
		e = "out of memory during IPsec watch";
	}
	if (e != NULL) {
		undo = ipsec_route_finish(w, &sp, r, false);
		if (undo != NULL) {
			logmsg(LOG_ERR, "IPsec %s%s%s: endpoint rollback "
			    "incomplete, verify the interface before retrying",
			    sp.jail != NULL ? sp.jail : "",
			    sp.jail != NULL ? "/" : "", sp.interface);
			e = "IPsec endpoint rollback incomplete";
		}
	}
out:
	ipsec_route_release(r);
	return (e);
}
