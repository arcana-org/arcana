/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The troubleshooter: a packet from one address to another followed
 * across the hosts the console has, and what stops it on the way.
 *
 *	POST /restconf/operations/arcana-console:trace-path {"src",
 *	    "dst", "proto", "port", "places": [{"server", "jail"}]}
 *
 * Each place (by default, every readable host and running VNET jail)
 * is asked what it would do with the packet (path-check, the
 * agent's: nothing is sent).  Where the packet comes in is the place
 * whose address the source is, or that is on the source's network;
 * from there each place's send route names its next hop, and the place
 * that has that address is asked next, the packet coming in on the
 * interface that has it, until the destination is reached, the next
 * hop is no place of the console's, or something stops it.  The reply
 * is followed the same way from the destination back, as a reply: a
 * place it passes that the request did not has no state of it, which a
 * stateful firewall drops.  Request and reply by other places is said
 * as the asymmetry it is.
 *
 * The answer: "hops" and "return", each place in turn with its ingress,
 * egress, next hop and its own check; "end" and "return_end", how each
 * way ended; "findings", worst first, each with its place.
 */

#include <sys/param.h>

#include <arpa/inet.h>

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "console.h"

#define	TS_PLACES	64
#define	TS_HOPS		16
#define	TS_WAIT_S	20	/* the survey waits no longer for a place */

struct place {
	char		 sid[9];
	char		 name[128];
	char		 uri[256];
	char		 peer[256];
	char		 jail[64];
	ucl_object_t	*survey;	/* path-check, no interface given */
	char		 error[256];
};

struct tsh {
	struct task task;
	char		 from[255], to[255];	/* original inputs */
	char		 error[384];
	char		 src[64], dst[64], proto[8];
	uint32_t	 port;
	struct place	 p[TS_PLACES];
	int		 n;
	bool		 automatic, limited;
	char		*json;
};

static void
put(ucl_object_t *o, const char *k, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, k, 0, true);
}

static void
put_s(ucl_object_t *o, const char *k, const char *v)
{

	if (v != NULL)
		put(o, k, ucl_object_fromstring(v));
}

static const char *
str(const ucl_object_t *o, const char *path)
{
	const ucl_object_t	*v = ucl_object_lookup_path(o, path);

	return (v != NULL && ucl_object_type(v) == UCL_STRING ?
	    ucl_object_tostring(v) : NULL);
}

static bool
flag(const ucl_object_t *o, const char *path)
{

	return (ucl_object_toboolean(ucl_object_lookup_path(o, path)));
}

static const char *
place_name(const struct place *p)
{
	static _Thread_local char	buf[256];

	if (p->jail[0] == '\0')
		return (p->name);
	snprintf(buf, sizeof(buf), "%s, jail %s", p->name, p->jail);
	return (buf);
}

/* A place's answer, as JSON: its data, or NULL with why in the place. */
static ucl_object_t *
answer(struct place *p, char *json)
{
	struct ucl_parser	*ps;
	ucl_object_t		*o, *d;

	o = NULL;
	if (json != NULL) {
		ps = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
		if (ucl_parser_add_string(ps, json, 0))
			o = ucl_parser_get_object(ps);
		ucl_parser_free(ps);
		free(json);
	}
	if (o == NULL || (d = (ucl_object_t *)(uintptr_t)ucl_object_lookup(o,
	    "data")) == NULL) {
		snprintf(p->error, sizeof(p->error), "%s", o != NULL &&
		    str(o, "error") != NULL ? str(o, "error") : o != NULL &&
		    str(o, "error.message") != NULL ? str(o, "error.message") :
		    "it did not answer");
		if (o != NULL)
			ucl_object_unref(o);
		return (NULL);
	}
	d = ucl_object_ref(d);
	ucl_object_unref(o);
	return (d);
}

/* A place's check: its data, or NULL with why in the place. */
static ucl_object_t *
check(struct place *p, const struct tsh *t, const char *src,
    const char *dst, const char *iface, bool reply)
{
	int	status;

	return (answer(p, hosts_path_check(p->uri, p->peer[0] != '\0' ?
	    p->peer : NULL, p->name, p->jail[0] != '\0' ? p->jail : NULL,
	    src, dst, t->proto[0] != '\0' ? t->proto : NULL, t->port, iface,
	    reply, &status)));
}

/*
 * The survey: every place asked at once, each in a thread of its own,
 * and none waited for longer than TS_WAIT_S: a host whose agent takes
 * the connection and never answers holds up only itself.  A thread
 * still asking when the wait ends is left to end by itself; what it
 * holds is its own, and the last of it and the survey frees the round.
 */
struct round {
	pthread_mutex_t	 m;
	pthread_cond_t	 c;
	int		 refs;		/* the survey's, and each thread's */
	int		 pending;
};

struct ask {
	struct round	*r;
	struct place	 p;		/* a copy: the thread's own */
	char		 src[64], dst[64], proto[8];
	uint32_t	 port;
	char		*json;
	bool		 done, abandoned, inventory;
};

static void
round_drop(struct round *r)
{
	bool	last;

	pthread_mutex_lock(&r->m);
	last = --r->refs == 0;
	pthread_mutex_unlock(&r->m);
	if (last) {
		pthread_mutex_destroy(&r->m);
		pthread_cond_destroy(&r->c);
		free(r);
	}
}

static void *
ask_run(void *arg)
{
	struct ask	*a = arg;
	struct round	*r = a->r;
	char		*json;
	int		 status;
	bool		 abandoned;

	if (a->inventory)
		json = hosts_read(a->p.uri, a->p.peer, a->p.name, "jails",
		    &status);
	else
		json = hosts_path_check(a->p.uri,
		    a->p.peer[0] != '\0' ? a->p.peer : NULL, a->p.name,
		    a->p.jail[0] != '\0' ? a->p.jail : NULL, a->src,
		    a->dst, a->proto[0] != '\0' ? a->proto : NULL, a->port,
		    NULL, false, &status);
	pthread_mutex_lock(&r->m);
	abandoned = a->abandoned;
	a->json = json;
	a->done = true;
	r->pending--;
	pthread_cond_signal(&r->c);
	pthread_mutex_unlock(&r->m);
	if (abandoned) {
		free(json);
		free(a);
	}
	round_drop(r);
	return (NULL);
}

static void
finding(ucl_object_t *, const char *, const struct place *,
    const char *, ...) __printflike(4, 5);

/* Only expand hosts already authorized on the request thread. Shared-IP
 * jails use their host's routing table. Never truncate a jail name. */
static void
discover(struct tsh *t, int i, char *json, ucl_object_t *findings)
{
	struct ucl_parser	*ps;
	ucl_object_t		*o;
	const ucl_object_t	*j, *list;
	ucl_object_iter_t	 it;
	const char		*name, *state;
	struct place		*p;

	ps = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	o = json != NULL && ucl_parser_add_string(ps, json, 0) ?
	    ucl_parser_get_object(ps) : NULL;
	ucl_parser_free(ps);
	free(json);
	list = o != NULL ? ucl_object_lookup(o, "jails") : NULL;
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY)
		finding(findings, "warn", &t->p[i],
		    "VNET inventory unavailable. Only the host was checked.");
	else {
		it = NULL;
		while ((j = ucl_object_iterate(list, &it, true)) != NULL) {
			name = str(j, "name");
			state = str(j, "state");
			if (!flag(j, "vnet") || state == NULL ||
			    strcmp(state, "running") != 0 || name == NULL ||
			    name[0] == '\0')
				continue;
			if (t->n == TS_PLACES || strlen(name) >=
			    sizeof(t->p[0].jail)) {
				t->limited = true;
				continue;
			}
			p = &t->p[t->n++];
			*p = t->p[i];
			strlcpy(p->jail, name, sizeof(p->jail));
		}
	}
	if (o != NULL)
		ucl_object_unref(o);
}

static void
survey(struct tsh *t, bool inventory, ucl_object_t *findings)
{
	struct round	*r;
	struct ask	*a[TS_PLACES];
	struct timespec	 until;
	pthread_t	 th;
	int		 i, n = t->n;

	if ((r = calloc(1, sizeof(*r))) == NULL)
		abort();
	pthread_mutex_init(&r->m, NULL);
	pthread_cond_init(&r->c, NULL);
	r->refs = 1;
	for (i = 0; i < n; i++) {
		if ((a[i] = calloc(1, sizeof(*a[i]))) == NULL)
			abort();
		a[i]->r = r;
		a[i]->inventory = inventory;
		a[i]->p = t->p[i];
		snprintf(a[i]->src, sizeof(a[i]->src), "%s", t->src);
		snprintf(a[i]->dst, sizeof(a[i]->dst), "%s", t->dst);
		snprintf(a[i]->proto, sizeof(a[i]->proto), "%s", t->proto);
		a[i]->port = t->port;
		pthread_mutex_lock(&r->m);
		r->refs++;
		r->pending++;
		pthread_mutex_unlock(&r->m);
		if (hosts_thread(&th, ask_run, a[i]) != 0) {
			/* No thread: asked here, in turn. */
			pthread_mutex_lock(&r->m);
			r->refs--;
			r->pending--;
			pthread_mutex_unlock(&r->m);
			if (inventory)
				discover(t, i, NULL, findings);
			else
				t->p[i].survey = check(&t->p[i], t, t->src,
				    t->dst, NULL, false);
			free(a[i]);
			a[i] = NULL;
			continue;
		}
		pthread_detach(th);
	}
	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += TS_WAIT_S;
	pthread_mutex_lock(&r->m);
	while (r->pending > 0 && pthread_cond_timedwait(&r->c, &r->m,
	    &until) != ETIMEDOUT)
		;
	for (i = 0; i < n; i++) {
		if (a[i] == NULL)
			continue;
		if (a[i]->done) {
			if (inventory)
				discover(t, i, a[i]->json, findings);
			else
				t->p[i].survey = answer(&t->p[i], a[i]->json);
			free(a[i]);
		} else {
			a[i]->abandoned = true;
			if (inventory) {
				discover(t, i, NULL, findings);
				continue;
			}
			snprintf(t->p[i].error, sizeof(t->p[0].error), "no "
			    "answer in %d seconds", TS_WAIT_S);
			t->p[i].survey = NULL;
		}
	}
	pthread_mutex_unlock(&r->m);
	round_drop(r);
}

/* Scope names belong to the sender. Match the remote interface by the
 * two ends of a numbered point-to-point link, never by the local name. */
static bool
peer_link(const struct place *p, const char *out, const struct place *q,
    const char *in)
{
	const ucl_object_t	*a, *b;
	ucl_object_iter_t	 ai, bi;
	const char		*s;
	uint8_t			 x[16], y[16];
	int			 af, n, bits;

	if (out == NULL)
		return (false);
	ai = NULL;
	while ((a = ucl_object_iterate(ucl_object_lookup(p->survey,
	    "addresses"), &ai, true)) != NULL) {
		if (str(a, "interface") == NULL ||
		    strcmp(str(a, "interface"), out) != 0 ||
		    (s = str(a, "address")) == NULL)
			continue;
		bits = ucl_object_toint(ucl_object_lookup(a, "prefixlen"));
		if (bits != 127 && bits != 31)
			continue;
		af = bits == 127 ? AF_INET6 : AF_INET;
		n = bits == 127 ? 16 : 4;
		if (inet_pton(af, s, x) != 1)
			continue;
		x[n - 1] ^= 1;
		bi = NULL;
		while ((b = ucl_object_iterate(ucl_object_lookup(q->survey,
		    "addresses"), &bi, true)) != NULL)
			if (str(b, "interface") != NULL &&
			    strcmp(str(b, "interface"), in) == 0 &&
			    ucl_object_toint(ucl_object_lookup(b, "prefixlen")) ==
			    bits && (s = str(b, "address")) != NULL &&
			    inet_pton(af, s, y) == 1 && memcmp(x, y, n) == 0)
				return (true);
	}
	return (false);
}

/* Never pick the first of several equally plausible ingress interfaces. */
static int
owner(const struct tsh *t, int from, const char *out, const char *a,
    const char **ifn, ucl_object_t *hop)
{
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	struct in6_addr		 ip, addr;
	char			 buf[INET6_ADDRSTRLEN];
	const char		*s, *in, *zone;
	size_t			 len;
	int			 i, best, score, match;
	bool			 v6, local;

	len = strcspn(a, "%");
	if (len >= sizeof(buf))
		return (-1);
	memcpy(buf, a, len);
	buf[len] = '\0';
	v6 = inet_pton(AF_INET6, buf, &ip) == 1;
	local = v6 && IN6_IS_ADDR_LINKLOCAL(&ip);
	zone = a + len;
	if (*zone != '\0' && (!local || out == NULL ||
	    strcmp(zone + 1, out) != 0))
		return (-1);
	best = 0;
	match = -1;
	*ifn = NULL;
	for (i = 0; i < t->n; i++) {
		it = NULL;
		while ((e = ucl_object_iterate(ucl_object_lookup(t->p[i].survey,
		    "addresses"), &it, true)) != NULL) {
			in = str(e, "interface");
			s = str(e, "address");
			if (s == NULL || in == NULL ||
			    (v6 ? inet_pton(AF_INET6, s, &addr) != 1 ||
			    !IN6_ARE_ADDR_EQUAL(&ip, &addr) : strcmp(s, a) != 0))
				continue;
			score = local && peer_link(&t->p[from], out,
			    &t->p[i], in) ? 2 : 1;
			if (score > best) {
				best = score;
				match = i;
				*ifn = in;
			} else if (score == best && (match != i ||
			    strcmp(*ifn, in) != 0))
				match = -2;
		}
	}
	if (match >= 0 && hop != NULL)
		put_s(hop, "next_hop_basis", best == 2 ? "point-to-point" :
		    local ? "link-local" : "address");
	return (match);
}

static void
finding(ucl_object_t *arr, const char *sev, const struct place *p,
    const char *fmt, ...)
{
	ucl_object_t	*o;
	va_list		 ap;
	char		*s;

	va_start(ap, fmt);
	if (vasprintf(&s, fmt, ap) == -1)
		s = NULL;
	va_end(ap);
	if (s == NULL)
		return;
	o = ucl_object_typed_new(UCL_OBJECT);
	put_s(o, "severity", sev);
	/* The place by name, and by what names it to the page. */
	if (p != NULL) {
		put_s(o, "place", place_name(p));
		put_s(o, "server", p->sid);
		if (p->jail[0] != '\0')
			put_s(o, "jail", p->jail);
	}
	put_s(o, "what", s);
	free(s);
	ucl_array_append(arr, o);
}

/* Only the selected action counts. Older agents can lose the action
 * string but retain the numbered rule. Never infer NAT64 from a prefix
 * or a comment on an unrelated rule. */
static bool
nat64(const ucl_object_t *walk)
{
	const char	*v, *p;
	char		 word[32];

	if (walk == NULL)
		return (false);
	v = str(walk, "verdict");
	if (v != NULL && strcmp(v, "deny") == 0)
		return (false);
	if ((p = str(walk, "text")) != NULL) {
		p += strspn(p, "0123456789");
		p += strspn(p, " \t");
		if (strncmp(p, "set ", 4) == 0)
			p += 4 + strspn(p + 4, "0123456789 \t");
		if (strncmp(p, "prob ", 5) == 0)
			p += 5 + strspn(p + 5, "0123456789. \t");
		if (strncmp(p, "eaction ", 8) == 0)
			p += 8;
		if (sscanf(p, "%31s", word) == 1)
			v = word;
	}
	return (v != NULL && (strcmp(v, "nat64lsn") == 0 ||
	    strcmp(v, "nat64stl") == 0 || strcmp(v, "nat64clat") == 0 ||
	    strcmp(v, "nat64") == 0));
}

/* An upper bound from observed egress links, not a PMTU measurement. */
static void
link_mtu(const ucl_object_t *hops, ucl_object_t *end)
{
	const ucl_object_t	*h, *least = NULL;
	ucl_object_iter_t	 it = NULL;
	int64_t			 n, mtu = 0;

	while ((h = ucl_object_iterate(hops, &it, true)) != NULL) {
		if (str(h, "nat64") != NULL)
			continue;
		n = ucl_object_toint(ucl_object_lookup_path(h, "check.route.mtu"));
		if (n > 0 && (mtu == 0 || n < mtu)) {
			least = h;
			mtu = n;
		}
	}
	if (least != NULL) {
		put(end, "mtu", ucl_object_fromint(mtu));
		put_s(end, "mtu_place", str(least, "place"));
		put_s(end, "mtu_if", str(least, "egress"));
	}
}

/*
 * One way followed: from `from` to `to`, a reply or not.  The places
 * passed in order into hops; how it ended into *endp; what each place
 * found into findings.  inpath: the places of the request, whose state
 * lets a reply through.
 */
static void
follow(struct tsh *t, const char *from, const char *to, bool reply,
    const bool *inpath, bool *passed, ucl_object_t *hops,
    ucl_object_t **endp, ucl_object_t *findings)
{
	ucl_object_t		*hop, *c, *end;
	const ucl_object_t	*f;
	ucl_object_iter_t	 it;
	const char		*ifn, *gw, *nh, *sev, *what;
	char			 key[2][300];
	int			 i, k, next;
	bool			 blocked, translated;

	end = ucl_object_typed_new(UCL_OBJECT);
	*endp = end;
	ifn = NULL;
	/* Where it comes in: the place it is made on, else the one on its
	 * network. */
	for (i = 0; i < t->n && !flag(t->p[i].survey, "src.local"); i++)
		;
	if (reply)
		for (i = 0; i < t->n && !flag(t->p[i].survey, "dst.local"); i++)
			;
	if (i == t->n) {
		for (i = 0; i < t->n; i++)
			if ((ifn = str(t->p[i].survey, reply ? "dst.connected" :
			    "src.connected")) != NULL)
				break;
	}
	/*
	 * From beyond the hosts asked (the Internet, say): it comes in at
	 * the edge, the place whose route to where it is from leaves them,
	 * by that route's interface.
	 */
	if (i == t->n) {
		const char	*via, *dummy;

		for (i = 0; i < t->n; i++) {
			via = str(t->p[i].survey, reply ? "route.gateway" :
			    "return.gateway");
			ifn = str(t->p[i].survey, reply ? "route.interface" :
			    "return.interface");
			if (via != NULL && ifn != NULL && strncmp(via, "link#",
			    5) != 0 && owner(t, i, ifn, via, &dummy,
			    NULL) == -1)
				break;
		}
		if (i < t->n)
			finding(findings, "info", &t->p[i], "%s comes from beyond "
			    "the hosts asked: in here on %s, where the route back "
			    "to %s leaves them", reply ? "The reply" : "It", ifn,
			    from);
		else
			ifn = NULL;
	}
	if (i == t->n) {
		put_s(end, "how", "unknown");
		put_s(end, "what", reply ? "No place of the console's has the "
		    "destination, nor a network it is on, nor a route to it "
		    "out of the hosts asked: where its reply begins is not "
		    "known" : "No place of the console's has the source, nor a "
		    "network it is on, nor a route back to it out of the hosts "
		    "asked: where the packet comes in is not known. Name the "
		    "places to look at, or check that the source is right");
		return;
	}
	for (k = 0; k < TS_HOPS; k++) {
		/* A place and the interface it comes in on, seen before: a
		 * loop. */
		snprintf(key[0], sizeof(key[0]), "%d/%s", i, ifn != NULL ? ifn :
		    "");
		for (it = NULL, f = NULL; (f = ucl_object_iterate(hops, &it,
		    true)) != NULL; )
			if (strcmp(str(f, "key") != NULL ? str(f, "key") : "",
			    key[0]) == 0)
				break;
		if (f != NULL) {
			put_s(end, "how", "loop");
			put_s(end, "what", "It comes back to a place it passed: "
			    "the routes go round");
			finding(findings, "bad", &t->p[i], "A routing "
			    "loop: the %s comes back here on %s", reply ? "reply" :
			    "packet", ifn != NULL ? ifn : "the same interface");
			return;
		}
		/* The reply from the destination back: as a reply where
		 * no state of the request's can be. */
		c = reply ? check(&t->p[i], t, to, from, ifn, !inpath[i]) :
		    check(&t->p[i], t, from, to, ifn, false);
		hop = ucl_object_typed_new(UCL_OBJECT);
		put_s(hop, "key", key[0]);
		put_s(hop, "server", t->p[i].sid);
		put_s(hop, "place", place_name(&t->p[i]));
		if (t->p[i].jail[0] != '\0')
			put_s(hop, "jail", t->p[i].jail);
		put_s(hop, "ingress", ifn);
		passed[i] = true;
		if (c == NULL) {
			put_s(hop, "error", t->p[i].error);
			ucl_array_append(hops, hop);
			put_s(end, "how", "unknown");
			put_s(end, "what", "A place on the way did not answer");
			finding(findings, "warn", &t->p[i], "It did "
			    "not answer: %s", t->p[i].error);
			return;
		}
		translated = flag(c, "firewall.on") &&
		    nat64(ucl_object_lookup_path(c, "firewall.in"));
		if (!translated)
			put_s(hop, "egress", str(c, "route.interface"));
		put(hop, "check", c);
		ucl_array_append(hops, hop);
		/* Its findings, the place's name with them.  A reply passing
		 * a place the request passed is let in by the request's
		 * state there, which its own check (as a reply, no state)
		 * cannot know: those of the firewall are the request's. */
		blocked = false;
		it = NULL;
		/* Legacy ingress matches may still include a reject route
		 * for the original destination. It no longer applies. */
		while (!translated && (f = ucl_object_iterate(
		    ucl_object_lookup(c, "findings"), &it, true)) != NULL) {
			sev = str(f, "severity");
			what = str(f, "what");
			if (sev == NULL || what == NULL || strcmp(sev, "ok") == 0)
				continue;
			if (reply && inpath[i] && strstr(what, "firewall") != NULL)
				continue;
			/* Of the reply, its own reply is the request: said
			 * by the request's way already. */
			if (reply && (strstr(what, "the reply") != NULL ||
			    strstr(what, "a reply") != NULL || strstr(what,
			    "Asymmetric") != NULL))
				continue;
			finding(findings, sev, &t->p[i], "%s%s",
			    reply ? "The reply: " : "", what);
			if (strcmp(sev, "bad") == 0)
				blocked = true;
		}
		if (blocked) {
			put_s(end, "how", "blocked");
			put_s(end, "place", place_name(&t->p[i]));
			put_s(end, "what", reply ? "The reply is stopped here" :
			    "It is stopped here");
			return;
		}
		if (translated || (flag(c, "firewall.on") &&
		    nat64(ucl_object_lookup_path(c, "firewall.out")))) {
			what = "IPFW NAT64 matched. The translated path and "
			    "mapping state are unverified.";
			put_s(hop, "nat64", translated ? "ingress" : "egress");
			put_s(end, "how", "nat64");
			put_s(end, "place", place_name(&t->p[i]));
			put_s(end, "what", what);
			finding(findings, "warn", &t->p[i], "%s", what);
			return;
		}
		if (flag(c, "dst.local")) {
			put_s(end, "how", "delivered");
			put_s(end, "place", place_name(&t->p[i]));
			put_s(end, "what", reply ? "The reply reaches the source" :
			    "It reaches the destination");
			return;
		}
		gw = str(c, "route.gateway");
		nh = gw != NULL && strncmp(gw, "link#", 5) != 0 ? gw : (reply ?
		    from : to);
		/* The firewall's fwd: where it really goes. */
		if (str(c, "firewall.out.fwd") != NULL && strcmp(str(c,
		    "firewall.out.fwd"), "tablearg") != 0)
			nh = str(c, "firewall.out.fwd");
		else if (str(c, "firewall.in.fwd") != NULL && strcmp(str(c,
		    "firewall.in.fwd"), "tablearg") != 0)
			nh = str(c, "firewall.in.fwd");
		put_s(hop, "next_hop", nh);
		next = owner(t, i, str(c, "route.interface"), nh, &ifn, hop);
		if (next == -2) {
			put_s(end, "how", "unknown");
			put_s(end, "what", "Multiple interfaces match the next "
			    "hop. The receiving interface is uncertain.");
			finding(findings, "warn", &t->p[i],
			    "Ambiguous next hop %s", nh);
			return;
		}
		if (next < 0) {
			put_s(end, "how", strcmp(nh, reply ? from : to) == 0 ?
			    "delivered" : "leaves");
			put_s(end, "place", place_name(&t->p[i]));
			if (strcmp(nh, reply ? from : to) == 0)
				put_s(end, "what", reply ? "Sent onto the "
				    "source's own network: the reply is there" :
				    "Sent onto the destination's own network: "
				    "it is there, if the destination answers");
			else {
				snprintf(key[1], sizeof(key[1]), "It leaves the "
				    "console's places by %s, to %s: what is "
				    "beyond is not seen from here",
				    str(c, "route.interface") != NULL ? str(c,
				    "route.interface") : "?", nh);
				put_s(end, "what", key[1]);
			}
			return;
		}
		i = next;
	}
	put_s(end, "how", "unknown");
	put_s(end, "what", "Stopped at the 16-hop survey limit.");
}

static int
family(const char *s)
{
	unsigned char	buf[16];

	if (inet_pton(AF_INET, s, buf) == 1)
		return (AF_INET);
	if (inet_pton(AF_INET6, s, buf) == 1)
		return (AF_INET6);
	return (AF_UNSPEC);
}

/* Host labels, optionally with a final root dot. Avoid interpreting
 * abbreviated numbers or malformed dotted quads as DNS names. */
static bool
endpoint_ok(const char *s)
{
	struct in_addr	a;
	size_t		len, n;
	bool		letter = false;

	if (s == NULL || (len = strlen(s)) == 0 || len > 254)
		return (false);
	if (family(s) != AF_UNSPEC)
		return (true);
	if ((len == 254 && s[len - 1] != '.') || inet_aton(s, &a))
		return (false);
	while (*s != '\0') {
		n = strcspn(s, ".");
		if (n == 0 || n > 63 || *s == '-' || s[n - 1] == '-')
			return (false);
		for (; n > 0; n--, s++) {
			if ((*s >= 'a' && *s <= 'z') ||
			    (*s >= 'A' && *s <= 'Z'))
				letter = true;
			else if ((*s < '0' || *s > '9') && *s != '-')
				return (false);
		}
		if (*s == '.')
			s++;
	}
	return (letter);
}

/* Keep resolver order and room for each family even on a large RRset. */
#define	TS_ANSWERS	16
struct answers {
	char	addr[2 * TS_ANSWERS][INET6_ADDRSTRLEN];
	int	af[2 * TS_ANSWERS];
	int	n;
};

static bool
lookup_host(const char *name, int af, struct answers *out)
{
	struct addrinfo	hints = { .ai_family = af, .ai_socktype = SOCK_STREAM };
	struct addrinfo	*list, *ai;
	char		buf[INET6_ADDRSTRLEN];
	int		i, count[2] = { 0, 0 };

	out->af[0] = family(name);
	if (out->af[0] != AF_UNSPEC) {
		strlcpy(out->addr[0], name, sizeof(out->addr[0]));
		out->n = 1;
		return (true);
	}
	if (getaddrinfo(name, NULL, &hints, &list) != 0)
		return (false);
	for (ai = list; ai != NULL; ai = ai->ai_next) {
		if ((ai->ai_family != AF_INET && ai->ai_family != AF_INET6) ||
		    count[ai->ai_family == AF_INET6] == TS_ANSWERS ||
		    getnameinfo(ai->ai_addr, ai->ai_addrlen, buf, sizeof(buf),
		    NULL, 0, NI_NUMERICHOST) != 0 || strchr(buf, '%') != NULL)
			continue;
		for (i = 0; i < out->n; i++)
			if (strcmp(buf, out->addr[i]) == 0)
				break;
		if (i < out->n)
			continue;
		count[ai->ai_family == AF_INET6]++;
		out->af[i] = ai->ai_family;
		strlcpy(out->addr[i], buf, sizeof(out->addr[i]));
		out->n++;
	}
	freeaddrinfo(list);
	return (out->n != 0);
}

static void
put_answers(ucl_object_t *top, const char *key, const struct answers *a)
{
	ucl_object_t	*list;
	int		 i;

	list = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < a->n; i++)
		ucl_array_append(list, ucl_object_fromstring(a->addr[i]));
	put(top, key, list);
}

/* Resolve in the worker before any agent calls. All surveys and both
 * directions use this same numeric pair, even if the DNS records change. */
static bool
endpoints(struct tsh *t, ucl_object_t *top)
{
	struct answers	src = { 0 }, dst = { 0 };
	int		i, j, fs, fd;

	fs = family(t->from);
	fd = family(t->to);
	if (!lookup_host(t->from, fd, &src)) {
		snprintf(t->error, sizeof(t->error),
		    "No compatible source address for %s", t->from);
		return (false);
	}
	if (strcasecmp(t->from, t->to) == 0)
		dst = src;
	else if (!lookup_host(t->to, fs, &dst)) {
		snprintf(t->error, sizeof(t->error),
		    "No compatible destination address for %s", t->to);
		return (false);
	}
	for (j = 0; j < dst.n; j++)
		for (i = 0; i < src.n; i++)
			if (src.af[i] == dst.af[j]) {
				strlcpy(t->src, src.addr[i], sizeof(t->src));
				strlcpy(t->dst, dst.addr[j], sizeof(t->dst));
				if (fs == AF_UNSPEC) {
					put_s(top, "src_name", t->from);
					put_answers(top, "src_answers", &src);
				}
				if (fd == AF_UNSPEC) {
					put_s(top, "dst_name", t->to);
					put_answers(top, "dst_answers", &dst);
				}
				return (true);
			}
	strlcpy(t->error, "No common IPv4 or IPv6 address family",
	    sizeof(t->error));
	return (false);
}

static int
ts_run(struct task *task)
{
	struct tsh		*t = (struct tsh *)task;
	ucl_object_t		*top, *hops, *back, *end, *bend, *findings;
	ucl_object_t		*places, *o, *sorted;
	const ucl_object_t	*h, *f;
	ucl_object_iter_t	 it;
	bool			 inpath[TS_PLACES], passed[TS_PLACES], none[TS_PLACES];
	char			 fwd[1024], ret[1024];
	int			 i, sev;

	top = ucl_object_typed_new(UCL_OBJECT);
	if (!endpoints(t, top)) {
		ucl_object_unref(top);
		return (WEB_OK);
	}
	put_s(top, "src", t->src);
	put_s(top, "dst", t->dst);
	put_s(top, "proto", t->proto[0] != '\0' ? t->proto : "ip");
	if (t->port != 0)
		put(top, "port", ucl_object_fromint(t->port));
	findings = ucl_object_typed_new(UCL_ARRAY);
	places = ucl_object_typed_new(UCL_ARRAY);
	/* Every place asked once: where the ends are. */
	if (t->automatic)
		survey(t, true, findings);
	if (t->limited)
		finding(findings, "warn", NULL, "Some hosts or VNETs could "
		    "not be included. Narrow the selection to check them.");
	survey(t, false, findings);
	for (i = 0; i < t->n; i++) {
		o = ucl_object_typed_new(UCL_OBJECT);
		put_s(o, "server", t->p[i].sid);
		put_s(o, "place", place_name(&t->p[i]));
		if (t->p[i].jail[0] != '\0')
			put_s(o, "jail", t->p[i].jail);
		if (t->p[i].survey == NULL) {
			put_s(o, "error", t->p[i].error);
			finding(findings, "info", &t->p[i], "Not "
			    "asked: %s", t->p[i].error);
			t->p[i].survey = ucl_object_typed_new(UCL_OBJECT);
		} else {
			/* What it has of the ends: the panel says so of
			 * every place asked, on the path or not. */
			put(o, "src_local", ucl_object_frombool(flag(
			    t->p[i].survey, "src.local")));
			put(o, "dst_local", ucl_object_frombool(flag(
			    t->p[i].survey, "dst.local")));
			if (str(t->p[i].survey, "src.connected") != NULL)
				put_s(o, "src_connected", str(t->p[i].survey,
				    "src.connected"));
			if (str(t->p[i].survey, "dst.connected") != NULL)
				put_s(o, "dst_connected", str(t->p[i].survey,
				    "dst.connected"));
		}
		ucl_array_append(places, o);
	}
	put(top, "places", places);
	memset(inpath, 0, sizeof(inpath));
	memset(passed, 0, sizeof(passed));
	memset(none, 0, sizeof(none));
	hops = ucl_object_typed_new(UCL_ARRAY);
	follow(t, t->src, t->dst, false, none, inpath, hops, &end, findings);
	link_mtu(hops, end);
	put(top, "hops", hops);
	put(top, "end", end);
	/* The reply, when the request got there. */
	if (str(end, "how") != NULL && (strcmp(str(end, "how"), "delivered") ==
	    0 || strcmp(str(end, "how"), "leaves") == 0)) {
		back = ucl_object_typed_new(UCL_ARRAY);
		follow(t, t->src, t->dst, true, inpath, passed, back, &bend,
		    findings);
		link_mtu(back, bend);
		put(top, "return", back);
		put(top, "return_end", bend);
		/* A partial reply ending at a translation or unresolved
		 * gateway says nothing about the remaining hops. */
		if (str(bend, "how") == NULL ||
		    strcmp(str(bend, "how"), "nat64") == 0 ||
		    strcmp(str(bend, "how"), "unknown") == 0)
			goto sort;
		/* Request and reply by other places: asymmetric. */
		fwd[0] = ret[0] = '\0';
		it = NULL;
		while ((h = ucl_object_iterate(hops, &it, true)) != NULL) {
			if (fwd[0] != '\0')
				strlcat(fwd, " → ", sizeof(fwd));
			strlcat(fwd, str(h, "place"), sizeof(fwd));
		}
		for (i = (int)ucl_array_size(back) - 1; i >= 0; i--) {
			h = ucl_array_find_index(back, (unsigned)i);
			if (ret[0] != '\0')
				strlcat(ret, " → ", sizeof(ret));
			strlcat(ret, str(h, "place"), sizeof(ret));
		}
		if (strcmp(fwd, ret) != 0 && ret[0] != '\0') {
			char	how[2200];

			snprintf(how, sizeof(how), "Asymmetric across the "
			    "places: the request goes %s, the reply comes back "
			    "%s (read from the source's side). A place on only "
			    "one of the ways holds no state of the other's: a "
			    "stateful firewall or uRPF there drops it", fwd,
			    ret);
			finding(findings, "warn", NULL, "%s", how);
		}
		/* A state the reply never comes by: said only of a reply
		 * whose way is known. */
		for (i = 0; i < t->n && ucl_array_size(back) > 0; i++)
			if (inpath[i] && !passed[i])
				finding(findings, "info", &t->p[i],
				    "The request passes here, the reply does "
				    "not: a state made here is never used");
	}
sort:
	/* Worst first: bad, warn, info. */
	sorted = ucl_object_typed_new(UCL_ARRAY);
	for (sev = 0; sev < 3; sev++) {
		it = NULL;
		while ((f = ucl_object_iterate(findings, &it, true)) != NULL)
			if (str(f, "severity") != NULL && strcmp(str(f,
			    "severity"), (const char *[]){ "bad", "warn",
			    "info" }[sev]) == 0)
				ucl_array_append(sorted, ucl_object_ref(
				    (ucl_object_t *)(uintptr_t)f));
	}
	ucl_object_unref(findings);
	if (ucl_array_size(sorted) == 0)
		finding(sorted, "ok", NULL, "Nothing found on the way that stops "
		    "it, nor its reply");
	put(top, "findings", sorted);
	put(top, "ok", ucl_object_frombool(true));
	t->json = (char *)ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	for (i = 0; i < t->n; i++)
		if (t->p[i].survey != NULL)
			ucl_object_unref(t->p[i].survey);
	return (WEB_OK);
}

int
api_troubleshoot_path(struct http_request *req)
{
	const struct server	*s;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	ucl_object_t		*body;
	struct tsh		*t;
	const char		*proto, *sid, *from, *to;
	int			 i;

	if (req->hdlr_extra != NULL) {
		t = req->hdlr_extra;
		if (task_state(&t->task) != TASK_STATE_FINISHED) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		if (t->error[0] != '\0')
			return (reply_error(req, 400, "invalid", "%s", t->error));
		if (cyang_bridged(req->path))
			return (cyang_bridge_raw(req, t->json != NULL ? 200 :
			    500, t->json));
		http_response_header(req, "content-type",
		    "application/json; charset=utf-8");
		http_response_header(req, "cache-control", "no-store");
		if (t->json != NULL)
			http_response(req, 200, t->json, strlen(t->json));
		else
			http_response(req, 500, NULL, 0);
		return (WEB_OK);
	}
	/* It changes nothing: who may read may ask. */
	if (!guard(req, false))
		return (WEB_OK);
	if ((body = read_json(req)) == NULL)
		return (reply_error(req, 400, "invalid", "a JSON object: src, "
		    "dst, proto, port, places"));
	proto = ucl_str(body, "proto");
	from = ucl_str(body, "src");
	to = ucl_str(body, "dst");
	if (!endpoint_ok(from) || !endpoint_ok(to)) {
		ucl_object_unref(body);
		return (reply_error(req, 400, "invalid",
		    "Enter an IP address or hostname for each endpoint"));
	}
	if (family(from) != AF_UNSPEC && family(to) != AF_UNSPEC &&
	    family(from) != family(to)) {
		ucl_object_unref(body);
		return (reply_error(req, 400, "invalid", "src and dst are "
		    "addresses, both IPv4 or both IPv6"));
	}
	if (proto != NULL && proto[0] != '\0' && strcmp(proto, "tcp") != 0 &&
	    strcmp(proto, "udp") != 0 && strcmp(proto, "sctp") != 0 &&
	    strcmp(proto, "icmp") != 0 && strcmp(proto, "ip") != 0) {
		ucl_object_unref(body);
		return (reply_error(req, 400, "invalid", "proto is tcp, udp, "
		    "sctp, icmp or ip"));
	}
	t = xcalloc(1, sizeof(*t));
	strlcpy(t->from, from, sizeof(t->from));
	strlcpy(t->to, to, sizeof(t->to));
	snprintf(t->proto, sizeof(t->proto), "%s", proto != NULL ? proto : "");
	t->port = (uint32_t)ucl_object_toint(ucl_object_lookup(body, "port"));
	t->automatic = ucl_object_lookup(body, "places") == NULL;
	if (!t->automatic) {
		it = NULL;
		while ((e = ucl_object_iterate(ucl_object_lookup(body,
		    "places"), &it, true)) != NULL && t->n < TS_PLACES) {
			if ((sid = ucl_str(e, "server")) == NULL ||
			    (s = server_find(sid)) == NULL || !host_role_ok(req,
			    sid, false, false))
				continue;
			snprintf(t->p[t->n].jail, sizeof(t->p[0].jail), "%s",
			    ucl_str(e, "jail") != NULL ? ucl_str(e, "jail") :
			    "");
			snprintf(t->p[t->n].sid, sizeof(t->p[0].sid), "%s",
			    s->id);
			snprintf(t->p[t->n].name, sizeof(t->p[0].name), "%s",
			    s->name);
			snprintf(t->p[t->n].uri, sizeof(t->p[0].uri), "%s",
			    s->uri);
			snprintf(t->p[t->n].peer, sizeof(t->p[0].peer), "%s",
			    s->peer_name != NULL ? s->peer_name : "");
			t->n++;
		}
	} else
		/* Every host the user may read, as the places named are: of
		 * one they may not, nothing is said, its id and name none. */
		for (i = 0; (s = server_at(i)) != NULL; i++) {
			if (!host_role_ok(req, s->id, false, false))
				continue;
			if (t->n == TS_PLACES) {
				t->limited = true;
				break;
			}
			snprintf(t->p[t->n].sid, sizeof(t->p[0].sid), "%s",
			    s->id);
			snprintf(t->p[t->n].name, sizeof(t->p[0].name), "%s",
			    s->name);
			snprintf(t->p[t->n].uri, sizeof(t->p[0].uri), "%s",
			    s->uri);
			snprintf(t->p[t->n].peer, sizeof(t->p[0].peer), "%s",
			    s->peer_name != NULL ? s->peer_name : "");
			t->n++;
		}
	ucl_object_unref(body);
	if (t->n == 0) {
		free(t);
		return (reply_error(req, 400, "invalid", "no place to ask: the "
		    "console has no such host"));
	}
	req->hdlr_extra = t;
	task_create(&t->task, ts_run);
	task_bind_request(&t->task, req);
	task_run(&t->task);
	return (WEB_RETRY);
}

/* on_free: what the task made goes with the request. */
void
api_troubleshoot_free(struct http_request *req)
{
	struct tsh	*t = req->hdlr_extra;

	/* Asked while the task runs too: only once it is done. */
	if (t == NULL || !task_finished(&t->task))
		return;
	task_destroy(&t->task);
	free(t->json);
	free(t);
	req->hdlr_extra = NULL;
}
