/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: the routing tables, spoken to in the kernel's own terms,
 * netlink(4), and not through route(8) and netstat(1).  This is the
 * helper's side: the program run again as "arcana-agent -Q jid verb
 * ...", which attaches to the jail when there is one, asks, and prints
 * what the daemon reads.
 *
 *	routes family fib filter cover
 *		every route of the table, a JSON object a line, with each
 *		attribute the kernel sends under its name; a route with
 *		several next hops is a line for each.  Only the routes that
 *		have filter in them, and only those the address cover is
 *		in, when they are not "-".  The last line is "#total n",
 *		the routes the table has.
 *	route-filter family fib text
 *		the same read, treating text as a literal filter including "-".
 *	route-get address fib
 *		the route the kernel would take to the address, one object.
 *	route-snapshot family fib prefixlen cover
 *		the paths of a single prefix with the source and weight of
 *		each member taken from the kernel's nexthop tables.
 *	route-add destination gateway interface fib metric weight source
 *		gateway may be several, "a@3,b@1": the route is then one
 *		with as many next hops, each with its share after the @.
 *	route-del destination gateway interface fib metric
 *		a route added or deleted; "-" and 0 are what is not given.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <net/if.h>
#include <net/route.h>
#include <net/route/nhop.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* Use the netlink spellings below. The routing socket ones differ. */
#undef RTM_NEWADDR
#undef RTM_DELADDR
#undef RTA_DST
#undef RTA_GATEWAY
#undef RTA_IFA
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>
#include <netlink/netlink_snl_route_compat.h>
#include <netlink/netlink_snl_route_parsers.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "agent.h"
#include "rtimes.h"

/*
 * The interfaces of a jail's network by their index, as its own socket
 * tells them: the daemon's if_indextoname(3) knows only the host's.
 */
struct ifnames {
	size_t	 n;
	struct ifn {
		uint32_t	 index;
		char		 name[IF_NAMESIZE];
	}	*v;
};

struct nh_table {
	unsigned char	*data;
	size_t		 len;
};

struct nh_snapshot {
	struct nh_table	 groups;
	struct nh_table	 hops;
	bool		 tried;
};

/* One listing: where its rows go, and what it keeps count of. */
struct rl {
	FILE		*out;
	const struct ifnames *ifs;	/* a jail's, NULL the host's */
	const char	*filter;
	const char	*cover_text;	/* the address the routes cover, or NULL */
	unsigned char	 cover[16];
	int		 cover_af;
	uint64_t	 total;
	uint32_t	 paths, path;	/* of the route being written */
	bool		 snapshot;
	int		 snapshot_plen;
	struct nh_snapshot nh[2];
};

/* A string as JSON has one. */
static void
jstring(struct rl *c, const char *s)
{

	fputc('"', c->out);
	for (; *s != '\0'; s++) {
		if (*s == '"' || *s == '\\')
			fprintf(c->out, "\\%c", *s);
		else if ((unsigned char)*s < 0x20)
			fprintf(c->out, "\\u%04x", (unsigned int)(unsigned char)*s);
		else
			fputc(*s, c->out);
	}
	fputc('"', c->out);
}

/* The flags of a route as netstat(1) letters them. */
static const char *
flag_letters(uint32_t flags)
{
	static const struct {
		uint32_t	bit;
		char		letter;
	} bits[] = {
		{ RTF_UP, 'U' }, { RTF_GATEWAY, 'G' }, { RTF_HOST, 'H' },
		{ RTF_REJECT, 'R' }, { RTF_DYNAMIC, 'D' },
		{ RTF_MODIFIED, 'M' }, { RTF_DONE, 'd' },
		{ RTF_XRESOLVE, 'X' }, { RTF_STATIC, 'S' },
		{ RTF_PROTO1, '1' }, { RTF_PROTO2, '2' }, { RTF_PROTO3, '3' },
		{ RTF_BLACKHOLE, 'B' }, { RTF_BROADCAST, 'b' },
		{ RTF_LLINFO, 'L' },
	};
	static char	buf[nitems(bits) + 1];
	size_t		i, n;

	for (i = n = 0; i < nitems(bits); i++)
		if ((flags & bits[i].bit) != 0)
			buf[n++] = bits[i].letter;
	buf[n] = '\0';
	return (buf);
}

/* An interface's name by its index, in the network listed. */
static char *
ifname(const struct ifnames *ifs, uint32_t index, char *buf)
{
	size_t	i;

	buf[0] = '\0';
	if (ifs == NULL) {
		if (if_indextoname(index, buf) == NULL)
			buf[0] = '\0';
		return (buf);
	}
	for (i = 0; i < ifs->n; i++)
		if (ifs->v[i].index == index) {
			strlcpy(buf, ifs->v[i].name, IF_NAMESIZE);
			break;
		}
	return (buf);
}

/* An address as it is written, a link-local one with its interface. */
static const char *
addr_text(const struct ifnames *ifs, const struct sockaddr *sa, char *buf,
    size_t len)
{
	const struct sockaddr_in6	*s6;
	char				 ifn[IF_NAMESIZE];
	size_t				 n;

	buf[0] = '\0';
	if (sa == NULL)
		return (buf);
	if (sa->sa_family == AF_INET)
		inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)
		    sa)->sin_addr, buf, (socklen_t)len);
	else if (sa->sa_family == AF_INET6) {
		s6 = (const struct sockaddr_in6 *)(const void *)sa;
		inet_ntop(AF_INET6, &s6->sin6_addr, buf, (socklen_t)len);
		if (s6->sin6_scope_id != 0 && ifname(ifs, s6->sin6_scope_id,
		    ifn)[0] != '\0') {
			n = strlen(buf);
			snprintf(buf + n, len - n, "%%%s", ifn);
		}
	}
	return (buf);
}

/* Is the address asked about inside the route's prefix? */
static bool
covers(struct rl *c, const struct snl_parsed_route *r)
{
	const unsigned char	*net;
	int			 plen, i;

	if (c->cover_text == NULL)
		return (true);
	if (r->rtm_family != c->cover_af || r->rta_dst == NULL)
		return (false);
	net = c->cover_af == AF_INET ? (const unsigned char *)
	    &((const struct sockaddr_in *)(const void *)r->rta_dst)->sin_addr :
	    (const unsigned char *)&((const struct sockaddr_in6 *)
	    (const void *)r->rta_dst)->sin6_addr;
	plen = r->rtm_dst_len;
	for (i = 0; i < plen / 8; i++)
		if (net[i] != c->cover[i])
			return (false);
	return (plen % 8 == 0 || ((net[i] ^ c->cover[i]) & (0xff << (8 - plen %
	    8))) == 0);
}

static void
nh_table_read(struct nh_table *table, uint32_t fib, int af, int kind)
{
	int		 mib[] = { CTL_NET, PF_ROUTE, 0, af, kind, 0, (int)fib };
	unsigned char	*data;
	size_t		 len;

	if (sysctl(mib, nitems(mib), NULL, &len, NULL, 0) != 0 || len == 0 ||
	    (data = malloc(len)) == NULL)
		return;
	if (sysctl(mib, nitems(mib), data, &len, NULL, 0) != 0) {
		free(data);
		return;
	}
	table->data = data;
	table->len = len;
}

/* Records can end on an unaligned address after a sockaddr. */
static const unsigned char *
nh_table_find(const struct nh_table *table, size_t id_offset, uint32_t id,
    size_t *lenp)
{
	const unsigned char	*record;
	struct rt_msghdr	 header;
	size_t			 off, len;
	uint32_t		 index;

	for (off = 0; table->len - off >= sizeof(header);
	    off += header.rtm_msglen) {
		record = table->data + off;
		memcpy(&header, record, sizeof(header));
		if (header.rtm_msglen < sizeof(header) ||
		    header.rtm_msglen > table->len - off)
			break;
		len = header.rtm_msglen - sizeof(header);
		if (header.rtm_version != RTM_VERSION ||
		    len < id_offset + sizeof(index))
			continue;
		record += sizeof(header);
		memcpy(&index, record + id_offset, sizeof(index));
		if (index == id) {
			*lenp = len;
			return (record);
		}
	}
	return (NULL);
}

static bool
nh_group_member(const struct nh_table *table, uint32_t id, uint32_t n,
    uint32_t i, struct nhgrp_nhop_external *member)
{
	const unsigned char	*record;
	struct nhgrp_container	 group;
	size_t			 len;

	record = nh_table_find(table, offsetof(struct nhgrp_external, nhg_idx),
	    id, &len);
	if (record == NULL || len < sizeof(struct nhgrp_external) + sizeof(group))
		return (false);
	record += sizeof(struct nhgrp_external);
	len -= sizeof(struct nhgrp_external);
	memcpy(&group, record, sizeof(group));
	if (group.nhgc_type != NHG_C_TYPE_CNHOPS || group.nhgc_count != n ||
	    i >= n || group.nhgc_len > len ||
	    group.nhgc_len < sizeof(group) + n * sizeof(*member))
		return (false);
	memcpy(member, record + sizeof(group) + i * sizeof(*member),
	    sizeof(*member));
	return (true);
}

static bool
nh_address(const unsigned char *record, size_t len, uint16_t off,
    struct sockaddr_storage *addr)
{
	struct sockaddr	 sa;

	if (off < sizeof(struct nhop_addrs) || off > len ||
	    len - off < offsetof(struct sockaddr, sa_data))
		return (false);
	memcpy(&sa, record + off, offsetof(struct sockaddr, sa_data));
	if (sa.sa_len < offsetof(struct sockaddr, sa_data) ||
	    sa.sa_len > len - off || sa.sa_len > sizeof(*addr))
		return (false);
	if ((sa.sa_family == AF_INET && sa.sa_len < sizeof(struct sockaddr_in)) ||
	    (sa.sa_family == AF_INET6 && sa.sa_len < sizeof(struct sockaddr_in6)))
		return (false);
	memset(addr, 0, sizeof(*addr));
	memcpy(addr, record + off, sa.sa_len);
	return (true);
}

static const void *
nh_ip(const struct sockaddr *sa, struct in6_addr *ip6, size_t *len)
{
	const struct sockaddr_in6	*s6;

	if (sa->sa_family == AF_INET) {
		*len = sizeof(struct in_addr);
		return (&((const struct sockaddr_in *)(const void *)sa)->sin_addr);
	}
	if (sa->sa_family != AF_INET6)
		return (NULL);
	s6 = (const struct sockaddr_in6 *)(const void *)sa;
	*ip6 = s6->sin6_addr;
	if (IN6_IS_ADDR_LINKLOCAL(ip6))
		ip6->s6_addr[2] = ip6->s6_addr[3] = 0;
	*len = sizeof(*ip6);
	return (ip6);
}

static bool
nh_same_gateway(const struct sockaddr_storage *gateway,
    const struct sockaddr *expected)
{
	const struct sockaddr	*sa = (const struct sockaddr *)gateway;
	struct in6_addr		 ip6, other6;
	const void		*a, *b;
	size_t			 alen, blen;

	if (expected == NULL)
		return (sa->sa_family == AF_LINK);
	if (sa->sa_family != expected->sa_family)
		return (false);
	a = nh_ip(sa, &ip6, &alen);
	b = nh_ip(expected, &other6, &blen);
	return (a != NULL && b != NULL && alen == blen &&
	    memcmp(a, b, alen) == 0);
}

/*
 * The netlink dump describes the same control-plane order as NET_RT_NHGRP.
 * Its outer source refers to one member, and inline weights have eight
 * bits. Look up the individual member to recover its full weight and
 * whether it has a preferred source.
 */
static bool
nh_snapshot_path(struct rl *c, const struct snl_parsed_route *r,
    const struct rta_mpath_nh *path, uint32_t i, uint32_t *weight,
    struct sockaddr_storage *source)
{
	struct nhgrp_nhop_external	 member;
	struct sockaddr_storage		 gateway;
	struct nh_snapshot		*s;
	struct nhop_external		 hop;
	struct nhop_addrs		 addrs;
	const unsigned char		*record;
	size_t				 len;
	int				 af;

	af = path->gw != NULL ? path->gw->sa_family : r->rtm_family;
	s = &c->nh[af == AF_INET6];
	if (!s->tried) {
		s->tried = true;
		nh_table_read(&s->groups, r->rta_table, af, NET_RT_NHGRP);
		nh_table_read(&s->hops, r->rta_table, af, NET_RT_NHOP);
	}
	if (!nh_group_member(&s->groups, r->rta_knh_id, r->rta_multipath.count,
	    i, &member) || MIN(member.nh_weight, UINT8_MAX) != path->rtnh_weight)
		return (false);
	record = nh_table_find(&s->hops, offsetof(struct nhop_external, nh_idx),
	    member.nh_idx, &len);
	if (record == NULL || len < sizeof(hop))
		return (false);
	memcpy(&hop, record, sizeof(hop));
	if (hop.nh_len < sizeof(hop) || hop.nh_len > len ||
	    len - hop.nh_len < sizeof(addrs) || hop.nh_fib != r->rta_table ||
	    hop.ifindex != path->ifindex || hop.nh_family != r->rtm_family)
		return (false);
	record += hop.nh_len;
	len -= hop.nh_len;
	memcpy(&addrs, record, sizeof(addrs));
	if (addrs.na_len > len || !nh_address(record, addrs.na_len,
	    addrs.gw_sa_off, &gateway) || !nh_same_gateway(&gateway, path->gw))
		return (false);
	memset(source, 0, sizeof(*source));
	if ((hop.nh_flags & NHF_PREFSRC) != 0) {
		if (!nh_address(record, addrs.na_len, addrs.src_sa_off, source) ||
		    source->ss_family != r->rtm_family)
			return (false);
		if (source->ss_family == AF_INET6) {
			struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)source;

			if (IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr))
				s6->sin6_addr.s6_addr[2] =
				    s6->sin6_addr.s6_addr[3] = 0;
			s6->sin6_scope_id = 0;
		}
	}
	*weight = member.nh_weight;
	return (true);
}

/* One route by one next hop, as a line. */
static void
row(struct rl *c, const struct snl_parsed_route *r, const struct sockaddr *gw,
    uint32_t ifindex, uint32_t flags, uint32_t weight, uint32_t metric,
    uint32_t mtu, uint32_t expire, const struct sockaddr *source,
    bool details_missing)
{
	char	dst[INET6_ADDRSTRLEN + IF_NAMESIZE + 8], gwt[INET6_ADDRSTRLEN +
		    IF_NAMESIZE + 8], src[INET6_ADDRSTRLEN + IF_NAMESIZE + 8],
		    ifn[IF_NAMESIZE];
	size_t	n;
	int	max;

	max = r->rtm_family == AF_INET ? 32 : 128;
	if (r->rtm_dst_len == 0)
		strlcpy(dst, "default", sizeof(dst));
	else {
		addr_text(c->ifs, r->rta_dst, dst, sizeof(dst));
		if (r->rtm_dst_len != max) {
			n = strlen(dst);
			snprintf(dst + n, sizeof(dst) - n, "/%u",
			    r->rtm_dst_len);
		}
	}
	if (gw != NULL && (gw->sa_family == AF_INET || gw->sa_family ==
	    AF_INET6))
		addr_text(c->ifs, gw, gwt, sizeof(gwt));
	else
		snprintf(gwt, sizeof(gwt), "link#%u", ifindex);
	ifname(c->ifs, ifindex, ifn);
	c->total++;
	if (c->filter != NULL && strstr(dst, c->filter) == NULL && strstr(gwt,
	    c->filter) == NULL && strstr(ifn, c->filter) == NULL)
		return;
	fprintf(c->out, "{\"destination\":");
	jstring(c, dst);
	fprintf(c->out, ",\"gateway\":");
	jstring(c, gwt);
	fprintf(c->out, ",\"flags\":\"%s\",\"nhop\":%u,", flag_letters(flags |
	    RTF_UP), r->rta_knh_id);
	/* The route's own, when it has one: or it is its interface's. */
	if (mtu != 0)
		fprintf(c->out, "\"mtu\":%u,", mtu);
	fprintf(c->out, "\"interface-name\":");
	jstring(c, ifn);
	fprintf(c->out, ",\"metric\":%u,\"weight\":%u,\"fib\":%u,\"prefixlen\":%u",
	    metric, weight, r->rta_table, r->rtm_dst_len);
	if (details_missing)
		fprintf(c->out, ",\"path-details-missing\":true");
	if (source != NULL) {
		fprintf(c->out, ",\"source\":");
		jstring(c, addr_text(c->ifs, source, src, sizeof(src)));
	}
	/* One of several ways the route has: which, of how many. */
	if (c->paths > 1)
		fprintf(c->out, ",\"path\":%u,\"paths\":%u", c->path, c->paths);
	if (expire != 0)
		fprintf(c->out, ",\"expire-time\":\"%u\"", expire);
	fprintf(c->out, "}\n");
}

static void
route_rows(struct rl *c, struct snl_state *ss, struct nlmsghdr *hdr)
{
	struct snl_parsed_route	 r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct sockaddr_storage	 src;
	const struct rta_mpath_nh	*nh;
	const struct sockaddr		*source;
	uint32_t			 i, weight, metric;
	bool				 missing;

	if (!snl_parse_nlmsg(ss, hdr, &snl_rtm_route_parser, &r))
		return;
	if (!covers(c, &r) || (c->snapshot && r.rtm_dst_len != c->snapshot_plen)) {
		c->total++;
		return;
	}
	c->paths = r.rta_multipath.count;
	if (r.rta_multipath.count == 0) {
		row(c, &r, r.rta_gw, r.rta_oif, r.rta_rtflags, r.rtax_weight,
		    r.rta_metric, r.rtax_mtu, r.rta_expire, r.rta_pref_src, false);
		return;
	}
	for (i = 0; i < r.rta_multipath.count; i++) {
		nh = (const struct rta_mpath_nh *)r.rta_multipath.items[i];
		c->path = i + 1;
		weight = nh->rtnh_weight;
		metric = nh->rta_metric != 0 ? nh->rta_metric : r.rta_metric;
		source = r.rta_pref_src;
		missing = false;
		if (c->snapshot) {
			metric = nh->rta_metric;
			missing = !nh_snapshot_path(c, &r, nh, i, &weight, &src);
			source = !missing && src.ss_family != AF_UNSPEC ?
			    (const struct sockaddr *)&src : NULL;
		}
		row(c, &r, nh->gw, nh->ifindex, nh->rta_rtflags != 0 ?
		    nh->rta_rtflags : r.rta_rtflags, weight, metric,
		    nh->rtax_mtu, nh->rta_expire, source, missing);
		/* One route, however many ways it has. */
		if (i > 0)
			c->total--;
	}
}

/* Include RTA_TABLE even for FIB 0: its absence can mean all FIBs. */
static int
rt_dump_start(struct snl_state *ss, uint32_t fib, int af, uint32_t *seq)
{
	struct {
		struct nlmsghdr	hdr;
		struct rtmsg	rtm;
		struct nlattr	nla;
		uint32_t	fib;
	} msg;

	memset(&msg, 0, sizeof(msg));
	msg.hdr.nlmsg_type = RTM_GETROUTE;
	msg.hdr.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
	*seq = snl_get_seq(ss);
	msg.hdr.nlmsg_seq = *seq;
	msg.hdr.nlmsg_len = sizeof(msg);
	msg.rtm.rtm_family = (unsigned char)af;
	msg.nla.nla_len = sizeof(struct nlattr) + sizeof(uint32_t);
	msg.nla.nla_type = RTA_TABLE;
	msg.fib = fib;
	if (!snl_send_message(ss, &msg.hdr))
		return (errno != 0 ? errno : EIO);
	return (0);
}

static int
routes(struct rl *c, struct snl_state *ss, int af, uint32_t fib)
{
	struct snl_errmsg_data	 e = { 0 };
	struct nlmsghdr		*hdr;
	uint32_t		 seq;
	int			 error;

	if ((error = rt_dump_start(ss, fib, af, &seq)) != 0) {
		fprintf(stderr, "netlink: %s\n", strerror(error));
		return (1);
	}
	while ((hdr = snl_read_reply_multi(ss, seq, &e)) != NULL) {
		route_rows(c, ss, hdr);
		snl_clear_lb(ss);
	}
	if (e.error != 0) {
		fprintf(stderr, "the routes of table %u: %s\n", fib,
		    strerror(e.error));
		return (1);
	}
	return (0);
}

/* "10.0.0.0/24", "default" with the family af, or an address alone. */
static bool
prefix(const char *s, int af, struct sockaddr_storage *ss, int *plenp)
{
	struct sockaddr_in	*s4;
	struct sockaddr_in6	*s6;
	const char		*slash, *e;
	char			 buf[INET6_ADDRSTRLEN + IFNAMSIZ + 2], *zone;

	memset(ss, 0, sizeof(*ss));
	s4 = (struct sockaddr_in *)(void *)ss;
	s6 = (struct sockaddr_in6 *)(void *)ss;
	if (strcmp(s, "default") == 0) {
		*plenp = 0;
		ss->ss_family = (sa_family_t)af;
		ss->ss_len = af == AF_INET ? sizeof(*s4) : sizeof(*s6);
		return (af == AF_INET || af == AF_INET6);
	}
	slash = strchr(s, '/');
	snprintf(buf, sizeof(buf), "%.*s", slash != NULL ? (int)(slash - s) :
	    (int)strlen(s), s);
	/* A link-local address with its zone, fe80::1%em0: the zone is
	 * the interface, carried as the scope. */
	zone = strchr(buf, '%');
	if (zone != NULL)
		*zone++ = '\0';
	if (zone == NULL && inet_pton(AF_INET, buf, &s4->sin_addr) == 1) {
		s4->sin_family = AF_INET;
		s4->sin_len = sizeof(*s4);
		*plenp = 32;
	} else if (inet_pton(AF_INET6, buf, &s6->sin6_addr) == 1) {
		s6->sin6_family = AF_INET6;
		s6->sin6_len = sizeof(*s6);
		*plenp = 128;
		if (zone != NULL) {
			if (!IN6_IS_ADDR_LINKLOCAL(&s6->sin6_addr) ||
			    (s6->sin6_scope_id = if_nametoindex(zone)) == 0)
				return (false);
			/* As the kernel keeps it: in the address too. */
			s6->sin6_addr.s6_addr[2] = (uint8_t)(s6->sin6_scope_id >>
			    8);
			s6->sin6_addr.s6_addr[3] = (uint8_t)s6->sin6_scope_id;
		}
	} else
		return (false);
	if (slash != NULL) {
		*plenp = (int)strtonum(slash + 1, 0, *plenp, &e);
		if (e != NULL)
			return (false);
	}
	return (true);
}

static int
route_get(struct rl *c, struct snl_state *ss, const char *address,
    uint32_t fib)
{
	struct snl_parsed_route	 r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct snl_errmsg_data	 e = { 0 };
	struct sockaddr_storage	 dst;
	struct snl_writer	 nw;
	struct nlmsghdr		*hdr;
	struct rtmsg		*rtm;
	char			 a[INET6_ADDRSTRLEN + IF_NAMESIZE + 8],
				 ifn[IF_NAMESIZE];
	int			 plen;

	if (!prefix(address, AF_UNSPEC, &dst, &plen))
		return (2);
	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, RTM_GETROUTE);
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = dst.ss_family;
	rtm->rtm_dst_len = (unsigned char)plen;
	snl_add_msg_attr_ip(&nw, RTA_DST, (struct sockaddr *)&dst);
	snl_add_msg_attr_u32(&nw, RTA_TABLE, fib);
	if ((hdr = snl_finalize_msg(&nw)) == NULL || !snl_send_message(ss,
	    hdr) || (hdr = snl_read_reply(ss, hdr->nlmsg_seq)) == NULL)
		return (1);
	/* A completed lookup with no route has no row. */
	if (hdr->nlmsg_type == NLMSG_ERROR)
		return (snl_parse_errmsg(ss, hdr, &e) && e.error == ESRCH ?
		    0 : 1);
	if (hdr->nlmsg_type != NL_RTM_NEWROUTE || !snl_parse_nlmsg(ss, hdr,
	    &snl_rtm_route_parser, &r))
		return (1);
	ifname(c->ifs, r.rta_oif, ifn);
	fprintf(c->out, "{\"to\":");
	jstring(c, address);
	fprintf(c->out, ",\"destination\":");
	if (r.rtm_dst_len == 0)
		fprintf(c->out, "\"default\"");
	else
		jstring(c, addr_text(c->ifs, r.rta_dst, a, sizeof(a)));
	fprintf(c->out, ",\"prefixlen\":%u,\"gateway\":", r.rtm_dst_len);
	if (r.rta_gw != NULL && (r.rta_gw->sa_family == AF_INET ||
	    r.rta_gw->sa_family == AF_INET6))
		jstring(c, addr_text(c->ifs, r.rta_gw, a, sizeof(a)));
	else
		fprintf(c->out, "\"link#%u\"", r.rta_oif);
	fprintf(c->out, ",\"fib\":\"%u\",\"interface\":", fib);
	jstring(c, ifn);
	/* In the helper's VNET, cap the route MTU by the actual link. */
	if (r.rta_oif != 0 && !(r.rta_rtflags & (RTF_REJECT | RTF_BLACKHOLE))) {
		struct ifreq ifr = { 0 };
		uint32_t mtu = r.rtax_mtu;
		int s;

		s = socket(dst.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s >= 0) {
			strlcpy(ifr.ifr_name, ifn, sizeof(ifr.ifr_name));
			if (ioctl(s, SIOCGIFMTU, &ifr) == 0 && ifr.ifr_mtu > 0 &&
			    (mtu == 0 || (uint32_t)ifr.ifr_mtu < mtu))
				mtu = (uint32_t)ifr.ifr_mtu;
			close(s);
		}
		if (mtu != 0)
			fprintf(c->out, ",\"mtu\":%u", mtu);
	}
	fprintf(c->out, ",\"flags\":\"%s\",\"metric\":%u,\"weight\":%u}\n",
	    flag_letters(r.rta_rtflags | RTF_UP), r.rta_metric, r.rtax_weight);
	return (0);
}

/* Whether table fib has a route to gw: the kernel takes a gateway it
 * reaches there alone. */
static bool
reached(struct snl_state *ss, const struct sockaddr_storage *gw, uint32_t fib)
{
	struct snl_writer	 nw;
	struct nlmsghdr		*hdr;
	struct rtmsg		*rtm;

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, RTM_GETROUTE);
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = gw->ss_family;
	rtm->rtm_dst_len = gw->ss_family == AF_INET ? 32 : 128;
	snl_add_msg_attr_ip(&nw, RTA_DST, (const struct sockaddr *)gw);
	snl_add_msg_attr_u32(&nw, RTA_TABLE, fib);
	return ((hdr = snl_finalize_msg(&nw)) != NULL && snl_send_message(ss,
	    hdr) && (hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL &&
	    hdr->nlmsg_type == NL_RTM_NEWROUTE);
}

/* argv: destination gateway interface fib metric [weight source]. */
static int
route_change(struct snl_state *ss, bool del, int argc, char **argv)
{
	struct sockaddr_storage	 dst, gw, src;
	struct snl_errmsg_data	 e = { 0 };
	struct snl_writer	 nw;
	struct nlmsghdr		*hdr;
	struct rtmsg		*rtm;
	struct rtnexthop	*rtnh;
	char			 first[INET6_ADDRSTRLEN + 1], *copy, *it, *one,
				*at;
	uint32_t		 fib, metric, weight, oif, flags;
	int			 plen, gplen, af, moff, noff;
	bool			 has_gw, has_src, many;

	if (argc != (del ? 5 : 7))
		return (2);
	has_gw = strcmp(argv[1], "-") != 0;
	many = has_gw && strchr(argv[1], ',') != NULL;
	first[0] = '\0';
	if (many)
		snprintf(first, sizeof(first), "%.*s", (int)strcspn(argv[1],
		    "@,"), argv[1]);
	has_src = !del && strcmp(argv[6], "-") != 0;
	oif = strcmp(argv[2], "-") != 0 ? if_nametoindex(argv[2]) : 0;
	if (strcmp(argv[2], "-") != 0 && oif == 0) {
		fprintf(stderr, "%s: no such interface\n", argv[2]);
		return (1);
	}
	fib = (uint32_t)strtoul(argv[3], NULL, 10);
	metric = (uint32_t)strtoul(argv[4], NULL, 10);
	weight = del ? 0 : (uint32_t)strtoul(argv[5], NULL, 10);
	if (has_gw && !prefix(many ? first : argv[1], AF_UNSPEC, &gw, &gplen))
		return (2);
	/* "default" is of its gateway's family, IPv4's when it has none. */
	af = has_gw && gw.ss_family == AF_INET6 ? AF_INET6 : AF_INET;
	if (!prefix(argv[0], af, &dst, &plen) || (has_src && !prefix(argv[6],
	    AF_UNSPEC, &src, &gplen)))
		return (2);
	af = dst.ss_family;
	/* A link-local gateway is reached by the interface its zone names:
	 * the kernel wants that interface said. */
	if (has_gw && !many && oif == 0 && gw.ss_family == AF_INET6 &&
	    IN6_IS_ADDR_LINKLOCAL(&((struct sockaddr_in6 *)(void *)&gw)->
	    sin6_addr))
		oif = ((struct sockaddr_in6 *)(void *)&gw)->sin6_scope_id;
	af = dst.ss_family;
	flags = RTF_UP | RTF_STATIC | (has_gw ? RTF_GATEWAY : 0) |
	    (plen == (af == AF_INET ? 32 : 128) ? RTF_HOST : 0);

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, del ? RTM_DELROUTE : RTM_NEWROUTE);
	if (!del)
		hdr->nlmsg_flags |= NLM_F_CREATE | NLM_F_APPEND;
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = (unsigned char)af;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_type = RTN_UNICAST;
	rtm->rtm_dst_len = (unsigned char)plen;
	snl_add_msg_attr_ip(&nw, RTA_DST, (struct sockaddr *)&dst);
	if (has_src)
		snl_add_msg_attr_ip(&nw, RTA_PREFSRC, (struct sockaddr *)&src);
	snl_add_msg_attr_u32(&nw, RTA_TABLE, fib);
	if (many) {
		/* Each next hop: its share, then its gateway. */
		moff = snl_add_msg_attr_nested(&nw, RTA_MULTIPATH);
		copy = strdup(argv[1]);
		for (it = copy; copy != NULL && (one = strsep(&it, ",")) !=
		    NULL; ) {
			if ((at = strchr(one, '@')) != NULL)
				*at++ = '\0';
			if (!prefix(one, AF_UNSPEC, &gw, &gplen)) {
				fprintf(stderr, "%s: not an address\n", one);
				return (2);
			}
			noff = snl_get_msg_offset(&nw);
			rtnh = snl_reserve_msg_object(&nw, struct rtnexthop);
			rtnh->rtnh_hops = at != NULL ? (unsigned char)strtoul(
			    at, NULL, 10) : 1;
			if (gw.ss_family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(&(
			    (struct sockaddr_in6 *)(void *)&gw)->sin6_addr))
				rtnh->rtnh_ifindex = (int)((struct sockaddr_in6 *)
				    (void *)&gw)->sin6_scope_id;
			if (gw.ss_family == af)
				snl_add_msg_attr_ip(&nw, RTA_GATEWAY,
				    (struct sockaddr *)&gw);
			else
				snl_add_msg_attr_ipvia(&nw, RTA_VIA,
				    (struct sockaddr *)&gw);
			rtnh = snl_restore_msg_offset(&nw, noff,
			    struct rtnexthop);
			rtnh->rtnh_len = (unsigned short)(snl_get_msg_offset(
			    &nw) - noff);
		}
		free(copy);
		snl_end_attr_nested(&nw, moff);
	} else if (has_gw && gw.ss_family == af)
		snl_add_msg_attr_ip(&nw, RTA_GATEWAY, (struct sockaddr *)&gw);
	else if (has_gw)
		snl_add_msg_attr_ipvia(&nw, RTA_VIA, (struct sockaddr *)&gw);
	if (oif != 0)
		snl_add_msg_attr_u32(&nw, RTA_OIF, oif);
	if (!del)
		snl_add_msg_attr_u32(&nw, NL_RTA_RTFLAGS, flags);
	else if (!has_gw && !many)
		/* An interface's route: the kernel's own (an address's
		 * network, left in a table the interface moved out of) is
		 * pinned and goes only when forced. */
		snl_add_msg_attr_u32(&nw, NL_RTA_RTFLAGS, RTF_PINNED);
	if (metric != 0)
		snl_add_msg_attr_u32(&nw, NL_RTA_PRIORITY, metric);
	if (weight != 0)
		snl_add_msg_attr_u32(&nw, NL_RTA_WEIGHT, weight);
	if ((hdr = snl_finalize_msg(&nw)) == NULL || !snl_send_message(ss,
	    hdr) || !snl_read_reply_code(ss, hdr->nlmsg_seq, &e)) {
		if (e.error == 0)
			e.error = errno != 0 ? errno : EINVAL;
		/* The kernel's EINVAL for a gateway its table does not
		 * reach, said so. */
		if (!del && e.error == EINVAL && has_gw && !many && oif == 0 &&
		    gw.ss_family == af && !reached(ss, &gw, fib)) {
			fprintf(stderr, "%s: the gateway %s is not reached in "
			    "routing table %u: no route there leads to it (an "
			    "address of its network on an interface of that "
			    "table first)\n", argv[0], argv[1], fib);
			return (1);
		}
		fprintf(stderr, "%s: %s%s%s\n", argv[0], e.error == ESRCH ?
		    "there is no such route" : e.error == EEXIST ?
		    "the route is there already" : strerror(e.error),
		    e.error_str != NULL ? ": " : "", e.error_str != NULL ?
		    e.error_str : "");
		return (1);
	}
	return (0);
}

/*
 * The routes of a table, a row a line into out, and "#total n" last;
 * of family 4, 6 or 0 for both, those with filter in them, those the
 * address cover is in: each NULL for any.  For the helper, and for the
 * daemon itself, which gives out a stream of its own.
 */
int
route_list(FILE *out, int fam, uint32_t fib, const char *filter,
    const char *cover, bool snapshot)
{
	struct snl_state	ss;
	struct rl		c;
	int			rc;
	size_t			i;
	const char		*e;

	memset(&c, 0, sizeof(c));
	c.snapshot = snapshot;
	if (snapshot) {
		if (filter == NULL || cover == NULL)
			return (2);
		c.snapshot_plen = (int)strtonum(filter, 0,
		    fam == 4 ? 32 : 128, &e);
		if (e != NULL)
			return (2);
		filter = NULL;
	}
	if (!snl_init(&ss, NETLINK_ROUTE)) {
		fprintf(stderr, "netlink(4): %s\n", strerror(errno));
		return (1);
	}
	c.out = out;
	c.filter = filter;
	if (cover != NULL) {
		c.cover_text = cover;
		c.cover_af = inet_pton(AF_INET, cover, c.cover) == 1 ? AF_INET :
		    inet_pton(AF_INET6, cover, c.cover) == 1 ? AF_INET6 :
		    AF_UNSPEC;
		fam = c.cover_af == AF_INET ? 4 : 6;
	}
	rc = 0;
	if (fam == 0 || fam == 4)
		rc = routes(&c, &ss, AF_INET, fib);
	/* The other family's table is marked where it begins. */
	if (fam == 0)
		fprintf(out, "#family 6\n");
	if ((fam == 0 || fam == 6) && routes(&c, &ss, AF_INET6, fib) != 0)
		rc = 1;
	fprintf(out, "#total %ju\n", (uintmax_t)c.total);
	snl_free(&ss);
	for (i = 0; i < nitems(c.nh); i++) {
		free(c.nh[i].groups.data);
		free(c.nh[i].hops.data);
	}
	return (rc);
}

/* The route the kernel would take to address, one line into out. */
int
route_lookup(FILE *out, const char *address, uint32_t fib)
{
	struct snl_state	ss;
	struct rl		c;
	int			rc;

	if (!snl_init(&ss, NETLINK_ROUTE)) {
		fprintf(stderr, "netlink(4): %s\n", strerror(errno));
		return (1);
	}
	memset(&c, 0, sizeof(c));
	c.out = out;
	rc = route_get(&c, &ss, address, fib);
	snl_free(&ss);
	return (rc);
}

/* Whether table fib has a host route of sin's address already. */
static bool
loopback_routed(struct snl_state *ss, const struct sockaddr_in *sin,
    uint32_t fib)
{
	struct snl_parsed_route	 r = { .rtax_weight = RT_DEFAULT_WEIGHT };
	struct snl_writer	 nw;
	struct nlmsghdr		*hdr;
	struct rtmsg		*rtm;

	snl_init_writer(ss, &nw);
	hdr = snl_create_msg_request(&nw, RTM_GETROUTE);
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = AF_INET;
	rtm->rtm_dst_len = 32;
	snl_add_msg_attr_ip(&nw, RTA_DST, (const struct sockaddr *)sin);
	snl_add_msg_attr_u32(&nw, RTA_TABLE, fib);
	return ((hdr = snl_finalize_msg(&nw)) != NULL && snl_send_message(ss,
	    hdr) && (hdr = snl_read_reply(ss, hdr->nlmsg_seq)) != NULL &&
	    hdr->nlmsg_type == NL_RTM_NEWROUTE && snl_parse_nlmsg(ss, hdr,
	    &snl_rtm_route_parser, &r) && r.rtm_dst_len == 32 && r.rta_dst !=
	    NULL && r.rta_dst->sa_family == AF_INET && ((const struct
	    sockaddr_in *)(const void *)r.rta_dst)->sin_addr.s_addr ==
	    sin->sin_addr.s_addr);
}

/*
 * 127.0.0.1 by lo0 in table fib, of the network the caller is in, when
 * the table has no route of that address: rc.d/routing's _loopback
 * route ("-inet 127.0.0.1 -iface lo0"), which a table made after boot,
 * or one of a vnet whose rc does not run, lacks with
 * net.add_addr_allfibs 0.  A route of the address already there is left
 * as it is.  0 when the route is there, -1 with errno.
 */
int
route_loopback(int fib)
{
	struct sockaddr_in	 sin;
	struct snl_errmsg_data	 e = { 0 };
	struct snl_state	 ss;
	struct snl_writer	 nw;
	struct nlmsghdr		*hdr;
	struct rtmsg		*rtm;
	uint32_t		 oif;
	int			 error;

	if ((oif = if_nametoindex("lo0")) == 0)
		return (-1);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (-1);
	memset(&sin, 0, sizeof(sin));
	sin.sin_len = sizeof(sin);
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	/* Asked first, which needs no privilege: the kernel refuses an
	 * agent without PRIV_NET_ROUTE the add (EPERM) before it would say
	 * the route is there (EEXIST). */
	if (loopback_routed(&ss, &sin, (uint32_t)fib)) {
		snl_free(&ss);
		return (0);
	}
	snl_init_writer(&ss, &nw);
	hdr = snl_create_msg_request(&nw, RTM_NEWROUTE);
	hdr->nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	rtm->rtm_family = AF_INET;
	rtm->rtm_protocol = RTPROT_STATIC;
	rtm->rtm_type = RTN_UNICAST;
	rtm->rtm_dst_len = 32;
	snl_add_msg_attr_ip(&nw, RTA_DST, (struct sockaddr *)&sin);
	snl_add_msg_attr_u32(&nw, RTA_TABLE, (uint32_t)fib);
	snl_add_msg_attr_u32(&nw, RTA_OIF, oif);
	snl_add_msg_attr_u32(&nw, NL_RTA_RTFLAGS, RTF_UP | RTF_HOST |
	    RTF_STATIC);
	errno = 0;
	error = 0;
	if ((hdr = snl_finalize_msg(&nw)) == NULL || !snl_send_message(&ss,
	    hdr) || !snl_read_reply_code(&ss, hdr->nlmsg_seq, &e))
		error = e.error != 0 ? e.error : errno != 0 ? errno : EINVAL;
	snl_free(&ss);
	if (error == EEXIST)
		error = 0;
	errno = error;
	return (error == 0 ? 0 : -1);
}

/* A link-level address as it is written: aa:bb:cc:dd:ee:ff. */
static void
lladdr_text(const struct nlattr *nla, char *buf, size_t len)
{
	const unsigned char	*p;
	size_t			 n, i, o;

	buf[0] = '\0';
	if (nla == NULL || nla->nla_len <= sizeof(*nla))
		return;
	p = (const unsigned char *)(nla + 1);
	n = nla->nla_len - sizeof(*nla);
	for (i = o = 0; i < n && o + 4 < len; i++)
		o += (size_t)snprintf(buf + o, len - o, "%s%02x", i > 0 ? ":" :
		    "", p[i]);
}

static const char *
neigh_state(uint16_t state)
{

	return ((state & NUD_PERMANENT) != 0 ? "permanent" : (state &
	    NUD_REACHABLE) != 0 ? "reachable" : (state & NUD_STALE) != 0 ?
	    "stale" : (state & NUD_DELAY) != 0 ? "delay" : (state &
	    NUD_PROBE) != 0 ? "probe" : (state & NUD_INCOMPLETE) != 0 ?
	    "incomplete" : (state & NUD_FAILED) != 0 ? "failed" : "none");
}

/* One neighbour as a line: its address, link address and state. */
static void
neigh_row(struct rl *c, struct snl_state *ss, struct nlmsghdr *hdr)
{
	struct snl_parsed_neigh	 n = { 0 };
	char			 a[INET6_ADDRSTRLEN + IF_NAMESIZE + 8],
				 ll[64], ifn[IF_NAMESIZE];

	if (!snl_parse_nlmsg(ss, hdr, &snl_rtm_neigh_parser, &n) ||
	    n.nda_dst == NULL)
		return;
	ifname(c->ifs, n.nda_ifindex, ifn);
	addr_text(c->ifs, n.nda_dst, a, sizeof(a));
	lladdr_text(n.nda_lladdr, ll, sizeof(ll));
	c->total++;
	if (c->filter != NULL && strstr(a, c->filter) == NULL && strstr(ll,
	    c->filter) == NULL && strstr(ifn, c->filter) == NULL)
		return;
	fprintf(c->out, "{\"family\":\"%s\",\"address\":", n.ndm_family ==
	    AF_INET6 ? "inet6" : "inet");
	jstring(c, a);
	fprintf(c->out, ",\"lladdr\":");
	jstring(c, ll[0] != '\0' ? ll : "(incomplete)");
	fprintf(c->out, ",\"interface-name\":");
	jstring(c, ifn);
	/* One set by hand stays (sticky), as arp(8) says "permanent". */
	fprintf(c->out, ",\"state\":\"%s\"", (n.ndm_flags & NTF_STICKY) !=
	    0 ? "permanent" : neigh_state(n.ndm_state));
	if ((n.ndm_flags & NTF_ROUTER) != 0)
		fprintf(c->out, ",\"router\":true");
	if (n.ndaf_next_ts != 0)
		fprintf(c->out, ",\"next\":%u", n.ndaf_next_ts);
	fprintf(c->out, "}\n");
}

/*
 * The neighbours, ARP's and NDP's, a row a line into out and "#total
 * n" last; of family 4, 6 or 0 for both, those with filter in them.
 */
int
neigh_list(FILE *out, int fam, const char *filter)
{
	struct {
		struct nlmsghdr	hdr;
		struct ndmsg	ndm;
	}			 msg;
	struct snl_state	 ss;
	struct snl_errmsg_data	 e = { 0 };
	struct nlmsghdr		*hdr;
	struct rl		 c;
	int			 af, rc;

	if (!snl_init(&ss, NETLINK_ROUTE)) {
		fprintf(stderr, "netlink(4): %s\n", strerror(errno));
		return (1);
	}
	memset(&c, 0, sizeof(c));
	c.out = out;
	c.filter = filter;
	rc = 0;
	for (af = 0; af < 2; af++) {
		if ((af == 0 && fam == 6) || (af == 1 && fam == 4))
			continue;
		memset(&msg, 0, sizeof(msg));
		msg.hdr.nlmsg_type = RTM_GETNEIGH;
		msg.hdr.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
		msg.hdr.nlmsg_seq = snl_get_seq(&ss);
		msg.hdr.nlmsg_len = sizeof(msg);
		msg.ndm.ndm_family = af == 0 ? AF_INET : AF_INET6;
		if (!snl_send_message(&ss, &msg.hdr)) {
			rc = 1;
			continue;
		}
		while ((hdr = snl_read_reply_multi(&ss, msg.hdr.nlmsg_seq,
		    &e)) != NULL) {
			neigh_row(&c, &ss, hdr);
			snl_clear_lb(&ss);
		}
		if (e.error != 0)
			rc = 1;
	}
	fprintf(out, "#total %ju\n", (uintmax_t)c.total);
	snl_free(&ss);
	return (rc);
}

/* The helper's verbs that begin with "route"; argv[0] is the verb. */
int
route_helper(int argc, char **argv)
{
	struct snl_state	ss;
	int			rc;
	bool			snapshot;

	snapshot = strcmp(argv[0], "route-snapshot") == 0;
	if ((strcmp(argv[0], "routes") == 0 || snapshot) && argc == 5)
		return (route_list(stdout, atoi(argv[1]), (uint32_t)strtoul(
		    argv[2], NULL, 10), strcmp(argv[3], "-") != 0 ? argv[3] :
		    NULL, strcmp(argv[4], "-") != 0 ? argv[4] : NULL, snapshot));
	if (strcmp(argv[0], "route-filter") == 0 && argc == 4)
		return (route_list(stdout, atoi(argv[1]), (uint32_t)strtoul(
		    argv[2], NULL, 10), argv[3], NULL, false));
	if (strcmp(argv[0], "route-get") == 0 && argc == 3)
		return (route_lookup(stdout, argv[1], (uint32_t)strtoul(
		    argv[2], NULL, 10)));
	if (strcmp(argv[0], "route-addrs") == 0 && argc == 1)
		return (addr_lines(stdout));
	if (strcmp(argv[0], "route-socket") == 0 && argc == 1)
		return (route_socket());
	if (strcmp(argv[0], "route-neighs") == 0 && argc == 3)
		return (neigh_list(stdout, atoi(argv[1]), strcmp(argv[2], "-") !=
		    0 ? argv[2] : NULL));
	if (strcmp(argv[0], "route-add") != 0 && strcmp(argv[0], "route-del") !=
	    0)
		return (2);
	if (!snl_init(&ss, NETLINK_ROUTE)) {
		fprintf(stderr, "netlink(4): %s\n", strerror(errno));
		return (1);
	}
	rc = route_change(&ss, argv[0][6] == 'd', argc - 1, argv + 1);
	snl_free(&ss);
	return (rc);
}

/*
 * The daemon's side: a socket of its own for the host's network, and
 * one for each jail with a network of its own (vnet), all read in a
 * thread of their own; told by the kernel of every route, interface,
 * address and neighbour that comes, goes or changes.  Each is an event
 * (gula/events.c), which is what a program run now and then cannot
 * give: nothing is missed between two looks.  A storm of routes, a BGP
 * session coming up, is counted and said as one event a second and not
 * as each of its routes.
 *
 * A jail's socket is made inside it, by the helper (which is in the
 * jail's network once attached to it), and handed over: the daemon
 * reads it as it reads its own.  It holds the jail, which cannot go
 * away while it is open: the kernel says when the jail is removed
 * (EVFILT_JAIL), and it is closed at once.  New jails are told of the
 * same way.
 */
#define	WATCH_ROUTES_A_SECOND	40

/* A network watched: the host's, or a jail's. */
struct watched {
	LIST_ENTRY(watched)	 list;
	struct snl_state	 ss;
	int			 jid;		/* 0 the host's */
	char			 name[MAXHOSTNAMELEN];	/* the jail's */
	struct ifnames		 ifs;
	time_t			 second;	/* the storm of routes counted */
	unsigned		 seen, left;
	time_t			 nsecond;	/* and of neighbours */
	unsigned		 nseen;
};

static const int	watch_groups[] = { RTNLGRP_LINK, RTNLGRP_NEIGH,
			    RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR,
			    RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE };

static LIST_HEAD(, watched)	watching = LIST_HEAD_INITIALIZER(watching);

/* An event of the network watched: the host's, or the jail's. */
static void
told(const struct watched *wd, const char *kind, const char *json)
{

	if (wd->jid == 0)
		event_add(kind, "%s", json);
	else
		event_add_jail(wd->name, kind, "%s", json);
}

/* The interface in a jail's names, as it comes or goes. */
static void
ifs_set(struct ifnames *ifs, uint32_t index, const char *name, bool gone)
{
	struct ifn	*v;
	size_t		 i;

	for (i = 0; i < ifs->n; i++)
		if (ifs->v[i].index == index)
			break;
	if (gone) {
		if (i < ifs->n)
			ifs->v[i] = ifs->v[--ifs->n];
		return;
	}
	if (i == ifs->n) {
		if ((v = reallocarray(ifs->v, ifs->n + 1, sizeof(*v))) == NULL)
			return;
		ifs->v = v;
		ifs->n++;
	}
	ifs->v[i].index = index;
	strlcpy(ifs->v[i].name, name, sizeof(ifs->v[i].name));
}

static void
watch_route(struct watched *wd, struct nlmsghdr *hdr, bool gone)
{
	struct rl	 rc;
	char		*json, left[32];
	size_t		 len;
	time_t		 now;

	now = time(NULL);
	/* When it changed, for last-updated: the host's routes, every one,
	 * the storm too. */
	if (wd->jid == 0) {
		struct snl_parsed_route p = { 0 };
		char prefix[INET6_ADDRSTRLEN + 8];

		if (snl_parse_nlmsg(&wd->ss, hdr, &snl_rtm_route_parser, &p)) {
			rt_prefix(prefix, sizeof(prefix), p.rta_dst,
			    p.rtm_family, p.rtm_dst_len);
			rt_touched(p.rta_table, prefix, now, gone);
		}
	}
	if (now != wd->second) {
		if (wd->left > 0) {
			snprintf(left, sizeof(left), "{\"changed\":%u}",
			    wd->left);
			told(wd, "routes", left);
		}
		wd->second = now;
		wd->seen = wd->left = 0;
	}
	if (++wd->seen > WATCH_ROUTES_A_SECOND) {
		wd->left++;
		return;
	}
	json = NULL;
	memset(&rc, 0, sizeof(rc));
	rc.ifs = wd->jid != 0 ? &wd->ifs : NULL;
	if ((rc.out = open_memstream(&json, &len)) == NULL)
		return;
	route_rows(&rc, &wd->ss, hdr);
	fclose(rc.out);
	if (json != NULL && len > 1) {
		json[strcspn(json, "\n")] = '\0';
		told(wd, gone ? "route-del" : "route-add", json);
	}
	free(json);
}

static void
watch_link(struct watched *wd, struct nlmsghdr *hdr, bool gone)
{
	struct rl		 wc, *c;
	struct snl_parsed_link	l = { 0 };
	char			*json;
	size_t			 len;

	if (!snl_parse_nlmsg(&wd->ss, hdr, &snl_rtm_link_parser, &l) ||
	    l.ifla_ifname == NULL)
		return;
	if (wd->jid != 0)
		ifs_set(&wd->ifs, (uint32_t)l.ifi_index, l.ifla_ifname, gone);
	json = NULL;
	memset(&wc, 0, sizeof(wc));
	if ((wc.out = open_memstream(&json, &len)) == NULL)
		return;
	c = &wc;
	fprintf(c->out, "{\"interface\":");
	jstring(c, l.ifla_ifname);
	fprintf(c->out, ",\"up\":%s,\"carrier\":%s,\"mtu\":%u}",
	    (l.ifi_flags & IFF_UP) != 0 ? "true" : "false",
	    l.ifla_operstate == IF_OPER_UP || l.ifla_carrier != 0 ? "true" :
	    "false", l.ifla_mtu);
	fclose(c->out);
	if (json != NULL)
		told(wd, gone ? "link-del" : "link", json);
	free(json);
	/* A watched link of an SD-WAN edge: up, its link not down. */
	probe_link(wd->jid != 0 ? wd->name : "", l.ifla_ifname, !gone &&
	    (l.ifi_flags & IFF_UP) != 0 && l.ifla_operstate != IF_OPER_DOWN);
}

static void
watch_addr(struct watched *wd, struct nlmsghdr *hdr, bool gone)
{
	struct rl		 wc, *c;
	struct snl_parsed_addr	 a = { 0 };
	const struct sockaddr	*sa;
	char			 text[INET6_ADDRSTRLEN + IF_NAMESIZE + 8],
				 ifn[IF_NAMESIZE], *json;
	size_t			 len;

	if (!snl_parse_nlmsg(&wd->ss, hdr, &snl_rtm_addr_parser, &a))
		return;
	sa = a.ifa_local != NULL ? a.ifa_local : a.ifa_address;
	if (sa == NULL)
		return;
	json = NULL;
	memset(&wc, 0, sizeof(wc));
	wc.ifs = wd->jid != 0 ? &wd->ifs : NULL;
	if ((wc.out = open_memstream(&json, &len)) == NULL)
		return;
	c = &wc;
	fprintf(c->out, "{\"interface\":");
	jstring(c, ifname(c->ifs, a.ifa_index, ifn));
	fprintf(c->out, ",\"address\":");
	jstring(c, addr_text(c->ifs, sa, text, sizeof(text)));
	fprintf(c->out, ",\"prefixlen\":%u}", a.ifa_prefixlen);
	fclose(c->out);
	if (json != NULL)
		told(wd, gone ? "address-del" : "address-add", json);
	free(json);
}

/*
 * A neighbour that came, changed or went: an event, but not for each of
 * a storm (a neighbour going stale and fresh again, many at once).
 */
static void
watch_neigh(struct watched *wd, struct nlmsghdr *hdr, bool gone)
{
	struct rl	 wc;
	char		*json;
	size_t		 len;
	time_t		 now;

	now = time(NULL);
	if (now != wd->nsecond) {
		wd->nsecond = now;
		wd->nseen = 0;
	}
	if (++wd->nseen > WATCH_ROUTES_A_SECOND)
		return;
	json = NULL;
	memset(&wc, 0, sizeof(wc));
	wc.ifs = wd->jid != 0 ? &wd->ifs : NULL;
	if ((wc.out = open_memstream(&json, &len)) == NULL)
		return;
	neigh_row(&wc, &wd->ss, hdr);
	fclose(wc.out);
	if (json != NULL && len > 1) {
		json[strcspn(json, "\n")] = '\0';
		told(wd, gone ? "neigh-del" : "neigh", json);
	}
	free(json);
}

/* What came on a socket watched, every message of it; false: it ended. */
static bool
watch_read(struct watched *wd)
{
	struct nlmsghdr	*hdr;

	while ((hdr = snl_read_message(&wd->ss)) != NULL) {
		switch (hdr->nlmsg_type) {
		case NL_RTM_NEWROUTE:
		case NL_RTM_DELROUTE:
			watch_route(wd, hdr, hdr->nlmsg_type ==
			    NL_RTM_DELROUTE);
			break;
		case NL_RTM_NEWLINK:
		case NL_RTM_DELLINK:
			watch_link(wd, hdr, hdr->nlmsg_type == NL_RTM_DELLINK);
			break;
		case NL_RTM_NEWNEIGH:
		case NL_RTM_DELNEIGH:
			watch_neigh(wd, hdr, hdr->nlmsg_type ==
			    NL_RTM_DELNEIGH);
			break;
		case NL_RTM_NEWADDR:
		case NL_RTM_DELADDR:
			watch_addr(wd, hdr, hdr->nlmsg_type == NL_RTM_DELADDR);
			ipsec_watch_wake();
			break;
		}
		snl_clear_lb(&wd->ss);
	}
	return (errno == EAGAIN || errno == EINTR);
}

static void
watched_free(struct watched *wd)
{

	LIST_REMOVE(wd, list);
	snl_free(&wd->ss);
	free(wd->ifs.v);
	free(wd);
}

/*
 * The helper's verb route-socket: a socket in the network the helper
 * is in, a jail's once it is attached to it, told of what is watched,
 * and handed over on its standard output, which is a socket.
 */
int
route_socket(void)
{
	struct msghdr	 msg;
	struct cmsghdr	*cm;
	struct iovec	 iov;
	union {
		struct cmsghdr	hdr;
		char		buf[CMSG_SPACE(sizeof(int))];
	}		 cbuf;
	size_t		 i;
	int		 fd;
	char		 one = '1';

	if ((fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)) == -1) {
		fprintf(stderr, "netlink(4): %s\n", strerror(errno));
		return (1);
	}
	for (i = 0; i < nitems(watch_groups); i++)
		if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
		    &watch_groups[i], sizeof(watch_groups[i])) == -1) {
			fprintf(stderr, "netlink(4) group %d: %s\n",
			    watch_groups[i], strerror(errno));
			return (1);
		}
	memset(&msg, 0, sizeof(msg));
	memset(&cbuf, 0, sizeof(cbuf));
	iov.iov_base = &one;
	iov.iov_len = 1;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = cbuf.buf;
	msg.msg_controllen = sizeof(cbuf.buf);
	cm = CMSG_FIRSTHDR(&msg);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(int));
	if (sendmsg(STDOUT_FILENO, &msg, 0) == -1) {
		fprintf(stderr, "sendmsg: %s\n", strerror(errno));
		return (1);
	}
	return (0);
}

/* The interfaces a jail's network has now, by its own socket. */
static void
ifs_read(struct watched *wd)
{
	struct {
		struct nlmsghdr	hdr;
		struct ifinfomsg ifi;
	}			 msg;
	struct snl_errmsg_data	 e = { 0 };
	struct snl_parsed_link_simple l;
	struct nlmsghdr		*hdr;
	struct snl_state	 ss;

	/* Asked on a socket of the same network: the watched one's
	 * replies would be among its events. */
	memset(&msg, 0, sizeof(msg));
	msg.hdr.nlmsg_type = RTM_GETLINK;
	msg.hdr.nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
	msg.hdr.nlmsg_len = sizeof(msg);
	ss = wd->ss;
	msg.hdr.nlmsg_seq = snl_get_seq(&ss);
	if (!snl_send_message(&ss, &msg.hdr))
		return;
	while ((hdr = snl_read_reply_multi(&ss, msg.hdr.nlmsg_seq, &e)) !=
	    NULL) {
		memset(&l, 0, sizeof(l));
		if (snl_parse_nlmsg(&ss, hdr, &snl_rtm_link_parser_simple, &l) &&
		    l.ifla_ifname != NULL)
			ifs_set(&wd->ifs, l.ifi_index, l.ifla_ifname, false);
		snl_clear_lb(&ss);
	}
	wd->ss.seq = ss.seq;
}

/*
 * Watch a jail's network, when it has one of its own and is not
 * watched yet: its socket from the helper, inside it.
 */
static void
watch_jail(int kq, int jid)
{
	struct watched	*wd;
	struct kevent	 ev[2];
	char		 name[MAXHOSTNAMELEN], vnet[16];
	int		 fd, fl;

	LIST_FOREACH(wd, &watching, list)
		if (wd->jid == jid)
			return;
	if (jid <= 0)
		return;
	if (jail_jid_name(jid, name, sizeof(name), vnet, sizeof(vnet)) != 0 ||
	    strcmp(vnet, "new") != 0)
		return;
	if ((fd = helper_netlink(jid)) == -1)
		return;
	if ((wd = calloc(1, sizeof(*wd))) == NULL || !snl_init(&wd->ss,
	    NETLINK_ROUTE)) {
		free(wd);
		close(fd);
		return;
	}
	/* The helper's socket in the place of snl's own. */
	close(wd->ss.fd);
	wd->ss.fd = fd;
	wd->jid = jid;
	strlcpy(wd->name, name, sizeof(wd->name));
	ifs_read(wd);
	if ((fl = fcntl(fd, F_GETFL)) != -1)
		(void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
	EV_SET(&ev[0], fd, EVFILT_READ, EV_ADD, 0, 0, wd);
	EV_SET(&ev[1], jid, EVFILT_JAIL, EV_ADD, NOTE_JAIL_REMOVE, 0, wd);
	if (kevent(kq, ev, 2, NULL, 0, NULL) == -1) {
		snl_free(&wd->ss);
		free(wd->ifs.v);
		free(wd);
		return;
	}
	LIST_INSERT_HEAD(&watching, wd, list);
	logmsg(LOG_INFO, "watching the network of jail %s", name);
}

/* Every jail there is now, watched if it has a network of its own. */
static void
watch_jails(int kq)
{
	int	jid;

	jid = 0;
	while ((jid = jail_next(jid)) > 0)
		watch_jail(kq, jid);
}

static void *
watcher(void *arg __unused)
{
	struct watched	*host, *wd;
	struct kevent	 ev;
	size_t		 i;
	int		 kq, fl;

	if ((host = calloc(1, sizeof(*host))) == NULL || !snl_init(&host->ss,
	    NETLINK_ROUTE) || (kq = kqueue()) == -1) {
		logmsg(LOG_NOTICE, "no events of the network: netlink(4): %s",
		    strerror(errno));
		return (NULL);
	}
	for (i = 0; i < nitems(watch_groups); i++)
		if (setsockopt(host->ss.fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
		    &watch_groups[i], sizeof(watch_groups[i])) == -1)
			logmsg(LOG_NOTICE, "netlink(4) group %d: %s",
			    watch_groups[i], strerror(errno));
	if ((fl = fcntl(host->ss.fd, F_GETFL)) != -1)
		(void)fcntl(host->ss.fd, F_SETFL, fl | O_NONBLOCK);
	LIST_INSERT_HEAD(&watching, host, list);
	EV_SET(&ev, host->ss.fd, EVFILT_READ, EV_ADD, 0, 0, host);
	(void)kevent(kq, &ev, 1, NULL, 0, NULL);
	/* The jails: only when the helper is this program, which can
	 * hand a socket over. */
	if (opts.helper_self) {
		EV_SET(&ev, 0, EVFILT_JAIL, EV_ADD, NOTE_JAIL_CHILD, 0, NULL);
		if (kevent(kq, &ev, 1, NULL, 0, NULL) == -1)
			logmsg(LOG_NOTICE, "no events of the jails' networks: "
			    "EVFILT_JAIL: %s", strerror(errno));
		watch_jails(kq);
	}
	for (;;) {
		if (kevent(kq, NULL, 0, &ev, 1, NULL) == -1) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (ev.filter == EVFILT_JAIL && ev.udata == NULL) {
			/* A jail made; which one, unless several were. */
			if ((ev.fflags & NOTE_JAIL_CHILD) == 0)
				continue;
			if (ev.data != 0 && (ev.fflags & NOTE_JAIL_MULTI) == 0)
				watch_jail(kq, (int)ev.data);
			else
				watch_jails(kq);
			continue;
		}
		wd = ev.udata;
		if (ev.filter == EVFILT_JAIL) {
			/* Gone: closed now, or it could not go. */
			logmsg(LOG_INFO, "the network of jail %s is not "
			    "watched: it is removed", wd->name);
			watched_free(wd);
			continue;
		}
		if (watch_read(wd))
			continue;
		if (wd == host) {
			logmsg(LOG_NOTICE, "the events of the network ended: "
			    "netlink(4): %s", strerror(errno));
			break;
		}
		watched_free(wd);
	}
	close(kq);
	return (NULL);
}

void
route_watch_start(void)
{
	pthread_t	tid;
	int		error;

	if ((error = pthread_create(&tid, NULL, watcher, NULL)) != 0) {
		logmsg(LOG_WARNING, "no events of the network: "
		    "pthread_create: %s", strerror(error));
		return;
	}
	(void)pthread_detach(tid);
}

/*
 * How many routes of family af FIB fib has, as netlink(4) dumps them (as
 * netstat -rn -F does): RFC 9375's total-active-routes.  0, or an
 * error (no such FIB).
 */
int
rt_count(int fib, int af, uint32_t *np)
{
	struct snl_errmsg_data	 e = { 0 };
	struct snl_state	 ss;
	struct nlmsghdr		*hdr;
	const struct rtmsg	*rtm;
	uint32_t		 n, seq;
	int			 error;

	*np = n = 0;
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : EIO);
	if ((error = rt_dump_start(&ss, (uint32_t)fib, af, &seq)) != 0) {
		snl_free(&ss);
		return (error);
	}
	while ((hdr = snl_read_reply_multi(&ss, seq, &e)) != NULL) {
		rtm = (const struct rtmsg *)(const void *)(hdr + 1);
		if (hdr->nlmsg_type == RTM_NEWROUTE && hdr->nlmsg_len >=
		    NLMSG_LENGTH(sizeof(*rtm)) && rtm->rtm_family == af)
			n++;
		snl_clear_lb(&ss);
	}
	snl_free(&ss);
	if (e.error != 0)
		return (e.error);
	*np = n;
	return (0);
}

/*
 * A display parser may ignore a malformed tail or replace a repeated
 * attribute. For a destroy guard require one explicit FIB and exactly
 * one output interface or one complete array of inline next hops.
 * An unresolved nexthop ID alone is insufficient. Ignore nonpath data.
 */
static int
rt_path_attrs(struct snl_state *ss, char *p, size_t left, uint32_t fib,
    uint32_t index, const struct rtmsg *rtm)
{
	struct nlattr		*a;
	struct rtnexthop	*nh;
	char			*data;
	size_t			 len, step;
	uint32_t		 value;
	int			 error;
	bool			 dst, table, path;

	dst = table = path = false;
	while (left != 0) {
		a = (struct nlattr *)(void *)p;
		if (left < sizeof(*a) || a->nla_len < sizeof(*a) ||
		    (step = NLA_ALIGN((size_t)a->nla_len)) > left)
			return (EPROTO);
		p += step;
		left -= step;
		switch (NLA_TYPE(a)) {
		case NL_RTA_DST:
			if (rtm == NULL || dst || (size_t)NLA_DATA_LEN(a) !=
			    (rtm->rtm_family == AF_INET ? sizeof(struct in_addr) :
			    sizeof(struct in6_addr)))
				return (EPROTO);
			dst = true;
			break;
		case NL_RTA_TABLE:
			if (rtm == NULL || table || a->nla_type != NL_RTA_TABLE ||
			    !snl_attr_get_uint32(ss, a, NULL, &value) ||
			    value != fib)
				return (EPROTO);
			table = true;
			break;
		case NL_RTA_OIF:
			if (rtm == NULL || path || a->nla_type != NL_RTA_OIF ||
			    !snl_attr_get_uint32(ss, a, NULL, &value) ||
			    value == 0 || value > INT_MAX)
				return (EPROTO);
			if (value == index)
				return (EBUSY);
			path = true;
			break;
		case NL_RTA_MULTIPATH:
			if (rtm == NULL || path || NLA_DATA_LEN(a) == 0 ||
			    (a->nla_type & NLA_F_NET_BYTEORDER) != 0)
				return (EPROTO);
			path = true;
			data = NLA_DATA(a);
			len = NLA_DATA_LEN(a);
			while (len != 0) {
				nh = (struct rtnexthop *)(void *)data;
				if (len < sizeof(*nh) ||
				    nh->rtnh_len < sizeof(*nh) ||
				    (step = RTNH_ALIGN((size_t)nh->rtnh_len)) >
				    len || nh->rtnh_ifindex <= 0 ||
				    (nh->rtnh_flags & RTNH_F_UNRESOLVED) != 0)
					return (EPROTO);
				if ((uint32_t)nh->rtnh_ifindex == index)
					return (EBUSY);
				error = rt_path_attrs(ss, data + sizeof(*nh),
				    nh->rtnh_len - sizeof(*nh), fib, index, NULL);
				if (error != 0)
					return (error);
				data += step;
				len -= step;
			}
			break;
		}
	}
	if (rtm != NULL && (!table || !path || (!dst && rtm->rtm_dst_len != 0)))
		return (EPROTO);
	return (0);
}

static int
rt_check_oif(struct snl_state *ss, struct nlmsghdr *hdr, int af, uint32_t fib,
    uint32_t index)
{
	const struct rtmsg *rtm;

	if (hdr->nlmsg_type != RTM_NEWROUTE ||
	    (hdr->nlmsg_flags & (NLM_F_MULTI | NLM_F_DUMP_INTR)) != NLM_F_MULTI ||
	    hdr->nlmsg_len < NLMSG_LENGTH(sizeof(*rtm)))
		return (EPROTO);
	rtm = NLMSG_DATA(hdr);
	if (rtm->rtm_family != af || rtm->rtm_src_len != 0 ||
	    rtm->rtm_dst_len > (af == AF_INET ? 32 : 128) ||
	    (rtm->rtm_flags & RTNH_F_UNRESOLVED) != 0 ||
	    (rtm->rtm_table != 0 && rtm->rtm_table != fib) ||
	    rtm->rtm_type == RTN_UNSPEC || rtm->rtm_type > RTN_MAX)
		return (EPROTO);
	return (rt_path_attrs(ss, (char *)NLMSG_DATA(hdr) + sizeof(*rtm),
	    NLMSG_PAYLOAD(hdr, sizeof(*rtm)), fib, index, rtm));
}

/*
 * A partial read, truncation, overrun, unrelated reply, interrupted dump
 * or even an ACK without an explicit successful DONE cannot authorize a
 * destroy. Use snl's buffer but check recvmsg flags and all message sizes.
 */
static int
rt_check_dump(struct snl_state *ss, int fib, int af, uint32_t index,
    uint64_t deadline)
{
	struct sockaddr_nl	 peer;
	struct nlmsghdr		*hdr;
	struct pollfd		 pfd = { .fd = ss->fd, .events = POLLIN };
	struct iovec		 iov = { .iov_base = ss->buf,
				     .iov_len = ss->bufsize };
	struct msghdr		 msg;
	uint64_t		 now;
	ssize_t			 n;
	size_t			 off, step;
	uint32_t		 seq;
	int			 error, status;

	if ((error = rt_dump_start(ss, (uint32_t)fib, af, &seq)) != 0)
		return (error);
	for (;;) {
		now = now_us();
		if (now >= deadline)
			return (ETIMEDOUT);
		error = poll(&pfd, 1, (int)((deadline - now + 999) / 1000));
		if (error < 0)
			return (errno != 0 ? errno : EIO);
		if (error == 0 || pfd.revents != POLLIN)
			return (error == 0 ? ETIMEDOUT : EIO);
		memset(&peer, 0, sizeof(peer));
		memset(&msg, 0, sizeof(msg));
		msg.msg_name = &peer;
		msg.msg_namelen = sizeof(peer);
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		n = recvmsg(ss->fd, &msg, MSG_DONTWAIT);
		if (n < 0)
			return (errno != 0 ? errno : EIO);
		if (n == 0 || (size_t)n > ss->bufsize ||
		    (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0 ||
		    msg.msg_namelen != sizeof(peer) ||
		    peer.nl_family != AF_NETLINK || peer.nl_pid != 0)
			return (EPROTO);
		for (off = 0; off < (size_t)n; off += step) {
			hdr = (struct nlmsghdr *)(void *)(ss->buf + off);
			if (!NLMSG_OK(hdr, (size_t)n - off) ||
			    (step = NLMSG_ALIGN((size_t)hdr->nlmsg_len)) >
			    (size_t)n - off || hdr->nlmsg_seq != seq ||
			    (hdr->nlmsg_flags & NLM_F_DUMP_INTR) != 0)
				return (EPROTO);
			if (hdr->nlmsg_type == NLMSG_DONE) {
				if (off + step != (size_t)n || hdr->nlmsg_len !=
				    NLMSG_LENGTH(sizeof(status)))
					return (EPROTO);
				memcpy(&status, NLMSG_DATA(hdr), sizeof(status));
				return (status == 0 ? 0 : EIO);
			}
			error = rt_check_oif(ss, hdr, af, (uint32_t)fib, index);
			if (error != 0)
				return (error);
		}
	}
}

/* A point-in-time refusal check only. NLM_F_ATOMIC is ignored on FreeBSD. */
int
rt_if_unused(uint32_t index)
{
	struct snl_state	 ss;
	uint64_t		 deadline;
	size_t			 len;
	int			 fib, count, after, error;

	len = sizeof(count);
	if (index == 0 ||
	    sysctlbyname("net.fibs", &count, &len, NULL, 0) != 0 ||
	    len != sizeof(count) || count < 1 || count > 65536)
		return (EINVAL);
	if (!snl_init(&ss, NETLINK_ROUTE))
		return (errno != 0 ? errno : EIO);
	deadline = now_us() + JAIL_READ_SEC * 1000000ULL;
	error = 0;
	for (fib = 0; fib < count && error == 0; fib++) {
		error = rt_check_dump(&ss, fib, AF_INET, index, deadline);
		if (error == 0)
			error = rt_check_dump(&ss, fib, AF_INET6, index, deadline);
	}
	snl_free(&ss);
	len = sizeof(after);
	if (error == 0 &&
	    (sysctlbyname("net.fibs", &after, &len, NULL, 0) != 0 ||
	    len != sizeof(after) || count != after || now_us() >= deadline))
		error = EAGAIN;
	return (error);
}
