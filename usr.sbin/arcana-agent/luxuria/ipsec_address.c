/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* Address an already bound if_ipsec and verify its kernel-owned routes. */
#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <arpa/inet.h>

#include <openssl/evp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ucl.h>

#include "agent.h"
#include "ipsec_address.h"

#define	ADDR_V4		0x01
#define	ADDR_LL		0x02
#define	ADDR_V6		0x04
#define	ADDR_ALL	(ADDR_V4 | ADDR_LL | ADDR_V6)

#define	ND6_DISABLED	(ND6_IFF_IFDISABLED | ND6_IFF_AUTO_LINKLOCAL)
#define	ND6_ALLOWED	(ND6_DISABLED | ND6_IFF_PERFORMNUD | ND6_IFF_STABLEADDR)
#define	IPSEC_DAD_US	3000000
#define	IPSEC_POLL_US	100000

struct addresses {
	struct in_addr	 v4, peer4;
	struct in6_addr	 v6, peer6, ll;
	char		 v4_text[INET_ADDRSTRLEN], peer4_text[INET_ADDRSTRLEN];
	char		 v6_text[INET6_ADDRSTRLEN], ll_text[INET6_ADDRSTRLEN];
};

struct address_state {
	unsigned	 addresses;
	unsigned	 nd6;
	bool		 up;
	bool		 tentative;
	bool		 duplicated;
};

enum address_op {
	AUTO_OFF, ENABLE_V6, ADD_V4, ADD_LL, ADD_V6,
	DEL_V6, DEL_LL, DEL_V4, DOWN, DISABLE_V6, AUTO_ON
};

static const enum address_op add_ops[] = {
	AUTO_OFF, ENABLE_V6, ADD_V4, ADD_LL, ADD_V6
};
static const enum address_op del_ops[] = {
	DEL_V6, DEL_LL, DEL_V4, DOWN, DISABLE_V6, AUTO_ON
};

/* One fixed byte sequence per FIB. The two loopback names and link
 * indices are in family order, independent of the kernel's dump order. */
struct fib_routes {
	uint8_t	 seen;
	char	 loop[2][IFNAMSIZ];
	uint8_t	 gateway[2][4];		/* network byte order */
};

struct ipsec_address_change {
	struct ipsec_address_link	 link;
	struct addresses		 addrs;
	struct address_state		 before, current, next;
	enum address_op			 last;
	unsigned			 nfibs;
	struct fib_routes		*before_routes, *after_routes, *sample_routes;
	unsigned			 phase, pinned_addresses;
	bool				 attempted;
	bool				 remove;
	bool				 verified;
};

static bool
cidr(const char *s, int af, const char *suffix, void *address)
{
	char		 buf[INET6_ADDRSTRLEN];
	size_t		 n;

	if (s == NULL)
		return (false);
	n = strcspn(s, "/");
	if (n >= sizeof(buf) || strcmp(s + n, suffix) != 0)
		return (false);
	memcpy(buf, s, n);
	buf[n] = '\0';
	return (inet_pton(af, buf, address) == 1);
}

static const char *
parse_addrs(const char *v4, const char *v6, const char *ll,
    struct addresses *a)
{
	uint32_t		 ip;
	static const struct in6_addr zero;

	if (!cidr(v4, AF_INET, "/31", &a->v4))
		return ("expected an IPv4 unicast /31 address");
	ip = ntohl(a->v4.s_addr);
	if ((ip >> 24) == 0 || (ip >> 24) == 127 || (ip >> 24) >= 224 ||
	    (ip >> 16) == 0xa9fe)
		return ("expected an IPv4 unicast /31 address");
	a->peer4.s_addr = htonl(ip ^ 1);
	if (!cidr(v6, AF_INET6, "/127", &a->v6) ||
	    ((a->v6.s6_addr[0] & 0xe0) != 0x20 &&
	    (a->v6.s6_addr[0] & 0xfe) != 0xfc))
		return ("expected an IPv6 unicast /127 address");
	a->peer6 = a->v6;
	a->peer6.s6_addr[15] ^= 1;
	if (!cidr(ll, AF_INET6, "/64", &a->ll) ||
	    a->ll.s6_addr[0] != 0xfe || a->ll.s6_addr[1] != 0x80 ||
	    memcmp(a->ll.s6_addr + 2, zero.s6_addr, 6) != 0 ||
	    memcmp(a->ll.s6_addr + 8, zero.s6_addr, 8) == 0)
		return ("expected an unscoped IPv6 link-local /64 host address");

	(void)inet_ntop(AF_INET, &a->v4, a->v4_text, sizeof(a->v4_text));
	(void)inet_ntop(AF_INET, &a->peer4, a->peer4_text,
	    sizeof(a->peer4_text));
	(void)inet_ntop(AF_INET6, &a->v6, a->v6_text, sizeof(a->v6_text));
	(void)inet_ntop(AF_INET6, &a->ll, a->ll_text, sizeof(a->ll_text));
	return (NULL);
}

const char *
ipsec_address_check(const char *v4, const char *v6, const char *ll)
{
	struct addresses	 a;

	return (parse_addrs(v4, v6, ll, &a));
}

const char *
ipsec_address_tuple(struct work *w, const char *const names[],
    const char **tuple)
{
	struct addresses	 a;
	const char		*e;

	if ((e = parse_addrs(names[0], names[1], names[2], &a)) != NULL)
		return (e);
	*tuple = wfmt(w, "%s/31 %s/127 %s/64", a.v4_text, a.v6_text, a.ll_text);
	return (w->oom ? "cannot allocate IPsec address intent" : NULL);
}

static bool
same_vnet(struct work *w)
{
	struct jinfo	 ji;

	return (w->jail == NULL || (jail_named(w, w->jail, &ji) >= 0 &&
	    ji.vnet && ji.jid == w->jid && strcmp(ji.path, w->jroot) == 0));
}

static bool
read_private(struct work *w, char *const argv[], struct execres *res)
{

	exec_set_limit(JAIL_READ_SEC);
	return (!w->oom && run_read_private(w, argv, res) == 0 &&
	    !res->truncated && res->out != NULL &&
	    strlen(res->out) == res->outlen && same_vnet(w));
}

static bool
link_ioctl(struct work *w, const struct ipsec_address_link *link)
{
	struct execres	 res;
	const char	*expected;
	const char	*words[] = { link->interface, "-" };

	expected = wfmt(w, "%u %u %u %u %u", link->index, link->reqid, link->mtu,
	    link->fib, link->tunnelfib);
	return (read_private(w, helper_argv(w, "ipsec-current", nitems(words),
	    words), &res) && strcmp(res.out, expected) == 0);
}

static bool
same_ip(int af, const char *text, const char *other)
{
	struct in6_addr	 addr, want;
	size_t		 len;

	len = af == AF_INET ? sizeof(struct in_addr) : sizeof(addr);
	return (inet_pton(af, text, &addr) == 1 &&
	    inet_pton(af, other, &want) == 1 && memcmp(&addr, &want, len) == 0);
}

static bool
read_v4(const struct addresses *a, const char *line, int *bit)
{
	struct in_addr	 addr, peer;
	char		 text[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN], extra;
	unsigned	 mask;

	if (sscanf(line, "inet %15s --> %15s netmask %x %c", text, dst, &mask,
	    &extra) != 3 || mask != 0xfffffffe ||
	    inet_pton(AF_INET, text, &addr) != 1 ||
	    inet_pton(AF_INET, dst, &peer) != 1 ||
	    addr.s_addr != a->v4.s_addr || peer.s_addr != a->peer4.s_addr)
		return (false);
	*bit = ADDR_V4;
	return (true);
}

static bool
read_v6(const struct ipsec_address_change *r, char *line,
    struct address_state *s, int *bit)
{
	struct in6_addr	 addr;
	char		*word, *zone, *rest;
	const char	*error;
	unsigned	 plen, scope;
	int		 flag;

	rest = line + 6;
	word = strsep(&rest, " \t");
	zone = strchr(word, '%');
	if (zone != NULL)
		*zone++ = '\0';
	if (inet_pton(AF_INET6, word, &addr) != 1 || rest == NULL)
		return (false);
	if (zone != NULL && strcmp(zone, r->link.interface) == 0 &&
	    IN6_ARE_ADDR_EQUAL(&addr, &r->addrs.ll))
		*bit = ADDR_LL;
	else if (zone == NULL && IN6_ARE_ADDR_EQUAL(&addr, &r->addrs.v6))
		*bit = ADDR_V6;
	else
		return (false);
	word = strsep(&rest, " \t");
	if (strcmp(word, "prefixlen") != 0 || rest == NULL)
		return (false);
	word = strsep(&rest, " \t");
	plen = (unsigned)strtonum(word, 0, 128, &error);
	if (error != NULL || plen != (*bit == ADDR_LL ? 64 : 127))
		return (false);
	scope = 0;
	while ((word = strsep(&rest, " \t")) != NULL) {
		if (*word == '\0')
			continue;
		if (strcmp(word, "scopeid") == 0) {
			if (*bit != ADDR_LL || scope != 0 || rest == NULL)
				return (false);
			word = strsep(&rest, " \t");
			if (sscanf(word, "%x%n", &scope, &flag) != 1 ||
			    word[flag] != '\0' || scope != r->link.index)
				return (false);
		} else if (strcmp(word, "tentative") == 0)
			s->tentative = true;
		else if (strcmp(word, "duplicated") == 0)
			s->duplicated = true;
		else
			return (false);
	}
	return (*bit == ADDR_V6 || scope == r->link.index);
}

static bool
address_elsewhere(const struct ipsec_address_change *r, int af,
    const char *addr)
{
	struct in_addr	 a4;
	struct in6_addr	 a6;

	if (af == AF_INET) {
		return (inet_pton(af, addr, &a4) == 1 &&
		    (a4.s_addr == r->addrs.v4.s_addr ||
		    a4.s_addr == r->addrs.peer4.s_addr));
	}
	/* Other interfaces have their own link-local zones. */
	return (inet_pton(af, addr, &a6) == 1 &&
	    (IN6_ARE_ADDR_EQUAL(&a6, &r->addrs.v6) ||
	    IN6_ARE_ADDR_EQUAL(&a6, &r->addrs.peer6)));
}

static const char *
read_state(struct work *w, const struct ipsec_address_change *r,
    struct address_state *s)
{
	const struct ipsec_address_link *link = &r->link;
	struct execres	 res;
	const char	*err;
	char		*text, *line, *p;
	char		 left[INET6_ADDRSTRLEN + IFNAMSIZ], right[sizeof(left)];
	char		 afword[8], extra;
	char		*argv[] = { (char *)(uintptr_t)opts.ifconfig_bin,
	    (char *)(uintptr_t)"-a", NULL };
	unsigned	 flags, id, metric, mtu, fib, tfib;
	int		 af, bit, family, matches, n;
	bool		 found, cur, reqid, tunnel, nd6, hasfib, hastfib, tagged;

	memset(s, 0, sizeof(*s));
	if (!same_vnet(w) || !read_private(w, argv, &res))
		return ("cannot read IPsec link in the selected VNET");
	text = wstrdup(w, res.out);
	af = strchr(link->local, ':') == NULL ? AF_INET : AF_INET6;
	found = cur = reqid = tunnel = nd6 = hasfib = hastfib = false;
	tagged = false;
	matches = 0;
	while ((line = strsep(&text, "\n")) != NULL) {
		if (*line == '\0')
			continue;
		if (*line != '\t' && *line != ' ') {
			p = strstr(line, ": flags=");
			if (p == NULL)
				return ("incomplete interface inventory");
			*p++ = '\0';
			cur = strcmp(line, link->interface) == 0;
			if (!cur)
				continue;
			if (found || sscanf(p, " flags=%x%*[^ ] metric %u mtu %u",
			    &flags, &metric, &mtu) != 3 || metric != 0 ||
			    mtu != link->mtu ||
			    (flags & ~(IFF_UP | IFF_NETLINK_1)) !=
			    (IFF_POINTOPOINT | IFF_RUNNING | IFF_MULTICAST))
				return ("IPsec interface flags or MTU changed");
			found = true;
			s->up = (flags & IFF_UP) != 0;
			continue;
		}
		line += strspn(line, " \t");
		if (cur && link->tag != NULL &&
		    strncmp(line, "description:", 12) == 0) {
			if (tagged || line[12] != ' ' ||
			    strcmp(line + 13, link->tag) != 0)
				return ("IPsec clone tag changed");
			tagged = true;
			continue;
		}
		if (strncmp(line, "reqid:", 6) == 0) {
			if (sscanf(line, "reqid: %u %c", &id, &extra) != 1 ||
			    (cur ? reqid || id != link->reqid : id == link->reqid))
				return ("IPsec reqid changed or is in use elsewhere");
			if (cur)
				reqid = true;
			continue;
		}
		family = strncmp(line, "inet ", 5) == 0 ? AF_INET :
		    strncmp(line, "inet6 ", 6) == 0 ? AF_INET6 : AF_UNSPEC;
		if (family != AF_UNSPEC) {
			if (cur) {
				if (!(family == AF_INET ?
				    read_v4(&r->addrs, line, &bit) :
				    read_v6(r, line, s, &bit)) ||
				    (s->addresses & bit) != 0)
					return ("unexpected address on the IPsec interface");
				s->addresses |= bit;
				continue;
			}
			if (sscanf(line, "%7s %61s", afword, left) != 2)
				return ("incomplete address inventory");
			if (address_elsewhere(r, family, left) ||
			    (sscanf(line, "%7s %61s --> %61s", afword, left,
			    right) == 3 && address_elsewhere(r, family, right)))
				return ("transit address is in use on another interface");
			if (family == af && same_ip(af, left, link->remote))
				return ("outer peer address is local");
			if (family == af && same_ip(af, left, link->local) &&
			    strstr(line, "tentative") == NULL &&
			    strstr(line, "duplicated") == NULL)
				matches++;
			continue;
		}
		if (!cur)
			continue;
		if (strncmp(line, "tunnel ", 7) == 0) {
			if (tunnel || sscanf(line, "tunnel %7s %61s --> %61s %c",
			    afword, left, right, &extra) != 3 ||
			    strcmp(afword, af == AF_INET ? "inet" : "inet6") != 0 ||
			    !same_ip(af, left, link->local) ||
			    !same_ip(af, right, link->remote))
				return ("IPsec tunnel endpoints changed");
			tunnel = true;
		} else if (strncmp(line, "nd6 options=", 12) == 0) {
			if (nd6 || sscanf(line, "nd6 options=%x%n", &s->nd6, &n) !=
			    1 || line[n] != '<' ||
			    (s->nd6 & ~ND6_ALLOWED) != 0)
				return ("unexpected IPsec IPv6 settings");
			nd6 = true;
		} else if (strncmp(line, "fib:", 4) == 0) {
			if (line[4] != ' ')
				return ("cannot read IPsec link FIB");
			fib = (unsigned)strtonum(line + 5, 0, 65535, &err);
			if (hasfib || err != NULL || fib != link->fib)
				return ("IPsec link FIB changed");
			hasfib = true;
		} else if (strncmp(line, "tunnelfib:", 10) == 0) {
			if (line[10] != ' ')
				return ("cannot read IPsec tunnel FIB");
			tfib = (unsigned)strtonum(line + 11, 0, 65535, &err);
			if (hastfib || err != NULL || tfib != link->tunnelfib)
				return ("IPsec tunnel FIB changed");
			hastfib = true;
		}
	}
	if (link->tag != NULL && !tagged)
		return ("missing IPsec clone tag");
	if (!found || !reqid || !tunnel || !nd6 || matches != 1 ||
	    (link->fib != 0 && !hasfib) || (link->tunnelfib != 0 && !hastfib) ||
	    !link_ioctl(w, link))
		return ("cannot verify IPsec link, scope or outer address ownership");
	return (NULL);
}

#define	RT_V4_LOCAL	0x01
#define	RT_V4_PEER	0x02
#define	RT_V6_LOCAL	0x04
#define	RT_V6_NET	0x08
#define	RT_LL_NET	0x10

struct route_read {
	const struct ipsec_address_change	*r;
	struct fib_routes			 routes;
	uint64_t				 rows, total;
	unsigned				 fib, next_path, paths;
	uint8_t					 allowed;
	int					 af;
	bool					 done;
};

static bool
overlap(const void *a, const void *b, unsigned bits)
{
	const uint8_t	*x = a, *y = b;
	unsigned	 n;

	n = bits / 8;
	return (memcmp(x, y, n) == 0 && (bits % 8 == 0 ||
	    ((x[n] ^ y[n]) >> (8 - bits % 8)) == 0));
}

static const char *
route_text(const ucl_object_t *o, const char *key)
{
	const ucl_object_t	*v;

	v = ucl_object_lookup(o, key);
	return (v != NULL && ucl_object_type(v) == UCL_STRING ?
	    ucl_object_tostring(v) : NULL);
}

static bool
route_number(const ucl_object_t *o, const char *key, unsigned *n)
{
	const ucl_object_t	*v;
	int64_t			 value;

	v = ucl_object_lookup(o, key);
	if (v == NULL || ucl_object_type(v) != UCL_INT ||
	    (value = ucl_object_toint(v)) < 0 || value > UINT_MAX)
		return (false);
	*n = (unsigned)value;
	return (true);
}

/*
 * A full dump reports one total for both families, counting each
 * destination once even if it has several next hops.
 */
static bool
route_count(struct route_read *s, const ucl_object_t *o)
{
	unsigned	 path, paths;

	if (ucl_object_lookup(o, "path") == NULL) {
		if (s->next_path != 0 || ucl_object_lookup(o, "paths") != NULL)
			return (false);
		s->rows++;
		return (true);
	}
	if (!route_number(o, "path", &path) ||
	    !route_number(o, "paths", &paths) || paths < 2 || path > paths)
		return (false);
	if (s->next_path == 0) {
		if (path != 1)
			return (false);
		s->rows++;
		s->paths = paths;
	} else if (path != s->next_path || paths != s->paths)
		return (false);
	s->next_path = path < paths ? path + 1 : 0;
	return (true);
}

static int
route_bit(const struct route_read *s, const char *dst, unsigned len)
{
	const struct addresses	*a = &s->r->addrs;
	struct in_addr		 v4;
	struct in6_addr		 v6;
	const char		*err;
	char			 buf[INET6_ADDRSTRLEN + IFNAMSIZ + 8], *zone, *slash;

	if (len == 0)
		return (strcmp(dst, "default") == 0 ? 0 : -1);
	if (strlcpy(buf, dst, sizeof(buf)) >= sizeof(buf))
		return (-1);
	slash = strchr(buf, '/');
	if (slash != NULL) {
		*slash++ = '\0';
		if (strtonum(slash, 1, 128, &err) != len || err != NULL)
			return (-1);
	} else if (len != (s->af == AF_INET ? 32 : 128))
		return (-1);

	if (s->af == AF_INET) {
		if (inet_pton(AF_INET, buf, &v4) != 1)
			return (-1);
		if (!overlap(&v4, &a->v4, MIN(len, 31)))
			return (0);
		if (len != 32)
			return (-1);
		return (v4.s_addr == a->v4.s_addr ? RT_V4_LOCAL : RT_V4_PEER);
	}
	zone = strchr(buf, '%');
	if (zone != NULL)
		*zone++ = '\0';
	if (inet_pton(AF_INET6, buf, &v6) != 1)
		return (-1);
	if (IN6_IS_ADDR_LINKLOCAL(&v6)) {
		if (zone != NULL && strcmp(zone, s->r->link.interface) != 0)
			return (0);
		if (zone == NULL || len != 64 ||
		    !overlap(&v6, &a->ll, len))
			return (-1);
		memset(v6.s6_addr, 0, 8);
		return (IN6_IS_ADDR_UNSPECIFIED(&v6) ? RT_LL_NET : -1);
	}
	if (!overlap(&v6, &a->v6, MIN(len, 127)))
		return (0);
	if (zone != NULL)
		return (-1);
	if (len == 128 && IN6_ARE_ADDR_EQUAL(&v6, &a->v6))
		return (RT_V6_LOCAL);
	if (len == 127 && (v6.s6_addr[15] & 1) == 0)
		return (RT_V6_NET);
	return (-1);
}

static bool
route_row(struct route_read *s, const ucl_object_t *o)
{
	const char	*dst, *gw, *iface, *flags, *err;
	unsigned	 fib, len, metric, weight, index;
	int		 bit;
	bool		 ours, local;

	dst = route_text(o, "destination");
	gw = route_text(o, "gateway");
	iface = route_text(o, "interface-name");
	flags = route_text(o, "flags");
	if (dst == NULL || gw == NULL || iface == NULL || flags == NULL ||
	    !route_number(o, "fib", &fib) || fib != s->fib ||
	    !route_number(o, "prefixlen", &len) ||
	    len > (s->af == AF_INET ? 32 : 128) || !route_count(s, o))
		return (false);
	ours = strcmp(iface, s->r->link.interface) == 0;
	bit = route_bit(s, dst, len);
	if (bit <= 0)
		return (bit == 0 && !ours);
	if ((s->allowed & bit) == 0 || (s->routes.seen & bit) != 0 ||
	    ucl_object_lookup(o, "path") != NULL ||
	    !route_number(o, "metric", &metric) || metric != 1 ||
	    !route_number(o, "weight", &weight) || weight != 1 ||
	    strncmp(gw, "link#", 5) != 0)
		return (false);
	index = (unsigned)strtonum(gw + 5, 1, UINT_MAX, &err);
	if (err != NULL)
		return (false);
	local = bit == RT_V4_LOCAL || bit == RT_V6_LOCAL;
	if (local ? strncmp(iface, "lo", 2) != 0 || iface[2] == '\0' ||
	    iface[2 + strspn(iface + 2, "0123456789")] != '\0' ||
	    strcmp(flags, "UHS") != 0 :
	    !ours || index != s->r->link.index ||
	    strcmp(flags, bit == RT_V4_PEER ? "UH" : "U") != 0)
		return (false);
	if (local) {
		unsigned i = bit == RT_V4_LOCAL ? 0 : 1;
		uint32_t gateway = htonl(index);

		if (strlcpy(s->routes.loop[i], iface, IFNAMSIZ) >= IFNAMSIZ)
			return (false);
		memcpy(s->routes.gateway[i], &gateway, sizeof(gateway));
	}
	s->routes.seen |= bit;
	return (true);
}

static bool
route_line(struct route_read *s, const char *line)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	const char		*error;
	bool			 ok;

	if (s->done)
		return (false);
	if (strcmp(line, "#family 6") == 0) {
		if (s->af != AF_INET || s->next_path != 0)
			return (false);
		s->af = AF_INET6;
		return (true);
	}
	if (strncmp(line, "#total ", 7) == 0) {
		s->done = true;
		s->total = (uint64_t)strtonum(line + 7, 0, LLONG_MAX, &error);
		return (error == NULL && s->af == AF_INET6 &&
		    s->next_path == 0 && s->rows == s->total);
	}
	if (*line != '{')
		return (false);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	if (p == NULL)
		return (false);
	o = ucl_parser_add_chunk(p, (const unsigned char *)line, strlen(line)) ?
	    ucl_parser_get_object(p) : NULL;
	ok = o != NULL && route_row(s, o);
	ucl_object_unref(o);
	ucl_parser_free(p);
	return (ok);
}

static uint8_t
route_mask(unsigned addresses)
{
	uint8_t	 bits;

	bits = 0;
	if ((addresses & ADDR_V4) != 0)
		bits |= RT_V4_LOCAL | RT_V4_PEER;
	if ((addresses & ADDR_V6) != 0)
		bits |= RT_V6_LOCAL | RT_V6_NET;
	if ((addresses & ADDR_LL) != 0)
		bits |= RT_LL_NET;
	return (bits);
}

/*
 * An address may install additional local routes in other FIBs. Require
 * the connected routes in the link's own FIB and pin the observed set
 * everywhere for confirmation and rollback.
 */
static const char *
read_routes(struct work *w, const struct ipsec_address_change *r,
    unsigned addresses, bool require, const struct fib_routes *expect,
    struct fib_routes *save)
{
	struct execres		 res;
	struct route_read	 scan;
	const char		*words[] = { "0", NULL, "-", "-" };
	char			*line, *text;
	uint64_t		 deadline;
	unsigned		 i;
	int			 count;

	deadline = now_us() + JAIL_READ_SEC * 1000000ULL;
	if (!same_vnet(w) || helper_sysctl_int(w->jid, "net.fibs", &count) != 0 ||
	    count < 1 || (unsigned)count != r->nfibs)
		return ("IPsec routing table count changed");
	for (i = 0; i < r->nfibs; i++) {
		memset(&scan, 0, sizeof(scan));
		scan.r = r;
		scan.af = AF_INET;
		scan.fib = i;
		scan.allowed = route_mask(addresses);
		words[1] = wfmt(w, "%u", i);
		if (now_us() >= deadline ||
		    !read_private(w, helper_argv(w, "routes", nitems(words),
		    words), &res))
			return ("cannot verify all IPsec routing tables");
		text = wstrdup(w, res.out);
		while ((line = strsep(&text, "\n")) != NULL) {
			if (*line == '\0' && text == NULL)
				break;
			if (!route_line(&scan, line))
				return ("IPsec routing table has a conflict or incomplete data");
		}
		if (w->oom || !scan.done ||
		    (require && i == r->link.fib && scan.routes.seen != scan.allowed) ||
		    (expect != NULL && memcmp(&scan.routes, &expect[i],
		    sizeof(scan.routes)) != 0))
			return ("IPsec connected routes are incomplete or changed");
		if (save != NULL)
			save[i] = scan.routes;
	}
	if (now_us() >= deadline || !same_vnet(w) ||
	    helper_sysctl_int(w->jid, "net.fibs", &count) != 0 ||
	    count < 1 || (unsigned)count != r->nfibs || !same_vnet(w))
		return ("cannot verify stable IPsec routing tables");
	return (NULL);
}

static bool
same_state(const struct address_state *a, const struct address_state *b)
{

	return (a->addresses == b->addresses && a->up == b->up &&
	    a->nd6 == b->nd6);
}

static void
predict(struct address_state *s, enum address_op op)
{

	switch (op) {
	case AUTO_OFF:
		s->nd6 &= ~ND6_IFF_AUTO_LINKLOCAL;
		break;
	case AUTO_ON:
		s->nd6 |= ND6_IFF_AUTO_LINKLOCAL;
		break;
	case ENABLE_V6:
		s->nd6 &= ~ND6_IFF_IFDISABLED;
		break;
	case DISABLE_V6:
		s->nd6 |= ND6_IFF_IFDISABLED;
		break;
	case ADD_V4:
		s->addresses |= ADDR_V4;
		s->up = true;
		break;
	case ADD_LL:
		s->addresses |= ADDR_LL;
		break;
	case ADD_V6:
		s->addresses |= ADDR_V6;
		break;
	case DEL_V4:
		s->addresses &= ~ADDR_V4;
		break;
	case DEL_LL:
		s->addresses &= ~ADDR_LL;
		break;
	case DEL_V6:
		s->addresses &= ~ADDR_V6;
		break;
	case DOWN:
		s->up = false;
		break;
	}
}

/* A stopped helper may have already changed the address or link flags. */
static bool
known_state(const struct ipsec_address_change *r,
    const struct address_state *s)
{
	struct address_state	 partial;

	if (same_state(s, &r->current) || same_state(s, &r->next))
		return (true);
	if (r->last != ADD_V4)
		return (false);
	partial = r->current;
	partial.up = r->next.up;
	if (same_state(s, &partial))
		return (true);
	partial = r->next;
	partial.up = r->current.up;
	return (same_state(s, &partial));
}

static bool
configure(struct work *w, const struct ipsec_address_change *r,
    enum address_op op, bool undo)
{
	struct execres		 res;
	const struct addresses	*a = &r->addrs;
	char			*argv[9], *addr;
	int			 n, error;

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)r->link.interface;
	n = 2;
	if (op == DOWN)
		argv[n++] = (char *)(uintptr_t)"down";
	else {
		argv[n++] = (char *)(uintptr_t)(op == ADD_V4 || op == DEL_V4 ?
		    "inet" : "inet6");
		switch (op) {
		case AUTO_OFF:
		case AUTO_ON:
			argv[n++] = (char *)(uintptr_t)(op == AUTO_OFF ?
			    "-auto_linklocal" : "auto_linklocal");
			break;
		case ENABLE_V6:
		case DISABLE_V6:
			argv[n++] = (char *)(uintptr_t)(op == ENABLE_V6 ?
			    "-ifdisabled" : "ifdisabled");
			break;
		case ADD_V4:
		case DEL_V4:
			argv[n++] = (char *)(uintptr_t)a->v4_text;
			if (op == ADD_V4) {
				argv[n++] = (char *)(uintptr_t)a->peer4_text;
				argv[n++] = (char *)(uintptr_t)"netmask";
				argv[n++] = (char *)(uintptr_t)"255.255.255.254";
			}
			break;
		case ADD_LL:
		case DEL_LL:
			addr = wfmt(w, "%s%%%s%s", a->ll_text, r->link.interface,
			    op == ADD_LL ? "/64" : "");
			argv[n++] = addr;
			break;
		case ADD_V6:
		case DEL_V6:
			argv[n++] = op == ADD_V6 ? wfmt(w, "%s/127", a->v6_text) :
			    (char *)(uintptr_t)a->v6_text;
			break;
		case DOWN:
			break;
		}
		if (op == ADD_V4 || op == ADD_LL || op == ADD_V6)
			argv[n++] = (char *)(uintptr_t)"alias";
		else if (op == DEL_V4 || op == DEL_LL || op == DEL_V6)
			argv[n++] = (char *)(uintptr_t)"-alias";
	}
	argv[n] = NULL;
	if (w->oom || !same_vnet(w))
		return (false);
	/* ifconfig leaves stdin open until the address change completes. */
	exec_set_fds(r->link.plan_lock, -1);
	exec_set_limit(JAIL_READ_SEC);
	if (!undo)
		exec_set_watch(JAIL_READ_SEC);
	error = r->link.hide_addresses ? run_exec_redacted(w, argv, &res, 2) :
	    run_exec(w, argv, &res);
	if (!undo)
		exec_set_watch(0);
	return (error == 0);
}

/* DAD may still be running after the alias ioctl has returned. */
static const char *
settle(struct work *w, const struct ipsec_address_change *r,
    const struct address_state *want, bool undo)
{
	struct address_state	 got;
	const char		*e;
	uint64_t		 deadline;

	deadline = now_us() + IPSEC_DAD_US;
	for (;;) {
		if (!undo && w->cancel)
			return ("IPsec addressing cancelled");
		if ((e = read_state(w, r, &got)) != NULL)
			return (e);
		if (!same_state(&got, want))
			return ("IPsec address or interface settings changed");
		if (got.duplicated)
			return ("IPsec IPv6 duplicate address detection failed");
		if (!got.tentative)
			return (NULL);
		if (now_us() >= deadline)
			return ("IPsec IPv6 address is still tentative");
		usleep(IPSEC_POLL_US);
	}
}

/* A later alias must preserve all previously observed connected routes. */
static bool
same_pinned_routes(const struct ipsec_address_change *r)
{
	const struct fib_routes	*old, *got;
	uint8_t			 mask;
	unsigned		 i, family;

	mask = route_mask(r->pinned_addresses);
	for (i = 0; i < r->nfibs; i++) {
		old = &r->after_routes[i];
		got = &r->sample_routes[i];
		if ((old->seen & mask) != (got->seen & mask))
			return (false);
		for (family = 0; family < 2; family++)
			if ((mask & (family == 0 ? RT_V4_LOCAL : RT_V6_LOCAL)) != 0 &&
			    (strcmp(old->loop[family], got->loop[family]) != 0 ||
			    memcmp(old->gateway[family], got->gateway[family],
			    sizeof(old->gateway[family])) != 0))
				return (false);
	}
	return (true);
}

static const char *
sample_checkpoint(struct work *w, struct ipsec_address_change *r,
    unsigned phase)
{
	struct fib_routes	*swap;
	const char		*e;

	if ((e = settle(w, r, &r->current, false)) != NULL ||
	    (e = read_routes(w, r, r->current.addresses, true, NULL,
	    r->sample_routes)) != NULL ||
	    (e = settle(w, r, &r->current, false)) != NULL)
		return (e);
	if (!same_pinned_routes(r))
		return ("IPsec connected routes changed after a verified address step");
	swap = r->after_routes;
	r->after_routes = r->sample_routes;
	r->sample_routes = swap;
	r->phase = phase;
	r->pinned_addresses = r->current.addresses;
	return (NULL);
}

static const char *
apply(struct work *w, struct ipsec_address_change *r, bool remove, bool undo,
    ipsec_address_record_fn *record, void *arg)
{
	struct address_state	 got, next;
	const enum address_op	*ops;
	const char		*e;
	enum address_op		 op;
	size_t			 i, n;
	bool			 success;

	ops = remove ? del_ops : add_ops;
	n = remove ? nitems(del_ops) : nitems(add_ops);
	for (i = 0; i < n; i++) {
		op = ops[i];
		next = r->current;
		predict(&next, op);
		if (same_state(&next, &r->current))
			continue;
		if (!undo && w->cancel)
			return ("IPsec addressing cancelled");
		if (!w->dry) {
			/* Detect drift even between successive inverse steps. */
			if ((e = read_state(w, r, &got)) != NULL)
				return (e);
			if (!same_state(&got, &r->current))
				return ("IPsec interface changed before address update");
			if (record != NULL && r->phase != 0) {
				if ((e = read_routes(w, r, r->current.addresses,
				    true, r->after_routes, NULL)) != NULL ||
				    (e = record(w, arg, 0)) != NULL ||
				    (e = settle(w, r, &r->current, false)) != NULL ||
				    (e = read_routes(w, r, r->current.addresses,
				    true, r->after_routes, NULL)) != NULL ||
				    (e = settle(w, r, &r->current, false)) != NULL)
					return (e);
			}
			r->attempted = true;
			r->last = op;
		}
		r->next = next;
		success = configure(w, r, op, undo);
		if (w->dry) {
			if (!success)
				return ("cannot preview IPsec address update");
			r->current = next;
			continue;
		}
		if ((e = read_state(w, r, &got)) != NULL)
			return (e);
		if (!same_state(&got, &next))
			return ("IPsec address update did not produce the expected state");
		r->current = got;
		if (!success && !undo)
			return ("ifconfig failed during IPsec address update");
		if (record != NULL &&
		    ((e = sample_checkpoint(w, r, (unsigned)i + 1)) != NULL ||
		    (i + 1 < n && (e = record(w, arg, r->phase)) != NULL)))
			return (e);
	}
	return (NULL);
}

const char *
ipsec_address_prepare(struct work *w, const struct ipsec_address_link *link,
    const char *v4, const char *v6, const char *ll, bool remove, unsigned phase,
    struct ipsec_address_change **change)
{
	struct ipsec_address_change	*r;
	struct address_state		 want;
	const char			*e;
	int				 af, count;
	unsigned			 i;

	*change = NULL;
	if (phase >= nitems(add_ops) ||
	    (phase != 0 && (remove || link->tag == NULL)))
		return ("invalid IPsec address checkpoint step");
	if (link->index == 0 || link->local == NULL || link->remote == NULL ||
	    !same_vnet(w) || helper_sysctl_int(w->jid, "net.fibs", &count) != 0 ||
	    count < 1 || count > 65536 || link->fib >= (unsigned)count ||
	    link->tunnelfib >= (unsigned)count)
		return ("cannot verify IPsec interface and its FIBs");
	r = wcalloc(w, 1, sizeof(*r));
	if (w->oom)
		return ("out of memory");
	r->link = *link;
	r->link.interface = wstrdup(w, link->interface);
	r->link.tag = wstrdup(w, link->tag);
	r->link.local = wstrdup(w, link->local);
	r->link.remote = wstrdup(w, link->remote);
	r->remove = remove;
	r->nfibs = (unsigned)count;
	r->before_routes = wcalloc(w, r->nfibs, sizeof(*r->before_routes));
	r->after_routes = wcalloc(w, r->nfibs, sizeof(*r->after_routes));
	if (!remove && link->tag != NULL)
		r->sample_routes = wcalloc(w, r->nfibs, sizeof(*r->sample_routes));
	if (w->oom)
		return ("out of memory");
	if ((e = parse_addrs(v4, v6, ll, &r->addrs)) != NULL)
		return (e);
	af = strchr(link->local, ':') == NULL ? AF_INET : AF_INET6;
	if (address_elsewhere(r, af, link->local) ||
	    address_elsewhere(r, af, link->remote))
		return ("transit prefix overlaps an outer tunnel endpoint");
	if ((e = read_state(w, r, &r->current)) != NULL)
		return (e);
	r->before = r->current;
	if (phase != 0) {
		/* The only recoverable baseline is down and empty. The
		 * checkpoint digest verifies these reconstructed flags. */
		r->before.addresses = 0;
		r->before.nd6 |= ND6_DISABLED;
		r->before.up = false;
		want = r->before;
		for (i = 0; i < phase; i++)
			predict(&want, add_ops[i]);
		if (!same_state(&r->current, &want) ||
		    r->current.tentative || r->current.duplicated)
			return ("IPsec address checkpoint interface state changed");
		if ((e = sample_checkpoint(w, r, phase)) != NULL)
			return (e);
		*change = r;
		return (NULL);
	}
	if (r->before.addresses != (remove ? ADDR_ALL : 0) ||
	    r->before.up != remove ||
	    (r->before.nd6 & ND6_DISABLED) != (remove ? 0 : ND6_DISABLED) ||
	    r->before.duplicated || r->before.tentative)
		return (remove ? "IPsec interface does not have the exact active "
		    "address configuration" : "IPsec interface is not down with "
		    "IPv6 disabled and no addresses");
	if ((e = read_routes(w, r, r->before.addresses, true, NULL,
	    r->before_routes)) != NULL)
		return (e);
	r->current = r->before;
	*change = r;
	return (NULL);
}

/*
 * Bind the original job to the complete state accepted by prepare.
 * Only the digest goes into the host registry. Include all route records,
 * even empty FIBs and local routes outside the link's own FIB.
 */
static const char *
address_state_proof(struct work *w, const struct ipsec_address_change *r,
    const char *scope, const struct address_state *state,
    const struct fib_routes *snapshot)
{
	const struct ipsec_address_link	*l = &r->link;
	unsigned char			 md[EVP_MAX_MD_SIZE];
	unsigned int			 len;
	const char			*text;
	char				*data, *hex;
	size_t				 i, n, routes;

	if (scope == NULL || w->oom)
		return (NULL);
	text = wfmt(w, "arcana ipsec address 2\n%s\n%s %u %u %u %u %u %s %s\n"
	    "%u %s %s %s\n%u %u %u %u\n", scope, l->interface, l->index,
	    l->reqid, l->mtu, l->fib, l->tunnelfib, l->local, l->remote,
	    (unsigned)r->remove, r->addrs.v4_text, r->addrs.v6_text,
	    r->addrs.ll_text, state->addresses, (unsigned)state->up,
	    state->nd6, r->nfibs);
	if (w->oom)
		return (NULL);
	n = strlen(text);
	routes = r->nfibs * sizeof(*r->before_routes);
	data = wmalloc(w, n + routes);
	if (w->oom)
		return (NULL);
	memcpy(data, text, n);
	memcpy(data + n, snapshot, routes);
	if (EVP_Digest(data, n + routes, md, &len, EVP_sha256(), NULL) != 1 ||
	    len != 32)
		return (NULL);
	hex = wmalloc(w, 2 * len + 1);
	if (w->oom)
		return (NULL);
	for (i = 0; i < len; i++)
		snprintf(hex + 2 * i, 3, "%02x", md[i]);
	return (hex);
}

const char *
ipsec_address_proof(struct work *w, const struct ipsec_address_change *r,
    const char *scope)
{

	return (address_state_proof(w, r, scope, &r->before, r->before_routes));
}

const char *
ipsec_address_checkpoint_proof(struct work *w,
    const struct ipsec_address_change *r, const char *scope)
{
	const char	*base;

	base = ipsec_address_proof(w, r, scope);
	if (base == NULL)
		return (NULL);
	scope = wfmt(w, "arcana address checkpoint 1 %u %s", r->phase, base);
	return (address_state_proof(w, r, scope, &r->current, r->after_routes));
}

const char *
ipsec_address_unchanged(struct work *w, const struct ipsec_address_change *r,
    bool undo)
{
	const char	*e;

	if ((e = settle(w, r, &r->before, undo)) != NULL ||
	    (e = read_routes(w, r, r->before.addresses, true,
	    r->before_routes, NULL)) != NULL)
		return (e);
	return (settle(w, r, &r->before, undo));
}

const char *
ipsec_address_apply(struct work *w, struct ipsec_address_change *r,
    ipsec_address_record_fn *record, void *arg)
{
	const char *e;

	if ((e = apply(w, r, r->remove, false, record, arg)) != NULL || w->dry)
		return (e);
	if ((e = settle(w, r, &r->current, false)) != NULL ||
	    (e = read_routes(w, r, r->current.addresses, true,
	    record == NULL ? NULL : r->after_routes,
	    record == NULL ? r->after_routes : NULL)) != NULL ||
	    (e = settle(w, r, &r->current, false)) != NULL)
		return (e);
	r->verified = true;
	return (NULL);
}

bool
ipsec_address_attempted(const struct ipsec_address_change *r)
{

	return (r != NULL && r->attempted);
}

const char *
ipsec_address_finish(struct work *w, const struct ipsec_address_change *saved,
    bool confirm)
{
	struct ipsec_address_change	 r;
	struct address_state		 got;
	const char			*e;

	if (saved == NULL || !saved->attempted)
		return (NULL);
	r = *saved;
	if (confirm) {
		if (!r.verified)
			return ("IPsec address update did not complete");
		if ((e = read_routes(w, &r, r.current.addresses, true,
		    r.after_routes, NULL)) != NULL)
			return (e);
		return (settle(w, &r, &r.current, false));
	}

	if ((e = read_state(w, &r, &got)) != NULL)
		return (e);
	if (!known_state(&r, &got))
		return ("IPsec interface changed, leaving its addresses alone");
	/*
	 * A failed ioctl may have applied only part of a known change.
	 * Check the routes before either inverse, then require exactly the
	 * original addresses and their connected routes at the end.
	 */
	if ((e = read_routes(w, &r, got.addresses, r.verified,
	    r.verified ? r.after_routes : NULL,
	    r.phase != 0 ? r.sample_routes : NULL)) != NULL)
		return (e);
	if (r.phase != 0 && !same_pinned_routes(&r))
		return ("IPsec checkpoint routes changed, leaving addresses alone");
	r.current = got;
	if ((e = apply(w, &r, !r.remove, true, NULL, NULL)) != NULL || w->dry)
		return (e);
	return (ipsec_address_unchanged(w, &r, true));
}
