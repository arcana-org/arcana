/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: the network interfaces of the host.  They are read with
 * getifaddrs(3) and a few ioctls, as ifconfig(8) reads them, and
 * changed by running ifconfig(8), whose argv and output the trace
 * keeps.  A change is made live, and when asked also kept in rc.conf
 * (rcconf.c).
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>

#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_gre.h>
#include <net/if_ipsec.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <arpa/inet.h>

#include <errno.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <ucl.h>
#include <unistd.h>

#include "agent.h"

static void		 put(ucl_object_t *, const char *, ucl_object_t *);
static ucl_object_t	*iface(ucl_object_t *, const char *);
static int		 prefixlen(const struct sockaddr *);
static const char	*numeric(const struct sockaddr *, char *, size_t);
static void		 extras(int, int, const char *, ucl_object_t *);
static bool		 parse_addr(struct work *, const char *, int *,
			    const char **, int *);
static const char	*ifq(struct work *, const char *, const char *,
			    const char *);
static unsigned int	 if_index(struct work *, const char *);
static bool		 host_is_up(const char *, bool *);
static bool		 host_current(const char *, unsigned int *, int *, int *,
			    char *, size_t, uint32_t *);

static const struct {
	unsigned int	 bit;
	const char	*name;
} flag_names[] = {
	{ IFF_UP, "UP" }, { IFF_BROADCAST, "BROADCAST" },
	{ IFF_LOOPBACK, "LOOPBACK" }, { IFF_POINTOPOINT, "POINTOPOINT" },
	{ IFF_DRV_RUNNING, "RUNNING" }, { IFF_NOARP, "NOARP" },
	{ IFF_PROMISC, "PROMISC" }, { IFF_MULTICAST, "MULTICAST" },
};

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

/* The entry of interface name in the array, made at its first address. */
static ucl_object_t *
iface(ucl_object_t *arr, const char *name)
{
	ucl_object_iter_t	 it;
	const ucl_object_t	*e, *n;
	ucl_object_t		*o;

	it = NULL;
	while ((e = ucl_object_iterate(arr, &it, true)) != NULL)
		if ((n = ucl_object_lookup(e, "name")) != NULL &&
		    strcmp(ucl_object_tostring(n), name) == 0)
			return ((ucl_object_t *)(uintptr_t)e);
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "name", ucl_object_fromstring(name));
	put(o, "addresses", ucl_object_typed_new(UCL_ARRAY));
	ucl_array_append(arr, o);
	return (o);
}

/* The length of the prefix a netmask stands for. */
static int
prefixlen(const struct sockaddr *sa)
{
	const unsigned char	*p;
	size_t			 len, i;
	int			 n;

	if (sa == NULL)
		return (-1);
	if (sa->sa_family == AF_INET) {
		p = (const unsigned char *)&((const struct sockaddr_in *)
		    (const void *)sa)->sin_addr;
		len = 4;
	} else {
		p = (const unsigned char *)&((const struct sockaddr_in6 *)
		    (const void *)sa)->sin6_addr;
		len = 16;
	}
	n = 0;
	for (i = 0; i < len; i++)
		n += __builtin_popcount(p[i]);
	return (n);
}

static const char *
numeric(const struct sockaddr *sa, char *buf, size_t len)
{

	if (sa == NULL || getnameinfo(sa, sa->sa_len, buf, (socklen_t)len,
	    NULL, 0, NI_NUMERICHOST) != 0)
		return (NULL);
	return (buf);
}

/* What only an ioctl tells: the description and a tunnel's two ends. */
static void
extras(int s4, int s6, const char *name, ucl_object_t *o)
{
	struct ifreq		 ifr;
	struct in6_ifreq	 ifr6;
	ucl_object_t		*t;
	char			 descr[256], a[NI_MAXHOST], b[NI_MAXHOST];
	char			 vis[sizeof(descr) * 4];

	/* Its table, and a tunnel's for its outer packets: told when they
	 * are not the first, which is most interfaces'. */
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	if (s4 != -1 && ioctl(s4, SIOCGIFFIB, &ifr) == 0 && ifr.ifr_fib != 0)
		put(o, "fib", ucl_object_fromint(ifr.ifr_fib));
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	if (s4 != -1 && ioctl(s4, SIOCGTUNFIB, &ifr) == 0 && ifr.ifr_fib != 0)
		put(o, "tunnelfib", ucl_object_fromint(ifr.ifr_fib));
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ifr.ifr_buffer.buffer = descr;
	ifr.ifr_buffer.length = sizeof(descr);
	if (s4 != -1 && ioctl(s4, SIOCGIFDESCR, &ifr) == 0 &&
	    ifr.ifr_buffer.buffer == descr && ifr.ifr_buffer.length > 1) {
		descr[sizeof(descr) - 1] = '\0';
		put(o, "description", ucl_object_fromstring(text_fit(descr,
		    true) ? descr : text_vis(vis, descr, true)));
	}

	/* These ioctls are answered by GRE, including a renamed clone. */
	if (s4 != -1) {
		uint32_t options, port;

		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
		ifr.ifr_data = (caddr_t)&options;
		if (ioctl(s4, GREGOPTS, &ifr) == 0) {
			put(o, "udpencap",
			    ucl_object_frombool((options & GRE_UDPENCAP) != 0));
			ifr.ifr_data = (caddr_t)&port;
			if (ioctl(s4, GREGPORT, &ifr) == 0)
				put(o, "udpport", ucl_object_fromint(port));
		}
	}

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	if (s4 != -1 && ioctl(s4, SIOCGIFPSRCADDR, &ifr) == 0 &&
	    ifr.ifr_addr.sa_family == AF_INET && numeric(&ifr.ifr_addr, a,
	    sizeof(a)) != NULL) {
		t = ucl_object_typed_new(UCL_OBJECT);
		put(t, "local", ucl_object_fromstring(a));
		if (ioctl(s4, SIOCGIFPDSTADDR, &ifr) == 0 && numeric(
		    &ifr.ifr_addr, b, sizeof(b)) != NULL)
			put(t, "remote", ucl_object_fromstring(b));
		put(o, "tunnel", t);
		return;
	}
	memset(&ifr6, 0, sizeof(ifr6));
	strlcpy(ifr6.ifr_name, name, sizeof(ifr6.ifr_name));
	if (s6 != -1 && ioctl(s6, SIOCGIFPSRCADDR_IN6, &ifr6) == 0 &&
	    ifr6.ifr_addr.sin6_family == AF_INET6 && numeric((struct sockaddr *)
	    &ifr6.ifr_addr, a, sizeof(a)) != NULL) {
		t = ucl_object_typed_new(UCL_OBJECT);
		put(t, "local", ucl_object_fromstring(a));
		if (ioctl(s6, SIOCGIFPDSTADDR_IN6, &ifr6) == 0 && numeric(
		    (struct sockaddr *)&ifr6.ifr_addr, b, sizeof(b)) != NULL)
			put(t, "remote", ucl_object_fromstring(b));
		put(o, "tunnel", t);
	}
}

/*
 * {"interfaces": [{"name", "up", "flags", "link", "mtu", "ether",
 * "description", "fib" and "tunnelfib" when not 0, "tunnel": {"local",
 * "remote"}, counters,
 * "addresses": [{"family", "address", "prefixlen", "broadcast" or
 * "destination"}]}]}; family narrows the addresses.
 */
int
do_interfaces(struct work *w, uint8_t family, struct net_rsp *rsp)
{
	struct ifaddrs		*ifap, *ifa;
	const struct sockaddr_dl *sdl;
	const struct if_data	*ifd;
	const unsigned char	*m;
	ucl_object_t		*top, *arr, *o, *a, *f;
	unsigned char		*json;
	struct timespec		 ts;
	char			 buf[NI_MAXHOST], mac[24];
	size_t			 i;
	int			 step, s4, s6, n, af;

	rsp->has_ok = true;
	rsp->ok = false;
	/* Of a jail: read by the helper, which attaches to it first. */
	if (w->jail != NULL) {
		if ((rsp->json = ifq(w, "interfaces", NULL, wfmt(w, "%u",
		    family))) == NULL || rsp->json[0] != '{') {
			rsp->json = NULL;
			rsp->error = wfmt(w, "cannot read the interfaces of "
			    "the jail %s", w->jail);
			return (0);
		}
		rsp->ok = true;
		return (0);
	}
	step = step_begin(w, STEP_LIB, "getifaddrs(3)", NULL);
	if (getifaddrs(&ifap) == -1) {
		step_end(w, step, false, "%s", strerror(errno));
		rsp->error = wfmt(w, "getifaddrs: %s", strerror(errno));
		return (0);
	}
	s4 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	s6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	top = ucl_object_typed_new(UCL_OBJECT);
	arr = ucl_object_typed_new(UCL_ARRAY);
	n = 0;
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL)
			continue;
		o = iface(arr, ifa->ifa_name);
		af = ifa->ifa_addr->sa_family;
		if (af == AF_LINK) {
			n++;
			put(o, "up", ucl_object_frombool((ifa->ifa_flags &
			    IFF_UP) != 0));
			f = ucl_object_typed_new(UCL_ARRAY);
			for (i = 0; i < nitems(flag_names); i++)
				if (ifa->ifa_flags & flag_names[i].bit)
					ucl_array_append(f, ucl_object_fromstring(
					    flag_names[i].name));
			put(o, "flags", f);
			sdl = (const struct sockaddr_dl *)(const void *)
			    ifa->ifa_addr;
			if (sdl->sdl_alen == 6) {
				m = (const unsigned char *)LLADDR(sdl);
				snprintf(mac, sizeof(mac),
				    "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1],
				    m[2], m[3], m[4], m[5]);
				put(o, "ether", ucl_object_fromstring(mac));
			}
			if ((ifd = ifa->ifa_data) != NULL) {
				put(o, "mtu", ucl_object_fromint(ifd->ifi_mtu));
				put(o, "link", ucl_object_fromstring(
				    ifd->ifi_link_state == LINK_STATE_UP ? "up" :
				    ifd->ifi_link_state == LINK_STATE_DOWN ?
				    "down" : "unknown"));
				put(o, "ipackets", ucl_object_fromint(
				    (int64_t)ifd->ifi_ipackets));
				put(o, "opackets", ucl_object_fromint(
				    (int64_t)ifd->ifi_opackets));
				put(o, "ibytes", ucl_object_fromint(
				    (int64_t)ifd->ifi_ibytes));
				put(o, "obytes", ucl_object_fromint(
				    (int64_t)ifd->ifi_obytes));
				put(o, "ierrors", ucl_object_fromint(
				    (int64_t)ifd->ifi_ierrors));
				put(o, "oerrors", ucl_object_fromint(
				    (int64_t)ifd->ifi_oerrors));
			}
			extras(s4, s6, ifa->ifa_name, o);
			continue;
		}
		if ((af != AF_INET && af != AF_INET6) ||
		    (family == ARC_NET_FAMILY_INET && af != AF_INET) ||
		    (family == ARC_NET_FAMILY_INET6 && af != AF_INET6) ||
		    numeric(ifa->ifa_addr, buf, sizeof(buf)) == NULL)
			continue;
		a = ucl_object_typed_new(UCL_OBJECT);
		put(a, "family", ucl_object_fromstring(af == AF_INET ? "inet" :
		    "inet6"));
		put(a, "address", ucl_object_fromstring(buf));
		if (prefixlen(ifa->ifa_netmask) >= 0)
			put(a, "prefixlen", ucl_object_fromint(prefixlen(
			    ifa->ifa_netmask)));
		if ((ifa->ifa_flags & IFF_POINTOPOINT) != 0 &&
		    numeric(ifa->ifa_dstaddr, buf, sizeof(buf)) != NULL)
			put(a, "destination", ucl_object_fromstring(buf));
		else if (af == AF_INET && (ifa->ifa_flags & IFF_BROADCAST) !=
		    0 && numeric(ifa->ifa_broadaddr, buf, sizeof(buf)) != NULL)
			put(a, "broadcast", ucl_object_fromstring(buf));
		ucl_array_append((ucl_object_t *)(uintptr_t)ucl_object_lookup(o,
		    "addresses"), a);
	}
	freeifaddrs(ifap);
	if (s4 != -1)
		close(s4);
	if (s6 != -1)
		close(s6);
	step_end(w, step, true, "%d interfaces", n);
	carp_read(top, arr);
	put(top, "interfaces", arr);
	/* When the counters were read, to make rates of two readings. */
	clock_gettime(CLOCK_MONOTONIC, &ts);
	put(top, "time", ucl_object_fromint((int64_t)ts.tv_sec * 1000 +
	    ts.tv_nsec / 1000000));
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL || strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = "the interfaces are more than a reply carries";
		return (0);
	}
	rsp->json = wadopt(w, json);
	rsp->ok = true;
	return (0);
}

/*
 * "10.0.0.5/24" or "2001:db8::5/64": the family, the address without
 * its prefix length, and that length, the whole address when none is
 * given.
 */
static bool
parse_addr(struct work *w, const char *s, int *afp, const char **addrp,
    int *plenp)
{
	unsigned char	 raw[16];
	const char	*slash, *errstr;
	char		*addr;
	int		 max;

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
	*plenp = max;
	if (slash != NULL) {
		*plenp = (int)strtonum(slash + 1, 0, max, &errstr);
		if (errstr != NULL)
			return (false);
	}
	*addrp = addr;
	return (true);
}

/*
 * Has the interface its link, here: up, and its link not down (one
 * whose link state is unknown, as a loopback's, has it)?  False when it
 * could not be told.
 */
static bool
host_link(const char *ifname, bool *okp)
{
	struct ifaddrs	*ifap, *ifa;
	const struct if_data *ifd;
	bool		 found;

	if (getifaddrs(&ifap) == -1)
		return (false);
	found = false;
	for (ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family !=
		    AF_LINK || strcmp(ifa->ifa_name, ifname) != 0 ||
		    (ifd = ifa->ifa_data) == NULL)
			continue;
		found = true;
		*okp = (ifa->ifa_flags & IFF_UP) != 0 && ifd->ifi_link_state !=
		    LINK_STATE_DOWN;
	}
	freeifaddrs(ifap);
	return (found);
}

/* Is the interface up, here?  False when it could not be told. */
static bool
host_is_up(const char *ifname, bool *upp)
{
	struct ifreq	ifr;
	int		s;
	bool		ok;

	if ((s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1 &&
	    (s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1)
		return (false);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if ((ok = ioctl(s, SIOCGIFFLAGS, &ifr) == 0))
		*upp = (ifr.ifr_flags & IFF_UP) != 0;
	close(s);
	return (ok);
}

/*
 * Read an address's prefix, and its point-to-point destination when
 * requested. A successful read can find no address.
 */
static bool
host_prefix(struct work *w, const char *ifname, const char *address,
    bool with_peer, const char **out)
{
	struct ifaddrs	*ifap, *ifa;
	const char	*addr, *peer;
	char		 buf[NI_MAXHOST], want[INET6_ADDRSTRLEN], dst[NI_MAXHOST];
	unsigned char	 raw[16];
	int		 af, plen;
	bool		 ok;

	*out = NULL;
	if (!parse_addr(w, address, &af, &addr, &plen) || getifaddrs(&ifap) ==
	    -1)
		return (false);
	ok = inet_pton(af, addr, raw) == 1 &&
	    inet_ntop(af, raw, want, sizeof(want)) != NULL;
	for (ifa = ifap; ok && ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != af ||
		    (ifname != NULL && strcmp(ifa->ifa_name, ifname) != 0) ||
		    numeric(ifa->ifa_addr, buf, sizeof(buf)) == NULL)
			continue;
		buf[strcspn(buf, "%")] = '\0';
		if (strcmp(buf, want) != 0)
			continue;
		plen = prefixlen(ifa->ifa_netmask);
		if (plen < 0) {
			ok = false;
			break;
		}
		peer = NULL;
		if (with_peer && (ifa->ifa_flags & IFF_POINTOPOINT) != 0 &&
		    ifa->ifa_dstaddr != NULL && ifa->ifa_dstaddr->sa_family == af)
			peer = numeric(ifa->ifa_dstaddr, dst, sizeof(dst));
		if (with_peer && (ifa->ifa_flags & IFF_POINTOPOINT) != 0 &&
		    af == AF_INET && peer == NULL) {
			ok = false;
			break;
		}
		*out = peer == NULL ? wfmt(w, "%s/%d", addr, plen) :
		    wfmt(w, "%s/%d\t%s", addr, plen, peer);
		break;
	}
	freeifaddrs(ifap);
	return (ok && !w->oom);
}

/* With no prefix, remove an address by its bare spelling. */
static int
if_live_address(struct work *w, const char *ifname, int af, const char *addr,
    int plen, const char *destination, const char *alias, const char **errp)
{
	struct execres	 res;
	char		*argv[9];
	int		 n;

	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[n++] = (char *)(uintptr_t)ifname;
	argv[n++] = (char *)(uintptr_t)(af == AF_INET ? "inet" : "inet6");
	if (destination != NULL && af == AF_INET6) {
		argv[n++] = (char *)(uintptr_t)addr;
		argv[n++] = (char *)(uintptr_t)destination;
		argv[n++] = (char *)(uintptr_t)"prefixlen";
		argv[n++] = wfmt(w, "%d", plen);
	} else {
		argv[n++] = plen < 0 ? (char *)(uintptr_t)addr :
		    wfmt(w, "%s/%d", addr, plen);
		if (destination != NULL)
			argv[n++] = (char *)(uintptr_t)destination;
	}
	if (alias != NULL)
		argv[n++] = (char *)(uintptr_t)alias;
	argv[n] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	return (0);
}

/* The live alias, with its prefix and peer where applicable. */
int
if_alias_snapshot(struct work *w, const char *ifname, const char *addr,
    int af, struct if_alias_change *change, const char **state,
    const char **errp)
{
	const char	*before_addr;
	char		*saved, *peer;
	int		 before_af;

	change->address = addr;
	change->af = af;
	change->before_plen = -1;
	*state = ifq(w, "alias-state", ifname, addr);
	if (*state == NULL) {
		*errp = "the live address could not be read";
		return (-1);
	}
	saved = wstrndup(w, *state, strcspn(*state, "\n"));
	if ((peer = strchr(saved, '\t')) != NULL)
		*peer++ = '\0';
	if (saved[0] != '\0') {
		if (!parse_addr(w, saved, &before_af, &before_addr,
		    &change->before_plen) || before_af != af ||
		    strcmp(before_addr, addr) != 0) {
			*errp = "the live address was not listed as expected";
			return (-1);
		}
		change->peer = peer;
	}
	return (0);
}

bool
if_alias_differs(struct work *w, const char *ifname, const char *addr,
    const char *before)
{
	const char	*now;

	now = ifq(w, "alias-state", ifname, addr);
	return (now == NULL || strcmp(now, before) != 0);
}

/* Add or remove an interface alias, optionally with its boot entry. */
int
do_if_address_tracked(struct work *w, const char *ifname, const char *address,
    bool remove, bool persist, struct if_alias_change *change,
    const char **errp)
{
	const char	*addr, *before, *e, *raw;
	int		 af, plen, rc;
	bool		 safe_remove;

	if (change != NULL)
		memset(change, 0, sizeof(*change));
	/*
	 * A member of a bridge takes no address: the bridge is where the
	 * host's addresses on that network belong, and one on a member
	 * answers on some paths and not on others.  One that is there
	 * may still be taken away.
	 */
	if (!remove) {
		const char	*br;

		if ((br = bridge_holding(w, ifname)) != NULL) {
			*errp = wfmt(w, "%s is a member of %s: an address "
			    "belongs on the bridge, not on its member", ifname,
			    br);
			return (-1);
		}
	}
	if (!if_exists(w, ifname)) {
		*errp = wfmt(w, "no interface %s %s", ifname, w->jail != NULL ?
		    "in that jail" : "on this host");
		return (-1);
	}
	if (!parse_addr(w, address, &af, &addr, &plen)) {
		*errp = wfmt(w, "%s is not an IPv4 or IPv6 address, with or "
		    "without a prefix length", address);
		return (-1);
	}
	before = NULL;
	if (change != NULL && !w->dry) {
		if (if_alias_snapshot(w, ifname, addr, af, change, &before,
		    errp) != 0)
			return (-1);
		if (remove && change->before_plen < 0) {
			*errp = wfmt(w, "%s is not on %s", addr, ifname);
			return (-1);
		}
	}
	safe_remove = persist && remove && change != NULL;
	if (persist && !remove && change != NULL) {
		exec_set_secret(true);
		rc = rc_read_raw(w, wfmt(w, "ifconfig_%s_alias0",
		    rc_ifname(w, ifname)), &raw, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}
	if (safe_remove) {
		if (undo_jail_scope(w, "interface address change", errp) != 0)
			return (-1);
		exec_set_secret(true);
		rc = rc_alias_remove_prepare(w, ifname, addr, &change->kept, errp);
		exec_set_secret(false);
		if (rc != 0 || undo_jail_scope(w, "interface address change",
		    errp) != 0)
			return (-1);
	}
	/* Keeping a live alias need not remove and recreate it. */
	if (remove || before == NULL || plen != change->before_plen) {
		if (if_live_address(w, ifname, af, addr, remove ? -1 : plen,
		    !remove && before != NULL ? change->peer : NULL,
		    remove ? "-alias" : "alias", errp) != 0) {
			if (before != NULL)
				change->live = if_alias_differs(w, ifname, addr,
				    before);
			return (-1);
		}
		if (change != NULL && !w->dry)
			change->live = true;
	}
	if (!persist)
		return (0);
	if (change != NULL)
		exec_set_secret(true);
	if (safe_remove)
		rc = rc_alias_remove_apply(w, &change->kept, errp);
	else
		rc = rc_alias_tracked(w, ifname, af == AF_INET ? "inet" : "inet6",
		    addr, wfmt(w, "%s/%d", addr, plen), remove,
		    change != NULL ? &change->kept : NULL, errp);
	if (change != NULL)
		exec_set_secret(false);
	else if (rc != 0)
		(void)if_live_address(w, ifname, af, addr, remove ? plen : -1,
		    NULL, remove ? "alias" : "-alias", &e);
	return (rc);
}

int
do_if_address(struct work *w, const char *ifname, const char *address,
    bool remove, bool persist, const char **errp)
{

	return (do_if_address_tracked(w, ifname, address, remove, persist,
	    NULL, errp));
}

int
if_alias_undo_live(struct work *w, const char *ifname,
    const struct if_alias_change *change, const char **errp)
{

	return (if_live_address(w, ifname, change->af, change->address,
	    change->before_plen, change->peer, change->before_plen < 0 ?
	    "-alias" : "alias", errp));
}

/* Bring an interface up or down. */
int
do_if_state_tracked(struct work *w, const char *ifname, bool up,
    bool *attempted, const char **errp)
{
	struct execres	 res;
	char		*argv[4];

	if (!if_exists(w, ifname)) {
		*errp = wfmt(w, "no interface %s %s", ifname, w->jail != NULL ?
		    "in that jail" : "on this host");
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)(up ? "up" : "down");
	argv[3] = NULL;
	if (attempted != NULL)
		*attempted = true;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	return (0);
}

int
do_if_state(struct work *w, const char *ifname, bool up, const char **errp)
{

	return (do_if_state_tracked(w, ifname, up, NULL, errp));
}

/* Read MTU and FIBs, and either the description or the IPsec reqid. */
static bool
host_current(const char *ifname, unsigned int *mtup, int *fibp, int *tfibp,
    char *descr, size_t len, uint32_t *reqid)
{
	struct ifreq	ifr;
	char		buf[256];
	int		ok, s;

	*mtup = 0;
	*fibp = *tfibp = -1;
	if (reqid != NULL)
		*reqid = 0;
	else
		descr[0] = '\0';
	if ((s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1 &&
	    (s = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1)
		return (false);
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (ioctl(s, SIOCGIFMTU, &ifr) == 0)
		*mtup = (unsigned int)ifr.ifr_mtu;
	/* Its table, and a tunnel's for what it sends outside. */
	if (ioctl(s, SIOCGIFFIB, &ifr) == 0)
		*fibp = (int)ifr.ifr_fib;
	if (ioctl(s, SIOCGTUNFIB, &ifr) == 0)
		*tfibp = (int)ifr.ifr_fib;
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
	if (reqid != NULL) {
		ifr.ifr_data = (caddr_t)reqid;
		/* Zero is a valid read on a fresh, unbound FreeBSD clone. */
		ok = ioctl(s, IPSECGREQID, &ifr);
		close(s);
		return (ok == 0);
	}
	ifr.ifr_buffer.buffer = buf;
	ifr.ifr_buffer.length = sizeof(buf);
	if (ioctl(s, SIOCGIFDESCR, &ifr) == 0 && ifr.ifr_buffer.buffer == buf &&
	    ifr.ifr_buffer.length > 1)
		strlcpy(descr, buf, len);
	close(s);
	return (true);
}

/* A description is printable, and nothing rc.conf would read as more. */
static bool
valid_descr(const char *s)
{

	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f || strchr("\"'`$\\",
		    *s) != NULL)
			return (false);
	return (true);
}

/* ifconfig name word value, and its error. */
static int
ifset_word(struct work *w, const char *ifname, const char *word,
    const char *value, const char **errp)
{
	struct execres	 res;
	char		*argv[5];

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)word;
	argv[3] = (char *)(uintptr_t)value;
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	return (0);
}

/*
 * Set an interface's MTU, its description ("" takes it off), the
 * routing table what it receives is looked up in, a tunnel's for what
 * it sends outside, or several: what ch leaves at 0, NULL or -1 stays.
 * Kept, each is a word of ifconfig_<if> (a table of 0 is taken out of
 * it, the kernel's own).
 */
static int	 if_addressing(struct work *, const char *, const char *, bool,
		    unsigned int *, const char **);

static int
if_rc_unset(struct work *w, const char *name, const char **errp)
{

	if (rc_unset(w, name) == 0)
		return (0);
	*errp = wfmt(w, "could not unset %s", name);
	return (-1);
}

int
do_if_set_tracked(struct work *w, const char *ifname,
    const struct if_change *ch, bool persist, unsigned int *changed,
    const char **errp)
{
	const char	*descr, *name;
	int		 i;

	*changed = 0;
	descr = ch->descr;
	if (!if_exists(w, ifname)) {
		*errp = wfmt(w, "no interface %s %s", ifname, w->jail != NULL ?
		    "in that jail" : "on this host");
		return (-1);
	}
	/* ifconfig takes any text; rc.conf not what sh(1) reads as more. */
	if (descr != NULL && persist && !valid_descr(descr)) {
		*errp = "a description kept in rc.conf is plain text, without "
		    "quotes, $ or \\";
		return (-1);
	}
	if (ch->mtu != 0 && (ch->mtu < 68 || ch->mtu > 65535)) {
		*errp = "an MTU is between 68 and 65535";
		return (-1);
	}
	if (ch->mtu != 0) {
		if (ifset_word(w, ifname, "mtu", wfmt(w, "%u", ch->mtu),
		    errp) != 0)
			return (-1);
		*changed |= IF_SET_MTU;
		if (persist) {
			*changed |= IF_SET_RC;
			if (rc_word(w, ifname, "mtu", wfmt(w, "%u", ch->mtu),
			    errp) != 0)
				return (-1);
		}
	}
	for (i = 0; i < 2; i++) {
		const char	*word = i == 0 ? "fib" : "tunnelfib";
		int		 v = i == 0 ? ch->fib : ch->tunnelfib;

		if (v < 0)
			continue;
		if (ifset_word(w, ifname, word, wfmt(w, "%d", v), errp) != 0)
			return (-1);
		*changed |= i == 0 ? IF_SET_FIB : IF_SET_TUNFIB;
		if (persist) {
			*changed |= IF_SET_RC;
			if (rc_word(w, ifname, word, v != 0 ? wfmt(w, "%d",
			    v) : NULL, errp) != 0)
				return (-1);
		}
	}
	if (ch->addressing != NULL && if_addressing(w, ifname, ch->addressing,
	    persist, changed, errp) != 0)
		return (-1);
	if (descr != NULL) {
		struct execres	 res;
		char		*argv[5];

		argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
		argv[1] = (char *)(uintptr_t)ifname;
		argv[2] = (char *)(uintptr_t)(descr[0] != '\0' ? "description" :
		    "-description");
		argv[3] = descr[0] != '\0' ? (char *)(uintptr_t)descr : NULL;
		argv[4] = NULL;
		if (run_exec(w, argv, &res) != 0) {
			*errp = wtext(w, exec_error(w, &res, "ifconfig"));
			return (-1);
		}
		*changed |= IF_SET_DESCR;
		if (persist) {
			*changed |= IF_SET_RC_DESCR;
			name = wfmt(w, "ifconfig_%s_descr", rc_ifname(w, ifname));
			return (descr[0] == '\0' ? if_rc_unset(w, name, errp) :
			    rc_set(w, name, "=", descr, errp));
		}
	}
	return (0);
}

int
do_if_set(struct work *w, const char *ifname, const struct if_change *ch,
    bool persist, const char **errp)
{
	unsigned int	changed;

	return (do_if_set_tracked(w, ifname, ch, persist, &changed, errp));
}

/*
 * An interface's addressing as Arcana found it, the first time it was
 * changed (dhcp or slaac): kept in a file beside the agent's other
 * state, by jail and interface, for "was" to put back; let go when it
 * is put back, or static is chosen.
 */
#define	ADDR_WAS_FILE	"addressing-was.json"

static const char *
addr_key(struct work *w, const char *ifname)
{

	return (wfmt(w, "%s%s%s", w->jail != NULL ? w->jail : "", w->jail !=
	    NULL ? "/" : "", ifname));
}

static ucl_object_t *
addr_kept(void)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	char			*json;

	o = NULL;
	if ((json = sdwan_kept_read(ADDR_WAS_FILE)) != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_string(p, json, 0))
			o = ucl_parser_get_object(p);
		ucl_parser_free(p);
		free(json);
	}
	if (o == NULL || ucl_object_type(o) != UCL_OBJECT) {
		if (o != NULL)
			ucl_object_unref(o);
		o = ucl_object_typed_new(UCL_OBJECT);
	}
	return (o);
}

static void
addr_keep(struct work *w, ucl_object_t *all)
{
	char		*json;
	const char	*e;

	/* A dry run's: said, not kept. */
	if (w->dry && work_dry(w, step_begin(w, STEP_FILE, "write", "%s, "
	    "the addressing as it was, for was", ADDR_WAS_FILE)))
		return;
	json = (char *)ucl_object_emit(all, UCL_EMIT_JSON_COMPACT);
	e = NULL;
	if (json == NULL || sdwan_conf_write(ADDR_WAS_FILE, json, &e) != 0)
		logmsg(LOG_WARNING, "%s: %s", ADDR_WAS_FILE, e != NULL ? e :
		    "not written");
	free(json);
}

/* How the interface is addressed now, by rc.conf's words. */
int
if_addr_state(struct work *w, const char *ifname, struct addr_state *a,
    const char **errp)
{
	const char	*rcif;

	memset(a, 0, sizeof(*a));
	rcif = rc_ifname(w, ifname);
	if (rc_read(w, wfmt(w, "ifconfig_%s", rcif), &a->rc, errp) != 0 ||
	    rc_read(w, wfmt(w, "ifconfig_%s_ipv6", rcif), &a->rc6, errp) != 0)
		return (-1);
	a->dhcp = a->rc != NULL && (strstr(a->rc, "DHCP") != NULL);
	a->slaac = a->rc6 != NULL && strstr(a->rc6, "-accept_rtadv") == NULL &&
	    strstr(a->rc6, "accept_rtadv") != NULL;
	return (0);
}

/* What was kept of it let go. */
void
if_addr_forget(struct work *w, const char *ifname)
{
	ucl_object_t	*all;

	all = addr_kept();
	if (ucl_object_delete_key(all, addr_key(w, ifname)))
		addr_keep(w, all);
	ucl_object_unref(all);
}

/*
 * The interface addressed as a says: rc.conf's two lines as they were
 * (persist), and now: IPv6's accept_rtadv and rtsol, dhclient started
 * or stopped, and a static line's words given to ifconfig again.
 */
int
if_addr_restore(struct work *w, const char *ifname,
    const struct addr_state *a, bool persist, const char **errp)
{
	struct execres	 res;
	const char	*rcn, *rc6;
	char		*argv[16], *words, *word, *rest;
	int		 n;

	rcn = wfmt(w, "ifconfig_%s", rc_ifname(w, ifname));
	rc6 = wfmt(w, "ifconfig_%s_ipv6", rc_ifname(w, ifname));
	if (persist) {
		if ((a->rc == NULL ? if_rc_unset(w, rcn, errp) :
		    rc_set(w, rcn, "=", a->rc, errp)) != 0)
			return (-1);
		if ((a->rc6 == NULL ? if_rc_unset(w, rc6, errp) :
		    rc_set(w, rc6, "=", a->rc6, errp)) != 0)
			return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)"inet6";
	argv[3] = (char *)(uintptr_t)(a->slaac ? "accept_rtadv" :
	    "-accept_rtadv");
	argv[4] = (char *)(uintptr_t)(a->slaac ? "-ifdisabled" : NULL);
	argv[5] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	if (a->slaac) {
		argv[0] = (char *)(uintptr_t)opts.rtsol_bin;
		argv[1] = (char *)(uintptr_t)ifname;
		argv[2] = NULL;
		(void)run_exec(w, argv, &res);
	}
	argv[0] = (char *)(uintptr_t)opts.service_bin;
	argv[1] = (char *)(uintptr_t)"dhclient";
	argv[2] = (char *)(uintptr_t)(a->dhcp ? "restart" : "stop");
	argv[3] = (char *)(uintptr_t)ifname;
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0 && a->dhcp) {
		*errp = wtext(w, exec_error(w, &res, "service dhclient"));
		return (-1);
	}
	/* A static IPv4 line's address again: what dhclient left goes. */
	if (!a->dhcp && a->rc != NULL && strstr(a->rc, "inet ") != NULL) {
		n = 0;
		argv[n++] = (char *)(uintptr_t)opts.ifconfig_bin;
		argv[n++] = (char *)(uintptr_t)ifname;
		words = wstrdup(w, strstr(a->rc, "inet "));
		for (rest = words; (word = strsep(&rest, " ")) != NULL &&
		    n < 15; )
			if (word[0] != '\0')
				argv[n++] = word;
		argv[n] = NULL;
		if (run_exec(w, argv, &res) != 0) {
			*errp = wtext(w, exec_error(w, &res, "ifconfig"));
			return (-1);
		}
	}
	return (0);
}

/* line's words but those of drop, a space between them (w's pool). */
static char *
words_but(struct work *w, const char *line, const char *const *drop)
{
	char	*words, *word, *rest, *out;
	size_t	 i, len;

	len = strlen(line) + 1;
	out = wcalloc(w, 1, len);
	words = wstrdup(w, line);
	for (rest = words; (word = strsep(&rest, " \t")) != NULL; ) {
		if (word[0] == '\0')
			continue;
		for (i = 0; drop[i] != NULL && strcmp(word, drop[i]) != 0; i++)
			;
		if (drop[i] != NULL)
			continue;
		if (out[0] != '\0')
			strlcat(out, " ", len);
		strlcat(out, word, len);
	}
	return (out);
}

/* The kept record of an interface, as JSON (w's pool), or NULL. */
const char *
if_addr_record_get(struct work *w, const char *ifname)
{
	ucl_object_t		*all;
	const ucl_object_t	*k;
	char			*json;
	const char		*out;

	all = addr_kept();
	out = NULL;
	if ((k = ucl_object_lookup(all, addr_key(w, ifname))) != NULL &&
	    (json = (char *)ucl_object_emit(k, UCL_EMIT_JSON_COMPACT)) !=
	    NULL) {
		out = wstrdup(w, json);
		free(json);
	}
	ucl_object_unref(all);
	return (out);
}

/* That record kept again, as it was (json), or let go (NULL). */
void
if_addr_record_set(struct work *w, const char *ifname, const char *json)
{
	struct ucl_parser	*p;
	ucl_object_t		*all, *k;

	if (json == NULL) {
		if_addr_forget(w, ifname);
		return;
	}
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	k = ucl_parser_add_string(p, json, 0) ? ucl_parser_get_object(p) :
	    NULL;
	ucl_parser_free(p);
	if (k == NULL)
		return;
	all = addr_kept();
	ucl_object_replace_key(all, k, addr_key(w, ifname), 0, true);
	addr_keep(w, all);
	ucl_object_unref(all);
}

/*
 * "was": the addressing kept before Arcana first changed it, put back
 * and let go; nothing kept, nothing changes.  Only the addressing goes
 * back: DHCP's word in ifconfig_<if>, accept_rtadv in its _ipv6 line,
 * the other words as they are now (an MTU, a table set since stays); a
 * line taken away since comes back whole.
 */
static int
if_addr_was(struct work *w, const char *ifname, bool persist,
    unsigned int *changed, const char **errp)
{
	ucl_object_t		*all;
	const ucl_object_t	*k;
	struct addr_state	 a, now;
	int			 step, rc;

	all = addr_kept();
	if ((k = ucl_object_lookup(all, addr_key(w, ifname))) == NULL) {
		ucl_object_unref(all);
		step = step_begin(w, STEP_FILE, "arcana-agent",
		    "%s: its addressing before is not kept: left as it is",
		    ifname);
		step_end(w, step, true, NULL);
		return (0);
	}
	memset(&a, 0, sizeof(a));
	a.dhcp = ucl_object_toboolean(ucl_object_lookup(k, "dhcp"));
	a.slaac = ucl_object_toboolean(ucl_object_lookup(k, "slaac"));
	if (if_addr_state(w, ifname, &now, errp) != 0) {
		ucl_object_unref(all);
		return (-1);
	}
	{
		static const char *const v4[] = { "DHCP", "SYNCDHCP", NULL };
		static const char *const v6[] = { "inet6", "accept_rtadv",
		    "-accept_rtadv", NULL };
		const char	*rec4, *rec6;
		char		*rest;

		rec4 = ucl_object_lookup(k, "rc") != NULL ?
		    ucl_object_tostring_forced(ucl_object_lookup(k, "rc")) :
		    NULL;
		rec6 = ucl_object_lookup(k, "rc6") != NULL ?
		    ucl_object_tostring_forced(ucl_object_lookup(k, "rc6")) :
		    NULL;
		if (now.rc == NULL)
			a.rc = rec4 != NULL ? wstrdup(w, rec4) : NULL;
		else {
			rest = words_but(w, now.rc, v4);
			a.rc = a.dhcp ? wfmt(w, "DHCP%s%s", rest[0] != '\0' ?
			    " " : "", rest) : rest[0] != '\0' ? rest : NULL;
		}
		if (now.rc6 == NULL)
			a.rc6 = rec6 != NULL ? wstrdup(w, rec6) : a.slaac ?
			    "inet6 accept_rtadv" : NULL;
		else {
			rest = words_but(w, now.rc6, v6);
			a.rc6 = a.slaac ? wfmt(w, "inet6 %s%saccept_rtadv", rest,
			    rest[0] != '\0' ? " " : "") : rest[0] != '\0' ?
			    wfmt(w, "inet6 %s", rest) : NULL;
		}
	}
	step = step_begin(w, STEP_FILE, "arcana-agent",
	    "%s: addressed as before: %s%s%s", ifname, a.dhcp ? "DHCP" :
	    "static", a.slaac ? ", SLAAC" : "", a.rc != NULL ? wfmt(w,
	    " (ifconfig_%s=\"%s\")", rc_ifname(w, ifname), a.rc) : "");
	*changed |= IF_SET_ADDR | (persist ? IF_SET_RC | IF_SET_RC6 : 0);
	rc = if_addr_restore(w, ifname, &a, persist, errp);
	step_end(w, step, rc == 0, rc == 0 ? NULL : "%s", *errp);
	if (rc == 0) {
		*changed |= IF_SET_ADDR_RECORD;
		(void)ucl_object_delete_key(all, addr_key(w, ifname));
		addr_keep(w, all);
	}
	ucl_object_unref(all);
	return (rc);
}

/* The addressing as it is, kept unless something is already. */
static int
if_addr_record(struct work *w, const char *ifname, const char **errp)
{
	ucl_object_t		*all, *k;
	struct addr_state	 a;

	all = addr_kept();
	if (ucl_object_lookup(all, addr_key(w, ifname)) == NULL) {
		if (if_addr_state(w, ifname, &a, errp) != 0) {
			ucl_object_unref(all);
			return (-1);
		}
		k = ucl_object_typed_new(UCL_OBJECT);
		if (a.rc != NULL)
			ucl_object_insert_key(k, ucl_object_fromstring(a.rc),
			    "rc", 0, false);
		if (a.rc6 != NULL)
			ucl_object_insert_key(k, ucl_object_fromstring(a.rc6),
			    "rc6", 0, false);
		ucl_object_insert_key(k, ucl_object_frombool(a.dhcp), "dhcp",
		    0, false);
		ucl_object_insert_key(k, ucl_object_frombool(a.slaac), "slaac",
		    0, false);
		ucl_object_insert_key(all, k, addr_key(w, ifname), 0, true);
		addr_keep(w, all);
	}
	ucl_object_unref(all);
	return (0);
}

/*
 * How an interface gets its address (Mplify 119 §12.2.3.2, §12.2.3.3):
 * dhcp, dhclient(8) by the DHCP word of ifconfig_<if> in rc.conf,
 * which its rc script insists on, so kept; slaac, inet6 accept_rtadv on
 * the interface and rtsol(8) once, kept in ifconfig_<if>_ipv6; static,
 * both off, dhclient stopped; was, as it was before Arcana first set
 * dhcp or slaac on it.
 */
static int
if_addressing(struct work *w, const char *ifname, const char *how,
    bool persist, unsigned int *changed, const char **errp)
{
	struct execres	 res;
	const char	*v, *rcn, *rc6;
	char		*argv[6], *words, *word, *rest, out[600];
	bool		 dhcp, slaac;

	dhcp = strcmp(how, "dhcp") == 0;
	slaac = strcmp(how, "slaac") == 0;
	if (strcmp(how, "was") == 0)
		return (if_addr_was(w, ifname, persist, changed, errp));
	if (!dhcp && !slaac && strcmp(how, "static") != 0) {
		*errp = "addressing is dhcp, slaac, static or was";
		return (-1);
	}
	if (dhcp && !persist) {
		*errp = "DHCP on an interface is kept in rc.conf, which its "
		    "rc script reads: say persist";
		return (-1);
	}
	/* What it was before Arcana's first change, for was; a static
	 * chosen lets that go. */
	if (dhcp || slaac) {
		if (if_addr_record(w, ifname, errp) != 0)
			return (-1);
	} else
		if_addr_forget(w, ifname);
	*changed |= IF_SET_ADDR_RECORD;
	rcn = wfmt(w, "ifconfig_%s", rc_ifname(w, ifname));
	rc6 = wfmt(w, "ifconfig_%s_ipv6", rc_ifname(w, ifname));
	if (persist) {
		/* ifconfig_<if>: DHCP first, or neither word. */
		*changed |= IF_SET_RC;
		out[0] = '\0';
		if (dhcp)
			strlcpy(out, "DHCP", sizeof(out));
		words = wstrdup(w, (v = rc_get(w, rcn)) != NULL ? v : "");
		for (rest = words; (word = strsep(&rest, " ")) != NULL; ) {
			if (word[0] == '\0' || strcmp(word, "DHCP") == 0 ||
			    strcmp(word, "SYNCDHCP") == 0 || strcmp(word,
			    "NOAUTO") == 0)
				continue;
			if (strlen(out) + strlen(word) + 2 < sizeof(out))
				snprintf(out + strlen(out), sizeof(out) -
				    strlen(out), "%s%s", out[0] != '\0' ? " " :
				    "", word);
		}
		if ((out[0] == '\0' ? if_rc_unset(w, rcn, errp) :
		    rc_set(w, rcn, "=", out, errp)) != 0)
			return (-1);
		/* ifconfig_<if>_ipv6: inet6 accept_rtadv, or without it. */
		*changed |= IF_SET_RC6;
		out[0] = '\0';
		words = wstrdup(w, (v = rc_get(w, rc6)) != NULL ? v : "");
		for (rest = words; (word = strsep(&rest, " ")) != NULL; ) {
			if (word[0] == '\0' || strcmp(word, "accept_rtadv") == 0
			    || strcmp(word, "-accept_rtadv") == 0 || strcmp(word,
			    "inet6") == 0)
				continue;
			if (strlen(out) + strlen(word) + 2 < sizeof(out))
				snprintf(out + strlen(out), sizeof(out) -
				    strlen(out), "%s%s", out[0] != '\0' ? " " :
				    "", word);
		}
		if (slaac)
			snprintf(out + strlen(out), sizeof(out) - strlen(out),
			    "%sinet6 accept_rtadv", out[0] != '\0' ? " " : "");
		else if (out[0] != '\0')
			memmove(out, wfmt(w, "inet6 %s", out), strlen(out) + 7);
		if ((out[0] == '\0' ? if_rc_unset(w, rc6, errp) :
		    rc_set(w, rc6, "=", out, errp)) != 0)
			return (-1);
	}
	/* Now: the kernel's flag, and the daemons. */
	*changed |= IF_SET_ADDR;
	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)"inet6";
	argv[3] = (char *)(uintptr_t)(slaac ? "accept_rtadv" : "-accept_rtadv");
	argv[4] = (char *)(uintptr_t)(slaac ? "-ifdisabled" : NULL);
	argv[5] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	if (slaac) {
		argv[0] = (char *)(uintptr_t)opts.rtsol_bin;
		argv[1] = (char *)(uintptr_t)ifname;
		argv[2] = NULL;
		if (run_exec(w, argv, &res) != 0) {
			*errp = wtext(w, exec_error(w, &res, "rtsol"));
			return (-1);
		}
	}
	argv[0] = (char *)(uintptr_t)opts.service_bin;
	argv[1] = (char *)(uintptr_t)"dhclient";
	argv[2] = (char *)(uintptr_t)(dhcp ? "restart" : "stop");
	argv[3] = (char *)(uintptr_t)ifname;
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0 && dhcp) {
		*errp = wtext(w, exec_error(w, &res, "service dhclient"));
		return (-1);
	}
	return (0);
}

/*
 * The interfaces that can be made, and what making one takes: a tunnel
 * has two outer ends, a VXLAN an identifier and may have them, a VLAN
 * a tag and the interface it rides, a bridge may take a member in.
 */
enum { CL_PLAIN, CL_TUNNEL, CL_VXLAN, CL_VLAN, CL_BRIDGE, CL_PAIR };

static const struct {
	const char	*type;
	int		 how;
} cloners[] = {
	{ "epair", CL_PAIR }, { "gif", CL_TUNNEL }, { "gre", CL_TUNNEL },
	{ "ipsec", CL_TUNNEL }, { "me", CL_TUNNEL }, { "vxlan", CL_VXLAN },
	{ "vlan", CL_VLAN }, { "bridge", CL_BRIDGE }, { "lagg", CL_PLAIN },
	{ "tap", CL_PLAIN }, { "tun", CL_PLAIN }, { "lo", CL_PLAIN },
	{ "wg", CL_PLAIN }, { "ovpn", CL_PLAIN },
};

/* The kind of the cloner name is of, "gif" or "gif3"; -1 for none. */
static int
cloner_of(const char *name)
{
	size_t	i, len;

	for (i = 0; i < nitems(cloners); i++) {
		len = strlen(cloners[i].type);
		if (strncmp(name, cloners[i].type, len) == 0 &&
		    name[len + strspn(name + len, "0123456789")] == '\0')
			return (cloners[i].how);
	}
	return (-1);
}

/* An address alone, of either family; no option, no name. */
static bool
plain_addr(const char *s)
{
	unsigned char	raw[16];

	return (inet_pton(AF_INET, s, raw) == 1 || inet_pton(AF_INET6, s,
	    raw) == 1);
}

/* What rc.conf lists in cloned_interfaces: an epair without its side. */
static const char *
clone_base(struct work *w, const char *name)
{
	size_t	len;

	len = strlen(name);
	if (strncmp(name, "epair", 5) == 0 && len > 5 && (name[len - 1] ==
	    'a' || name[len - 1] == 'b'))
		return (wstrndup(w, name, len - 1));
	return (name);
}

/* Whether name is one a cloner makes ("gif3", "epair0a"); its base,
 * as cloned_interfaces lists it, in *basep. */
bool
if_clonable(struct work *w, const char *name, const char **basep)
{
	const char	*base = clone_base(w, name);

	if (basep != NULL)
		*basep = base;
	return (cloner_of(base) != -1);
}

/* Destroy a cloned interface; with persist, forget it in rc.conf. */
int
do_if_destroy_tracked(struct work *w, const char *ifname, bool persist,
    struct if_destroy_change *change, const char **errp)
{
	struct execres	 res;
	const char	*base, *e, **rcerr;
	char		*argv[4];
	size_t		 i;

	if (change != NULL) {
		change->attempted = 0;
		change->flags = 0;
	}
	rcerr = change != NULL ? errp : NULL;
	base = clone_base(w, ifname);
	if (cloner_of(base) == -1) {
		*errp = wfmt(w, "%s is not an interface that was made: only "
		    "cloned ones are destroyed", ifname);
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)"destroy";
	argv[3] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		if (change != NULL && res.status > 0)
			change->flags |= IF_DESTROY_LIVE_FAILED;
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	if (change != NULL && !w->dry)
		change->flags |= IF_DESTROY_LIVE;
	if (persist) {
		e = NULL;
		if (change != NULL && !w->dry)
			change->flags |= IF_DESTROY_CLONE_LIST;
		if (rc_set(w, "cloned_interfaces", "-=", base, &e) != 0 &&
		    rcerr != NULL) {
			*errp = e;
			return (-1);
		}
		wg_forget(w, ifname);
		/* A safe job forgets only the variables it can restore. */
		if (change != NULL && !w->dry) {
			for (i = 0; i < change->nsaved; i++) {
				change->attempted = i + 1;
				if (if_rc_unset(w, change->saved[i].key,
				    errp) != 0)
					return (-1);
			}
			return (0);
		}
		/* Of a pair, both sides: whichever was named. */
		if (base != ifname) {
			if (rc_forget_if(w, wfmt(w, "%sa", base), rcerr) != 0 ||
			    rc_forget_if(w, wfmt(w, "%sb", base), rcerr) != 0)
				return (-1);
		} else if (rc_forget_if(w, ifname, rcerr) != 0)
			return (-1);
	}
	return (0);
}

int
do_if_destroy(struct work *w, const char *ifname, bool persist,
    const char **errp)
{

	return (do_if_destroy_tracked(w, ifname, persist, NULL, errp));
}

int
if_create_undo(struct work *w, const char *name,
    const struct if_create_change *change, const char **errp)
{
	const char	*e;
	size_t		 i;
	int		 rc;

	*errp = NULL;
	if ((name != NULL || change->attempted != 0) &&
	    undo_jail_scope(w, "interface creation", errp) != 0)
		return (-1);
	if (!w->dry && name != NULL && change->gre_udp &&
	    (change->gre_index == 0 || if_index(w, name) != change->gre_index)) {
		*errp = "cannot verify the GRE clone's identity for rollback";
		return (-1);
	}
	rc = name != NULL ? do_if_destroy(w, name, false, errp) : 0;
	for (i = 0; i < change->attempted; i++) {
		if (rc_restore_override(w, &change->boot[i].saved,
		    change->boot[i].assigned, NULL, "interface creation",
		    &e) != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp != NULL ? -1 : rc);
}

struct clone_setting {
	const char	*name;
	const char	*op;
	const char	*value;
};

/* Read every override first and record which writes were attempted. */
static int
clone_keep(struct work *w, const struct clone_setting *settings, size_t n,
    struct if_create_change *change, const char **errp)
{
	const struct clone_setting	*s;
	const char			*effective, *before, *assigned, *raw;
	size_t				 i, k;
	int				 rc;
	bool				 append;

	for (i = 0, k = 0; i < n; i++) {
		s = &settings[i];
		if (s->value == NULL)
			continue;
		append = strcmp(s->op, "+=") == 0;
		raw = NULL;
		exec_set_secret(true);
		rc = rc_read_override(w, s->name, &effective, &before, errp);
		if (rc == 0 && append)
			rc = rc_read_raw(w, s->name, &raw, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
		assigned = s->value;
		if (append) {
			/* sysrc += merges the raw words. Restoring the
			 * expanded value would overwrite an expression. */
			if (!rc_same(raw, effective) || !rc_value_ok(raw)) {
				*errp = wfmt(w, "%s cannot be put back through "
				    "sysrc after appending", s->name);
				return (-1);
			}
			assigned = rc_list_append(w, raw, s->value);
		}
		change->boot[k].saved.key = (char *)(uintptr_t)s->name;
		change->boot[k].saved.value = (char *)(uintptr_t)before;
		change->boot[k].assigned = assigned;
		k++;
	}
	for (i = 0; i < n; i++) {
		s = &settings[i];
		if (s->value == NULL)
			continue;
		if (!w->dry)
			change->attempted++;
		if (rc_set(w, s->name, s->op, s->value, errp) != 0)
			return (-1);
	}
	return (0);
}

/*
 * Read back GRE's numeric endpoints, including compressed IPv6 spellings.
 */
static bool
gre_endpoint(const ucl_object_t *ends, const char *key, const char *want)
{
	unsigned char	 actual[16], expected[16];
	const char	*addr;
	int		 af;

	addr = ucl_object_tostring(ucl_object_lookup(ends, key));
	if (want == NULL)
		return (addr == NULL);
	af = strchr(want, ':') != NULL ? AF_INET6 : AF_INET;
	return (addr != NULL && inet_pton(af, want, expected) == 1 &&
	    inet_pton(af, addr, actual) == 1 &&
	    memcmp(actual, expected, af == AF_INET ? 4 : 16) == 0);
}

static bool
gre_udp_readback(struct work *w, const char *name, const struct arc_job_spec *sp)
{
	ucl_object_t		*o;
	const ucl_object_t	*port, *ends;
	bool			 ok;

	if (if_snapshot(w, name, &o) != 0 || o == NULL)
		return (false);
	port = ucl_object_lookup(o, "udpport");
	ends = ucl_object_lookup(o, "tunnel");
	ok = ucl_object_toboolean(ucl_object_lookup(o, "udpencap")) &&
	    port != NULL && ucl_object_type(port) == UCL_INT &&
	    ucl_object_toint(port) == (sp->has_udpport ? sp->udpport : 0) &&
	    gre_endpoint(ends, "local", sp->tunnel_local) &&
	    gre_endpoint(ends, "remote", sp->tunnel_remote);
	ucl_object_unref(o);
	return (ok);
}

/*
 * Create a cloned interface and set it up, step by step as one would
 * by hand; what cannot be finished is destroyed again.  *namep is the
 * name it got.
 */
static int
if_create(struct work *w, const struct arc_job_spec *sp, bool restoring,
    const char **namep, struct if_create_change *change, const char **errp)
{
	struct if_create_change	 local;
	struct execres		 res;
	const char		*name, *addr, *rcif, *rcvar, *before, *e, *boot;
	const char		*gre_boot;
	char			*argv[12], *create, *alias;
	int			 how, n, af, plen, rc;
	long			 first, last;
	bool			 six, tunnel;

	if (change == NULL)
		change = &local;
	change->attempted = 0;
	change->gre_udp = sp->udpencap;
	change->gre_index = 0;
	*namep = NULL;
	if ((how = cloner_of(sp->interface)) == -1) {
		*errp = wfmt(w, "%s is not an interface that can be made: "
		    "epair, gif, gre, ipsec, me, vxlan, vlan, bridge, lagg, "
		    "tap, tun, lo, wg or ovpn, with or without a unit",
		    sp->interface);
		return (-1);
	}
	if ((sp->tunnel_local != NULL && !plain_addr(sp->tunnel_local)) ||
	    (sp->tunnel_remote != NULL && !plain_addr(sp->tunnel_remote))) {
		*errp = "a tunnel's ends are addresses";
		return (-1);
	}
	if ((sp->tunnel_local != NULL) != (sp->tunnel_remote != NULL) ||
	    (!restoring && how == CL_TUNNEL && sp->tunnel_local == NULL)) {
		*errp = "a tunnel needs both its ends: tunnel-local and "
		    "tunnel-remote";
		return (-1);
	}
	if (sp->tunnel_local != NULL && how != CL_TUNNEL && how != CL_VXLAN) {
		*errp = "only a tunnel has tunnel ends";
		return (-1);
	}
	tunnel = how == CL_TUNNEL && sp->tunnel_local != NULL;
	/*
	 * Both ends of one family; IPv6 ones are said so to ifconfig(8),
	 * which takes the tunnel's ends as IPv4 otherwise, and prints its
	 * refusal yet ends well.
	 */
	six = false;
	if (sp->tunnel_local != NULL && sp->tunnel_remote != NULL) {
		six = strchr(sp->tunnel_local, ':') != NULL;
		if (six != (strchr(sp->tunnel_remote, ':') != NULL)) {
			*errp = "a tunnel's ends are both IPv4 or both IPv6";
			return (-1);
		}
	}
	if (sp->has_reqid && (strncmp(sp->interface, "ipsec", 5) != 0 ||
	    sp->interface[5 + strspn(sp->interface + 5, "0123456789")] !=
	    '\0' || sp->reqid < 1 || sp->reqid > 16383)) {
		*errp = "a reqid, from 1 to 16383, is an ipsec interface's";
		return (-1);
	}
	if (sp->has_udpport && !sp->udpencap) {
		*errp = "udpport requires udpencap";
		return (-1);
	}
	if (sp->udpencap && (how != CL_TUNNEL || strncmp(sp->interface,
	    "gre", 3) != 0)) {
		*errp = "udpencap is available only on GRE interfaces";
		return (-1);
	}
	if (sp->has_udpport) {
		first = sysctl_int_here(w, "net.inet.ip.portrange.hifirst");
		last = sysctl_int_here(w, "net.inet.ip.portrange.hilast");
		if (first <= 0 || last < first || last > UINT16_MAX) {
			*errp = "cannot read the target's GRE high ephemeral port range";
			return (-1);
		}
		if (sp->udpport < (uint32_t)first || sp->udpport > (uint32_t)last) {
			*errp = wfmt(w, "GRE UDP source port must be in the target's "
			    "high ephemeral range (%ld to %ld)", first, last);
			return (-1);
		}
	}
	if (how == CL_VLAN && (!sp->has_id || sp->id < 1 || sp->id > 4094 ||
	    sp->parent == NULL)) {
		*errp = "a vlan needs its tag, 1 to 4094, and the interface "
		    "it rides";
		return (-1);
	}
	if (how == CL_VXLAN && (!sp->has_id || sp->id > 16777215)) {
		*errp = "a vxlan needs its identifier, up to 16777215";
		return (-1);
	}
	if (sp->parent != NULL && !if_exists(w, sp->parent)) {
		*errp = wfmt(w, "no interface %s on this host", sp->parent);
		return (-1);
	}
	if (sp->description != NULL && !valid_descr(sp->description)) {
		*errp = "a description is plain text, without quotes, $ or \\";
		return (-1);
	}
	addr = NULL;
	af = AF_UNSPEC;
	plen = 0;
	if (sp->address != NULL && !parse_addr(w, sp->address, &af, &addr,
	    &plen)) {
		*errp = wfmt(w, "%s is not an IPv4 or IPv6 address, with or "
		    "without a prefix length", sp->address);
		return (-1);
	}
	if (sp->destination != NULL && (addr == NULL || (!restoring &&
	    !plain_addr(sp->destination)))) {
		*errp = "the far end's inner address is an address, and "
		    "comes with this end's";
		return (-1);
	}

	if (sp->persist && strncmp(sp->interface, "wg", 2) != 0) {
		exec_set_secret(true);
		rc = rc_read_raw(w, "cloned_interfaces", &before, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}

	/* What is given at its creation, and kept as create_args. */
	create = NULL;
	if (how == CL_VLAN)
		create = wfmt(w, "vlan %u vlandev %s", sp->id, sp->parent);
	else if (sp->has_reqid)
		create = wfmt(w, "reqid %u", sp->reqid);
	else if (how == CL_VXLAN)
		create = sp->tunnel_local != NULL && sp->tunnel_remote != NULL ?
		    wfmt(w, "vxlanid %u vxlanlocal %s vxlanremote %s", sp->id,
		    sp->tunnel_local, sp->tunnel_remote) : wfmt(w,
		    "vxlanid %u", sp->id);
	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[n++] = (char *)(uintptr_t)sp->interface;
	argv[n++] = (char *)(uintptr_t)"create";
	if (sp->has_reqid) {
		argv[n++] = (char *)(uintptr_t)"reqid";
		argv[n++] = wfmt(w, "%u", sp->reqid);
	} else if (how == CL_VLAN) {
		argv[n++] = (char *)(uintptr_t)"vlan";
		argv[n++] = wfmt(w, "%u", sp->id);
		argv[n++] = (char *)(uintptr_t)"vlandev";
		argv[n++] = (char *)(uintptr_t)sp->parent;
	} else if (how == CL_VXLAN) {
		argv[n++] = (char *)(uintptr_t)"vxlanid";
		argv[n++] = wfmt(w, "%u", sp->id);
		if (sp->tunnel_local != NULL && sp->tunnel_remote != NULL) {
			argv[n++] = (char *)(uintptr_t)"vxlanlocal";
			argv[n++] = (char *)(uintptr_t)sp->tunnel_local;
			argv[n++] = (char *)(uintptr_t)"vxlanremote";
			argv[n++] = (char *)(uintptr_t)sp->tunnel_remote;
		}
	}
	argv[n] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	/* ifconfig prints the name it made: gif0, or epair0a of a pair. */
	name = res.out != NULL ? wstrndup(w, res.out, strcspn(res.out,
	    " \t\n")) : "";
	if (name[0] == '\0' || cloner_of(clone_base(w, name)) == -1)
		name = how == CL_PAIR && sp->interface[strlen(sp->interface) -
		    1] != 'a' ? wfmt(w, "%sa", sp->interface) : sp->interface;
	*namep = name;
	if (sp->udpencap && !w->dry &&
	    (change->gre_index = if_index(w, name)) == 0) {
		e = "cannot identify the created GRE interface";
		goto undo_said;
	}
	/* What rc.conf sets up under that name already is not replaced. */
	rcif = rc_ifname(w, name);
	rcvar = wfmt(w, "ifconfig_%s", rcif);
	if (sp->persist) {
		if (rc_read(w, rcvar, &before, &e) != 0)
			goto undo_said;
		if (before != NULL && before[0] != '\0') {
			e = wfmt(w, "rc.conf sets up %s already: take that out "
			    "first, or do not keep this one", name);
			goto undo_said;
		}
	}

	argv[1] = (char *)(uintptr_t)name;
	/*
	 * Its tables first: an address added after is routed in the
	 * interface's table, and a tunnel's ends are looked up in its own.
	 */
	if (sp->has_fib && ifset_word(w, name, "fib", wfmt(w, "%u", sp->fib),
	    &e) != 0)
		goto undo_said;
	if (sp->has_tunnelfib && ifset_word(w, name, "tunnelfib", wfmt(w,
	    "%u", sp->tunnelfib), &e) != 0)
		goto undo_said;
	if (tunnel) {
		n = 2;
		if (six)
			argv[n++] = (char *)(uintptr_t)"inet6";
		argv[n++] = (char *)(uintptr_t)"tunnel";
		argv[n++] = (char *)(uintptr_t)sp->tunnel_local;
		argv[n++] = (char *)(uintptr_t)sp->tunnel_remote;
		argv[n] = NULL;
		if (run_exec(w, argv, &res) != 0)
			goto undo;
	}
	if (sp->udpencap) {
		if (ifset_word(w, name, "udpencap", NULL, &e) != 0 ||
		    (sp->has_udpport && ifset_word(w, name, "udpport",
		    wfmt(w, "%u", sp->udpport), &e) != 0))
			goto undo_said;
		if (!w->dry && !gre_udp_readback(w, name, sp)) {
			e = "GRE UDP settings or tunnel endpoints did not read back";
			goto undo_said;
		}
	}
	if (how == CL_BRIDGE && sp->parent != NULL) {
		argv[2] = (char *)(uintptr_t)"addm";
		argv[3] = (char *)(uintptr_t)sp->parent;
		argv[4] = NULL;
		if (run_exec(w, argv, &res) != 0)
			goto undo;
	}
	alias = NULL;
	if (addr != NULL) {
		if (sp->destination != NULL && af == AF_INET6) {
			if (!restoring)
				plen = 128;
			alias = wfmt(w, "inet6 %s %s prefixlen %d", addr,
			    sp->destination, plen);
		} else {
			alias = wfmt(w, "%s %s/%d%s%s", af == AF_INET ? "inet" :
			    "inet6", addr, plen, sp->destination != NULL ?
			    " " : "", sp->destination != NULL ?
			    sp->destination : "");
		}
		if (if_live_address(w, name, af, addr, plen, sp->destination,
		    NULL, &e) != 0)
			goto undo_said;
	}
	if (sp->has_mtu && sp->mtu != 0) {
		if (sp->mtu < 68 || sp->mtu > 65535) {
			e = "an MTU is between 68 and 65535";
			goto undo_said;
		}
		argv[2] = (char *)(uintptr_t)"mtu";
		argv[3] = wfmt(w, "%u", sp->mtu);
		argv[4] = NULL;
		if (run_exec(w, argv, &res) != 0)
			goto undo;
	}
	if (sp->description != NULL && sp->description[0] != '\0') {
		argv[2] = (char *)(uintptr_t)"description";
		argv[3] = (char *)(uintptr_t)sp->description;
		argv[4] = NULL;
		if (run_exec(w, argv, &res) != 0)
			goto undo;
	}
	if (!restoring) {
		argv[2] = (char *)(uintptr_t)"up";
		argv[3] = NULL;
		if (run_exec(w, argv, &res) != 0)
			goto undo;
	}
	if (!sp->persist)
		return (0);
	/*
	 * A WireGuard interface is kept another way, once it has its key:
	 * written for wg-quick(8), which makes the interface itself.
	 */
	if (!wg_base() && strncmp(name, "wg", 2) == 0)
		return (0);

	/*
	 * ifconfig takes the address family before any commands. Set the
	 * tables next, before configuring the tunnel and its addresses.
	 */
	gre_boot = !sp->udpencap ? "" : !sp->has_udpport ? "udpencap " :
	    wfmt(w, "udpencap udpport %u ", sp->udpport);
	boot = wfmt(w, "%s%s%s%s%s%s%s%s%s%s%sup",
	    tunnel && six ? "inet6 " : "",
	    sp->has_fib && sp->fib != 0 ? wfmt(w, "fib %u ", sp->fib) : "",
	    sp->has_tunnelfib && sp->tunnelfib != 0 ?
	    wfmt(w, "tunnelfib %u ", sp->tunnelfib) : "",
	    tunnel ? "tunnel " : "", tunnel ? sp->tunnel_local : "",
	    tunnel ? " " : "", tunnel ? sp->tunnel_remote : "",
	    tunnel ? " " : "", gre_boot,
	    how == CL_BRIDGE && sp->parent != NULL ? wfmt(w,
	    "addm %s ", sp->parent) : "", sp->has_mtu && sp->mtu != 0 ?
	    wfmt(w, "mtu %u ", sp->mtu) : "");
	{
		const struct clone_setting settings[] = {
			{ "cloned_interfaces", "+=", clone_base(w, name) },
			{ wfmt(w, "create_args_%s", rcif), "=", create },
			{ rcvar, "=", boot },
			{ wfmt(w, "ifconfig_%s_alias0", rcif), "=", alias },
			{ wfmt(w, "ifconfig_%s_descr", rcif), "=",
			    sp->description != NULL && sp->description[0] !=
			    '\0' ? sp->description : NULL },
		};

		_Static_assert(nitems(settings) == nitems(change->boot),
		    "clone boot settings must fit rollback");
		if (clone_keep(w, settings, nitems(settings), change, &e) != 0)
			goto undo_said;
	}
	return (0);
undo:
	e = wtext(w, exec_error(w, &res, "ifconfig"));
undo_said:
	*errp = e;
	if (if_create_undo(w, name, change, &e) != 0)
		*errp = wfmt(w, "%s. Clone rollback failed: %s", *errp, e);
	else {
		*namep = NULL;
		change->attempted = 0;
	}
	return (-1);
}

int
do_if_create_tracked(struct work *w, const struct arc_job_spec *sp,
    const char **namep, struct if_create_change *change, const char **errp)
{

	return (if_create(w, sp, false, namep, change, errp));
}

int
do_if_create(struct work *w, const struct arc_job_spec *sp,
    const char **namep, const char **errp)
{

	return (do_if_create_tracked(w, sp, namep, NULL, errp));
}

/*
 * Does this host have the address sa on an interface, and which?  An
 * IPv4 address inside an IPv6 one is taken out of it first.
 */
bool
if_owning(const struct sockaddr *sa, char *ifname, size_t len)
{
	struct ifaddrs			*ifap, *ifa;
	const struct sockaddr_in6	*s6;
	struct in_addr			 v4;
	bool				 found, mapped;

	mapped = false;
	if (sa->sa_family == AF_INET)
		v4 = ((const struct sockaddr_in *)(const void *)sa)->sin_addr;
	else if (sa->sa_family == AF_INET6) {
		s6 = (const struct sockaddr_in6 *)(const void *)sa;
		if ((mapped = IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)))
			memcpy(&v4, &s6->sin6_addr.s6_addr[12], sizeof(v4));
	} else
		return (false);
	if (getifaddrs(&ifap) == -1)
		return (false);
	found = false;
	for (ifa = ifap; ifa != NULL && !found; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL)
			continue;
		if (ifa->ifa_addr->sa_family == AF_INET &&
		    (sa->sa_family == AF_INET || mapped))
			found = ((const struct sockaddr_in *)(const void *)
			    ifa->ifa_addr)->sin_addr.s_addr == v4.s_addr;
		else if (ifa->ifa_addr->sa_family == AF_INET6 &&
		    sa->sa_family == AF_INET6 && !mapped)
			found = memcmp(&((const struct sockaddr_in6 *)
			    (const void *)ifa->ifa_addr)->sin6_addr,
			    &((const struct sockaddr_in6 *)(const void *)sa)->
			    sin6_addr, sizeof(struct in6_addr)) == 0;
		if (found)
			strlcpy(ifname, ifa->ifa_name, len);
	}
	freeifaddrs(ifap);
	return (found);
}

/*
 * The counters of the interfaces named (names, a comma-separated list)
 * from their if_data (getifaddrs(3), as netstat -ibn reads them): a line
 * each one there, its name and ibytes ipackets imcasts iqdrops ierrors
 * noproto obytes opackets omcasts oqdrops oerrors.  malloc(3)ed; NULL
 * when it cannot be told.
 */
static char *
counters_text(const char *names)
{
	struct ifaddrs		*ifap, *ifa;
	const struct if_data	*d;
	char			*out = NULL, *p, *n, *list;
	size_t			 len = 0;
	FILE			*fp;
	bool			 want;

	if ((list = strdup(names)) == NULL)
		return (NULL);
	if (getifaddrs(&ifap) == -1) {
		free(list);
		return (NULL);
	}
	if ((fp = open_memstream(&out, &len)) == NULL) {
		freeifaddrs(ifap);
		free(list);
		return (NULL);
	}
	for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family !=
		    AF_LINK || (d = ifa->ifa_data) == NULL)
			continue;
		want = false;
		for (p = list; !want && p != NULL; ) {
			n = p;
			if ((p = strchr(p, ',')) != NULL)
				*p = '\0';
			want = strcmp(n, ifa->ifa_name) == 0;
			if (p != NULL)
				*p++ = ',';
		}
		if (!want)
			continue;
		fprintf(fp, "%s %ju %ju %ju %ju %ju %ju %ju %ju %ju %ju %ju\n",
		    ifa->ifa_name, (uintmax_t)d->ifi_ibytes,
		    (uintmax_t)d->ifi_ipackets, (uintmax_t)d->ifi_imcasts,
		    (uintmax_t)d->ifi_iqdrops, (uintmax_t)d->ifi_ierrors,
		    (uintmax_t)d->ifi_noproto, (uintmax_t)d->ifi_obytes,
		    (uintmax_t)d->ifi_opackets, (uintmax_t)d->ifi_omcasts,
		    (uintmax_t)d->ifi_oqdrops, (uintmax_t)d->ifi_oerrors);
	}
	freeifaddrs(ifap);
	free(list);
	if (fclose(fp) != 0) {
		free(out);
		return (NULL);
	}
	return (out);
}

/*
 * The routes of the FIBs named (fibs, a comma-separated list), as
 * netlink(4) dumps them: a line each FIB it could read, the FIB, its
 * IPv4 routes and its IPv6 routes.  malloc(3)ed; NULL for no memory.
 */
static char *
routes_text(const char *fibs)
{
	char		*out = NULL, *e;
	const char	*p;
	size_t		 len = 0;
	uint32_t	 n4, n6;
	unsigned long	 fib;
	FILE		*fp;

	if ((fp = open_memstream(&out, &len)) == NULL)
		return (NULL);
	for (p = fibs; *p != '\0'; p = *e == ',' ? e + 1 : e) {
		fib = strtoul(p, &e, 10);
		if (e == p || (*e != ',' && *e != '\0'))
			break;
		if (fib > 65535 || rt_count((int)fib, AF_INET, &n4) != 0 ||
		    rt_count((int)fib, AF_INET6, &n6) != 0)
			continue;
		fprintf(fp, "%lu %u %u\n", fib, n4, n6);
	}
	if (fclose(fp) != 0) {
		free(out);
		return (NULL);
	}
	return (out);
}

/* A preparatory clone may not have addresses or be in use by any FIB. */
static bool
ipsec_unused(const char *ifname, const char *arg, bool bound)
{
	struct ifaddrs	*head, *a;
	const char	*err;
	unsigned int	 idx;
	bool		 found;

	idx = (unsigned int)strtonum(arg, 1, UINT_MAX, &err);
	if (err != NULL || if_nametoindex(ifname) != idx ||
	    rt_if_unused(idx) != 0 || getifaddrs(&head) != 0)
		return (false);
	found = false;
	for (a = head; a != NULL; a = a->ifa_next) {
		if (strcmp(a->ifa_name, ifname) != 0)
			continue;
		if (a->ifa_addr == NULL || a->ifa_addr->sa_family != AF_LINK ||
		    (a->ifa_flags & IFF_UP) != 0 ||
		    (!bound && (a->ifa_flags & IFF_DRV_RUNNING) != 0) ||
		    ((struct sockaddr_dl *)(void *)a->ifa_addr)->sdl_index != idx) {
			found = false;
			break;
		}
		found = true;
	}
	freeifaddrs(head);
	return (found && if_nametoindex(ifname) == idx);
}

/* if_nametoindex() also returns zero when enumeration failed. */
static bool
host_index_known(const char *name, unsigned int *index)
{
	struct ifaddrs *all, *ifa;

	*index = if_nametoindex(name);
	if (*index != 0)
		return (true);
	if (getifaddrs(&all) != 0)
		return (false);
	for (ifa = all; ifa != NULL; ifa = ifa->ifa_next)
		if (ifa->ifa_addr != NULL &&
		    ifa->ifa_addr->sa_family == AF_LINK &&
		    strcmp(ifa->ifa_name, name) == 0) {
			*index = ((struct sockaddr_dl *)(void *)ifa->ifa_addr)->sdl_index;
			freeifaddrs(all);
			return (*index != 0);
		}
	freeifaddrs(all);
	return (true);
}

static bool
host_removal_absent(const char *name, const char *arg)
{
	struct if_nameindex	*names, *p;
	const char		*err;
	unsigned int		 index;
	bool			 absent;

	index = (unsigned int)strtonum(arg, 1, UINT_MAX, &err);
	if (err != NULL || (names = if_nameindex()) == NULL)
		return (false);
	for (p = names; p->if_index != 0 && p->if_name != NULL; p++)
		if (p->if_index == index || strcmp(p->if_name, name) == 0)
			break;
	absent = p->if_index == 0 && p->if_name == NULL;
	if_freenameindex(names);
	return (absent && rt_if_unused(index) == 0);
}

/*
 * What the daemon asks of the interfaces in its own process, answered
 * as text: the same question is put to the helper when it is about a
 * jail.  what is interfaces (arg the family), exists, current, ipsec-current, up,
 * prefix (arg the address), counters (arg the interfaces) or routes
 * (arg the FIBs).  malloc(3)ed; NULL when it cannot be told.
 */
char *
ifq_text(const char *what, const char *ifname, const char *arg)
{
	struct net_rsp	 rsp;
	struct work		 w;
	const char		*s;
	char			*out, descr[256];
	unsigned int		 mtu;
	int			 fib, tfib;
	bool			 up;

	work_init(&w);
	out = NULL;
	if (strcmp(what, "interfaces") == 0) {
		memset(&rsp, 0, sizeof(rsp));
		do_interfaces(&w, arg != NULL ? (uint8_t)atoi(arg) :
		    ARC_NET_FAMILY_ALL, &rsp);
		if (rsp.ok && rsp.json != NULL)
			out = strdup(rsp.json);
	} else if (strcmp(what, "counters") == 0 && arg != NULL) {
		out = counters_text(arg);
	} else if (strcmp(what, "routes") == 0 && arg != NULL) {
		out = routes_text(arg);
	} else if (strcmp(what, "plugins") == 0) {
		/* The plugins' programs, as this jail sees its files. */
		if (asprintf(&out, "%u", plugins_here()) == -1)
			out = NULL;
	} else if (ifname == NULL && strcmp(what, "prefix") != 0) {
		;
	} else if (strcmp(what, "exists") == 0) {
		out = strdup(if_nametoindex(ifname) != 0 ? "1" : "0");
	} else if (strcmp(what, "index") == 0) {
		unsigned int index;

		if (host_index_known(ifname, &index) &&
		    asprintf(&out, "%u", index) == -1)
			out = NULL;
	} else if (strcmp(what, "interface-absent") == 0 && arg != NULL) {
		if (host_removal_absent(ifname, arg))
			out = strdup("absent");
	} else if ((strcmp(what, "ipsec-unused") == 0 ||
	    strcmp(what, "ipsec-idle") == 0 ||
	    strcmp(what, "interface-idle") == 0) && arg != NULL) {
		if (ipsec_unused(ifname, arg, strcmp(what, "ipsec-unused") != 0))
			out = strdup("unused");
	} else if (strcmp(what, "ipsec-current") == 0) {
		unsigned int	 idx;
		uint32_t	 reqid;

		/* The index is meaningful only in the selected VNET. */
		idx = if_nametoindex(ifname);
		if (idx != 0 && host_current(ifname, &mtu, &fib, &tfib,
		    NULL, 0, &reqid) && idx == if_nametoindex(ifname) &&
		    mtu != 0 && fib >= 0 && tfib >= 0 &&
		    asprintf(&out, "%u %u %u %d %d", idx, reqid, mtu, fib,
		    tfib) == -1)
			out = NULL;
	} else if (strcmp(what, "current") == 0) {
		(void)host_current(ifname, &mtu, &fib, &tfib, descr,
		    sizeof(descr), NULL);
		if (asprintf(&out, "%u\t%d\t%d\t%s", mtu, fib, tfib, descr) ==
		    -1)
			out = NULL;
	} else if (strcmp(what, "up") == 0) {
		out = strdup(!host_is_up(ifname, &up) ? "?" : up ? "1" : "0");
	} else if (strcmp(what, "link") == 0) {
		out = strdup(!host_link(ifname, &up) ? "?" : up ? "1" : "0");
	} else if (arg != NULL && (strcmp(what, "prefix") == 0 ||
	    strcmp(what, "alias-state") == 0)) {
		if (host_prefix(&w, ifname, arg, strcmp(what, "alias-state") ==
		    0, &s))
			out = strdup(s != NULL ? s : "");
	}
	work_free(&w);
	return (out);
}

/* The answer for where w works: here, or in its jail by the helper. */
static const char *
ifq(struct work *w, const char *what, const char *ifname, const char *arg)
{
	struct execres	 res;
	char		*argv[7], *out;

	if (w->jail == NULL)
		return ((out = ifq_text(what, ifname, arg)) != NULL ?
		    wadopt(w, out) : NULL);
	argv[0] = (char *)(uintptr_t)opts.helper_bin;
	argv[1] = (char *)(uintptr_t)"--scope-helper";
	argv[2] = wfmt(w, "%d", w->jid);
	argv[3] = (char *)(uintptr_t)what;
	argv[4] = (char *)(uintptr_t)(ifname != NULL ? ifname : "-");
	argv[5] = (char *)(uintptr_t)(arg != NULL ? arg : "-");
	argv[6] = NULL;
	if (run_read_max(w, argv, &res, ARC_MAX_JSON) != 0 || res.out == NULL ||
	    res.truncated)
		return (NULL);
	return (res.out);
}

/* counters_text() where w works: here, or in its jail by the helper;
 * NULL when it cannot be told. */
const char *
if_counters_text(struct work *w, const char *names)
{

	return (ifq(w, "counters", NULL, names));
}

/* routes_text() where w works; NULL when it cannot be told. */
const char *
fib_routes_text(struct work *w, const char *fibs)
{

	return (ifq(w, "routes", NULL, fibs));
}

bool
if_exists(struct work *w, const char *ifname)
{
	const char	*a;

	return ((a = ifq(w, "exists", ifname, NULL)) != NULL && a[0] == '1');
}

/* Zero means absent only when the scoped read succeeded. */
bool
if_index_read(struct work *w, const char *name, unsigned int *index)
{
	const char	*s;
	char		*end;
	unsigned long	 n;

	s = ifq(w, "index", name, NULL);
	if (s == NULL || s[0] < '0' || s[0] > '9')
		return (false);
	errno = 0;
	n = strtoul(s, &end, 10);
	if (errno != 0 || n > UINT_MAX ||
	    (*end != '\0' && strcmp(end, "\n") != 0))
		return (false);
	*index = (unsigned int)n;
	return (true);
}

bool
if_removal_absent(struct work *w, const char *name, unsigned int index)
{
	const char *s;

	s = ifq(w, "interface-absent", name, wfmt(w, "%u", index));
	return (s != NULL && strcmp(s, "absent") == 0);
}

static unsigned int
if_index(struct work *w, const char *name)
{
	unsigned int	index;

	return (if_index_read(w, name, &index) ? index : 0);
}

/* A down, unnumbered interface with no path referencing it in any FIB. */
bool
if_removal_idle(struct work *w, const char *name, unsigned int index)
{
	const char	*result;

	result = ifq(w, "interface-idle", name, wfmt(w, "%u", index));
	return (result != NULL && (strcmp(result, "unused") == 0 ||
	    strcmp(result, "unused\n") == 0));
}

/* Has it its link, where w works?  False when it could not be told
 * (none of the name, say). */
bool
if_link(struct work *w, const char *ifname, bool *okp)
{
	const char	*a;

	if ((a = ifq(w, "link", ifname, NULL)) == NULL || (a[0] != '0' &&
	    a[0] != '1'))
		return (false);
	*okp = a[0] == '1';
	return (true);
}

/* Is the interface up?  False when it could not be told. */
bool
if_is_up(struct work *w, const char *ifname, bool *upp)
{
	const char	*a;

	if ((a = ifq(w, "up", ifname, NULL)) == NULL || (a[0] != '0' &&
	    a[0] != '1'))
		return (false);
	*upp = a[0] == '1';
	return (true);
}

/*
 * The MTU, the routing tables (-1 where it has none: tunnelfib is a
 * tunnel's) and the description an interface has now.
 */
void
if_current(struct work *w, const char *ifname, unsigned int *mtup, int *fibp,
    int *tfibp, char *descr, size_t len)
{
	const char	*a;
	char		*p;

	*mtup = 0;
	*fibp = *tfibp = -1;
	descr[0] = '\0';
	if ((a = ifq(w, "current", ifname, NULL)) == NULL)
		return;
	*mtup = (unsigned int)strtoul(a, &p, 10);
	if (*p == '\t')
		*fibp = (int)strtol(p + 1, &p, 10);
	if (*p == '\t')
		*tfibp = (int)strtol(p + 1, &p, 10);
	if (*p == '\t')
		snprintf(descr, len, "%.*s", (int)strcspn(p + 1, "\n"),
		    p + 1);
}

/*
 * address as the interface has it now, with its prefix length: what
 * puts it back after it was taken off.  NULL when it is not there.
 * Without an interface named, as whichever interface has it.
 */
const char *
if_address_with_prefix(struct work *w, const char *ifname, const char *address)
{
	const char	*a;

	a = ifq(w, "prefix", ifname, address);
	return (a != NULL && a[0] != '\0' ? wstrndup(w, a, strcspn(a, "\n")) :
	    NULL);
}

/* The interfaces where w works, as do_interfaces() tells them. */
const char *
if_json(struct work *w)
{

	return (ifq(w, "interfaces", NULL, "0"));
}


/*
 * One interface as do_interfaces() tells it. A successful read may
 * find no match. The caller unrefs an interface it gets back.
 */
int
if_snapshot(struct work *w, const char *name, ucl_object_t **found)
{
	struct ucl_parser	*p;
	ucl_object_t		*top;
	const ucl_object_t	*list, *o, *v;
	ucl_object_iter_t	 it;
	const char		*json;

	*found = NULL;
	if ((json = if_json(w)) == NULL)
		return (-1);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	top = ucl_parser_add_string(p, json, 0) ? ucl_parser_get_object(p) :
	    NULL;
	ucl_parser_free(p);
	if (top == NULL)
		return (-1);
	list = ucl_object_lookup(top, "interfaces");
	if (list == NULL || ucl_object_type(list) != UCL_ARRAY) {
		ucl_object_unref(top);
		return (-1);
	}
	it = NULL;
	while ((o = ucl_object_iterate(list, &it, true)) != NULL)
		if ((v = ucl_object_lookup(o, "name")) != NULL && strcmp(
		    ucl_object_tostring_forced(v), name) == 0) {
			*found = ucl_object_ref(o);
			break;
		}
	ucl_object_unref(top);
	return (0);
}

/*
 * The interface made again as its object says, for a safe destroy
 * undone: its tables first, its tunnel, its addresses (link-local ones
 * aside, which it gets itself), MTU and description; up or down as it
 * was.  rc.conf is not touched: the job's snapshot puts that back.
 */
int
if_recreate(struct work *w, const char *name, const ucl_object_t *o, int fib,
    int tunnelfib, const char **errp)
{
	struct arc_job_spec	 cs;
	const ucl_object_t	*t, *a, *v, *prefix;
	ucl_object_iter_t	 it;
	const char		*made, *addr, *local, *destination, *zone;
	int			 af, plen;

	memset(&cs, 0, sizeof(cs));
	cs.has_kind = true;
	cs.kind = ARC_JOB_KIND_IF_CREATE;
	cs.interface = (char *)(uintptr_t)name;
	if ((t = ucl_object_lookup(o, "tunnel")) != NULL) {
		cs.tunnel_local = (char *)(uintptr_t)ucl_object_tostring(
		    ucl_object_lookup(t, "local"));
		cs.tunnel_remote = (char *)(uintptr_t)ucl_object_tostring(
		    ucl_object_lookup(t, "remote"));
	}
	if ((v = ucl_object_lookup(o, "mtu")) != NULL && ucl_object_toint(v) >
	    0) {
		cs.has_mtu = true;
		cs.mtu = (uint32_t)ucl_object_toint(v);
	}
	if ((v = ucl_object_lookup(o, "description")) != NULL)
		cs.description = (char *)(uintptr_t)ucl_object_tostring(v);
	cs.udpencap = ucl_object_toboolean(ucl_object_lookup(o, "udpencap"));
	v = ucl_object_lookup(o, "udpport");
	if (cs.udpencap && v != NULL && ucl_object_toint(v) != 0) {
		cs.has_udpport = true;
		cs.udpport = (uint32_t)ucl_object_toint(v);
	}
	if (fib > 0) {
		cs.has_fib = true;
		cs.fib = (uint32_t)fib;
	}
	if (tunnelfib > 0) {
		cs.has_tunnelfib = true;
		cs.tunnelfib = (uint32_t)tunnelfib;
	}
	/* The first address with the creation, the rest after it. */
	made = NULL;
	it = NULL;
	while ((a = ucl_object_iterate(ucl_object_lookup(o, "addresses"), &it,
	    true)) != NULL) {
		addr = ucl_object_tostring(ucl_object_lookup(a, "address"));
		if (addr == NULL || strchr(addr, '%') != NULL ||
		    strncasecmp(addr, "fe80:", 5) == 0)
			continue;
		if ((prefix = ucl_object_lookup(a, "prefixlen")) != NULL)
			addr = wfmt(w, "%s/%lld", addr,
			    (long long)ucl_object_toint(prefix));
		destination = ucl_object_tostring(ucl_object_lookup(a,
		    "destination"));
		/* A scoped destination belongs to the recreated interface. */
		if (destination != NULL && (zone = strchr(destination, '%')) !=
		    NULL)
			destination = wfmt(w, "%.*s%%%s",
			    (int)(zone - destination), destination, name);
		if (made == NULL) {
			cs.address = (char *)(uintptr_t)addr;
			cs.destination = (char *)(uintptr_t)destination;
			if (if_create(w, &cs, true, &made, NULL, errp) != 0)
				return (-1);
			continue;
		}
		if (!parse_addr(w, addr, &af, &local, &plen)) {
			*errp = wfmt(w, "%s: invalid address in interface "
			    "snapshot", addr);
			return (-1);
		}
		if (if_live_address(w, made, af, local, plen, destination, "alias",
		    errp) != 0)
			return (-1);
	}
	if (made == NULL && if_create(w, &cs, true, &made, NULL, errp) != 0)
		return (-1);
	v = ucl_object_lookup(o, "up");
	return (do_if_state(w, made, v == NULL || ucl_object_toboolean(v),
	    errp));
}
