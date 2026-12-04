/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: a service's flows recorded (PLAN-SDN-YANG 5.6.1), NetFlow
 * version 9 (RFC 3954) by the base's netgraph(4), nothing of Arcana's
 * own on the data path.  For each service of the sdwan-rules payload's
 * flowexp, K its place there, the edge's graph has
 *
 *	ipfw:  <C>    -- iface0  arcnfK (ng_netflow)  export9 -- arcnfKx
 *	ipfw:  <C+1>  -- iface1                        (ng_ksocket, UDP,
 *						        to the collector)
 *
 * C the cookie FE_COOKIE + 2K, both hooks DLT_RAW (ipfw hands bare IP
 * packets), the timeouts set; and the set has, on rule FE_RULE (9,
 * after alternate marking's way out of the tunnels, before the
 * console's rules), for each tunnel:
 *
 *	[prob 1/N] ngtee C   ip from any to any in recv TUN
 *		what came out of the tunnel, a copy to iface0
 *	[prob 1/N] ngtee C+1 ip from any to any out xmit TUN
 *		what goes into it, a copy to iface1
 *
 * ngtee is a tee: the packet itself goes on.  But with no ng_ipfw
 * loaded ipfw drops what an ngtee rule matches, so the rules are
 * refused unless it is (the console has the edge load and keep it);
 * and ng_ipfw makes its node in the host's network alone, so a vnet
 * jail's edge, or an agent that is itself in a vnet jail, has nowhere
 * to send the copies: refused too.  The nodes are made again at each
 * load of the set, every arcnf node there shut down first (ng_netflow
 * sends what it holds as it goes), and with none, none is left; at the
 * agent's start the kept payload is loaded again, and the nodes with
 * it.
 *
 * The collector is an IPv4 or IPv6 address. Use the generic sockaddr
 * form for IPv6 on kernels that predate the inet6 shorthand as well.
 * ng_netflow sends a datagram once it is full, so a quiet service's
 * expired flows wait for more (TODO.md).
 */

#include <sys/param.h>
#include <sys/module.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>

#include "agent.h"

#define	FE_NODE		"arcnf"		/* the nodes' names, K after */

/* Letters, digits, _ . - and the characters more alone, 1 to max. */
static bool
word_ok(const char *s, size_t max, const char *more)
{
	char	set[96];
	size_t	n;

	if (s == NULL || (n = strlen(s)) == 0 || n > max)
		return (false);
	snprintf(set, sizeof(set), "%s%s", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "abcdefghijklmnopqrstuvwxyz0123456789_.-", more);
	return (strspn(s, set) == n);
}

/* A number of key between lo and hi, def when it is not there; -1 when
 * it is no such number. */
static int
num_of(const ucl_object_t *s, const char *key, int lo, int hi, int def)
{
	const ucl_object_t	*v;
	int64_t			 n;

	if ((v = ucl_object_lookup(s, key)) == NULL)
		return (def);
	if (ucl_object_type(v) != UCL_INT || (n = ucl_object_toint(v)) < lo ||
	    n > hi)
		return (-1);
	return ((int)n);
}

void
netflow_free(struct fe_service *v, int n)
{

	for (int i = 0; v != NULL && i < n; i++)
		free(v[i].tun);
	free(v);
}

static bool
collector_addr(struct sockaddr_storage *ss, const char *text, int port)
{
	struct sockaddr_in	*a4;
	struct sockaddr_in6	*a6;

	if (text == NULL)
		return (false);
	a4 = (struct sockaddr_in *)ss;
	a6 = (struct sockaddr_in6 *)ss;
	if (inet_pton(AF_INET, text, &a4->sin_addr) == 1) {
		a4->sin_len = sizeof(*a4);
		a4->sin_family = AF_INET;
		a4->sin_port = htons(port);
		return (true);
	}
	if (inet_pton(AF_INET6, text, &a6->sin6_addr) != 1)
		return (false);
	a6->sin6_len = sizeof(*a6);
	a6->sin6_family = AF_INET6;
	a6->sin6_port = htons(port);
	return (true);
}

/*
 * The sdwan-rules payload's flowexp: each service's name, collector,
 * port, sampling, timeouts and tunnels (id, interface at this edge).
 * 0, or -1 and why.
 */
int
netflow_parse(const ucl_object_t *arr, struct fe_service **outp, int *np,
    const char **errp)
{
	const ucl_object_t	*s, *t, *v;
	ucl_object_iter_t	 it, tit;
	struct fe_service	*out, *f;
	int			 n, k, port;

	*outp = NULL;
	*np = 0;
	if (arr == NULL)
		return (0);
	if (ucl_object_type(arr) != UCL_ARRAY || ucl_array_size(arr) >
	    FE_SERVICES) {
		*errp = "flowexp is a list of services, 16 at most";
		return (-1);
	}
	if (ucl_array_size(arr) == 0)
		return (0);
	if ((out = calloc(ucl_array_size(arr), sizeof(*out))) == NULL) {
		*errp = strerror(errno);
		return (-1);
	}
	n = 0;
	it = NULL;
	while ((s = ucl_object_iterate(arr, &it, true)) != NULL) {
		f = &out[n];
		v = ucl_object_lookup(s, "service");
		if (ucl_object_type(s) != UCL_OBJECT || v == NULL ||
		    !word_ok(ucl_object_tostring(v), sizeof(f->name) - 1, "")) {
			*errp = "flowexp: a service is named by letters, digits "
			    "and _ . -";
			goto bad;
		}
		snprintf(f->name, sizeof(f->name), "%s", ucl_object_tostring(v));
		if ((port = num_of(s, "port", 1, 65535, 2055)) < 0 ||
		    (f->sampling = num_of(s, "sampling", 1, 65535, 1)) < 0 ||
		    (f->active = num_of(s, "active_timeout", 1, 65535,
		    1800)) < 0 || (f->inactive = num_of(s, "inactive_timeout",
		    1, 65535, 15)) < 0) {
			*errp = "flowexp: a service's port, sampling and "
			    "timeouts are 1 to 65535";
			goto bad;
		}
		v = ucl_object_lookup(s, "collector");
		if (v == NULL || !collector_addr(&f->collector,
		    ucl_object_tostring(v), port)) {
			*errp = "flowexp: a service's collector is an IP address "
			    "without a zone";
			goto bad;
		}
		v = ucl_object_lookup(s, "tunnels");
		if (v == NULL || ucl_object_type(v) != UCL_ARRAY ||
		    ucl_array_size(v) == 0 || ucl_array_size(v) > FE_TUNNELS) {
			*errp = "flowexp: a service has 1 to 64 tunnels";
			goto bad;
		}
		if ((f->tun = calloc(ucl_array_size(v), sizeof(*f->tun))) ==
		    NULL) {
			*errp = strerror(errno);
			goto bad;
		}
		k = 0;
		tit = NULL;
		while ((t = ucl_object_iterate(v, &tit, true)) != NULL) {
			const ucl_object_t *id = ucl_object_lookup(t, "id");
			const ucl_object_t *ifn = ucl_object_lookup(t,
			    "interface");

			/* A tunnel's id is the service's and its ends'
			 * ("sw1/a-b"), a comment of the rules alone. */
			if (id == NULL || ifn == NULL || !word_ok(
			    ucl_object_tostring(id), sizeof(f->tun[k].id) - 1,
			    "/:@") || !word_ok(ucl_object_tostring(ifn),
			    sizeof(f->tun[k].ifname) - 1, "")) {
				*errp = "flowexp: a tunnel is its id and its "
				    "interface at this edge";
				goto bad;
			}
			snprintf(f->tun[k].id, sizeof(f->tun[k].id), "%s",
			    ucl_object_tostring(id));
			snprintf(f->tun[k].ifname, sizeof(f->tun[k].ifname), "%s",
			    ucl_object_tostring(ifn));
			k++;
		}
		f->ntun = k;
		n++;
	}
	*outp = out;
	*np = n;
	return (0);
bad:
	/* Zeroed: what was not reached has no tunnels to free. */
	netflow_free(out, (int)ucl_array_size(arr));
	return (-1);
}

/*
 * May the work's network record flows?  ng_ipfw in the kernel (without
 * it an ngtee rule drops what it matches) and its node in this network:
 * ng_ipfw makes it in the host's alone, so a vnet jail, an agent's own
 * among them, has none and its ngtee goes nowhere.  NULL, or why not.
 */
const char *
netflow_ready(struct work *w)
{
	struct execres	 res;
	char		*argv[4];

	if (modfind("ng_ipfw") == -1)
		return ("flow records need ng_ipfw loaded (kldload ng_ipfw): "
		    "without it ipfw drops what an ngtee rule matches");
	argv[0] = (char *)(uintptr_t)opts.ngctl_bin;
	argv[1] = (char *)(uintptr_t)"info";
	argv[2] = (char *)(uintptr_t)"ipfw:";
	argv[3] = NULL;
	if (run_exec(w, argv, &res) != 0)
		return ("flow records need ng_ipfw's node, which is the host's "
		    "network's alone: a vnet jail has none");
	return (NULL);
}

/*
 * The ngtee rules of v into fp, ipfw's own lines in set set, rule
 * FE_RULE: a copy of each packet out of each tunnel and into it, one in
 * the service's sampling.  How many.
 */
int
netflow_rules(FILE *fp, const char *set, const struct fe_service *v, int n)
{
	char	prob[32];
	int	i, j, nr, c;

	nr = 0;
	for (i = 0; i < n; i++) {
		c = FE_COOKIE + 2 * i;
		prob[0] = '\0';
		if (v[i].sampling > 1)
			snprintf(prob, sizeof(prob), "prob %.6f ", 1.0 /
			    v[i].sampling);
		for (j = 0; j < v[i].ntun; j++) {
			fprintf(fp, "add %d set %s %sngtee %d ip from any to any "
			    "in recv %s // fe %d.%d in %.50s\n", FE_RULE, set,
			    prob, c, v[i].tun[j].ifname, i, j, v[i].name);
			fprintf(fp, "add %d set %s %sngtee %d ip from any to any "
			    "out xmit %s // fe %d.%d out %.50s\n", FE_RULE, set,
			    prob, c + 1, v[i].tun[j].ifname, i, j, v[i].name);
			nr += 2;
		}
	}
	return (nr);
}

/* The edge's ng_netflow nodes, as "ngctl list" prints them ("  Name:
 * arcnf0  Type: netflow ..."), into a script of shutdowns; each one's
 * ksocket (arcnfKx) goes with its only hook. */
static int
shutdowns(struct work *w, FILE *fp, const char **errp)
{
	struct execres	 res;
	char		*argv[3], *text, *line, node[64], type[64];
	const char	*suffix, *error;

	argv[0] = (char *)(uintptr_t)opts.ngctl_bin;
	argv[1] = (char *)(uintptr_t)"list";
	argv[2] = NULL;
	if (run_read(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ngctl list"));
		return (-1);
	}
	if (res.truncated) {
		*errp = "ngctl list output was truncated";
		return (-1);
	}
	text = wstrndup(w, res.out != NULL ? res.out : "", res.outlen);
	while ((line = strsep(&text, "\n")) != NULL) {
		if (sscanf(line, " Name: %63s Type: %63s", node, type) != 2 ||
		    strcmp(type, "netflow") != 0 ||
		    strncmp(node, FE_NODE, sizeof(FE_NODE) - 1) != 0)
			continue;
		suffix = node + sizeof(FE_NODE) - 1;
		if (suffix[0] == '\0' || (suffix[0] == '0' && suffix[1] != '\0') ||
		    suffix[strspn(suffix, "0123456789")] != '\0')
			continue;
		(void)strtonum(suffix, 0, FE_SERVICES - 1, &error);
		if (error == NULL)
			fprintf(fp, "shutdown %s:\n", node);
	}
	return (0);
}

static void
collector_socket(FILE *fp, const char *name, const struct sockaddr_storage *ss)
{
	const struct sockaddr_in	*a4;
	const unsigned char		*bytes;
	char				 addr[INET_ADDRSTRLEN];
	size_t				 i;

	if (ss->ss_family == AF_INET) {
		fprintf(fp, "mkpeer %s: ksocket export9 inet/dgram/udp\n", name);
		fprintf(fp, "name %s:export9 %sx\n", name, name);
		a4 = (const struct sockaddr_in *)ss;
		(void)inet_ntop(AF_INET, &a4->sin_addr, addr, sizeof(addr));
		fprintf(fp, "msg %sx: connect inet/%s:%u\n", name, addr,
		    ntohs(a4->sin_port));
		return;
	}
	/* A numeric protocol and the bytes following sa_len and sa_family
	 * work without the newer udp6 and inet6 address shorthands. */
	fprintf(fp, "mkpeer %s: ksocket export9 inet6/dgram/%d\n", name,
	    IPPROTO_UDP);
	fprintf(fp, "name %s:export9 %sx\n", name, name);
	fprintf(fp, "msg %sx: connect { len=%u family=%u data=[", name,
	    ss->ss_len, ss->ss_family);
	bytes = (const unsigned char *)ss;
	for (i = offsetof(struct sockaddr, sa_data); i < ss->ss_len; i++)
		fprintf(fp, " 0x%02x", bytes[i]);
	fprintf(fp, " ] }\n");
}

/*
 * The edge's graph made as v says, in the work's scope (a jail's own):
 * each arcnf node there shut down, then each service's made.  0, or -1
 * and why.
 */
int
netflow_set(struct work *w, const struct fe_service *v, int n,
    const char **errp)
{
	struct execres	 res;
	char		*script, *argv[4], nm[16];
	size_t		 len;
	FILE		*fp;
	int		 i, c;

	if ((fp = open_memstream(&script, &len)) == NULL) {
		*errp = strerror(errno);
		return (-1);
	}
	if (shutdowns(w, fp, errp) != 0) {
		(void)fclose(fp);
		free(script);
		return (-1);
	}
	for (i = 0; i < n; i++) {
		c = FE_COOKIE + 2 * i;
		snprintf(nm, sizeof(nm), FE_NODE "%d", i);
		fprintf(fp, "mkpeer ipfw: netflow %d iface0\n", c);
		fprintf(fp, "name ipfw:%d %s\n", c, nm);
		fprintf(fp, "connect ipfw: %s: %d iface1\n", nm, c + 1);
		fprintf(fp, "msg %s: setdlt { iface=0 dlt=12 }\n", nm);
		fprintf(fp, "msg %s: setdlt { iface=1 dlt=12 }\n", nm);
		fprintf(fp, "msg %s: settimeouts { inactive=%d active=%d }\n",
		    nm, v[i].inactive, v[i].active);
		collector_socket(fp, nm, &v[i].collector);
	}
	if (fclose(fp) != 0) {
		free(script);
		*errp = strerror(errno);
		return (-1);
	}
	if (len == 0) {
		free(script);
		return (0);
	}
	argv[0] = (char *)(uintptr_t)opts.ngctl_bin;
	argv[1] = (char *)(uintptr_t)"-f";
	argv[2] = (char *)(uintptr_t)"-";
	argv[3] = NULL;
	exec_set_stdin(script, len);
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ngctl"));
		free(script);
		return (-1);
	}
	free(script);
	return (0);
}
