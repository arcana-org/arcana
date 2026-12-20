/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: a neighbour, ARP's or NDP's, set by hand or taken away, with
 * arp(8) or ndp(8): one that stays (permanent) or one that ages out as
 * the others do (temp).  Kept for a boot, it is a pair of rc.conf's
 * static_arp_pairs or static_ndp_pairs, which rc.d/static_arp and
 * static_ndp set at boot.  In the jail whose network it is, when one
 * is named.
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"

/* Six bytes of hex, : between them. */
static bool
lladdr_ok(const char *s)
{
	unsigned int	b[6];
	char		end;

	return (s != NULL && strlen(s) <= 17 && sscanf(s,
	    "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3], &b[4],
	    &b[5], &end) == 6);
}

/* The address's family, 4 or 6, or 0 when it is not one. */
static int
family_of(const char *s)
{
	struct in_addr	a4;
	struct in6_addr	a6;
	const char	*z;
	char		buf[INET6_ADDRSTRLEN + IF_NAMESIZE + 2];

	if (s == NULL || strlen(s) >= sizeof(buf))
		return (0);
	if (inet_pton(AF_INET, s, &a4) == 1)
		return (4);
	snprintf(buf, sizeof(buf), "%s", s);
	/* A zone is an interface's name, and nothing else: it goes into
	 * rc.conf, which sh reads. */
	if ((z = strchr(s, '%')) != NULL) {
		z++;
		if (*z == '\0' || strlen(z) >= IF_NAMESIZE)
			return (0);
		for (; *z != '\0'; z++)
			if (!isalnum((unsigned char)*z) && strchr("._-", *z) ==
			    NULL)
				return (0);
	}
	buf[strcspn(buf, "%")] = '\0';
	return (inet_pton(AF_INET6, buf, &a6) == 1 ? 6 : 0);
}

const char *
neigh_check(const struct arc_job_spec *sp)
{

	if (sp->verb == NULL || (strcmp(sp->verb, "add") != 0 &&
	    strcmp(sp->verb, "delete") != 0 && strcmp(sp->verb, "rename") != 0))
		return ("a neighbour is added, deleted or renamed");
	if (family_of(sp->address) == 0)
		return ("a neighbour is an IPv4 or IPv6 address");
	if (strcmp(sp->verb, "rename") == 0) {
		if (!sp->persist || sp->live || sp->temporary || sp->lladdr != NULL ||
		    sp->names.n != 1 || !rc_name_ok(sp->names.v[0]) ||
		    strlen(sp->names.v[0]) > 64)
			return ("a boot pair rename needs persist and one valid "
			    "name, without live, temporary or a link address");
	} else if (sp->names.n != 0)
		return ("only a boot pair rename takes a name");
	if (strcmp(sp->verb, "add") == 0 && !lladdr_ok(sp->lladdr))
		return ("a neighbour's link address is six bytes of hex, "
		    "00:11:22:33:44:55");
	if (sp->safe)
		return ("a neighbour set is not put back by itself: not in "
		    "safe mode");
	if (strcmp(sp->verb, "add") == 0 && sp->temporary && sp->persist)
		return ("one that ages out is not kept for a boot");
	return (NULL);
}

/* rc.conf's name for the pair: the address, its . : and % as _. */
static const char *
pair_name(struct work *w, const char *addr)
{
	char	*n, *p;

	n = wfmt(w, "arcana_%s", addr);
	for (p = n; *p != '\0'; p++)
		if (!isalnum((unsigned char)*p))
			*p = '_';
	return (n);
}

/* Compare addresses numerically, including an IPv6 link's zone. */
static bool
pair_matches(struct work *w, int fam, const char *addr, const char *value)
{
	unsigned char	 a[16], b[16];
	const char	*zone;
	char		*first;
	int		 af;

	first = wstrndup(w, value, strcspn(value, " \t"));
	zone = strchr(addr, '%');
	if (!rc_same(zone, strchr(first, '%')))
		return (false);
	first[strcspn(first, "%")] = '\0';
	if (zone != NULL)
		addr = wstrndup(w, addr, (size_t)(zone - addr));
	af = fam == 4 ? AF_INET : AF_INET6;
	return (inet_pton(af, first, a) == 1 && inet_pton(af, addr, b) == 1 &&
	    memcmp(a, b, fam == 4 ? 4 : 16) == 0);
}

/*
 * Find a listed pair by address before any live operation. An explicit
 * boot name must keep working on subsequent persistent adds and deletes.
 */
static int
pair_find(struct work *w, const struct arc_job_spec *sp, int fam,
    const char *prefix, const char *list, const char **name, const char **errp)
{
	const char	*words, *v, *value, *generated;
	char		*copy, *it, *word;
	bool		 occupied;

	*name = value = NULL;
	occupied = false;
	generated = pair_name(w, sp->address);
	if (rc_read(w, list, &words, errp) != 0)
		return (-1);
	copy = wstrdup(w, words != NULL ? words : "");
	for (it = copy; (word = strsep(&it, " \t")) != NULL; ) {
		if (*word == '\0')
			continue;
		if (!rc_name_ok(word)) {
			*errp = wfmt(w, "invalid name in %s", list);
			return (-1);
		}
		if (strcmp(word, generated) == 0)
			occupied = true;
		if (rc_read(w, wfmt(w, "%s%s", prefix, word), &v, errp) != 0)
			return (-1);
		if (v == NULL || !pair_matches(w, fam, sp->address, v))
			continue;
		if (*name != NULL) {
			*errp = wfmt(w, "multiple boot pairs for %s", sp->address);
			return (-1);
		}
		*name = word;
		value = v;
	}
	if (strcmp(sp->verb, "rename") == 0) {
		if (*name == NULL) {
			*errp = wfmt(w, "no listed boot pair for %s", sp->address);
			return (-1);
		}
		return (rc_rename_listed(w, list, words, prefix, *name,
		    sp->names.v[0], value, errp));
	}
	if (*name != NULL)
		return (0);
	if (rc_read(w, wfmt(w, "%s%s", prefix, generated), &v, errp) != 0)
		return (-1);
	if (occupied || (v != NULL && !pair_matches(w, fam, sp->address, v))) {
		*errp = wfmt(w, "boot pair name %s is occupied", generated);
		return (-1);
	}
	*name = generated;
	return (0);
}

int
do_neigh(struct work *w, const struct arc_job_spec *sp, const char **errp)
{
	struct execres	 res;
	const char	*prog, *list, *prefix, *name = NULL, *e;
	char		*argv[7];
	bool		 add;
	int		 n, fam;

	if ((*errp = neigh_check(sp)) != NULL)
		return (-1);
	add = strcmp(sp->verb, "add") == 0;
	fam = family_of(sp->address);
	list = fam == 4 ? "static_arp_pairs" : "static_ndp_pairs";
	prefix = fam == 4 ? "static_arp_" : "static_ndp_";
	if (sp->persist) {
		if (pair_find(w, sp, fam, prefix, list, &name, errp) != 0)
			return (-1);
		if (strcmp(sp->verb, "rename") == 0)
			return (0);
	}
	prog = tool(w, fam == 4 ? "arp" : "ndp");
	if (prog == NULL) {
		*errp = fam == 4 ? "the host has no arp(8)" :
		    "the host has no ndp(8)";
		return (-1);
	}
	if (sp->live || !sp->persist) {
		n = 0;
		argv[n++] = (char *)(uintptr_t)prog;
		argv[n++] = (char *)(uintptr_t)(add ? "-s" : "-d");
		argv[n++] = (char *)(uintptr_t)sp->address;
		if (add) {
			argv[n++] = (char *)(uintptr_t)sp->lladdr;
			if (sp->temporary)
				argv[n++] = (char *)(uintptr_t)"temp";
		}
		argv[n] = NULL;
		/* arp -s says what it cannot do and still exits 0: what
		 * it says on standard error is its failure. */
		if (run_exec(w, scope_jexec(w, argv), &res) != 0 ||
		    res.errlen > 0) {
			e = scope_missing(w, &res, fam == 4 ? "arp" : "ndp",
			    NULL);
			*errp = e != NULL ? e : res.errlen > 0 ? wtext(w,
			    wstrndup(w, res.err, res.err[res.errlen - 1] ==
			    '\n' ? res.errlen - 1 : res.errlen)) : wtext(w,
			    exec_error(w, &res, fam == 4 ? "arp" : "ndp"));
			return (-1);
		}
	}
	if (!sp->persist)
		return (0);
	if (!add) {
		if (rc_set(w, list, "-=", name, errp) != 0)
			return (-1);
		if (rc_unset(w, wfmt(w, "%s%s", prefix, name)) != 0) {
			*errp = wfmt(w, "could not unset %s%s", prefix, name);
			return (-1);
		}
		return (0);
	}
	if (rc_set(w, wfmt(w, "%s%s", prefix, name), "=",
	    wfmt(w, "%s %s", sp->address, sp->lladdr), errp) != 0)
		return (-1);
	return (rc_set(w, list, "+=", name, errp));
}
