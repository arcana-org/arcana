/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Router advertisements on an interface, by the base system's rtadvd(8),
 * for the hosts behind it to address themselves (SLAAC, MEF 70.2 §11.5):
 * an entry per interface in rtadvd.conf between arcana's marks, the
 * interface on rtadvd_interfaces, rtadvd enabled and restarted.  Of a
 * vnet jail too, on its own interfaces: its rtadvd.conf beneath its
 * root (scope.c), its rc.conf by sysrc -j, its rtadvd by service(8) in
 * it (jexec(8)); a jail without a network of its own is refused.
 */

#include <sys/param.h>

#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"

#define	BEGIN	"# arcana: the UNIs' router advertisements, set by the console; begin\n"
#define	END	"# arcana: end\n"

/* rc.subr's checkyesno. */
bool
rtadvd_enabled(const char *value)
{

	return (value != NULL && (strcasecmp(value, "YES") == 0 ||
	    strcasecmp(value, "TRUE") == 0 || strcasecmp(value, "ON") == 0 ||
	    strcmp(value, "1") == 0));
}

/* Unset, empty or auto selects every IPv6 interface but lo0. */
enum rtl
rtadvd_list(const char *list)
{
	size_t	n;

	if (list == NULL)
		return (RTL_AUTO);
	list += strspn(list, " \t");
	n = strcspn(list, " \t");
	if (list[n + strspn(list + n, " \t")] != '\0')
		return (RTL_LIST);
	if (n == 0 || (n == 4 && strncasecmp(list, "auto", 4) == 0))
		return (RTL_AUTO);
	return (n == 4 && strncasecmp(list, "none", 4) == 0 ? RTL_NONE :
	    RTL_LIST);
}

/* A prefix of length 64 (R137: a SLAAC prefix is a /64). */
bool
rtadvd_prefix_ok(const char *s)
{
	char		 buf[64], *slash;
	struct in6_addr	 a;

	if (s == NULL || strlen(s) >= sizeof(buf))
		return (false);
	snprintf(buf, sizeof(buf), "%s", s);
	if ((slash = strchr(buf, '/')) == NULL || strcmp(slash, "/64") != 0)
		return (false);
	*slash = '\0';
	return (inet_pton(AF_INET6, buf, &a) == 1);
}

static bool
ifname_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 15)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '.' && s[i] != '_')
			return (false);
	return (true);
}

/*
 * The block's entries, each "ifname:\" and an attributes line, with
 * the one of ifname left out, into out; how many stayed.
 */
static int
entries_keep(const char *block, const char *ifname, char *out, size_t len)
{
	const char	*p, *nl, *nl2;
	size_t		 l;
	int		 kept = 0;

	out[0] = '\0';
	for (p = block; *p != '\0'; p = nl2 + 1) {
		if ((nl = strchr(p, '\n')) == NULL)
			break;
		if ((nl2 = strchr(nl + 1, '\n')) == NULL)
			nl2 = nl + 1 + strlen(nl + 1) - 1;
		l = (size_t)(nl2 + 1 - p);
		if (strncmp(p, ifname, strlen(ifname)) == 0 && p[strlen(
		    ifname)] == ':')
			continue;
		if (strlen(out) + l + 1 > len)
			break;
		strncat(out, p, l);
		kept++;
	}
	return (kept);
}

/*
 * w in the jail named, when one is: one with a network of its own,
 * whose interfaces rtadvd(8) advertises on there.
 */
int
rtadvd_enter(struct work *w, const char *jail, const char **errp)
{
	struct jinfo	ji;

	if (jail != NULL && jail[0] != '\0' && jail_named(w, jail, &ji) >= 0 &&
	    !ji.vnet) {
		*errp = wfmt(w, "the jail %s has no network of its own: rtadvd "
		    "advertises on a vnet jail's own interfaces; set vnet "
		    "(vnet = new in its jail.conf) and give it the interface",
		    jail);
		return (-1);
	}
	return (scope_enter(w, jail, errp));
}

/* Plan the scoped boot settings before writing the interface's record. */
static int
rtadvd_boot_edit(struct work *w, struct service_file_edit *edit,
    const char *ifname, bool remove, const char **errp)
{
	const char	*enable, *list, *p;
	char		*remaining = NULL;
	size_t		 n, used = 0, next = 0;
	enum rtl	 kind;
	bool		 on, there = false, others = false;

	if (rc_read(w, "rtadvd_enable", &enable, errp) != 0 ||
	    rc_read(w, "rtadvd_interfaces", &list, errp) != 0)
		return (-1);
	on = rtadvd_enabled(enable);
	kind = rtadvd_list(list);
	if (on && kind == RTL_AUTO) {
		if (remove != (strcmp(ifname, "lo0") == 0)) {
			*errp = wfmt(w, "%s: rtadvd_interfaces is auto, rtadvd "
			    "advertises on every IPv6 interface but lo0: name "
			    "the interfaces in rtadvd_interfaces to %s it",
			    ifname, remove ? "leave out" : "add");
			return (-1);
		}
		if (remove)
			edit->action = SERVICE_FILE_RESTART_IF_RUNNING;
		return (0);
	}
	if (kind == RTL_LIST) {
		if (remove)
			remaining = wcalloc(w, strlen(list) + 1, 1);
		p = list + strspn(list, " \t");
		while (*p != '\0') {
			n = strcspn(p, " \t");
			if (n == strlen(ifname) && memcmp(p, ifname, n) == 0)
				there = true;
			else {
				others = true;
				if (remove) {
					if (used != 0)
						remaining[used++] = ' ';
					memcpy(remaining + used, p, n);
					used += n;
				}
			}
			p += n;
			p += strspn(p, " \t");
		}
	}
	edit->verify_settings = true;
	if ((remove && there) || (!remove && !there)) {
		edit->settings[next].key = "rtadvd_interfaces";
		edit->settings[next].expected = list;
		edit->settings[next++].value = remove ? remaining :
		    kind == RTL_LIST ? wfmt(w, "%s %s", list, ifname) : ifname;
	}
	if (remove)
		edit->action = others ? SERVICE_FILE_RESTART_IF_RUNNING :
		    SERVICE_FILE_STOP;
	if ((!remove && !on) || (remove && there && !others && on)) {
		edit->settings[next].key = "rtadvd_enable";
		edit->settings[next].expected = enable;
		edit->settings[next].value = remove ? "NO" : "YES";
	}
	return (0);
}

/*
 * rtadvd.conf with the interface's entry in arcana's block (prefix, and
 * the DNS servers as RDNSS), or without it; with persist, rtadvd
 * enabled and the interface on rtadvd_interfaces; rtadvd restarted, or
 * stopped when nothing is left.
 */
int
do_rtadvd(struct work *w, const char *ifname, const char *const *names,
    size_t n, bool remove, bool persist, struct service_file_change *change,
    const char **errp)
{
	struct service_file_edit edit = {
		.service = "rtadvd",
		.path = opts.rtadvd_conf,
		.backup = ".rtadvd.conf.was",
	};
	struct service_file_change local = { 0 };
	struct in6_addr	 a;
	char		*old, *out, *inner, *body, *kept, pfx[64];
	size_t		 i;
	int		 left;
	bool		 safe = change != NULL;

	if (!ifname_ok(ifname)) {
		*errp = "an interface's name is letters, digits, . and _";
		return (-1);
	}
	if (!remove && (n == 0 || !rtadvd_prefix_ok(names[0]))) {
		*errp = "the prefix advertised is an IPv6 one of length 64, "
		    "the hosts' subnet (§11.5)";
		return (-1);
	}
	if (!remove && n > 9) {
		*errp = "at most 8 DNS servers are advertised";
		return (-1);
	}
	for (i = 1; !remove && i < n; i++)
		if (inet_pton(AF_INET6, names[i], &a) != 1) {
			*errp = wfmt(w, "%s is not an IPv6 address of a DNS "
			    "server", names[i]);
			return (-1);
		}
	if (!safe)
		change = &local;
	if ((old = service_file_read(w, &edit, change, errp)) == NULL)
		return (-1);
	/* The block as it was, out; the other interfaces' entries stay,
	 * in the new one at the end. */
	out = block_cut(w, old, BEGIN, END, &inner);
	kept = wcalloc(w, strlen(inner) + 1, 1);
	left = entries_keep(inner, ifname, kept, strlen(inner) + 1);
	body = wcalloc(w, strlen(kept) + 128 + n * 80, 1);
	if (!remove || left > 0) {
		strcat(body, kept);
		if (!remove) {
			snprintf(pfx, sizeof(pfx), "%s", names[0]);
			*strchr(pfx, '/') = '\0';
			sprintf(body + strlen(body), "%s:\\\n\t:addr=\"%s\":prefixlen"
			    "#64:", ifname, pfx);
			if (n > 1) {
				strcat(body, "rdnss=\"");
				for (i = 1; i < n; i++)
					sprintf(body + strlen(body), "%s%s", i > 1 ?
					    "," : "", names[i]);
				strcat(body, "\":");
			}
			strcat(body, "\n");
		}
		out = block_add(w, out, BEGIN, END, body);
	}
	if (persist) {
		if (rtadvd_boot_edit(w, &edit, ifname, remove, errp) != 0)
			return (-1);
	} else if (remove && left == 0)
		edit.action = SERVICE_FILE_STOP;
	return (service_file_update(w, &edit, out, change, safe, errp));
}
