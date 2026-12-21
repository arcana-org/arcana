/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The console's markup, rebuilt from the state on every change; bridge.js
 * patches the page so only what differs is touched.
 */

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "app.h"
#include "qrcodegen.h"

static void	pkg_repo_select(struct html *, const char *);
static void	pkg_bootstrap_notice(struct html *);
static const char *icon_grid =
    "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M3 3h7v7H3z"
    "M14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z\"/></svg>";
static const char *icon_key =
    "<svg viewBox=\"0 0 64 64\" aria-hidden=\"true\"><rect x=\"18\" y=\"6\" "
    "width=\"28\" height=\"40\" rx=\"6\"/><circle cx=\"32\" cy=\"22\" "
    "r=\"7\"/><path d=\"M26 46v8h12v-8\"/><path d=\"M24 36h16\"/></svg>";
static const char *icon_refresh =
    "<svg viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M20 12a8 8 "
    "0 1 1-2.3-5.7M20 4v4h-4\"/></svg>";
/* The tree's own nodes, and its head's buttons: drawn, not glyphs a
 * face may lack. */
#define	TREE_ICON(d)	"<svg class=\"ti\" viewBox=\"0 0 24 24\" " \
    "aria-hidden=\"true\"><path d=\"" d "\"/></svg>"
static const char *icon_pair = TREE_ICON("M3 4h12v11H3zM9 15v4m-4 0h8"
    "M18 8h4v12h-6v-2M7 9l2 2 3-4");
static const char *icon_hosts = TREE_ICON("M4 5h16v5H4zM4 14h16v5H4zM7 "
    "7.5h.01M7 16.5h.01");
static const char *icon_network = TREE_ICON("M12 4v6M12 10l-6 7M12 10l6 "
    "7M10 2h4v4h-4zM4 17h4v4H4zM16 17h4v4h-4z");
static const char *icon_usage = TREE_ICON("M3 12h4l3-7 4 14 3-7h4");
static const char *icon_flows = TREE_ICON("M6 3v12M18 9a3 3 0 1 0 0-6 3 3 "
    "0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9");
static const char *icon_sdwan = TREE_ICON("M5 7a2 2 0 1 0 0-.01M19 7a2 2 0 "
    "1 0 0-.01M12 19a2 2 0 1 0 0-.01M7 7h10M6 9l5 8M18 9l-5 8");
/* A shield: the Security page. */
static const char *icon_shield = TREE_ICON("M12 3l7 3v5c0 4.5-3 8.2-7 "
    "10-4-1.8-7-5.5-7-10V6l7-3zM9 12l2 2 4-4");
/* Disks stacked: the Storage page, what a host serves of them. */
static const char *icon_disks = TREE_ICON("M4 6c0-1.7 3.6-3 8-3s8 1.3 8 "
    "3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 "
    "1.7 3.6 3 8 3s8-1.3 8-3v-6");
/* A box with a wrench across it: packages built. */
static const char *icon_builder = TREE_ICON("M3 8l9-5 9 5v8l-9 5-9-5V8zM3 8l9 "
    "5 9-5M12 13v8");
/* A magnifier on a path: a packet looked for along its way. */
static const char *icon_trouble = TREE_ICON("M3 18h5l3-6h4M11 11a4 4 0 1 0 "
    "8 0 4 4 0 1 0-8 0M18 14l3 3");
static const char *icon_gear = TREE_ICON("M12 15a3 3 0 1 0 0-6 3 3 0 0 0 "
    "0 6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 "
    "1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 "
    "0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 "
    "0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 "
    "1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 "
    "0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 "
    "1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 "
    "0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 "
    "1z");
static const char *icon_enrol = TREE_ICON("M9 15l6-6M11 6l1-1a4 4 0 0 1 6 "
    "6l-1 1M13 18l-1 1a4 4 0 0 1-6-6l1-1");
static const char *icon_plus = TREE_ICON("M12 5v14M5 12h14");

static void	topbar(struct html *);
static void	view_settings(struct html *);
static void	banner(struct html *);
static void	install_offer(struct html *);
static void	rail(struct html *);
static void	stage(struct html *);
static void	hostbar(struct html *, struct server *);
static void	card(struct html *, struct server *, const ucl_object_t *);
static void	jail_page(struct html *);
static void	peek_box(struct html *);
static void	actions(struct html *, struct server *, const ucl_object_t *,
		    const struct jailui *, bool);
static void	dock(struct html *);
static void	modal(struct html *);
static void	toasts(struct html *);
static void	safe_hosts(struct html *);
static void	token_qr(struct html *, const char *);
static void	auth_screen(struct html *);
static void	fmt_kb(char *, size_t, int64_t);
static bool	stale(const struct server *);

void
fmt_age(char *buf, size_t len, double ms)
{
	double	s;

	s = (arc_now() - ms) / 1000;
	if (s < 15)
		snprintf(buf, len, "just now");
	else if (s < 60)
		snprintf(buf, len, "%.0fs ago", s - (double)((int)s % 10));
	else if (s < 3600)
		snprintf(buf, len, "%.0fm ago", s / 60);
	else if (s < 172800)
		snprintf(buf, len, "%.1fh ago", s / 3600);
	else
		snprintf(buf, len, "%.0fd ago", s / 86400);
}

void
fmt_dur(char *buf, size_t len, int64_t us)
{

	if (us < 1000)
		snprintf(buf, len, "%lld µs", (long long)us);
	else if (us < 1000000)
		snprintf(buf, len, "%.1f ms", us / 1000.0);
	else
		snprintf(buf, len, "%.2f s", us / 1000000.0);
}

static void
fmt_kb(char *buf, size_t len, int64_t kb)
{

	if (kb < 1024)
		snprintf(buf, len, "%lld KiB", (long long)kb);
	else if (kb < 1024 * 1024)
		snprintf(buf, len, "%.0f MiB", kb / 1024.0);
	else
		snprintf(buf, len, "%.1f GiB", kb / (1024.0 * 1024));
}

/* Data is stale when the last refresh failed or it is simply old. */
static bool
stale(const struct server *s)
{

	return (s->list != NULL && (s->failed || !app.online ||
	    arc_now() - s->fetched > STALE_MS));
}

/*
 * The state to show: an action in flight wins, then a failed action,
 * then "unknown" when the host is unreachable, then what the host said.
 */
const char *
state_class(const struct server *s, const ucl_object_t *j,
    const struct jailui *u)
{
	const char	*st;

	if (u != NULL) {
		switch (u->pending) {
		case PEND_START:
			return ("starting");
		case PEND_STOP:
		case PEND_KILL:
			return ("stopping");
		case PEND_RESTART:
			return ("restarting");
		default:
			break;
		}
		if (u->error[0] != '\0')
			return ("error");
	}
	if (s->failed || !app.online)
		return ("unknown");
	st = jstr(j, "state");
	return (h_word(st, "unknown"));
}

int
count_state(const struct server *s, const char *state)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it;
	int			 n;

	n = 0;
	it = NULL;
	if (s->list == NULL)
		return (0);
	while ((j = ucl_object_iterate(jget(s->list, "jails"), &it,
	    true)) != NULL)
		if (state == NULL || (jstr(j, "state") != NULL &&
		    strcmp(jstr(j, "state"), state) == 0))
			n++;
	return (n);
}

static void
link_led(struct html *h, const char *name, enum link l, const char *title)
{

	h_fmt(h, "<span class=\"link %s\"", l == LINK_UP ? "up" :
	    l == LINK_DOWN ? "down" : "unknown");
	h_attr(h, "title", title);
	h_raw(h, "><i class=\"led\"></i>");
	h_txt(h, name);
	h_raw(h, "</span>");
}

static void
topbar(struct html *h)
{
	struct server	*s;
	enum link	 host;

	s = cur_server();
	h_fmt(h, "<header class=\"topbar\"><button class=\"ghost burger\" "
	    "data-act=\"rail-toggle\" title=\"Hosts and jails\" aria-label=\""
	    "Hosts and jails\" aria-controls=\"r-rail\" aria-expanded=\"%s\">"
	    "☰</button><div class=\"brand\"><span class=\"logo\">",
	    app.rail_open ? "true" : "false");
	h_raw(h, icon_grid);
	h_raw(h, "</span><span class=\"wordmark\">ARCANA</span>");
	if (app.version[0] != '\0') {
		h_raw(h, "<span class=\"version\" title=\"The console's "
		    "version\">");
		h_txt(h, app.version);
		h_raw(h, "</span>");
	}
	h_raw(h, "</div><nav class=\"crumbs\">");
	if (app.node == NODE_NETWORK || app.node == NODE_FLEET || app.node ==
	    NODE_USAGE || app.node == NODE_WORKFLOWS ||
	    app.node == NODE_SDWAN || app.node == NODE_SETTINGS || app.node ==
	    NODE_DEVICES || app.node == NODE_TROUBLE || app.node ==
	    NODE_SECURITY || app.node == NODE_DEVELOPER || app.node ==
	    NODE_BUILDER || app.node ==
	    NODE_STORAGE)
		h_fmt(h, "<span class=\"crumb place\">%s</span>", app.node ==
		    NODE_NETWORK ? "Network" : app.node == NODE_USAGE ?
		    "Utilization" : app.node ==
		    NODE_WORKFLOWS ? "Workflows" : app.node == NODE_SDWAN ?
		    "SD-WAN" : app.node == NODE_TROUBLE ? "Troubleshoot" : app.node ==
		    NODE_SECURITY ? "Security" : app.node == NODE_STORAGE ?
		    "Storage" : (app.node == NODE_BUILDER ||
		    app.node == NODE_DEVELOPER) ? "Developer" : app.node == NODE_SETTINGS ? "Settings" : app.node ==
		    NODE_DEVICES ? "Devices" :
		    "Dashboard");
	else if (s != NULL) {
		h_raw(h, "<span class=\"crumb\">");
		h_txt(h, s->name);
		h_raw(h, "</span>");
		if (app.jail[0] != '\0') {
			h_raw(h, "<span class=\"sep\">/</span>"
			    "<span class=\"crumb\">");
			h_txt(h, app.jail);
			h_raw(h, "</span>");
		}
	}
	h_raw(h, "</nav><div class=\"links\">");
	link_led(h, "NET", app.online ? LINK_UP : LINK_DOWN, app.online ?
	    "This device is online" : "This device is offline");
	link_led(h, "API", app.api, app.api == LINK_UP ?
	    "The console answers. Its API, as it is documented: press" :
	    app.api == LINK_DOWN ? "The console does not answer. Its API, as "
	    "it is documented: press" : "Not checked yet. The console's API, "
	    "as it is documented: press");
	host = s == NULL || (s->list == NULL && !s->failed) ? LINK_UNKNOWN :
	    s->failed ? LINK_DOWN : LINK_UP;
	if (app.node != NODE_FLEET)
		link_led(h, "HOST", host, s == NULL ? "No server selected" :
		    s->failed ? s->error : "arcana-agent answers");
	h_fmt(h, "</div><button class=\"ghost more%s\" data-act=\"who-toggle\" "
	    "title=\"Notifications, log out\" aria-label=\"Menu\"><svg class=\"ti\" viewBox=\"0 0 24 24\" aria-hidden=\"true\"><path d=\"M12 5h.01M12 12h.01M12 19h.01\"/></svg></button>"
	    "<div class=\"who%s\">", app.who_open ? " on" : "", app.who_open ?
	    " open" : "");
	help_button(h);
	/*
	 * Who is signed in, as an account button at the end: its menu says
	 * the name and the role, and holds Notify and Log out.  Without a
	 * name (a token), those two stand in the bar as they are.
	 */
	if (app.user[0] != '\0') {
		h_fmt(h, "<div class=\"acct\"><button class=\"ghost acct-btn%s\" "
		    "data-act=\"acct-toggle\" title=\"Your account\" "
		    "aria-haspopup=\"menu\" aria-expanded=\"%s\"><span "
		    "class=\"avatar\" aria-hidden=\"true\">", app.acct_open ?
		    " on" : "", app.acct_open ? "true" : "false");
		h_fmt(h, "%c", toupper((unsigned char)app.user[0]));
		h_raw(h, "</span><span class=\"acct-id who-user\"><b>");
		h_txt(h, app.user);
		h_raw(h, "</b>");
		if (app.console_role[0] != '\0') {
			h_raw(h, "<small>");
			h_txt(h, strcmp(app.console_role, "owner") == 0 ? "Console owner" :
			    app.console_role);
			h_raw(h, "</small>");
		}
		h_fmt(h, "</span></button><div class=\"acct-menu%s\" role=\"menu\">"
		    "<div class=\"acct-who\">Signed in as <b>", app.acct_open ?
		    " open" : "");
		h_txt(h, app.user);
		h_raw(h, "</b>");
		if (app.console_role[0] != '\0') {
			h_raw(h, "<span>Role: ");
			h_txt(h, strcmp(app.console_role, "owner") == 0 ? "Console owner" :
			    app.console_role);
			h_raw(h, "</span>");
		}
		if (app.tenant[0] != '\0') {
			h_raw(h, "<span>Organization ");
			h_txt(h, app.tenant);
			h_raw(h, "</span>");
		}
		h_raw(h, "</div>");
		if (!app.by_token && strcmp(app.console_role, "owner") == 0) {
			h_raw(h, "<a class=\"pair-link\" role=\"menuitem\" href=\"/pair\">");
			h_raw(h, icon_pair);
			h_raw(h, "Pair a device</a>");
		}
		/* One's own password: set from a session a key opened. */
		if (!app.by_token)
			h_raw(h, "<button class=\"ghost\" data-act=\"password\" "
			    "data-arg=\"\">Password…</button>");
	}
	if (app.notify != 3)
		h_fmt(h, "<button class=\"ghost%s\" data-act=\"notify\" title=\""
		    "Notify when a task that took more than ten seconds "
		    "ends: %s\">Notify</button>", app.notify == 1 &&
		    !app.notify_off ? " on" : "", app.notify == 1 ?
		    app.notify_off ? "off, press to turn on" : "on, press to "
		    "turn off" : app.notify == 2 ? "blocked in the browser's "
		    "settings" : "off, press to allow");
	/* What console plugins add (plugins.c). */
	plugins_menu(h);
	h_raw(h, "<button class=\"ghost\" data-act=\"logout\">Log out</button>");
	if (app.user[0] != '\0')
		h_raw(h, "</div></div>");
	h_raw(h, "</div></header>");
}

/*
 * On a phone or tablet with the console open in the browser: offer to
 * install it as an app, with the browser's prompt where it has one and
 * the way through its menus where it does not.
 */
static void
install_offer(struct html *h)
{

	if (app.install == 0)
		return;
	h_raw(h, "<div class=\"banner info install\"><span><b>Install "
	    "Arcana on this device.</b> ");
	if (app.install == 1)
		h_raw(h, "It opens full screen from the home screen, like an "
		    "app.");
	else if (app.install == 2)
		h_raw(h, "In Safari, tap Share, then <q>Add to Home Screen"
		    "</q>.");
	else
		h_raw(h, "In the browser's menu, tap <q>Add app to Home screen"
		    "</q>.");
	h_raw(h, "</span>");
	if (app.install == 1)
		h_raw(h, "<button class=\"primary\" data-act=\"install\">"
		    "Install</button>");
	h_raw(h, "<button class=\"ghost\" data-act=\"install-dismiss\" "
	    "title=\"Do not offer again in this browser\">Not now</button>"
	    "</div>");
}

static void
banner(struct html *h)
{

	install_offer(h);

	if (!app.online)
		h_raw(h, "<div class=\"banner warn\"><b>Offline.</b> The "
		    "console itself is cached on this device; jail data is "
		    "not, and what is shown is the last known state.</div>");
	else if (app.api == LINK_DOWN)
		h_raw(h, "<div class=\"banner bad\"><b>The console does not "
		    "answer.</b> Showing the last known state; it will "
		    "reconnect by itself.</div>");
	else if (app.update_latest[0] != '\0') {
		h_raw(h, "<div class=\"banner info\"><b>Arcana ");
		h_txt(h, app.update_latest);
		h_raw(h, " is out</b> (this console is ");
		h_txt(h, app.version[0] != '\0' ? app.version : "older");
		h_raw(h, "). In the container: <code>podman auto-update</code>; "
		    "from the package: <code>pkg upgrade arcana</code>; then "
		    "<code>arcana-enrol</code> hosts again only if told so in "
		    "the ");
		if (strncmp(app.update_url, "https://", 8) == 0) {
			h_raw(h, "<a target=\"_blank\" rel=\"noopener\"");
			h_attr(h, "href", app.update_url);
			h_raw(h, ">release notes</a>");
		} else
			h_raw(h, "release notes");
		h_raw(h, ".</div>");
	}
}

/*
 * The side bar: the fleet's views and Settings.  The hosts themselves
 * are on Devices and the dashboard, a host's jails on its Jails tab.
 */
/* A handle that drags the edge of a part of the page; bridge.js. */
#define	RESIZER(axis, what)						\
	"<div class=\"resizer " axis "\" data-resize=\"" what "\" "	\
	"title=\"Drag to resize; double-click for the usual size\"></div>"

static void
rail_item(struct html *h, const char *style, const char *action,
    bool selected, const char *icon, const char *name)
{

	/* A plugin can prepend a launcher to the footer. Give Settings
	 * its own DOM identity so it never inherits the launcher's onclick. */
	h_raw(h, strcmp(action, "settings") == 0 ?
	    "<li id=\"rail-settings\">" : "<li>");
	h_fmt(h, "<button type=\"button\" class=\"titem fleet%s%s\""
	    " data-act=\"%s\"", style, selected ? " selected" : "", action);
	if (selected)
		h_raw(h, " aria-current=\"page\"");
	h_raw(h, "><span class=\"twig\" aria-hidden=\"true\">");
	h_raw(h, icon);
	h_raw(h, "</span><span class=\"name\">");
	h_txt(h, name);
	h_raw(h, "</span>");
}

static void
rail(struct html *h)
{
	struct server		*s;
	int			 i, hosts;

	/* The firewall's parts are in the side bar while its tab is shown. */
	if (firewall_rail(h))
		return;
	/* On a narrow screen the tree is one line until it is unfolded. */
	s = cur_server();
	if (app.rail_open)
		h_raw(h, "<div class=\"scrim rail-scrim\" data-act=\"rail-toggle\"></div>");
	h_fmt(h, "<aside class=\"rail%s\"><div class=\"rail-head\">"
	    "<button class=\"ghost small rail-toggle\" data-act=\""
	    "rail-toggle\" title=\"Menu\">%s ", app.rail_open ?
	    " open" : "", app.rail_open ? "▴" : "▾");
	h_txt(h, app.node == NODE_NETWORK ? "Network" : app.node ==
	    NODE_USAGE ? "Utilization" : app.node ==
	    NODE_WORKFLOWS ? "Workflows" : app.node == NODE_SDWAN ? "SD-WAN" :
	    app.node == NODE_TROUBLE ? "Troubleshoot" :
	    app.node == NODE_SECURITY ? "Security" :
	    app.node == NODE_STORAGE ? "Storage" :
	    (app.node == NODE_BUILDER || app.node == NODE_DEVELOPER) ?
	    "Developer" :
	    app.node == NODE_SETTINGS ? "Settings" : app.node == NODE_DEVICES ?
	    "Devices" : app.node == NODE_FLEET || s == NULL ? "Dashboard" :
	    s->name);
	if (app.node == NODE_JAIL && app.jail[0] != '\0') {
		h_raw(h, " / ");
		h_txt(h, app.jail);
	}
	h_raw(h, "</button>"
	    "<span class=\"label\">Fleet</span>"
	    "<button class=\"icon\" data-act=\"enrol\" title=\"Enrol a host\">");
	h_raw(h, icon_enrol);
	h_raw(h, "</button><button class=\"icon\" data-act=\"add-server\" "
	    "title=\"Add a server\">");
	h_raw(h, icon_plus);
	h_raw(h, "</button></div><ul class=\"tree\">");
	for (hosts = 0, i = 0; i < app.nservers; i++)
		if (!app.servers[i].local)
			hosts++;
	rail_item(h, "", "select-fleet", app.node == NODE_FLEET, icon_hosts,
	    "Dashboard");
	h_fmt(h, "<span class=\"count\">%d</span></button></li>", hosts);
	rail_item(h, " devnode", "select-devices", app.node == NODE_DEVICES,
	    icon_hosts, "Devices");
	h_raw(h, "</button></li>");
	rail_item(h, " netnode", "select-network", app.node == NODE_NETWORK,
	    icon_network, "Network");
	h_raw(h, "</button></li>");
	rail_item(h, " usagenode", "select-usage", app.node == NODE_USAGE,
	    icon_usage, "Utilization");
	h_raw(h, "</button></li>");
	rail_item(h, " wfnode", "select-workflows", app.node == NODE_WORKFLOWS,
	    icon_flows, "Workflows");
	h_raw(h, "</button></li>");
	rail_item(h, " sdnode", "select-sdwan", app.node == NODE_SDWAN,
	    icon_sdwan, "SD-WAN");
	h_raw(h, "</button></li>");
	rail_item(h, " secnode", "select-security", app.node == NODE_SECURITY,
	    icon_shield, "Security");
	h_raw(h, "</button></li>");
	rail_item(h, " nasnode", "select-storage", app.node == NODE_STORAGE,
	    icon_disks, "Storage");
	h_raw(h, "</button></li>");
	if (developer_visible()) {
		rail_item(h, " bldnode", "select-developer",
		    app.node == NODE_DEVELOPER || app.node == NODE_BUILDER,
		    icon_builder, "Developer");
		h_raw(h, "</button></li>");
	}
	rail_item(h, " tsnode", "select-trouble", app.node == NODE_TROUBLE,
	    icon_trouble, "Troubleshoot");
	h_raw(h, "</button></li></ul><ul class=\"tree rail-foot\">");
	rail_item(h, " setnode", "settings", app.node == NODE_SETTINGS,
	    icon_gear, "Settings");
	/* The console's version, where a phone shows it: the top bar
	 * has no room for it there. */
	if (app.version[0] != '\0') {
		h_raw(h, "<span class=\"ver\" title=\"The console's version\">");
		h_txt(h, app.version);
		h_raw(h, "</span>");
	}
	h_raw(h, "</button></li></ul>");
	h_raw(h, RESIZER("x", "rail") "</aside>");
}

static void
hostbar(struct html *h, struct server *s)
{
	const ucl_object_t	*host;
	char			 buf[96], age[32];
	int64_t			 up;

	host = jget(s->list, "host");
	h_raw(h, "<section class=\"hostbar\"");
	h_attr(h, "data-server", s->name);
	h_raw(h, "><div class=\"host-id\"><h1>");
	h_txt(h, jstr(host, "hostname") != NULL ? jstr(host, "hostname") :
	    s->name);
	h_raw(h, "</h1>");
	if (s->local)
		h_raw(h, "<span class=\"chip here\" title=\"The agent on the "
		    "console's own host, reached by its socket. Besides what "
		    "every agent does, it builds arcana-agent from the "
		    "repository for every host, and Update console builds and "
		    "installs the console itself here\">console's host: builds "
		    "the agent, updates the console</span>");
	h_raw(h, "<div class=\"facts\">");
	if (host != NULL) {
		snprintf(buf, sizeof(buf), "%s %s %s", jstr(host, "sysname"),
		    jstr(host, "release"), jstr(host, "machine"));
		h_raw(h, "<span>");
		h_txt(h, buf);
		h_raw(h, "</span>");
		snprintf(buf, sizeof(buf), "%lld CPU",
		    (long long)jint(host, "ncpu", 0));
		h_raw(h, "<span>");
		h_txt(h, buf);
		h_raw(h, "</span>");
		fmt_kb(buf, sizeof(buf), jint(host, "physmem", 0) / 1024);
		h_raw(h, "<span>");
		h_txt(h, buf);
		h_raw(h, "</span>");
		up = jint(host, "time", 0) - jint(host, "boottime", 0);
		snprintf(buf, sizeof(buf), "up %lldd %lldh",
		    (long long)(up / 86400), (long long)(up % 86400 / 3600));
		h_raw(h, "<span>");
		h_txt(h, buf);
		h_raw(h, "</span>");
		if (!jbool(host, "privileged"))
			h_raw(h, "<span class=\"warn\" title=\"arcana-agent is "
			    "not running as root: changes will fail\">"
			    "unprivileged</span>");
		if (jbool(host, "reboot_required"))
			h_raw(h, "<span class=\"warn\" title=\"A tunable set for "
			    "the next boot differs from the kernel's value now "
			    "(System, sysctl: Next boot): it takes hold when the "
			    "host reboots\">reboot needed</span>");
		if (jstr(host, "version") != NULL) {
			h_raw(h, agent_outdated(s) ? "<span class=\"warn\" "
			    "title=\"Not the arcana-agent this console has: "
			    "another build, or another version\">arcana-agent " :
			    "<span>arcana-agent ");
			h_txt(h, jstr(host, "version"));
			h_raw(h, "</span>");
		}
		/* The agent's own TLS certificate: when it runs out, warned
		 * of a month before (renew it in Settings, its TLS). */
		if (jstr(host, "tls_not_after") != NULL) {
			long long	days = jint(host, "tls_days_left", 0);

			h_raw(h, days < 30 ? "<span class=\"warn\"" : "<span");
			h_raw(h, " title=\"The agent's TLS certificate runs out ");
			h_txt(h, jstr(host, "tls_not_after"));
			h_raw(h, "\">");
			if (days < 0)
				h_raw(h, "TLS certificate expired");
			else
				h_fmt(h, "TLS %lld day%s left", days, days == 1 ?
				    "" : "s");
			h_raw(h, "</span>");
		}
	} else {
		h_raw(h, "<span>");
		h_txt(h, s->uri);
		h_raw(h, "</span>");
	}
	h_raw(h, "</div></div>");
	/* Updating its agent, and the console, is on Devices and in
	 * Settings, Update: with every host's in one place. */
	h_raw(h, "<div class=\"host-actions\">");
	if (host != NULL && agent_outdated(s)) {
		h_raw(h, "<button class=\"ghost small\" data-act=\"select-devices\" "
		    "title=\"This host runs another arcana-agent than the "
		    "console has: update it on Devices\">Agent behind</button>");
	}
	h_raw(h, "</div><div class=\"freshness\">");
	if (s->list != NULL) {
		fmt_age(age, sizeof(age), s->fetched);
		h_fmt(h, "<span class=\"age%s\">", stale(s) ? " stale" : "");
		h_raw(h, stale(s) ? "stale · " : "");
		h_txt(h, age);
		h_raw(h, "</span>");
	}
	h_fmt(h, "<button class=\"icon%s\" data-act=\"refresh\" "
	    "title=\"Refresh (shows its trace)\">", s->loading ? " spin" : "");
	h_raw(h, icon_refresh);
	h_raw(h, "</button></div></section>");
	if (s->failed) {
		h_raw(h, "<div class=\"notice bad\"><b>");
		h_txt(h, s->name);
		h_raw(h, " is unreachable:</b> ");
		h_txt(h, s->error);
		/* Told a wrong address (at its enrolment, say): another, the
		 * console's alone, the host asked nothing. */
		if (!s->local) {
			h_raw(h, "<details class=\"wfmore trmove\"><summary>Change "
			    "the address the console reaches it at</summary><form "
			    "class=\"toolbar\" data-form=\"server-uri\"><label>"
			    "Reached at <input name=\"uri\" required spellcheck="
			    "\"false\" autocomplete=\"off\" size=\"36\"");
			h_attr(h, "value", s->uri);
			h_raw(h, "></label><label>Its certificate names <input "
			    "name=\"peer\" spellcheck=\"false\" autocomplete="
			    "\"off\" size=\"24\" placeholder=\"the address's "
			    "host\"");
			/* The name checked now: kept, unless changed. */
			{
				char		 hb[256];
				const char	*p = strstr(s->uri, "://"), *e;

				hb[0] = '\0';
				if (s->peer[0] == '\0' && p != NULL) {
					p += 3;
					e = *p == '[' ? strchr(++p, ']') :
					    strrchr(p, ':');
					if (e != NULL && e > p && (size_t)(e - p) <
					    sizeof(hb))
						snprintf(hb, sizeof(hb), "%.*s",
						    (int)(e - p), p);
				}
				h_attr(h, "value", s->peer[0] != '\0' ? s->peer :
				    hb);
			}
			h_raw(h, "></label><button class=\"ghost small\">Change"
			    "</button></form><p class=\"dim\">The console's own "
			    "record: the host is asked nothing, so it may be "
			    "unreachable now. Its certificate still names the "
			    "address it was enrolled at, which the console keeps "
			    "checking unless you say another. The agent must listen "
			    "at the new address (<code>arcana_agent_listen</code> on "
			    "the host).</p></details>");
		}
		h_raw(h, "</div>");
	}
}

static void
actions(struct html *h, struct server *s, const ucl_object_t *j,
    const struct jailui *u, bool big)
{
	const char	*st, *name;
	bool		 busy, configured, running;

	name = jstr(j, "name");
	st = jstr(j, "state");
	busy = (u != NULL && u->pending != PEND_NONE) || s->failed ||
	    !app.online;
	configured = jbool(j, "configured");
	running = st != NULL && (strcmp(st, "running") == 0 ||
	    strcmp(st, "dying") == 0);
	h_fmt(h, "<div class=\"actions%s\">", big ? " big" : "");
	if (!running) {
		h_fmt(h, "<button class=\"act go\" data-act=\"start\"%s",
		    busy || !configured ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, configured ? ">Start</button>" : " title=\"Not in "
		    "any jail.conf\">Start</button>");
	} else {
		h_fmt(h, "<button class=\"act\" data-act=\"stop\"%s",
		    busy || !configured ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, configured ? ">Stop</button>" : " title=\"Not in any "
		    "jail.conf: use kill\">Stop</button>");
		h_fmt(h, "<button class=\"act\" data-act=\"restart\"%s",
		    busy || !configured ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, ">Restart</button>");
		h_fmt(h, "<button class=\"act danger\" data-act=\"kill\"%s",
		    busy ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, " title=\"jail_remove(2): no stop scripts\">"
		    "Kill</button>");
	}
	/* Started at boot, by rc.conf's jail_list: said by the agent. */
	if (configured && ucl_object_lookup(j, "boot") != NULL) {
		bool	boot = jbool(j, "boot");

		h_fmt(h, "<button class=\"act boot%s\" data-act=\"jail-boot\" "
		    "data-value=\"%s\"%s title=\"%s\"", boot ? " on" : "",
		    boot ? "disable" : "enable", busy ? " disabled" : "",
		    boot ? "Started at boot (rc.conf's jail_list): press to "
		    "leave it out" : "Not started at boot: press to add it to "
		    "rc.conf's jail_list");
		h_attr(h, "data-arg", name);
		h_raw(h, boot ? ">At boot</button>" : ">Not at boot</button>");
	}
	h_raw(h, "</div>");
}

static void
card(struct html *h, struct server *s, const ucl_object_t *j)
{
	const ucl_object_t	*ips;
	const struct jailui	*u;
	const char		*name, *cls;
	char			 buf[96];
	unsigned int		 n;

	name = jstr(j, "name");
	u = jailui(s, name);
	cls = state_class(s, j, u);
	h_fmt(h, "<article class=\"jail s-%s%s\"", cls,
	    strcmp(app.jail, name) == 0 ? " open" : "");
	snprintf(buf, sizeof(buf), "j-%s", name);
	h_attr(h, "id", buf);
	h_raw(h, " data-act=\"open-jail\"");
	h_attr(h, "data-arg", name);
	h_raw(h, "><div class=\"scan\"></div><header><i class=\"led\"></i>"
	    "<h3>");
	h_txt(h, name);
	h_raw(h, "</h3><span class=\"state\">");
	h_txt(h, cls);
	h_raw(h, "</span>");
	if (jget(j, "jid") != NULL && ucl_object_type(jget(j, "jid")) ==
	    UCL_INT) {
		snprintf(buf, sizeof(buf), "JID %lld",
		    (long long)jint(j, "jid", 0));
		h_raw(h, "<span class=\"jid\">");
		h_txt(h, buf);
		h_raw(h, "</span>");
	}
	h_raw(h, "</header><dl>");
	ips = jget(j, "ip4");
	if (ucl_array_size(ips) == 0)
		ips = jget(j, "ip6");
	if ((n = ucl_array_size(ips)) > 0) {
		h_raw(h, "<dt>IP</dt><dd class=\"mono\">");
		h_txt(h, ucl_object_tostring(ucl_array_find_index(ips, 0)));
		if (n > 1)
			h_fmt(h, " <span class=\"more\">+%u</span>", n - 1);
		h_raw(h, "</dd>");
	} else if (jbool(j, "vnet"))
		h_raw(h, "<dt>NET</dt><dd>vnet</dd>");
	if (jstr(j, "hostname") != NULL) {
		h_raw(h, "<dt>HOST</dt><dd>");
		h_txt(h, jstr(j, "hostname"));
		h_raw(h, "</dd>");
	}
	if (jstr(j, "path") != NULL) {
		h_raw(h, "<dt>PATH</dt><dd class=\"mono\">");
		h_txt(h, jstr(j, "path"));
		h_raw(h, "</dd>");
	}
	/* Earlier jails of the name the kernel still has (jls -d). */
	if (ucl_array_size(jget(j, "dying")) > 0) {
		const ucl_object_t	*d;
		ucl_object_iter_t	 it = NULL;
		bool			 first = true;

		h_raw(h, "<dt>DYING</dt><dd class=\"mono\" title=\"Removed, "
		    "but still held by the kernel (jls -d): something made "
		    "inside it, such as a mount or a socket, keeps it until "
		    "that goes\">");
		while ((d = ucl_object_iterate(jget(j, "dying"), &it, true)) !=
		    NULL) {
			h_fmt(h, "%sJID %lld", first ? "" : ", ",
			    (long long)jint(d, "jid", 0));
			first = false;
		}
		h_raw(h, "</dd>");
	}
	h_raw(h, "</dl>");
	if (jget(j, "nproc") != NULL) {
		char rss[32];

		fmt_kb(rss, sizeof(rss), jint(j, "rss_kb", 0));
		h_raw(h, "<div class=\"meters\">");
		h_fmt(h, "<span><b>%lld</b> proc</span>",
		    (long long)jint(j, "nproc", 0));
		h_raw(h, "<span><b>");
		h_txt(h, rss);
		h_raw(h, "</b></span>");
		h_fmt(h, "<span><b>%.1f%%</b> cpu</span>",
		    jnum(j, "cpu_pct", 0));
		h_fmt(h, "<i class=\"bar\" style=\"--v:%.3f\"></i>",
		    jnum(j, "cpu_pct", 0) / 100.0 > 1 ? 1.0 :
		    jnum(j, "cpu_pct", 0) / 100.0);
		h_raw(h, "</div>");
	} else if (!jbool(j, "configured"))
		h_raw(h, "<div class=\"meters dim\">not in any "
		    "jail.conf</div>");
	else
		h_raw(h, "<div class=\"meters dim\">configured, not "
		    "running</div>");
	if (u->error[0] != '\0') {
		h_raw(h, "<p class=\"err\">");
		h_txt(h, u->error);
		h_raw(h, "</p>");
	}
	if (jstr(j, "name") != NULL)
		jail_commit_note(h, s, jstr(j, "name"));
	actions(h, s, j, u, false);
	h_raw(h, "</article>");
}

static const char *jail_sorts[] = {
	[JAIL_SORT_RUNNING] = "running",
	[JAIL_SORT_NAME] = "name",
};

/* Jails with those running first, or by name; within a state by name. */
static int
jail_cmp(const void *ap, const void *bp)
{
	const ucl_object_t	*a, *b;
	const char		*sa, *sb;
	int			 run, r;

	a = *(const ucl_object_t *const *)ap;
	b = *(const ucl_object_t *const *)bp;
	sa = jstr(a, "state");
	sb = jstr(b, "state");
	run = (int)(sb != NULL && strcmp(sb, "running") == 0) -
	    (int)(sa != NULL && strcmp(sa, "running") == 0);
	r = strcmp(jstr(a, "name"), jstr(b, "name"));
	if (app.jail_sort == JAIL_SORT_NAME)
		return (app.jail_sort_desc ? -r : r);
	if (app.jail_sort_desc)
		run = -run;
	return (run != 0 ? run : r);
}

/* A jail picked in a graph: in a box over the page it was picked on. */
static void
peek_box(struct html *h)
{

	if (!app.peek || app.jail[0] == '\0')
		return;
	h_raw(h, "<div class=\"scrim peek\" data-act=\"close-drawer\"></div>"
	    "<div class=\"peek-box\" role=\"dialog\" aria-modal=\"true\">");
	jail_page(h);
	h_raw(h, "</div>");
}

static void
stage(struct html *h)
{
	const ucl_object_t	*j, *e;
	ucl_object_iter_t	 it;
	const ucl_object_t	**rows;
	struct server		*s;
	int			 shown, n;

	h_raw(h, "<main class=\"stage\" tabindex=\"-1\">");
	if (!app.servers_loaded) {
		h_raw(h, "<div class=\"empty\"><div class=\"loader\"></div>"
		    "</div></main>");
		return;
	}
	/* Settings are the console's own: there with no host as well. */
	if (app.node == NODE_SETTINGS) {
		view_settings(h);
		h_raw(h, "</main>");
		return;
	}
	if ((s = cur_server()) == NULL) {
		h_raw(h, "<div class=\"empty\"><h2>No hosts yet</h2>");
		/*
		 * The machine the console runs on is the first host: its
		 * agent is added by itself once it answers, and until then
		 * this says what it waits for.
		 */
		if (strcmp(app.local, "absent") == 0) {
			h_raw(h, "<div class=\"notice info local\"><b>This "
			    "machine</b> is added by itself once its agent "
			    "runs. On it:<pre>service arcana_agent enable\n"
			    "service arcana_agent start</pre>Nothing answers "
			    "on <code>");
			h_txt(h, app.local_agent);
			h_raw(h, "</code> yet. <button class=\"ghost small\" "
			    "data-act=\"servers-again\">Look again</button>"
			    "</div>");
		} else if (strcmp(app.local, "denied") == 0) {
			h_raw(h, "<div class=\"notice warn local\"><b>This "
			    "machine's</b> agent runs, but the console may not "
			    "use its socket <code>");
			h_txt(h, app.local_agent);
			h_raw(h, "</code>. Put the console's user in the "
			    "socket's group, then restart both:<pre>sysrc "
			    "arcana_agent_group=arcana\npw groupmod arcana -m "
			    "arcana\nservice arcana_agent restart\nservice "
			    "arcana_console restart</pre><button class=\"ghost "
			    "small\" data-act=\"servers-again\">Look again"
			    "</button></div>");
		}
		h_raw(h, "<p>Enrol a host running <code>arcana-agent(8)</code>, "
		    "or add one that already has its certificates: "
		    "<code>tcp://host:4310</code>.</p>"
		    "<button class=\"primary\" data-act=\"enrol\">Enrol a host"
		    "</button> <button class=\"ghost\" data-act=\"add-server\">"
		    "Add a server</button></div></main>");
		return;
	}
	if (app.node == NODE_DEVICES) {
		view_devices(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_FLEET) {
		view_fleet(h);
		peek_box(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_NETWORK) {
		/* The map first; beside it, what the nexthop groups carry. */
		h_fmt(h, "<div class=\"netsect\"><nav class=\"tabs\"><button "
		    "class=\"tab%s\" data-act=\"netsect-tab\" data-arg=\"map\">"
		    "Map</button><button class=\"tab%s\" data-act=\"netsect-tab\" "
		    "data-arg=\"overlay\" title=\"Every tunnel of every host: "
		    "gre, gif, WireGuard, geneve, vxlan, VPNs, both ends\">"
		    "Overlay</button><button class=\"tab%s\" data-act=\"netsect-tab\" "
		    "data-arg=\"leaks\" title=\"Where one routing table reaches "
		    "into another: networks leaked, and the FIB settings\">"
		    "Leaking</button><button class=\"tab%s\" data-act=\"netsect-tab\" "
		    "data-arg=\"groups\" title=\"How each route of several next "
		    "hops shares what it sends, as the agents sampled it, at "
		    "both ends\">Load balance</button><button class=\"tab%s\" "
		    "data-act=\"netsect-tab\" data-arg=\"traceroute\" title=\"The "
		    "way from a host to an address, hop by hop, again and again "
		    "as mtr does\">Traceroute</button><button class=\"tab%s\" "
		    "data-act=\"netsect-tab\" data-arg=\"bgp\" title=\"Every BGP "
		    "session of every BIRD in the fleet\">BGP</button><button "
		    "class=\"tab%s\" data-act=\"netsect-tab\" data-arg=\"ospf\" "
		    "title=\"Every OSPF neighbour of every BIRD in the fleet\">"
		    "OSPF</button><button class=\"tab%s\" data-act=\"netsect-tab\" "
		    "data-arg=\"bfd\" title=\"Every BFD session of every BIRD in "
		    "the fleet\">BFD</button><button class=\"tab%s\" data-act=\""
		    "netsect-tab\" data-arg=\"lists\" title=\"Prefix lists kept by the "
		    "console, for ipfw tables, BIRD sets and SD-WAN zones on any "
		    "host\">Prefix lists</button><button class=\"tab%s\" "
		    "data-act=\"netsect-tab\" data-arg=\"feeds\" title=\"Lists "
		    "of scanners', spammers' and abusers' addresses from the "
		    "internet, kept on the hosts as ipfw tables\">Threat feeds"
		    "</button></nav>",
		    app.netsect == NETSECT_MAP ? " on" : "", app.netsect ==
		    NETSECT_OVERLAY ? " on" : "", app.netsect == NETSECT_LEAKS ?
		    " on" : "", app.netsect ==
		    NETSECT_GROUPS ? " on" : "", app.netsect == NETSECT_TRACE ?
		    " on" : "", app.netsect == NETSECT_BGP ? " on" : "",
		    app.netsect == NETSECT_OSPF ? " on" : "", app.netsect ==
		    NETSECT_BFD ? " on" : "", app.netsect == NETSECT_PREFIXES ?
		    " on" : "", app.netsect == NETSECT_FEEDS ? " on" : "");
		if (app.netsect == NETSECT_OVERLAY)
			view_overlay(h);
		else if (app.netsect == NETSECT_LEAKS)
			view_leaks(h);
		else 		if (app.netsect == NETSECT_GROUPS)
			view_ecmp(h);
		else if (app.netsect == NETSECT_TRACE) {
			view_traceroute(h);
			view_pingdns(h);
		}
		else if (app.netsect == NETSECT_PREFIXES)
			view_pfxlists(h);
		else if (app.netsect == NETSECT_FEEDS)
			view_feeds(h);
		else if (app.netsect >= NETSECT_BGP) {
			h_raw(h, "<div class=\"rtview\">");
			view_routing(h);
			h_raw(h, "</div>");
		}
		else
			view_netmap(h);
		h_raw(h, "</div></main>");
		return;
	}
	if (app.node == NODE_USAGE) {
		view_usage(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_WORKFLOWS) {
		view_workflows(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_SDWAN) {
		view_sdwan(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_TROUBLE) {
		view_trouble(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_SECURITY) {
		view_secpage(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_STORAGE) {
		view_naspage(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_DEVELOPER || app.node == NODE_BUILDER) {
		view_developer(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.node == NODE_JAIL) {
		jail_page(h);
		h_raw(h, "</main>");
		return;
	}
	hostbar(h, s);
	{
		/* The leaves' names, for the export of what is shown. */
		static const char *const leaf[] = {
			[TAB_SUMMARY] = "summary", [TAB_JAILS] = "jails",
			[TAB_SERVICES] = "services", [TAB_NETWORK] = "network",
			[TAB_FIREWALL] = "firewall", [TAB_PACKAGES] = "packages",
			[TAB_STORAGE] = "storage", [TAB_KERNEL] = "kernel",
			[TAB_SYSCTL] = "sysctl", [TAB_CERTS] = "certificates",
			[TAB_SSH] = "ssh", [TAB_PROCESSES] = "processes",
			[TAB_LOG] = "log", [TAB_CRASHES] = "crashes",
		};
		/* The tabs; those of several sections (hosttab.c) have a
		 * row of them under these. */
		static const struct {
			const char	*arg, *title;
			int		 tab, tab2, tab3, tab4, tab5, tab6;
		} tabs[] = {
			{ "summary", "Summary", TAB_SUMMARY, -1, -1, -1, -1,
			    -1 },
			{ "monitoring", "Monitoring", TAB_MONITORING, TAB_ALERTS,
			    -1, -1, -1, -1 },
			{ "jails", "Jails", TAB_JAILS, -1, -1, -1, -1, -1 },
			{ "virtualization", "Virtualization", TAB_VIRTUALIZATION,
			    -1, -1, -1, -1, -1 },
			{ "services", "Services", TAB_SERVICES, TAB_MAIL, -1,
			    -1, -1, -1 },
			{ "network", "Network", TAB_NETWORK, TAB_RELAY,
			    TAB_IPSEC, -1, -1, -1 },
			{ "firewall", "Firewall", TAB_FIREWALL, -1, -1, -1, -1,
			    -1 },
			{ "packages", "Packages", TAB_PACKAGES, -1, -1, -1, -1,
			    -1 },
			{ "storage", "Storage", TAB_STORAGE, -1, -1, -1, -1,
			    -1 },
			{ "system", "System", TAB_SYSTEM, TAB_SYSCTL, TAB_KERNEL,
			    TAB_PROCESSES, TAB_MODELS, TAB_CRASHES },
			{ "security", "Security", TAB_SECURITY, TAB_SSH,
			    TAB_CERTS, -1, -1, -1 },
			{ "log", "Log", TAB_LOG, -1, -1, -1, -1, -1 },
			{ "jobs", "Jobs", TAB_JOBS, -1, -1, -1, -1, -1 },
			{ "terminal", "Terminal", TAB_TERMINAL, -1, -1, -1,
			    -1, -1 },
		};
		size_t		 t;
		bool		 on, mon;

		/* The tunnels measured are Monitoring's, not Network's. */
		mon = app.tab == TAB_NETWORK && app.net.kind == NET_MONITORS;
		h_raw(h, "<nav class=\"tabs\">");
		for (t = 0; t < nitems(tabs); t++) {
			on = (int)app.tab == tabs[t].tab || (int)app.tab ==
			    tabs[t].tab2 || (int)app.tab == tabs[t].tab3 ||
			    (int)app.tab == tabs[t].tab4 ||
			    (int)app.tab == tabs[t].tab5 ||
			    (int)app.tab == tabs[t].tab6;
			if (mon)
				on = tabs[t].tab == TAB_MONITORING;
			h_fmt(h, "<button class=\"tab%s\" data-act=\"tab\" "
			    "data-arg=\"%s\">%s</button>", on ? " on" : "",
			    tabs[t].arg, tabs[t].title);
		}
		if ((size_t)app.tab < nitems(leaf) && leaf[app.tab] != NULL &&
		    !mon && !(app.tab == TAB_NETWORK &&
		    app.net.kind == NET_WG_TOOLS))
			export_bar(h, app.tab == TAB_NETWORK &&
			    NET_PLUGIN(app.net.kind) ? (app.net.kind == NET_BIRD ?
			    "bird" : "ipsec") : leaf[app.tab]);
		h_raw(h, "</nav>");
		hosttab_nav(h, s);
		/* A confirmed commit waiting to be kept, on every tab. */
		view_pending(h, s);
	}
	if (app.tab == TAB_SUMMARY) {
		view_summary(h, s);
		view_transport(h, s);
		view_tlscert(h, s);
		view_safe(h, s);
		view_drift(h, s);
		view_hostconf(h, s);
		peek_box(h);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_MONITORING) {
		view_usage_host(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_ALERTS) {
		view_mute(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_JOBS) {
		view_jobs(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_VIRTUALIZATION) {
		view_virtualization(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_SERVICES) {
		view_services(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_NETWORK) {
		view_network(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_STORAGE) {
		view_storage(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_SYSTEM) {
		view_system(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_SECURITY) {
		view_hostsec(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_MAIL) {
		view_mail(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_RELAY) {
		view_relay(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_IPSEC) {
		/* A part of the Network tab's base system: its row above. */
		h_raw(h, "<div class=\"toolbar\">");
		net_base_nav(h);
		h_raw(h, "</div>");
		view_ipsecbase(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_KERNEL) {
		view_kernel(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_CRASHES) {
		view_crashes(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_CERTS) {
		view_certs(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_SSH) {
		view_ssh(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_SYSCTL) {
		view_sysctl(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_PROCESSES) {
		view_procs(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_MODELS) {
		view_models(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_LOG) {
		view_logs(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_TERMINAL) {
		view_terminal(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_FIREWALL) {
		view_firewall(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (app.tab == TAB_PACKAGES) {
		view_packages(h, s);
		h_raw(h, "</main>");
		return;
	}
	if (s->list != NULL && ucl_array_size(jget(s->list,
	    "conf_errors")) > 0) {
		h_raw(h, "<div class=\"notice warn\"><b>Configuration "
		    "problems</b> (from jail(8) -e)<ul>");
		it = NULL;
		while ((e = ucl_object_iterate(jget(s->list, "conf_errors"),
		    &it, true)) != NULL) {
			h_raw(h, "<li><code>");
			h_txt(h, jstr(e, "scope"));
			h_raw(h, "</code><pre>");
			h_txt(h, jstr(e, "message"));
			h_raw(h, "</pre></li>");
		}
		h_raw(h, "</ul></div>");
	}
	h_raw(h, "<div class=\"toolbar\"><input class=\"filter\" "
	    "id=\"filter\" data-input=\"filter\" placeholder=\"Filter jails\" "
	    "autocomplete=\"off\" spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_fmt(h, "><span class=\"tally\"><b class=\"c-run\">%d</b> running · "
	    "<b>%d</b> stopped · <b>%d</b> total</span>"
	    "<span class=\"sorts\">Sort", count_state(s, "running"),
	    count_state(s, "stopped"), count_state(s, NULL));
	for (n = 0; n <= JAIL_SORT_NAME; n++)
		h_fmt(h, "<button class=\"ghost small%s\" data-act=\"jail-sort\" "
		    "data-arg=\"%s\">%s%s</button>", app.jail_sort == n ?
		    " on" : "", jail_sorts[n], jail_sorts[n],
		    app.jail_sort != n ? "" : app.jail_sort_desc ? " ▴" : " ▾");
	h_raw(h, "</span>");
	jailmk_buttons(h);
	h_raw(h, "</div>");
	if (s->list == NULL) {
		h_raw(h, s->failed ? "<div class=\"empty\"><h2>No data</h2>"
		    "<p>The host has not answered yet.</p></div>" :
		    "<div class=\"empty\"><div class=\"loader\"></div></div>");
		h_raw(h, "</main>");
		return;
	}
	/* Those that match, in the order asked for. */
	n = (int)ucl_array_size(jget(s->list, "jails"));
	if ((rows = calloc(n > 0 ? n : 1, sizeof(*rows))) == NULL)
		abort();
	shown = 0;
	it = NULL;
	while ((j = ucl_object_iterate(jget(s->list, "jails"), &it,
	    true)) != NULL) {
		/* A jail is known by its name. */
		if (jstr(j, "name") == NULL || (app.filter[0] != '\0' &&
		    strstr(jstr(j, "name"), app.filter) == NULL))
			continue;
		rows[shown++] = j;
	}
	qsort(rows, shown, sizeof(*rows), jail_cmp);
	h_fmt(h, "<div class=\"grid%s\">", stale(s) ? " is-stale" : "");
	for (n = 0; n < shown; n++)
		card(h, s, rows[n]);
	h_raw(h, "</div>");
	free(rows);
	if (shown == 0)
		h_raw(h, app.filter[0] != '\0' ? "<div class=\"empty\"><p>"
		    "Nothing matches the filter.</p></div>" :
		    "<div class=\"empty\"><h2>No jails</h2><p>Nothing is "
		    "running and nothing is configured in jail.conf or "
		    "jail.conf.d.</p></div>");
	h_raw(h, "</main>");
}

/* The page of the jail selected in the tree. */
static void
jail_page(struct html *h)
{
	const ucl_object_t	*j, *p, *v;
	ucl_object_iter_t	 it, vit;
	struct server		*s;
	struct jailui		*u;
	const char		*cls, *keys[] = { "ip4", "ip6" };
	char			 buf[64], *jv;
	int			 i, k;

	s = cur_server();
	/* The host's jails not read yet: they are being read. */
	if (s != NULL && s->list == NULL && app.jail[0] != '\0') {
		h_raw(h, s->failed ? "<div class=\"empty\"><h2>Not read</h2>"
		    "<p>The host's jails could not be read.</p></div>" :
		    "<div class=\"empty\"><div class=\"loader\"></div></div>");
		return;
	}
	if (app.jail[0] == '\0' || s == NULL ||
	    (j = find_jail(s, app.jail)) == NULL) {
		h_raw(h, "<div class=\"empty\"><h2>No such jail</h2><p>It is "
		    "neither running nor configured on this host any more."
		    "</p></div>");
		return;
	}
	u = jailui(s, app.jail);
	cls = state_class(s, j, u);
	h_fmt(h, "<section class=\"jail-page s-%s\"><header>"
	    "<i class=\"led\"></i><h1>", cls);
	h_txt(h, app.jail);
	h_raw(h, "</h1><span class=\"state\">");
	h_txt(h, cls);
	h_raw(h, "</span><span class=\"dim\">on ");
	h_txt(h, s->name);
	h_fmt(h, "</span><button class=\"%s\" data-act=\"close-drawer\" "
	    "title=\"%s\">%s</button></header><div class=\"jail-body\">",
	    app.peek ? "icon close" : "ghost small", app.peek ? "Close" :
	    "Back to the host", app.peek ? "×" : "← host");
	actions(h, s, j, u, true);
	if (jstr(j, "state") != NULL && strcmp(jstr(j, "state"),
	    "running") == 0) {
		h_raw(h, "<button class=\"ghost small\" "
		    "data-act=\"jail-packages\"");
		h_attr(h, "data-arg", app.jail);
		h_raw(h, ">Packages of this jail</button>");
		h_raw(h, "<button class=\"ghost small\" "
		    "data-act=\"jail-services\"");
		h_attr(h, "data-arg", app.jail);
		h_raw(h, ">Services of this jail</button>");
	}
	if (u->error[0] != '\0') {
		h_raw(h, "<p class=\"err\">");
		h_txt(h, u->error);
		h_raw(h, "</p>");
	}
	jail_commit_note(h, s, app.jail);

	h_raw(h, "<h4>Addresses</h4><ul class=\"chips\">");
	for (k = 0; k < 2; k++) {
		it = NULL;
		while ((v = ucl_object_iterate(jget(j, keys[k]), &it,
		    true)) != NULL) {
			h_raw(h, "<li class=\"chip\"><span>");
			h_txt(h, ucl_object_tostring(v));
			h_raw(h, "</span><button class=\"icon\" "
			    "data-act=\"address-remove\" title=\"Remove\"");
			h_attr(h, "data-arg", app.jail);
			h_attr(h, "data-value", ucl_object_tostring(v));
			h_raw(h, ">×</button></li>");
		}
	}
	h_raw(h, "<li><button class=\"ghost small\" data-act=\"address-add\"");
	h_attr(h, "data-arg", app.jail);
	h_raw(h, ">+ address</button></li></ul>");

	h_raw(h, "<h4>Jail</h4><dl class=\"kv\">");
	if (jget(j, "jid") != NULL && ucl_object_type(jget(j, "jid")) ==
	    UCL_INT) {
		snprintf(buf, sizeof(buf), "%lld", (long long)jint(j, "jid",
		    0));
		h_raw(h, "<dt>jid</dt><dd>");
		h_txt(h, buf);
		h_raw(h, "</dd>");
	}
	{
		static const char *fields[] = { "hostname", "path",
		    "osrelease", "interface", "scope" };

		for (i = 0; i < 5; i++) {
			if (jstr(j, fields[i]) == NULL)
				continue;
			h_raw(h, "<dt>");
			h_txt(h, fields[i]);
			h_raw(h, "</dt><dd class=\"mono\">");
			h_txt(h, jstr(j, fields[i]));
			h_raw(h, "</dd>");
		}
	}
	h_fmt(h, "<dt>vnet</dt><dd>%s</dd><dt>persist</dt><dd>%s</dd>",
	    jbool(j, "vnet") ? "yes" : "no", jbool(j, "persist") ? "yes" :
	    "no");
	h_raw(h, "</dl>");
	jail_allow_section(h, s, j);

	/*
	 * A jail with a network of its own: that network is in the host's
	 * Network tab, with the jail picked there, as are its plugins.
	 */
	if (net_jail_ok(j)) {
		h_raw(h, "<p class=\"jail-net\">Its network is its own (vnet), "
		    "read and changed from the host: <button class=\"ghost "
		    "small\" data-act=\"jail-net\"");
		h_attr(h, "data-arg", jstr(j, "name"));
		h_raw(h, ">Open it in the Network tab</button></p>");
	}
	view_jail_datasets(h, s, j);

	if (ucl_array_size(jget(j, "params")) > 0) {
		h_raw(h, "<h4>Configuration <span class=\"dim\">as jail(8) "
		    "reads it</span></h4><table class=\"params\">");
		it = NULL;
		while ((p = ucl_object_iterate(jget(j, "params"), &it,
		    true)) != NULL) {
			h_raw(h, "<tr><th>");
			h_txt(h, jstr(p, "key"));
			h_raw(h, "</th><td>");
			vit = NULL;
			while ((v = ucl_object_iterate(jget(p, "values"), &vit,
			    true)) != NULL) {
				jv = (char *)(uintptr_t)ucl_object_tostring(v);
				h_raw(h, "<code>");
				h_txt(h, jv);
				h_raw(h, "</code>");
			}
			h_raw(h, "</td></tr>");
		}
		h_raw(h, "</table>");
	}

	h_raw(h, "<h4>History</h4><ul class=\"history\">");
	k = 0;
	for (i = 0; i < app.nops; i++) {
		const char *t = app.ops[i].title;
		size_t tl = strlen(t), jl = strlen(app.jail);

		if (tl < jl || strstr(t, app.jail) == NULL)
			continue;
		h_fmt(h, "<li class=\"op o-%s\" data-act=\"trace\" "
		    "data-arg=\"%d\">", op_class(&app.ops[i]), app.ops[i].id);
		h_raw(h, "<i class=\"led\"></i>");
		h_txt(h, t);
		h_raw(h, "</li>");
		k++;
	}
	if (k == 0)
		h_raw(h, "<li class=\"dim\">Nothing done from here yet.</li>");
	h_raw(h, "</ul></div></section>");
}

static void
dock(struct html *h)
{
	const struct op	*o;
	char		 dur[32];
	int		 i, n;

	h_raw(h, app.dock_open ? "<section class=\"dock open\">" RESIZER("y",
	    "dock") : "<section class=\"dock\">");
	h_fmt(h, "<header data-act=\"dock\"><span class=\"label\">%s</span>"
	    "<div class=\"recent\">", app.dock_open ? "Tasks" :
	    "Recent tasks");
	/*
	 * The last few, always in sight while the dock is closed: what
	 * each was, on which host, how it ended and how long it took.
	 * One picked opens below.  Open, the list below has them all, so
	 * the strip goes.
	 */
	for (i = 0, n = 0; !app.dock_open && i < app.nops && n < 6; i++) {
		o = &app.ops[i];
		if (o->quiet)
			continue;
		n++;
		h_fmt(h, "<span class=\"last o-%s%s\" data-act=\"trace\" "
		    "data-arg=\"%d\"", op_class(o), app.dock_open &&
		    o->id == app.trace_op ? " selected" : "", o->id);
		h_attr(h, "title", o->state == OP_FAILED && o->error[0] !=
		    '\0' ? o->error : o->title);
		h_raw(h, "><i class=\"led\"></i><b>");
		h_txt(h, o->title);
		h_raw(h, "</b><small>");
		h_txt(h, o->server);
		if (o->state == OP_RUNNING)
			h_raw(h, o->live ? " · live" : " · running");
		else {
			fmt_dur(dur, sizeof(dur), (int64_t)((o->finished -
			    o->started) * 1000));
			h_fmt(h, " · %s · ", o->state == OP_OK ? "done" :
			    "failed");
			h_txt(h, dur);
		}
		h_raw(h, "</small></span>");
	}
	/* The page's own polls, counted apart; shown in the open list on
	 * request, dimmed. */
	for (i = 0, n = 0; i < app.nops; i++)
		if (app.ops[i].quiet)
			n++;
	if (n > 0)
		h_fmt(h, "<button class=\"ghost small quiet%s\" data-act=\""
		    "quiet-toggle\" title=\"Reads the page made by itself, "
		    "timers and refreshes after a job: %s\">%d in the "
		    "background</button>", app.show_quiet ? " on" : "",
		    app.show_quiet ? "listed below, dimmed; press to hide" :
		    "press to list them below", n);
	h_raw(h, "</div>");
	h_fmt(h, "<button class=\"ghost small%s\" data-act=\"queue\" title=\""
	    "Changes are held in a queue until you press Run, and sent "
	    "together: the host runs them in order, also when it loses the "
	    "console. Off, a change is sent at once.\">Queue%s</button>",
	    app.queue_on ? " on" : "", app.queue_on ? " on" : " off");
	if (app.nbatch > 0)
		h_fmt(h, "<button class=\"primary small\" data-act=\"queue-run\">"
		    "Run %d</button><button class=\"ghost small\" "
		    "data-act=\"queue-clear\">Clear</button><button class=\""
		    "ghost small\" data-act=\"queue-to-wf\" title=\"What waits "
		    "here, kept as a workflow\">As a workflow</button>",
		    app.nbatch);
	h_fmt(h, "<span class=\"chev\">%s</span></header>",
	    app.dock_open ? "▾" : "▴");
	if (app.dock_open) {
		h_raw(h, "<div class=\"dock-body\">" RESIZER("x", "ops")
		    "<ol class=\"ops\">");
		/* What waits in the queue, in the order it will run. */
		for (i = 0; i < app.nbatch; i++) {
			h_fmt(h, "<li class=\"op o-queued\"><i class=\"led\"></i>"
			    "<span class=\"t\">%d. ", i + 1);
			h_txt(h, app.batch[i].title);
			h_raw(h, "</span><span class=\"s\">");
			h_txt(h, app.batch[i].host);
			h_fmt(h, " · queued here</span><button class=\"icon\" "
			    "data-act=\"queue-drop\" data-arg=\"%d\" title=\""
			    "Take it out of the queue\">×</button></li>", i);
		}
		for (i = 0; i < app.nops; i++) {
			o = &app.ops[i];
			if (o->quiet && !app.show_quiet)
				continue;
			h_fmt(h, "<li class=\"op o-%s%s%s\" data-act=\"trace\" "
			    "data-arg=\"%d\"><i class=\"led\"></i>",
			    op_class(o), o->id == app.trace_op ? " selected" :
			    "", o->quiet ? " o-quiet" : "", o->id);
			{
				time_t		when = (time_t)(o->started / 1000);
				struct tm	tm;
				char		clock[16];

				localtime_r(&when, &tm);
				strftime(clock, sizeof(clock), "%H:%M:%S", &tm);
				h_fmt(h, "<span class=\"w\" title=\"When it "
				    "began\">%s</span>", clock);
			}
			h_raw(h, "<span class=\"t\">");
			h_txt(h, o->title);
			h_raw(h, "</span><span class=\"s\">");
			h_txt(h, o->server);
			if (o->job > 0) {
				h_fmt(h, " · job %lld%s", o->job, o->waiting ?
				    ", host away, it runs on there" : "");
				/* The timer runs on the host, even while offline. */
				if (o->state == OP_RUNNING && o->confirm_by > 0)
					h_fmt(h, ", made in safe mode: undone in "
					    "%lld s unless confirmed",
					    o->confirm_by - (long long)(arc_now() /
					    1000) > 0 ? o->confirm_by - (long long)(
					    arc_now() / 1000) : 0);
			}
			else if (o->live && o->state == OP_RUNNING)
				h_raw(h, " · live");
			h_raw(h, "</span>");
			if (o->state != OP_RUNNING) {
				fmt_dur(dur, sizeof(dur), (int64_t)
				    ((o->finished - o->started) * 1000));
				h_raw(h, "<span class=\"d\">");
				h_txt(h, dur);
				h_raw(h, "</span>");
			}
			if (o->state == OP_RUNNING && o->job > 0 &&
			    (o->what == JOB_WATCH || o->what == JOB_NAT64LSN) &&
			    o->confirm_by > (long long)(arc_now() / 1000) &&
			    !o->waiting)
				h_fmt(h, "<button class=\"small\" "
				    "data-act=\"op-confirm\" data-arg=\"%d\" "
				    "title=\"Keep this change and stop its "
				    "rollback timer\">Confirm</button>", o->id);
			if (o->state == OP_FAILED && o->again != NULL)
				h_fmt(h, "<button class=\"ghost small retry\" "
				    "data-act=\"op-retry\" data-arg=\"%d\" "
				    "title=\"Send it again, as it was\">Retry"
				    "</button>", o->id);
			if (o->state != OP_RUNNING)
				;
			else if (o->job > 0 || o->req != 0 || o->live)
				h_fmt(h, "<button class=\"icon\" "
				    "data-act=\"op-cancel\" data-arg=\"%d\" "
				    "title=\"%s\">×</button>", o->id, o->job > 0 ?
				    "Take the job back: out of the host's queue "
				    "if it has not started; a safe change waiting "
				    "to be confirmed is undone now" : "Stop waiting "
				    "for this; the host may still finish it");
			h_raw(h, "</li>");
		}
		if (app.nops == 0)
			h_raw(h, "<li class=\"dim\">Actions and manual "
			    "refreshes show up here with what they ran.</li>");
		h_raw(h, "</ol><div class=\"trace-pane\">");
		if ((o = op_find(app.trace_op)) != NULL)
			view_trace(h, o);
		else
			h_raw(h, "<div class=\"empty small\"><p>Pick an entry "
			    "to see its workflow: every library call, system "
			    "call and program behind it.</p></div>");
		h_raw(h, "</div></div>");
	}
	h_raw(h, "</section>");
}

/* The themes of the stylesheet: html[data-theme], "" the default. */
static const struct {
	const char	*name, *title;
} themes[] = {
	{ "", "Graphite" }, { "tron", "Tron" }, { "amber", "Amber" },
	{ "matrix", "Matrix" },
	{ "synth", "Synth" }, { "slate", "Slate" }, { "onyx", "Onyx" },
	{ "paper", "Paper" }, { "sand", "Sand" }, { "mist", "Mist" },
	{ "mint", "Mint" },
};

/*
 * Settings, a section of its own: a tab for each part.  What is kept in
 * this browser (the look), who is told when a task ends, the read-only
 * API tokens, the keys that sign in, the console's own settings, and
 * what web.conf alone sets.
 */
static const struct {
	int		 tab;
	const char	*arg, *title;
} settabs[] = {
	{ SET_LOOK, "look", "Look" },
	{ SET_NOTIFY, "notify", "Notifications" },
	{ SET_AAA, "aaa", "Access" },
	{ SET_CONSOLE, "console", "Console" },
	{ SET_UPDATE, "update", "Update" },
	{ SET_CA, "ca", "Certificate authority" },
	{ SET_CLUSTER, "cluster", "Cluster" },
	{ SET_PLUGINS, "plugins", "Plugins" },
	{ SET_WEBCONF, "webconf", "web.conf" },
	{ SET_NEWS, "news", "What's new" },
};

/* The name of a Settings tab in the page's address. */
const char *
settab_arg(int tab)
{
	size_t	i;

	for (i = 0; i < sizeof(settabs) / sizeof(settabs[0]); i++)
		if (settabs[i].tab == tab)
			return (settabs[i].arg);
	return (settabs[0].arg);
}

int
settab_of(const char *arg)
{
	size_t	i;

	for (i = 0; i < sizeof(settabs) / sizeof(settabs[0]); i++)
		if (strcmp(settabs[i].arg, arg) == 0)
			return (settabs[i].tab);
	return (SET_LOOK);
}

static void
set_look(struct html *h)
{
	int	i;

	h_raw(h, "<h3>Theme</h3><div class=\"themes\">");
	for (i = 0; i < (int)(sizeof(themes) / sizeof(themes[0])); i++)
		h_fmt(h, "<button type=\"button\" class=\"theme t-%s%s\" "
		    "data-act=\"theme\" data-arg=\"%s\"><i></i>%s</button>",
		    themes[i].name[0] != '\0' ? themes[i].name : "graphite",
		    strcmp(app.theme, themes[i].name) == 0 ? " on" : "",
		    themes[i].name, themes[i].title);
	plugins_themes(h);
	h_fmt(h, "</div><p class=\"dim\">Kept in this browser. Graphite is "
	    "the default; Tron, Amber, Matrix and Synth are the neon ones, "
	    "with glow and capitals.</p><h3>Motion</h3><label class=\""
	    "toggle\"><input type=\"checkbox\" data-act=\"fx\"%s><span>Blur "
	    "and idle animations <em>off is lighter on slow browsers; kept "
	    "in this browser</em></span></label>", app.fx ? " checked" : "");
}

static void	settings_fields(struct html *, int);

/* What each host leaves out of the alerts, and whether it is sampled. */
static const struct tcol	mutecols[] = {
	{ "Host", "name", false }, { "Left out", "mute", false },
	{ "Sampled", "sampled", false },
};

static void
mute_hosts(struct html *h)
{
	const ucl_object_t	**rows, *r;
	ucl_object_t		 *arr, *o;
	char			  m[64];
	int			  i;

	h_raw(h, "<h3 class=\"set-sub\">Hosts left out</h3><p class=\"dim\">"
	    "What of each host is neither mailed nor sent to Telegram, as its "
	    "Monitoring tab sets it; its alarms are kept and shown all the same. "
	    "A host not sampled has no utilization to tell.</p>");
	if (app.nservers == 0) {
		h_raw(h, "<p class=\"dim mutehosts-none\">No host yet.</p>");
		return;
	}
	arr = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < app.nservers; i++) {
		const struct server	*s = &app.servers[i];

		snprintf(m, sizeof(m), "%s", (s->mute & MUTE_ALL) != 0 ? "all" :
		    (s->mute & (MUTE_UTIL | MUTE_SESSIONS)) == (MUTE_UTIL |
		    MUTE_SESSIONS) ? "utilization, sessions" : (s->mute &
		    MUTE_UTIL) != 0 ? "utilization" : (s->mute & MUTE_SESSIONS) !=
		    0 ? "sessions" : "");
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(s->name), "name",
		    0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->id), "id", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromstring(m), "mute", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->sampling_off ?
		    "no" : "yes"), "sampled", 0, false);
		ucl_array_append(arr, o);
	}
	h_raw(h, "<div class=\"toolbar\"><input class=\"filter\" id=\"filter\" "
	    "data-input=\"filter\" placeholder=\"Filter\" autocomplete=\"off\" "
	    "spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_raw(h, "></div><table class=\"net mutehosts\">");
	tbl_head(h, "mutehosts", mutecols, 3, 0);
	h_raw(h, "<tbody>");
	rows = tbl_rows("mutehosts", arr, mutecols, 3, app.filter);
	for (i = 0; (r = rows[i]) != NULL; i++) {
		h_raw(h, "<tr><td><b>");
		h_txt(h, jstr(r, "name"));
		h_raw(h, "</b></td><td>");
		if (jstr(r, "mute")[0] != '\0')
			h_txt(h, jstr(r, "mute"));
		else
			h_raw(h, "<span class=\"dim\">nothing</span>");
		h_raw(h, "</td><td>");
		h_txt(h, jstr(r, "sampled"));
		h_raw(h, "</td></tr>");
	}
	free(rows);
	ucl_object_unref(arr);
	h_raw(h, "</tbody></table>");
}

/* A way's cases (mail_case, telegram_case): a fault's type or the
 * limits crossed, each told or not, with a cool-down of its own. */
static const struct tcol	casecols[] = {
	{ "Case", "label", false }, { "Type", "type", false },
	{ "Told", "include", false }, { "Cool-down, minutes", "cooldown",
	true },
};

static void
case_table(struct html *h, int way)
{
	const char		 *key, *id;
	const ucl_object_t	**rows, *r, *k;
	ucl_object_t		 *arr;
	ucl_object_iter_t	  it;
	int			  i;

	key = way == 0 ? "mail_case" : "telegram_case";
	id = way == 0 ? "mailcases" : "tgcases";
	it = NULL;
	while ((k = ucl_object_iterate(jget(app.settings, "settings"), &it,
	    true)) != NULL)
		if (jstr(k, "key") != NULL && strcmp(jstr(k, "key"), key) == 0)
			break;
	if (k == NULL)
		return;
	h_raw(h, "<fieldset class=\"cases\"><legend>");
	h_txt(h, jstr(k, "label"));
	h_raw(h, "</legend><p class=\"dim\">");
	h_txt(h, jstr(k, "help"));
	h_raw(h, "</p><div class=\"toolbar\"><input class=\"filter\" "
	    "data-input=\"case-filter\" placeholder=\"Filter\" autocomplete="
	    "\"off\" spellcheck=\"false\"");
	h_attr(h, "data-arg", way == 0 ? "mail" : "telegram");
	h_attr(h, "value", app.case_filter[way]);
	h_fmt(h, "></div><table class=\"net cases %s\">", id);
	tbl_head(h, id, casecols, 4, 0);
	h_raw(h, "<tbody>");
	arr = alert_cases(key);
	rows = tbl_rows(id, arr, casecols, 4, app.case_filter[way]);
	for (i = 0; (r = rows[i]) != NULL; i++) {
		h_fmt(h, "<tr id=\"%s-row-", id);
		h_url(h, jstr(r, "type"));
		h_raw(h, "\"");
		h_attr(h, "data-case", jstr(r, "type"));
		h_raw(h, "><td><b>");
		h_txt(h, jstr(r, "label"));
		h_raw(h, "</b></td><td class=\"mono\">");
		h_txt(h, jstr(r, "type"));
		h_fmt(h, "</td><td><input type=\"checkbox\" name=\"case-in:%s\""
		    " title=\"Told on this way\"%s></td><td><input "
		    "inputmode=\"numeric\" size=\"5\" placeholder=\"the "
		    "one for all\" autocomplete=\"off\"", jstr(r, "type"),
		    strcmp(jstr(r, "include"), "yes") == 0 ? " checked" : "");
		h_fmt(h, " name=\"case-cd:%s\"", jstr(r, "type"));
		h_attr(h, "value", jstr(r, "cooldown"));
		h_raw(h, "></td></tr>");
	}
	free(rows);
	ucl_object_unref(arr);
	h_raw(h, "</tbody></table></fieldset>");
}

static void
set_notify(struct html *h)
{
	const ucl_object_t	*k;
	ucl_object_iter_t	 it;
	char			*here;
	int			 n;

	h_raw(h, "<p class=\"dim\">A change that ends in one browser is told "
	    "to the others listed here, open or not. A browser joins when "
	    "notifications are allowed in it, with <b>Notify</b> in the top "
	    "bar.</p>");
	here = arc_push_here();
	n = 0;
	it = NULL;
	h_raw(h, "<ul class=\"keys devices\">");
	while ((k = ucl_object_iterate(jget(app.push, "devices"), &it,
	    true)) != NULL) {
		char when[32];

		n++;
		h_raw(h, "<li><span class=\"name\">");
		h_txt(h, jstr(k, "name"));
		if (jstr(k, "endpoint") != NULL && strcmp(jstr(k, "endpoint"),
		    here) == 0)
			h_raw(h, " <em>this one</em>");
		h_raw(h, "</span><span class=\"dim\">");
		h_txt(h, jstr(k, "service"));
		fmt_age(when, sizeof(when), (double)jint(k, "added", 0) * 1000);
		h_raw(h, " · since ");
		h_txt(h, when);
		h_raw(h, "</span><button type=\"button\" class=\"icon\" "
		    "data-act=\"push-remove\" title=\"Stop telling this "
		    "device\"");
		h_attr(h, "data-arg", jstr(k, "endpoint"));
		h_raw(h, ">×</button></li>");
	}
	if (n == 0)
		h_raw(h, "<li class=\"dim\">No device yet.</li>");
	h_raw(h, "</ul>");
	free(here);
	/* By mail: what happened on the hosts, open page or not. */
	h_raw(h, "<h3>By mail</h3>");
	if (app.settings == NULL) {
		h_raw(h, "<div class=\"loader\"></div>");
		return;
	}
	h_raw(h, "<form data-form=\"settings-mail\" class=\"settings set-form "
	    "mail\"><p class=\"dim\">Faults, a limit crossed, jobs and "
	    "workflow runs, mailed whether or not a page is open: the console "
	    "reads each host's events, and its host's <code>sendmail(8)</code> "
	    "sends them, twenty mails an hour at most.</p>");
	settings_fields(h, SETG_MAIL);
	case_table(h, 0);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button> <button type=\"button\" class=\"ghost\" data-act=\""
	    "mail-test\"%s>Send a test mail</button></div></form>",
	    app.modal_busy ? " disabled" : "", app.modal_busy ? " disabled" :
	    "");
	/* Keep the late relay form in its own region beside the editors. */
	h_raw(h, "<div id=\"settings-dma\" class=\"region\">");
	dma_settings(h);
	h_raw(h, "</div>");
	/* By Telegram: the same, to chats, by a bot, from a host. */
	h_raw(h, "<h3>By Telegram</h3><form data-form=\"settings-telegram\" "
	    "class=\"settings set-form mail\"><p class=\"dim\">The same, as "
	    "messages a bot of yours writes to your chats: make one with "
	    "@BotFather, give its token here, and write to it once (or add "
	    "it to the group) so that it may write back. A host's agent "
	    "sends them to <code>api.telegram.org</code> over HTTPS, one that "
	    "reaches the world outside; twenty an hour at most.</p>");
	settings_fields(h, SETG_TELEGRAM);
	case_table(h, 1);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button> <button type=\"button\" class=\"ghost\" data-act=\""
	    "telegram-test\"%s>Send a test message</button></div></form>",
	    app.modal_busy ? " disabled" : "", app.modal_busy ? " disabled" :
	    "");
	/* Both ways: how often one thing is told, and what is not. */
	h_raw(h, "<h3>Flapping and quiet hosts</h3><form data-form=\""
	    "settings-alerts\" class=\"settings set-form mail\">");
	settings_fields(h, SETG_ALERTS);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button></div></form>", app.modal_busy ? " disabled" : "");
	mute_hosts(h);
}

void
set_tokens(struct html *h)
{
	static const struct {
		unsigned seconds;
		const char *label;
	} lifetimes[] = {
		{ 0, "Never" }, { 3600, "1 hour" }, { 86400, "1 day" },
		{ 604800, "7 days" }, { 2592000, "30 days" },
		{ 7776000, "90 days" }, { 31536000, "365 days" }
	};
	const ucl_object_t	*k;
	ucl_object_iter_t	 it;
	int			 n;

	if (!app.by_token && strcmp(app.console_role, "owner") == 0) {
		h_raw(h, "<div class=\"pair-entry\"><div><b>Device pairing</b>"
		    "<p>Connect Arcana Deck or enroll a FreeBSD host using "
		    "the code on its screen.</p></div>"
		    "<a class=\"pair-link\" href=\"/pair\">");
		h_raw(h, icon_pair);
		h_raw(h, "Pair a device</a></div>");
	}
	h_raw(h, "<p class=\"dim\">For a program to use the console, with "
	    "<code>Authorization: Bearer</code>. A <b>read</b> token reads "
	    "what the console says: the hosts, their jails, network, storage "
	    "and logs, the workflows and their runs, SD-WAN, and the rest. A "
	    "<b>write</b> token also changes them, as a signed-in user does: "
	    "jobs on the hosts, updates of the agents and the console; what "
	    "it does is audited under its name. Neither reaches this "
	    "console's settings, sign-in, push or enrolment, nor makes "
	    "tokens or changes the CA. Its value is shown once, when it is "
	    "made.</p>");
	if (app.token_value[0] != '\0') {
		h_raw(h, "<div class=\"notice info\"><b>Copy it now: it is not "
		    "shown again.</b><pre class=\"out token\">");
		h_txt(h, app.token_value);
		h_raw(h, "</pre>");
		token_qr(h, app.token_value);
		h_raw(h, "</div>");
	}
	n = 0;
	it = NULL;
	h_raw(h, "<ul class=\"keys tokens\">");
	while ((k = ucl_object_iterate(jget(app.tokens, "tokens"), &it,
	    true)) != NULL) {
		char made[32], used[32];

		n++;
		fmt_age(made, sizeof(made), (double)jint(k, "created", 0) *
		    1000);
		fmt_age(used, sizeof(used), (double)jint(k, "last", 0) * 1000);
		h_raw(h, "<li><span class=\"name\">");
		h_txt(h, jstr(k, "name"));
		h_fmt(h, "</span><span class=\"chip%s\">%s</span>"
		    "<span class=\"dim\">made ", jstr(k, "kind") != NULL &&
		    strcmp(jstr(k, "kind"), "write") == 0 ? " warn" : "",
		    jstr(k, "kind") != NULL && strcmp(jstr(k, "kind"),
		    "write") == 0 ? "write" : "read");
		h_txt(h, made);
		h_raw(h, " · ");
		if (jint(k, "last", 0) > 0) {
			h_raw(h, "used ");
			h_txt(h, used);
		} else
			h_raw(h, "never used");
		if (jstr(k, "expires") != NULL) {
			const char *expires = jstr(k, "expires");
			int64_t left = rc_time(expires) - time(NULL);

			h_raw(h, " · Expires ");
			h_txt(h, expires);
			if (left <= 0)
				h_raw(h, " (expired)");
			else if (left < 3600)
				h_fmt(h, " (%lld min left)", (long long)((left + 59) / 60));
			else
				h_fmt(h, " (%.1f h left)", (double)left / 3600);
		} else
			h_raw(h, " · No expiration");
		h_raw(h, "</span><button type=\"button\" class=\"icon\" "
		    "data-act=\"token-del\" title=\"Delete it\"");
		h_attr(h, "data-arg", jstr(k, "id"));
		h_raw(h, ">×</button></li>");
	}
	if (n == 0)
		h_raw(h, "<li class=\"dim\">No token.</li>");
	h_raw(h, "</ul><div class=\"token-new\"><input data-input=\""
	    "token-name\" spellcheck=\"false\" autocomplete=\"off\" "
	    "maxlength=\"64\" placeholder=\"what will use it\"");
	h_attr(h, "value", app.token_name);
	h_fmt(h, "><select data-input=\"token-kind\" title=\"What it may "
	    "do\"><option value=\"read\"%s>Reads</option><option value=\""
	    "write\"%s>Reads and writes</option></select>",
	    app.token_write ? "" : " selected", app.token_write ? " selected" :
	    "");
	h_raw(h, "<label>Expires <select data-input=\"token-lifetime\">");
	for (size_t i = 0; i < sizeof(lifetimes) / sizeof(lifetimes[0]); i++)
		h_fmt(h, "<option value=\"%u\"%s>%s</option>",
		    lifetimes[i].seconds, lifetimes[i].seconds ==
		    app.token_lifetime ? " selected" : "", lifetimes[i].label);
	h_raw(h, "</select></label><button type=\"button\" class=\"small\" "
	    "data-act=\"token-new\">Make a token</button></div>");
}

void
set_keys(struct html *h)
{
	const ucl_object_t	*k;
	ucl_object_iter_t	 it;

	/* The keys are not shown to a session an API token opened, nor
	 * added from one: it says so, rather than show none. */
	if (app.by_token) {
		h_fmt(h, "<p class=\"notice keys-token\">This session was opened "
		    "%s, so the keys that sign in are neither listed nor added "
		    "here. Sign out, and sign in with a security key or a "
		    "passkey to see and manage them.</p>", signed_in_how());
		return;
	}
	h_raw(h, "<form data-form=\"add-key\" class=\"set-form\"><ul class=\""
	    "keys\">");
	it = NULL;
	while ((k = ucl_object_iterate(app.keys, &it, true)) != NULL) {
		char when[32];

		h_raw(h, "<li><span class=\"name\">");
		h_txt(h, jstr(k, "name"));
		h_raw(h, "</span><span class=\"dim\">");
		h_txt(h, jint(k, "alg", 0) == -8 ? "Ed25519" : jint(k, "alg",
		    0) == -7 ? "ES256" : "RS256");
		if (jget(k, "last_used") != NULL) {
			fmt_age(when, sizeof(when), jint(k, "last_used", 0) *
			    1000.0);
			h_raw(h, " · used ");
			h_txt(h, when);
		}
		h_raw(h, "</span><button type=\"button\" class=\"icon\" "
		    "data-act=\"delete-key\" title=\"Remove\"");
		h_attr(h, "data-arg", jstr(k, "id"));
		h_raw(h, ">×</button></li>");
	}
	h_fmt(h, "</ul><p class=\"dim\">A spare security key, or a passkey: "
	    "open the console on the phone, log in here once, and register "
	    "from there.</p><label>Add a spare key<input name=\"name\" "
	    "placeholder=\"Spare YubiKey, or Pixel\" maxlength=\"64\"></label>"
	    "<div class=\"actions\"><button class=\"primary\"%s>Register key"
	    "</button></div></form>", app.modal_busy ? " disabled" : "");
}

/* Sign-in by a directory: its users are let in with the roles of the
 * user of their name here, or as a token's session is. */
void
set_ldap(struct html *h)
{

	if (app.settings == NULL) {
		h_raw(h, "<div class=\"loader\"></div>");
		return;
	}
	h_raw(h, "<form data-form=\"settings-ldap\" class=\"settings set-form "
	    "mail\"><p class=\"dim\">A directory's users sign in with their "
	    "user name and password: the console looks the user up under the "
	    "base, binds as the entry with the password, and, when a group is "
	    "named, admits its members alone. Always over TLS. Such a "
	    "session does what a token's may: not the console's settings, "
	    "keys, tokens or CA.</p>");
	settings_fields(h, SETG_LDAP);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button></div></form>", app.modal_busy ? " disabled" : "");
}

/* What the hosts' access rules do with an action no rule names, as the
 * roles synchronized write it: the AAA tab's Roles, an owner's. */
void
set_nacm(struct html *h)
{

	if (app.settings == NULL)
		return;
	h_raw(h, "<form data-form=\"settings-nacm\" class=\"settings set-form "
	    "nacm-default\">");
	settings_fields(h, SETG_NACM);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button></div></form>", app.modal_busy ? " disabled" : "");
}

/*
 * The rollback timer each host has, by where it comes from: its own
 * (the host's System tab), the one above for every host, or its agent's
 * own (-w), which the agent says.  The timer goes with each change, so
 * what is shown is what the next one gets.
 */
static const struct tcol	safecols[] = {
	{ "Host", "name", false }, { "Its own", "own", true },
	{ "Its agent's own", "agent", true }, { "The next change waits",
	    "wait", true }, { "Because", NULL, false },
};

static void
safe_hosts(struct html *h)
{
	const ucl_object_t	**rows, *k, *r;
	ucl_object_iter_t	  it;
	ucl_object_t		 *arr, *o;
	const char		 *g;
	int			  i, all, own, agent, wait;

	all = 0;
	it = NULL;
	while ((k = ucl_object_iterate(jget(app.settings, "settings"), &it,
	    true)) != NULL)
		if (jstr(k, "key") != NULL && strcmp(jstr(k, "key"),
		    "safe_wait") == 0 && (g = jstr(k, "value")) != NULL)
			all = atoi(g);
	arr = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < app.nservers; i++) {
		const struct server	*s = &app.servers[i];

		own = s->safe_wait;
		agent = (int)jint(s->list, "host.safe_wait", 0);
		wait = own > 0 ? own : all > 0 ? all : agent;
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(s->name), "name",
		    0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->id), "id", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromint(own), "own", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromint(agent), "agent", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromint(wait), "wait", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromstring(own > 0 ?
		    "its own" : all > 0 ? "every host's" : agent > 0 ?
		    "its agent's" : "unknown"), "why", 0, false);
		ucl_array_append(arr, o);
	}
	h_raw(h, "<h3 class=\"set-sub\">Rollback timer, host by host</h3><p "
	    "class=\"dim\">What each host's next change made in safe mode "
	    "waits for the console before the host undoes it. A host's own "
	    "timer (its System tab) comes first; the one above is for every "
	    "other host.</p>");
	if (app.nservers == 0) {
		ucl_object_unref(arr);
		h_raw(h, "<p class=\"dim safehosts-none\">No host yet.</p>");
		return;
	}
	h_raw(h, "<table class=\"net safehosts\">");
	tbl_head(h, "safehosts", safecols, 5, 1);
	h_raw(h, "<tbody>");
	rows = tbl_rows("safehosts", arr, safecols, 5, NULL);
	for (i = 0; (r = rows[i]) != NULL; i++) {
		h_raw(h, "<tr><td><b>");
		h_txt(h, jstr(r, "name"));
		h_raw(h, "</b></td><td>");
		if (jint(r, "own", 0) > 0)
			h_fmt(h, "%lld s", (long long)jint(r, "own", 0));
		else
			h_raw(h, "<span class=\"dim\">none</span>");
		h_raw(h, "</td><td>");
		if (jint(r, "agent", 0) > 0)
			h_fmt(h, "%lld s", (long long)jint(r, "agent", 0));
		else
			h_raw(h, "<span class=\"dim\" title=\"An agent before "
			    "0.131 does not say it: 60 s unless its -w says\">"
			    "not said</span>");
		h_raw(h, "</td><td>");
		if (jint(r, "wait", 0) > 0)
			h_fmt(h, "<b>%lld s</b>", (long long)jint(r, "wait", 0));
		else
			h_raw(h, "<span class=\"dim\">its agent's own</span>");
		h_raw(h, "</td><td>");
		h_txt(h, jstr(r, "why"));
		h_raw(h, "</td><td class=\"acts\">");
		/* Its own set, and one for every host: its own let go. */
		if (jint(r, "own", 0) > 0 && all > 0) {
			h_raw(h, "<button class=\"ghost small\" "
			    "data-act=\"safe-follow\"");
			h_attr(h, "data-arg", jstr(r, "id"));
			h_fmt(h, " title=\"Its own timer let go: it waits %d s, as "
			    "every host\">Use every host's</button>", all);
		}
		h_raw(h, "</td></tr>");
	}
	free(rows);
	ucl_object_unref(arr);
	h_raw(h, "</tbody></table>");
}

static void
developer_hosts(struct html *h)
{
	const ucl_object_t *mode;
	bool enabled, owner;

	if (app.nservers == 0)
		return;
	owner = !app.by_token && strcmp(app.console_role, "owner") == 0;
	h_raw(h, "<h4>Developer Mode</h4><p class=\"dim\">Allow configured "
	    "test profiles to run in jails on a host.</p>"
	    "<table class=\"net\"><thead><tr><th>Host</th><th>Status</th>"
	    "<th></th></tr></thead><tbody>");
	for (int i = 0; i < app.nservers; i++) {
		const struct server *s = &app.servers[i];

		mode = s->failed ? NULL : jget(s->list, "host.developer_mode");
		enabled = mode != NULL && ucl_object_toboolean(mode);
		h_raw(h, "<tr><td>");
		h_txt(h, s->name);
		h_raw(h, "</td><td>");
		h_txt(h, mode == NULL ? "Unavailable" : enabled ? "On" : "Off");
		h_raw(h, "</td><td>");
		if (owner && mode != NULL) {
			h_raw(h, "<button class=\"ghost small\" data-act=\"developer-mode\"");
			h_attr(h, "data-arg", s->id);
			h_raw(h, ">");
			h_txt(h, enabled ? "Disable" : "Enable");
			h_raw(h, "</button>");
		}
		h_raw(h, "</td></tr>");
	}
	h_raw(h, "</tbody></table>");
}

static void
set_console(struct html *h)
{

	if (app.settings == NULL) {
		h_raw(h, "<div class=\"loader\"></div>");
		return;
	}
	h_raw(h, "<form data-form=\"settings\" class=\"settings set-form\">"
	    "<p class=\"dim\">What is set here is kept in <code>");
	h_txt(h, jstr(app.settings, "file"));
	h_raw(h, "</code> and takes the place of <code>web.conf</code>'s "
	    "value; a field put back to that value follows <code>web.conf"
	    "</code> again.</p>");
	settings_fields(h, SETG_CONSOLE);
	h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>Save"
	    "</button></div></form>", app.modal_busy ? " disabled" : "");
	safe_hosts(h);
	developer_hosts(h);
}

/* The editable settings, the mail's or the others, as fields. */
/* A choice of a setting's, as a select of the values it takes. */
static void
settings_select(struct html *h, const ucl_object_t *k,
    const char *const *vals, const char *const *titles)
{
	const char	*cur;
	int		 i;
	bool		 shown;

	cur = jstr(k, "value") != NULL ? jstr(k, "value") : "";
	h_raw(h, "<label>");
	h_txt(h, jstr(k, "label"));
	h_raw(h, "<select");
	h_attr(h, "name", jstr(k, "key"));
	h_raw(h, ">");
	shown = false;
	for (i = 0; vals[i] != NULL; i++) {
		h_raw(h, "<option");
		h_attr(h, "value", vals[i]);
		h_fmt(h, "%s>", strcmp(cur, vals[i]) == 0 ? " selected" : "");
		h_txt(h, titles != NULL ? titles[i] : vals[i]);
		h_raw(h, "</option>");
		shown = shown || strcmp(cur, vals[i]) == 0;
	}
	/* What it is set to, though none of these (a host by its id, or
	 * one gone): kept as it is unless another is chosen. */
	if (!shown) {
		h_raw(h, "<option selected");
		h_attr(h, "value", cur);
		h_raw(h, ">");
		h_txt(h, cur);
		h_raw(h, "</option>");
	}
	h_raw(h, "</select><small>");
	h_txt(h, jstr(k, "help"));
	h_raw(h, "</small></label>");
}

static void
settings_fields(struct html *h, int group)
{
	const ucl_object_t	*k;
	ucl_object_iter_t	 it;

	it = NULL;
	while ((k = ucl_object_iterate(jget(app.settings, "settings"), &it,
	    true)) != NULL) {
		if (!jbool(k, "editable") || jstr(k, "key") == NULL ||
		    setting_group(jstr(k, "key")) != group)
			continue;
		/* A way's cases: a table of their own (case_table()). */
		if (jstr(k, "type") != NULL && strcmp(jstr(k, "type"),
		    "cases") == 0)
			continue;
		/* What is told, chosen: a severity, which jobs and runs. */
		{
			static const char *const sev[] = { "Critical", "Major",
			    "Minor", "Warning", "none", NULL }, *const which[] = {
			    "failed", "all", "none", NULL };
			const char	*key = jstr(k, "key");
			size_t		 kl = strlen(key);

			if (kl > 7 && strcmp(key + kl - 7, "_faults") == 0) {
				settings_select(h, k, sev, NULL);
				continue;
			}
			if (kl > 5 && (strcmp(key + kl - 5, "_jobs") == 0 ||
			    strcmp(key + kl - 5, "_runs") == 0)) {
				settings_select(h, k, which, NULL);
				continue;
			}
			/* The hosts' default for actions. */
			if (strcmp(key, "nacm_exec_default") == 0) {
				static const char *const nd[] = { "permit",
				    "deny", NULL }, *const ndt[] = { "permit "
				    "(as an agent's own rules have it)", "deny "
				    "(every role's actions permitted by name)",
				    NULL };

				settings_select(h, k, nd, ndt);
				continue;
			}
			/* The host that sends: one of the console's. */
			if (strcmp(key, "telegram_via") == 0) {
				const char	*vals[MAX_SERVERS + 2],
						*titles[MAX_SERVERS + 2];
				int		 i, n;

				n = 0;
				vals[n] = "";
				titles[n++] = "the agent beside the console";
				for (i = 0; i < app.nservers && n <
				    MAX_SERVERS + 1; i++) {
					vals[n] = app.servers[i].name;
					titles[n++] = app.servers[i].name;
				}
				vals[n] = titles[n] = NULL;
				settings_select(h, k, vals, titles);
				continue;
			}
		}
		/* A secret: never shown, said to be set, typed to change. */
		if (jstr(k, "type") != NULL && strcmp(jstr(k, "type"),
		    "secret") == 0) {
			h_raw(h, "<label>");
			h_txt(h, jstr(k, "label"));
			h_raw(h, "<input type=\"password\" autocomplete=\""
			    "new-password\"");
			h_attr(h, "name", jstr(k, "key"));
			h_attr(h, "placeholder", jbool(k, "set") ? "set: type to "
			    "change it" : "none");
			h_raw(h, "><small>");
			h_txt(h, jstr(k, "help"));
			h_raw(h, "</small></label>");
			continue;
		}
		if (jstr(k, "type") != NULL && strcmp(jstr(k, "type"),
		    "bool") == 0) {
			h_raw(h, "<fieldset class=\"toggles\"><label class=\""
			    "toggle\"><input type=\"checkbox\"");
			h_attr(h, "name", jstr(k, "key"));
			h_raw(h, jstr(k, "value") != NULL && strcmp(jstr(k,
			    "value"), "true") == 0 ? " checked" : "");
			h_raw(h, "><span>");
			h_txt(h, jstr(k, "label"));
			h_raw(h, " <em>");
			h_txt(h, jstr(k, "help"));
			h_raw(h, "</em></span></label></fieldset>");
			continue;
		}
		h_raw(h, "<label>");
		h_txt(h, jstr(k, "label"));
		h_raw(h, "<input spellcheck=\"false\" autocomplete=\"off\"");
		h_attr(h, "name", jstr(k, "key"));
		h_attr(h, "value", jstr(k, "value"));
		h_attr(h, "placeholder", jstr(k, "base"));
		h_raw(h, "><small>");
		h_txt(h, jstr(k, "help"));
		if (jbool(k, "overridden")) {
			h_raw(h, " web.conf says: ");
			h_txt(h, jstr(k, "base") != NULL && jstr(k, "base")[0] !=
			    '\0' ? jstr(k, "base") : "nothing");
			h_raw(h, ".");
		}
		h_raw(h, "</small></label>");
	}
}

static void
set_webconf(struct html *h)
{
	const ucl_object_t	*k;
	ucl_object_iter_t	 it;

	if (app.settings == NULL) {
		h_raw(h, "<div class=\"loader\"></div>");
		return;
	}
	h_raw(h, "<p class=\"dim\">Every registered key is bound to the "
	    "relying party and the origin, and these are read once, when the "
	    "console starts: a wrong value locks everyone out. They are "
	    "changed in <code>web.conf</code> only.</p><dl class=\"kv\">");
	it = NULL;
	while ((k = ucl_object_iterate(jget(app.settings, "settings"), &it,
	    true)) != NULL) {
		if (jbool(k, "editable"))
			continue;
		h_raw(h, "<dt>");
		h_txt(h, jstr(k, "label"));
		h_raw(h, "</dt><dd class=\"mono\">");
		h_txt(h, jstr(k, "value"));
		h_raw(h, "</dd>");
	}
	h_raw(h, "</dl>");
}

/*
 * What is new, as the console read it from the repository: the release
 * notes (the tags with messages) or the commits, newest first.  In an
 * update box only what is new; in Settings all of it, the version
 * running marked.
 */
static void
notes_block(struct html *h, bool only_new)
{
	const ucl_object_t	*n;
	ucl_object_iter_t	 it;
	const char		*kind, *body;
	char			 age[32];
	int			 shown;

	if (app.notes_busy) {
		h_raw(h, "<p class=\"dim notes-wait\">Reading what is new in the "
		    "repository…</p>");
		return;
	}
	if (app.notes_error[0] != '\0') {
		h_raw(h, "<p class=\"dim notes-error\">What is new could not be "
		    "read: ");
		h_txt(h, app.notes_error);
		h_raw(h, "</p>");
		return;
	}
	if (app.notes == NULL)
		return;
	kind = jstr(app.notes, "kind");
	h_fmt(h, "<div class=\"notes\"><h3>What is new <small class=\"dim\">"
	    "%s, as %s read them</small></h3><ul class=\"notes\">", kind != NULL
	    && strcmp(kind, "tags") == 0 ? "the release notes" : "the commit "
	    "messages, there being no release notes", jstr(app.notes, "host")
	    != NULL ? jstr(app.notes, "host") : "a host");
	shown = 0;
	it = NULL;
	while ((n = ucl_object_iterate(jget(app.notes, "notes"), &it, true)) !=
	    NULL) {
		if (only_new && !jbool(n, "new"))
			continue;
		if (!only_new && ++shown > 60)
			break;
		if (only_new)
			shown++;
		fmt_age(age, sizeof(age), (double)jint(n, "when", 0) * 1000);
		h_fmt(h, "<li class=\"%s%s\"><b>", jbool(n, "new") ? "new" : "had",
		    jbool(n, "here") ? " here" : "");
		h_txt(h, jstr(n, "title") != NULL ? jstr(n, "title") : "");
		h_raw(h, "</b> <span class=\"dim\">");
		h_txt(h, age);
		if (jbool(n, "here"))
			h_raw(h, " · this one is running");
		else if (!jbool(n, "new") && !only_new)
			h_raw(h, " · in it");
		h_raw(h, "</span>");
		body = jstr(n, "body");
		if (body != NULL && body[0] != '\0') {
			h_raw(h, "<pre class=\"dim notes-body\">");
			h_txt(h, body);
			h_raw(h, "</pre>");
		}
		h_raw(h, "</li>");
	}
	h_raw(h, "</ul>");
	if (shown == 0)
		h_raw(h, "<p class=\"dim\">Nothing newer than what runs here.</p>");
	h_raw(h, "</div>");
}

/* Settings, What's new: the repository's latest, the running one marked. */
static void
set_news(struct html *h)
{

	h_raw(h, "<p class=\"dim\">What the repository the console builds "
	    "from has, newest first: above the version running, what an "
	    "update brings; below it, what this console has. ");
	if (app.notes != NULL && jstr(app.notes, "source") != NULL) {
		h_raw(h, "Read from <code>");
		h_txt(h, jstr(app.notes, "source"));
		h_raw(h, "</code>. ");
	}
	h_raw(h, "<button class=\"ghost small\" data-act=\"notes-reload\">Read "
	    "again</button></p>");
	notes_block(h, false);
}

/*
 * Updating Arcana in one place: the console, built and installed from
 * its repository on the host it runs on, and the agents, sent the
 * console's arcana-agent; each host's agent is on Devices too.
 */
static void
set_update(struct html *h)
{
	struct server	*s, *self = NULL;
	int		 i, behind = 0, down = 0, older = 0, equal = 0,
			 newer = 0, unknown = 0;

	for (i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		/* The console's own host: the one reached by a local
		 * socket. */
		if (self == NULL && strncmp(s->uri, "unix:", 5) == 0)
			self = s;
		if (agent_outdated(s))
			behind++;
		if (s->failed) {
			down++;
			continue;
		}
		switch (agent_age(s)) {
		case AGENT_AGE_OLDER:
			older++;
			break;
		case AGENT_AGE_EQUAL:
			equal++;
			break;
		case AGENT_AGE_NEWER:
			newer++;
			break;
		case AGENT_AGE_UNKNOWN:
			unknown++;
			break;
		}
	}

	if (!app.by_token && strcmp(app.console_role, "owner") == 0 &&
	    app.settings != NULL) {
		h_raw(h, "<form class=\"settings set-form\" "
		    "data-form=\"settings-update\"><h3>Update source</h3>");
		settings_fields(h, SETG_UPDATE);
		h_fmt(h, "<div class=\"actions\"><button class=\"primary\"%s>"
		    "Save update settings</button></div></form>",
		    app.modal_busy ? " disabled" : "");
		h_raw(h, "<div class=\"upd\"><h3>Automatic updates</h3>");
		if (app.nservers > 0 && app.agent_source[0] != '\0') {
			h_raw(h, "<p>Review and save a workflow to check the "
			    "repository on a schedule and install new commits.</p>"
			    "<div class=\"actions\">"
			    "<button class=\"ghost\" data-act=\"wf-schedule-updates\" "
			    "data-arg=\"agents\">Schedule Agent updates</button>");
			if (self != NULL)
				h_raw(h, "<button class=\"ghost\" "
				    "data-act=\"wf-schedule-updates\" data-arg=\"console\">"
				    "Schedule Console updates</button><button class=\"ghost\" "
				    "data-act=\"wf-schedule-updates\" data-arg=\"both\">"
				    "Schedule both</button>");
			h_raw(h, "</div>");
			if (self == NULL)
				h_raw(h, "<p>To schedule native Console updates, "
				    "add its host through the local Agent socket.</p>");
		} else {
			h_raw(h, "<p>Set the repository and add an Agent to "
			    "schedule updates.</p>");
		}
		h_raw(h, "<button class=\"ghost small\" data-act=\"select-workflows\">"
		    "Manage workflows</button></div>");
	}
	h_raw(h, "<div class=\"upd\"><h3>Console</h3><p>Arcana console <b>");
	h_txt(h, app.version[0] != '\0' ? app.version : "?");
	h_raw(h, "</b>");
	if (app.agent_source[0] == '\0') {
		h_raw(h, ". No update repository is configured.</p>");
	} else {
		h_raw(h, ", from <code>");
		h_txt(h, app.agent_source);
		h_raw(h, "</code>. An update clones it on the console's host, "
		    "builds all of Arcana there and installs it: the console, "
		    "this page and the agent; the console restarts and this "
		    "page reconnects.</p>");
		if (self != NULL) {
			h_raw(h, "<div class=\"actions\"><button class=\"primary"
			    "\" data-act=\"console-update\"");
			h_attr(h, "data-arg", self->id);
			h_raw(h, ">Update console</button><button class=\"ghost"
			    "\" data-act=\"agent-build\"");
			h_attr(h, "data-arg", self->id);
			h_raw(h, " title=\"Build arcana-agent on the console's "
			    "host without installing anything, for the agents"
			    "\">Build the agent only</button><button class=\""
			    "ghost\" data-act=\"notes-reload\">Read the "
			    "repository again</button></div>");
		} else
			h_raw(h, "<p class=\"warn\">The console's own host is not "
			    "among the hosts (none is reached by a local "
			    "socket), so it cannot be updated from here.</p>");
		h_raw(h, "<h4>What an update brings</h4>");
		notes_block(h, true);
	}
	h_raw(h, "</div><div class=\"upd\"><h3>Agents</h3><p>");
	if (app.agent_build[0] == '\0')
		h_raw(h, "The console has no arcana-agent of its own to send: "
		    "build one first. ");
	else if (app.agent_version[0] == '\0')
		h_raw(h, "The version of the console's agent is unknown. ");
	else {
		h_raw(h, "The console sends arcana-agent <b>");
		h_txt(h, app.agent_version);
		h_raw(h, "</b>. ");
		if (equal > 0 && older == 0 && newer == 0 && unknown == 0)
			h_raw(h, "Every host that answers runs it.");
		else if (older + equal + newer + unknown > 0)
			h_fmt(h, "%d older, %d on this version, %d newer, "
			    "%d unknown.", older, equal, newer, unknown);
	}
	if (down > 0)
		h_fmt(h, " %d do%s not answer.", down, down == 1 ? "es" : "");
	h_raw(h, "</p><div class=\"actions\">");
	if (behind > 0)
		h_fmt(h, "<button class=\"primary\" data-act=\"agent-update\" "
		    "title=\"Send the console's arcana-agent to the hosts that "
		    "run another version\">Update %d agent%s</button>", behind,
		    behind == 1 ? "" : "s");
	h_raw(h, "<button class=\"ghost\" data-act=\"select-devices\">Each host's "
	    "agent on Devices</button></div></div>");
}

static void
view_settings(struct html *h)
{
	size_t	i;
	bool	error;

	h_raw(h, "<section class=\"setsect\"><div class=\"set-head\"><h2>"
	    "Settings</h2><span class=\"versions dim\">Arcana console ");
	h_txt(h, app.version[0] != '\0' ? app.version : "?");
	if (app.agent_version[0] != '\0') {
		h_raw(h, " · sends arcana-agent ");
		h_txt(h, app.agent_version);
	}
	h_fmt(h, "</span><button type=\"button\" class=\"ghost small%s\" "
	    "data-act=\"settings-schema\" aria-controls=\"settings-schema\" "
	    "aria-expanded=\"%s\" title=\"The Console YANG model\">"
	    "{ } Schema</button></div><nav class=\"tabs\">",
	    app.settings_schema ? " on" : "",
	    app.settings_schema ? "true" : "false");
	/* No Cluster tab in a console built without its cluster. */
	for (i = 0; i < sizeof(settabs) / sizeof(settabs[0]); i++)
		if (settabs[i].tab != SET_CLUSTER || !app.no_cluster)
			h_fmt(h, "<button class=\"tab%s\" data-act=\"set-tab\" "
			    "data-arg=\"%s\">%s</button>", app.settab ==
			    settabs[i].tab ? " on" : "", settabs[i].arg,
			    settabs[i].title);
	h_raw(h, "</nav><div class=\"set-body\">");
	h_fmt(h, "<div id=\"settings-schema\"%s>",
	    app.settings_schema ? "" : " hidden");
	if (app.settings_schema)
		view_schema(h, "console-settings");
	h_raw(h, "</div>");
	if (app.by_token)
		h_fmt(h, "<div class=\"notice warn\">Signed in %s: the console's "
		    "settings, its sign-in keys, tokens and CA are shown and "
		    "changed only to one signed in with a security key or a "
		    "passkey.</div>", signed_in_how());
	else if (app.user[0] != '\0' && strcmp(app.console_role, "owner") != 0) {
		h_raw(h, "<div class=\"notice warn\">Signed in as <b>");
		h_txt(h, app.user);
		h_fmt(h, "</b>, %s of this console: its settings, sign-in keys, "
		    "tokens, CA and users are the owner's; your own keys are "
		    "yours.</div>", strcmp(app.console_role, "operator") == 0 ?
		    "an operator" : "a member");
	}
	/* Keep the editor in place when an asynchronous error appears. */
	error = app.modal_error[0] != '\0' && app.modal == MODAL_NONE;
	h_raw(h, "<div id=\"settings-error\" role=\"alert\"");
	h_raw(h, error ? " class=\"notice bad\">" : " hidden>");
	if (error)
		h_txt(h, app.modal_error);
	h_raw(h, "</div>");
	switch (app.settab) {
	case SET_NOTIFY:
		set_notify(h);
		break;
	case SET_AAA:
		set_aaa(h);
		break;
	case SET_CONSOLE:
		set_console(h);
		break;
	case SET_WEBCONF:
		set_webconf(h);
		break;
	case SET_NEWS:
		set_news(h);
		break;
	case SET_UPDATE:
		set_update(h);
		break;
	case SET_CA:
		set_ca(h);
		break;
	case SET_CLUSTER:
		if (app.no_cluster)
			h_raw(h, "<div class=\"empty\"><p>This console was built "
			    "without the cluster.</p><p class=\"dim\">A build "
			    "has it with WITH_CLUSTER=yes (the port's CLUSTER "
			    "option, off by default).</p></div>");
		else
			set_cluster(h);
		break;
	case SET_PLUGINS:
		set_plugins(h);
		break;
	default:
		set_look(h);
		break;
	}
	h_raw(h, "</div></section>");
}

/*
 * How pkg reaches the repository (pkg -4, -6), as a field of a box that
 * runs pkg; the choice kept as the page's default (app.pkg.ip).
 */
static void
pkg_net_select(struct html *h)
{

	h_fmt(h, "<label>Reach the repository over<select name=\"pkg_ip\">"
	    "<option value=\"0\"%s>IPv4 or IPv6</option><option value=\"4\"%s>"
	    "IPv4 only (pkg -4)</option><option value=\"6\"%s>IPv6 only "
	    "(pkg -6)</option></select><small>Kept for the next time.</small>"
	    "</label>", app.pkg.ip == 0 ? " selected" : "", app.pkg.ip == 4 ?
	    " selected" : "", app.pkg.ip == 6 ? " selected" : "");
	/* The agent asks the repository first, from where pkg runs. */
	h_fmt(h, "<label class=\"toggle\"><input type=\"checkbox\" name=\""
	    "no_repo_check\"%s><span>Don't check the repository</span><small>"
	    "Otherwise its meta.conf is fetched first from where pkg runs, "
	    "and nothing is started when it does not answer in a few "
	    "seconds.</small></label>", app.pkg.nocheck ? " checked" : "");
}

/*
 * pkg clean asked in one box: what (the packages no longer needed, or
 * every one), and where (this host, its running jails, or both; the
 * jail shown, when it is a jail's page).
 */
static void
pkg_clean_box(struct html *h, struct server *s)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it = NULL;
	int			 n = 0;

	while (s->list != NULL && (j = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL)
		if (jstr(j, "state") != NULL && strcmp(jstr(j, "state"),
		    "running") == 0)
			n++;
	h_raw(h, "<form data-form=\"pkg-clean\"><h2>Clean the package cache"
	    "</h2><p>What is installed stays: only downloaded packages are "
	    "deleted, and downloaded again when needed.</p><fieldset><legend>"
	    "What to delete</legend><label class=\"toggle\"><input type=\""
	    "radio\" name=\"all\" value=\"0\" checked><span>What is no "
	    "longer needed <code>pkg clean</code><small>Packages no "
	    "installed version needs, or that the repository no longer has."
	    "</small></span></label><label class=\"toggle\"><input type=\""
	    "radio\" name=\"all\" value=\"1\"><span>Every downloaded package "
	    "<code>pkg clean -a</code><small>The whole cache; upgrades "
	    "download again.</small></span></label></fieldset>");
	if (app.pkg.jail[0] != '\0') {
		h_raw(h, "<p>In the jail <b>");
		h_txt(h, app.pkg.jail);
		h_raw(h, "</b>.</p>");
		return;
	}
	h_raw(h, "<fieldset><legend>Where</legend><label class=\"toggle\">"
	    "<input type=\"checkbox\" name=\"host\" checked><span>This host, ");
	h_txt(h, s->name);
	h_rawf(h, "</span></label><label class=\"toggle\"><input type=\""
	    "checkbox\" name=\"jails\"%s><span>Its running jails%s</span>"
	    "</label></fieldset>", n == 0 ? " disabled" : "", n == 0 ?
	    " <small>it has no running jail</small>" : "");
	if (n > 0)
		h_fmt(h, "<p class=\"dim\">The jails: %d, a job each in one batch; "
		    "one without pkg, or whose pkg refuses, fails alone.</p>", n);
}

/*
 * Which of pkg's repositories there to take packages from (pkg -r),
 * the packages read's: any (as pkg is configured), or one alone,
 * enabled or not.  Nothing when the read named none.  Chosen as it
 * was for this action here (the host's, or the jail's) last time: the
 * console keeps the choice per jail and action; upgrade's is the tab's
 * current one.
 */
static void
pkg_repo_select(struct html *h, const char *action)
{
	const ucl_object_t	*r;
	ucl_object_iter_t	 it;
	const char		*chosen;

	if (app.pkg.data == NULL || ucl_array_size(jget(app.pkg.data,
	    "repos")) == 0)
		return;
	chosen = strcmp(action, "upgrade") == 0 ? app.pkg.repo :
	    pkg_repo_kept(cur_server(), app.pkg.jail, action);
	h_raw(h, "<label class=\"pkg-repo\" title=\"Only from this one of "
	    "pkg's repositories (pkg -r), enabled or not; or from where "
	    "pkg's own configuration has each package. Remembered for ");
	h_txt(h, app.pkg.jail[0] != '\0' ? app.pkg.jail : "the host");
	h_raw(h, "\">From<select name=\"repo\"><option value=\"\">any "
	    "repository</option>");
	it = NULL;
	while ((r = ucl_object_iterate(jget(app.pkg.data, "repos"), &it,
	    true)) != NULL) {
		h_raw(h, "<option");
		h_attr(h, "value", ucl_object_tostring_forced(r));
		if (strcmp(chosen, ucl_object_tostring_forced(r)) == 0)
			h_raw(h, " selected");
		h_raw(h, ">");
		h_txt(h, ucl_object_tostring_forced(r));
		h_raw(h, "</option>");
	}
	h_raw(h, "</select></label>");
}

static bool
shared_build_host(const char *id)
{
	const char *tenant = jstr(host_entry(id), "tenant");

	return (strcmp(app.console_role, "owner") == 0 &&
	    (tenant == NULL || *tenant == '\0'));
}

static void
modal(struct html *h)
{
	struct confirm	*c;
	const ucl_object_t *k;
	ucl_object_iter_t it;
	bool		 add, changed;
	int		 i, n;

	if (app.modal == MODAL_NONE)
		return;
	h_raw(h, "<div class=\"scrim\" data-act=\"close\"></div>"
	    "<div class=\"modal\" role=\"dialog\" aria-modal=\"true\"");
	if (app.modal == MODAL_ENROL)
		h_attr(h, "aria-labelledby", "enrol-host-title");
	else if (app.modal == MODAL_AGENT_DOWNGRADE)
		h_attr(h, "aria-labelledby", "agent-downgrade-title");
	else if (app.modal == MODAL_AGENT_REINSTALL)
		h_attr(h, "aria-labelledby", "agent-reinstall-title");
	h_raw(h, ">");
	switch (app.modal) {
	case MODAL_CONFIRM:
		c = &app.confirm;
		h_fmt(h, "<form data-form=\"confirm\" class=\"%s\"><h2>",
		    c->danger ? "danger" : "");
		h_txt(h, c->title);
		h_raw(h, "</h2><p>");
		h_txt(h, c->body);
		h_raw(h, "</p>");
		if (c->typed[0] != '\0') {
			h_raw(h, "<label>Type <code>");
			h_txt(h, c->typed);
			h_raw(h, "</code> to confirm<input name=\"typed\" "
			    "autocomplete=\"off\" spellcheck=\"false\" "
			    "autofocus></label>");
		}
		if (c->pkgnet)
			pkg_net_select(h);
		/* The console's update: what it brings. */
		if (strcmp(c->act, "do-console-update") == 0 &&
		    strcmp(app.notes_for, "console") == 0)
			notes_block(h, true);
		break;
	case MODAL_ADD_SERVER:
		h_raw(h, "<form data-form=\"add-server\"><h2>Add a server</h2>"
		    "<p>A host running <code>arcana-agent(8)</code>. Over TCP the "
		    "console uses the client certificate from its "
		    "<code>web.conf</code>.</p>"
		    "<label>Name<input name=\"name\" required maxlength=\"64\" "
		    "placeholder=\"lab\" autofocus></label>"
		    "<label>Address<input name=\"uri\" required "
		    "placeholder=\"tcp://host.example:4310\" "
		    "spellcheck=\"false\"></label>"
		    "<label>Certificate name <span class=\"dim\">if not the "
		    "host above</span><input name=\"peer\" "
		    "spellcheck=\"false\"></label>"
		    "<p class=\"dim\">No certificate yet? <a href=\"#\" "
		    "data-act=\"enrol\">Enrol the host</a> and the console "
		    "issues one.</p>");
		break;
	case MODAL_ENROL:
		h_raw(h, "<form data-form=\"enrol-host\">"
		    "<h2 id=\"enrol-host-title\">Enrol a host</h2>"
		    "<p>The console makes a one-time token; "
		    "<code>arcana-enrol(8)</code> on the host turns it into a "
		    "certificate from the console's CA, starts "
		    "<code>arcana-agent(8)</code> with <code>-s</code>, and the host "
		    "appears here.</p>"
		    "<label>Name<input name=\"name\" required maxlength=\"64\" "
		    "placeholder=\"lab\" autofocus></label>"
		    "<label>Host name or address <span class=\"dim\">as the "
		    "console reaches it</span><input name=\"host\" required "
		    "placeholder=\"host1.example\" spellcheck=\"false\">"
		    "</label>");
		if (app.enrol_cmd[0] != '\0') {
			h_raw(h, "<p>Run as root on the host, within an hour:"
			    "</p><pre class=\"diff\">");
			h_txt(h, app.enrol_cmd);
			h_raw(h, "</pre><p class=\"dim\">The token carries the "
			    "SHA-256 of the console's CA: arcana-enrol checks "
			    "the console by it before it sends the token, and "
			    "the host trusts that CA alone. -s enables and "
			    "starts arcana-agent there; leave it out to only "
			    "write the certificate.</p>");
		}
		break;
	case MODAL_TUNNEL:
	case MODAL_IF_CREATE:
	case MODAL_IF_SET:
	case MODAL_IF_VNET:
	case MODAL_NG_CONNECT:
	case MODAL_NG_MKPEER:
		if (!topo_modal(h))
			return;
		break;
	case MODAL_STORAGE:
		if (!storage_modal(h))
			return;
		break;
	case MODAL_CFG:
		if (!cfg_modal(h))
			return;
		break;
	case MODAL_YFORM:
		if (!yform_modal(h))
			return;
		break;
	case MODAL_WG_INIT:
	case MODAL_WG_PEER:
	case MODAL_WG_CLIENT:
	case MODAL_WG_CONF:
		if (!vpn_modal(h))
			return;
		break;
	case MODAL_JAIL_NEW:
	case MODAL_JAIL_DEFAULTS:
	case MODAL_JAIL_FILES:
	case MODAL_JAIL_TEMPLATE:
	case MODAL_JAIL_REMOVE:
	case MODAL_JAIL_FILE:
	case MODAL_JAIL_ALLOW:
		if (!jailmk_modal(h))
			return;
		break;
	case MODAL_NEIGH:
		if (!neigh_modal(h))
			return;
		break;
	case MODAL_CARP:
		if (!carp_modal(h))
			return;
		break;
	case MODAL_CERT_ADD:
		if (!certs_modal(h))
			return;
		break;
	case MODAL_SSH_SET:
	case MODAL_SSH_SIGN:
	case MODAL_SSH_KEY:
	case MODAL_SSH_OPTS:
		if (!ssh_modal(h))
			return;
		break;
	case MODAL_FW_QOS:
		if (!firewall_qos_modal(h))
			return;
		break;
	case MODAL_IPSEC_CONN:
	case MODAL_IPSEC_CHILD:
		if (!ipsec_modal(h))
			return;
		break;
	case MODAL_SD_UCS:
	case MODAL_SD_EDGE:
	case MODAL_SD_LINK:
	case MODAL_SD_SWVC:
	case MODAL_SD_ZONE:
	case MODAL_SD_FLOW:
	case MODAL_SD_POLICY:
	case MODAL_SD_EP:
	case MODAL_SD_MAP:
	case MODAL_SD_LIMITER:
	case MODAL_SD_TOPO:
	case MODAL_SD_NLIST:
	case MODAL_SD_GROUP:
	case MODAL_SD_SECPOL:
	case MODAL_SD_SFP:
	case MODAL_SD_LIST:
	case MODAL_SD_IDENTITY:
	case MODAL_SD_CONFIG:
		if (!sdwan_modal(h))
			return;
		break;
	case MODAL_USER:
	case MODAL_ROLE:
	case MODAL_UGROUP:
		if (!user_modal(h))
			return;
		h_raw(h, "<div class=\"actions\"><button class=\"primary\">Keep"
		    "</button></div>");
		break;
	case MODAL_BIRD_PROTO:
	case MODAL_BIRD_BLOCK:
	case MODAL_BIRD_RPKI:
	case MODAL_BIRD_FILE:
	case MODAL_BIRD_FORM:
		if (!bird_modal(h))
			return;
		break;
	case MODAL_ROUTE:
		h_fmt(h, "<form data-form=\"route\"><h2>Add a static route%s"
		    "</h2>", app.net.fib > 0 ? " to this routing table" : "");
		h_raw(h, "<p>With <code>route add</code>, now, in safe mode: "
		    "unless the host is reached again afterwards, it takes "
		    "the route back.</p><label class=\"toggle\"><input type="
		    "\"checkbox\" name=\"persist\" checked><span>Keep it in "
		    "<code>rc.conf</code>, to be there after a boot</span>"
		    "</label>"
		    "<label>Name<input name=\"name\" spellcheck=\"false\" "
		    "autocomplete=\"off\" placeholder=\"edge2_gre0\">"
		    "<small>What <code>rc.conf</code> keeps it by, <code>"
		    "route_&lt;name&gt;</code>: the host or the interface it "
		    "goes by, letters, digits and _. Empty: the name it has, "
		    "or <code>arc_</code> and its destination.</small>"
		    "</label>"
		    "<label>Destination<input name=\"destination\" "
		    "spellcheck=\"false\" autocomplete=\"off\" "
		    "placeholder=\"10.20.0.0/16\" autofocus><small>A network "
		    "with its prefix length, a host address, or default "
		    "(::/0 for IPv6's).</small></label>"
		    "<label>Gateway<input name=\"gateway\" spellcheck=\"false\" "
		    "autocomplete=\"off\" placeholder=\"10.0.0.1\"><small>An "
		    "address, or the name of an interface. Several addresses "
		    "with commas make one route of as many next hops (ECMP), "
		    "each with its share after an @: 10.0.0.1@2,10.0.0.2."
		    "</small></label>"
		    "<div class=\"two\"><label>Metric<input name=\"metric\" "
		    "inputmode=\"numeric\" autocomplete=\"off\" placeholder="
		    "\"the system's, 1\"><small>Its cost: of several routes "
		    "to one destination the lowest is used, the others "
		    "when it is gone.</small></label><label>Weight<input name="
		    "\"weight\" inputmode=\"numeric\" autocomplete=\"off\" "
		    "placeholder=\"the system's\"><small>Its share among "
		    "routes of one metric.</small></label></div>"
		    "<div class=\"two\"><label>Source address<input name=\""
		    "source\" spellcheck=\"false\" autocomplete=\"off\" "
		    "placeholder=\"the interface's own\"><small>The address "
		    "of this host that what takes the route is sent from."
		    "</small></label><label>Routing table (FIB)<input name=\""
		    "fib\" inputmode=\"numeric\" autocomplete=\"off\"");
		if (app.net.fib > 0)
			h_fmt(h, " value=\"%d\"", app.net.fib);
		h_raw(h, " placeholder=\"0\"><small>The table the route goes "
		    "into; 0 is the first.</small></label></div>");
		break;
	case MODAL_PASSWORD:
		if (!password_modal(h))
			return;
		break;
	case MODAL_MONITOR:
		if (!monitor_modal(h))
			return;
		break;
	case MODAL_TQ:
		if (!tq_modal(h))
			return;
		break;
	case MODAL_KEPT_RENAME:
		h_raw(h, "<form data-form=\"kept-rename\"><h2>Rename the kept "
		    "route</h2><p>The route <code>rc.conf</code> keeps to <b>");
		h_txt(h, app.confirm.arg);
		h_fmt(h, "</b> (table %d) as <code>", atoi(app.confirm.value));
		h_txt(h, app.confirm.title);
		h_raw(h, "</code> will keep its arguments and list position. "
		    "The live routing table stays unchanged.</p>"
		    "<label>New name<input name=\"name\" spellcheck=\"false\" "
		    "maxlength=\"64\" required autocomplete=\"off\" autofocus");
		h_attr(h, "value", app.confirm.title);
		h_raw(h, "><small>Use a unique name of up to 64 letters, "
		    "digits and underscores. Start with a letter or underscore."
		    "</small></label>");
		break;
	case MODAL_WF_RUN:
		if (!workflows_modal(h))
			return;
		break;
	case MODAL_JAIL_BASE:
		if (cur_server() == NULL || app.pkg.jail[0] == '\0')
			return;
		h_fmt(h, "<form data-form=\"jail-base\"><h2>%s</h2><p>The jail "
		    "<b>", app.pkg.base_up ? "Upgrade the base system" : "To "
		    "pkgbase");
		h_txt(h, app.pkg.jail);
		h_raw(h, "</b>");
		if (app.pkg.base_up)
			h_raw(h, ", already on pkgbase, is taken to the release "
			    "named: its base packages from the FreeBSD-base "
			    "repository of that release, then its other packages "
			    "for the new ABI, never beyond the host's kernel.</p>"
			    "<label>Release<input name=\"release\" spellcheck=\""
			    "false\" autocomplete=\"off\" placeholder=\"16\" "
			    "autofocus><small>16, the latest of that major; or "
			    "15.2, that release.</small></label>");
		else
			h_raw(h, " gets the base system packages (pkgbase) "
			    "installed over its files, from the FreeBSD-base "
			    "repository of its own release; it must run FreeBSD "
			    "15.1 or later.</p><label>Sets<input name=\"sets\" "
			    "spellcheck=\"false\" autocomplete=\"off\" placeholder="
			    "\"FreeBSD-set-base-jail\"><small>FreeBSD-set-base-jail "
			    "when empty; FreeBSD-set-minimal-jail is smaller, "
			    "FreeBSD-set-optional-jail adds to it. The job says "
			    "which the repository has.</small></label><label>"
			    "Repository branch<input name=\"release\" spellcheck="
			    "\"false\" autocomplete=\"off\" placeholder=\"the "
			    "jail's own release\"><small>Empty for the jail's own "
			    "release; 16 for the latest of that major.</small>"
			    "</label>");
		/* The base from one of the jail's own repositories, or the
		 * official one under arcana's name. */
		if (app.pkg.data != NULL && ucl_array_size(jget(app.pkg.data,
		    "repos")) > 0) {
			const ucl_object_t	*rr;
			ucl_object_iter_t	 rit;

			h_raw(h, "<label>Base repository<select name=\"repo\">"
			    "<option value=\"\">FreeBSD's official (arcana-base)"
			    "</option>");
			rit = NULL;
			while ((rr = ucl_object_iterate(jget(app.pkg.data,
			    "repos"), &rit, true)) != NULL) {
				h_raw(h, "<option");
				h_attr(h, "value", ucl_object_tostring(rr));
				/* As chosen for this jail's base last time. */
				if (strcmp(pkg_repo_kept(cur_server(),
				    app.pkg.jail, "base"),
				    ucl_object_tostring(rr)) == 0)
					h_raw(h, " selected");
				h_raw(h, ">");
				h_txt(h, ucl_object_tostring(rr));
				h_raw(h, "</option>");
			}
			h_raw(h, "</select><small>The official repository is "
			    "written in the jail under arcana's own name, so a "
			    "mirror of yours named like it is not merged into it; "
			    "or one of the jail's repositories, as it is: it "
			    "must have the release.</small></label>");
		}
		h_fmt(h, "<label class=\"toggle\"><input type=\"checkbox\" name=\""
		    "anyos\"><span>Also packages built for a newer FreeBSD "
		    "<em>IGNORE_OSVERSION</em></span></label><p class=\"dim\">Its "
		    "/etc is kept aside in /var/backups first, and its own files "
		    "(its users and groups among them) are kept; the packages' "
		    "versions left beside them (.pkgnew) are named in the "
		    "job's trace, to merge by hand. Restart the "
		    "jail after.</p>");
		pkg_net_select(h);
		break;
	case MODAL_PKG_CLEAN:
		if (cur_server() == NULL)
			return;
		pkg_clean_box(h, cur_server());
		break;
	case MODAL_PKG_NET:
		h_raw(h, "<form data-form=\"pkg-net\"><h2>How pkg reaches the "
		    "repository</h2><p>For what this page asks of pkg on any "
		    "host or jail: reading what is newer, installing, "
		    "upgrading. The boxes that run pkg ask it again.</p>");
		pkg_net_select(h);
		break;
	case MODAL_PKG_INSTALL:
		if (cur_server() == NULL)
			return;
		h_raw(h, "<form data-form=\"pkg-install\"><h2>Install packages"
		    "</h2><p><code>pkg install -y</code> ");
		if (app.pkg.jail[0] != '\0') {
			h_raw(h, "in the jail <b>");
			h_txt(h, app.pkg.jail);
			h_raw(h, "</b>");
		} else {
			h_raw(h, "on <b>");
			h_txt(h, cur_server()->name);
			h_raw(h, "</b>");
		}
		h_raw(h, ", from its repository, with what they need.</p>");
		pkg_bootstrap_notice(h);
		h_raw(h, "<label>Packages<input name=\"names\" spellcheck=\"false\" "
		    "autocomplete=\"off\" placeholder=\"strongswan "
		    "bird3\" autofocus><small>Their names, with spaces "
		    "between them.</small></label><label class=\"toggle\"><input "
		    "type=\"checkbox\" name=\"anyos\"><span>Also packages built "
		    "for a newer FreeBSD <em>IGNORE_OSVERSION</em></span></label>");
		pkg_repo_select(h, "install");
		pkg_net_select(h);
		break;
	case MODAL_LOOKUP:
		if (cur_server() == NULL)
			return;
		/*
		 * Asked in a box of its own: which route the host takes to
		 * an address, and the others that cover it.
		 */
		h_raw(h, "<form data-form=\"lookup\" class=\"wide\"><h2>Look "
		    "up a route</h2><p>The route this host takes to an "
		    "address, as <code>route get</code> tells it, and the "
		    "other routes of the table that cover the address.</p>"
		    "<div class=\"two\"><label>Address<input name=\"address\" "
		    "spellcheck=\"false\" autocomplete=\"off\" placeholder=\""
		    "192.0.2.10 or 2001:db8::10\" autofocus></label><label>"
		    "Routing table (FIB)<input name=\"fib\" inputmode=\""
		    "numeric\" autocomplete=\"off\"");
		if (app.net.fib > 0)
			h_fmt(h, " value=\"%d\"", app.net.fib);
		h_raw(h, " placeholder=\"0\"></label></div>");
		view_lookup(h, cur_server());
		break;
	case MODAL_NHOP:
		nhop_modal(h);
		break;
	case MODAL_IF_ADDRESS:
		if (app.confirm.value[0] != '\0') {
			h_raw(h, "<form data-form=\"if-address\"><h2>Change an "
			    "address of ");
			h_txt(h, app.confirm.arg);
			h_raw(h, "</h2><p>The new address is added with <code>"
			    "ifconfig</code>, then <code>");
			h_txt(h, app.confirm.value);
			h_raw(h, "</code> is taken off, each in safe mode: unless "
			    "the host is reached again afterwards, it puts back "
			    "what was. Where the console reaches the host by the "
			    "old address, it reaches it by the new one only once "
			    "the host is added again by it.</p>");
		} else {
			h_raw(h, "<form data-form=\"if-address\"><h2>Add an "
			    "address to ");
			h_txt(h, app.confirm.arg);
			h_raw(h, "</h2><p>As an alias, with <code>ifconfig</code>, "
			    "now, in safe mode: unless the host is reached again "
			    "afterwards, it takes the address off.</p>");
		}
		h_raw(h, "<label class=\"toggle\"><input type=\"checkbox\" "
		    "name=\"persist\" checked><span>Keep it in <code>rc.conf"
		    "</code>, to be there after a boot</span></label>"
		    "<label>Address<input name=\"address\" spellcheck=\"false\" "
		    "autocomplete=\"off\" placeholder=\"10.0.0.5/24\" autofocus");
		h_attr(h, "value", app.confirm.value);
		h_raw(h, "><small>IPv4 or IPv6, with its prefix length; without "
		    "one it is /32 or /128.</small></label>");
		break;
	case MODAL_HOST_KEY:
		k = app.build_reply;
		add = jstr(k, "host_keys") != NULL;	/* a key to confirm */
		changed = add && jstr(k, "error") != NULL && strstr(jstr(k,
		    "error"), "CHANGED") != NULL;
		/*
		 * Three different things to say, each under its own name:
		 * a host key to confirm, one that changed, and a server
		 * that knows the host but refuses its key.
		 */
		h_fmt(h, "<form data-form=\"host-key\" class=\"hostkey%s\">"
		    "<h2>%s</h2><p>", changed ? " danger" : "", changed ?
		    "The server's SSH host key changed" : add ?
		    "Confirm the SSH host key" :
		    "The git server refused the host's key");
		h_txt(h, jstr(k, "error"));
		h_raw(h, "</p>");
		if (!add)
			h_raw(h, "<p>The server's host key is confirmed and "
			    "kept; this is about who the build host is to "
			    "the server. Pressing <b>Build again</b> before "
			    "the key is allowed there asks the same and gets "
			    "the same answer.</p>");
		if (add) {
			h_raw(h, "<p>The repository's server showed these keys "
			    "to the host that builds. Compare a fingerprint "
			    "with what the server's administrator gives; once "
			    "confirmed, the host keeps the keys and refuses the "
			    "server if it ever shows another.</p>"
			    "<ul class=\"fingerprints\">");
			it = NULL;
			while ((k = ucl_object_iterate(jget(app.build_reply,
			    "fingerprints"), &it, true)) != NULL) {
				h_raw(h, "<li><code>");
				h_txt(h, ucl_object_tostring(k));
				h_raw(h, "</code></li>");
			}
			h_raw(h, "</ul>");
		}
		if (jstr(app.build_reply, "deploy_key") != NULL) {
			h_raw(h, add ? "<p>The host shows the server this key "
			    "of its own; allow it there, read-only, if it is "
			    "not yet:</p>" : "<p>This is the public half of "
			    "the key the host showed. Add it to the "
			    "repository on the server as a read-only deploy "
			    "key (or to a user who may read it), then build "
			    "again. To use another key, name its path in "
			    "Settings, <q>SSH key for git</q>.</p>");
			h_raw(h, "<pre class=\"out deploy-key\">");
			h_txt(h, jstr(app.build_reply, "deploy_key"));
			h_raw(h, "</pre>");
		}
		break;
	case MODAL_AGENT_DOWNGRADE:
		h_raw(h, "<form data-form=\"agent-downgrade\"><h2 id=\""
		    "agent-downgrade-title\">Downgrade arcana-agent</h2><p>");
		h_raw(h, "Downgrade ");
		h_txt(h, app.downgrade.name);
		h_raw(h, " from ");
		h_txt(h, app.downgrade.from);
		h_raw(h, " to ");
		h_txt(h, app.downgrade.to);
		h_raw(h, ".</p><fieldset class=\"toggles\"><label class=\"toggle\">"
		    "<input type=\"checkbox\" name=\"downgrade\" required>"
		    "<span>Allow this agent downgrade</span></label>"
		    "<label class=\"toggle\"><input type=\"checkbox\" "
		    "name=\"restart\" checked><span>Restart the agent now "
		    "<em>a restart drops the jobs still queued on the host"
		    "</em></span></label></fieldset>");
		break;
	case MODAL_AGENT_REINSTALL: {
		struct server *s = server_by_id(app.confirm.arg);

		h_raw(h, "<form data-form=\"agent-reinstall\"><h2 "
		    "id=\"agent-reinstall-title\">Reinstall Agent</h2>");
		if (s == NULL) {
			h_raw(h, "<p>This host is no longer available.</p>");
			break;
		}
		h_raw(h, "<p>Host <b>");
		h_txt(h, s->name);
		h_raw(h, "</b> builds from <code>");
		h_txt(h, app.agent_source);
		h_raw(h, "</code>.</p><p>");
		if (shared_build_host(s->id))
			h_raw(h, "<b>Build only</b> saves the binary for the Console "
			    "to distribute. ");
		h_raw(h, "<b>Install and restart</b> installs the Agent and its "
		    "support files here, then restarts the Agent service.</p>");
		break;
	}
	case MODAL_AGENT_UPDATE:
		h_raw(h, "<form data-form=\"agent-update\"><h2>Update "
		    "arcana-agent</h2><p>The console sends its arcana-agent");
		if (app.agent_version[0] != '\0') {
			h_raw(h, " (");
			h_txt(h, app.agent_version);
			h_raw(h, ")");
		}
		h_raw(h, " to ");
		n = 0;
		for (i = 0; i < app.nservers; i++)
			if (agent_update_target(&app.servers[i])) {
				h_raw(h, n++ > 0 ? ", " : "");
				h_txt(h, app.servers[i].name);
			}
		h_raw(h, ". Each host checks that the program runs there "
		    "before it replaces the one installed, which it keeps "
		    "beside it as <code>arcana-agent.old</code>.</p>");
		if (strcmp(app.notes_for, "agent") == 0)
			notes_block(h, true);
		h_raw(h, ""
		    "<fieldset class=\"toggles\"><label class=\"toggle\">"
		    "<input type=\"checkbox\" name=\"restart\" checked>"
		    "<span>Restart the agent now <em>otherwise the new "
		    "program runs from the next start of the service; a "
		    "restart drops the jobs still queued on the host</em>"
		    "</span></label></fieldset>");
		break;
	case MODAL_ADDRESS:
		add = strcmp(app.confirm.act, "add") == 0;
		h_raw(h, "<form data-form=\"address\"><h2>");
		h_raw(h, add ? "Add an address to " :
		    "Remove an address from ");
		h_txt(h, app.jail);
		h_raw(h, "</h2>");
		h_fmt(h, "<input type=\"hidden\" name=\"mode\" value=\"%s\">",
		    add ? "add" : "remove");
		h_raw(h, "<label>Address<input name=\"address\" "
		    "spellcheck=\"false\" placeholder=\"10.0.0.5/24\"");
		h_attr(h, "value", app.confirm.value);
		h_raw(h, add ? " autofocus" : " readonly");
		h_raw(h, "></label><fieldset class=\"toggles\">"
		    "<label class=\"toggle\"><input type=\"checkbox\" "
		    "name=\"live\" checked><span>Live <em>jail_setv(3) and "
		    "the interface alias, now</em></span></label>"
		    "<label class=\"toggle\"><input type=\"checkbox\" "
		    "name=\"persist\"><span>Persistent <em>edit the jail's "
		    "block in its jail.conf, in place</em></span></label>"
		    "</fieldset>");
		if (app.preview != NULL) {
			h_raw(h, "<pre class=\"diff\">");
			h_txt(h, app.preview);
			h_raw(h, "</pre>");
		}
		break;
	case MODAL_RAW:
		view_trace(h, NULL);
		break;
	default:
		break;
	}
	if (app.modal != MODAL_RAW) {
		if (app.modal_error[0] != '\0') {
			h_raw(h, "<p class=\"err\">");
			h_txt(h, app.modal_error);
			h_raw(h, "</p>");
		}
		/* A box that only shows is closed, not cancelled. */
		h_fmt(h, "<div class=\"buttons\"><button type=\"button\" "
		    "class=\"ghost\" data-act=\"close\">%s</button>",
		    app.modal == MODAL_NHOP || app.modal == MODAL_WG_CONF ||
		    app.modal == MODAL_JAIL_FILES ? "Close" : "Cancel");
		switch (app.modal) {
		case MODAL_CONFIRM:
			h_fmt(h, "<button class=\"%s\">",
			    app.confirm.danger ? "danger" : "primary");
			h_txt(h, app.confirm.button);
			h_raw(h, "</button>");
			break;
		case MODAL_ADD_SERVER:
			h_fmt(h, "<button class=\"primary\"%s>Add</button>",
			    app.modal_busy ? " disabled" : "");
			break;
		case MODAL_ENROL:
			h_fmt(h, "<button class=\"primary\"%s>%s</button>",
			    app.modal_busy ? " disabled" : "",
			    app.enrol_cmd[0] != '\0' ? "New token" :
			    "Make a token");
			break;
		case MODAL_AGENT_DOWNGRADE:
			h_raw(h, "<button class=\"danger\">Downgrade</button>");
			break;
		case MODAL_AGENT_UPDATE:
			h_raw(h, "<button class=\"primary\">Update</button>");
			break;
		case MODAL_AGENT_REINSTALL:
			if (server_by_id(app.confirm.arg) != NULL) {
				if (shared_build_host(app.confirm.arg))
					h_raw(h, "<button class=\"ghost\" name=\"mode\" "
					    "value=\"build\">Build only</button>");
				h_raw(h, "<button class=\"primary\" name=\"mode\" "
				    "value=\"install\">Install and restart</button>");
			}
			break;
		case MODAL_IF_ADDRESS:
			h_raw(h, app.confirm.value[0] != '\0' ? "<button class=\""
			    "primary\">Change</button>" : "<button class=\""
			    "primary\">Add</button>");
			break;
		case MODAL_ROUTE:
			h_raw(h, "<button class=\"primary\">Add</button>");
			break;
		case MODAL_KEPT_RENAME:
			h_raw(h, "<button class=\"primary\">Rename</button>");
			break;
		case MODAL_MONITOR:
		case MODAL_TQ:
			h_raw(h, "<button class=\"primary\">Measure</button>");
			break;
		case MODAL_PASSWORD:
			h_fmt(h, "<button type=\"button\" class=\"ghost danger\" "
			    "data-act=\"password-remove\"%s>Take it away</button>"
			    "<button class=\"primary\"%s>Set the password</button>",
			    app.modal_busy ? " disabled" : "", app.modal_busy ?
			    " disabled" : "");
			break;
		case MODAL_TUNNEL:
			h_raw(h, topo_joining() ? "<button class=\"primary\">"
			    "Open the first end's BIRD</button>" : "<button "
			    "class=\"primary\">Create</button>");
			break;
		case MODAL_IF_CREATE:
		case MODAL_NG_MKPEER:
			h_raw(h, "<button class=\"primary\">Create</button>");
			break;
		case MODAL_IF_VNET:
			h_raw(h, "<button class=\"primary\">Give</button>");
			break;
		case MODAL_IF_SET:
		case MODAL_WG_INIT:
			h_raw(h, "<button class=\"primary\">Set</button>");
			break;
		case MODAL_SD_UCS:
		case MODAL_SD_LINK:
		case MODAL_SD_SWVC:
		case MODAL_SD_ZONE:
		case MODAL_SD_FLOW:
		case MODAL_SD_POLICY:
		case MODAL_SD_EP:
		case MODAL_SD_MAP:
		case MODAL_SD_LIMITER:
		case MODAL_SD_TOPO:
		case MODAL_SD_NLIST:
		case MODAL_SD_GROUP:
			if (!sdwan_blocked())
				h_raw(h, "<button class=\"primary\">Keep</button>");
			break;
		case MODAL_SD_EDGE:
			if (!sdwan_blocked())
				h_raw(h, "<button class=\"primary\">Add the edge"
				    "</button>");
			break;
		case MODAL_WG_PEER:
		case MODAL_IPSEC_CONN:
			h_raw(h, "<button class=\"primary\">Add</button>");
			break;
		case MODAL_JAIL_ALLOW:
			h_raw(h, "<button class=\"primary\">Change</button>");
			break;
		case MODAL_WG_CLIENT:
			h_raw(h, "<button class=\"primary\">Make the client"
			    "</button>");
			break;
		case MODAL_JAIL_NEW:
			h_raw(h, "<button class=\"primary\">Make the jail"
			    "</button>");
			break;
		case MODAL_JAIL_DEFAULTS:
		case MODAL_JAIL_TEMPLATE:
		case MODAL_JAIL_FILE:
			h_raw(h, "<button class=\"primary\">Write it</button>");
			break;
		case MODAL_JAIL_REMOVE:
			h_raw(h, "<button class=\"danger\">Take it away</button>");
			break;
		case MODAL_NEIGH:
		case MODAL_CARP:
			h_raw(h, "<button class=\"primary\">Set it</button>");
			break;
		case MODAL_CERT_ADD:
			h_raw(h, "<button class=\"primary\">Trust it</button>");
			break;
		case MODAL_SSH_SET:
			h_raw(h, "<button class=\"primary\">Change</button>");
			break;
		case MODAL_SSH_SIGN:
			h_raw(h, "<button class=\"primary\">Sign</button>");
			break;
		case MODAL_SSH_KEY:
			h_raw(h, "<button class=\"primary\">Add the key</button>");
			break;
		case MODAL_SSH_OPTS:
			h_raw(h, "<button class=\"primary\">Save its options"
			    "</button>");
			break;
		case MODAL_FW_QOS:
			h_raw(h, "<button class=\"primary\">Configure</button>");
			break;
		case MODAL_IPSEC_CHILD:
			h_raw(h, "<button class=\"primary\">Add</button>");
			break;
		case MODAL_STORAGE:
			storage_modal_buttons(h);
			break;
		case MODAL_CFG:
			cfg_modal_buttons(h);
			break;
		case MODAL_YFORM:
			yform_modal_buttons(h);
			break;
		case MODAL_LOOKUP:
			h_raw(h, "<button class=\"primary\">Look up</button>");
			break;
		case MODAL_PKG_INSTALL:
			h_raw(h, "<button class=\"primary\">Install</button>");
			break;
		case MODAL_PKG_CLEAN:
			h_raw(h, "<button class=\"primary\">Clean</button>");
			break;
		case MODAL_PKG_NET:
			h_raw(h, "<button class=\"primary\">Save</button>");
			break;
		case MODAL_JAIL_BASE:
			h_fmt(h, "<button class=\"danger\">%s</button>",
			    app.pkg.base_up ? "Upgrade" : "Convert");
			break;
		case MODAL_WF_RUN:
			h_raw(h, "<button class=\"primary\">Run</button>");
			break;
		case MODAL_BIRD_PROTO:
		case MODAL_BIRD_BLOCK:
		case MODAL_BIRD_RPKI:
		case MODAL_BIRD_FILE:
		case MODAL_BIRD_FORM:
			bird_modal_buttons(h);
			break;
		case MODAL_NG_CONNECT:
			h_raw(h, "<button class=\"primary\">Connect</button>");
			break;
		case MODAL_HOST_KEY:
			h_fmt(h, "<button class=\"%s\">%s</button>",
			    jstr(app.build_reply, "host_keys") == NULL ?
			    "primary" : "danger", jstr(app.build_reply,
			    "host_keys") == NULL ? "Build again" :
			    "Trust these keys and build");
			break;
		case MODAL_ADDRESS:
			h_fmt(h, "<button class=\"ghost\" value=\"preview\"%s>"
			    "Preview</button><button class=\"primary\" "
			    "value=\"apply\"%s>Apply</button>",
			    app.modal_busy ? " disabled" : "",
			    app.modal_busy ? " disabled" : "");
			break;
		default:
			break;
		}
		h_raw(h, "</div></form>");
	}
	h_raw(h, "</div>");
}

/*
 * A token as a QR code, for the Arcana app to scan: the console's
 * address and the token, so a fresh install is set up and signed in at
 * once (arcana://token?console=<origin>&token=<token>).  Drawn while the
 * value is shown, and only then: it is the same secret.  Dark on white
 * whatever the theme, which is what a camera reads.
 */
static void
token_qr(struct html *h, const char *token)
{
	static const char	 hex[] = "0123456789ABCDEF";
	const char		*origin, *p;
	char			 text[600];
	size_t			 n;

	origin = app.console_origin[0] != '\0' ? app.console_origin :
	    arc_origin();
	n = (size_t)snprintf(text, sizeof(text), "arcana://token?console=");
	for (p = origin; *p != '\0' && n + 4 < sizeof(text); p++) {
		if (isalnum((unsigned char)*p) || strchr("-._~", *p) != NULL)
			text[n++] = *p;
		else {
			text[n++] = '%';
			text[n++] = hex[(unsigned char)*p >> 4];
			text[n++] = hex[(unsigned char)*p & 15];
		}
	}
	text[n] = '\0';
	if (snprintf(text + n, sizeof(text) - n, "&token=%s", token) >=
	    (int)(sizeof(text) - n))
		return;
	qr_svg(h, text, "Scan it with the Arcana app: it sets this console's "
	    "address and signs in with the token.");
}

/*
 * Any text as a QR code, an SVG dark on white whatever the theme, which
 * is what a camera reads, with a caption under it; nothing when the
 * text is too long for one.
 */
void
qr_svg(struct html *h, const char *text, const char *caption)
{
	uint8_t		 qr[qrcodegen_BUFFER_LEN_MAX];
	uint8_t		 tmp[qrcodegen_BUFFER_LEN_MAX];
	int		 size, x, y;

	if (!qrcodegen_encodeText(text, tmp, qr, qrcodegen_Ecc_MEDIUM,
	    qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX, qrcodegen_Mask_AUTO,
	    true))
		return;
	size = qrcodegen_getSize(qr);
	h_fmt(h, "<figure class=\"token-qr\"><svg viewBox=\"-4 -4 %d %d\" "
	    "role=\"img\" aria-label=\"", size + 8, size + 8);
	h_txt(h, caption);
	h_fmt(h, "\" shape-rendering=\"crispEdges\"><rect x=\"-4\" y=\"-4\" "
	    "width=\"%d\" height=\"%d\" fill=\"#fff\"/><path fill=\"#000\" "
	    "d=\"", size + 8, size + 8);
	for (y = 0; y < size; y++)
		for (x = 0; x < size; x++)
			if (qrcodegen_getModule(qr, x, y))
				h_fmt(h, "M%d %dh1v1h-1z", x, y);
	h_raw(h, "\"/></svg><figcaption>");
	h_txt(h, caption);
	h_raw(h, "</figcaption></figure>");
}

static void
toasts(struct html *h)
{
	int	i;

	h_raw(h, "<div class=\"toasts\" aria-live=\"polite\">");
	for (i = 0; i < app.ntoasts; i++) {
		h_fmt(h, "<div class=\"toast%s\" data-act=\"toast\" "
		    "data-arg=\"%d\">", app.toasts[i].error ? " bad" : "", i);
		h_txt(h, app.toasts[i].text);
		h_raw(h, "</div>");
	}
	h_raw(h, "</div>");
}

static void
auth_screen(struct html *h)
{

	h_raw(h, "<div class=\"auth\"><div class=\"panel\">"
	    "<div class=\"brand big\"><span class=\"logo\">");
	h_raw(h, icon_grid);
	h_raw(h, "</span><span class=\"wordmark\">ARCANA</span></div>"
	    "<p class=\"sub\">The Seven Archives of FreeBSD</p>");
	if (app.screen == SCREEN_BOOT) {
		h_raw(h, "<div class=\"loader\"></div>");
	} else if (app.screen == SCREEN_OFFLINE) {
		h_raw(h, "<div class=\"offline\"><h2>");
		h_raw(h, app.online ? "Cannot reach the console" : "Offline");
		h_raw(h, "</h2><p>The console app is on this device and "
		    "works without a network, but jail data comes only from "
		    "the console, live. It reconnects by itself.</p>");
		/* When, counted down by the tick. */
		if (app.online) {
			double	left = app.status_retry - arc_now();

			if (app.status_retry == 0 || left < 1000)
				h_raw(h, "<p class=\"dim retrying\">Trying "
				    "again…</p>");
			else
				h_fmt(h, "<p class=\"dim retrying\">Trying "
				    "again in %d s.</p>", (int)(left / 1000 +
				    0.5));
		}
		h_raw(h, "<button class=\"ghost\" data-act=\"retry\">Try "
		    "again now</button></div>");
	} else if (app.screen == SCREEN_ENROL && app.invite_token[0] != '\0') {
		/* Invited (Settings, Users): the first key of a user's. */
		h_raw(h, "<form data-form=\"enrol\" class=\"enrol\">"
		    "<p>You were invited to this console. Name your security "
		    "key or passkey, then touch it: it signs you in from now "
		    "on.</p><input type=\"hidden\" name=\"token\"");
		h_attr(h, "value", app.invite_token);
		h_raw(h, "><label>Key name<input name=\"name\" placeholder=\""
		    "YubiKey 5C\" maxlength=\"64\" autofocus></label>");
		h_fmt(h, "<button class=\"primary\"%s>%s</button></form>",
		    app.auth_busy ? " disabled" : "", app.auth_busy ?
		    "Touch your key…" : "Register security key");
	} else if (app.screen == SCREEN_ENROL) {
		h_raw(h, "<form data-form=\"enrol\" class=\"enrol\">"
		    "<p>This console is not set up yet. ");
		/* A cluster's token is its leader's, in that node's data
		 * directory alone. */
		if (app.setup_node[0] != '\0') {
			h_raw(h, "The cluster's node <code>");
			h_txt(h, app.setup_node);
			h_raw(h, "</code> wrote");
		} else
			h_raw(h, "It wrote");
		h_raw(h, " a one-time "
		    "setup token to <code>setup-token</code> in its data "
		    "directory; paste it here, then touch your key.</p>"
		    "<label>Setup token<input name=\"token\" required "
		    "autocomplete=\"off\" spellcheck=\"false\" autofocus>"
		    "</label><label>Key name<input name=\"name\" "
		    "placeholder=\"YubiKey 5C\" maxlength=\"64\"></label>");
		h_fmt(h, "<button class=\"primary\"%s>%s</button></form>",
		    app.auth_busy ? " disabled" : "", app.auth_busy ?
		    "Touch your key…" : "Register security key");
		/* No key reaches this browser (a remote desktop's): the
		 * same token, and an owner with a password. */
		h_fmt(h, "<details class=\"setup-password\"><summary>No security "
		    "key here? Set up with a password</summary><form data-form="
		    "\"setup-password\" class=\"enrol\"><label>Setup token<input "
		    "name=\"token\" required autocomplete=\"off\" spellcheck=\""
		    "false\"></label><label>User<input name=\"user\" "
		    "autocomplete=\"username\" spellcheck=\"false\" maxlength="
		    "\"64\" placeholder=\"admin\"></label><label>Password<input "
		    "type=\"password\" name=\"password\" required minlength=\""
		    "12\" autocomplete=\"new-password\"></label><label>Again"
		    "<input type=\"password\" name=\"again\" required minlength="
		    "\"12\" autocomplete=\"new-password\"></label><p>The user "
		    "becomes an owner of the console (admin, the built-in one, "
		    "when left empty); the password is 12 characters at least. A "
		    "security key or passkey can be added later, under Keys.</p>"
		    "<button class=\"primary\"%s>Set up with a password</button>"
		    "</form></details>", app.auth_busy ? " disabled" : "");
	} else {
		/* Set up by a password, the console has no key yet. */
		if (!app.no_keys) {
			h_fmt(h, "<div class=\"key%s\">", app.auth_busy ?
			    " pulse" : "");
			h_raw(h, icon_key);
			h_raw(h, "</div><form data-form=\"login-key\"><details "
			    "class=\"login-named\"><summary>Older security key?</summary>"
			    "<label>Username for this key<input name=\"user\" "
			    "autocomplete=\"off\" spellcheck=\"false\" maxlength=\"64\">"
			    "</label></details>");
			h_fmt(h, "<button type=\"submit\" class=\"primary\"%s>%s"
			    "</button></form>", app.auth_busy ? " disabled" : "",
			    app.auth_busy ? "Waiting for your key…" :
			    "Sign in with a passkey or security key");
		}
		/* A user and password, where a user has one of the console's
		 * own or the console asks a directory. */
		if (app.ldap_on || app.password_on)
			h_fmt(h, "<form data-form=\"login-password\" class=\""
			    "login-password\"><label>User<input name=\"user\" "
			    "required autocomplete=\"username\" spellcheck=\""
			    "false\" maxlength=\"64\"></label><label>Password"
			    "<input type=\"password\" name=\"password\" required "
			    "autocomplete=\"current-password\"></label><button "
			    "class=\"%s\"%s>Sign in with a password</button>"
			    "<p class=\"dim\">%s%s</p></form>", app.no_keys ?
			    "primary" : "ghost", app.auth_busy ? " disabled" : "",
			    app.ldap_on && app.password_on ?
			    "The password the console keeps for you, or your "
			    "directory's (LDAP)." : app.ldap_on ? "Your directory's "
			    "(LDAP) user and password." : "The password the "
			    "console keeps for you.", app.password_full ?
			    (app.ldap_on ? " Signed in by the directory's, the "
			    "console's own settings, sign-in keys, users, tokens "
			    "and CA stay with a security key." : "") : " Signed in "
			    "so, the console's own settings, sign-in keys, users, "
			    "tokens and CA stay with a security key.");
		/* No key at hand: an API token that writes. */
		h_fmt(h, "<details class=\"login-token\"><summary>Sign in with "
		    "an API token</summary><form data-form=\"login-token\">"
		    "<input type=\"password\" name=\"token\" required "
		    "autocomplete=\"off\" spellcheck=\"false\" placeholder="
		    "\"arcw_…\"><button class=\"ghost\"%s>Sign in</button>"
		    "</form><p class=\"dim\">A write token, made under Settings, "
		    "API tokens. Signed in with it, the console does what the "
		    "token may: not its settings, sign-in, tokens or CA, which "
		    "need a security key; deleted, the token signs out every "
		    "session it opened.</p></details>", app.auth_busy ?
		    " disabled" : "");
	}
	install_offer(h);
	if (app.origin_error[0] != '\0') {
		h_raw(h, "<p class=\"err origin\">");
		h_txt(h, app.origin_error);
		h_raw(h, "</p>");
	}
	if (app.auth_error[0] != '\0') {
		h_raw(h, "<p class=\"err\">");
		h_txt(h, app.auth_error);
		h_raw(h, "</p>");
	}
	if (app.auth_again)
		h_raw(h, "<p class=\"dim retrying\">Cannot reach the console: "
		    "trying again…</p>");
	h_raw(h, "</div></div>");
}

/*
 * The console is a fixed skeleton of regions (view_shell), each filled
 * by view_region(); render() patches only the regions whose markup
 * changed, so a reply that touches the dock does not re-diff the grid.
 */
const char *const view_regions[VIEW_REGIONS] = {
	"r-topbar", "r-banner", "r-rail", "r-stage", "r-drawer", "r-dock",
	"r-modal", "r-toasts",
};

void
view_shell(struct html *h)
{

	h_raw(h, "<div class=\"shell\"><div id=\"r-topbar\" class=\"region\">"
	    "</div><div id=\"r-banner\" class=\"region\"></div>"
	    "<div class=\"body\" id=\"body\"><div id=\"r-rail\" class=\"region\">"
	    "</div><div id=\"r-stage\" class=\"region\"></div>"
	    "<div id=\"r-drawer\" class=\"region\"></div></div>"
	    "<div id=\"r-dock\" class=\"region\"></div></div>"
	    "<div id=\"r-modal\" class=\"region\"></div>"
	    "<div id=\"r-toasts\" class=\"region\"></div>");
}

/*
 * A box that folds: its head is pressed to shut it and to open it
 * again, and how it was left is kept in the browser.  box_head() is
 * the head's attributes and its mark; box_shut() says not to draw what
 * is under it.
 */
bool
box_shut(const char *key)
{
	char	k[96];

	snprintf(k, sizeof(k), "shut:%s", key);
	return (arc_open_get(k) != 0);
}

void
box_head(struct html *h, const char *key, const char *tag)
{
	char	k[96];

	snprintf(k, sizeof(k), "shut:%s", key);
	h_fmt(h, "<%s class=\"boxhead%s\" data-act=\"fold\"", tag,
	    arc_open_get(k) != 0 ? " shut" : "");
	h_attr(h, "data-arg", k);
	h_fmt(h, " title=\"Fold, or unfold\"><i class=\"chev\">%s</i>",
	    arc_open_get(k) != 0 ? "▸" : "▾");
}

/*
 * The same, of a box shut until it is opened when shut says so (a host
 * not sampled): its key is kept while it is open.
 */
bool
box_shut_def(const char *key, bool shut)
{
	char	k[96];

	if (!shut)
		return (box_shut(key));
	snprintf(k, sizeof(k), "open:%s", key);
	return (arc_open_get(k) == 0);
}

void
box_head_def(struct html *h, const char *key, const char *tag, bool shut)
{
	char	k[96];
	bool	closed;

	if (!shut) {
		box_head(h, key, tag);
		return;
	}
	snprintf(k, sizeof(k), "open:%s", key);
	closed = arc_open_get(k) == 0;
	h_fmt(h, "<%s class=\"boxhead%s\" data-act=\"fold\"", tag, closed ?
	    " shut" : "");
	h_attr(h, "data-arg", k);
	h_fmt(h, " title=\"Fold, or unfold\"><i class=\"chev\">%s</i>",
	    closed ? "▸" : "▾");
}

/* Is the service drawer open?  The body lays out differently. */
bool
view_with_drawer(void)
{

	return (app.node == NODE_HOST && app.tab == TAB_SERVICES &&
	    app.service[0] != '\0');
}

void
view_region(struct html *h, int r)
{

	switch (r) {
	case 0:
		topbar(h);
		break;
	case 1:
		banner(h);
		break;
	case 2:
		rail(h);
		break;
	case 3:
		stage(h);
		break;
	case 4:
		if (app.node == NODE_HOST && app.tab == TAB_SERVICES)
			view_service_drawer(h, cur_server());
		else
			h_raw(h, "<aside class=\"drawer\"></aside>");
		break;
	case 5:
		dock(h);
		break;
	case 6:
		modal(h);
		break;
	default:
		toasts(h);
		break;
	}
}

/* The login screens: one piece, small. */
void
view(struct html *h)
{

	auth_screen(h);
	toasts(h);
}

/* One rc.d service as a row. */
static void
service_row(struct html *h, const ucl_object_t *sv)
{
	const ucl_object_t	*en, *run;
	const char		*name, *state, *stale;
	bool			 enabled, running, known, busy;

	name = jstr(sv, "name");
	en = jget(sv, "enabled");
	run = jget(sv, "running");
	enabled = en != NULL && ucl_object_type(en) == UCL_BOOLEAN &&
	    ucl_object_toboolean(en);
	known = run != NULL && ucl_object_type(run) == UCL_BOOLEAN;
	running = known && ucl_object_toboolean(run);
	/* rc says stopped, its program runs: its pidfile is stale. */
	stale = known && !running ? jstr(sv, "pidfile_stale") : NULL;
	state = !known ? "unknown" : running || stale != NULL ? "running" :
	    "stopped";
	busy = cur_server() != NULL && service_busy(cur_server(), name);
	h_fmt(h, "<li class=\"svc s-%s%s%s%s\"", state, enabled ? " enabled" :
	    "", stale != NULL ? " stale" : "", strcmp(app.service, name) == 0 ?
	    " open" : "");
	h_raw(h, " data-act=\"open-svc\"");
	h_attr(h, "data-arg", name);
	h_raw(h, "><i class=\"led\"></i><span class=\"name\">");
	h_txt(h, name);
	h_raw(h, "</span><span class=\"flags\">");
	h_raw(h, enabled ? "<b class=\"on\">enabled</b>" : "<b>disabled</b>");
	if (stale != NULL) {
		h_raw(h, " <b class=\"warn\"");
		h_attr(h, "title", stale);
		h_raw(h, ">running");
		if (jget(sv, "pid") != NULL && ucl_object_type(jget(sv,
		    "pid")) == UCL_INT)
			h_fmt(h, " · pid %lld", (long long)jint(sv, "pid", 0));
		h_raw(h, ", its pidfile is stale</b>");
	} else if (known) {
		h_raw(h, running ? " <b class=\"on\">running" : " <b>stopped");
		if (jget(sv, "pid") != NULL && ucl_object_type(jget(sv,
		    "pid")) == UCL_INT)
			h_fmt(h, " · pid %lld", (long long)jint(sv, "pid", 0));
		h_raw(h, "</b>");
	}
	h_raw(h, "</span><span class=\"acts\">");
	/* A start would make a second copy: the pidfile mended instead,
	 * when the process is known. */
	if (stale != NULL) {
		if (jget(sv, "pid") != NULL) {
			h_fmt(h, "<button class=\"act go\" data-act=\"svc\" "
			    "data-value=\"pidfile\"%s", busy ? " disabled" : "");
			h_attr(h, "data-arg", name);
			h_attr(h, "title", stale);
			h_raw(h, ">Mend pidfile</button>");
		}
	} else if (known && !running) {
		h_fmt(h, "<button class=\"act go\" data-act=\"svc\" "
		    "data-value=\"start\"%s", busy ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, ">Start</button>");
	} else {
		h_fmt(h, "<button class=\"act\" data-act=\"svc\" "
		    "data-value=\"stop\"%s", busy ? " disabled" : "");
		h_attr(h, "data-arg", name);
		h_raw(h, ">Stop</button>");
	}
	h_fmt(h, "<button class=\"act\" data-act=\"svc\" data-value=\"restart\""
	    "%s", busy ? " disabled" : "");
	h_attr(h, "data-arg", name);
	h_raw(h, ">Restart</button>");
	h_fmt(h, "<button class=\"act\" data-act=\"svc\" data-value=\"%s\"%s",
	    enabled ? "disable" : "enable", busy ? " disabled" : "");
	h_attr(h, "data-arg", name);
	h_raw(h, enabled ? ">Disable</button>" : ">Enable</button>");
	h_raw(h, "</span></li>");
}

/*
 * A stale pidfile, in the drawer: what is wrong, why it matters, and the
 * job that mends it when its process is known; what to do otherwise.
 * A jail's (app.svc_jail) is the jail's own service(8)'s and pidfile.
 */
static void
service_stale(struct html *h, const ucl_object_t *sv, const char *name)
{
	const char	*stale;

	if (jbool(sv, "running") || (stale = jstr(sv, "pidfile_stale")) ==
	    NULL)
		return;
	h_raw(h, "<div class=\"notice warn svc-stale\"><b>Running, its "
	    "pidfile is stale:</b> ");
	h_txt(h, stale);
	h_raw(h, ". rc(8) finds the daemon by the pid in its pidfile, so "
	    "<code>service ");
	if (app.svc_jail[0] != '\0') {
		h_raw(h, "-j ");
		h_txt(h, app.svc_jail);
		h_raw(h, " ");
	}
	h_txt(h, name);
	h_raw(h, " status</code> says it is not running, a stop or a restart "
	    "misses it, and a start runs a second copy beside it.");
	if (jget(sv, "pid") != NULL) {
		h_fmt(h, " <b>Mend pidfile</b> writes pid %lld in ",
		    (long long)jint(sv, "pid", 0));
		h_txt(h, jstr(sv, "pidfile") != NULL ? jstr(sv, "pidfile") :
		    "it");
		h_raw(h, app.svc_jail[0] != '\0' ? ", beneath the jail's root "
		    "and through no link, after checking again that it is that "
		    "program's among the jail's processes. " : ", after checking "
		    "again that it is that program's, outside jails. ");
		h_raw(h, "<button class=\"act go\" data-act=\"svc\" "
		    "data-value=\"pidfile\"");
		if (cur_server() != NULL && service_busy(cur_server(), name))
			h_raw(h, " disabled");
		h_attr(h, "data-arg", name);
		h_raw(h, ">Mend pidfile</button>");
	} else
		h_raw(h, app.svc_jail[0] != '\0' ? " Which process is the "
		    "service's is not known: in the jail, write the right pid "
		    "in its pidfile, or stop those processes and start the "
		    "service." : " Which process is the service's is not known: "
		    "on the host, write the right pid in its pidfile, or stop "
		    "those processes and start the service.");
	h_raw(h, "</div>");
}

/* The services tab: the rc.d scripts of the server. */
static const char *svc_sorts[] = {
	[SVC_SORT_RUNNING] = "running",
	[SVC_SORT_ENABLED] = "enabled",
	[SVC_SORT_NAME] = "name",
};

/*
 * Services in the order asked for: those running first, or those
 * enabled first, or by name.  The key alone is turned round when the
 * order is; within it the other state decides, then the name.
 */
static int
svc_cmp(const void *ap, const void *bp)
{
	const ucl_object_t	*a, *b;
	int			 run, en, r;

	a = *(const ucl_object_t *const *)ap;
	b = *(const ucl_object_t *const *)bp;
	run = (int)jbool(b, "running") - (int)jbool(a, "running");
	en = (int)jbool(b, "enabled") - (int)jbool(a, "enabled");
	r = strcmp(jstr(a, "name"), jstr(b, "name"));
	if (app.svc_sort_desc) {
		if (app.svc_sort == SVC_SORT_RUNNING)
			run = -run;
		else if (app.svc_sort == SVC_SORT_ENABLED)
			en = -en;
		else
			r = -r;
	}
	if (app.svc_sort == SVC_SORT_NAME)
		return (r);
	if (app.svc_sort == SVC_SORT_ENABLED)
		return (en != 0 ? en : run != 0 ? run : r);
	return (run != 0 ? run : en != 0 ? en : r);
}

/* Whose services: the host's, or a running jail's (its own service(8)). */
static void
svc_jail_pick(struct html *h, struct server *s)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it;
	const char		*name;

	h_raw(h, "<label class=\"net-jail\" title=\"Whose services: the "
	    "host's, or a running jail's, its own service(8) and rc.conf "
	    "(service -j, sysrc -j)\"><select data-input=\"svc-jail\">");
	h_fmt(h, "<option value=\"\"%s>", app.svc_jail[0] == '\0' ?
	    " selected" : "");
	h_txt(h, s->name);
	h_raw(h, "</option>");
	it = NULL;
	while (s->list != NULL && (j = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL) {
		if ((name = jstr(j, "name")) == NULL || (strcmp(name,
		    app.svc_jail) != 0 && (jstr(j, "state") == NULL ||
		    strcmp(jstr(j, "state"), "running") != 0)))
			continue;
		h_raw(h, "<option");
		h_attr(h, "value", name);
		h_raw(h, strcmp(name, app.svc_jail) == 0 ? " selected>" : ">");
		h_txt(h, name);
		h_raw(h, "</option>");
	}
	h_raw(h, "</select></label>");
}

void
view_services(struct html *h, struct server *s)
{
	const ucl_object_t	*sv, **rows;
	ucl_object_iter_t	 it;
	char			 age[32];
	int			 shown, n, en, run;
	bool			 mine;

	/* What was read is the jail's picked, or nothing yet. */
	mine = s->services != NULL && strcmp(s->services_jail,
	    app.svc_jail) == 0;
	h_raw(h, "<div class=\"toolbar\">");
	svc_jail_pick(h, s);
	h_raw(h, "<input class=\"filter\" id=\"filter\" "
	    "data-input=\"filter\" placeholder=\"Filter services\" "
	    "autocomplete=\"off\" spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_raw(h, ">");
	if (mine) {
		n = en = run = 0;
		it = NULL;
		while ((sv = ucl_object_iterate(jget(s->services, "services"),
		    &it, true)) != NULL) {
			n++;
			if (jbool(sv, "enabled"))
				en++;
			if (jbool(sv, "running"))
				run++;
		}
		fmt_age(age, sizeof(age), s->services_fetched);
		h_fmt(h, "<span class=\"tally\"><b class=\"c-run\">%d</b> running "
		    "· <b>%d</b> enabled · <b>%d</b> scripts · ", run, en, n);
		h_txt(h, age);
		h_raw(h, "</span><span class=\"sorts\">Sort");
		for (n = 0; n <= SVC_SORT_NAME; n++)
			h_fmt(h, "<button class=\"ghost small%s\" "
			    "data-act=\"svc-sort\" data-arg=\"%s\">%s%s</button>",
			    app.svc_sort == n ? " on" : "", svc_sorts[n],
			    svc_sorts[n], app.svc_sort != n ? "" :
			    app.svc_sort_desc ? " ▴" : " ▾");
		h_raw(h, "</span>");
	}
	h_raw(h, "</div>");
	if (s->services_error[0] != '\0') {
		h_raw(h, "<div class=\"notice bad\">");
		h_txt(h, s->services_error);
		h_raw(h, "</div>");
	}
	if (!mine) {
		h_raw(h, s->services_loading ? "<div class=\"empty\"><div "
		    "class=\"loader\"></div><p class=\"dim\">service(8) is "
		    "asking every enabled script for its status…</p></div>" :
		    "<div class=\"empty\"><h2>No data</h2><p>The host has not "
		    "answered yet.</p></div>");
		return;
	}
	/* Those that match, in the order asked for. */
	n = (int)ucl_array_size(jget(s->services, "services"));
	if ((rows = calloc(n > 0 ? n : 1, sizeof(*rows))) == NULL)
		abort();
	shown = 0;
	it = NULL;
	while ((sv = ucl_object_iterate(jget(s->services, "services"), &it,
	    true)) != NULL) {
		if (jstr(sv, "name") == NULL || (app.filter[0] != '\0' &&
		    strstr(jstr(sv, "name"), app.filter) == NULL))
			continue;
		rows[shown++] = sv;
	}
	qsort(rows, shown, sizeof(*rows), svc_cmp);
	h_raw(h, "<ul class=\"services\">");
	for (n = 0; n < shown; n++)
		service_row(h, rows[n]);
	h_raw(h, "</ul>");
	free(rows);
	if (shown == 0)
		h_raw(h, "<div class=\"empty\"><p>Nothing matches.</p></div>");
}

/* The drawer of the open service: its rc.conf variables, editable. */
void
view_service_drawer(struct html *h, struct server *s)
{
	const ucl_object_t	*sv, *vars, *v, *c;
	ucl_object_iter_t	 it;
	const char		*name;
	char			 fname[160];

	name = app.service;
	if (name[0] == '\0' || s == NULL) {
		h_raw(h, "<aside class=\"drawer\"></aside>");
		return;
	}
	sv = app.svc_config != NULL ? jget(app.svc_config, "service") : NULL;
	h_fmt(h, "<aside class=\"drawer open s-%s\">" RESIZER("x", "drawer")
	    "<header><i class=\"led\">"
	    "</i><h2>", sv == NULL ? "unknown" : jbool(sv, "running") ?
	    "running" : "stopped");
	h_txt(h, name);
	h_raw(h, "</h2><span class=\"state\">");
	h_txt(h, sv == NULL ? "" : jbool(sv, "enabled") ? "enabled" :
	    "disabled");
	h_raw(h, "</span><button class=\"icon\" data-act=\"close-drawer\" "
	    "title=\"Close\">×</button></header><div class=\"drawer-body\">");
	if (app.svc_config == NULL) {
		h_raw(h, app.svc_loading ? "<div class=\"loader\"></div>" : "");
		if (app.svc_error[0] != '\0') {
			h_raw(h, "<p class=\"err\">");
			h_txt(h, app.svc_error);
			h_raw(h, "</p>");
		}
		h_raw(h, "</div></aside>");
		return;
	}
	if (jstr(app.svc_config, "description") != NULL) {
		h_raw(h, "<p class=\"dim\">");
		h_txt(h, jstr(app.svc_config, "description"));
		h_raw(h, "</p>");
	} else
		/* A viewer's read runs no script: what the agent collected. */
		h_raw(h, "<p class=\"dim svc-collected\">No description: the "
		    "script says none, or only an operator of the host has it "
		    "run (a viewer is shown what the agent last saw of it, its "
		    "status and its pid).</p>");
	if (sv != NULL)
		service_stale(h, sv, name);
	if (app.svc_jail[0] != '\0') {
		h_raw(h, "<p class=\"dim\">In the jail <b>");
		h_txt(h, app.svc_jail);
		h_raw(h, "</b>: its own service(8) runs the script (<code>"
		    "service -j</code>), and its rc.conf is the jail's "
		    "(<code>sysrc -j</code>), each change a job.</p>");
	}
	if (sv != NULL) {
		h_raw(h, "<dl class=\"kv\"><dt>script</dt><dd class=\"mono\">");
		h_txt(h, jstr(sv, "path"));
		h_raw(h, "</dd>");
		if (jstr(sv, "status") != NULL) {
			h_raw(h, "<dt>status</dt><dd>");
			h_txt(h, jstr(sv, "status"));
			h_raw(h, "</dd>");
		}
		h_raw(h, "</dl>");
	}
	h_raw(h, "<div class=\"actions big\">");
	{
		static const char *verbs[] = { "start", "stop", "restart",
		    "reload", "enable", "disable" };
		size_t i;

		for (i = 0; i < 6; i++) {
			h_fmt(h, "<button class=\"act%s\" data-act=\"svc\" "
			    "data-value=\"%s\"%s", i == 0 ? " go" : "", verbs[i],
			    cur_server() != NULL && service_busy(cur_server(),
			    name) ? " disabled" : "");
			h_attr(h, "data-arg", name);
			h_raw(h, ">");
			h_txt(h, verbs[i]);
			h_raw(h, "</button>");
		}
	}
	c = jget(app.svc_config, "commands");
	if (ucl_array_size(c) > 0) {
		h_raw(h, "<span class=\"dim\">also: ");
		it = NULL;
		while ((v = ucl_object_iterate(c, &it, true)) != NULL) {
			h_raw(h, "<code>");
			h_txt(h, ucl_object_tostring(v));
			h_raw(h, "</code> ");
		}
		h_raw(h, "</span>");
	}
	h_raw(h, "</div>");
	if (app.svc_error[0] != '\0') {
		h_raw(h, "<p class=\"err\">");
		h_txt(h, app.svc_error);
		h_raw(h, "</p>");
	}
	/* Enabled or not and the variables: a confirmed commit's; a
	 * jail's, the service-config job's. */
	if (app.svc_jail[0] == '\0') {
		service_commit_note(h);
		h_raw(h, "<h4>rc.conf <span class=\"dim\">arcana-services, "
		    "committed to Arcana's file</span></h4>");
	} else
		h_raw(h, "<h4>rc.conf <span class=\"dim\">the jail's, by sysrc "
		    "-j (an admin reads its values)</span></h4>");
	h_raw(h, "<form data-form=\"svc-config\" class=\"vars\">");
	vars = jget(app.svc_config, "variables");
	it = NULL;
	while ((v = ucl_object_iterate(vars, &it, true)) != NULL) {
		snprintf(fname, sizeof(fname), "v:%s", ucl_object_key(v));
		h_raw(h, "<label class=\"var\"><span class=\"mono\">");
		h_txt(h, ucl_object_key(v));
		h_raw(h, "</span><input spellcheck=\"false\"");
		h_attr(h, "name", fname);
		h_attr(h, "value", ucl_object_tostring_forced(v));
		h_raw(h, "><button type=\"button\" class=\"icon\" "
		    "data-act=\"svc-unset\" title=\"Remove from rc.conf\"");
		h_attr(h, "data-arg", ucl_object_key(v));
		h_raw(h, ">×</button></label>");
	}
	h_raw(h, "<label class=\"var new\"><input name=\"key\" "
	    "spellcheck=\"false\"");
	snprintf(fname, sizeof(fname), "%s_…", name);
	h_attr(h, "placeholder", fname);
	h_raw(h, "><input name=\"value\" placeholder=\"value\" "
	    "spellcheck=\"false\"></label>");
	h_fmt(h, "<div class=\"buttons\"><button class=\"primary\"%s>Apply"
	    "</button></div></form></div></aside>", app.svc_loading ?
	    " disabled" : "");
}

/*
 * A gauge: the figure, and the recent samples as a line with the area
 * under it, drawn as inline SVG in a 120x36 box.
 */
static void
gauge(struct html *h, const char *label, const char *cls, const float *v,
    int n, double value, const char *unit, const char *detail)
{
	char	buf[32];
	int	i;
	double	x, y;

	h_fmt(h, "<div class=\"gauge g-%s\"", cls);
	h_attr(h, "title", detail);
	h_raw(h, "><div class=\"gl\">");
	h_txt(h, label);
	h_raw(h, "</div><div class=\"gv\">");
	snprintf(buf, sizeof(buf), "%.0f", value);
	h_txt(h, buf);
	h_raw(h, "<small>");
	h_txt(h, unit);
	h_raw(h, "</small></div><svg class=\"spark\" viewBox=\"0 0 120 36\" "
	    "preserveAspectRatio=\"none\" aria-hidden=\"true\">");
	if (n > 1) {
		h_raw(h, "<path class=\"area\" d=\"M0 36 ");
		for (i = 0; i < n; i++) {
			x = 120.0 * i / (n - 1);
			y = 36 - 34 * (v[i] > 100 ? 100 : v[i] < 0 ? 0 : v[i]) /
			    100;
			h_fmt(h, "L%.1f %.1f ", x, y);
		}
		h_raw(h, "L120 36 Z\"/><path class=\"line\" d=\"");
		for (i = 0; i < n; i++) {
			x = 120.0 * i / (n - 1);
			y = 36 - 34 * (v[i] > 100 ? 100 : v[i] < 0 ? 0 : v[i]) /
			    100;
			h_fmt(h, "%s%.1f %.1f ", i == 0 ? "M" : "L", x, y);
		}
		h_raw(h, "\"/>");
	}
	h_raw(h, "</svg><i class=\"bar\"");
	snprintf(buf, sizeof(buf), "--v:%.3f", (value > 100 ? 100 : value) /
	    100);
	h_attr(h, "style", buf);
	h_raw(h, "></i></div>");
}

/* CPU, memory and ZFS of the server, each with its recent history. */
void
view_gauges(struct html *h, struct server *s)
{
	const ucl_object_t	*st, *p;
	ucl_object_iter_t	 it;
	char			 d1[160], d2[200], d3[400], tmp[96];
	double			 total, used, inact, size;
	float			 cpu, mem, zfs;
	int			 n;

	if (s->stats == NULL || s->nhist == 0)
		return;
	st = jget(s->stats, "stats");
	n = s->nhist;
	cpu = s->hist[0][n - 1];
	mem = s->hist[1][n - 1];
	zfs = s->hist[2][n - 1];
	snprintf(d1, sizeof(d1), "load %.2f %.2f %.2f, over the last %d "
	    "samples", jnum(st, "load1", 0), jnum(st, "load5", 0),
	    jnum(st, "load15", 0), n);
	total = jnum(st, "mem_total", 0) / 1048576;
	used = jnum(st, "mem_used", 0) / 1048576;
	inact = jnum(st, "mem_inactive", 0) / 1048576;
	snprintf(d2, sizeof(d2), "%.0f of %.0f MiB in use (active, wired, "
	    "laundry); %.0f inactive; swap %.0f of %.0f MiB", used, total,
	    inact, jnum(st, "swap_used", 0) / 1048576,
	    jnum(st, "swap_total", 0) / 1048576);
	d3[0] = '\0';
	size = 0;
	it = NULL;
	while ((p = ucl_object_iterate(jget(st, "pools"), &it, true)) != NULL) {
		snprintf(tmp, sizeof(tmp), "%s%s: %.0f of %.0f GiB, %s",
		    d3[0] != '\0' ? "; " : "", jstr(p, "name") != NULL ?
		    jstr(p, "name") : "?", jnum(p, "alloc", 0) / 1073741824,
		    jnum(p, "size", 0) / 1073741824, jstr(p, "health") != NULL ?
		    jstr(p, "health") : "");
		strlcat(d3, tmp, sizeof(d3));
		size += jnum(p, "size", 0);
	}
	h_raw(h, "<section class=\"gauges\">");
	gauge(h, "CPU", "cpu", s->hist[0], n, cpu, "%", d1);
	gauge(h, "RAM", "mem", s->hist[1], n, mem, "%", d2);
	if (size > 0)
		gauge(h, "ZFS", "zfs", s->hist[2], n, zfs, "%", d3);
	h_raw(h, "</section>");
}

/* A size in bytes, short. */
static void
pkg_size(char *buf, size_t len, int64_t n)
{
	if (n >= 1073741824)
		snprintf(buf, len, "%.1f GiB", (double)n / 1073741824.0);
	else if (n >= 1048576)
		snprintf(buf, len, "%.1f MiB", (double)n / 1048576.0);
	else
		snprintf(buf, len, "%lld KiB", (long long)(n + 1023) / 1024);
}

/* Vulnerable packages first (pkg audit's), the order otherwise kept. */
static void
vulnerable_first(const ucl_object_t **rows)
{
	const ucl_object_t	*t;
	int			 i, k, n;

	for (n = 0; rows[n] != NULL; n++)
		;
	for (i = k = 0; i < n; i++) {
		if (!jbool(rows[i], "vulnerable"))
			continue;
		t = rows[i];
		memmove(&rows[k + 1], &rows[k], (size_t)(i - k) * sizeof(*rows));
		rows[k++] = t;
	}
}

/* A vulnerable package's mark and its advisories' ids, in its row. */
static void
vulnerable_mark(struct html *h, const ucl_object_t *p)
{
	const ucl_object_t	*id;
	ucl_object_iter_t	 it;
	bool			 first;

	if (!jbool(p, "vulnerable"))
		return;
	h_raw(h, " <span class=\"chip bad pkg-vuln\" title=\"pkg audit: the "
	    "vulnerability database has an advisory for this version; "
	    "upgrade it\">vulnerable</span> <span class=\"dim pkg-vuln-ids\">");
	it = NULL;
	first = true;
	while ((id = ucl_object_iterate(jget(p, "vulnerability"), &it, true))
	    != NULL) {
		if (ucl_object_tostring(id) == NULL)
			continue;
		if (!first)
			h_raw(h, ", ");
		h_txt(h, ucl_object_tostring(id));
		first = false;
	}
	h_raw(h, "</span>");
}

/*
 * What pkg audit said of the packages read: how many are vulnerable,
 * or that its database is not fetched (or could not be read), with the
 * button that fetches it, a job (pkg audit -F): never by itself.
 */
static void
audit_notice(struct html *h)
{
	const ucl_object_t	*p;
	ucl_object_iter_t	 it;
	int			 n;

	if (jstr(app.pkg.data, "audit_error") != NULL) {
		h_raw(h, "<div class=\"notice pkg-audit\">");
		h_txt(h, jstr(app.pkg.data, "audit_error"));
		h_raw(h, " <button class=\"ghost small\" data-act=\""
		    "pkg-audit-fetch\" title=\"pkg audit -F, a job: the "
		    "vulnerability database (VuXML) fetched\">Fetch the "
		    "vulnerability database</button></div>");
		return;
	}
	n = 0;
	it = NULL;
	while ((p = ucl_object_iterate(jget(app.pkg.data, "packages"), &it,
	    true)) != NULL)
		if (jbool(p, "vulnerable"))
			n++;
	if (n > 0)
		h_fmt(h, "<div class=\"notice bad pkg-audit\"><b>%d</b> "
		    "vulnerable package%s, by pkg audit's database: listed "
		    "first, with their advisories.</div>", n, n == 1 ? "" : "s");
}

/*
 * The packages installed: each with its version, whether it was asked
 * for by name or came as what another needs, its size, its port and
 * what it is.
 */
static void
installed_packages(struct html *h)
{
	static const struct tcol cols[] = {
		{ "Package", "name", false }, { "Version", "installed", false },
		{ "Installed", "automatic", false }, { "Size", "size", true },
		{ "Origin", "origin", false }, { "What it is", "comment", false },
	};
	const ucl_object_t	**rows, *p;
	ucl_object_iter_t	 it;
	char			 sz[32];
	int			 r, all, autos;

	all = autos = 0;
	it = NULL;
	while ((p = ucl_object_iterate(jget(app.pkg.data, "packages"), &it,
	    true)) != NULL) {
		all++;
		if (jbool(p, "automatic"))
			autos++;
	}
	h_fmt(h, "<p class=\"dim\"><b>%d</b> installed: <b>%d</b> asked for "
	    "by name, <b>%d</b> automatically, as what another needs. "
	    "<b>Upgrades</b> asks the repository what is newer.</p>", all,
	    all - autos, autos);
	audit_notice(h);
	h_raw(h, "<table class=\"net pkg-installed\">");
	tbl_head(h, "pkginst", cols, 6, 0);
	h_raw(h, "<tbody>");
	rows = tbl_rows("pkginst", jget(app.pkg.data, "packages"), cols, 6,
	    app.filter);
	vulnerable_first(rows);
	for (r = 0; (p = rows[r]) != NULL; r++) {
		h_raw(h, jbool(p, "vulnerable") ? "<tr class=\"vulnerable\">"
		    "<td>" : "<tr><td>");
		h_txt(h, jstr(p, "name"));
		vulnerable_mark(h, p);
		h_raw(h, "</td><td>");
		h_txt(h, jstr(p, "installed"));
		h_fmt(h, "</td><td><span class=\"chip%s\" title=\"%s\">%s"
		    "</span></td><td>", jbool(p, "automatic") ? " dim" : "",
		    jbool(p, "automatic") ? "Came as what another package "
		    "needs: pkg autoremove takes it once none does" : "Asked "
		    "for by name", jbool(p, "automatic") ? "automatic" :
		    "by hand");
		pkg_size(sz, sizeof(sz), jint(p, "size", 0));
		h_txt(h, sz);
		h_raw(h, "</td><td class=\"dim\">");
		h_txt(h, jstr(p, "origin"));
		h_raw(h, "</td><td class=\"msg\">");
		h_txt(h, jstr(p, "comment"));
		h_raw(h, "</td></tr>");
	}
	free(rows);
	h_raw(h, "</tbody></table>");
	if (r == 0)
		h_raw(h, "<div class=\"empty\"><p>No package, or none with that "
		    "in it.</p></div>");
}

/*
 * A jail without pkg of its own: said, and with a pkg(7) that takes -j
 * the Bootstrap pkg button the admin presses (act, with arg and value
 * where given), a job: pkg -j <jail> bootstrap -y; a pkg(7) without -j
 * said, the way by hand.  Arcana never bootstraps by itself, and with
 * such a pkg(7) the agent refuses an install there until it is done:
 * pkg -j <jail> install -y would bootstrap by itself.
 */
static void
boot_box(struct html *h, const char *jail, bool can, bool busy,
    const char *act, const char *arg, const char *value)
{

	h_raw(h, "<div class=\"notice warn pkg-bootstrap\"><span>The jail <b>");
	h_txt(h, jail);
	h_raw(h, "</b> has no pkg of its own (<code>/usr/local/sbin/pkg</code>"
	    "). ");
	if (!can) {
		h_raw(h, "What is installed there goes through the host's pkg. "
		    "The host's <code>pkg(7)</code> takes no <code>-j"
		    "</code> (FreeBSD main has it since cad99ff75342, "
		    "2026-11-19), so it cannot be bootstrapped from here: run "
		    "<code>pkg bootstrap</code> in the jail, or update the host's "
		    "base.</span></div>");
		return;
	}
	h_raw(h, "The host's <code>pkg(7)</code> takes <code>-j</code> and "
	    "would bootstrap it there by itself on an install, so nothing is "
	    "installed in the jail until it is bootstrapped, from the "
	    "repository the jail's <code>pkg.conf</code> names.</span>");
	if (busy) {
		h_raw(h, "<button type=\"button\" class=\"primary small\" "
		    "disabled>Bootstrapping…</button></div>");
		return;
	}
	h_raw(h, "<button type=\"button\" class=\"primary small\"");
	h_attr(h, "data-act", act);
	if (arg != NULL)
		h_attr(h, "data-arg", arg);
	if (value != NULL)
		h_attr(h, "data-value", value);
	h_raw(h, " title=\"pkg -j &lt;jail&gt; bootstrap -y, a job\">Bootstrap "
	    "pkg</button></div>");
}

/* Is pkg being bootstrapped in the jail on s, a job of the page's? */
static bool
pkg_booting(const struct server *s, const char *jail)
{
	const struct op	*o;
	int		 i;

	for (i = 0; i < app.nops; i++) {
		o = &app.ops[i];
		if (o->state == OP_RUNNING && o->what == JOB_PACKAGES &&
		    strcmp(o->sid, s->id) == 0 && strcmp(o->target, jail) ==
		    0 && strncmp(o->title, "pkg bootstrapped in ", 20) == 0)
			return (true);
	}
	return (false);
}

/* The Packages tab's, as the jail's packages read says. */
static void
pkg_bootstrap_notice(struct html *h)
{
	struct server	*s;

	if (app.pkg.jail[0] == '\0' || jget(app.pkg.data, "jail_pkg") == NULL ||
	    jbool(app.pkg.data, "jail_pkg"))
		return;
	s = cur_server();
	boot_box(h, app.pkg.jail, jbool(app.pkg.data, "bootstrap_jail"),
	    s != NULL && pkg_booting(s, app.pkg.jail), "pkg-bootstrap", NULL,
	    NULL);
}

/*
 * Has the running jail on s no pkg of its own, where the host's pkg(7)
 * would bootstrap one by itself on an install (its row of the jails
 * read: pkg false, pkg-bootstrap true)?  An Install button for the jail
 * gives way to pkg_boot_box() then: the agent refuses the install.
 */
bool
pkg_boot_wanted(const struct server *s, const char *jail)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it;

	if (s == NULL || jail == NULL || jail[0] == '\0' || s->list == NULL)
		return (false);
	it = NULL;
	while ((j = ucl_object_iterate(jget(s->list, "jails"), &it, true)) !=
	    NULL)
		if (jstr(j, "name") != NULL && strcmp(jstr(j, "name"), jail) ==
		    0)
			return (jget(j, "pkg") != NULL && !jbool(j, "pkg") &&
			    jbool(j, "pkg_bootstrap"));
	return (false);
}

/*
 * The notice and the Bootstrap pkg button an Install box shows in place
 * of its Install button, where pkg_boot_wanted(): the Security
 * section's plugins, SSL inspection, SD-WAN's needs, Mail, the Relay,
 * a network view's plugin, the builder.  The button's action, pkb-go,
 * names the host and the jail.  False, nothing shown, elsewhere.
 */
bool
pkg_boot_box(struct html *h, const struct server *s, const char *jail)
{

	if (!pkg_boot_wanted(s, jail))
		return (false);
	boot_box(h, jail, true, pkg_booting(s, jail), "pkb-go", s->id, jail);
	return (true);
}

/* The packages tab: the host or a running jail, and what pkg can upgrade. */
void
view_packages(struct html *h, struct server *s)
{
	const ucl_object_t	*j, *p, **prows;
	ucl_object_iter_t	 it;
	char			 age[32], fname[300];
	int			 n, pr;
	bool			 same, mine, loading, failed, upgrading;

	same = strcmp(app.pkg.sid, s->id) == 0;
	mine = same && app.pkg.data != NULL;
	loading = same && app.pkg.loading;
	failed = same && !loading && app.pkg.error[0] != '\0';
	upgrading = packages_busy(s);
	h_raw(h, "<div class=\"toolbar\"><nav class=\"sub\">");
	h_fmt(h, "<button class=\"ghost small%s\" data-act=\"pkg-target\" "
	    "data-arg=\"\">host</button>", app.pkg.jail[0] == '\0' ? " on" : "");
	it = NULL;
	while (s->list != NULL && (j = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL) {
		if (jstr(j, "name") == NULL || jstr(j, "state") == NULL ||
		    strcmp(jstr(j, "state"), "running") != 0)
			continue;
		h_fmt(h, "<button class=\"ghost small%s\" data-act=\"pkg-target\"",
		    strcmp(app.pkg.jail, jstr(j, "name")) == 0 ? " on" : "");
		h_attr(h, "data-arg", jstr(j, "name"));
		h_raw(h, ">");
		h_txt(h, jstr(j, "name"));
		h_raw(h, "</button>");
	}
	h_raw(h, "</nav>");
	h_fmt(h, "<nav class=\"sub\"><button class=\"ghost small%s\" data-act="
	    "\"pkg-mode\" data-arg=\"0\" title=\"What is installed, from the "
	    "host's own database: the repository is not asked\">Installed"
	    "</button><button class=\"ghost small%s\" data-act=\"pkg-mode\" "
	    "data-arg=\"1\" title=\"What the repository has newer versions "
	    "of: it is asked\">Upgrades</button></nav>", app.pkg.mode == 0 ?
	    " on" : "", app.pkg.mode == 1 ? " on" : "");
	/* How the repository is reached: one button, saying it, a box to
	 * change it; the boxes that run pkg ask it too. */
	h_fmt(h, "<button class=\"ghost small\" data-act=\"pkg-net-ask\" "
	    "title=\"How pkg reaches the repository: IPv4 or IPv6, IPv4 only "
	    "(pkg -4), IPv6 only (pkg -6)\">Network: %s</button>",
	    app.pkg.ip == 4 ? "IPv4 only" : app.pkg.ip == 6 ? "IPv6 only" :
	    "either");
	h_raw(h, "<button class=\"ghost small\" data-act=\"pkg-install\" "
	    "title=\"pkg install: packages added\">Install…</button>");
	/* The cache of downloaded packages: what, and where, in a box. */
	h_raw(h, "<button class=\"ghost small\" data-act=\"pkg-clean-ask\" "
	    "title=\"pkg clean: the cache of downloaded packages, of this "
	    "host, its jails, or both\">Clean…</button>");
	/* The vulnerability database, fetched as the admin asks (pkg audit
	 * -F, a job): the reads only read it. */
	h_raw(h, "<button class=\"ghost small pkg-audit-fetch\" data-act=\""
	    "pkg-audit-fetch\" title=\"pkg audit -F: the vulnerability "
	    "database (VuXML) fetched again, which the lists read to mark "
	    "vulnerable packages\">Fetch vulnerabilities</button>");
	/* A jail's base system by pkg: to pkgbase while it is not on it;
	 * once it is, to a newer release.  The read says which. */
	if (app.pkg.jail[0] != '\0' && mine && jget(app.pkg.data, "pkgbase") !=
	    NULL)
		h_raw(h, !jbool(app.pkg.data, "pkgbase") ? "<button class=\"ghost "
		    "small\" data-act=\"jail-base\" data-arg=\"convert\" title=\""
		    "The base system packages (pkgbase) installed over the "
		    "jail's files, from the FreeBSD-base repository of its "
		    "release\">To pkgbase\u2026</button>" : "<button class=\"ghost "
		    "small\" data-act=\"jail-base\" data-arg=\"upgrade\" title=\"A "
		    "jail on pkgbase taken to a newer FreeBSD release, base and "
		    "packages\">Base upgrade\u2026</button>");
	/* Of every running jail at once, from the host's page; beside it
	 * how many of those jobs the host runs at once, and runs now. */
	if (app.pkg.jail[0] == '\0') {
		int	lanes, running;

		h_raw(h, "<button class=\"ghost small\" data-act=\""
		    "pkg-upgrade-jails\" title=\"pkg upgrade -y in every running "
		    "jail, one batch of a job each\">Upgrade the jails"
		    "</button>");
		if (job_lanes(s, &lanes, &running))
			h_fmt(h, "<span class=\"tally pkg-lanes\" title=\"Jobs of "
			    "pkg in jails run beside each other, this many at "
			    "once (the Jobs tab sets it); every other kind of "
			    "job waits for them\">%d lane%s, %d job%s running"
			    "</span>", lanes, lanes == 1 ? "" : "s", running,
			    running == 1 ? "" : "s");
	}
	if (app.pkg.mode == 1)
		h_fmt(h, "<button class=\"ghost small\" data-act=\"pkg-check\""
		    "%s title=\"pkg update, then list what has a newer version"
		    "\">%s</button>", loading || upgrading ?
		    " disabled" : "", loading ? "Checking…" : "Check");
	h_raw(h, "<input class=\"filter\" id=\"filter\" data-input=\"filter\" "
	    "aria-label=\"Filter packages\" placeholder=\"Filter packages\" "
	    "autocomplete=\"off\" spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_raw(h, ">");
	if (mine) {
		fmt_age(age, sizeof(age), app.pkg.fetched);
		h_raw(h, "<span class=\"tally\">");
		h_txt(h, age);
		h_raw(h, "</span>");
	}
	h_raw(h, "</div>");
	if (app.pkg.mode == 1 && loading)
		h_raw(h, "<p class=\"dim\" role=\"status\">Checking for package "
		    "upgrades…</p>");
	if (failed) {
		h_raw(h, "<div class=\"notice bad\">");
		h_txt(h, app.pkg.error);
		if (app.pkg.mode == 1)
			h_raw(h, "<p>Use Check to retry.</p>");
		h_raw(h, "</div>");
	}
	if (app.pkg.result[0] != '\0' && mine) {
		h_raw(h, "<div class=\"notice\">");
		h_txt(h, app.pkg.result);
		h_raw(h, "</div>");
	}
	if (mine)
		pkg_bootstrap_notice(h);
	if (!mine) {
		if (!failed && !(loading && app.pkg.mode == 1))
			h_raw(h, loading ? "<div class=\"empty\"><div class="
			    "\"loader\"></div><p class=\"dim\">pkg query, the "
			    "installed packages…</p></div>" : "<div class=\""
			    "empty\"><h2>No data</h2><p>The host has not answered "
			    "yet.</p></div>");
		return;
	}
	if (app.pkg.mode == 0) {
		installed_packages(h);
		return;
	}
	n = 0;
	audit_notice(h);
	h_raw(h, "<form data-form=\"packages\" class=\"pkgs\">"
	    "<table class=\"net\">");
	{
		static const struct tcol pcols[] = {
			{ "", NULL, false }, { "Package", "name", false },
			{ "Installed", "installed", false },
			{ "Available", "available", false },
		};

		tbl_head(h, "pkgs", pcols, 4, 0);
		h_raw(h, "<tbody>");
		prows = tbl_rows("pkgs", jget(app.pkg.data, "packages"),
		    pcols, 4, app.filter);
		vulnerable_first(prows);
	}
	for (pr = 0; (p = prows[pr]) != NULL; pr++) {
		if (jstr(p, "name") == NULL)
			continue;
		snprintf(fname, sizeof(fname), "p:%s", jstr(p, "name"));
		/* By its id, a ticked box stays with its package when the
		 * list is read again or sorted. */
		h_raw(h, "<tr><td><input type=\"checkbox\"");
		h_attr(h, "name", fname);
		h_fmt(h, " id=\"pkgsel-");
		h_txt(h, jstr(p, "name"));
		h_raw(h, "\"");
		h_raw(h, "></td><td>");
		h_txt(h, jstr(p, "name"));
		vulnerable_mark(h, p);
		h_raw(h, "</td><td>");
		h_txt(h, jstr(p, "installed"));
		h_raw(h, "</td><td class=\"c-run\">");
		h_txt(h, jstr(p, "available"));
		h_raw(h, "</td></tr>");
		n++;
	}
	free(prows);
	h_raw(h, "</tbody></table>");
	if (n == 0) {
		if (!loading && !failed)
			h_raw(h, ucl_array_size(jget(app.pkg.data,
			    "packages")) != 0 ? "<div class=\"empty\"><p>No "
			    "package upgrades match the filter.</p></div>" :
			    "<div class=\"empty\"><p>Everything is up to date."
			    "</p></div>");
	} else {
		const char *disabled = upgrading || app.pkg.dry_busy ?
		    " disabled" : "";

		h_fmt(h, "<div class=\"buttons\"><span class=\"dim\">%d pending; "
		    "none selected means all</span>", n);
		/* From one of pkg's repositories, or any. */
		pkg_repo_select(h, "upgrade");
		h_fmt(h, "<button class=\"ghost\" value=\"dry\"%s>Dry run"
		    "</button><button class=\"danger\" value=\"go\"%s>Upgrade"
		    "</button></div>", disabled, disabled);
	}
	h_raw(h, "</form>");
	if (upgrading)
		h_raw(h, "<div class=\"notice\"><div class=\"loader\"></div>"
		    "pkg upgrade is running; its output lands in the activity "
		    "trace.</div>");
}
