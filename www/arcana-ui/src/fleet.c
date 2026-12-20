/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The pages for what the tree selects above a single table: the fleet
 * (every host at a glance), a host's summary (usage, counts and its
 * jails as a graph), and a host's own list of jobs.
 */

#define	_GNU_SOURCE		/* strcasestr(3) */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "app.h"

#define	T_NODE_W	150
#define	T_NODE_H	34
#define	T_GAP_X		56
#define	T_GAP_Y		8
#define	T_PAD		10
#define	T_MAX_JAILS	64	/* per host; the rest is one "+N" node */
#define	T_COLS		4	/* a host's jails in at most so many columns */
#define	T_PER_COL	10	/* a column more for each so many */
#define	T_CELL_X	12	/* between a host's columns of jails */
#define	T_RAIL		14	/* the rail the jails hang on, before them */

static void	tile(struct html *, const char *, const char *, const char *);
static void	bar(struct html *, const char *, float);
static int	topology(struct html *, struct server *, int, int, int, bool);
static int	jail_rows(const struct server *, bool);
static int	jail_cols(int);
static int	jails_width(const struct server *, bool);

/* A figure with its caption, for the summary. */
static void
tile(struct html *h, const char *value, const char *label, const char *cls)
{

	h_fmt(h, "<div class=\"tile %s\"><b>", cls);
	h_txt(h, value);
	h_raw(h, "</b><span>");
	h_txt(h, label);
	h_raw(h, "</span></div>");
}

/* A thin labelled bar, 0..100. */
static void
bar(struct html *h, const char *label, float pct)
{
	char	buf[48];

	h_raw(h, "<div class=\"mini\"><span>");
	h_txt(h, label);
	snprintf(buf, sizeof(buf), "--v:%.3f", (pct > 100 ? 100 : pct < 0 ? 0 :
	    pct) / 100);
	h_raw(h, "</span><i class=\"bar\"");
	h_attr(h, "style", buf);
	snprintf(buf, sizeof(buf), "%.0f%%", pct);
	h_raw(h, "></i><em>");
	h_txt(h, buf);
	h_raw(h, "</em></div>");
}

/* Is the jail one a graph of only what runs leaves out? */
static bool
stopped(const ucl_object_t *j)
{

	return (jstr(j, "state") != NULL && strcmp(jstr(j, "state"),
	    "stopped") == 0);
}

/* The jails of s a topology shows: all, or all but the stopped. */
static unsigned int
jail_count(const struct server *s, bool live)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it;
	unsigned int		 n;

	n = 0;
	it = NULL;
	while (s->list != NULL && (j = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL)
		if (jstr(j, "name") != NULL && !(live && stopped(j)))
			n++;
	return (n);
}

/* Rows the jails of s take in a topology: one each, capped. */
static int
jail_rows(const struct server *s, bool live)
{
	unsigned int	n;
	int		cells;

	n = jail_count(s, live);
	if (n == 0)
		return (1);
	cells = n > T_MAX_JAILS ? T_MAX_JAILS + 1 : (int)n;
	return ((cells + jail_cols(cells) - 1) / jail_cols(cells));
}

/* The width a host's grid of jails takes. */
static int
jails_width(const struct server *s, bool live)
{
	unsigned int	n;
	int		cols;

	n = jail_count(s, live);
	cols = jail_cols(n > T_MAX_JAILS ? T_MAX_JAILS + 1 : (int)n);
	return (cols * T_NODE_W + (cols - 1) * T_CELL_X);
}

/* The columns a host's cells of jails take: one for ten, at most four. */
static int
jail_cols(int cells)
{
	int	c;

	c = (cells + T_PER_COL - 1) / T_PER_COL;
	return (c < 1 ? 1 : c > T_COLS ? T_COLS : c);
}

/*
 * The host and its jails as nodes at column col, from row row on, with
 * an edge from (px, py) when px >= 0.  Returns the rows used.  Nodes are
 * buttons: a host opens its page, a jail its own.  With live, only the
 * jails that are not stopped: the fleet's graph is of what runs.
 */
static int
topology(struct html *h, struct server *s, int col, int row, int parent_y,
    bool live)
{
	const ucl_object_t	*j;
	ucl_object_iter_t	 it;
	const char		*name, *st;
	int			 x, y, jx, jy, n, rows, shown, cols, cells, rx,
				 last;
	unsigned int		 total;

	rows = jail_rows(s, live);
	x = T_PAD + col * (T_NODE_W + T_GAP_X);
	y = T_PAD + row * (T_NODE_H + T_GAP_Y);
	if (parent_y >= 0)
		h_fmt(h, "<svg class=\"edges\" style=\"left:0;top:0\" "
		    "aria-hidden=\"true\"><path class=\"e-ok\" d=\"M%d %d C%d %d "
		    "%d %d %d %d\"/></svg>", x - T_GAP_X, parent_y,
		    x - T_GAP_X / 2, parent_y, x - T_GAP_X / 2,
		    y + T_NODE_H / 2, x, y + T_NODE_H / 2);
	h_fmt(h, "<div class=\"tnode host %s\" style=\"left:%dpx;top:%dpx\" "
	    "data-act=\"select-server\"", s->failed ? "down" : s->list != NULL ?
	    "up" : "unknown", x, y);
	h_attr(h, "data-arg", s->id);
	h_raw(h, "><i class=\"led\"></i>");
	h_txt(h, s->name);
	h_raw(h, "</div>");
	total = jail_count(s, live);
	if (total == 0)
		return (rows);
	/*
	 * The jails in a grid, a column for each ten of them: one line
	 * from the host to a rail beside the grid, a tick from the rail to
	 * each row; a hundred jails are a block, not a fan of a hundred
	 * curves down the page.
	 */
	cells = total > T_MAX_JAILS ? T_MAX_JAILS + 1 : (int)total;
	cols = jail_cols(cells);
	rx = x + T_NODE_W + T_GAP_X - T_RAIL;
	last = T_PAD + (row + rows - 1) * (T_NODE_H + T_GAP_Y) + T_NODE_H / 2;
	h_fmt(h, "<svg class=\"edges\" style=\"left:0;top:0\" "
	    "aria-hidden=\"true\"><path class=\"e-ok\" d=\"M%d %d C%d %d %d %d "
	    "%d %d", x + T_NODE_W, y + T_NODE_H / 2, rx - 10, y + T_NODE_H / 2,
	    rx - 10, y + T_NODE_H / 2, rx, y + T_NODE_H / 2);
	if (rows > 1)
		h_fmt(h, " M%d %d L%d %d", rx, y + T_NODE_H / 2, rx, last);
	for (n = 0; n < rows; n++) {
		jy = T_PAD + (row + n) * (T_NODE_H + T_GAP_Y) + T_NODE_H / 2;
		h_fmt(h, " M%d %d L%d %d", rx, jy, rx + T_RAIL, jy);
	}
	h_raw(h, "\"/></svg>");
	n = shown = 0;
	it = NULL;
	while (s->list != NULL && (j = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL) {
		if ((name = jstr(j, "name")) == NULL || (live && stopped(j)))
			continue;
		/* Row by row, so a row reads from left to right. */
		jx = x + T_NODE_W + T_GAP_X + (n % cols) * (T_NODE_W + T_CELL_X);
		jy = T_PAD + (row + n / cols) * (T_NODE_H + T_GAP_Y);
		if (shown == T_MAX_JAILS) {
			h_fmt(h, "<div class=\"tnode more\" style=\"left:%dpx;"
			    "top:%dpx\" data-act=\"select-server\"", jx, jy);
			h_attr(h, "data-arg", s->id);
			h_fmt(h, ">+%u more</div>", total - T_MAX_JAILS);
			break;
		}
		st = s->failed ? "unknown" : h_word(jstr(j, "state"), "unknown");
		/* In a graph a jail opens in a box over the page. */
		h_fmt(h, "<div class=\"tnode s-%s\" style=\"left:%dpx;top:%dpx\" "
		    "data-act=\"peek-jail\"", st, jx, jy);
		h_attr(h, "data-arg", name);
		h_attr(h, "data-value", s->id);
		h_raw(h, "><i class=\"led\"></i>");
		h_txt(h, name);
		h_raw(h, "</div>");
		n++;
		shown++;
	}
	return (rows);
}

#define DW_SUMMARY  0x01u
#define DW_HOSTS    0x02u
#define DW_TOPOLOGY 0x04u
#define DW_QUALITY  0x08u
#define DW_ROUTING  0x10u
#define DW_ALL      0x1fu

static const struct {
	unsigned int bit;
	const char *name, *label;
} widgets[] = {
	{ DW_SUMMARY, "summary", "Summary" },
	{ DW_HOSTS, "hosts", "Host cards" },
	{ DW_TOPOLOGY, "topology", "Topology" },
	{ DW_QUALITY, "quality", "Link quality" },
	{ DW_ROUTING, "routing", "Routing neighbors" },
};

enum dashboard_source { DASH_QUALITY, DASH_ROUTING, DASH_SOURCES };
static struct dashboard_host {
	char sid[9];
	ucl_object_t *data[DASH_SOURCES];
	bool loading[DASH_SOURCES];
} dashboard_hosts[MAX_SERVERS];

struct dashboard_request {
	char sid[9];
	enum dashboard_source source;
};

static unsigned int widget_selection;
static unsigned int panel_options;	/* one widget, DW_ALL for the picker */
static bool widgets_loaded;
static double dashboard_fetched;

/* Fixed choices keep browser storage out of markup and CSS. */
static const char *const widths[] = { "full", "half", "third" };
static const char *const heights[] = { "auto", "short", "medium" };

static const char *
widget_size(size_t i, bool height)
{
	const char *const *choices = height ? heights : widths;
	const char *picked;
	char key[192], field[48], *saved = NULL;
	bool compact = (widgets[i].bit & (DW_QUALITY | DW_ROUTING)) != 0;

	snprintf(field, sizeof(field), "%s-%s", widgets[i].name,
	    height ? "height" : "size");
	snprintf(key, sizeof(key), "arc_dashboard_size:%zu:%s:%s:%s",
	    strlen(app.user), app.user, app.tenant, field);
	saved = arc_store_get(key);
	picked = choices[compact ? 1 : 0];
	for (size_t k = 0; saved != NULL && k < nitems(widths); k++)
		if (strcmp(saved, choices[k]) == 0) {
			picked = choices[k];
			break;
		}
	free(saved);
	return (picked);
}

/*
 * A layout belongs to this browser, user and fleet. Keep edits in the
 * page until Save, including across refreshes of the dashboard data.
 * Coordinates start at zero, a row is 32 CSS pixels including the gap.
 */
struct panel_box {
	int x, y, w, h;
};
static struct panel_box panel[nitems(widgets)];
static char panel_key[192];
static bool editing, positioned, layout_unsaved, previewing;
static struct panel_box drag_start[nitems(widgets)];

static int
bounded(int64_t n, int low, int high)
{
	return (n < low ? low : n > high ? high : (int)n);
}

static void
layout_key_for_user(char *key)
{
	snprintf(key, sizeof(panel_key), "arc_dashboard_layout:%zu:%s:%s",
	    strlen(app.user), app.user, app.tenant);
}

static void
layout_load(void)
{
	char key[192], *s, *end;
	unsigned long flags;
	int64_t visible;
	ucl_object_t *o;

	widgets_loaded = true;
	panel_options = 0;
	editing = positioned = layout_unsaved = previewing = false;
	/* Fall back to the earlier standalone visibility preference. */
	widget_selection = DW_SUMMARY | DW_HOSTS | DW_TOPOLOGY;
	snprintf(key, sizeof(key), "arc_dashboard_widgets:%zu:%s:%s",
	    strlen(app.user), app.user, app.tenant);
	s = arc_store_get(key);
	if (s == NULL || *s == '\0') {
		free(s);
		snprintf(key, sizeof(key), "arc_dashboard_widgets:%s", app.user);
		s = arc_store_get(key);
	}
	if (s != NULL) {
		flags = strtoul(s, &end, 10);
		if (*end == '\0' && flags > 0 && flags <= DW_ALL)
			widget_selection = (unsigned int)flags;
		free(s);
	}
	memset(panel, 0, sizeof(panel));
	layout_key_for_user(panel_key);
	s = arc_store_get(panel_key);
	o = json_parse(s);
	free(s);
	if (o == NULL)
		return;
	visible = jint(o, "visible", -1);
	if (visible >= 0 && visible <= DW_ALL)
		widget_selection = (unsigned int)visible;
	for (size_t i = 0; i < nitems(panel); i++) {
		const ucl_object_t *v = jget(o, widgets[i].name);
		int64_t x = jint(v, "x", -1), y = jint(v, "y", -1);
		int64_t w = jint(v, "w", -1), h = jint(v, "h", -1);

		if (w < 3 || w > 24 || h < 3 || h > 80 ||
		    x < 0 || x > 24 - w || y < 0 || y > 512)
			continue;
		panel[i] = (struct panel_box){ x, y, w, h };
		positioned = true;
	}
	ucl_object_unref(o);
}

static void
layout_save(void)
{
	struct html h = { 0 };
	char *saved;

	h_fmt(&h, "{\"visible\":%u", widget_selection);
	for (size_t i = 0; i < nitems(panel); i++) {
		const struct panel_box *p = &panel[i];

		if (p->w != 0)
			h_fmt(&h, ",\"%s\":{\"x\":%d,\"y\":%d,\"w\":%d,\"h\":%d}",
			    widgets[i].name, p->x, p->y,
			    p->w, p->h);
	}
	h_raw(&h, "}");
	arc_store_set(panel_key, h.s);
	saved = arc_store_get(panel_key);
	layout_unsaved = saved == NULL || strcmp(saved, h.s) != 0;
	free(saved);
	free(h_take(&h));
	editing = layout_unsaved;
}

/* A free rectangle starts at the top or just below another panel.
 * Keep the preferred column where possible, then try the nearest gap
 * on that row. The dragged panel is already in the occupied set. */
static int
panel_floor(const struct panel_box *p, unsigned int done)
{
	int y = p->y, next;

	do {
		next = y;
		for (size_t i = 0; i < nitems(panel); i++) {
			const struct panel_box *q = &panel[i];

			if ((widgets[i].bit & done) == 0)
				continue;
			if (p->x < q->x + q->w && q->x < p->x + p->w &&
			    y < q->y + q->h && q->y < y + p->h &&
			    q->y + q->h > next)
				next = q->y + q->h;
		}
		if (next == y)
			return (y);
		y = next;
	} while (true);
}

static void
panel_fit(struct panel_box *p, unsigned int done)
{
	struct panel_box candidate = *p;
	int origin = p->x;

	p->y = 0;
	p->y = panel_floor(p, done);
	if (p->y == 0)
		return;
	for (int x = 0; x <= 24 - p->w; x++) {
		candidate.x = x;
		candidate.y = 0;
		candidate.y = panel_floor(&candidate, done);
		if (candidate.y < p->y || (candidate.y == p->y &&
		    abs(x - origin) < abs(p->x - origin)))
			*p = candidate;
	}
}

static void
layout_place(unsigned int flags, unsigned int first, bool compact)
{
	unsigned int done = first & flags;

	while ((flags & ~done) != 0) {
		struct panel_box *p = NULL;
		size_t pick = 0;

		for (size_t i = 0; i < nitems(panel); i++) {
			if ((widgets[i].bit & flags & ~done) == 0)
				continue;
			if (p == NULL || panel[i].y < p->y ||
			    (panel[i].y == p->y && panel[i].x < p->x)) {
				p = &panel[i];
				pick = i;
			}
		}
		if (p == NULL)
			break;
		if (compact)
			panel_fit(p, done);
		else
			p->y = panel_floor(p, done);
		done |= widgets[pick].bit;
	}
}

/* Start from the existing presets and the browser's measured heights.
 * A newly enabled widget goes below an already customized layout. */
static void
layout_fill(unsigned int flags, const ucl_object_t *f)
{
	static const int order[] = { 0, 3, 4, 1, 2 };
	int x = 0, y = 0, bottom = 0;

	for (size_t i = 0; i < nitems(panel); i++)
		if ((flags & widgets[i].bit) && panel[i].y + panel[i].h > bottom)
			bottom = panel[i].y + panel[i].h;
	for (size_t k = 0; k < nitems(order); k++) {
		size_t i = order[k];
		struct panel_box *p = &panel[i];
		const char *width;

		if ((flags & widgets[i].bit) == 0 || p->w != 0)
			continue;
		width = widget_size(i, false);
		p->w = width == widths[1] ? 12 : width == widths[2] ? 8 : 24;
		p->h = bounded(jint(f, widgets[i].name, i == 0 ? 4 : 9), 3, 80);
		if (x + p->w > 24 || (x == 0 && y < bottom)) {
			x = 0;
			y = bottom;
		}
		p->x = x;
		p->y = y;
		x += p->w;
		if (bottom < y + p->h)
			bottom = y + p->h;
	}
	layout_place(flags, 0, false);
	positioned = true;
}

static void
layout_form(const ucl_object_t *f, unsigned int flags)
{
	const char *op = jstr(f, "op"), *id = jstr(f, "id");
	int dx = bounded(jint(f, "dx", 0), -24, 24);
	int dy = bounded(jint(f, "dy", 0), -512, 512);

	if (op == NULL)
		return;
	panel_options = 0;
	/* Pointer deltas are absolute from pointerdown. Replaying from
	 * there makes reversing direction and cancelling lossless. */
	if (previewing) {
		memcpy(panel, drag_start, sizeof(panel));
		previewing = false;
	}
	if (strcmp(op, "edit") == 0) {
		layout_fill(flags, f);
		editing = true;
		return;
	}
	if (!editing)
		return;
	if (strcmp(op, "picker") == 0 && flags != DW_ALL)
		panel_options = DW_ALL;
	else if (strcmp(op, "cancel") == 0)
		layout_load();
	else if (strcmp(op, "save") == 0)
		layout_save();
	else if (strcmp(op, "reset") == 0) {
		memset(panel, 0, sizeof(panel));
		positioned = false;
	} else if (positioned && strcmp(op, "compact") == 0)
		layout_place(flags, 0, true);
	else if (id != NULL) {
		for (size_t i = 0; i < nitems(panel); i++) {
			struct panel_box *p = &panel[i];
			unsigned int bit = widgets[i].bit;

			if (strcmp(id, widgets[i].name) != 0)
				continue;
			if (strcmp(op, "add") == 0 && (flags & bit) == 0) {
				widget_selection |= bit;
				if (!positioned)
					layout_fill(flags, NULL);
				if (p->w == 0) {
					p->w = (bit & (DW_QUALITY | DW_ROUTING)) ? 12 : 24;
					p->h = bit == DW_SUMMARY ? 4 : 9;
				}
				panel_fit(p, flags);
				dashboard_fetched = 0;
				return;
			}
			if ((flags & bit) == 0 || !positioned)
				return;
			if (strcmp(op, "options") == 0) {
				panel_options = bit;
				return;
			}
			if (strcmp(op, "remove") == 0) {
				widget_selection &= ~bit;
				layout_place(widget_selection, 0, true);
				return;
			}
			if (jbool(f, "preview")) {
				memcpy(drag_start, panel, sizeof(panel));
				previewing = true;
			}
			if (strcmp(op, "size") == 0) {
				p->w = bounded(jint(f, "width", p->w), 3, 24);
				p->h = bounded(jint(f, "height", p->h), 3, 80);
				p->x = bounded(p->x, 0, 24 - p->w);
			} else if (strcmp(op, "resize") == 0) {
				p->w = bounded(p->w + dx, 3, 24 - p->x);
				p->h = bounded(p->h + dy, 3, 80);
			} else if (strcmp(op, "move") == 0) {
				p->x = bounded(p->x + dx, 0, 24 - p->w);
				p->y = bounded(p->y + dy, 0, 512 - p->h);
			} else
				return;
			layout_place(flags, bit, true);
			break;
		}
	}
}

static void
panel_controls(struct html *h, size_t i)
{
	const char *name = widgets[i].name, *label = widgets[i].label;
	const struct panel_box *p = &panel[i];

	h_fmt(h, "<div class=\"panel-tools\"><button type=\"button\" "
	    "class=\"panel-move\" data-panel=\"move\" "
	    "aria-label=\"Move %s with arrow keys\">"
	    "<span aria-hidden=\"true\">⠿</span><b>%s</b>"
	    "<small>%d × %d</small></button>"
	    "<button type=\"button\" class=\"panel-options\" "
	    "data-layout=\"options\" data-id=\"%s\" aria-haspopup=\"dialog\" "
	    "aria-label=\"Settings for %s\" title=\"%s settings\">•••</button>"
	    "</div><button type=\"button\" class=\"panel-resize\" "
	    "data-panel=\"resize\" aria-label=\"Resize %s with arrow keys\" "
	    "title=\"Drag to resize or use arrow keys\"></button>",
	    label, label, p->w, p->h, name, label, label, label);
}

/* Only the active widget gets a form. Keep it outside the scrolling grid. */
static void
panel_dialog(struct html *h, size_t i)
{
	const char *name = widgets[i].name, *label = widgets[i].label;
	const struct panel_box *p = &panel[i];

	h_fmt(h, "<dialog id=\"options-%s\" class=\"panel-menu\" "
	    "aria-labelledby=\"panel-title\"><header>"
	    "<strong id=\"panel-title\">%s settings</strong>"
	    "<button class=\"ghost small\" data-layout=\"close\" "
	    "aria-label=\"Close settings\">×</button></header>"
	    "<form data-form=\"dashboard-layout\" aria-labelledby=\"panel-title\">"
	    "<input type=\"hidden\" name=\"op\" value=\"size\">"
	    "<input type=\"hidden\" name=\"id\" value=\"%s\">"
	    "<div class=\"panel-fields\"><label>Width in columns"
	    "<input type=\"number\" required name=\"width\" min=\"3\" "
	    "max=\"24\" value=\"%d\"></label><label>Height in rows"
	    "<input type=\"number\" required name=\"height\" min=\"3\" "
	    "max=\"80\" value=\"%d\"></label></div>",
	    name, label, name, p->w, p->h);
	h_raw(h, "<div class=\"panel-presets\">"
	    "<button type=\"button\" data-columns=\"6\">Quarter</button>"
	    "<button type=\"button\" data-columns=\"8\">Third</button>"
	    "<button type=\"button\" data-columns=\"12\">Half</button>"
	    "<button type=\"button\" data-columns=\"24\">Full</button></div>");
	h_fmt(h, "<footer><button class=\"ghost small\" type=\"button\" "
	    "data-layout=\"remove\" data-id=\"%s\">Remove widget</button>"
	    "<button type=\"submit\" class=\"primary small\">Apply size</button>"
	    "</footer></form></dialog>", name);
}

static void
widget_open(struct html *h, unsigned int bit)
{
	for (size_t i = 0; i < nitems(widgets); i++) {
		const struct panel_box *p = &panel[i];

		if (widgets[i].bit != bit)
			continue;
		h_fmt(h, "<div class=\"dashboard-slot width-%s height-%s\" "
		    "id=\"panel-%s\" data-widget=\"%s\"", widget_size(i, false),
		    widget_size(i, true), widgets[i].name, widgets[i].name);
		if (positioned)
			h_fmt(h, " style=\"--px:%d;--py:%d;--pw:%d;--ph:%d;"
			    "order:%d\"", p->x, p->y, p->w, p->h, p->y * 24 + p->x);
		h_raw(h, ">");
		if (editing && positioned)
			panel_controls(h, i);
		h_raw(h, "<div class=\"panel-content\">");
		break;
	}
}

static void
ospf_target_key(char key[160])
{
	snprintf(key, 160, "arc_dashboard_ospf:%zu:%s:%s", strlen(app.user),
	    app.user, app.tenant);
}

/* An unset or invalid target is distinct from a target of zero. */
static int
ospf_target_parse(const char *value)
{
	unsigned long n;

	if (value == NULL || value[0] == '\0' ||
	    value[strspn(value, "0123456789")] != '\0')
		return (-1);
	n = strtoul(value, NULL, 10);
	return (n <= INT_MAX ? (int)n : -1);
}

static unsigned int
widget_flags(void)
{
	char key[192];

	layout_key_for_user(key);
	if (!widgets_loaded || strcmp(key, panel_key) != 0)
		layout_load();
	if (positioned)
		layout_fill(widget_selection, NULL);
	return (widget_selection);
}

bool
dashboard_form(const char *form, const ucl_object_t *f)
{
	char key[192], value[16];
	const char *target;
	int expected;

	if (strcmp(form, "dashboard-layout") == 0) {
		layout_form(f, widget_flags());
		return (true);
	}
	if (strcmp(form, "dashboard-ospf-target") == 0) {
		target = jstr(f, "expected");
		expected = ospf_target_parse(target);
		if (target != NULL && target[0] != '\0' && expected < 0) {
			toast(true, "Enter a whole number of expected OSPF neighbors");
			return (true);
		}
		value[0] = '\0';
		if (expected >= 0)
			snprintf(value, sizeof(value), "%d", expected);
		ospf_target_key(key);
		arc_store_set(key, value);
		return (true);
	}
	return (false);
}

static struct dashboard_host *
dashboard_host(const struct server *s)
{
	struct dashboard_host *host = &dashboard_hosts[s - app.servers];

	if (strcmp(host->sid, s->id) != 0) {
		for (size_t i = 0; i < DASH_SOURCES; i++)
			ucl_object_unref(host->data[i]);
		memset(host, 0, sizeof(*host));
		snprintf(host->sid, sizeof(host->sid), "%s", s->id);
	}
	return (host);
}

static void
dashboard_read(int status, const ucl_object_t *o, const char *err,
    void *arg)
{
	struct dashboard_request *r = arg;
	struct server *s = server_by_id(r->sid);
	struct dashboard_host *host;
	const ucl_object_t *data;

	(void)err;
	if (s != NULL && !s->local) {
		host = dashboard_host(s);
		host->loading[r->source] = false;
		ucl_object_unref(host->data[r->source]);
		data = status == 200 ? jget(o, "data") : NULL;
		host->data[r->source] = data != NULL ? ucl_object_copy(data) : NULL;
	}
	free(r);
}

void
dashboard_tick(double now)
{
	static const struct netq bird = { .kind = "bird" };
	struct dashboard_request *r;
	struct dashboard_host *host;
	struct server *s;
	unsigned int flags;

	if (app.node != NODE_FLEET || !app.online || !app.visible ||
	    (dashboard_fetched != 0 && now - dashboard_fetched < 15000))
		return;
	flags = widget_flags();
	if ((flags & (DW_QUALITY | DW_ROUTING)) == 0)
		return;
	dashboard_fetched = now;
	for (int i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		if (s->local || s->failed)
			continue;
		host = dashboard_host(s);
		for (int k = 0; k < DASH_SOURCES; k++) {
			if ((flags & (k == DASH_QUALITY ? DW_QUALITY : DW_ROUTING)) ==
			    0 || host->loading[k])
				continue;
			if ((r = calloc(1, sizeof(*r))) == NULL)
				abort();
			snprintf(r->sid, sizeof(r->sid), "%s", s->id);
			r->source = k;
			host->loading[k] = true;
			if (k == DASH_QUALITY)
				monitors_recent(s->id, dashboard_read, r);
			else
				net_yread(s->id, &bird, false, dashboard_read, r);
		}
	}
}

static void
widget_settings(struct html *h, unsigned int flags)
{
	h_raw(h, editing ? "<div class=\"layout-tools editing\">" :
	    "<div class=\"layout-tools\">");
	if (!editing) {
		h_raw(h, "<button type=\"button\" class=\"primary small\" "
		    "data-layout=\"edit\">Edit layout</button></div>");
		return;
	}
	if (flags != DW_ALL)
		h_raw(h, "<button class=\"ghost small\" data-layout=\"picker\" "
		    "aria-haspopup=\"dialog\">+ Add widget</button>");
	if (panel_options == DW_ALL && flags != DW_ALL) {
		h_raw(h, "<dialog id=\"add-panel\" class=\"panel-menu\" "
		    "aria-labelledby=\"panel-title\"><header>"
		    "<strong id=\"panel-title\">Add widget</strong>"
		    "<button class=\"ghost small\" data-layout=\"close\" "
		    "aria-label=\"Close\">×</button></header>");
		for (size_t i = 0; i < nitems(widgets); i++)
			if ((flags & widgets[i].bit) == 0)
				h_fmt(h, "<button class=\"ghost\" data-layout=\"add\" "
				    "data-id=\"%s\">%s <span>+</span></button>",
				    widgets[i].name, widgets[i].label);
		h_raw(h, "</dialog>");
	} else if (panel_options & flags) {
		for (size_t i = 0; i < nitems(widgets); i++)
			if (panel_options == widgets[i].bit)
				panel_dialog(h, i);
	}
	if (positioned && flags != 0)
		h_raw(h, "<button class=\"ghost small\" data-layout=\"compact\">"
		    "Compact</button><button class=\"ghost small\" "
		    "data-layout=\"reset\">Reset layout</button>");
	h_raw(h, "<button class=\"ghost small\" data-layout=\"cancel\">Cancel"
	    "</button><button class=\"primary small\" data-layout=\"save\">"
	    "Save layout</button>");
	if (layout_unsaved)
		h_raw(h, "<span role=\"alert\">Could not save the layout. "
		    "Check browser storage and try again.</span>");
	else if (flags != 0 && positioned)
		h_raw(h, "<span>Drag a header or corner. Use ••• for size and removal.</span>");
	else if (flags != 0)
		h_raw(h, "<span>Save to restore preset sizes and order.</span>");
	h_raw(h, "</div>");
}

static void
widget_quality(struct html *h)
{
	const ucl_object_t *node;
	const struct dashboard_host *host;
	struct server *s;
	ucl_object_iter_t it;
	double delay, jitter, loss;
	bool has_delay, has_jitter, has_loss;
	int rows = 0;

	h_raw(h, "<section class=\"pane dashboard-widget\"><h2>Link quality</h2>"
	    "<div class=\"table-scroll\"><table class=\"net\"><thead><tr>"
	    "<th>Host</th><th>Monitor</th><th>Delay</th><th>Jitter</th><th>Loss</th>"
	    "</tr></thead><tbody>");
	for (int i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		if (s->local || s->failed)
			continue;
		host = dashboard_host(s);
		it = NULL;
		while ((node = ucl_object_iterate(jget(host->data[DASH_QUALITY],
		    "monitors"), &it, true)) != NULL) {
			delay = monitor_metric(node, 1, "now.delay", &has_delay);
			jitter = monitor_metric(node, 2, "now.ipdv", &has_jitter);
			loss = monitor_metric(node, 3, "now.loss", &has_loss);
			if (!has_delay && !has_jitter && !has_loss)
				continue;
			rows++;
			h_raw(h, "<tr><td>");
			h_txt(h, s->name);
			h_raw(h, "</td><td>");
			h_txt(h, jstr(node, "id"));
			if (jbool(node, "local-only"))
				h_raw(h, "<small>Local only</small>");
			h_raw(h, "</td>");
			if (has_delay && has_jitter)
				h_fmt(h, "<td>%.1f ms</td><td>%.1f ms</td>", delay, jitter);
			else
				h_raw(h, "<td>—</td><td>—</td>");
			if (has_loss)
				h_fmt(h, "<td>%.1f%%</td>", loss * 100);
			else
				h_raw(h, "<td>—</td>");
			h_raw(h, "</tr>");
		}
	}
	if (rows == 0)
		h_raw(h, "<tr><td colspan=\"5\">No probe samples available.</td></tr>");
	h_raw(h, "</tbody></table></div></section>");
}

static void
widget_routing(struct html *h)
{
	const ucl_object_t *data, *neighbor;
	const char *proto, *peer, *state;
	ucl_object_iter_t it;
	struct server *s;
	char key[160], value[32], *saved;
	int bgp_up = 0, bgp = 0, ospf_up = 0, ospf = 0, checked = 0, hosts = 0;
	int expected;
	bool bgp_dynamic = false;

	for (int i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		if (s->local)
			continue;
		hosts++;
		if (s->failed)
			continue;
		data = dashboard_host(s)->data[DASH_ROUTING];
		if (ucl_array_size(jget(data, "status")) == 0 &&
		    ucl_array_size(jget(data, "protocols")) == 0 &&
		    ucl_array_size(jget(data, "ospf")) == 0)
			continue;
		checked++;
		it = NULL;
		while ((neighbor = ucl_object_iterate(jget(data, "protocols"), &it,
		    true)) != NULL) {
			proto = jstr(neighbor, "proto");
			if (proto == NULL || strcmp(proto, "BGP") != 0)
				continue;
			peer = jstr(neighbor, "neighbor");
			if (peer == NULL || peer[0] == '\0' ||
			    strcmp(peer, "0.0.0.0") == 0 || strcmp(peer, "::") == 0) {
				bgp_dynamic = true;
				continue;
			}
			bgp++;
			state = jstr(neighbor, "bgp-state");
			if (state != NULL) {
				if (strcmp(state, "Established") == 0)
					bgp_up++;
			} else if ((state = jstr(neighbor, "state")) != NULL &&
			    strcmp(state, "up") == 0)
				bgp_up++;
		}
		it = NULL;
		while ((neighbor = ucl_object_iterate(jget(data, "ospf"), &it,
		    true)) != NULL) {
			ospf++;
			state = jstr(neighbor, "state");
			if (state != NULL && (strncmp(state, "Full", 4) == 0 ||
			    strncmp(state, "2-Way", 5) == 0))
				ospf_up++;
		}
	}
	ospf_target_key(key);
	saved = arc_store_get(key);
	expected = ospf_target_parse(saved);
	free(saved);
	h_raw(h, "<section class=\"pane dashboard-widget\"><h2>Routing neighbors</h2>");
	h_fmt(h, "<p class=\"dim\">BIRD data from %d of %d network hosts</p>"
	    "<div class=\"tiles\">", checked, hosts);
	if (checked > 0)
		snprintf(value, sizeof(value), "%d / %d", bgp_up, bgp);
	tile(h, checked > 0 ? value : "— / —", bgp_dynamic ?
	    "BGP established / loaded peers" : "BGP established / configured",
	    bgp == 0 ? "" : bgp_up == bgp ? "ok" : "warn");
	if (checked > 0 && expected >= 0)
		snprintf(value, sizeof(value), "%d / %d", ospf_up, expected);
	else if (checked > 0)
		snprintf(value, sizeof(value), "%d", ospf_up);
	else if (expected >= 0)
		snprintf(value, sizeof(value), "— / %d", expected);
	tile(h, checked > 0 || expected >= 0 ? value : "—",
	    expected < 0 ? "OSPF ready" : "OSPF ready / expected",
	    checked == 0 || expected < 0 ? "" :
	    ospf_up == expected ? "ok" : "warn");
	h_raw(h, "</div>");
	if (checked > 0)
		h_fmt(h, "<p class=\"dim\">%d OSPF neighbor%s seen. Full and 2-Way "
		    "count as ready.</p>", ospf, ospf == 1 ? "" : "s");
	h_raw(h, "<details class=\"dashboard-ospf-target\"><summary>Set OSPF target"
	    "</summary><form data-form=\"dashboard-ospf-target\"><label>"
	    "Expected OSPF neighbors <input type=\"number\" name=\"expected\" "
	    "min=\"0\" step=\"1\" placeholder=\"Unset\"");
	h_fmt(h, " max=\"%d\"", INT_MAX);
	if (expected >= 0)
		h_fmt(h, " value=\"%d\"", expected);
	h_raw(h, "></label><button class=\"small\" type=\"submit\">Save target"
	    "</button></form></details></section>");
}

/* Network hosts at a glance and as a graph. */
void
view_fleet(struct html *h)
{
	struct server	*s;
	char		 buf[64];
	int		 i, row, rows, hosts, up, down, jails, running, behind, matches;
	bool		 shown[MAX_SERVERS] = { false };
	unsigned int flags = widget_flags();

	hosts = up = down = jails = running = behind = matches = rows = 0;
	for (i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		if (s->local)
			continue;
		hosts++;
		if (s->failed)
			down++;
		else if (s->list != NULL)
			up++;
		if (agent_outdated(s))
			behind++;
		if (s->list != NULL) {
			const ucl_object_t *j;
			ucl_object_iter_t it = NULL;

			while ((j = ucl_object_iterate(jget(s->list, "jails"),
			    &it, true)) != NULL) {
				jails++;
				if (jstr(j, "state") != NULL &&
				    strcmp(jstr(j, "state"), "running") == 0)
					running++;
			}
		}
		shown[i] = app.fleet_filter[0] == '\0' ||
		    strcasestr(s->name, app.fleet_filter) != NULL ||
		    strcasestr(s->uri, app.fleet_filter) != NULL;
		if (shown[i]) {
			rows += jail_rows(s, true);
			matches++;
		}
	}
	h_raw(h, "<section class=\"hostbar\"><div class=\"host-id\">"
	    "<h1>Dashboard</h1><div class=\"facts\">");
	if (behind > 0)
		h_fmt(h, "<button class=\"ghost small\" data-act=\""
		    "agent-update\" title=\"Send the console's arcana-agent to "
		    "the network hosts with an update available\">Update %d agent%s"
		    "</button>", behind, behind == 1 ? "" : "s");
	h_raw(h, "</div></div></section>");
	widget_settings(h, flags);
	if (flags == 0)
		h_raw(h, editing ? "<p>Add a widget to start your dashboard.</p>" :
		    "<p>Choose Edit layout to add your first widget.</p>");
	if (hosts != 0 && (flags & (DW_HOSTS | DW_TOPOLOGY)) != 0) {
		h_raw(h, "<div class=\"fleet-filter\"><label for=\"fleet-filter\">"
		    "Filter hosts</label><input id=\"fleet-filter\" type=\"search\" "
		    "data-input=\"fleet-filter\" maxlength=\"127\" "
		    "placeholder=\"Name or address\"");
		h_attr(h, "value", app.fleet_filter);
		h_raw(h, "><button class=\"ghost small\" data-act=\"fleet-filter-clear\" "
		    "type=\"button\">Clear</button>");
		h_fmt(h, "<span class=\"dim\" role=\"status\">%d of %d hosts</span></div>",
		    matches, hosts);
	}
	h_fmt(h, "<div class=\"dashboard-grid%s%s\">",
	    positioned ? " positioned" : "", editing && positioned ? " editing" : "");
	if ((flags & DW_SUMMARY) != 0) {
		widget_open(h, DW_SUMMARY);
		h_raw(h, "<div class=\"tiles\">");
		snprintf(buf, sizeof(buf), "%d/%d", up, hosts);
		tile(h, buf, "hosts answering", up == hosts ? "ok" : "warn");
		snprintf(buf, sizeof(buf), "%d", down);
		tile(h, buf, "hosts unreachable", down > 0 ? "warn" : "");
		snprintf(buf, sizeof(buf), "%d", behind);
		tile(h, buf, "Agent updates available", behind > 0 ? "warn" : "");
		snprintf(buf, sizeof(buf), "%d/%d", running, jails);
		tile(h, buf, "jails running", "ok");
		snprintf(buf, sizeof(buf), "%d", app.nops);
		tile(h, buf, "tasks this session", "");
		h_raw(h, "</div></div></div>");
	}
	if (hosts == 0 && !editing) {
		h_raw(h, "</div><p>No network hosts on the dashboard.</p>"
		    "<button class=\"primary\" data-act=\"enrol\">Enrol a host</button> "
		    "<button class=\"ghost\" data-act=\"select-devices\">Open Devices"
		    "</button>");
		return;
	}
	if ((flags & DW_QUALITY) != 0) {
		widget_open(h, DW_QUALITY);
		widget_quality(h);
		h_raw(h, "</div></div>");
	}
	if ((flags & DW_ROUTING) != 0) {
		widget_open(h, DW_ROUTING);
		widget_routing(h);
		h_raw(h, "</div></div>");
	}
	if ((flags & (DW_HOSTS | DW_TOPOLOGY)) == 0) {
		h_raw(h, "</div>");
		return;
	}
	if (matches == 0 && !editing) {
		h_raw(h, "</div><p>No hosts match the filter.</p>");
		return;
	}
	if ((flags & DW_HOSTS) != 0) {
		widget_open(h, DW_HOSTS);
		h_raw(h, "<div class=\"hosts\">");
		for (i = 0; i < app.nservers; i++) {
			const char *version;
			char	key[32];
			bool	shut;

			if (!shown[i])
				continue;
			s = &app.servers[i];
			/* A host not sampled: a line, until it is unfolded. */
			snprintf(key, sizeof(key), "card:%s", s->id);
			shut = s->sampling_off && box_shut_def(key, true);
			h_fmt(h, "<article class=\"hostcard %s%s\" data-act=\""
			    "select-server\"", s->failed ? "down" : s->list != NULL ?
			    "up" : "unknown", shut ? " folded" : "");
			h_attr(h, "data-arg", s->id);
			h_raw(h, "><header><i class=\"led\" aria-hidden=\"true\"></i><h3>"
			    "<button class=\"fleet-host-link\" data-act=\"select-server\"");
			h_attr(h, "data-arg", s->id);
			h_raw(h, ">");
			h_txt(h, s->name);
			h_raw(h, "</button></h3><span class=\"dim\">");
			h_txt(h, s->list != NULL && jstr(s->list, "host.release") !=
			    NULL ? jstr(s->list, "host.release") : s->uri);
			h_raw(h, "</span>");
			if (s->sampling_off) {
				h_fmt(h, "<span class=\"chip\" title=\"Its agent "
				    "samples nothing\">not sampled</span><button "
				    "class=\"ghost small fold\" data-act=\"fold\" "
				    "data-arg=\"open:%s\" title=\"%s\" aria-expanded="
				    "\"%s\">%s</button>", key, shut ? "Show its usage" :
				    "Fold it to a line", shut ? "false" : "true",
				    shut ? "▸" : "▾");
			}
			h_raw(h, "</header>");
			if (shut) {
				h_raw(h, "</article>");
				continue;
			}
			h_fmt(h, "<p class=\"fleet-host-facts dim\"><span>%s</span>",
			    s->failed ? "Unreachable" : s->list != NULL ? "Answering" :
			    "Awaiting first response");
			if ((version = jstr(s->list, "host.version")) != NULL) {
				h_raw(h, "<span>Agent ");
				h_txt(h, version);
				h_raw(h, "</span>");
			}
			if (s->fetched > 0) {
				fmt_age(buf, sizeof(buf), s->fetched);
				h_raw(h, "<span>Last response ");
				h_txt(h, buf);
				h_raw(h, "</span>");
			}
			h_raw(h, "</p>");
			if (s->failed) {
				h_raw(h, "<p class=\"err\">");
				h_txt(h, s->error);
				h_raw(h, "</p>");
			} else if (s->nhist > 0) {
				bar(h, "CPU", s->hist[0][s->nhist - 1]);
				bar(h, "RAM", s->hist[1][s->nhist - 1]);
				bar(h, "ZFS", s->hist[2][s->nhist - 1]);
			} else if (s->loading && arc_now() - s->loading_since > 15000)
				/* Its agent took the connection and says nothing. */
				h_fmt(h, "<p class=\"warn\" title=\"Asked, and no "
				    "answer yet: the connection is up and the agent "
				    "says nothing, or a proxy holds it\">no answer for "
				    "%.0f s</p>", (arc_now() - s->loading_since) / 1000);
			else
				h_raw(h, "<p class=\"dim\">waiting for the host…</p>");
			if (s->list != NULL) {
				int r = 0, a = 0;
				const ucl_object_t *j;
				ucl_object_iter_t it = NULL;

				while ((j = ucl_object_iterate(jget(s->list, "jails"),
				    &it, true)) != NULL) {
					a++;
					if (jstr(j, "state") != NULL &&
					    strcmp(jstr(j, "state"), "running") == 0)
						r++;
				}
				h_fmt(h, "<footer><b>%d</b>/%d jails running</footer>", r,
				    a);
			}
			h_raw(h, "</article>");
		}
		h_raw(h, "</div></div></div>");
	}
	if ((flags & DW_TOPOLOGY) == 0) {
		h_raw(h, "</div>");
		return;
	}
	widget_open(h, DW_TOPOLOGY);
	h_raw(h, "<h4>Topology</h4>");
	{
		int	w, wmax;

		for (wmax = T_NODE_W, i = 0; i < app.nservers; i++)
			if (shown[i] &&
			    (w = jails_width(&app.servers[i], true)) > wmax)
				wmax = w;
		h_fmt(h, "<div class=\"graph-scroll\"><div class=\"topo\" "
		    "style=\"width:%dpx;height:%dpx\">", T_PAD * 2 + 2 *
		    (T_NODE_W + T_GAP_X) + wmax, T_PAD * 2 + (rows > 0 ? rows :
		    1) * (T_NODE_H + T_GAP_Y));
	}
	h_fmt(h, "<div class=\"tnode root\" style=\"left:%dpx;top:%dpx\" "
	    "data-act=\"select-fleet\">console</div>", T_PAD, T_PAD);
	row = 0;
	for (i = 0; i < app.nservers; i++)
		if (shown[i])
			row += topology(h, &app.servers[i], 1, row, T_PAD +
			    T_NODE_H / 2, true);
	h_raw(h, "</div></div></div></div></div>");
}

/* A host's summary: usage, what it holds, and its jails as a graph. */
void
view_summary(struct html *h, struct server *s)
{
	const ucl_object_t	*sv, *st, *p;
	ucl_object_iter_t	 it;
	char			 buf[64];
	int			 run, all, sen, srun, njobs;

	view_gauges(h, s);
	run = all = 0;
	it = NULL;
	while (s->list != NULL && (p = ucl_object_iterate(jget(s->list,
	    "jails"), &it, true)) != NULL) {
		all++;
		if (jstr(p, "state") != NULL && strcmp(jstr(p, "state"),
		    "running") == 0)
			run++;
	}
	h_raw(h, "<div class=\"tiles\">");
	snprintf(buf, sizeof(buf), "%d/%d", run, all);
	tile(h, buf, "jails running", "ok");
	if (s->services != NULL) {
		sen = srun = 0;
		it = NULL;
		while ((sv = ucl_object_iterate(jget(s->services, "services"),
		    &it, true)) != NULL) {
			if (jbool(sv, "enabled"))
				sen++;
			if (jbool(sv, "running"))
				srun++;
		}
		snprintf(buf, sizeof(buf), "%d/%d", srun, sen);
		tile(h, buf, "enabled services running", srun == sen ? "ok" :
		    "warn");
	} else
		tile(h, "–", "services: open the tab", "");
	if (app.pkg.data != NULL && strcmp(app.pkg.sid, s->id) == 0 &&
	    app.pkg.jail[0] == '\0') {
		snprintf(buf, sizeof(buf), "%u", ucl_array_size(jget(
		    app.pkg.data, "packages")));
		tile(h, buf, "packages to upgrade", buf[0] == '0' ? "ok" :
		    "warn");
	} else
		tile(h, "–", "packages: open the tab", "");
	njobs = s->jobs != NULL ? (int)ucl_array_size(jget(s->jobs, "jobs")) :
	    0;
	snprintf(buf, sizeof(buf), "%d", njobs);
	tile(h, s->jobs != NULL ? buf : "–", "jobs on record", "");
	st = s->stats != NULL ? jget(s->stats, "stats") : NULL;
	if (st != NULL) {
		snprintf(buf, sizeof(buf), "%.2f", jnum(st, "load1", 0));
		tile(h, buf, "load, 1 min", "");
	}
	h_raw(h, "</div>");
	/* The pools, one line each. */
	if (st != NULL && ucl_array_size(jget(st, "pools")) > 0) {
		h_raw(h, "<h4>ZFS pools</h4><div class=\"pools\">");
		it = NULL;
		while ((p = ucl_object_iterate(jget(st, "pools"), &it,
		    true)) != NULL) {
			double size = jnum(p, "size", 0);

			snprintf(buf, sizeof(buf), "%s  %.0f/%.0f GiB  %s",
			    jstr(p, "name") != NULL ? jstr(p, "name") : "?",
			    jnum(p, "alloc", 0) / 1073741824, size / 1073741824,
			    jstr(p, "health") != NULL ? jstr(p, "health") : "");
			bar(h, buf, size > 0 ? (float)(100 * jnum(p, "alloc",
			    0) / size) : 0);
		}
		h_raw(h, "</div>");
	}
	h_raw(h, "<h4>Jails</h4>");
	h_fmt(h, "<div class=\"graph-scroll\"><div class=\"topo\" "
	    "style=\"width:%dpx;height:%dpx\">", T_PAD * 2 + T_NODE_W +
	    T_GAP_X + jails_width(s, false), T_PAD * 2 + jail_rows(s, false) *
	    (T_NODE_H + T_GAP_Y));
	topology(h, s, 0, 0, -1, false);
	h_raw(h, "</div></div>");
}

/* The host's own record of jobs, whoever queued them. */
void
view_jobs(struct html *h, struct server *s)
{
	static const struct tcol jcols[] = {
		{ "#", "id", true }, { "State", "state", false },
		{ "Job", "title", false }, { "By", "peer", false },
		{ "Queued", "created", true }, { "Took", NULL, false },
		{ "", NULL, false },
	};
	const ucl_object_t	*j, *arr, **rows;
	const char		*st;
	char			 buf[48], id[24];
	unsigned int		 n, i, queued;

	h_raw(h, "<div class=\"toolbar\"><input class=\"filter\" id=\"filter\" "
	    "data-input=\"filter\" placeholder=\"Filter rows\" autocomplete=\""
	    "off\" spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_raw(h, "><span class=\"tally\">What this host "
	    "was asked to change, by the console or with arcanactl -q; it "
	    "keeps the last 64 and forgets them when the agent restarts."
	    "</span></div>");
	if (s->jobs == NULL) {
		h_raw(h, "<div class=\"empty\"><div class=\"loader\"></div></div>");
		return;
	}
	/* Jobs of pkg in jails run in lanes of their own: how many. */
	if (jget(s->jobs, "lanes") != NULL)
		h_fmt(h, "<form data-form=\"jobs-lanes\" class=\"toolbar inline\">"
		    "<label title=\"Jobs of pkg in jails run beside each other, "
		    "so that one jail's stalled download holds up no other; "
		    "every other kind of job waits for them all\">pkg in jails at "
		    "once <input type=\"number\" name=\"lanes\" id=\"jobs-lanes\" "
		    "min=\"1\" max=\"32\" value=\"%lld\" style=\"width:4em\">"
		    "</label><button type=\"submit\" class=\"ghost small\">Set"
		    "</button></form>", (long long)jint(s->jobs, "lanes", 0));
	/*
	 * What the agent is at now that is not a job: a request somebody
	 * waits for.  It holds up the jobs, and a stop, as a job does.
	 */
	if (jstr(s->jobs, "activity") != NULL || jbool(s->jobs, "stopping")) {
		h_raw(h, "<div class=\"notice warn now\">");
		if (jstr(s->jobs, "activity") != NULL) {
			h_raw(h, "<b>Under way now:</b> ");
			h_txt(h, jstr(s->jobs, "activity"));
			fmt_age(buf, sizeof(buf), (double)jint(s->jobs, "since",
			    0) * 1000);
			h_raw(h, " <span class=\"dim\">· since ");
			h_txt(h, buf);
			h_raw(h, " · not a job: it ends when its program does, "
			    "and jobs wait for it</span>");
		}
		if (jbool(s->jobs, "stopping"))
			h_raw(h, "<br><b>The agent was told to stop</b> and "
			    "does when this has ended; it takes nothing new.");
		h_raw(h, "</div>");
	}
	arr = jget(s->jobs, "jobs");
	if ((n = ucl_array_size(arr)) == 0) {
		h_raw(h, "<div class=\"empty\"><p>No jobs yet.</p></div>");
		return;
	}
	/* Those not yet started can all be taken back at once. */
	queued = 0;
	for (i = 0; i < n; i++) {
		j = ucl_array_find_index(arr, i);
		if (jstr(j, "state") != NULL && strcmp(jstr(j, "state"),
		    "queued") == 0)
			queued++;
	}
	if (queued > 0)
		h_fmt(h, "<div class=\"actions\"><button type=\"button\" "
		    "class=\"ghost small\" data-act=\"jobs-clear\" title=\"Take "
		    "every job that has not started out of the host's queue\">"
		    "Clear the queue (%u queued)</button></div>", queued);
	h_raw(h, "<table class=\"net jobs\">");
	tbl_head(h, "jobs", jcols, 7, 0);
	h_raw(h, "<tbody>");
	rows = tbl_rows("jobs", arr, jcols, 7, app.filter);
	for (n = 0; rows[n] != NULL; n++)
		;
	/* Newest first, unless an order was asked for. */
	for (i = n; i > 0; i--) {
		j = rows[tbl_sorted("jobs") ? n - i : i - 1];
		st = jstr(j, "state") != NULL ? jstr(j, "state") : "unknown";
		if (strcmp(st, "done") == 0 && !jbool(j, "ok"))
			st = "failed";
		snprintf(id, sizeof(id), "%lld", (long long)jint(j, "id", 0));
		h_fmt(h, "<tr class=\"job j-%s\" data-act=\"open-job\"",
		    h_word(st, "unknown"));
		h_attr(h, "data-arg", id);
		h_attr(h, "data-value", jstr(j, "title"));
		h_raw(h, "><td>");
		h_txt(h, id);
		h_raw(h, "</td><td class=\"st\">");
		h_txt(h, st);
		/* Inspecting a job from another client leaves its timer armed. */
		if (strcmp(st, "unconfirmed") == 0 && jint(j, "confirm_by", 0) >
		    0) {
			long long left = jint(j, "confirm_by", 0) - (long long)(
			    arc_now() / 1000);

			snprintf(buf, sizeof(buf), "%lld s to confirm in "
			    "activity", left > 0 ? left : 0);
			h_raw(h, "<small>");
			h_txt(h, buf);
			h_raw(h, "</small>");
		}
		/* Running: how far its trace is. */
		if (strcmp(st, "running") == 0)
			job_progress(h, jint(j, "steps_done", 0), jint(j,
			    "steps_total", 0));
		h_raw(h, "</td><td>");
		h_txt(h, jstr(j, "title"));
		if (jstr(j, "error") != NULL) {
			h_raw(h, " <span class=\"err\">");
			h_txt(h, jstr(j, "error"));
			h_raw(h, "</span>");
		}
		h_raw(h, "</td><td>");
		h_txt(h, jstr(j, "peer"));
		h_raw(h, "</td><td>");
		fmt_age(buf, sizeof(buf), (double)jint(j, "created", 0) * 1000);
		h_txt(h, buf);
		h_raw(h, "</td><td>");
		if (jget(j, "finished") != NULL && ucl_object_type(jget(j,
		    "finished")) == UCL_INT && ucl_object_type(jget(j,
		    "started")) == UCL_INT) {
			snprintf(buf, sizeof(buf), "%lld s", (long long)(jint(j,
			    "finished", 0) - jint(j, "started", 0)));
			h_txt(h, buf);
		}
		h_raw(h, "</td><td class=\"acts\">");
		/* Taken back while it can be: queued, or a safe change
		 * waiting to be confirmed; pkg at work in a jail is stopped. */
		if (strcmp(st, "queued") == 0 || strcmp(st, "unconfirmed") == 0 ||
		    strcmp(st, "running") == 0) {
			h_raw(h, "<button type=\"button\" class=\"icon\" "
			    "data-act=\"job-cancel\"");
			h_attr(h, "data-arg", id);
			h_attr(h, "data-value", jstr(j, "title"));
			h_fmt(h, " title=\"%s\">\xc3\x97</button>", strcmp(st,
			    "queued") == 0 ? "Take it out of the queue" :
			    strcmp(st, "unconfirmed") == 0 ? "Undo it now, "
			    "instead of waiting for its time to run out" :
			    "Stop it, where the agent can: pkg at work in a "
			    "jail; another change is left to finish");
		}
		h_raw(h, "</td></tr>");
	}
	free(rows);
	h_raw(h, "</tbody></table>");
}

/*
 * The hosts as a table: each its name and address, its state, its
 * agent's version and the release of FreeBSD it runs, its jails, and
 * how busy it is now; sorted and filtered like every table, a row
 * opening the host.  Updating the agents is here: each host's in its
 * row, all that are behind at once at the top.
 */
void
view_devices(struct html *h)
{
	static const struct tcol	cols[] = {
		{ "Host", "name", false }, { "Address", "uri", false },
		{ "State", "state", false }, { "Agent", "version", false },
		{ "FreeBSD", "release", false }, { "Jails running", "running",
		true }, { "Jails", "jails", true }, { "CPU %", "cpu", true },
		{ "Memory %", "mem", true }, { "ZFS %", "zfs", true },
		{ "Organization", "tenant", false }, { "", NULL, false },
	};
	struct server		*s;
	ucl_object_t		*arr, *o;
	const ucl_object_t	**rows, *r;
	const char		*tenant;
	int			 i, k, behind = 0;

	arr = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < app.nservers; i++) {
		s = &app.servers[i];
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(s->id), "id", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->name), "name",
		    0, false);
		tenant = s->local ? NULL : jstr(host_entry(s->id), "tenant");
		ucl_object_insert_key(o, ucl_object_fromstring(tenant != NULL ?
		    tenant : "Platform"), "tenant", 0, false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->uri), "uri", 0,
		    false);
		ucl_object_insert_key(o, ucl_object_fromstring(s->failed ? "down" :
		    s->list != NULL ? "up" : "unknown"), "state", 0, false);
		if (agent_outdated(s)) {
			ucl_object_insert_key(o, ucl_object_frombool(true),
			    "behind", 0, false);
			behind++;
		}
		if (agent_can_downgrade(s))
			ucl_object_insert_key(o, ucl_object_frombool(true),
			    "downgrade", 0, false);
		if (s->list != NULL && jstr(s->list, "host.version") != NULL)
			ucl_object_insert_key(o, ucl_object_fromstring(jstr(
			    s->list, "host.version")), "version", 0, false);
		if (s->list != NULL && jstr(s->list, "host.release") != NULL)
			ucl_object_insert_key(o, ucl_object_fromstring(jstr(
			    s->list, "host.release")), "release", 0, false);
		if (s->list != NULL) {
			ucl_object_insert_key(o, ucl_object_fromint(count_state(s,
			    "running")), "running", 0, false);
			ucl_object_insert_key(o, ucl_object_fromint(count_state(s,
			    NULL)), "jails", 0, false);
		}
		if (s->nhist > 0) {
			ucl_object_insert_key(o, ucl_object_fromint((int64_t)
			    s->hist[0][s->nhist - 1]), "cpu", 0, false);
			ucl_object_insert_key(o, ucl_object_fromint((int64_t)
			    s->hist[1][s->nhist - 1]), "mem", 0, false);
			ucl_object_insert_key(o, ucl_object_fromint((int64_t)
			    s->hist[2][s->nhist - 1]), "zfs", 0, false);
		}
		ucl_array_append(arr, o);
	}
	h_raw(h, "<section class=\"hostbar\"><div class=\"host-id\"><h1>Devices"
	    "</h1><div class=\"facts\">");
	h_fmt(h, "<span>%d host%s</span>", app.nservers, app.nservers == 1 ?
	    "" : "s");
	if (app.agent_version[0] != '\0') {
		h_raw(h, "<span>the console sends arcana-agent ");
		h_txt(h, app.agent_version);
		h_raw(h, "</span>");
	}
	h_raw(h, "</div></div><div class=\"pane-actions\">");
	/* Updating the agents: every host behind at once, or each one in
	 * its row. */
	if (behind > 0)
		h_fmt(h, "<button class=\"small primary\" data-act=\""
		    "agent-update\" title=\"Send the console's arcana-agent to "
		    "the hosts that run another version\">Update %d agent%s"
		    "</button>", behind, behind == 1 ? "" : "s");
	h_raw(h, "<button class=\"ghost small\" data-act=\"enrol\">Enrol a "
	    "host</button><button class=\"ghost small\" data-act=\""
	    "add-server\">Add a server</button></div></section>");
	/* The hosts, or the templates they may be made from. */
	h_fmt(h, "<nav class=\"tabs\"><button class=\"tab%s\" data-act=\""
	    "dev-tab\" data-arg=\"0\">Hosts</button><button class=\"tab%s\" "
	    "data-act=\"dev-tab\" data-arg=\"1\" title=\"A host's setup kept "
	    "by name, for other hosts to be made the same\">Templates</button>"
	    "</nav>", app.devtab == 0 ? " on" : "", app.devtab == 1 ? " on" :
	    "");
	if (app.devtab == 1) {
		view_templates(h);
		ucl_object_unref(arr);
		return;
	}
	h_raw(h, "<div class=\"toolbar\"><input class=\"filter\" id=\"filter\" "
	    "data-input=\"filter\" placeholder=\"Filter hosts\" "
	    "autocomplete=\"off\" spellcheck=\"false\"");
	h_attr(h, "value", app.filter);
	h_raw(h, "></div><table class=\"net devices\">");
	tbl_head(h, "devices", cols, nitems(cols), 0);
	h_raw(h, "<tbody>");
	rows = tbl_rows("devices", arr, cols, nitems(cols), app.filter);
	for (k = 0; (r = rows[k]) != NULL; k++) {
		h_raw(h, "<tr class=\"pick\" data-act=\"select-server\"");
		h_attr(h, "data-arg", jstr(r, "id"));
		h_raw(h, "><td><b>");
		h_txt(h, jstr(r, "name"));
		h_raw(h, "</b></td><td class=\"mono addr\"");
		h_attr(h, "title", jstr(r, "uri"));
		h_raw(h, ">");
		h_txt(h, jstr(r, "uri"));
		h_fmt(h, "</td><td><span class=\"chip st-%s\">%s</span></td><td",
		    h_word(jstr(r, "state"), "unknown"), jstr(r, "state"));
		if (jbool(r, "behind"))
			h_raw(h, " class=\"warn\" title=\"Not the arcana-agent "
			    "this console sends: another build, or another "
			    "version\"");
		h_raw(h, ">");
		h_txt(h, jstr(r, "version") != NULL ? jstr(r, "version") : "—");
		if (jbool(r, "behind")) {
			h_raw(h, " <button class=\"small primary\" data-act=\""
			    "agent-update\" title=\"Send this host the "
			    "console's arcana-agent\"");
			h_attr(h, "data-arg", jstr(r, "id"));
			h_raw(h, ">Update binary</button>");
		} else if (jbool(r, "downgrade")) {
			h_raw(h, " <button class=\"small ghost\" data-act=\""
			    "agent-downgrade\"");
			h_attr(h, "data-arg", jstr(r, "id"));
			h_raw(h, ">Downgrade</button>");
		}
		h_raw(h, "</td><td>");
		h_txt(h, jstr(r, "release") != NULL ? jstr(r, "release") : "—");
		if (jget(r, "jails") != NULL)
			h_fmt(h, "</td><td>%lld</td><td>%lld</td>", (long long)jint(r,
			    "running", 0), (long long)jint(r, "jails", 0));
		else
			h_raw(h, "</td><td>—</td><td>—</td>");
		if (jget(r, "cpu") != NULL)
			h_fmt(h, "<td>%lld</td><td>%lld</td><td>%lld</td>",
			    (long long)jint(r, "cpu", 0), (long long)jint(r, "mem",
			    0), (long long)jint(r, "zfs", 0));
		else
			h_raw(h, "<td>—</td><td>—</td><td>—</td>");
		h_raw(h, "<td>");
		h_txt(h, jstr(r, "tenant"));
		h_raw(h, "</td><td class=\"acts\">");
		if (app.agent_source[0] != '\0' && strcmp(jstr(r, "state"),
		    "up") == 0) {
			h_raw(h, "<button class=\"ghost small\" data-act=\""
			    "agent-reinstall\" title=\"Build or reinstall the "
			    "Agent from the configured repository\"");
			h_attr(h, "data-arg", jstr(r, "id"));
			h_raw(h, ">Reinstall Agent</button>");
		}
		h_raw(h, "<button class=\"icon del\" "
		    "data-act=\"delete-server\" title=\"Remove it from the "
		    "console\"");
		h_attr(h, "data-arg", jstr(r, "id"));
		h_raw(h, ">×</button></td></tr>");
	}
	if (k == 0)
		h_fmt(h, "<tr><td colspan=\"%zu\" class=\"dim\">No host matches."
		    "</td></tr>", nitems(cols));
	free(rows);
	h_raw(h, "</tbody></table>");
	ucl_object_unref(arr);
}
