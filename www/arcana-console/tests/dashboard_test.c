/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <atf-c.h>

#include "../../arcana-ui/src/fleet.c"

struct app app;
static const char *target, *size;
static char *layout, layout_key[192];
static bool storage_blocked;

void
arc_store_set(const char *key, const char *value)
{
	if (strstr(key, "arc_dashboard_layout:") == key) {
		if (storage_blocked)
			return;
		strlcpy(layout_key, key, sizeof(layout_key));
		free(layout);
		layout = strdup(value);
		return;
	}
	ATF_REQUIRE(strstr(key, "arc_dashboard_size:") == key);
	size = value;
}

char *
arc_store_get(const char *key)
{
	const char *v;

	v = strcmp(key, "arc_dashboard_widgets:fixture") == 0 ? "24" :
	    strcmp(key, layout_key) == 0 ? layout :
	    strstr(key, "arc_dashboard_ospf:") == key ? target :
	    strstr(key, "arc_dashboard_size:") == key ? size : NULL;
	return (strdup(v != NULL ? v : ""));
}

ATF_TC(neighbors);
ATF_TC_HEAD(neighbors, tc)
{
	atf_tc_set_md_var(tc, "descr", "Only compare OSPF readiness to an explicit target");
}
ATF_TC_BODY(neighbors, tc)
{
	struct html h = { 0 };
	struct dashboard_host *host;

	app.nservers = 1;
	host = dashboard_host(&app.servers[0]);
	host->data[DASH_ROUTING] = json_parse("{\"ospf\":[{\"state\":\"Full\"},"
	    "{\"state\":\"2-Way\"},{\"state\":\"Init\"}]}");
	widget_routing(&h);
	ATF_REQUIRE(strstr(h.s, ">2</b><span>OSPF ready</span>") != NULL);
	ATF_REQUIRE(strstr(h.s, "OSPF ready / expected") == NULL);
	free(h_take(&h));
	target = "0";
	widget_routing(&h);
	ATF_REQUIRE(strstr(h.s, ">2 / 0</b><span>OSPF ready / expected") != NULL);
	free(h_take(&h));
	ucl_object_unref(host->data[DASH_ROUTING]);
}

ATF_TC(quality);
ATF_TC_HEAD(quality, tc)
{
	atf_tc_set_md_var(tc, "descr", "A recent read may have only the interval in progress");
}
ATF_TC_BODY(quality, tc)
{
	struct html h = { 0 };
	struct dashboard_host *host;

	app.nservers = 1;
	host = dashboard_host(&app.servers[0]);
	host->data[DASH_QUALITY] = json_parse("{\"monitors\":["
	    "{\"id\":\"slow\",\"samples\":[],\"now\":{\"sent\":2,\"recv\":1,"
	    "\"delay\":21,\"ipdv\":3,\"loss\":0.5}},"
	    "{\"id\":\"fast\",\"samples\":[[1,42,1,0],[2,43,1,0]]}]}");
	widget_quality(&h);
	ATF_REQUIRE(strstr(h.s, "21.0 ms") != NULL);
	ATF_REQUIRE(strstr(h.s, "50.0%") != NULL);
	ATF_REQUIRE(strstr(h.s, "43.0 ms") != NULL);
	ATF_REQUIRE(strstr(h.s, "42.0 ms") == NULL);
	free(h_take(&h));
	ucl_object_unref(host->data[DASH_QUALITY]);
}

ATF_TC(sizes);
ATF_TC_HEAD(sizes, tc)
{
	atf_tc_set_md_var(tc, "descr", "Bounded widget sizes and safe fallback for invalid saved settings");
}
ATF_TC_BODY(sizes, tc)
{
	struct html h = { 0 };

	size = "third";
	widget_open(&h, DW_SUMMARY);
	ATF_REQUIRE(strstr(h.s, "width-third") != NULL);
	free(h_take(&h));
	size = "invalid";
	widget_open(&h, DW_QUALITY);
	ATF_REQUIRE(strstr(h.s, "width-half") != NULL);
	ATF_REQUIRE(strstr(h.s, "invalid") == NULL);
	free(h_take(&h));
	widget_settings(&h, DW_ALL);
	ATF_REQUIRE(strstr(h.s, "Configure widgets") == NULL);
	free(h_take(&h));
}

static void
edit(const char *json)
{
	ucl_object_t *f = json_parse(json);

	ATF_REQUIRE(f != NULL);
	layout_form(f, widget_flags());
	ucl_object_unref(f);
}

ATF_TC(grid);
ATF_TC_HEAD(grid, tc)
{
	atf_tc_set_md_var(tc, "descr", "Move, resize, cancel and restore panels per fleet");
}
ATF_TC_BODY(grid, tc)
{
	struct html h = { 0 };

	strlcpy(app.user, "fixture", sizeof(app.user));
	ATF_REQUIRE_EQ(widget_flags(), DW_QUALITY | DW_ROUTING);
	edit("{\"op\":\"edit\",\"quality\":5,\"routing\":8}");
	edit("{\"op\":\"resize\",\"id\":\"quality\",\"dx\":-7,\"dy\":2}");
	edit("{\"op\":\"move\",\"id\":\"quality\",\"dx\":19,\"dy\":0}");
	ATF_REQUIRE_EQ(panel[3].x, 19);
	ATF_REQUIRE_EQ(panel[3].w, 5);
	ATF_REQUIRE_EQ(panel[3].h, 7);
	ATF_REQUIRE_EQ(panel[4].y, 0);
	ATF_REQUIRE_EQ(panel[4].x, 7);
	widget_open(&h, DW_QUALITY);
	ATF_REQUIRE(strstr(h.s, "data-panel=\"move\"") != NULL);
	ATF_REQUIRE(strstr(h.s, "data-panel=\"resize\"") != NULL);
	free(h_take(&h));
	ATF_REQUIRE(layout == NULL);
	storage_blocked = true;
	edit("{\"op\":\"save\"}");
	ATF_REQUIRE(editing);
	widget_settings(&h, DW_QUALITY | DW_ROUTING);
	ATF_REQUIRE(strstr(h.s, "Could not save") != NULL);
	free(h_take(&h));
	storage_blocked = false;
	edit("{\"op\":\"save\"}");
	ATF_REQUIRE(!editing);
	ATF_REQUIRE(layout != NULL);
	edit("{\"op\":\"edit\"}");
	edit("{\"op\":\"move\",\"id\":\"quality\",\"dx\":-200,\"dy\":0}");
	ATF_REQUIRE_EQ(panel[3].x, 0);
	edit("{\"op\":\"compact\"}");
	ATF_REQUIRE_EQ(panel[4].y, 0);
	edit("{\"op\":\"resize\",\"id\":\"routing\",\"dx\":-20,\"dy\":-20}");
	ATF_REQUIRE_EQ(panel[4].w, 3);
	ATF_REQUIRE_EQ(panel[4].h, 3);
	edit("{\"op\":\"cancel\"}");
	ATF_REQUIRE_EQ(panel[3].x, 19);
	strlcpy(app.tenant, "other", sizeof(app.tenant));
	layout_load();
	ATF_REQUIRE_EQ(panel[3].w, 0);
	app.tenant[0] = '\0';
	layout_load();
	ATF_REQUIRE_EQ(panel[3].w, 5);
	edit("{\"op\":\"edit\"}");
	edit("{\"op\":\"reset\"}");
	edit("{\"op\":\"save\"}");
	ATF_REQUIRE_EQ(panel[3].w, 0);
	free(layout);
	layout = strdup("{\"quality\":{\"x\":1,\"y\":0,\"w\":24,\"h\":-3}}");
	layout_load();
	ATF_REQUIRE_EQ(panel[3].w, 0);
}

ATF_TC(reflow);
ATF_TC_HEAD(reflow, tc)
{
	atf_tc_set_md_var(tc, "descr", "Preview a drag from its starting layout and close gaps on removal");
}
ATF_TC_BODY(reflow, tc)
{
	struct html h = { 0 };

	strlcpy(app.user, "fixture", sizeof(app.user));
	edit("{\"op\":\"edit\",\"quality\":5,\"routing\":8}");
	edit("{\"op\":\"move\",\"id\":\"quality\",\"dx\":12,\"preview\":true}");
	ATF_REQUIRE_EQ(panel[3].x, 12);
	ATF_REQUIRE_EQ(panel[4].x, 0);
	ATF_REQUIRE_EQ(panel[4].y, 0);
	edit("{\"op\":\"move\",\"id\":\"quality\",\"dx\":4,\"preview\":true}");
	ATF_REQUIRE_EQ(panel[3].x, 4);
	ATF_REQUIRE_EQ(panel[4].y, 5);
	edit("{\"op\":\"abort\"}");
	ATF_REQUIRE_EQ(panel[3].x, 0);
	ATF_REQUIRE_EQ(panel[4].x, 12);
	ATF_REQUIRE_EQ(panel[4].y, 0);
	edit("{\"op\":\"size\",\"id\":\"routing\",\"width\":\"24\",\"height\":\"11\"}");
	ATF_REQUIRE_EQ(panel[4].w, 24);
	ATF_REQUIRE_EQ(panel[4].h, 11);
	ATF_REQUIRE_EQ(panel[4].x, 0);
	ATF_REQUIRE_EQ(panel[3].y, 11);
	widget_open(&h, DW_ROUTING);
	ATF_REQUIRE(strstr(h.s, "Settings for Routing neighbors") != NULL);
	ATF_REQUIRE(strstr(h.s, "<form") == NULL);
	free(h_take(&h));
	edit("{\"op\":\"options\",\"id\":\"routing\"}");
	widget_settings(&h, widget_flags());
	ATF_REQUIRE(strstr(h.s, "Routing neighbors settings") != NULL);
	ATF_REQUIRE(strstr(h.s, "Link quality") == NULL);
	ATF_REQUIRE(strstr(h.s, "data-layout=\"add\"") == NULL);
	ATF_REQUIRE(strstr(h.s, "Remove widget") != NULL);
	free(h_take(&h));
	edit("{\"op\":\"remove\",\"id\":\"routing\"}");
	ATF_REQUIRE_EQ(panel[3].y, 0);
	ATF_REQUIRE_EQ(widget_flags(), DW_QUALITY);
	edit("{\"op\":\"picker\"}");
	widget_settings(&h, widget_flags());
	ATF_REQUIRE(strstr(h.s, "Add widget") != NULL);
	ATF_REQUIRE(strstr(h.s, "Routing neighbors") != NULL);
	ATF_REQUIRE(strstr(h.s, "Link quality") == NULL);
	free(h_take(&h));
	edit("{\"op\":\"add\",\"id\":\"summary\"}");
	ATF_REQUIRE_EQ(widget_flags(), DW_SUMMARY | DW_QUALITY);
	ATF_REQUIRE(layout == NULL);
	edit("{\"op\":\"cancel\"}");
	ATF_REQUIRE_EQ(widget_flags(), DW_QUALITY | DW_ROUTING);
	edit("{\"op\":\"edit\"}");
	edit("{\"op\":\"remove\",\"id\":\"routing\"}");
	edit("{\"op\":\"add\",\"id\":\"hosts\"}");
	edit("{\"op\":\"save\"}");
	widgets_loaded = false;
	ATF_REQUIRE_EQ(widget_flags(), DW_HOSTS | DW_QUALITY);
	edit("{\"op\":\"edit\"}");
	edit("{\"op\":\"remove\",\"id\":\"hosts\"}");
	edit("{\"op\":\"remove\",\"id\":\"quality\"}");
	ATF_REQUIRE_EQ(widget_flags(), 0);
	edit("{\"op\":\"add\",\"id\":\"routing\"}");
	ATF_REQUIRE_EQ(widget_flags(), DW_ROUTING);
	ATF_REQUIRE_EQ(panel[4].y, 0);
}

ATF_TC(options);
ATF_TC_HEAD(options, tc)
{
	atf_tc_set_md_var(tc, "descr", "Only the selected widget owns a settings form");
}
ATF_TC_BODY(options, tc)
{
	struct html h = { 0 };
	char command[96], title[96];
	const char *form;

	edit("{\"op\":\"edit\"}");
	edit("{\"op\":\"add\",\"id\":\"quality\"}");
	edit("{\"op\":\"add\",\"id\":\"routing\"}");
	ATF_REQUIRE_EQ(widget_flags(), DW_ALL);
	for (size_t i = 0; i < nitems(widgets); i++) {
		snprintf(command, sizeof(command),
		    "{\"op\":\"options\",\"id\":\"%s\"}", widgets[i].name);
		edit(command);
		widget_settings(&h, widget_flags());
		snprintf(title, sizeof(title), "%s settings", widgets[i].label);
		ATF_REQUIRE(strstr(h.s, title) != NULL);
		for (size_t k = 0; k < nitems(widgets); k++) {
			if (i != k)
				ATF_REQUIRE(strstr(h.s, widgets[k].label) == NULL);
			widget_open(&h, widgets[k].bit);
		}
		form = strstr(h.s, "<form");
		ATF_REQUIRE(form != NULL);
		ATF_REQUIRE(strstr(form + 1, "<form") == NULL);
		free(h_take(&h));
		edit("{\"op\":\"close\"}");
		widget_settings(&h, widget_flags());
		ATF_REQUIRE(strstr(h.s, "<form") == NULL);
		free(h_take(&h));
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, neighbors);
	ATF_TP_ADD_TC(tp, quality);
	ATF_TP_ADD_TC(tp, sizes);
	ATF_TP_ADD_TC(tp, grid);
	ATF_TP_ADD_TC(tp, reflow);
	ATF_TP_ADD_TC(tp, options);
	return (atf_no_error());
}
