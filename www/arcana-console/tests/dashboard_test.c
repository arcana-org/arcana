/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <atf-c.h>

#include "../../arcana-ui/src/fleet.c"

struct app app;
static const char *target, *size;

void
arc_store_set(const char *key, const char *value)
{
	ATF_REQUIRE(strstr(key, "arc_dashboard_size:") == key);
	size = value;
}

char *
arc_store_get(const char *key)
{
	const char *v;

	v = strstr(key, "arc_dashboard_ospf:") == key ? target :
	    strstr(key, "arc_dashboard_size:") == key ? size : NULL;
	return (v != NULL ? strdup(v) : NULL);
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
	ucl_object_t *form;

	form = json_parse("{\"summary-size\":\"third\"}");
	(void)widget_size(0, false, form);
	ucl_object_unref(form);
	widget_settings(&h, DW_ALL);
	ATF_REQUIRE(strstr(h.s, "name=\"quality-size\"") != NULL);
	ATF_REQUIRE(strstr(h.s, "value=\"third\" selected") != NULL);
	free(h_take(&h));
	size = "invalid";
	widget_settings(&h, DW_ALL);
	ATF_REQUIRE(strstr(h.s, "value=\"half\" selected") != NULL);
	ATF_REQUIRE(strstr(h.s, "invalid") == NULL);
	free(h_take(&h));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, neighbors);
	ATF_TP_ADD_TC(tp, quality);
	ATF_TP_ADD_TC(tp, sizes);
	return (atf_no_error());
}
