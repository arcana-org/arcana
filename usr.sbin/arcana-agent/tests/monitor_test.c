/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>

#include <atf-c.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>

#include "agent.h"
#include "stamp.h"
#include "probe_int.h"

const char *const state_names[5] = { "unknown" };
const char *const kind_names[3] = { "auto", "stamp", "icmp" };
struct opts opts;

const char *
addr_port(const struct sockaddr_storage *ss, char *buf, size_t len)
{
	(void)ss;
	(void)buf;
	(void)len;
	atf_tc_fail("an offline monitor has no STAMP endpoint");
}

bool
is_monitor(const struct target *t)
{
	return (strcmp(t->owner, OWN_MONITOR) == 0);
}

double
now_s(void)
{
	return (3601);
}

void *
wadopt(struct work *w, void *ptr)
{
	(void)w;
	return (ptr);
}

static void
check_read(uint64_t after, unsigned int count)
{
	struct json_rsp rsp = { 0 };
	struct ucl_parser *parser;
	const ucl_object_t *mon, *samples;
	ucl_object_t *root;

	ATF_REQUIRE_EQ(do_monitors(NULL, after, &rsp), 0);
	ATF_REQUIRE(rsp.ok);
	parser = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	ATF_REQUIRE(ucl_parser_add_string(parser, rsp.json, 0));
	root = ucl_parser_get_object(parser);
	mon = ucl_array_find_index(ucl_object_lookup(root, "monitors"), 0);
	ATF_REQUIRE_EQ(ucl_object_toint(ucl_object_lookup(mon, "kept")), 3600);
	samples = ucl_object_lookup(mon, "samples");
	ATF_REQUIRE_EQ(ucl_array_size(samples), count);
	if (count > 0)
		ATF_REQUIRE_EQ(ucl_object_toint(ucl_array_find_index(
		    ucl_array_find_index(samples, 0), 0)), (int64_t)after + 1);
	else
		ATF_REQUIRE(strlen(rsp.json) < 4096);
	ucl_object_unref(root);
	ucl_parser_free(parser);
	free((void *)(uintptr_t)rsp.json);
}

ATF_TC(history);
ATF_TC_HEAD(history, tc)
{
	atf_tc_set_md_var(tc, "descr", "Quality filters a full monitor history before encoding");
}
ATF_TC_BODY(history, tc)
{
	struct target t = { .owner = OWN_MONITOR, .id = "test1",
	    .address = "192.0.2.1", .af = AF_INET, .history = 3600 };
	struct sample *s;

	rows_init(&t.samp, sizeof(*s), 64);
	for (int i = 1; i <= 3600; i++) {
		s = rows_push(&t.samp);
		ATF_REQUIRE(s != NULL);
		*s = (struct sample){ .t = i, .delay = 42, .sent = 5, .recv = 5 };
	}
	snap_publish(&t, 1, false);
	check_read(0, 3600);
	check_read(3598, 2);
	check_read(253402300799ULL, 0);
	snap_publish(NULL, 0, false);
	rows_clear(&t.samp);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, history);
	return (atf_no_error());
}
