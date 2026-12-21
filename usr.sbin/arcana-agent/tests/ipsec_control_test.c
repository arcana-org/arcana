/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <atf-c.h>

#include "../luxuria/ipsec_control.c"

static const struct arc_job_spec spec = {
	.kind = ARC_JOB_KIND_IPSEC,
	.verb = "route-transit",
	.safe = true,
	.interface = "ipsec1",
	.conn = "demo",
	.child = "demo-wire",
	.has_reqid = true,
	.reqid = 17,
	.tunnel_local = "192.0.2.100",
	.tunnel_remote = "198.51.100.20",
	.local_id = "lab.example",
	.remote_id = "peer.example",
	.local_ts = "0.0.0.0/0,::/0",
	.remote_ts = "0.0.0.0/0,::/0",
};

static const char load_request[] =
	"\000\000\001\106\000\011load-conn"
	"\001\004demo\003\007version\000\001" "2"
	"\003\006unique\000\004keep"
	"\004\013local_addrs\005\000\013" "192.0.2.100\006"
	"\004\014remote_addrs\005\000\015" "198.51.100.20\006"
	"\001\005local\003\004auth\000\006pubkey"
	"\003\002id\000\013lab.example\002"
	"\001\006remote\003\004auth\000\006pubkey"
	"\003\002id\000\014peer.example\002"
	"\001\010children\001\011demo-wire"
	"\003\004mode\000\006tunnel\003\010policies\000\002no"
	"\003\005reqid\000\002" "17"
	"\003\014start_action\000\004none"
	"\004\010local_ts\005\000\011" "0.0.0.0/0\005\000\004::/0\006"
	"\004\011remote_ts\005\000\011" "0.0.0.0/0\005\000\004::/0\006"
	"\002\002\002";
static const char unload_request[] =
	"\000\000\000\031\000\013unload-conn\003\004name\000\004demo";
static const char initiate_request[] =
	"\000\000\000\067\000\010initiate"
	"\003\003ike\000\004demo\003\005child\000\011demo-wire"
	"\003\007timeout\000\005" "10000";
static const char terminate_request[] =
	"\000\000\000\047\000\011terminate"
	"\003\006ike-id\000\002" "42"
	"\003\007timeout\000\005" "10000";

ATF_TC_WITHOUT_HEAD(named_requests);
ATF_TC_BODY(named_requests, tc)
{
	static const struct {
		enum ipsec_control_action	action;
		uint32_t			ike;
		const char			*data;
		size_t				len;
	} cases[] = {
		{ IPSEC_LOAD, 0, load_request, sizeof(load_request) - 1 },
		{ IPSEC_UNLOAD, 0, unload_request, sizeof(unload_request) - 1 },
		{ IPSEC_INITIATE, 0, initiate_request,
		    sizeof(initiate_request) - 1 },
		{ IPSEC_TERMINATE, 42, terminate_request,
		    sizeof(terminate_request) - 1 },
	};
	struct vici_packet	packet;
	struct arc_job_spec	roamer;
	size_t			i;

	for (i = 0; i < nitems(cases); i++) {
		ATF_REQUIRE(vici_request(&packet, &spec, cases[i].action,
		    cases[i].ike));
		ATF_REQUIRE_EQ(cases[i].len, packet.len);
		ATF_CHECK_EQ(0, memcmp(packet.data, cases[i].data, packet.len));
	}
	ATF_CHECK(!vici_request(&packet, &spec, IPSEC_TERMINATE, 0));
	ATF_CHECK(!vici_request(&packet, &spec, IPSEC_TERMINATE,
	    (uint32_t)INT_MAX + 1));
	ATF_CHECK(!vici_request(&packet, &spec, IPSEC_UNLOAD, 42));
	roamer = spec;
	roamer.tunnel_remote = "%any";
	ATF_CHECK(vici_request(&packet, &roamer, IPSEC_LOAD, 0));
	ATF_CHECK(!vici_request(&packet, &roamer, IPSEC_INITIATE, 0));
}

#define	SUCCESS_YES	"\003\007success\000\003yes"
#define	SUCCESS_NO	"\003\007success\000\002no"
#define	TERMINATE_ONE	"\003\007matches\000\001" "1" \
			"\003\012terminated\000\001" "1"
#define	REPLY(s)	(const uint8_t *)s, (sizeof(s) - 1)

ATF_TC_WITHOUT_HEAD(complete_responses);
ATF_TC_BODY(complete_responses, tc)
{

	ATF_CHECK_EQ(IPSEC_CONTROL_OK, vici_response(REPLY("\001" SUCCESS_YES),
	    IPSEC_LOAD));
	ATF_CHECK_EQ(IPSEC_CONTROL_REJECTED, vici_response(REPLY("\001"
	    SUCCESS_NO "\003\006errmsg\000\006opaque"), IPSEC_INITIATE));
	ATF_CHECK_EQ(IPSEC_CONTROL_OK, vici_response(REPLY("\001"
	    TERMINATE_ONE SUCCESS_YES), IPSEC_TERMINATE));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    SUCCESS_YES), IPSEC_TERMINATE));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    SUCCESS_YES "\003\007matches\000\001" "2"
	    "\003\012terminated\000\001" "1"), IPSEC_TERMINATE));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    SUCCESS_YES SUCCESS_NO), IPSEC_LOAD));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    SUCCESS_YES "\003\006errmsg\000\006opaque"), IPSEC_LOAD));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\002"
	    SUCCESS_YES), IPSEC_LOAD));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    SUCCESS_YES "\000"), IPSEC_LOAD));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_response(REPLY("\001"
	    "\003\007success\000\003ye"), IPSEC_LOAD));
}

ATF_TC_WITHOUT_HEAD(response_frame);
ATF_TC_BODY(response_frame, tc)
{
	static const uint8_t ok[] = "\000\000\000\017\001" SUCCESS_YES;
	static const uint8_t huge[] = "\000\377\377\377";
	struct timespec		deadline;
	struct vici_packet	packet;
	uint8_t			request[sizeof(unload_request) - 1];
	int			pair[2];

	ATF_REQUIRE(vici_request(&packet, &spec, IPSEC_UNLOAD, 0));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	ATF_REQUIRE_EQ(sizeof(ok) - 1, write(pair[1], ok, sizeof(ok) - 1));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &deadline));
	deadline.tv_sec++;
	ATF_CHECK_EQ(IPSEC_CONTROL_OK, vici_exchange(pair[0], &packet,
	    IPSEC_UNLOAD, &deadline));
	ATF_REQUIRE_EQ(sizeof(request), recv(pair[1], request, sizeof(request),
	    MSG_DONTWAIT | MSG_WAITALL));
	ATF_CHECK_EQ(0, memcmp(request, unload_request, sizeof(request)));
	close(pair[0]);
	close(pair[1]);

	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	ATF_REQUIRE_EQ(sizeof(huge) - 1, write(pair[1], huge, sizeof(huge) - 1));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_exchange(pair[0], &packet,
	    IPSEC_UNLOAD, &deadline));
	close(pair[0]);
	close(pair[1]);

	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	ATF_REQUIRE_EQ(sizeof(ok) - 2, write(pair[1], ok, sizeof(ok) - 2));
	ATF_REQUIRE_EQ(0, shutdown(pair[1], SHUT_WR));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_exchange(pair[0], &packet,
	    IPSEC_UNLOAD, &deadline));
	close(pair[0]);
	close(pair[1]);
}

/* Even a prefix containing a complete success field is not a reply.
 * Half-close the daemon's end so we can still count the commands sent. */
static void
cut_reply(enum ipsec_control_action action, const uint8_t *body, size_t len,
    enum ipsec_control_result complete)
{
	struct vici_packet packet;
	struct timespec deadline;
	uint8_t frame[128], request[sizeof(packet.data)];
	int pair[2];

	ATF_REQUIRE(len <= sizeof(frame) - 4);
	be32enc(frame, len);
	memcpy(frame + 4, body, len);
	ATF_REQUIRE(vici_request(&packet, &spec, action,
	    action == IPSEC_TERMINATE ? 42 : 0));
	for (size_t n = 0; n <= len + 4; n++) {
		ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
		if (n != 0)
			ATF_REQUIRE_EQ((ssize_t)n, write(pair[1], frame, n));
		ATF_REQUIRE_EQ(0, shutdown(pair[1], SHUT_WR));
		ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &deadline));
		deadline.tv_sec++;
		ATF_CHECK_MSG(vici_exchange(pair[0], &packet, action,
		    &deadline) == (n == len + 4 ? complete : IPSEC_CONTROL_UNKNOWN),
		    "action %d, received %zu of %zu bytes", action, n, len + 4);
		close(pair[0]);
		ATF_REQUIRE_EQ((ssize_t)packet.len, recv(pair[1], request,
		    packet.len, MSG_WAITALL));
		ATF_CHECK_EQ(0, memcmp(packet.data, request, packet.len));
		ATF_CHECK_EQ(0, recv(pair[1], request, 1, MSG_DONTWAIT));
		close(pair[1]);
	}
}

ATF_TC_WITHOUT_HEAD(interrupted_replies);
ATF_TC_BODY(interrupted_replies, tc)
{
	static const enum ipsec_control_action actions[] = {
		IPSEC_LOAD, IPSEC_INITIATE, IPSEC_TERMINATE, IPSEC_UNLOAD
	};

	for (size_t i = 0; i < nitems(actions); i++) {
		if (actions[i] == IPSEC_TERMINATE)
			cut_reply(actions[i], REPLY("\001" SUCCESS_YES
			    TERMINATE_ONE), IPSEC_CONTROL_OK);
		else
			cut_reply(actions[i], REPLY("\001" SUCCESS_YES),
			    IPSEC_CONTROL_OK);
		cut_reply(actions[i], REPLY("\001" SUCCESS_NO
		    "\003\006errmsg\000\006opaque"), IPSEC_CONTROL_REJECTED);
	}
}

ATF_TC(command_deadline);
ATF_TC_HEAD(command_deadline, tc)
{

	atf_tc_set_md_var(tc, "timeout", "3");
}
ATF_TC_BODY(command_deadline, tc)
{
	static const struct timespec wait = { .tv_nsec = 20000000 };
	static const uint8_t partial[] = "\000\000";
	struct timespec		now, deadline;
	struct vici_packet	packet;
	uint8_t			byte;
	int			pair[2];

	ATF_REQUIRE(vici_request(&packet, &spec, IPSEC_UNLOAD, 0));
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
	ATF_CHECK_EQ(IPSEC_CONTROL_UNSENT, vici_exchange(pair[0], &packet,
	    IPSEC_UNLOAD, &now));
	ATF_CHECK_EQ(-1, recv(pair[1], &byte, sizeof(byte), MSG_DONTWAIT));

	ATF_REQUIRE_EQ(sizeof(partial) - 1, write(pair[1], partial,
	    sizeof(partial) - 1));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
	timespecadd(&now, &wait, &deadline);
	ATF_CHECK_EQ(IPSEC_CONTROL_UNKNOWN, vici_exchange(pair[0], &packet,
	    IPSEC_UNLOAD, &deadline));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
	ATF_CHECK(timespeccmp(&now, &deadline, >=));
	close(pair[0]);
	close(pair[1]);
}

static void
inventory_frame(int fd, const char *body, size_t len)
{
	uint8_t header[4];

	be32enc(header, (uint32_t)len);
	ATF_REQUIRE_EQ(sizeof(header), write(fd, header, sizeof(header)));
	ATF_REQUIRE_EQ((ssize_t)len, write(fd, body, len));
}

ATF_TC_WITHOUT_HEAD(inventory_stream);
ATF_TC_BODY(inventory_stream, tc)
{
	static const char event[] = "\007\007list-sa"
	    "\001\004edge\003\010uniqueid\000\002" "12"
	    "\001\011child-sas\001\011routed-29"
	    "\003\004name\000\006routed\003\005reqid\000\002" "77"
	    "\003\006spi-in\000\010" "00123456"
	    "\004\010local-ts\005\000\011" "0.0.0.0/0"
	    "\005\000\004::/0\006\002\002\002";
	static const char commands[] = "\000\000\000\011\003\007list-sa"
	    "\000\000\000\012\000\010list-sas";
	const struct vici_listing *listing;
	const ucl_object_t	*ike, *child, *selectors;
	ucl_object_t		*list;
	struct timespec		 deadline;
	char			 wire[sizeof(commands) - 1];
	int			 pair[2];

	listing = vici_listing("--list-sas");
	ATF_REQUIRE(listing != NULL);
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	inventory_frame(pair[1], "\005", 1);
	inventory_frame(pair[1], event, sizeof(event) - 1);
	inventory_frame(pair[1], "\001", 1);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &deadline));
	deadline.tv_sec++;
	list = vici_list_exchange(pair[0], listing, &deadline);
	ATF_REQUIRE(list != NULL);
	ATF_REQUIRE_EQ(1, ucl_array_size(list));
	ike = ucl_array_find_index(list, 0);
	ATF_REQUIRE(ike != NULL);
	ATF_CHECK_STREQ("edge", ucl_object_tostring(ucl_object_lookup(ike,
	    "name")));
	ATF_CHECK_EQ(12, ucl_object_toint(ucl_object_lookup(ike, "uniqueid")));
	child = ucl_array_find_index(ucl_object_lookup(ike, "children"), 0);
	ATF_REQUIRE(child != NULL);
	ATF_CHECK_STREQ("routed", ucl_object_tostring(ucl_object_lookup(child,
	    "name")));
	ATF_CHECK_EQ(77, ucl_object_toint(ucl_object_lookup(child, "reqid")));
	ATF_CHECK_STREQ("00123456", ucl_object_tostring(ucl_object_lookup(child,
	    "spi-in")));
	selectors = ucl_object_lookup(child, "local-ts");
	ATF_REQUIRE(selectors != NULL);
	ATF_CHECK_EQ(2, ucl_array_size(selectors));
	ATF_CHECK_STREQ("::/0", ucl_object_tostring(ucl_array_find_index(
	    selectors, 1)));
	ucl_object_unref(list);
	ATF_REQUIRE_EQ(sizeof(wire), recv(pair[1], wire, sizeof(wire),
	    MSG_DONTWAIT | MSG_WAITALL));
	ATF_CHECK_EQ(0, memcmp(wire, commands, sizeof(wire)));
	close(pair[0]);
	close(pair[1]);
}

ATF_TC_WITHOUT_HEAD(inventory_refuses_partial);
ATF_TC_BODY(inventory_refuses_partial, tc)
{
	static const char *const cases[] = {
		"\007\007list-sa\001\004edge\002", /* wrong event */
		"\007\011list-conn\001\004edge", /* unclosed section */
		"\007\011list-conn\001\005ed\nge\002", /* newline in key */
		"\007\011list-conn\001\004edge\004\010children\006\002",
		"\007\011list-conn\001\004edge\003\001x\001\001z\002",
		"\007\011list-conn\001\004edge\001\001x\002\001\001x\002\002",
		"\001\003\007success\001\002no", /* nonempty final reply */
	};
	const struct vici_listing *listing;
	struct timespec		 deadline;
	size_t			 i;
	int			 pair[2];

	listing = vici_listing("--list-conns");
	ATF_REQUIRE(listing != NULL);
	for (i = 0; i < nitems(cases); i++) {
		ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
		inventory_frame(pair[1], "\005", 1);
		inventory_frame(pair[1], cases[i], strlen(cases[i]));
		inventory_frame(pair[1], "\001", 1);
		ATF_REQUIRE_EQ(0, shutdown(pair[1], SHUT_WR));
		ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &deadline));
		deadline.tv_sec++;
		ATF_CHECK(vici_list_exchange(pair[0], listing, &deadline) == NULL);
		close(pair[0]);
		close(pair[1]);
	}
	/* A valid row followed by EOF must also be discarded. */
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
	inventory_frame(pair[1], "\005", 1);
	inventory_frame(pair[1], "\007\011list-conn\001\004edge\002", 18);
	ATF_REQUIRE_EQ(0, shutdown(pair[1], SHUT_WR));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &deadline));
	deadline.tv_sec++;
	ATF_CHECK(vici_list_exchange(pair[0], listing, &deadline) == NULL);
	close(pair[0]);
	close(pair[1]);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, named_requests);
	ATF_TP_ADD_TC(tp, complete_responses);
	ATF_TP_ADD_TC(tp, response_frame);
	ATF_TP_ADD_TC(tp, interrupted_replies);
	ATF_TP_ADD_TC(tp, command_deadline);
	ATF_TP_ADD_TC(tp, inventory_stream);
	ATF_TP_ADD_TC(tp, inventory_refuses_partial);
	return (atf_no_error());
}
