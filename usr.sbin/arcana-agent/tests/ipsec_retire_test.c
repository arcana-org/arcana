/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <atf-c.h>

#include "../luxuria/ipsec_route.c"

static const struct clone_receipt retire_proof = {
	.scope = "0123456789abcdef0123456789abcdef",
	.tag = "arcana-9876543210abcdef9876543210abcdef",
	.index = 19,
	.reqid = 77,
	.mtu = 1440,
	.fib = 2,
	.tunnelfib = 1,
	.jid = 7,
	.daemon = { .pid = 42, .start = { .tv_sec = 50, .tv_usec = 1 } },
	.ends = {
		.af = AF_INET,
		.local = "192.0.2.1",
		.remote = "192.0.2.2",
	},
	.unloaded = true,
};

static void
retire_fixture(struct ipsec_route_change *route, struct daemon_change *dc)
{

	*dc = (struct daemon_change){
		.daemon = retire_proof.daemon,
		.scope = retire_proof.scope,
	};
	*route = (struct ipsec_route_change){
		.control = dc,
		.old = {
			.ends = retire_proof.ends,
			.description = retire_proof.tag,
			.index = retire_proof.index,
			.mtu = retire_proof.mtu,
			.fib = retire_proof.fib,
			.tunnelfib = retire_proof.tunnelfib,
			.reqid = 77,
		},
	};
}

ATF_TC_WITHOUT_HEAD(retire_requires_unload_proof);
ATF_TC_BODY(retire_requires_unload_proof, tc)
{
	struct ipsec_route_change	route;
	struct daemon_change		dc;
	struct clone_receipt		candidate;

	retire_fixture(&route, &dc);
	ATF_REQUIRE(retire_match(&retire_proof, &route, retire_proof.jid));

	candidate = (struct clone_receipt){ 0 };
	ATF_CHECK(!retire_match(&candidate, &route, retire_proof.jid));
	candidate = retire_proof;
	candidate.unloaded = false;
	ATF_CHECK(!retire_match(&candidate, &route, retire_proof.jid));

	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid + 1));
	dc.scope = "0123456789abcdef0123456789abcdee";
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	dc.scope = retire_proof.scope;

	dc.daemon.pid++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	dc.daemon = retire_proof.daemon;
	dc.daemon.start.tv_usec++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
}

ATF_TC_WITHOUT_HEAD(retire_requires_unchanged_idle_clone);
ATF_TC_BODY(retire_requires_unchanged_idle_clone, tc)
{
	struct ipsec_route_change	route;
	struct daemon_change		dc;
	struct link_state		original;

	retire_fixture(&route, &dc);
	ATF_REQUIRE(retire_match(&retire_proof, &route, retire_proof.jid));
	original = route.old;

	route.old.description = NULL;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old.description = "arcana-9876543210abcdef9876543210abcdee";
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));

	route.old = original;
	route.old.index++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	route.old.reqid++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	route.old.mtu--;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	route.old.fib++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	route.old.tunnelfib++;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));

	route.old = original;
	route.old.ends.af = AF_UNSPEC;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	strlcpy(route.old.ends.local, "192.0.2.3", sizeof(route.old.ends.local));
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	strlcpy(route.old.ends.remote, "192.0.2.3", sizeof(route.old.ends.remote));
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));

	route.old = original;
	route.old.up = true;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
	route.old = original;
	route.old.addressed = true;
	ATF_CHECK(!retire_match(&retire_proof, &route, retire_proof.jid));
}

ATF_TC_WITHOUT_HEAD(clone_requires_complete_receipt);
ATF_TC_BODY(clone_requires_complete_receipt, tc)
{
	struct ipsec_route_change	route;
	struct daemon_change		dc;
	struct link_state		proof, observed;

	retire_fixture(&route, &dc);
	proof = observed = route.old;
	ATF_REQUIRE(clone_link_matches(&proof, &observed));

	proof.index = 0;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	proof = route.old;
	observed.index++;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	observed = route.old;
	observed.description = NULL;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	observed.description = "replacement";
	ATF_CHECK(!clone_link_matches(&proof, &observed));

	observed = route.old;
	observed.fib++;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	observed = route.old;
	observed.tunnelfib++;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	observed = route.old;
	observed.mtu++;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
	observed = route.old;
	observed.reqid++;
	ATF_CHECK(!clone_link_matches(&proof, &observed));
}

ATF_TC_WITHOUT_HEAD(replay_requires_current_load_receipt);
ATF_TC_BODY(replay_requires_current_load_receipt, tc)
{
	struct ipsec_route_change	route;
	struct daemon_change		dc;
	struct work			w = { .jid = retire_proof.jid };

	retire_fixture(&route, &dc);
	ATF_CHECK(!claimed(&w, &route));
	receipt.daemon = retire_proof.daemon;
	receipt.index = retire_proof.index;
	receipt.mtu = retire_proof.mtu;
	receipt.fib = retire_proof.fib;
	receipt.tunnelfib = retire_proof.tunnelfib;
	receipt.jid = retire_proof.jid;
	strlcpy(receipt.scope, retire_proof.scope, sizeof(receipt.scope));
	strlcpy(receipt.description, retire_proof.tag, sizeof(receipt.description));
	ATF_REQUIRE(claimed(&w, &route));
	dc.daemon.start.tv_usec++;
	ATF_CHECK(!claimed(&w, &route));
	dc.daemon = retire_proof.daemon;
	w.jid++;
	ATF_CHECK(!claimed(&w, &route));
	w.jid = retire_proof.jid;
	route.old.description = "replacement";
	ATF_CHECK(!claimed(&w, &route));
	route.old.description = retire_proof.tag;
	route.old.tunnelfib++;
	ATF_CHECK(!claimed(&w, &route));
	route.old.tunnelfib = retire_proof.tunnelfib;
	dc.scope = "0123456789abcdef0123456789abcdee";
	ATF_CHECK(!claimed(&w, &route));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, clone_requires_complete_receipt);
	ATF_TP_ADD_TC(tp, retire_requires_unload_proof);
	ATF_TP_ADD_TC(tp, retire_requires_unchanged_idle_clone);
	ATF_TP_ADD_TC(tp, replay_requires_current_load_receipt);
	return (atf_no_error());
}
