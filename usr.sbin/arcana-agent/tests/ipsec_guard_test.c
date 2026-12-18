/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <net/pfkeyv2.h>
#include <netinet/in.h>
#include <netipsec/ipsec.h>

#include <arpa/inet.h>
#include <atf-c.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_guard.h"

#define	REQID	101
#define	IFINDEX	7
#define	LOCAL	"192.0.2.1"
#define	REMOTE	"192.0.2.2"

static struct pfkey_sa sas[4];
static size_t nsas;
static struct pfkey_sp sps[6];
static size_t nsps;
static bool drift, incomplete, moved, move_on_dump;
static int fib_count = 2;

struct opts opts = { .helper_bin = "/fake-helper" };

void
logmsg(int level __unused, const char *fmt, ...)
{

	ATF_REQUIRE_MSG(false, "unexpected log: %s", fmt);
}

void
live_rele(struct live *live)
{

	ATF_REQUIRE(live == NULL);
}

int
jail_named(struct work *w __unused, const char *name, struct jinfo *ji)
{

	ATF_REQUIRE_STREQ("guard-test", name);
	*ji = (struct jinfo){ .jid = 7, .vnet = true,
	    .path = moved ? "/another-root" : "/guard-test" };
	return (0);
}

int
helper_sysctl_int(int jid, const char *name, int *count)
{

	ATF_REQUIRE_EQ(7, jid);
	ATF_REQUIRE_STREQ("net.fibs", name);
	*count = fib_count;
	return (0);
}

void
exec_set_limit(int seconds)
{

	ATF_REQUIRE_EQ(JAIL_READ_SEC, seconds);
}

char **
helper_argv(struct work *w, const char *verb, size_t n,
    const char *const words[])
{
	char **argv;

	ATF_REQUIRE_EQ(4, n);
	argv = wcalloc(w, 9, sizeof(*argv));
	argv[0] = __DECONST(char *, opts.helper_bin);
	argv[1] = __DECONST(char *, "--scope-helper");
	argv[2] = wfmt(w, "%d", w->jid);
	argv[3] = __DECONST(char *, verb);
	for (size_t i = 0; i < n; i++)
		argv[4 + i] = __DECONST(char *, words[i]);
	return (argv);
}

int
run_read_private(struct work *w, char *const argv[], struct execres *res)
{
	const char *route =
	    "{\"destination\":\"default\",\"gateway\":\"2001:db8::2\","
	    "\"flags\":\"UG\",\"nhop\":4,\"interface-name\":\"em0\","
	    "\"metric\":%d,\"weight\":1,\"fib\":1,\"prefixlen\":0,"
	    "\"expire-time\":\"%d\"}\n";

	ATF_REQUIRE_STREQ("7", argv[2]);
	ATF_REQUIRE_STREQ("routes", argv[3]);
	ATF_REQUIRE_STREQ("0", argv[4]);
	ATF_REQUIRE_STREQ("-", argv[6]);
	ATF_REQUIRE_STREQ("-", argv[7]);
	ATF_REQUIRE(argv[8] == NULL);
	*res = (struct execres){ 0 };
	if (strcmp(argv[5], "0") == 0)
		res->out = "#family 6\n#total 0\n";
	else {
		ATF_REQUIRE_STREQ("1", argv[5]);
		res->out = wfmt(w, "#family 6\n%s%s",
		    wfmt(w, route, drift ? 2 : 1, drift ? 55 : 60),
		    incomplete ? "#total 2\n" : "#total 1\n");
	}
	res->outlen = strlen(res->out);
	return (0);
}

int
pfkey_open(struct work *w __unused, const char **errp __unused)
{
	int fd;

	ATF_REQUIRE_EQ(7, w->jid);
	ATF_REQUIRE((fd = open("/dev/null", O_RDONLY | O_CLOEXEC)) >= 0);
	return (fd);
}

int
pfkey_dump(struct work *w __unused, int fd __unused,
    void (*visit)(const struct pfkey_sa *, void *), void *arg, const char **errp __unused)
{

	for (size_t i = 0; i < nsas; i++)
		visit(&sas[i], arg);
	if (move_on_dump)
		moved = true;
	return (0);
}

int
pfkey_spddump(struct work *w __unused, int fd __unused,
    void (*visit)(const struct pfkey_sp *, void *), void *arg, const char **errp __unused)
{

	for (size_t i = 0; i < nsps; i++)
		visit(&sps[i], arg);
	return (0);
}

static void
setup(struct work *w)
{

	work_init(w);
	w->jail = "guard-test";
	w->jid = 7;
	w->jroot = "/guard-test";
}

static struct sockaddr_storage
addr(const char *value)
{
	struct sockaddr_storage ss = { 0 };
	struct sockaddr_in *sin = (struct sockaddr_in *)&ss;
	struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

	if (strchr(value, ':') != NULL) {
		sin6->sin6_len = sizeof(*sin6);
		sin6->sin6_family = AF_INET6;
		ATF_REQUIRE_EQ(1, inet_pton(AF_INET6, value, &sin6->sin6_addr));
	} else {
		sin->sin_len = sizeof(*sin);
		sin->sin_family = AF_INET;
		ATF_REQUIRE_EQ(1, inet_pton(AF_INET, value, &sin->sin_addr));
	}
	return (ss);
}

static void
pair(void)
{

	sas[0] = (struct pfkey_sa){ .src = addr(REMOTE), .dst = addr(LOCAL),
	    .spi = 0x12345678, .reqid = REQID, .mode = IPSEC_MODE_TUNNEL,
	    .state = SADB_SASTATE_MATURE, .ealg = SADB_EALG_3DESCBC,
	    .natt = true, .sport = 5678, .dport = 4500 };
	sas[1] = sas[0];
	sas[1].src = addr(LOCAL);
	sas[1].dst = addr(REMOTE);
	sas[1].spi = 0x87654321;
	sas[1].sport = 4500;
	sas[1].dport = 5678;
	nsas = 2;
}

ATF_TC(activation);
ATF_TC_HEAD(activation, tc)
{

	atf_tc_set_md_var(tc, "descr",
	    "Only an observed ESP pair may appear at the requested reqid");
}
ATF_TC_BODY(activation, tc)
{
	struct ipsec_guard *before, *after, *again;
	struct work w;

	setup(&w);
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, NULL, NULL, &before) == NULL);
	pair();
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &after) == NULL);
	ATF_CHECK(ipsec_guard_same(before, after));
	ATF_CHECK(ipsec_guard_spis(after, 0x12345678, 0x87654321));
	ATF_CHECK(!ipsec_guard_spis(after, 0x87654321, 0x12345678));
	sas[0].bytes++;
	sas[0].seq++;
	sas[1].soft.time++;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &again) == NULL);
	ATF_CHECK(ipsec_guard_same(after, again));
	sas[1].spi++;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &again) == NULL);
	ATF_CHECK(!ipsec_guard_same(after, again));
	work_free(&w);
}

ATF_TC(wrong_sa);
ATF_TC_HEAD(wrong_sa, tc)
{

	atf_tc_set_md_var(tc, "descr",
	    "Partial, dying, duplicated and wrong-address ESP pairs are refused");
}
ATF_TC_BODY(wrong_sa, tc)
{
	struct ipsec_guard *guard;
	struct work w;

	setup(&w);
	pair();
	sas[0].src = addr("192.0.2.3");
	ATF_CHECK(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &guard) != NULL);
	pair();
	sas[1].state = SADB_SASTATE_DYING;
	ATF_CHECK(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &guard) != NULL);
	pair();
	sas[1].spi = sas[0].spi;
	ATF_CHECK(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &guard) != NULL);
	pair();
	sas[1].sport++;
	ATF_CHECK(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &guard) != NULL);
	pair();
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &guard) != NULL);
	nsas = 1;
	ATF_CHECK(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &guard) != NULL);
	work_free(&w);
}

ATF_TC(other_state);
ATF_TC_HEAD(other_state, tc)
{

	atf_tc_set_md_var(tc, "descr",
	    "A secondary FIB, interface SPD, and unrelated ESP remain stable");
}
ATF_TC_BODY(other_state, tc)
{
	struct ipsec_guard *before, *after;
	struct work w;

	setup(&w);
	pair();
	sas[0].reqid = sas[1].reqid = REQID + 1;
	sps[0] = (struct pfkey_sp){ .id = 8, .priority = 4,
	    .scope = IPSEC_POLICYSCOPE_IFNET, .dir = IPSEC_DIR_INBOUND,
	    .type = IPSEC_POLICY_IPSEC, .src = addr("0.0.0.0"),
	    .dst = addr("0.0.0.0"), .tsrc = addr(REMOTE), .tdst = addr(LOCAL),
	    .proto = IPSEC_ULPROTO_ANY, .rproto = IPPROTO_ESP,
	    .mode = IPSEC_MODE_TUNNEL, .level = IPSEC_LEVEL_UNIQUE,
	    .reqid = REQID, .nreq = 1 };
	nsps = 1;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, NULL, NULL, &before) == NULL);
	drift = true;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, NULL, NULL, &after) == NULL);
	ATF_CHECK(!ipsec_guard_same(before, after));
	drift = false;
	sps[0].priority++;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, NULL, NULL, &after) == NULL);
	ATF_CHECK(!ipsec_guard_same(before, after));
	sps[0].priority--;
	sas[0].spi++;
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, NULL, NULL, &after) == NULL);
	ATF_CHECK(!ipsec_guard_same(before, after));
	sps[0].scope = IPSEC_POLICYSCOPE_GLOBAL;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &after) != NULL);
	sps[0].reqid++;
	sps[0].nreq++;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &after) != NULL);
	work_free(&w);
}

ATF_TC(scope_and_dump);
ATF_TC_HEAD(scope_and_dump, tc)
{

	atf_tc_set_md_var(tc, "descr",
	    "A changed VNET and an incomplete route dump fail closed");
}
ATF_TC_BODY(scope_and_dump, tc)
{
	struct ipsec_guard *guard;
	struct work w;

	setup(&w);
	incomplete = true;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &guard) != NULL);
	incomplete = false;
	move_on_dump = true;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &guard) != NULL);
	move_on_dump = false;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &guard) != NULL);
	moved = false;
	fib_count = 0;
	ATF_CHECK(ipsec_guard_read(&w, REQID, NULL, NULL, &guard) != NULL);
	work_free(&w);
}

static void
ifnet_policies(void)
{
	const char	*wildcard;
	unsigned	 i;
	bool		 inbound;

	for (i = 0; i < 4; i++) {
		wildcard = i < 2 ? "0.0.0.0" : "::";
		inbound = (i % 2 == 0);
		sps[i] = (struct pfkey_sp){
		    .src = addr(wildcard), .dst = addr(wildcard),
		    .tsrc = addr(inbound ? REMOTE : LOCAL),
		    .tdst = addr(inbound ? LOCAL : REMOTE),
		    .id = 10 * (i + 1), .priority = IFINDEX,
		    .type = IPSEC_POLICY_IPSEC, .reqid = REQID,
		    .proto = IPSEC_ULPROTO_ANY, .scope = IPSEC_POLICYSCOPE_IFNET,
		    .dir = inbound ? IPSEC_DIR_INBOUND : IPSEC_DIR_OUTBOUND,
		    .rproto = IPPROTO_ESP, .mode = IPSEC_MODE_TUNNEL,
		    .level = IPSEC_LEVEL_UNIQUE, .nreq = 1,
		};
	}
	nsps = 4;
}

static struct ipsec_guard *
idle_snapshot(struct work *w)
{
	struct ipsec_guard	*g;

	ATF_REQUIRE(ipsec_guard_read(w, REQID, NULL, NULL, &g) == NULL);
	return (g);
}

ATF_TC_WITHOUT_HEAD(idle_ifnet_policies);
ATF_TC_BODY(idle_ifnet_policies, tc)
{
	struct ipsec_guard	*g;
	struct work		 w;

	setup(&w);
	ATF_CHECK(ipsec_guard_idle(idle_snapshot(&w), IFINDEX, false));
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));

	ifnet_policies();
	g = idle_snapshot(&w);
	ATF_CHECK(ipsec_guard_idle(g, IFINDEX, true));
	ATF_CHECK(!ipsec_guard_idle(g, IFINDEX, false));
	ATF_CHECK(!ipsec_guard_idle(g, IFINDEX + 1, true));
	ATF_CHECK(!ipsec_guard_idle(g, 0, true));

	pair();
	ATF_REQUIRE(ipsec_guard_read(&w, REQID, LOCAL, REMOTE, &g) == NULL);
	ATF_CHECK(!ipsec_guard_idle(g, IFINDEX, true));
	work_free(&w);
}

ATF_TC_WITHOUT_HEAD(idle_policy_refusals);
ATF_TC_BODY(idle_policy_refusals, tc)
{
	struct work	w;

	setup(&w);
	ifnet_policies();
	nsps--;
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));
	ifnet_policies();
	sps[3].dir = IPSEC_DIR_INBOUND;
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));
	ifnet_policies();
	sps[3].src = addr("2001:db8::1");
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));
	ifnet_policies();
	sps[3].tdst = addr("192.0.2.3");
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));

	ifnet_policies();
	sps[4] = sps[0];
	sps[4].id = 25;
	sps[4].priority++;
	nsps++;
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));
	sps[4].priority--;
	sps[4].reqid++;
	ATF_CHECK(!ipsec_guard_idle(idle_snapshot(&w), IFINDEX, true));
	work_free(&w);
}

ATF_TC_WITHOUT_HEAD(retired_preserves_unrelated);
ATF_TC_BODY(retired_preserves_unrelated, tc)
{
	struct ipsec_guard	*before, *after;
	struct pfkey_sp		 unrelated, selected;
	struct work		 w;

	setup(&w);
	ifnet_policies();
	selected = sps[0];
	unrelated = selected;
	unrelated.id = 25;
	unrelated.scope = IPSEC_POLICYSCOPE_GLOBAL;
	unrelated.reqid++;
	sps[nsps++] = unrelated;
	pair();
	sas[0].reqid = sas[1].reqid = REQID + 1;
	before = idle_snapshot(&w);

	nsps = 1;
	sps[0] = unrelated;
	after = idle_snapshot(&w);
	ATF_CHECK(ipsec_guard_retired(before, after, IFINDEX, true));
	ATF_CHECK(ipsec_guard_retired(after, after, IFINDEX, false));
	ATF_CHECK(!ipsec_guard_retired(before, after, IFINDEX, false));
	ATF_CHECK(!ipsec_guard_retired(before, before, IFINDEX, true));

	sps[0].id++;
	ATF_CHECK(!ipsec_guard_retired(before, idle_snapshot(&w), IFINDEX, true));
	sps[0] = unrelated;
	sps[nsps++] = selected;
	ATF_CHECK(!ipsec_guard_retired(before, idle_snapshot(&w), IFINDEX, true));
	nsps = 1;
	nsas--;
	ATF_CHECK(!ipsec_guard_retired(before, idle_snapshot(&w), IFINDEX, true));
	nsas++;
	drift = true;
	ATF_CHECK(!ipsec_guard_retired(before, idle_snapshot(&w), IFINDEX, true));
	work_free(&w);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, activation);
	ATF_TP_ADD_TC(tp, wrong_sa);
	ATF_TP_ADD_TC(tp, other_state);
	ATF_TP_ADD_TC(tp, scope_and_dump);
	ATF_TP_ADD_TC(tp, idle_ifnet_policies);
	ATF_TP_ADD_TC(tp, idle_policy_refusals);
	ATF_TP_ADD_TC(tp, retired_preserves_unrelated);
	return (atf_no_error());
}
