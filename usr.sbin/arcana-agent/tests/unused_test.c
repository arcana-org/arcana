/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Run the production route checks on in-memory FreeBSD netlink replies.
 * Keep SNL's parsers and sequence numbers, but never open a socket.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

#include <netlink/netlink_snl.h>

#include <atf-c.h>
#include <poll.h>

static bool	test_init(struct snl_state *, int);
static bool	test_send(struct snl_state *, struct nlmsghdr *);
static int	test_poll(struct pollfd *, nfds_t, int);
static ssize_t	test_recv(int, struct msghdr *, int);
static int	test_fibs(const char *, void *, size_t *, const void *, size_t);

#define	snl_init		test_init
#define	snl_send_message	test_send
#define	poll			test_poll
#define	recvmsg			test_recv
#define	sysctlbyname		test_fibs
#include "../invidia/nlroute.c"
#undef	sysctlbyname
#undef	recvmsg
#undef	poll
#undef	snl_send_message
#undef	snl_init

/* A default route with its explicit table and one inline path or two hops. */
struct test_route {
	struct nlmsghdr	hdr;
	struct rtmsg	rtm;
	struct nlattr	table;
	uint32_t	fib;
	struct nlattr	path;
	union {
		uint32_t	oif;
		struct rtnexthop nh[2];
	} via;
};

static void
test_row(struct test_route *r, int af, uint32_t fib, bool multi)
{
	size_t len;

	memset(r, 0, sizeof(*r));
	len = multi ? sizeof(r->via.nh) : sizeof(r->via.oif);
	r->hdr.nlmsg_len = offsetof(struct test_route, via) + len;
	r->hdr.nlmsg_type = RTM_NEWROUTE;
	r->hdr.nlmsg_flags = NLM_F_MULTI;
	r->rtm.rtm_family = af;
	r->rtm.rtm_type = RTN_UNICAST;
	r->table.nla_type = NL_RTA_TABLE;
	r->table.nla_len = sizeof(r->table) + sizeof(r->fib);
	r->fib = fib;
	r->path.nla_len = sizeof(r->path) + len;
	if (multi) {
		r->path.nla_type = NL_RTA_MULTIPATH;
		r->via.nh[0].rtnh_len = sizeof(struct rtnexthop);
		r->via.nh[0].rtnh_ifindex = 9;
		r->via.nh[1].rtnh_len = sizeof(struct rtnexthop);
		r->via.nh[1].rtnh_ifindex = 17;
	} else {
		r->path.nla_type = NL_RTA_OIF;
		r->via.oif = 9;
	}
}

ATF_TC(route_oif);
ATF_TC_HEAD(route_oif, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An unused interface must be absent from every resolved route path");
}
ATF_TC_BODY(route_oif, tc)
{
	struct snl_state ss;
	struct test_route r;

	ATF_REQUIRE(test_init(&ss, NETLINK_ROUTE));
	test_row(&r, AF_INET, 1, false);
	ATF_CHECK_EQ(0, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	ATF_CHECK_EQ(EBUSY, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 9));
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 0, 17));
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET6, 1, 17));
	r.rtm.rtm_table = 2;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	r.rtm.rtm_table = 0;
	r.rtm.rtm_dst_len = 24;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	r.rtm.rtm_dst_len = 0;
	r.rtm.rtm_flags = RTNH_F_UNRESOLVED;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	r.rtm.rtm_flags = 0;
	r.path.nla_type = NL_RTA_NH_ID;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	r.path.nla_type = NL_RTA_OIF;
	r.via.oif = 0;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));
	r.via.oif = 9;
	r.hdr.nlmsg_len--;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET, 1, 17));

	test_row(&r, AF_INET6, 0, true);
	ATF_CHECK_EQ(0, rt_check_oif(&ss, &r.hdr, AF_INET6, 0, 25));
	ATF_CHECK_EQ(EBUSY, rt_check_oif(&ss, &r.hdr, AF_INET6, 0, 17));
	r.via.nh[1].rtnh_ifindex = 0;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET6, 0, 25));
	r.via.nh[1].rtnh_ifindex = 17;
	r.via.nh[1].rtnh_flags = RTNH_F_UNRESOLVED;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET6, 0, 25));
	r.via.nh[1].rtnh_flags = 0;
	r.via.nh[1].rtnh_len++;
	ATF_CHECK_EQ(EPROTO, rt_check_oif(&ss, &r.hdr, AF_INET6, 0, 25));
	snl_free(&ss);
}

/* Feed the last dump (IPv6 in FIB 1) a different reply in each run. */
enum test_mode {
	COMPLETE, MEMBER_BUSY, TRUNCATED, INTERRUPTED, WRONG_SEQ, NO_DONE,
	BAD_DONE, FIB_CHANGED
};
static struct {
	enum test_mode	 mode;
	unsigned int	 reads, requests;
	bool		 pending;
	struct test_route row;
} fixture;

uint64_t
now_us(void)
{
	return (1);
}

static int
test_fibs(const char *name, void *out, size_t *len, const void *in, size_t n)
{
	int count;

	ATF_REQUIRE_STREQ("net.fibs", name);
	ATF_REQUIRE(in == NULL && n == 0 && *len == sizeof(count));
	fixture.reads++;
	count = fixture.mode == FIB_CHANGED && fixture.reads == 2 ? 3 : 2;
	memcpy(out, &count, sizeof(count));
	return (0);
}

static bool
test_init(struct snl_state *ss, int family)
{
	ATF_REQUIRE_EQ(NETLINK_ROUTE, family);
	/* init_done stays false: snl_free releases memory only. */
	*ss = (struct snl_state){ .fd = -1, .bufsize = 1024 };
	ss->buf = calloc(1, ss->bufsize);
	ss->lb = lb_init(SCRATCH_BUFFER_SIZE);
	ATF_REQUIRE(ss->buf != NULL && ss->lb != NULL);
	return (true);
}

static bool
test_send(struct snl_state *ss, struct nlmsghdr *hdr)
{
	const struct rtmsg *rtm;
	const struct nlattr *table;
	uint32_t fib;
	int af;

	ATF_REQUIRE(!fixture.pending && fixture.requests < 4);
	ATF_REQUIRE_EQ(RTM_GETROUTE, hdr->nlmsg_type);
	ATF_REQUIRE_EQ(NLM_F_DUMP | NLM_F_REQUEST, hdr->nlmsg_flags);
	ATF_REQUIRE_EQ(NLMSG_LENGTH(sizeof(*rtm) + sizeof(*table) +
	    sizeof(fib)), hdr->nlmsg_len);
	rtm = NLMSG_DATA(hdr);
	table = (const struct nlattr *)(const void *)(rtm + 1);
	ATF_REQUIRE_EQ(NL_RTA_TABLE, table->nla_type);
	ATF_REQUIRE_EQ(sizeof(*table) + sizeof(fib), table->nla_len);
	memcpy(&fib, table + 1, sizeof(fib));
	af = fixture.requests % 2 == 0 ? AF_INET : AF_INET6;
	ATF_REQUIRE_EQ(af, rtm->rtm_family);
	ATF_REQUIRE_EQ(fixture.requests / 2, fib);
	fixture.requests++;
	ATF_REQUIRE_EQ(fixture.requests, hdr->nlmsg_seq);
	ATF_REQUIRE_EQ(ss->seq, hdr->nlmsg_seq);
	test_row(&fixture.row, af, fib, fixture.requests == 4 &&
	    fixture.mode == MEMBER_BUSY);
	fixture.row.hdr.nlmsg_seq = hdr->nlmsg_seq;
	fixture.pending = true;
	return (true);
}

static int
test_poll(struct pollfd *pfd, nfds_t n, int timeout)
{
	ATF_REQUIRE(n == 1 && pfd->fd == -1 && timeout > 0);
	pfd->revents = fixture.pending ? POLLIN : 0;
	return (fixture.pending ? 1 : 0);
}

static ssize_t
test_recv(int fd, struct msghdr *msg, int flags)
{
	struct {
		struct nlmsghdr hdr;
		int status;
	} done = { .hdr = { .nlmsg_type = NLMSG_DONE,
	    .nlmsg_flags = NLM_F_MULTI } };
	struct sockaddr_nl peer = { .nl_len = sizeof(peer),
	    .nl_family = AF_NETLINK };
	struct test_route *r = &fixture.row;
	size_t len;
	char *buf;

	ATF_REQUIRE(fd == -1 && flags == MSG_DONTWAIT && fixture.pending);
	ATF_REQUIRE(msg->msg_namelen == sizeof(peer) && msg->msg_iovlen == 1);
	memcpy(msg->msg_name, &peer, sizeof(peer));
	fixture.pending = false;
	len = r->hdr.nlmsg_len;
	ATF_REQUIRE(msg->msg_iov->iov_len >= len + sizeof(done));
	buf = msg->msg_iov->iov_base;
	memcpy(buf, r, len);
	done.hdr.nlmsg_len = sizeof(done);
	done.hdr.nlmsg_seq = r->hdr.nlmsg_seq;
	if (fixture.requests == 4) {
		switch (fixture.mode) {
		case TRUNCATED:
			msg->msg_flags = MSG_TRUNC;
			break;
		case INTERRUPTED:
			done.hdr.nlmsg_flags |= NLM_F_DUMP_INTR;
			break;
		case WRONG_SEQ:
			done.hdr.nlmsg_seq--;
			break;
		case NO_DONE:
			return (len);
		case BAD_DONE:
			done.status = EIO;
			break;
		default:
			break;
		}
	}
	memcpy(buf + len, &done, sizeof(done));
	return (len + sizeof(done));
}

ATF_TC(route_dumps);
ATF_TC_HEAD(route_dumps, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Require complete, matching replies for both families of every FIB");
}
ATF_TC_BODY(route_dumps, tc)
{
	static const struct {
		enum test_mode mode;
		int error;
	} cases[] = {
		{ COMPLETE, 0 }, { MEMBER_BUSY, EBUSY }, { TRUNCATED, EPROTO },
		{ INTERRUPTED, EPROTO }, { WRONG_SEQ, EPROTO },
		{ NO_DONE, ETIMEDOUT }, { BAD_DONE, EIO }, { FIB_CHANGED, EAGAIN }
	};
	size_t i;

	for (i = 0; i < nitems(cases); i++) {
		memset(&fixture, 0, sizeof(fixture));
		fixture.mode = cases[i].mode;
		ATF_CHECK_EQ(cases[i].error, rt_if_unused(17));
		ATF_CHECK_EQ(4U, fixture.requests);
		ATF_CHECK(!fixture.pending);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, route_oif);
	ATF_TP_ADD_TC(tp, route_dumps);
	return (atf_no_error());
}
