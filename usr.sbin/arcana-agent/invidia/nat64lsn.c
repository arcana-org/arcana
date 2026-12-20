/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A live NAT64LSN creation owns no rule and no pre-existing instance.
 * Compare the complete, ordered rules and every set's LSN configuration.
 * Never recover ownership from a matching name after a failed command.
 */
#include <sys/param.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip_fw.h>
#include <netinet6/ip_fw_nat64.h>
#include <arpa/inet.h>

#include <openssl/sha.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "agent.h"

#define	LSN_MAX		4096
#define	LSN_LINE	512

struct nat64_plan {
	ipfw_nat64lsn_cfg	 cfg;
	const char		*rules, *before, *key, *row;
};

static struct nat64_guard *guard_start(struct work *, const struct nat64_plan *);
static bool	guard_arm(struct nat64_guard *);

static bool
valid_name(const char *name)
{
	size_t	n;

	n = strspn(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	    "0123456789_.-");
	return (n > 0 && n < 64 && name[n] == '\0' && strcmp(name, "all") != 0);
}

/* Single representation for the proposed instance and kernel replies.
 * Omit the ABI's unused min_port, max_port, max_ports and agg_* fields. */
static int
format_cfg(const ipfw_nat64lsn_cfg *c, char *line, size_t size)
{
	char	v4[INET_ADDRSTRLEN], v6[INET6_ADDRSTRLEN];
	int	n;

	if (memchr(c->name, '\0', sizeof(c->name)) == NULL ||
	    !valid_name(c->name) || c->set > 31 ||
	    inet_ntop(AF_INET, &c->prefix4, v4, sizeof(v4)) == NULL ||
	    inet_ntop(AF_INET6, &c->prefix6, v6, sizeof(v6)) == NULL)
		return (-1);
	n = snprintf(line, size, "set %u nat64lsn %s prefix4 %s/%u "
	    "prefix6 %s/%u states_chunks %u host_del_age %u pg_del_age %u "
	    "tcp_syn_age %u tcp_close_age %u tcp_est_age %u udp_age %u "
	    "icmp_age %u jmaxlen %u flags %u\n", c->set, c->name, v4,
	    c->plen4, v6, c->plen6, c->states_chunks, c->nh_delete_delay,
	    c->pg_delete_delay, c->st_syn_ttl, c->st_close_ttl,
	    c->st_estab_ttl, c->st_udp_ttl, c->st_icmp_ttl, c->jmaxlen,
	    c->flags);
	return (n > 0 && (size_t)n < size ? 0 : -1);
}

static int
cfg_cmp(const void *a, const void *b)
{
	const ipfw_nat64lsn_cfg	*x = a, *y = b;

	return (x->set != y->set ? x->set - y->set : strcmp(x->name, y->name));
}

/*
 * ipfw(8)'s list handler discards errors from nat64lsn_foreach().
 * Read IP_FW3 in the scope helper after jail_attach instead. A short
 * reply, ABI mismatch or oversized inventory cannot mean an empty set.
 */
static int
list_helper(void)
{
	ipfw_obj_lheader	*h;
	ipfw_nat64lsn_cfg	*c;
	char			 line[LSN_LINE];
	socklen_t		 len;
	unsigned int		 i;
	int			 fd, rc;

	fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
	if (fd == -1)
		return (1);
	len = sizeof(*h) + LSN_MAX * sizeof(*c);
	h = calloc(1, len);
	if (h == NULL) {
		close(fd);
		return (1);
	}
	rc = 1;
	h->size = len;
	h->opheader.opcode = IP_FW_NAT64LSN_LIST;
	h->opheader.version = IP_FW3_OPVER;
	if (getsockopt(fd, IPPROTO_IP, IP_FW3, h, &len) != 0 ||
	    len < sizeof(*h) || h->count > LSN_MAX ||
	    h->objsize != sizeof(*c) ||
	    len < sizeof(*h) + h->count * sizeof(*c))
		goto out;
	c = (ipfw_nat64lsn_cfg *)(h + 1);
	for (i = 0; i < h->count; i++)
		if (memchr(c[i].name, '\0', sizeof(c[i].name)) == NULL)
			goto out;
	qsort(c, h->count, sizeof(*c), cfg_cmp);
	for (i = 0; i < h->count; i++) {
		if ((i != 0 && cfg_cmp(c + i - 1, c + i) == 0) ||
		    format_cfg(c + i, line, sizeof(line)) != 0 ||
		    fputs(line, stdout) == EOF)
			goto out;
	}
	if (puts("end") != EOF && fflush(stdout) == 0)
		rc = 0;
out:
	free(h);
	close(fd);
	return (rc);
}

static long
decimal(const char *s, long max)
{
	long	n;

	if (*s == '\0' || s[strspn(s, "0123456789")] != '\0')
		return (-1);
	errno = 0;
	n = strtol(s, NULL, 10);
	return (errno == 0 && n <= max ? n : -1);
}

/* Native ipfw masks host bits and narrows some fields before checking. */
static bool
prefix(const char *word, int af, void *addr, uint16_t *plen)
{
	char		 buf[INET6_ADDRSTRLEN + 4], *slash;
	const uint8_t	*bytes = addr;
	long		 bits, i, n;

	if (strlcpy(buf, word, sizeof(buf)) >= sizeof(buf) ||
	    (slash = strchr(buf, '/')) == NULL)
		return (false);
	*slash++ = '\0';
	bits = af == AF_INET ? 32 : 128;
	n = decimal(slash, bits);
	if (n < 1 || (af == AF_INET6 && n != 32 && n != 40 && n != 48 &&
	    n != 56 && n != 64 && n != 96) || inet_pton(af, buf, addr) != 1)
		return (false);
	for (i = n; i < bits; i++)
		if ((bytes[i / 8] & (0x80 >> (i % 8))) != 0)
			return (false);
	*plen = n;
	return (true);
}

static const char *
parse_create(const struct arc_job_spec *sp, ipfw_nat64lsn_cfg *c)
{
	const char *const	*v = sp->names.v;
	size_t			 i, j;
	long			 set;

	memset(c, 0, sizeof(*c));
	strlcpy(c->name, v[0], sizeof(c->name));
	(void)inet_pton(AF_INET6, "64:ff9b::", &c->prefix6);
	c->plen6 = 96;
	c->states_chunks = 1;
	c->jmaxlen = NAT64LSN_JMAXLEN;
	c->nh_delete_delay = NAT64LSN_HOST_AGE;
	c->pg_delete_delay = NAT64LSN_PG_AGE;
	c->st_syn_ttl = NAT64LSN_TCP_SYN_AGE;
	c->st_close_ttl = NAT64LSN_TCP_FIN_AGE;
	c->st_estab_ttl = NAT64LSN_TCP_EST_AGE;
	c->st_udp_ttl = NAT64LSN_UDP_AGE;
	c->st_icmp_ttl = NAT64LSN_ICMP_AGE;
	for (i = 2; i < sp->names.n; i++) {
		for (j = 2; j < i; j++)
			if (strcmp(v[j], v[i]) == 0)
				return ("duplicate NAT64LSN option");
		if (strcmp(v[i], "log") == 0)
			c->flags |= NAT64_LOG;
		else if (strcmp(v[i], "allow_private") == 0)
			c->flags |= NAT64_ALLOW_PRIVATE;
		else if (i + 1 == sp->names.n)
			return ("missing or unsupported NAT64LSN option");
		else if (i == 2 && strcmp(v[i], "set") == 0) {
			if (sp->persist || (set = decimal(v[++i], 30)) < 0)
				return ("use set 0 through 30 for live creation only");
			c->set = set;
		} else if (strcmp(v[i], "prefix4") == 0) {
			if (!prefix(v[++i], AF_INET, &c->prefix4, &c->plen4))
				return ("invalid NAT64LSN IPv4 network prefix");
		} else if (strcmp(v[i], "prefix6") == 0) {
			if (!prefix(v[++i], AF_INET6, &c->prefix6, &c->plen6))
				return ("invalid NAT64LSN IPv6 network prefix");
		} else
			return ("unsupported NAT64LSN create option");
	}
	return (c->plen4 == 0 ? "NAT64LSN needs prefix4" : NULL);
}

const char *
nat64_check(const struct arc_job_spec *sp)
{
	ipfw_nat64lsn_cfg	c;

	if (!valid_name(sp->names.v[0]))
		return ("invalid NAT64LSN name");
	if (!sp->live || (sp->safe && sp->persist))
		return ("safe NAT64LSN creation is live only");
	if (strcmp(sp->names.v[1], "create") == 0)
		return (parse_create(sp, &c));
	/* Keep explicit flag edits independent of instance creation. */
	if (!sp->safe && strcmp(sp->names.v[1], "config") == 0 &&
	    sp->names.n > 2) {
		for (size_t i = 2; i < sp->names.n; i++) {
			const char *flag = sp->names.v[i];

			if (*flag == '-')
				flag++;
			if (strcmp(flag, "log") != 0 &&
			    strcmp(flag, "allow_private") != 0)
				return ("only log and allow_private flags may "
				    "be changed on a NAT64LSN instance");
		}
		return (NULL);
	}
	return ("refusing stateful NAT64LSN destroy or replacement, "
	    "safe jobs support only create");
}

static const char *
inventory(struct work *w)
{
	struct execres	r;
	char		**argv;

	argv = helper_argv(w, "nat64lsn-list", 0, NULL);
	if (run_read_max(w, argv, &r, LSN_MAX * LSN_LINE + 4) != 0 ||
	    r.errlen != 0 || r.truncated || r.outlen < 4 ||
	    memchr(r.out, '\0', r.outlen) != NULL ||
	    memcmp(r.out + r.outlen - 4, "end\n", 4) != 0 ||
	    (r.outlen > 4 && r.out[r.outlen - 5] != '\n'))
		return (NULL);
	return (wstrndup(w, r.out, r.outlen - 4));
}

/* ipfw_ordered_rules() checked every line, including disabled rules. */
static bool
rules_ok(struct work *w, const struct nat64_plan *p)
{
	const char	*line, *next, *ref, *hit, *set;

	ref = wfmt(w, " nat64lsn %s", p->cfg.name);
	for (line = p->rules; *line != '\0'; line = next) {
		next = strchr(line, '\n') + 1;
		set = strstr(line, " set ") + 5;
		if (strtol(set, NULL, 10) != p->cfg.set)
			continue;
		hit = strnstr(set, ref, next - set);
		if (hit != NULL && strchr(" \t\n", hit[strlen(ref)]) != NULL)
			return (false);
	}
	return (true);
}

/* Exactly one insertion. Compare both spans, including all peer sets. */
static bool
inserted(const struct nat64_plan *p, const char *objects)
{
	const char	*at;
	size_t		 n;

	for (at = objects; *at != '\0'; at = strchr(at, '\n') + 1) {
		if (strncmp(at, p->row, strlen(p->row)) != 0)
			continue;
		n = at - objects;
		return (strncmp(objects, p->before, n) == 0 &&
		    strcmp(at + strlen(p->row), p->before + n) == 0);
	}
	return (false);
}

static bool
matches(struct work *w, const struct nat64_plan *p, bool added)
{
	const char	*rules, *objects, *e;

	if (undo_jail_scope(w, "firewall change", &e) != 0)
		return (false);
	rules = ipfw_ordered_rules(w);
	objects = inventory(w);
	return (rules != NULL && objects != NULL &&
	    strcmp(rules, p->rules) == 0 && (added ? inserted(p, objects) :
	    strcmp(objects, p->before) == 0));
}

const char *
nat64_create(struct work *w, const struct arc_job_spec *sp,
    struct ipfw_job_change *change)
{
	struct nat64_plan	*p;
	struct execres		 r;
	const char		*line, *e;
	char			**argv, row[LSN_LINE];
	size_t			 i, n;
	int			 step, rc;

	p = wcalloc(w, 1, sizeof(*p));
	if ((e = parse_create(sp, &p->cfg)) != NULL)
		return (e);
	argv = wcalloc(w, sp->names.n + 6, sizeof(*argv));
	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[n++] = (char *)(uintptr_t)"-n";
	argv[n++] = (char *)(uintptr_t)"set";
	argv[n++] = wfmt(w, "%u", p->cfg.set);
	argv[n++] = (char *)(uintptr_t)"nat64lsn";
	argv[n++] = p->cfg.name;
	argv[n++] = (char *)(uintptr_t)"create";
	i = strcmp(sp->names.v[2], "set") == 0 ? 4 : 2;
	for (; i < sp->names.n; i++)
		argv[n++] = (char *)(uintptr_t)sp->names.v[i];
	argv[n] = NULL;
	if (run_read(w, argv, &r) != 0 || r.truncated || r.errlen != 0)
		return (wtext(w, exec_error(w, &r, "ipfw -n")));
	if (format_cfg(&p->cfg, row, sizeof(row)) < 0)
		return ("invalid NAT64LSN instance");
	p->row = wstrdup(w, row);
	p->key = wfmt(w, "set %u nat64lsn %s ", p->cfg.set, p->cfg.name);
	p->before = inventory(w);
	if (p->before == NULL)
		return ("cannot read the complete NAT64LSN inventory");
	for (line = p->before; *line != '\0'; line = strchr(line, '\n') + 1)
		if (strncmp(line, p->key, strlen(p->key)) == 0)
			return (wfmt(w, "%salready exists", p->key));
	p->rules = ipfw_ordered_rules(w);
	if (p->rules == NULL || !rules_ok(w, p))
		return ("incomplete ordered rule list or existing NAT64LSN reference");
	step = step_begin(w, STEP_DAEMON, "NAT64LSN", "live delta");
	step_end(w, step, true, "+ %.*s", (int)strlen(row) - 1, row);
	/* Have a working parent watch before the final preflight. Only
	 * the exact, verified delta below can authorize recovery. */
	if (change != NULL && (change->guard = guard_start(w, p)) == NULL)
		return ("could not start the NAT64LSN rollback helper");
	if (!w->dry && !matches(w, p, false))
		return ("NAT64LSN inventory or ordered rules changed before create");
	argv[1] = argv[0];
	rc = run_exec(w, argv + 1, &r);
	if (w->dry)
		return (rc == 0 ? NULL : "cannot preview NAT64LSN creation");
	if (rc != 0) {
		if (!matches(w, p, false))
			return ("NAT64LSN create interrupted or failed, ownership "
			    "uncertain, review the target manually");
		return (wtext(w, exec_error(w, &r, "ipfw nat64lsn create")));
	}
	if (!matches(w, p, true))
		return ("unexpected NAT64LSN or ordered rule delta after create, "
		    "review the target manually");
	if (change != NULL) {
		change->nat64 = p;
		change->live = true;
		if (!guard_arm(change->guard))
			return ("could not arm the NAT64LSN rollback helper");
	}
	return (NULL);
}

static void
request(ipfw_obj_header *oh, int opcode, int set, const char *name)
{

	oh->opheader.opcode = opcode;
	oh->opheader.version = IP_FW3_OPVER;
	oh->ntlv.head.type = IPFW_TLV_EACTION_NAME(1);
	oh->ntlv.head.length = sizeof(oh->ntlv);
	oh->ntlv.idx = 1;
	oh->ntlv.set = set;
	strlcpy(oh->ntlv.name, name, sizeof(oh->ntlv.name));
}

/*
 * A count of zero alone is not proof. Counters can be reset. Require
 * both unused counters and an entire empty state listing ending at the
 * v1 terminator. Never return a state's addresses to the caller.
 */
static bool
unused(int fd, int set, const char *name)
{
	union {
		ipfw_obj_header	h;
		uint64_t	align;
		char		bytes[4096];
	} buf;
	struct ipfw_nat64lsn_stats stats;
	ipfw_obj_header		*oh = &buf.h;
	ipfw_obj_data		*od;
	ipfw_nat64lsn_stg_v1	 g;
	socklen_t		 len, need;
	size_t			 at;

	memset(&buf, 0, sizeof(buf));
	request(oh, IP_FW_NAT64LSN_STATS, set, name);
	len = need = sizeof(*oh) + sizeof(ipfw_obj_ctlv) + sizeof(stats);
	if (getsockopt(fd, IPPROTO_IP, IP_FW3, oh, &len) != 0 || len != need)
		return (false);
	memcpy(&stats, buf.bytes + need - sizeof(stats), sizeof(stats));
	if (stats.screated != 0 || stats.sdeleted != 0 || stats.hostcount != 0 ||
	    stats.tcpchunks != 0 || stats.udpchunks != 0 || stats.icmpchunks != 0)
		return (false);
	memset(&buf, 0, sizeof(buf));
	request(oh, IP_FW_NAT64LSN_LIST_STATES, set, name);
	od = (void *)(oh + 1);
	od->head.type = IPFW_TLV_OBJDATA;
	od->head.length = sizeof(*od) + sizeof(uint64_t);
	len = sizeof(buf);
	if (getsockopt(fd, IPPROTO_IP, IP_FW3, oh, &len) != 0 ||
	    len < sizeof(*oh) + sizeof(*od) || len > sizeof(buf) ||
	    od->head.type != IPFW_TLV_OBJDATA ||
	    od->head.length > len - sizeof(*oh))
		return (false);
	need = sizeof(*oh) + od->head.length;
	for (at = sizeof(*oh) + sizeof(*od); at + sizeof(g) <= need;
	    at += sizeof(g)) {
		memcpy(&g, buf.bytes + at, sizeof(g));
		if (g.count != 0)
			return (false);
		if (g.next.index == 0xff)
			return (at + sizeof(g) == need);
	}
	return (false);
}

int
nat64_helper(int argc, char **argv)
{
	int	fd, set;
	bool	ok;

	if (argc == 1 && strcmp(argv[0], "nat64lsn-list") == 0)
		return (list_helper());
	if (argc != 3 || strcmp(argv[0], "nat64lsn-unused") != 0 ||
	    (set = decimal(argv[1], 30)) < 0 || !valid_name(argv[2]))
		return (2);
	fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
	if (fd == -1)
		return (1);
	ok = unused(fd, set, argv[2]);
	close(fd);
	return (ok && puts("unused") != EOF && fflush(stdout) == 0 ? 0 : 1);
}

const char *
nat64_settle(struct work *w, const struct nat64_plan *p, bool confirm)
{
	struct execres	 r;
	char		*argv[7];
	const char	*args[2];
	int		 rc;

	if (p == NULL || !matches(w, p, true))
		return ("NAT64LSN inventory or ordered rules changed or unreadable, "
		    "review the target manually");
	if (confirm)
		return (NULL);
	argv[0] = (char *)(uintptr_t)opts.ipfw_bin;
	argv[1] = (char *)(uintptr_t)"set";
	argv[2] = wfmt(w, "%u", p->cfg.set);
	argv[3] = (char *)(uintptr_t)"nat64lsn";
	argv[4] = (char *)(uintptr_t)p->cfg.name;
	argv[6] = NULL;
	args[0] = argv[2];
	args[1] = argv[4];
	if (run_read(w, helper_argv(w, "nat64lsn-unused", 2, args), &r) != 0 ||
	    r.errlen != 0 || r.truncated || r.outlen != 7 ||
	    memcmp(r.out, "unused\n", 7) != 0 || !matches(w, p, true))
		return ("NAT64LSN instance changed, has state activity or could "
		    "not be verified unused, review the target manually");
	argv[5] = (char *)(uintptr_t)"destroy";
	rc = run_exec(w, argv, &r);
	if (!w->dry && !matches(w, p, false))
		return ("NAT64LSN rollback could not be verified, review the "
		    "target manually");
	return (rc == 0 ? NULL : wtext(w, exec_error(w, &r, "ipfw destroy")));
}

/*
 * While a verified create waits for confirmation the daemon can die
 * without running its shutdown handler. A single child watches that
 * process, not its pidfile or any future instance of the agent. No
 * persistent instructions to destroy an object survive a reboot.
 */
struct nat64_guard {
	int	fd;
	pid_t	pid;
};

struct pending {
	pid_t			 parent;
	int			 jid;
	char			 jail[MAXHOSTNAMELEN];
	char			 root[MAXPATHLEN];
	ipfw_nat64lsn_cfg	 cfg;
	unsigned char		 rules[SHA256_DIGEST_LENGTH];
	unsigned char		 before[SHA256_DIGEST_LENGTH];
};

static bool
digest(const char *text, unsigned char *md)
{

	return (SHA256((const unsigned char *)text, strlen(text), md) != NULL);
}

/*
 * Reconstruct the pre-change inventory only if dropping the exact row
 * from the current inventory reproduces its digest. Then use the same
 * checks for references, state use, drift and successful removal as a
 * cancellation. The private socket never carries the rules or peer data.
 */
static const char *
lost_agent(struct work *w, const struct pending *a)
{
	struct nat64_plan	 p = { 0 };
	const char		*objects, *line, *e;
	unsigned char		 md[SHA256_DIGEST_LENGTH];
	char			 row[LSN_LINE];

	if (scope_enter(w, a->jail, &e) != 0 || a->jid != w->jid ||
	    (w->jail != NULL && (strcmp(w->jail, a->jail) != 0 ||
	    strcmp(w->jroot, a->root) != 0)))
		return ("network identity changed");
	p.cfg = a->cfg;
	if (format_cfg(&p.cfg, row, sizeof(row)) != 0)
		return ("invalid instance");
	p.row = row;
	p.rules = ipfw_ordered_rules(w);
	if (p.rules == NULL || !digest(p.rules, md) ||
	    memcmp(md, a->rules, sizeof(md)) != 0 || !rules_ok(w, &p))
		return ("ordered rules changed or unavailable");
	if ((objects = inventory(w)) == NULL)
		return ("inventory unavailable");
	for (line = objects; *line != '\0'; line = strchr(line, '\n') + 1) {
		if (strncmp(line, row, strlen(row)) != 0)
			continue;
		p.before = wfmt(w, "%.*s%s", (int)(line - objects), objects,
		    line + strlen(row));
		if (!digest(p.before, md) || memcmp(md, a->before, sizeof(md)) != 0)
			break;
		return (nat64_settle(w, &p, false));
	}
	return ("inventory changed");
}

/*
 * The private socket is stdin. W acknowledges only the parent watch.
 * Until an explicit A arrives after verification, even parent death
 * leaves the object alone. D retires either an idle or an armed guard.
 */
int
nat64_guard_main(void)
{
	struct timespec	 ts = { .tv_sec = 5 };
	struct pending	 a;
	struct kevent	 ev;
	struct work	 w;
	const char	*e;
	char		 ch;
	ssize_t		 n;
	int		 kq;

	signal(SIGPIPE, SIG_IGN);
	if (fcntl(STDIN_FILENO, F_SETFD, FD_CLOEXEC) == -1 ||
	    recv(STDIN_FILENO, &a, sizeof(a), MSG_WAITALL) != sizeof(a) ||
	    a.parent <= 1 || a.parent != getppid() ||
	    memchr(a.jail, '\0', sizeof(a.jail)) == NULL ||
	    memchr(a.root, '\0', sizeof(a.root)) == NULL ||
	    memchr(a.cfg.name, '\0', sizeof(a.cfg.name)) == NULL ||
	    !valid_name(a.cfg.name) || a.cfg.set > 30 ||
	    (a.jid == 0) != (a.jail[0] == '\0'))
		return (1);
	if ((kq = kqueue()) == -1)
		return (1);
	EV_SET(&ev, a.parent, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT,
	    0, NULL);
	if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0 || getppid() != a.parent ||
	    send(STDIN_FILENO, "W", 1, MSG_NOSIGNAL) != 1)
		return (1);
	do {
		n = recv(STDIN_FILENO, &ch, 1, 0);
	} while (n == -1 && errno == EINTR);
	if (n == 1 && ch == 'D')
		return (0);
	if (n != 1 || ch != 'A')
		return (1);
	/* If the parent died after arming, still check the exit event. */
	(void)send(STDIN_FILENO, "R", 1, MSG_NOSIGNAL);
	do {
		n = recv(STDIN_FILENO, &ch, 1, 0);
	} while (n == -1 && errno == EINTR);
	if (n == 1 && ch == 'D')
		return (0);
	if (n != 0 || kevent(kq, NULL, 0, &ev, 1, &ts) != 1 ||
	    ev.filter != EVFILT_PROC || ev.ident != (uintptr_t)a.parent ||
	    (ev.flags & EV_ERROR) != 0 || (ev.fflags & NOTE_EXIT) == 0)
		return (1);
	close(kq);
	work_init(&w);
	w.nice = true;
	e = lost_agent(&w, &a);
	if (e != NULL)
		logmsg(LOG_ERR, "NAT64LSN after agent exit: %s, review set %u "
		    "instance %s in %s", e, a.cfg.set, a.cfg.name,
		    a.jid == 0 ? "host" : a.jail);
	else
		logmsg(LOG_NOTICE, "NAT64LSN after agent exit: undone, set %u "
		    "instance %s in %s", a.cfg.set, a.cfg.name,
		    a.jid == 0 ? "host" : a.jail);
	work_free(&w);
	return (e == NULL ? 0 : 1);
}

/* Join before the ordinary confirmation or undo touches the object. */
bool
nat64_guard_stop(struct nat64_guard *g)
{
	uint64_t	 until;
	pid_t		 pid;
	int		 status;
	bool		 ok;

	ok = send(g->fd, "D", 1, MSG_NOSIGNAL) == 1;
	close(g->fd);
	until = now_us() + 5000000;
	for (;;) {
		pid = waitpid(g->pid, &status, WNOHANG);
		if (pid != 0) {
			if (pid == -1 && errno == EINTR)
				continue;
			break;
		}
		if (now_us() >= until) {
			/* Still our unreaped child, never a pid from a file. */
			(void)kill(g->pid, SIGKILL);
			while (waitpid(g->pid, &status, 0) == -1 && errno == EINTR)
				;
			return (false);
		}
		usleep(10000);
	}
	return (ok && pid == g->pid && WIFEXITED(status) &&
	    WEXITSTATUS(status) == 0);
}

static bool
guard_reply(struct nat64_guard *g, char expected)
{
	struct pollfd	 pfd = { .fd = g->fd, .events = POLLIN };
	char		 ch;

	return (poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN) != 0 &&
	    recv(g->fd, &ch, 1, 0) == 1 && ch == expected);
}

static bool
guard_arm(struct nat64_guard *g)
{

	return (send(g->fd, "A", 1, MSG_NOSIGNAL) == 1 &&
	    guard_reply(g, 'R'));
}

static struct nat64_guard *
guard_start(struct work *w, const struct nat64_plan *p)
{
	extern char			**environ;
	posix_spawn_file_actions_t	 fa;
	struct nat64_guard		*g;
	struct pending			 a = { 0 };
	char				*argv[7];
	int				 sp[2], rc;

	g = wcalloc(w, 1, sizeof(*g));
	a.parent = getpid();
	a.jid = w->jid;
	a.cfg = p->cfg;
	if (w->jail != NULL &&
	    (strlcpy(a.jail, w->jail, sizeof(a.jail)) >= sizeof(a.jail) ||
	    strlcpy(a.root, w->jroot, sizeof(a.root)) >= sizeof(a.root)))
		return (NULL);
	if (w->dry || w->oom || !digest(p->rules, a.rules) ||
	    !digest(p->before, a.before) ||
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == -1)
		return (NULL);
	argv[0] = __DECONST(char *, opts.own_bin);
	argv[1] = __DECONST(char *, "--nat64-guard");
	argv[2] = __DECONST(char *, opts.foreground ? "-F" : "-D");
	argv[3] = __DECONST(char *, opts.ipfw_bin);
	argv[4] = __DECONST(char *, opts.jexec_bin);
	argv[5] = __DECONST(char *, opts.helper_bin);
	argv[6] = NULL;
	if ((rc = posix_spawn_file_actions_init(&fa)) == 0) {
		rc = posix_spawn_file_actions_adddup2(&fa, sp[1], STDIN_FILENO);
		if (rc == 0)
			rc = posix_spawn_file_actions_addclosefrom_np(&fa, 3);
		if (rc == 0)
			rc = agent_spawn(&g->pid, argv[0], &fa, NULL, argv,
			    environ);
		posix_spawn_file_actions_destroy(&fa);
	}
	close(sp[1]);
	if (rc != 0) {
		close(sp[0]);
		return (NULL);
	}
	g->fd = sp[0];
	if (send(g->fd, &a, sizeof(a), MSG_NOSIGNAL) != sizeof(a) ||
	    !guard_reply(g, 'W')) {
		(void)nat64_guard_stop(g);
		return (NULL);
	}
	return (g);
}
