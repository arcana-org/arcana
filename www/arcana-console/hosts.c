/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Requests to arcana-agent.  Each one runs in a task thread, which
 * makes a synchronous cblink call (mutual TLS over TCP, or the local
 * socket) so the event loop never waits on a jail(8) that takes minutes.
 * The reply's typed structures become JSON here, and the console's own
 * steps are put on top of the daemon's trace.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <vis.h>

#include <openssl/evp.h>

#include <cbl_yxlate.h>

#include "console.h"
#include "restconf.h"
#include "ytrans.h"
#include "yqueue.h"
#include "ygula.h"
#include "yhostjson.h"
#include "ymodel.h"
#include "ystore.h"
#include "yplug.h"
#include "ynet.h"
#include "yprobes.h"
#include "ysdwan.h"
#include "ytshoot.h"
#include "yreads.h"
#include "ycache.h"
#include "zprog.h"

enum op {
	OP_HELLO,
	OP_LIST,
	OP_ACTION,
	OP_ADDRESS,
	OP_SERVICES,
	OP_SERVICE_ACTION,
	OP_SERVICE_CONFIG,
	OP_NETWORK,
	OP_YDATA,
	OP_DRIFT,
	OP_RESTCONF,
	OP_STATS,
	OP_PACKAGES,
	OP_PKG_UPGRADE,
	OP_JOB_SUBMIT,
	OP_JOB_DRY_RUN,
	OP_JOBS,
	OP_JOB,
	OP_JOB_CANCEL,
	OP_JOBS_SET,
	OP_AGENT_UPDATE,
	OP_AGENT_BUILD,
	OP_CONSOLE_UPDATE,
	OP_SOURCE_HEAD,
	OP_SOURCE_LOG,
	OP_ROUTE_LOOKUP,
	OP_TRACEROUTE,
	OP_SDWAN,
	OP_SDWAN_PROBES,
	OP_SDWAN_RULES,
	OP_SDWAN_STEER,
	OP_SDWAN_BIRD,
	OP_SDWAN_DHCP,
	OP_SDWAN_DNS,
	OP_SDWAN_PROXY,
	OP_SDWAN_IDS,
	OP_SDWAN_PIN,
	OP_BIRD_CONFIG,
	OP_KERNEL,
	OP_JAIL_FILES,
	OP_BUILDER,
	OP_BUILDER_OPTIONS,
	OP_SURICATA_RULES,
	OP_NETSTORE,
	OP_SYSTEM,
	OP_SMTPD,
	OP_SPEEDER,
	OP_MONITORS,
	OP_CERTS,
	OP_SSH,
	OP_CAPTURE,
	OP_ZFS_KEY,
	OP_TLS,
	OP_INSPECT_CA,
	OP_STORAGE,
	OP_FSTAB,
	OP_IPFW_RULES,
	OP_TRANSPORT,
	OP_CONFIG_EXPORT,
	OP_CONFIG_APPLY,
	OP_PATH_CHECK,
	OP_SYSCTL,
	OP_PROCESSES,
	OP_LOG,
	OP_HISTORY,
	OP_EVENTS,
	OP_FW_TRACE,
	OP_NOTIFY,
	OP_NACM_SYNC,
};

/* Each operation by the name its trace gives it ("libcblink YANG
 * <name>"), which the Schema panel finds its module by
 * (share/arcana/yang-ops). */
static const char *const op_names[] = {
	[OP_HELLO] = "hello",
	[OP_LIST] = "list",
	[OP_ACTION] = "action",
	[OP_ADDRESS] = "address",
	[OP_SERVICES] = "services",
	[OP_SERVICE_ACTION] = "service-action",
	[OP_SERVICE_CONFIG] = "service-config",
	[OP_NETWORK] = "network",
	[OP_YDATA] = "get",
	[OP_DRIFT] = "get",
	[OP_RESTCONF] = "get",
	[OP_STATS] = "stats",
	[OP_PACKAGES] = "packages",
	[OP_PKG_UPGRADE] = "pkg-upgrade",
	[OP_JOB_SUBMIT] = "job-submit",
	[OP_JOB_DRY_RUN] = "job-dry-run",
	[OP_JOBS] = "jobs",
	[OP_JOB] = "job",
	[OP_JOB_CANCEL] = "job-cancel",
	[OP_JOBS_SET] = "jobs-set",
	[OP_AGENT_UPDATE] = "agent-update",
	[OP_AGENT_BUILD] = "agent-build",
	[OP_CONSOLE_UPDATE] = "console-update",
	[OP_SOURCE_HEAD] = "source-head",
	[OP_SOURCE_LOG] = "source-log",
	[OP_ROUTE_LOOKUP] = "route-lookup",
	[OP_TRACEROUTE] = "traceroute",
	[OP_SDWAN] = "sdwan",
	[OP_SDWAN_PROBES] = "sdwan-probes",
	[OP_SDWAN_RULES] = "sdwan-rules",
	[OP_SDWAN_STEER] = "sdwan-steer",
	[OP_SDWAN_BIRD] = "sdwan-bird",
	[OP_SDWAN_DHCP] = "sdwan-dhcp",
	[OP_SDWAN_DNS] = "sdwan-dns",
	[OP_SDWAN_PROXY] = "sdwan-proxy",
	[OP_SDWAN_IDS] = "sdwan-ids",
	[OP_SDWAN_PIN] = "sdwan-pin",
	[OP_BIRD_CONFIG] = "bird-config",
	[OP_KERNEL] = "kernel",
	[OP_JAIL_FILES] = "jail-files",
	[OP_BUILDER] = "builder",
	[OP_BUILDER_OPTIONS] = "builder-options",
	[OP_SURICATA_RULES] = "suricata-rules",
	[OP_NETSTORE] = "netstore",
	[OP_SYSTEM] = "system",
	[OP_SMTPD] = "smtpd",
	[OP_SPEEDER] = "speeder",
	[OP_MONITORS] = "monitors",
	[OP_CERTS] = "certs",
	[OP_SSH] = "ssh",
	[OP_CAPTURE] = "capture",
	[OP_ZFS_KEY] = "zfs-key",
	[OP_TLS] = "tls",
	[OP_INSPECT_CA] = "inspection-ca",
	[OP_STORAGE] = "storage",
	[OP_FSTAB] = "fstab",
	[OP_IPFW_RULES] = "ipfw-rules",
	[OP_TRANSPORT] = "transport",
	[OP_CONFIG_EXPORT] = "config-export",
	[OP_CONFIG_APPLY] = "config-apply",
	[OP_PATH_CHECK] = "path-check",
	[OP_SYSCTL] = "sysctl",
	[OP_PROCESSES] = "processes",
	[OP_LOG] = "log",
	[OP_HISTORY] = "history",
	[OP_EVENTS] = "events",
	[OP_FW_TRACE] = "fw-trace",
	[OP_NOTIFY] = "notify",
	[OP_NACM_SYNC] = "nacm-sync",
};

struct call {
	struct task	 task;		/* first: the server frees the call */
	enum op			 op;
	char			 sid[9];
	char			*sname;
	char			*uri;
	char			*peer;
	char			 route[128];
	uint64_t		 t0;		/* µs, request arrived */
	uint64_t		 auth_us;	/* the session check */
	bool			 config_only;
	bool			 yang;		/* by the standard models */
	int			 safe_wait;	/* s, the host's rollback timer */
	int			 hold;		/* history: s, -1 as it is */
	int			 sampling;	/* history: 0 off, 1 on, -1 */
	char			 jail[256];
	uint8_t			 action;
	bool			 addr_remove, addr_live, addr_persist;
	char			 address[65];
	char			 ifname[16];
	uint8_t			 family;	/* network */
	uint32_t		 fib;		/* network, route lookup */
	uint32_t		 offset;		/* network: rows to leave out */
	char			 scope[256];	/* the vnet jail whose network it is */
	bool			 refresh;	/* packages */
	bool			 dry_run;	/* pkg-upgrade */
	bool			 from_rc;	/* ipfw-rules: the file rc.conf names */
	bool			 anyos;		/* pkg-upgrade: IGNORE_OSVERSION */
	bool			 renew;		/* tls: a new certificate;
						 * inspection-ca: a new key */
	char			 tenant[65];	/* inspection-ca: the host's
						 * fleet, "" the whole one's */
	bool			 if_missing;	/* inspection-ca: only where
						 * the host has none */
	bool			 installed;	/* packages: those installed */
	uint8_t			 pkg_ip;	/* packages: pkg -4, -6, or 0 */
	char			 pkg_repo[65];	/* pkg-upgrade: pkg -r, or "" */
	char			**names;	/* pkg-upgrade: packages;
						 * nacm-sync: the owners */
	size_t			 nnames;
	char			**others;	/* nacm-sync: every user */
	size_t			 nothers;
	char			**ops;		/* nacm-sync: the host's
						 * operators, no owner */
	size_t			 nops;
	struct arc_job_spec	*specs;		/* job-submit: the batch */
	size_t			 nspecs;
	uint64_t		 jobid;		/* job, job-cancel */
	bool			 restart;	/* agent-update */
	bool			 downgrade;	/* agent-update: an older one */
	bool			 agent_only;	/* source installation */
	char			 expected_commit[65];
	char			*host_keys;	/* agent-build: confirmed */
	char			*text;		/* bird-config: the new text */
	struct rcreq		*rc;		/* restconf: what is asked */
	char			*rc_json;	/* and its body */
	int			 rc_status;
	char			*key;		/* zfs-key: as typed, zeroed */
	char			*new_key;
	struct arc_variable	*vars;		/* service-config: to set */
	size_t			 nvars;
	char			*accept[8];	/* a commit's warnings accepted */
	size_t			 naccept;
	bool			 reads;		/* changes nothing: may be asked twice */
	enum role		 need;		/* on the host, or its op's */
	bool			 retry;		/* transport: try SCTP again */
	char			*listen;	/* transport: listen there too */
	char			*unlisten;	/* and close this one */
	bool			 listen_keep;	/* kept in rc.conf */
	char			*sctp_also;	/* transport: SCTP's other
						 * addresses, "" none */
	char			*chat;		/* notify: where to */
	char			 logname[129];	/* log: the file */
	uint64_t		 pos;		/* log: from where; history: after when */
	bool			 has_pos;
	struct ygula_events_meta *event_meta;
	uint32_t		 lines;		/* log: at most */
	bool			 fresh;		/* a connection of its own, not kept */
	/* A live read: each step the host tells as it runs, as JSON. */
	void			(*on_step)(const char *, void *);
	void			*step_arg;
	bool			 moved;		/* transport switch: it answered */
	/* config-apply: the bundle in text, or the host to read it from. */
	char			*from_uri;
	char			*from_peer;
	bool			 anyway;
	char			 hostname[256];
	/* path-check: the packet. */
	char			 psrc[64], pdst[64], pproto[8];
	uint32_t		 pport;
	bool			 preply;
	char			*json;		/* the reply, from the thread */
	int			 status;
	struct held		*jails;		/* list: the jails held */
};

/* A small file's text, malloc(3)ed; NULL when it cannot be read. */
static char *
file_text(const char *path)
{
	FILE	*fp;
	char	*buf;
	size_t	 n;

	if (path == NULL || (fp = fopen(path, "r")) == NULL)
		return (NULL);
	if ((buf = calloc(1, 65537)) == NULL) {
		fclose(fp);
		return (NULL);
	}
	n = fread(buf, 1, 65536, fp);
	fclose(fp);
	if (n == 0 || n == 65536) {
		free(buf);
		return (NULL);
	}
	return (buf);
}

/* The host of tcp://host:port, sctp://[v6]:port: what it is reached by. */
static const char *
uri_host(const char *uri, char *buf, size_t len)
{
	const char	*h, *e;

	h = strstr(uri, "://");
	h = h != NULL ? h + 3 : uri;
	if (*h == '[') {
		h++;
		e = strchr(h, ']');
	} else
		e = strrchr(h, ':');
	if (e == NULL)
		e = h + strlen(h);
	snprintf(buf, len, "%.*s", (int)(e - h), h);
	return (buf);
}


/*
 * The connections to the agents, kept open between requests: a request
 * takes one that is idle, or makes one, and gives it back when it has
 * its answer.  Several requests to one host at once have one each, and
 * leave as many behind.  One that nobody took for a while is closed,
 * and so is one the other end has closed or written to unasked.
 *
 * An SCTP association is not taken but shared: the requests to a host
 * that run at once all go over the one association, which a thread of
 * its own runs (a cbl_loop), each request waiting for its own answer.
 * It is shared the moment it is made: the first request to a host
 * makes it, and those that come meanwhile wait for it, rather than
 * each making one.  What comes in parts comes as a stream over it,
 * flow-controlled by itself (stream.c); a dump would hold the reading
 * of the connection it came on, and every request with it.
 */
#define	POOL_MAX	48
#define	POOL_PER_HOST	4
#define	POOL_IDLE_US	(90 * 1000000ULL)

/*
 * A connection live reads run on (hosts_restconf_live()): subscribed to
 * the host's steps once, when made, and told which call is on it, so
 * that each step the host tells goes to that call's page.  Only live reads
 * take these, and they take no other: the host tells its steps to a
 * connection that subscribed, which no other read wants to hear.
 */
struct tellbox {
	struct call	*c;		/* the call on it now, or NULL */
	cbl_sub		*sub;		/* NULL: the agent has no steps */
};

/* A box no call uses again: its subscription ended while its connection
 * is still there (one shared stays for the others), then freed. */
static void
box_free(struct tellbox *box)
{

	if (box == NULL)
		return;
	if (box->sub != NULL)
		(void)cbl_unsubscribe(box->sub);
	free(box);
}

struct pooled {
	char		*uri;
	char		*peer;
	cbl_conn	*conn;
	cbl_tls		*tls;
	struct tellbox	*box;		/* a live read's; NULL for the rest */
	uint64_t	 since;		/* µs, when it was given back */
};

static struct pooled	pool[POOL_MAX];
static int		npool;
static pthread_mutex_t	pool_lock = PTHREAD_MUTEX_INITIALIZER;

struct shared {
	struct pooled	 p;
	int		 users;		/* requests on it now */
	bool		 dead;		/* to be closed once nobody uses it */
};

static struct shared	shared[POOL_MAX];
static int		nshared;

/* Associations being made, by those that will share them. */
#define	SHARED_WAIT_S	15
struct making {
	char	*uri;
	char	*peer;
};
static struct making	making[POOL_MAX];
static int		nmaking;
static pthread_cond_t	made = PTHREAD_COND_INITIALIZER;
static cbl_loop		*sloop;		/* runs the shared associations */
static pthread_once_t	sloop_once = PTHREAD_ONCE_INIT;

static cbl_ctx	*ctx;

static const char *kind_names[] = {
	[ARCANA_JOBS_STEP_KIND_DAEMON] = "daemon",
	[ARCANA_JOBS_STEP_KIND_LIB] = "lib",
	[ARCANA_JOBS_STEP_KIND_SYSCALL] = "syscall",
	[ARCANA_JOBS_STEP_KIND_FILE] = "file",
	[ARCANA_JOBS_STEP_KIND_EXEC] = "exec",
};

static const char *status_names[] = {
	[ARCANA_JOBS_STEP_STATUS_OK] = "ok",
	[ARCANA_JOBS_STEP_STATUS_FAILED] = "failed",
	[ARCANA_JOBS_STEP_STATUS_INCOMPLETE] = "incomplete",
};

static const char *action_names[] = {
	[ARC_ACTION_START] = "start",
	[ARC_ACTION_STOP] = "stop",
	[ARC_ACTION_RESTART] = "restart",
	[ARC_ACTION_KILL] = "kill",
	[ARC_ACTION_ENABLE] = "enable",
	[ARC_ACTION_DISABLE] = "disable",
};

static const char *net_kind_names[] = {
	[ARC_NET_KIND_ROUTES] = "routes",
	[ARC_NET_KIND_NEXTHOPS] = "nexthops",
	[ARC_NET_KIND_CONNECTIONS] = "connections",
	[ARC_NET_KIND_SOCKETS] = "sockets",
	[ARC_NET_KIND_INTERFACES] = "interfaces",
	[ARC_NET_KIND_NETGRAPH] = "netgraph",
	[ARC_NET_KIND_WIREGUARD] = "wireguard",
	[ARC_NET_KIND_BIRD] = "bird",
	[ARC_NET_KIND_BIRD_ROUTES] = "bird-routes",
	[ARC_NET_KIND_BIRD_OSPF] = "bird-ospf",
	[ARC_NET_KIND_KEPT_ROUTES] = "kept-routes",
	[ARC_NET_KIND_BRIDGES] = "bridges",
	[ARC_NET_KIND_GENEVE] = "geneve",
	[ARC_NET_KIND_IPFW] = "ipfw",
	[ARC_NET_KIND_NHGROUPS] = "nhgroups",
	[ARC_NET_KIND_NEIGHBOURS] = "neighbours",
	[ARC_NET_KIND_IPSEC] = "ipsec",
	[ARC_NET_KIND_MULTICAST] = "multicast",
};

static const char *service_action_names[] = {
	[ARC_SERVICE_ACTION_START] = "start",
	[ARC_SERVICE_ACTION_STOP] = "stop",
	[ARC_SERVICE_ACTION_RESTART] = "restart",
	[ARC_SERVICE_ACTION_RELOAD] = "reload",
	[ARC_SERVICE_ACTION_ENABLE] = "enable",
	[ARC_SERVICE_ACTION_DISABLE] = "disable",
};

static uint64_t	 now_us(void);
static void	 put(ucl_object_t *, const char *, ucl_object_t *);
static void	 put_str(ucl_object_t *, const char *, const char *);
static ucl_object_t *strs(const char *const *, size_t);
static ucl_object_t *output(const struct cbl_bytes *);
static void	 call_free_vars(struct call *);
static ucl_object_t *job_object(struct call *, const struct arc_job *,
		    const struct arcana_jobs_step *, size_t, bool, uint64_t);
static const char *spec_from_json(const ucl_object_t *, struct arc_job_spec *);
static ucl_object_t *dry_steps(const struct arcana_jobs_step *, size_t);
/*
 * What a read is asked by: the path and query string of a GET.
 */
struct rq {
	const char	*path;		/* the request's path */
	const char	*query;		/* the query string, or NULL */
};
#define	RQ_OF(req)	(&(struct rq){ (req)->path, (req)->query_string })
typedef const char *read_setup(struct call *, const struct rq *);

static bool	 rq_param(const struct rq *, const char *, char *, size_t);
static int	 read_route(struct http_request *, enum op, read_setup *);
static void	 spec_free(struct arc_job_spec *);
static ucl_object_t *step_object(int, int, const char *, const char *,
		    const char *, bool, uint64_t);
static ucl_object_t *trace_object(struct call *,
		    const struct arcana_jobs_step *, size_t, const char *, bool,
		    uint64_t);
static int	 call_run(struct task *);
static void	 call_release(struct call *);
static int	 call_start(struct http_request *, struct call *);
static int	 call_finish(struct http_request *);
static int	 restconf_finish(struct http_request *, struct call *);
static struct call *call_new(struct http_request *, enum op);

static uint64_t
now_us(void)
{
	struct timespec	ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000);
}

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

static void
put_str(ucl_object_t *o, const char *key, const char *v)
{

	put(o, key, v != NULL ? ucl_object_fromstring(v) :
	    ucl_object_typed_new(UCL_NULL));
}

static ucl_object_t *
strs(const char *const *v, size_t n)
{
	ucl_object_t	*a;
	size_t		 i;

	a = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < n; i++)
		ucl_array_append(a, ucl_object_fromstring(v[i]));
	return (a);
}

/*
 * A dry run's steps as the agent said them, flat, each naming its
 * parent: a program with its arguments, not run, has no exit.
 */
static ucl_object_t *
dry_steps(const struct arcana_jobs_step *v, size_t n)
{
	const struct arcana_jobs_step	*s;
	ucl_object_t			*a, *o;
	size_t				 i;

	a = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < n; i++) {
		s = &v[i];
		o = ucl_object_typed_new(UCL_OBJECT);
		put(o, "id", ucl_object_fromint(s->id));
		put(o, "parent", ucl_object_fromint(s->has_parent ? s->parent :
		    -1));
		put_str(o, "kind", s->has_kind && s->kind < nitems(kind_names) ?
		    kind_names[s->kind] : NULL);
		put_str(o, "label", s->label);
		put_str(o, "detail", s->detail);
		put_str(o, "status", s->has_status && s->status <
		    nitems(status_names) ? status_names[s->status] : NULL);
		if (s->argv.n > 0)
			put(o, "argv", strs(s->argv.v, s->argv.n));
		if (s->has_exit)
			put(o, "exit", ucl_object_fromint(s->exit));
		ucl_array_append(a, o);
	}
	return (a);
}

/*
 * What a program printed, as text: control characters other than
 * newlines and tabs, and bytes that are not UTF-8, as vis(3) escapes
 * ("\037"), the way arcanactl(8) shows them.
 */
static ucl_object_t *
output(const struct cbl_bytes *b)
{
	ucl_object_t	*o;
	char		*v;

	/* ucl_object_fromlstring() takes length 0 to mean strlen(). */
	if (b->len == 0)
		return (ucl_object_fromstring(""));
	if ((v = malloc(b->len * 4 + 1)) == NULL)
		return (ucl_object_fromstring(""));
	strvisx(v, b->p, b->len, VIS_SAFE | VIS_OCTAL | VIS_CSTYLE);
	o = ucl_object_fromstring(v);
	free(v);
	return (o);
}

static bool
same(const char *a, const char *b)
{

	return ((a == NULL && b == NULL) || (a != NULL && b != NULL &&
	    strcmp(a, b) == 0));
}

static void
pooled_close(struct pooled *p)
{

	cbl_conn_free(p->conn);
	cbl_tls_free(p->tls);
	free(p->box);		/* its subscription went with the connection */
	free(p->uri);
	free(p->peer);
}

static bool	pool_take_own(const char *, const char *, bool,
		    struct pooled *);
static const char *hosts_dial(const char *, const char *, cbl_conn **,
		    cbl_tls **);
static bool	events_history_cached(cbl_conn *);

static bool
is_sctp(const char *uri)
{

	return (strncmp(uri, "sctp:", 5) == 0);
}

static void *
sloop_run(void *arg __unused)
{

	(void)cbl_loop_run(sloop);
	return (NULL);
}

/* The thread that runs the shared associations, once. */
static void
sloop_start(void)
{
	pthread_t	tid;
	int		error;

	if ((error = cbl_loop_new(ctx, &sloop)) != 0) {
		log_msg(LOG_ERR, "cbl_loop_new: %s", strerror(error));
		sloop = NULL;
		return;
	}
	if ((error = pthread_create(&tid, NULL, sloop_run, NULL)) != 0) {
		log_msg(LOG_ERR, "pthread_create: %s", strerror(error));
		cbl_loop_free(sloop);
		sloop = NULL;
		return;
	}
	(void)pthread_detach(tid);
}

/* Closed once its last user is done; called with the lock held. */
static void
shared_drop(int i)
{

	if (shared[i].users > 0)
		return;
	pooled_close(&shared[i].p);
	shared[i] = shared[--nshared];
}

/* The shared association to uri, with one user more; false if none. */
static bool
shared_take(const char *uri, const char *peer, struct pooled *out)
{
	uint64_t	now;
	int		i;
	bool		found;

	found = false;
	now = now_us();
	pthread_mutex_lock(&pool_lock);
	for (i = nshared - 1; i >= 0; i--) {
		if (!shared[i].dead && (!cbl_conn_is_open(shared[i].p.conn) ||
		    (shared[i].users == 0 && now - shared[i].p.since >
		    POOL_IDLE_US)))
			shared[i].dead = true;
		if (shared[i].dead) {
			shared_drop(i);
			continue;
		}
		if (found || strcmp(shared[i].p.uri, uri) != 0 ||
		    !same(shared[i].p.peer, peer))
			continue;
		*out = shared[i].p;
		out->uri = strdup(uri);
		out->peer = peer != NULL ? strdup(peer) : NULL;
		shared[i].users++;
		found = true;
	}
	pthread_mutex_unlock(&pool_lock);
	return (found);
}

/*
 * A request is done with a shared association, or one of its own over
 * SCTP becomes the shared one: attached to the loop, unless there is
 * one already.  False when conn is not and is not to be shared.
 */
static bool
shared_give(const char *uri, const char *peer, cbl_conn *conn, cbl_tls *tls)
{
	struct shared	n;
	int		i;

	pthread_mutex_lock(&pool_lock);
	for (i = 0; i < nshared; i++)
		if (shared[i].p.conn == conn) {
			shared[i].users--;
			shared[i].p.since = now_us();
			if (shared[i].dead)
				shared_drop(i);
			pthread_mutex_unlock(&pool_lock);
			return (true);
		}
	for (i = 0; i < nshared; i++)
		if (!shared[i].dead && strcmp(shared[i].p.uri, uri) == 0 &&
		    same(shared[i].p.peer, peer))
			break;
	pthread_mutex_unlock(&pool_lock);
	/* One is shared already, or there is no room: this one goes. */
	if (i < nshared || nshared >= POOL_MAX)
		return (false);
	(void)pthread_once(&sloop_once, sloop_start);
	if (sloop == NULL || cbl_conn_attach(conn, sloop) != 0)
		return (false);
	memset(&n, 0, sizeof(n));
	n.p.conn = conn;
	n.p.tls = tls;
	n.p.since = now_us();
	if ((n.p.uri = strdup(uri)) == NULL || (peer != NULL && (n.p.peer =
	    strdup(peer)) == NULL)) {
		pooled_close(&n.p);
		return (true);
	}
	pthread_mutex_lock(&pool_lock);
	if (nshared < POOL_MAX)
		shared[nshared++] = n;
	else
		n.p.conn = NULL;
	pthread_mutex_unlock(&pool_lock);
	if (n.p.conn == NULL)
		pooled_close(&n.p);
	return (true);
}

/* Is one being made to uri?  Called with the lock held. */
static int
making_at(const char *uri, const char *peer)
{
	int	i;

	for (i = 0; i < nmaking; i++)
		if (strcmp(making[i].uri, uri) == 0 && same(making[i].peer,
		    peer))
			return (i);
	return (-1);
}

/* Made, or not: those waiting for it look again. */
static void
making_done(const char *uri, const char *peer)
{
	int	i;

	pthread_mutex_lock(&pool_lock);
	if ((i = making_at(uri, peer)) != -1) {
		free(making[i].uri);
		free(making[i].peer);
		making[i] = making[--nmaking];
	}
	pthread_cond_broadcast(&made);
	pthread_mutex_unlock(&pool_lock);
}

/*
 * The shared association to uri, with one user more: true.  False
 * when there is none, and this caller is the one to make it (it says
 * making_done() whatever comes of it); while another makes it, this
 * one waits, a while.
 */
static bool
shared_wait(const char *uri, const char *peer, struct pooled *out)
{
	struct timespec	until;
	int		i;

	clock_gettime(CLOCK_REALTIME, &until);
	until.tv_sec += SHARED_WAIT_S;
	for (;;) {
		if (shared_take(uri, peer, out))
			return (true);
		pthread_mutex_lock(&pool_lock);
		if (making_at(uri, peer) == -1) {
			if (nmaking < POOL_MAX && (making[nmaking].uri =
			    strdup(uri)) != NULL) {
				making[nmaking].peer = peer != NULL ?
				    strdup(peer) : NULL;
				nmaking++;
			}
			pthread_mutex_unlock(&pool_lock);
			return (false);
		}
		/* Being made: its maker says when. */
		i = pthread_cond_timedwait(&made, &pool_lock, &until);
		pthread_mutex_unlock(&pool_lock);
		if (i == ETIMEDOUT)
			return (false);
	}
}

/*
 * A connection just made, shared at once, with this one user: on the
 * loop, for the next requests to take while this one runs.
 */
static void
shared_adopt(const char *uri, const char *peer, cbl_conn *conn, cbl_tls *tls)
{
	struct shared	n;

	(void)pthread_once(&sloop_once, sloop_start);
	memset(&n, 0, sizeof(n));
	if (sloop == NULL || nshared >= POOL_MAX || cbl_conn_attach(conn,
	    sloop) != 0)
		return;
	n.p.conn = conn;
	n.p.tls = tls;
	n.p.since = now_us();
	n.users = 1;
	n.p.uri = strdup(uri);
	n.p.peer = peer != NULL ? strdup(peer) : NULL;
	pthread_mutex_lock(&pool_lock);
	if (nshared < POOL_MAX)
		shared[nshared++] = n;
	pthread_mutex_unlock(&pool_lock);
}

/*
 * A connection not to be used again: closed, or for a shared one,
 * closed once the requests on it now are done.
 */
static void
pool_drop(cbl_conn *conn, cbl_tls *tls)
{
	int	i;

	pthread_mutex_lock(&pool_lock);
	for (i = 0; i < nshared; i++)
		if (shared[i].p.conn == conn) {
			shared[i].users--;
			shared[i].dead = true;
			shared_drop(i);
			pthread_mutex_unlock(&pool_lock);
			return;
		}
	pthread_mutex_unlock(&pool_lock);
	cbl_conn_free(conn);
	cbl_tls_free(tls);
}

/*
 * An idle connection to uri, if one is there and still good: a live
 * read's when live, another's when not.
 */
static bool
pool_take(const char *uri, const char *peer, bool live, struct pooled *out)
{

	if (is_sctp(uri))
		return (shared_take(uri, peer, out));
	return (pool_take_own(uri, peer, live, out));
}

/* The same, of the connections that are not shared. */
static bool
pool_take_own(const char *uri, const char *peer, bool live,
    struct pooled *out)
{
	struct pollfd	pfd;
	uint64_t	now;
	int		i;
	bool		found;

	found = false;
	now = now_us();
	pthread_mutex_lock(&pool_lock);
	for (i = npool - 1; i >= 0; i--) {
		bool	mine, dead;

		mine = !found && strcmp(pool[i].uri, uri) == 0 && same(
		    pool[i].peer, peer) && (pool[i].box != NULL) == live;
		dead = now - pool[i].since > POOL_IDLE_US ||
		    !cbl_conn_is_open(pool[i].conn);
		if (!dead && mine) {
			/* Closed by the other end, or written to unasked. */
			pfd.fd = cbl_conn_fd(pool[i].conn);
			pfd.events = POLLIN;
			pfd.revents = 0;
			dead = pfd.fd == -1 || poll(&pfd, 1, 0) != 0;
		}
		if (!dead && !mine)
			continue;
		if (dead)
			pooled_close(&pool[i]);
		else {
			*out = pool[i];
			found = true;
		}
		pool[i] = pool[--npool];
	}
	pthread_mutex_unlock(&pool_lock);
	return (found);
}

/* Back for the next request; closed when there are enough already. */
static void
pool_give(const char *uri, const char *peer, cbl_conn *conn, cbl_tls *tls,
    struct tellbox *box)
{
	struct pooled	p;
	int		i, n;

	if (is_sctp(uri)) {
		box_free(box);
		if (!shared_give(uri, peer, conn, tls)) {
			cbl_conn_free(conn);
			cbl_tls_free(tls);
		}
		return;
	}

	memset(&p, 0, sizeof(p));
	p.conn = conn;
	p.tls = tls;
	p.box = box;
	p.since = now_us();
	if ((p.uri = strdup(uri)) == NULL || (peer != NULL && (p.peer =
	    strdup(peer)) == NULL)) {
		pooled_close(&p);
		return;
	}
	pthread_mutex_lock(&pool_lock);
	for (i = 0, n = 0; i < npool; i++)
		if (strcmp(pool[i].uri, uri) == 0)
			n++;
	if (npool < POOL_MAX && n < POOL_PER_HOST) {
		pool[npool++] = p;
		p.conn = NULL;
	}
	pthread_mutex_unlock(&pool_lock);
	if (p.conn != NULL)
		pooled_close(&p);
}

/* A server went, or is reached another way: its connections go. */
void
hosts_forget(const char *uri)
{
	int	i;

	watch_forget(uri);
	pthread_mutex_lock(&pool_lock);
	for (i = npool - 1; i >= 0; i--)
		if (strcmp(pool[i].uri, uri) == 0) {
			pooled_close(&pool[i]);
			pool[i] = pool[--npool];
		}
	for (i = nshared - 1; i >= 0; i--)
		if (strcmp(shared[i].p.uri, uri) == 0) {
			shared[i].dead = true;
			shared_drop(i);
		}
	pthread_mutex_unlock(&pool_lock);
}

/*
 * How often the console went to an agent: each call that reached one,
 * each connection taken for a stream or a subscription, each request
 * the subscriptions' threads make (hosts_count()); and how many reads
 * were answered from what the subscriptions hold instead.  Said when
 * the worker stops.
 */
static atomic_uint_fast64_t	tally_asked, tally_held;
static uint64_t			tally_t0;

void
hosts_count(bool held)
{

	atomic_fetch_add(held ? &tally_held : &tally_asked, 1);
}

void
hosts_tally(uint64_t *asked, uint64_t *held, uint64_t *secs)
{

	*asked = atomic_load(&tally_asked);
	*held = atomic_load(&tally_held);
	*secs = (now_us() - tally_t0) / 1000000;
}

/* At the worker's end: the requests to the agents, a minute's. */
void
hosts_tally_log(void)
{
	uint64_t	asked, held, secs;

	hosts_tally(&asked, &held, &secs);
	log_msg(LOG_INFO, "requests to agents: %ju in %ju s, %.1f a minute; "
	    "reads answered from subscriptions: %ju", (uintmax_t)asked,
	    (uintmax_t)secs, secs > 0 ? (double)asked * 60 / (double)secs :
	    0.0, (uintmax_t)held);
}

/*
 * Whom this thread acts for (console.h): what it asks a host is asked
 * for them alone, held there to their role (hosts_may()) and, for a
 * user, to the host's access rules (NACM, RFC 8341) by their name.  A
 * thread starts acting for no one, and asks nothing until told whom
 * for: a request's task its request's (web.c), one started with
 * hosts_thread() its starter's, and a path that acts for no one the
 * console itself, by saying so (hosts_act_console()).
 */
static _Thread_local struct principal	acting;
static _Thread_local char		acting_user[USER_NAME_LEN];

/*
 * Who it acts for, as the agent knows them (principal_nacm()): a user
 * by name, a read token as NACM_TOKEN_READ, a write token as its maker;
 * "": the console, the connection's user.
 */
#define	ACTING_USER	((const char *)acting_user)

void
hosts_act(const struct principal *p)
{

	if (p != NULL)
		acting = *p;
	else
		memset(&acting, 0, sizeof(acting));
	(void)principal_nacm(&acting, acting_user, sizeof(acting_user));
	(void)cbl_thread_set_user(ACTING_USER[0] != '\0' ? ACTING_USER :
	    NULL);
}

/*
 * For no one: what the console does by itself (its own polls, the
 * notifier's reads, the hosts' roles synchronized), every host's to do.
 * Only such a path says so.
 */
void
hosts_act_console(void)
{
	struct principal	p;

	memset(&p, 0, sizeof(p));
	p.kind = P_CONSOLE;
	hosts_act(&p);
}

void
hosts_acting(struct principal *p)
{

	*p = acting;
}

/* What it asks from now on needs at least need on each host. */
void
hosts_need(enum role need)
{

	if (acting.need < (int)need)
		acting.need = (int)need;
}

/*
 * May this thread ask the agent at uri for what needs need: NULL, or
 * why not.
 */
static const char *
hosts_may(const char *uri, enum role need)
{
	static _Thread_local char	why[256];

	if (principal_reach(&acting, uri, need, why, sizeof(why)))
		return (NULL);
	/* For no one: a path of the console's that names no principal, a
	 * fault of ours, which is to be seen. */
	if (acting.kind == P_NONE)
		log_msg(LOG_ERR, "%s: %s", uri, why);
	return (why);
}

/*
 * Who the console is to an agent when it acts for no one (a poll, a
 * schedule): NACM's user "console", in group admin by the agent's
 * default rules; never for a user or a token, said as theirs above.
 * Said on every connection, below a thread's acting user; so the console
 * is never the agent's recovery session, not even as root over the local
 * agent's unix socket.
 */
#define	CONSOLE_USER	NACM_CONSOLE

/* web.h's: this thread acting for one. */
void
web_act(const struct principal *p)
{

	hosts_act(p);
}

struct acting_start {
	void			*(*fn)(void *);
	void			*arg;
	struct principal	 who;
};

static void *
acting_run(void *p)
{
	struct acting_start	s = *(struct acting_start *)p;

	free(p);
	hosts_act(&s.who);
	return (s.fn(s.arg));
}

/* pthread_create(3) of a thread that acts for who. */
int
hosts_thread_as(pthread_t *tid, void *(*fn)(void *), void *arg,
    const struct principal *who)
{
	struct acting_start	*s;
	int			 error;

	if ((s = malloc(sizeof(*s))) == NULL)
		return (ENOMEM);
	s->fn = fn;
	s->arg = arg;
	s->who = *who;
	if ((error = pthread_create(tid, NULL, acting_run, s)) != 0)
		free(s);
	return (error);
}

/* The same, for whom this one acts for. */
int
hosts_thread(pthread_t *tid, void *(*fn)(void *), void *arg)
{

	return (hosts_thread_as(tid, fn, arg, &acting));
}

/*
 * A connection to an agent for something that is not a call: one kept
 * from before or a new one.  NULL, or why not.  hosts_release() gives
 * it back, or closes it when it is not to be trusted any more.
 */
const char *
hosts_connect(const char *uri, const char *peer, cbl_conn **connp,
    cbl_tls **tlsp)
{
	struct pooled	 kept;
	const char	*msg;

	*connp = NULL;
	*tlsp = NULL;
	if ((msg = hosts_may(uri, ROLE_VIEWER)) != NULL)
		return (msg);
	hosts_count(false);
	/* Not a shared one: see above. */
	if (pool_take_own(uri, peer, false, &kept)) {
		free(kept.uri);
		free(kept.peer);
		*connp = kept.conn;
		*tlsp = kept.tls;
		return (NULL);
	}
	return (hosts_dial(uri, peer, connp, tlsp));
}

/*
 * A host just enrolled: the console's roles synchronized to its access
 * rules on the first connection that reaches its agent (which
 * arcana-enrol starts after the console answered it), as the console,
 * with the names as they were at the enrolment; once.  Kept in memory:
 * a console restarted before that leaves it to Settings, AAA, Roles.
 */
#define	PENDING_MAX	16

struct nacm_pending {
	char	*uri;
	char	*owners[USERS_SYNC_MAX];
	size_t	 nowners;
	char	*users[USERS_SYNC_MAX];
	size_t	 nusers;
	char	*ops[USERS_SYNC_MAX];
	size_t	 nops;
};

static pthread_mutex_t		 pending_lock = PTHREAD_MUTEX_INITIALIZER;
static struct nacm_pending	*pending[PENDING_MAX];
static int			 npending;

static void
pending_free(struct nacm_pending *p)
{
	size_t	i;

	for (i = 0; i < p->nowners; i++)
		free(p->owners[i]);
	for (i = 0; i < p->nusers; i++)
		free(p->users[i]);
	for (i = 0; i < p->nops; i++)
		free(p->ops[i]);
	free(p->uri);
	free(p);
}

void
hosts_nacm_sync_later(const char *uri)
{
	struct nacm_pending	*p;
	char			 sid[16];

	p = xcalloc(1, sizeof(*p));
	p->uri = xstrdup(uri);
	p->nowners = users_names(p->owners, USERS_SYNC_MAX, true);
	p->nusers = users_names(p->users, USERS_SYNC_MAX, false);
	if (servers_id_of(uri, sid, sizeof(sid)))
		p->nops = users_operators(p->ops, USERS_SYNC_MAX, sid);
	pthread_mutex_lock(&pending_lock);
	if (npending == PENDING_MAX)
		pending_free(pending[--npending]);
	pending[npending++] = p;
	pthread_mutex_unlock(&pending_lock);
}

/* The server reached at from is reached at to now: so is what waits. */
void
hosts_nacm_sync_moved(const char *from, const char *to)
{
	int	i;

	pthread_mutex_lock(&pending_lock);
	for (i = 0; i < npending; i++)
		if (strcmp(pending[i]->uri, from) == 0) {
			free(pending[i]->uri);
			pending[i]->uri = xstrdup(to);
		}
	pthread_mutex_unlock(&pending_lock);
}

/* Connected to uri's agent: its roles synchronized, when it waits for it. */
static void
pending_sync(const char *uri, cbl_conn *conn)
{
	struct nacm_pending	*p;
	ucl_object_t		*out;
	char			 err[256];
	int			 i;

	p = NULL;
	pthread_mutex_lock(&pending_lock);
	for (i = 0; i < npending; i++)
		if (strcmp(pending[i]->uri, uri) == 0) {
			p = pending[i];
			pending[i] = pending[--npending];
			break;
		}
	pthread_mutex_unlock(&pending_lock);
	if (p == NULL)
		return;
	(void)cbl_thread_set_user(NULL);
	out = NULL;
	if (ytrans_nacm_sync(conn, p->owners, p->nowners, p->users, p->nusers,
	    p->ops, p->nops, nacm_exec_deny(), &out, err, sizeof(err)) == 0)
		log_msg(LOG_NOTICE, "%s: the console's roles synchronized to its "
		    "access rules: %s", uri, ucl_str(out, "result") != NULL ?
		    ucl_str(out, "result") : "?");
	else
		log_msg(LOG_NOTICE, "%s: the console's roles not synchronized to "
		    "its access rules: %s: synchronize them from Settings, AAA, "
		    "Roles", uri, err);
	ucl_object_unref(out);
	(void)cbl_thread_set_user(ACTING_USER[0] != '\0' ? ACTING_USER :
	    NULL);
	pending_free(p);
}

/* A new connection to an agent. */
static const char *
hosts_dial(const char *uri, const char *peer, cbl_conn **connp,
    cbl_tls **tlsp)
{
	cbl_conn	*conn;
	cbl_tls		*tls;
	const char	*msg;
	int		 error;

	*connp = NULL;
	*tlsp = NULL;
	conn = NULL;
	tls = NULL;
	if ((error = cbl_conn_new(ctx, uri, 0, &conn)) != 0)
		return (strerror(error));
	(void)cbl_conn_set_user(conn, CONSOLE_USER);
	if (strncmp(uri, "unix:", 5) != 0) {
		if (cfg.tls_ca == NULL || cfg.tls_cert == NULL ||
		    cfg.tls_key == NULL) {
			cbl_conn_free(conn);
			return ("no tls { ca cert key } in web.conf");
		}
		if (cbl_tls_new(&tls) != 0 ||
		    cbl_tls_set_cert(tls, cfg.tls_cert, cfg.tls_key) != 0 ||
		    cbl_tls_set_ca(tls, cfg.tls_ca, NULL) != 0 ||
		    (peer != NULL && cbl_tls_set_peer_name(tls, peer) != 0)) {
			cbl_conn_free(conn);
			cbl_tls_free(tls);
			return ("the console's certificate could not be used");
		}
		(void)cbl_conn_set_tls(conn, tls);
	}
	if (cbl_conn_connect(conn) != 0) {
		/* The words are the connection's: said before it goes. */
		static _Thread_local char	why[256];

		msg = cbl_conn_errstr(conn);
		snprintf(why, sizeof(why), "%s", msg != NULL && msg[0] !=
		    '\0' ? msg : "cannot connect");
		cbl_conn_free(conn);
		cbl_tls_free(tls);
		return (why);
	}
	pending_sync(uri, conn);
	/* Another agent may answer there now: its schema checked again. */
	ycache_stale(uri);
	*connp = conn;
	*tlsp = tls;
	return (NULL);
}

void
hosts_release(const char *uri, const char *peer, cbl_conn *conn, cbl_tls *tls,
    bool good)
{

	/* A stream's own SCTP association may be the shared one after. */
	if (good && cbl_conn_is_open(conn))
		pool_give(uri, peer, conn, tls, NULL);
	else
		pool_drop(conn, tls);
}

/*
 * The shared connection to a host, for streams: on the loop, which runs
 * their callbacks, with this one user more; over SCTP the association
 * the requests share, on TCP or a local socket one kept for streams.
 * NULL, or why not.  hosts_shared_done() says this user is done.
 */
const char *
hosts_shared(const char *uri, const char *peer, cbl_conn **connp)
{
	struct pooled	 kept;
	cbl_conn	*conn;
	cbl_tls		*tls;
	const char	*msg;

	*connp = NULL;
	if ((msg = hosts_may(uri, ROLE_VIEWER)) != NULL)
		return (msg);
	hosts_count(false);
	if (shared_wait(uri, peer, &kept)) {
		free(kept.uri);
		free(kept.peer);
		*connp = kept.conn;
		return (NULL);
	}
	/* Made here, not taken from the pool of those of their own. */
	if ((msg = hosts_dial(uri, peer, &conn, &tls)) != NULL) {
		making_done(uri, peer);
		return (msg);
	}
	shared_adopt(uri, peer, conn, tls);
	making_done(uri, peer);
	pthread_mutex_lock(&pool_lock);
	for (int i = 0; i < nshared; i++)
		if (shared[i].p.conn == conn) {
			pthread_mutex_unlock(&pool_lock);
			*connp = conn;
			return (NULL);
		}
	pthread_mutex_unlock(&pool_lock);
	/* Not on the loop: no stream can run on it. */
	cbl_conn_free(conn);
	cbl_tls_free(tls);
	return ("no room for another connection");
}

/* A stream's user is done with the shared connection; bad: it fails. */
void
hosts_shared_done(cbl_conn *conn, bool good)
{
	int	i;

	pthread_mutex_lock(&pool_lock);
	for (i = 0; i < nshared; i++)
		if (shared[i].p.conn == conn) {
			shared[i].users--;
			shared[i].p.since = now_us();
			if (!good || !cbl_conn_is_open(conn))
				shared[i].dead = true;
			if (shared[i].dead)
				shared_drop(i);
			break;
		}
	pthread_mutex_unlock(&pool_lock);
}

int
hosts_init(void)
{
	int	error;

	tally_t0 = now_us();
	if ((error = cbl_ctx_new(&ctx)) != 0) {
		log_msg(LOG_ERR, "cbl_ctx_new: %s", strerror(error));
		return (-1);
	}
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_FRAME, CBLINK_MAX_FRAME);
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_ATTRS, CBLINK_MAX_ATTRS);
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_DEPTH, CBLINK_MAX_DEPTH);
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_REQUEST_MS, CBLINK_TIMEOUT_MS);
	return (0);
}

static void
call_free_vars(struct call *c)
{
	size_t	i;

	for (i = 0; i < c->nvars; i++) {
		free((char *)(uintptr_t)c->vars[i].key);
		free((char *)(uintptr_t)c->vars[i].value);
	}
	free(c->vars);
	c->vars = NULL;
	c->nvars = 0;
}

static ucl_object_t *
step_object(int id, int parent, const char *kind, const char *label,
    const char *detail, bool ok, uint64_t us)
{
	ucl_object_t	*o;

	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "id", ucl_object_fromint(id));
	put(o, "parent", ucl_object_fromint(parent));
	put_str(o, "kind", kind);
	put_str(o, "label", label);
	put_str(o, "detail", detail);
	put_str(o, "status", ok ? "ok" : "failed");
	put(o, "duration_us", ucl_object_fromint((int64_t)us));
	return (o);
}

/*
 * A step of the daemon's, as the trace has it: under the console's
 * three (the API call, the session check, the cblink request), its id
 * three more than the daemon's, the same live and in the whole trace.
 */
static ucl_object_t *
agent_step(const struct arcana_jobs_step *v)
{
	ucl_object_t	*o;

	o = step_object((int)v->id + 3, v->parent < 0 ? 2 : v->parent + 3,
	    v->kind < nitems(kind_names) ? kind_names[v->kind] : "lib",
	    v->label, v->detail, true, v->duration);
	/* step_object() put one already: replaced, not a second key, which
	 * UCL keeps as an array and JSON cannot have. */
	ucl_object_replace_key(o, ucl_object_fromstring(v->status <
	    nitems(status_names) ? status_names[v->status] : "incomplete"),
	    "status", 0, true);
	if (v->argv.n > 0) {
		put(o, "argv", strs(v->argv.v, v->argv.n));
		put(o, "exit", ucl_object_fromint(v->exit));
		put(o, "output", output(&v->output));
		put(o, "error_output", output(&v->error_output));
	}
	return (o);
}

/*
 * A step the host tells while a live read runs (arcana-jobs' steps, on
 * group notify): on the reading thread, inside its request, which is the
 * box's call.  Another notification is not the box's.
 */
static void
step_rx(cbl_conn *conn, cbl_msg *msg, void *arg)
{
	const struct arcana_jobs_step	*v;
	struct tellbox			*box = arg;
	ucl_object_t			*o;
	unsigned char			*text;
	cbl_yarena			*a;
	size_t				 i, n;

	(void)conn;
	if (box->c == NULL || box->c->on_step == NULL ||
	    (a = cbl_yarena_new()) == NULL)
		return;
	v = yh_steps_of(msg, a, &n);
	for (i = 0; v != NULL && i < n; i++) {
		o = agent_step(&v[i]);
		if ((text = ucl_object_emit(o, UCL_EMIT_JSON_COMPACT)) !=
		    NULL) {
			box->c->on_step((const char *)text, box->c->step_arg);
			free(text);
		}
		ucl_object_unref(o);
	}
	cbl_yarena_free(a);
}

/*
 * The agent's steps of a request, heard while it runs (arcana-jobs'
 * steps, on group notify): each step by its number, its last word kept,
 * copied (the notification's go with it).  Not over SCTP's shared association,
 * whose steps are every request's: the trace is the console's alone
 * there.
 */
struct ysteps {
	pthread_mutex_t	 lock;
	struct arcana_jobs_step	*v;
	size_t			 n;
	cbl_sub			*sub;
	bool		 dirty;	/* steps may still come: not kept */
};

static void
ystep_free(struct arcana_jobs_step *s)
{

	free((void *)(uintptr_t)s->label);
	free((void *)(uintptr_t)s->detail);
	for (size_t i = 0; i < s->argv.n; i++)
		free((void *)(uintptr_t)s->argv.v[i]);
	free((void *)(uintptr_t)s->argv.v);
	free((void *)(uintptr_t)s->output.p);
	free((void *)(uintptr_t)s->error_output.p);
}

static const void *
ybytes(const struct cbl_bytes *b)
{
	void	*p;

	if (b->len == 0 || (p = malloc(b->len)) == NULL)
		return (NULL);
	memcpy(p, b->p, b->len);
	return (p);
}

static void
ystep_rx(cbl_conn *conn, cbl_msg *msg, void *arg)
{
	const struct arcana_jobs_step	*v;
	struct ysteps			*ys = arg;
	struct arcana_jobs_step		*d, *nv;
	const struct arcana_jobs_step	*s;
	const char			**argv;
	cbl_yarena			*a;
	size_t				 k, n;

	(void)conn;
	if ((a = cbl_yarena_new()) == NULL)
		return;
	if ((v = yh_steps_of(msg, a, &n)) == NULL) {
		cbl_yarena_free(a);
		return;
	}
	pthread_mutex_lock(&ys->lock);
	for (size_t i = 0; i < n; i++) {
		s = &v[i];
		for (k = 0; k < ys->n && ys->v[k].id != s->id; k++)
			;
		if (k == ys->n) {
			if ((nv = reallocarray(ys->v, ys->n + 1,
			    sizeof(*nv))) == NULL)
				break;
			ys->v = nv;
			ys->n++;
		} else
			ystep_free(&ys->v[k]);
		d = &ys->v[k];
		*d = *s;
		d->label = s->label != NULL ? strdup(s->label) : NULL;
		d->detail = s->detail != NULL ? strdup(s->detail) : NULL;
		argv = calloc(s->argv.n + 1, sizeof(*argv));
		for (size_t m = 0; argv != NULL && m < s->argv.n; m++)
			argv[m] = strdup(s->argv.v[m]);
		d->argv.v = argv;
		d->argv.n = argv != NULL ? s->argv.n : 0;
		d->output.p = ybytes(&s->output);
		d->output.len = d->output.p != NULL ? s->output.len : 0;
		d->error_output.p = ybytes(&s->error_output);
		d->error_output.len = d->error_output.p != NULL ?
		    s->error_output.len : 0;
	}
	pthread_mutex_unlock(&ys->lock);
	cbl_yarena_free(a);
}

/*
 * The host's steps heard for the call's trace (a live read's box hears
 * them already).
 */
static void
ysteps_begin(cbl_conn *conn, const struct call *c, struct ysteps *ys)
{

	if (ys->sub == NULL && c->on_step == NULL && !is_sctp(c->uri))
		(void)cbl_subscribe(conn, "cblink.yang", "notify",
		    ystep_rx, ys, &ys->sub);
}

static int
ystep_cmp(const void *a, const void *b)
{
	uint32_t	x = ((const struct arcana_jobs_step *)a)->id;
	uint32_t	y = ((const struct arcana_jobs_step *)b)->id;

	return (x < y ? -1 : x > y);
}

/*
 * No more heard; those heard in order, *vp and *np.  cblink's
 * unsubscribe does not wait for the host: its answer, and a step told
 * meanwhile, would come later to the next request on the connection,
 * unasked, and the pool closes such a one.  A ping after it answers
 * after them; without its answer the connection is not kept.
 */
static void
ysteps_end(cbl_conn *conn, struct ysteps *ys,
    const struct arcana_jobs_step **vp, size_t *np)
{

	if (ys->sub != NULL) {
		(void)cbl_unsubscribe(ys->sub);
		ys->sub = NULL;
		ys->dirty = cbl_ping(conn, 5000) != 0;
	}
	pthread_mutex_lock(&ys->lock);
	if (ys->n > 0)
		qsort(ys->v, ys->n, sizeof(*ys->v), ystep_cmp);
	*vp = ys->v;
	*np = ys->n;
	pthread_mutex_unlock(&ys->lock);
}

static void
ysteps_free(struct ysteps *ys)
{

	if (ys->sub != NULL)
		(void)cbl_unsubscribe(ys->sub);
	for (size_t i = 0; i < ys->n; i++)
		ystep_free(&ys->v[i]);
	free(ys->v);
	pthread_mutex_destroy(&ys->lock);
}

/*
 * The console's steps (the API call, the session check, the cblink
 * request) with the daemon's trace under the request.
 */
static ucl_object_t *
trace_object(struct call *c, const struct arcana_jobs_step *v, size_t n,
    const char *calldetail, bool callok, uint64_t callus)
{
	ucl_object_t	*a;
	const char	*fn;
	char		 label[64];
	size_t		 i;
	bool		 ok;

	fn = c->op < nitems(op_names) && op_names[c->op] != NULL ?
	    op_names[c->op] : "get";
	snprintf(label, sizeof(label), "libcblink YANG %s", fn);
	ok = callok;
	for (i = 0; i < n; i++)
		if (v[i].parent < 0 && v[i].status !=
		    ARCANA_JOBS_STEP_STATUS_OK)
			ok = false;
	a = ucl_object_typed_new(UCL_ARRAY);
	ucl_array_append(a, step_object(0, -1, "api", c->route, c->sname, ok,
	    now_us() - c->t0));
	/* A workflow's call is the console's own: no session asked. */
	if (strncmp(c->route, "workflow ", 9) == 0)
		ucl_array_append(a, step_object(1, 0, "auth", "workflow",
		    "the console's own run, no session", true, 0));
	else
		ucl_array_append(a, step_object(1, 0, "auth", "session check",
		    "WebAuthn session cookie", true, c->auth_us));
	ucl_array_append(a, step_object(2, 0, "lib", label, calldetail,
	    callok, callus));
	for (i = 0; i < n; i++)
		ucl_array_append(a, agent_step(&v[i]));
	return (a);
}

/*
 * The arcana-agent this console hands to hosts: the one a host built
 * for it from agent_source, once there is one, and otherwise the one
 * installed with it.
 */
struct agent_file {
	struct stat	 st;
	char		 path[MAXPATHLEN];
	bool		 built;
};

#define	AGENT_VERSIONS	"agent/version"
#define	AGENT_BUILD_LOCK "agent-build.lock"

static bool
agent_select(struct agent_file *file)
{
	struct stat	installed;

	/*
	 * The one a host built, unless the one installed with the console
	 * is newer: after the console itself was updated, that is the
	 * agent of its version, and the built one is of the one before.
	 */
	snprintf(file->path, sizeof(file->path), "%s/agent/arcana-agent",
	    cfg.datadir);
	file->built = cfg.agent_source != NULL && stat(file->path, &file->st)
	    == 0 && (stat(cfg.agent_binary, &installed) == -1 ||
	    file->st.st_mtim.tv_sec >= installed.st_mtim.tv_sec);
	if (file->built)
		return (true);
	if (strlcpy(file->path, cfg.agent_binary, sizeof(file->path)) >=
	    sizeof(file->path)) {
		errno = ENAMETOOLONG;
		return (false);
	}
	return (stat(file->path, &file->st) == 0);
}

static bool
agent_same_stat(const struct stat *a, const struct stat *b)
{

	return (a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	    a->st_size == b->st_size && timespeccmp(&a->st_mtim, &b->st_mtim,
	    ==) && timespeccmp(&a->st_ctim, &b->st_ctim, ==));
}

/*
 * Returns what is wrong, or NULL with the program, to be freed, and its
 * SHA-256 in hex.
 */
static const char *
agent_binary(const struct agent_file *file, uint8_t **binp, size_t *lenp,
    char sha[65])
{
	struct stat	 sb;
	unsigned char	 md[EVP_MAX_MD_SIZE];
	uint8_t		*bin;
	ssize_t		 n;
	size_t		 off;
	unsigned int	 i, mdlen;
	int		 fd;

	if ((fd = open(file->path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)) == -1)
		return (errno == ENOENT ? "the console has no arcana-agent to "
		    "send: agent_binary in web.conf names none" :
		    "the console cannot read its arcana-agent");
	if (fstat(fd, &sb) == -1 || !agent_same_stat(&file->st, &sb) ||
	    !S_ISREG(sb.st_mode) || sb.st_size == 0 ||
	    sb.st_size > ZPROG_MAX_PROGRAM || (bin = malloc((size_t)sb.st_size)) ==
	    NULL) {
		close(fd);
		return ("the console's arcana-agent is not a program an "
		    "update can carry");
	}
	for (off = 0; off < (size_t)sb.st_size; off += (size_t)n)
		if ((n = read(fd, bin + off, (size_t)sb.st_size - off)) <= 0)
			break;
	if (off < (size_t)file->st.st_size || fstat(fd, &sb) == -1 ||
	    !agent_same_stat(&file->st, &sb) || EVP_Digest(bin, off, md, &mdlen,
	    EVP_sha256(), NULL) != 1) {
		close(fd);
		free(bin);
		return ("the console cannot read its arcana-agent");
	}
	close(fd);
	for (i = 0; i < mdlen; i++)
		snprintf(sha + 2 * i, 3, "%02x", md[i]);
	*binp = bin;
	*lenp = off;
	return (NULL);
}

/* What "<program> -V" prints after "arcana-agent ", or nothing. */
static void
version_of(const char *path, char *buf, size_t len)
{
	posix_spawn_file_actions_t	 fa;
	char				*argv[3], *env[1] = { NULL };
	char				 out[128];
	ssize_t				 n;
	pid_t				 pid;
	int				 p[2], status;

	buf[0] = '\0';
	if (pipe2(p, O_CLOEXEC) == -1)
		return;
	argv[0] = (char *)(uintptr_t)path;
	argv[1] = (char *)(uintptr_t)"-V";
	argv[2] = NULL;
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null",
	    O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&fa, p[1], STDOUT_FILENO);
	posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null",
	    O_WRONLY, 0);
	posix_spawn_file_actions_addclosefrom_np(&fa, STDERR_FILENO + 1);
	if (posix_spawn(&pid, path, &fa, NULL, argv, env) == 0) {
		close(p[1]);
		p[1] = -1;
		if ((n = read(p[0], out, sizeof(out) - 1)) > 0) {
			out[n] = '\0';
			out[strcspn(out, "\n")] = '\0';
			if (strncmp(out, "arcana-agent ", 13) == 0)
				strlcpy(buf, out + 13, len);
		}
		while (waitpid(pid, &status, 0) == -1 && errno == EINTR)
			;
	}
	posix_spawn_file_actions_destroy(&fa);
	close(p[0]);
	if (p[1] != -1)
		close(p[1]);
}

/* Older saved builds have only a single line of text in this file. */
static bool
agent_built_version(const char *sha, char *version, size_t len)
{
	struct ucl_parser	*p;
	ucl_object_t		*versions;
	const char		*value;
	char			 path[MAXPATHLEN], data[1024];
	FILE			*fp;
	size_t			 n;
	bool			 ok;

	version[0] = '\0';
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, AGENT_VERSIONS);
	if ((fp = fopen(path, "r")) == NULL)
		return (errno == ENOENT);
	n = fread(data, 1, sizeof(data) - 1, fp);
	ok = !ferror(fp);
	fclose(fp);
	if (!ok)
		return (false);
	data[n] = '\0';
	if (data[0] != '{') {
		data[strcspn(data, "\n")] = '\0';
		strlcpy(version, data, len);
		return (true);
	}
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	ok = ucl_parser_add_string(p, data, n);
	if (ok) {
		versions = ucl_parser_get_object(p);
		if ((value = ucl_str(versions, sha)) != NULL)
			strlcpy(version, value, len);
		ucl_object_unref(versions);
	}
	ucl_parser_free(p);
	return (ok);
}

/* A host-built binary need not run here. Use the version the host reported. */
static void
agent_file_version(const struct agent_file *file, const char *sha,
    char *version, size_t len)
{
	struct stat	sb;

	version[0] = '\0';
	if (stat(file->path, &sb) == -1 || !agent_same_stat(&file->st, &sb))
		return;
	if (file->built)
		(void)agent_built_version(sha, version, len);
	else
		version_of(file->path, version, len);
	if (stat(file->path, &sb) == -1 || !agent_same_stat(&file->st, &sb))
		version[0] = '\0';
}

struct agent_probe {
	struct task		 task;
	struct agent_file	 file;
	struct agent_info	 info;
};

struct agent_waiter {
	TAILQ_ENTRY(agent_waiter) link;
	struct http_request	 *req;
};

static struct agent_probe *agent_probe;
static TAILQ_HEAD(, agent_waiter) agent_waiters =
    TAILQ_HEAD_INITIALIZER(agent_waiters);
/* Only the request loop reads or publishes the health cache. */
static struct {
	struct agent_file	file;
	struct agent_info	info;
	time_t			read_at;
} agent_health;

static int
agent_probe_run(struct task *task)
{
	struct agent_probe	*p = (struct agent_probe *)task;
	uint8_t			*bin;
	size_t			 len;

	if (agent_binary(&p->file, &bin, &len, p->info.sha) == NULL) {
		free(bin);
		agent_file_version(&p->file, p->info.sha, p->info.version,
		    sizeof(p->info.version));
	}
	return (WEB_OK);
}

void
api_health_free(struct http_request *req)
{
	struct agent_waiter	*w;

	if ((w = req->hdlr_extra) == NULL)
		return;
	TAILQ_REMOVE(&agent_waiters, w, link);
	req->hdlr_extra = NULL;
	free(w);
}

static void
agent_probe_done(struct task *task)
{
	struct agent_probe	*p = (struct agent_probe *)task;
	struct http_request	*req;

	agent_health.file = p->file;
	agent_health.info = p->info;
	agent_health.read_at = time(NULL);
	task_destroy(task);
	free(p);
	agent_probe = NULL;
	while (!TAILQ_EMPTY(&agent_waiters)) {
		req = TAILQ_FIRST(&agent_waiters)->req;
		api_health_free(req);
		http_request_wakeup(req);
	}
}

bool
agent_health_info(struct http_request *req, struct agent_info *info)
{
	struct agent_file	 file;
	struct agent_waiter	*w;

	if (!agent_select(&file)) {
		*info = (struct agent_info){0};
		return (true);
	}
	/* Give the waiting readers a failed result and let later polls retry. */
	if ((agent_health.info.sha[0] != '\0' || time(NULL) -
	    agent_health.read_at <= 1) && file.built == agent_health.file.built &&
	    strcmp(file.path, agent_health.file.path) == 0 &&
	    agent_same_stat(&file.st, &agent_health.file.st)) {
		*info = agent_health.info;
		return (true);
	}
	w = xcalloc(1, sizeof(*w));
	w->req = req;
	req->hdlr_extra = w;
	TAILQ_INSERT_TAIL(&agent_waiters, w, link);
	http_request_sleep(req);
	if (agent_probe == NULL) {
		agent_probe = xcalloc(1, sizeof(*agent_probe));
		agent_probe->file = file;
		task_create(&agent_probe->task, agent_probe_run);
		task_bind_callback(&agent_probe->task, agent_probe_done);
		task_run(&agent_probe->task);
	}
	return (false);
}

/* Keep the installed build's entry until the next program is in place. */
static int
agent_save_versions(const char *path, const char *sha, const char *version)
{
	struct agent_file	 old = {0};
	ucl_object_t		*versions;
	unsigned char		*json;
	uint8_t			*bin;
	char			 oldsha[65], ver[64];
	size_t			 len;
	int			 rc;

	strlcpy(old.path, path, sizeof(old.path));
	oldsha[0] = '\0';
	if (stat(path, &old.st) == 0) {
		if (S_ISREG(old.st.st_mode) && old.st.st_size > 0 &&
		    old.st.st_size <= ZPROG_MAX_PROGRAM) {
			if (agent_binary(&old, &bin, &len, oldsha) != NULL)
				return (-1);
			free(bin);
		}
	} else if (errno != ENOENT)
		return (-1);
	versions = ucl_object_typed_new(UCL_OBJECT);
	if (oldsha[0] != '\0' && strcmp(sha, oldsha) != 0) {
		if (!agent_built_version(oldsha, ver, sizeof(ver))) {
			ucl_object_unref(versions);
			return (-1);
		}
		put_str(versions, oldsha, ver);
	}
	strlcpy(ver, version != NULL ? version : "", sizeof(ver));
	ver[strcspn(ver, "\n")] = '\0';
	put_str(versions, sha, ver);
	json = ucl_object_emit(versions, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(versions);
	if (json == NULL)
		return (-1);
	rc = store_write(AGENT_VERSIONS, json, strlen((char *)json));
	free(json);
	return (rc);
}

/* Publish the program after its version is available by SHA-256. */
static const char *
agent_keep(const void *bin, size_t len, const char *sha, const char *version)
{
	char		 dir[MAXPATHLEN], tmp[MAXPATHLEN], path[MAXPATHLEN];
	const char	*why;
	int		 fd, dirfd, lock;

	if (snprintf(dir, sizeof(dir), "%s/agent", cfg.datadir) >=
	    (int)sizeof(dir) || snprintf(tmp, sizeof(tmp), "%s/arcana-agent.new",
	    dir) >= (int)sizeof(tmp))
		return ("the console agent directory path is too long");
	snprintf(path, sizeof(path), "%s/arcana-agent", dir);
	if ((lock = store_local_lock(AGENT_BUILD_LOCK)) == -1)
		return ("the console cannot lock its Agent build");
	why = NULL;
	if ((mkdir(dir, 0755) == -1 && errno != EEXIST) || (dirfd = open(dir,
	    O_RDONLY | O_DIRECTORY | O_CLOEXEC)) == -1) {
		why = "the console cannot open its agent directory";
		goto unlock;
	}
	(void)unlink(tmp);
	if ((fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) == -1) {
		why = "the console cannot write the program";
		goto close_dir;
	}
	if (write(fd, bin, len) != (ssize_t)len || fchmod(fd, 0755) == -1 ||
	    fsync(fd) == -1)
		why = "the console cannot write the program";
	if (close(fd) == -1)
		why = "the console cannot write the program";
	if (why == NULL && (agent_save_versions(path, sha, version) != 0 ||
	    fsync(dirfd) == -1))
		why = "the console cannot save the program version";
	if (why == NULL && rename(tmp, path) == -1)
		why = "the console cannot put the program in place";
	if (why != NULL)
		(void)unlink(tmp);
close_dir:
	close(dirfd);
unlock:
	close(lock);
	return (why);
}

/*
 * In a call's task: a host's bundle, its secrets too, from config-export
 * there, malloc(3)ed into *out; NULL, or why not.
 */
static const char *
bundle_of(const char *uri, const char *peer, char **out)
{
	static _Thread_local char	 why[300];
	ucl_object_t			*b;
	cbl_conn			*conn;
	cbl_tls				*tls;
	const char			*msg;
	char				 err[256];
	int				 error;

	*out = NULL;
	if ((msg = hosts_connect(uri, peer, &conn, &tls)) != NULL) {
		snprintf(why, sizeof(why), "the host the bundle is read from: "
		    "%s", msg);
		return (why);
	}
	/* Its files, not its keys: a host's identity (WireGuard's and
	 * strongSwan's private keys, the agent's own) stays its own; the
	 * host applied to keeps or makes its own.  arcana-agent's
	 * config-export (yhostjson.c). */
	if ((error = yh_config_export(conn, false, &b, err, sizeof(err))) !=
	    0) {
		snprintf(why, sizeof(why), "the host the bundle is read from: "
		    "%s", err[0] != '\0' ? err : strerror(error));
		hosts_release(uri, peer, conn, tls, error == EIO);
		return (why);
	}
	if ((*out = (char *)ucl_object_emit(b, UCL_EMIT_JSON_COMPACT)) ==
	    NULL)
		snprintf(why, sizeof(why), "no memory");
	else
		why[0] = '\0';
	ucl_object_unref(b);
	hosts_release(uri, peer, conn, tls, true);
	return (why[0] != '\0' ? why : NULL);
}

/*
 * What an action of the fleet's update answered (yhostjson.c), into
 * top: data's keys, ok; or a fetch the server refused, its words as the
 * error beside what it showed; true.  Another error is the call's:
 * false.  data is taken.
 */
static bool
fetch_put(ucl_object_t *top, int error, ucl_object_t *data,
    const char *why, bool *okp)
{
	const ucl_object_t	*v;
	ucl_object_iter_t	 it = NULL;

	if (error != 0 && (error != EPERM || data == NULL)) {
		ucl_object_unref(data);
		return (false);
	}
	while (data != NULL && (v = ucl_object_iterate(data, &it, true)) !=
	    NULL)
		put(top, ucl_object_key(v), ucl_object_ref(v));
	ucl_object_unref(data);
	*okp = error == 0;
	if (error != 0)
		put_str(top, "error", why);
	return (true);
}

/*
 * A job's read with its trace, kept a while: a running job's for a
 * second, whatever number of pages poll it; one that ended for as long
 * as there is room.  A job's trace is its read action's alone, which no
 * subscription carries; an unconfirmed one is read each time, the read
 * being what confirms it.
 */
#define	JOBCACHE	32
#define	JOBCACHE_US	1000000
struct jobread {
	char		 host[256];	/* its server, else its URI */
	char		 user[USER_NAME_LEN];
	uint64_t	 id;
	char		*json;
	uint64_t	 at;
	bool		 ended;
};
static struct jobread	jobcache[JOBCACHE];
static pthread_mutex_t	jobcache_lock = PTHREAD_MUTEX_INITIALIZER;

/* Whose job: a call of the console's own (self_call()) has no server,
 * its host the URI, each host's ids its own. */
static const char *
jobcache_host(const struct call *c)
{

	return (c->sid[0] != '\0' || c->uri == NULL ? c->sid : c->uri);
}

static char *
jobcache_get(const struct call *c)
{
	struct jobread	*j;
	char		*json = NULL;
	uint64_t	 now = now_us();

	pthread_mutex_lock(&jobcache_lock);
	for (size_t i = 0; i < nitems(jobcache); i++) {
		j = &jobcache[i];
		if (j->json != NULL && j->id == c->jobid && strcmp(j->host,
		    jobcache_host(c)) == 0 && strcmp(j->user, ACTING_USER) ==
		    0 &&
		    (j->ended || now - j->at < JOBCACHE_US))
			json = strdup(j->json);
	}
	pthread_mutex_unlock(&jobcache_lock);
	return (json);
}

static void
jobcache_put(const struct call *c, const char *json, bool ended)
{
	struct jobread	*j, *old;

	old = &jobcache[0];
	pthread_mutex_lock(&jobcache_lock);
	for (size_t i = 0; i < nitems(jobcache); i++) {
		j = &jobcache[i];
		if (j->id == c->jobid && strcmp(j->host, jobcache_host(c)) ==
		    0 && strcmp(j->user, ACTING_USER) == 0) {
			old = j;
			break;
		}
		if (j->at < old->at)
			old = j;
	}
	free(old->json);
	if ((old->json = strdup(json)) != NULL) {
		snprintf(old->host, sizeof(old->host), "%s", jobcache_host(c));
		snprintf(old->user, sizeof(old->user), "%s", ACTING_USER);
		old->id = c->jobid;
		old->at = now_us();
		old->ended = ended;
	}
	pthread_mutex_unlock(&jobcache_lock);
}

/* The jobs reply's members, of the queue as yq_list() gave it. */
static void
jobs_put(struct call *c, ucl_object_t *top, const struct yq_jobs *yqj)
{
	ucl_object_t	*a;

	a = ucl_object_typed_new(UCL_ARRAY);
	for (size_t i = 0; i < yqj->n; i++)
		ucl_array_append(a, job_object(c, &yqj->v[i], NULL, 0, false,
		    0));
	put(top, "jobs", a);
	/* What the agent is at that is not a job. */
	if (yqj->activity != NULL) {
		put_str(top, "activity", yqj->activity);
		put(top, "since", ucl_object_fromint(yqj->since));
	}
	put(top, "stopping", ucl_object_frombool(yqj->stopping));
	if (yqj->lanes > 0)
		put(top, "lanes", ucl_object_fromint(yqj->lanes));
}

#define	HELD_NO		0	/* not held: the host is asked */
#define	HELD_TOP	1	/* top made, its ok and trace to put */
#define	HELD_WHOLE	2	/* top made whole */
#define	HELD_JSON	3	/* the reply's JSON is c->json */

/*
 * A read the console holds by subscription (watch.c), answered without
 * the host; asking keeps it subscribed.  A page's own read (one that
 * shows the host's steps) and a change go to the host.
 */
static int
held_answer(struct call *c, ucl_object_t *top, uint64_t t1, char *detail,
    size_t len)
{
	struct held	*h;
	struct yq_jobs	 yqj;
	cbl_yarena	*ya;
	int		 r;

	if (c->on_step != NULL || c->fresh || !c->reads)
		return (HELD_NO);
	h = NULL;
	r = HELD_TOP;
	switch (c->op) {
	case OP_STATS:
		if ((h = watch_held(c->sid, c->uri, c->peer, WATCH_STATS,
		    ACTING_USER)) == NULL)
			return (HELD_NO);
		put(top, "stats", yh_stats_of(h->data));
		break;
	case OP_LIST:
		/* The jails held; the host by its hello, asked each time
		 * (what tools it has can change unannounced). */
		c->jails = watch_held(c->sid, c->uri, c->peer, WATCH_JAILS,
		    ACTING_USER);
		return (HELD_NO);
	case OP_JOBS:
	case OP_JOB:
		if (c->op == OP_JOB && (c->json = jobcache_get(c)) != NULL) {
			/* Kept the jobs' subscription asked for. */
			held_rele(watch_held(c->sid, c->uri, c->peer,
			    WATCH_JOBS, ACTING_USER));
			hosts_count(true);
			c->status = 200;
			return (HELD_JSON);
		}
		if ((h = watch_held(c->sid, c->uri, c->peer, WATCH_JOBS,
		    ACTING_USER)) == NULL || (ya = cbl_yarena_new()) == NULL)
			break;
		if (yq_list_of(h->data, ya, &yqj) != 0)
			r = HELD_NO;
		else if (c->op == OP_JOBS)
			jobs_put(c, top, &yqj);
		else {
			/* A job not yet begun has no trace yet. */
			r = HELD_NO;
			for (size_t i = 0; i < yqj.n; i++)
				if (yqj.v[i].id == c->jobid &&
				    yqj.v[i].has_state && yqj.v[i].state ==
				    ARC_JOB_STATE_QUEUED) {
					put(top, "job", job_object(c, &yqj.v[i],
					    NULL, 0, true, now_us() - t1));
					put(top, "ok", ucl_object_frombool(true));
					r = HELD_WHOLE;
				}
		}
		cbl_yarena_free(ya);
		break;
	default:
		return (HELD_NO);
	}
	if (r == HELD_NO || h == NULL) {
		held_rele(h);
		return (HELD_NO);
	}
	snprintf(detail, len, "%s, held: the host's subscription pushed it "
	    "%.1f s ago", c->uri, (double)(now_us() - h->at) / 1000000);
	held_rele(h);
	return (r);
}

/* In a task thread: one cblink request, its reply as JSON. */
/*
 * The role c needs on its host: its route's (call_open()), else its
 * op's, an update's or a build's an admin's, a read a viewer's, the
 * rest an operator's.
 */
static enum role
call_need(const struct call *c)
{

	if (c->op == OP_AGENT_UPDATE || c->op == OP_AGENT_BUILD ||
	    c->op == OP_CONSOLE_UPDATE)
		return (ROLE_ADMIN);
	if (c->need != ROLE_NONE)
		return (c->need);
	return (c->reads ? ROLE_VIEWER : ROLE_OPERATOR);
}

static const char *
call_access(struct call *c)
{
	char	*uri, *peer;

	if (c->op == OP_AGENT_BUILD && !principal_build_at(&acting, c->uri))
		return ("a Console owner publishes shared Agent builds from a platform device");
	if (c->op != OP_TRANSPORT || !c->reads || c->sid[0] == '\0')
		return (hosts_may(c->uri, call_need(c)));
	/* A queued status read follows the host ID after a move publishes. */
	if (!principal_host_endpoint(&acting, c->sid, call_need(c), &uri, &peer))
		return ("access to this host changed before reading its transport");
	free(c->uri);
	free(c->peer);
	c->uri = uri;
	c->peer = peer;
	return (NULL);
}

/* Read the host's event data and keep RESTCONF entity-tags in step. */
static int
events_read(cbl_conn *conn, const char *uri, bool has_after, uint64_t after,
    bool history_id, ucl_object_t **data, struct ygula_events_meta *meta,
    char *err, size_t errlen)
{
	unsigned char	*json;
	int		 rc;

	rc = ygula_events_with_meta(conn, has_after, after, history_id, data,
	    meta, err, errlen);
	if (*data != NULL && (json = ucl_object_emit(*data,
	    UCL_EMIT_JSON_COMPACT)) != NULL) {
		restconf_events(uri, (const char *)json);
		free(json);
	}
	return (rc);
}

static int
call_run(struct task *t)
{
	struct call		*c;
	struct ysteps		 ys;
	char			 ywhy[512];
	bool			 dirty;
	char			 ytag[80], yrd[256];
	char			*bundle;
	struct pooled		 kept;
	struct tellbox		*box;
	struct yq_jobs		 yqj;
	struct arc_job		 yjob, *yjobs;
	size_t			 nyjobs;
	cbl_yarena		*ya;
	uint8_t			*bin, *sig;
	size_t			 siglen;
	size_t			 binlen;
	char			 sha[65];
	unsigned char		 md[EVP_MAX_MD_SIZE];
	unsigned int		 mdlen;
	const struct arcana_jobs_step	*steps;
	ucl_object_t		*top, *srv, *a, *e;
	cbl_conn		*conn;
	cbl_tls			*tls;
	struct agent_file	 agent;
	const char		*msg;
	char			 detail[512], stmt[512], hname[256], ver[64];
	uint64_t		 t1, us;
	size_t			 nsteps, i;
	bool			 local, ok, reused, again, gz, signs, jobkeep;
	bool			 jobended;
	int			 error;

	c = (struct call *)t;
	ywhy[0] = '\0';
	memset(&ys, 0, sizeof(ys));
	pthread_mutex_init(&ys.lock, NULL);
	top = ucl_object_typed_new(UCL_OBJECT);
	srv = ucl_object_typed_new(UCL_OBJECT);
	put_str(srv, "id", c->sid);
	put_str(srv, "name", c->sname);
	put(top, "server", srv);
	put(top, "fetched_at", ucl_object_fromint(time(NULL)));

	conn = NULL;
	tls = NULL;
	steps = NULL;
	nsteps = 0;
	ytag[0] = '\0';
	bundle = NULL;
	reused = again = false;
	ya = NULL;
	bin = NULL;
	msg = NULL;
	jobkeep = jobended = false;
	box = NULL;
	t1 = now_us();
	/* Asked only for one who may ask it there: not even what is held. */
	if ((msg = call_access(c)) != NULL) {
		c->status = 403;
		e = ucl_object_typed_new(UCL_OBJECT);
		put_str(e, "code", "access-denied");
		put_str(e, "message", msg);
		put(top, "error", e);
		put(top, "trace", trace_object(c, NULL, 0, msg, false, 0));
		goto done;
	}
	switch (held_answer(c, top, t1, detail, sizeof(detail))) {
	case HELD_TOP:
		put(top, "ok", ucl_object_frombool(true));
		put(top, "trace", trace_object(c, NULL, 0, detail, true,
		    now_us() - t1));
		/* FALLTHROUGH */
	case HELD_WHOLE:
		c->status = 200;
		goto done;
	case HELD_JSON:
		ucl_object_unref(top);
		ysteps_free(&ys);
		return (WEB_OK);
	}
	local = strncmp(c->uri, "unix:", 5) == 0;
	/* Live over SCTP's shared association: no, its trace comes whole. */
	if (is_sctp(c->uri))
		c->on_step = NULL;
	box = NULL;
connect:
	/* One kept from before, when there is one. */
	if (!c->fresh && !again && (is_sctp(c->uri) ? shared_wait(c->uri,
	    c->peer, &kept) : pool_take(c->uri, c->peer, c->on_step != NULL,
	    &kept))) {
		conn = kept.conn;
		tls = kept.tls;
		box = kept.box;
		free(kept.uri);
		free(kept.peer);
		reused = true;
		snprintf(detail, sizeof(detail), "%s, %s, kept open", c->uri,
		    local ? "local socket" : strncmp(c->uri, "sctp:", 5) ==
		    0 ? "mutual DTLS 1.2, one association shared by the "
		    "requests to this host" : "mutual TLS 1.3");
		goto connected;
	}
	reused = false;
	snprintf(detail, sizeof(detail), "%s, %s", c->uri, local ?
	    "local socket" : strncmp(c->uri, "sctp:", 5) == 0 ?
	    "mutual DTLS 1.2" : "mutual TLS 1.3");
	if ((error = cbl_conn_new(ctx, c->uri, 0, &conn)) != 0) {
		msg = strerror(error);
		goto fail;
	}
	(void)cbl_conn_set_user(conn, CONSOLE_USER);
	if (!local) {
		if (cfg.tls_ca == NULL || cfg.tls_cert == NULL ||
		    cfg.tls_key == NULL) {
			msg = "no tls { ca cert key } in web.conf";
			goto fail;
		}
		if (cbl_tls_new(&tls) != 0 ||
		    cbl_tls_set_cert(tls, cfg.tls_cert, cfg.tls_key) != 0 ||
		    cbl_tls_set_ca(tls, cfg.tls_ca, NULL) != 0 ||
		    (c->peer != NULL &&
		    cbl_tls_set_peer_name(tls, c->peer) != 0)) {
			msg = tls != NULL ? cbl_tls_errstr(tls) :
			    "cbl_tls_new failed";
			goto fail;
		}
		(void)cbl_conn_set_tls(conn, tls);
	}
	if ((error = cbl_conn_connect(conn)) != 0) {
		msg = cbl_conn_errstr(conn);
		goto fail;
	}
	/* Shared now: the requests that waited for it take it. */
	if (is_sctp(c->uri) && !c->fresh && !again) {
		shared_adopt(c->uri, c->peer, conn, tls);
		making_done(c->uri, c->peer);
	}
connected:
	hosts_count(false);
	/* Just enrolled: the console's roles, once its agent answers.  A
	 * new connection may reach another agent: its schema checked. */
	if (!reused) {
		pending_sync(c->uri, conn);
		ycache_stale(c->uri);
	}
	/* A live read's connection hears the host's steps from now on. */
	if (c->on_step != NULL && box == NULL) {
		/* libc's: the pool frees it, from any thread.  Without
		 * it, the read goes on, its steps untold. */
		if ((box = calloc(1, sizeof(*box))) != NULL)
			(void)cbl_subscribe(conn, "cblink.yang", "notify",
			    step_rx, box, &box->sub);
	}
	if (box != NULL)
		box->c = c;

	switch (c->op) {
	case OP_HELLO:
		/* A read of arcana-host's host (yhostjson.c). */
		if ((error = yh_hello(conn, &e, ywhy, sizeof(ywhy))) != 0)
			goto rpcfail;
		put(top, "host", e);
		ok = true;
		break;
	case OP_LIST:
		/* The host by arcana-host, its jails by arcana-jails
		 * (ytrans.c). */
		if ((error = yh_hello(conn, &e, ywhy, sizeof(ywhy))) != 0)
			goto rpcfail;
		put(top, "host", e);
		/* The jails as their subscription pushed them, where it
		 * has. */
		if (c->jails != NULL) {
			ytrans_jails_of(c->jails->data, c->config_only, top);
			snprintf(detail + strlen(detail), sizeof(detail) -
			    strlen(detail), "; the jails held: the host's "
			    "subscription pushed it %.1f s ago",
			    (double)(now_us() - c->jails->at) / 1000000);
			ok = true;
			break;
		}
		ysteps_begin(conn, c, &ys);
		ok = ytrans_jails(conn, c->config_only, top, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_ACTION:
		/* Started at boot or not: arcana-jails' boot, committed
		 * confirmed, the warnings the request accepts; the rest its
		 * actions. */
		ysteps_begin(conn, c, &ys);
		if (c->action == ARC_ACTION_ENABLE || c->action ==
		    ARC_ACTION_DISABLE)
			ok = ytrans_jail_boot(conn, c->jail, c->action ==
			    ARC_ACTION_ENABLE, (const char *const *)c->accept,
			    c->naccept, ywhy, sizeof(ywhy), ytag,
			    sizeof(ytag)) == 0;
		else
			ok = ytrans_jail_action(conn, c->jail,
			    action_names[c->action], ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		/* A warning the host stops at: what accepts it. */
		if (!ok && ytag[0] != '\0')
			put_str(top, "error_tag", ytag);
		if ((e = ytrans_jail(conn, c->jail)) != NULL)
			put(top, "jail", e);
		break;
	case OP_ADDRESS:
		/* arcana-jails' address action (ynet.c), the jail after. */
		{
			char	*diff = NULL;

			ysteps_begin(conn, c, &ys);
			ok = ynet_address(conn, c->jail, c->address,
			    c->ifname, c->addr_remove, c->addr_live,
			    c->addr_persist, c->dry_run, &diff, ywhy,
			    sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			if (!ok)
				put_str(top, "error", ywhy);
			put_str(top, "diff", diff);
			free(diff);
			if (ok && !c->dry_run && (e = ytrans_jail(conn,
			    c->jail)) != NULL)
				put(top, "jail", e);
		}
		break;
	case OP_SERVICES:
		/* arcana-services' state (ytrans.c). */
		ysteps_begin(conn, c, &ys);
		ok = ytrans_services(conn, top, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_SERVICE_ACTION:
		/* Its actions; enabled or not its configuration, committed
		 * confirmed, the warnings the request accepts.  The service
		 * as it is after, by its read action. */
		ysteps_begin(conn, c, &ys);
		if (c->action == ARC_SERVICE_ACTION_ENABLE || c->action ==
		    ARC_SERVICE_ACTION_DISABLE)
			ok = ytrans_service_set(conn, c->jail, c->action ==
			    ARC_SERVICE_ACTION_ENABLE ? 1 : -1, NULL, 0,
			    (const char *const *)c->accept, c->naccept, ywhy,
			    sizeof(ywhy), ytag, sizeof(ytag)) == 0;
		else
			ok = ytrans_service_action(conn, c->jail,
			    service_action_names[c->action], ywhy,
			    sizeof(ywhy)) == 0;
		(void)ytrans_service(conn, c->jail, false, top, yrd,
		    sizeof(yrd));
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (!ok && ytag[0] != '\0')
			put_str(top, "error_tag", ytag);
		break;
	case OP_PACKAGES:
		/* arcana-packages' read and refresh actions (ytrans.c). */
		ysteps_begin(conn, c, &ys);
		ok = ytrans_packages(conn, c->jail[0] != '\0' ? c->jail :
		    NULL, c->installed, c->refresh, c->pkg_ip, c->anyos, top,
		    ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_PKG_UPGRADE:
		/* arcana-packages' upgrade action (ytrans.c). */
		ysteps_begin(conn, c, &ys);
		ok = ytrans_pkg_upgrade(conn, c->jail[0] != '\0' ? c->jail :
		    NULL, (const char *const *)c->names, c->nnames, c->dry_run,
		    c->anyos, c->pkg_ip, c->pkg_repo, top, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_JOB_SUBMIT:
		/* arcana-jobs' submit (yqueue.c); refused, as job-submit's
		 * refusal was. */
		/* A safe change waits as long as the host's timer says. */
		for (i = 0; c->safe_wait > 0 && i < c->nspecs; i++)
			if (c->specs[i].safe) {
				c->specs[i].has_safe_wait = true;
				c->specs[i].safe_wait = (uint32_t)c->safe_wait;
			}
		if ((ya = cbl_yarena_new()) == NULL)
			goto fail;
		if ((error = yq_submit(conn, c->specs, c->nspecs, ya,
		    &yjobs, &nyjobs, ywhy, sizeof(ywhy))) != 0)
			goto rpcfail;
		ok = true;
		a = ucl_object_typed_new(UCL_ARRAY);
		for (i = 0; i < nyjobs; i++)
			ucl_array_append(a, job_object(c, &yjobs[i], NULL, 0,
			    false, 0));
		put(top, "jobs", a);
		break;
	case OP_JOB_DRY_RUN:
		/*
		 * arcana-jobs' dry-run (yqueue.c): what the jobs would do,
		 * or a waiting job's undo, nothing queued or done.  The job
		 * is never read here: its read confirms it (OP_JOB).
		 */
		for (i = 0; c->safe_wait > 0 && i < c->nspecs; i++)
			if (c->specs[i].safe) {
				c->specs[i].has_safe_wait = true;
				c->specs[i].safe_wait = (uint32_t)c->safe_wait;
			}
		if ((ya = cbl_yarena_new()) == NULL)
			goto fail;
		{
			const struct arcana_jobs_step	*dv;
			const char *const		*nv;
			size_t				 ndv, nnv;

			if ((error = yq_dry_run(conn, c->specs, c->nspecs,
			    c->jobid, ya, &dv, &ndv, &nv, &nnv, ywhy,
			    sizeof(ywhy))) != 0)
				goto rpcfail;
			ok = true;
			put(top, "steps", dry_steps(dv, ndv));
			put(top, "notes", strs(nv, nnv));
		}
		break;
	case OP_JOBS:
		/* arcana-jobs' state, the traces left out. */
		if ((ya = cbl_yarena_new()) == NULL)
			goto fail;
		if ((error = yq_list(conn, ya, &yqj, ywhy,
		    sizeof(ywhy))) != 0)
			goto rpcfail;
		ok = true;
		jobs_put(c, top, &yqj);
		break;
	case OP_JOB:
		/* The job with its trace, by its read action. */
		if ((ya = cbl_yarena_new()) == NULL)
			goto fail;
		if ((error = yq_job(conn, c->jobid, ya, &yjob, &steps,
		    &nsteps, ywhy, sizeof(ywhy))) != 0)
			goto yfail;
		ok = true;
		/*
		 * A safe change waits to hear from the console again, and
		 * here the console is: the change stays.  The proof is a
		 * new connection to the host, dialled now: this read may
		 * have come over one kept open from before the change,
		 * which a change that cut the host off would not touch.
		 * No new connection, no confirmation: the host undoes the
		 * change by itself.  The confirmation is the console's for
		 * the job's own user (a write token's maker, a user),
		 * whoever reads it now (a read token, another user): said
		 * as that user, whom the host let make the change; as the
		 * console for a job of no user's.
		 */
		if (yjob.has_state && yjob.state == ARC_JOB_STATE_UNCONFIRMED) {
			cbl_conn		*fconn;
			cbl_tls			*ftls;
			const char		*fe;
			char			 fwhy[256];

			if ((fe = hosts_dial(c->uri, c->peer, &fconn,
			    &ftls)) == NULL) {
				(void)cbl_thread_set_user(yjob.user != NULL &&
				    yjob.user[0] != '\0' ? yjob.user : NULL);
				(void)yq_confirm(fconn, c->jobid, fwhy,
				    sizeof(fwhy));
				(void)cbl_thread_set_user(ACTING_USER[0] != '\0' ?
				    ACTING_USER : NULL);
				hosts_release(c->uri, c->peer, fconn, ftls,
				    true);
			} else
				log_msg(LOG_WARNING, "%s: job %ju unconfirmed: "
				    "no new connection to the host: %s", c->uri,
				    (uintmax_t)c->jobid, fe);
		}
		put(top, "job", job_object(c, &yjob, steps, nsteps, true,
		    now_us() - t1));
		/* The job's own trace is the reply's. */
		put(top, "ok", ucl_object_frombool(ok));
		c->status = 200;
		/* Kept a while, for the next pages that poll it. */
		jobkeep = yjob.has_state && (yjob.state ==
		    ARC_JOB_STATE_RUNNING || yjob.state == ARC_JOB_STATE_DONE ||
		    yjob.state == ARC_JOB_STATE_CANCELLED);
		jobended = jobkeep && yjob.state != ARC_JOB_STATE_RUNNING;
		goto done;
	case OP_JOBS_SET:
		/* arcana-jobs' lanes, by an EDIT of the candidate and a
		 * commit; what the agent has after. */
		if ((error = yq_lanes(conn, (int)c->fib, ywhy,
		    sizeof(ywhy))) != 0)
			goto yfail;
		ok = true;
		if ((ya = cbl_yarena_new()) != NULL && yq_list(conn, ya,
		    &yqj, ywhy, sizeof(ywhy)) == 0 && yqj.lanes > 0)
			put(top, "lanes", ucl_object_fromint(yqj.lanes));
		break;
	case OP_JOB_CANCEL:
		/* Its cancel action, the job as the queue has it after. */
		if ((ya = cbl_yarena_new()) == NULL)
			goto fail;
		if ((error = yq_cancel(conn, c->jobid, ya, &yjob, ywhy,
		    sizeof(ywhy))) != 0)
			goto yfail;
		ok = true;
		put(top, "job", job_object(c, &yjob, NULL, 0, false, 0));
		break;
	case OP_STATS:
		/*
		 * arcana-host's host, its stats (yhostjson.c): what the pages
		 * poll, a read alone, no step heard.
		 */
		ok = yh_stats(conn, &e, ywhy, sizeof(ywhy)) == 0;
		if (!ok)
			put_str(top, "error", ywhy);
		put(top, "stats", e != NULL ? e : ucl_object_typed_new(
		    UCL_OBJECT));
		break;
	case OP_YDATA:
		/* The models the agent serves, the nodes named in jail. */
		{
			char	yerr[256];

			if ((error = ytrans_data(conn, c->jail, &e, yerr,
			    sizeof(yerr))) != 0) {
				ok = false;
				put_str(top, "error", yerr);
				break;
			}
			ok = true;
			put(top, "data", e);
		}
		break;
	case OP_DRIFT:
		/* What the host has otherwise than running says. */
		{
			ucl_object_t	*dw;
			char		 yerr[256];

			if ((error = drift_read(conn, &e, &dw, yerr,
			    sizeof(yerr))) != 0) {
				ok = false;
				put_str(top, "error", yerr);
				break;
			}
			ok = true;
			put(top, "drift", e);
			/* A list the host cut, said beside the rows. */
			if (dw != NULL)
				put(top, "warnings", dw);
		}
		break;
	case OP_RESTCONF:
		restconf_run(conn, c->rc, c->sid, c->sname, c->uri,
		    &c->rc_json, &c->rc_status);
		/* Whether it is sampled, for the alerts (mail.c). */
		if (c->rc_status == 200)
			restconf_seen(c->rc, c->sid, c->rc_json);
		ok = true;
		break;
	case OP_NETWORK:
		/*
		 * The host's interfaces by the standard models, a GET of
		 * cblink's YANG family (ytrans.c), as the Network tab asks.
		 */
		if (c->yang && c->action == ARC_NET_KIND_INTERFACES &&
		    c->scope[0] == '\0') {
			ysteps_begin(conn, c, &ys);
			ok = ytrans_interfaces(conn, c->family !=
			    ARC_NET_FAMILY_INET6, c->family != ARC_NET_FAMILY_INET,
			    &e, ywhy, sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			if (!ok)
				put_str(top, "error", ywhy);
			put(top, "data", ok && e != NULL ? e :
			    ucl_object_typed_new(UCL_NULL));
			break;
		}
		ysteps_begin(conn, c, &ys);
		e = NULL;
		/* A plugin's program: its module's (yplug.c); the rest
		 * arcana-network's and arcana-firewall's (ynet.c). */
		if (yplug_kind(c->action))
			ok = yplug_net(conn, c->action, c->scope, c->jail, &e,
			    ywhy, sizeof(ywhy)) == 0;
		else {
			uint64_t	ntotal;
			bool		has_total, truncated;

			/* The text searched for is kept where a jail's
			 * name is. */
			ok = ynet_read(conn, c->action, c->family, c->jail,
			    c->fib, c->offset, c->scope, &e, &ntotal,
			    &has_total, &truncated, ywhy, sizeof(ywhy)) == 0;
			/* A table too large to send: how large, whether cut. */
			if (ok && has_total) {
				put(top, "total", ucl_object_fromint(
				    (int64_t)ntotal));
				put(top, "truncated", ucl_object_frombool(
				    truncated));
			}
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		put(top, "data", e != NULL ? e : ucl_object_typed_new(UCL_NULL));
		break;
	case OP_BIRD_CONFIG:
		/*
		 * arcana-bird's configuration (yplug.c).  The path rides where
		 * a jail's name does, the SHA-256 of what the text was made
		 * from where an address does.
		 */
		ysteps_begin(conn, c, &ys);
		ok = yplug_bird_config(conn, c->sid, c->scope, c->jail,
		    c->text, c->address[0] != '\0' ? c->address : NULL,
		    c->dry_run, c->refresh && c->text != NULL && !c->dry_run,
		    c->safe_wait, c->config_only, top, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_ROUTE_LOOKUP:
		/* arcana-network's lookup (ynet.c). */
		ysteps_begin(conn, c, &ys);
		e = NULL;
		ok = ynet_lookup(conn, c->address, c->fib, c->scope, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_TRACEROUTE:
		/* arcana-troubleshoot's traceroute (ytshoot.c). */
		ysteps_begin(conn, c, &ys);
		ok = yts_traceroute(conn, c->address, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SDWAN:
		/* arcana-sdwan's and arcana-probe's state, as the sdwan
		 * operation had them (ysdwan.c). */
		ysteps_begin(conn, c, &ys);
		ok = ysdwan_read(conn, c->has_pos, c->pos, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SDWAN_PROBES:
		/* arcana-probe's edge in the candidate, committed confirmed
		 * and confirmed at once (yprobes.c). */
		ysteps_begin(conn, c, &ys);
		{
			uint64_t	esid;
			char		tok[33];

			ok = yprobes_edit(conn, c->text, ywhy, sizeof(ywhy),
			    &esid, ytag, sizeof(ytag)) == 0 && ytrans_commit(
			    conn, NULL, NULL, NULL, 0, 0, tok, sizeof(tok),
			    ywhy, sizeof(ywhy), ytag, sizeof(ytag)) == 0;
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_SDWAN_PIN:
		/* An entry of the edge's steering pinned in arcana-steer, or
		 * its pin cleared, committed confirmed (ysteer.c). */
		ysteps_begin(conn, c, &ys);
		ok = ysdwan_pin(conn, c->text, ywhy, sizeof(ywhy), ytag,
		    sizeof(ytag)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_SDWAN_RULES:
	case OP_SDWAN_STEER:
	case OP_SDWAN_BIRD:
	case OP_SDWAN_DHCP:
	case OP_SDWAN_DNS:
	case OP_SDWAN_PROXY:
	case OP_SDWAN_IDS:
		/* That part of the edge in arcana-sdwan's candidate,
		 * committed confirmed and confirmed at once (ysdwan.c): the
		 * apply's rollback is its own, the part made again as it
		 * was.  The same as running has: set again (its apply). */
		ysteps_begin(conn, c, &ys);
		{
			const char	*part;
			uint64_t	 esid;
			char		 tok[33];
			bool		 same;

			part = c->op == OP_SDWAN_RULES ? "rules" : c->op ==
			    OP_SDWAN_STEER ? "steer" : c->op == OP_SDWAN_BIRD ?
			    "bird" : c->op == OP_SDWAN_DHCP ? "dhcp" : c->op ==
			    OP_SDWAN_DNS ? "dns" : c->op == OP_SDWAN_PROXY ?
			    "proxy" : "ids";
			ok = true;
			/* A URL filter stopped: an agent before has no
			 * proxy-instance stopped, and would refuse the edit
			 * by a SID it does not know. */
			if (c->op == OP_SDWAN_PROXY && strstr(c->text,
			    "\"stopped\":true") != NULL) {
				if (yh_hello(conn, &e, ywhy, sizeof(ywhy)) != 0)
					ok = false;
				else if (yh_agent_before(e, "0.248.0")) {
					snprintf(ywhy, sizeof(ywhy), "this host's "
					    "agent (%s) cannot stop a URL filter "
					    "and keep it: arcana-agent 0.248.0 or "
					    "later can; update the agent, or "
					    "Remove it", ucl_str(e, "version") !=
					    NULL ? ucl_str(e, "version") :
					    "unknown");
					ok = false;
				}
				if (e != NULL)
					ucl_object_unref(e);
				e = NULL;
			}
			if (ok)
				ok = ysdwan_edit(conn, part, c->text, &same,
				    ywhy, sizeof(ywhy), &esid, ytag,
				    sizeof(ytag)) == 0;
			if (ok && same)
				ok = ysdwan_apply(conn, part, c->text, ywhy,
				    sizeof(ywhy)) == 0;
			else if (ok)
				ok = ytrans_commit(conn, NULL, NULL, NULL, 0,
				    0, tok, sizeof(tok), ywhy, sizeof(ywhy),
				    ytag, sizeof(ytag)) == 0;
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_STORAGE:
		/* arcana-storage's read (ystore.c); the dataset rides where a
		 * jail's name does. */
		{
			uint64_t	stotal;
			bool		strunc;

			ysteps_begin(conn, c, &ys);
			ok = ystore_read(conn, c->action, c->jail, c->scope,
			    &e, &stotal, &strunc, ywhy, sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			if (!ok)
				put_str(top, "error", ywhy);
			if (ok && strunc) {
				put(top, "total", ucl_object_fromint(
				    (int64_t)stotal));
				put(top, "truncated",
				    ucl_object_frombool(true));
			}
			if (e != NULL)
				put(top, "data", e);
		}
		break;
	case OP_IPFW_RULES:
		/*
		 * arcana-firewall's kept rules (ynet.c): read, from rc.conf
		 * (the migration's dry run), checked, or a commit, the
		 * warnings the request accepts; the checksum rides where an
		 * address does.
		 */
		ysteps_begin(conn, c, &ys);
		ok = ynet_rules(conn, c->scope, c->from_rc, c->text,
		    c->address[0] != '\0' ? c->address : NULL, c->dry_run,
		    (const char *const *)c->accept, c->naccept, top, ywhy,
		    sizeof(ywhy), ytag, sizeof(ytag)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (!ok && ytag[0] != '\0')
			put_str(top, "error_tag", ytag);
		break;
	case OP_FSTAB:
		/* arcana-storage's fstab: read with what is mounted, or its
		 * replace; the checksum rides where an address does. */
		{
			char	*ftext, *fsha;

			ftext = fsha = NULL;
			ysteps_begin(conn, c, &ys);
			if (c->text == NULL)
				ok = ystore_fstab(conn, &ftext, &fsha, ywhy,
				    sizeof(ywhy)) == 0;
			else
				ok = ystore_fstab_put(conn, c->text,
				    c->address, c->dry_run, &fsha, ywhy,
				    sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			if (!ok)
				put_str(top, "error", ywhy);
			put_str(top, "text", ftext);
			put_str(top, "sha256", fsha);
			free(ftext);
			free(fsha);
		}
		break;
	case OP_PATH_CHECK:
		/* arcana-troubleshoot's path-check (ytshoot.c). */
		ysteps_begin(conn, c, &ys);
		ok = yts_path_check(conn, c->psrc, c->pdst, c->pproto,
		    c->pport, c->ifname, c->has_pos, c->fib, c->jail,
		    c->preply, &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_NOTIFY:
		/* arcana-notify's notify (yreads.c); the token is the call's
		 * key, zeroed as the call goes. */
		ysteps_begin(conn, c, &ys);
		ok = yr_notify(conn, c->key, c->chat, c->text, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_CONFIG_EXPORT:
		/* arcana-agent's config-export (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		ok = yh_config_export(conn, c->refresh, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_CONFIG_APPLY:
		/* Another host's bundle, its secrets left out, read by the
		 * console: not through the page. */
		if (c->from_uri != NULL) {
			if ((msg = bundle_of(c->from_uri, c->from_peer,
			    &bundle)) != NULL) {
				ok = false;
				put_str(top, "error", msg);
				break;
			}
		}
		/* arcana-agent's config-apply (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		ok = yh_config_apply(conn, bundle != NULL ? bundle : c->text,
		    c->dry_run, c->anyway, c->hostname, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_TRANSPORT:
		/* arcana-agent's transport, its retry and listen first
		 * (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		ok = yh_transport(conn, c->retry, c->listen, c->unlisten,
		    c->listen_keep, c->sctp_also, &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		/* How the console itself reaches it. */
		put_str(top, "uri", c->uri);
		break;
	case OP_PROCESSES:
		/* arcana-processes' list, or a process's read (ygula.c). */
		ysteps_begin(conn, c, &ys);
		ok = ygula_processes(conn, c->scope[0] != '\0' ? c->scope :
		    NULL, c->fib, &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_LOG:
		/* arcana-log's read (ygula.c); the text looked for rides
		 * where a jail's name does. */
		ysteps_begin(conn, c, &ys);
		ok = ygula_log(conn, c->logname, c->jail, c->has_pos, c->pos,
		    c->lines, c->scope, NULL, -1, &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_HISTORY:
		/* arcana-history's read (ygula.c); how to sample, which rides
		 * where the routes' fib and offset do, committed first. */
		ysteps_begin(conn, c, &ys);
		ok = true;
		e = NULL;
		if (c->retry) {
			uint32_t	lim[3];

			for (size_t k = 0; c->names != NULL && k < 3; k++)
				lim[k] = (uint32_t)atoi(c->names[k]);
			ok = ygula_history_set(conn, c->fib, c->offset,
			    c->hold, c->sampling, c->names != NULL ? lim : NULL,
			    c->names != NULL &&
			    c->nnames == 4 ? atoi(c->names[3]) : -1, c->text,
			    ywhy, sizeof(ywhy)) == 0;
		}
		if (ok)
			ok = ygula_history(conn, c->has_pos, c->pos, &e,
			    ywhy, sizeof(ywhy)) == 0;
		/* Whether it is sampled, for the alerts (mail.c). */
		if (ok && e != NULL && ucl_object_lookup(e, "enabled") != NULL)
			servers_sampling(c->sid, !ucl_object_toboolean(
			    ucl_object_lookup(e, "enabled")));
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_NACM_SYNC:
		/*
		 * The console's roles on the host's access rules (ytrans.c),
		 * asked as the console, whom the host's default rules let:
		 * the owner who asked may not be in them yet.
		 */
		ysteps_begin(conn, c, &ys);
		(void)cbl_thread_set_user(NULL);
		ok = ytrans_nacm_sync(conn, c->names, c->nnames, c->others,
		    c->nothers, c->ops, c->nops, nacm_exec_deny(), &e, ywhy,
		    sizeof(ywhy)) == 0;
		(void)cbl_thread_set_user(ACTING_USER[0] != '\0' ? ACTING_USER :
	    NULL);
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_EVENTS:
		ysteps_begin(conn, c, &ys);
		ok = events_read(conn, c->uri, c->has_pos, c->pos,
		    c->event_meta != NULL && events_history_cached(conn), &e,
		    c->event_meta, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_FW_TRACE:
		/* arcana-firewall's trace (ytshoot.c); how long rides in fib,
		 * how many in pos. */
		ysteps_begin(conn, c, &ys);
		ok = yts_fw_trace(conn, c->scope, c->address, c->fib,
		    c->has_pos ? (uint32_t)c->pos : 0, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SYSCTL:
		/* By arcana-sysctl's read action (ytrans.c): where to begin
		 * rides where a jail's name does. */
		{
			char		yerr[256];
			uint64_t	total;
			bool		truncated;

			if (ytrans_sysctl(conn, c->jail, c->scope[0] != '\0' ?
			    c->scope : NULL, &e, &total, &truncated, yerr,
			    sizeof(yerr)) != 0) {
				ok = false;
				put_str(top, "error", yerr);
				break;
			}
			ok = true;
			if (truncated) {
				put(top, "total", ucl_object_fromint(
				    (int64_t)total));
				put(top, "truncated", ucl_object_frombool(
				    true));
			}
			put(top, "data", e);
		}
		break;
	case OP_JAIL_FILES:
		/* arcana-jail-files' read-files (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		ok = yh_jail_files(conn, &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_BUILDER:
		/* arcana-builder's read (yreads.c): the host's, or the
		 * jail's poudriere the scope names. */
		ok = yr_builder(conn, c->scope[0] != '\0' ? c->scope : NULL, &e,
		    ywhy, sizeof(ywhy)) == 0;
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_BUILDER_OPTIONS:
		/* Its port-options action of the words, a line each, as
		 * setup_builder_options made them (yreads.c). */
		{
			const char	*nv[4];
			char		 *p, *line, *copy;
			size_t		  n;

			/* A copy: the call's own may be sent again. */
			copy = xstrdup(c->text != NULL ? c->text : "");
			n = 0;
			for (p = copy; p != NULL && n < 4; ) {
				line = strsep(&p, "\n");
				if (line[0] != '\0')
					nv[n++] = line;
			}
			ysteps_begin(conn, c, &ys);
			ok = yr_port_options(conn, c->scope[0] != '\0' ?
			    c->scope : NULL, nv, n, &e, ywhy, sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			free(copy);
		}
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SMTPD:
		/* arcana-smtpd's read (yreads.c). */
		ysteps_begin(conn, c, &ys);
		ok = yr_smtpd(conn, c->scope[0] != '\0' ? c->scope : NULL, &e,
		    ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_MONITORS:
		/* arcana-probe's read of the monitors (ysdwan.c). */
		ysteps_begin(conn, c, &ys);
		ok = ysdwan_monitors(conn, c->has_pos, c->pos, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SPEEDER:
		/* arcana-speeder's read (yreads.c). */
		ysteps_begin(conn, c, &ys);
		ok = yr_speeder(conn, c->scope[0] != '\0' ? c->scope : NULL,
		    &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SYSTEM:
	case OP_NETSTORE:
		/* One of its files or host, or nfs, iscsi or hast, when the
		 * page wants it alone: arcana-system's and arcana-netstore's
		 * read (yreads.c). */
		{
			const char	*one[1];
			size_t		 n = 0;

			if (c->text != NULL && c->text[0] != '\0')
				one[n++] = c->text;
			ysteps_begin(conn, c, &ys);
			ok = (c->op == OP_SYSTEM ? yr_system(conn, c->scope[0] !=
			    '\0' ? c->scope : NULL, one, n, &e, ywhy,
			    sizeof(ywhy)) : yr_netstore(conn, c->scope[0] !=
			    '\0' ? c->scope : NULL, one, n, &e, ywhy,
			    sizeof(ywhy))) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
		}
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SURICATA_RULES:
		/* The words, a line each, as setup_suricata_rules made them:
		 * arcana-suricata's actions (yreads.c). */
		{
			const char	*nv[10];
			char		*p, *line, *copy;
			size_t		 n;

			copy = xstrdup(c->text != NULL ? c->text : "");
			n = 0;
			for (p = copy; p != NULL && n < 10; ) {
				line = strsep(&p, "\n");
				if (line[0] != '\0')
					nv[n++] = line;
			}
			ysteps_begin(conn, c, &ys);
			ok = yr_suricata(conn, nv, n, &e, NULL, ywhy,
			    sizeof(ywhy)) == 0;
			ysteps_end(conn, &ys, &steps, &nsteps);
			free(copy);
		}
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_CERTS:
		/* arcana-host's read-certificates (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		ok = yh_certs(conn, c->scope[0] != '\0' ? c->scope : NULL,
		    &e, ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_TLS:
		/*
		 * Renewed: a key made on the host and a request for it, the
		 * request signed here, the certificate sent back with the
		 * console's own, which the host checks it still trusts.
		 * arcana-agent's tls, its csr and install (yhostjson.c).
		 */
		ysteps_begin(conn, c, &ys);
		ok = yh_tls(conn, c->renew ? "csr" : "status", NULL, NULL,
		    NULL, &e, ywhy, sizeof(ywhy)) == 0;
		if (ok && c->renew) {
			char		 why[300], hostb[300], *pem, *mine;

			pem = pki_sign_host(ucl_str(e, "csr"), uri_host(c->uri,
			    hostb, sizeof(hostb)), why, sizeof(why));
			ucl_object_unref(e);
			e = NULL;
			mine = pem != NULL ? file_text(cfg.tls_cert) : NULL;
			if (pem == NULL || mine == NULL) {
				ysteps_end(conn, &ys, &steps, &nsteps);
				ok = false;
				put_str(top, "error", pem == NULL ? why :
				    "cannot read the console's own certificate");
				free(pem);
				break;
			}
			ok = yh_tls(conn, "install", pem, NULL, mine, &e,
			    ywhy, sizeof(ywhy)) == 0;
			free(pem);
			free(mine);
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_INSPECT_CA:
		/*
		 * SSL inspection's CA: a key made on the host (or a new one)
		 * and a request for it, signed here by the tenant fleet's
		 * root as an intermediate, installed with the root as its
		 * chain; the root said for the clients to trust (pki.c,
		 * arcana-sslproxy's csr and install-ca, yreads.c).
		 */
		ysteps_begin(conn, c, &ys);
		{
			char	 why[300], *csr, *pem, *root, edge[400];

			csr = root = NULL;
			e = NULL;
			/* A jail's own SSLproxy: its intermediate, named for
			 * the host and the jail. */
			snprintf(edge, sizeof(edge), "%s%s%s", c->sname,
			    c->jail[0] != '\0' ? "/" : "", c->jail);
			/* The SD-WAN's apply: one the host has is kept. */
			if (c->if_missing && yr_sslproxy(conn, c->jail, &e, ywhy,
			    sizeof(ywhy)) == 0 && e != NULL) {
				const ucl_object_t *ca;

				ca = ucl_object_lookup(e, "ca");
				ok = ucl_flag(ca, "key") && ucl_object_lookup(ca,
				    "certificate") != NULL;
				ucl_object_unref(e);
				e = NULL;
				if (ok) {
					ysteps_end(conn, &ys, &steps, &nsteps);
					break;
				}
			}
			ok = yr_sslproxy_csr(conn, c->jail, c->renew, &csr, ywhy,
			    sizeof(ywhy)) == 0;
			if (ok && (pem = pki_inspect_issue(c->tenant, csr,
			    edge, &root, why, sizeof(why))) == NULL) {
				ok = false;
				snprintf(ywhy, sizeof(ywhy), "%s", why);
			} else if (ok) {
				ok = yr_sslproxy_install(conn, c->jail, pem, root,
				    &e, ywhy, sizeof(ywhy)) == 0;
				if (ok && e != NULL) {
					put_str(e, "certificate", pem);
					put_str(e, "root", root);
				}
				free(pem);
			}
			free(root);
			free(csr);
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_ZFS_KEY:
		/* arcana-storage's load-key, change-key. */
		ok = ystore_key(conn, c->text, c->key, c->new_key, ywhy,
		    sizeof(ywhy)) == 0;
		if (!ok)
			put_str(top, "error", ywhy);
		break;
	case OP_CAPTURE:
		/* arcana-troubleshoot's capture (ytshoot.c): the source rides
		 * where an address does, the filter in text, seconds in fib
		 * and packets in pos. */
		ysteps_begin(conn, c, &ys);
		ok = yts_capture(conn, c->scope, c->address, c->text, c->fib,
		    c->has_pos ? (uint32_t)c->pos : 0, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_SSH:
		/* arcana-sshd's read (yreads.c). */
		ysteps_begin(conn, c, &ys);
		ok = yr_sshd(conn, c->scope[0] != '\0' ? c->scope : NULL, &e,
		    ywhy, sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL)
			put(top, "data", e);
		break;
	case OP_KERNEL:
		/* A GET of arcana-kernel (ytrans.c). */
		{
			char	yerr[256];

			if (ytrans_kernel(conn, &e, yerr, sizeof(yerr)) != 0) {
				ok = false;
				put_str(top, "error", yerr);
				break;
			}
			ok = true;
			put(top, "data", e);
		}
		break;
	case OP_CONSOLE_UPDATE:
		/* arcana-agent's console-update (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		error = yh_console_update(conn, cfg.agent_source,
		    cfg.agent_ref, c->host_keys, cfg.agent_ssh_key, c->agent_only,
		    c->expected_commit[0] != '\0' ? c->expected_commit : NULL,
		    &e, ywhy, sizeof(ywhy));
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!fetch_put(top, error, e, ywhy, &ok))
			goto yfail;
		break;
	case OP_SOURCE_HEAD:
		/* arcana-agent's source-head (yhostjson.c). */
		ysteps_begin(conn, c, &ys);
		error = yh_source_head(conn, cfg.agent_source,
		    cfg.agent_ref, c->host_keys, cfg.agent_ssh_key, &e, ywhy,
		    sizeof(ywhy));
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!fetch_put(top, error, e, ywhy, &ok))
			goto yfail;
		break;
	case OP_SOURCE_LOG:
		/*
		 * What is new in the repository: the latest commits and the
		 * tags, read by the host as source-head reads the head,
		 * arcana-agent's source-log (yhostjson.c); each list its JSON
		 * text, as the operation gave it.
		 */
		ysteps_begin(conn, c, &ys);
		ok = yh_source_log(conn, cfg.agent_source, cfg.agent_ref,
		    c->host_keys, cfg.agent_ssh_key, 100, &e, ywhy,
		    sizeof(ywhy)) == 0;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (e != NULL) {
			unsigned char	*lj;

			put_str(top, "commit", ucl_str(e, "commit"));
			if ((lj = ucl_object_emit(ucl_object_lookup(e, "log"),
			    UCL_EMIT_JSON_COMPACT)) != NULL)
				put_str(top, "log", (char *)lj);
			free(lj);
			if ((lj = ucl_object_emit(ucl_object_lookup(e, "tags"),
			    UCL_EMIT_JSON_COMPACT)) != NULL)
				put_str(top, "tags", (char *)lj);
			free(lj);
			ucl_object_unref(e);
			e = NULL;
		}
		break;
	case OP_AGENT_BUILD:
		/*
		 * arcana-agent's build (yhostjson.c), sent back compressed:
		 * an agent that cannot (its features in arcana-host) is
		 * asked for none.
		 */
		ysteps_begin(conn, c, &ys);
		if ((error = yh_hello(conn, &e, ywhy, sizeof(ywhy))) == 0) {
			gz = yh_takes_gzip(e);
			ucl_object_unref(e);
			e = NULL;
			if (!gz) {
				snprintf(ywhy, sizeof(ywhy), "%s",
				    ZPROG_TOO_OLD("a build"));
				error = EINVAL;
			} else
				error = yh_agent_build(conn, cfg.agent_source,
				    cfg.agent_ref, c->host_keys,
				    cfg.agent_ssh_key, &e, &bin, &binlen, ywhy,
				    sizeof(ywhy));
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (error == EINVAL) {
			ok = false;
			put_str(top, "error", ywhy);
			break;
		}
		if (!fetch_put(top, error, e, ywhy, &ok))
			goto yfail;
		if (!ok)
			break;
		/* What arrived has to be what the host says it built. */
		if (EVP_Digest(bin, binlen, md, &mdlen, EVP_sha256(), NULL) !=
		    1) {
			ok = false;
			put_str(top, "error", "the host sent no program");
			break;
		}
		for (i = 0; i < mdlen; i++)
			snprintf(sha + 2 * i, 3, "%02x", md[i]);
		if (ucl_str(top, "sha256") == NULL ||
		    strcmp(sha, ucl_str(top, "sha256")) != 0)
			msg = "the program does not match its SHA-256";
		else if (!principal_build_at(&acting, c->uri))
			msg = "shared Agent build permission changed during the build";
		else
			msg = agent_keep(bin, binlen, sha, ucl_str(top, "version"));
		if (msg != NULL) {
			ok = false;
			put_str(top, "error", msg);
		}
		break;
	case OP_AGENT_UPDATE:
		if (!agent_select(&agent))
			msg = errno == ENOENT ? "the console has no arcana-agent to "
			    "send: agent_binary in web.conf names none" :
			    "the console cannot read its arcana-agent";
		else
			msg = agent_binary(&agent, &bin, &binlen, sha);
		if (msg != NULL) {
			ok = false;
			put_str(top, "error", msg);
			break;
		}
		/*
		 * arcana-agent's update (yhostjson.c): compressed, to an agent
		 * whose features in arcana-host say it takes it so; one
		 * before is updated by hand.  Signed by the CA key, the host
		 * takes no other: the update's statement, its version and
		 * SHA-256 (zprog.h), to an agent that takes it so, which runs
		 * no older version unless asked; the program to one before.
		 * Not waited for without end: an agent that restarts as its
		 * answer leaves can leave the connection open with no answer
		 * on it, and the update would show as under way for ever.
		 */
		ysteps_begin(conn, c, &ys);
		if ((error = yh_hello(conn, &e, ywhy, sizeof(ywhy))) == 0) {
			gz = yh_takes_gzip(e);
			signs = yh_takes_signed(e);
			/* The host it is for, as its hello says. */
			snprintf(hname, sizeof(hname), "%s", ucl_str(e,
			    "hostname") != NULL ? ucl_str(e, "hostname") : "");
			ucl_object_unref(e);
			e = NULL;
			if (!gz)
				msg = ZPROG_TOO_OLD("an update");
			else if (signs) {
				agent_file_version(&agent, sha, ver, sizeof(ver));
				if (ver[0] == '\0' || hname[0] == '\0')
					msg = "the console cannot say the version of "
					    "the arcana-agent it sends, or the host's name";
				else {
					/* Only a host admin can ask to downgrade. */
					snprintf(stmt, sizeof(stmt), UPDATE_STATEMENT,
					    hname, ver, sha, c->downgrade ? "yes" : "no");
					msg = pki_sign_data((const uint8_t *)stmt,
					    strlen(stmt), &sig, &siglen);
				}
			} else
				msg = pki_sign_data(bin, binlen, &sig, &siglen);
			if (msg != NULL) {
				ysteps_end(conn, &ys, &steps, &nsteps);
				ok = false;
				put_str(top, "error", msg);
				break;
			}
			error = yh_agent_update(conn, bin, binlen, sha, sig,
			    siglen, signs ? ver : NULL, signs && c->downgrade,
			    c->restart, AGENT_UPDATE_WAIT_MS, &e, ywhy,
			    sizeof(ywhy));
		}
		ysteps_end(conn, &ys, &steps, &nsteps);
		free(sig);
		sig = NULL;
		if (error == EFBIG) {
			ok = false;
			put_str(top, "error", ywhy);
			break;
		}
		if (!fetch_put(top, error, e, ywhy, &ok))
			goto yfail;
		/* The build sent, by which the host is known to run it once
		 * it restarted (workflows.c run_arcana()). */
		if (ok)
			put_str(top, "build", sha);
		break;
	default:
		/* The variables set or unset first, committed confirmed as
		 * enabled is; then the service by its read action, its
		 * variables as running has them. */
		ysteps_begin(conn, c, &ys);
		ok = c->nvars == 0 || ytrans_service_set(conn, c->jail, 0,
		    c->vars, c->nvars, (const char *const *)c->accept,
		    c->naccept, ywhy, sizeof(ywhy), ytag, sizeof(ytag)) == 0;
		if (ytrans_service(conn, c->jail, true, top, ok ? ywhy :
		    yrd, ok ? sizeof(ywhy) : sizeof(yrd)) != 0)
			ok = false;
		ysteps_end(conn, &ys, &steps, &nsteps);
		if (!ok)
			put_str(top, "error", ywhy);
		if (!ok && ytag[0] != '\0')
			put_str(top, "error_tag", ytag);
		break;
	}
answered:
	us = now_us() - t1;
	put(top, "ok", ucl_object_frombool(ok));
	put(top, "trace", trace_object(c, steps, nsteps, detail, true, us));
	c->status = 200;
	c->moved = c->op == OP_HELLO && ok;
	goto done;
yfail:
	/*
	 * Refused by the agent, the connection still open: its words, as
	 * an operation's ok and error had them.  Otherwise as a call that
	 * failed.
	 */
	if (!cbl_conn_is_open(conn))
		goto rpcfail;
	ok = false;
	put_str(top, "error", ywhy);
	goto answered;

rpcfail:
	/*
	 * A connection kept from before may have been closed at the other
	 * end since it was looked at: what only asks is asked again, on a
	 * new one.  What changes something is not: it may have arrived.
	 */
	if (reused && c->reads) {
		/* The new one subscribes to the steps anew. */
		box_free(box);
		box = NULL;
		pool_drop(conn, tls);
		conn = NULL;
		tls = NULL;
		again = true;
		goto connect;
	}
	msg = ywhy[0] != '\0' ? ywhy : strerror(error);
	c->status = 502;
	e = ucl_object_typed_new(UCL_OBJECT);
	put_str(e, "code", "rejected");
	put_str(e, "message", msg);
	put(top, "error", e);
	put(top, "trace", trace_object(c, NULL, 0, msg, false,
	    now_us() - t1));
	goto done;
fail:
	/* Not made: one that waited for it may make it in its place. */
	if (is_sctp(c->uri) && !c->fresh)
		making_done(c->uri, c->peer);
	c->status = 502;
	e = ucl_object_typed_new(UCL_OBJECT);
	put_str(e, "code", "unreachable");
	put_str(e, "message", msg != NULL ? msg : "cannot connect");
	put(top, "error", e);
	put(top, "trace", trace_object(c, NULL, 0, msg, false,
	    now_us() - t1));
done:
	held_rele(c->jails);
	c->jails = NULL;
	c->json = (char *)ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (jobkeep && c->json != NULL)
		jobcache_put(c, c->json, jobended);
	/* A change: what the subscriptions held before is not read. */
	if (!c->reads)
		watch_changed(c->uri);
	dirty = ys.dirty || ys.sub != NULL;
	ysteps_free(&ys);
	free(bundle);
	if (ya != NULL)
		cbl_yarena_free(ya);
	free(bin);
	/*
	 * Kept for the next request when it answered: also when the agent
	 * refused what was asked, which says nothing against the
	 * connection.  Not after an update, which restarts the agent.
	 */
	if (box != NULL)
		box->c = NULL;
	if (conn != NULL && !c->fresh && !dirty &&
	    c->op != OP_AGENT_UPDATE && c->op != OP_CONSOLE_UPDATE &&
	    c->status == 200 && cbl_conn_is_open(conn)) {
		pool_give(c->uri, c->peer, conn, tls, box);
		return (WEB_OK);
	}
	box_free(box);
	if (conn != NULL)
		pool_drop(conn, tls);
	else
		cbl_tls_free(tls);
	return (WEB_OK);
}

/*
 * Common start of the host routes: session, server id from the path.
 * Returns NULL with the reply sent when the request goes no further.
 */
static struct call	*call_open(struct http_request *, enum op, bool, bool,
			    bool, bool);

static struct call *
call_new(struct http_request *req, enum op op)
{
	bool	mutate;

	/* A change: whatever is not a GET, as well as what the list says;
	 * a route reads only by its method, so none can slip through as
	 * a read (a viewer's, without the CSRF checks). */
	mutate = req->method != HTTP_METHOD_GET || op == OP_ACTION ||
	    op == OP_SYSTEM ||
	    op == OP_ADDRESS ||
	    op == OP_SERVICE_ACTION || op == OP_PKG_UPGRADE ||
	    op == OP_JOB_SUBMIT || op == OP_JOB_DRY_RUN ||
	    op == OP_JOB_CANCEL || op == OP_CAPTURE ||
	    op == OP_ZFS_KEY || op == OP_SDWAN_PROXY || op == OP_SDWAN_IDS ||
	    (op == OP_TLS && req->method ==
	    HTTP_METHOD_POST) || op == OP_INSPECT_CA ||
	    op == OP_AGENT_UPDATE || op == OP_AGENT_BUILD ||
	    op == OP_CONSOLE_UPDATE || op == OP_NACM_SYNC ||
	    op == OP_CONFIG_APPLY || (op == OP_CONFIG_EXPORT &&
	    req->method == HTTP_METHOD_POST) ||
	    ((op == OP_SERVICE_CONFIG || op == OP_TRANSPORT || op ==
	    OP_IPFW_RULES || op == OP_FSTAB || op == OP_HISTORY) &&
	    req->method ==
	    HTTP_METHOD_POST);
	/* Updating the agent or the console from it, and building, are
	 * the host's admin's. */
	return (call_open(req, op, mutate, mutate, op == OP_AGENT_UPDATE ||
	    op == OP_AGENT_BUILD || op == OP_CONSOLE_UPDATE, false));
}

/*
 * call_new()'s, guard() told checked (a change's CSRF checks and a
 * token's reach), mutate and admin the role on the host it needs.
 */
static struct call *
call_open(struct http_request *req, enum op op, bool checked, bool mutate,
    bool admin, bool settings_checked)
{
	const struct server	*s;
	struct call		*c;
	uint64_t		 t0, t1;
	char			 sid[16];

	t0 = now_us();
	if (!(settings_checked ? guard_current(req, checked) : guard(req,
	    checked)))
		return (NULL);
	t1 = now_us();
	if (!(op == OP_RESTCONF ? restconf_host(req->path, sid,
	    sizeof(sid)) : server_capture(req, sid, sizeof(sid))) ||
	    (s = server_find(sid)) == NULL) {
		reply_error(req, 404, "not_found", "no such server");
		return (NULL);
	}
	/* The user's role on this host (users.c). */
	if (!host_allowed(req, sid, mutate, admin))
		return (NULL);
	c = xcalloc(1, sizeof(*c));
	c->op = op;
	c->reads = req->method == HTTP_METHOD_GET;
	c->need = admin ? ROLE_ADMIN : mutate ? ROLE_OPERATOR : ROLE_VIEWER;
	c->t0 = t0;
	c->auth_us = t1 - t0;
	strlcpy(c->sid, s->id, sizeof(c->sid));
	c->sname = xstrdup(s->name);
	c->uri = xstrdup(s->uri);
	c->peer = s->peer_name != NULL ? xstrdup(s->peer_name) : NULL;
	/* Mounted GETs have no job timer. */
	if (op != OP_RESTCONF || !c->reads)
		c->safe_wait = servers_safe_wait(s->uri);
	snprintf(c->route, sizeof(c->route), "%s %s",
	    req->method == HTTP_METHOD_GET ? "GET" :
	    req->method == HTTP_METHOD_DELETE ? "DELETE" :
	    req->method == HTTP_METHOD_PUT ? "PUT" :
	    req->method == HTTP_METHOD_PATCH ? "PATCH" : "POST", req->path);
	return (c);
}

static int
call_start(struct http_request *req, struct call *c)
{

	req->hdlr_extra = c;
	task_create(&c->task, call_run);
	task_bind_request(&c->task, req);
	task_run_host(&c->task);
	return (WEB_RETRY);
}

/*
 * A GET of a host's read: its call set up by setup from the path and
 * query, then run; refused when setup says why.
 */
static int
read_route(struct http_request *req, enum op op, read_setup *setup)
{
	struct call	*c;
	const char	*why;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, op)) == NULL)
		return (WEB_OK);
	if (setup != NULL && (why = setup(c, RQ_OF(req))) != NULL) {
		call_release(c);
		free(c);
		return (reply_error(req, 400, "invalid", "%s", why));
	}
	return (call_start(req, c));
}

/* Called again by the server until the task is done, then replies. */
static int
call_finish(struct http_request *req)
{
	struct call	*c;

	c = req->hdlr_extra;
	if (task_state(&c->task) != TASK_STATE_FINISHED) {
		http_request_sleep(req);
		return (WEB_RETRY);
	}
	if (c->op == OP_RESTCONF)
		return (restconf_finish(req, c));
	if (cyang_bridged(req->path))
		return (cyang_bridge_raw(req, c->status, c->json));
	http_response_header(req, "content-type",
	    "application/json; charset=utf-8");
	http_response_header(req, "cache-control", "no-store");
	http_response_header(req, "x-content-type-options", "nosniff");
	if (c->json != NULL)
		http_response(req, c->status, c->json, strlen(c->json));
	else
		http_response(req, HTTP_STATUS_INTERNAL_ERROR, NULL, 0);
	return (WEB_OK);
}

/*
 * on_free of the host routes: what the call holds goes with the request,
 * whether it was answered or the browser went away first.  The server asks
 * every time it tries to free the request, also while the task still
 * runs; it destroys the finished task and frees the call itself.
 */
void
api_call_free(struct http_request *req)
{
	struct call	*c;

	settings_refresh_free(req);
	ucl_object_unref(req->template_input);
	req->template_input = NULL;
	store_snapshot_free(&req->templates_read);
	servers_dns_free(req);
	if (req->host_dns != NULL || (c = req->hdlr_extra) == NULL ||
	    !task_finished(&c->task))
		return;
	call_release(c);
}

/* What a call holds, let go; the call itself is the caller's. */
static void
call_release(struct call *c)
{
	size_t	i;

	free(c->json);
	c->json = NULL;
	restconf_free(c->rc);
	free(c->rc_json);
	c->rc = NULL;
	c->rc_json = NULL;
	free(c->sname);
	free(c->uri);
	free(c->peer);
	c->sname = c->uri = c->peer = NULL;
	free(c->host_keys);
	c->host_keys = NULL;
	free(c->text);
	c->text = NULL;
	free(c->listen);
	free(c->unlisten);
	free(c->sctp_also);
	free(c->chat);
	c->listen = c->unlisten = c->sctp_also = c->chat = NULL;
	free(c->from_uri);
	free(c->from_peer);
	c->from_uri = c->from_peer = NULL;
	if (c->key != NULL)
		explicit_bzero(c->key, strlen(c->key));
	if (c->new_key != NULL)
		explicit_bzero(c->new_key, strlen(c->new_key));
	free(c->key);
	free(c->new_key);
	c->key = c->new_key = NULL;
	call_free_vars(c);
	for (i = 0; i < c->naccept; i++)
		free(c->accept[i]);
	c->naccept = 0;
	for (i = 0; i < c->nnames; i++)
		free(c->names[i]);
	free(c->names);
	c->names = NULL;
	c->nnames = 0;
	for (i = 0; i < c->nothers; i++)
		free(c->others[i]);
	free(c->others);
	c->others = NULL;
	c->nothers = 0;
	for (i = 0; i < c->nops; i++)
		free(c->ops[i]);
	free(c->ops);
	c->ops = NULL;
	c->nops = 0;
	for (i = 0; i < c->nspecs; i++)
		spec_free(&c->specs[i]);
	free(c->specs);
	c->specs = NULL;
	c->nspecs = 0;
}

/*
 * POST hosts/host=<id>/agent-build (console-update too): have the host
 * build arcana-agent
 * from agent_source, and keep it as the one the console sends.
 */
int
api_agent_build(struct http_request *req)
{
	ucl_object_t		*body;
	const ucl_object_t	*v;
	struct call		*c;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	/* The same repository, for the console itself, where it runs. */
	if ((c = call_new(req, strstr(req->path, "/console-update") != NULL ?
	    OP_CONSOLE_UPDATE : OP_AGENT_BUILD)) == NULL)
		return (WEB_OK);
	if (cfg.agent_source == NULL) {
		free(c->sname);
		free(c->uri);
		free(c->peer);
		free(c);
		return (reply_error(req, 409, "unconfigured", "agent_source "
		    "in web.conf names no repository to build from"));
	}
	/* {"host_keys": "..."}: the lines the user confirmed. */
	if ((body = read_json(req)) != NULL) {
		if ((v = ucl_object_lookup(body, "host_keys")) != NULL &&
		    ucl_object_type(v) == UCL_STRING)
			c->host_keys = xstrdup(ucl_object_tostring(v));
		c->agent_only = c->op == OP_CONSOLE_UPDATE &&
		    ucl_flag(body, "agent_only");
		ucl_object_unref(body);
	}
	if (c->op == OP_CONSOLE_UPDATE && !c->agent_only &&
	    strncmp(c->uri, "unix:", 5) != 0) {
		free(c->host_keys);
		free(c->sname);
		free(c->uri);
		free(c->peer);
		free(c);
		return (reply_error(req, 409, "remote", "the console is "
		    "updated through the agent of the host it runs on: a "
		    "server added by its local socket"));
	}
	return (call_start(req, c));
}

/*
 * POST hosts/host=<id>/agent-update, {"restart": true}: send the host
 * the console's arcana-agent; with restart, have it restart its service.
 * {"downgrade": true}: one older than the host's, which the host
 * refuses otherwise, saying so.
 */
int
api_agent_update(struct http_request *req)
{
	ucl_object_t	*body;
	struct call	*c;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_AGENT_UPDATE)) == NULL)
		return (WEB_OK);
	if ((body = read_json(req)) != NULL) {
		c->restart = ucl_object_toboolean(ucl_object_lookup(body,
		    "restart"));
		c->downgrade = ucl_object_toboolean(ucl_object_lookup(body,
		    "downgrade"));
		ucl_object_unref(body);
	}
	return (call_start(req, c));
}

/*
 * ?jail=name into the call: the vnet jail whose network is meant.
 * False when it is no name of a jail.
 */
static bool
pick_scope(const struct rq *q, struct call *c)
{
	const char	*p;

	if (!rq_param(q, "jail", c->scope, sizeof(c->scope)))
		return (true);
	for (p = c->scope; *p != '\0'; p++)
		if (!isalnum((unsigned char)*p) && strchr("_.-", *p) == NULL)
			return (false);
	return (true);
}

/*
 * A body of YANG-CBOR (RFC 9254's application/yang-data+cbor), keys the
 * SIDs of s: its RFC 7951 JSON.  NULL: none, or not YANG-CBOR of s.
 */
#define	CBOR_BODY_MAX	(8 * 1024 * 1024)

static ucl_object_t *
read_cbor(struct http_request *req, const struct cbl_ysids *s,
    const struct rcreq *act)
{
	struct cbl_ybuf		 b = { NULL, 0, 0 };
	struct ucl_parser	*p;
	ucl_object_t		*o = NULL;
	uint8_t			*buf;
	size_t			 len;
	ssize_t			 r;
	char			 why[160];

	if (s == NULL || (buf = malloc(CBOR_BODY_MAX)) == NULL)
		return (NULL);
	for (len = 0; len < CBOR_BODY_MAX; len += (size_t)r)
		if ((r = http_body_read(req, buf + len, CBOR_BODY_MAX -
		    len)) <= 0)
			break;
	/* An action's input: {its SID: input}. */
	if (act != NULL) {
		if (len > 0 && len < CBOR_BODY_MAX)
			o = restconf_act_input(act, s, buf, len);
	} else if (len > 0 && len < CBOR_BODY_MAX && cbl_yxlate_json(s, buf, len,
	    &b, why, sizeof(why)) == 0) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_chunk(p, b.p, b.len))
			o = ucl_parser_get_object(p);
		ucl_parser_free(p);
	}
	explicit_bzero(buf, len);
	free(buf);
	cbl_ybuf_free(&b);
	return (o);
}

/*
 * A host's entry below /restconf/data or a datastore's root
 * (restconf.c): GET reads; POST, PUT, PATCH and DELETE change the
 * candidate; a POST of ietf-netconf's commit, cancel-commit or
 * discard-changes runs it, the commit that confirms over a connection
 * of its own; a POST of an action or another rpc invokes it.  The
 * conditions on the datastore's entity-tag are the console's to judge,
 * before the host is asked.
 */
int
api_restconf_host(struct http_request *req)
{
	struct call	*c;
	struct rcreq	*rc;
	ucl_object_t	*body = NULL;
	const char	*why = NULL, *ctype = NULL, *accept = NULL;
	bool		 cbor, get;
	int		 st, role;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	get = req->method == HTTP_METHOD_GET;
	if (get && !settings_refresh_read(req))
		return (WEB_RETRY);
	/* An action's role is its own: one that reads a viewer's, a
	 * token's that reads, but every POST of a browser's checked. */
	rc = restconf_parse(req->path, req->query_string, &why);
	if (restconf_owner_action(rc) &&
	    (!session_valid(req) || req_console(req) != CROLE_OWNER)) {
		restconf_free(rc);
		return (restconf_error(req, 403,
		    "Developer Mode requires an owner session"));
	}
	if ((role = restconf_act_role(rc)) == RC_ACT_NONE && !get)
		c = call_new(req, OP_RESTCONF);
	else if (role == RC_ACT_NONE)
		c = call_open(req, OP_RESTCONF, false, false, false, true);
	else
		c = call_open(req, OP_RESTCONF, role != RC_ACT_READ ||
		    session_valid(req), role != RC_ACT_READ, role ==
		    RC_ACT_ADMIN, get);
	if (c == NULL) {
		restconf_free(rc);
		return (WEB_OK);
	}
	if ((c->rc = rc) == NULL) {
		call_release(c);
		free(c);
		return (restconf_error(req, why == restconf_no_node ? 404 :
		    400, why));
	}
	if (role == RC_ACT_READ)
		c->reads = true;
	(void)http_request_header(req, "content-type", &ctype);
	(void)http_request_header(req, "accept", &accept);
	if (req->method != HTTP_METHOD_GET && req->method !=
	    HTTP_METHOD_DELETE) {
		cbor = ctype != NULL && strncasecmp(ctype,
		    "application/yang-data+cbor", 26) == 0;
		if (cbor) {
			/* By the host's numbering where it is kept. */
			struct yview *v = ycache_peek(c->uri);

			body = read_cbor(req, v != NULL ? yview_sids(v) :
			    restconf_agent_sids(), role != RC_ACT_NONE ? rc :
			    NULL);
			ycache_put(v);
		} else
			body = read_json(req);
		/* A body there that is not JSON (RFC 8040 section 7), or
		 * not YANG-CBOR of the host's modules. */
		if (body == NULL && req->http_body != NULL &&
		    req->http_body->length > 0) {
			call_release(c);
			free(c);
			return (restconf_error_tag(req, 400,
			    "malformed-message", cbor ? "the body is not "
			    "YANG-CBOR of the host's modules" : "the body is "
			    "not JSON"));
		}
	}
	/* A job's safe-wait the host's timer (OP_JOB_SUBMIT's too). */
	st = restconf_prepare(c->rc, req->method, ctype, body, &why);
	if (st == 0 && restconf_job_admin(c->rc)) {
		if (!host_allowed(req, c->sid, true, true)) {
			call_release(c);
			free(c);
			return (WEB_OK);
		}
		c->need = ROLE_ADMIN;
	}
	if (st == 0 && req->method != HTTP_METHOD_GET)
		st = restconf_safe_wait(c->rc, servers_safe_wait(c->uri), &why);
	if (st == 0 && (st = restconf_media(c->rc, accept, &why)) == 0)
		st = restconf_precondition(req, c->rc, c->uri);
	if (st != 0) {
		(void)restconf_refuse(req, c->rc, c->uri, st, why);
		call_release(c);
		free(c);
		return (WEB_OK);
	}
	c->fresh = restconf_confirms(c->rc);
	return (call_start(req, c));
}

/*
 * A host's RESTCONF reply: what restconf_run() made, else the call's
 * own error (the host not reached, the request refused) as
 * ietf-restconf's.
 */
static int
restconf_finish(struct http_request *req, struct call *c)
{
	const ucl_object_t	*e;
	struct ucl_parser	*p;
	ucl_object_t		*top;
	const char		*msg;
	const void		*body;
	size_t			 len;

	/* YANG-CBOR, as the agent had it. */
	if (c->rc_json != NULL && restconf_body(c->rc, &body, &len)) {
		http_response_header(req, "content-type",
		    "application/yang-data+cbor; id=sid");
		http_response_header(req, "cache-control", "no-store");
		http_response_header(req, "x-content-type-options", "nosniff");
		restconf_headers(req, c->rc, c->uri, c->rc_status);
		http_response(req, c->rc_status, body, len);
		return (WEB_OK);
	}
	if (c->rc_json != NULL) {
		http_response_header(req, "content-type",
		    "application/yang-data+json");
		http_response_header(req, "cache-control", "no-store");
		http_response_header(req, "x-content-type-options", "nosniff");
		restconf_headers(req, c->rc, c->uri, c->rc_status);
		http_response(req, c->rc_status, c->rc_json,
		    strlen(c->rc_json));
		return (WEB_OK);
	}
	top = NULL;
	msg = "the host was not reached";
	if (c->json != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_string(p, c->json, 0))
			top = ucl_parser_get_object(p);
		ucl_parser_free(p);
		if ((e = ucl_object_lookup(top, "error")) != NULL &&
		    ucl_object_lookup(e, "message") != NULL)
			msg = ucl_object_tostring(ucl_object_lookup(e,
			    "message"));
	}
	(void)restconf_error(req, c->status != 0 && c->status != 200 ?
	    c->status : 502, msg);
	ucl_object_unref(top);
	return (WEB_OK);
}

/*
 * GET hosts/host=<id>/drift: what the host has otherwise than its
 * running configuration says (drift.c), under "drift".
 */
int
api_drift(struct http_request *req)
{

	return (read_route(req, OP_DRIFT, NULL));
}

/*
 * GET hosts/host=<id>/transport: the agent's listeners and the
 * connections open to it.  POST listen {"retry": true}: it starts the SCTP
 * listeners that are not up; {"sctp_also": "address ..."}: the other
 * addresses its SCTP listeners are bound to ("" none).
 */
int
api_transport(struct http_request *req)
{
	struct call	*c;
	ucl_object_t	*body;

	if (req->method == HTTP_METHOD_GET)
		return (read_route(req, OP_TRANSPORT, NULL));
	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_TRANSPORT)) == NULL)
		return (WEB_OK);
	if ((body = read_json(req)) != NULL) {
		c->retry = ucl_flag(body, "retry");
		if (ucl_str(body, "sctp_also") != NULL)
			c->sctp_also = xstrdup(ucl_str(body, "sctp_also"));
		ucl_object_unref(body);
	}
	return (call_start(req, c));
}

/*
 * GET hosts/host=<id>/configuration: the host as a bundle, its secrets
 * not in it (config-export).  POST export-configuration {"secrets":
 * true}: with them, for one who may change the host.
 */
int
api_config_export(struct http_request *req)
{
	struct call	*c;
	ucl_object_t	*body;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_CONFIG_EXPORT)) == NULL)
		return (WEB_OK);
	c->reads = true;
	if (req->method == HTTP_METHOD_POST && (body = read_json(req)) !=
	    NULL) {
		c->refresh = ucl_flag(body, "secrets");
		ucl_object_unref(body);
	}
	return (call_start(req, c));
}

/*
 * POST hosts/host=<id>/apply-configuration {"bundle": {...} | "from":
 * "<id>",
 * "dry_run", "anyway", "hostname"}: a bundle made this host's
 * configuration (config-apply); from another host the console has, its
 * bundle read there with its secrets, which do not pass through the
 * page.
 */
int
api_config_apply(struct http_request *req)
{
	const struct server	*from;
	struct call		*c;
	ucl_object_t		*body;
	const ucl_object_t	*b;
	const char		*fid, *hn, *tn;
	unsigned char		*text;

	if (req->method == HTTP_METHOD_GET)
		return (api_config_export(req));
	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_CONFIG_APPLY)) == NULL)
		return (WEB_OK);
	body = req->template_input;
	req->template_input = NULL;
	if (body == NULL && (body = read_json(req)) == NULL) {
		call_release(c);
		free(c);
		return (reply_error(req, 400, "invalid", "a JSON object: bundle "
		    "or from"));
	}
	c->dry_run = ucl_flag(body, "dry_run");
	c->anyway = ucl_flag(body, "anyway");
	if ((hn = ucl_str(body, "hostname")) != NULL)
		snprintf(c->hostname, sizeof(c->hostname), "%s", hn);
	fid = ucl_str(body, "from");
	b = ucl_object_lookup(body, "bundle");
	/* A template, made this host's by its values: as a bundle, by one
	 * the templates are open to (its dry run shows a template's files). */
	if ((tn = ucl_str(body, "template")) != NULL) {
		char	why[300], *json;

		if (req_may_path(req, CYANG_DATA "templates", false, NULL, why,
		    sizeof(why)) != 0) {
			ucl_object_unref(body);
			call_release(c);
			free(c);
			return (reply_error(req, 403, "role", "the templates are "
			    "the console's operators' and owners'"));
		}
		json = NULL;
		if (!template_name_ok(tn))
			strlcpy(why, "a template's name", sizeof(why));
		else if (!templates_read(req)) {
			/* read_json() consumed the input. Recheck access on wake. */
			req->template_input = body;
			call_release(c);
			free(c);
			return (WEB_RETRY);
		} else
			json = template_render(req, tn, req_tenant(req),
			    ucl_object_lookup(body, "values"), why, sizeof(why));
		store_snapshot_free(&req->templates_read);
		if (json == NULL) {
			ucl_object_unref(body);
			call_release(c);
			free(c);
			return (reply_error(req, 400, "invalid", "%s", why));
		}
		c->text = json;
	} else if (fid != NULL && (from = server_find(fid)) != NULL &&
	    host_role_ok(req, fid, false, false)) {
		c->from_uri = xstrdup(from->uri);
		c->from_peer = from->peer_name != NULL ?
		    xstrdup(from->peer_name) : NULL;
	} else if (b != NULL && ucl_object_type(b) == UCL_OBJECT &&
	    (text = ucl_object_emit(b, UCL_EMIT_JSON_COMPACT)) != NULL) {
		c->text = xstrdup((char *)text);
		free(text);
	} else {
		ucl_object_unref(body);
		call_release(c);
		free(c);
		return (reply_error(req, 400, "invalid", fid != NULL ? "no "
		    "such host to read the bundle from" : "bundle, a host's "
		    "bundle as config-export made it, or from, a host"));
	}
	ucl_object_unref(body);
	return (call_start(req, c));
}

/*
 * POST hosts/host=<id>/switch-transport {"transport": "sctp" | "tcp"}:
 * reach the agent the other way, at the same address and port.  The
 * agent is asked there first, on a connection of its own, and the
 * server is changed only when it answers: there is no falling back
 * from one to the other by itself.
 */
int
api_transport_switch(struct http_request *req)
{
	struct call	*c;
	ucl_object_t	*body;
	const char	*to, *rest;
	char		*uri;
	size_t		 len;
	int		 rc;

	if ((c = req->hdlr_extra) != NULL) {
		if (!servers_dns_resume(req))
			return (WEB_RETRY);
		if (task_state(&c->task) == TASK_STATE_FINISHED &&
		    c->moved) {
			rc = servers_move(req, c->sid, c->from_uri, c->uri);
			if (rc == SERVERS_DNS_WAIT)
				return (WEB_RETRY);
			c->moved = false;
			if (rc != 0) {
				c->status = 500;
				free(c->json);
				c->json = strdup("{\"error\":{\"code\":"
				    "\"store\",\"message\":\"it answers "
				    "there, but the change could not be "
				    "saved\"}}");
			}
		}
		return (call_finish(req));
	}
	/* Moving where a host is reached is its admin's, as a move is
	 * (servers.c). */
	if ((c = call_open(req, OP_HELLO, true, true, true, false)) == NULL)
		return (WEB_OK);
	to = NULL;
	if ((body = read_json(req)) != NULL)
		to = ucl_str(body, "transport");
	rest = strncmp(c->uri, "tcp://", 6) == 0 ? c->uri + 6 : strncmp(
	    c->uri, "sctp://", 7) == 0 ? c->uri + 7 : NULL;
	if (to == NULL || rest == NULL || (strcmp(to, "sctp") != 0 &&
	    strcmp(to, "tcp") != 0)) {
		if (body != NULL)
			ucl_object_unref(body);
		free(c->sname);
		free(c->uri);
		free(c->peer);
		free(c);
		return (reply_error(req, 400, "invalid", "transport is sctp "
		    "or tcp, for a server reached over one of them"));
	}
	len = strlen(rest) + 8;
	uri = xmalloc(len);
	snprintf(uri, len, "%s://%s", to, rest);
	ucl_object_unref(body);
	c->from_uri = c->uri;
	c->uri = uri;
	c->fresh = true;
	c->reads = false;
	req->hdlr_extra = c;
	task_create(&c->task, call_run);
	task_bind_request(&c->task, req);
	/* The URI just made of the server's own: no server's yet. */
	c->task.who.flags |= P_F_NEWURI;
	task_run_host(&c->task);
	return (WEB_RETRY);
}

/*
 * POST hosts/host=<id>/capture[?jail=], {"source", "filter",
 * "packets", "seconds"}: packets taken with tcpdump; no source, the
 * sources there are.  What was on the wire is no read-only token's: a
 * session's, with the change header, as a change is.
 */
int
api_capture(struct http_request *req)
{
	struct call		*c;
	ucl_object_t		*body;
	const ucl_object_t	*v;
	const char		*s;
	bool			 bad;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_CAPTURE)) == NULL)
		return (WEB_OK);
	bad = !pick_scope(RQ_OF(req), c) || (body = read_json(req)) == NULL;
	if (!bad) {
		if ((s = ucl_str(body, "source")) != NULL) {
			if (strlen(s) >= 16 || s[strspn(s, "abcdefghijklmnopq"
			    "rstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")] !=
			    '\0')
				bad = true;
			else
				strlcpy(c->address, s, sizeof(c->address));
		}
		if ((s = ucl_str(body, "filter")) != NULL && s[0] != '\0') {
			if (strlen(s) > 128 || strpbrk(s, "\r\n") != NULL)
				bad = true;
			else
				c->text = xstrdup(s);
		}
		if ((v = ucl_object_lookup(body, "seconds")) != NULL)
			c->fib = (uint32_t)MAX(0, MIN(60, ucl_object_toint(v)));
		if ((v = ucl_object_lookup(body, "packets")) != NULL) {
			c->has_pos = true;
			c->pos = (uint64_t)MAX(1, MIN(500, ucl_object_toint(v)));
		}
		ucl_object_unref(body);
	}
	if (bad) {
		free(c->text);
		free(c->sname);
		free(c->uri);
		free(c->peer);
		free(c);
		return (reply_error(req, 400, "invalid", "a source is an "
		    "interface's or a tap's name, a filter one line of 128 "
		    "characters at most; jail is a jail's name"));
	}
	return (call_start(req, c));
}

/*
 * arcana-console's hosts/host=<id>/dataset-key, {"dataset", "key",
 * "new-key"}: the key of an encrypted dataset asked for at a prompt,
 * typed: loaded, or changed.  Not a job: a job is kept.  The keys are
 * zeroed as the call ends, and are in no log.  The console's own action
 * (cyang.c's bridge): a dataset's name has a /, which no path below the
 * host's entry in the fleet mount carries.
 */
int
api_zfs_key(struct http_request *req)
{
	struct call	*c;
	ucl_object_t	*body;
	const char	*s;
	bool		 bad;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_ZFS_KEY)) == NULL)
		return (WEB_OK);
	bad = (body = read_json(req)) == NULL;
	if (!bad) {
		if ((s = ucl_str(body, "dataset")) == NULL || s[0] == '\0' ||
		    strlen(s) > 255)
			bad = true;
		else
			c->text = xstrdup(s);
		if ((s = ucl_str(body, "key")) != NULL && s[0] != '\0')
			c->key = xstrdup(s);
		if ((s = ucl_str(body, "new_key")) != NULL && s[0] != '\0')
			c->new_key = xstrdup(s);
		if ((c->key != NULL && strlen(c->key) > 512) || (c->new_key !=
		    NULL && strlen(c->new_key) > 512) || (c->key == NULL &&
		    c->new_key == NULL))
			bad = true;
		/* The body's copy of them wiped too, before it is freed. */
		if ((s = ucl_str(body, "key")) != NULL)
			explicit_bzero((char *)(uintptr_t)s, strlen(s));
		if ((s = ucl_str(body, "new_key")) != NULL)
			explicit_bzero((char *)(uintptr_t)s, strlen(s));
		ucl_object_unref(body);
	}
	if (bad) {
		if (c->key != NULL)
			explicit_bzero(c->key, strlen(c->key));
		if (c->new_key != NULL)
			explicit_bzero(c->new_key, strlen(c->new_key));
		free(c->key);
		free(c->new_key);
		free(c->text);
		free(c->sname);
		free(c->uri);
		free(c->peer);
		free(c);
		return (reply_error(req, 400, "invalid", "a dataset, and a key "
		    "to load or a new one, 512 characters at most"));
	}
	return (call_start(req, c));
}

/*
 * GET hosts/host=<id>/tls: the host's own certificate, its chain and
 * the CAs it trusts; POST renew-tls: renewed, from the console's CA.
 */
int
api_tls(struct http_request *req)
{
	struct call	*c;

	if (req->method == HTTP_METHOD_GET)
		return (read_route(req, OP_TLS, NULL));
	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((c = call_new(req, OP_TLS)) == NULL)
		return (WEB_OK);
	c->renew = true;
	return (call_start(req, c));
}

/* A jail's name as a jail(8) takes it: letters, digits, _, - and . */
static bool
inspect_jail_ok(const char *s)
{

	return (s[0] != '\0' && s[0] != '.' && s[0] != '-' && strlen(s) < 64 &&
	    strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	    "0123456789_.-") == strlen(s) && strstr(s, "..") == NULL);
}

/*
 * POST hosts/host=<id>/inspection-ca {"renew": true, "jail": <name>}:
 * SSL inspection's CA on the host, or on a jail's own SSLproxy, its
 * intermediate from the root of its tenant fleet.
 */
int
api_inspect_ca(struct http_request *req)
{
	const struct server	*s;
	struct call		*c;
	ucl_object_t		*body;
	const char		*j;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if ((body = read_json(req)) != NULL && (j = ucl_object_tostring(
	    ucl_object_lookup(body, "jail"))) != NULL && j[0] != '\0' &&
	    !inspect_jail_ok(j)) {
		ucl_object_unref(body);
		return (reply_error(req, 400, "jail", "not a jail's name"));
	}
	if ((c = call_new(req, OP_INSPECT_CA)) == NULL) {
		if (body != NULL)
			ucl_object_unref(body);
		return (WEB_OK);
	}
	if ((s = server_find(c->sid)) != NULL && s->tenant != NULL)
		snprintf(c->tenant, sizeof(c->tenant), "%s", s->tenant);
	if (body != NULL) {
		c->renew = ucl_flag(body, "renew");
		if ((j = ucl_object_tostring(ucl_object_lookup(body, "jail"))) !=
		    NULL)
			snprintf(c->jail, sizeof(c->jail), "%s", j);
		ucl_object_unref(body);
	}
	return (call_start(req, c));
}

/*
 * POST hosts/host=<id>/nacm-sync: the console's roles synchronized to
 * the host's access rules (NACM): its owners in the host's group admin,
 * its other users out of it; those whose role on the host is an
 * operator's in its group operator, with what an operator may there
 * (ytrans_nacm_sync()); nothing else of the rules touched.  The
 * console's owners alone may ask: the console does it as itself.
 */
int
api_nacm_sync(struct http_request *req)
{
	struct call	*c;
	const char	*u;

	if (req->hdlr_extra != NULL)
		return (call_finish(req));
	if (req->method != HTTP_METHOD_POST)
		return (reply_error(req, 405, "method", "POST"));
	if (!guard(req, true))
		return (WEB_OK);
	if ((u = session_user(req)) == NULL || user_console(u) != CROLE_OWNER)
		return (reply_error(req, 403, "role", "the console's roles are "
		    "synchronized to the hosts by an owner of the console"));
	if ((c = call_new(req, OP_NACM_SYNC)) == NULL)
		return (WEB_OK);
	c->names = xcalloc(USERS_SYNC_MAX, sizeof(*c->names));
	c->nnames = users_names(c->names, USERS_SYNC_MAX, true);
	c->others = xcalloc(USERS_SYNC_MAX, sizeof(*c->others));
	c->nothers = users_names(c->others, USERS_SYNC_MAX, false);
	c->ops = xcalloc(USERS_SYNC_MAX, sizeof(*c->ops));
	c->nops = users_operators(c->ops, USERS_SYNC_MAX, c->sid);
	return (call_start(req, c));
}

/* A query string parameter's value, raw (no %-decoding needed here). */
static bool
rq_param(const struct rq *q, const char *name, char *buf, size_t len)
{
	const char	*p, *e;
	size_t		 nl;

	buf[0] = '\0';
	nl = strlen(name);
	for (p = q->query; p != NULL && *p != '\0'; p = e != NULL ? e + 1 :
	    NULL) {
		e = strchr(p, '&');
		if (strncmp(p, name, nl) == 0 && p[nl] == '=') {
			snprintf(buf, len, "%.*s", (int)(e != NULL ?
			    (size_t)(e - p) - nl - 1 : strlen(p + nl + 1)),
			    p + nl + 1);
			return (true);
		}
	}
	return (false);
}

#include "jobs_spec.h"

/* Is kind one the console sends (workflows.c checks jobs.yaml's)? */
bool
hosts_job_kind_known(const char *kind)
{
	size_t	i;

	for (i = 0; i < nitems(job_kind_names); i++)
		if (job_kind_names[i] != NULL && strcmp(kind,
		    job_kind_names[i]) == 0)
			return (true);
	return (false);
}

static const char *job_state_names[] = {
	[ARC_JOB_STATE_QUEUED] = "queued",
	[ARC_JOB_STATE_RUNNING] = "running",
	[ARC_JOB_STATE_DONE] = "done",
	[ARC_JOB_STATE_CANCELLED] = "cancelled",
	[ARC_JOB_STATE_UNCONFIRMED] = "unconfirmed",
};

/* A job; with its trace (steps), under the console's own steps. */
static ucl_object_t *
job_object(struct call *c, const struct arc_job *j,
    const struct arcana_jobs_step *steps, size_t nsteps, bool trace,
    uint64_t us)
{
	ucl_object_t	*o;

	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "id", ucl_object_fromint((int64_t)j->id));
	put_str(o, "kind", j->has_kind && j->kind < nitems(job_kind_names) ?
	    job_kind_names[j->kind] : NULL);
	put_str(o, "title", j->title);
	put_str(o, "state", j->has_state && j->state <
	    nitems(job_state_names) ? job_state_names[j->state] : "unknown");
	put(o, "ok", j->has_ok ? ucl_object_frombool(j->ok) :
	    ucl_object_typed_new(UCL_NULL));
	put_str(o, "error", j->error);
	/* A safe change waiting: when the host undoes it by itself. */
	if (j->has_confirm_by && j->confirm_by > 0)
		put(o, "confirm_by", ucl_object_fromint(j->confirm_by));
	put_str(o, "peer", j->peer);
	put_str(o, "user", j->user);
	put_str(o, "jail", j->jail);
	put(o, "created", ucl_object_fromint(j->created));
	put(o, "started", j->has_started ? ucl_object_fromint(j->started) :
	    ucl_object_typed_new(UCL_NULL));
	put(o, "finished", j->has_finished ? ucl_object_fromint(j->finished) :
	    ucl_object_typed_new(UCL_NULL));
	if (trace)
		put(o, "trace", trace_object(c, steps, nsteps, c->uri, true,
		    us));
	return (o);
}

static void
spec_free(struct arc_job_spec *sp)
{
	size_t	i;

	free((char *)(uintptr_t)sp->jail);
	free((char *)(uintptr_t)sp->address);
	free((char *)(uintptr_t)sp->interface);
	free((char *)(uintptr_t)sp->service);
	free((char *)(uintptr_t)sp->destination);
	free((char *)(uintptr_t)sp->gateway);
	free((char *)(uintptr_t)sp->tunnel_local);
	free((char *)(uintptr_t)sp->tunnel_remote);
	free((char *)(uintptr_t)sp->parent);
	free((char *)(uintptr_t)sp->verb);
	free((char *)(uintptr_t)sp->source);
	free((char *)(uintptr_t)sp->peer);
	free((char *)(uintptr_t)sp->endpoint);
	free((char *)(uintptr_t)sp->allowed_ips);
	free((char *)(uintptr_t)sp->description);
	free((char *)(uintptr_t)sp->conn);
	free((char *)(uintptr_t)sp->ipsec_mode);
	free((char *)(uintptr_t)sp->local_ts);
	free((char *)(uintptr_t)sp->remote_ts);
	free((char *)(uintptr_t)sp->pubkey);
	free((char *)(uintptr_t)sp->start_action);
	free((char *)(uintptr_t)sp->local_id);
	free((char *)(uintptr_t)sp->remote_id);
	free((char *)(uintptr_t)sp->child);
	free((char *)(uintptr_t)sp->local_cert);
	free((char *)(uintptr_t)sp->remote_cert);
	free((char *)(uintptr_t)sp->remote_ca);
	free((char *)(uintptr_t)sp->addressing);
	free((char *)(uintptr_t)sp->dataset);
	free((char *)(uintptr_t)sp->snapshot);
	free((char *)(uintptr_t)sp->copy);
	free((char *)(uintptr_t)sp->path);
	if (sp->text != NULL)
		explicit_bzero((char *)(uintptr_t)sp->text, strlen(sp->text));
	free((char *)(uintptr_t)sp->text);
	if (sp->preshared_key != NULL)
		explicit_bzero((char *)(uintptr_t)sp->preshared_key,
		    strlen(sp->preshared_key));
	free((char *)(uintptr_t)sp->preshared_key);
	free((char *)(uintptr_t)sp->lladdr);
	free((char *)(uintptr_t)sp->user);
	free((char *)(uintptr_t)sp->pkg_repo);
	for (i = 0; i < sp->variables.n; i++) {
		free((char *)(uintptr_t)sp->variables.v[i].key);
		free((char *)(uintptr_t)sp->variables.v[i].value);
	}
	free((void *)(uintptr_t)sp->variables.v);
	for (i = 0; i < sp->names.n; i++)
		free((char *)(uintptr_t)sp->names.v[i]);
	free((void *)(uintptr_t)sp->names.v);
	for (i = 0; i < sp->accept.n; i++)
		free((char *)(uintptr_t)sp->accept.v[i]);
	free((void *)(uintptr_t)sp->accept.v);
	memset(sp, 0, sizeof(*sp));
}

/*
 * {"kind": "jail-action", "jail": "web", "action": "restart"} and its
 * siblings into a spec; NULL, or what is wrong.  The daemon checks the
 * names again.
 */
static const char *
spec_from_json(const ucl_object_t *o, struct arc_job_spec *sp)
{
	const ucl_object_t	*set, *unset, *names, *v;
	ucl_object_iter_t	 it;
	struct arc_variable	*vars;
	const char		**nv, *kind, *a;
	size_t			 i, n;

	memset(sp, 0, sizeof(*sp));
	if (ucl_object_type(o) != UCL_OBJECT || (kind = ucl_str(o, "kind")) ==
	    NULL)
		return ("every job is an object with a kind");
	for (i = 0; i < nitems(job_kind_names); i++)
		if (strcmp(kind, job_kind_names[i]) == 0)
			break;
	if (i == nitems(job_kind_names))
		return ("unknown kind of job");
	sp->has_kind = true;
	sp->kind = (uint8_t)i;
	/* Each field as jobs.yaml has it (jobs_spec.h): its member, how it
	 * is read; a number out of its range, or not one, is not there. */
	for (i = 0; i < nitems(jobmembers); i++) {
		const struct jobmember	*m = &jobmembers[i];
		void			*at = (char *)sp + m->off;

		v = ucl_object_lookup(o, m->field);
		switch (m->type) {
		case JM_TEXT:
			if ((a = ucl_str(o, m->field)) != NULL && (*a != '\0' ||
			    m->keep_empty))
				*(const char **)at = xstrdup(a);
			break;
		case JM_NUM:
			if (v != NULL && ucl_object_type(v) == UCL_INT &&
			    ucl_object_toint(v) >= (int64_t)m->min &&
			    (uint64_t)ucl_object_toint(v) <= m->max) {
				*(bool *)((char *)sp + m->has) = true;
				*(uint32_t *)at = (uint32_t)ucl_object_toint(v);
			}
			break;
		case JM_BOOL:
			*(bool *)at = ucl_flag(o, m->field);
			break;
		}
	}
	/* The warnings a service's rc.conf change accepts, as a commit's:
	 * words, as many as there are. */
	if ((names = ucl_object_lookup(o, "accept")) != NULL) {
		if (ucl_object_type(names) != UCL_ARRAY ||
		    ucl_array_size(names) > 8)
			return ("accept is a list of warnings, 8 at most");
		nv = xcalloc(ucl_array_size(names) + 1, sizeof(*nv));
		sp->accept.v = nv;
		for (i = 0; i < ucl_array_size(names); i++) {
			if ((a = ucl_object_tostring(ucl_array_find_index(names,
			    (unsigned int)i))) == NULL)
				return ("accept is a list of warnings");
			nv[sp->accept.n++] = xstrdup(a);
		}
	}
	/* pkg -4 or -6, for a pkg-upgrade: one of the two. */
	if (ucl_object_toint(ucl_object_lookup(o, "pkg_ip")) == 4 ||
	    ucl_object_toint(ucl_object_lookup(o, "pkg_ip")) == 6) {
		sp->has_pkg_ip = true;
		sp->pkg_ip = (uint8_t)ucl_object_toint(ucl_object_lookup(o,
		    "pkg_ip"));
	}
	a = ucl_str(o, "action");
	switch (sp->kind) {
	case ARC_JOB_KIND_JAIL_ACTION:
		for (i = 0; a != NULL && i < nitems(action_names); i++)
			if (strcmp(a, action_names[i]) == 0)
				break;
		if (a == NULL || i == nitems(action_names) || sp->jail == NULL)
			return ("a jail-action needs a jail and an action");
		sp->has_action = true;
		sp->action = (uint8_t)i;
		break;
	case ARC_JOB_KIND_ADDRESS:
		if (sp->jail == NULL || sp->address == NULL)
			return ("an address job needs a jail and an address");
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
		for (i = 0; a != NULL && i < nitems(service_action_names); i++)
			if (strcmp(a, service_action_names[i]) == 0)
				break;
		if (a == NULL || i == nitems(service_action_names) ||
		    sp->service == NULL)
			return ("a service-action needs a service and an "
			    "action");
		sp->has_service_action = true;
		sp->service_action = (uint8_t)i;
		break;
	case ARC_JOB_KIND_IF_ADDRESS:
		if (sp->interface == NULL || sp->address == NULL)
			return ("an if-address job needs an interface and an "
			    "address");
		break;
	case ARC_JOB_KIND_REBOOT:
		if (sp->jail != NULL && sp->jail[0] != '\0')
			return ("a jail is restarted (jail-action), not rebooted");
		break;
	case ARC_JOB_KIND_NEIGHBOUR:
	case ARC_JOB_KIND_ROUTE:
		/* One boot list name, or none. */
		names = ucl_object_lookup(o, sp->kind == ARC_JOB_KIND_ROUTE ?
		    "route_name" : "pair_name");
		if (ucl_array_size(names) > 1 || (names != NULL &&
		    ucl_object_type(names) != UCL_ARRAY))
			return ("a boot name is a list of one name");
		if ((v = ucl_array_head(names)) != NULL) {
			if (ucl_object_type(v) != UCL_STRING ||
			    ucl_object_tostring(v)[0] == '\0')
				return ("a boot name must be a non-empty string");
			nv = xcalloc(1, sizeof(*nv));
			nv[0] = xstrdup(ucl_object_tostring(v));
			sp->names.v = nv;
			sp->names.n = 1;
		}
		if (sp->kind == ARC_JOB_KIND_NEIGHBOUR) {
			if (sp->verb == NULL || sp->address == NULL)
				return ("a neighbour needs a verb and an address");
			if ((strcmp(sp->verb, "rename") == 0) != (sp->names.n == 1))
				return ("only a neighbour rename takes one pair_name");
			break;
		}
		if (sp->destination == NULL)
			return ("a route job needs a destination");
		if (!sp->remove && (sp->gateway == NULL ||
		    sp->gateway[0] == '\0') && (sp->verb == NULL ||
		    strcmp(sp->verb, "keep") != 0 || !sp->persist ||
		    sp->names.n != 1 || sp->has_metric || sp->has_weight ||
		    sp->source != NULL))
			return ("to rename a boot route, use keep, persist and "
			    "one route_name without a gateway or route options");
		break;
	case ARC_JOB_KIND_IF_VNET:
		if (sp->interface == NULL || sp->jail == NULL)
			return ("an if-vnet job needs an interface and a jail");
		break;
	case ARC_JOB_KIND_IF_SET:
	case ARC_JOB_KIND_IF_CREATE:
	case ARC_JOB_KIND_IF_DESTROY:
		if (sp->interface == NULL)
			return ("the job needs an interface");
		break;
	case ARC_JOB_KIND_WIREGUARD:
		if (sp->interface == NULL || sp->verb == NULL)
			return ("a wireguard job needs an interface and a verb");
		break;
	case ARC_JOB_KIND_IPSEC:
		if (sp->verb == NULL || (strcmp(sp->verb, "init") != 0 &&
		    strcmp(sp->verb, "start") != 0 && sp->conn == NULL))
			return ("an ipsec job needs a verb, and a connection "
			    "but for init");
		break;
	case ARC_JOB_KIND_NETGRAPH:
	case ARC_JOB_KIND_BIRD:
	case ARC_JOB_KIND_KMOD:
	case ARC_JOB_KIND_ZFS:
	case ARC_JOB_KIND_ZPOOL:
	case ARC_JOB_KIND_MOUNT:
	case ARC_JOB_KIND_GPART:
	case ARC_JOB_KIND_CAM:
	case ARC_JOB_KIND_SYSCTL:
	case ARC_JOB_KIND_IPFW:
	case ARC_JOB_KIND_BRIDGE:
	case ARC_JOB_KIND_GENEVE:
	case ARC_JOB_KIND_PROCESS:
	case ARC_JOB_KIND_NTP:
	case ARC_JOB_KIND_RTADVD:
	case ARC_JOB_KIND_JAIL_CONF:
	case ARC_JOB_KIND_JAIL_ALLOW:
	case ARC_JOB_KIND_SSH:
	case ARC_JOB_KIND_CARP:
	case ARC_JOB_KIND_POUDRIERE:
	case ARC_JOB_KIND_BHYVE:
	case ARC_JOB_KIND_CLAMAV:
	case ARC_JOB_KIND_SURICATA:
	case ARC_JOB_KIND_NFS:
	case ARC_JOB_KIND_ISCSI:
	case ARC_JOB_KIND_HAST:
	case ARC_JOB_KIND_SYSFILE:
	case ARC_JOB_KIND_GEOM:
	case ARC_JOB_KIND_SMTPD:
	case ARC_JOB_KIND_SPEEDER:
	case ARC_JOB_KIND_MONITOR:
	case ARC_JOB_KIND_SSLPROXY:
	case ARC_JOB_KIND_CRON:
	case ARC_JOB_KIND_CRASH:
		/* Storage's verbs take more words; the host checks each. */
		names = ucl_object_lookup(o, "args");
		if (sp->kind == ARC_JOB_KIND_SYSCTL) {
			/* A name and its value, and no verb. */
			if (ucl_array_size(names) != 2)
				return ("a sysctl job needs a name and a "
				    "value as its args");
			free((void *)(uintptr_t)sp->verb);
			sp->verb = NULL;
		} else if (sp->kind == ARC_JOB_KIND_JAIL_ALLOW) {
			/* The jail and its allow.* words; live, persist; no verb. */
			if (sp->jail == NULL || ucl_array_size(names) == 0 ||
			    ucl_array_size(names) > 32 || (!sp->live && !sp->persist))
				return ("a jail-allow job names a jail, its "
				    "allow.name=0|1|unset words as args, 1 to 32, and "
				    "live, persist or both");
			free((void *)(uintptr_t)sp->verb);
			sp->verb = NULL;
		} else if (sp->kind == ARC_JOB_KIND_RTADVD) {
			/* The interface; the prefix and the DNS servers, or
			 * remove; no verb. */
			if (sp->interface == NULL || ucl_array_size(names) > 9 ||
			    (ucl_array_size(names) == 0 && !sp->remove))
				return ("an rtadvd job needs an interface, and "
				    "the prefix then up to 8 DNS servers as "
				    "its args, or says remove");
			free((void *)(uintptr_t)sp->verb);
			sp->verb = NULL;
		} else if (sp->kind == ARC_JOB_KIND_NTP) {
			/* The servers, and no verb; none with remove. */
			if (ucl_array_size(names) > 8 || (ucl_array_size(names)
			    == 0 && !sp->remove))
				return ("an ntp job names 1 to 8 servers, or "
				    "says remove");
			free((void *)(uintptr_t)sp->verb);
			sp->verb = NULL;
		} else
		if (sp->verb == NULL || (n = ucl_array_size(names)) >
		    (sp->kind >= ARC_JOB_KIND_IPFW ? 120u : sp->kind >=
		    ARC_JOB_KIND_ZFS ? 24u : 4u) ||
		    (n == 0 && sp->kind == ARC_JOB_KIND_NETGRAPH) ||
		    (n != 1 && sp->kind == ARC_JOB_KIND_KMOD))
			return ("the job needs a verb and its args");
		n = ucl_array_size(names);
		if (n == 0)
			break;
		nv = xcalloc(n, sizeof(*nv));
		sp->names.v = nv;
		it = NULL;
		while ((v = ucl_object_iterate(names, &it, true)) != NULL &&
		    sp->names.n < n)
			if (ucl_object_type(v) == UCL_STRING)
				nv[sp->names.n++] =
				    xstrdup(ucl_object_tostring(v));
		break;
	case ARC_JOB_KIND_IF_STATE:
		if (sp->interface == NULL || (v = ucl_object_lookup(o,
		    "up")) == NULL || ucl_object_type(v) != UCL_BOOLEAN)
			return ("an if-state job needs an interface and up, "
			    "true or false");
		sp->has_up = true;
		sp->up = ucl_object_toboolean(v);
		break;
	case ARC_JOB_KIND_SERVICE_CONFIG:
		if (sp->service == NULL)
			return ("a service-config needs a service");
		set = ucl_object_lookup(o, "set");
		unset = ucl_object_lookup(o, "unset");
		n = ucl_array_size(unset);
		it = NULL;
		while (set != NULL && ucl_object_type(set) == UCL_OBJECT &&
		    ucl_object_iterate(set, &it, true) != NULL)
			n++;
		if (n == 0 || n > 64)
			return ("a service-config needs variables to set");
		vars = xcalloc(n, sizeof(*vars));
		sp->variables.v = vars;
		it = NULL;
		while (set != NULL && ucl_object_type(set) == UCL_OBJECT &&
		    (v = ucl_object_iterate(set, &it, true)) != NULL) {
			vars[sp->variables.n].key = xstrdup(ucl_object_key(v));
			vars[sp->variables.n].value =
			    xstrdup(ucl_object_tostring_forced(v));
			sp->variables.n++;
		}
		it = NULL;
		while ((v = ucl_object_iterate(unset, &it, true)) != NULL &&
		    sp->variables.n < n) {
			if (ucl_object_type(v) != UCL_STRING)
				continue;
			vars[sp->variables.n].key =
			    xstrdup(ucl_object_tostring(v));
			vars[sp->variables.n].remove = true;
			sp->variables.n++;
		}
		break;
	default:
		names = ucl_object_lookup(o, "packages");
		if ((n = ucl_array_size(names)) > 0) {
			nv = xcalloc(n, sizeof(*nv));
			sp->names.v = nv;
			it = NULL;
			while ((v = ucl_object_iterate(names, &it, true)) !=
			    NULL && sp->names.n < n)
				if (ucl_object_type(v) == UCL_STRING)
					nv[sp->names.n++] =
					    xstrdup(ucl_object_tostring(v));
		}
		break;
	}
	return (NULL);
}

/*
 * A call the console makes itself, a workflow's: c on the host at uri,
 * in this thread, as a request's task would make it.  The reply's JSON,
 * as the API answers it (the caller's to free), and its status.
 */
static char *
self_call(struct call *c, const char *uri, const char *peer,
    const char *name, const char *what, int *status)
{
	char	*json;

	c->uri = xstrdup(uri);
	c->peer = peer != NULL && peer[0] != '\0' ? xstrdup(peer) : NULL;
	c->sname = xstrdup(name != NULL ? name : uri);
	c->t0 = now_us();
	if (c->route[0] == '\0')
		snprintf(c->route, sizeof(c->route), "workflow %s", what);
	(void)call_run(&c->task);
	json = c->json;
	c->json = NULL;
	*status = c->status;
	call_release(c);
	free(c);
	return (json);
}

/*
 * SSL inspection's CA on server sid where it has none, or on its jail's
 * own SSLproxy (the SD-WAN's apply, before an MBSF's form: the agent
 * takes no form without it), as inspection-ca makes it: its
 * intermediate from its tenant fleet's root.
 */
char *
hosts_inspect_ca(const char *sid, const char *jail, const char *uri,
    const char *peer, const char *name, int *status)
{
	const struct server	*s;
	struct call		*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_INSPECT_CA;
	c->if_missing = true;
	snprintf(c->sid, sizeof(c->sid), "%s", sid);
	snprintf(c->jail, sizeof(c->jail), "%s", jail != NULL ? jail : "");
	if ((s = server_find(sid)) != NULL && s->tenant != NULL)
		snprintf(c->tenant, sizeof(c->tenant), "%s", s->tenant);
	return (self_call(c, uri, peer, name, "inspection-ca", status));
}

/*
 * A Telegram message sent by the host's agent (notify), for the alerts'
 * thread or a task: the bot's token, the chat, the text.
 */
char *
hosts_notify(const char *uri, const char *peer, const char *name,
    const char *token, const char *chat, const char *text, int *status)
{
	struct call	*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_NOTIFY;
	c->key = xstrdup(token);
	c->chat = xstrdup(chat);
	c->text = xstrdup(text);
	snprintf(c->route, sizeof(c->route), "notify %s", chat);
	return (self_call(c, uri, peer, name, "notify", status));
}

/*
 * The host's listeners changed, for the move's task: listen there too,
 * unlisten that one, keep the change in rc.conf; on a connection of its
 * own.
 */
char *
hosts_listen(const char *uri, const char *peer, const char *name,
    const char *listen, const char *unlisten, bool keep, int *status)
{
	struct call	*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_TRANSPORT;
	c->fresh = true;
	c->listen = listen != NULL ? xstrdup(listen) : NULL;
	c->unlisten = unlisten != NULL ? xstrdup(unlisten) : NULL;
	c->listen_keep = keep;
	snprintf(c->route, sizeof(c->route), "move %s%s%s", listen != NULL ?
	    "listen " : "", listen != NULL ? listen : "", unlisten != NULL ?
	    " unlisten" : "");
	return (self_call(c, uri, peer, name, "transport", status));
}

/*
 * What a host, or a vnet jail of it, does with a packet and its reply
 * (path-check), for the troubleshooter's task; iface: where it comes in,
 * or NULL: by the route back.
 */
char *
hosts_path_check(const char *uri, const char *peer, const char *name,
    const char *jail, const char *src, const char *dst, const char *proto,
    uint32_t port, const char *iface, bool reply, int *status)
{
	struct call	*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_PATH_CHECK;
	c->preply = reply;
	c->reads = true;
	snprintf(c->psrc, sizeof(c->psrc), "%s", src);
	snprintf(c->pdst, sizeof(c->pdst), "%s", dst);
	snprintf(c->pproto, sizeof(c->pproto), "%s", proto != NULL ? proto :
	    "");
	c->pport = port;
	snprintf(c->ifname, sizeof(c->ifname), "%s", iface != NULL ? iface :
	    "");
	snprintf(c->jail, sizeof(c->jail), "%s", jail != NULL ? jail : "");
	snprintf(c->route, sizeof(c->route), "troubleshoot path-check");
	return (self_call(c, uri, peer, name, "path-check", status));
}

/* A job queued on a host; NULL and *errp when it is not one. */
char *
hosts_submit(const char *uri, const char *peer, const char *name,
    const ucl_object_t *job, int *status, const char **errp)
{
	struct call	*c;
	const char	*e;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_JOB_SUBMIT;
	c->specs = xcalloc(1, sizeof(*c->specs));
	c->nspecs = 1;
	if ((e = spec_from_json(job, &c->specs[0])) != NULL) {
		*errp = e;
		call_release(c);
		free(c);
		return (NULL);
	}
	*errp = NULL;
	c->safe_wait = servers_safe_wait(uri);
	return (self_call(c, uri, peer, name, "job-submit", status));
}

/* A job of a host, with its trace; a safe one is confirmed. */
char *
hosts_job(const char *uri, const char *peer, const char *name, uint64_t id,
    int *status)
{
	struct call	*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_JOB;
	c->jobid = id;
	c->reads = true;
	return (self_call(c, uri, peer, name, "job", status));
}

/*
 * Arcana itself, for a workflow's steps: the head of its repository
 * (source-head), the agent built from it and kept to send
 * (agent-build), the agent sent and restarted (agent-update), the
 * console updated where it runs (console-update).  NULL when what is
 * none of them.
 */
char *
hosts_arcana(const char *uri, const char *peer, const char *name,
    const char *what, const char *expected, int *status)
{
	static const struct {
		const char	*what;
		enum op		 op;
	} ops[] = {
		{ "source-head", OP_SOURCE_HEAD },
		{ "source-log", OP_SOURCE_LOG },
		{ "agent-build", OP_AGENT_BUILD },
		{ "agent-update", OP_AGENT_UPDATE },
		{ "console-update", OP_CONSOLE_UPDATE },
		{ "agent-install", OP_CONSOLE_UPDATE },
	};
	struct call	*c;
	size_t		 i;

	for (i = 0; i < nitems(ops); i++)
		if (strcmp(ops[i].what, what) == 0)
			break;
	if (i == nitems(ops))
		return (NULL);
	c = xcalloc(1, sizeof(*c));
	c->op = ops[i].op;
	c->restart = ops[i].op == OP_AGENT_UPDATE;
	c->agent_only = strcmp(what, "agent-install") == 0;
	if (expected != NULL)
		strlcpy(c->expected_commit, expected, sizeof(c->expected_commit));
	c->reads = ops[i].op == OP_SOURCE_HEAD || ops[i].op == OP_SOURCE_LOG;
	return (self_call(c, uri, peer, name, what, status));
}

/*
 * What a workflow's condition reads of a host: hello, jails, services,
 * stats, events, history or packages (those installed).  NULL when it
 * is none of them.
 */
char *
hosts_read(const char *uri, const char *peer, const char *name,
    const char *what, int *status)
{
	static const struct {
		const char	*what;
		enum op		 op;
	} reads[] = {
		{ "hello", OP_HELLO }, { "jails", OP_LIST },
		{ "services", OP_SERVICES }, { "stats", OP_STATS },
		{ "events", OP_EVENTS }, { "history", OP_HISTORY },
		{ "sdwan", OP_SDWAN },
		{ "packages", OP_PACKAGES },
	};
	struct call	*c;
	size_t		 i;

	for (i = 0; i < nitems(reads); i++)
		if (strcmp(reads[i].what, what) == 0)
			break;
	if (i == nitems(reads))
		return (NULL);
	c = xcalloc(1, sizeof(*c));
	c->op = reads[i].op;
	c->reads = true;
	c->installed = reads[i].op == OP_PACKAGES;
	return (self_call(c, uri, peer, name, what, status));
}

/*
 * A kind of the host's network (routes, interfaces, wireguard, ipsec;
 * net_kind_names), for a thread of the console's own; NULL when kind is
 * none.
 */
char *
hosts_net(const char *uri, const char *peer, const char *name,
    const char *kind, int *status)
{

	return (hosts_net_in(uri, peer, name, NULL, kind, status));
}

/* A vnet jail's network's (jail NULL: the host's). */
char *
hosts_net_in(const char *uri, const char *peer, const char *name,
    const char *jail, const char *kind, int *status)
{
	struct call	*c;
	size_t		 i;

	for (i = 0; i < nitems(net_kind_names); i++)
		if (net_kind_names[i] != NULL && strcmp(kind,
		    net_kind_names[i]) == 0)
			break;
	if (i == nitems(net_kind_names))
		return (NULL);
	c = xcalloc(1, sizeof(*c));
	c->op = OP_NETWORK;
	c->action = (uint8_t)i;
	c->family = ARC_NET_FAMILY_ALL;
	c->reads = true;
	if (jail != NULL)
		snprintf(c->scope, sizeof(c->scope), "%s", jail);
	return (self_call(c, uri, peer, name, kind, status));
}

/*
 * The host's SD-WAN told: what is probes (the targets, an array),
 * rules (the ruleset), steer (the tables' entries), or bird, dhcp, dns,
 * proxy or ids (the instances), json as its retired operation took it,
 * an edge's part in arcana-probe or arcana-sdwan by a commit; pin, an
 * entry's pin in arcana-steer (ysdwan_pin()).
 */
char *
hosts_sdwan_set(const char *uri, const char *peer, const char *name,
    const char *what, const char *json, int *status)
{
	struct call	*c;
	char		 label[32];

	c = xcalloc(1, sizeof(*c));
	c->op = strcmp(what, "rules") == 0 ? OP_SDWAN_RULES : strcmp(what,
	    "steer") == 0 ? OP_SDWAN_STEER : strcmp(what, "bird") == 0 ?
	    OP_SDWAN_BIRD : strcmp(what, "dhcp") == 0 ? OP_SDWAN_DHCP :
	    strcmp(what, "dns") == 0 ? OP_SDWAN_DNS : strcmp(what, "proxy") ==
	    0 ? OP_SDWAN_PROXY : strcmp(what, "ids") == 0 ? OP_SDWAN_IDS :
	    strcmp(what, "pin") == 0 ? OP_SDWAN_PIN : OP_SDWAN_PROBES;
	c->text = xstrdup(json);
	snprintf(label, sizeof(label), "sdwan-%s", what);
	return (self_call(c, uri, peer, name, label, status));
}

/*
 * A RESTCONF request of the console's own to server sid (the SD-WAN
 * apply's device edits, PLAN-SDN-YANG 4.5.5): method on path, an
 * RFC 8040 path below the host's fleet entry with its query, body
 * (consumed) RFC 7951's JSON (a PATCH's ietf-yang-patch:yang-patch an
 * RFC 8072 YANG Patch), run as restconf.c runs a page's, a
 * commit's confirmation over a connection dialled for it.  The reply's
 * JSON (ietf-restconf:errors when refused), malloc'd; its status.
 */
char *
hosts_restconf(const char *sid, const char *uri, const char *peer,
    const char *name, int method, const char *path, ucl_object_t *body,
    int *status)
{
	struct call	*c;
	const char	*why = NULL;
	char		*p, *q, *json;
	int		 st;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_RESTCONF;
	snprintf(c->sid, sizeof(c->sid), "%s", sid);
	p = xstrdup(path);
	if ((q = strchr(p, '?')) != NULL)
		*q++ = '\0';
	if ((c->rc = restconf_parse(p, q, &why)) == NULL) {
		free(p);
		ucl_object_unref(body);
		free(c);
		*status = 400;
		return (restconf_errors(400, why));
	}
	free(p);
	if ((st = restconf_prepare(c->rc, method, body == NULL ? NULL :
	    ucl_object_lookup(body, "ietf-yang-patch:yang-patch") != NULL ?
	    "application/yang-patch+json" : "application/yang-data+json", body,
	    &why)) != 0 || (st = restconf_safe_wait(c->rc,
	    servers_safe_wait(uri), &why)) != 0) {
		restconf_free(c->rc);
		free(c);
		*status = st;
		return (restconf_errors(st, why));
	}
	c->fresh = restconf_confirms(c->rc);
	snprintf(c->route, sizeof(c->route), "sdwan restconf");
	c->uri = xstrdup(uri);
	c->peer = peer != NULL && peer[0] != '\0' ? xstrdup(peer) : NULL;
	c->sname = xstrdup(name != NULL ? name : uri);
	c->t0 = now_us();
	(void)call_run(&c->task);
	/* What restconf_run() made, else the call's own error. */
	if (c->rc_json != NULL) {
		json = c->rc_json;
		c->rc_json = NULL;
		*status = c->rc_status;
	} else {
		json = restconf_errors(502, "the host was not reached");
		*status = 502;
	}
	call_release(c);
	free(c);
	return (json);
}

/*
 * A page's read through the fleet mount over its socket (stream.c),
 * each step told to on_step as the host takes it: path below the host's
 * entry with its query, a GET, or with body (an action's input, as a
 * POST has it) an action that reads (restconf_act_role()'s viewer's);
 * any other refused.  The reply's JSON, malloc'd; its status.
 */
char *
hosts_restconf_live(const char *sid, const char *uri, const char *peer,
    const char *name, const char *path, ucl_object_t *body,
    void (*on_step)(const char *, void *), void *arg, int *status)
{
	struct call	*c;
	const char	*why = NULL;
	char		*p, *q, *json;
	int		 st;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_RESTCONF;
	c->reads = true;
	snprintf(c->sid, sizeof(c->sid), "%s", sid);
	if (asprintf(&p, "/restconf/data/arcana-fleet:fleet/host=%s/%s", sid,
	    path) == -1)
		abort();
	if ((q = strchr(p, '?')) != NULL)
		*q++ = '\0';
	c->rc = restconf_parse(p, q, &why);
	free(p);
	st = c->rc == NULL ? (why == restconf_no_node ? 404 : 400) : body !=
	    NULL && restconf_act_role(c->rc) != RC_ACT_READ ? 403 : 0;
	if (st == 403)
		why = "only a read goes over the socket";
	if (st == 0)
		st = restconf_prepare(c->rc, body != NULL ? HTTP_METHOD_POST :
		    HTTP_METHOD_GET, body != NULL ? "application/yang-data+json" :
		    NULL, body, &why);
	else if (body != NULL)
		ucl_object_unref(body);
	if (st != 0) {
		if (c->rc != NULL)
			restconf_free(c->rc);
		free(c);
		*status = st;
		return (restconf_errors(st, why));
	}
	snprintf(c->route, sizeof(c->route), "socket: restconf");
	c->uri = xstrdup(uri);
	c->peer = peer != NULL && peer[0] != '\0' ? xstrdup(peer) : NULL;
	c->sname = xstrdup(name != NULL ? name : uri);
	c->on_step = on_step;
	c->step_arg = arg;
	c->t0 = now_us();
	(void)call_run(&c->task);
	if (c->rc_json != NULL) {
		json = c->rc_json;
		c->rc_json = NULL;
		*status = c->rc_status;
	} else {
		json = restconf_errors(502, "the host was not reached");
		*status = 502;
	}
	call_release(c);
	free(c);
	return (json);
}

/* The host's sysctls whose names begin with prefix. */
char *
hosts_sysctl(const char *uri, const char *peer, const char *name,
    const char *prefix, int *status)
{

	return (hosts_sysctl_in(uri, peer, name, NULL, prefix, status));
}

/* Those of a vnet jail's network (jail NULL: the host's). */
char *
hosts_sysctl_in(const char *uri, const char *peer, const char *name,
    const char *jail, const char *prefix, int *status)
{
	struct call	*c;

	c = xcalloc(1, sizeof(*c));
	c->op = OP_SYSCTL;
	c->reads = true;
	snprintf(c->jail, sizeof(c->jail), "%s", prefix);
	if (jail != NULL)
		snprintf(c->scope, sizeof(c->scope), "%s", jail);
	return (self_call(c, uri, peer, name, "sysctl", status));
}

/*
 * Ask for only the event history feature on this subscription's Agent.
 * A missing or unreadable catalogue leaves the ordinary read available.
 */
static bool
events_have_history(cbl_conn *conn)
{
	static const char filter[] = "/ietf-yang-library:yang-library/"
	    "module-set/module[name='arcana-events']/feature[.='history-id']";
	struct ietf_yang_library		 data = { 0 };
	const struct ietf_yang_library_yang_library *lib;
	const struct ietf_yang_library_yang_library_module_set *set;
	const struct ietf_yang_library_yang_library_module_set_module *mod;
	const struct cbl_ynode			*n;
	cbl_msg					*rep;
	cbl_yarena				*a;
	char					 why[128];
	size_t					 i, j, k;
	bool					 have = false;

	if ((n = yq_top("ietf-yang-library", "yang-library")) == NULL ||
	    ytrans_get_msg(conn, &n->sid, 1, filter, -1, false, &rep, why,
	    sizeof(why), NULL) != 0)
		return (false);
	if ((a = cbl_yarena_new()) != NULL &&
	    cbl_msg_ydecode_member(rep, n, &data, a, 0, NULL, 0) == 0 &&
	    (lib = data.yang_library) != NULL)
		for (i = 0; !have && i < lib->module_set.n; i++) {
			set = &lib->module_set.v[i];
			for (j = 0; !have && j < set->module.n; j++) {
				mod = &set->module.v[j];
				if (mod->name == NULL ||
				    strcmp(mod->name, "arcana-events") != 0)
					continue;
				for (k = 0; !have && k < mod->feature.n; k++)
					have = strcmp(mod->feature.v[k],
					    "history-id") == 0;
			}
		}
	cbl_yarena_free(a);
	cbl_msg_free(rep);
	return (have);
}

/*
 * On the Console's outgoing Agent connections the application data
 * holds the manager's discovery result.  A shared SCTP association may
 * have more than one borrower.  Use the pool lock for the saved value,
 * leaving it unlocked while the Agent is asked.
 */
static bool
events_history_cached(cbl_conn *conn)
{
	static char	 present, absent;
	void		*known, *found;

	pthread_mutex_lock(&pool_lock);
	known = cbl_conn_udata(conn);
	pthread_mutex_unlock(&pool_lock);
	if (known == NULL) {
		found = events_have_history(conn) ? &present : &absent;
		pthread_mutex_lock(&pool_lock);
		if ((known = cbl_conn_udata(conn)) == NULL) {
			cbl_conn_set_udata(conn, found);
			known = found;
		}
		pthread_mutex_unlock(&pool_lock);
	}
	return (known == &present);
}

/* Read on the workflow's own subscription and as the same reader. */
int
hosts_events_on(cbl_conn *conn, const char *uri, uint64_t after,
    enum hosts_event_history *history, ucl_object_t **data,
    struct ygula_events_meta *meta)
{
	char	 why[512];

	*data = NULL;
	if (hosts_may(uri, ROLE_VIEWER) != NULL)
		return (EACCES);
	hosts_count(false);
	if (*history == HOSTS_EVENTS_DISCOVER)
		*history = events_have_history(conn) ? HOSTS_EVENTS_HISTORY :
		    HOSTS_EVENTS_LEGACY;
	return (events_read(conn, uri, true, after,
	    *history == HOSTS_EVENTS_HISTORY, data, meta, why, sizeof(why)));
}

/* The host's events after the number after, for a workflow's trigger. */
char *
hosts_events(const char *uri, const char *peer, const char *name,
    uint64_t after, int *status)
{

	return (hosts_events_with_meta(uri, peer, name, after, status, NULL));
}

/* The manager alone negotiates pooled reads with history metadata. */
char *
hosts_events_with_meta(const char *uri, const char *peer, const char *name,
    uint64_t after, int *status, struct ygula_events_meta *meta)
{
	struct call	*c;

	if (meta != NULL) {
		memset(meta, 0, sizeof(*meta));
		if (acting.kind != P_CONSOLE) {
			*status = 403;
			return (NULL);
		}
	}
	c = xcalloc(1, sizeof(*c));
	c->op = OP_EVENTS;
	c->reads = true;
	c->has_pos = true;
	c->pos = after;
	c->event_meta = meta;
	return (self_call(c, uri, peer, name, "events", status));
}
