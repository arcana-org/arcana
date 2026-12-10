/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The arcana-agent instances the console knows: a name and a cblink URI,
 * "unix:/var/run/arcana-agent.sock" for this host or "tcp://host:4310" for
 * others, with the certificate name to expect when it differs from the
 * host.  Kept in servers.json in the data directory.  An agent is
 * registered once, however its URI is spelt (same_agent()); a user of a
 * tenant adds the tenant's hosts; which agent a host is (its
 * certificate's name, an agent on the console's own host) an owner
 * says.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <openssl/evp.h>

#include <netinet/in.h>

#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "console.h"

#define	SERVERS		"servers.json"
#define	SERVERS_LOCK	"servers.lock"
#define	MAX_SERVERS	64

static struct server	servers[MAX_SERVERS];
static int		nservers;
static ucl_object_t	*servers_disk;
static TAILQ_HEAD(, host_dns) host_writers =
    TAILQ_HEAD_INITIALIZER(host_writers);
static bool		reload_pending;

struct server_draft {
	struct server	table[MAX_SERVERS];
	int		count;
	bool		local_done;
};

/*
 * The table is the worker's, but threads ask it the rollback timer of a
 * URI: what changes a URI, a server or a timer holds this lock.
 */
static pthread_mutex_t	table_lock = PTHREAD_MUTEX_INITIALIZER;
struct sampling_change {
	char	id[9];
	bool	off;
};
static struct sampling_change sampling_pending[MAX_SERVERS];
static int nsampling;
static bool sampling_kicked;
struct sampling_write {
	struct task		task;
	ucl_object_t		*changes;
	struct sampling_change	values[MAX_SERVERS];
	int			count;
};
static struct sampling_write *sampling_active;

static bool	valid_name(const char *);
static bool	valid_uri(const char *);
static ucl_object_t *table_doc(const struct server *, int, bool);
static void	set_disk(const ucl_object_t *);
static struct server_draft *draft_read(const ucl_object_t *);
static void	draft_use(struct server_draft *);
static ucl_object_t *draft_changes(struct http_request *,
		    struct server_draft *, bool);
static int	start_store(struct http_request *, ucl_object_t *,
		    const uint8_t *);
static int	store_result(struct http_request *);
static void	sampling_flush(void);
static void	servers_resume_writes(void);
static struct server_draft *draft_copy(void);
static void	draft_free(struct server_draft *);
static struct server *draft_find(struct server_draft *, const char *);
static ucl_object_t *server_object(const struct server *, bool);
static void	new_id(char *, size_t);
static const char *socket_path(const char *);
static bool	same_socket(const char *, const char *);
static bool	same_agent(struct http_request *, const char *, const char *,
		    const char *, const char *);
static int	dns_submit(struct http_request *);
static void	uri_host_of(const char *, char *, size_t);

/*
 * The agent beside the console.  Arcana installs both, so the host the
 * console runs on is the first to manage: once its agent answers on
 * its local socket, it is added by itself, under the host's name.  It
 * is added once: taken off the list by somebody, it stays off.
 */
static bool		local_done;	/* added once, or found there */
static const char	*local_state = "off";

static bool
valid_name(const char *s)
{
	size_t	len;

	len = strlen(s);
	if (len == 0 || len > 64)
		return (false);
	for (; *s != '\0'; s++)
		if (iscntrl((unsigned char)*s))
			return (false);
	return (true);
}

/* unix:/absolute/path, or tcp://host:port with a non-empty host. */
static bool
valid_uri(const char *s)
{
	const char	*p;

	if (strlen(s) > 255)
		return (false);
	for (p = s; *p != '\0'; p++)
		if (isspace((unsigned char)*p) || iscntrl((unsigned char)*p))
			return (false);
	if (strncmp(s, "unix:/", 6) == 0)
		return (s[6] != '\0');
	if (strncmp(s, "tcp://", 6) == 0 || strncmp(s, "sctp://", 7) == 0)
		return ((p = strrchr(s, ':')) != NULL && p[1] != '\0' &&
		    p > strchr(s, ':') + 3);
	return (false);
}

static void
server_init(struct server *s, const char *id, const char *name,
    const char *uri, const char *peer, const char *tenant)
{

	strlcpy(s->id, id, sizeof(s->id));
	s->name = xstrdup(name);
	s->uri = xstrdup(uri);
	s->peer_name = peer != NULL && *peer != '\0' ? xstrdup(peer) :
	    NULL;
	s->tenant = tenant != NULL && *tenant != '\0' ? xstrdup(tenant) :
	    NULL;
	s->safe_wait = 0;
	s->pkg_repos = NULL;
	s->notif_token = NULL;
	s->mute = 0;
	s->sampling_off = false;
	s->term_never = false;
	s->term_map = NULL;
}

static void
server_clear(struct server *s)
{

	free(s->name);
	free(s->uri);
	free(s->peer_name);
	free(s->tenant);
	free(s->notif_token);
	ucl_object_unref(s->pkg_repos);
	ucl_object_unref(s->term_map);
}

static const char *const mute_names[] = { "utilization", "sessions",
    "all" };

/*
 * A list of mutes, ["utilization", "sessions", "all"], as MUTE_* bits;
 * UINT_MAX with why when it is not one.  NULL is none.
 */
unsigned int
mute_parse(const ucl_object_t *a, const char **why)
{
	const ucl_object_t	*e;
	ucl_object_iter_t	 it = NULL;
	unsigned int		 m = 0;
	size_t			 k;

	*why = "notify_mute is a list of utilization, sessions and all";
	if (a == NULL)
		return (0);
	if (ucl_object_type(a) != UCL_ARRAY)
		return (UINT_MAX);
	while ((e = ucl_object_iterate(a, &it, true)) != NULL) {
		if (ucl_object_type(e) != UCL_STRING)
			return (UINT_MAX);
		for (k = 0; k < nitems(mute_names); k++)
			if (strcmp(ucl_object_tostring(e), mute_names[k]) == 0)
				break;
		if (k == nitems(mute_names))
			return (UINT_MAX);
		m |= 1u << k;
	}
	return (m);
}

ucl_object_t *
mute_list(unsigned int m)
{
	ucl_object_t	*a;
	size_t		 k;

	a = ucl_object_typed_new(UCL_ARRAY);
	for (k = 0; k < nitems(mute_names); k++)
		if ((m & (1u << k)) != 0)
			ucl_array_append(a, ucl_object_fromstring(
			    mute_names[k]));
	return (a);
}

/* The table lock protects the most recent observation for this host. */
static bool
sampling_off(const struct server *s)
{

	for (int i = 0; i < nsampling; i++)
		if (strcmp(sampling_pending[i].id, s->id) == 0)
			return (sampling_pending[i].off);
	if (sampling_active != NULL)
		for (int i = 0; i < sampling_active->count; i++)
			if (strcmp(sampling_active->values[i].id, s->id) == 0)
				return (sampling_active->values[i].off);
	return (s->sampling_off);
}

static bool
server_sampled(const struct server *s)
{
	bool	sampled;

	pthread_mutex_lock(&table_lock);
	sampled = !sampling_off(s);
	pthread_mutex_unlock(&table_lock);
	return (sampled);
}

/*
 * What of host id the alerts leave out: its mutes, and its utilization
 * when its agent samples nothing.  For any thread.
 */
unsigned int
servers_mute(const char *id)
{
	unsigned int	m = 0;
	int		i;

	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, id) == 0) {
			m = servers[i].mute | (sampling_off(&servers[i]) ?
			    MUTE_UTIL : 0);
			break;
		}
	pthread_mutex_unlock(&table_lock);
	return (m);
}

static int
sampling_kick_run(struct task *t __unused)
{

	return (0);
}

static void
sampling_kick_done(struct task *t)
{

	pthread_mutex_lock(&table_lock);
	sampling_kicked = false;
	pthread_mutex_unlock(&table_lock);
	task_destroy(t);
	free(t);
	sampling_flush();
}

/* Record only the last observation, from whichever task reads the agent. */
void
servers_sampling(const char *id, bool off)
{
	struct task	*t;
	int		 i, k;
	bool		 kick = false;

	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers && strcmp(servers[i].id, id) != 0; i++)
		;
	if (i < nservers && sampling_off(&servers[i]) != off) {
		for (k = 0; k < nsampling && strcmp(sampling_pending[k].id,
		    id) != 0; k++)
			;
		if (k < MAX_SERVERS) {
			if (k == nsampling) {
				strlcpy(sampling_pending[k].id, id,
				    sizeof(sampling_pending[k].id));
				nsampling++;
			}
			sampling_pending[k].off = off;
			kick = !sampling_kicked;
			sampling_kicked = true;
		}
	}
	pthread_mutex_unlock(&table_lock);
	if (kick) {
		t = xcalloc(1, sizeof(*t));
		task_create(t, sampling_kick_run);
		task_bind_callback(t, sampling_kick_done);
		task_run(t);
	}
}

static int
sampling_run(struct task *t)
{
	struct sampling_write	*work = (struct sampling_write *)t;
	char			 why[160];

	return (servers_save(work->changes, why, sizeof(why)));
}

static void
sampling_done(struct task *t)
{
	struct sampling_write	*work = (struct sampling_write *)t;

	if (t->result == 0)
		servers_saved(NULL, work->changes);
	else if (t->result == 409)
		reload_pending = true;
	pthread_mutex_lock(&table_lock);
	sampling_active = NULL;
	pthread_mutex_unlock(&table_lock);
	task_destroy(t);
	ucl_object_unref(work->changes);
	free(work);
	servers_resume_writes();
}

static void
sampling_flush(void)
{
	struct sampling_write	*work;
	struct server_draft	*draft;
	struct server		*s;
	bool			 changed = false;

	if (sampling_active != NULL || !TAILQ_EMPTY(&host_writers))
		return;
	pthread_mutex_lock(&table_lock);
	if (nsampling == 0) {
		pthread_mutex_unlock(&table_lock);
		return;
	}
	work = xcalloc(1, sizeof(*work));
	work->count = nsampling;
	memcpy(work->values, sampling_pending,
	    (size_t)nsampling * sizeof(work->values[0]));
	nsampling = 0;
	sampling_active = work;
	pthread_mutex_unlock(&table_lock);
	draft = draft_copy();
	for (int i = 0; i < work->count; i++)
		if ((s = draft_find(draft, work->values[i].id)) != NULL &&
		    s->sampling_off != work->values[i].off) {
			s->sampling_off = work->values[i].off;
			changed = true;
		}
	task_create(&work->task, sampling_run);
	if (!changed) {
		draft_free(draft);
		pthread_mutex_lock(&table_lock);
		sampling_active = NULL;
		pthread_mutex_unlock(&table_lock);
		task_destroy(&work->task);
		free(work);
		return;
	}
	work->changes = draft_changes(NULL, draft, false);
	task_bind_callback(&work->task, sampling_done);
	task_run(&work->task);
}

/* On the request loop, between writes to the registry. */
bool
servers_reload_ready(void)
{

	return (sampling_active == NULL && TAILQ_EMPTY(&host_writers));
}

/* servers.json, written by another node of the cluster: read again. */
bool
servers_reload(void)
{

	if (!servers_reload_ready()) {
		reload_pending = true;
		return (false);
	}
	return (servers_init());
}

static bool
servers_missing(void)
{
	struct stat	 sb;
	char		 path[MAXPATHLEN];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, SERVERS);
	return (lstat(path, &sb) == -1 && errno == ENOENT);
}

bool
servers_init(void)
{
	struct server_draft	*draft;
	ucl_object_t		*doc;
	const ucl_object_t	*list;
	bool			 changed = false, ok;

	pthread_mutex_lock(&table_lock);
	ok = store_read(SERVERS, &doc) == 0;
	list = ucl_object_lookup(doc, "servers");
	/* A deletion clears the loaded registry. A read error retains it. */
	ok = ok && (doc == NULL || (list != NULL &&
	    ucl_object_type(list) == UCL_ARRAY));
	if (ok && !cyang_same(servers_disk, doc)) {
		draft = draft_read(doc);
		draft_use(draft);
		set_disk(doc);
		draft_free(draft);
		changed = true;
	}
	ucl_object_unref(doc);
	pthread_mutex_unlock(&table_lock);
	if (changed) {
		cyang_changed("hosts");
		acl_publish();
	}
	return (ok);
}

static struct server_draft *
draft_read(const ucl_object_t *doc)
{
	const ucl_object_t	*a, *o;
	struct server_draft	*draft;
	struct server		*s;
	ucl_object_iter_t	 it;
	const char		*id, *name, *uri;
	int64_t			 k;

	draft = xcalloc(1, sizeof(*draft));
	a = ucl_object_lookup(doc, "servers");
	it = NULL;
	while ((o = ucl_object_iterate(a, &it, true)) != NULL &&
	    draft->count < MAX_SERVERS) {
		id = ucl_str(o, "id");
		name = ucl_str(o, "name");
		uri = ucl_str(o, "uri");
		if (id == NULL || strlen(id) != 8 || name == NULL ||
		    uri == NULL || !valid_uri(uri))
			continue;
		s = &draft->table[draft->count++];
		server_init(s, id, name, uri, ucl_str(o, "peer_name"),
		    ucl_str(o, "tenant"));
		k = ucl_object_toint(ucl_object_lookup(o, "safe_wait"));
		s->safe_wait = k >= SAFE_WAIT_MIN &&
		    k <= SAFE_WAIT_MAX ? (int)k : 0;
		if (ucl_object_type(ucl_object_lookup(o, "pkg_repos")) ==
		    UCL_OBJECT)
			s->pkg_repos = ucl_object_ref(
			    ucl_object_lookup(o, "pkg_repos"));
		if ((name = ucl_str(o, "notif_token")) != NULL && strlen(name) ==
		    64 && strspn(name, "0123456789abcdef") == 64)
			s->notif_token = xstrdup(name);
		if ((k = mute_parse(ucl_object_lookup(o, "notify_mute"),
		    &uri)) != UINT_MAX)
			s->mute = (unsigned int)k;
		s->sampling_off = ucl_flag(o,
		    "sampling_off");
		s->term_never = ucl_flag(o,
		    "terminal_never");
		if (ucl_object_type(ucl_object_lookup(o, "terminal_login")) ==
		    UCL_ARRAY)
			s->term_map = ucl_object_ref(
			    ucl_object_lookup(o, "terminal_login"));
	}
	draft->local_done = ucl_flag(doc, "local_done");
	return (draft);
}

/* The path of a unix: URI, however many slashes it was written with. */
static const char *
socket_path(const char *uri)
{

	if (strncmp(uri, "unix:", 5) != 0)
		return (NULL);
	uri += 5;
	while (uri[0] == '/' && uri[1] == '/')
		uri++;
	return (uri);
}

/* Do two URIs name one local socket?  unix:/x and unix:///x do. */
static bool
same_socket(const char *a, const char *b)
{
	const char	*pa, *pb;

	return ((pa = socket_path(a)) != NULL && (pb = socket_path(b)) !=
	    NULL && strcmp(pa, pb) == 0);
}

static void
new_id(char *id, size_t len)
{
	uint8_t	raw[4];

	do {
		arc4random_buf(raw, sizeof(raw));
		snprintf(id, len, "%02x%02x%02x%02x", raw[0], raw[1], raw[2],
		    raw[3]);
	} while (server_find(id) != NULL);
}

/*
 * Check an enrolment before consuming its token. DNS may need a task.
 */
int
servers_add_check(struct http_request *req, const char *name, const char *uri,
    const char *peer)
{
	int	i, rc;

	if (!valid_name(name) || !valid_uri(uri) || (peer != NULL &&
	    (!valid_name(peer) || strchr(peer, ' ') != NULL)) ||
	    nservers == MAX_SERVERS)
		return (-1);
	for (i = 0; i < nservers; i++)
		if (same_agent(req, servers[i].uri, servers[i].peer_name,
		    uri, peer))
			return (-1);
	if ((rc = dns_submit(req)) != 0)
		return (rc);
	return (servers_enter(req) ? 0 : SERVERS_DNS_WAIT);
}

/* Queue an enrolment after validating the token and the host. */
int
servers_enrol(struct http_request *req, const char *name, const char *uri,
    bool add, const uint8_t *hash)
{
	struct server_draft	*draft;
	ucl_object_t		*changes = NULL;
	char			 id[9];

	if (add) {
		new_id(id, sizeof(id));
		draft = draft_copy();
		server_init(&draft->table[draft->count++], id, name, uri, NULL,
		    NULL);
		changes = draft_changes(req, draft, false);
		ucl_object_insert_key(changes, ucl_object_frombool(true),
		    "enrol", 0, false);
	}
	return (changes != NULL || hash != NULL ?
	    start_store(req, changes, hash) : 0);
}

/*
 * A server is reached at another URI from now on.  -1 when it is not a
 * URI, another server has it, or saving fails; the connections kept to
 * where it was are closed.
 */
int
servers_move(struct http_request *req, const char *id, const char *from,
    const char *uri)
{
	struct server_draft	*draft;
	struct server		*s;
	ucl_object_t		*changes;
	int			 i, k, rc;

	if (servers_saving(req))
		return (store_result(req));
	if (!valid_uri(uri))
		return (-1);
	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, id) == 0)
			break;
	if (i == nservers || strcmp(servers[i].uri, from) != 0 ||
	    !host_role_ok(req, id, true, true))
		return (-1);
	for (k = 0; k < nservers; k++)
		if (k != i && same_agent(req, servers[k].uri,
		    servers[k].peer_name, uri, servers[i].peer_name))
			return (-1);
	if ((rc = dns_submit(req)) != 0)
		return (rc);
	if (!servers_enter(req))
		return (SERVERS_DNS_WAIT);
	draft = draft_copy();
	s = &draft->table[i];
	free(s->uri);
	s->uri = xstrdup(uri);
	changes = draft_changes(req, draft, true);
	ucl_object_insert_key(changes, ucl_object_frombool(true), "move", 0,
	    false);
	return (start_store(req, changes, NULL));
}

/* Strings alike, NULL as NULL. */
static bool
same_str(const char *a, const char *b)
{

	return (a == NULL ? b == NULL : b != NULL && strcmp(a, b) == 0);
}

/* The port of a tcp:// or sctp:// URI; 0 for another. */
static int
uri_port(const char *uri)
{
	const char	*p;

	if (strncmp(uri, "unix:", 5) == 0 || (p = strrchr(uri, ':')) == NULL)
		return (0);
	return (atoi(p + 1));
}

/*
 * Names compared by one request. The loop collects them during
 * validation, and a task resolves only the new names. The loop then
 * repeats validation with the current host table and authorization.
 */
struct dns_name {
	char		 name[256];
	struct addrinfo	*addrs;
};

struct host_dns {
	struct task	 task;
	struct task	 store;
	TAILQ_ENTRY(host_dns) writer;
	struct http_request *req;
	struct dns_name	*names;
	ucl_object_t	*body;
	ucl_object_t	*changes;
	size_t		 count, resolved;
	bool		 running, full, body_read;
	bool		 saving, published;
	bool		 discovering, local_checked;
	const char	*probe_error;
	char		 token[65];
#ifdef ARCANA_CLUSTER
	uint8_t		 enrol_hash[32];
	bool		 spend;
	int		 enrol_status;
#endif
};

static struct host_dns *
dns_of(struct http_request *req)
{

	if (req->host_dns == NULL)
		req->host_dns = xcalloc(1, sizeof(*req->host_dns));
	return (req->host_dns);
}

static void
servers_resume_writes(void)
{
	struct host_dns	*head;

	if (sampling_active != NULL)
		return;
	if (reload_pending) {
		reload_pending = false;
		servers_init();
	}
	head = TAILQ_FIRST(&host_writers);
	if (head != NULL)
		http_request_wakeup(head->req);
	else
		sampling_flush();
}

/* Hold the local write turn only after validation's DNS has finished. */
bool
servers_enter(struct http_request *req)
{
	struct host_dns	*dns = dns_of(req);

	if (dns->req == NULL) {
		dns->req = req;
		TAILQ_INSERT_TAIL(&host_writers, dns, writer);
	}
	if (sampling_active == NULL && TAILQ_FIRST(&host_writers) == dns)
		return (true);
	http_request_sleep(req);
	return (false);
}

static void
servers_leave(struct host_dns *dns)
{
	struct host_dns	*head;

	if (dns->req == NULL)
		return;
	head = TAILQ_FIRST(&host_writers);
	TAILQ_REMOVE(&host_writers, dns, writer);
	dns->req = NULL;
	if (head == dns)
		servers_resume_writes();
}

bool
servers_saving(struct http_request *req)
{

	return (req->host_dns != NULL && req->host_dns->saving);
}

static const char *
local_probe(const char *uri)
{
	struct sockaddr_un	sun;
	int			s, error;

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, socket_path(uri), sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		return ("off");
	if ((s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
	    0)) == -1)
		return ("absent");
	error = connect(s, (struct sockaddr *)&sun, sizeof(sun)) == -1 ?
	    errno : 0;
	close(s);
	if (error == 0)
		return (NULL);
	return (error == EACCES || error == EPERM ? "denied" : "absent");
}

static int
store_run(struct task *t)
{
	struct host_dns	*dns = __containerof(t, struct host_dns, store);
	const char	*uri;
	char		 why[256];

	if ((uri = ucl_str(dns->changes, "local-probe")) != NULL &&
	    (dns->probe_error = local_probe(uri)) != NULL)
		return (404);
#ifdef ARCANA_CLUSTER
	if (dns->spend) {
		struct cluster_enrol	en;
		int			rc;

		rc = cluster_enrol_spend(dns->enrol_hash, &en, why, sizeof(why));
		if (rc != 1) {
			dns->enrol_status = rc == 0 ? 403 : 503;
			log_msg(LOG_NOTICE, "enrolment refused: %s", why);
			return (dns->enrol_status);
		}
	}
#endif
	return (dns->changes != NULL ? servers_save(dns->changes, why,
	    sizeof(why)) : 0);
}

static int
start_store(struct http_request *req, ucl_object_t *changes,
    const uint8_t *hash __unused)
{
	struct host_dns	*dns = dns_of(req);

	dns->changes = changes;
	dns->saving = true;
#ifdef ARCANA_CLUSTER
	if (hash != NULL) {
		memcpy(dns->enrol_hash, hash, sizeof(dns->enrol_hash));
		dns->spend = true;
	}
#endif
	task_create(&dns->store, store_run);
	task_bind_request(&dns->store, req);
	task_run(&dns->store);
	return (SERVERS_DNS_WAIT);
}

static int
store_result(struct http_request *req)
{
	struct host_dns	*dns = req->host_dns;
	int		 rc;

	if (!task_finished(&dns->store)) {
		http_request_sleep(req);
		return (SERVERS_DNS_WAIT);
	}
	rc = dns->store.result;
	if (!dns->published && dns->changes != NULL) {
		dns->published = true;
		if (rc == 0)
			servers_saved(req, dns->changes);
		else if (rc == 409 || rc == 412)
			servers_reload();
	}
	return (rc);
}

int
servers_enrol_result(struct http_request *req, bool *added)
{
	struct host_dns	*dns = req->host_dns;
	int		 rc;

	if ((rc = store_result(req)) == SERVERS_DNS_WAIT)
		return (rc);
	*added = rc == 0 && dns->changes != NULL;
#ifdef ARCANA_CLUSTER
	return (dns->enrol_status);
#else
	return (0);
#endif
}

static void
store_free(struct host_dns *dns)
{

	task_destroy(&dns->store);
	ucl_object_unref(dns->changes);
	dns->changes = NULL;
	dns->saving = false;
	dns->published = false;
	servers_leave(dns);
}

/* The request sees discovery once its probe and registry save settle. */
bool
servers_local(struct http_request *req)
{
	struct host_dns		*dns;
	struct server_draft	*draft;
	ucl_object_t		*changes;
	char			 host[MAXHOSTNAMELEN], id[9];
	const char		*uri;
	bool			 found;
	int			 rc;

	dns = req->host_dns;
	if (dns != NULL && dns->local_checked)
		return (true);
	if (dns != NULL && dns->discovering && dns->saving) {
		if ((rc = store_result(req)) == SERVERS_DNS_WAIT)
			return (false);
		if (rc == 0)
			local_state = "added";
		else if (dns->probe_error != NULL)
			local_state = dns->probe_error;
		else
			log_msg(LOG_ERR, "cannot save the local agent");
		dns->discovering = false;
		dns->local_checked = true;
		store_free(dns);
		return (true);
	}
	uri = cfg.local_agent;
	found = false;
	if (uri != NULL && strncmp(uri, "unix:/", 6) == 0) {
		for (int i = 0; i < nservers; i++)
			if ((found = same_socket(servers[i].uri, uri)))
				break;
		local_state = found ? "added" : local_done ? "removed" : "off";
	} else {
		local_state = "off";
		uri = NULL;
	}
	if (uri == NULL || local_done || (!found && nservers == MAX_SERVERS)) {
		if (dns != NULL && dns->discovering) {
			dns->discovering = false;
			dns->local_checked = true;
			servers_leave(dns);
		}
		return (true);
	}
	dns = dns_of(req);
	dns->discovering = true;
	if (!servers_enter(req))
		return (false);
	draft = draft_copy();
	draft->local_done = true;
	if (!found) {
		if (gethostname(host, sizeof(host)) == -1)
			host[0] = '\0';
		host[sizeof(host) - 1] = '\0';
		host[strcspn(host, ".")] = '\0';
		if (!valid_name(host))
			strlcpy(host, "this host", sizeof(host));
		new_id(id, sizeof(id));
		server_init(&draft->table[draft->count++], id, host, uri, NULL,
		    NULL);
	}
	changes = draft_changes(req, draft, false);
	if (!found)
		ucl_object_insert_key(changes, ucl_object_fromstring(uri),
		    "local-probe", 0, false);
	(void)start_store(req, changes, NULL);
	return (false);
}

ucl_object_t *
servers_dns_json(struct http_request *req)
{
	struct host_dns	*dns;

	dns = dns_of(req);
	if (!dns->body_read) {
		dns->body = read_json(req);
		dns->body_read = true;
	}
	return (dns->body != NULL ? ucl_object_ref(dns->body) : NULL);
}

static const struct addrinfo *
dns_addresses(struct http_request *req, const char *host)
{
	struct host_dns	*dns;
	struct dns_name	*name;
	size_t		 i;

	dns = dns_of(req);
	for (i = 0; i < dns->count; i++)
		if (strcasecmp(dns->names[i].name, host) == 0)
			return (dns->names[i].addrs);
	/* Allow both documents and fresh names from concurrent changes. */
	if (dns->count == 4 * MAX_SERVERS) {
		dns->full = true;
		return (NULL);
	}
	dns->names = xrealloc(dns->names,
	    (dns->count + 1) * sizeof(*dns->names));
	name = &dns->names[dns->count++];
	strlcpy(name->name, host, sizeof(name->name));
	name->addrs = NULL;
	return (NULL);
}

static int
dns_resolve(struct task *task)
{
	struct host_dns	*dns = __containerof(task, struct host_dns, task);
	struct addrinfo	 hints = { .ai_socktype = SOCK_STREAM }, *addrs;
	size_t		 i;

	for (i = dns->resolved; i < dns->count; i++)
		if (getaddrinfo(dns->names[i].name, NULL, &hints, &addrs) == 0)
			dns->names[i].addrs = addrs;
	dns->resolved = dns->count;
	return (WEB_OK);
}

static int
dns_submit(struct http_request *req)
{
	struct host_dns	*dns = req->host_dns;

	if (dns == NULL)
		return (0);
	if (dns->full)
		return (-1);
	if (dns->resolved == dns->count)
		return (0);
	task_create(&dns->task, dns_resolve);
	task_bind_request(&dns->task, req);
	dns->running = true;
	http_request_sleep(req);
	task_run(&dns->task);
	return (SERVERS_DNS_WAIT);
}

bool
servers_dns_resume(struct http_request *req)
{
	struct host_dns	*dns = req->host_dns;

	if (dns == NULL || !dns->running)
		return (true);
	if (!task_finished(&dns->task)) {
		http_request_sleep(req);
		return (false);
	}
	task_destroy(&dns->task);
	dns->running = false;
	return (true);
}

void
servers_dns_free(struct http_request *req)
{
	struct host_dns	*dns = req->host_dns;
	size_t		 i;

	if (dns == NULL)
		return;
	if (dns->saving && !task_finished(&dns->store))
		return;
	if (dns->running) {
		if (!task_finished(&dns->task))
			return;
		task_destroy(&dns->task);
	}
	if (dns->saving) {
		(void)store_result(req);
		store_free(dns);
	}
	servers_leave(dns);
	for (i = 0; i < dns->count; i++)
		if (dns->names[i].addrs != NULL)
			freeaddrinfo(dns->names[i].addrs);
	free(dns->names);
	ucl_object_unref(dns->body);
	ucl_object_unref(dns->changes);
	explicit_bzero(dns->token, sizeof(dns->token));
#ifdef ARCANA_CLUSTER
	explicit_bzero(dns->enrol_hash, sizeof(dns->enrol_hash));
#endif
	free(dns);
	req->host_dns = NULL;
}

/* Do the resolved hosts have an address in common? */
static bool
addrs_meet(const struct addrinfo *ra, const struct addrinfo *rb)
{
	const struct addrinfo	*x, *y;
	bool			 meet;

	meet = false;
	for (x = ra; x != NULL && !meet; x = x->ai_next)
		for (y = rb; y != NULL && !meet; y = y->ai_next) {
			if (x->ai_family != y->ai_family)
				continue;
			if (x->ai_family == AF_INET)
				meet = memcmp(&((struct sockaddr_in *)
				    (void *)x->ai_addr)->sin_addr,
				    &((struct sockaddr_in *)(void *)
				    y->ai_addr)->sin_addr,
				    sizeof(struct in_addr)) == 0;
			else if (x->ai_family == AF_INET6)
				meet = memcmp(&((struct sockaddr_in6 *)
				    (void *)x->ai_addr)->sin6_addr,
				    &((struct sockaddr_in6 *)(void *)
				    y->ai_addr)->sin6_addr,
				    sizeof(struct in6_addr)) == 0;
		}
	return (meet);
}

/*
 * Do URIs a and b, each with the certificate name expected of its agent
 * (NULL: its host's), reach the same agent: the same socket; or the
 * same port of an agent that says it is the same (the name its
 * certificate is checked for), or of a host reached at an address both
 * resolve to, whatever the transport.  Not the URI's text: another
 * spelling of a registered agent's is that agent.
 */
static bool
same_agent(struct http_request *req, const char *a, const char *pa,
    const char *b, const char *pb)
{
	const struct addrinfo	*ra, *rb;
	char			 ha[256], hb[256];

	if (strncmp(a, "unix:", 5) == 0 || strncmp(b, "unix:", 5) == 0)
		return (strcmp(a, b) == 0 || same_socket(a, b));
	if (uri_port(a) != uri_port(b))
		return (false);
	uri_host_of(a, ha, sizeof(ha));
	uri_host_of(b, hb, sizeof(hb));
	if (ha[0] == '\0' || hb[0] == '\0')
		return (strcmp(a, b) == 0);
	if (strcasecmp(pa != NULL ? pa : ha, pb != NULL ? pb : hb) == 0 ||
	    strcasecmp(ha, hb) == 0)
		return (true);
	ra = dns_addresses(req, ha);
	rb = dns_addresses(req, hb);
	return (addrs_meet(ra, rb));
}

/* The host of a tcp:// or sctp:// URI, without brackets; "" another. */
static void
uri_host_of(const char *uri, char *buf, size_t len)
{
	const char	*p, *e;

	buf[0] = '\0';
	if ((p = strstr(uri, "://")) == NULL || strncmp(uri, "unix:", 5) == 0)
		return;
	p += 3;
	if (*p == '[')
		e = strchr(++p, ']');
	else
		e = strrchr(p, ':');
	if (e == NULL || e == p || (size_t)(e - p) >= len)
		return;
	memcpy(buf, p, (size_t)(e - p));
	buf[e - p] = '\0';
}

/*
 * The rollback timer of the server reached at uri: the seconds a change
 * made in safe mode waits to be confirmed there: the server's own, else
 * Settings' for every host, else 0 for the agent's own.
 */
/*
 * The account console user uid is logged in as on host sid's terminal
 * (jail NULL: the host's own), into buf: a mapped login.  Only that
 * host and jail, by the user's id: a host's mapping is never a jail's.
 */
bool
servers_term_account(const char *sid, const char *jail, const char *uid,
    char *buf, size_t len)
{
	const ucl_object_t	*m;
	ucl_object_iter_t	 it;
	bool			 found;
	int			 i;

	found = false;
	if (uid == NULL || uid[0] == '\0')
		return (false);
	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers && !found; i++) {
		if (strcmp(servers[i].id, sid) != 0)
			continue;
		it = NULL;
		while ((m = ucl_object_iterate(servers[i].term_map, &it,
		    true)) != NULL)
			if (same_str(ucl_str(m, "jail"), jail != NULL ? jail :
			    ".") && same_str(ucl_str(m, "user_id"), uid) &&
			    ucl_str(m, "account") != NULL) {
				snprintf(buf, len, "%s", ucl_str(m, "account"));
				found = true;
				break;
			}
	}
	pthread_mutex_unlock(&table_lock);
	return (found);
}

/* Has host sid's Terminal tab no password prompt? */
bool
servers_term_never(const char *sid)
{
	bool	never;
	int	i;

	never = false;
	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, sid) == 0)
			never = servers[i].term_never;
	pthread_mutex_unlock(&table_lock);
	return (never);
}

int
servers_safe_wait(const char *uri)
{
	char	*all;
	int	 i, k;

	k = 0;
	pthread_mutex_lock(&table_lock);
	for (i = 0; uri != NULL && i < nservers; i++)
		if (strcmp(servers[i].uri, uri) == 0) {
			k = servers[i].safe_wait;
			break;
		}
	pthread_mutex_unlock(&table_lock);
	if (k == 0 && (all = settings_peek("safe_wait")) != NULL) {
		k = atoi(all);
		if (k < SAFE_WAIT_MIN || k > SAFE_WAIT_MAX)
			k = 0;
		free(all);
	}
	return (k);
}

/* The id of the server reached at uri, in id; false when there is none. */
bool
servers_id_of(const char *uri, char *id, size_t len)
{
	bool	found;
	int	i;

	found = false;
	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers && !found; i++)
		if (strcmp(servers[i].uri, uri) == 0) {
			(void)snprintf(id, len, "%s", servers[i].id);
			found = true;
		}
	pthread_mutex_unlock(&table_lock);
	return (found);
}

/*
 * Where the server id is reached now, for a thread: its URI and peer
 * name copied (*peer NULL without one); false when it is gone.
 */
bool
servers_reach(const char *id, char **uri, char **peer)
{
	int	i;

	*uri = *peer = NULL;
	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, id) == 0) {
			*uri = xstrdup(servers[i].uri);
			*peer = servers[i].peer_name != NULL ?
			    xstrdup(servers[i].peer_name) : NULL;
			break;
		}
	pthread_mutex_unlock(&table_lock);
	return (*uri != NULL);
}

/* SHA-256 of a token, hex, in out (65 bytes). */
static void
token_hash(const char *token, char *out)
{
	uint8_t		md[32];
	unsigned int	len;

	EVP_Digest(token, strlen(token), md, &len, EVP_sha256(), NULL);
	for (size_t k = 0; k < sizeof(md); k++)
		snprintf(out + 2 * k, 3, "%02x", md[k]);
}

/*
 * A new receiver token for the server id, in token (65 bytes): 32
 * random bytes in hex, its hash alone kept in place of the one before.
 * ENOENT: no such server; an errno of the store otherwise.
 */
int
servers_notif_token_new(struct http_request *req, const char *id,
    char *token, size_t len)
{
	struct server_draft	*draft;
	struct server		*s;
	struct host_dns		*dns;
	uint8_t			 raw[32];
	char			 hash[65];
	int			 rc;

	if (len < sizeof(dns->token))
		return (EINVAL);
	if (servers_saving(req)) {
		rc = store_result(req);
		if (rc == SERVERS_DNS_WAIT)
			return (rc);
		if (rc != 0)
			return (EIO);
		strlcpy(token, req->host_dns->token, len);
		return (0);
	}
	if (!servers_enter(req))
		return (SERVERS_DNS_WAIT);
	dns = req->host_dns;
	draft = draft_copy();
	if ((s = draft_find(draft, id)) == NULL) {
		draft_free(draft);
		return (ENOENT);
	}
	arc4random_buf(raw, sizeof(raw));
	for (size_t k = 0; k < sizeof(raw); k++)
		snprintf(dns->token + 2 * k, 3, "%02x", raw[k]);
	explicit_bzero(raw, sizeof(raw));
	token_hash(dns->token, hash);
	free(s->notif_token);
	s->notif_token = xstrdup(hash);
	return (start_store(req, draft_changes(req, draft, true), NULL));
}

/* Whether token is the server id's: its hash, compared whole. */
bool
servers_notif_token_check(const char *id, const char *token)
{
	char	hash[65];
	int	i;
	bool	ok = false;

	if (token == NULL || strlen(token) != 64)
		return (false);
	token_hash(token, hash);
	pthread_mutex_lock(&table_lock);
	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, id) == 0) {
			ok = servers[i].notif_token != NULL &&
			    timingsafe_bcmp(servers[i].notif_token, hash, 64) ==
			    0;
			break;
		}
	pthread_mutex_unlock(&table_lock);
	return (ok);
}

/*
 * Whether host s, reached at nu with peer name pf (NULL: its address's
 * host), would have its certificate checked against another name than
 * now: the agent reached another's, which a console owner alone says.
 */
static bool
peer_changes(const struct server *s, const char *nu, const char *pf)
{
	char	was[256], now[256];

	if (s->peer_name != NULL)
		snprintf(was, sizeof(was), "%s", s->peer_name);
	else
		uri_host_of(s->uri, was, sizeof(was));
	if (pf != NULL && pf[0] != '\0')
		snprintf(now, sizeof(now), "%s", pf);
	else
		uri_host_of(nu, now, sizeof(now));
	return (strcmp(was, now) != 0);
}

/* May the request say which agent a host is: a console owner's, or a
 * token of one's (cnodes.c). */
static bool
owner_asks(struct http_request *req)
{

	return (req_console(req) == CROLE_OWNER);
}

const struct server *
server_find(const char *id)
{
	int	i;

	for (i = 0; i < nservers; i++)
		if (strcmp(servers[i].id, id) == 0)
			return (&servers[i]);
	return (NULL);
}

/* The i-th server, or NULL past the last: to go through them. */
const struct server *
server_at(int i)
{

	return (i >= 0 && i < nservers ? &servers[i] : NULL);
}

/* A server's current name, or just whether it is present, for a thread. */
bool
servers_name(const char *id, char *name, size_t len)
{
	const struct server	*s;
	bool			 found;

	if (id == NULL)
		return (false);
	pthread_mutex_lock(&table_lock);
	s = server_find(id);
	found = s != NULL;
	if (s != NULL && name != NULL)
		strlcpy(name, s->name, len);
	pthread_mutex_unlock(&table_lock);
	return (found);
}

/* Copy a whole registry snapshot while it is stable. */
int
servers_refs(struct hostref *out, int max)
{
	const struct server	*s;
	int			 n;

	pthread_mutex_lock(&table_lock);
	n = MIN(nservers, max);
	for (int i = 0; i < n; i++) {
		s = &servers[i];
		strlcpy(out[i].id, s->id, sizeof(out[i].id));
		strlcpy(out[i].name, s->name, sizeof(out[i].name));
		strlcpy(out[i].uri, s->uri, sizeof(out[i].uri));
		strlcpy(out[i].peer, s->peer_name != NULL ? s->peer_name : "",
		    sizeof(out[i].peer));
	}
	pthread_mutex_unlock(&table_lock);
	return (n);
}

static ucl_object_t *
server_object(const struct server *s, bool kept)
{
	ucl_object_t	*o;

	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_fromstring(s->id), "id", 0, false);
	ucl_object_insert_key(o, ucl_object_fromstring(s->name), "name", 0,
	    false);
	ucl_object_insert_key(o, ucl_object_fromstring(s->uri), "uri", 0,
	    false);
	if (s->peer_name != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(s->peer_name),
		    "peer_name", 0, false);
	if (s->tenant != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(s->tenant),
		    "tenant", 0, false);
	ucl_object_insert_key(o, ucl_object_frombool(strncmp(s->uri,
	    "unix:", 5) == 0), "local", 0, false);
	if (s->safe_wait > 0)
		ucl_object_insert_key(o, ucl_object_fromint(s->safe_wait),
		    "safe_wait", 0, false);
	if (s->pkg_repos != NULL)
		ucl_object_insert_key(o, ucl_object_ref(s->pkg_repos),
		    "pkg_repos", 0, false);
	if (s->mute != 0)
		ucl_object_insert_key(o, mute_list(s->mute), "notify_mute", 0,
		    false);
	if (s->sampling_off)
		ucl_object_insert_key(o, ucl_object_frombool(true),
		    "sampling_off", 0, false);
	if (s->term_never)
		ucl_object_insert_key(o, ucl_object_frombool(true),
		    "terminal_never", 0, false);
	if (s->term_map != NULL)
		ucl_object_insert_key(o, ucl_object_ref(s->term_map),
		    "terminal_login", 0, false);
	/* The token's hash is the file's; the API says there is one. */
	if (kept && s->notif_token != NULL)
		ucl_object_insert_key(o, ucl_object_fromstring(s->notif_token),
		    "notif_token", 0, false);
	else if (!kept)
		ucl_object_insert_key(o, ucl_object_frombool(s->notif_token !=
		    NULL), "notif_token", 0, false);
	return (o);
}

static ucl_object_t *
table_doc(const struct server *table, int count, bool done)
{
	ucl_object_t	*doc, *a;

	doc = ucl_object_typed_new(UCL_OBJECT);
	a = ucl_object_typed_new(UCL_ARRAY);
	for (int i = 0; i < count; i++)
		ucl_array_append(a, server_object(&table[i], true));
	ucl_object_insert_key(doc, a, "servers", 0, false);
	ucl_object_insert_key(doc, ucl_object_frombool(done),
	    "local_done", 0, false);
	return (doc);
}

static void
set_disk(const ucl_object_t *doc)
{
	ucl_object_t	*old;

	old = servers_disk;
	servers_disk = ucl_object_ref(doc);
	ucl_object_unref(old);
}

static int
store_table(const ucl_object_t *expected, const ucl_object_t *doc,
    bool conditional, uint64_t acl, char *why, size_t len)
{
	struct store_lock	 lock;
	ucl_object_t		*saved;
	int			 rc;

	if (!store_lock_take(&lock, SERVERS_LOCK)) {
		snprintf(why, len, "cannot lock the host registry");
		return (500);
	}
	saved = store_load(SERVERS);
	if (saved == NULL && !servers_missing()) {
		snprintf(why, len, "cannot read the host registry");
		rc = 500;
	} else if (saved == NULL || expected == NULL ?
	    saved != expected : ucl_object_compare(saved, expected) != 0) {
		snprintf(why, len, "the host registry changed before the save");
		rc = conditional ? 412 : 409;
	} else if (acl != 0 && acl != acl_generation()) {
		snprintf(why, len, "access changed before the host registry save");
		rc = 409;
	} else if (store_lock_save(&lock, SERVERS, doc) != 0) {
		snprintf(why, len, "cannot save the host registry");
		rc = 500;
	} else
		rc = 0;
	ucl_object_unref(saved);
	store_lock_give(&lock);
	return (rc);
}

int
servers_save(const ucl_object_t *changes, char *why, size_t len)
{
	uint64_t	acl;
#ifdef ARCANA_CLUSTER
	int		fd, rc;
#endif

	acl = (uint64_t)ucl_object_toint(ucl_object_lookup(changes, "acl"));
#ifdef ARCANA_CLUSTER
	if (cluster_on()) {
		if ((fd = store_local_lock(SERVERS_LOCK)) == -1) {
			snprintf(why, len, "cannot lock the host registry");
			return (500);
		}
		if (acl != 0 && acl != acl_generation()) {
			snprintf(why, len, "access changed before the host "
			    "registry save");
			rc = 409;
		} else
			rc = cluster_hosts_save(changes, why, len);
		close(fd);
		return (rc);
	}
#endif
	return (store_table(ucl_object_lookup(changes, "expected"),
	    ucl_object_lookup(changes, "after"), ucl_flag(changes, "tagged"),
	    acl, why, len));
}

/* Why v is no pkg_repos ({"<jail>" or ".": {upgrade, install, base}}),
 * or NULL. */
static const char *
pkg_repos_why(const ucl_object_t *v)
{
	const ucl_object_t	*jo, *ao;
	ucl_object_iter_t	 jit, ait;
	const char		*jn, *an;

	if (ucl_object_type(v) != UCL_OBJECT)
		return ("pkg_repos is an object: a jail's name, or . for the "
		    "host, to {upgrade, install, base}");
	jit = NULL;
	while ((jo = ucl_object_iterate(v, &jit, true)) != NULL) {
		jn = ucl_object_key(jo);
		if (jn == NULL || strlen(jn) > 64 ||
		    ucl_object_type(jo) != UCL_OBJECT)
			return ("pkg_repos: a jail's name, 64 at most, to an "
			    "object");
		ait = NULL;
		while ((ao = ucl_object_iterate(jo, &ait, true)) != NULL) {
			an = ucl_object_key(ao);
			if (an == NULL || (strcmp(an, "upgrade") != 0 &&
			    strcmp(an, "install") != 0 && strcmp(an, "base") !=
			    0) || ucl_object_type(ao) != UCL_STRING ||
			    strlen(ucl_object_tostring(ao)) > 64)
				return ("pkg_repos: upgrade, install or base, "
				    "each a repository's name, 64 at most");
		}
	}
	return (NULL);
}

static struct server_draft *
draft_copy(void)
{
	struct server_draft	*draft;
	struct server		*s;

	draft = xcalloc(1, sizeof(*draft));
	pthread_mutex_lock(&table_lock);
	draft->count = nservers;
	draft->local_done = local_done;
	for (int i = 0; i < nservers; i++) {
		s = &draft->table[i];
		*s = servers[i];
		s->name = xstrdup(s->name);
		s->uri = xstrdup(s->uri);
		if (s->peer_name != NULL)
			s->peer_name = xstrdup(s->peer_name);
		if (s->tenant != NULL)
			s->tenant = xstrdup(s->tenant);
		if (s->notif_token != NULL)
			s->notif_token = xstrdup(s->notif_token);
		if (s->pkg_repos != NULL)
			s->pkg_repos = ucl_object_ref(s->pkg_repos);
		if (s->term_map != NULL)
			s->term_map = ucl_object_ref(s->term_map);
	}
	pthread_mutex_unlock(&table_lock);
	return (draft);
}

static void
draft_free(struct server_draft *draft)
{

	for (int i = 0; i < draft->count; i++)
		server_clear(&draft->table[i]);
	free(draft);
}

static struct server *
draft_find(struct server_draft *draft, const char *id)
{

	for (int i = 0; i < draft->count; i++)
		if (strcmp(draft->table[i].id, id) == 0)
			return (&draft->table[i]);
	return (NULL);
}

static void
draft_remove(struct server_draft *draft, struct server *s)
{
	int	i;

	i = (int)(s - draft->table);
	server_clear(s);
	draft->count--;
	memmove(s, s + 1, (size_t)(draft->count - i) * sizeof(*s));
}

/* The new table takes effect and the draft takes ownership of the old one. */
static void
draft_use(struct server_draft *draft)
{
	struct server	old;
	int		previous;
	bool		done;

	previous = nservers;
	for (int i = 0; i < MAX(previous, draft->count); i++) {
		old = i < previous ? servers[i] : (struct server){0};
		servers[i] = i < draft->count ? draft->table[i] :
		    (struct server){0};
		draft->table[i] = old;
	}
	nservers = draft->count;
	draft->count = previous;
	done = local_done;
	local_done = draft->local_done;
	draft->local_done = done;
}

/*
 * POST hosts/host=<id>/move {"uri": "tcp://address:port"}: the host
 * reached at another address.  The agent is asked, where it is reached
 * now, to listen on the new one too; the new one is tried on a
 * connection of its own; only when it answers is the server moved, and
 * then the old listener closed, by the new way, and the change kept in
 * the host's rc.conf.  When the new one does not answer, or the move
 * cannot be saved, the agent closes the new listener again: the host is
 * reached as before.
 */
struct mv {
	struct task task;		/* first */
	int		 stage;		/* MV_* */
	char		 sid[16];
	char		 from[256];
	char		 to[256];
	char		 peer[256];
	char		 name[128];
	bool		 ok;
	char		 error[600];
	char		 note[400];
};

enum { MV_TRY, MV_DROP, MV_BACK };

/* What an agent's answer said went wrong, or NULL when it went right. */
static const char *
mv_why(const char *json, int status, char *buf, size_t len)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	const ucl_object_t	*e;

	o = NULL;
	if (json != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		if (ucl_parser_add_string(p, json, 0))
			o = ucl_parser_get_object(p);
		ucl_parser_free(p);
	}
	if (status == 200 && o != NULL && ((e = ucl_object_lookup(o, "ok")) ==
	    NULL || ucl_object_toboolean(e)) && ((e = ucl_object_lookup(o,
	    "error")) == NULL || ucl_object_type(e) == UCL_NULL)) {
		ucl_object_unref(o);
		return (NULL);
	}
	e = o != NULL ? ucl_object_lookup(o, "error") : NULL;
	if (e != NULL && ucl_object_type(e) == UCL_OBJECT)
		e = ucl_object_lookup(e, "message");
	snprintf(buf, len, "%s", e != NULL && ucl_object_type(e) ==
	    UCL_STRING ? ucl_object_tostring(e) : status == 0 ? "no answer" :
	    "it did not say why");
	if (o != NULL)
		ucl_object_unref(o);
	return (buf);
}

static int
mv_run(struct task *t)
{
	struct mv	*m = (struct mv *)t;
	char		*json, why[400];
	const char	*e;
	int		 status;

	switch (m->stage) {
	case MV_TRY:
		json = hosts_listen(m->from, m->peer, m->name, m->to, NULL,
		    false, &status);
		e = mv_why(json, status, why, sizeof(why));
		free(json);
		if (e != NULL) {
			snprintf(m->error, sizeof(m->error), "The agent did not "
			    "listen on %s: %s. Nothing changed.", m->to, e);
			break;
		}
		json = hosts_read(m->to, m->peer, m->name, "hello", &status);
		e = mv_why(json, status, why, sizeof(why));
		free(json);
		if (e == NULL) {
			m->ok = true;
			break;
		}
		snprintf(m->error, sizeof(m->error), "It does not answer at "
		    "%s (%s): the host is reached as before", m->to, e);
		json = hosts_listen(m->from, m->peer, m->name, NULL, m->to,
		    false, &status);
		if ((e = mv_why(json, status, why, sizeof(why))) != NULL)
			snprintf(m->note, sizeof(m->note), "The agent still "
			    "listens on %s as well: %s", m->to, e);
		free(json);
		break;
	case MV_DROP:
		/* By the new way: the old listener closed, the new kept. */
		json = hosts_listen(m->to, m->peer, m->name, m->to, m->from,
		    true, &status);
		if ((e = mv_why(json, status, why, sizeof(why))) != NULL)
			snprintf(m->note, sizeof(m->note), "Moved; but the "
			    "agent still listens on %s, or did not keep %s in "
			    "rc.conf: %s", m->from, m->to, e);
		free(json);
		break;
	case MV_BACK:
		json = hosts_listen(m->from, m->peer, m->name, NULL, m->to,
		    false, &status);
		if ((e = mv_why(json, status, why, sizeof(why))) != NULL)
			snprintf(m->note, sizeof(m->note), "The agent still "
			    "listens on %s as well: %s", m->to, e);
		free(json);
		break;
	}
	return (WEB_OK);
}

static void
mv_start(struct http_request *req, struct mv *m, int stage)
{

	m->stage = stage;
	task_create(&m->task, mv_run);
	task_bind_request(&m->task, req);
	m->task.who.need = ROLE_ADMIN;
	/* m->to, checked by the route, no server's yet: its to reach. */
	m->task.who.flags |= P_F_NEWURI;
	task_run(&m->task);
}

static bool
mv_back(struct http_request *req, struct mv *m)
{
	const struct server	*s;

	/* Another request may have adopted the tentative listener. */
	s = server_find(m->sid);
	if (s != NULL && strcmp(s->uri, m->to) == 0)
		return (false);
	task_destroy(&m->task);
	mv_start(req, m, MV_BACK);
	return (true);
}

int
api_server_move(struct http_request *req)
{
	const struct server	*s;
	struct mv		*m;
	ucl_object_t		*body, *top;
	const char		*to;
	char			 id[16];
	int			 rc;

	if ((m = req->hdlr_extra) != NULL) {
		if (!servers_dns_resume(req))
			return (WEB_RETRY);
		if (task_state(&m->task) != TASK_STATE_FINISHED) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		if (m->stage == MV_TRY && m->ok) {
			rc = servers_move(req, m->sid, m->from, m->to);
			if (rc == SERVERS_DNS_WAIT)
				return (WEB_RETRY);
			if (rc != 0) {
				m->ok = false;
				snprintf(m->error, sizeof(m->error), "It answers "
				    "at %s, but the console could not keep the "
				    "change: the host is reached as before",
				    m->to);
				if (mv_back(req, m))
					return (WEB_RETRY);
			} else {
				task_destroy(&m->task);
				mv_start(req, m, MV_DROP);
				return (WEB_RETRY);
			}
		}
		top = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(top, ucl_object_frombool(m->ok), "ok", 0,
		    false);
		ucl_object_insert_key(top, ucl_object_fromstring(m->ok ? m->to :
		    m->from), "uri", 0, false);
		if (!m->ok)
			ucl_object_insert_key(top, ucl_object_fromstring(m->error),
			    "error", 0, false);
		if (m->note[0] != '\0')
			ucl_object_insert_key(top, ucl_object_fromstring(m->note),
			    "note", 0, false);
		log_msg(LOG_NOTICE, "server %s: move to %s: %s", m->sid, m->to,
		    m->ok ? "done" : m->error);
		return (reply_json(req, 200, top));
	}
	if (!guard(req, true))
		return (WEB_OK);
	if (!server_capture(req, id, sizeof(id)) || (s = server_find(id)) ==
	    NULL)
		return (reply_error(req, 404, "not_found", "no such server"));
	if (!host_allowed(req, id, true, true))
		return (WEB_OK);
	if ((body = read_json(req)) == NULL)
		return (reply_error(req, 400, "invalid", "a JSON object: uri"));
	to = ucl_str(body, "uri");
	if (to == NULL || (strncmp(to, "tcp://", 6) != 0 && strncmp(to,
	    "sctp://", 7) != 0) || !valid_uri(to) || strlen(to) >= 256) {
		ucl_object_unref(body);
		return (reply_error(req, 400, "invalid", "uri is tcp:// or "
		    "sctp://, an address and a port"));
	}
	if ((strncmp(s->uri, "tcp://", 6) != 0 && strncmp(s->uri, "sctp://",
	    7) != 0) || strcmp(s->uri, to) == 0) {
		/* to is the body's: the reply first. */
		reply_error(req, 400, "invalid", strcmp(s->uri, to) == 0 ?
		    "it is reached there already" : "a host reached by its "
		    "local socket is not moved");
		ucl_object_unref(body);
		return (WEB_OK);
	}
	m = xcalloc(1, sizeof(*m));
	snprintf(m->sid, sizeof(m->sid), "%s", s->id);
	snprintf(m->from, sizeof(m->from), "%s", s->uri);
	snprintf(m->to, sizeof(m->to), "%s", to);
	snprintf(m->peer, sizeof(m->peer), "%s", s->peer_name != NULL ?
	    s->peer_name : "");
	snprintf(m->name, sizeof(m->name), "%s", s->name);
	ucl_object_unref(body);
	req->hdlr_extra = m;
	mv_start(req, m, MV_TRY);
	return (WEB_RETRY);
}

void
api_server_move_free(struct http_request *req)
{
	struct mv	*m = req->hdlr_extra;
	bool		 committed = false;
	int		 rc;

	if (servers_saving(req)) {
		if ((rc = store_result(req)) == SERVERS_DNS_WAIT)
			return;
		committed = rc == 0;
	}
	servers_dns_free(req);
	/* Asked while the task runs too: only once it is done. */
	if (m == NULL || !task_finished(&m->task))
		return;
	/* Finish either outcome even when the browser has gone away. */
	if (m->stage == MV_TRY && m->ok) {
		if (committed) {
			task_destroy(&m->task);
			mv_start(req, m, MV_DROP);
			return;
		}
		if (mv_back(req, m))
			return;
	}
	task_destroy(&m->task);
	free(m);
	req->hdlr_extra = NULL;
}

/*
 * Host s's mapped logins as arcana-console's terminal-login has them,
 * for the request: every one to an admin of the host, a user's own to
 * anyone else; one of a user removed (its id no one's) nowhere.  NULL:
 * none.
 */
static ucl_object_t *
term_logins(struct http_request *req, const struct server *s)
{
	const ucl_object_t	*m;
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*a, *r;
	const char		*name, *me;
	bool			 all;

	all = req_host_role(req, s->id) == ROLE_ADMIN;
	me = session_user(req);
	a = NULL;
	while ((m = ucl_object_iterate(s->term_map, &it, true)) != NULL) {
		if ((name = user_of_id(ucl_str(m, "user_id"))) == NULL ||
		    (!all && (me == NULL || strcmp(me, name) != 0)))
			continue;
		r = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(m,
		    "jail")), "jail", 0, false);
		ucl_object_insert_key(r, ucl_object_fromstring(name), "user", 0,
		    false);
		ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(m,
		    "account")), "account", 0, false);
		if (ucl_str(m, "author") != NULL)
			ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(m,
			    "author")), "author", 0, false);
		if (ucl_str(m, "at") != NULL)
			ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(m,
			    "at")), "changed", 0, false);
		if (a == NULL)
			a = ucl_object_typed_new(UCL_ARRAY);
		ucl_array_append(a, r);
	}
	return (a);
}

/* An account's name as a mapped login takes it (the agent's own test):
 * [a-z_][a-z0-9_-]{0,31}. */
static bool
account_ok(const char *s)
{
	size_t	n;

	return (s != NULL && (n = strlen(s)) > 0 && n <= 32 && ((s[0] >= 'a' &&
	    s[0] <= 'z') || s[0] == '_') && strspn(s,
	    "abcdefghijklmnopqrstuvwxyz0123456789_-") == n);
}

/* A jail's name as a mapping keys it, or . for the host. */
static bool
map_jail_ok(const char *s)
{
	size_t	n;

	if (s == NULL || (n = strlen(s)) == 0 || n > 255)
		return (false);
	if (strcmp(s, ".") == 0)
		return (true);
	return (s[0] != '.' && s[0] != '-' && strspn(s, "abcdefghijklmnopqrstu"
	    "vwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == n);
}

/* Why entry e's terminal-prompt and terminal-login are not ones to
 * keep, or NULL. */
static const char *
term_why(const ucl_object_t *e)
{
	const ucl_object_t	*m, *k;
	ucl_object_iter_t	 it, it2;
	const char		*p;

	if ((p = ucl_str(e, "terminal-prompt")) != NULL && strcmp(p,
	    "allowed") != 0 && strcmp(p, "never") != 0)
		return ("terminal-prompt is allowed or never");
	it = NULL;
	while ((m = ucl_object_iterate(ucl_object_lookup(e, "terminal-login"),
	    &it, true)) != NULL) {
		if (!map_jail_ok(ucl_str(m, "jail")))
			return ("a mapped login's jail is a jail's name, or . "
			    "for the host");
		/* One answer whatever the name: no tenant's admin learns
		 * which users the console has. */
		if (ucl_str(m, "user") == NULL || !user_exists(ucl_str(m,
		    "user")))
			return ("a mapped login's user is not one that can be "
			    "mapped here");
		if (!account_ok(ucl_str(m, "account")))
			return ("a mapped login's account is a lowercase letter "
			    "or _, then lowercase letters, digits, _ and -, 32 "
			    "at most");
		it2 = NULL;
		while ((k = ucl_object_iterate(ucl_object_lookup(e,
		    "terminal-login"), &it2, true)) != NULL && k != m)
			if (same_str(ucl_str(k, "jail"), ucl_str(m, "jail")) &&
			    same_str(ucl_str(k, "user"), ucl_str(m, "user")))
				return ("a user has one mapped login per host "
				    "or jail");
	}
	return (NULL);
}

static const ucl_object_t *
term_mapping(const ucl_object_t *list, const char *jail, const char *uid)
{
	const ucl_object_t	*m;
	ucl_object_iter_t	 it = NULL;

	while ((m = ucl_object_iterate(list, &it, true)) != NULL)
		if (same_str(ucl_str(m, "jail"), jail) &&
		    same_str(ucl_str(m, "user_id"), uid))
			return (m);
	return (NULL);
}

/* Keep the existing author and date when a mapped account is unchanged. */
static ucl_object_t *
term_map_of(struct http_request *req, const struct server *s,
    const ucl_object_t *e)
{
	const ucl_object_t	*m, *o;
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*a, *r;
	struct principal	 p;
	const char		*uid, *jail, *account;
	char			 who[USER_NAME_LEN + 16], when[32];
	time_t			 now;

	req_principal(req, &p);
	(void)principal_who(&p, who, sizeof(who));
	now = time(NULL);
	strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));
	a = ucl_object_typed_new(UCL_ARRAY);
	while ((m = ucl_object_iterate(ucl_object_lookup(e, "terminal-login"),
	    &it, true)) != NULL) {
		uid = user_id(ucl_str(m, "user"));
		jail = ucl_str(m, "jail");
		account = ucl_str(m, "account");
		r = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(r, ucl_object_fromstring(jail), "jail",
		    0, false);
		ucl_object_insert_key(r, ucl_object_fromstring(uid), "user_id",
		    0, false);
		ucl_object_insert_key(r, ucl_object_fromstring(account),
		    "account", 0, false);
		o = term_mapping(s->term_map, jail, uid);
		if (o != NULL && same_str(ucl_str(o, "account"), account)) {
			ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(o,
			    "author")), "author", 0, false);
			ucl_object_insert_key(r, ucl_object_fromstring(ucl_str(o,
			    "at")), "at", 0, false);
		} else {
			ucl_object_insert_key(r, ucl_object_fromstring(who),
			    "author", 0, false);
			ucl_object_insert_key(r, ucl_object_fromstring(when),
			    "at", 0, false);
		}
		ucl_array_append(a, r);
	}
	if (ucl_array_size(a) == 0) {
		ucl_object_unref(a);
		return (NULL);
	}
	return (a);
}

static void
term_map_audit(struct http_request *req, const ucl_object_t *before,
    const struct server *s)
{
	static const char changes[] = "a mapped login: login -f, the "
	    "account's full rights without its password";
	const ucl_object_t	*m, *old;
	ucl_object_iter_t	 it;
	struct principal	 p;
	const char		*uid, *jail, *account, *user, *was;
	char			 who[USER_NAME_LEN + 16], where[400];

	if (cyang_same(before, s->term_map))
		return;
	req_principal(req, &p);
	(void)principal_who(&p, who, sizeof(who));
	it = NULL;
	while ((m = ucl_object_iterate(s->term_map, &it, true)) != NULL) {
		uid = ucl_str(m, "user_id");
		jail = ucl_str(m, "jail");
		account = ucl_str(m, "account");
		old = term_mapping(before, jail, uid);
		was = ucl_str(old, "account");
		user = user_of_id(uid);
		if (user == NULL || same_str(was, account))
			continue;
		snprintf(where, sizeof(where), "host %s (%s)%s%s", s->name,
		    s->id, same_str(jail, ".") ? "" : ", jail ",
		    same_str(jail, ".") ? "" : jail);
		audit_add("terminal-mapping", "Administer", "terminal", changes,
		    where, who, "console user %s logged in as %s%s%s", user,
		    account, was != NULL ? ", was " : "", was != NULL ?
		    was : "");
		log_msg(LOG_NOTICE, "server %s: %s mapped console user %s to %s "
		    "on %s", s->id, who, user, account, jail);
	}
	it = NULL;
	while ((old = ucl_object_iterate(before, &it, true)) != NULL) {
		uid = ucl_str(old, "user_id");
		jail = ucl_str(old, "jail");
		user = user_of_id(uid);
		if (user == NULL || term_mapping(s->term_map, jail, uid) != NULL)
			continue;
		snprintf(where, sizeof(where), "host %s (%s)%s%s", s->name,
		    s->id, same_str(jail, ".") ? "" : ", jail ",
		    same_str(jail, ".") ? "" : jail);
		audit_add("terminal-mapping", "Administer", "terminal", changes,
		    where, who, "console user %s no longer logged in as %s",
		    user, ucl_str(old, "account"));
	}
}

/*
 * A change of host id's mapped logins or password prompt (entry was o,
 * now e): a security key's session alone, as opening a terminal asks
 * (403), and with If-Match, the host list's entity-tag as read (428):
 * a write from a page that read the host long ago, without it, never
 * brings back a mapping taken out since (a stale one is 412,
 * restconf_precondition()).  0, or the status and why.
 */
static int
term_change_why(struct http_request *req, const ucl_object_t *o,
    const ucl_object_t *e, const char *id, char *why, size_t len)
{
	const char	*im;

	if (cyang_same(ucl_object_lookup(o, "terminal-login"),
	    ucl_object_lookup(e, "terminal-login")) &&
	    same_str(ucl_str(o, "terminal-prompt"), ucl_str(e,
	    "terminal-prompt")))
		return (0);
	if (!session_by_key(req)) {
		snprintf(why, len, "host %s's mapped logins and password prompt "
		    "are changed from a security key's session, as a terminal "
		    "is opened: not by a password or an API token", id);
		return (403);
	}
	if (!http_request_header(req, "if-match", &im) || strcmp(im, "*") ==
	    0) {
		snprintf(why, len, "host %s's mapped logins and password prompt "
		    "are changed with If-Match, the entity-tag of the hosts as "
		    "read: read them again and repeat the change", id);
		return (428);
	}
	return (0);
}

/* Host s's password prompt turned on or off (never), in the audit
 * trail. */
static void
term_prompt_audit(struct http_request *req, const struct server *s,
    bool never)
{
	struct principal	p;
	char			who[USER_NAME_LEN + 16], where[400];

	req_principal(req, &p);
	(void)principal_who(&p, who, sizeof(who));
	snprintf(where, sizeof(where), "host %s (%s)", s->name, s->id);
	audit_add("terminal-prompt", "Administer", "terminal", "the host's "
	    "Terminal tab: login(1)'s password prompt allowed or never",
	    where, who, "the password prompt %s", never ? "turned off "
	    "(never): mapped logins alone" : "allowed again");
	log_msg(LOG_NOTICE, "server %s: %s set terminal-prompt %s", s->id, who,
	    never ? "never" : "allowed");
}

/*
 * arcana-console's hosts (cyang.c): the hosts the request's user has a
 * role on.
 */
ucl_object_t *
servers_yang(struct http_request *req)
{
	ucl_object_t		*top, *list, *e, *pr, *r, *tl;
	const ucl_object_t	*jo, *v;
	ucl_object_iter_t	 it, vit;
	const char		*u;
	int			 i;

	u = session_user(req);
	list = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < nservers; i++) {
		if (req_host_role(req, servers[i].id) == ROLE_NONE)
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(e, ucl_object_fromstring(servers[i].id),
		    "id", 0, false);
		ucl_object_insert_key(e, ucl_object_fromstring(servers[i].name),
		    "name", 0, false);
		ucl_object_insert_key(e, ucl_object_fromstring(servers[i].uri),
		    "uri", 0, false);
		if (servers[i].peer_name != NULL)
			ucl_object_insert_key(e, ucl_object_fromstring(
			    servers[i].peer_name), "peer-name", 0, false);
		if (servers[i].tenant != NULL)
			ucl_object_insert_key(e, ucl_object_fromstring(
			    servers[i].tenant), "tenant", 0, false);
		if (servers[i].safe_wait > 0)
			ucl_object_insert_key(e, ucl_object_fromint(
			    servers[i].safe_wait), "safe-wait", 0, false);
		pr = ucl_object_typed_new(UCL_ARRAY);
		it = NULL;
		while ((jo = ucl_object_iterate(servers[i].pkg_repos, &it,
		    true)) != NULL) {
			r = ucl_object_typed_new(UCL_OBJECT);
			ucl_object_insert_key(r, ucl_object_fromstring(
			    ucl_object_key(jo)), "jail", 0, true);
			vit = NULL;
			while ((v = ucl_object_iterate(jo, &vit, true)) != NULL)
				ucl_object_insert_key(r, ucl_object_copy(v),
				    ucl_object_key(v), 0, true);
			ucl_array_append(pr, r);
		}
		if (ucl_array_size(pr) > 0)
			ucl_object_insert_key(e, pr, "pkg-repos", 0, false);
		else
			ucl_object_unref(pr);
		ucl_object_insert_key(e, ucl_object_frombool(strncmp(
		    servers[i].uri, "unix:", 5) == 0), "local", 0, false);
		ucl_object_insert_key(e, ucl_object_frombool(
		    servers[i].notif_token != NULL), "notification-token-set", 0,
		    false);
		if (servers[i].mute != 0)
			ucl_object_insert_key(e, mute_list(servers[i].mute),
			    "notify-mute", 0, false);
		ucl_object_insert_key(e, ucl_object_frombool(
		    server_sampled(&servers[i])), "sampled", 0, false);
		if (servers[i].term_never)
			ucl_object_insert_key(e, ucl_object_fromstring("never"),
			    "terminal-prompt", 0, false);
		if ((tl = term_logins(req, &servers[i])) != NULL)
			ucl_object_insert_key(e, tl, "terminal-login", 0, false);
		if (u != NULL)
			ucl_object_insert_key(e, ucl_object_fromstring(role_name(
			    req_host_role(req, servers[i].id))), "role", 0,
			    false);
		ucl_array_append(list, e);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(top, ucl_object_fromstring(local_state), "local",
	    0, false);
	if (cfg.local_agent != NULL)
		ucl_object_insert_key(top, ucl_object_fromstring(
		    cfg.local_agent), "local-agent", 0, false);
	ucl_object_insert_key(top, list, "host", 0, false);
	return (top);
}

/* An entry's pkg-repos as servers.json keeps them; NULL: none. */
static ucl_object_t *
pkg_repos_of(const ucl_object_t *e)
{
	static const char *const acts[] = { "upgrade", "install", "base" };
	const ucl_object_t	*r;
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*o, *j;
	size_t			 k;

	if (ucl_array_size(ucl_object_lookup(e, "pkg-repos")) == 0)
		return (NULL);
	o = ucl_object_typed_new(UCL_OBJECT);
	while ((r = ucl_object_iterate(ucl_object_lookup(e, "pkg-repos"),
	    &it, true)) != NULL) {
		j = ucl_object_typed_new(UCL_OBJECT);
		for (k = 0; k < nitems(acts); k++)
			if (ucl_str(r, acts[k]) != NULL)
				ucl_object_insert_key(j, ucl_object_fromstring(
				    ucl_str(r, acts[k])), acts[k], 0, true);
		ucl_object_insert_key(o, j, ucl_str(r, "jail"), 0, true);
	}
	return (o);
}

/* Why entry e is not one the registry would keep, or NULL. */
static const char *
entry_why(const ucl_object_t *e)
{
	ucl_object_t	*pr;
	const char	*s, *why;

	if ((s = ucl_str(e, "name")) == NULL || !valid_name(s) ||
	    (s = ucl_str(e, "uri")) == NULL || !valid_uri(s))
		return ("a name and a URI such as tcp://host:4310 or "
		    "unix:/var/run/arcana-agent.sock are needed");
	if ((s = ucl_str(e, "peer-name")) != NULL && (!valid_name(s) ||
	    strchr(s, ' ') != NULL))
		return ("a peer name is the name a certificate has");
	if ((s = ucl_str(e, "tenant")) != NULL && !user_name_ok(s))
		return ("a tenant is named by letters, digits, _ . @ and -, 64 "
		    "at most");
	if (mute_parse(ucl_object_lookup(e, "notify-mute"), &why) == UINT_MAX)
		return ("notify-mute is utilization, sessions or all");
	if ((why = term_why(e)) != NULL)
		return (why);
	why = NULL;
	if ((pr = pkg_repos_of(e)) != NULL) {
		why = pkg_repos_why(pr);
		ucl_object_unref(pr);
	}
	return (why);
}

static char *
dup_or_null(const char *s)
{

	return (s != NULL && s[0] != '\0' ? xstrdup(s) : NULL);
}

/*
 * The hosts' change from was to now (cyang.c), each an add, change or
 * removal with its checks and log lines: all checked
 * first, then kept.  A host the user may not read is not in was and is
 * left alone; one is added by an operator or an owner (or a write
 * token), changed or removed by its admins.  0, or the HTTP status and
 * why.
 */
int
servers_yang_changes(struct http_request *req, const ucl_object_t *was,
    const ucl_object_t *now, ucl_object_t **changes, char *why, size_t len)
{
	const ucl_object_t	*wl, *nl, *e, *o;
	ucl_object_iter_t	 it, it2;
	const char		*id, *w, *pn, *nu, *rt, *t;
	struct server_draft	*draft;
	struct server		*s;
	char			 oldhost[256];
	int			 i, nnew, ngone, st;
	bool			 seen;

	wl = ucl_object_lookup(was, "host");
	nl = ucl_object_lookup(now, "host");
	/* A user of a tenant adds and keeps the tenant's hosts alone. */
	rt = req_tenant(req);
	nnew = ngone = 0;
	it = NULL;
	while ((e = ucl_object_iterate(nl, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if ((o = cyang_entry(wl, "id", id)) != NULL && cyang_same(o, e))
			continue;
		if (o == NULL) {
			/* The schema's pattern, kept here too: ids name files. */
			if (id == NULL || strlen(id) != 8 || strspn(id,
			    "0123456789abcdef") != 8) {
				snprintf(why, len, "a host's id is 8 lowercase "
				    "hex digits");
				return (400);
			}
			/* Who may add first: no id told to one who may not. */
			if (req_may_path(req, CYANG_DATA "hosts", true, NULL, why,
			    len) != 0) {
				snprintf(why, len, "a host is added by an "
				    "operator or an owner of this console");
				return (403);
			}
			if (server_find(id) != NULL) {
				snprintf(why, len, "%s is another host's id", id);
				return (409);
			}
			/*
			 * An id a role names is that role's: a host made with
			 * it would be given whoever holds the role.
			 */
			if (roles_name_host(id)) {
				snprintf(why, len, "a role names host %s still: "
				    "take it out of the role, or choose another "
				    "id", id);
				return (409);
			}
			/* Which agent it is, what its certificate says, a
			 * console owner alone says. */
			if (ucl_str(e, "peer-name") != NULL &&
			    !owner_asks(req)) {
				snprintf(why, len, "which agent host %s is, "
				    "its certificate's name, a console owner "
				    "alone says", id);
				return (403);
			}
			/* Mapped logins and the prompt are its admins'
			 * alone, from its first entry on. */
			if ((ucl_object_lookup(e, "terminal-login") != NULL ||
			    ucl_object_lookup(e, "terminal-prompt") != NULL) &&
			    (!host_role_ok(req, id, true, true) ||
			    !session_by_key(req))) {
				snprintf(why, len, "host %s's mapped logins and "
				    "password prompt are its admins' to set, from "
				    "a security key's session: add it without "
				    "them", id);
				return (403);
			}
			nnew++;
		} else if (!host_role_ok(req, id, true, true)) {
			snprintf(why, len, "a %s of host %s may not administer "
			    "it", role_name(req_host_role(req, id)), id);
			return (403);
		} else if ((st = term_change_why(req, o, e, id, why, len)) !=
		    0) {
			return (st);
		} else {
			const struct server	*current = server_find(id);
			const char		*pf = ucl_str(e, "peer-name");
			const char		*eu = ucl_str(e, "uri");
			char			 oh[256];

			/* As the change below makes it; no URI refused below. */
			uri_host_of(current->uri, oh, sizeof(oh));
			if (eu != NULL && pf == NULL && current->peer_name == NULL &&
			    oh[0] != '\0' && strcmp(eu, current->uri) != 0)
				pf = oh;
			if (eu != NULL && !owner_asks(req) && peer_changes(current, eu,
			    pf)) {
				snprintf(why, len, "which agent host %s is, its "
				    "certificate's name, a console owner alone "
				    "changes", id);
				return (403);
			}
		}
		if ((w = entry_why(e)) != NULL) {
			snprintf(why, len, "host %s: %s", id, w);
			return (400);
		}
		/* An agent on the console's own host is the console's
		 * owner's to name, by however many spellings of its socket
		 * (one agent may be two lab hosts). */
		if (ucl_str(e, "uri") != NULL && strncmp(ucl_str(e, "uri"),
		    "unix:", 5) == 0 && (o == NULL || strcmp(ucl_str(o, "uri"),
		    ucl_str(e, "uri")) != 0) && !owner_asks(req)) {
			snprintf(why, len, "host %s: an agent on the console's "
			    "own host is added by a console owner", id);
			return (403);
		}
		t = ucl_str(e, "tenant");
		if (((t != NULL && *t != '\0') || *rt != '\0') &&
		    strncmp(ucl_str(e, "uri"), "unix:", 5) == 0) {
			snprintf(why, len, "host %s: a console-local agent cannot "
			    "belong to an organization", id);
			return (403);
		}
		if (*rt == '\0' && !same_str(t, ucl_str(o, "tenant")) &&
		    !owner_asks(req)) {
			snprintf(why, len, "host %s: a console owner assigns "
			    "organizations", id);
			return (403);
		}
		if (rt[0] != '\0' && t != NULL && strcmp(t, rt) != 0) {
			snprintf(why, len, "host %s: a user of tenant %s keeps "
			    "that tenant's hosts", id, rt);
			return (403);
		}
		/* An agent registered already, however its URI is spelt,
		 * is not registered again (one removed here aside). */
		for (i = 0; i < nservers; i++) {
			if (strcmp(servers[i].id, id) == 0 || (cyang_entry(wl,
			    "id", servers[i].id) != NULL && cyang_entry(nl,
			    "id", servers[i].id) == NULL))
				continue;
			if (o != NULL && strcmp(ucl_str(o, "uri"), ucl_str(e,
			    "uri")) == 0 && same_str(ucl_str(o, "peer-name"),
			    ucl_str(e, "peer-name")))
				continue;
			if (!same_agent(req, servers[i].uri, servers[i].peer_name,
			    ucl_str(e, "uri"), ucl_str(e, "peer-name")))
				continue;
			/* Which host, to one who may read it alone. */
			seen = req_host_role(req, servers[i].id) != ROLE_NONE;
			snprintf(why, len, "host %s: its agent is registered "
			    "already%s%s", id, seen ? ", as host " : "", seen ?
			    servers[i].id : "");
			return (409);
		}
	}
	it = NULL;
	while ((e = ucl_object_iterate(wl, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if (cyang_entry(nl, "id", id) != NULL)
			continue;
		if (!host_role_ok(req, id, true, true)) {
			snprintf(why, len, "a %s of host %s may not remove it",
			    role_name(req_host_role(req, id)), id);
			return (403);
		}
		ngone++;
	}
	if (nservers - ngone + nnew > MAX_SERVERS) {
		snprintf(why, len, "at most %d servers", MAX_SERVERS);
		return (409);
	}
	/* A URI is one host's: those not read keep theirs. */
	for (i = 0; i < nservers; i++)
		if (cyang_entry(wl, "id", servers[i].id) == NULL &&
		    cyang_entry(nl, "uri", servers[i].uri) != NULL) {
			snprintf(why, len, "%s is already another host's",
			    servers[i].uri);
			return (409);
		}
	it = NULL;
	while ((e = ucl_object_iterate(nl, &it, true)) != NULL) {
		it2 = NULL;
		while ((o = ucl_object_iterate(nl, &it2, true)) != NULL &&
		    o != e)
			if (same_agent(req, ucl_str(o, "uri"), ucl_str(o,
			    "peer-name"), ucl_str(e, "uri"), ucl_str(e,
			    "peer-name"))) {
				snprintf(why, len, "%s is already %s",
				    ucl_str(e, "uri"), ucl_str(o, "name"));
				return (409);
			}
	}
	st = dns_submit(req);
	if (st == SERVERS_DNS_WAIT)
		return (st);
	if (st != 0) {
		snprintf(why, len, "the host list changed too often during DNS");
		return (503);
	}
	if (!servers_enter(req))
		return (SERVERS_DNS_WAIT);

	/* Build the entire change before touching the published hosts. */
	draft = draft_copy();
	it = NULL;
	while ((e = ucl_object_iterate(wl, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if (cyang_entry(nl, "id", id) == NULL &&
		    (s = draft_find(draft, id)) != NULL)
			draft_remove(draft, s);
	}
	it = NULL;
	while ((e = ucl_object_iterate(nl, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if ((o = cyang_entry(wl, "id", id)) != NULL && cyang_same(o, e))
			continue;
		t = rt[0] != '\0' ? rt : ucl_str(e, "tenant");
		pn = ucl_str(e, "peer-name");
		nu = ucl_str(e, "uri");
		if (o == NULL) {
			s = &draft->table[draft->count++];
			server_init(s, id, ucl_str(e, "name"), nu, pn, t);
		} else if ((s = draft_find(draft, id)) != NULL) {
			/* A move keeps checking the old certificate name. */
			uri_host_of(s->uri, oldhost, sizeof(oldhost));
			if (pn == NULL && s->peer_name == NULL &&
			    oldhost[0] != '\0' && strcmp(nu, s->uri) != 0)
				pn = oldhost;
			free(s->name);
			s->name = xstrdup(ucl_str(e, "name"));
			free(s->peer_name);
			s->peer_name = dup_or_null(pn);
			free(s->tenant);
			s->tenant = dup_or_null(t);
			free(s->uri);
			s->uri = xstrdup(nu);
		} else {
			continue;
		}
		s->safe_wait = (int)ucl_object_toint(ucl_object_lookup(e,
		    "safe-wait"));
		ucl_object_unref(s->pkg_repos);
		s->pkg_repos = pkg_repos_of(e);
		s->mute = mute_parse(ucl_object_lookup(e, "notify-mute"), &w);
		s->term_never = same_str(ucl_str(e, "terminal-prompt"), "never");
		{
			ucl_object_t	*tm = term_map_of(req, s, e);

			ucl_object_unref(s->term_map);
			s->term_map = tm;
		}
	}
	*changes = draft_changes(req, draft, true);
	return (0);
}

static ucl_object_t *
draft_changes(struct http_request *req, struct server_draft *draft,
    bool check_acl)
{
	ucl_object_t	*change;
	const char	*match;

	change = ucl_object_typed_new(UCL_OBJECT);
	if (servers_disk != NULL)
		ucl_object_insert_key(change, ucl_object_copy(servers_disk),
		    "expected", 0, false);
	ucl_object_insert_key(change, table_doc(draft->table, draft->count,
	    draft->local_done), "after", 0, false);
	if (check_acl) {
		ucl_object_t	*saved;
		struct principal	p;

		ucl_object_insert_key(change, ucl_object_fromint(
		    (int64_t)acl_generation()), "acl", 0, false);
		if (cluster_on()) {
			if ((saved = users_saved_base()) != NULL)
				ucl_object_insert_key(change, saved,
				    "expected-users", 0, false);
			req_principal(req, &p);
			if (p.kind == P_WTOKEN)
				ucl_object_insert_key(change,
				    ucl_object_fromstring(p.name),
				    "write-token", 0, false);
		}
	}
	if (req != NULL && http_request_header(req, "if-match", &match) &&
	    strcmp(match, "*") != 0)
		ucl_object_insert_key(change, ucl_object_frombool(true),
		    "tagged", 0, false);
	draft_free(draft);
	return (change);
}

/* Publish the saved table before closing connections and auditing changes. */
void
servers_saved(struct http_request *req, const ucl_object_t *changes)
{
	struct server_draft	*draft;
	const struct server	*before, *after;
	const ucl_object_t	*doc;
	ucl_object_t		*was, *now;
	bool			 same;

	doc = ucl_object_lookup(changes, "after");
	draft = draft_read(doc);
	pthread_mutex_lock(&table_lock);
	draft_use(draft);
	set_disk(doc);
	pthread_mutex_unlock(&table_lock);
	cyang_changed("hosts");
	if (req == NULL) {
		draft_free(draft);
		return;
	}
	acl_publish();

	for (int i = 0; i < draft->count; i++) {
		before = &draft->table[i];
		if (server_find(before->id) != NULL)
			continue;
		log_msg(LOG_NOTICE, "server %s removed: %s", before->id,
		    before->uri);
		hosts_forget(before->uri);
	}
	for (int i = 0; i < nservers; i++) {
		after = &servers[i];
		before = draft_find(draft, after->id);
		if (before == NULL) {
			log_msg(LOG_NOTICE, "server %s added: %s", after->id,
			    after->uri);
			if (ucl_flag(changes, "enrol"))
				hosts_nacm_sync_later(after->uri);
		} else {
			was = server_object(before, true);
			now = server_object(after, true);
			same = ucl_object_compare(was, now) == 0;
			ucl_object_unref(was);
			ucl_object_unref(now);
			if (same)
				continue;
			log_msg(LOG_NOTICE, "server %s changed", after->id);
			if (strcmp(before->uri, after->uri) != 0) {
				log_msg(LOG_NOTICE, "server %s moved: %s to %s",
				    after->id, before->uri, after->uri);
				hosts_forget(before->uri);
				hosts_nacm_sync_moved(before->uri, after->uri);
				if (!ucl_flag(changes, "move"))
					hosts_forget(after->uri);
			}
		}
		if ((before != NULL && before->term_never) != after->term_never)
			term_prompt_audit(req, after, after->term_never);
		term_map_audit(req, before != NULL ? before->term_map : NULL,
		    after);
	}
	draft_free(draft);
}
