/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Workflows: a chain of steps the console keeps and runs on several
 * hosts at once.
 *
 * A step is a job of any kind (share/arcana/jobs.yaml says what each
 * needs and uses, and the steps are checked against it), a read of
 * the host whose answer a later step looks at, a message sent, or an
 * approval: the host's run waits there, told by mail or Telegram when
 * asked, until someone approves the step (runs/run=<n>/approve) or
 * stops the run, or its time runs out and it fails.  Before a step there may
 * be a condition: a read made then, or an earlier step's answer, a path
 * in it and a test of what is there; a step whose condition fails is
 * skipped.  A step that fails stops the host's run, or the run goes on,
 * or on at a later step.  A value may be ${param.NAME}, asked for when
 * the run begins, ${host.id} or ${host.name}, ${step.ID.PATH}, what an
 * earlier step answered, or ${event.PATH}, of the event that began it.
 *
 * A workflow runs by hand, every so many seconds, or on events: those
 * the console sees itself (a host that stopped answering, host-down;
 * that answers again, host-up) and those the host tells (a jail made
 * or removed, jail-state; threshold, kmsg, link and the rest), each
 * with what it must match, a value of which may be ${param.NAME}, that
 * parameter's default.  One that runs by itself may hold a step
 * that destroys (jobs.yaml's destroys) only when it says so.  Its
 * hosts run at once, or one after the other (serial): then the next
 * begins when the one before is done, and a host that failed leaves
 * the rest not run.
 *
 *	workflows			the workflows, made, changed and
 *					removed
 *	workflows/workflow=<id>/run	run now: {"param", "host"}
 *	runs				the last runs, each host and step
 *					with its trace
 *	runs/clear			those ended forgotten, their traces
 *					too
 *	runs/run=<n>/stop		one running stopped
 *	runs/run=<n>/approve		{"step"}: a step waiting approved
 *
 * (arcana-console's, cyang.c.)
 *
 * The workflows are kept in workflows.json and the last runs in
 * runs.json, written as they go, each run's traces in a file of its
 * own under runs/, so that the list stays small however much the
 * steps answered.  A run has a thread of its own and one
 * for each of its hosts.  What runs by itself is started by one worker,
 * the one holding workflows.lock: a thread of it looks every few
 * seconds at what is due, and keeps a subscription to the events of
 * each host a workflow waits on, in a thread of its own: an event runs
 * what it begins as soon as it is told. A reconnection to the same
 * history catches up on missed events. A first attachment or a lower
 * counter establishes a checkpoint without firing for retained history.
 * A workflow's last interval run is kept in every.json, so the interval
 * counts from then after a restart. Threads never look at the servers:
 * a timer of the worker's copies where each is reached into a table
 * they read.
 *
 * A workflow keeps who last saved it, its author (one saved before it
 * did, the built-in owner's), and a run who started it, or for what
 * runs by itself the author: the run acts for them on every host, as
 * their role there allows (hosts_thread_as()), and a host they may no
 * longer change fails with why.  Saved, run and approved by one who
 * may change each of its hosts, an admin of each for a step of
 * Arcana's own (of every host, for the agents updated); read by one
 * who may read each.
 */

#include <sys/param.h>
#include <sys/file.h>
#include <sys/queue.h>
#include <sys/stat.h>


#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <unistd.h>

#include "console.h"
#include "snapshot_local.h"
#include "ygula.h"
#include "jobs_table.h"

#define	WF_FILE		"workflows.json"
#define	WF_STORE_LOCK	"workflow-store.lock"
#define	RUNS_FILE	"runs.json"
#define	RUNS_LOCK	"runs.lock"
#define	RUNS_DIR	"runs"
#define	WF_LOCK		"workflows.lock"
#define	WF_MAX		64
#define	WF_STEPS_MAX	64
#define	WF_PARAMS_MAX	16
#define	WF_ON_MAX	8
#define	RUNS_KEEP	30
#define	RUN_HOSTS_MAX	32
#define	AGENT_RESTART_WAIT 60	/* s, for an updated agent to answer anew */
#define	TICK_S		5
#define	EVERY_FILE	"every.json"	/* when each ran by its interval */
#define	SUB_QUEUE	256		/* events heard, not yet looked at */
#define	SUB_RETRY_S	5		/* after a host stopped answering */
#define	SUB_WAKE_MS	250		/* how soon a stop is seen */
#define	JOB_POLL_US	500000
#define	JOB_WAIT_S	3600
#define	TRACE_MAX	(64 * 1024)	/* of a step's answer, kept */

/* Where each server is reached: copied by the worker, read by threads. */
static pthread_mutex_t	ref_lock = PTHREAD_MUTEX_INITIALIZER;
static struct hostref	refs[256];
static int		nrefs;

static int		lockfd = -1;

struct workflow_view {
	ucl_object_t	*doc;
	struct stat	 sb;
	int		 present;
	bool		 checked;
};

struct workflow_observation {
	struct task		 task;
	struct workflow_view	 previous, view;
	uint64_t		 batch;
	atomic_bool		 started;
};

struct workflow_read {
	TAILQ_ENTRY(workflow_read) link;
	struct http_request	*req;
	uint64_t		 batch;
	bool			 ready;
};

static struct workflow_view wf_view;
static struct workflow_observation *wf_active, *wf_pending_save;
static uint64_t wf_batch;
static TAILQ_HEAD(, workflow_read) wf_waiters =
    TAILQ_HEAD_INITIALIZER(wf_waiters);
static void wf_observe_done(struct task *);

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	(void)ucl_object_delete_key(o, key);
	ucl_object_insert_key(o, v, key, 0, true);
}

static bool
ref_get(const char *sid, struct hostref *out)
{
	int	i;

	pthread_mutex_lock(&ref_lock);
	for (i = 0; i < nrefs; i++)
		if (strcmp(refs[i].id, sid) == 0) {
			*out = refs[i];
			pthread_mutex_unlock(&ref_lock);
			return (true);
		}
	pthread_mutex_unlock(&ref_lock);
	return (false);
}

/* The servers as they are, for the threads. */
static void
refs_copy(void)
{

	pthread_mutex_lock(&ref_lock);
	nrefs = servers_refs(refs, nitems(refs));
	pthread_mutex_unlock(&ref_lock);
}

/*
 * The servers as the worker last copied them (every 2 s), for a thread
 * that may not touch the table: up to max into out; how many.
 */
int
host_refs_get(struct hostref *out, int max)
{
	int	n;

	pthread_mutex_lock(&ref_lock);
	n = nrefs < max ? nrefs : max;
	memcpy(out, refs, sizeof(refs[0]) * (size_t)n);
	pthread_mutex_unlock(&ref_lock);
	return (n);
}

/* Refresh the copied registry before looking up hosts by reference. */
void
host_refs(void)
{

	refs_copy();
}

/* Where a server is reached, for a thread of another part. */
bool
host_ref(const char *sid, char *uri, size_t ulen, char *peer, size_t plen,
    char *name, size_t nlen)
{
	struct hostref	h;

	if (!ref_get(sid, &h))
		return (false);
	snprintf(uri, ulen, "%s", h.uri);
	snprintf(peer, plen, "%s", h.peer);
	snprintf(name, nlen, "%s", h.name);
	return (true);
}

/* ---- What jobs.yaml says of a kind ---------------------------------- */

static const struct jobkind *
kind_of(const char *kind)
{
	size_t	i;

	for (i = 0; kind != NULL && i < nitems(jobkinds); i++)
		if (strcmp(jobkinds[i].kind, kind) == 0)
			return (&jobkinds[i]);
	return (NULL);
}

/* Does a kind of job take a field (jobs.yaml's uses), safe say? */
bool
workflow_kind_uses(const char *kind, const char *field)
{
	const struct jobkind	*k;
	const char		*p;
	size_t			 n;

	if ((k = kind_of(kind)) == NULL || k->uses == NULL)
		return (false);
	n = strlen(field);
	for (p = k->uses; (p = strstr(p, field)) != NULL; p += n)
		if ((p == k->uses || p[-1] == ' ') && (p[n] == '\0' || p[n] ==
		    ' '))
			return (true);
	return (false);
}

/*
 * A job the console runs on a host for a workflow or an SD-WAN apply is
 * made in safe mode whenever its kind can be undone (jobs.yaml says
 * which): the console's next read of the job confirms it, so a change
 * that cut the host off is taken back by the host itself.  A step may
 * say safe: false.
 */
void
workflow_job_safe(ucl_object_t *job)
{

	if (workflow_kind_uses(ucl_str(job, "kind"), "safe") &&
	    ucl_object_lookup(job, "safe") == NULL)
		ucl_object_insert_key(job, ucl_object_frombool(true), "safe", 0,
		    false);
}

/*
 * A job submitted for a workflow or an apply: in safe mode where its
 * kind allows; one the host refuses in safe mode all the same (a verb
 * of the kind it cannot undo: a service restarted, say) is sent again
 * without, and *notep says so.  hosts_submit()'s reply and status.
 */
char *
workflow_submit(const char *uri, const char *peer, const char *name,
    ucl_object_t *job, int *status, const char **errp, const char **notep)
{
	char	*json;

	*notep = NULL;
	workflow_job_safe(job);
	json = hosts_submit(uri, peer, name, job, status, errp);
	if (json == NULL || *status == 200 || !ucl_object_toboolean(
	    ucl_object_lookup(job, "safe")) || (strstr(json, "not in safe "
	    "mode") == NULL && strstr(json, "taken back by itself") == NULL &&
	    strstr(json, "is not undone") == NULL && strstr(json, "cannot be "
	    "undone") == NULL))
		return (json);
	free(json);
	(void)ucl_object_delete_key(job, "safe");
	*notep = "not in safe mode: the host cannot undo this one";
	return (hosts_submit(uri, peer, name, job, status, errp));
}

/* Is word one of the words of list, "a b c"? */
static bool
word_in(const char *list, const char *word, size_t len)
{
	const char	*p, *e;

	for (p = list; *p != '\0'; p = e) {
		p += strspn(p, " ");
		e = p + strcspn(p, " ");
		if ((size_t)(e - p) == len && strncmp(p, word, len) == 0)
			return (true);
	}
	return (false);
}

/* The values field takes, "a|b|c", from "f=a|b g=c"; NULL for any. */
static const char *
values_of(const char *values, const char *field, size_t *lenp)
{
	const char	*p, *e, *eq;
	size_t		 fl;

	fl = strlen(field);
	for (p = values; *p != '\0'; p = e) {
		p += strspn(p, " ");
		e = p + strcspn(p, " ");
		if ((eq = memchr(p, '=', (size_t)(e - p))) != NULL &&
		    (size_t)(eq - p) == fl && strncmp(p, field, fl) == 0) {
			*lenp = (size_t)(e - eq - 1);
			return (eq + 1);
		}
	}
	return (NULL);
}

/* Is a job of this kind, with this verb or action, one that destroys? */
static bool
destroys(const struct jobkind *k, const char *verb)
{
	size_t		 n;
	const char	*v, *p, *e;

	if (k->destroys[0] == '\0')
		return (false);
	if (strcmp(k->destroys, "always") == 0)
		return (true);
	if (verb == NULL)
		return (false);
	/* A verb from a value: what it may be is all it may be. */
	if (strstr(verb, "${") != NULL)
		return (true);
	if ((v = values_of(k->destroys, "verb", &n)) == NULL)
		return (false);
	for (p = v; p < v + n; p = e + 1) {
		e = memchr(p, '|', (size_t)(v + n - p));
		if (e == NULL)
			e = v + n;
		if ((size_t)(e - p) == strlen(verb) && strncmp(p, verb,
		    (size_t)(e - p)) == 0)
			return (true);
	}
	return (false);
}

/* What is wrong with a step's job, as jobs.yaml has its kind; or NULL. */
static const char *
job_check(const ucl_object_t *job, bool *destroysp)
{
	static char		 why[160];
	const struct jobkind	*k;
	const ucl_object_t	*v;
	ucl_object_iter_t	 it;
	const char		*key, *vals, *s, *p, *e;
	size_t			 n;
	bool			 ok;

	if (ucl_object_type(job) != UCL_OBJECT || (k = kind_of(ucl_str(job,
	    "kind"))) == NULL)
		return ("a job has a kind, one of jobs.yaml's");
	it = NULL;
	while ((v = ucl_object_iterate(job, &it, true)) != NULL) {
		key = ucl_object_key(v);
		if (strcmp(key, "kind") == 0)
			continue;
		if (!word_in(k->needs, key, strlen(key)) && !word_in(k->uses,
		    key, strlen(key))) {
			/* The host's by its nature: why. */
			if (strcmp(key, "jail") == 0 && k->host != NULL)
				snprintf(why, sizeof(why), "a %s job has no "
				    "jail, the host's alone: %s", k->kind,
				    k->host);
			else
				snprintf(why, sizeof(why), "a %s job has no %s",
				    k->kind, key);
			return (why);
		}
		/* A value of a few is one of them, unless it is made later. */
		if (ucl_object_type(v) == UCL_STRING && (vals = values_of(
		    k->values, key, &n)) != NULL && strstr((s =
		    ucl_object_tostring(v)), "${") == NULL) {
			ok = false;
			for (p = vals; p < vals + n && !ok; p = e + 1) {
				e = memchr(p, '|', (size_t)(vals + n - p));
				if (e == NULL)
					e = vals + n;
				ok = (size_t)(e - p) == strlen(s) &&
				    strncmp(p, s, (size_t)(e - p)) == 0;
			}
			if (!ok) {
				snprintf(why, sizeof(why), "%s of a %s job is "
				    "one of %.*s", key, k->kind, (int)n, vals);
				return (why);
			}
		}
	}
	for (p = k->needs; *p != '\0'; p = e) {
		p += strspn(p, " ");
		e = p + strcspn(p, " ");
		if (e > p && ucl_object_lookup_len(job, p, (size_t)(e - p)) ==
		    NULL) {
			snprintf(why, sizeof(why), "a %s job needs %.*s",
			    k->kind, (int)(e - p), p);
			return (why);
		}
	}
	*destroysp = destroys(k, ucl_str(job, "verb") != NULL ? ucl_str(job,
	    "verb") : ucl_str(job, "action"));
	return (NULL);
}

/* ---- Values in a step, ${...} --------------------------------------- */

/*
 * A path in an answer: words with dots, a number an array's place,
 * key[field=value] the element of an array whose field is value.
 */
static const ucl_object_t *
path_get(const ucl_object_t *o, const char *path)
{
	char			 buf[512], *p, *tok, *br, *eq, *end;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	long			 idx;

	if (path == NULL || path[0] == '\0')
		return (o);
	snprintf(buf, sizeof(buf), "%s", path);
	p = buf;
	while (o != NULL && (tok = strsep(&p, ".")) != NULL) {
		br = strchr(tok, '[');
		if (br != NULL)
			*br++ = '\0';
		if (tok[0] != '\0') {
			idx = strtol(tok, &end, 10);
			if (*end == '\0' && ucl_object_type(o) == UCL_ARRAY)
				o = ucl_array_find_index(o, (unsigned int)idx);
			else
				o = ucl_object_lookup(o, tok);
		}
		if (br == NULL || o == NULL)
			continue;
		/* [field=value] of an array. */
		if ((eq = strchr(br, '=')) == NULL || (end = strchr(eq,
		    ']')) == NULL)
			return (NULL);
		*eq++ = '\0';
		*end = '\0';
		it = NULL;
		while ((e = ucl_object_iterate(o, &it, true)) != NULL)
			if (ucl_object_lookup(e, br) != NULL && strcmp(
			    ucl_object_tostring_forced(ucl_object_lookup(e, br)),
			    eq) == 0)
				break;
		o = e;
	}
	return (o);
}

struct hostrun;

/* ${...} in s made what it says, for the host's run; malloc'ed. */
static char *
expand(const char *s, const ucl_object_t *params, const struct hostref *h,
    const ucl_object_t *answers, const ucl_object_t *event)
{
	const ucl_object_t	*v;
	char			*out, name[300], *dot;
	const char		*p, *e, *val;
	size_t			 len, cap, n;

	cap = strlen(s) + 64;
	out = malloc(cap);
	len = 0;
	for (p = s; *p != '\0'; ) {
		val = NULL;
		if (p[0] == '$' && p[1] == '{' && (e = strchr(p, '}')) != NULL &&
		    (size_t)(e - p - 2) < sizeof(name)) {
			memcpy(name, p + 2, (size_t)(e - p - 2));
			name[e - p - 2] = '\0';
			if (strncmp(name, "param.", 6) == 0)
				val = (v = ucl_object_lookup(params, name + 6)) !=
				    NULL ? ucl_object_tostring_forced(v) : "";
			else if (strcmp(name, "host.id") == 0)
				val = h->id;
			else if (strcmp(name, "host.name") == 0)
				val = h->name;
			else if (strncmp(name, "step.", 5) == 0 &&
			    (dot = strchr(name + 5, '.')) != NULL) {
				*dot = '\0';
				v = path_get(ucl_object_lookup(answers, name + 5),
				    dot + 1);
				val = v != NULL ? ucl_object_tostring_forced(v) :
				    "";
			} else if (strncmp(name, "event.", 6) == 0) {
				v = path_get(event, name + 6);
				val = v != NULL ? ucl_object_tostring_forced(v) :
				    "";
			}
		}
		if (val == NULL) {
			n = 1;
			val = p;
		} else {
			n = strlen(val);
			p = strchr(p, '}');
		}
		if (len + n + 1 > cap) {
			cap = (len + n + 1) * 2;
			out = realloc(out, cap);
		}
		memcpy(out + len, val, n);
		len += n;
		p++;
	}
	out[len] = '\0';
	return (out);
}

/* The type jobs.yaml gives a field of a job: number, bool, text... */
static const char *
field_type(const char *field)
{
	size_t	i;

	for (i = 0; field != NULL && i < nitems(jobfields); i++)
		if (strcmp(jobfields[i].field, field) == 0)
			return (jobfields[i].type);
	return ("text");
}

/*
 * One value of the job with every string expanded, field the job's
 * field it is (NULL for the job itself, "" within a list or a map): a
 * value made of ${...}
 * becomes what the field is, a number field's digits a number and a
 * bool field's true or false one; a text field's stays text, whatever
 * it looks like (a jail named 101, a ticket 4711, 007).
 */
static ucl_object_t *
expand_val(const ucl_object_t *o, const char *field,
    const ucl_object_t *params, const struct hostref *h,
    const ucl_object_t *answers, const ucl_object_t *event)
{
	ucl_object_t		*c, *x;
	const ucl_object_t	*v;
	ucl_object_iter_t	 it;
	const char		*type;
	char			*s;
	bool			 made;

	switch (ucl_object_type(o)) {
	case UCL_STRING:
		s = expand(ucl_object_tostring(o), params, h, answers, event);
		made = strstr(ucl_object_tostring(o), "${") != NULL;
		type = field_type(field);
		if (made && strcmp(type, "number") == 0 && s[0] != '\0' &&
		    strlen(s) <= 18 && s[strspn(s, "0123456789")] == '\0')
			c = ucl_object_fromint(strtoll(s, NULL, 10));
		else if (made && strcmp(type, "bool") == 0 && (strcmp(s,
		    "true") == 0 || strcmp(s, "false") == 0))
			c = ucl_object_frombool(strcmp(s, "true") == 0);
		else
			c = ucl_object_fromstring(s);
		free(s);
		return (c);
	case UCL_OBJECT:
		c = ucl_object_typed_new(UCL_OBJECT);
		it = NULL;
		while ((v = ucl_object_iterate(o, &it, true)) != NULL) {
			/* A job's own fields are typed; within a map, text. */
			x = expand_val(v, field == NULL ? ucl_object_key(v) :
			    "", params, h, answers, event);
			ucl_object_insert_key(c, x, ucl_object_key(v), 0, true);
		}
		return (c);
	case UCL_ARRAY:
		c = ucl_object_typed_new(UCL_ARRAY);
		it = NULL;
		while ((v = ucl_object_iterate(o, &it, true)) != NULL)
			ucl_array_append(c, expand_val(v, "", params, h,
			    answers, event));
		return (c);
	default:
		return (ucl_object_copy(o));
	}
}

/* The job with every string expanded: a new object. */
static ucl_object_t *
expand_obj(const ucl_object_t *o, const ucl_object_t *params,
    const struct hostref *h, const ucl_object_t *answers,
    const ucl_object_t *event)
{

	return (expand_val(o, NULL, params, h, answers, event));
}

/* A condition's test of what is at its path. */
static bool
test(const ucl_object_t *v, const char *op, const char *want)
{
	const char	*have;
	double		 a, b;

	if (strcmp(op, "exists") == 0)
		return (v != NULL && ucl_object_type(v) != UCL_NULL);
	if (strcmp(op, "missing") == 0)
		return (v == NULL || ucl_object_type(v) == UCL_NULL);
	if (v == NULL)
		return (strcmp(op, "ne") == 0);
	have = ucl_object_tostring_forced(v);
	if (want == NULL)
		want = "";
	if (strcmp(op, "eq") == 0)
		return (strcmp(have, want) == 0);
	if (strcmp(op, "ne") == 0)
		return (strcmp(have, want) != 0);
	if (strcmp(op, "contains") == 0)
		return (strstr(have, want) != NULL);
	a = strtod(have, NULL);
	b = strtod(want, NULL);
	if (strcmp(op, "gt") == 0)
		return (a > b);
	if (strcmp(op, "lt") == 0)
		return (a < b);
	return (false);
}

/* ---- The workflows -------------------------------------------------- */

static bool
id_word(const char *s, size_t max)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || strlen(s) > max)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '_' && s[i] != '-')
			return (false);
	return (true);
}

static const char *const reads[] = { "hello", "jails", "services", "stats",
    "events", "history", "packages" };
static const char *const ops[] = { "eq", "ne", "contains", "gt", "lt",
    "exists", "missing" };
/* What a step does to Arcana itself (run_arcana). */
static const char *const arcana_steps[] = { "check", "build", "agents",
    "console", "install-agents" };

static bool
in_list(const char *s, const char *const *v, size_t n)
{
	size_t	i;

	for (i = 0; s != NULL && i < n; i++)
		if (strcmp(s, v[i]) == 0)
			return (true);
	return (false);
}

/*
 * A workflow as it was sent, checked and made the one kept: NULL and
 * why when it is not one.
 */
static ucl_object_t *
wf_check(const ucl_object_t *in, const char **whyp)
{
	static char		 why[200];
	ucl_object_t		*w, *steps, *s;
	const ucl_object_t	*v, *st, *job, *when, *e;
	ucl_object_iter_t	 it, sit;
	const char		*id, *of;
	char			 ids[WF_STEPS_MAX][17], newid[9];
	uint32_t		 r;
	int			 n, i, k;
	bool			 hurts, any_hurts, alone;

#define	REFUSE(...) do {						\
	snprintf(why, sizeof(why), __VA_ARGS__);			\
	*whyp = why;							\
	ucl_object_unref(w);						\
	return (NULL);							\
} while (0)

	w = ucl_object_typed_new(UCL_OBJECT);
	if (ucl_object_type(in) != UCL_OBJECT)
		REFUSE("a workflow is an object");
	if ((id = ucl_str(in, "id")) != NULL && id[0] != '\0') {
		if (strlen(id) != 8 || id[strspn(id, "0123456789abcdef")] !=
		    '\0')
			REFUSE("an id is eight hex digits");
		put(w, "id", ucl_object_fromstring(id));
	} else {
		arc4random_buf(&r, sizeof(r));
		snprintf(newid, sizeof(newid), "%08x", r);
		put(w, "id", ucl_object_fromstring(newid));
	}
	if (ucl_str(in, "name") == NULL || ucl_str(in, "name")[0] == '\0' ||
	    strlen(ucl_str(in, "name")) > 64)
		REFUSE("a workflow has a name, of 64 characters at most");
	put(w, "name", ucl_object_fromstring(ucl_str(in, "name")));
	/* The hosts it runs on by itself, and by hand unless told others. */
	put(w, "hosts", ucl_object_typed_new(UCL_ARRAY));
	it = NULL;
	n = 0;
	while ((v = ucl_object_iterate(ucl_object_lookup(in, "hosts"), &it,
	    true)) != NULL) {
		struct hostref	h;

		if (ucl_object_type(v) != UCL_STRING || !ref_get(
		    ucl_object_tostring(v), &h) || ++n > RUN_HOSTS_MAX)
			REFUSE("a host is a server's id, %d at most",
			    RUN_HOSTS_MAX);
		ucl_array_append((ucl_object_t *)(uintptr_t)ucl_object_lookup(w,
		    "hosts"), ucl_object_fromstring(ucl_object_tostring(v)));
	}
	put(w, "serial", ucl_object_frombool(ucl_flag(in, "serial")));
	put(w, "params", ucl_object_typed_new(UCL_ARRAY));
	it = NULL;
	n = 0;
	while ((v = ucl_object_iterate(ucl_object_lookup(in, "params"), &it,
	    true)) != NULL) {
		if (!id_word(ucl_str(v, "name"), 32) || ++n > WF_PARAMS_MAX ||
		    (ucl_str(v, "default") != NULL && strlen(ucl_str(v,
		    "default")) > 256))
			REFUSE("a parameter is named with letters, digits, - "
			    "and _; %d at most", WF_PARAMS_MAX);
		s = ucl_object_typed_new(UCL_OBJECT);
		put(s, "name", ucl_object_fromstring(ucl_str(v, "name")));
		put(s, "default", ucl_object_fromstring(ucl_str(v, "default") !=
		    NULL ? ucl_str(v, "default") : ""));
		ucl_array_append((ucl_object_t *)(uintptr_t)ucl_object_lookup(w,
		    "params"), s);
	}
	steps = ucl_object_typed_new(UCL_ARRAY);
	put(w, "steps", steps);
	any_hurts = false;
	n = 0;
	it = NULL;
	while ((st = ucl_object_iterate(ucl_object_lookup(in, "steps"), &it,
	    true)) != NULL) {
		if (n == WF_STEPS_MAX)
			REFUSE("%d steps at most", WF_STEPS_MAX);
		if (!id_word(ucl_str(st, "id"), 16))
			REFUSE("a step has an id: letters, digits, - and _");
		for (k = 0; k < n; k++)
			if (strcmp(ids[k], ucl_str(st, "id")) == 0)
				REFUSE("two steps are %s", ids[k]);
		snprintf(ids[n], sizeof(ids[n]), "%s", ucl_str(st, "id"));
		s = ucl_object_typed_new(UCL_OBJECT);
		put(s, "id", ucl_object_fromstring(ids[n]));
		put(s, "name", ucl_object_fromstring(ucl_str(st, "name") != NULL ?
		    ucl_str(st, "name") : ids[n]));
		job = ucl_object_lookup(st, "job");
		of = ucl_str(st, "read");
		if ((job != NULL) + (of != NULL) + (ucl_object_lookup(st,
		    "arcana") != NULL) + (ucl_object_lookup(st, "notify") !=
		    NULL) + (ucl_object_lookup(st, "approval") != NULL) != 1) {
			ucl_object_unref(s);
			REFUSE("step %s is a job, a read, a notify, an approval "
			    "or Arcana's own", ids[n]);
		}
		if (ucl_object_lookup(st, "approval") != NULL) {
			const ucl_object_t	*ap = ucl_object_lookup(st,
			    "approval");
			const char		*via = ucl_str(ap, "via");
			const char		*text = ucl_str(ap, "text");
			int64_t			 timeout = ucl_object_toint(
			    ucl_object_lookup(ap, "timeout"));

			if (ucl_object_type(ap) != UCL_OBJECT || text == NULL ||
			    text[0] == '\0' || strlen(text) > 2000 || (via != NULL
			    && via[0] != '\0' && strcmp(via, "mail") != 0 &&
			    strcmp(via, "telegram") != 0 && strcmp(via, "all") != 0)
			    || timeout < 0 || timeout > 7 * 86400) {
				ucl_object_unref(s);
				REFUSE("step %s: an approval says its text, 2000 "
				    "characters at most, how it is told (mail, "
				    "telegram, all, or not) and for how long it "
				    "waits, 0 or seconds to a week", ids[n]);
			}
			put(s, "approval", ucl_object_copy(ap));
		} else if (ucl_object_lookup(st, "notify") != NULL) {
			const ucl_object_t	*nt = ucl_object_lookup(st,
			    "notify");
			const char		*via = ucl_str(nt, "via");
			const char		*text = ucl_str(nt, "text");

			if (via == NULL || (strcmp(via, "mail") != 0 &&
			    strcmp(via, "telegram") != 0 && strcmp(via, "all") !=
			    0) || text == NULL || text[0] == '\0' ||
			    strlen(text) > 2000) {
				ucl_object_unref(s);
				REFUSE("step %s: a notify says via (mail, telegram "
				    "or all) and its text, 2000 characters at "
				    "most", ids[n]);
			}
			put(s, "notify", ucl_object_copy(nt));
		} else if (ucl_object_lookup(st, "arcana") != NULL) {
			if (!in_list(ucl_str(st, "arcana"), arcana_steps,
			    nitems(arcana_steps))) {
				ucl_object_unref(s);
				REFUSE("step %s: Arcana's own steps are check, "
				    "build, agents and console", ids[n]);
			}
			put(s, "arcana", ucl_object_fromstring(ucl_str(st,
			    "arcana")));
		} else if (job != NULL) {
			hurts = false;
			if ((*whyp = job_check(job, &hurts)) != NULL) {
				ucl_object_unref(s);
				snprintf(why, sizeof(why), "step %s: %s", ids[n],
				    *whyp);
				*whyp = why;
				ucl_object_unref(w);
				return (NULL);
			}
			any_hurts = any_hurts || hurts;
			put(s, "job", ucl_object_copy(job));
			put(s, "destroys", ucl_object_frombool(hurts));
		} else {
			if (!in_list(of, reads, nitems(reads))) {
				ucl_object_unref(s);
				REFUSE("step %s reads hello, jails, services, "
				    "stats, events, history or packages", ids[n]);
			}
			put(s, "read", ucl_object_fromstring(of));
		}
		if ((when = ucl_object_lookup(st, "when")) != NULL) {
			ucl_object_t	*c;
			const char	*wr, *ws;

			wr = ucl_str(when, "read");
			ws = ucl_str(when, "step");
			if (!in_list(ucl_str(when, "op"), ops, nitems(ops)) ||
			    (wr == NULL) == (ws == NULL) || (wr != NULL &&
			    !in_list(wr, reads, nitems(reads))) ||
			    (ucl_str(when, "path") != NULL && strlen(ucl_str(
			    when, "path")) > 256)) {
				ucl_object_unref(s);
				REFUSE("step %s: a condition reads, or looks at "
				    "an earlier step, and tests what is at its "
				    "path: eq, ne, contains, gt, lt, exists or "
				    "missing", ids[n]);
			}
			for (k = 0; ws != NULL && k < n; k++)
				if (strcmp(ids[k], ws) == 0)
					break;
			if (ws != NULL && k == n) {
				ucl_object_unref(s);
				REFUSE("step %s: its condition looks at a step "
				    "before it", ids[n]);
			}
			c = ucl_object_copy(when);
			put(s, "when", c);
		}
		of = ucl_str(st, "on_fail") != NULL ? ucl_str(st, "on_fail") :
		    "stop";
		put(s, "on_fail", ucl_object_fromstring(of));
		ucl_array_append(steps, s);
		n++;
	}
	if (n == 0)
		REFUSE("a workflow has a step at least");
	/* Where a failure goes on: a step after it. */
	sit = NULL;
	i = 0;
	while ((st = ucl_object_iterate(steps, &sit, true)) != NULL) {
		of = ucl_str(st, "on_fail");
		if (strcmp(of, "stop") != 0 && strcmp(of, "continue") != 0) {
			for (k = i + 1; k < n; k++)
				if (strcmp(ids[k], of) == 0)
					break;
			if (k >= n)
				REFUSE("step %s: on a failure, stop, continue, or "
				    "a step after it", ids[i]);
		}
		i++;
	}
	/* By itself: at an interval, on events. */
	if ((v = ucl_object_lookup(in, "every")) != NULL &&
	    ucl_object_toint(v) != 0 && (ucl_object_toint(v) < 60 ||
	    ucl_object_toint(v) > 7 * 86400))
		REFUSE("every is 0, or 60 seconds to a week");
	put(w, "every", ucl_object_fromint(v != NULL ? ucl_object_toint(v) :
	    0));
	put(w, "on", ucl_object_typed_new(UCL_ARRAY));
	it = NULL;
	k = 0;
	while ((e = ucl_object_iterate(ucl_object_lookup(in, "on"), &it,
	    true)) != NULL) {
		if (!id_word(ucl_str(e, "event"), 32) || ++k > WF_ON_MAX ||
		    (ucl_object_lookup(e, "match") != NULL && ucl_object_type(
		    ucl_object_lookup(e, "match")) != UCL_OBJECT))
			REFUSE("an event is named, with what it must match; %d "
			    "at most", WF_ON_MAX);
		ucl_array_append((ucl_object_t *)(uintptr_t)ucl_object_lookup(w,
		    "on"), ucl_object_copy(e));
	}
	alone = ucl_object_toint(ucl_object_lookup(w, "every")) > 0 || k > 0;
	put(w, "destructive", ucl_object_frombool(ucl_flag(in, "destructive")));
	if (alone && any_hurts && !ucl_flag(in, "destructive"))
		REFUSE("it runs by itself and a step destroys: say so, "
		    "destructive");
	if (alone && ucl_array_size(ucl_object_lookup(w, "hosts")) == 0)
		REFUSE("what runs by itself names its hosts");
	put(w, "changed", ucl_object_fromint(time(NULL)));
#undef REFUSE
	return (w);
}

/* The file is present, absent, or inaccessible. */
static int
doc_stat(const char *name, struct stat *sb)
{
	char	path[MAXPATHLEN];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, name);
	if (stat(path, sb) == 0)
		return (1);
	if (errno == ENOENT && lstat(path, sb) == -1 && errno == ENOENT)
		return (0);
	return (-1);
}

static ucl_object_t *
doc_read(const char *name, const char *key, int present, const struct stat *sb)
{
	ucl_object_t		*top;
	const ucl_object_t	*list;

	if (present == -1 || (present == 1 && !S_ISREG(sb->st_mode)))
		return (NULL);
	top = present == 1 ? store_load(name) :
	    ucl_object_typed_new(UCL_OBJECT);
	if (top == NULL)
		return (NULL);
	list = ucl_object_lookup(top, key);
	if (ucl_object_type(top) != UCL_OBJECT ||
	    (list != NULL && ucl_object_type(list) != UCL_ARRAY)) {
		ucl_object_unref(top);
		return (NULL);
	}
	if (list == NULL)
		put(top, key, ucl_object_typed_new(UCL_ARRAY));
	return (top);
}

/* Definitions are replaced atomically. Readers do not take a write lock. */
static ucl_object_t *
wf_load(void)
{
	struct stat	sb;
	int		present;

	present = doc_stat(WF_FILE, &sb);
	return (doc_read(WF_FILE, "workflows", present, &sb));
}

static ucl_object_t *
runs_load(void)
{
	struct stat	sb;
	int		present;

	present = doc_stat(RUNS_FILE, &sb);
	return (doc_read(RUNS_FILE, "runs", present, &sb));
}

static bool
wf_same_file(const struct workflow_view *a, const struct workflow_view *b)
{

	return (a->present == b->present && a->sb.st_dev == b->sb.st_dev &&
	    a->sb.st_ino == b->sb.st_ino && a->sb.st_size == b->sb.st_size &&
	    a->sb.st_mtim.tv_sec == b->sb.st_mtim.tv_sec &&
	    a->sb.st_mtim.tv_nsec == b->sb.st_mtim.tv_nsec);
}

/* The loop chooses one observation at a time, including after a save. */
static int
wf_observe_run(struct task *task)
{
	struct workflow_observation *o = (struct workflow_observation *)task;
	struct workflow_view *v = &o->view;

	atomic_store(&o->started, true);
	v->present = doc_stat(WF_FILE, &v->sb);
	if (v->present != 1)
		memset(&v->sb, 0, sizeof(v->sb));
	if (!o->previous.checked || !wf_same_file(v, &o->previous)) {
		v->doc = doc_read(WF_FILE, "workflows", v->present, &v->sb);
		v->checked = true;
	}
	return (WEB_OK);
}

static void
wf_observe_start(void)
{
	struct workflow_observation *o;

	if (wf_active != NULL)
		return;
	if ((o = wf_pending_save) != NULL)
		wf_pending_save = NULL;
	else {
		if (TAILQ_EMPTY(&wf_waiters))
			return;
		o = xcalloc(1, sizeof(*o));
		task_create(&o->task, wf_observe_run);
		task_bind_callback(&o->task, wf_observe_done);
	}
	atomic_init(&o->started, false);
	o->batch = ++wf_batch;
	o->previous.sb = wf_view.sb;
	o->previous.present = wf_view.present;
	o->previous.checked = wf_view.checked;
	wf_active = o;
	task_run(&o->task);
}

static void
wf_observe_done(struct task *task)
{
	struct workflow_observation *o = (struct workflow_observation *)task;
	struct workflow_read *r;
	uint64_t batch;

	/* The next probe starts only after publication of the previous one. */
	if (o->view.checked) {
		if (wf_view.checked)
			cyang_changed("workflows");
		ucl_object_unref(wf_view.doc);
		wf_view = o->view;
	}
	wf_active = NULL;
	batch = o->batch;
	task_destroy(task);
	free(o);
	while ((r = TAILQ_FIRST(&wf_waiters)) != NULL && r->batch <= batch) {
		TAILQ_REMOVE(&wf_waiters, r, link);
		r->ready = true;
		http_request_wakeup(r->req);
	}
	wf_observe_start();
}

bool
workflows_saved(struct http_request *req, struct workflow_observation **slot)
{
	struct workflow_observation *o = *slot;

	if (o != NULL && task_finished(&o->task)) {
		*slot = NULL;
		wf_observe_done(&o->task);
		return (true);
	}
	http_request_sleep(req);
	if (o == NULL) {
		o = xcalloc(1, sizeof(*o));
		*slot = o;
		task_create(&o->task, wf_observe_run);
		/* Keep even a departed writer and its queue head until publication. */
		task_bind_request(&o->task, req);
		wf_pending_save = o;
		wf_observe_start();
	}
	return (false);
}

bool
workflows_read(struct http_request *req)
{
	struct workflow_read *r = req->workflow_read;

	if (r != NULL && r->ready)
		return (true);
	http_request_sleep(req);
	if (r == NULL) {
		r = xcalloc(1, sizeof(*r));
		req->workflow_read = r;
		r->req = req;
		/* A reader joining after observation started needs the next probe. */
		r->batch = wf_active != NULL && !atomic_load(&wf_active->started) ?
		    wf_active->batch : wf_batch + 1;
		TAILQ_INSERT_TAIL(&wf_waiters, r, link);
		wf_observe_start();
	}
	return (false);
}

void
workflows_read_free(struct http_request *req)
{
	struct workflow_read *r = req->workflow_read;

	if (r != NULL) {
		if (!r->ready)
			TAILQ_REMOVE(&wf_waiters, r, link);
		req->workflow_read = NULL;
		free(r);
	}
}

/* The workflow of that id, a copy; NULL when none. */
static ucl_object_t *
wf_find(const char *id)
{
	ucl_object_t		*top, *w;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;

	top = wf_load();
	w = NULL;
	it = NULL;
	while ((e = ucl_object_iterate(ucl_object_lookup(top, "workflows"),
	    &it, true)) != NULL)
		if (ucl_str(e, "id") != NULL && strcmp(ucl_str(e, "id"), id) ==
		    0)
			w = ucl_object_copy(e);
	ucl_object_unref(top);
	return (w);
}

/*
 * Whom a workflow acts for when it runs by itself: who last saved it
 * (author with author_id, or author_token for an API token); one saved
 * before it kept who, the built-in owner; one saved before ids, the
 * user of the name when the console first read it (workflows_init()).
 * A user of the name with another id is not the author, who is gone:
 * the run then has no role anywhere (users.c), and says so.  A name or
 * an id that does not fit is no one.
 */
static void
wf_author(const ucl_object_t *w, struct principal *p)
{

	memset(p, 0, sizeof(*p));
	if (ucl_str(w, "author_token") != NULL) {
		if (name_copy(p->name, sizeof(p->name), ucl_str(w,
		    "author_token")))
			p->kind = P_WTOKEN;
	} else if (name_copy(p->name, sizeof(p->name), ucl_str(w, "author") !=
	    NULL ? ucl_str(w, "author") : ADMIN_USER) && name_copy(p->uid,
	    sizeof(p->uid), ucl_str(w, "author_id") != NULL ? ucl_str(w,
	    "author_id") : "")) {
		p->kind = P_USER;
		/* Never checked is never to be: "-" no user's id. */
		if (p->uid[0] == '\0' && ucl_str(w, "author") != NULL)
			snprintf(p->uid, sizeof(p->uid), "-");
	}
	if (p->kind == P_NONE)
		memset(p, 0, sizeof(*p));
}

/* w's author made p. */
static void
wf_author_set(ucl_object_t *w, const struct principal *p)
{

	(void)ucl_object_delete_key(w, "author");
	(void)ucl_object_delete_key(w, "author_id");
	(void)ucl_object_delete_key(w, "author_token");
	if (p->kind == P_RTOKEN || p->kind == P_WTOKEN)
		put(w, "author_token", ucl_object_fromstring(p->name));
	else if (p->kind == P_USER) {
		put(w, "author", ucl_object_fromstring(p->name));
		put(w, "author_id", ucl_object_fromstring(p->uid[0] != '\0' ?
		    p->uid : user_id(p->name)));
	}
}

/* Does w hold a step of Arcana's own (run_arcana()), or one that
 * updates every host's agent? */
static bool
wf_arcana(const ucl_object_t *w, bool every)
{
	const ucl_object_t	*st;
	ucl_object_iter_t	 it = NULL;

	while ((st = ucl_object_iterate(ucl_object_lookup(w, "steps"), &it,
	    true)) != NULL)
		if (ucl_str(st, "arcana") != NULL && (!every || strcmp(ucl_str(
		    st, "arcana"), "agents") == 0 ||
		    strcmp(ucl_str(st, "arcana"), "install-agents") == 0))
			return (true);
	return (false);
}

/* What a run of w needs on each host: an admin's with a step of
 * Arcana's own, else an operator's. */
static enum role
wf_need(const ucl_object_t *w)
{

	return (wf_arcana(w, false) ? ROLE_ADMIN : ROLE_OPERATOR);
}

/*
 * On the worker: may p run w on hosts (NULL or none: its own), each the
 * role a run needs, and, for a step that updates every agent, as an
 * admin of every host?  0, or the HTTP status and why.  At a save, at
 * a run's start, at an approval.
 */
static int
wf_may(const struct principal *p, const ucl_object_t *w,
    const ucl_object_t *hosts, char *why, size_t len)
{
	const struct server	*s;
	const ucl_object_t	*h;
	ucl_object_iter_t	 it;
	enum role		 need, r;
	char			 who[96];
	int			 i;

	if (hosts == NULL || ucl_array_size(hosts) == 0)
		hosts = ucl_object_lookup(w, "hosts");
	need = wf_need(w);
	it = NULL;
	while ((h = ucl_object_iterate(hosts, &it, true)) != NULL) {
		if (ucl_object_type(h) != UCL_STRING)
			continue;
		r = principal_host(p, ucl_object_tostring(h));
		if (r == ROLE_NONE) {
			snprintf(why, len, "no such server: %s",
			    ucl_object_tostring(h));
			return (404);
		}
		if (r < need) {
			snprintf(why, len, "%s is a %s of host %s: a run needs "
			    "an %s of each of its hosts", principal_who(p, who,
			    sizeof(who)), role_name(r), ucl_object_tostring(h),
			    role_name(need));
			return (403);
		}
	}
	if (!wf_arcana(w, true))
		return (0);
	for (i = 0; (s = server_at(i)) != NULL; i++)
		if (principal_host(p, s->id) < ROLE_ADMIN) {
			snprintf(why, len, "a step updates every host's agent: "
			    "%s is no admin of every host", principal_who(p,
			    who, sizeof(who)));
			return (403);
		}
	return (0);
}

/*
 * May p read w: each of its hosts; one that names none, its author,
 * or one of no tenant.
 */
static bool
wf_readable(const struct principal *p, const ucl_object_t *w)
{
	const ucl_object_t	*h;
	struct principal	 a;
	ucl_object_iter_t	 it = NULL;

	if (ucl_array_size(ucl_object_lookup(w, "hosts")) == 0) {
		wf_author(w, &a);
		return (p->kind != P_USER || user_tenant(p->name)[0] == '\0' ||
		    (a.kind == P_USER && strcmp(a.name, p->name) == 0));
	}
	while ((h = ucl_object_iterate(ucl_object_lookup(w, "hosts"), &it,
	    true)) != NULL)
		if (ucl_object_type(h) != UCL_STRING || principal_host(p,
		    ucl_object_tostring(h)) == ROLE_NONE)
			return (false);
	return (true);
}

/* May p read run r, as runs.json has it (each of its hosts); with
 * need more than a viewer's, act on it (stop it, approve a step). */
static bool
run_readable(const struct principal *p, const ucl_object_t *r,
    enum role need, bool tenant_user)
{
	const ucl_object_t	*h;
	ucl_object_iter_t	 it = NULL;

	if (ucl_array_size(ucl_object_lookup(r, "hosts")) == 0)
		return (!tenant_user);
	while ((h = ucl_object_iterate(ucl_object_lookup(r, "hosts"), &it,
	    true)) != NULL)
		if (ucl_str(h, "id") == NULL || !principal_may_now(p, ucl_str(h,
		    "id"), need))
			return (false);
	return (true);
}

static const ucl_object_t *wf_entry(const ucl_object_t *, const char *);

/* ---- The runs -------------------------------------------------------- */

struct hoststep {
	char		 state[12];	/* pending, skipped, running, done,
					   failed, cancelled, not run */
	uint64_t	 job;
	char		 title[160];
	char		 error[300];
	char		*trace;		/* the job's, JSON */
	double		 started, ended;	/* s, to the millisecond */
};

struct hostrun {
	struct run	*run;
	struct hostref	 h;
	char		 state[12];
	struct hoststep	 steps[WF_STEPS_MAX];
	ucl_object_t	*answers;	/* step id: what it answered */
	pthread_t	 thread;
	bool		 started;
};

struct run {
	pthread_mutex_t	 lock;
	uint32_t	 id;
	ucl_object_t	*wf;
	ucl_object_t	*params;
	ucl_object_t	*event;		/* of what began it, or NULL */
	char		 trigger[64];
	char		 started_by[USER_NAME_LEN];	/* the console user, or "" */
	struct principal who;		/* whom it acts for: its starter, or
					 * its workflow's author */
	char		 state[12];
	time_t		 started, ended;
	double		 began;		/* started, to the millisecond */
	int		 nhosts;
	struct hostrun	 hosts[RUN_HOSTS_MAX];
	int		 nsteps;
	int		 slot;
	uint64_t	 generation;
	bool		 saved;
	bool		 cancel;
	ucl_object_t	*approved;	/* steps approved: {step, by, at} */
	time_t		 looked;	/* runs.json, for a stop or an approval */
};

/* Was step id approved?  By whom, when asked.  r's lock held. */
static bool
approved_by(const struct run *r, const char *id, char *by, size_t len)
{
	const ucl_object_t	*v;
	ucl_object_iter_t	 it;

	it = NULL;
	while (r->approved != NULL && (v = ucl_object_iterate(r->approved,
	    &it, true)) != NULL)
		if (ucl_str(v, "step") != NULL && strcmp(ucl_str(v, "step"),
		    id) == 0) {
			if (by != NULL)
				snprintf(by, len, "%s", ucl_str(v, "by") != NULL ?
				    ucl_str(v, "by") : "?");
			return (true);
		}
	return (false);
}

/* The run as runs.json keeps it, with the traces or without. */
static ucl_object_t *
run_object(struct run *r, bool traces)
{
	ucl_object_t		*o, *hs, *h, *ss, *s, *t;
	const ucl_object_t	*st;
	ucl_object_iter_t	 it;
	struct ucl_parser	*p;
	int			 i, k;

	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "id", ucl_object_fromint(r->id));
	put(o, "workflow", ucl_object_fromstring(ucl_str(r->wf, "id")));
	put(o, "name", ucl_object_fromstring(ucl_str(r->wf, "name")));
	put(o, "trigger", ucl_object_fromstring(r->trigger));
	if (r->started_by[0] != '\0')
		put(o, "started_by", ucl_object_fromstring(r->started_by));
	if (r->who.kind == P_RTOKEN || r->who.kind == P_WTOKEN)
		put(o, "started_by_token", ucl_object_fromstring(r->who.name));
	put(o, "state", ucl_object_fromstring(r->state));
	/* To the millisecond, as its steps' are, when it is known. */
	put(o, "started", r->began > 0 ? ucl_object_fromdouble(floor(r->began *
	    1000) / 1000) : ucl_object_fromint(r->started));
	if (r->ended != 0)
		put(o, "ended", ucl_object_fromint(r->ended));
	put(o, "params", ucl_object_copy(r->params));
	if (r->event != NULL)
		put(o, "event", ucl_object_copy(r->event));
	if (r->cancel)
		put(o, "cancel", ucl_object_frombool(true));
	if (r->approved != NULL && ucl_array_size(r->approved) > 0)
		put(o, "approved", ucl_object_copy(r->approved));
	hs = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < r->nhosts; i++) {
		h = ucl_object_typed_new(UCL_OBJECT);
		put(h, "id", ucl_object_fromstring(r->hosts[i].h.id));
		put(h, "name", ucl_object_fromstring(r->hosts[i].h.name));
		put(h, "state", ucl_object_fromstring(r->hosts[i].state));
		ss = ucl_object_typed_new(UCL_ARRAY);
		it = NULL;
		k = 0;
		while ((st = ucl_object_iterate(ucl_object_lookup(r->wf,
		    "steps"), &it, true)) != NULL && k < r->nsteps) {
			struct hoststep	*x = &r->hosts[i].steps[k++];

			s = ucl_object_typed_new(UCL_OBJECT);
			put(s, "id", ucl_object_fromstring(ucl_str(st, "id")));
			put(s, "state", ucl_object_fromstring(x->state));
			if (x->job != 0)
				put(s, "job", ucl_object_fromint((int64_t)x->job));
			if (x->title[0] != '\0')
				put(s, "title", ucl_object_fromstring(x->title));
			if (x->error[0] != '\0')
				put(s, "error", ucl_object_fromstring(x->error));
			/* Seconds, to the millisecond: a step of a fraction
			 * of one is drawn as long as it was. */
			if (x->started != 0)
				put(s, "started", ucl_object_fromdouble(
				    floor(x->started * 1000) / 1000));
			if (x->ended != 0)
				put(s, "ended", ucl_object_fromdouble(
				    floor(x->ended * 1000) / 1000));
			if (traces && x->trace != NULL) {
				p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
				if (ucl_parser_add_string(p, x->trace, 0) &&
				    (t = ucl_parser_get_object(p)) != NULL)
					put(s, "trace", t);
				ucl_parser_free(p);
			}
			ucl_array_append(ss, s);
		}
		put(h, "steps", ss);
		ucl_array_append(hs, h);
	}
	put(o, "hosts", hs);
	return (o);
}

/*
 * What the list's entry e of r says that any worker may have put
 * there: a stop, and the steps approved.  True when something new was
 * taken.  r's lock held.
 */
static bool
run_take(struct run *r, const ucl_object_t *e)
{
	const ucl_object_t	*a, *v;
	ucl_object_iter_t	 it;
	bool			 took;

	took = false;
	if (!r->cancel && ucl_object_toboolean(ucl_object_lookup(e,
	    "cancel"))) {
		r->cancel = true;
		took = true;
	}
	if ((a = ucl_object_lookup(e, "approved")) == NULL)
		return (took);
	if (r->approved == NULL)
		r->approved = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(a, &it, true)) != NULL)
		if (ucl_str(v, "step") != NULL && !approved_by(r, ucl_str(v,
		    "step"), NULL, 0)) {
			ucl_array_append(r->approved, ucl_object_copy(v));
			took = true;
		}
	return (took);
}

/* The file a run's traces are in: runs/<id>.json. */
static const char *
run_file(uint32_t id, char *buf, size_t len)
{

	snprintf(buf, len, "%s/%u.json", RUNS_DIR, id);
	return (buf);
}

static ucl_object_t *
run_entry(ucl_object_t *top, uint32_t id)
{
	ucl_object_iter_t	 it = NULL;
	ucl_object_t		*e;

	while ((e = (ucl_object_t *)(uintptr_t)ucl_object_iterate(
	    ucl_object_lookup(top, "runs"), &it, true)) != NULL)
		if (ucl_object_toint(ucl_object_lookup(e, "id")) == id)
			return (e);
	return (NULL);
}

static bool
run_active(const ucl_object_t *e)
{
	const char	*state;

	return ((state = ucl_str(e, "state")) != NULL &&
	    strcmp(state, "running") == 0);
}

/* Keep every active run. Only the oldest finished records can expire. */
static void
run_prune(ucl_object_t *top, ucl_object_t *removed)
{
	const ucl_object_t	*list, *e;
	ucl_object_t		*keep;
	ucl_object_iter_t	 it = NULL;
	size_t			 n;

	list = ucl_object_lookup(top, "runs");
	if ((n = ucl_array_size(list)) <= RUNS_KEEP)
		return;
	keep = ucl_object_typed_new(UCL_ARRAY);
	while ((e = ucl_object_iterate(list, &it, true)) != NULL) {
		if (n > RUNS_KEEP && !run_active(e)) {
			ucl_array_append(removed, ucl_object_fromint(
			    ucl_object_toint(ucl_object_lookup(e, "id"))));
			n--;
		} else
			ucl_array_append(keep, ucl_object_copy(e));
	}
	put(top, "runs", keep);
}

/* Only call after the index no longer references these traces. */
static void
run_remove_traces(const struct store_lock *lock, const ucl_object_t *ids)
{
	const ucl_object_t	*id;
	ucl_object_iter_t	 it = NULL;
	char			 file[64];

	while ((id = ucl_object_iterate(ids, &it, true)) != NULL)
		if (store_lock_remove(lock, run_file((uint32_t)
		    ucl_object_toint(id), file, sizeof(file))) != 0)
			thread_log(LOG_WARNING, "could not remove %s", file);
}

static int
run_begin_allowed(const struct run *r, struct store_lock *lock)
{
	ucl_object_t	*w;
	bool		 same;

	if (r->generation == 0)
		return (0);
	if (principal_console_writer(&r->who, lock) < CROLE_OPERATOR)
		return (403);
	w = wf_find(ucl_str(r->wf, "id"));
	same = w != NULL && ucl_object_compare(w, r->wf) == 0;
	ucl_object_unref(w);
	return (same && r->generation == acl_generation() ? 0 : 409);
}

/* Save both views after taking any queued approval or stop. r's lock held. */
static int
run_save(struct run *r)
{
	struct store_lock	 lock;
	ucl_object_t		*top, *keep, *full, *removed;
	const ucl_object_t	*list, *e;
	ucl_object_iter_t	 it;
	char			 file[64];
	int			 status = 500;

	if (!store_lock_take(&lock, RUNS_LOCK))
		return (503);
	removed = NULL;
	top = runs_load();
	if (top == NULL)
		goto out;
	if (r->saved) {
		if ((e = run_entry(top, r->id)) == NULL || !run_active(e))
			goto out;
		(void)run_take(r, e);
	} else {
		if ((status = run_begin_allowed(r, &lock)) != 0)
			goto out;
		do {
			r->id = arc4random() & 0x7fffffffU;
		} while (r->id == 0 || run_entry(top, r->id) != NULL);
	}
	full = run_object(r, true);
	status = store_lock_save(&lock, run_file(r->id, file, sizeof(file)),
	    full) == 0 ? 0 : 500;
	ucl_object_unref(full);
	if (status != 0)
		goto out;
	keep = ucl_object_typed_new(UCL_ARRAY);
	list = ucl_object_lookup(top, "runs");
	it = NULL;
	while ((e = ucl_object_iterate(list, &it, true)) != NULL)
		ucl_array_append(keep, ucl_object_toint(ucl_object_lookup(e,
		    "id")) == r->id ? run_object(r, false) :
		    ucl_object_copy(e));
	if (!r->saved)
		ucl_array_append(keep, run_object(r, false));
	put(top, "runs", keep);
	removed = ucl_object_typed_new(UCL_ARRAY);
	run_prune(top, removed);
	if (store_lock_save(&lock, RUNS_FILE, top) == 0) {
		r->saved = true;
		cyang_changed("runs");
		run_remove_traces(&lock, removed);
	} else
		status = 500;
out:
	ucl_object_unref(top);
	ucl_object_unref(removed);
	store_lock_give(&lock);
	if (status != 0 && r->saved)
		thread_log(LOG_WARNING, "run %u: could not save progress", r->id);
	return (status);
}

static void
step_set(struct hostrun *hr, int k, const char *state, const char *fmt, ...)
{
	struct hoststep	*x = &hr->steps[k];
	struct timespec	 ts;
	va_list		 ap;

	pthread_mutex_lock(&hr->run->lock);
	snprintf(x->state, sizeof(x->state), "%s", state);
	if (fmt != NULL) {
		va_start(ap, fmt);
		vsnprintf(x->error, sizeof(x->error), fmt, ap);
		va_end(ap);
	}
	clock_gettime(CLOCK_REALTIME, &ts);
	if (strcmp(state, "running") == 0)
		x->started = ts.tv_sec + ts.tv_nsec / 1e9;
	else if (strcmp(state, "pending") != 0)
		x->ended = ts.tv_sec + ts.tv_nsec / 1e9;
	run_save(hr->run);
	pthread_mutex_unlock(&hr->run->lock);
}

/*
 * What runs.json says of the run, where any worker puts a stop or an
 * approval: looked at every two seconds, between what writes it
 * anyway.  r's lock held.
 */
static void
run_look(struct run *r)
{
	ucl_object_t		*top;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;

	if (time(NULL) - r->looked < 2)
		return;
	r->looked = time(NULL);
	top = runs_load();
	it = NULL;
	while (top != NULL && (e = ucl_object_iterate(ucl_object_lookup(top,
	    "runs"), &it, true)) != NULL)
		if ((uint32_t)ucl_object_toint(ucl_object_lookup(e, "id")) ==
		    r->id)
			(void)run_take(r, e);
	if (top != NULL)
		ucl_object_unref(top);
}

/* Was a stop asked? */
static bool
cancelled(struct run *r)
{
	bool	c;

	pthread_mutex_lock(&r->lock);
	if (!r->cancel)
		run_look(r);
	c = r->cancel;
	pthread_mutex_unlock(&r->lock);
	return (c);
}

/* Was step id approved?  By whom, when so. */
static bool
approved(struct run *r, const char *id, char *by, size_t len)
{
	bool	a;

	pthread_mutex_lock(&r->lock);
	if (!(a = approved_by(r, id, by, len))) {
		run_look(r);
		a = approved_by(r, id, by, len);
	}
	pthread_mutex_unlock(&r->lock);
	return (a);
}


static ucl_object_t *
parse(const char *json)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;

	if (json == NULL)
		return (NULL);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	o = ucl_parser_add_string(p, json, 0) ? ucl_parser_get_object(p) :
	    NULL;
	ucl_parser_free(p);
	return (o);
}

/* A job of a step: queued, then followed until it ended. */
static bool
run_job(struct hostrun *hr, int k, const ucl_object_t *step)
{
	struct hoststep		*x = &hr->steps[k];
	ucl_object_t		*job, *ans, *jr;
	const char		*e, *st, *note;
	char			*json;
	int			 status;
	time_t			 until;
	uint64_t		 id;
	bool			 ok;

	job = expand_obj(ucl_object_lookup(step, "job"), hr->run->params,
	    &hr->h, hr->answers, hr->run->event);
	json = workflow_submit(hr->h.uri, hr->h.peer, hr->h.name, job, &status,
	    &e, &note);
	ucl_object_unref(job);
	if (json == NULL) {
		step_set(hr, k, "failed", "%s", e);
		return (false);
	}
	ans = parse(json);
	free(json);
	if (status != 200 || ans == NULL || ucl_object_lookup(ans,
	    "jobs") == NULL || (id = (uint64_t)ucl_object_toint(path_get(ans,
	    "jobs.0.id"))) == 0) {
		step_set(hr, k, "failed", "%s", ans != NULL && ucl_str(ans,
		    "error") != NULL ? ucl_str(ans, "error") : ans != NULL &&
		    ucl_object_lookup(ans, "error") != NULL ?
		    ucl_object_tostring_forced(path_get(ans, "error.message")) :
		    "the host did not take it");
		if (ans != NULL)
			ucl_object_unref(ans);
		return (false);
	}
	pthread_mutex_lock(&hr->run->lock);
	x->job = id;
	snprintf(x->title, sizeof(x->title), "%s", ucl_object_tostring_forced(
	    path_get(ans, "jobs.0.title")));
	run_save(hr->run);
	pthread_mutex_unlock(&hr->run->lock);
	ucl_object_unref(ans);
	until = time(NULL) + JOB_WAIT_S;
	for (;;) {
		usleep(JOB_POLL_US);
		if ((json = hosts_job(hr->h.uri, hr->h.peer, hr->h.name, id,
		    &status)) == NULL || (jr = parse(json)) == NULL) {
			free(json);
			json = NULL;
			if (time(NULL) > until) {
				step_set(hr, k, "failed", "the host did not "
				    "say how the job ended");
				return (false);
			}
			continue;
		}
		st = ucl_object_tostring_forced(path_get(jr, "job.state"));
		if (strcmp(st, "done") == 0 || strcmp(st, "cancelled") == 0) {
			/* Done is how it ended, ok whether it did it. */
			ok = strcmp(st, "done") == 0 && ucl_object_type(
			    path_get(jr, "job.ok")) == UCL_BOOLEAN &&
			    ucl_object_toboolean(path_get(jr, "job.ok"));
			pthread_mutex_lock(&hr->run->lock);
			free(x->trace);
			x->trace = strlen(json) < TRACE_MAX ? strdup(json) :
			    NULL;
			pthread_mutex_unlock(&hr->run->lock);
			/* What it answered, for the steps after. */
			ucl_object_insert_key(hr->answers, ucl_object_ref(jr),
			    ucl_object_tostring(ucl_object_lookup(step, "id")),
			    0, true);
			step_set(hr, k, ok ? "done" : "failed", ok && note ==
			    NULL ? NULL : "%s", ok ? note :
			    ucl_object_tostring_forced(path_get(jr,
			    "job.error")));
			ucl_object_unref(jr);
			free(json);
			return (ok);
		}
		ucl_object_unref(jr);
		free(json);
		json = NULL;
		if (cancelled(hr->run) || time(NULL) > until) {
			step_set(hr, k, "cancelled", cancelled(hr->run) ?
			    "stopped" : "it took more than an hour");
			return (false);
		}
	}
}

/* A read of a step, kept for the steps after. */
static bool
run_read(struct hostrun *hr, int k, const ucl_object_t *step)
{
	ucl_object_t	*ans;
	char		*json;
	int		 status;

	json = hosts_read(hr->h.uri, hr->h.peer, hr->h.name, ucl_str(step,
	    "read"), &status);
	ans = parse(json);
	if (status != 200 || ans == NULL) {
		step_set(hr, k, "failed", "the host did not answer");
		free(json);
		if (ans != NULL)
			ucl_object_unref(ans);
		return (false);
	}
	pthread_mutex_lock(&hr->run->lock);
	free(hr->steps[k].trace);
	hr->steps[k].trace = strlen(json) < TRACE_MAX ? strdup(json) : NULL;
	pthread_mutex_unlock(&hr->run->lock);
	free(json);
	ucl_object_insert_key(hr->answers, ans, ucl_str(step, "id"), 0, true);
	step_set(hr, k, "done", NULL);
	return (true);
}

/*
 * Arcana itself, from the repository agent_source names (web.conf):
 *
 *	check	the commit at its head, asked of the step's host, beside
 *		the one last built, the one the agents were last sent and
 *		the one the console last updated itself to: {"commit",
 *		"built", "agents", "updated", "new_agents", "new_console",
 *		"new"}, each new when the head is not that, and new when
 *		either is
 *	build	arcana-agent built on the step's host, kept to be sent
 *	agents	that agent sent to every host of the console, each
 *		restarted with it
 *	install-agents	the complete Agent installed on each host
 *	console	the console updated where it runs, through the step's
 *		host, which is the one it runs on (a server added by its
 *		local socket); it restarts once the step has ended
 *
 * What was built and updated to is kept in arcana-source.json.
 */
static pthread_mutex_t	source_lock = PTHREAD_MUTEX_INITIALIZER;

static ucl_object_t *
source_state(void)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	char			 path[MAXPATHLEN];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir,
	    WORKFLOW_SOURCE_FILE);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS);
	o = ucl_parser_add_file(p, path) ? ucl_parser_get_object(p) : NULL;
	ucl_parser_free(p);
	return (o != NULL ? o : ucl_object_typed_new(UCL_OBJECT));
}

static void
source_note(const char *key, const char *host, const char *commit)
{
	const ucl_object_t *previous;
	ucl_object_t	*o, *entries;
	unsigned char	*json;
	char		 path[MAXPATHLEN], tmp[MAXPATHLEN];
	FILE		*fp;

	if (commit == NULL || commit[0] == '\0')
		return;
	pthread_mutex_lock(&source_lock);
	o = source_state();
	if (host != NULL) {
		previous = ucl_object_lookup(o, key);
		entries = previous != NULL && ucl_object_type(previous) ==
		    UCL_OBJECT ? ucl_object_copy(previous) :
		    ucl_object_typed_new(UCL_OBJECT);
		put(entries, host, ucl_object_fromstring(commit));
		put(o, key, entries);
	} else {
		put(o, key, ucl_object_fromstring(commit));
	}
	json = ucl_object_emit(o, UCL_EMIT_JSON);
	ucl_object_unref(o);
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir,
	    WORKFLOW_SOURCE_FILE);
	snprintf(tmp, sizeof(tmp), "%s.new", path);
	if (json != NULL && (fp = fopen(tmp, "we")) != NULL) {
		fputs((char *)json, fp);
		if (fclose(fp) == 0)
			(void)rename(tmp, path);
	}
	free(json);
	pthread_mutex_unlock(&source_lock);
}

static bool
agent_installed(const ucl_object_t *state, const struct hostref *h,
    const char *commit)
{
	const char *installed;

	installed = ucl_str(ucl_object_lookup(state, "installed_agents"), h->id);
	return (installed != NULL && strcmp(installed, commit) == 0);
}

/* An answer of a call: kept as the step's trace and for the steps after. */
static void
step_answer(struct hostrun *hr, int k, const ucl_object_t *step,
    ucl_object_t *ans)
{
	unsigned char	*json;

	json = ucl_object_emit(ans, UCL_EMIT_JSON_COMPACT);
	pthread_mutex_lock(&hr->run->lock);
	free(hr->steps[k].trace);
	hr->steps[k].trace = json != NULL && strlen((char *)json) < TRACE_MAX ?
	    strdup((char *)json) : NULL;
	pthread_mutex_unlock(&hr->run->lock);
	free(json);
	ucl_object_insert_key(hr->answers, ans, ucl_str(step, "id"), 0, true);
}

/* One call of Arcana's to a host, as JSON; NULL and why when it failed. */
static ucl_object_t *
arcana_call(const struct hostref *h, const char *what, const char *expected,
    char *why, size_t len)
{
	ucl_object_t	*ans;
	char		*json;
	int		 status;

	json = hosts_arcana(h->uri, h->peer, h->name, what, expected, &status);
	ans = parse(json);
	free(json);
	if (ans == NULL || status != 200 || !ucl_object_toboolean(
	    ucl_object_lookup(ans, "ok"))) {
		snprintf(why, len, "%s: %s", h->name, ans != NULL && ucl_str(ans,
		    "error") != NULL ? ucl_str(ans, "error") : ans != NULL &&
		    ucl_str(ans, "host_keys") != NULL ? "its SSH host key is "
		    "to be confirmed by hand first (Build agent here)" :
		    "the host did not answer");
		if (ans != NULL)
			ucl_object_unref(ans);
		return (NULL);
	}
	return (ans);
}

/*
 * A notify step: its text, ${...} made what it says for the host, sent
 * by mail, by Telegram or both (alert_send), as Settings have them set
 * up; said as the workflow's, on the host.
 */
static bool
run_notify(struct hostrun *hr, int k, const ucl_object_t *step)
{
	const ucl_object_t	*nt;
	ucl_object_t		*ans;
	char			*text, subject[300], err[600];
	int			 rc;

	nt = ucl_object_lookup(step, "notify");
	text = expand(ucl_str(nt, "text"), hr->run->params, &hr->h,
	    hr->answers, hr->run->event);
	snprintf(subject, sizeof(subject), "Arcana: workflow %s on %s",
	    ucl_str(hr->run->wf, "name") != NULL ? ucl_str(hr->run->wf,
	    "name") : "?", hr->h.name);
	/* Gone by one way of two: done, and what did not go said; sent
	 * again, it would go twice by the other. */
	if ((rc = alert_send(ucl_str(nt, "via"), subject, text, err,
	    sizeof(err))) < 0) {
		free(text);
		step_set(hr, k, "failed", "%s", err);
		return (false);
	}
	ans = ucl_object_typed_new(UCL_OBJECT);
	put(ans, "via", ucl_object_fromstring(ucl_str(nt, "via")));
	put(ans, "text", ucl_object_fromstring(text));
	if (rc > 0)
		put(ans, "not_sent", ucl_object_fromstring(err));
	free(text);
	step_answer(hr, k, step, ans);
	step_set(hr, k, "done", NULL);
	return (true);
}

/*
 * An approval: the host's run waits here, its text told when asked,
 * until the step is approved, the run is stopped, or its time is
 * out.
 */
static bool
run_approval(struct hostrun *hr, int k, const ucl_object_t *step)
{
	const ucl_object_t	*ap;
	ucl_object_t		*ans;
	char			*text, subject[300], err[600], by[64];
	time_t			 until;
	int			 rc;

	ap = ucl_object_lookup(step, "approval");
	text = expand(ucl_str(ap, "text"), hr->run->params, &hr->h,
	    hr->answers, hr->run->event);
	pthread_mutex_lock(&hr->run->lock);
	snprintf(hr->steps[k].title, sizeof(hr->steps[k].title), "%s", text);
	pthread_mutex_unlock(&hr->run->lock);
	step_set(hr, k, "waiting", NULL);
	err[0] = '\0';
	if (ucl_str(ap, "via") != NULL && ucl_str(ap, "via")[0] != '\0') {
		snprintf(subject, sizeof(subject), "Arcana: workflow %s on %s "
		    "waits for an approval", ucl_str(hr->run->wf, "name") !=
		    NULL ? ucl_str(hr->run->wf, "name") : "?", hr->h.name);
		if ((rc = alert_send(ucl_str(ap, "via"), subject, text, err,
		    sizeof(err))) < 0)
			thread_log(LOG_WARNING, "workflow %s, run %u: not told: "
			    "%s", ucl_str(hr->run->wf, "name"), hr->run->id,
			    err);
		else if (rc == 0)
			err[0] = '\0';
	}
	until = ucl_object_toint(ucl_object_lookup(ap, "timeout")) > 0 ?
	    time(NULL) + ucl_object_toint(ucl_object_lookup(ap, "timeout")) :
	    0;
	for (;;) {
		if (approved(hr->run, ucl_str(step, "id"), by, sizeof(by)))
			break;
		if (cancelled(hr->run)) {
			free(text);
			step_set(hr, k, "cancelled", "stopped while it waited");
			return (false);
		}
		if (until != 0 && time(NULL) >= until) {
			free(text);
			step_set(hr, k, "failed", "not approved within %jd s",
			    (intmax_t)ucl_object_toint(ucl_object_lookup(ap,
			    "timeout")));
			return (false);
		}
		sleep(1);
	}
	ans = ucl_object_typed_new(UCL_OBJECT);
	put(ans, "text", ucl_object_fromstring(text));
	put(ans, "approved_by", ucl_object_fromstring(by));
	if (err[0] != '\0')
		put(ans, "not_sent", ucl_object_fromstring(err));
	free(text);
	step_answer(hr, k, step, ans);
	pthread_mutex_lock(&hr->run->lock);
	snprintf(hr->steps[k].title, sizeof(hr->steps[k].title),
	    "approved by %s", by);
	pthread_mutex_unlock(&hr->run->lock);
	step_set(hr, k, "done", NULL);
	return (true);
}

/* Does the host answer as the arcana-agent of build (its SHA-256)? */
static bool
agent_runs(const struct hostref *h, const char *build)
{
	ucl_object_t	*ans;
	const char	*b;
	char		*json;
	int		 status;
	bool		 runs;

	json = hosts_read(h->uri, h->peer, h->name, "hello", &status);
	ans = parse(json);
	free(json);
	runs = status == 200 && ans != NULL && (b = ucl_str(ucl_object_lookup(
	    ans, "host"), "build")) != NULL && strcmp(b, build) == 0;
	if (ans != NULL)
		ucl_object_unref(ans);
	return (runs);
}

static bool
run_arcana(struct hostrun *hr, int k, const ucl_object_t *step)
{
	struct hostref	 all[256];
	ucl_object_t	*ans, *st, *list, *one, *wait_one[256];
	const char	*what, *head, *updated, *agents;
	char		 why[400], sent[256][65], commit[65];
	char		 who[sizeof(((struct hoststep *)0)->error)];
	int		 i, j, m, n, nw, failed, wait_ref[256];
	time_t		 until;
	bool		 na, nc, ni, install;

	what = ucl_str(step, "arcana");
	if (cfg.agent_source == NULL) {
		step_set(hr, k, "failed", "agent_source in web.conf names no "
		    "repository");
		return (false);
	}
	if (strcmp(what, "check") == 0) {
		if ((ans = arcana_call(&hr->h, "source-head", NULL, why,
		    sizeof(why))) == NULL) {
			step_set(hr, k, "failed", "%s", why);
			return (false);
		}
		pthread_mutex_lock(&source_lock);
		st = source_state();
		pthread_mutex_unlock(&source_lock);
		head = ucl_str(ans, "commit");
		updated = ucl_str(st, "updated");
		agents = ucl_str(st, "agents");
		put(ans, "built", ucl_object_fromstring(ucl_str(st, "built") !=
		    NULL ? ucl_str(st, "built") : ""));
		put(ans, "agents", ucl_object_fromstring(agents != NULL ?
		    agents : ""));
		put(ans, "updated", ucl_object_fromstring(updated != NULL ?
		    updated : ""));
		na = head != NULL && (agents == NULL || strcmp(head, agents) !=
		    0);
		nc = head != NULL && (updated == NULL || strcmp(head, updated) !=
		    0);
		ni = false;
		n = host_refs_get(all, nitems(all));
		for (i = 0; head != NULL && i < n; i++) {
			if (principal_host_at(&hr->run->who, all[i].uri) != ROLE_NONE &&
			    !agent_installed(st, &all[i], head)) {
				ni = true;
				break;
			}
		}
		put(ans, "new_agents", ucl_object_frombool(na));
		put(ans, "new_console", ucl_object_frombool(nc));
		put(ans, "new_install", ucl_object_frombool(ni));
		put(ans, "new", ucl_object_frombool(na || nc));
		ucl_object_unref(st);
		step_answer(hr, k, step, ans);
		step_set(hr, k, "done", NULL);
		return (true);
	}
	if (strcmp(what, "build") == 0 || strcmp(what, "console") == 0) {
		bool console = strcmp(what, "console") == 0;

		if (console && strncmp(hr->h.uri, "unix:", 5) != 0) {
			step_set(hr, k, "failed", "the console is updated "
			    "through the agent of the host it runs on: a "
			    "server added by its local socket");
			return (false);
		}
		head = console ? ucl_str(ucl_object_lookup(hr->answers, "check"),
		    "commit") : NULL;
		if ((ans = arcana_call(&hr->h, console ? "console-update" :
		    "agent-build", head, why, sizeof(why))) == NULL) {
			step_set(hr, k, "failed", "%s", why);
			return (false);
		}
		source_note(console ? "updated" : "built", NULL,
		    ucl_str(ans, "commit"));
		step_answer(hr, k, step, ans);
		step_set(hr, k, "done", NULL);
		return (true);
	}
	install = strcmp(what, "install-agents") == 0;
	st = NULL;
	if (install) {
		ans = NULL;
		head = ucl_str(ucl_object_lookup(hr->answers, "check"), "commit");
		if (head == NULL) {
			ans = arcana_call(&hr->h, "source-head", NULL, why,
			    sizeof(why));
			if (ans == NULL) {
				step_set(hr, k, "failed", "%s", why);
				return (false);
			}
			head = ucl_str(ans, "commit");
		}
		if (head == NULL || strlcpy(commit, head, sizeof(commit)) >=
		    sizeof(commit)) {
			ucl_object_unref(ans);
			step_set(hr, k, "failed", "the repository did not name a commit");
			return (false);
		}
		ucl_object_unref(ans);
		pthread_mutex_lock(&source_lock);
		st = source_state();
		pthread_mutex_unlock(&source_lock);
	}
	/* agents: every host the console has, one after the other. */
	n = host_refs_get(all, nitems(all));
	list = ucl_object_typed_new(UCL_ARRAY);
	failed = nw = 0;
	who[0] = '\0';
	for (i = 0, m = 0; i < n && !cancelled(hr->run); i++) {
		/* Those whom it acts for knows of: each needs an admin of
		 * it (call_need()), else it says why. */
		if (principal_host_at(&hr->run->who, all[i].uri) == ROLE_NONE)
			continue;
		m++;
		one = ucl_object_typed_new(UCL_OBJECT);
		put(one, "host", ucl_object_fromstring(all[i].name));
		if (install && agent_installed(st, &all[i], commit)) {
			put(one, "ok", ucl_object_frombool(true));
			put(one, "skipped", ucl_object_frombool(true));
			ucl_array_append(list, one);
			continue;
		}
		if ((ans = arcana_call(&all[i], install ? "agent-install" :
		    "agent-update", install ? commit : NULL, why,
		    sizeof(why))) == NULL) {
			failed++;
			put(one, "ok", ucl_object_frombool(false));
			put(one, "error", ucl_object_fromstring(why));
			/* Who did not, and why, said in the step's error. */
			snprintf(who + strlen(who), sizeof(who) - strlen(who),
			    "%s%s", who[0] != '\0' ? "; " : "", why);
		} else {
			if (install)
				source_note("installed_agents", all[i].id, commit);
			put(one, "ok", ucl_object_frombool(true));
			if (ucl_str(ans, "version") != NULL)
				put(one, "version", ucl_object_fromstring(
				    ucl_str(ans, "version")));
			/* Restarting: done once it answers as what it was
			 * sent, below. */
			if (ucl_object_toboolean(ucl_object_lookup(ans,
			    "restarting")) && ucl_str(ans, "build") != NULL) {
				snprintf(sent[nw], sizeof(sent[nw]), "%s",
				    ucl_str(ans, "build"));
				wait_ref[nw] = i;
				wait_one[nw++] = one;
			}
			ucl_object_unref(ans);
		}
		ucl_array_append(list, one);
	}
	ucl_object_unref(st);
	/* Taken is not running: each restarted host asked until it
	 * answers as the build sent, or said not to. */
	for (until = time(NULL) + AGENT_RESTART_WAIT; nw > 0 &&
	    !cancelled(hr->run); ) {
		for (j = 0; j < nw; j++)
			if (wait_one[j] != NULL && agent_runs(&all[wait_ref[j]],
			    sent[j])) {
				put(wait_one[j], "running", ucl_object_frombool(
				    true));
				wait_one[j] = NULL;
			}
		for (j = 0; j < nw && wait_one[j] == NULL; j++)
			;
		if (j == nw || time(NULL) >= until)
			break;
		sleep(2);
	}
	for (j = 0; j < nw; j++) {
		if (wait_one[j] == NULL)
			continue;
		failed++;
		snprintf(why, sizeof(why), "%s: took the new arcana-agent but "
		    "still answers as the one before %d s on: its service did "
		    "not restart it (see its log, arcana_agent_enable)",
		    all[wait_ref[j]].name, AGENT_RESTART_WAIT);
		put(wait_one[j], "ok", ucl_object_frombool(false));
		put(wait_one[j], "running", ucl_object_frombool(false));
		put(wait_one[j], "error", ucl_object_fromstring(why));
		snprintf(who + strlen(who), sizeof(who) - strlen(who), "%s%s",
		    who[0] != '\0' ? "; " : "", why);
	}
	ans = ucl_object_typed_new(UCL_OBJECT);
	put(ans, "hosts", list);
	put(ans, "failed", ucl_object_fromint(failed));
	step_answer(hr, k, step, ans);
	if (cancelled(hr->run)) {
		step_set(hr, k, "failed", "the update was cancelled");
		return (false);
	}
	if (failed > 0) {
		step_set(hr, k, "failed", "%d of %d hosts did not take it "
		    "(%s)", failed, m, who);
		return (false);
	}
	if (install) {
		step_set(hr, k, "done", NULL);
		return (true);
	}
	/* What they run now: what was built last. */
	pthread_mutex_lock(&source_lock);
	st = source_state();
	pthread_mutex_unlock(&source_lock);
	if (ucl_str(st, "built") != NULL)
		source_note("agents", NULL, ucl_str(st, "built"));
	ucl_object_unref(st);
	step_set(hr, k, "done", NULL);
	return (true);
}

/* Is a step's condition met?  Its read made now, when it has one. */
static bool
condition(struct hostrun *hr, const ucl_object_t *when)
{
	const ucl_object_t	*root;
	ucl_object_t		*ans;
	char			*json, *path;
	int			 status;
	bool			 met;

	ans = NULL;
	if (ucl_str(when, "read") != NULL) {
		json = hosts_read(hr->h.uri, hr->h.peer, hr->h.name,
		    ucl_str(when, "read"), &status);
		ans = parse(json);
		free(json);
		root = ans;
	} else
		root = ucl_object_lookup(hr->answers, ucl_str(when, "step"));
	path = expand(ucl_str(when, "path") != NULL ? ucl_str(when, "path") :
	    "", hr->run->params, &hr->h, hr->answers, hr->run->event);
	met = test(path_get(root, path), ucl_str(when, "op"), ucl_str(when,
	    "value"));
	free(path);
	if (ans != NULL)
		ucl_object_unref(ans);
	return (met);
}

static void *
host_run(void *arg)
{
	struct hostrun		*hr = arg;
	const ucl_object_t	*steps, *step, *when;
	const char		*of;
	char			 why[300];
	int			 k, j, n;
	bool			 ok, stopped;

	steps = ucl_object_lookup(hr->run->wf, "steps");
	n = hr->run->nsteps;
	stopped = false;
	/* Whom it acts for may still, else it fails and says why. */
	if (!principal_reach(&hr->run->who, hr->h.uri, (enum role)
	    hr->run->who.need, why, sizeof(why))) {
		step_set(hr, 0, "failed", "%s", why);
		for (k = 1; k < n; k++)
			step_set(hr, k, "not run", NULL);
		stopped = true;
		n = 0;
	}
	for (k = 0; k < n; k++) {
		step = ucl_array_find_index(steps, (unsigned int)k);
		if (stopped || cancelled(hr->run)) {
			step_set(hr, k, cancelled(hr->run) ? "cancelled" :
			    "not run", NULL);
			continue;
		}
		if ((when = ucl_object_lookup(step, "when")) != NULL &&
		    !condition(hr, when)) {
			step_set(hr, k, "skipped", NULL);
			continue;
		}
		step_set(hr, k, "running", NULL);
		ok = ucl_object_lookup(step, "job") != NULL ? run_job(hr, k,
		    step) : ucl_object_lookup(step, "arcana") != NULL ?
		    run_arcana(hr, k, step) : ucl_object_lookup(step,
		    "notify") != NULL ? run_notify(hr, k, step) :
		    ucl_object_lookup(step, "approval") != NULL ?
		    run_approval(hr, k, step) : run_read(hr, k, step);
		if (ok)
			continue;
		of = ucl_str(step, "on_fail");
		if (strcmp(of, "continue") == 0)
			continue;
		if (strcmp(of, "stop") == 0) {
			stopped = true;
			continue;
		}
		/* On at a later step: those between are not run. */
		for (j = k + 1; j < n; j++) {
			if (strcmp(ucl_str(ucl_array_find_index(steps,
			    (unsigned int)j), "id"), of) == 0)
				break;
			step_set(hr, j, "not run", NULL);
		}
		k = j - 1;
	}
	pthread_mutex_lock(&hr->run->lock);
	snprintf(hr->state, sizeof(hr->state), "%s", cancelled(hr->run) ?
	    "cancelled" : stopped ? "failed" : "done");
	for (k = 0; k < n && !stopped; k++)
		if (strcmp(hr->steps[k].state, "failed") == 0)
			snprintf(hr->state, sizeof(hr->state), "failed");
	run_save(hr->run);
	pthread_mutex_unlock(&hr->run->lock);
	return (NULL);
}

static int		 nrunning;
static pthread_mutex_t	 running_lock = PTHREAD_MUTEX_INITIALIZER;
static char		 running_wf[64][9];	/* those running now */

static void *
run_main(void *arg)
{
	struct run	*r = arg;
	int		 i, k;
	bool		 failed, serial;

	serial = ucl_flag(r->wf, "serial");
	for (i = 0; i < r->nhosts; i++) {
		r->hosts[i].started = hosts_thread(&r->hosts[i].thread, host_run, &r->hosts[i]) == 0;
		if (!serial)
			continue;
		/* One after the other: the next when this one is done; a
		 * host that is not leaves the rest not run. */
		if (r->hosts[i].started)
			(void)pthread_join(r->hosts[i].thread, NULL);
		else
			snprintf(r->hosts[i].state, sizeof(r->hosts[i].state),
			    "failed");
		if (strcmp(r->hosts[i].state, "done") == 0)
			continue;
		pthread_mutex_lock(&r->lock);
		for (i++; i < r->nhosts; i++) {
			snprintf(r->hosts[i].state, sizeof(r->hosts[i].state),
			    "not run");
			for (k = 0; k < r->nsteps; k++)
				snprintf(r->hosts[i].steps[k].state,
				    sizeof(r->hosts[i].steps[k].state), "not run");
		}
		pthread_mutex_unlock(&r->lock);
		break;
	}
	for (i = 0; !serial && i < r->nhosts; i++)
		if (r->hosts[i].started)
			(void)pthread_join(r->hosts[i].thread, NULL);
		else
			snprintf(r->hosts[i].state, sizeof(r->hosts[i].state),
			    "failed");
	failed = false;
	for (i = 0; i < r->nhosts; i++)
		failed = failed || strcmp(r->hosts[i].state, "done") != 0;
	pthread_mutex_lock(&r->lock);
	snprintf(r->state, sizeof(r->state), "%s", r->cancel ? "cancelled" :
	    failed ? "failed" : "done");
	r->ended = time(NULL);
	run_save(r);
	pthread_mutex_unlock(&r->lock);
	thread_log(LOG_NOTICE, "workflow %s, run %u: %s",
	    ucl_str(r->wf, "name"), r->id, r->state);
	mail_run(ucl_str(r->wf, "name"), r->id, r->state);
	pthread_mutex_lock(&running_lock);
	running_wf[r->slot][0] = '\0';
	nrunning--;
	pthread_mutex_unlock(&running_lock);
	for (i = 0; i < r->nhosts; i++) {
		for (k = 0; k < r->nsteps; k++)
			free(r->hosts[i].steps[k].trace);
		ucl_object_unref(r->hosts[i].answers);
	}
	ucl_object_unref(r->wf);
	ucl_object_unref(r->params);
	if (r->event != NULL)
		ucl_object_unref(r->event);
	if (r->approved != NULL)
		ucl_object_unref(r->approved);
	pthread_mutex_destroy(&r->lock);
	free(r);
	return (NULL);
}

static bool
wf_running(const char *id)
{
	int	k;
	bool	yes;

	yes = false;
	pthread_mutex_lock(&running_lock);
	for (k = 0; k < 64 && !yes; k++)
		yes = strcmp(running_wf[k], id) == 0;
	pthread_mutex_unlock(&running_lock);
	return (yes);
}

/*
 * A run of wf begun on its hosts, or on hosts when given; params over
 * the defaults; event what began it, for who (who started it, or the
 * workflow's author), as whom it acts on every host.  Its number, or 0
 * and why.
 */
static uint32_t
run_start(const ucl_object_t *wf, const ucl_object_t *hosts,
    const ucl_object_t *params, const ucl_object_t *event,
    const char *trigger, const struct principal *who, uint64_t generation,
    int *statusp, const char **whyp)
{
	struct run		*r;
	const ucl_object_t	*v, *p;
	ucl_object_iter_t	 it;
	pthread_t		 tid;
	uint32_t		 id;
	int			 k, status;

	if (statusp != NULL)
		*statusp = 409;
	if (hosts == NULL || ucl_array_size(hosts) == 0)
		hosts = ucl_object_lookup(wf, "hosts");
	if (ucl_array_size(hosts) == 0) {
		*whyp = "no host to run on";
		return (0);
	}
	if ((r = calloc(1, sizeof(*r))) == NULL) {
		*whyp = "out of memory";
		return (0);
	}
	pthread_mutex_init(&r->lock, NULL);
	r->generation = generation;
	r->slot = -1;
	r->wf = ucl_object_copy(wf);
	r->nsteps = (int)ucl_array_size(ucl_object_lookup(wf, "steps"));
	/* The parameters: what was given, else each one's default. */
	r->params = ucl_object_typed_new(UCL_OBJECT);
	it = NULL;
	while ((p = ucl_object_iterate(ucl_object_lookup(wf, "params"), &it,
	    true)) != NULL) {
		v = ucl_object_lookup(params, ucl_str(p, "name"));
		put(r->params, ucl_str(p, "name"), ucl_object_fromstring(v !=
		    NULL ? ucl_object_tostring_forced(v) : ucl_str(p,
		    "default")));
	}
	r->event = event != NULL ? ucl_object_copy(event) : NULL;
	snprintf(r->trigger, sizeof(r->trigger), "%s", trigger);
	r->who = *who;
	r->who.need = (int)wf_need(wf);
	snprintf(r->started_by, sizeof(r->started_by), "%s", who->kind ==
	    P_USER ? who->name : "");
	snprintf(r->state, sizeof(r->state), "running");
	r->started = time(NULL);
	{
		struct timespec	ts;

		clock_gettime(CLOCK_REALTIME, &ts);
		r->began = ts.tv_sec + ts.tv_nsec / 1e9;
	}
	it = NULL;
	while ((v = ucl_object_iterate(hosts, &it, true)) != NULL &&
	    r->nhosts < RUN_HOSTS_MAX) {
		struct hostrun	*hr = &r->hosts[r->nhosts];

		if (!ref_get(ucl_object_tostring_forced(v), &hr->h))
			continue;
		hr->run = r;
		hr->answers = ucl_object_typed_new(UCL_OBJECT);
		snprintf(hr->state, sizeof(hr->state), "running");
		for (k = 0; k < r->nsteps; k++)
			snprintf(hr->steps[k].state, sizeof(hr->steps[k].state),
			    "pending");
		r->nhosts++;
	}
	if (r->nhosts == 0) {
		*whyp = "none of its hosts is a server now";
		goto fail;
	}
	pthread_mutex_lock(&running_lock);
	if (nrunning >= 64) {
		pthread_mutex_unlock(&running_lock);
		*whyp = "64 runs at once at most";
		goto fail;
	}
	nrunning++;
	for (k = 0; k < 64; k++)
		if (running_wf[k][0] == '\0') {
			snprintf(running_wf[k], sizeof(running_wf[k]), "%s",
			    ucl_str(wf, "id"));
			r->slot = k;
			break;
		}
	pthread_mutex_unlock(&running_lock);
	pthread_mutex_lock(&r->lock);
	status = run_save(r);
	pthread_mutex_unlock(&r->lock);
	if (status != 0) {
		if (statusp != NULL)
			*statusp = status;
		*whyp = status == 409 ? "the workflow or its access changed" :
		    status == 403 ? "the caller can no longer run workflows" :
		    "could not save the run";
		goto fail;
	}
	/* Taken before the thread runs: it frees r when it is done. */
	id = r->id;
	if (hosts_thread_as(&tid, run_main, r, &r->who) != 0) {
		*whyp = "no thread for it";
		if (statusp != NULL)
			*statusp = 500;
		pthread_mutex_lock(&r->lock);
		strlcpy(r->state, "failed", sizeof(r->state));
		r->ended = time(NULL);
		(void)run_save(r);
		pthread_mutex_unlock(&r->lock);
		goto fail;
	}
	(void)pthread_detach(tid);
	return (id);
fail:
	if (r->slot != -1) {
		pthread_mutex_lock(&running_lock);
		running_wf[r->slot][0] = '\0';
		nrunning--;
		pthread_mutex_unlock(&running_lock);
	}
	for (k = 0; k < r->nhosts; k++)
		ucl_object_unref(r->hosts[k].answers);
	ucl_object_unref(r->wf);
	ucl_object_unref(r->params);
	if (r->event != NULL)
		ucl_object_unref(r->event);
	pthread_mutex_destroy(&r->lock);
	free(r);
	return (0);
}

/* ---- By itself: at intervals, on events ---------------------------- */

struct watched {
	char		 sid[9];
	/* The subscription's, its thread's alone. */
	uint64_t	 last;		/* the newest event seen */
	struct ygula_events_meta history;
	bool		 known;		/* last is what it says */
	bool		 down;
	/* Between the two. */
	atomic_bool	 running;	/* its thread is there */
	atomic_bool	 stop;		/* no workflow waits on it now */
	/* What the subscription heard, for the thread to look at. */
	pthread_mutex_t	 qlock;
	char		*queue[SUB_QUEUE];
	int		 nqueue;
	bool		 lost;		/* the queue was full: read again */
};

static struct watched	watched[256];
static int		nwatched;

static struct watched *
watched_of(const char *sid)
{
	struct watched	*x;
	int		 i;

	for (i = 0; i < nwatched; i++)
		if (strcmp(watched[i].sid, sid) == 0)
			return (&watched[i]);
	if (nwatched == (int)nitems(watched))
		return (NULL);
	x = &watched[nwatched++];
	memset(x, 0, sizeof(*x));
	snprintf(x->sid, sizeof(x->sid), "%s", sid);
	pthread_mutex_init(&x->qlock, NULL);
	return (x);
}

/*
 * Does an event match a trigger: its name, and each of match's?  A
 * value ${param.NAME} is that parameter's default, the run's to be: an
 * empty one matches any.
 */
static bool
matches(const ucl_object_t *wf, const ucl_object_t *on, const char *kind,
    const ucl_object_t *data)
{
	const ucl_object_t	*m, *v, *p;
	ucl_object_iter_t	 it, pit;
	const char		*want;
	size_t			 len;

	if (strcmp(ucl_str(on, "event"), kind) != 0)
		return (false);
	it = NULL;
	while ((m = ucl_object_iterate(ucl_object_lookup(on, "match"), &it,
	    true)) != NULL) {
		want = ucl_object_tostring_forced(m);
		len = strlen(want);
		if (strncmp(want, "${param.", 8) == 0 && len > 9 &&
		    want[len - 1] == '}') {
			pit = NULL;
			while ((p = ucl_object_iterate(ucl_object_lookup(wf,
			    "params"), &pit, true)) != NULL)
				if (ucl_str(p, "name") != NULL && strlen(ucl_str(p,
				    "name")) == len - 9 && strncmp(ucl_str(p,
				    "name"), want + 8, len - 9) == 0)
					break;
			want = p != NULL && ucl_str(p, "default") != NULL ?
			    ucl_str(p, "default") : "";
			if (want[0] == '\0')
				continue;
		}
		v = ucl_object_lookup(data, ucl_object_key(m));
		if (v == NULL || strcmp(ucl_object_tostring_forced(v), want) !=
		    0)
			return (false);
	}
	return (true);
}

/* An event on a host: each workflow it begins runs there. */
static void
fire(const ucl_object_t *wfs, const char *sid, const char *kind,
    const ucl_object_t *data)
{
	const ucl_object_t	*w, *on, *h;
	ucl_object_iter_t	 it, oit, hit;
	ucl_object_t		*hosts, *ev;
	struct principal	 who;
	const char		*why;
	char			 trig[64];
	bool			 mine;

	it = NULL;
	while ((w = ucl_object_iterate(wfs, &it, true)) != NULL) {
		mine = false;
		hit = NULL;
		while ((h = ucl_object_iterate(ucl_object_lookup(w, "hosts"),
		    &hit, true)) != NULL)
			mine = mine || strcmp(ucl_object_tostring_forced(h),
			    sid) == 0;
		if (!mine || wf_running(ucl_str(w, "id")))
			continue;
		oit = NULL;
		while ((on = ucl_object_iterate(ucl_object_lookup(w, "on"),
		    &oit, true)) != NULL) {
			if (!matches(w, on, kind, data))
				continue;
			hosts = ucl_object_typed_new(UCL_ARRAY);
			ucl_array_append(hosts, ucl_object_fromstring(sid));
			/* host-down and host-up have nothing but what they are. */
			ev = data != NULL ? ucl_object_copy(data) :
			    ucl_object_typed_new(UCL_OBJECT);
			put(ev, "kind", ucl_object_fromstring(kind));
			put(ev, "host", ucl_object_fromstring(sid));
			snprintf(trig, sizeof(trig), "event %s", kind);
			wf_author(w, &who);
			(void)run_start(w, hosts, NULL, ev, trig, &who, 0,
			    NULL, &why);
			ucl_object_unref(hosts);
			ucl_object_unref(ev);
			break;
		}
	}
}

/* In a subscription's thread: what it heard begins what it begins. */
static void
sub_fire(struct watched *x, const char *kind, const ucl_object_t *data)
{
	ucl_object_t	*top;

	top = wf_load();
	fire(ucl_object_lookup(top, "workflows"), x->sid, kind, data);
	ucl_object_unref(top);
}

/* An event, heard or read: once each, and none from before the first. */
static void
sub_event(struct watched *x, const ucl_object_t *e)
{
	uint64_t	n;

	n = (uint64_t)ucl_object_toint(ucl_object_lookup(e, "n"));
	if (n <= x->last)
		return;
	if (x->known)
		sub_fire(x, ucl_object_tostring_forced(ucl_object_lookup(e,
		    "kind")), ucl_object_lookup(e, "data"));
	x->last = n;
}

/*
 * Read on the subscription itself, so a reply and queued notifications
 * are from the same Agent. A new history begins at its current head.
 * Without an identifier, a lower last still detects a restart.
 */
static bool
sub_catch_up(struct watched *x, cbl_conn *conn, const struct hostref *h,
    enum hosts_event_history *support)
{
	ucl_object_t		*data;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it;
	uint64_t		 n;
	struct ygula_events_meta meta;
	bool			 changed;

	if (hosts_events_on(conn, h->uri, x->known ? x->last : 0, support,
	    &data, &meta) != 0 || data == NULL) {
		if (data != NULL)
			ucl_object_unref(data);
		return (false);
	}
	n = (uint64_t)ucl_object_toint(ucl_object_lookup(data, "last"));
	changed = x->history.has_history_id && meta.has_history_id &&
	    memcmp(x->history.history_id, meta.history_id,
	    sizeof(meta.history_id)) != 0;
	if (changed && !meta.has_last) {
		ucl_object_unref(data);
		return (false);
	}
	if (changed || (x->known && meta.has_last && n < x->last))
		x->last = n;
	else {
		it = NULL;
		while ((e = ucl_object_iterate(ucl_object_lookup(data, "events"),
		    &it, true)) != NULL)
			sub_event(x, e);
		if (meta.has_last && n > x->last)
			x->last = n;
	}
	x->history = meta;
	x->known = true;
	ucl_object_unref(data);
	return (true);
}

/*
 * Told by the host, an event of arcana-events' notification as the
 * events reply has one (ygula.c): kept for the thread, which looks
 * after each read.
 */
static void
sub_heard(cbl_conn *conn, cbl_msg *msg, void *arg)
{
	struct watched	*x = arg;
	ucl_object_t	*o;
	char		*text;

	(void)conn;
	if ((o = ygula_event_of(msg)) == NULL)
		return;
	text = (char *)ucl_object_emit(o, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(o);
	pthread_mutex_lock(&x->qlock);
	if (x->nqueue == SUB_QUEUE || text == NULL) {
		x->lost = true;
		free(text);
	} else
		x->queue[x->nqueue++] = text;
	pthread_mutex_unlock(&x->qlock);
}

/* Consume queued notifications, discarding them if setup failed. */
static bool
sub_drain(struct watched *x, bool deliver)
{
	char		*q[SUB_QUEUE];
	ucl_object_t	*e;
	int		 i, n;
	bool		 lost;

	pthread_mutex_lock(&x->qlock);
	n = x->nqueue;
	memcpy(q, x->queue, (size_t)n * sizeof(q[0]));
	x->nqueue = 0;
	lost = x->lost;
	x->lost = false;
	pthread_mutex_unlock(&x->qlock);
	for (i = 0; i < n; i++) {
		if (deliver && (e = parse(q[i])) != NULL) {
			sub_event(x, e);
			ucl_object_unref(e);
		}
		free(q[i]);
	}
	return (lost);
}

/* A host that stopped answering, or answers again: once each way. */
static void
sub_state(struct watched *x, bool up)
{

	if (x->down == !up)
		return;
	x->down = !up;
	sub_fire(x, up ? "host-up" : "host-down", NULL);
}

/* Some seconds, or less when told to stop. */
static void
sub_pause(struct watched *x, int seconds)
{
	int	i;

	for (i = 0; i < seconds * 1000 / SUB_WAKE_MS &&
	    !atomic_load(&x->stop); i++)
		(void)poll(NULL, 0, SUB_WAKE_MS);
}

/*
 * A host's events as they come: subscribed to, on a connection of its
 * own, and subscribed to again when it drops.
 */
static void *
sub_run(void *arg)
{
	struct watched		*x = arg;
	struct hostref		 h;
	struct pollfd		 pfd;
	cbl_conn		*conn;
	cbl_tls			*tls;
	cbl_sub			*sub;
	enum hosts_event_history support;
	int			 ev, ms;

	/* The console itself: a host's events heard for what they begin,
	 * no one's; each run begun acts for its workflow's author. */
	hosts_act_console();
	while (!atomic_load(&x->stop)) {
		if (!ref_get(x->sid, &h)) {
			sub_pause(x, SUB_RETRY_S);
			continue;
		}
		if (hosts_connect(h.uri, h.peer, &conn, &tls) != NULL) {
			sub_state(x, false);
			sub_pause(x, SUB_RETRY_S);
			continue;
		}
		if (cbl_subscribe(conn, "cblink.yang", "notify", sub_heard, x,
		    &sub) != 0) {
			hosts_release(h.uri, h.peer, conn, tls, false);
			(void)sub_drain(x, false);
			sub_state(x, false);
			sub_pause(x, SUB_RETRY_S);
			continue;
		}
		/* Subscribed first, read after: nothing falls between. */
		support = HOSTS_EVENTS_DISCOVER;
		if (!sub_catch_up(x, conn, &h, &support)) {
			hosts_release(h.uri, h.peer, conn, tls, false);
			(void)sub_drain(x, false);
			sub_state(x, false);
			sub_pause(x, SUB_RETRY_S);
			continue;
		}
		sub_state(x, true);
		while (!atomic_load(&x->stop)) {
			if (sub_drain(x, true) &&
			    !sub_catch_up(x, conn, &h, &support))
				break;
			ev = 0;
			ms = -1;
			(void)cbl_conn_interest(conn, &ev, &ms);
			pfd.fd = cbl_conn_fd(conn);
			pfd.events = ((ev & CBL_EV_READ) != 0 ? POLLIN : 0) |
			    ((ev & CBL_EV_WRITE) != 0 ? POLLOUT : 0);
			pfd.revents = 0;
			if (poll(&pfd, 1, ms < 0 || ms > SUB_WAKE_MS ?
			    SUB_WAKE_MS : ms) == -1)
				continue;
			ev = ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) !=
			    0 ? CBL_EV_READ : 0) | ((pfd.revents & POLLOUT) !=
			    0 ? CBL_EV_WRITE : 0);
			if (cbl_conn_process(conn, ev) != 0)
				break;
		}
		(void)sub_drain(x, true);
		/* A connection with a subscription on it is no one else's. */
		hosts_release(h.uri, h.peer, conn, tls, false);
		if (!atomic_load(&x->stop)) {
			thread_log(LOG_NOTICE, "workflows: the events of %s "
			    "stopped coming", x->sid);
			sub_state(x, false);
			sub_pause(x, SUB_RETRY_S);
		}
	}
	atomic_store(&x->running, false);
	return (NULL);
}

/* A host a workflow waits on: its subscription, kept or begun. */
static void
sub_keep(struct watched *x)
{
	pthread_t	tid;

	atomic_store(&x->stop, false);
	if (atomic_load(&x->running))
		return;
	atomic_store(&x->running, true);
	if (hosts_thread(&tid, sub_run, x) != 0) {
		atomic_store(&x->running, false);
		return;
	}
	pthread_detach(tid);
}

/* When the workflow last ran by its interval, as every.json keeps it. */
static time_t
every_last(const char *id)
{
	ucl_object_t	*top;
	time_t		 t;

	if ((top = store_load(EVERY_FILE)) == NULL)
		return (0);
	t = (time_t)ucl_object_toint(ucl_object_lookup(top, id));
	ucl_object_unref(top);
	return (t);
}

static void
every_ran(const char *id, time_t t)
{
	ucl_object_t	*top;

	if ((top = store_load(EVERY_FILE)) == NULL)
		top = ucl_object_typed_new(UCL_OBJECT);
	put(top, id, ucl_object_fromint(t));
	(void)store_save(EVERY_FILE, top);
	ucl_object_unref(top);
}

static void *
scheduler(void *arg __unused)
{
	ucl_object_t		*top;
	const ucl_object_t	*list, *w, *h;
	ucl_object_iter_t	 it, hit;
	struct {
		char	id[9];
		time_t	last;
	}			 due[WF_MAX];
	struct watched		*x;
	struct principal	 who;
	int			 ndue, k;
	time_t			 now, t;
	const char		*why;
	char			 sids[256][9];
	int			 nsids, s, i;

	ndue = 0;
	for (;;) {
		sleep(TICK_S);
		/* Of a cluster, the leader's alone. */
		if (!cluster_leads())
			continue;
		if ((top = wf_load()) == NULL)
			continue;
		list = ucl_object_lookup(top, "workflows");
		/* Reclaim slots before admitting workflows from this snapshot. */
		k = 0;
		for (i = 0; i < ndue; i++) {
			w = wf_entry(list, due[i].id);
			if (w != NULL && ucl_object_toint(ucl_object_lookup(w,
			    "every")) > 0)
				due[k++] = due[i];
		}
		ndue = k;
		now = time(NULL);
		nsids = 0;
		it = NULL;
		while ((w = ucl_object_iterate(list, &it, true)) != NULL) {
			int64_t	every;

			every = ucl_object_toint(ucl_object_lookup(w, "every"));
			if (every > 0) {
				for (k = 0; k < ndue; k++)
					if (strcmp(due[k].id, ucl_str(w, "id")) ==
					    0)
						break;
				if (k == ndue && ndue < WF_MAX) {
					/*
					 * Counted from when it last ran by
					 * its interval, which a restart does
					 * not forget; else from now.
					 */
					snprintf(due[k].id, sizeof(due[k].id), "%s",
					    ucl_str(w, "id"));
					t = every_last(due[k].id);
					due[k].last = t > 0 && t <= now ? t : now;
					ndue++;
				}
				if (k < ndue && now - due[k].last >= every &&
				    !wf_running(ucl_str(w, "id"))) {
					due[k].last = now;
					every_ran(due[k].id, now);
					wf_author(w, &who);
					(void)run_start(w, NULL, NULL, NULL,
					    "every", &who, 0, NULL, &why);
				}
			}
			/* The hosts whose events it waits for. */
			if (ucl_array_size(ucl_object_lookup(w, "on")) == 0)
				continue;
			hit = NULL;
			while ((h = ucl_object_iterate(ucl_object_lookup(w,
			    "hosts"), &hit, true)) != NULL) {
				for (s = 0; s < nsids; s++)
					if (strcmp(sids[s],
					    ucl_object_tostring_forced(h)) == 0)
						break;
				if (s == nsids && nsids < 256)
					snprintf(sids[nsids++], sizeof(sids[0]),
					    "%s", ucl_object_tostring_forced(h));
			}
		}
		/* Each host waited on is subscribed to; the others not. */
		for (i = 0; i < nwatched; i++) {
			for (s = 0; s < nsids; s++)
				if (strcmp(sids[s], watched[i].sid) == 0)
					break;
			if (s == nsids)
				atomic_store(&watched[i].stop, true);
		}
		for (s = 0; s < nsids; s++) {
			if ((x = watched_of(sids[s])) == NULL)
				continue;
			sub_keep(x);
		}
		ucl_object_unref(top);
	}
	return (NULL);
}

static void
refs_tick(void *arg __unused, uint64_t now __unused)
{

	refs_copy();
}

/*
 * A run a restart cut: its hosts and steps that were running said to
 * be interrupted, why with them; those not yet begun not run.
 */
static void
run_cut(ucl_object_t *run)
{
	const ucl_object_t	*h, *st;
	ucl_object_iter_t	 hit, sit;

	hit = NULL;
	while ((h = ucl_object_iterate(ucl_object_lookup(run, "hosts"), &hit,
	    true)) != NULL) {
		if (ucl_str(h, "state") != NULL && strcmp(ucl_str(h, "state"),
		    "running") == 0)
			put((ucl_object_t *)(uintptr_t)h, "state",
			    ucl_object_fromstring("interrupted"));
		sit = NULL;
		while ((st = ucl_object_iterate(ucl_object_lookup(h, "steps"),
		    &sit, true)) != NULL) {
			if (ucl_str(st, "state") == NULL)
				continue;
			if (strcmp(ucl_str(st, "state"), "running") == 0 ||
			    strcmp(ucl_str(st, "state"), "waiting") == 0) {
				put((ucl_object_t *)(uintptr_t)st, "state",
				    ucl_object_fromstring("interrupted"));
				put((ucl_object_t *)(uintptr_t)st, "detail",
				    ucl_object_fromstring("the console stopped "
				    "while it ran (restarted, or its worker "
				    "died): what it did on the hosts is not "
				    "known; look at them, or run it again"));
			} else if (strcmp(ucl_str(st, "state"), "pending") == 0)
				put((ucl_object_t *)(uintptr_t)st, "state",
				    ucl_object_fromstring("not run"));
		}
	}
}

/*
 * Every kind jobs.yaml has, one hosts.c can send: a kind added to the
 * one and not the other would be refused as unknown when it is used.
 */
int
workflows_kinds_check(void)
{
	size_t	i;
	int	rc = 0;

	for (i = 0; i < nitems(jobkinds); i++)
		if (!hosts_job_kind_known(jobkinds[i].kind)) {
			log_msg(LOG_ERR, "the job kind %s of jobs.yaml is not "
			    "in hosts.c's job_kind_names", jobkinds[i].kind);
			rc = -1;
		}
	return (rc);
}

/*
 * At the worker's start: the servers copied, and copied again every
 * few seconds; runs a restart cut said to be interrupted; and the one
 * worker that takes the lock watches for what runs by itself.
 */
void
workflows_init(void)
{
	struct store_lock	 lock;
	ucl_object_t		*top;
	ucl_object_t		*o;
	ucl_object_iter_t	 it;
	pthread_t		 tid;
	char			 path[MAXPATHLEN];
	bool			 changed;

	refs_copy();
	(void)timer_add(refs_tick, 2000, NULL, 0);
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, RUNS_DIR);
	(void)mkdir(path, 0700);
	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, WF_LOCK);
	if ((lockfd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600)) == -1 ||
	    flock(lockfd, LOCK_EX | LOCK_NB) == -1) {
		if (lockfd != -1)
			close(lockfd);
		lockfd = -1;
		return;
	}
	/* This worker is the one: what a restart cut was cut.  Not of a
	 * cluster's node, whose runs may be another node's, running. */
	if (!cluster_on() && store_lock_take(&lock, RUNS_LOCK)) {
		top = runs_load();
		changed = false;
		it = NULL;
		while ((o = (ucl_object_t *)(uintptr_t)ucl_object_iterate(
		    ucl_object_lookup(top, "runs"), &it, true)) != NULL)
			if (ucl_str(o, "state") != NULL && strcmp(ucl_str(o,
			    "state"), "running") == 0) {
				put(o, "state", ucl_object_fromstring(
				    "interrupted"));
				run_cut(o);
				changed = true;
			}
		if (changed && store_lock_save(&lock, RUNS_FILE, top) != 0)
			log_msg(LOG_WARNING, "could not mark interrupted runs");
		ucl_object_unref(top);
		store_lock_give(&lock);
	}
	/* A standalone store's legacy authors, bound before serving. */
	if (!cluster_on() && store_lock_take(&lock, WF_STORE_LOCK)) {
		top = wf_load();
		changed = false;
		it = NULL;
		while ((o = (ucl_object_t *)(uintptr_t)ucl_object_iterate(
		    ucl_object_lookup(top, "workflows"), &it, true)) != NULL)
			if (ucl_str(o, "author") != NULL && ucl_str(o,
			    "author_id") == NULL && user_id(ucl_str(o,
			    "author"))[0] != '\0') {
				put(o, "author_id", ucl_object_fromstring(user_id(
				    ucl_str(o, "author"))));
				changed = true;
			}
		if (changed)
			(void)store_lock_save(&lock, WF_FILE, top);
		ucl_object_unref(top);
		store_lock_give(&lock);
	}
	if (pthread_create(&tid, NULL, scheduler, NULL) == 0)
		(void)pthread_detach(tid);
}

/* ---- The API --------------------------------------------------------- */

/* Validate the workflow and the selected hosts on the request loop. */
static int
wf_prepare_run(struct http_request *req, const char *wid,
    const ucl_object_t *hosts, ucl_object_t *params, ucl_object_t **changes,
    char *why, size_t len)
{
	ucl_object_t		*w;
	const ucl_object_t	*e;
	ucl_object_iter_t	 it = NULL;
	struct principal	 p;
	int			 rc;

	req_principal(req, &p);
	if ((w = wf_find(wid)) == NULL || !wf_readable(&p, w)) {
		ucl_object_unref(w);
		snprintf(why, len, "no such workflow");
		return (404);
	}
	while ((e = ucl_object_iterate(hosts, &it, true)) != NULL) {
		struct hostref	h;

		if (!ref_get(ucl_object_tostring_forced(e), &h)) {
			ucl_object_unref(w);
			snprintf(why, len, "no such server");
			return (404);
		}
	}
	if ((rc = wf_may(&p, w, hosts, why, len)) != 0) {
		ucl_object_unref(w);
		return (rc);
	}
	*changes = ucl_object_typed_new(UCL_OBJECT);
	put(*changes, "workflow", w);
	put(*changes, "params", ucl_object_ref(params));
	if (hosts != NULL)
		put(*changes, "hosts", ucl_object_copy(hosts));
	put(*changes, "acl", ucl_object_fromint((int64_t)acl_generation()));
	return (0);
}

static int
runs_commit(const struct store_lock *lock, const ucl_object_t *top,
    uint64_t generation, char *why, size_t len)
{

	if (generation != acl_generation()) {
		snprintf(why, len, "access changed while checking the runs");
		return (409);
	}
	if (store_lock_save(lock, RUNS_FILE, top) != 0) {
		snprintf(why, len, "%s could not be written", RUNS_FILE);
		return (500);
	}
	cyang_changed("runs");
	return (0);
}

/* Save the new index before removing any trace files. */
static int
runs_forget(const struct store_lock *lock, ucl_object_t *top,
    const struct principal *p, const ucl_object_t *changes, uint64_t generation,
    ucl_object_t **out, char *why, size_t len)
{
	ucl_object_t		*keep, *removed;
	const ucl_object_t	*e;
	const char		*wid, *id;
	ucl_object_iter_t	 it = NULL;
	size_t			 n;
	int			 status = 0;
	bool			 tenant_user;

	wid = ucl_str(changes, "workflow");
	tenant_user = ucl_flag(changes, "tenant-user");
	keep = ucl_object_typed_new(UCL_ARRAY);
	removed = ucl_object_typed_new(UCL_ARRAY);
	while ((e = ucl_object_iterate(ucl_object_lookup(top, "runs"),
	    &it, true)) != NULL) {
		id = ucl_str(e, "workflow");
		if (run_active(e) || (wid != NULL && (id == NULL ||
		    strcmp(id, wid) != 0)) ||
		    !run_readable(p, e, ROLE_OPERATOR, tenant_user))
			ucl_array_append(keep, ucl_object_copy(e));
		else
			ucl_array_append(removed, ucl_object_fromint(
			    ucl_object_toint(ucl_object_lookup(e, "id"))));
	}
	if ((n = ucl_array_size(removed)) != 0) {
		put(top, "runs", keep);
		status = runs_commit(lock, top, generation, why, len);
		if (status == 0)
			run_remove_traces(lock, removed);
	} else
		ucl_object_unref(keep);
	ucl_object_unref(removed);
	if (status == 0) {
		*out = ucl_object_typed_new(UCL_OBJECT);
		put(*out, "cleared", ucl_object_fromint((int64_t)n));
		log_msg(LOG_NOTICE, "runs: %zu cleared%s%s by %s", n,
		    wid != NULL ? " of workflow " : "",
		    wid != NULL ? wid : "", ucl_str(changes, "who"));
	}
	return (status);
}

static bool
run_waits(const ucl_object_t *run, const char *id)
{
	const ucl_object_t	*h, *st;
	ucl_object_iter_t	 hit = NULL, sit;

	while ((h = ucl_object_iterate(ucl_object_lookup(run, "hosts"),
	    &hit, true)) != NULL) {
		sit = NULL;
		while ((st = ucl_object_iterate(ucl_object_lookup(h,
		    "steps"), &sit, true)) != NULL)
			if (ucl_str(st, "id") != NULL &&
			    strcmp(ucl_str(st, "id"), id) == 0 &&
			    ucl_str(st, "state") != NULL &&
			    strcmp(ucl_str(st, "state"), "waiting") == 0)
				return (true);
	}
	return (false);
}

/* Apply an approval or stop to the latest saved run. */
static int
run_mark(const struct store_lock *lock, ucl_object_t *top,
    const struct principal *p, const ucl_object_t *changes, uint64_t generation,
    char *why, size_t len)
{
	ucl_object_t		*one, *a, *ap, *wfs;
	const ucl_object_t	*w;
	const char		*wid, *id, *who;
	uint32_t		 n;
	enum role		 need = ROLE_OPERATOR;
	int			 status;
	bool			 tenant_user;

	n = (uint32_t)ucl_object_toint(ucl_object_lookup(changes, "run"));
	id = ucl_str(changes, "step");
	who = ucl_str(changes, "who");
	tenant_user = ucl_flag(changes, "tenant-user");
	one = run_entry(top, n);
	if (one == NULL || !run_readable(p, one, ROLE_VIEWER, tenant_user)) {
		snprintf(why, len, "no such run");
		return (404);
	}
	wfs = wf_load();
	if ((wid = ucl_str(one, "workflow")) != NULL && (w = wf_entry(
	    ucl_object_lookup(wfs, "workflows"), wid)) != NULL)
		need = wf_need(w);
	ucl_object_unref(wfs);
	if (!run_readable(p, one, need, tenant_user)) {
		snprintf(why, len, "a run is %s by an operator of each of its "
		    "hosts", id == NULL ? "stopped" : "approved");
		return (403);
	}
	if (id == NULL) {
		if (!run_active(one)) {
			snprintf(why, len, "it ended");
			return (409);
		}
		if (ucl_flag(one, "cancel"))
			return (0);
		put(one, "cancel", ucl_object_frombool(true));
		return (runs_commit(lock, top, generation, why, len));
	}
	if (!run_active(one) || !run_waits(one, id)) {
		snprintf(why, len, "no step %s waits for an approval", id);
		return (409);
	}
	a = (ucl_object_t *)(uintptr_t)ucl_object_lookup(one, "approved");
	if (cyang_entry(a, "step", id) != NULL)
		return (0);
	if (a == NULL) {
		a = ucl_object_typed_new(UCL_ARRAY);
		put(one, "approved", a);
	}
	ap = ucl_object_typed_new(UCL_OBJECT);
	put(ap, "step", ucl_object_fromstring(id));
	put(ap, "by", ucl_object_fromstring(who));
	put(ap, "at", ucl_object_fromint(time(NULL)));
	ucl_array_append(a, ap);
	status = runs_commit(lock, top, generation, why, len);
	if (status == 0)
		log_msg(LOG_NOTICE, "run %u: step %s approved by %s", n, id, who);
	return (status);
}

int
runs_save(const ucl_object_t *changes, ucl_object_t **out, char *why, size_t len)
{
	struct store_lock	 lock;
	struct principal	 p;
	ucl_object_t		*top = NULL;
	uint64_t		 generation;
	int			 status;

	if (!store_lock_take(&lock, RUNS_LOCK)) {
		snprintf(why, len, "could not lock the runs");
		return (503);
	}
	hosts_acting(&p);
	generation = (uint64_t)ucl_object_toint(ucl_object_lookup(changes, "acl"));
	if (principal_console_writer(&p, &lock) < CROLE_OPERATOR) {
		snprintf(why, len, "the caller can no longer change runs");
		status = 403;
	} else if (generation != acl_generation()) {
		snprintf(why, len, "access changed while checking the runs");
		status = 409;
	} else if ((top = runs_load()) == NULL) {
		snprintf(why, len, "cannot read %s", RUNS_FILE);
		status = 500;
	} else if (ucl_flag(changes, "clear")) {
		status = runs_forget(&lock, top, &p, changes, generation, out,
		    why, len);
	} else
		status = run_mark(&lock, top, &p, changes, generation, why, len);
	ucl_object_unref(top);
	store_lock_give(&lock);
	return (status);
}

/* The index is authoritative for controls and the run's overall state. */
static ucl_object_t *
run_full(const ucl_object_t *one, uint32_t n)
{
	static const char *const keys[] = { "state", "ended", "cancel",
	    "approved" };
	ucl_object_t		*full;
	const ucl_object_t	*v;
	const char		*state;
	char			 file[64];

	if ((full = store_load(run_file(n, file, sizeof(file)))) == NULL)
		return (NULL);
	for (size_t i = 0; i < nitems(keys); i++) {
		v = ucl_object_lookup(one, keys[i]);
		if (v != NULL)
			put(full, keys[i], ucl_object_copy(v));
		else
			(void)ucl_object_delete_key(full, keys[i]);
	}
	if ((state = ucl_str(full, "state")) != NULL &&
	    strcmp(state, "interrupted") == 0)
		run_cut(full);
	return (full);
}

/* ---- arcana-console's workflows and runs (cyang.c) ------------------- */

static ucl_object_t *
json_text(const ucl_object_t *o)
{
	unsigned char	*s;
	ucl_object_t	*v;

	s = ucl_object_emit(o, UCL_EMIT_JSON_COMPACT);
	v = ucl_object_fromstring(s != NULL ? (char *)s : "null");
	free(s);
	return (v);
}

/* List l as o's key, where it has an entry. */
static void
put_list(ucl_object_t *o, const char *key, ucl_object_t *l)
{

	if (ucl_array_size(l) > 0)
		put(o, key, l);
	else
		ucl_object_unref(l);
}

/* Value x into o as its leaf has it: text (named text), number, flag,
 * or a list's or map's json. */
static void
typed_into(ucl_object_t *o, const char *text, const ucl_object_t *x)
{
	char	num[24];

	switch (ucl_object_type(x)) {
	case UCL_STRING:
		put(o, text, ucl_object_fromstring(ucl_object_tostring(x)));
		break;
	case UCL_INT:
		/* int64: a string, RFC 7951's. */
		snprintf(num, sizeof(num), "%jd", (intmax_t)ucl_object_toint(x));
		put(o, "number", ucl_object_fromstring(num));
		break;
	case UCL_BOOLEAN:
		put(o, "flag", ucl_object_frombool(ucl_object_toboolean(x)));
		break;
	default:
		put(o, "json", json_text(x));
		break;
	}
}

/* The value typed_into() put into y, as it was; NULL: its json is not
 * JSON. */
static ucl_object_t *
typed_of(const ucl_object_t *y, const char *text)
{
	struct ucl_parser	*p;
	ucl_object_t		*v;

	if (ucl_object_lookup(y, "number") != NULL)
		return (ucl_object_fromint(strtoll(ucl_object_tostring_forced(
		    ucl_object_lookup(y, "number")), NULL, 10)));
	if (ucl_object_lookup(y, "flag") != NULL)
		return (ucl_object_frombool(ucl_flag(y, "flag")));
	if (ucl_str(y, "json") != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO);
		v = ucl_parser_add_string(p, ucl_str(y, "json"), 0) ?
		    ucl_parser_get_object(p) : NULL;
		ucl_parser_free(p);
		return (v);
	}
	return (ucl_object_fromstring(ucl_str(y, text) != NULL ? ucl_str(y,
	    text) : ""));
}

/* A workflow kept as its entry of arcana-console's workflow list. */
static ucl_object_t *
wf_yang(const ucl_object_t *w)
{
	static const char *const tests[] = { "read", "step", "path", "op",
	    "value" };
	ucl_object_t		*o, *l, *e, *s, *j, *f, *m;
	const ucl_object_t	*v, *st, *x;
	ucl_object_iter_t	 it, xit;
	char			 num[24];

	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "id", ucl_object_fromstring(ucl_str(w, "id")));
	put(o, "name", ucl_object_fromstring(ucl_str(w, "name") != NULL ?
	    ucl_str(w, "name") : ""));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(w, "hosts"), &it,
	    true)) != NULL)
		ucl_array_append(l, ucl_object_fromstring(
		    ucl_object_tostring_forced(v)));
	put_list(o, "host", l);
	put(o, "serial", ucl_object_frombool(ucl_flag(w, "serial")));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(w, "params"), &it,
	    true)) != NULL) {
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "name", ucl_object_fromstring(ucl_str(v, "name")));
		put(e, "default", ucl_object_fromstring(ucl_str(v, "default") !=
		    NULL ? ucl_str(v, "default") : ""));
		ucl_array_append(l, e);
	}
	put_list(o, "param", l);
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((st = ucl_object_iterate(ucl_object_lookup(w, "steps"), &it,
	    true)) != NULL) {
		s = ucl_object_typed_new(UCL_OBJECT);
		put(s, "id", ucl_object_fromstring(ucl_str(st, "id")));
		if (ucl_str(st, "name") != NULL)
			put(s, "name", ucl_object_fromstring(ucl_str(st,
			    "name")));
		if ((v = ucl_object_lookup(st, "job")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			put(j, "kind", ucl_object_fromstring(ucl_str(v,
			    "kind")));
			f = ucl_object_typed_new(UCL_ARRAY);
			xit = NULL;
			while ((x = ucl_object_iterate(v, &xit, true)) != NULL) {
				if (strcmp(ucl_object_key(x), "kind") == 0)
					continue;
				e = ucl_object_typed_new(UCL_OBJECT);
				put(e, "name", ucl_object_fromstring(
				    ucl_object_key(x)));
				switch (ucl_object_type(x)) {
				case UCL_STRING:
					put(e, "text", ucl_object_fromstring(
					    ucl_object_tostring(x)));
					break;
				case UCL_INT:
					/* int64: a string, RFC 7951's. */
					snprintf(num, sizeof(num), "%jd",
					    (intmax_t)ucl_object_toint(x));
					put(e, "number", ucl_object_fromstring(
					    num));
					break;
				case UCL_BOOLEAN:
					put(e, "flag", ucl_object_frombool(
					    ucl_object_toboolean(x)));
					break;
				default:
					put(e, "json", json_text(x));
					break;
				}
				ucl_array_append(f, e);
			}
			put_list(j, "field", f);
			put(s, "job", j);
		} else if ((v = ucl_object_lookup(st, "notify")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			put(j, "via", ucl_object_fromstring(ucl_str(v, "via")));
			put(j, "text", ucl_object_fromstring(ucl_str(v, "text")));
			put(s, "notify", j);
		} else if ((v = ucl_object_lookup(st, "approval")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			put(j, "text", ucl_object_fromstring(ucl_str(v, "text")));
			if (ucl_str(v, "via") != NULL && ucl_str(v, "via")[0] !=
			    '\0')
				put(j, "via", ucl_object_fromstring(ucl_str(v,
				    "via")));
			if (ucl_object_lookup(v, "timeout") != NULL)
				put(j, "timeout", ucl_object_fromint(
				    ucl_object_toint(ucl_object_lookup(v,
				    "timeout"))));
			put(s, "approval", j);
		} else if (ucl_str(st, "arcana") != NULL)
			put(s, "arcana", ucl_object_fromstring(ucl_str(st,
			    "arcana")));
		else if (ucl_str(st, "read") != NULL)
			put(s, "read", ucl_object_fromstring(ucl_str(st,
			    "read")));
		if ((v = ucl_object_lookup(st, "when")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			for (size_t i = 0; i < nitems(tests); i++)
				if (ucl_str(v, tests[i]) != NULL)
					put(j, tests[i], ucl_object_fromstring(
					    ucl_str(v, tests[i])));
			put(s, "when", j);
		}
		put(s, "on-fail", ucl_object_fromstring(ucl_str(st,
		    "on_fail") != NULL ? ucl_str(st, "on_fail") : "stop"));
		put(s, "destroys", ucl_object_frombool(ucl_flag(st,
		    "destroys")));
		ucl_array_append(l, s);
	}
	put_list(o, "step", l);
	put(o, "every", ucl_object_fromint(ucl_object_toint(ucl_object_lookup(
	    w, "every"))));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(w, "on"), &it,
	    true)) != NULL) {
		/* Keyed by its place: two of one kind are both there. */
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "index", ucl_object_fromint((int64_t)ucl_array_size(l)));
		put(e, "event", ucl_object_fromstring(ucl_str(v, "event")));
		m = ucl_object_typed_new(UCL_ARRAY);
		xit = NULL;
		while ((x = ucl_object_iterate(ucl_object_lookup(v, "match"),
		    &xit, true)) != NULL) {
			f = ucl_object_typed_new(UCL_OBJECT);
			put(f, "name", ucl_object_fromstring(ucl_object_key(x)));
			typed_into(f, "value", x);
			ucl_array_append(m, f);
		}
		put_list(e, "match", m);
		ucl_array_append(l, e);
	}
	put_list(o, "on", l);
	put(o, "destructive", ucl_object_frombool(ucl_flag(w,
	    "destructive")));
	if (ucl_object_lookup(w, "changed") != NULL)
		put(o, "changed", yang_time((double)ucl_object_toint(
		    ucl_object_lookup(w, "changed"))));
	return (o);
}

/* The refreshed definitions that the request may read. */
ucl_object_t *
workflows_yang(struct http_request *req)
{
	ucl_object_t		*o, *l;
	const ucl_object_t	*w;
	ucl_object_iter_t	 it;
	struct principal	 p;

	req_principal(req, &p);
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((w = ucl_object_iterate(ucl_object_lookup(wf_view.doc,
	    "workflows"), &it, true)) != NULL)
		if (ucl_str(w, "id") != NULL && wf_readable(&p, w))
			ucl_array_append(l, wf_yang(w));
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "workflow", l);
	return (o);
}

/* An entry of the workflow list made a workflow as wf_check() takes it:
 * NULL and why, a field's JSON that is not. */
static ucl_object_t *
wf_of_yang(const ucl_object_t *y, char *why, size_t len)
{
	static const char *const tests[] = { "read", "step", "path", "op",
	    "value" };
	struct ucl_parser	*p;
	ucl_object_t		*w, *l, *s, *j, *e, *m;
	const ucl_object_t	*v, *st, *x;
	ucl_object_iter_t	 it, xit;

	w = ucl_object_typed_new(UCL_OBJECT);
	put(w, "id", ucl_object_fromstring(ucl_str(y, "id")));
	put(w, "name", ucl_object_fromstring(ucl_str(y, "name") != NULL ?
	    ucl_str(y, "name") : ""));
	put(w, "hosts", ucl_object_lookup(y, "host") != NULL ?
	    ucl_object_copy(ucl_object_lookup(y, "host")) :
	    ucl_object_typed_new(UCL_ARRAY));
	put(w, "serial", ucl_object_frombool(ucl_flag(y, "serial")));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(y, "param"), &it,
	    true)) != NULL) {
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "name", ucl_object_fromstring(ucl_str(v, "name")));
		if (ucl_str(v, "default") != NULL)
			put(e, "default", ucl_object_fromstring(ucl_str(v,
			    "default")));
		ucl_array_append(l, e);
	}
	put(w, "params", l);
	l = ucl_object_typed_new(UCL_ARRAY);
	put(w, "steps", l);
	it = NULL;
	while ((st = ucl_object_iterate(ucl_object_lookup(y, "step"), &it,
	    true)) != NULL) {
		s = ucl_object_typed_new(UCL_OBJECT);
		ucl_array_append(l, s);
		put(s, "id", ucl_object_fromstring(ucl_str(st, "id")));
		if (ucl_str(st, "name") != NULL)
			put(s, "name", ucl_object_fromstring(ucl_str(st,
			    "name")));
		if ((v = ucl_object_lookup(st, "job")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			put(j, "kind", ucl_object_fromstring(ucl_str(v,
			    "kind")));
			xit = NULL;
			while ((x = ucl_object_iterate(ucl_object_lookup(v,
			    "field"), &xit, true)) != NULL) {
				const char	*k = ucl_str(x, "name");

				if (ucl_object_lookup(x, "number") != NULL)
					put(j, k, ucl_object_fromint(strtoll(
					    ucl_object_tostring_forced(
					    ucl_object_lookup(x, "number")),
					    NULL, 10)));
				else if (ucl_object_lookup(x, "flag") != NULL)
					put(j, k, ucl_object_frombool(
					    ucl_flag(x, "flag")));
				else if (ucl_str(x, "json") != NULL) {
					p = ucl_parser_new(
					    UCL_PARSER_NO_IMPLICIT_ARRAYS |
					    UCL_PARSER_DISABLE_MACRO);
					m = ucl_parser_add_string(p, ucl_str(x,
					    "json"), 0) ? ucl_parser_get_object(
					    p) : NULL;
					ucl_parser_free(p);
					if (m == NULL) {
						snprintf(why, len, "step %s: "
						    "%s's json is not JSON",
						    ucl_str(st, "id"), k);
						ucl_object_unref(j);
						ucl_object_unref(w);
						return (NULL);
					}
					put(j, k, m);
				} else
					put(j, k, ucl_object_fromstring(
					    ucl_str(x, "text") != NULL ?
					    ucl_str(x, "text") : ""));
			}
			put(s, "job", j);
		} else if ((v = ucl_object_lookup(st, "notify")) != NULL)
			put(s, "notify", ucl_object_copy(v));
		else if ((v = ucl_object_lookup(st, "approval")) != NULL)
			put(s, "approval", ucl_object_copy(v));
		else if (ucl_str(st, "arcana") != NULL)
			put(s, "arcana", ucl_object_fromstring(ucl_str(st,
			    "arcana")));
		else if (ucl_str(st, "read") != NULL)
			put(s, "read", ucl_object_fromstring(ucl_str(st,
			    "read")));
		if ((v = ucl_object_lookup(st, "when")) != NULL) {
			j = ucl_object_typed_new(UCL_OBJECT);
			for (size_t i = 0; i < nitems(tests); i++)
				if (ucl_str(v, tests[i]) != NULL)
					put(j, tests[i], ucl_object_fromstring(
					    ucl_str(v, tests[i])));
			put(s, "when", j);
		}
		if (ucl_str(st, "on-fail") != NULL)
			put(s, "on_fail", ucl_object_fromstring(ucl_str(st,
			    "on-fail")));
	}
	put(w, "every", ucl_object_fromint(ucl_object_toint(ucl_object_lookup(
	    y, "every"))));
	/* The events in their places' order. */
	l = ucl_object_typed_new(UCL_ARRAY);
	for (int64_t i = 0; i < 8; i++) {
		it = NULL;
		while ((v = ucl_object_iterate(ucl_object_lookup(y, "on"), &it,
		    true)) != NULL && ucl_object_toint(ucl_object_lookup(v,
		    "index")) != i)
			;
		if (v == NULL)
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		ucl_array_append(l, e);
		put(e, "event", ucl_object_fromstring(ucl_str(v, "event")));
		m = ucl_object_typed_new(UCL_OBJECT);
		if (ucl_object_lookup(v, "match") != NULL)
			put(e, "match", m);
		else
			ucl_object_unref(m);
		xit = NULL;
		while ((x = ucl_object_iterate(ucl_object_lookup(v, "match"),
		    &xit, true)) != NULL) {
			ucl_object_t	*val;

			if ((val = typed_of(x, "value")) == NULL) {
				snprintf(why, len, "event %s: %s's json is not "
				    "JSON", ucl_str(v, "event"), ucl_str(x,
				    "name"));
				ucl_object_unref(l);
				ucl_object_unref(w);
				return (NULL);
			}
			put(m, ucl_str(x, "name"), val);
		}
	}
	put(w, "on", l);
	put(w, "destructive", ucl_object_frombool(ucl_flag(y, "destructive")));
	return (w);
}

/* An entry without what the console says of it (when it changed, which
 * steps destroy). */
static ucl_object_t *
wf_config(const ucl_object_t *y)
{
	ucl_object_t		*c;
	const ucl_object_t	*s;
	ucl_object_iter_t	 it = NULL;

	c = ucl_object_copy(y);
	(void)ucl_object_delete_key(c, "changed");
	while ((s = ucl_object_iterate(ucl_object_lookup(c, "step"), &it,
	    true)) != NULL)
		(void)ucl_object_delete_key((ucl_object_t *)(uintptr_t)s,
		    "destroys");
	return (c);
}

static const ucl_object_t *
wf_entry(const ucl_object_t *list, const char *id)
{
	const ucl_object_t	*e;
	ucl_object_iter_t	 it = NULL;

	while ((e = ucl_object_iterate(list, &it, true)) != NULL)
		if (ucl_str(e, "id") != NULL && strcmp(ucl_str(e, "id"), id) ==
		    0)
			return (e);
	return (NULL);
}

/* Check both the workflow being replaced and the one taking its place. */
static int
wf_stage(const struct principal *p, ucl_object_t *edits, const char *id,
    bool existing, const ucl_object_t *y, char *why, size_t len)
{
	const ucl_object_t	*old;
	const char		*bad;
	ucl_object_t		*edit, *in, *next = NULL;
	int			 status;

	old = wf_entry(ucl_object_lookup(wf_view.doc, "workflows"), id);
	if (existing != (old != NULL)) {
		snprintf(why, len, "the workflow id is already in use or "
		    "the entry changed: read the workflows again");
		return (409);
	}
	if (old != NULL && (status = wf_may(p, old, NULL, why, len)) != 0)
		return (status);
	if (y != NULL) {
		if ((in = wf_of_yang(y, why, len)) == NULL)
			return (400);
		next = wf_check(in, &bad);
		ucl_object_unref(in);
		if (next == NULL) {
			snprintf(why, len, "%s", bad);
			return (400);
		}
		if ((status = wf_may(p, next, NULL, why, len)) != 0) {
			ucl_object_unref(next);
			return (status);
		}
		wf_author_set(next, p);
	}
	edit = ucl_object_typed_new(UCL_OBJECT);
	if (old != NULL)
		put(edit, "before", ucl_object_copy(old));
	if (next != NULL)
		put(edit, "after", next);
	put(edits, id, edit);
	return (0);
}

/* Stage the whole batch on the loop, including the entries it was based on. */
int
workflows_yang_changes(struct http_request *req, const ucl_object_t *was,
    const ucl_object_t *now, ucl_object_t **changes, char *why, size_t len)
{
	const ucl_object_t	*wl, *nl, *e, *o;
	ucl_object_t		*edits, *a, *b;
	ucl_object_iter_t	 it;
	struct principal	 p;
	const char		*id, *match;
	int			 status = 0;
	bool			 same;

	if (wf_view.doc == NULL) {
		snprintf(why, len, "cannot read %s", WF_FILE);
		return (500);
	}
	req_principal(req, &p);
	acl_refresh();
	refs_copy();
	wl = ucl_object_lookup(was, "workflow");
	nl = ucl_object_lookup(now, "workflow");
	edits = ucl_object_typed_new(UCL_OBJECT);
	it = NULL;
	while (status == 0 && (e = ucl_object_iterate(nl, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		if ((o = wf_entry(wl, id)) != NULL) {
			a = wf_config(o);
			b = wf_config(e);
			same = ucl_object_compare(a, b) == 0;
			ucl_object_unref(a);
			ucl_object_unref(b);
			if (same)
				continue;
		}
		status = wf_stage(&p, edits, id, o != NULL, e, why, len);
	}
	it = NULL;
	while (status == 0 && (o = ucl_object_iterate(wl, &it, true)) != NULL) {
		id = ucl_str(o, "id");
		if (wf_entry(nl, id) == NULL)
			status = wf_stage(&p, edits, id, true, NULL, why, len);
	}
	if (status != 0 || edits->len == 0) {
		ucl_object_unref(edits);
		return (status);
	}
	*changes = ucl_object_typed_new(UCL_OBJECT);
	put(*changes, "author", principal_record(&p));
	put(*changes, "acl", ucl_object_fromint((int64_t)acl_generation()));
	put(*changes, "edits", edits);
	if (http_request_header(req, "if-match", &match) &&
	    strcmp(match, "*") != 0)
		put(*changes, "expected", ucl_object_copy(wf_view.doc));
	return (0);
}

/* Keep each unaffected entry and check the limit on the finished list. */
static int
wf_merge(ucl_object_t *top, const ucl_object_t *edits, char *why, size_t len)
{
	const ucl_object_t	*list, *e, *edit, *old, *next;
	ucl_object_t		*keep;
	ucl_object_iter_t	 it = NULL;
	const char		*id;

	list = ucl_object_lookup(top, "workflows");
	while ((edit = ucl_object_iterate(edits, &it, true)) != NULL) {
		old = ucl_object_lookup(edit, "before");
		e = wf_entry(list, ucl_object_key(edit));
		if ((old == NULL) != (e == NULL) || (e != NULL &&
		    ucl_object_compare(old, e) != 0)) {
			snprintf(why, len, "a workflow changed while checking "
			    "the edit: read the workflows again");
			return (409);
		}
	}
	keep = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((e = ucl_object_iterate(list, &it, true)) != NULL) {
		id = ucl_str(e, "id");
		edit = id != NULL ? ucl_object_lookup(edits, id) : NULL;
		next = edit != NULL ? ucl_object_lookup(edit, "after") : e;
		if (next != NULL)
			ucl_array_append(keep, ucl_object_copy(next));
	}
	it = NULL;
	while ((edit = ucl_object_iterate(edits, &it, true)) != NULL)
		if (ucl_object_lookup(edit, "before") == NULL && (next =
		    ucl_object_lookup(edit, "after")) != NULL)
			ucl_array_append(keep, ucl_object_copy(next));
	if (ucl_array_size(keep) > WF_MAX) {
		ucl_object_unref(keep);
		snprintf(why, len, "%d workflows at most", WF_MAX);
		return (409);
	}
	put(top, "workflows", keep);
	return (0);
}

int
workflows_save(const ucl_object_t *changes, char *why, size_t len)
{
	struct store_lock	 lock;
	struct principal	 p;
	ucl_object_t		*top;
	const ucl_object_t	*edits, *expected, *edit, *w;
	ucl_object_iter_t	 it = NULL;
	const char		*verb, *name;
	uint64_t		 generation;
	int			 status;

	if (!store_lock_take(&lock, WF_STORE_LOCK)) {
		snprintf(why, len, "could not lock the workflows");
		return (503);
	}
	top = NULL;
	edits = ucl_object_lookup(changes, "edits");
	expected = ucl_object_lookup(changes, "expected");
	generation = (uint64_t)ucl_object_toint(ucl_object_lookup(changes,
	    "acl"));
	if (!principal_of_record(ucl_object_lookup(changes, "author"), &p) ||
	    principal_console_writer(&p, &lock) < CROLE_OPERATOR) {
		snprintf(why, len, "the caller can no longer change workflows");
		status = 403;
	} else if ((top = wf_load()) == NULL) {
		snprintf(why, len, "cannot read %s", WF_FILE);
		status = 500;
	} else if (expected != NULL && ucl_object_compare(expected, top) != 0) {
		snprintf(why, len, "the workflows changed since the given tag");
		status = 412;
	} else if ((status = wf_merge(top, edits, why, len)) == 0) {
		if (generation != acl_generation()) {
			snprintf(why, len, "access changed while checking "
			    "the workflows");
			status = 409;
		} else if (store_lock_save(&lock, WF_FILE, top) != 0) {
			snprintf(why, len, "%s could not be written", WF_FILE);
			status = 500;
		}
	}
	ucl_object_unref(top);
	store_lock_give(&lock);
	while (status == 0 && (edit = ucl_object_iterate(edits, &it, true)) !=
	    NULL) {
		verb = ucl_object_lookup(edit, "before") != NULL ?
		    "changed" : "made";
		if ((w = ucl_object_lookup(edit, "after")) == NULL) {
			w = ucl_object_lookup(edit, "before");
			verb = "deleted";
		}
		name = ucl_str(w, "name");
		log_msg(LOG_NOTICE, "workflow %s %s: %s", ucl_object_key(edit),
		    verb, name != NULL ? name : "");
	}
	return (status);
}

/* Prepare a manual run for the task that records and launches it. */
int
workflows_run_changes(struct http_request *req, const char *wid,
    const ucl_object_t *input, ucl_object_t **changes, char *why, size_t len)
{
	ucl_object_t		*params;
	const ucl_object_t	*p;
	ucl_object_iter_t	 it = NULL;
	int			 rc;

	acl_refresh();
	refs_copy();
	params = ucl_object_typed_new(UCL_OBJECT);
	while ((p = ucl_object_iterate(ucl_object_lookup(input, "param"), &it,
	    true)) != NULL)
		if (ucl_str(p, "name") != NULL)
			put(params, ucl_str(p, "name"), ucl_object_fromstring(
			    ucl_str(p, "value") != NULL ? ucl_str(p, "value") :
			    ""));
	rc = wf_prepare_run(req, wid, ucl_object_lookup(input, "host"), params,
	    changes, why, len);
	ucl_object_unref(params);
	return (rc);
}

int
workflows_run_save(const ucl_object_t *changes, ucl_object_t **out, char *why,
    size_t len)
{
	struct principal	 p;
	const char		*bad;
	uint32_t		 n;
	int			 status;

	hosts_acting(&p);
	n = run_start(ucl_object_lookup(changes, "workflow"),
	    ucl_object_lookup(changes, "hosts"), ucl_object_lookup(changes,
	    "params"), NULL, "hand", &p, (uint64_t)ucl_object_toint(
	    ucl_object_lookup(changes, "acl")), &status, &bad);
	if (n == 0) {
		snprintf(why, len, "%s", bad);
		return (status);
	}
	*out = ucl_object_typed_new(UCL_OBJECT);
	put(*out, "run", ucl_object_fromint(n));
	return (0);
}

/* A time of runs.json's (seconds, a fraction of one maybe) as a leaf. */
static void
time_into(ucl_object_t *o, const char *key, const ucl_object_t *v)
{

	if (v != NULL && ucl_object_todouble(v) > 0)
		put(o, key, yang_time(ucl_object_todouble(v)));
}

/* Older runs may have kept the sender, chat and agent's reply in an error. */
static const char *
run_error(const char *error, char *buf, size_t len)
{
	static const char tg[] = "Telegram: ";
	static const char after_mail[] = "; Telegram: ";
	const char	*detail;

	if (error == NULL)
		return (NULL);
	if (strncmp(error, tg, sizeof(tg) - 1) == 0)
		detail = error + sizeof(tg) - 1;
	else if (strncmp(error, "mail: ", 6) == 0 &&
	    (detail = strstr(error, after_mail)) != NULL)
		detail += sizeof(after_mail) - 1;
	else
		return (error);
	if (strncmp(detail, "chat ", 5) != 0 &&
	    strncmp(detail, "no host ", 8) != 0)
		return (error);
	snprintf(buf, len, "%.*s%s", (int)(detail - error), error,
	    TELEGRAM_DELIVERY_ERROR);
	return (buf);
}

static ucl_object_t *
run_trace(const ucl_object_t *trace)
{
	ucl_object_t	*copy, *out;
	const char	*error;
	char		 buf[600];

	error = run_error(ucl_str(trace, "not_sent"), buf, sizeof(buf));
	if (error != buf || ucl_str(trace, "via") == NULL)
		return (json_text(trace));
	copy = ucl_object_copy(trace);
	put(copy, "not_sent", ucl_object_fromstring(error));
	out = json_text(copy);
	ucl_object_unref(copy);
	return (out);
}

/* A run as its entry of arcana-console's run list, its traces when it
 * has them. */
static ucl_object_t *
run_yang(const ucl_object_t *r)
{
	static const char *const strs[] = { "workflow", "name", "trigger",
	    "state" };
	static const char *const sstrs[] = { "state", "title", "detail" };
	ucl_object_t		*o, *l, *e, *hl, *sl, *s;
	const ucl_object_t	*v, *h, *st, *x;
	const char		*error;
	ucl_object_iter_t	 it, hit, sit;
	char			 num[24], buf[600];

	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "id", ucl_object_fromint(ucl_object_toint(ucl_object_lookup(r,
	    "id"))));
	for (size_t i = 0; i < nitems(strs); i++)
		if (ucl_str(r, strs[i]) != NULL)
			put(o, strs[i], ucl_object_fromstring(ucl_str(r,
			    strs[i])));
	if (ucl_str(r, "started_by") != NULL)
		put(o, "started-by", ucl_object_fromstring(ucl_str(r,
		    "started_by")));
	time_into(o, "started", ucl_object_lookup(r, "started"));
	time_into(o, "ended", ucl_object_lookup(r, "ended"));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(r, "params"), &it,
	    true)) != NULL) {
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "name", ucl_object_fromstring(ucl_object_key(v)));
		put(e, "value", ucl_object_fromstring(
		    ucl_object_tostring_forced(v)));
		ucl_array_append(l, e);
	}
	put_list(o, "param", l);
	if ((v = ucl_object_lookup(r, "event")) != NULL)
		put(o, "event", json_text(v));
	if (ucl_flag(r, "cancel"))
		put(o, "cancel", ucl_object_frombool(true));
	l = ucl_object_typed_new(UCL_ARRAY);
	it = NULL;
	while ((v = ucl_object_iterate(ucl_object_lookup(r, "approved"), &it,
	    true)) != NULL) {
		const ucl_object_t	*y;
		ucl_object_iter_t	 yit = NULL;
		bool			 dup = false;

		if (ucl_str(v, "step") == NULL)
			continue;
		while ((y = ucl_object_iterate(l, &yit, true)) != NULL)
			dup = dup || strcmp(ucl_str(y, "step"), ucl_str(v,
			    "step")) == 0;
		if (dup)
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "step", ucl_object_fromstring(ucl_str(v, "step")));
		if (ucl_str(v, "by") != NULL)
			put(e, "by", ucl_object_fromstring(ucl_str(v, "by")));
		time_into(e, "at", ucl_object_lookup(v, "at"));
		ucl_array_append(l, e);
	}
	put_list(o, "approved", l);
	hl = ucl_object_typed_new(UCL_ARRAY);
	hit = NULL;
	while ((h = ucl_object_iterate(ucl_object_lookup(r, "hosts"), &hit,
	    true)) != NULL) {
		e = ucl_object_typed_new(UCL_OBJECT);
		put(e, "id", ucl_object_fromstring(ucl_str(h, "id")));
		if (ucl_str(h, "name") != NULL)
			put(e, "name", ucl_object_fromstring(ucl_str(h, "name")));
		if (ucl_str(h, "state") != NULL)
			put(e, "state", ucl_object_fromstring(ucl_str(h,
			    "state")));
		sl = ucl_object_typed_new(UCL_ARRAY);
		sit = NULL;
		while ((st = ucl_object_iterate(ucl_object_lookup(h, "steps"),
		    &sit, true)) != NULL) {
			s = ucl_object_typed_new(UCL_OBJECT);
			put(s, "id", ucl_object_fromstring(ucl_str(st, "id")));
			for (size_t i = 0; i < nitems(sstrs); i++)
				if (ucl_str(st, sstrs[i]) != NULL)
					put(s, sstrs[i], ucl_object_fromstring(
					    ucl_str(st, sstrs[i])));
			error = run_error(ucl_str(st, "error"), buf,
			    sizeof(buf));
			if (error != NULL)
				put(s, "error", ucl_object_fromstring(error));
			if ((x = ucl_object_lookup(st, "job")) != NULL) {
				/* uint64: a string, RFC 7951's. */
				snprintf(num, sizeof(num), "%ju",
				    (uintmax_t)ucl_object_toint(x));
				put(s, "job", ucl_object_fromstring(num));
			}
			time_into(s, "started", ucl_object_lookup(st,
			    "started"));
			time_into(s, "ended", ucl_object_lookup(st, "ended"));
			if ((x = ucl_object_lookup(st, "trace")) != NULL)
				put(s, "trace", run_trace(x));
			ucl_array_append(sl, s);
		}
		put_list(e, "step", sl);
		ucl_array_append(hl, e);
	}
	put_list(o, "host", hl);
	return (o);
}

struct run_read {
	struct task		 task;
	ucl_object_t		*top, *full;
	const ucl_object_t	*entry;
	uint32_t		 one;
	bool			 tenant_user;
};

static int
runs_read_run(struct task *task)
{
	struct run_read	*w = (struct run_read *)task;

	w->top = runs_load();
	if (w->top != NULL && w->one != 0 &&
	    (w->entry = run_entry(w->top, w->one)) != NULL &&
	    run_readable(&task->who, w->entry, ROLE_VIEWER, w->tenant_user))
		w->full = run_full(w->entry, w->one);
	return (WEB_OK);
}

bool
runs_read(struct http_request *req, uint32_t one)
{
	struct run_read	*w = req->run_read;

	if (w != NULL && task_finished(&w->task))
		return (true);
	http_request_sleep(req);
	if (w == NULL) {
		w = xcalloc(1, sizeof(*w));
		req->run_read = w;
		w->one = one;
		task_create(&w->task, runs_read_run);
		task_bind_request(&w->task, req);
		w->tenant_user = w->task.who.kind == P_USER &&
		    user_tenant(w->task.who.name)[0] != '\0';
		task_run(&w->task);
	}
	return (false);
}

void
runs_read_free(struct http_request *req)
{
	struct run_read	*w = req->run_read;

	if (w == NULL || !task_finished(&w->task))
		return;
	task_destroy(&w->task);
	ucl_object_unref(w->top);
	ucl_object_unref(w->full);
	free(w);
	req->run_read = NULL;
}

/* Filter the saved index using the caller's current access. */
ucl_object_t *
runs_yang(struct http_request *req)
{
	struct run_read		*w = req->run_read;
	ucl_object_t		*o, *l;
	const ucl_object_t	*r;
	ucl_object_iter_t	 it = NULL;
	struct principal	 p;
	bool			 tenant_user;

	req_principal(req, &p);
	tenant_user = p.kind == P_USER && user_tenant(p.name)[0] != '\0';
	l = ucl_object_typed_new(UCL_ARRAY);
	while (w->top != NULL && (r = ucl_object_iterate(ucl_object_lookup(
	    w->top, "runs"), &it, true)) != NULL)
		if (run_readable(&p, r, ROLE_VIEWER, tenant_user))
			ucl_array_append(l, run_yang(r == w->entry &&
			    w->full != NULL ? w->full : r));
	o = ucl_object_typed_new(UCL_OBJECT);
	put(o, "run", l);
	return (o);
}
