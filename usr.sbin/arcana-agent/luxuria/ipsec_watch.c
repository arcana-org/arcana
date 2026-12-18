/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * A confirmed registration authorizes only endpoint reconciliation.  No
 * address or SA is taken from a notification.  Check the host registry
 * again under change_lock before invoking the ordinary route-sync path.
 */
#include <sys/param.h>
#include <sys/socket.h>

#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_watch_store.h"
#include "ipsec_notify.h"

/*
 * Suppress repeated notices while a peer is down. Never include raw
 * program output, IKE identities or address data in the event stream.
 */
static void
report(const struct ipsec_watch_item *item, size_t i, bool failed, bool changed)
{
	static struct {
		char	digest[65];
		bool	failed;
	} last[IPSEC_WATCH_MAX];

	if (strcmp(last[i].digest, item->digest) != 0) {
		strlcpy(last[i].digest, item->digest, sizeof(last[i].digest));
		last[i].failed = false;
	}
	if (failed != last[i].failed || changed)
		logmsg(failed ? LOG_WARNING : LOG_NOTICE,
		    "IPsec %s%s%s: automatic tunnel reconciliation %s",
		    item->jail != NULL ? item->jail : "",
		    item->jail != NULL ? "/" : "", item->interface,
		    failed && item->pending != NULL ?
		    "failed, interrupted address change needs inspection" :
		    failed ? "failed, check binding and installed SAs" :
		    changed ? "updated endpoints" : "recovered");
	last[i].failed = failed;
}

static void
sweep(void)
{
	static bool			 warned;
	struct ipsec_watch_db		 db;
	const struct ipsec_watch_item	*item;
	struct work			 list, w;
	const char			*e;
	size_t				 i;
	bool				 changed;

	work_oom_clear();
	work_init(&list);
	e = ipsec_watch_read(&list, opts.ipsec_watch_file, &db);
	if (e != NULL && !warned)
		logmsg(LOG_WARNING, "IPsec endpoint watches suspended: %s", e);
	warned = e != NULL;
	for (i = 0; e == NULL && i < db.n && !changes_stopping(); i++) {
		/* A manual safe job has precedence for its whole wait. */
		if (pthread_mutex_trylock(&change_lock) != 0) {
			/* Preserve a hint that raced a pending job. */
			ipsec_watch_wake();
			break;
		}
		item = &db.items[i];
		work_oom_clear();
		work_init(&w);
		changed = false;
		e = ipsec_route_follow(&w, item, &changed);
		if (changed)
			(void)change_note(NULL);
		pthread_mutex_unlock(&change_lock);
		report(item, i, e != NULL, changed && e == NULL);
		work_free(&w);
		e = NULL;
	}
	work_free(&list);
	work_oom_clear();
}

static void *
worker(void *unused __unused)
{
	struct stat	sb;
	uint64_t	start;

	while (!stop_asked()) {
		start = now_us();
		ipsec_notify_begin();
		/* Installations with no registrations need no plugin or
		 * configuration directory. */
		if (!changes_stopping() &&
		    (lstat(opts.ipsec_watch_file, &sb) == 0 || errno != ENOENT))
			sweep();
		ipsec_notify_wait(start);
	}
	return (NULL);
}

void
ipsec_watch_start(void)
{
	pthread_t	 tid;
	int		 error;

	if (opts.ipsec_watch_s == 0)
		return;
	error = pthread_create(&tid, NULL, worker, NULL);
	if (error != 0) {
		logmsg(LOG_ERR, "IPsec endpoint watches disabled: %s",
		    strerror(error));
		opts.ipsec_watch_s = 0;
		return;
	}
	(void)pthread_detach(tid);
}
