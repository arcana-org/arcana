/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Only the reconciliation worker owns VICI streams. Kernel hints and
 * registration changes wake it through a nonblocking pipe. An event is
 * never evidence for a write; route_run() repeats the complete check.
 */
#include <sys/param.h>
#include <sys/socket.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include "agent.h"
#include "ipsec_notify.h"
#include "ipsec_socket.h"
#include "ipsec_vici.h"
#include "ipsec_watch_store.h"

#define	SECOND_US	1000000ULL
#define	RETRY_US	(5 * SECOND_US)
#define	MAX_RETRY_US	(60 * SECOND_US)

static const char *endpoint;
static int wakefd[2] = { -1, -1 };

static struct subscription {
	struct ipsec_vici reader;
	int		fd;
	int		jid;
	uint64_t	next;
	uint64_t	retry;
	bool		degraded;
	bool		used;
	bool		seen;
} streams[IPSEC_WATCH_MAX];

void
ipsec_notify_init(const char *path)
{

	if (opts.ipsec_watch_s == 0)
		return;
	if (pipe2(wakefd, O_CLOEXEC | O_NONBLOCK) != 0) {
		logmsg(LOG_ERR, "IPsec watch pipe unavailable: %s", strerror(errno));
		opts.ipsec_watch_s = 0;
		return;
	}
	endpoint = path;
}

void
ipsec_watch_wake(void)
{
	int e;

	/* A full pipe is already a wakeup. Do not block a network reader. */
	e = errno;
	if (wakefd[1] != -1)
		(void)write(wakefd[1], "w", 1);
	errno = e;
}

static void
disconnect(struct subscription *s, bool failed)
{

	if (s->fd != -1)
		close(s->fd);
	s->fd = -1;
	memset(&s->reader, 0, sizeof(s->reader));
	if (!failed)
		return;
	if (!s->degraded)
		logmsg(LOG_WARNING, "IPsec VICI events unavailable for JID %d, "
		    "continuing periodic checks", s->jid);
	s->degraded = true;
	s->next = now_us() + s->retry;
	s->retry = MIN(2 * s->retry, MAX_RETRY_US);
}

/* Read a bounded amount, including any confirmation already queued
 * during a long sweep. A dead connection may have missed an event. */
static bool
read_stream(struct subscription *s, short events)
{
	int rc;

	rc = ipsec_vici_read(s->fd, &s->reader);
	if (rc < 0 || (events & (POLLHUP | POLLERR | POLLNVAL)) != 0 ||
	    (!ipsec_vici_ready(&s->reader) && now_us() >= s->next)) {
		disconnect(s, true);
		return (true);
	}
	if (ipsec_vici_ready(&s->reader)) {
		if (s->degraded)
			logmsg(LOG_NOTICE, "IPsec VICI events restored for JID %d",
			    s->jid);
		s->degraded = false;
		s->retry = RETRY_US;
	}
	return (rc > 0);
}

void
ipsec_notify_begin(void)
{
	size_t i;

	for (i = 0; i < nitems(streams); i++)
		streams[i].seen = false;
}

/* Only called for a current, root-checked registration. The socket of a
 * jail is obtained by an attached helper, never through a host pathname. */
void
ipsec_notify_listen(int jid)
{
	struct subscription *s, *empty;
	size_t i;

	if (endpoint == NULL)
		return;
	empty = NULL;
	for (i = 0; i < nitems(streams); i++) {
		s = &streams[i];
		if (!s->used)
			empty = s;
		else if (s->jid == jid)
			break;
	}
	if (i == nitems(streams)) {
		if (empty == NULL)
			return;
		s = empty;
		s->used = true;
		s->degraded = false;
		s->retry = RETRY_US;
		s->fd = -1;
		s->next = 0;
		s->jid = jid;
	}
	s->seen = true;
	if (s->fd != -1 || now_us() < s->next)
		return;
	s->fd = ipsec_event_socket(jid, endpoint);
	if (s->fd == -1 || ipsec_vici_subscribe(s->fd) != 0)
		disconnect(s, true);
	else
		s->next = now_us() + RETRY_US;
}

/* At most one sweep per second, even during a burst of child rekeys. */
void
ipsec_notify_wait(uint64_t start)
{
	struct pollfd fds[IPSEC_WATCH_MAX + 1];
	struct subscription *active[IPSEC_WATCH_MAX + 1], *s;
	uint64_t end, now, deadline;
	char buf[256];
	size_t i;
	int n, ret, timeout;
	bool wake;

	deadline = start + opts.ipsec_watch_s * SECOND_US;
	fds[0] = (struct pollfd){ .fd = wakefd[0], .events = POLLIN };
	n = 1;
	for (i = 0; i < nitems(streams); i++) {
		s = &streams[i];
		if (!s->used)
			continue;
		if (!s->seen) {
			disconnect(s, false);
			s->used = false;
		} else if (s->fd == -1)
			deadline = MIN(deadline, s->next);
		else {
			active[n] = s;
			fds[n++] = (struct pollfd){ .fd = s->fd,
			    .events = POLLIN };
		}
	}
	wake = false;
	while (!stop_asked()) {
		now = now_us();
		end = deadline;
		for (i = 1; i < (size_t)n; i++) {
			s = active[i];
			if (s->fd != -1 && !ipsec_vici_ready(&s->reader)) {
				if (now >= s->next)
					wake |= read_stream(s, 0);
				else
					end = MIN(end, s->next);
			}
		}
		if (wake)
			end = start + SECOND_US;
		if (now >= end)
			break;
		timeout = (int)((end - now + 999) / 1000);
		/* Once woken, don't spin reading a busy stream before the
		 * next check is due. Leave the bytes for the next pass. */
		ret = poll(fds, wake ? 0 : n, timeout);
		if (ret == -1 && errno != EINTR)
			break;
		if (ret <= 0)
			continue;
		if (fds[0].revents != 0) {
			(void)read(wakefd[0], buf, sizeof(buf));
			wake = true;
		}
		for (i = 1; i < (size_t)n; i++) {
			if (fds[i].revents != 0)
				wake |= read_stream(active[i], fds[i].revents);
		}
	}
}
