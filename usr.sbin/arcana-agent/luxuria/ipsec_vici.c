/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Receive only event hints from strongSwan's VICI stream. See
 * src/libcharon/plugins/vici/README.md in strongSwan for the framing.
 * No event data is evidence of a current SA or an endpoint address.
 */
#include <sys/param.h>
#include <sys/endian.h>
#include <sys/socket.h>

#include <errno.h>
#include <string.h>
#include <strings.h>

#include "ipsec_vici.h"

#define	VICI_MAX	(512U * 1024U)
#define	EVENT_REGISTER	3
#define	EVENT_CONFIRM	5
#define	EVENT		7

static const char *const events[] = {
	"ike-updown", "ike-rekey", "ike-update", "child-updown", "child-rekey"
};

/* One nonblocking write. Close on a short write, never replay a prefix. */
int
ipsec_vici_subscribe(int fd)
{
	uint8_t	 buf[nitems(events) * sizeof(((struct ipsec_vici *)0)->header)];
	size_t	 i, len, n;

	n = 0;
	for (i = 0; i < nitems(events); i++) {
		len = strlen(events[i]);
		if (len + 6 > sizeof(buf) - n)
			return (-1);
		be32enc(buf + n, len + 2);
		buf[n + 4] = EVENT_REGISTER;
		buf[n + 5] = len;
		memcpy(buf + n + 6, events[i], len);
		n += len + 6;
	}
	return (send(fd, buf, n, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)n ?
	    0 : -1);
}

bool
ipsec_vici_ready(const struct ipsec_vici *s)
{

	return (s->confirmed == nitems(events));
}

static bool
known(const uint8_t *name, size_t len)
{
	size_t	i;

	for (i = 0; i < nitems(events); i++)
		if (strlen(events[i]) == len && memcmp(name, events[i], len) == 0)
			return (true);
	return (false);
}

/*
 * Keep only the length, type and name across reads. Count unnamed
 * confirmations separately, as events can arrive during subscription.
 * A complete event is a wakeup, however many fit into this read.
 */
static int
consume(struct ipsec_vici *s, const uint8_t *p, size_t n)
{
	uint32_t	 len;
	size_t		 skip, name;
	int		 wake;

	wake = 0;
	while (n != 0) {
		if (s->remaining != 0) {
			skip = MIN(n, s->remaining);
			n -= skip;
			p += skip;
			s->remaining -= skip;
			if (s->remaining == 0)
				wake = 1;
			continue;
		}
		s->header[s->used++] = *p++;
		n--;
		if (s->used < 4)
			continue;
		len = be32dec(s->header);
		if (len == 0 || len > VICI_MAX)
			return (-1);
		if (s->used == 4)
			continue;
		if (s->header[4] == EVENT_CONFIRM) {
			if (len != 1 || ipsec_vici_ready(s))
				return (-1);
			s->confirmed++;
			s->used = 0;
			continue;
		}
		/* EVENT_UNKNOWN and all non-event traffic fail closed. */
		if (s->header[4] != EVENT || len < 3)
			return (-1);
		if (s->used == 5)
			continue;
		name = s->header[5];
		if (name == 0 || name > sizeof(s->header) - 6 || name + 2 > len)
			return (-1);
		if (s->used < name + 6)
			continue;
		if (!known(s->header + 6, name))
			return (-1);
		s->used = 0;
		s->remaining = len - name - 2;
		if (s->remaining == 0)
			wake = 1;
	}
	return (wake);
}

/* Bound each poll turn. A failed stream must be closed and replaced. */
int
ipsec_vici_read(int fd, struct ipsec_vici *s)
{
	uint8_t	 buf[8192];
	ssize_t	 n;
	int	 rc;

	n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return (0);
	rc = n > 0 ? consume(s, buf, (size_t)n) : -1;
	if (n > 0)
		explicit_bzero(buf, (size_t)n);
	if (rc < 0)
		memset(s, 0, sizeof(*s));
	return (rc);
}
