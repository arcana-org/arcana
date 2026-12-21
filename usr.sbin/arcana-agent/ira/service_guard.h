/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _SERVICE_GUARD_H_
#define _SERVICE_GUARD_H_

#include <sys/types.h>
#include <stdint.h>

/*
 * Private to a single-threaded helper. A review is never serialized.
 * The caller supplies trusted host and policy observations at both ends,
 * with warnings in canonical order (empty string for none). The deadline
 * is absolute CLOCK_MONOTONIC time, in seconds.
 */
struct service_guard;
struct service_review {
	const char	*jail;
	const char	*service;
	const char	*warnings;
	uint64_t	 generation;
	int		 jid;
	time_t		 deadline;
};

int	service_guard_open(struct service_guard **, const struct service_review *);
void	service_guard_close(struct service_guard **);
int	service_guard_start(struct service_guard **, const struct service_review *);

/*
 * Scope is authenticated independently of the submission identifier.
 * dir is a pinned private directory on the host, never in the jail.
 * Acknowledged means that service(8) returned success. Verify the
 * resulting daemon independently before reporting it running.
 */
struct service_submission {
	const char	*console;
	const char	*tenant;
	const char	*owner;
	const char	*host;
	const char	*id;
};

enum service_outcome {
	SERVICE_UNKNOWN,
	SERVICE_REFUSED,
	SERVICE_ACKNOWLEDGED
};

int	service_submit(int, const struct service_submission *,
	    struct service_guard **, const struct service_review *,
	    enum service_outcome *);
int	service_lookup(int, const struct service_submission *, const char *,
	    const char *, enum service_outcome *);

#endif
