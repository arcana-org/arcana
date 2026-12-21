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

#endif
