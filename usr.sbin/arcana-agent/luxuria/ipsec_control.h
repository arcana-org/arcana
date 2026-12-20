/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_CONTROL_H_
#define	_IPSEC_CONTROL_H_

#include <sys/types.h>
#include <sys/time.h>

#include <stdbool.h>
#include <stdint.h>
#include <ucl.h>

struct arc_job_spec;
struct work;

struct ipsec_daemon {
	pid_t		pid;
	struct timeval	start;
};

enum ipsec_control_result {
	IPSEC_CONTROL_UNSENT,	/* no command bytes sent */
	IPSEC_CONTROL_REJECTED,	/* explicit failure reply */
	IPSEC_CONTROL_UNKNOWN,	/* send attempted, outcome unverified */
	IPSEC_CONTROL_OK,	/* complete success reply */
};

enum ipsec_control_action {
	IPSEC_LOAD,
	IPSEC_UNLOAD,
	IPSEC_INITIATE,
	IPSEC_TERMINATE,
};

int	ipsec_control_jid(struct work *);
bool	ipsec_daemon_read(struct work *, struct ipsec_daemon *);
bool	ipsec_daemon_same(const struct ipsec_daemon *,
	    const struct ipsec_daemon *);
ucl_object_t *ipsec_control_list(struct work *, const struct ipsec_daemon *,
	    const char *);
enum ipsec_control_result
	ipsec_control(struct work *, const struct arc_job_spec *,
	    enum ipsec_control_action, uint32_t, const struct ipsec_daemon *);

#endif /* !_IPSEC_CONTROL_H_ */
