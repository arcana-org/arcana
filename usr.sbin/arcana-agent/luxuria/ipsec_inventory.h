/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_INVENTORY_H_
#define	_IPSEC_INVENTORY_H_

#include <stdbool.h>
#include <stdint.h>

struct arc_job_spec;

/* A private plan reserves both names without supplying a loaded parent. */
struct ipsec_reservation {
	char		parent[33], child[33];
	uint32_t	reqid;
};

/* One zero-initialized inventory for the main file and its whole glob.
 * Only the caller's inputs and fingerprints of names survive a scan. */
struct ipsec_inventory {
	const struct arc_job_spec	*spec;
	const char			*local_id;
	const char			*remote_id;
	unsigned			 parents;
	unsigned			 includes;
	unsigned			 names;
	uint64_t			 seen[512];
	bool				 new_parent;	/* managed file omitted */
	bool				 main_seen;
	bool				 failed;
};

bool	ipsec_transit_id(const char *);
bool	ipsec_distinct_id(const char *, const char *);
bool	ipsec_inventory_scan(struct ipsec_inventory *, char *, bool,
	    const struct ipsec_reservation *);
bool	ipsec_inventory_valid(const struct ipsec_inventory *);
bool	ipsec_route_disjoint(const struct arc_job_spec *, const char *,
	    const char *);

#endif /* !_IPSEC_INVENTORY_H_ */
