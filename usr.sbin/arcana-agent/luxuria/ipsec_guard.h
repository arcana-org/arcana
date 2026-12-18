/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef IPSEC_GUARD_H
#define	IPSEC_GUARD_H

#include <stdbool.h>
#include <stdint.h>

struct ipsec_guard;
struct work;

/*
 * Snapshot the selected VNET. With endpoints given, the target reqid
 * may be absent or have one mature ESP tunnel SA in each direction.
 * With no endpoints, the target reqid must be absent. The work owns
 * the snapshot. ipsec_guard_spis() takes SPIs in host byte order.
 */
const char	*ipsec_guard_read(struct work *, unsigned, const char *,
		    const char *, struct ipsec_guard **);
bool		 ipsec_guard_same(const struct ipsec_guard *,
		    const struct ipsec_guard *);
bool		 ipsec_guard_spis(const struct ipsec_guard *, uint32_t,
		    uint32_t);

/* Check an idle interface and verify retirement removed only its policies. */
bool		 ipsec_guard_idle(const struct ipsec_guard *, unsigned, bool);
bool		 ipsec_guard_retired(const struct ipsec_guard *,
		    const struct ipsec_guard *, unsigned, bool);

#endif
