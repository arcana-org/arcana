/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_SOURCES_H_
#define	_IPSEC_SOURCES_H_

#include <stdbool.h>
#include <stdint.h>

struct arc_job_spec;
struct ipsec_overlay;
struct ipsec_sources;
struct work;

const char	*ipsec_sources_read(struct work *, const struct arc_job_spec *,
		    const struct ipsec_overlay *, const char *, const char *,
		    bool, struct ipsec_sources **);
const char	*ipsec_sources_check(struct work *, uint32_t,
		    const struct ipsec_overlay *, struct ipsec_sources *);

#endif /* !_IPSEC_SOURCES_H_ */
