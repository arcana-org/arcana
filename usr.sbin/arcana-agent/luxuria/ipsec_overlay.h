/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_OVERLAY_H_
#define	_IPSEC_OVERLAY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define	IPSEC_OVERLAY_NAME	"arcana.route.%u.conf"

#define	IPSEC_BOOT_MAX	128

struct work;
struct ipsec_overlay;

/*
 * The snapshot belongs to the work. A missing conf.d yields no snapshot.
 * A missing file in an existing conf.d yields a snapshot with NULL text.
 * Before removing a file the caller must validate its complete rendering.
 * Retain the snapshot even on an apply error for checked undo.
 */
const char	*ipsec_overlay_ids(struct work *, uint32_t *, size_t *);
const char	*ipsec_overlay_read(struct work *, uint32_t,
		    struct ipsec_overlay **, const char **);
int		 ipsec_overlay_dir(struct work *, const struct ipsec_overlay *);
const char	*ipsec_overlay_apply(struct work *, struct ipsec_overlay *,
		    const char *);
const char	*ipsec_overlay_finish(struct work *, struct ipsec_overlay *,
		    bool);

#endif /* !_IPSEC_OVERLAY_H_ */
