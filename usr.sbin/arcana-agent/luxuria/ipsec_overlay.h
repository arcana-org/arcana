/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_OVERLAY_H_
#define	_IPSEC_OVERLAY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define	IPSEC_OVERLAY_NAME	"arcana.route.%u.conf"

/* Outside the only accepted strongSwan include, the .conf glob. */
#define	IPSEC_TRANSIT_NAME	"arcana.route.%u.vici"
#define	IPSEC_CLONE_NAME	".arcana.clone.%u"
#define	IPSEC_ADDRESS_FENCE	".arcana.address.%u"
#define	IPSEC_ADDRESS_INTENT	".arcana.intent.%u"
#define	IPSEC_RETIREMENT_NAME	".arcana.retire.%u"
#define	IPSEC_CLONE_MARKER	"# arcana managed clone\n"

#define	IPSEC_BOOT_MAX	128

struct work;
struct ipsec_overlay;

/*
 * The snapshot belongs to the work. A missing conf.d yields no snapshot.
 * A missing file in an existing conf.d yields a snapshot with NULL text.
 * Before removing a file the caller must validate its complete rendering.
 * Retain the snapshot even on an apply error for checked undo.
 */
const char	*ipsec_overlay_encode(struct work *, const char *, const char *);
bool		 ipsec_overlay_decode(char *);
const char	*ipsec_overlay_ids(struct work *, uint32_t *, size_t *);
const char	*ipsec_overlay_read(struct work *, uint32_t, bool,
		    struct ipsec_overlay **, const char **);
const char	*ipsec_overlay_clone_read(struct work *,
		    const struct ipsec_overlay *, uint32_t,
		    struct ipsec_overlay **, const char **);
const char	*ipsec_overlay_fence_read(struct work *,
		    const struct ipsec_overlay *, uint32_t,
		    struct ipsec_overlay **, const char **);
const char	*ipsec_overlay_intent_read(struct work *,
		    const struct ipsec_overlay *, uint32_t,
		    struct ipsec_overlay **, const char **);
const char	*ipsec_overlay_retirement_read(struct work *,
		    const struct ipsec_overlay *, uint32_t,
		    struct ipsec_overlay **, const char **);
const char	*ipsec_overlay_receipt_write(struct work *, struct ipsec_overlay *,
		    const char *);
const char	*ipsec_overlay_name(const struct ipsec_overlay *);
bool		 ipsec_overlay_private(const struct ipsec_overlay *);
bool		 ipsec_overlay_changed(const struct ipsec_overlay *);
int		 ipsec_overlay_dir(struct work *, const struct ipsec_overlay *);
int		 ipsec_overlay_parent(struct work *, const struct ipsec_overlay *);
const char	*ipsec_overlay_apply(struct work *, struct ipsec_overlay *,
		    const char *);
const char	*ipsec_overlay_finish(struct work *, struct ipsec_overlay *,
		    bool);

#endif /* !_IPSEC_OVERLAY_H_ */
