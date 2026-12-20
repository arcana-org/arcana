/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_WATCH_STORE_H_
#define	_IPSEC_WATCH_STORE_H_

#include <sys/types.h>
#include <sys/stat.h>

#include <stdbool.h>
#include <stdint.h>

#define	IPSEC_WATCH_MAX	32

struct work;

struct ipsec_watch_item {
	const char	*jail;		/* NULL for the host */
	const char	*conn;
	const char	*child;
	const char	*interface;
	const char	*digest;
	const char	*pending;	/* address transaction, if any */
	const char	*prepared;	/* pre-write proof, if retryable */
	uint32_t	 reqid;
};

struct ipsec_watch_db {
	size_t			 n;
	struct ipsec_watch_item	 items[IPSEC_WATCH_MAX];

	/* Read snapshot. A writer changes only n and items. */
	const char		*path;
	dev_t			 device;
	ino_t			 directory;
	struct stat		 before;
	bool			 exists;
};

const char	*ipsec_watch_read(struct work *, const char *,
		    struct ipsec_watch_db *);
const char	*ipsec_watch_save(struct work *, const char *,
		    const struct ipsec_watch_db *, bool);
int		 ipsec_binding_lock(int, const char *);
int		 ipsec_watch_lock(struct work *, const struct ipsec_watch_db *,
		    const char *);

const char	*ipsec_route_follow(struct work *, const struct ipsec_watch_item *,
		    bool *);

#endif /* !_IPSEC_WATCH_STORE_H_ */
