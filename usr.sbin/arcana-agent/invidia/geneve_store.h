/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _GENEVE_STORE_H_
#define	_GENEVE_STORE_H_

#include <sys/stat.h>

#include <stddef.h>

#define	GENEVE_RECEIPT_WORDS	16
#define	GENEVE_RECEIPT_TAG_SIZE	(sizeof("arcana-geneve-") + 32)

enum geneve_receipt_mode {
	GENEVE_RECEIPT_LIVE,
	GENEVE_RECEIPT_BOOT,
	GENEVE_RECEIPT_RETIRING
};

struct geneve_receipt {
	enum geneve_receipt_mode	mode;
	unsigned			index;
	char				tag[GENEVE_RECEIPT_TAG_SIZE];
	const char			*args[GENEVE_RECEIPT_WORDS];
	struct stat			version;
};

struct work;

/*
 * Read returns 1 for absence, 0 for a valid record and -1 for ambiguity
 * or invalid data. Arguments and listed names belong to the work.
 * Save with a NULL version requires absence. Remove requires a version
 * from a successful read. An I/O error after publication can leave a
 * visible change, so a caller must reread before using it for recovery.
 */
int		 geneve_receipt_read(struct work *, const char *,
		    struct geneve_receipt *);
const char	*geneve_receipt_save(struct work *, const char *,
		    const struct geneve_receipt *, const struct stat *);
const char	*geneve_receipt_remove(struct work *, const char *,
		    const struct stat *);
const char	*geneve_receipt_list(struct work *, const char ***, size_t *);
const char	*geneve_receipt_space(struct work *);
int		 geneve_lifecycle_lock(struct work *, bool);

#endif /* !_GENEVE_STORE_H_ */
