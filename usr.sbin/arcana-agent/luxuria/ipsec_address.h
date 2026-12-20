/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_ADDRESS_H_
#define	_IPSEC_ADDRESS_H_

#include <stdbool.h>

struct work;
struct ipsec_address_change;

typedef const char *ipsec_address_record_fn(struct work *, void *, unsigned);

struct ipsec_address_link {
	const char	*interface;
	const char	*tag;		/* managed clones only */
	const char	*local;
	const char	*remote;
	unsigned	 index;
	unsigned	 reqid;
	unsigned	 mtu;
	unsigned	 fib;
	unsigned	 tunnelfib;
	int		 plan_lock;
	bool		 hide_addresses;
};

const char	*ipsec_address_check(const char *, const char *, const char *);
const char	*ipsec_address_tuple(struct work *, const char *const [], const char **);
const char	*ipsec_address_prepare(struct work *,
		    const struct ipsec_address_link *,
		    const char *, const char *, const char *, bool, unsigned,
		    struct ipsec_address_change **);
const char	*ipsec_address_proof(struct work *,
		    const struct ipsec_address_change *, const char *);
const char	*ipsec_address_checkpoint_proof(struct work *,
		    const struct ipsec_address_change *, const char *);
const char	*ipsec_address_unchanged(struct work *,
		    const struct ipsec_address_change *, bool);
const char	*ipsec_address_apply(struct work *, struct ipsec_address_change *,
		    ipsec_address_record_fn *, void *);
bool		 ipsec_address_attempted(const struct ipsec_address_change *);
const char	*ipsec_address_finish(struct work *,
		    const struct ipsec_address_change *, bool);

#endif
