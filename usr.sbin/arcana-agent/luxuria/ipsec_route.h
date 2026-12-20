/* SPDX-License-Identifier: BSD-2-Clause */

bool	ipsec_pretty(struct work *, const char *, const char *, ucl_object_t *,
	    const char *);
bool	ipsec_route_pending(const struct ipsec_route_change *);
void	ipsec_route_release(struct ipsec_route_change *);
