/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _IPSEC_VICI_H_
#define	_IPSEC_VICI_H_

#include <stdbool.h>
#include <stdint.h>

/* Zero for each connected stream. Never retain a VICI message body. */
struct ipsec_vici {
	uint32_t	 remaining;	/* body bytes to discard */
	uint8_t		 used;
	uint8_t		 confirmed;
	uint8_t		 header[6 + sizeof("child-updown") - 1];
};

int	ipsec_vici_subscribe(int);
int	ipsec_vici_read(int, struct ipsec_vici *);
bool	ipsec_vici_ready(const struct ipsec_vici *);

#endif /* !_IPSEC_VICI_H_ */
