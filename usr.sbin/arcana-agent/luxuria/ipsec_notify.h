/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _IPSEC_NOTIFY_H_
#define	_IPSEC_NOTIFY_H_

#include <stdint.h>

/* Configuration before any worker starts. */
void	ipsec_notify_init(const char *);
void	ipsec_notify_begin(void);
void	ipsec_notify_listen(int);
void	ipsec_notify_wait(uint64_t);

#endif /* !_IPSEC_NOTIFY_H_ */
