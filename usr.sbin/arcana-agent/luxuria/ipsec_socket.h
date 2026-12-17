/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _IPSEC_SOCKET_H_
#define	_IPSEC_SOCKET_H_

/* Connected, nonblocking local event stream.  A positive jid names a jail. */
int	ipsec_event_socket(int, const char *);

#endif /* !_IPSEC_SOCKET_H_ */
