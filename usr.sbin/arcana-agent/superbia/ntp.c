/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The NTP servers the host keeps time by: ntp.conf's lines between
 * arcana's marks, ntpd enabled and restarted.  An SD-WAN edge needs the
 * time for key rotation and for faults to line up (Mplify 119 §12.2.2).
 */

#include <sys/param.h>

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "agent.h"

#define	BEGIN	"# arcana: the NTP servers, set by the console; begin\n"
#define	END	"# arcana: end\n"

bool
ntp_server_ok(const char *s)
{
	size_t	i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 253)
		return (false);
	for (i = 0; s[i] != '\0'; i++)
		if (!isalnum((unsigned char)s[i]) && strchr(".-:", s[i]) == NULL)
			return (false);
	return (true);
}

/*
 * ntp.conf with the servers in arcana's block, or without the block;
 * ntpd enabled (persist) and restarted.
 */
int
do_ntp(struct work *w, const char *const *servers, size_t n, bool remove,
    bool persist, struct service_file_change *change, const char **errp)
{
	struct service_file_edit edit = {
		.service = "ntpd",
		.path = opts.ntp_conf,
		.backup = ".ntp.conf.was",
		.action = remove ? SERVICE_FILE_STOP_IF_DISABLED :
		    SERVICE_FILE_RESTART,
	};
	struct service_file_change local = { 0 };
	char		*old, *out, *body;
	size_t		 i;
	bool		 safe = change != NULL;

	if (!remove && n == 0) {
		*errp = "name a server at least, or say remove";
		return (-1);
	}
	for (i = 0; i < n; i++)
		if (!ntp_server_ok(servers[i])) {
			*errp = wfmt(w, "%s is not a server's name or address",
			    servers[i]);
			return (-1);
		}
	if (!safe)
		change = &local;
	if ((old = service_file_read(w, &edit, change, errp)) == NULL)
		return (-1);
	/* The block as it was, out; the new one at the end. */
	out = block_cut(w, old, BEGIN, END, NULL);
	if (!remove) {
		body = wstrdup(w, "");
		for (i = 0; i < n; i++)
			body = wfmt(w, "%sserver %s iburst\n", body, servers[i]);
		out = block_add(w, out, BEGIN, END, body);
	}
	if (persist && !remove) {
		edit.settings[0].key = "ntpd_enable";
		edit.settings[0].value = "YES";
	}
	return (service_file_update(w, &edit, out, change, safe, errp));
}
