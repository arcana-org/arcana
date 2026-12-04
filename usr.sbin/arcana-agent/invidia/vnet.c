/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * An interface of the host given to a jail that has a network of its
 * own, or taken back from it: ifconfig(8) vnet and -vnet.  What is kept
 * is kept where jail(8) reads it, as vnet.interface of the jail in
 * jail.conf, so the jail has the interface again when it next starts.
 */

#include <stdio.h>
#include <string.h>

#include <jailconf.h>

#include "agent.h"

static int
move(struct work *w, const char *ifname, int jid, bool back,
    const char **errp)
{
	struct execres	 res;
	char		*argv[5];

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)ifname;
	argv[2] = (char *)(uintptr_t)(back ? "-vnet" : "vnet");
	argv[3] = wfmt(w, "%d", jid);
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	return (0);
}

int
do_if_vnet(struct work *w, const char *ifname, const char *jail, bool back,
    bool persist, struct if_vnet_change *change, const char **errp)
{
	struct cconf		 conf;
	const struct cjail	*cj;
	const struct arc_param	*p;
	struct jc_conf		 jc;
	struct jc_file		*f;
	struct jc_block		*b;
	const char		*e, *jroot;
	char			*newbuf, ebuf[512];
	size_t			 newlen, i;
	bool			 inside, edit, has;
	int			 jid, rc;

	/* The jail runs, with a network of its own: jail_getv(3) says so. */
	if (scope_enter(w, jail, errp) != 0)
		return (-1);
	jid = w->jid;
	jroot = w->jroot;
	inside = if_exists(w, ifname);
	/* The rest is the host's own doing. */
	w->jail = NULL;
	w->jid = 0;
	w->jroot = NULL;
	if (back && !inside) {
		*errp = wfmt(w, "the jail %s has no interface %s", jail, ifname);
		return (-1);
	}
	if (!back && !if_exists(w, ifname)) {
		*errp = inside ? wfmt(w, "the jail %s has %s already", jail,
		    ifname) : wfmt(w, "the host has no interface %s", ifname);
		return (-1);
	}

	rc = -1;
	edit = false;
	newbuf = NULL;
	newlen = 0;
	f = NULL;
	cj = NULL;
	memset(&jc, 0, sizeof(jc));
	if (persist) {
		conf_read(w, &conf);
		if ((cj = conf_jail(&conf, jail)) == NULL) {
			*errp = wfmt(w, "the jail %s is not defined in any "
			    "jail.conf: there is nowhere to keep it", jail);
			return (-1);
		}
		if (jc_load(&jc, cj->scope) == -1 || (b = jc_find(&jc, jail,
		    &f)) == NULL) {
			*errp = wfmt(w, "cannot find the block of the jail %s "
			    "in %s%s%s", jail, cj->scope, jc.error != NULL ?
			    ": " : "", jc.error != NULL ? jc.error : "");
			goto out;
		}
		/* What jail(8) reads there already stays as it is written. */
		p = cjail_param(cj, "vnet.interface");
		has = false;
		for (i = 0; p != NULL && i < p->values.n; i++)
			if (strcmp(p->values.v[i], ifname) == 0)
				has = true;
		if (has == back) {
			if (jc_edit(f, b, "vnet.interface", ifname, !back,
			    p != NULL ? p->values.v : NULL, p != NULL ?
			    p->values.n : 0, &newbuf, &newlen, ebuf,
			    sizeof(ebuf)) == -1) {
				*errp = wtext(w, wstrdup(w, ebuf));
				goto out;
			}
			wadopt(w, newbuf);
			if (!jc_verify(f->path, newbuf, newlen, jail,
			    "vnet.interface", ifname, !back)) {
				*errp = "the edited jail.conf does not check "
				    "out; nothing was changed";
				goto out;
			}
			edit = true;
			if (change != NULL) {
				change->path = wstrdup(w, f->path);
				change->before = wstrndup(w, f->buf, f->len);
				change->before_len = f->len;
				change->after = newbuf;
				change->after_len = newlen;
			}
		}
	}
	if (move(w, ifname, jid, back, errp) != 0)
		goto out;
	if (change != NULL) {
		change->ifname = ifname;
		change->jid = jid;
		change->jroot = jroot;
		change->live = true;
	}
	if (edit) {
		if (write_backup(w, f->path, f->buf, f->len, errp) != 0) {
			if (change == NULL)
				(void)move(w, ifname, jid, !back, &e);
			goto out;
		}
		if (change != NULL)
			change->write_attempted = true;
		if (jc_write(f->path, newbuf, newlen, ebuf, sizeof(ebuf)) != 0) {
			*errp = wtext(w, wstrdup(w, ebuf));
			if (change == NULL)
				(void)move(w, ifname, jid, !back, &e);
			goto out;
		}
		if (!verify_jail8(w, cj->scope, jail, "vnet.interface", ifname,
		    !back)) {
			*errp = wfmt(w, "jail(8) does not read the edited %s as "
			    "intended", f->path);
			if (change == NULL) {
				(void)jc_write(f->path, f->buf, f->len, ebuf,
				    sizeof(ebuf));
				(void)move(w, ifname, jid, !back, &e);
			}
			goto out;
		}
	}
	rc = 0;
out:
	jc_free(&jc);
	return (rc);
}

static int
vnet_file_back(struct work *w, const struct if_vnet_change *change,
    const char **errp)
{
	char	 ebuf[512], *current;
	size_t	 len;
	bool	 before, after;
	int	 step;

	current = scope_slurp(w, change->path, &len);
	before = current != NULL && len == change->before_len &&
	    memcmp(current, change->before, len) == 0;
	after = current != NULL && len == change->after_len &&
	    memcmp(current, change->after, len) == 0;
	if (current != NULL)
		explicit_bzero(current, len);
	if (before)
		return (0);
	if (!after) {
		*errp = wfmt(w, "%s changed since the interface move or could "
		    "not be read", change->path);
		return (-1);
	}
	step = step_begin(w, STEP_LIB, "jc_write(3)", "%s: restore the previous "
	    "version", change->path);
	if (work_dry(w, step))
		return (0);
	if (jc_write(change->path, change->before, change->before_len, ebuf,
	    sizeof(ebuf)) != 0) {
		*errp = wtext(w, wstrdup(w, ebuf));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* Return the interface and restore the saved edit independently. */
int
if_vnet_undo(struct work *w, const char *jail, bool back,
    struct if_vnet_change *change, const char **errp)
{
	struct jinfo	 ji;
	const char	*e;
	int		 rc;

	*errp = NULL;
	rc = 0;
	if (change->live) {
		if (jail_named(w, jail, &ji) < 0) {
			/* When a vnet is removed, its interfaces return. */
			if (back || !if_exists(w, change->ifname)) {
				*errp = wfmt(w, "jail '%s' is no longer running",
				    jail);
				rc = -1;
			}
		} else if (ji.jid != change->jid || !ji.vnet ||
		    strcmp(ji.path, change->jroot) != 0) {
			*errp = wfmt(w, "jail '%s' was replaced", jail);
			rc = -1;
		} else
			rc = move(w, change->ifname, ji.jid, !back, errp);
		if (rc == 0 && !w->dry)
			change->live = false;
	}
	if (change->write_attempted && vnet_file_back(w, change, &e) != 0) {
		*errp = rc == 0 ? e : wfmt(w, "%s. %s", *errp, e);
		rc = -1;
	}
	return (rc);
}
