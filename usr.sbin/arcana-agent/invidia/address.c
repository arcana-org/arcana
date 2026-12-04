/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Invidia: the addresses of a jail.  Live they are changed with
 * jail_setv(3) and the SIOC*ADDR ioctls on the jail's interface;
 * persistently through Superbia's edit of the jail's configuration.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <net/if.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>
#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "jailconf.h"
#include "agent.h"

#define	ADDRESS_PARAMS	5

struct jail_address_change {
	const char		*jail;
	const char		*jroot;
	const char		*key;
	const char		*before_list;
	const char		*after_list;
	const char		*ifname;
	const char		*path;
	char			*before_file;
	char			*after_file;
	size_t			 before_len;
	size_t			 after_len;
	struct if_alias_change	 alias;
	int			 jid;
	bool			 remove;
	bool			 updated;
	bool			 write_attempted;
};

bool
jail_address_changed(const struct jail_address_change *change)
{

	return (change != NULL && (change->updated || change->write_attempted ||
	    change->alias.live));
}

void
jail_address_forget(struct jail_address_change *change)
{

	if (change == NULL)
		return;
	if (change->before_file != NULL)
		explicit_bzero(change->before_file, change->before_len);
	if (change->after_file != NULL)
		explicit_bzero(change->after_file, change->after_len);
}

/* A missing jail is distinct from an error reading its root. */
static int
address_identity(struct work *w, const char *name, const char **root,
    const char **errp)
{
	char		 key[MAXHOSTNAMELEN], path[MAXPATHLEN] = "";
	char		 msg[JAIL_ERRMSGLEN] = "";
	int		 jid, error, step;
	struct iovec	 iov[] = {
		{ __DECONST(char *, "name"), sizeof("name") },
		{ key, sizeof(key) },
		{ __DECONST(char *, "path"), sizeof("path") },
		{ path, sizeof(path) },
		{ __DECONST(char *, "errmsg"), sizeof("errmsg") },
		{ msg, sizeof(msg) },
	};

	*errp = NULL;
	if (strlcpy(key, name, sizeof(key)) >= sizeof(key)) {
		*errp = "jail name is too long";
		return (-1);
	}
	step = step_begin(w, STEP_SYSCALL, "jail_get(2)", "%s: root", name);
	jid = jail_get(iov, nitems(iov), 0);
	if (jid < 0) {
		error = errno;
		if (error != ENOENT)
			*errp = wfmt(w, "cannot check jail '%s': %s", name,
			    msg[0] != '\0' ? msg : strerror(error));
		step_end(w, step, error == ENOENT, "%s",
		    msg[0] != '\0' ? msg : strerror(error));
		return (-1);
	}
	if (path[0] != '/') {
		*errp = wfmt(w, "cannot check jail '%s': invalid root", name);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	*root = wstrdup(w, path);
	step_end(w, step, true, "jid %d, root %s", jid, path);
	return (jid);
}

static int
address_live_read(struct work *w, int *jid, const char *key,
    struct jailparam jp[ADDRESS_PARAMS], const struct jail_address_change *c,
    const char **list, bool *vnet, const char **errp)
{
	char	*s;
	int	 step;

	step = step_begin(w, STEP_LIB, "jailparam_get(3)",
	    "jid %d: %s, vnet", *jid, key);
	if (jailparam_init(&jp[0], "jid") == -1 ||
	    jailparam_init(&jp[1], key) == -1 ||
	    jailparam_init(&jp[2], "vnet") == -1 ||
	    jailparam_import_raw(&jp[0], jid, sizeof(*jid)) == -1 ||
	    (c != NULL && (jailparam_init(&jp[3], "name") == -1 ||
	    jailparam_init(&jp[4], "path") == -1)) ||
	    jailparam_get(jp, c != NULL ? ADDRESS_PARAMS : 3, 0) == -1) {
		*errp = wfmt(w, "%s", jail_errmsg);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	/* The jail can change between the identity lookup and this read. */
	if (c != NULL && (*jid != c->jid || jp[3].jp_value == NULL ||
	    jp[4].jp_value == NULL || strcmp(jp[3].jp_value, c->jail) != 0 ||
	    strcmp(jp[4].jp_value, c->jroot) != 0)) {
		*errp = wfmt(w, "jail '%s' was replaced", c->jail);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	s = jailparam_export(&jp[1]);
	if (s == NULL && jp[1].jp_valuelen != 0) {
		*errp = wfmt(w, "could not read the jail's %s list", key);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	*list = s != NULL ? wadopt(w, s) : "";
	s = jailparam_export(&jp[2]);
	*vnet = s != NULL && (strcmp(s, "new") == 0 || strcmp(s, "1") == 0);
	free(s);
	step_end(w, step, true, "%s = %s", key, **list != '\0' ? *list :
	    "(none)");
	return (0);
}

static int
address_live_set(struct work *w, struct jailparam jp[3], const char *key,
    const char *list, bool undo, const char **errp)
{
	int	step;

	step = step_begin(w, STEP_LIB, "jailparam_set(3)", "%sJAIL_UPDATE %s = %s",
	    undo ? "undo: " : "", key, *list != '\0' ? list : "(none)");
	if (work_dry(w, step))
		return (0);
	if (w->oom && !undo) {
		*errp = "out of memory";
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	free(jp[1].jp_value);
	jp[1].jp_value = NULL;
	jp[1].jp_flags &= ~JP_RAWVALUE;
	if ((*list == '\0' ? jailparam_import_raw(&jp[1], NULL, 0) :
	    jailparam_import(&jp[1], list)) == -1 ||
	    jailparam_set(jp, 2, JAIL_UPDATE) == -1) {
		*errp = wfmt(w, "%s", jail_errmsg);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

/* Check which version is present before replacing a file. */
static char *
address_file_read(struct work *w, const char *path, size_t *len)
{
	struct stat	sb;

	if (lstat(path, &sb) != 0 || !S_ISREG(sb.st_mode))
		return (NULL);
	return (scope_slurp(w, path, len));
}

static bool
address_file_is(struct work *w, const char *path, const char *text, size_t len)
{
	char	*current;
	size_t	 n;
	bool	 same;

	current = address_file_read(w, path, &n);
	if (current == NULL)
		return (false);
	same = n == len && memcmp(current, text, n) == 0;
	explicit_bzero(current, n);
	return (same);
}

static int
address_file_back(struct work *w, const struct jail_address_change *c,
    const char **errp)
{
	char	ebuf[512];
	char	*current;
	size_t	 len;
	bool	 before, after;
	int	step;

	step = step_begin(w, STEP_LIB, "jc_write(3)", "%s: restore the previous "
	    "version", c->path);
	if (work_dry(w, step))
		return (0);
	current = address_file_read(w, c->path, &len);
	before = current != NULL && len == c->before_len &&
	    memcmp(current, c->before_file, len) == 0;
	after = current != NULL && len == c->after_len &&
	    memcmp(current, c->after_file, len) == 0;
	if (current != NULL)
		explicit_bzero(current, len);
	if (before) {
		step_end(w, step, true, "already restored");
		return (0);
	}
	if (!after) {
		*errp = wfmt(w, "%s changed since the jail address edit or could "
		    "not be read", c->path);
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	if (jc_write(c->path, c->before_file, c->before_len, ebuf,
	    sizeof(ebuf)) != 0) {
		*errp = wtext(w, wstrdup(w, ebuf));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}

static int
address_live_back(struct work *w, const struct jail_address_change *c,
    const char **errp)
{
	struct jailparam	 jp[ADDRESS_PARAMS] = { 0 };
	const char		*current, *root;
	int			 jid, rc;
	bool			 vnet, reset;

	rc = -1;
	reset = c->updated;
	if (c->updated || c->alias.live) {
		jid = address_identity(w, c->jail, &root, errp);
		if (jid < 0 && *errp != NULL)
			goto out;
		if (jid >= 0 && (jid != c->jid ||
		    strcmp(root, c->jroot) != 0)) {
			*errp = wfmt(w, "jail '%s' was replaced", c->jail);
			goto out;
		}
		reset = c->updated && jid >= 0;
		if (reset && !w->dry) {
			if (address_live_read(w, &jid, c->key, jp, c, &current,
			    &vnet, errp) != 0)
				goto out;
			reset = strcmp(current, c->before_list) != 0;
			if (vnet || (reset && strcmp(current, c->after_list) != 0)) {
				*errp = wfmt(w, "jail '%s' changed since the "
				    "address edit", c->jail);
				goto out;
			}
		}
	}
	/* Put an alias back before admitting the address to the jail. */
	if (c->alias.live && c->remove &&
	    if_alias_undo_live(w, c->ifname, &c->alias, errp) != 0)
		goto out;
	if (reset && address_live_set(w, jp, c->key, c->before_list, true,
	    errp) != 0)
		goto out;
	if (c->alias.live && !c->remove &&
	    if_alias_undo_live(w, c->ifname, &c->alias, errp) != 0)
		goto out;
	rc = 0;
out:
	jailparam_free(jp, nitems(jp));
	return (rc);
}

int
jail_address_undo(struct work *w, const struct jail_address_change *c,
    const char **errp)
{
	const char	*e;
	int		 rc;

	*errp = NULL;
	if (c == NULL)
		return (0);
	rc = address_live_back(w, c, errp);
	if (c->write_attempted && address_file_back(w, c, &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}

/*
 * Add or delete an interface alias with SIOCAIFADDR/SIOCDIFADDR (and
 * their _IN6 forms), as ifconfig(8) does.  libifconfig would do this
 * but is internal to the base system and installs no header.
 */
int
ifaddr_change(struct work *w, const char *ifname, int af, const void *addr,
    int plen, bool add, const char **errp)
{

	return (ifaddr_change_peer(w, ifname, af, addr, plen, NULL, add,
	    errp));
}

/* The same, of a point-to-point interface: its far end peer (in the
 * family's binary form; NULL, none). */
int
ifaddr_change_peer(struct work *w, const char *ifname, int af,
    const void *addr, int plen, const void *peer, bool add, const char **errp)
{
	struct in_aliasreq	 ifra;
	struct in6_aliasreq	 ifra6;
	struct in6_ifreq	 ifr6;
	struct ifreq		 ifr;
	struct sockaddr_in	*sin;
	int			 s, rc, i, step;

	step = step_begin(w, STEP_SYSCALL, af == AF_INET ?
	    (add ? "ioctl(SIOCAIFADDR)" : "ioctl(SIOCDIFADDR)") :
	    (add ? "ioctl(SIOCAIFADDR_IN6)" : "ioctl(SIOCDIFADDR_IN6)"),
	    "%s alias on %s", add ? "add" : "remove", ifname);
	if (work_dry(w, step))
		return (0);
	if ((s = socket(af, SOCK_DGRAM | SOCK_CLOEXEC, 0)) == -1) {
		*errp = wfmt(w, "socket: %s", strerror(errno));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	if (af == AF_INET && add) {
		memset(&ifra, 0, sizeof(ifra));
		strlcpy(ifra.ifra_name, ifname, sizeof(ifra.ifra_name));
		ifra.ifra_addr.sin_len = sizeof(struct sockaddr_in);
		ifra.ifra_addr.sin_family = AF_INET;
		memcpy(&ifra.ifra_addr.sin_addr, addr, sizeof(struct in_addr));
		ifra.ifra_mask.sin_len = sizeof(struct sockaddr_in);
		ifra.ifra_mask.sin_family = AF_INET;
		ifra.ifra_mask.sin_addr.s_addr = htonl(plen == 0 ? 0 :
		    0xffffffffU << (32 - plen));
		if (peer != NULL) {
			ifra.ifra_dstaddr.sin_len = sizeof(struct sockaddr_in);
			ifra.ifra_dstaddr.sin_family = AF_INET;
			memcpy(&ifra.ifra_dstaddr.sin_addr, peer,
			    sizeof(struct in_addr));
		}
		rc = ioctl(s, SIOCAIFADDR, &ifra);
	} else if (af == AF_INET) {
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
		sin = (struct sockaddr_in *)&ifr.ifr_addr;
		sin->sin_len = sizeof(*sin);
		sin->sin_family = AF_INET;
		memcpy(&sin->sin_addr, addr, sizeof(struct in_addr));
		rc = ioctl(s, SIOCDIFADDR, &ifr);
	} else if (add) {
		memset(&ifra6, 0, sizeof(ifra6));
		strlcpy(ifra6.ifra_name, ifname, sizeof(ifra6.ifra_name));
		ifra6.ifra_addr.sin6_len = sizeof(struct sockaddr_in6);
		ifra6.ifra_addr.sin6_family = AF_INET6;
		memcpy(&ifra6.ifra_addr.sin6_addr, addr,
		    sizeof(struct in6_addr));
		ifra6.ifra_prefixmask.sin6_len = sizeof(struct sockaddr_in6);
		ifra6.ifra_prefixmask.sin6_family = AF_INET6;
		for (i = 0; i < plen; i++)
			ifra6.ifra_prefixmask.sin6_addr.s6_addr[i / 8] |=
			    (uint8_t)(0x80 >> (i % 8));
		if (peer != NULL) {
			ifra6.ifra_dstaddr.sin6_len =
			    sizeof(struct sockaddr_in6);
			ifra6.ifra_dstaddr.sin6_family = AF_INET6;
			memcpy(&ifra6.ifra_dstaddr.sin6_addr, peer,
			    sizeof(struct in6_addr));
		}
		ifra6.ifra_lifetime.ia6t_vltime = ND6_INFINITE_LIFETIME;
		ifra6.ifra_lifetime.ia6t_pltime = ND6_INFINITE_LIFETIME;
		rc = ioctl(s, SIOCAIFADDR_IN6, &ifra6);
	} else {
		memset(&ifr6, 0, sizeof(ifr6));
		strlcpy(ifr6.ifr_name, ifname, sizeof(ifr6.ifr_name));
		ifr6.ifr_addr.sin6_len = sizeof(struct sockaddr_in6);
		ifr6.ifr_addr.sin6_family = AF_INET6;
		memcpy(&ifr6.ifr_addr.sin6_addr, addr, sizeof(struct in6_addr));
		rc = ioctl(s, SIOCDIFADDR_IN6, &ifr6);
	}
	if (rc == -1) {
		*errp = wfmt(w, "%s on %s: %s", add ? "add alias" :
		    "remove alias", ifname, strerror(errno));
		step_end(w, step, false, "%s", strerror(errno));
	} else
		step_end(w, step, true, "%s/%d %s %s", af == AF_INET ?
		    "inet" : "inet6", plen, add ? "added to" : "removed from",
		    ifname);
	close(s);
	return (rc);
}

static int
address_alias_apply(struct work *w, struct jail_address_change *c, int af,
    const void *addr, int plen, bool add, const char *before, const char **errp)
{
	unsigned char	 peer[sizeof(struct in6_addr)];
	const char	*p;
	const void	*dst;
	int		 rc;

	if (c->alias.before_plen == (add ? plen : -1))
		return (0);
	dst = NULL;
	if (add && c->alias.peer != NULL) {
		p = wstrndup(w, c->alias.peer, strcspn(c->alias.peer, "%"));
		if (inet_pton(af, p, peer) != 1) {
			*errp = "could not read the live address's peer";
			return (-1);
		}
		dst = peer;
	}
	rc = ifaddr_change_peer(w, c->ifname, af, addr, plen, dst, add, errp);
	c->alias.live = rc == 0 || if_alias_differs(w, c->ifname,
	    c->alias.address, before);
	return (rc);
}

/*
 * Add or remove an IP address: live with jail_setv(3) (and an interface
 * alias when the interface is known), persistently by editing the
 * jail's block, or both.  With dry-run nothing changes; the reply has
 * the plan in its trace and the diff.
 *
 * The edit is planned and checked first, then the running jail changes,
 * then the file is written and read back by jail(8), and restored if
 * jail(8) does not read it as intended.
 */
int
do_address_tracked(struct work *w, const struct address_req *rq,
    struct address_rsp *rsp, struct jail_address_change **undop)
{
	struct jailparam	 jp[ADDRESS_PARAMS];
	struct jail_address_change *change;
	struct jc_conf		 jc;
	struct cconf		 conf;
	const struct cjail	*cj;
	const struct arc_param	*vp;
	struct jc_block		*b;
	struct jc_file		*f;
	unsigned char		 addr[sizeof(struct in6_addr)];
	const char		*name, *key, *ifname, *bare, *cur, *nlist;
	const char		*confval, *e, *alias_before, *path;
	char			 resolved[MAXPATHLEN], *newbuf, *s;
	size_t			 newlen;
	bool			 add, running, vnet, aliased, have_jp;
	bool			 live_done, dry;
	int			 af, plen, jid, step;

	name = rq->jail;
	add = !rq->remove;
	dry = rq->dry_run || w->dry;
	change = NULL;
	if (undop != NULL) {
		if (!dry) {
			change = wcalloc(w, 1, sizeof(*change));
			change->jail = name;
			change->remove = rq->remove;
		}
		*undop = change;
	}
	rsp->has_ok = true;
	rsp->ok = false;
	memset(jp, 0, sizeof(jp));
	memset(&jc, 0, sizeof(jc));
	newbuf = NULL;
	newlen = 0;
	f = NULL;
	aliased = have_jp = live_done = false;
	cur = "";
	alias_before = NULL;
	conf_read(w, &conf);
	cj = conf_jail(&conf, name);

	if (!rq->live && !rq->persist) {
		rsp->error = "say live, persist or both";
		goto out;
	}
	if (!jc_addr_split(rq->address, &af, addr, &plen)) {
		rsp->error = wfmt(w, "'%s' is not an IP address",
		    rq->address);
		goto out;
	}
	key = af == AF_INET ? "ip4.addr" : "ip6.addr";
	if (plen < 0)
		plen = af == AF_INET ? 32 : 128;
	/* The kernel's list holds bare addresses, without a prefix. */
	bare = wstrdup(w, rq->address);
	if ((s = strchr(bare, '/')) != NULL)
		*s = '\0';
	ifname = rq->interface != NULL ? rq->interface :
	    cjail_param1(cj, "interface");

	/* vnet jails have their own network stack: ip4.addr does not apply. */
	vp = cjail_param(cj, "vnet");
	if (vp != NULL && (vp->values.n == 0 ||
	    strcmp(vp->values.v[0], "disable") != 0)) {
		rsp->error = wfmt(w, "jail '%s' is a vnet jail; configure "
		    "addresses inside it instead", name);
		goto out;
	}

	if (rq->persist) {
		if (cj == NULL) {
			rsp->error = wfmt(w, "jail '%s' is not defined in "
			    "any jail.conf; nothing to persist to", name);
			goto out;
		}
		step = step_begin(w, STEP_LIB, "jc_load(3)",
		    "libjailconf: %s and its includes", cj->scope);
		if (jc_load(&jc, cj->scope) == -1 ||
		    (b = jc_find(&jc, name, &f)) == NULL) {
			rsp->error = wfmt(w, "cannot find the block of jail "
			    "'%s' in %s%s%s", name, cj->scope,
			    jc.error != NULL ? ": " : "",
			    jc.error != NULL ? jc.error : "");
			step_end(w, step, false, "%s", rsp->error);
			goto out;
		}
		step_end(w, step, true, "block '%s' at %s line %d", name,
		    f->path, b->line);
		/* "iface|addr" in the file when the jail has no interface=. */
		confval = add && rq->interface != NULL &&
		    cjail_param(cj, "interface") == NULL ?
		    wfmt(w, "%s|%s", rq->interface, rq->address) :
		    rq->address;
		step = step_begin(w, STEP_LIB, "jc_edit(3)",
		    "%s %s %s %s", key, add ? "+=" : "-=", confval, f->path);
		{
			char ebuf[512];

			/* What jail(8) reads of the jail tells what the
			 * block sets from what it inherits. */
			vp = cjail_param(cj, key);
			if (jc_edit(f, b, key, confval, add, vp != NULL ?
			    vp->values.v : NULL, vp != NULL ? vp->values.n : 0,
			    &newbuf, &newlen, ebuf, sizeof(ebuf)) == -1) {
				rsp->error = wtext(w, wstrdup(w, ebuf));
				step_end(w, step, false, "%s", ebuf);
				goto out;
			}
		}
		wadopt(w, newbuf);
		step_end(w, step, true, "%zu -> %zu bytes", f->len, newlen);
		step = step_begin(w, STEP_LIB, "jc_verify(3)",
		    "re-parse; block '%s' %s %s", name,
		    add ? "has" : "lacks", bare);
		if (!jc_verify(f->path, newbuf, newlen, name, key, confval,
		    add)) {
			rsp->error = "the edited configuration does not check "
			    "out; nothing was changed";
			step_end(w, step, false, NULL);
			goto out;
		}
		step_end(w, step, true, NULL);
		if (change == NULL) {
			s = jc_diff(f->path, f->buf, f->len, newbuf, newlen);
			rsp->diff = wtext(w, wadopt(w, s));
		}
		if (change != NULL) {
			if (realpath(f->path, resolved) == NULL) {
				rsp->error = wfmt(w, "%s: %s", f->path,
				    strerror(errno));
				goto out;
			}
			change->path = wstrdup(w, resolved);
			change->before_file = wstrndup(w, f->buf, f->len);
			change->before_len = f->len;
			change->after_file = newbuf;
			change->after_len = newlen;
		}
	}

	if (rq->live && change != NULL) {
		jid = address_identity(w, name, &change->jroot, &rsp->error);
		if (jid < 0 && rsp->error != NULL)
			goto out;
		change->jid = jid;
	} else
		jid = jail_lookup(w, name);
	running = jid >= 0;
	if (rq->live && !running && !rq->persist) {
		rsp->error = wfmt(w, "jail '%s' is not running", name);
		goto out;
	}
	if (rq->live && running) {
		have_jp = true;
		if (address_live_read(w, &jid, key, jp, change, &cur, &vnet,
		    &rsp->error) != 0)
			goto out;
		if (vnet) {
			rsp->error = wfmt(w, "jail '%s' has its own network "
			    "stack (vnet); configure addresses inside it",
			    name);
			goto out;
		}
		if (list_has(w, key, cur, bare) == add) {
			rsp->error = wfmt(w, "%s %s in the running jail's "
			    "%s", bare, add ? "is already" : "is not", key);
			goto out;
		}
		nlist = list_edit(w, key, cur, bare, add);
		if (change != NULL) {
			change->key = key;
			change->before_list = cur;
			change->after_list = nlist;
			change->ifname = ifname;
			if (ifname != NULL && if_alias_snapshot(w, ifname, bare,
			    af, &change->alias, &alias_before, &rsp->error) != 0)
				goto out;
		}
		if (dry) {
			step = step_begin(w, STEP_LIB,
			    "jailparam_set(3)", "dry run: would set %s = %s",
			    key, *nlist != '\0' ? nlist : "(none)");
			step_end(w, step, true, NULL);
		} else {
			if (w->oom) {
				rsp->error = "out of memory";
				goto out;
			}
			if (add && ifname != NULL) {
				if ((change != NULL ? address_alias_apply(w,
				    change, af, addr, plen, true, alias_before,
				    &rsp->error) : ifaddr_change(w, ifname, af,
				    addr, plen, true, &rsp->error)) != 0)
					goto out;
				aliased = change == NULL;
			}
			if (address_live_set(w, jp, key, nlist, false,
			    &rsp->error) != 0) {
				if (aliased)
					(void)ifaddr_change(w, ifname, af,
					    addr, plen, false, &e);
				goto out;
			}
			live_done = true;
			if (change != NULL) {
				struct jailparam after[ADDRESS_PARAMS] = { 0 };
				int rc;

				change->updated = true;
				rc = address_live_read(w, &jid, key, after, change,
				    &change->after_list, &vnet, &rsp->error);
				jailparam_free(after, nitems(after));
				if (rc != 0)
					goto out;
				if (!add && ifname != NULL &&
				    address_alias_apply(w, change, af, addr,
				    plen, false, alias_before, &rsp->error) != 0)
					goto out;
			} else if (!add && ifname != NULL)
				(void)ifaddr_change(w, ifname, af, addr, plen,
				    false, &e);
		}
		if (ifname == NULL) {
			step = step_begin(w, STEP_LIB,
			    "interface alias", "skipped: no interface= for "
			    "this jail and none given");
			step_end(w, step, true, NULL);
		}
	} else if (rq->live) {
		step = step_begin(w, STEP_LIB, "live change",
		    "skipped: jail is not running");
		step_end(w, step, true, NULL);
	}

	if (rq->persist && !dry) {
		path = change != NULL ? change->path : f->path;
		if (change != NULL && !address_file_is(w, path,
		    change->before_file, change->before_len)) {
			rsp->error = wfmt(w, "%s changed since it was read or "
			    "could not be read", path);
			goto out;
		}
		if (w->oom) {
			rsp->error = "out of memory";
			goto undo;
		}
		if (write_backup(w, f->path, f->buf, f->len,
		    &rsp->error) == -1)
			goto undo;
		step = step_begin(w, STEP_LIB, "jc_write(3)",
		    "%s: mkstemp, fsync, rename(2)", f->path);
		{
			char ebuf[512];

			/* The write can report a sync failure after the rename. */
			if (change != NULL)
				change->write_attempted = true;
			if (jc_write(path, newbuf, newlen, ebuf,
			    sizeof(ebuf)) == -1) {
				rsp->error = wtext(w, wstrdup(w, ebuf));
				step_end(w, step, false, "%s", ebuf);
				goto undo;
			}
			step_end(w, step, true, NULL);
			/* jail(8) has the last word on what it now means. */
			if (!verify_jail8(w, cj->scope, name, key,
			    rq->address, add)) {
				if (change != NULL) {
					rsp->error = wfmt(w, "jail(8) does not "
					    "read the edited %s as intended",
					    path);
					goto out;
				}
				step = step_begin(w, STEP_LIB,
				    "jc_write(3)", "%s: restore the previous "
				    "version", f->path);
				if (jc_write(f->path, f->buf, f->len, ebuf,
				    sizeof(ebuf)) == 0)
					step_end(w, step, true, NULL);
				else
					step_end(w, step, false, "%s", ebuf);
				rsp->error = wfmt(w, "jail(8) does not read "
				    "the edited %s as intended; the previous "
				    "version is back", f->path);
				goto undo;
			}
		}
		/* Report the jail as it is configured now. */
		conf_read(w, &conf);
	}
	rsp->ok = true;
	goto out;

undo:
	/* The file is as it was: take the live change back as well. */
	if (change == NULL && live_done) {
		if (address_live_set(w, jp, key, cur, true, &e) != 0)
			rsp->error = wfmt(w, "%s; the running jail keeps the "
			    "change", rsp->error);
		else if (ifname != NULL)
			(void)ifaddr_change(w, ifname, af, addr, plen,
			    !add, &e);
	}

out:
	rsp->result = jail_current(w, name, &conf);
	if (have_jp)
		jailparam_free(jp, nitems(jp));
	jc_free(&jc);
	return (0);
}

int
do_address(struct work *w, const struct address_req *rq,
    struct address_rsp *rsp)
{

	return (do_address_tracked(w, rq, rsp, NULL));
}
