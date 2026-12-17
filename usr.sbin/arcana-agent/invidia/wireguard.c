/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The default uses the base WireGuard driver. A configured wg(8)
 * executable selects the tools backend and its wg-quick boot format.
 */
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucl.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include "agent.h"

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

/* A WireGuard key as text: 32 bytes in base64, 44 characters. */
bool
wg_key_ok(const char *s)
{
	size_t	i;

	if (s == NULL || strlen(s) != 44 || s[43] != '=')
		return (false);
	for (i = 0; i < 43; i++)
		if (!isalnum((unsigned char)s[i]) && s[i] != '+' && s[i] != '/')
			return (false);
	return (true);
}

static bool
wg_ifname(const char *s)
{

	return (s != NULL && strncmp(s, "wg", 2) == 0 && s[2] != '\0' &&
	    s[2 + strspn(s + 2, "0123456789")] == '\0' && strlen(s) < IFNAMSIZ);
}

/* "address:port", "[address]:port" or "name:port": no more than that. */
static bool
endpoint_ok(const char *s)
{
	const char	*colon;

	if (s[0] == '-' || (colon = strrchr(s, ':')) == NULL || colon == s ||
	    colon[1] == '\0' || colon[1 + strspn(colon + 1, "0123456789")] !=
	    '\0')
		return (false);
	for (; s < colon; s++)
		if (!isalnum((unsigned char)*s) && strchr(".-:[]", *s) == NULL)
			return (false);
	return (true);
}

/* Networks with their prefix lengths, with commas between them. */
static bool
allowed_ok(struct work *w, const char *s)
{
	unsigned char	 raw[16];
	const char	*errstr;
	char		*copy, *p, *tok, *slash;
	int		 max;

	copy = wstrdup(w, s);
	p = copy;
	while ((tok = strsep(&p, ",")) != NULL) {
		if ((slash = strchr(tok, '/')) != NULL)
			*slash = '\0';
		if (inet_pton(AF_INET, tok, raw) == 1)
			max = 32;
		else if (inet_pton(AF_INET6, tok, raw) == 1)
			max = 128;
		else
			return (false);
		if (slash != NULL) {
			(void)strtonum(slash + 1, 0, max, &errstr);
			if (errstr != NULL)
				return (false);
		}
	}
	return (true);
}

/* NULL when the job may run, or what is wrong with it. */
const char *
wg_check(struct work *w, const struct arc_job_spec *sp)
{

	if (!wg_ifname(sp->interface))
		return ("wireguard: the interface is wg and its number");
	if (sp->verb == NULL)
		return ("wireguard: say init, peer or unpeer");
	if (strcmp(sp->verb, "init") == 0) {
		if (sp->has_listen_port && (sp->listen_port < 1 ||
		    sp->listen_port > 65535))
			return ("wireguard: a port is between 1 and 65535");
		return (NULL);
	}
	if (strcmp(sp->verb, "peer") != 0 && strcmp(sp->verb, "unpeer") != 0)
		return ("wireguard: say init, peer or unpeer");
	if (!wg_key_ok(sp->peer))
		return ("wireguard: a peer is named by its public key, 44 "
		    "characters of base64");
	if (sp->endpoint != NULL && !endpoint_ok(sp->endpoint))
		return ("wireguard: an endpoint is an address or a name, and "
		    "a port");
	if (sp->allowed_ips != NULL && sp->allowed_ips[0] != '\0' &&
	    !allowed_ok(w, sp->allowed_ips))
		return ("wireguard: allowed-ips are addresses with their "
		    "prefix lengths, with commas between them");
	if (sp->has_keepalive && sp->keepalive > 65535)
		return ("wireguard: a keepalive is at most 65535 seconds");
	if (sp->preshared_key != NULL && sp->preshared_key[0] != '\0' &&
	    (strcmp(sp->verb, "peer") != 0 || !wg_key_ok(sp->preshared_key)))
		return ("wireguard: a preshared key is a peer's, 44 characters "
		    "of base64");
	return (NULL);
}

/* One field of a line of tabs; the next one's start is left in *pp. */
static char *
field(char **pp)
{

	return (*pp != NULL ? strsep(pp, "\t") : NULL);
}

/*
 * {"interfaces": [{"name", "public-key", "private-key": bool,
 * "listen-port", "peers": [{"public-key", "preshared-key": bool,
 * "endpoint", "allowed-ips": [], "latest-handshake", "rx", "tx",
 * "keepalive"}]}]}, from "wg show all dump": an interface's line has
 * five fields, a peer's nine, each after the interface's name.
 */
int
do_wireguard(struct work *w, struct net_rsp *rsp)
{
	struct execres	 res;
	ucl_object_t	*top, *arr, *o, *peers, *p, *ips;
	unsigned char	*json;
	char		*argv[5], *text, *line, *rest, *f[9], *ip, *list;
	int		 n;

	rsp->has_ok = true;
	rsp->ok = false;
	argv[0] = (char *)(uintptr_t)opts.wg_bin;
	argv[1] = (char *)(uintptr_t)"show";
	argv[2] = (char *)(uintptr_t)"all";
	argv[3] = (char *)(uintptr_t)"dump";
	argv[4] = NULL;
	/* The dump has the private keys in it: not for the trace. */
	exec_set_secret(true);
	n = run_exec(w, argv, &res);
	exec_set_secret(false);
	if (n != 0) {
		if ((rsp->error = scope_missing(w, &res, "wg(8)", NULL)) ==
		    NULL)
			rsp->error = wtext(w, exec_error(w, &res, "wg"));
		return (0);
	}
	top = ucl_object_typed_new(UCL_OBJECT);
	arr = ucl_object_typed_new(UCL_ARRAY);
	peers = NULL;
	text = wstrdup(w, res.out != NULL ? res.out : "");
	while ((line = strsep(&text, "\n")) != NULL) {
		rest = line;
		for (n = 0; n < 9 && (f[n] = field(&rest)) != NULL; n++)
			;
		if (n == 5) {
			o = ucl_object_typed_new(UCL_OBJECT);
			put(o, "name", ucl_object_fromstring(f[0]));
			put(o, "private-key", ucl_object_frombool(wg_key_ok(
			    f[1])));
			if (wg_key_ok(f[2]))
				put(o, "public-key", ucl_object_fromstring(f[2]));
			put(o, "listen-port", ucl_object_fromint(atoi(f[3])));
			peers = ucl_object_typed_new(UCL_ARRAY);
			put(o, "peers", peers);
			ucl_array_append(arr, o);
		} else if (n == 9 && peers != NULL) {
			p = ucl_object_typed_new(UCL_OBJECT);
			put(p, "public-key", ucl_object_fromstring(f[1]));
			put(p, "preshared-key", ucl_object_frombool(wg_key_ok(
			    f[2])));
			if (strcmp(f[3], "(none)") != 0)
				put(p, "endpoint", ucl_object_fromstring(f[3]));
			ips = ucl_object_typed_new(UCL_ARRAY);
			list = f[4];
			while (strcmp(f[4], "(none)") != 0 && (ip = strsep(&list,
			    ",")) != NULL)
				ucl_array_append(ips, ucl_object_fromstring(ip));
			put(p, "allowed-ips", ips);
			put(p, "latest-handshake", ucl_object_fromint(strtoll(
			    f[5], NULL, 10)));
			put(p, "rx", ucl_object_fromint(strtoll(f[6], NULL, 10)));
			put(p, "tx", ucl_object_fromint(strtoll(f[7], NULL, 10)));
			put(p, "keepalive", ucl_object_fromint(atoi(f[8])));
			ucl_array_append(peers, p);
		}
	}
	put(top, "interfaces", arr);
	put(top, "now", ucl_object_fromint(time(NULL)));
	json = ucl_object_emit(top, UCL_EMIT_JSON_COMPACT);
	ucl_object_unref(top);
	if (json == NULL || strlen((char *)json) > ARC_MAX_JSON) {
		free(json);
		rsp->error = "the interfaces are more than a reply carries";
		return (0);
	}
	rsp->json = wtext(w, wadopt(w, json));
	rsp->ok = true;
	return (0);
}

/* Does the interface have a private key?  -1 when wg(8) cannot say. */
static int
has_key(struct work *w, const char *ifname)
{
	struct execres	 res;
	char		*argv[5];
	int		 rc;

	argv[0] = (char *)(uintptr_t)opts.wg_bin;
	argv[1] = (char *)(uintptr_t)"show";
	argv[2] = (char *)(uintptr_t)ifname;
	argv[3] = (char *)(uintptr_t)"private-key";
	argv[4] = NULL;
	exec_set_secret(true);
	/* Only reads: a dry run asks it too. */
	rc = run_read(w, argv, &res);
	exec_set_secret(false);
	if (rc != 0 || res.out == NULL)
		return (-1);
	return (wg_key_ok(wstrndup(w, res.out, strcspn(res.out, "\n"))));
}

/*
 * A private key, made here: 32 random bytes shaped as Curve25519 wants
 * them.  wg(8) reads it from a file, which is there only that long.
 */
static int
new_key(struct work *w, const char *ifname, const char **errp)
{
	struct execres	 res;
	unsigned char	 raw[32];
	char		 text[48], *path, *argv[6];
	int		 rc, step;

	step = step_begin(w, STEP_FILE, "private key", "made %s, for "
	    "%s", w->jail != NULL ? "in the jail" : "on this host", ifname);
	arc4random_buf(raw, sizeof(raw));
	raw[0] &= 248;
	raw[31] = (raw[31] & 127) | 64;
	EVP_EncodeBlock((unsigned char *)text, raw, sizeof(raw));
	explicit_bzero(raw, sizeof(raw));
	text[44] = '\n';
	path = wfmt(w, "%s/.%s.key.%08x", (wg_base() ? "/etc" : opts.wg_dir), ifname, arc4random());
	rc = scope_replace(w, path, text, 45, 0600, NULL);
	explicit_bzero(text, sizeof(text));
	step_end(w, step, rc == 0, rc == 0 ? NULL : "%s", strerror(errno));
	if (rc != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)opts.wg_bin;
	argv[1] = (char *)(uintptr_t)"set";
	argv[2] = (char *)(uintptr_t)ifname;
	argv[3] = (char *)(uintptr_t)"private-key";
	argv[4] = path;
	argv[5] = NULL;
	if ((rc = run_exec(w, argv, &res)) != 0)
		*errp = wtext(w, exec_error(w, &res, "wg"));
	(void)scope_rename(w, path, strrchr(path, '/') + 1, NULL);
	return (rc == 0 ? 0 : -1);
}

/* The file wg-quick(8) reads for the interface. */
static char *
conf_path(struct work *w, const char *ifname)
{

	if (wg_base())
		return (wfmt(w, "/etc/arcana.wg.%s", ifname));
	return (wfmt(w, "%s/%s.conf", opts.wg_dir, ifname));
}

struct wg_boot_setting {
	struct arc_variable	 saved;
	const char		*effective;
	const char		*assigned;
	bool			 write;
	bool			 inherited_list;
};

/* Keep a list unchanged when its membership is already as requested. */
static const char *
wg_boot_list(struct work *w, const char *list, const char *ifname, bool add)
{
	const char	*p;
	char		*out, *end;
	size_t		 len, n;
	bool		 found;

	if (list == NULL || *list == '\0')
		return (add ? ifname : list);
	out = add ? NULL : wcalloc(w, strlen(list) + 1, 1);
	end = out;
	len = strlen(ifname);
	found = false;
	for (p = list + strspn(list, " \t"); *p != '\0';
	    p += n + strspn(p + n, " \t")) {
		n = strcspn(p, " \t");
		if (n == len && memcmp(p, ifname, n) == 0) {
			if (add)
				return (list);
			found = true;
			continue;
		}
		if (!add) {
			if (end != out)
				*end++ = ' ';
			memcpy(end, p, n);
			end += n;
		}
	}
	if (add) {
		out = wfmt(w, "%s %s", list + (*list == ' '), ifname);
		/* sysrc accepts a literal space separator for each tab. */
		for (end = out; *end != '\0'; end++)
			if (*end == '\t')
				*end = ' ';
		return (out);
	}
	return (found ? out : list);
}

/* An absolute list assignment must not freeze an inherited expression. */
static int
wg_boot_inherited(struct work *w, const char *name, const char *effective,
    const char **errp)
{
	const char	*raw;

	if (rc_read_raw(w, name, &raw, errp) != 0)
		return (-1);
	if (rc_same(raw, effective))
		return (0);
	*errp = wfmt(w, "%s cannot be changed through sysrc", name);
	return (-1);
}

/* Record writes and the settings already as requested, to check both. */
static int
wg_boot_plan(struct work *w, struct wg_change *change, const char *name,
    const char *ifname, const char *assigned, bool add, const char **errp)
{
	const char	*before, *effective;
	int		 rc;
	bool		 write, inherited_list;

	exec_set_secret(true);
	rc = rc_read_raw_override(w, name, &effective, &before, errp);
	exec_set_secret(false);
	if (rc != 0)
		return (-1);
	if (ifname != NULL)
		assigned = wg_boot_list(w, effective, ifname, add);
	write = !rc_same(assigned, ifname != NULL ? effective : before);
	if (write && (!rc_value_ok(before) || (before != NULL &&
	    !rc_same(before, effective)))) {
		*errp = wfmt(w, "%s cannot be restored through sysrc", name);
		return (-1);
	}
	if (write && !rc_value_ok(assigned)) {
		*errp = wfmt(w, "%s cannot be changed through sysrc", name);
		return (-1);
	}
	inherited_list = write && ifname != NULL && before == NULL &&
	    effective != NULL;
	if (inherited_list) {
		exec_set_secret(true);
		rc = wg_boot_inherited(w, name, effective, errp);
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}
	change->boot[change->nboot++] = (struct wg_boot_setting) {
		.saved = { .key = name, .value = before },
		.effective = effective,
		.assigned = assigned,
		.write = write,
		.inherited_list = inherited_list,
	};
	return (0);
}

int
wg_boot_prepare(struct work *w, const char *ifname, struct wg_change *change,
    const char **errp)
{
	const char	**names;
	size_t		 i, n;

	if (wg_base()) {
		change->boot = wcalloc(w, 2, sizeof(*change->boot));
		if (wg_boot_plan(w, change, "cloned_interfaces", ifname, NULL,
		    true, errp) != 0 || wg_boot_plan(w, change,
		    "wireguard_interfaces", ifname, NULL, false, errp) != 0)
			return (-1);
		return (0);
	}
	if ((names = rc_if_names(w, ifname, &n, errp)) == NULL)
		return (-1);
	change->boot = wcalloc(w, n + 3, sizeof(*change->boot));
	if (wg_boot_plan(w, change, "cloned_interfaces", ifname, NULL, false, errp) != 0)
		return (-1);
	for (i = 0; i < n; i++)
		if (wg_boot_plan(w, change, names[i], NULL, NULL, false, errp) != 0)
			return (-1);
	if (wg_boot_plan(w, change, "wireguard_interfaces", ifname, NULL, true, errp) != 0 || wg_boot_plan(w, change, "wireguard_enable", NULL, "YES", false, errp) != 0)
		return (-1);
	if (w->oom) {
		*errp = "out of memory preparing WireGuard boot settings";
		return (-1);
	}
	return (0);
}

/* Refuse to overwrite a change made since the boot settings were read. */
static int
wg_boot_apply(struct work *w, struct wg_change *change, const char **errp)
{
	const struct wg_boot_setting	*s;
	const char			*current, *effective;
	size_t				 i;
	int				 rc;

	for (i = 0; i < change->nboot; i++) {
		s = &change->boot[i];
		exec_set_secret(true);
		rc = rc_read_raw_override(w, s->saved.key, &effective, &current,
		    errp);
		if (rc == 0 && (!rc_same(current, s->saved.value) ||
		    !rc_same(effective, s->effective))) {
			*errp = wfmt(w, "%s changed before the WireGuard boot edit",
			    s->saved.key);
			rc = -1;
		}
		if (rc == 0 && s->inherited_list)
			rc = wg_boot_inherited(w, s->saved.key, effective, errp);
		if (rc == 0 && s->write) {
			change->attempted = i + 1;
			rc = rc_restore_value(w, s->saved.key, s->assigned, errp);
		}
		exec_set_secret(false);
		if (rc != 0)
			return (-1);
	}
	return (0);
}

int
wg_boot_undo(struct work *w, const struct wg_change *change, const char **errp)
{
	const struct wg_boot_setting	*s;
	const char			*current, *effective, *e;
	size_t				 i;
	int				 rc;

	*errp = NULL;
	for (i = change->attempted; i > 0; i--) {
		s = &change->boot[i - 1];
		if (!s->write)
			continue;
		exec_set_secret(true);
		rc = rc_read_raw_override(w, s->saved.key, &effective, &current,
		    &e);
		if (rc == 0 && !rc_same(current, s->saved.value)) {
			if (rc_same(current, s->assigned))
				rc = rc_restore_value(w, s->saved.key, s->saved.value, &e);
			else {
				e = wfmt(w, "%s changed since the WireGuard boot edit",
				    s->saved.key);
				rc = -1;
			}
		}
		exec_set_secret(false);
		if (rc != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp == NULL ? 0 : -1);
}

/* wg-quick creates the interface and configures its addresses at boot. */
static int
wg_keep_rc(struct work *w, const char *ifname, bool safe, const char **errp)
{
	const char	*e;

	if (rc_set(w, "cloned_interfaces", "-=", ifname, &e) != 0 && safe) {
		*errp = e;
		return (-1);
	}
	if (rc_forget_if(w, ifname, safe ? errp : NULL) != 0 ||
	    rc_set(w, "wireguard_interfaces", "+=", ifname, errp) != 0 ||
	    rc_set(w, "wireguard_enable", "=", "YES", errp) != 0)
		return (-1);
	return (0);
}

/* Keep only a digest of the installed configuration while waiting. */
static unsigned char *
wg_digest(struct work *w, const char *text, size_t len)
{
	unsigned char	*md;

	md = wmalloc(w, SHA256_DIGEST_LENGTH);
	SHA256((const unsigned char *)text, len, md);
	return (md);
}

static bool
wg_matches(const char *text, size_t len, const unsigned char *digest)
{
	unsigned char	 md[SHA256_DIGEST_LENGTH];

	SHA256((const unsigned char *)text, len, md);
	return (timingsafe_bcmp(md, digest, sizeof(md)) == 0);
}

/* Both the base service and wg-quick install a private file. */
static int
wg_write_conf(struct work *w, const char *path, const char *text,
    struct wg_change *change, const char **errp)
{
	size_t	 len;
	int	 rc;

	len = strlen(text);
	if (change->conf_before != NULL) {
		change->conf_digest = wg_digest(w, text, len);
		rc = scope_replace_guarded(w, path, text, len, 0600,
		    change->conf_before);
	} else
		rc = scope_replace(w, path, text, len, 0600, NULL);
	if (rc != 0) {
		if (errno == ESTALE || errno == EEXIST)
			*errp = wfmt(w, "%s changed before the WireGuard save", path);
		else
			*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	change->flags |= WG_CONF;
	return (0);
}

/* Inspect the file even in a preview. Never put its contents in a step. */
int
wg_undo_file(struct work *w, const struct wg_change *change, const char *path,
    const char *old, size_t oldlen, const char **errp)
{
	struct stat	 sb;
	char		*text;
	size_t		 len;
	int		 step, e, rc;
	bool		 before, after;

	step = step_begin(w, STEP_FILE, old == NULL ? "remove" : "write",
	    "%s, as it was", path);
	text = scope_slurp_stat(w, path, &len, &sb);
	if (text == NULL && errno != ENOENT) {
		e = errno;
		*errp = wfmt(w, "%s could not be checked for rollback (%s)",
		    path, strerror(e));
		goto fail;
	}
	before = text == NULL ? old == NULL : old != NULL && oldlen == len &&
	    (sb.st_mode & ALLPERMS) == (change->conf_before->st_mode & ALLPERMS) &&
	    timingsafe_bcmp(old, text, len) == 0;
	after = text != NULL && (sb.st_mode & ALLPERMS) == 0600 &&
	    wg_matches(text, len, change->conf_digest);
	if (text != NULL)
		explicit_bzero(text, len);
	if (before) {
		step_end(w, step, true, "already as it was");
		return (0);
	}
	if (!after) {
		e = EBUSY;
		*errp = wfmt(w, "%s changed since the WireGuard edit", path);
		goto fail;
	}
	if (work_dry(w, step))
		return (0);
	rc = old == NULL ? scope_unlink_checked(w, path, &sb) :
	    scope_replace_guarded(w, path, old, oldlen,
	    change->conf_before->st_mode & ALLPERMS, &sb);
	if (rc == 0) {
		step_end(w, step, true, NULL);
		return (0);
	}
	e = errno;
	*errp = wfmt(w, "%s: %s", path, strerror(e));
fail:
	step_end(w, step, false, "%s", *errp);
	if (!w->dry)
		undo_report(path, e, *errp);
	return (-1);
}

/*
 * The interface as it is now, written for wg-quick(8): what wg(8)
 * showconf prints, and after its first line the addresses and the MTU,
 * which wg(8) knows nothing of.  rc.conf is told to bring it up.
 */
static int
wg_save(struct work *w, const char *ifname, bool safe, struct wg_change *change,
    const char **errp)
{
	struct ucl_parser	*p;
	ucl_object_t		*top;
	const ucl_object_t	*o, *a, *v, *pl;
	ucl_object_iter_t	 it, ait;
	const char		*nl, *json;
	char			*shown, *path, *extra, *text;
	int			 rc, step;

	/*
	 * A dry run's: what wg shows now is not what the job leaves, so
	 * the file is said, not written, and rc.conf's words as they
	 * would be.
	 */
	if (w->dry) {
		(void)work_dry(w, step_begin(w, STEP_FILE, "write", "%s, "
		    "for wg-quick(8), mode 0600: wg showconf %s with its "
		    "addresses and MTU", conf_path(w, ifname), ifname));
		return (wg_keep_rc(w, ifname, safe, errp));
	}
	if (wg_showconf(w, ifname, &shown, errp) != 0)
		return (-1);
	nl = strchr(shown, '\n');
	if (safe)
		change->live_digest = wg_digest(w, shown, strlen(shown));
	/* Its addresses and its MTU, as the interfaces are told. */
	extra = wstrdup(w, "");
	if ((json = if_json(w)) != NULL) {
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		top = ucl_parser_add_string(p, json, 0) ?
		    ucl_parser_get_object(p) : NULL;
		ucl_parser_free(p);
		it = NULL;
		while ((o = ucl_object_iterate(ucl_object_lookup(top,
		    "interfaces"), &it, true)) != NULL) {
			if ((v = ucl_object_lookup(o, "name")) == NULL ||
			    strcmp(ucl_object_tostring_forced(v), ifname) != 0)
				continue;
			ait = NULL;
			while ((a = ucl_object_iterate(ucl_object_lookup(o,
			    "addresses"), &ait, true)) != NULL) {
				v = ucl_object_lookup(a, "address");
				pl = ucl_object_lookup(a, "prefixlen");
				if (v == NULL || pl == NULL || strchr(
				    ucl_object_tostring_forced(v), '%') != NULL)
					continue;
				extra = wfmt(w, "%sAddress = %s/%lld\n", extra,
				    ucl_object_tostring_forced(v),
				    (long long)ucl_object_toint(pl));
			}
			if ((v = ucl_object_lookup(o, "mtu")) != NULL &&
			    ucl_object_toint(v) > 0)
				extra = wfmt(w, "%sMTU = %lld\n", extra,
				    (long long)ucl_object_toint(v));
		}
		if (top != NULL)
			ucl_object_unref(top);
	}

	path = conf_path(w, ifname);
	step = step_begin(w, STEP_FILE, "write", "%s", path);
	text = wfmt(w, "%.*s%s%s", (int)(nl + 1 - shown), shown, extra, nl + 1);
	explicit_bzero(shown, strlen(shown));
	free(shown);
	rc = wg_write_conf(w, path, text, change, errp);
	explicit_bzero(text, strlen(text));
	if (rc != 0) {
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, "for wg-quick(8), mode 0600");
	if (safe)
		return (wg_boot_apply(w, change, errp));
	return (wg_keep_rc(w, ifname, false, errp));
}

/* The interface is gone: so is what would bring it up at boot. */
void
wg_forget(struct work *w, const char *ifname)
{
	const char	*e, *path;
	int		 step;

	if (!wg_ifname(ifname))
		return;
	path = conf_path(w, ifname);
	if (wg_base()) {
		(void)scope_unlink(w, path);
		return;
	}
	step = step_begin(w, STEP_FILE, "remove", "%s", path);
	step_end(w, step, scope_rename(w, path, wfmt(w,
	    "%s.conf", ifname), NULL) == 0 || errno == ENOENT, NULL);
	e = NULL;
	(void)rc_set(w, "wireguard_interfaces", "-=", ifname, &e);
}

/*
 * The native boot service uses wg(8) to read the WireGuard settings.
 * The interface's addresses, MTU and state belong in the netif settings.
 */
static int
wg_native_save(struct work *w, const char *name, struct wg_change *change,
    const char **errp)
{
	const char *path, *ignored;
	char *text;
	int step, rc;

	path = conf_path(w, name);
	if (w->dry) {
		(void)work_dry(w, step_begin(w, STEP_FILE, "write", "%s, mode 0600",
		    path));
		return (0);
	}
	if (wg_showconf(w, name, &text, errp) != 0)
		return (-1);
	if (change->conf_before != NULL)
		change->live_digest = wg_digest(w, text, strlen(text));
	rc = wg_boot_apply(w, change, errp);
	if (rc == 0) {
		step = step_begin(w, STEP_FILE, "write", "%s", path);
		rc = wg_write_conf(w, path, text, change, errp);
		step_end(w, step, rc == 0, "%s", rc != 0 ? *errp : "mode 0600");
	}
	explicit_bzero(text, strlen(text));
	free(text);
	/* Safe jobs restore all attempted settings at the job boundary. */
	if (rc != 0 && change->conf_before == NULL)
		(void)wg_boot_undo(w, change, &ignored);
	return (rc);
}

static int
wg_live(struct work *w, const struct arc_job_spec *sp, struct wg_change *change,
    const char **errp)
{
	struct execres	 res;
	char		*argv[16], *psk;
	int		 n, k, rc;

	change->flags = 0;
	psk = NULL;
	n = 0;
	argv[n++] = (char *)(uintptr_t)opts.wg_bin;
	argv[n++] = (char *)(uintptr_t)"set";
	argv[n++] = (char *)(uintptr_t)sp->interface;
	if (strcmp(sp->verb, "init") == 0) {
		/* A key it has is kept: its peers know it by that one. */
		if ((k = has_key(w, sp->interface)) == -1) {
			*errp = wfmt(w, "wg cannot show %s", sp->interface);
			return (-1);
		}
		if (k == 0) {
			if (new_key(w, sp->interface, errp) != 0)
				return (-1);
			if (!w->dry)
				change->flags |= WG_LIVE;
		}
		if (sp->has_listen_port) {
			argv[n++] = (char *)(uintptr_t)"listen-port";
			argv[n++] = wfmt(w, "%u", sp->listen_port);
		}
	} else {
		argv[n++] = (char *)(uintptr_t)"peer";
		argv[n++] = (char *)(uintptr_t)sp->peer;
		if (strcmp(sp->verb, "unpeer") == 0)
			argv[n++] = (char *)(uintptr_t)"remove";
		else {
			if (sp->endpoint != NULL && sp->endpoint[0] != '\0') {
				argv[n++] = (char *)(uintptr_t)"endpoint";
				argv[n++] = (char *)(uintptr_t)sp->endpoint;
			}
			if (sp->allowed_ips != NULL) {
				argv[n++] = (char *)(uintptr_t)"allowed-ips";
				argv[n++] = (char *)(uintptr_t)sp->allowed_ips;
			}
			if (sp->has_keepalive) {
				argv[n++] = (char *)(uintptr_t)
				    "persistent-keepalive";
				argv[n++] = wfmt(w, "%u", sp->keepalive);
			}
			/* The preshared key from a file there only while wg
			 * reads it: never in an argument, a title or a trace. */
			if (sp->preshared_key != NULL && sp->preshared_key[0] !=
			    '\0') {
				char	text[48];

				psk = wfmt(w, "%s/.%s.psk.%08x", (wg_base() ? "/etc" : opts.wg_dir),
				    sp->interface, arc4random());
				snprintf(text, sizeof(text), "%s\n",
				    sp->preshared_key);
				if (scope_replace(w, psk, text, strlen(text), 0600,
				    NULL) != 0) {
					explicit_bzero(text, sizeof(text));
					*errp = wfmt(w, "%s: %s", psk,
					    strerror(errno));
					return (-1);
				}
				explicit_bzero(text, sizeof(text));
				argv[n++] = (char *)(uintptr_t)"preshared-key";
				argv[n++] = psk;
			}
		}
	}
	argv[n] = NULL;
	rc = n > 3 ? run_exec(w, argv, &res) : 0;
	if (psk != NULL)
		(void)scope_rename(w, psk, strrchr(psk, '/') + 1, NULL);
	if (rc != 0) {
		*errp = wtext(w, exec_error(w, &res, "wg"));
		return (-1);
	}
	if (n > 3 && !w->dry)
		change->flags |= WG_LIVE;
	return (0);
}

int
do_wg(struct work *w, const struct arc_job_spec *sp, struct wg_change *change,
    const char **errp)
{
	const char *ignored;
	char *before = NULL;
	int rc;

	if ((*errp = wg_check(w, sp)) != NULL)
		return (-1);
	if (wg_base() && sp->persist) {
		if (change->boot == NULL &&
		    wg_boot_prepare(w, sp->interface, change, errp) != 0)
			return (-1);
		if (!w->dry && !sp->safe &&
		    wg_showconf(w, sp->interface, &before, errp) != 0)
			return (-1);
	}
	rc = wg_live(w, sp, change, errp);
	if (rc == 0 && sp->safe && !sp->persist &&
	    (change->flags & WG_LIVE) != 0) {
		char	*now;

		if (wg_showconf(w, sp->interface, &now, errp) != 0)
			return (-1);
		change->live_digest = wg_digest(w, now, strlen(now));
		explicit_bzero(now, strlen(now));
		free(now);
	}
	if (rc == 0 && sp->persist)
		rc = wg_base() ? wg_native_save(w, sp->interface, change, errp) :
		    wg_save(w, sp->interface, sp->safe, change, errp);
	if (before != NULL) {
		if (rc != 0 && (change->flags & WG_LIVE) != 0)
			(void)wg_syncconf(w, sp->interface, before, &ignored);
		explicit_bzero(before, strlen(before));
		free(before);
	}
	return (rc);
}

/* The file wg-quick(8) reads for the interface, for a safe change's
 * snapshot of it. */
char *
wg_conf_path(struct work *w, const char *ifname)
{

	return (conf_path(w, ifname));
}

/*
 * The interface as wg(8) showconf prints it, private key included:
 * malloc'd, never in w's pool, for the caller to zero and free.  What a
 * safe change is put back from.
 */
int
wg_showconf(struct work *w, const char *ifname, char **textp,
    const char **errp)
{
	struct execres	 res;
	char		*argv[4];
	int		 rc;

	argv[0] = (char *)(uintptr_t)opts.wg_bin;
	argv[1] = (char *)(uintptr_t)"showconf";
	argv[2] = (char *)(uintptr_t)ifname;
	argv[3] = NULL;
	exec_set_secret(true);
	rc = run_read(w, argv, &res);
	exec_set_secret(false);
	*textp = NULL;
	if (rc != 0 || res.out == NULL)
		*errp = wtext(w, exec_error(w, &res, "wg showconf"));
	else if (res.truncated)
		*errp = "wg showconf: output was truncated";
	else if (strncmp(res.out, "[Interface]\n", 12) != 0 ||
	    res.out[res.outlen - 1] != '\n' || strlen(res.out) != res.outlen)
		*errp = "wg showconf: incomplete configuration";
	else if ((*textp = strndup(res.out, res.outlen)) == NULL) {
		work_oom(w);
		*errp = "out of memory";
	}
	if (res.out != NULL)
		explicit_bzero((void *)(uintptr_t)res.out, res.outlen);
	return (*textp == NULL ? -1 : 0);
}

/*
 * syncconf replaces all peers. A queued job must still own the complete
 * configuration. An immediate failed change can lack a post-change read.
 */
int
wg_undo_live(struct work *w, const struct wg_change *change, const char *name,
    const char *old, const char **errp)
{
	char	*now;
	size_t	 len;
	bool	 before, after;

	if (change->live_digest != NULL) {
		if (wg_showconf(w, name, &now, errp) != 0)
			return (-1);
		len = strlen(now);
		before = len == strlen(old) && timingsafe_bcmp(now, old, len) == 0;
		after = wg_matches(now, len, change->live_digest);
		explicit_bzero(now, len);
		free(now);
		if (before)
			return (0);
		if (!after) {
			*errp = "the live WireGuard configuration changed after the job";
			return (-1);
		}
	}
	if (w->dry) {
		(void)work_dry(w, step_begin(w, STEP_EXEC, "wg",
		    "syncconf %s: the key, the port and the peers as they were",
		    name));
		return (0);
	}
	return (wg_syncconf(w, name, old, errp));
}

/*
 * The interface as it was: wg(8) syncconf from a file there only while
 * wg reads it, which sets the key, the port and the whole set of peers
 * back, and takes away what was added since.
 */
int
wg_syncconf(struct work *w, const char *ifname, const char *text,
    const char **errp)
{
	struct execres	 res;
	char		*argv[5], *path;
	int		 rc, step;

	path = wfmt(w, "%s/.%s.sync.%08x", (wg_base() ? "/etc" : opts.wg_dir), ifname, arc4random());
	if (scope_replace(w, path, text, strlen(text), 0600, NULL) != 0) {
		*errp = wfmt(w, "%s: %s", path, strerror(errno));
		return (-1);
	}
	step = step_begin(w, STEP_EXEC, "wg", "syncconf %s: the key, "
	    "the port and the peers as they were", ifname);
	argv[0] = (char *)(uintptr_t)opts.wg_bin;
	argv[1] = (char *)(uintptr_t)"syncconf";
	argv[2] = (char *)(uintptr_t)ifname;
	argv[3] = path;
	argv[4] = NULL;
	exec_set_secret(true);
	rc = run_exec(w, argv, &res);
	exec_set_secret(false);
	(void)scope_rename(w, path, strrchr(path, '/') + 1, NULL);
	if (rc != 0) {
		*errp = wtext(w, exec_error(w, &res, "wg syncconf"));
		step_end(w, step, false, "%s", *errp);
		return (-1);
	}
	step_end(w, step, true, NULL);
	return (0);
}
