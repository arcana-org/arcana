/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Check a deliberately small subset of swanctl.conf before extending a
 * named connection. Repeated sections merge, and references can propagate
 * a new child to another parent. Allow only one complete definition of
 * each connection, no references and one known top-level include. Never
 * retain, render or log any part of the caller's temporary file buffer.
 */
#include <sys/param.h>

#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "agent.h"
#include "ipsec_inventory.h"

#define	SPACE	" \t"
#define	ALPHA	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
#define	ALNUM	ALPHA "0123456789"
#define	TRANSIT_TS	"0.0.0.0/0,::/0"
#define	NAME	ALNUM "_-"

enum section {
	ROOT, CONNECTIONS, PARENT, LOCAL, REMOTE, CHILDREN, CHILD, SECRETS,
	SECRET, REQID
};

struct block {
	enum section	 kind;
	const char	*keys[64];
	size_t		 nkeys;
};

struct parser {
	const struct ipsec_reservation *plan;
	bool		 fixed_reqid;
	struct block	 stack[5];
	unsigned	 depth;
	bool		 ours, version, local, remote, distinct;
	char		*local_ts, *remote_ts;
};

/* Only equality matters. A hash collision conservatively refuses the job. */
static bool
unique(struct ipsec_inventory *inv, enum section kind, const char *name)
{
	uint64_t	 h;
	unsigned	 i;

	h = kind;
	while (*name != '\0')
		h = h * 1099511628211ULL ^ (unsigned char)*name++;
	for (i = 0; i < inv->names; i++)
		if (inv->seen[i] == h)
			return (false);
	if (inv->names == nitems(inv->seen))
		return (false);
	inv->seen[inv->names++] = h;
	return (true);
}

static bool
open_block(struct ipsec_inventory *inv, struct parser *p, const char *key)
{
	enum section kind, enclosing;

	if (p->depth + 1 == nitems(p->stack))
		return (false);
	enclosing = p->stack[p->depth].kind;
	/* The old up/down commands use a single name for both namespaces. */
	if ((inv->new_parent || p->plan != NULL) &&
	    (enclosing == CONNECTIONS || enclosing == CHILDREN) &&
	    (strcasecmp(key, inv->spec->conn) == 0 ||
	    strcasecmp(key, inv->spec->child) == 0))
		return (false);
	switch (enclosing) {
	case ROOT:
		if (strcmp(key, "connections") == 0)
			kind = CONNECTIONS;
		else if (strcmp(key, "secrets") == 0)
			kind = SECRETS;
		else
			return (false);
		break;
	case CONNECTIONS:
		kind = PARENT;
		if (p->plan != NULL && strcmp(key, p->plan->parent) != 0)
			return (false);
		if (!unique(inv, kind, key))
			return (false);
		p->ours = strcmp(key, inv->spec->conn) == 0;
		p->local = p->remote = p->distinct = p->version = false;
		break;
	case PARENT:
		if (strcmp(key, "local") == 0)
			kind = LOCAL;
		else if (strcmp(key, "remote") == 0)
			kind = REMOTE;
		else if (strcmp(key, "children") == 0)
			kind = CHILDREN;
		else
			return (false);
		break;
	case CHILDREN:
		kind = CHILD;
		if (p->plan != NULL && strcmp(key, p->plan->child) != 0)
			return (false);
		if (strcmp(key, inv->spec->child) == 0 || !unique(inv, kind, key))
			return (false);
		p->local_ts = p->remote_ts = NULL;
		break;
	case SECRETS:
		kind = SECRET;
		if (!unique(inv, kind, key))
			return (false);
		break;
	default:
		return (false);
	}
	p->stack[++p->depth] = (struct block){ .kind = kind };
	return (true);
}

static bool
close_block(struct ipsec_inventory *inv, struct parser *p)
{
	const struct arc_job_spec *sp = inv->spec;

	if (p->depth == 0)
		return (false);
	switch (p->stack[p->depth--].kind) {
	case CHILD:
		if (p->ours && (p->local_ts == NULL || p->remote_ts == NULL ||
		    !ipsec_route_disjoint(sp, p->local_ts, p->remote_ts)))
			return (false);
		break;
	case PARENT:
		/* Neither side of a different IKE may match the transit IKE. */
		if (inv->new_parent)
			return (p->local && p->remote);
		if (p->ours) {
			if (!p->version || !p->local || !p->remote ||
			    ++inv->parents != 1)
				return (false);
		} else if (strcmp(sp->local_ts, TRANSIT_TS) == 0 &&
		    !p->distinct)
			return (false);
		break;
	default:
		break;
	}
	return (true);
}

/*
 * Literal DNS-style IKE identities only. Require two or more labels and
 * an alphabetic start to the final label to exclude numeric address forms.
 * No DNS resolution, identity type prefixes, aliases or wildcard matching.
 */
bool
ipsec_transit_id(const char *s)
{
	const char	*p;
	size_t		 len;

	if (s == NULL || strlen(s) > 253)
		return (false);
	for (p = s; ; p += len + 1) {
		len = strspn(p, ALNUM "-");
		if (len == 0 || len > 63 || p[0] == '-' || p[len - 1] == '-')
			return (false);
		if (p[len] == '\0')
			return (p != s && strchr(ALPHA, *p) != NULL);
		if (p[len] != '.')
			return (false);
	}
}

/* Do not treat wildcards, type prefixes, regexes or alternate spellings
 * of an identity as proof that two IKE connections are distinguishable. */
static bool
plain_id(const char *s)
{

	return (s != NULL && *s != '\0' && *s != '@' &&
	    strcmp(s, "0.0.0.0") != 0 && s[strspn(s, NAME ".@")] == '\0' &&
	    s[strlen(s) - 1] != '.');
}

/* Only a single CIDR, optionally restricted to GRE. The caller checks
 * both networks, ignoring protocol restrictions for overlap purposes. */
static bool
selector(char *s)
{
	char *suffix;

	if ((suffix = strchr(s, '[')) != NULL) {
		if (strcmp(suffix, "[gre]") != 0)
			return (false);
		*suffix = '\0';
	}
	return (*s != '\0' && strlen(s) < 52 &&
	    s[strspn(s, "0123456789abcdefABCDEF:./")] == '\0');
}

static bool
known_option(enum section kind, const char *key)
{
	const char	*options;
	size_t		 len;

	/* Allow ordinary settings that do not define bindings. An unknown
	 * option, extension or alias needs an explicit review first. */
	switch (kind) {
	case PARENT:
		options = "local_addrs remote_addrs local_port remote_port "
		    "proposals vips aggressive pull dscp encap mobike dpd_delay "
		    "dpd_timeout fragmentation childless send_certreq send_cert "
		    "ppk_id ppk_required keyingtries unique reauth_time "
		    "rekey_time over_time rand_time pools ocsp";
		break;
	case LOCAL:
	case REMOTE:
		options = "auth round certs cacerts pubkeys eap_id aaa_id "
		    "xauth_id groups cert_policy revocation";
		break;
	case CHILD:
		options = "mode policies esp_proposals ah_proposals "
		    "start_action dpd_action close_action updown ipcomp "
		    "inactivity rekey_time life_time rand_time rekey_bytes "
		    "life_bytes rand_bytes rekey_packets life_packets "
		    "rand_packets replay_window hw_offload priority "
		    "interface copy_df copy_ecn copy_dscp";
		break;
	default:
		return (false);
	}
	while (*options != '\0') {
		len = strcspn(options, " ");
		if (strncmp(key, options, len) == 0 && key[len] == '\0')
			return (true);
		options += len;
		options += strspn(options, " ");
	}
	return (false);
}

static bool
setting(struct ipsec_inventory *inv, struct parser *p, const char *key,
    char *value)
{
	enum section	 kind;
	const char	*expected, *err;
	uint32_t	 reqid;

	kind = p->stack[p->depth].kind;
	if (kind == SECRET)
		return (true);
	if (strcmp(key, "reqid") == 0) {
		if (kind != CHILD || *value == '0' ||
		    value[strspn(value, "0123456789")] != '\0')
			return (false);
		reqid = (uint32_t)strtonum(value, 1, UINT32_MAX, &err);
		if (p->plan != NULL) {
			if (reqid != p->plan->reqid)
				return (false);
			p->fixed_reqid = true;
		}
		return (err == NULL && reqid != inv->spec->reqid &&
		    unique(inv, REQID, value));
	}
	if (strcmp(key, "version") == 0) {
		p->version = strcmp(value, "2") == 0;
		return (kind == PARENT && (p->version || !p->ours));
	}
	if (strcmp(key, "id") == 0) {
		if (kind != LOCAL && kind != REMOTE)
			return (false);
		expected = kind == LOCAL ? inv->local_id : inv->remote_id;
		if (inv->new_parent) {
			if (!ipsec_distinct_id(value, expected))
				return (false);
		} else {
			if (plain_id(value) && strcasecmp(value, expected) != 0)
				p->distinct = true;
			if (!p->ours)
				return (true);
			if (strcmp(value, expected) != 0)
				return (false);
		}
		if (kind == LOCAL)
			p->local = true;
		else
			p->remote = true;
		return (true);
	}
	if (strcmp(key, "local_ts") == 0 || strcmp(key, "remote_ts") == 0) {
		if (kind != CHILD)
			return (false);
		if (!p->ours)
			return (true);
		if (!selector(value))
			return (false);
		if (*key == 'l')
			p->local_ts = value;
		else
			p->remote_ts = value;
		return (true);
	}
	return (known_option(kind, key));
}

static char *
trim(char *s)
{
	size_t n;

	s += strspn(s, SPACE);
	n = strlen(s);
	while (n != 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
	return (s);
}

/* One declaration per line. A whole quoted value may contain a comment
 * character. No escapes, multiline values or concatenated strings. */
static bool
statement(struct ipsec_inventory *inv, struct parser *p, char *line,
    bool main_file)
{
	struct block	*b;
	char		*key, *tail, *end;
	size_t		 i;
	bool		 assignment, quoted;

	quoted = false;
	for (end = line; *end != '\0'; end++) {
		if (*end == '#' && !quoted) {
			*end = '\0';
			break;
		}
		if (*end == '"')
			quoted = !quoted;
		else if (*end == '\\' ||
		    ((unsigned char)*end < ' ' && *end != '\t'))
			return (false);
	}
	if (quoted)
		return (false);
	key = trim(line);
	if (*key == '\0')
		return (true);
	if (strcmp(key, "}") == 0)
		return (close_block(inv, p));
	end = key + strspn(key, NAME);
	if (end == key || *end == '\0')
		return (false);
	tail = trim(end);
	if (end != tail && (size_t)(end - key) == strlen("include") &&
	    strncmp(key, "include", strlen("include")) == 0)
		return (main_file && p->depth == 0 &&
		    strcmp(tail, "conf.d/*.conf") == 0 && ++inv->includes == 1);
	assignment = *tail == '=';
	if (!assignment && strcmp(tail, "{") != 0)
		return (false);
	tail = trim(tail + 1);
	*end = '\0';
	if (strcmp(key, "include") == 0)
		return (false);
	b = &p->stack[p->depth];
	for (i = 0; i < b->nkeys; i++)
		if (strcmp(b->keys[i], key) == 0)
			return (false);
	if (b->nkeys == nitems(b->keys))
		return (false);
	b->keys[b->nkeys++] = key;
	if (!assignment)
		return (open_block(inv, p, key));
	if (*tail == '"') {
		tail++;
		end = strchr(tail, '"');
		if (end == NULL || end[1] != '\0')
			return (false);
		*end = '\0';
	} else if (strpbrk(tail, "\"{}") != NULL)
		return (false);
	return (*tail != '\0' && setting(inv, p, key, tail));
}

bool
ipsec_inventory_scan(struct ipsec_inventory *inv, char *text, bool main_file,
    const struct ipsec_reservation *plan)
{
	struct parser	 p = { .plan = plan };
	char		*line;

	if (inv == NULL || inv->failed)
		return (false);
	inv->failed = true;
	if (text == NULL || inv->spec == NULL || inv->spec->conn == NULL ||
	    inv->spec->child == NULL || inv->spec->local_ts == NULL ||
	    inv->spec->remote_ts == NULL || !plain_id(inv->local_id) ||
	    !plain_id(inv->remote_id) || (main_file && inv->main_seen))
		return (false);
	if (inv->new_parent && (!ipsec_transit_id(inv->local_id) ||
	    !ipsec_transit_id(inv->remote_id) ||
	    strcasecmp(inv->local_id, inv->remote_id) == 0 ||
	    strcasecmp(inv->spec->conn, inv->spec->child) == 0 ||
	    strcasecmp(inv->spec->conn, "include") == 0 ||
	    strcasecmp(inv->spec->child, "include") == 0 ||
	    !inv->spec->has_reqid || inv->spec->reqid == 0 ||
	    inv->spec->reqid > 16383 ||
	    strcmp(inv->spec->local_ts, TRANSIT_TS) != 0 ||
	    strcmp(inv->spec->remote_ts, TRANSIT_TS) != 0))
		return (false);
	if (main_file)
		inv->main_seen = true;
	while ((line = strsep(&text, "\n")) != NULL)
		if (!statement(inv, &p, line, main_file))
			return (false);
	if (p.depth != 0 || (plan != NULL && !p.fixed_reqid))
		return (false);
	inv->failed = false;
	return (true);
}

bool
ipsec_inventory_valid(const struct ipsec_inventory *inv)
{

	return (inv != NULL && !inv->failed && inv->main_seen &&
	    inv->includes == 1 && inv->parents == (inv->new_parent ? 0U : 1U));
}
