/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * The console's settings, changed from the console.
 *
 * web.conf is the administrator's and often not the worker's to write,
 * so what is set here goes to settings.json in the data directory and
 * overrides web.conf for the settings that can change while the console
 * runs.  The others are shown and not changed: the relying party and
 * the origin, which every registered key is bound to, the data
 * directory and the certificates.  A wrong value there locks everyone
 * out, and they are read once, at the start.
 *
 * Other workers see a change at their next request: config_refresh()
 * reads the file again when it has changed.  Values are replaced and
 * the old ones not freed, as a task thread may still hold one.
 */

#include <sys/types.h>
#include <sys/stat.h>

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

#include "console.h"

#define	SETTINGS_FILE	"settings.json"
#define	SETTINGS_LOCK	"settings.lock"

/* K_SECRET: text kept, and never sent back: only whether it is set.
 * K_CASES: a way's cases, an object by type in settings.json and its
 * JSON here, checked by cases_text(). */
enum kind { K_TEXT, K_BOOL, K_SECRET, K_CASES };

static const char	*v_name(const char *);
static const char	*v_url(const char *);
static const char	*v_path(const char *);
static const char	*v_binary(const char *);
static const char	*v_source(const char *);
static const char	*v_ref(const char *);
static const char	*v_keypath(const char *);
static const char	*v_minutes(const char *);
static const char	*v_hours(const char *);
static const char	*v_days(const char *);
static const char	*v_mails(const char *);
static const char	*v_mail(const char *);
static const char	*v_severity(const char *);
static const char	*v_which(const char *);
static const char	*v_secret(const char *);
static const char	*v_safe(const char *);
static const char	*v_ldapurl(const char *);
static const char	*v_capath(const char *);
static const char	*v_dn(const char *);
static const char	*v_attr(const char *);
static const char	*v_tgtoken(const char *);
static const char	*v_chats(const char *);
static const char	*v_sender(const char *);
static const char	*v_prefixes(const char *);
static const char	*v_cooldown(const char *);
static const char	*v_nacmdef(const char *);
static void		 put(ucl_object_t *, const char *, ucl_object_t *);

static struct setting {
	const char	*key;
	enum kind	 kind;
	const char	*label;
	const char	*help;
	const char	*(*valid)(const char *);	/* NULL, or why not */
	char		*base;				/* from web.conf */
	char		*over;				/* from settings.json */
} settings[] = {
	{ "rp_name", K_TEXT, "Name shown by security keys",
	    "What a key or passkey calls this console when it asks.", v_name,
	    NULL, NULL },
	{ "update_check", K_BOOL, "Check for new releases",
	    "Ask the release feed every few hours and say when a newer "
	    "version is out.", NULL, NULL, NULL },
	{ "update_url", K_TEXT, "Release feed",
	    "A URL in the shape of GitHub's releases/latest.", v_url, NULL,
	    NULL },
	{ "agent_binary", K_TEXT, "arcana-agent to send",
	    "The program sent to hosts when they are updated, until a host "
	    "has built one from the repository below.", v_binary, NULL, NULL },
	{ "agent_source", K_TEXT, "Repository to build arcana-agent from",
	    "A git repository with the Arcana tree. With one set, a host can "
	    "be asked to build the agent; empty for none. Whoever sets this "
	    "decides what runs as root on every host.", v_source, NULL,
	    NULL },
	{ "agent_ref", K_TEXT, "Branch or tag to build",
	    "Empty for the repository's own.", v_ref, NULL, NULL },
	{ "agent_ssh_key", K_TEXT, "SSH key for git, on the host that builds",
	    "For a repository reached over SSH: the path of a private key "
	    "on the build host, readable by nobody, whom git runs as. Empty "
	    "for a key the host makes for itself and shows you, to allow as "
	    "a deploy key.", v_keypath, NULL, NULL },
	{ "session_idle", K_TEXT, "Signed out after, idle, in minutes",
	    "A sign-in not used for this long ends: from 5 to 1440 minutes.",
	    v_minutes, NULL, NULL },
	{ "session_max", K_TEXT, "A sign-in lasts at most, in hours",
	    "However much it is used: from 1 to 720 hours. Changed, it holds "
	    "for the sign-ins there are too.", v_hours, NULL, NULL },
	{ "hsts_days", K_TEXT, "Browsers kept to HTTPS, in days",
	    "Over HTTPS, Strict-Transport-Security tells a browser to refuse "
	    "this host over plain HTTP for so long (this host alone, not its "
	    "domain's others): from 0, none sent, to 730.", v_days, NULL,
	    NULL },
	{ "mail_to", K_TEXT, "Mail to",
	    "Addresses, a comma between them; empty for no mail. Sent by "
	    "sendmail(8) on the console's host: dma(8) as FreeBSD comes, "
	    "relaying as /etc/dma/dma.conf says.", v_mails, NULL, NULL },
	{ "mail_from", K_TEXT, "Mail from",
	    "The sender's address; empty for arcana@ this host's name.",
	    v_mail, NULL, NULL },
	{ "mail_faults", K_TEXT, "Faults mailed",
	    "The least severity mailed, and their clearing: Critical, Major, "
	    "Minor or Warning; none for none.", v_severity, NULL, NULL },
	{ "mail_jobs", K_TEXT, "Jobs mailed",
	    "failed, all or none.", v_which, NULL, NULL },
	{ "mail_runs", K_TEXT, "Workflow runs mailed",
	    "failed, all or none.", v_which, NULL, NULL },
	{ "mail_limits", K_BOOL, "Limits crossed mailed",
	    "A message when a host's usage goes over a limit set on its "
	    "Usage tab, and again when it is back under: its CPU, memory, "
	    "swap and disk space (90%, 90%, 50% and 90% unless changed there; "
	    "back under at 5 points below), or a rule of yours there for an "
	    "interface, a disk or a jail (back under below nine tenths of "
	    "it). Measured only while the host keeps history.", NULL, NULL, NULL },
	{ "mail_case", K_CASES, "What is mailed, case by case",
	    "Of each case, a fault's type or a limit crossed, whether it is "
	    "mailed (of what the two above tell) and a cool-down of its own "
	    "in minutes; empty, the one for all below. A case of a type not "
	    "listed, a newer agent's, is mailed with that one.", NULL, NULL,
	    NULL },
	{ "telegram_chats", K_TEXT, "Telegram chats",
	    "Where the bot writes: chat ids (a number; a group's is negative) "
	    "or @channel names, a space between them; empty for none. Ask "
	    "@userinfobot for yours, and write to the bot once first.",
	    v_chats, NULL, NULL },
	{ "telegram_token", K_SECRET, "Telegram bot token",
	    "As BotFather gave it. Kept in the data directory, readable by "
	    "the console alone; never shown again.", v_tgtoken, NULL, NULL },
	{ "telegram_via", K_TEXT, "Telegram sent from",
	    "The host whose agent sends the messages to api.telegram.org "
	    "over HTTPS (its name or id): one that reaches the world "
	    "outside. Empty for the agent beside the console.", v_sender,
	    NULL, NULL },
	{ "telegram_faults", K_TEXT, "Faults to Telegram",
	    "The least severity sent, and their clearing: Critical, Major, "
	    "Minor or Warning; none for none.", v_severity, NULL, NULL },
	{ "telegram_jobs", K_TEXT, "Jobs to Telegram",
	    "failed, all or none.", v_which, NULL, NULL },
	{ "telegram_runs", K_TEXT, "Workflow runs to Telegram",
	    "failed, all or none.", v_which, NULL, NULL },
	{ "telegram_limits", K_BOOL, "Limits crossed to Telegram",
	    "A message when a host's usage goes over a limit set on its "
	    "Usage tab, and again when it is back under: its CPU, memory, "
	    "swap and disk space (90%, 90%, 50% and 90% unless changed there; "
	    "back under at 5 points below), or a rule of yours there for an "
	    "interface, a disk or a jail (back under below nine tenths of "
	    "it). Measured only while the host keeps history.", NULL, NULL, NULL },
	{ "telegram_case", K_CASES, "What is sent to Telegram, case by case",
	    "Of each case, a fault's type or a limit crossed, whether it is "
	    "sent (of what the two above tell) and a cool-down of its own "
	    "in minutes; empty, the one for all below. A case of a type not "
	    "listed, a newer agent's, is sent with that one.", NULL, NULL,
	    NULL },
	{ "mail_sen", K_TEXT, "Security Event Notifications mailed to",
	    "MEF 138's SENs (what the SD-WAN services' security functions "
	    "block and tell): addresses, a comma between them; empty for "
	    "none. The recipients of the SEN policy (R30).", v_mails, NULL,
	    NULL },
	{ "mail_san", K_TEXT, "Security Admin Notifications mailed to",
	    "MEF 138's SANs (a security function policy's values changed): "
	    "addresses, a comma between them; empty for none. The recipients "
	    "of the SAN policy (R36).", v_mails, NULL, NULL },
	{ "telegram_sen", K_TEXT, "Security Event Notifications to Telegram",
	    "Chats the SENs go to, a space between them; empty for none.",
	    v_chats, NULL, NULL },
	{ "telegram_san", K_TEXT, "Security Admin Notifications to Telegram",
	    "Chats the SANs go to, a space between them; empty for none.",
	    v_chats, NULL, NULL },
	{ "feeds_allow_private", K_TEXT, "Threat feeds from private addresses",
	    "A threat feed is fetched only from an address of the internet: "
	    "one that resolves to loopback, private (RFC 1918, ULA), shared "
	    "(100.64/10), link-local (169.254/16, a cloud's metadata), "
	    "multicast or reserved space is refused, at each redirect too. "
	    "The prefixes here are let through all the same, a space between "
	    "them (a mirror of one's own on the LAN: 192.0.2.10/32); empty, "
	    "the default, for none.", v_prefixes, NULL, NULL },
	{ "ldap_url", K_TEXT, "LDAP directory",
	    "ldaps://ldap.example.org or ldap://ldap.example.org (StartTLS is "
	    "then required); empty for no sign-in by LDAP. The server's "
	    "certificate is checked against the system's CAs and its name.",
	    v_ldapurl, NULL, NULL },
	{ "ldap_ca", K_TEXT, "LDAP CA file",
	    "A PEM file on the console's host that holds the directory's CA, "
	    "when it is not among the system's; empty for the system's.",
	    v_capath, NULL, NULL },
	{ "ldap_base", K_TEXT, "LDAP search base",
	    "Where the users are looked up, the subtree under it: "
	    "ou=people,dc=example,dc=org.", v_dn, NULL, NULL },
	{ "ldap_user_attr", K_TEXT, "LDAP user attribute",
	    "The attribute that is the user name: uid (the default), "
	    "sAMAccountName, mail.", v_attr, NULL, NULL },
	{ "ldap_group", K_TEXT, "LDAP group",
	    "A group whose members alone may sign in (member, uniqueMember or "
	    "memberUid): cn=arcana,ou=groups,dc=example,dc=org; empty for "
	    "anyone the base holds.", v_dn, NULL, NULL },
	{ "ldap_bind_dn", K_TEXT, "LDAP reader",
	    "The DN the console binds as to look users up; empty to look "
	    "them up anonymously. Their own bind is what checks a password.",
	    v_dn, NULL, NULL },
	{ "ldap_bind_password", K_SECRET, "LDAP reader's password",
	    "Kept in the data directory, readable by the console alone; "
	    "never shown again.", v_secret, NULL, NULL },
	{ "nacm_exec_default", K_TEXT, "Hosts' default for actions",
	    "What a host's access rules (NACM) do with an action or rpc no "
	    "rule names: permit, as an agent's own rules have it, or deny. "
	    "With deny, the roles synchronized to a host write exec-default "
	    "deny there and, for every user, a permit of each action Arcana "
	    "lets every role run (share/arcana/nacm-allow), so a viewer keeps "
	    "every read it has; the group admin keeps everything. Written at "
	    "each host's next synchronization (Roles: Synchronize roles to "
	    "the hosts). Reads stay permit: the data every role reads is "
	    "named by no list of the agent's. Operators get the Terminal "
	    "(arcana-stream's terminal and terminal-as) only where it is "
	    "permit; with deny a host's admin who wants them to adds a rule "
	    "by hand, in a rule-list of their own.", v_nacmdef, NULL, NULL },
	{ "safe_wait", K_TEXT, "Rollback timer, every host, in seconds",
	    "How long a change made in safe mode waits for the console to be "
	    "heard from again before the host undoes it, for every host "
	    "without a timer of its own: 10 to 3600. Sent with each change, "
	    "so it holds from the next one on. Empty: each agent's own (-w, "
	    "60 unless its flags say).", v_safe, NULL, NULL },
	{ "notify_cooldown", K_TEXT, "Cool-down, in minutes",
	    "Of one thing on one host (CPU over its limit, a fault of an OSPF "
	    "neighbour), the first change is told at once; those after it "
	    "within so long are held, and at its end one line says what "
	    "happened (over and under 7 times, now under), or nothing when it "
	    "ended as it was last told. By mail and Telegram alike, but for a "
	    "case given a cool-down of its own there; 0 tells every change. "
	    "Jobs, runs and security notices are not held.",
	    v_cooldown, NULL, NULL },
};

static struct timespec	loaded;		/* settings.json's mtime when read */
static uint64_t		loaded_revision;	/* publications on the loop */

static const char *
v_name(const char *s)
{

	if (s[0] == '\0' || strlen(s) > 64)
		return ("a name of 1 to 64 characters");
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f)
			return ("no control characters");
	return (NULL);
}

static const char *
v_count(const char *s, long lo, long hi)
{
	char	*end;
	long	 n;

	if (s[0] == '\0' || strlen(s) > 6)
		return ("");
	n = strtol(s, &end, 10);
	return (*end != '\0' || n < lo || n > hi ? "" : NULL);
}

/* An address: something@somewhere, nothing a header could be made of. */
static const char *
v_mail(const char *s)
{
	const char	*at;

	if (s[0] == '\0')
		return (NULL);
	if (strlen(s) > 254 || (at = strchr(s, '@')) == NULL || at == s ||
	    at[1] == '\0' || strchr(at + 1, '@') != NULL)
		return ("an address, name@domain");
	for (; *s != '\0'; s++)
		if ((unsigned char)*s <= 0x20 || *s == 0x7f || strchr("<>(),;:\\\"[]",
		    *s) != NULL)
			return ("an address, name@domain");
	return (NULL);
}

static const char *
v_mails(const char *s)
{
	char		 one[256];
	const char	*e;
	size_t		 n;

	if (strlen(s) > 1000)
		return ("1000 characters at most");
	for (n = 0; *s != '\0'; s = e, n++) {
		s += strspn(s, " ,");
		if (*s == '\0')
			break;
		e = s + strcspn(s, " ,");
		if ((size_t)(e - s) >= sizeof(one) || n >= 16)
			return ("16 addresses at most, a comma between them");
		snprintf(one, sizeof(one), "%.*s", (int)(e - s), s);
		if (v_mail(one) != NULL)
			return ("addresses, name@domain, a comma between them");
	}
	return (NULL);
}

static const char *
v_severity(const char *s)
{

	return (strcmp(s, "Critical") == 0 || strcmp(s, "Major") == 0 ||
	    strcmp(s, "Minor") == 0 || strcmp(s, "Warning") == 0 ||
	    strcmp(s, "none") == 0 ? NULL : "Critical, Major, Minor, Warning "
	    "or none");
}

static const char *
v_which(const char *s)
{

	return (strcmp(s, "failed") == 0 || strcmp(s, "all") == 0 ||
	    strcmp(s, "none") == 0 ? NULL : "failed, all or none");
}

static const char *
v_nacmdef(const char *s)
{

	return (strcmp(s, "permit") == 0 || strcmp(s, "deny") == 0 ? NULL :
	    "permit or deny");
}

/* Is the hosts' default for actions deny (nacm_exec_default), as the
 * roles synchronized write it (ytrans_nacm_sync())? */
bool
nacm_exec_deny(void)
{
	char	*v;
	bool	 deny;

	if ((v = settings_peek("nacm_exec_default")) == NULL)
		return (false);
	deny = strcmp(v, "deny") == 0;
	free(v);
	return (deny);
}

static const char *
v_secret(const char *s)
{

	return (strlen(s) > 1024 ? "1024 characters at most" : NULL);
}

/* A bot's token: digits, a colon, then letters, digits, _ and -. */
static const char *
v_tgtoken(const char *s)
{
	size_t	n;

	if (s[0] == '\0')
		return (NULL);
	n = strspn(s, "0123456789");
	if (n == 0 || s[n] != ':' || s[n + 1] == '\0' || strlen(s) > 128 ||
	    strspn(s + n + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST"
	    "UVWXYZ0123456789_-") != strlen(s + n + 1))
		return ("digits, a colon and letters, digits, _ and -, as "
		    "BotFather gives it");
	return (NULL);
}

/* Prefixes, a space between them, 16 at most: a.b.c.d/n or x::/n. */
static const char *
v_prefixes(const char *s)
{
	char		 buf[64], *slash, *end;
	unsigned char	 a[16];
	const char	*e;
	size_t		 n, k;
	long		 l;

	for (n = 0; *s != '\0'; s = e, n++) {
		s += strspn(s, " ,");
		if (*s == '\0')
			break;
		e = s + strcspn(s, " ,");
		k = (size_t)(e - s);
		if (n == 16)
			return ("16 prefixes at most");
		if (k >= sizeof(buf))
			return ("a prefix is a.b.c.d/n or x::/n");
		memcpy(buf, s, k);
		buf[k] = '\0';
		if ((slash = strchr(buf, '/')) == NULL)
			return ("a prefix is a.b.c.d/n or x::/n");
		*slash++ = '\0';
		l = strtol(slash, &end, 10);
		if (*slash == '\0' || *end != '\0' || l < 0 ||
		    (inet_pton(AF_INET, buf, a) == 1 ? l > 32 :
		    inet_pton(AF_INET6, buf, a) == 1 ? l > 128 : true))
			return ("a prefix is a.b.c.d/n or x::/n");
	}
	return (NULL);
}

/* Chats: numbers (negative for a group) or @names, 8 at most. */
static const char *
v_chats(const char *s)
{
	const char	*e;
	size_t		 n, k;

	for (n = 0; *s != '\0'; s = e, n++) {
		s += strspn(s, " ,");
		if (*s == '\0')
			break;
		e = s + strcspn(s, " ,");
		k = (size_t)(e - s);
		if (n == 8)
			return ("8 chats at most");
		if (s[0] == '@' ? k < 6 || k > 33 || strspn(s + 1,
		    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
		    "_") < k - 1 : k > 20 || k == (s[0] == '-' ? 1u : 0u) ||
		    strspn(s + (s[0] == '-'), "0123456789") < k - (s[0] == '-'))
			return ("a chat is a number (negative for a group) or "
			    "@ and a channel's name");
	}
	return (NULL);
}

/* A host by its name or id: letters, digits, . _ and -. */
static const char *
v_sender(const char *s)
{

	return (strlen(s) > 64 || strspn(s, "abcdefghijklmnopqrstuvwxyzABCD"
	    "EFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(s) ? "a host's "
	    "name or id" : NULL);
}

/* ldap:// or ldaps://, a host, maybe a port, nothing after. */
static const char *
v_ldapurl(const char *s)
{
	const char	*p;

	if (s[0] == '\0')
		return (NULL);
	if (strncmp(s, "ldaps://", 8) == 0)
		p = s + 8;
	else if (strncmp(s, "ldap://", 7) == 0)
		p = s + 7;
	else
		return ("ldap://host[:port] or ldaps://host[:port]");
	if (*p == '\0' || strlen(s) > 253 || strpbrk(p, " \t\r\n\"'\\?#@") !=
	    NULL)
		return ("ldap://host[:port] or ldaps://host[:port]");
	if (*p == '[')
		p = strchr(p, ']') != NULL ? strchr(p, ']') + 1 : p;
	p += strcspn(p, ":/");
	if (*p == ':') {
		p++;
		if (*p == '\0' || strspn(p, "0123456789") == 0 ||
		    atoi(p) < 1 || atoi(p) > 65535)
			return ("a port is 1 to 65535");
		p += strspn(p, "0123456789");
	}
	return (*p == '\0' || strcmp(p, "/") == 0 ? NULL :
	    "nothing after the host and port");
}

/* A CA file's path, or none. */
static const char *
v_capath(const char *s)
{

	return (s[0] == '\0' ? NULL : v_path(s));
}

/* A distinguished name: attribute=value pairs, printable. */
static const char *
v_dn(const char *s)
{

	if (s[0] == '\0')
		return (NULL);
	if (strlen(s) > 512 || strchr(s, '=') == NULL)
		return ("a DN, as cn=x,dc=example,dc=org");
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f)
			return ("no control characters");
	return (NULL);
}

/* An attribute's name: letters, digits and -, a letter first. */
static const char *
v_attr(const char *s)
{

	if (s[0] == '\0')
		return (NULL);
	if (!isalpha((unsigned char)s[0]) || strlen(s) > 64 || strspn(s,
	    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-;")
	    != strlen(s))
		return ("an attribute's name: uid, sAMAccountName, mail");
	return (NULL);
}

static const char *
v_safe(const char *s)
{

	/* Empty: each agent's own. */
	if (s[0] == '\0')
		return (NULL);
	return (v_count(s, SAFE_WAIT_MIN, SAFE_WAIT_MAX) != NULL ? "a number "
	    "of seconds, 10 to 3600" : NULL);
}

static const char *
v_cooldown(const char *s)
{

	return (v_count(s, 0, 1440) != NULL ? "a number of minutes, 0 to "
	    "1440" : NULL);
}

#define	CASES_MAX	64

/*
 * A way's cases, RFC 7951's list ([{"type", "include", "cooldown"}]) or
 * settings.json's object by type, as settings.json keeps them: those
 * that are not the default (told, with notify_cooldown) by type, as
 * JSON.  NULL with *why NULL where none is left; NULL with why where one
 * is not a case.  To be freed.
 */
static char *
cases_text(const ucl_object_t *v, const char **why)
{
	ucl_object_t		*out, *e;
	const ucl_object_t	*c, *in, *cd;
	ucl_object_iter_t	 it;
	const char		*type;
	char			*r;
	size_t			 n, kept;

	*why = NULL;
	if (v == NULL || (ucl_object_type(v) != UCL_ARRAY &&
	    ucl_object_type(v) != UCL_OBJECT)) {
		*why = "a list of cases";
		return (NULL);
	}
	out = ucl_object_typed_new(UCL_OBJECT);
	n = kept = 0;
	it = NULL;
	while (*why == NULL && (c = ucl_object_iterate(v, &it, true)) !=
	    NULL) {
		type = ucl_object_type(v) == UCL_OBJECT ? ucl_object_key(c) :
		    ucl_object_tostring(ucl_object_lookup(c, "type"));
		in = ucl_object_lookup(c, "include");
		cd = ucl_object_lookup(c, "cooldown");
		if (type == NULL || strlen(type) > 23 || !islower(
		    (unsigned char)type[0]) || strspn(type, "abcdefghijklmnop"
		    "qrstuvwxyz0123456789-") != strlen(type))
			*why = "a case a fault's type (bfd, ospf-neighbor) or "
			    "threshold";
		else if (ucl_object_type(c) != UCL_OBJECT || (in != NULL &&
		    ucl_object_type(in) != UCL_BOOLEAN))
			*why = "a case told or not, true or false";
		else if (cd != NULL && (ucl_object_type(cd) != UCL_INT ||
		    ucl_object_toint(cd) < 0 || ucl_object_toint(cd) > 1440))
			*why = "a case's cool-down a number of minutes, 0 to "
			    "1440";
		else if (ucl_object_lookup(out, type) != NULL ||
		    ++n > CASES_MAX)
			*why = "64 cases at most, each once";
		if (*why != NULL || ((in == NULL || ucl_object_toboolean(in)) &&
		    cd == NULL))
			continue;
		e = ucl_object_typed_new(UCL_OBJECT);
		if (in != NULL && !ucl_object_toboolean(in))
			put(e, "include", ucl_object_frombool(false));
		if (cd != NULL)
			put(e, "cooldown", ucl_object_fromint(
			    ucl_object_toint(cd)));
		ucl_object_insert_key(out, e, type, 0, true);
		kept++;
	}
	r = *why == NULL && kept > 0 ? (char *)ucl_object_emit(out,
	    UCL_EMIT_JSON_COMPACT) : NULL;
	ucl_object_unref(out);
	return (r);
}

/* A way's cases' JSON parsed; NULL, not JSON. */
static ucl_object_t *
cases_parse(const char *s)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;

	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	o = ucl_parser_add_string(p, s, 0) ? ucl_parser_get_object(p) : NULL;
	ucl_parser_free(p);
	return (o);
}

static const char *
v_minutes(const char *s)
{

	return (v_count(s, 5, 1440) != NULL ? "a number of minutes, 5 to "
	    "1440" : NULL);
}

static const char *
v_hours(const char *s)
{

	return (v_count(s, 1, 720) != NULL ? "a number of hours, 1 to 720" :
	    NULL);
}

static const char *
v_days(const char *s)
{

	return (v_count(s, 0, 730) != NULL ? "a number of days, 0 to 730" :
	    NULL);
}

static const char *
v_url(const char *s)
{

	if (strncmp(s, "https://", 8) != 0 || strlen(s) > 512)
		return ("an https:// URL");
	for (; *s != '\0'; s++)
		if (!isgraph((unsigned char)*s))
			return ("an https:// URL");
	return (NULL);
}

static const char *
v_path(const char *s)
{

	if (s[0] != '/' || strlen(s) > 512)
		return ("an absolute path");
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f)
			return ("an absolute path");
	return (NULL);
}

/*
 * The program sent to hosts: a file of its own, never one of the
 * console's.  What is in the data directory is its keys, and the agent
 * a host built, which the console must not run.
 */
static const char *
v_binary(const char *s)
{
	struct stat	st;
	char		real[PATH_MAX], data[PATH_MAX];
	size_t		len;

	if (v_path(s) != NULL)
		return ("an absolute path");
	if (realpath(s, real) == NULL)
		strlcpy(real, s, sizeof(real));
	else if (stat(real, &st) == 0 && !S_ISREG(st.st_mode))
		return ("a program, not a directory or a device");
	if (realpath(cfg.datadir, data) == NULL)
		strlcpy(data, cfg.datadir, sizeof(data));
	len = strlen(data);
	if (strncmp(real, data, len) == 0 && (real[len] == '/' || real[len] ==
	    '\0'))
		return ("a program outside the console's data directory");
	return (NULL);
}

/* What git clone takes, and never an option; empty for none. */
static const char *
v_source(const char *s)
{

	if (s[0] == '-' || strlen(s) > 1024)
		return ("a git repository");
	for (; *s != '\0'; s++)
		if (!isgraph((unsigned char)*s))
			return ("a git repository, without blanks");
	return (NULL);
}

static const char *
v_ref(const char *s)
{

	if (s[0] == '-' || strlen(s) > 128)
		return ("a branch or tag name");
	for (; *s != '\0'; s++)
		if (!isalnum((unsigned char)*s) && strchr("._/-", *s) == NULL)
			return ("a branch or tag name");
	return (NULL);
}

/* A path on another machine: only its form can be checked; or empty. */
static const char *
v_keypath(const char *s)
{

	return (s[0] == '\0' ? NULL : v_path(s) != NULL || strchr(s, ' ') !=
	    NULL ? "an absolute path without blanks" : NULL);
}

static struct setting *
find(const char *key)
{
	size_t	i;

	for (i = 0; i < nitems(settings); i++)
		if (strcmp(settings[i].key, key) == 0)
			return (&settings[i]);
	return (NULL);
}

/* What is in force: the override, or what web.conf says. */
static const char *
value(const char *key)
{
	struct setting	*s;

	s = find(key);
	return (s->over != NULL ? s->over : s->base != NULL ? s->base : "");
}

/* A saved override or a proposed one, as text owned by its caller. */
static char *
override_text(const struct setting *s, const ucl_object_t *v, bool edit,
    const char **why)
{
	const char	*val;
	bool		 empty_ok;

	*why = NULL;
	if (v == NULL)
		return (NULL);
	if (s->kind == K_CASES)
		return (cases_text(v, why));
	val = s->kind == K_BOOL ? (ucl_object_toboolean(v) ? "true" :
	    "false") : ucl_object_tostring_forced(v);
	empty_ok = val[0] == '\0' && (!edit || s->valid == v_source ||
	    s->valid == v_ref || s->valid == v_keypath);
	if (s->valid != NULL && !empty_ok && (*why = s->valid(val)) != NULL)
		return (NULL);
	if (edit && strcmp(val, s->base != NULL ? s->base : "") == 0)
		return (NULL);
	return (xstrdup(val));
}

/*
 * One view of the saved overrides, for readers on any thread. Files
 * are replaced whole, so all the values come from the same version.
 */
ucl_object_t *
settings_snapshot(void)
{

	return (store_load(SETTINGS_FILE));
}

/* A copy of a setting in the snapshot, with its web.conf default. */
char *
settings_peek_in(const ucl_object_t *o, const char *key)
{
	const struct setting	*s;
	const char		*why;
	char			*r;

	if ((s = find(key)) == NULL)
		return (xstrdup(""));
	r = override_text(s, ucl_object_lookup(o, key), false, &why);
	if (r == NULL)
		r = xstrdup(s->base != NULL ? s->base : "");
	return (r);
}

/* What a setting is now, for readers on any thread. To be freed. */
char *
settings_peek(const char *key)
{
	ucl_object_t	*o;
	char		*r;

	o = settings_snapshot();
	r = settings_peek_in(o, key);
	ucl_object_unref(o);
	return (r);
}

/* NULL saved means the settings already published on the request loop. */
static bool
same_ldap_settings(const ucl_object_t *seen, const ucl_object_t *saved)
{
	for (size_t i = 0; i < nitems(settings); i++) {
		const struct setting *s = &settings[i];
		char *before, *current;
		bool same;

		if (strncmp(s->key, "ldap_", 5) != 0)
			continue;
		before = settings_peek_in(seen, s->key);
		current = saved != NULL ? settings_peek_in(saved, s->key) : NULL;
		same = strcmp(before, current != NULL ? current : value(s->key)) == 0;
		if (s->kind == K_SECRET) {
			explicit_bzero(before, strlen(before));
			if (current != NULL)
				explicit_bzero(current, strlen(current));
		}
		free(before);
		free(current);
		if (!same)
			return (false);
	}
	return (true);
}

bool
settings_ldap_current(const ucl_object_t *seen)
{

	return (same_ldap_settings(seen, NULL));
}

/* Keep a directory change from racing the account save it authorizes. */
int
settings_ldap_lock(struct store_lock *lock, const ucl_object_t *seen,
    char *why, size_t len)
{
	ucl_object_t *saved;
	int status = 0;

	if (!store_lock_take(lock, SETTINGS_LOCK)) {
		snprintf(why, len, "could not lock the directory settings");
		return (503);
	}
	if ((saved = store_load_map(SETTINGS_FILE, NULL)) == NULL) {
		snprintf(why, len, "could not read the directory settings");
		status = 500;
	} else if (!same_ldap_settings(seen, saved)) {
		snprintf(why, len, "the directory settings changed during sign-in, "
		    "try again");
		status = 409;
	}
	ucl_object_unref(saved);
	if (status != 0)
		store_lock_give(lock);
	return (status);
}

static bool
truth(const char *v)
{

	return (strcmp(v, "true") == 0);
}

/* Put what is in force into cfg.  Old strings stay: see above. */
static void
apply(void)
{
	const char	*v;

	cfg.rp_name = xstrdup(value("rp_name"));
	cfg.update_url = truth(value("update_check")) ?
	    xstrdup(value("update_url")) : NULL;
	cfg.agent_binary = xstrdup(value("agent_binary"));
	v = value("agent_source");
	cfg.agent_source = v[0] != '\0' ? xstrdup(v) : NULL;
	v = value("agent_ref");
	cfg.agent_ref = v[0] != '\0' ? xstrdup(v) : NULL;
	v = value("agent_ssh_key");
	cfg.agent_ssh_key = v[0] != '\0' ? xstrdup(v) : NULL;
	cfg.session_idle = v_minutes(value("session_idle")) == NULL ? atoi(
	    value("session_idle")) * 60 : SESSION_IDLE;
	cfg.session_max = v_hours(value("session_max")) == NULL ? atoi(
	    value("session_max")) * 3600 : SESSION_MAX;
	cfg.hsts_max_age = v_days(value("hsts_days")) == NULL ? atoi(
	    value("hsts_days")) * 86400 : 365 * 86400;
	web_hsts(cfg.hsts_max_age);
	/* The mail's are read where they are used: settings_peek(). */
}

static ucl_object_t *
read_overrides(struct timespec *mtime)
{
	struct stat	sb;
	char		path[1024];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, SETTINGS_FILE);
	memset(mtime, 0, sizeof(*mtime));
	if (stat(path, &sb) == 0)
		*mtime = sb.st_mtim;
	return (store_load(SETTINGS_FILE));
}

static void
publish_overrides(const ucl_object_t *o, struct timespec mtime)
{
	const char	*why;
	size_t		 i;

	loaded = mtime;
	for (i = 0; i < nitems(settings); i++) {
		settings[i].over = override_text(&settings[i], ucl_object_lookup(
		    o, settings[i].key), false, &why);
		if (why != NULL)
			log_msg(LOG_WARNING, "%s/%s: %s: not %s; ignored",
			    cfg.datadir, SETTINGS_FILE, settings[i].key, why);
	}
	apply();
	loaded_revision++;
}

static void
load(void)
{
	ucl_object_t	*o;
	struct timespec	 mtime;

	o = read_overrides(&mtime);
	publish_overrides(o, mtime);
	if (o != NULL)
		ucl_object_unref(o);
}

/*
 * After web.conf is read: remember what it says for the settings that
 * can change, then read the overrides.
 */
void
settings_init(const char *update_check, const char *update_url)
{

	find("rp_name")->base = cfg.rp_name;
	find("update_check")->base = xstrdup(update_check);
	find("update_url")->base = xstrdup(update_url);
	find("agent_binary")->base = cfg.agent_binary;
	find("agent_source")->base = cfg.agent_source;
	find("agent_ref")->base = cfg.agent_ref;
	find("agent_ssh_key")->base = cfg.agent_ssh_key;
	find("session_idle")->base = xstrdup("30");
	find("session_max")->base = xstrdup("12");
	find("hsts_days")->base = xstrdup("365");
	find("telegram_faults")->base = xstrdup("Major");
	find("telegram_jobs")->base = xstrdup("failed");
	find("telegram_runs")->base = xstrdup("failed");
	find("telegram_limits")->base = xstrdup("false");
	find("notify_cooldown")->base = xstrdup("30");
	find("nacm_exec_default")->base = xstrdup("permit");
	find("mail_to")->base = cfg.mail_to;
	find("mail_from")->base = cfg.mail_from;
	find("mail_faults")->base = cfg.mail_faults;
	find("mail_jobs")->base = cfg.mail_jobs;
	find("mail_runs")->base = cfg.mail_runs;
	find("mail_limits")->base = xstrdup(cfg.mail_limits ? "true" :
	    "false");
	load();
}

static bool
settings_changed(struct timespec before)
{
	struct stat	sb;
	char		path[1024];

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, SETTINGS_FILE);
	if (stat(path, &sb) == -1)
		return (before.tv_sec != 0);
	return (sb.st_mtim.tv_sec != before.tv_sec || sb.st_mtim.tv_nsec !=
	    before.tv_nsec);
}

/* Another worker may have changed the settings: read them again. */
void
config_refresh(void)
{

	if (settings_changed(loaded))
		load();
}

static void
put(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, false);
}

/*
 * Merge the edit into the latest saved overrides under the store lock.
 * The worker saves only after validating all the changes.
 */
int
settings_save(const ucl_object_t *set, char *why, size_t len)
{
	struct store_lock	 lock;
	ucl_object_t		*saved, *out;
	const ucl_object_t	*v;
	const struct setting	*s;
	const char		*bad;
	char			*val;
	size_t			 i;
	bool			 edit;
	int			 rc;

	if (!store_lock_take(&lock, SETTINGS_LOCK)) {
		snprintf(why, len, "could not lock the settings");
		return (503);
	}
	if ((saved = store_load_map(SETTINGS_FILE, NULL)) == NULL) {
		store_lock_give(&lock);
		snprintf(why, len, "cannot read the saved settings");
		return (500);
	}
	out = ucl_object_typed_new(UCL_OBJECT);
	rc = 0;
	for (i = 0; i < nitems(settings); i++) {
		s = &settings[i];
		v = ucl_object_lookup(set, s->key);
		if (v != NULL && ucl_object_type(v) == UCL_NULL)
			continue;
		edit = v != NULL && (s->kind != K_SECRET ||
		    ucl_object_tostring_forced(v)[0] != '\0');
		if (!edit)
			v = ucl_object_lookup(saved, s->key);
		val = override_text(s, v, edit, &bad);
		if (edit && bad != NULL) {
			snprintf(why, len, "%s: not %s", s->label, bad);
			rc = 400;
			break;
		}
		if (val == NULL)
			continue;
		put(out, s->key, s->kind == K_BOOL ?
		    ucl_object_frombool(truth(val)) : s->kind == K_CASES ?
		    cases_parse(val) : ucl_object_fromstring(val));
		if (s->kind == K_SECRET)
			explicit_bzero(val, strlen(val));
		free(val);
	}
	if (rc == 0 && store_lock_save(&lock, SETTINGS_FILE, out) != 0) {
		snprintf(why, len, "cannot write %s in the data directory",
		    SETTINGS_FILE);
		rc = 500;
	}
	ucl_object_unref(out);
	ucl_object_unref(saved);
	store_lock_give(&lock);
	return (rc);
}

struct settings_observation {
	struct task	 task;
	ucl_object_t	*overrides;
	struct timespec	 mtime;
	uint64_t	 revision;
	bool		 changed;
};

static int
settings_observe(struct task *task)
{
	struct settings_observation *o = (struct settings_observation *)task;

	o->overrides = read_overrides(&o->mtime);
	return (0);
}

static void
settings_observation_free(struct settings_observation *o)
{

	task_destroy(&o->task);
	ucl_object_unref(o->overrides);
	free(o);
}

/* Keep the write's place until its saved settings have been published. */
bool
settings_saved(struct http_request *req, struct settings_observation **slot)
{
	struct settings_observation	*o = *slot;
	bool				 current;

	if (o != NULL && task_finished(&o->task)) {
		/* A request-time refresh may have applied a newer file. */
		current = o->revision == loaded_revision;
		if (current) {
			log_msg(LOG_NOTICE, "settings changed from the console");
			publish_overrides(o->overrides, o->mtime);
			cyang_changed("settings");
		}
		settings_observation_free(o);
		*slot = NULL;
		o = NULL;
		if (current)
			return (true);
	}
	http_request_sleep(req);
	if (o == NULL) {
		o = xcalloc(1, sizeof(*o));
		o->revision = loaded_revision;
		*slot = o;
		task_create(&o->task, settings_observe);
		task_bind_request(&o->task, req);
		task_run(&o->task);
	}
	return (false);
}

/* The loop owns the waiters. A worker only holds the file observation. */
struct settings_waiter {
	TAILQ_ENTRY(settings_waiter)	 link;
	struct http_request		*req;
	uint64_t			 batch, revision;
	bool				 queued;
};

static TAILQ_HEAD(, settings_waiter) settings_waiters =
    TAILQ_HEAD_INITIALIZER(settings_waiters);
static uint64_t settings_batch;
static bool settings_checking;

static void settings_refresh_start(void);

static int
settings_refresh_run(struct task *task)
{
	struct settings_observation *o = (struct settings_observation *)task;

	o->changed = settings_changed(o->mtime);
	if (o->changed)
		return (settings_observe(task));
	return (0);
}

static void
settings_refresh_done(struct task *task)
{
	struct settings_observation	*o = (struct settings_observation *)task;
	struct settings_waiter		*w;

	/* A save or another route may have already published a newer view. */
	if (o->revision == loaded_revision) {
		if (o->changed)
			publish_overrides(o->overrides, o->mtime);
		while ((w = TAILQ_FIRST(&settings_waiters)) != NULL &&
		    w->batch <= settings_batch) {
			TAILQ_REMOVE(&settings_waiters, w, link);
			w->queued = false;
			w->revision = loaded_revision;
			http_request_wakeup(w->req);
		}
	}
	settings_observation_free(o);
	settings_checking = false;
	settings_refresh_start();
}

static void
settings_refresh_start(void)
{
	struct settings_observation *o;

	if (settings_checking || TAILQ_EMPTY(&settings_waiters))
		return;
	settings_checking = true;
	settings_batch++;
	o = xcalloc(1, sizeof(*o));
	o->mtime = loaded;
	o->revision = loaded_revision;
	task_create(&o->task, settings_refresh_run);
	task_bind_callback(&o->task, settings_refresh_done);
	task_run(&o->task);
}

void
settings_refresh_free(struct http_request *req)
{
	struct settings_waiter *w = req->settings_waiter;

	if (w == NULL)
		return;
	if (w->queued)
		TAILQ_REMOVE(&settings_waiters, w, link);
	free(w);
	req->settings_waiter = NULL;
}

/* Requests arriving after a file check starts need the next check. */
bool
settings_refresh_read(struct http_request *req)
{
	struct settings_waiter *w = req->settings_waiter;

	if (w != NULL && !w->queued && w->revision == loaded_revision) {
		settings_refresh_free(req);
		return (true);
	}
	if (w == NULL) {
		w = xcalloc(1, sizeof(*w));
		w->req = req;
		req->settings_waiter = w;
	}
	if (!w->queued) {
		w->batch = settings_batch + 1;
		w->queued = true;
		TAILQ_INSERT_TAIL(&settings_waiters, w, link);
	}
	http_request_sleep(req);
	settings_refresh_start();
	return (false);
}

/* ---- arcana-console's settings (cyang.c) ----------------------------- */

/* put(), the key copied: a leaf's name is made in a buffer. */
static void
yput(ucl_object_t *o, const char *key, ucl_object_t *v)
{

	ucl_object_insert_key(o, v, key, 0, true);
}

/* A setting's leaf: its key, - for _. */
static void
yname(const char *key, char *buf, size_t len)
{

	snprintf(buf, len, "%s", key);
	for (char *p = buf; *p != '\0'; p++)
		if (*p == '_')
			*p = '-';
}

/* Whether a setting's leaf is a number. */
static bool
numeric(const struct setting *s)
{

	return (s->valid == v_minutes || s->valid == v_hours || s->valid ==
	    v_days || s->valid == v_safe || s->valid == v_cooldown);
}

/* A setting's value v as its leaf has it; NULL, the leaf left out (a
 * number or an enumeration's value it is not). */
static ucl_object_t *
leaf_of(const struct setting *s, const char *v)
{
	char	*end;
	long	 n;

	if (s->kind == K_BOOL)
		return (ucl_object_frombool(truth(v)));
	if (numeric(s)) {
		n = strtol(v, &end, 10);
		return (v[0] == '\0' || *end != '\0' || s->valid(v) != NULL ?
		    NULL : ucl_object_fromint(n));
	}
	if (s->valid == v_severity || s->valid == v_which)
		return (v[0] == '\0' || s->valid(v) != NULL ? NULL :
		    ucl_object_fromstring(v));
	return (ucl_object_fromstring(v));
}

/* A way's cases (settings.json's JSON) as its list has them. */
static ucl_object_t *
cases_yang(const char *text)
{
	ucl_object_t		*o, *a, *e;
	const ucl_object_t	*c, *v;
	ucl_object_iter_t	 it;

	a = ucl_object_typed_new(UCL_ARRAY);
	if ((o = cases_parse(text)) == NULL)
		return (a);
	it = NULL;
	while ((c = ucl_object_iterate(o, &it, true)) != NULL) {
		e = ucl_object_typed_new(UCL_OBJECT);
		yput(e, "type", ucl_object_fromstring(ucl_object_key(c)));
		yput(e, "include", ucl_object_frombool((v = ucl_object_lookup(c,
		    "include")) == NULL || ucl_object_toboolean(v)));
		if ((v = ucl_object_lookup(c, "cooldown")) != NULL)
			yput(e, "cooldown", ucl_object_fromint(
			    ucl_object_toint(v)));
		ucl_array_append(a, e);
	}
	ucl_object_unref(o);
	return (a);
}

/* arcana-console:settings's value: what is in force, of a secret
 * whether it is set, where each comes from, what web.conf alone sets. */
ucl_object_t *
settings_yang(void)
{
	ucl_object_t	*o, *src, *e, *f, *x;
	char		 name[64], set[80];
	size_t		 i;

	o = ucl_object_typed_new(UCL_OBJECT);
	src = ucl_object_typed_new(UCL_ARRAY);
	for (i = 0; i < nitems(settings); i++) {
		yname(settings[i].key, name, sizeof(name));
		if (settings[i].kind == K_SECRET) {
			snprintf(set, sizeof(set), "%s-set", name);
			yput(o, set, ucl_object_frombool(value(
			    settings[i].key)[0] != '\0'));
		} else if (settings[i].kind == K_CASES) {
			if (value(settings[i].key)[0] != '\0')
				yput(o, name, cases_yang(value(
				    settings[i].key)));
		} else if ((x = leaf_of(&settings[i], value(settings[i].key))) !=
		    NULL)
			yput(o, name, x);
		e = ucl_object_typed_new(UCL_OBJECT);
		yput(e, "name", ucl_object_fromstring(name));
		yput(e, "overridden", ucl_object_frombool(settings[i].over !=
		    NULL));
		if (settings[i].kind != K_SECRET && settings[i].base != NULL)
			yput(e, "web-conf", ucl_object_fromstring(
			    settings[i].base));
		yput(e, "label", ucl_object_fromstring(settings[i].label));
		yput(e, "help", ucl_object_fromstring(settings[i].help));
		ucl_array_append(src, e);
	}
	yput(o, "source", src);
	f = ucl_object_typed_new(UCL_OBJECT);
	yput(f, "relying-party", ucl_object_fromstring(cfg.rp_id != NULL ?
	    cfg.rp_id : ""));
	yput(f, "origin", ucl_object_fromstring(cfg.origin != NULL ?
	    cfg.origin : ""));
	yput(f, "data-directory", ucl_object_fromstring(cfg.datadir));
	yput(f, "cookie-secure", ucl_object_frombool(cfg.cookie_secure));
	yput(f, "agent-certificates", ucl_object_fromstring(cfg.tls_own ?
	    "the console's own CA, in the data directory" : cfg.tls_cert !=
	    NULL ? cfg.tls_cert : ""));
	yput(o, "fixed", f);
	return (o);
}

/*
 * The settings changed from was to now, passed to the worker: a leaf
 * left out null (web.conf's again); a secret left out as it is, an
 * empty one null.  0, or the HTTP status and why.
 */
int
settings_yang_changes(struct http_request *req __unused,
    const ucl_object_t *was, const ucl_object_t *now, ucl_object_t **changes,
    char *why __unused, size_t len __unused)
{
	ucl_object_t		*set;
	const ucl_object_t	*a, *b;
	const char		*bad;
	char			 name[64], *ta, *tb;
	size_t			 i;
	bool			 same;

	set = ucl_object_typed_new(UCL_OBJECT);
	for (i = 0; i < nitems(settings); i++) {
		yname(settings[i].key, name, sizeof(name));
		a = ucl_object_lookup(was, name);
		b = ucl_object_lookup(now, name);
		/* A way's cases: changed if what is kept of them is. */
		if (settings[i].kind == K_CASES) {
			ta = a != NULL ? cases_text(a, &bad) : NULL;
			tb = b != NULL ? cases_text(b, &bad) : NULL;
			bad = b != NULL ? bad : NULL;
			same = bad == NULL && (ta == NULL ? tb == NULL : tb !=
			    NULL && strcmp(ta, tb) == 0);
			free(ta);
			free(tb);
			if (same)
				continue;
			yput(set, settings[i].key, b == NULL ?
			    ucl_object_typed_new(UCL_NULL) :
			    ucl_object_copy(b));
			continue;
		}
		if (settings[i].kind == K_SECRET) {
			if (b == NULL)
				continue;
			yput(set, settings[i].key, ucl_object_tostring_forced(
			    b)[0] == '\0' ? ucl_object_typed_new(UCL_NULL) :
			    ucl_object_fromstring(ucl_object_tostring_forced(
			    b)));
			continue;
		}
		if ((a == NULL && b == NULL) || (a != NULL && b != NULL &&
		    strcmp(ucl_object_tostring_forced(a),
		    ucl_object_tostring_forced(b)) == 0))
			continue;
		yput(set, settings[i].key, b == NULL ? ucl_object_typed_new(
		    UCL_NULL) : settings[i].kind == K_BOOL ?
		    ucl_object_frombool(ucl_object_toboolean(b)) :
		    ucl_object_fromstring(ucl_object_tostring_forced(b)));
	}
	*changes = set;
	return (0);
}
