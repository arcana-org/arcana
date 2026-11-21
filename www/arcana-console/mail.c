/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Alerts: what happened on the hosts, told to who asked for it whether
 * or not a page is open, by mail and by Telegram, each as its own
 * settings say: faults (of a severity and above), a figure of history
 * over its limit and back, jobs (those that failed, or all) and
 * workflow runs (the same); by mail to the addresses in mail_to, by
 * Telegram to telegram_chats, through a bot.
 *
 * The console's host sends it: sendmail(8) -t, as FreeBSD comes, is
 * mailwrapper(8) and dma(8), which relays as /etc/dma/dma.conf says;
 * web.conf's sendmail names another.  Arcana sets up no mail server.
 * A Telegram message is sent by an agent (luxuria/telegram.c), the one
 * of the host telegram_via names
 * or the one beside the console: the host that reaches the world
 * outside, not the console.
 *
 * One worker reads each host's events, from the newest it has seen, a
 * tick at a time: those told go out in one message a tick on each way,
 * and twenty an hour at most; the rest wait for the next.  A host first
 * read is read from its newest: what happened before is not mailed.
 * A change of one thing on one host told, those after it within the
 * cool-down are held and said in one line at its end (cool_pass()); a
 * way's cases (mail_case, telegram_case) leave a fault's type, or the
 * limits crossed, out of that way, or give it a cool-down of its own; a
 * host's mutes (servers.c) leave its utilization, its sessions or all
 * of it out, and one whose agent samples nothing its utilization.  What
 * must go (a commit, or a job, that could not be undone) goes whatever
 * these say.
 */

#include <sys/param.h>
#include <sys/file.h>
#include <sys/wait.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

#include <ucl.h>

#include "console.h"
#include "restconf.h"

#define	MAIL_LOCK	"mail.lock"
#define	MAIL_HOUR_MAX	20
#define	MAIL_HOSTS	64
#define	MAIL_HELD	(64 * 1024)	/* text waiting for the next mail */

extern char	**environ;

static pthread_mutex_t	 lock = PTHREAD_MUTEX_INITIALIZER;

/* Each way alerts go: what waits for its next message, the hour's;
 * then MEF 138's SENs and SANs (sen.c), each way to their own
 * recipients. */
enum { CH_MAIL, CH_TELEGRAM, CH_SEN_MAIL, CH_SEN_TG, CH_SAN_MAIL,
    CH_SAN_TG, CH_N };
static struct chan {
	time_t	 sent_at[MAIL_HOUR_MAX];	/* the last hour's */
	char	*held;		/* lines not yet sent */
	size_t	 nheld, held_lines;
} chans[CH_N];

struct cursor {
	char		id[9];
	uint64_t	last;
};
static struct cursor	cursors[MAIL_HOSTS];
static size_t		ncursors;

/*
 * A case of the alerts on a way (mail_case, telegram_case): a fault's
 * type, or threshold; whether it is told, and its own cool-down in
 * minutes, -1 notify_cooldown's.
 */
struct acase {
	char	type[24];
	bool	include;
	int	cooldown;
};

/*
 * The mail's settings as they are now, read for each use: the threads
 * here are not the worker's, which alone changes cfg.
 */
struct mailconf {
	char	*to, *from, *faults, *jobs, *runs;
	bool	 limits;
	char	*tg_chats, *tg_token, *tg_via, *tg_faults, *tg_jobs, *tg_runs;
	bool	 tg_limits;
	char	*sen_to, *san_to, *tg_sen, *tg_san;	/* the notices' */
	time_t	 cooldown;		/* notify_cooldown, in seconds */
	struct acase	*cases[2];	/* CH_MAIL's, CH_TELEGRAM's */
	size_t		 ncases[2];
};

/* A way's cases, from the JSON settings.c keeps (by type). */
static void
cases_load(struct mailconf *mc, const ucl_object_t *settings, int ch,
    const char *key)
{
	struct ucl_parser	*p;
	ucl_object_t		*o;
	const ucl_object_t	*c, *v;
	ucl_object_iter_t	 it;
	struct acase		*a;
	char			*text;
	size_t			 n;

	mc->cases[ch] = NULL;
	mc->ncases[ch] = 0;
	text = settings_peek_in(settings, key);
	p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
	    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
	o = text[0] != '\0' && ucl_parser_add_string(p, text, 0) ?
	    ucl_parser_get_object(p) : NULL;
	ucl_parser_free(p);
	free(text);
	if (o == NULL)
		return;
	n = 0;
	it = NULL;
	while (ucl_object_type(o) == UCL_OBJECT && ucl_object_iterate(o, &it,
	    true) != NULL)
		n++;
	mc->cases[ch] = xcalloc(n + 1, sizeof(*mc->cases[ch]));
	it = NULL;
	while (mc->ncases[ch] < n && (c = ucl_object_iterate(o, &it, true)) !=
	    NULL) {
		a = &mc->cases[ch][mc->ncases[ch]++];
		snprintf(a->type, sizeof(a->type), "%s", ucl_object_key(c));
		a->include = (v = ucl_object_lookup(c, "include")) == NULL ||
		    ucl_object_toboolean(v);
		a->cooldown = (v = ucl_object_lookup(c, "cooldown")) != NULL ?
		    (int)ucl_object_toint(v) : -1;
	}
	ucl_object_unref(o);
}

static void
mc_load(struct mailconf *mc)
{
	ucl_object_t	*settings;
	char		*l;
	long		 n;

	settings = settings_snapshot();
	mc->to = settings_peek_in(settings, "mail_to");
	mc->from = settings_peek_in(settings, "mail_from");
	mc->faults = settings_peek_in(settings, "mail_faults");
	mc->jobs = settings_peek_in(settings, "mail_jobs");
	mc->runs = settings_peek_in(settings, "mail_runs");
	l = settings_peek_in(settings, "mail_limits");
	mc->limits = strcmp(l, "true") == 0;
	free(l);
	mc->tg_chats = settings_peek_in(settings, "telegram_chats");
	mc->tg_token = settings_peek_in(settings, "telegram_token");
	mc->tg_via = settings_peek_in(settings, "telegram_via");
	mc->tg_faults = settings_peek_in(settings, "telegram_faults");
	mc->tg_jobs = settings_peek_in(settings, "telegram_jobs");
	mc->tg_runs = settings_peek_in(settings, "telegram_runs");
	l = settings_peek_in(settings, "telegram_limits");
	mc->tg_limits = strcmp(l, "true") == 0;
	free(l);
	mc->sen_to = settings_peek_in(settings, "mail_sen");
	mc->san_to = settings_peek_in(settings, "mail_san");
	mc->tg_sen = settings_peek_in(settings, "telegram_sen");
	mc->tg_san = settings_peek_in(settings, "telegram_san");
	l = settings_peek_in(settings, "notify_cooldown");
	n = l[0] != '\0' ? strtol(l, NULL, 10) : 30;
	free(l);
	if (n < 0 || n > 1440)
		n = 30;
	mc->cooldown = (time_t)n * cfg.cooldown_unit;
	cases_load(mc, settings, CH_MAIL, "mail_case");
	cases_load(mc, settings, CH_TELEGRAM, "telegram_case");
	ucl_object_unref(settings);
}

static void
mc_free(struct mailconf *mc)
{

	free(mc->to);
	free(mc->from);
	free(mc->faults);
	free(mc->jobs);
	free(mc->runs);
	free(mc->tg_chats);
	explicit_bzero(mc->tg_token, strlen(mc->tg_token));
	free(mc->tg_token);
	free(mc->tg_via);
	free(mc->tg_faults);
	free(mc->tg_jobs);
	free(mc->tg_runs);
	free(mc->sen_to);
	free(mc->san_to);
	free(mc->tg_sen);
	free(mc->tg_san);
	free(mc->cases[CH_MAIL]);
	free(mc->cases[CH_TELEGRAM]);
}

/*
 * Whether way ch (CH_MAIL or CH_TELEGRAM) tells case type, and in cd
 * its cool-down in seconds: the case's own, else notify_cooldown.  A
 * type no entry names, a newer agent's, is told with notify_cooldown:
 * never lost for want of a setting.
 */
static bool
case_told(const struct mailconf *mc, int ch, const char *type, time_t *cd)
{
	size_t	i;

	*cd = mc->cooldown;
	for (i = 0; type != NULL && i < mc->ncases[ch]; i++)
		if (strcmp(mc->cases[ch][i].type, type) == 0) {
			if (mc->cases[ch][i].cooldown >= 0)
				*cd = (time_t)mc->cases[ch][i].cooldown *
				    cfg.cooldown_unit;
			return (mc->cases[ch][i].include);
		}
	return (true);
}

/* Where a way goes: the addresses, or the chats. */
static const char *
chan_to(const struct mailconf *mc, int ch)
{

	switch (ch) {
	case CH_MAIL:
		return (mc->to);
	case CH_TELEGRAM:
		return (mc->tg_chats);
	case CH_SEN_MAIL:
		return (mc->sen_to);
	case CH_SEN_TG:
		return (mc->tg_sen);
	case CH_SAN_MAIL:
		return (mc->san_to);
	default:
		return (mc->tg_san);
	}
}

static bool
chan_mail(int ch)
{

	return (ch == CH_MAIL || ch == CH_SEN_MAIL || ch == CH_SAN_MAIL);
}

/* Is the way on: somewhere to tell, and for Telegram a bot. */
static bool
chan_on(const struct mailconf *mc, int ch)
{

	return (chan_to(mc, ch)[0] != '\0' && (chan_mail(ch) ||
	    mc->tg_token[0] != '\0'));
}

/* The settings as a way has them: the alerts' with that way's
 * recipients in place of mail_to or telegram_chats. */
static void
chan_conf(struct mailconf *mc, int ch)
{
	char	*to;

	if (ch == CH_MAIL || ch == CH_TELEGRAM)
		return;
	to = xstrdup(chan_to(mc, ch));
	if (chan_mail(ch)) {
		free(mc->to);
		mc->to = to;
	} else {
		free(mc->tg_chats);
		mc->tg_chats = to;
	}
}

static const char *
from_address(const struct mailconf *mc, char *buf, size_t len)
{
	char	host[MAXHOSTNAMELEN];

	if (mc->from[0] != '\0')
		return (mc->from);
	if (gethostname(host, sizeof(host)) != 0)
		strlcpy(host, "localhost", sizeof(host));
	snprintf(buf, len, "arcana@%s", host);
	return (buf);
}

/* At most max bytes of s, not cutting a UTF-8 character in two. */
static size_t
utf8_cut(const char *s, size_t max)
{
	size_t	n;

	if ((n = strlen(s)) <= max)
		return (n);
	n = max;
	while (n > 0 && ((unsigned char)s[n] & 0xc0) == 0x80)
		n--;
	return (n);
}

/* A header's words, =?UTF-8?B?...?= where they are not ASCII. */
static void
header_text(char *out, size_t len, const char *s)
{
	const unsigned char	*p;
	unsigned char		*b;
	size_t			 n;

	for (p = (const unsigned char *)s; *p != '\0'; p++)
		if (*p >= 0x80 || *p < 0x20)
			break;
	if (*p == '\0') {
		snprintf(out, len, "%s", s);
		return;
	}
	n = utf8_cut(s, 300);
	if ((b = malloc(4 * ((n + 2) / 3) + 1)) == NULL)
		abort();
	EVP_EncodeBlock(b, (const unsigned char *)s, (int)n);
	snprintf(out, len, "=?UTF-8?B?%s?=", b);
	free(b);
}

/* The addresses, a comma between them, as To: has them. */
static void
recipients(const struct mailconf *mc, char *out, size_t len)
{
	const char	*p, *e;
	size_t		 o;

	o = 0;
	out[0] = '\0';
	for (p = mc->to; *p != '\0'; p = e) {
		p += strspn(p, " ,;\t");
		if (*p == '\0')
			break;
		e = p + strcspn(p, " ,;\t");
		if (o + (size_t)(e - p) + 3 >= len)
			break;
		o += (size_t)snprintf(out + o, len - o, "%s%.*s", o > 0 ? ", " :
		    "", (int)(e - p), p);
	}
}

/*
 * subject and body to mail_to, by sendmail -t -i.  0, or -1 with why
 * in err.
 */
static int
send_with(const struct mailconf *mc, const char *subject, const char *body,
    char *err, size_t errlen)
{
	posix_spawn_file_actions_t	 fa;
	char				 to[1024], from[300], subj[600],
					 date[64], host[MAXHOSTNAMELEN],
					 said[300], *msg, *argv[4];
	struct tm			 tm;
	time_t				 now;
	ssize_t				 n;
	size_t				 len, off;
	pid_t				 pid;
	int				 in[2], out[2], st;

	recipients(mc, to, sizeof(to));
	if (to[0] == '\0') {
		snprintf(err, errlen, "no address to mail to");
		return (-1);
	}
	now = time(NULL);
	localtime_r(&now, &tm);
	strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S %z", &tm);
	if (gethostname(host, sizeof(host)) != 0)
		strlcpy(host, "localhost", sizeof(host));
	header_text(subj, sizeof(subj), subject);
	if (asprintf(&msg, "From: Arcana <%s>\nTo: %s\nSubject: %s\nDate: %s\n"
	    "Message-ID: <%jd.%08x@%s>\nMIME-Version: 1.0\nContent-Type: "
	    "text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n"
	    "Auto-Submitted: auto-generated\n\n%s%s", from_address(mc, from,
	    sizeof(from)), to, subj, date, (intmax_t)now, arc4random(), host,
	    body, body[0] != '\0' && body[strlen(body) - 1] != '\n' ? "\n" :
	    "") == -1) {
		snprintf(err, errlen, "out of memory");
		return (-1);
	}
	if (pipe2(in, O_CLOEXEC) == -1) {
		snprintf(err, errlen, "pipe: %s", strerror(errno));
		free(msg);
		return (-1);
	}
	if (pipe2(out, O_CLOEXEC) == -1) {
		snprintf(err, errlen, "pipe: %s", strerror(errno));
		close(in[0]);
		close(in[1]);
		free(msg);
		return (-1);
	}
	posix_spawn_file_actions_init(&fa);
	posix_spawn_file_actions_adddup2(&fa, in[0], STDIN_FILENO);
	posix_spawn_file_actions_adddup2(&fa, out[1], STDOUT_FILENO);
	posix_spawn_file_actions_adddup2(&fa, out[1], STDERR_FILENO);
	/* Nothing else of the console's: a mailer that waits to deliver
	 * (dma's queue runner, for days) would hold the listening sockets,
	 * and the console could not be started again. */
	posix_spawn_file_actions_addclosefrom_np(&fa, STDERR_FILENO + 1);
	argv[0] = (char *)(uintptr_t)"sendmail";
	argv[1] = (char *)(uintptr_t)"-t";
	argv[2] = (char *)(uintptr_t)"-i";
	argv[3] = NULL;
	st = posix_spawn(&pid, cfg.sendmail, &fa, NULL, argv, environ);
	posix_spawn_file_actions_destroy(&fa);
	close(in[0]);
	close(out[1]);
	if (st != 0) {
		snprintf(err, errlen, "%s: %s", cfg.sendmail, strerror(st));
		close(in[1]);
		close(out[0]);
		free(msg);
		return (-1);
	}
	len = strlen(msg);
	for (off = 0; off < len; off += (size_t)n)
		if ((n = write(in[1], msg + off, len - off)) <= 0)
			break;
	close(in[1]);
	free(msg);
	off = 0;
	while (off < sizeof(said) - 1 && (n = read(out[0], said + off,
	    sizeof(said) - 1 - off)) > 0)
		off += (size_t)n;
	said[off] = '\0';
	close(out[0]);
	while (waitpid(pid, &st, 0) == -1 && errno == EINTR)
		;
	if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		said[strcspn(said, "\n")] = '\0';
		snprintf(err, errlen, "%s: %s", cfg.sendmail, said[0] != '\0' ?
		    said : "failed");
		return (-1);
	}
	return (0);
}

/* subject and body to mail_to, as the settings are now. */
int
mail_send(const char *subject, const char *body, char *err, size_t errlen)
{
	struct mailconf	mc;
	int		rc;

	mc_load(&mc);
	rc = send_with(&mc, subject, body, err, errlen);
	mc_free(&mc);
	return (rc);
}

/* A line for the next message on a way. */
static void
hold(int ch, const char *fmt, ...)
{
	struct chan	*c = &chans[ch];
	va_list		 ap;
	char		 line[1024];
	int		 n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	pthread_mutex_lock(&lock);
	if (c->held == NULL)
		if ((c->held = calloc(1, MAIL_HELD)) == NULL)
			abort();
	if (c->nheld + strlen(line) + 3 < MAIL_HELD) {
		c->nheld += (size_t)snprintf(c->held + c->nheld, MAIL_HELD -
		    c->nheld, ch == CH_TELEGRAM ? "%s\n\n" : "%s\n", line);
		c->held_lines++;
	}
	pthread_mutex_unlock(&lock);
}

/*
 * The host whose agent sends a Telegram message: telegram_via's, by its
 * id or name, or the agent beside the console.  To be freed.
 */
static int
tg_sender(const struct mailconf *mc, char **uri, char **peer, char **name,
    char *err, size_t errlen)
{
	struct hostref	*all;
	int		 i, n;

	*uri = *peer = *name = NULL;
	if (mc->tg_via[0] == '\0') {
		if (cfg.local_agent == NULL) {
			snprintf(err, errlen, "no host to send it from: name one "
			    "in Settings (Telegram sent from), or run an agent "
			    "beside the console");
			return (-1);
		}
		if ((*uri = strdup(cfg.local_agent)) == NULL || (*name = strdup(
		    "the console's host")) == NULL)
			abort();
		return (0);
	}
	/* The table is the worker's: its copy, here. */
	if ((all = calloc(MAIL_HOSTS * 4, sizeof(*all))) == NULL)
		abort();
	n = host_refs_get(all, MAIL_HOSTS * 4);
	for (i = 0; i < n; i++)
		if (strcmp(all[i].id, mc->tg_via) == 0 || strcmp(all[i].name,
		    mc->tg_via) == 0) {
			if ((*uri = strdup(all[i].uri)) == NULL || (*name =
			    strdup(all[i].name)) == NULL || (all[i].peer[0] !=
			    '\0' && (*peer = strdup(all[i].peer)) == NULL))
				abort();
			free(all);
			return (0);
		}
	free(all);
	snprintf(err, errlen, "no host %s to send it from", mc->tg_via);
	return (-1);
}

/*
 * text to every chat of telegram_chats, by the sender's agent: 0, or -1
 * with why in err (the last chat's that failed).
 */
static int
tg_send(const struct mailconf *mc, const char *text, char *err,
    size_t errlen)
{
	struct ucl_parser	*p;
	struct principal	 was;
	ucl_object_t		*o;
	const ucl_object_t	*e;
	char			*uri, *peer, *name, *list, *rest, *chat, *ans;
	char			 msg[4097];
	int			 rc, st;

	if (mc->tg_token[0] == '\0' || mc->tg_chats[0] == '\0') {
		snprintf(err, errlen, "no bot's token, or no chat, in Settings");
		return (-1);
	}
	if (tg_sender(mc, &uri, &peer, &name, err, errlen) != 0)
		return (-1);
	/* The console's own channel, Settings' sender, whoever's thread
	 * says something: as the console, then as before. */
	hosts_acting(&was);
	hosts_act_console();
	/* What does not fit one message is cut, and says so: between two
	 * characters, the Bot API refusing what is not UTF-8. */
	if (strlen(text) > 4000)
		snprintf(msg, sizeof(msg), "%.*s\n…", (int)utf8_cut(text, 4000),
		    text);
	else
		snprintf(msg, sizeof(msg), "%s", text);
	rc = 0;
	if ((list = strdup(mc->tg_chats)) == NULL)
		abort();
	for (rest = list; (chat = strsep(&rest, " ,")) != NULL; ) {
		if (chat[0] == '\0')
			continue;
		ans = hosts_notify(uri, peer, name, mc->tg_token, chat, msg, &st);
		o = NULL;
		if (ans != NULL) {
			p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
			    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
			if (ucl_parser_add_string(p, ans, 0))
				o = ucl_parser_get_object(p);
			ucl_parser_free(p);
		}
		if (st != 200 || o == NULL || !ucl_object_toboolean(
		    ucl_object_lookup(o, "ok"))) {
			e = o != NULL ? ucl_object_lookup(o, "error") : NULL;
			if (e != NULL && ucl_object_type(e) == UCL_OBJECT)
				e = ucl_object_lookup(e, "message");
			snprintf(err, errlen, "chat %s, by %s: %s", chat, name,
			    e != NULL && ucl_object_type(e) == UCL_STRING ?
			    ucl_object_tostring(e) : "no answer");
			rc = -1;
		}
		if (o != NULL)
			ucl_object_unref(o);
		free(ans);
	}
	hosts_act(&was);
	free(list);
	free(uri);
	free(peer);
	free(name);
	return (rc);
}

/* A message of the hour's on a way taken: false when they are gone. */
static bool
hour_slot(int ch)
{
	struct chan	*c = &chans[ch];
	time_t		 now;
	size_t		 i;

	now = time(NULL);
	pthread_mutex_lock(&lock);
	for (i = 0; i < MAIL_HOUR_MAX; i++)
		if (now - c->sent_at[i] >= 3600) {
			c->sent_at[i] = now;
			pthread_mutex_unlock(&lock);
			return (true);
		}
	pthread_mutex_unlock(&lock);
	return (false);
}

/*
 * A message sent now, not held: by mail, by Telegram, or both (how is
 * "mail", "telegram" or "all"), each that is set up, within its hour's
 * twenty; for a workflow's notify step.  0 when every way it was to go
 * took it; 1 when some did, what did not in err; -1 when none did.
 */
int
alert_send(const char *how, const char *subject, const char *text, char *err,
    size_t errlen)
{
	struct mailconf	 mc;
	char		 one[300], *msg;
	int		 ch, sent, failed;
	bool		 want;

	mc_load(&mc);
	sent = failed = 0;
	err[0] = '\0';
	for (ch = 0; ch < CH_N; ch++) {
		want = strcmp(how, "all") == 0 || strcmp(how, ch == CH_MAIL ?
		    "mail" : "telegram") == 0;
		if (!want || !chan_on(&mc, ch))
			continue;
		one[0] = '\0';
		if (!hour_slot(ch))
			snprintf(one, sizeof(one), "its twenty of the hour went "
			    "out already");
		else if (ch == CH_MAIL)
			(void)send_with(&mc, subject, text, one, sizeof(one));
		else {
			/* "Arcana: workflow w on h": a sign, and the rest. */
			if (asprintf(&msg, "%s %s\n\n%s", strstr(subject,
			    "approval") != NULL ? "⏳" : "🔔", strncmp(subject,
			    "Arcana: ", 8) == 0 ? subject + 8 : subject, text) == -1)
				abort();
			if (tg_send(&mc, msg, one, sizeof(one)) != 0)
				strlcpy(one, TELEGRAM_DELIVERY_ERROR, sizeof(one));
			free(msg);
		}
		if (one[0] != '\0') {
			snprintf(err + strlen(err), errlen - strlen(err), "%s%s: "
			    "%s", err[0] != '\0' ? "; " : "", ch == CH_MAIL ?
			    "mail" : "Telegram", one);
			failed++;
		} else
			sent++;
	}
	if (sent == 0 && failed == 0)
		snprintf(err, errlen, "%s is not set up in Settings, "
		    "Notifications", strcmp(how, "mail") == 0 ? "mail" :
		    strcmp(how, "telegram") == 0 ? "Telegram" : "neither mail "
		    "nor Telegram");
	mc_free(&mc);
	return (sent == 0 ? -1 : failed > 0 ? 1 : 0);
}

static int
severity_rank(const char *s)
{
	static const char *const r[] = { "Warning", "Minor", "Major",
	    "Critical" };
	size_t	i;

	for (i = 0; s != NULL && i < nitems(r); i++)
		if (strcasecmp(s, r[i]) == 0)
			return ((int)i);
	return (-1);
}

static const char *
str(const ucl_object_t *o, const char *k)
{
	const ucl_object_t	*v;

	if ((v = ucl_object_lookup(o, k)) == NULL)
		return (NULL);
	return (ucl_object_tostring_forced(v));
}

/*
 * The notices as Telegram shows them: plain text (the agent sends no
 * parse mode), a sign first so a glance says what it is, the host
 * next, then what and when on lines of their own.
 */
static const char *
tg_sign(const char *severity)
{

	if (severity == NULL)
		return ("⚪");
	if (strcasecmp(severity, "Critical") == 0)
		return ("🔴");
	if (strcasecmp(severity, "Major") == 0)
		return ("🟠");
	if (strcasecmp(severity, "Minor") == 0)
		return ("🟡");
	return ("🔵");
}

static void
tg_fault(const char *when, const char *host, const ucl_object_t *d, int min)
{
	const char	*desc = str(d, "description");

	if (strcmp(str(d, "state") != NULL ? str(d, "state") : "",
	    "cleared") == 0 || strcmp(str(d, "severity") != NULL ? str(d,
	    "severity") : "", "Cleared") == 0)
		hold(CH_TELEGRAM, "✅ %s · cleared\n%s of %s\n🕒 %s", host,
		    str(d, "type"), str(d, "object"), when);
	else if (severity_rank(str(d, "severity")) >= min)
		hold(CH_TELEGRAM, "%s %s · %s fault\n%s of %s%s%s\n🕒 %s",
		    tg_sign(str(d, "severity")), host, str(d, "severity"),
		    str(d, "type"), str(d, "object"), desc != NULL &&
		    desc[0] != '\0' ? "\n" : "", desc != NULL ? desc : "",
		    when);
}

static void
tg_job(const char *when, const char *host, const ucl_object_t *d,
    const char *error, const char *jobs)
{
	bool	ok = ucl_object_toboolean(ucl_object_lookup(d, "ok"));

	if (!ok && strstr(error, "could not be undone") != NULL)
		hold(CH_TELEGRAM, "🚨 %s · job %s not confirmed, not undone\n"
		    "The host is left changed.\n%s\n⚠️ %s\n🕒 %s", host,
		    str(d, "id"), str(d, "title"), error, when);
	else if (strcmp(jobs, "none") == 0)
		return;
	else if (ok) {
		if (strcmp(jobs, "all") == 0)
			hold(CH_TELEGRAM, "✅ %s · job %s done\n%s\n🕒 %s", host,
			    str(d, "id"), str(d, "title"), when);
	} else
		hold(CH_TELEGRAM, "❌ %s · job %s failed\n%s\n⚠️ %s\n🕒 %s",
		    host, str(d, "id"), str(d, "title"), error, when);
}

/*
 * The cool-down (notify_cooldown): of one thing on one host, a way's
 * first change is told at once, those after it within the cool-down
 * held and counted; at its end, one line says what happened, unless
 * it ended as it was last told.  A thing is a figure and its limit
 * (threshold: what, name) or a fault (its type and object).  How long
 * is its case's (case_told()), looked up anew each time: a cool-down
 * changed holds at once for those running, lengthened from when each
 * began, shortened or 0 ending them at the next tick with their line;
 * a case left out lets its own go untold.  The worker's alone.
 */
#define	COOL_MAX	512

static struct cool {
	bool	 used;
	int	 ch;
	char	 key[200];	/* host id, kind, what it is of */
	char	 type[24];	/* its case */
	char	 host[128];
	char	 label[160];	/* "cpu", "ospf-neighbor em0@10.0.0.1" */
	bool	 fault;		/* raised/cleared, else over/under */
	time_t	 start;		/* when the cool-down began */
	int	 changes;	/* held since */
	bool	 told;		/* the state last told */
	bool	 now;		/* and as it is */
	char	 nowtext[96];	/* "now under 85%" */
} cools[COOL_MAX];

/*
 * Whether a change of key, now state, of case type is told on way ch
 * now, cd its case's cool-down in seconds (0, none: told, but after
 * what a cool-down still holds).
 */
static bool
cool_pass(int ch, const char *type, time_t cd, const char *key,
    const char *host, const char *label, bool fault, bool state,
    const char *nowtext)
{
	struct cool	*c, *free_one, *oldest;
	time_t		 t;
	size_t		 i;

	t = time(NULL);
	c = free_one = oldest = NULL;
	for (i = 0; i < COOL_MAX; i++) {
		if (!cools[i].used) {
			if (free_one == NULL)
				free_one = &cools[i];
			continue;
		}
		if (cools[i].ch == ch && strcmp(cools[i].key, key) == 0) {
			c = &cools[i];
			break;
		}
		if (oldest == NULL || cools[i].start < oldest->start)
			oldest = &cools[i];
	}
	if (c != NULL && (t - c->start < cd || c->changes > 0)) {
		c->changes++;
		c->now = state;
		snprintf(c->nowtext, sizeof(c->nowtext), "%s", nowtext);
		return (false);
	}
	if (cd == 0) {
		if (c != NULL)
			c->used = false;
		return (true);
	}
	if (c == NULL && (c = free_one) == NULL)
		c = oldest;		/* full: the oldest goes */
	memset(c, 0, sizeof(*c));
	c->used = true;
	c->ch = ch;
	snprintf(c->key, sizeof(c->key), "%s", key);
	snprintf(c->type, sizeof(c->type), "%s", type != NULL ? type : "");
	snprintf(c->host, sizeof(c->host), "%s", host);
	snprintf(c->label, sizeof(c->label), "%s", label);
	c->fault = fault;
	c->start = t;
	c->told = c->now = state;
	return (true);
}

/* "30 min", "45 s". */
static void
cool_span(time_t s, char *buf, size_t len)
{

	if (s >= 60 && s % 60 == 0)
		snprintf(buf, len, "%jd min", (intmax_t)(s / 60));
	else
		snprintf(buf, len, "%jd s", (intmax_t)s);
}

/*
 * The cool-downs that ended: what was held said in one line where it
 * did not end as last told, a new cool-down begun; one with nothing
 * held let go, and one whose case the way leaves out now.
 */
static void
cool_sweep(const struct mailconf *mc)
{
	struct cool	*c;
	time_t		 cd, t;
	char		 span[32];
	size_t		 i;

	t = time(NULL);
	for (i = 0; i < COOL_MAX; i++) {
		c = &cools[i];
		if (!c->used)
			continue;
		if (!case_told(mc, c->ch, c->type[0] != '\0' ? c->type : NULL,
		    &cd)) {
			c->used = false;
			continue;
		}
		if (cd > 0 && t - c->start < cd)
			continue;
		if (c->changes == 0) {
			c->used = false;
			continue;
		}
		if (c->now != c->told) {
			cool_span(t - c->start, span, sizeof(span));
			hold(c->ch, "%s%s on %s: %s %d times in %s, %s",
			    c->ch == CH_TELEGRAM ? "🔁 " : "", c->label, c->host,
			    c->fault ? "raised/cleared" : "over/under",
			    c->changes + 1, span, c->nowtext);
			c->told = c->now;
		}
		c->start = t;
		c->changes = 0;
	}
}

/* The fault types that are utilization, and those that are sessions. */
static bool
type_in(const char *t, const char *const *v)
{

	for (; t != NULL && *v != NULL; v++)
		if (strcmp(t, *v) == 0)
			return (true);
	return (false);
}

static const char *const util_faults[] = { "cpu", "memory", "storage",
    NULL };
static const char *const session_faults[] = { "ospf-neighbor",
    "bgp-neighbor", "bfd", "tunnel", "interface", "tca", NULL };

/* One event of a host, held when it is one asked for. */
static void
event(const struct mailconf *mc, const char *id, const char *host,
    const ucl_object_t *e)
{
	const ucl_object_t	*d;
	const char		*kind, *type;
	char			 when[32], key[200], label[160], nowtext[96];
	struct tm		 tm;
	time_t			 t, cd;
	unsigned int		 mute;
	int			 min, ch;
	bool			 state, must;

	kind = str(e, "kind");
	d = ucl_object_lookup(e, "data");
	if (kind == NULL || d == NULL)
		return;
	/* What a security function told: a SEN (MEF 138 R24). */
	if (strcmp(kind, "sdwan-security") == 0 || strcmp(kind, "sdwan-ids") ==
	    0 || strcmp(kind, "sdwan-block") == 0)
		sen_event(id, host, e);
	/* The host's mutes; what no setting stops goes all the same. */
	mute = servers_mute(id);
	must = strcmp(kind, "undo-failed") == 0 || (strcmp(kind, "job") == 0 &&
	    !ucl_object_toboolean(ucl_object_lookup(d, "ok")) && str(d,
	    "error") != NULL && strstr(str(d, "error"), "could not be undone") !=
	    NULL);
	if ((mute & MUTE_ALL) != 0 && !must)
		return;
	if ((mute & MUTE_UTIL) != 0 && (strcmp(kind, "threshold") == 0 ||
	    (strcmp(kind, "sdwan-fault") == 0 && type_in(str(d, "type"),
	    util_faults))))
		return;
	if ((mute & MUTE_SESSIONS) != 0 && strcmp(kind, "sdwan-fault") == 0 &&
	    type_in(str(d, "type"), session_faults))
		return;
	/* Its case, each way's to tell or not (a fault's type, threshold);
	 * what it is of, for the cool-down. */
	type = strcmp(kind, "threshold") == 0 ? kind : strcmp(kind,
	    "sdwan-fault") == 0 ? str(d, "type") : NULL;
	state = false;
	key[0] = '\0';
	if (strcmp(kind, "sdwan-fault") == 0) {
		state = strcmp(str(d, "state") != NULL ? str(d, "state") : "",
		    "cleared") != 0 && strcmp(str(d, "severity") != NULL ?
		    str(d, "severity") : "", "Cleared") != 0;
		snprintf(key, sizeof(key), "%s fault %s %s", id, str(d, "type"),
		    str(d, "object"));
		snprintf(label, sizeof(label), "%s %s", str(d, "type"), str(d,
		    "object"));
		if (state)
			snprintf(nowtext, sizeof(nowtext), "now raised, %s",
			    str(d, "severity"));
		else
			snprintf(nowtext, sizeof(nowtext), "now cleared");
	} else if (strcmp(kind, "threshold") == 0) {
		const char	*w = str(d, "what"), *nm = str(d, "name");
		bool		 pct;

		state = ucl_object_toboolean(ucl_object_lookup(d, "over"));
		snprintf(key, sizeof(key), "%s threshold %s %s", id, w, nm !=
		    NULL ? nm : "");
		snprintf(label, sizeof(label), "%s%s%s", w, nm != NULL ? " " :
		    "", nm != NULL ? nm : "");
		/* The host's own limits are percentages; a rule's not. */
		pct = type_in(w, (const char *const []){ "cpu", "mem", "swap",
		    "storage", NULL });
		if (pct && state)
			snprintf(nowtext, sizeof(nowtext), "now over %s%%", str(d,
			    "limit"));
		else if (pct)
			snprintf(nowtext, sizeof(nowtext), "now under %jd%%",
			    (intmax_t)ucl_object_toint(ucl_object_lookup(d,
			    "limit")) - 5);
		else
			snprintf(nowtext, sizeof(nowtext), "now %s its limit %s",
			    state ? "over" : "back under", str(d, "limit"));
	}
	t = (time_t)ucl_object_toint(ucl_object_lookup(e, "t"));
	localtime_r(&t, &tm);
	strftime(when, sizeof(when), "%H:%M:%S", &tm);
	/* Each way, as its own settings say. */
	for (ch = CH_MAIL; ch <= CH_TELEGRAM; ch++) {
		const char	*faults, *jobs;
		bool		 limits;

		if (!chan_on(mc, ch))
			continue;
		faults = ch == CH_MAIL ? mc->faults : mc->tg_faults;
		jobs = ch == CH_MAIL ? mc->jobs : mc->tg_jobs;
		limits = ch == CH_MAIL ? mc->limits : mc->tg_limits;
		/* A case the way leaves out holds no cool-down. */
		if (!case_told(mc, ch, type, &cd))
			continue;
		if (strcmp(kind, "sdwan-fault") == 0) {
			min = severity_rank(faults);
			if (min < 0)
				continue;
			/* Told at all, and not held by the cool-down. */
			if ((state && severity_rank(str(d, "severity")) < min) ||
			    !cool_pass(ch, type, cd, key, host, label, true,
			    state, nowtext))
				continue;
			if (ch == CH_TELEGRAM) {
				tg_fault(when, host, d, min);
				continue;
			}
			if (strcmp(str(d, "state") != NULL ? str(d, "state") :
			    "", "cleared") == 0 || strcmp(str(d, "severity") !=
			    NULL ? str(d, "severity") : "", "Cleared") == 0)
				hold(ch, "%s %s: cleared: %s of %s", when, host,
				    str(d, "type"), str(d, "object"));
			else if (severity_rank(str(d, "severity")) >= min)
				hold(ch, "%s %s: fault, %s: %s of %s: %s", when,
				    host, str(d, "severity"), str(d, "type"),
				    str(d, "object"), str(d, "description") !=
				    NULL ? str(d, "description") : "");
		} else if (strcmp(kind, "undo-failed") == 0) {
			/* Whatever the settings say: the host is left as
			 * committed, which no one confirmed.  The report is
			 * the admin's to file; Arcana files nothing. */
			if (ch == CH_TELEGRAM)
				hold(ch, "🚨 %s · a commit could not be undone\n"
				    "%s: %s\nThe rest stays as committed.\n"
				    "🕒 %s", host, str(d, "node"), str(d,
				    "message"), when);
			else
				hold(ch, "%s %s: ALERT: a commit not confirmed "
				    "in time could not be undone at %s: %s; the "
				    "rest stays as committed. Its report, of the "
				    "failure alone, to file at https://github.com/"
				    "arcana-org/arcana/issues if you choose:\n%s", when,
				    host, str(d, "node"), str(d, "message"),
				    str(d, "report") != NULL ? str(d, "report") :
				    "");
		} else if (strcmp(kind, "threshold") == 0 && limits) {
			if (!cool_pass(ch, type, cd, key, host, label, false,
			    state, nowtext))
				continue;
			if (ch == CH_TELEGRAM) {
				bool	over = ucl_object_toboolean(ucl_object_lookup(d,
				    "over"));

				hold(ch, "%s %s · %s%s%s %s its limit\n%s, the limit %s\n"
				    "🕒 %s", over ? "📈" : "📉", host, str(d, "what"),
				    str(d, "name") != NULL ? " " : "", str(d, "name") !=
				    NULL ? str(d, "name") : "", over ? "over" :
				    "back under", str(d, "value"), str(d, "limit"), when);
				continue;
			}
			hold(ch, "%s %s: %s%s%s %s its limit: %s, the limit %s",
			    when, host, str(d, "what"), str(d, "name") != NULL ?
			    " " : "", str(d, "name") != NULL ? str(d, "name") :
			    "", ucl_object_toboolean(ucl_object_lookup(d,
			    "over")) ? "over" : "back under", str(d, "value"),
			    str(d, "limit"));
		} else if (strcmp(kind, "job") == 0) {
			const char	*error = str(d, "error") != NULL ?
			    str(d, "error") : "failed";

			/* A safe change that could not be taken back is an
			 * alert whatever the settings say of jobs: the host
			 * is left changed and unconfirmed. */
			if (ch == CH_TELEGRAM) {
				tg_job(when, host, d, error, jobs);
				continue;
			}
			if (!ucl_object_toboolean(ucl_object_lookup(d, "ok")) &&
			    strstr(error, "could not be undone") != NULL)
				hold(ch, "%s %s: ALERT: job %s was not confirmed "
				    "and could not be undone, the host is left "
				    "changed: %s: %s", when, host, str(d, "id"),
				    str(d, "title"), error);
			else if (strcmp(jobs, "none") == 0)
				continue;
			else if (ucl_object_toboolean(ucl_object_lookup(d,
			    "ok"))) {
				if (strcmp(jobs, "all") == 0)
					hold(ch, "%s %s: job %s done: %s", when,
					    host, str(d, "id"), str(d, "title"));
			} else
				hold(ch, "%s %s: job %s failed: %s: %s", when,
				    host, str(d, "id"), str(d, "title"), error);
		}
	}
}

/* A workflow's run, as it ends: held on each way that tells runs. */
void
mail_run(const char *workflow, unsigned int run, const char *state)
{
	struct mailconf	 mc;
	const char	*runs;
	bool		 ok, any;
	int		 ch;

	ok = strcmp(state, "done") == 0;
	mc_load(&mc);
	any = false;
	for (ch = 0; ch < CH_N; ch++) {
		runs = ch == CH_MAIL ? mc.runs : mc.tg_runs;
		if (!chan_on(&mc, ch) || strcmp(runs, "none") == 0 || (ok &&
		    strcmp(runs, "all") != 0))
			continue;
		if (ch == CH_TELEGRAM)
			hold(ch, "🔁 workflow %s · run %u\n%s %s", workflow, run, ok ?
			    "✅" : strcmp(state, "failed") == 0 ? "❌" : strcmp(state,
			    "cancelled") == 0 ? "⏹️" : "ℹ️", state);
		else
			hold(ch, "workflow %s, run %u: %s", workflow, run, state);
		any = true;
	}
	mc_free(&mc);
	/* A run ends in a thread of its own: its message goes out from
	 * here when the worker that runs workflows reads no events. */
	if (any)
		mail_flush();
}

/* A notice (sen.c's SEN or SAN) held for its recipients, each way. */
void
mail_hold_notice(int which, const char *text)
{

	hold(which == NOTICE_SEN ? CH_SEN_MAIL : CH_SAN_MAIL, "%s", text);
	hold(which == NOTICE_SEN ? CH_SEN_TG : CH_SAN_TG, "%s", text);
}

/* What is held, sent: one message on each way, within its hour's. */
void
mail_flush(void)
{
	struct chan	*c;
	struct mailconf	 mc;
	char		*body, *msg, subject[200], err[300];
	const char	*nl;
	time_t		 now;
	size_t		 i, lines, free_slot;
	int		 ch;

	for (ch = 0; ch < CH_N; ch++) {
		c = &chans[ch];
		pthread_mutex_lock(&lock);
		if (c->nheld == 0) {
			pthread_mutex_unlock(&lock);
			continue;
		}
		/* A notice with no recipient is kept by sen.c alone. */
		if (ch > CH_TELEGRAM) {
			mc_load(&mc);
			if (!chan_on(&mc, ch)) {
				c->nheld = 0;
				c->held_lines = 0;
				c->held[0] = '\0';
				pthread_mutex_unlock(&lock);
				mc_free(&mc);
				continue;
			}
			mc_free(&mc);
		}
		now = time(NULL);
		free_slot = MAIL_HOUR_MAX;
		for (i = 0; i < MAIL_HOUR_MAX; i++)
			if (now - c->sent_at[i] >= 3600) {
				free_slot = i;
				break;
			}
		if (free_slot == MAIL_HOUR_MAX) {
			pthread_mutex_unlock(&lock);
			continue;		/* the next hour's */
		}
		c->sent_at[free_slot] = now;
		if ((body = strdup(c->held)) == NULL)
			abort();
		lines = c->held_lines;
		c->nheld = 0;
		c->held_lines = 0;
		c->held[0] = '\0';
		pthread_mutex_unlock(&lock);
		if (lines == 1) {
			nl = strchr(body, '\n');
			snprintf(subject, sizeof(subject), "Arcana: %.*s",
			    (int)(nl != NULL ? nl - body : (ptrdiff_t)strlen(
			    body)), body);
		} else if (ch > CH_TELEGRAM)
			snprintf(subject, sizeof(subject), "Arcana: %zu Security "
			    "%s Notifications", lines, ch == CH_SEN_MAIL || ch ==
			    CH_SEN_TG ? "Event" : "Admin");
		else
			snprintf(subject, sizeof(subject), "Arcana: %zu things "
			    "happened", lines);
		if (chan_mail(ch)) {
			mc_load(&mc);
			chan_conf(&mc, ch);
			if (send_with(&mc, subject, body, err, sizeof(err)) != 0)
				thread_log(LOG_WARNING, "mail: not sent: %s",
				    err);
			mc_free(&mc);
		} else {
			mc_load(&mc);
			chan_conf(&mc, ch);
			/* A heading, how many, then each, a blank line
			 * between. */
			for (i = strlen(body); i > 0 && body[i - 1] == '\n'; i--)
				body[i - 1] = '\0';
			if ((lines == 1 ? asprintf(&msg, "🛰️ Arcana\n\n%s", body) :
			    asprintf(&msg, "🛰️ Arcana · %zu events\n\n%s", lines,
			    body)) == -1)
				abort();
			if (tg_send(&mc, msg, err, sizeof(err)) != 0)
				thread_log(LOG_WARNING, "telegram: not sent: %s",
				    err);
			free(msg);
			mc_free(&mc);
		}
		free(body);
	}
}

static struct cursor *
cursor_of(const char *id, bool *fresh)
{
	size_t	i;

	*fresh = false;
	for (i = 0; i < ncursors; i++)
		if (strcmp(cursors[i].id, id) == 0)
			return (&cursors[i]);
	if (ncursors == MAIL_HOSTS)
		return (NULL);
	*fresh = true;
	strlcpy(cursors[ncursors].id, id, sizeof(cursors[ncursors].id));
	cursors[ncursors].last = 0;
	return (&cursors[ncursors++]);
}

static void
tick(void)
{
	struct hostref		*all;
	struct cursor		*c;
	struct ucl_parser	*p;
	ucl_object_t		*top;
	const ucl_object_t	*data, *e;
	ucl_object_iter_t	 it;
	char			*name, *uri, *peer, *ans;
	struct mailconf		 mc;
	int			 i, n, st;
	bool			 fresh;

	mc_load(&mc);
	for (i = 0; i < CH_N && !chan_on(&mc, i); i++)
		;
	if (i == CH_N) {
		ncursors = 0;		/* when it is set, from then on */
		mc_free(&mc);
		return;
	}
	/* The servers as the worker copied them: the table is its own. */
	if ((all = calloc(MAIL_HOSTS, sizeof(*all))) == NULL)
		abort();
	n = host_refs_get(all, MAIL_HOSTS);
	sen_begin();
	for (i = 0; i < n; i++) {
		name = all[i].name;
		uri = all[i].uri;
		peer = all[i].peer[0] != '\0' ? all[i].peer : NULL;
		if ((c = cursor_of(all[i].id, &fresh)) == NULL)
			continue;
		ans = hosts_events(uri, peer, name, c->last, &st);
		if (ans == NULL || st != 200)
			goto done;
		p = ucl_parser_new(UCL_PARSER_NO_IMPLICIT_ARRAYS |
		    UCL_PARSER_DISABLE_MACRO | UCL_PARSER_NO_TIME);
		top = ucl_parser_add_string(p, ans, 0) ?
		    ucl_parser_get_object(p) : NULL;
		ucl_parser_free(p);
		if (top != NULL && (data = ucl_object_lookup(top, "data")) !=
		    NULL) {
			it = NULL;
			while (!fresh && (e = ucl_object_iterate(
			    ucl_object_lookup(data, "events"), &it, true)) !=
			    NULL)
				event(&mc, all[i].id, name, e);
			if (ucl_object_lookup(data, "last") != NULL)
				c->last = (uint64_t)ucl_object_toint(
				    ucl_object_lookup(data, "last"));
		}
		if (top != NULL)
			ucl_object_unref(top);
done:
		free(ans);		/* hosts_events() mallocs it */
	}
	sen_end();
	cool_sweep(&mc);
	free(all);
	mc_free(&mc);
	mail_flush();
}

/* The console itself: the hosts' events read for the alerts, no one's. */
static void *
watcher(void *arg __unused)
{

	hosts_act_console();
	for (;;) {
		sleep((unsigned int)cfg.mail_tick);
		/* Of a cluster, the leader's alone: one mail, not one a
		 * node. */
		if (cluster_leads())
			tick();
	}
	return (NULL);
}

/* At the worker's start: the one that takes the lock reads the hosts. */
void
mail_init(void)
{
	pthread_t	tid;
	char		path[MAXPATHLEN];
	int		fd;

	snprintf(path, sizeof(path), "%s/%s", cfg.datadir, MAIL_LOCK);
	if ((fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600)) == -1)
		return;
	if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
		close(fd);
		return;
	}
	if (pthread_create(&tid, NULL, watcher, NULL) == 0)
		(void)pthread_detach(tid);
}

struct mailtest {
	struct task	task;
	char		err[300];
	char		to[1024];
};

static int
mailtest_run(struct task *task)
{
	static const char body[] = "This mail says the console's mail "
	    "reaches you.\n\nIt was sent by sendmail(8) on the console's host. "
	    "Faults, limits crossed, jobs and workflow runs come the same "
	    "way, as Settings, Notifications says.\n";
	struct mailtest	*test = (struct mailtest *)task;
	struct mailconf	 mc;
	int		 rc;

	if (principal_console_current(&task->who, NULL) < CROLE_OWNER)
		return (403);
	mc_load(&mc);
	recipients(&mc, test->to, sizeof(test->to));
	rc = send_with(&mc, "Arcana: a test", body, test->err,
	    sizeof(test->err));
	mc_free(&mc);
	return (rc == 0 ? 0 : 502);
}

/* Wait for sendmail in a task, then reply with the recipients it used. */
int
api_mail_test(struct http_request *req)
{
	struct mailtest	*test = req->hdlr_extra;
	ucl_object_t	*o;

	if (test != NULL && !task_finished(&test->task)) {
		http_request_sleep(req);
		return (WEB_RETRY);
	}
	if (!guard(req, true))
		return (WEB_OK);
	if (test == NULL) {
		test = xcalloc(1, sizeof(*test));
		req->hdlr_extra = test;
		task_create(&test->task, mailtest_run);
		task_bind_request(&test->task, req);
		http_request_sleep(req);
		task_run(&test->task);
		return (WEB_RETRY);
	}
	if (test->task.result == 403)
		return (restconf_error(req, 403, "access changed before sending "
		    "the test mail"));
	if (test->task.result != 0)
		return (restconf_error(req, 502, test->err));
	o = ucl_object_typed_new(UCL_OBJECT);
	ucl_object_insert_key(o, ucl_object_fromstring(test->to), "to", 0, false);
	return (cyang_output(req, o));
}

void
api_mail_test_free(struct http_request *req)
{
	struct mailtest	*test = req->hdlr_extra;

	if (test == NULL || !task_finished(&test->task))
		return;
	task_destroy(&test->task);
	free(test);
	req->hdlr_extra = NULL;
}

/*
 * arcana-console's settings/telegram-test action: a message to say
 * Telegram reaches the chats, sent by the host Settings name (a task: an
 * agent is asked).
 */
struct tgtest {
	struct task task;		/* first */
	int		 rc;
	char		 err[400];
	char		 chats[512];
};

static int
tgtest_run(struct task *t)
{
	struct tgtest	*tt = (struct tgtest *)t;
	struct mailconf	 mc;

	mc_load(&mc);
	snprintf(tt->chats, sizeof(tt->chats), "%s", mc.tg_chats);
	tt->rc = tg_send(&mc, "🛰️ Arcana: a test.\n\n✅ This message says the "
	    "console's alerts reach this chat: faults, limits crossed, jobs "
	    "and workflow runs come the same way, as Settings, Notifications "
	    "says.", tt->err, sizeof(tt->err));
	mc_free(&mc);
	return (WEB_OK);
}

int
api_telegram_test(struct http_request *req)
{
	struct tgtest	*tt;
	ucl_object_t	*o;

	if ((tt = req->hdlr_extra) != NULL) {
		if (task_state(&tt->task) != TASK_STATE_FINISHED) {
			http_request_sleep(req);
			return (WEB_RETRY);
		}
		if (tt->rc != 0)
			return (restconf_error(req, 502, tt->err));
		o = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(o, ucl_object_fromstring(tt->chats), "to",
		    0, false);
		return (cyang_output(req, o));
	}
	if (!guard(req, true))
		return (WEB_OK);
	/* The servers as they are now, for the task: one just added. */
	host_refs();
	tt = xcalloc(1, sizeof(*tt));
	req->hdlr_extra = tt;
	task_create(&tt->task, tgtest_run);
	task_bind_request(&tt->task, req);
	task_run(&tt->task);
	return (WEB_RETRY);
}

void
api_telegram_test_free(struct http_request *req)
{
	struct tgtest	*tt = req->hdlr_extra;

	/* Asked while the task runs too: only once it is done. */
	if (tt == NULL || !task_finished(&tt->task))
		return;
	task_destroy(&tt->task);
	free(tt);
	req->hdlr_extra = NULL;
}
