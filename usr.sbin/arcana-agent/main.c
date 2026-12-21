/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * arcana-agent: serve the arcana cblink family for the jails of this host.
 */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <libutil.h>
#include <locale.h>
#include <paths.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include "agent.h"
#include "agent_version.h"
#include "luxuria/ipsec_notify.h"
#include "ystream.h"
#include "collect.h"
#include "stamp.h"

#define	PATH_SOCKET	"unix:/var/run/arcana-agent.sock"
#define	PATH_PIDFILE	"/var/run/arcana-agent.pid"
#define	MAX_LISTEN	8
#define	MAX_FRAME	(8 * 1024 * 1024)
/* A list of many jails with their parameters is many attributes. */
#define	MAX_ATTRS	(1024 * 1024)
/* A logical network element's root holds the jail's network instances,
 * each with its routing mounted: deeper than the 16 of the default. */
#define	MAX_DEPTH	32
#define	STOP_GRACE	5	/* s, for the loop to stop */
#define	STOP_REMIND	30	/* s, between reports while waiting */

struct opts opts = {
	.jail_conf = PATH_JAIL_CONF,
	.jail_conf_d = PATH_JAIL_CONF_D,
	.jail_bin = PATH_JAIL_BIN,
	.rc_dirs = PATH_RC_DIRS,
	.service_bin = PATH_SERVICE_BIN,
	.sysrc_bin = PATH_SYSRC_BIN,
	.netstat_bin = PATH_NETSTAT_BIN,
	.swapinfo_bin = PATH_SWAPINFO_BIN,
	.zpool_bin = PATH_ZPOOL_BIN,
	.pkg_bin = PATH_PKG_BIN,
	.git_bin = PATH_GIT_BIN,
	.traceroute_bin = PATH_TRACEROUTE_BIN,
	.ifconfig_bin = PATH_IFCONFIG_BIN,
	.ngctl_bin = PATH_NGCTL_BIN,
	.jexec_bin = PATH_JEXEC_BIN,
	.crontab_bin = PATH_CRONTAB_BIN,
	.kldload_bin = PATH_KLDLOAD_BIN,
	.kldunload_bin = PATH_KLDUNLOAD_BIN,
	.zfs_bin = PATH_ZFS_BIN,
	.bectl_bin = PATH_BECTL_BIN,
	.gpart_bin = PATH_GPART_BIN,
	.camcontrol_bin = PATH_CAMCONTROL_BIN,
	.mount_bin = PATH_MOUNT_BIN,
	.umount_bin = PATH_UMOUNT_BIN,
	.fstab_path = PATH_FSTAB,
	.sysctl_bin = "/sbin/sysctl",
	.ipfw_bin = "/sbin/ipfw",
	.ipfw_rules = "/usr/local/etc/arcana/ipfw.rules",
	.sysctl_conf = "/etc/sysctl.conf",
	.smtpd_bin = "/usr/local/sbin/smtpd",
	.smtpctl_bin = "/usr/local/sbin/smtpctl",
	.smtpd_conf = "/usr/local/etc/mail/smtpd.conf",
	.smtpd_dir = "/usr/local/etc/mail/arcana",
	.speederv2_bin = "/usr/local/bin/speederv2",
	.speederv2_log = "/var/log/messages",
	.sslproxy_bin = "/usr/local/bin/sslproxy",
	.sslproxy_conf = "/usr/local/etc/sslproxy.conf",
	.sslproxy_dir = "/usr/local/etc/sslproxy/arcana",
	.log_dir = "/var/log",
	.history_conf = "/usr/local/etc/arcana/history.conf",
	.jobs_conf = "/usr/local/etc/arcana/jobs.conf",
	.nacm_file = "/usr/local/etc/arcana/nacm.cbor",
	.subs_file = "/usr/local/etc/arcana/subscriptions.cbor",
	.wg_bin = PATH_WG_BIN,
	.wg_dir = PATH_WG_DIR,
	.ipsec_watch_file = "/usr/local/etc/arcana/ipsec-watch.conf",
	.ipsec_watch_s = 30,
	.swanctl_bin = PATH_SWANCTL_BIN,
	.squid_bin = PATH_SQUID_BIN,
	.cicap_bin = PATH_CICAP_BIN,
	.suricata_bin = PATH_SURICATA_BIN,
	.poudriere_bin = PATH_POUDRIERE_BIN,
	.ifmcstat_bin = PATH_IFMCSTAT_BIN,
	.rtadvctl_bin = PATH_RTADVCTL_BIN,
	.freshclam_conf = PATH_FRESHCLAM_CONF,
	.suricata_rules = PATH_SURICATA_RULES,
	.exports_file = "/etc/exports",
	.ctl_conf = "/etc/ctl.conf",
	.hast_conf = "/etc/hast.conf",
	.poudriere_etc = PATH_POUDRIERE_ETC,
	.swanctl_dir = PATH_SWANCTL_DIR,
	.birdc_bin = PATH_BIRDC_BIN,
	.bird_watch_s = 15,
	.routes_cache_s = 30,
	.smtpd_watch_s = 60,
	.sslproxy_watch_s = 30,
	.stamp_port = 862,
	.bmp_port = 1790,
	.stampd_keys = "/usr/local/etc/stampd.keys",
	.pkg_idle_s = PKG_IDLE_SEC,
	.terminal_login = PATH_LOGIN_BIN,
	.terminal_users = PATH_TERMINAL_USERS,
	.terminal_getent = PATH_GETENT_BIN,
	.terminal_nologin = _PATH_NOLOGIN,
	.terminal_idle_s = TERM_IDLE_SEC,
	.repo_reach_s = REPO_REACH_SEC,
	.pkg_lanes = PKG_LANES,
	.bird_bin = PATH_BIRD_BIN,
	.bird_conf = PATH_BIRD_CONF,
	.setfib_bin = PATH_SETFIB_BIN,
	.ntp_conf = PATH_NTP_CONF,
	.rtadvd_conf = PATH_RTADVD_CONF,
	.dnsmasq_bin = PATH_DNSMASQ_BIN,
	.unbound_bin = PATH_UNBOUND_BIN,
	.rtsol_bin = PATH_RTSOL_BIN,
	.safe_wait = 60,
	.telegram_api = "https://api.telegram.org",
	.make_bin = PATH_MAKE_BIN,
	.keyscan_bin = PATH_KEYSCAN_BIN,
	.keygen_bin = PATH_KEYGEN_BIN,
	.build_dir = PATH_BUILD_DIR,
	.build_conf = PATH_BUILD_CONF,
	.build_user = "_arcanabuild",
	.rc_subr = "/etc/rc.subr",
	.dev_dir = "/dev",
	.devd_pipe = "/var/run/devd.seqpacket.pipe",
};


enum { OPT_ROOT = 1000, OPT_BIRD_WATCH, OPT_SCTP_ALSO, OPT_TELEGRAM_API,
    OPT_POUDRIERE, OPT_POUDRIERE_ETC, OPT_IFMCSTAT, OPT_FRESHCLAM_CONF,
    OPT_SURICATA_RULES, OPT_EXPORTS, OPT_CTL_CONF, OPT_HAST_CONF,
    OPT_SMTPD_CONF, OPT_SMTPD_DIR, OPT_PKG_IDLE, OPT_JOBS_CONF,
    OPT_SPEEDER_LOG, OPT_SSLPROXY_CONF, OPT_SSLPROXY_DIR, OPT_SSLPROXY_WATCH, OPT_SMTPD_WATCH, OPT_NACM, OPT_SUBSCRIPTIONS,
    OPT_RTADVCTL, OPT_FEATURES, OPT_STAMP_PORT,
    OPT_STAMP_CLOCK, OPT_STAMPD_KEYS, OPT_ROUTES_CACHE, OPT_BUILD_USER, OPT_BECTL,
    OPT_BMP_PORT, OPT_ARCHIVE, OPT_PFKEY, OPT_TERMINAL_LOGIN,
    OPT_TERMINAL_IDLE, OPT_REPO_REACH, OPT_RC_SUBR, OPT_DEV, OPT_DEVD_PIPE,
    OPT_ALLOC_FAULT, OPT_TERMINAL_USERS, OPT_TERMINAL_GETENT,
    OPT_TERMINAL_NOLOGIN, OPT_TEST_UNREGISTER, OPT_CRONTAB,
    OPT_IPSEC_WATCH_FILE, OPT_IPSEC_WATCH, OPT_IPSEC_VICI, OPT_IPSEC_BOOT,
    OPT_GENEVE_BOOT, OPT_IPSEC_OWNER };
static const struct option longopts[] = {
	/* The system's files read and written under a directory: a test's
	 * tree (config-export, config-apply). */
	{ "root", required_argument, NULL, OPT_ROOT },
	/* A pkg that says nothing for this long is stopped. */
	{ "pkg-idle", required_argument, NULL, OPT_PKG_IDLE },
	/* What a terminal runs, login(1) (a jail's own path in it): a
	 * test's stand-in; and how long one nobody types in is kept. */
	{ "terminal-login", required_argument, NULL, OPT_TERMINAL_LOGIN },
	{ "terminal-idle", required_argument, NULL, OPT_TERMINAL_IDLE },
	/* Mapped logins: the host's file of who may become whom ("none":
	 * terminal-as refused, off), and a jail's getent(1). */
	{ "terminal-users", required_argument, NULL, OPT_TERMINAL_USERS },
	{ "terminal-getent", required_argument, NULL, OPT_TERMINAL_GETENT },
	/* What stands for /var/run/nologin (nologin(5)): a test's. */
	{ "terminal-nologin", required_argument, NULL, OPT_TERMINAL_NOLOGIN },
	/* For the tests alone: an operation left unregistered, as an agent
	 * from before it has it (terminal-as alone). */
	{ "test-unregister", required_argument, NULL, OPT_TEST_UNREGISTER },
	/* pkg's repository, asked first whether it answers, is given up
	 * after this long. */
	{ "repo-reach", required_argument, NULL, OPT_REPO_REACH },
	{ "jobs-conf", required_argument, NULL, OPT_JOBS_CONF },
	/* NACM's rules (RFC 8341), as family 1 serves and edits them. */
	{ "nacm", required_argument, NULL, OPT_NACM },
	/* The configured subscriptions (RFC 8639 section 2.5), as family 1
	 * serves and edits them. */
	{ "subscriptions", required_argument, NULL, OPT_SUBSCRIPTIONS },
	/* Whom a build runs as, a user nothing else is (build.c). */
	{ "build-user", required_argument, NULL, OPT_BUILD_USER },
	{ "bectl", required_argument, NULL, OPT_BECTL },
	/* Of hello's features, those named: an agent before the others,
	 * as a test of what a console sends it has it. */
	{ "features", required_argument, NULL, OPT_FEATURES },
	{ "ipsec-owner", required_argument, NULL, OPT_IPSEC_OWNER },
	{ "ipsec-boot", no_argument, NULL, OPT_IPSEC_BOOT },
	{ "geneve-boot", no_argument, NULL, OPT_GENEVE_BOOT },
	{ "ipsec-watch-file", required_argument, NULL, OPT_IPSEC_WATCH_FILE },
	{ "ipsec-watch", required_argument, NULL, OPT_IPSEC_WATCH },
	{ "ipsec-vici", required_argument, NULL, OPT_IPSEC_VICI },
	/* How often BIRD's sessions are looked at for faults; 0, never. */
	{ "bird-watch", required_argument, NULL, OPT_BIRD_WATCH },
	{ "smtpd-watch", required_argument, NULL, OPT_SMTPD_WATCH },
	/* rc.subr(8), /dev and devd(8)'s socket: stand-ins in the tests. */
	{ "rc-subr", required_argument, NULL, OPT_RC_SUBR },
	{ "dev", required_argument, NULL, OPT_DEV },
	{ "devd-pipe", required_argument, NULL, OPT_DEVD_PIPE },
	/* How long a FIB's count of routes is told again before it is
	 * dumped anew; 0, every read. */
	{ "routes-cache", required_argument, NULL, OPT_ROUTES_CACHE },
	/* The UDP port Arcana's far ends reflect STAMP on (stampd(8)): a
	 * test's own; 0, every target pinged. */
	{ "stamp-port", required_argument, NULL, OPT_STAMP_PORT },
	/* The port of FIB 0's BMP station (gula/bmp.c), FIB N's this plus
	 * N: a test's own. */
	{ "bmp-port", required_argument, NULL, OPT_BMP_PORT },
	/* Where the samples' long run is kept (gula/archive.c): a test's
	 * own. */
	{ "archive", required_argument, NULL, OPT_ARCHIVE },
	/* A unix socket that answers PF_KEY's messages in place of the
	 * kernel (RFC 2367): a test's stand-in. */
	{ "pfkey", required_argument, NULL, OPT_PFKEY },
	/* This host's clock as STAMP tells it, for one ntp_gettime(2)
	 * does not know is synchronised: source[:error]. */
	{ "stamp-clock", required_argument, NULL, OPT_STAMP_CLOCK },
	/* stampd(8)'s key file, the plain tunnels' STAMP keys: a test's
	 * own. */
	{ "stampd-keys", required_argument, NULL, OPT_STAMPD_KEYS },
	/* More addresses each SCTP listener is bound to (sctp_bindx(3)),
	 * separated by spaces: an association with the console over
	 * several paths. */
	{ "sctp-also", required_argument, NULL, OPT_SCTP_ALSO },
	/* Where the Telegram Bot API is, for notify: a test's own. */
	{ "telegram-api", required_argument, NULL, OPT_TELEGRAM_API },
	/* poudriere(8), and where its poudriere.conf and poudriere.d are:
	 * a test's own. */
	{ "poudriere", required_argument, NULL, OPT_POUDRIERE },
	{ "poudriere-etc", required_argument, NULL, OPT_POUDRIERE_ETC },
	{ "ifmcstat", required_argument, NULL, OPT_IFMCSTAT },
	{ "rtadvctl", required_argument, NULL, OPT_RTADVCTL },
	{ "freshclam-conf", required_argument, NULL, OPT_FRESHCLAM_CONF },
	{ "suricata-rules", required_argument, NULL, OPT_SURICATA_RULES },
	/* The storage services' files: exports(5), ctl.conf(5), hast.conf(5). */
	{ "exports", required_argument, NULL, OPT_EXPORTS },
	{ "ctl-conf", required_argument, NULL, OPT_CTL_CONF },
	{ "hast-conf", required_argument, NULL, OPT_HAST_CONF },
	/* OpenSMTPD's smtpd.conf, and the directory of the agent's tables. */
	{ "smtpd-conf", required_argument, NULL, OPT_SMTPD_CONF },
	{ "smtpd-dir", required_argument, NULL, OPT_SMTPD_DIR },
	/* The log UDPspeeder's relay writes to, through syslogd. */
	{ "speederv2-log", required_argument, NULL, OPT_SPEEDER_LOG },
	/* A file naming the allocation of the next request or job that
	 * fails as out of memory would (work.c): a test's. */
	{ "alloc-fault", required_argument, NULL, OPT_ALLOC_FAULT },
	/* SSLproxy's sslproxy.conf, and the directory of its CA, form and
	 * fwd rules. */
	{ "sslproxy-conf", required_argument, NULL, OPT_SSLPROXY_CONF },
	{ "sslproxy-dir", required_argument, NULL, OPT_SSLPROXY_DIR },
	{ "sslproxy-watch", required_argument, NULL, OPT_SSLPROXY_WATCH },
	/* crontab(1), which a user's crontab is read and written by. */
	{ "crontab", required_argument, NULL, OPT_CRONTAB },
	{ NULL, 0, NULL, 0 },
};

static void	usage(void) __dead2;
static void	fatal(struct pidfh *, const char *, ...) __dead2
		    __printflike(2, 3);
static void	stop_now(void *);
static void	*stopper(void *) __no_lock_analysis;

static cbl_loop		*stop_loop;
/* A stop asked for by a signal (stopper()): the daemon is on its way. */
static _Atomic bool	 stop_signalled;

/*
 * The daemon's pidfile, by which rc(8) stops it: own_pidfile() keeps it
 * this daemon's.  NULL in the foreground (-F), which has none.
 */
static pthread_mutex_t	 pid_lock = PTHREAD_MUTEX_INITIALIZER;
static struct pidfh	*own_pfh;
static const char	*own_pidpath;
static char		 own_pid_said[256];	/* what was logged last */

static void
usage(void)
{

	fprintf(stderr, "usage: arcana-agent [-dF] [-A cafile] [-C certfile] "
	    "[-K keyfile] [-D confdir]\n"
	    "                 [-f jail.conf] [-g group] [-j jail] "
	    "[-l uri] [-p pidfile]\n"
	    "                 [-R rc.d dirs] [-s service] [-y sysrc] "
	    "[-U program]\n"
	    "                 [-B build dir] [-c config.mk] [-G git] "
	    "[-M make]\n"
	    "                 [-Y ssh-keyscan] [-E ssh-keygen] "
	    "[-I ifconfig]\n"
	    "                 [-w seconds] [-Q sysctl] "
	    "[-O sysctl.conf]\n"
	    "                 [-v log-directory] [-1 history.conf] [-2 directory]\n"
	    "                 [-h ipfw] [-J ipfw.rules] [-r swanctl] "
	    "[-5 swanctl-directory]\n"
	    "                 [-N netstat] [-W swapinfo] "
	    "[-Z zpool] [-P pkg]\n"
	    "                 [--ipsec-watch-file path] [--ipsec-watch seconds]\n"
	    "                 [--ipsec-vici path|off] [--ipsec-owner scope:sha256]\n"
	    "                 [-X traceroute] [--bird-watch seconds]\n"
	    "                 [--routes-cache seconds]\n"
	    "                 [--sctp-also addresses] [--telegram-api url]\n"
	    "                 [--poudriere poudriere] [--poudriere-etc directory]\n"
	    "                 [--ifmcstat ifmcstat] [--rtadvctl rtadvctl]\n"
	    "                 [--freshclam-conf file]\n"
	    "                 [--suricata-rules directory]\n"
	    "                 [--exports file] [--ctl-conf file] [--hast-conf file]\n"
	    "                 [--smtpd-conf file] [--smtpd-dir directory]\n"
	    "                 [--smtpd-watch seconds] [--stamp-port port]\n"
	    "                 [--bmp-port port] [--archive directory]\n"
	    "                 [--pfkey socket]\n"
	    "                 [--rc-subr file] [--dev directory] "
	    "[--devd-pipe socket]\n"
	    "                 [--stamp-clock source[:error]] [--stampd-keys file]\n"
	    "                 [--speederv2-log file]\n"
	    "                 [--sslproxy-conf file] [--sslproxy-dir directory]\n"
	    "                 [--sslproxy-watch seconds] [--crontab crontab]\n"
	    "                 [--terminal-login login] [--terminal-idle seconds]\n"
	    "                 [--terminal-users file] [--terminal-getent getent]\n"
	    "                 [--terminal-nologin file]\n"
	    "                 [--jobs-conf file] [--nacm file] [--build-user user]\n"
	    "                 [--subscriptions file] [--features list]\n"
	    "       arcana-agent --ipsec-boot [-5 swanctl-directory]\n"
	    "       arcana-agent --geneve-boot\n");
	exit(2);
}

/* syslog(3) when detached, standard error in the foreground. */
void
logmsg(int pri, const char *fmt, ...)
{
	va_list	ap;

	if (pri == LOG_DEBUG && !opts.debug)
		return;
	va_start(ap, fmt);
	if (opts.foreground) {
		fprintf(stderr, "arcana-agent: ");
		vfprintf(stderr, fmt, ap);
		fputc('\n', stderr);
	} else
		vsyslog(pri, fmt, ap);
	va_end(ap);
}

static void
fatal(struct pidfh *pfh, const char *fmt, ...)
{
	va_list	 ap;
	char	*msg;

	va_start(ap, fmt);
	if (vasprintf(&msg, fmt, ap) == -1)
		msg = NULL;
	va_end(ap);
	logmsg(LOG_ERR, "%s", msg != NULL ? msg : fmt);
	if (pfh != NULL)
		pidfile_remove(pfh);
	exit(1);
}

static void
stop_now(void *arg __unused)
{

	(void)cbl_loop_stop(stop_loop);
}

/*
 * SIGTERM and SIGINT are blocked in every thread and taken here, so a
 * stop does not depend on what the loop or a request is busy with.
 *
 * A change under way is not cut short: the log says what it is and what
 * waits behind it, and the daemon stops when it ends, keeping the lock
 * so that nothing else starts.  A second signal stops it at once.  If
 * the loop does not wind down after that, the process exits anyway.
 */
static void *
stopper(void *arg __unused)
{
	struct timespec	one = { 1, 0 };
	sigset_t	set;
	int		sig, waited;
	bool		cut;

	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	sigaddset(&set, SIGINT);
	while (sigwait(&set, &sig) != 0)
		;
	stop_signalled = true;
	logmsg(LOG_NOTICE, "signal %d, stopping", sig);
	history_save();
	archive_sync(true);
	faults_save();
	changes_stop(true);
	jobs_wake();
	cut = false;
	for (waited = 0; pthread_mutex_trylock(&change_lock) != 0; waited++) {
		if (waited == 0)
			logmsg(LOG_NOTICE, "a change is under way: stopping "
			    "when it ends; signal again to stop at once");
		if (waited % STOP_REMIND == 0)
			changes_log(LOG_NOTICE);
		if (sigtimedwait(&set, NULL, &one) > 0) {
			logmsg(LOG_WARNING, "signalled again: stopping at "
			    "once, with this cut short");
			cut = true;
			break;
		}
	}
	changes_log(cut ? LOG_WARNING : LOG_NOTICE);
	if (cbl_loop_post(stop_loop, stop_now, NULL) != 0)
		(void)cbl_loop_stop(stop_loop);
	/* main() ends the process when the loop has stopped; cut short,
	 * what is under way is not waited for, the loop barely. */
	sleep(cut ? 1 : STOP_GRACE);
	logmsg(LOG_NOTICE, "the loop did not stop in %d s; exiting",
	    cut ? 1 : STOP_GRACE);
	pthread_mutex_lock(&pid_lock);
	if (own_pfh != NULL)
		pidfile_remove(own_pfh);
	_exit(cut ? 1 : 0);
}

/* Has a signal asked the daemon to stop?  It stops once what is under
 * way ends. */
bool
stop_asked(void)
{

	return (stop_signalled);
}

/*
 * Is the pidfile rc(8) stops this daemon by still this daemon's, with
 * its pid?  /var/run cleaned under it (the file gone) or the file written
 * over, rc's stop and restart find nothing to stop: the update's restart
 * leaves this program running, and a start makes a second one.  So it is
 * looked at, every few seconds (gula/hostwatch.c) and before the agent's
 * own restart, and written back: a fault, cleared once written.  False
 * when it is not this daemon's and could not be made so (another
 * process holds it, or it cannot be written), why says; true in the
 * foreground (-F), which has no pidfile.
 */
bool
own_pidfile(char *why, size_t len)
{
	struct pidfh	*np;
	struct stat	 st, fst;
	char		 buf[32], what[96];
	pid_t		 self, other;
	ssize_t		 n;
	int		 fd;
	bool		 same, tell;

	why[0] = '\0';
	pthread_mutex_lock(&pid_lock);
	if (own_pfh == NULL) {
		pthread_mutex_unlock(&pid_lock);
		return (true);
	}
	self = getpid();
	what[0] = '\0';
	same = false;
	if (stat(own_pidpath, &st) == -1)
		snprintf(what, sizeof(what), "is gone");
	else if (fstat(pidfile_fileno(own_pfh), &fst) == -1 ||
	    st.st_dev != fst.st_dev || st.st_ino != fst.st_ino)
		snprintf(what, sizeof(what), "is another file");
	else {
		same = true;
		n = -1;
		if ((fd = open(own_pidpath, O_RDONLY | O_CLOEXEC)) != -1) {
			n = read(fd, buf, sizeof(buf) - 1);
			close(fd);
		}
		buf[n > 0 ? n : 0] = '\0';
		buf[strcspn(buf, " \t\n")] = '\0';
		if (n < 0 || strtol(buf, NULL, 10) != (long)self)
			snprintf(what, sizeof(what), "names %s%.20s",
			    buf[0] != '\0' ? "pid " : "no pid", buf);
	}
	if (what[0] == '\0') {
		pthread_mutex_unlock(&pid_lock);
		return (true);
	}
	fault_set("pidfile", "Major", own_pidpath, "agent", "arcana-agent's "
	    "pidfile %s %s: rc(8) cannot stop or restart pid %d by it",
	    own_pidpath, what, (int)self);
	if (same) {
		/* Its own file, written over: written again. */
		if (pidfile_write(own_pfh) == -1)
			snprintf(why, len, "%s %s, and writing pid %d in it "
			    "failed: %s", own_pidpath, what, (int)self,
			    strerror(errno));
	} else if ((np = pidfile_open(own_pidpath, 0600, &other)) == NULL) {
		if (errno == EEXIST)
			snprintf(why, len, "%s %s, held by pid %d, another "
			    "arcana-agent: rc(8) stops that one, not this one "
			    "(pid %d)", own_pidpath, what, (int)other,
			    (int)self);
		else
			snprintf(why, len, "%s %s, and it cannot be made "
			    "again: %s", own_pidpath, what, strerror(errno));
	} else if (pidfile_write(np) == -1) {
		snprintf(why, len, "%s %s, and writing pid %d in it failed: "
		    "%s", own_pidpath, what, (int)self, strerror(errno));
		pidfile_remove(np);
	} else {
		/* The old one's lock, on a file no name has now, let go. */
		(void)pidfile_close(own_pfh);
		own_pfh = np;
	}
	/* What cannot be mended is said once, not every few seconds. */
	tell = strcmp(why, own_pid_said) != 0;
	strlcpy(own_pid_said, why, sizeof(own_pid_said));
	pthread_mutex_unlock(&pid_lock);
	if (why[0] != '\0') {
		if (tell) {
			fault_update("pidfile", own_pidpath, "%s", why);
			logmsg(LOG_ERR, "%s", why);
		}
		return (false);
	}
	fault_clear("pidfile", own_pidpath, "written back with pid %d",
	    (int)self);
	logmsg(LOG_WARNING, "pidfile %s %s: written back with pid %d",
	    own_pidpath, what, (int)self);
	return (true);
}

/*
 * The TLS files are read when a listener starts, after the daemon has
 * detached, and OpenSSL then says only "system lib" for a file it could
 * not open.  Read them here first, and say what is wrong with which.
 */
static void
check_pem(const char *flag, const char *path, bool cert, EVP_PKEY **pkp)
{
	FILE		*fp;
	X509		*x;
	EVP_PKEY	*pk;

	if ((fp = fopen(path, "r")) == NULL)
		err(1, "%s %s", flag, path);
	if (cert) {
		x = PEM_read_X509(fp, NULL, NULL, NULL);
		pk = x != NULL ? X509_get_pubkey(x) : NULL;
		X509_free(x);
	} else
		pk = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
	fclose(fp);
	if (pk == NULL)
		errx(1, "%s %s: not a PEM %s", flag, path, cert ?
		    "certificate" : "private key");
	ERR_clear_error();
	if (pkp != NULL)
		*pkp = pk;
	else
		EVP_PKEY_free(pk);
}

static void
check_tls_files(const char *cafile, const char *certfile, const char *keyfile)
{
	EVP_PKEY	*pub, *key;

	check_pem("-A", cafile, true, NULL);
	check_pem("-C", certfile, true, &pub);
	check_pem("-K", keyfile, false, &key);
	if (EVP_PKEY_eq(pub, key) != 1)
		errx(1, "-K %s is not the key of the certificate -C %s",
		    keyfile, certfile);
	EVP_PKEY_free(pub);
	EVP_PKEY_free(key);
}

/* The SHA-256 of the program at path into opts.build; none if unread. */
static void
build_id(const char *path)
{
	EVP_MD_CTX	*md;
	unsigned char	 buf[65536], sum[EVP_MAX_MD_SIZE];
	unsigned int	 i, n;
	size_t		 r;
	FILE		*fp;

	if ((fp = fopen(path, "r")) == NULL)
		return;
	if ((md = EVP_MD_CTX_new()) != NULL && EVP_DigestInit_ex(md,
	    EVP_sha256(), NULL) == 1) {
		while ((r = fread(buf, 1, sizeof(buf), fp)) > 0)
			EVP_DigestUpdate(md, buf, r);
		if (!ferror(fp) && EVP_DigestFinal_ex(md, sum, &n) == 1)
			for (i = 0; i < n; i++)
				snprintf(opts.build + 2 * i, 3, "%02x", sum[i]);
	}
	EVP_MD_CTX_free(md);
	fclose(fp);
}

int
main(int argc, char *argv[])
{
	struct pidfh	*pfh;
	struct group	*gr;
	cbl_listener	*ls[MAX_LISTEN];
	cbl_loop	*loop;
	cbl_ctx		*ctx;
	cbl_tls		*tls;
	const char	*uris[MAX_LISTEN], *cafile, *certfile, *keyfile;
	const char	*pidpath, *errstr, *vici;
	gid_t		 gid;
	pid_t		 other;
	pthread_t	 tid;
	sigset_t	 stopset;
	bool		 network, ipsec_boot, geneve_restore;
	int		 ch, i, nl, error;

	ipsec_boot = geneve_restore = false;
	cafile = certfile = keyfile = vici = NULL;
	pidpath = PATH_PIDFILE;
	gid = (gid_t)-1;
	opts.sock_gid = (gid_t)-1;
	nl = 0;
	/* Run again by the daemon, to look at a jail from inside it: a
	 * word no one gives as an option (-Q is sysctl's). */
	if (argc == 2 && strcmp(argv[1], "--service-review-child") == 0)
		return (service_review_child());
	if (argc == 6 && strcmp(argv[1], "--nat64-guard") == 0) {
		opts.foreground = strcmp(argv[2], "-F") == 0;
		opts.ipfw_bin = argv[3];
		opts.jexec_bin = argv[4];
		opts.helper_bin = argv[5];
		return (nat64_guard_main());
	}
	if (argc >= 2 && strcmp(argv[1], "--scope-helper") == 0)
		return (scope_helper(argc - 2, argv + 2));
	if (argc == 5 && strcmp(argv[1], "--test-profile-child") == 0)
		return (testprofile_child(argv[2], argv[3], argv[4], "debug",
		    "none", NULL, 0));
	if (argc >= 7 && strcmp(argv[1], "--test-profile-child") == 0)
		return (testprofile_child(argv[2], argv[3], argv[4], argv[5],
		    argv[6], __DECONST(const char *const *, argv + 7), argc - 7));
	if (argc == 3 && strcmp(argv[1], "--wireguard-boot") == 0)
		return (wg_base_boot(argv[2]));
	/* The letters are all taken: what comes after has a name. */
	while ((ch = getopt_long(argc, argv, "A:a:B:b:C:c:D:dE:e:Ff:G:g:H:h:I:J:j:K:k:l:M:N:n:O:o:P:p:Q:R:r:s:i:m:q:S:T:t:u:U:Vv:w:W:X:0:1:2:3:4:5:6:7:8:x:Y:y:Z:z:", longopts, NULL)) != -1) {
		switch (ch) {
		case OPT_ROOT:
			opts.root = optarg;
			break;
		case OPT_SCTP_ALSO:
			opts.sctp_also = optarg;
			break;
		case OPT_TELEGRAM_API:
			opts.telegram_api = optarg;
			break;
		case OPT_POUDRIERE:
			opts.poudriere_bin = optarg;
			break;
		case OPT_POUDRIERE_ETC:
			opts.poudriere_etc = optarg;
			break;
		case OPT_IFMCSTAT:
			opts.ifmcstat_bin = optarg;
			break;
		case OPT_RTADVCTL:
			opts.rtadvctl_bin = optarg;
			break;
		case OPT_FRESHCLAM_CONF:
			opts.freshclam_conf = optarg;
			break;
		case OPT_SURICATA_RULES:
			opts.suricata_rules = optarg;
			break;
		case OPT_EXPORTS:
			opts.exports_file = optarg;
			break;
		case OPT_CTL_CONF:
			opts.ctl_conf = optarg;
			break;
		case OPT_HAST_CONF:
			opts.hast_conf = optarg;
			break;
		case OPT_SMTPD_CONF:
			opts.smtpd_conf = optarg;
			break;
		case OPT_SMTPD_DIR:
			opts.smtpd_dir = optarg;
			break;
		case OPT_SPEEDER_LOG:
			opts.speederv2_log = optarg;
			break;
		case OPT_ALLOC_FAULT:
			opts.alloc_fault = optarg;
			break;
		case OPT_CRONTAB:
			opts.crontab_bin = optarg;
			break;
		case OPT_SSLPROXY_CONF:
			opts.sslproxy_conf = optarg;
			break;
		case OPT_SSLPROXY_DIR:
			opts.sslproxy_dir = optarg;
			break;
		case OPT_SSLPROXY_WATCH:
			opts.sslproxy_watch_s = (int)strtonum(optarg, 0, 3600,
			    &errstr);
			if (errstr != NULL)
				errx(1, "--sslproxy-watch %s: %s", optarg, errstr);
			break;
		case OPT_JOBS_CONF:
			opts.jobs_conf = optarg;
			break;
		case OPT_NACM:
			opts.nacm_file = optarg;
			break;
		case OPT_BECTL:
			opts.bectl_bin = optarg;
			break;
		case OPT_BUILD_USER:
			opts.build_user = optarg;
			opts.build_user_set = true;
			break;
		case OPT_SUBSCRIPTIONS:
			opts.subs_file = optarg;
			break;
		case OPT_FEATURES:
			opts.features = optarg;
			break;
		case OPT_PKG_IDLE:
			opts.pkg_idle_s = (int)strtonum(optarg, 1, 86400, &errstr);
			if (errstr != NULL)
				errx(1, "--pkg-idle %s: %s", optarg, errstr);
			break;
		case OPT_TERMINAL_LOGIN:
			if (optarg[0] != '/')
				errx(1, "--terminal-login %s: not a full path",
				    optarg);
			opts.terminal_login = optarg;
			break;
		case OPT_TERMINAL_USERS:
			if (optarg[0] != '/' && strcmp(optarg, "none") != 0)
				errx(1, "--terminal-users %s: not a full path, "
				    "nor none", optarg);
			opts.terminal_users = optarg;
			break;
		case OPT_TERMINAL_GETENT:
			if (optarg[0] != '/')
				errx(1, "--terminal-getent %s: not a full path",
				    optarg);
			opts.terminal_getent = optarg;
			break;
		case OPT_TEST_UNREGISTER:
			if (strcmp(optarg, "terminal-as") != 0)
				errx(1, "--test-unregister %s: terminal-as "
				    "alone", optarg);
			opts.test_no_terminal_as = true;
			break;
		case OPT_TERMINAL_NOLOGIN:
			if (optarg[0] != '/')
				errx(1, "--terminal-nologin %s: not a full path",
				    optarg);
			opts.terminal_nologin = optarg;
			break;
		case OPT_TERMINAL_IDLE:
			opts.terminal_idle_s = (int)strtonum(optarg, 1, 86400,
			    &errstr);
			if (errstr != NULL)
				errx(1, "--terminal-idle %s: %s", optarg, errstr);
			break;
		case OPT_REPO_REACH:
			opts.repo_reach_s = (int)strtonum(optarg, 1, 60,
			    &errstr);
			if (errstr != NULL)
				errx(1, "--repo-reach %s: %s", optarg, errstr);
			break;
		case OPT_IPSEC_OWNER:
			if (opts.ipsec_owner != NULL || *optarg == '\0')
				errx(1, "one --ipsec-owner required");
			opts.ipsec_owner = optarg;
			break;
		case OPT_IPSEC_BOOT:
			ipsec_boot = true;
			break;
		case OPT_GENEVE_BOOT:
			geneve_restore = true;
			break;
		case OPT_IPSEC_VICI:
			if (strcmp(optarg, "off") != 0 && (optarg[0] != '/' ||
			    strlen(optarg) >= sizeof(((struct sockaddr_un *)0)->sun_path)))
				errx(1, "--ipsec-vici needs an absolute socket path or off");
			vici = optarg;
			break;
		case OPT_IPSEC_WATCH_FILE:
			if (optarg[0] != '/')
				errx(1, "--ipsec-watch-file needs an absolute path");
			opts.ipsec_watch_file = optarg;
			break;
		case OPT_IPSEC_WATCH:
			opts.ipsec_watch_s = (int)strtonum(optarg, 0, 3600,
			    &errstr);
			if (errstr != NULL)
				errx(1, "--ipsec-watch %s: %s", optarg, errstr);
			break;
		case OPT_BIRD_WATCH:
			opts.bird_watch_s = (int)strtonum(optarg, 0, 3600, &errstr);
			if (errstr != NULL)
				errx(1, "--bird-watch %s: %s", optarg, errstr);
			break;
		case OPT_ROUTES_CACHE:
			opts.routes_cache_s = (int)strtonum(optarg, 0, 3600,
			    &errstr);
			if (errstr != NULL)
				errx(1, "--routes-cache %s: %s", optarg, errstr);
			break;
		case OPT_ARCHIVE:
			if (optarg[0] != '/')
				errx(1, "--archive %s: not an absolute path",
				    optarg);
			opts.archive_dir = optarg;
			break;
		case OPT_PFKEY:
			opts.pfkey_path = optarg;
			break;
		case OPT_BMP_PORT:
			opts.bmp_port = (int)strtonum(optarg, 1, 65535, &errstr);
			if (errstr != NULL)
				errx(1, "--bmp-port %s: %s", optarg, errstr);
			break;
		case OPT_STAMP_PORT:
			opts.stamp_port = (int)strtonum(optarg, 0, 65535, &errstr);
			if (errstr != NULL)
				errx(1, "--stamp-port %s: %s", optarg, errstr);
			break;
		case OPT_STAMPD_KEYS:
			opts.stampd_keys = optarg;
			break;
		case OPT_STAMP_CLOCK:
			if (stamp_clock_set(optarg) == -1)
				errx(1, "--stamp-clock %s: ntp, ptp, ssu, gnss or "
				    "local, and :error in seconds", optarg);
			opts.stamp_clock = optarg;
			break;
		case OPT_RC_SUBR:
			opts.rc_subr = optarg;
			break;
		case OPT_DEV:
			opts.dev_dir = optarg;
			break;
		case OPT_DEVD_PIPE:
			opts.devd_pipe = optarg;
			break;
		case OPT_SMTPD_WATCH:
			opts.smtpd_watch_s = (int)strtonum(optarg, 0, 3600, &errstr);
			if (errstr != NULL)
				errx(1, "--smtpd-watch %s: %s", optarg, errstr);
			break;
		case 'A':
			cafile = optarg;
			break;
		case 'C':
			certfile = optarg;
			break;
		case 'D':
			opts.jail_conf_d = optarg;
			break;
		case 'd':
			opts.debug = true;
			break;
		case 'F':
			opts.foreground = true;
			break;
		case 'f':
			opts.jail_conf = optarg;
			break;
		case 'g':
			if ((gr = getgrnam(optarg)) == NULL)
				errx(1, "unknown group %s", optarg);
			gid = gr->gr_gid;
			opts.sock_gid = gid;
			break;
		case 'j':
			opts.jail_bin = optarg;
			break;
		case 'K':
			keyfile = optarg;
			break;
		case 'l':
			if (nl == MAX_LISTEN)
				errx(1, "at most %d listeners", MAX_LISTEN);
			uris[nl++] = optarg;
			break;
		case 'h':
			opts.ipfw_bin = optarg;
			break;
		case 'J':
			opts.ipfw_rules = optarg;
			break;
		case 'O':
			opts.sysctl_conf = optarg;
			break;
		case 'p':
			pidpath = optarg;
			break;
		case 'Q':
			opts.sysctl_bin = optarg;
			break;
		case 'v':
			opts.log_dir = optarg;
			break;
		case '1':
			opts.history_conf = optarg;
			break;
		case '2':
			opts.tools_dir = optarg;
			break;
		case 'R':
			opts.rc_dirs = optarg;
			break;
		case 's':
			opts.service_bin = optarg;
			break;
		case 'y':
			opts.sysrc_bin = optarg;
			break;
		case 'N':
			opts.netstat_bin = optarg;
			break;
		case 'W':
			opts.swapinfo_bin = optarg;
			break;
		case 'Z':
			opts.zpool_bin = optarg;
			break;
		case 'P':
			opts.pkg_bin = optarg;
			break;
		case 'U':
			opts.self_path = optarg;
			break;
		case 'B':
			opts.build_dir = optarg;
			break;
		case 'c':
			opts.build_conf = optarg;
			break;
		case 'E':
			opts.keygen_bin = optarg;
			break;
		case 'I':
			opts.ifconfig_bin = optarg;
			break;
		case 'n':
			opts.ngctl_bin = optarg;
			break;
		case 'x':
			opts.jexec_bin = optarg;
			break;
		case 'T':
			opts.kldload_bin = optarg;
			break;
		case 't':
			opts.kldunload_bin = optarg;
			break;
		case 'z':
			opts.zfs_bin = optarg;
			break;
		case 'q':
			opts.gpart_bin = optarg;
			break;
		case 'i':
			opts.camcontrol_bin = optarg;
			break;
		case 'm':
			opts.mount_bin = optarg;
			break;
		case 'u':
			opts.umount_bin = optarg;
			break;
		case 'S':
			opts.fstab_path = optarg;
			break;
		case 'H':
			opts.helper_bin = optarg;
			break;
		case 'k':
			opts.wg_bin = optarg;
			break;
		case 'o':
			opts.wg_dir = optarg;
			break;
		case 'r':
			opts.swanctl_bin = optarg;
			break;
		case '5':
			opts.swanctl_dir = optarg;
			break;
		case '3':
			opts.setfib_bin = optarg;
			break;
		case '4':
			opts.ntp_conf = optarg;
			break;
		case '6':
			opts.rtadvd_conf = optarg;
			break;
		case '7':
			opts.dnsmasq_bin = optarg;
			break;
		case '0':
			opts.unbound_bin = optarg;
			break;
		case '8':
			opts.rtsol_bin = optarg;
			break;
		case 'b':
			opts.birdc_bin = optarg;
			break;
		case 'e':
			opts.bird_bin = optarg;
			break;
		case 'a':
			opts.bird_conf = optarg;
			break;
		case 'w':
			opts.safe_wait = (int)strtonum(optarg, 1, 3600, &errstr);
			if (errstr != NULL)
				errx(1, "-w %s: %s", optarg, errstr);
			break;
		case 'Y':
			opts.keyscan_bin = optarg;
			break;
		case 'G':
			opts.git_bin = optarg;
			break;
		case 'X':
			opts.traceroute_bin = optarg;
			break;
		case 'M':
			opts.make_bin = optarg;
			break;
		case 'V':
			printf("arcana-agent %s\n", ARCANA_AGENT_VERSION);
			return (0);
		default:
			usage();
		}
	}
	if (optind != argc)
		usage();
	{
		static char	self[MAXPATHLEN];
		size_t		len = sizeof(self);
		int		mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME,
				    -1 };

		if (sysctl(mib, 4, self, &len, NULL, 0) == -1)
			err(1, "sysctl kern.proc.pathname");
		if (opts.self_path == NULL)
			opts.self_path = self;
		opts.own_bin = self;
		/* The program that is running, not one put in its place. */
		if (opts.helper_bin == NULL) {
			opts.helper_bin = self;
			opts.helper_self = true;
		}
		/* Which build this is, before an update changes the file. */
		build_id(self);
	}
	if (nl == 0)
		uris[nl++] = PATH_SOCKET;

	/* vis(3) and the text checks treat UTF-8 as printable. */
	if (setlocale(LC_CTYPE, "C.UTF-8") == NULL)
		errx(1, "no C.UTF-8 locale");
	signal(SIGPIPE, SIG_IGN);
	/*
	 * What the daemon makes is root's alone unless it says otherwise
	 * (a file of the system's is given its mode); the programs it runs
	 * have 022 again (agent_spawn()).
	 */
	(void)umask(077);
	if (geneve_restore && ipsec_boot)
		errx(1, "choose one boot operation");
	if (geneve_restore)
		return (geneve_boot());
	if (ipsec_boot)
		return (ipsec_route_boot());
	/* Before any thread: they all inherit the mask. */
	sigemptyset(&stopset);
	sigaddset(&stopset, SIGTERM);
	sigaddset(&stopset, SIGINT);
	if ((error = pthread_sigmask(SIG_BLOCK, &stopset, NULL)) != 0)
		errc(1, error, "pthread_sigmask");

	network = false;
	for (i = 0; i < nl; i++)
		if (strncmp(uris[i], "unix:", 5) != 0)
			network = true;
	tls = NULL;
	if (network && (cafile == NULL || certfile == NULL || keyfile == NULL))
		errx(1, "network listeners need -A, -C and -K");
	/* Given without a network listener, they are the agent's own as a
	 * client: a configured subscription's receiver is reached by them. */
	if (cafile != NULL || certfile != NULL || keyfile != NULL) {
		if (cafile == NULL || certfile == NULL || keyfile == NULL)
			errx(1, "-A, -C and -K go together");
		check_tls_files(cafile, certfile, keyfile);
		if (cbl_tls_new(&tls) != 0 ||
		    cbl_tls_set_cert(tls, certfile, keyfile) != 0 ||
		    cbl_tls_set_ca(tls, cafile, NULL) != 0)
			errx(1, "TLS: %s", tls != NULL ? cbl_tls_errstr(tls) :
			    "cbl_tls_new failed");
		tls_files_init(tls, cafile, certfile, keyfile);
	}

	/*
	 * Detach first: the loop is a kqueue, which a fork does not pass
	 * on.  Problems after this point go to syslog.
	 */
	pfh = NULL;
	/* Who started it, while that can still be seen (exec_orphans()). */
	exec_note_ancestors();
	if (!opts.foreground) {
		if ((pfh = pidfile_open(pidpath, 0600, &other)) == NULL) {
			if (errno == EEXIST)
				errx(1, "already running, pid %d", (int)other);
			err(1, "pidfile %s", pidpath);
		}
		if (daemon(0, 0) == -1) {
			pidfile_remove(pfh);
			err(1, "daemon");
		}
		openlog("arcana-agent", LOG_PID, LOG_DAEMON);
		pidfile_write(pfh);
		pthread_mutex_lock(&pid_lock);
		own_pfh = pfh;
		own_pidpath = pidpath;
		pthread_mutex_unlock(&pid_lock);
	}

	if ((error = cbl_ctx_new(&ctx)) != 0)
		fatal(pfh, "cbl_ctx_new: %s", strerror(error));
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_FRAME, MAX_FRAME);
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_ATTRS, MAX_ATTRS);
	(void)cbl_ctx_set_limit(ctx, CBL_LIM_MAX_DEPTH, MAX_DEPTH);
	/* A single address cannot consume the listener's entire pre-TLS
	 * connection budget. Unix peers have no network source address. */
	if ((error = cbl_ctx_set_limit(ctx, CBL_LIM_MAX_CONNS_PER_SRC, 64)) != 0)
		fatal(pfh, "connection limit: %s", strerror(error));
	if ((error = transport_watch(ctx)) != 0)
		fatal(pfh, "cbl_ctx_set_conn_cbs: %s", strerror(error));
	if ((error = admit_init(ctx)) != 0)
		fatal(pfh, "cbl_ctx_set_user: %s", strerror(error));
	if ((error = stream_register(ctx)) != 0)
		fatal(pfh, "registering the %s family: %s", YS_FAMILY_NAME,
		    strerror(error));
	if ((error = parts_register(ctx)) != 0)
		fatal(pfh, "registering the arcana-parts family: %s",
		    strerror(error));
	/* The standard models, by cblink's YANG family. */
	if ((error = yang_serve(ctx)) != 0)
		fatal(pfh, "serving the models: %s", strerror(error));
	events_told(true);
	if ((error = cbl_loop_new(ctx, &loop)) != 0)
		fatal(pfh, "cbl_loop_new: %s", strerror(error));
	for (i = 0; i < nl; i++) {
		bool	local;

		local = strncmp(uris[i], "unix:", 5) == 0;
		/* A local socket is guarded by its mode: 0600, or 0660 to
		 * let a group in. */
		if ((error = cbl_listener_new(ctx, uris[i], local ?
		    CBL_LF_UNIX_TRUSTED : 0, &ls[i])) != 0)
			fatal(pfh, "%s: %s", uris[i], strerror(error));
		if (local)
			error = cbl_listener_set_unix_perm(ls[i],
			    gid != (gid_t)-1 ? 0660 : 0600, (uid_t)-1, gid);
		else
			error = cbl_listener_set_tls(ls[i], tls);
		if (error != 0 ||
		    (error = cbl_listener_start(ls[i], loop)) != 0)
			fatal(pfh, "%s: %s", uris[i],
			    cbl_listener_errstr(ls[i]));
		logmsg(LOG_INFO, "listening on %s", uris[i]);
		transport_add(uris[i], ls[i]);
	}
	/* And on SCTP where it listens on TCP, if the kernel has it. */
	transport_init(ctx, loop, tls);
	build_user_init();
	cf_load();
	if (vici == NULL)
		vici = strcmp(opts.swanctl_bin, PATH_SWANCTL_BIN) == 0 ?
		    "/var/run/charon.vici" : "off";
	opts.ipsec_vici = strcmp(vici, "off") == 0 ? NULL : vici;
	ipsec_notify_init(opts.ipsec_vici);
	jobs_conf_load();
	jobs_init();
	/* What a job of the agent before this one left running. */
	jobs_orphans_start();
	/* The faults before the sampler, which may clear its own. */
	faults_start();
	/* Accounts with an empty password: a fault, now and every ten
	 * minutes, in a thread of its own. */
	terminal_findings_start();
	history_start();
	probe_start();
	record_start();
	sdwan_conf_tighten();
	sdwan_start();
	acl_start();
	stampd_start();
	feeds_start();
	sdwan_bird_start();
	sdwan_dhcp_start();
	sdwan_dns_start();
	sdwan_proxy_start();
	sdwan_ids_start();
	kmsg_start();
	route_watch_start();
	wg_base_follow();
	jail_watch_start();
	host_watch_start();
	bird_watch_start();
	ipsec_watch_start();
	smtpd_watch_start();
	sslproxy_watch_start();
	services_collect_start();
	sa_faults_start();
	ikeless_start();
	sadb_watch_start();
	nacm_check(ctx);
	logmsg(LOG_INFO, "version %s ready", ARCANA_AGENT_VERSION);
	stop_loop = loop;
	if ((error = pthread_create(&tid, NULL, stopper, NULL)) != 0)
		fatal(pfh, "pthread_create: %s", strerror(error));
	(void)pthread_detach(tid);

	error = cbl_loop_run(loop);
	/* Asked to stop, or the loop failed: said either way, as a
	 * detached agent that ends silently leaves nothing to go on. */
	if (error != 0)
		logmsg(LOG_ERR, "the loop failed: %s; exiting",
		    strerror(error));
	else
		logmsg(LOG_NOTICE, "stopped");

	/* The listeners are transport.c's now: some closed, some added
	 * while it ran. */
	transport_fini();
	/* What changed of the faults since the stop began, written. */
	faults_save();
	events_told(false);
	cbl_loop_free(loop);
	cbl_tls_free(tls);
	(void)cbl_ctx_free(ctx);
	/* The pidfile as own_pidfile() last made it, not the first. */
	pthread_mutex_lock(&pid_lock);
	if (own_pfh != NULL)
		pidfile_remove(own_pfh);
	own_pfh = NULL;
	pthread_mutex_unlock(&pid_lock);
	return (error == 0 ? 0 : 1);
}
