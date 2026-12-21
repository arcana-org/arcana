/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * Jobs: changes that are queued and run one after another by a thread of
 * the daemon's own, in the order they were given.  A job does not belong
 * to the connection that queued it: restarting the jail or the interface
 * the console is reached through cuts the console off, and the job, and
 * those queued behind it, still run to their end.  Their state and their
 * trace, which grows while a job runs, are kept for whoever asks later.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/queue.h>
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <ucl.h>

#include "agent.h"
#include "collect.h"
#include "../luxuria/bhyve.h"
#include "../luxuria/ipsec_route.h"

#define	SERVICE_VARS_MAX	40	/* safe service changes in a jail */
#define	JOBS_KEPT	64	/* finished jobs remembered */

struct qjob {
	uint64_t		 id;
	uint8_t			 state;		/* ARC_JOB_STATE_* */
	bool			 ok;
	bool			 begun;		/* has the lock, is at work */
	bool			 confirmed;	/* a safe change may stay */
	bool			 rejected;	/* cancelled while unconfirmed:
						 * undone now, not at the timer */
	time_t			 confirm_by;	/* or is undone at this time */
	struct jail_address_change *jail_address;
	struct jail_allow_change jail_allow_change;
	unsigned int		 undo_mtu;	/* if-set: what it was */
	int			 undo_fib;
	int			 undo_tunnelfib;
	const char		*undo_descr;
	const char		*undo_descr_rc;
	unsigned int		 if_set_changes;
	struct if_destroy_change if_destroy_change;
	const char		*if_destroy_list_after;
	struct if_create_change if_create_change;
	struct if_vnet_change	 vnet_change;
	struct arc_variable	 vnet_bridge;
	const char		*vnet_bridge_after;
	struct kmod_change	 kmod_change;
	struct carp_boot	*carp_boot;
	const char		*undo_carp;	/* carp: the vhid's words */
	const char		*undo_carp_addr;	/* live prefix of a CARP address */
	struct addr_state	 undo_addr;	/* if-set addressing: as it was */
	const char		*undo_addr_rec;	/* its record for was, or NULL */
	const char		*made;		/* if-create: the name it got */
	struct arc_variable	*undo_vars;	/* jail, clone and boot settings */
	size_t			 undo_nvars;
	struct sysfile_change	 sysfile_change;
	struct service_file_change service_file_change;
	struct service_boot_change service_boot_change;
	bool			 service_action_attempted;
	bool			 service_was_running;
	struct wg_change	 wg_change;
	struct rca		*undo_rca;	/* a service's rc.conf: the files
						 * as they were (rcarcana.c) */
	struct sysctl_change	 sysctl_change;
	struct route_change	 route_change;
	struct if_alias_change	 alias_change;
	struct ipfw_job_change	 firewall_change;
	struct ipsec_change	 ipsec_change;
	struct ssh_change	 ssh_change;
	struct l2_change	 l2_change;
	bool			 undo_kept;	/* rc.conf had the route */
	bool			 undo_carp_added; /* carp: the alias was added */
	const char		*undo_note;	/* why nothing is put back */
	struct speeder_was	 undo_speeder;	/* speeder: as it was */
	struct cron_was		 undo_cron;	/* cron: the crontab as it was */
	char			*undo_secret;	/* malloc'd, zeroed at the end:
						 * wireguard: showconf before */
	struct undo_file {		/* files as they were: text, or none */
		const char	*path;
		char		*text;	/* malloc'd, zeroed at the end */
		size_t		 len;
		mode_t		 mode;	/* 0 when not known */
		bool		 had;
	}			 undo_files[4];
	int			 undo_nfiles;
	struct arc_variable	 undo_clones;	/* cloned_interfaces */
	ucl_object_t		*undo_if;	/* if-destroy: as it was */
	bool			 undo_none;	/* it changed nothing: as it was */
	bool			 if_state_failed;	/* a live change was attempted */
	char			*title;
	char			*peer;
	char			*user;		/* NACM's; NULL: recovery */
	const char		*error;		/* in w's pool */
	time_t			 created;
	time_t			 started;
	time_t			 finished;
	struct arc_job_spec	 spec;		/* its strings are ours */
	struct work		 w;		/* its trace */
	TAILQ_ENTRY(qjob)	 link;
};

static TAILQ_HEAD(, qjob) jobs = TAILQ_HEAD_INITIALIZER(jobs);
static pthread_mutex_t	jobs_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t	jobs_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t	confirm_cv = PTHREAD_COND_INITIALIZER;
/* Jobs of pkg in jails at work in lanes of their own, and how many
 * lanes there are (arcana-jobs' lanes, kept in jobs.conf); under
 * jobs_lock. */
static int		lanes_busy;
static int		lanes_max = PKG_LANES;
static uint64_t		nextid = 1;

static char	*xdup(const char *, bool *);
static char	*title_of(const struct arc_job_spec *);
static bool	 spec_copy(struct arc_job_spec *, const struct arc_job_spec *);
static void	 job_free(struct qjob *);
static void	 trim(void);
static void	 run(struct qjob *, bool) __no_lock_analysis;
static bool	 pkg_lane(const struct arc_job_spec *);
static bool	 lane_jail_busy(const char *);
static const char *await_confirm(struct qjob *);
static const char *undo_prepare(struct qjob *);
static const char *confirm_apply(struct qjob *);
static const char *undo(struct qjob *, const char *);
static int	 undo_steps(struct qjob *, struct work *, const char **);
static void	*runner(void *);
static void	 fill(struct work *, struct arc_job *, struct qjob *);

static const char *action_names[] = { "start", "stop", "restart", "kill",
    "enable", "disable" };
static const char *svc_names[] = { "start", "stop", "restart", "reload",
    "enable", "disable", "pidfile" };

/* s copied; NULL as NULL, and NULL with *badp set: out of memory. */
static char *
xdup(const char *s, bool *badp)
{
	char	*p;

	if (s == NULL)
		return (NULL);
	if ((p = strdup(s)) == NULL)
		*badp = true;
	return (p);
}

/*
 * Does the job work on a network, the jail's that it names when it names
 * one?  Giving an interface to a jail does not: the host does that, and
 * the jail is where the interface goes.
 */
static bool
scoped(const struct arc_job_spec *sp)
{

	/* Revocation edits only the host registry, even for a stopped jail. */
	if (sp->kind == ARC_JOB_KIND_IPSEC && sp->verb != NULL &&
	    strcmp(sp->verb, "route-unwatch") == 0)
		return (false);
	return ((sp->kind >= ARC_JOB_KIND_IF_ADDRESS && sp->kind <=
	    ARC_JOB_KIND_BIRD) || sp->kind == ARC_JOB_KIND_IPFW || sp->kind ==
	    ARC_JOB_KIND_BRIDGE || sp->kind == ARC_JOB_KIND_GENEVE ||
	    sp->kind == ARC_JOB_KIND_IPSEC ||
	    sp->kind == ARC_JOB_KIND_NEIGHBOUR ||
	    sp->kind == ARC_JOB_KIND_CARP ||
	    /* A vnet jail's own network's numbers, net.*: its own. */
	    (sp->kind == ARC_JOB_KIND_SYSCTL && sp->jail != NULL &&
	    sp->jail[0] != '\0'));
}

/*
 * Does the job work on a service of the jail it names?  Its scripts are
 * run by the jail's own service(8) and its rc.conf is the jail's,
 * written by sysrc -j: a running jail, with or without a network of its
 * own (scope_enter_jail()).  Or on a jail's own daemons' files
 * (sysfile) or its cron (cron: its users' crontabs by its own
 * crontab(1)), read and kept, for a safe change, as the jail has them.
 */
static bool
jailed(const struct arc_job_spec *sp)
{

	return ((sp->kind == ARC_JOB_KIND_SERVICE_ACTION || sp->kind ==
	    ARC_JOB_KIND_SERVICE_CONFIG || sp->kind == ARC_JOB_KIND_SYSFILE ||
	    sp->kind == ARC_JOB_KIND_CRON) && sp->jail != NULL &&
	    sp->jail[0] != '\0');
}

/* Have w work where the job works: the network of the jail it names
 * (scoped()), or a jail's services (jailed()); -1 and *errp. */
static int
job_scope(struct work *w, const struct arc_job_spec *sp, const char **errp)
{

	if (scoped(sp))
		return (scope_enter(w, sp->jail, errp));
	if (jailed(sp))
		return (scope_enter_jail(w, sp->jail, errp, false));
	return (0);
}

/* What the job does, in words: the activity log's line for it. */
static char *
title_words(const struct arc_job_spec *sp)
{
	char	*t, *in;
	int	 rc;

	switch (sp->kind) {
	case ARC_JOB_KIND_JAIL_ACTION:
		rc = asprintf(&t, "%s %s", action_names[sp->action], sp->jail);
		break;
	case ARC_JOB_KIND_ADDRESS:
		rc = asprintf(&t, "%s %s %s %s%s", sp->remove ? "remove" : "add",
		    sp->address, sp->remove ? "from" : "to", sp->jail,
		    sp->live && sp->persist ? " (live + config)" : sp->persist ?
		    " (config)" : "");
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
		rc = asprintf(&t, "service %s %s%s%s", sp->service,
		    svc_names[sp->service_action], jailed(sp) ? " in " : "",
		    jailed(sp) ? sp->jail : "");
		break;
	case ARC_JOB_KIND_SERVICE_CONFIG:
		rc = asprintf(&t, "service %s configure%s%s", sp->service,
		    jailed(sp) ? " in " : "", jailed(sp) ? sp->jail : "");
		break;
	case ARC_JOB_KIND_IF_ADDRESS:
		rc = asprintf(&t, "%s: %s %s", sp->interface, sp->remove ?
		    "remove" : "add", sp->address);
		break;
	case ARC_JOB_KIND_IF_STATE:
		rc = asprintf(&t, "%s: %s", sp->interface, sp->up ? "up" :
		    "down");
		break;
	case ARC_JOB_KIND_ROUTE:
		if (!sp->remove && sp->verb != NULL && sp->names.n == 1 &&
		    (sp->gateway == NULL || sp->gateway[0] == '\0')) {
			rc = asprintf(&t, "rename boot route %s in FIB %u as %s",
			    sp->destination, sp->has_fib ? sp->fib : 0,
			    sp->names.v[0]);
			break;
		}
		rc = asprintf(&t, "route %s %s%s%s%s%s%s%s%s%s", sp->remove ?
		    "delete" : "add", sp->destination, sp->gateway != NULL ?
		    " via " : "", sp->gateway != NULL ? sp->gateway : "",
		    sp->has_fib && sp->fib != 0 ? " (fib)" : "",
		    sp->has_metric && sp->metric != 0 ? " (metric)" : "",
		    sp->has_weight && sp->weight != 0 ? " (weight)" : "",
		    sp->names.n > 0 ? " as " : "", sp->names.n > 0 ?
		    sp->names.v[0] : "", sp->verb != NULL ? " (kept only)" :
		    sp->persist ? " (kept)" : "");
		break;
	case ARC_JOB_KIND_IF_SET:
		rc = asprintf(&t, "%s: set%s%s%s%s%s%s", sp->interface,
		    sp->has_mtu && sp->mtu != 0 ? " mtu" : "",
		    sp->description != NULL ? " description" : "",
		    sp->has_fib ? " fib" : "", sp->has_tunnelfib ?
		    " tunnelfib" : "", sp->addressing != NULL ? " addressing " :
		    "", sp->addressing != NULL ? sp->addressing : "");
		break;
	case ARC_JOB_KIND_IF_CREATE:
		rc = asprintf(&t, "create %s%s%s%s%s", sp->interface,
		    sp->tunnel_remote != NULL ? " to " : "",
		    sp->tunnel_remote != NULL ? sp->tunnel_remote : "",
		    sp->address != NULL ? " with " : "", sp->address != NULL ?
		    sp->address : "");
		break;
	case ARC_JOB_KIND_IF_DESTROY:
		rc = asprintf(&t, "destroy %s", sp->interface);
		break;
	case ARC_JOB_KIND_NETGRAPH:
		rc = asprintf(&t, "ngctl %s %s%s%s", sp->verb, sp->names.n > 0 ?
		    sp->names.v[0] : "", sp->names.n > 1 ? " " : "",
		    sp->names.n > 1 ? sp->names.v[1] : "");
		break;
	case ARC_JOB_KIND_SSH:
		rc = asprintf(&t, "sshd %s%s%s%s%s", sp->verb,
		    strcmp(sp->verb, "set") == 0 && sp->path != NULL ? " " : "",
		    strcmp(sp->verb, "set") == 0 && sp->path != NULL ? sp->path :
		    "", sp->user != NULL ? " of " : "", sp->user != NULL ?
		    sp->user : "");
		break;
	case ARC_JOB_KIND_POUDRIERE:
		rc = (t = poudriere_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_BHYVE:
		rc = (t = bhyve_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_CLAMAV:
		rc = (t = clamav_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_SURICATA:
		rc = (t = suricata_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_NFS:
	case ARC_JOB_KIND_ISCSI:
	case ARC_JOB_KIND_HAST:
		rc = (t = netstore_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_SYSFILE:
		rc = (t = sysfile_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_CRON:
		rc = (t = cron_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_GEOM:
		rc = (t = geom_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_SMTPD:
		rc = (t = smtpd_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_SPEEDER:
		rc = (t = speeder_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_SSLPROXY:
		rc = (t = sslproxy_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_CRASH:
		rc = (t = crash_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_MONITOR:
		rc = (t = monitor_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_CARP:
		rc = asprintf(&t, "%s: carp %s vhid %s%s%s", sp->interface,
		    sp->verb, carp_vhid_of(sp), sp->address != NULL &&
		    strcmp(sp->verb, "set") != 0 ? " " : "", sp->address !=
		    NULL && strcmp(sp->verb, "set") != 0 ? sp->address : "");
		break;
	case ARC_JOB_KIND_CERT:
		rc = asprintf(&t, "certificate %s%s%s", sp->verb, sp->path !=
		    NULL && strcmp(sp->verb, "rehash") != 0 ? " " : "", sp->path !=
		    NULL && strcmp(sp->verb, "rehash") != 0 ? sp->path : "");
		break;
	case ARC_JOB_KIND_NEIGHBOUR:
		if (strcmp(sp->verb, "rename") == 0 && sp->names.n == 1) {
			rc = asprintf(&t, "rename boot pair %s as %s", sp->address,
			    sp->names.v[0]);
			break;
		}
		rc = asprintf(&t, "neighbour %s %s%s%s%s%s", sp->verb,
		    sp->address, sp->lladdr != NULL && strcmp(sp->verb, "add") ==
		    0 ? " " : "", sp->lladdr != NULL && strcmp(sp->verb, "add") ==
		    0 ? sp->lladdr : "", sp->temporary ? " (ages out)" : "",
		    sp->persist ? sp->live ? " (now, and kept)" : " (kept)" : "");
		break;
	case ARC_JOB_KIND_JAIL_ALLOW:
		rc = asprintf(&t, "jail %s allow: %s%s%s", sp->jail, sp->names.n > 0 ?
		    sp->names.v[0] : "", sp->names.n > 1 ? " ..." : "", sp->persist ?
		    sp->live ? " (now, and kept)" : " (kept)" : "");
		break;
	case ARC_JOB_KIND_JAIL_CONF:
		rc = asprintf(&t, "jail %s%s%s%s%s", sp->verb, sp->jail != NULL &&
		    sp->jail[0] != '\0' ? " " : sp->names.n > 0 ? " " : "",
		    sp->jail != NULL && sp->jail[0] != '\0' ? sp->jail :
		    sp->names.n > 0 ? sp->names.v[0] : "", sp->snapshot != NULL &&
		    sp->snapshot[0] != '\0' ? " from " : "", sp->snapshot != NULL ?
		    sp->snapshot : "");
		break;
	case ARC_JOB_KIND_WIREGUARD:
		rc = asprintf(&t, "%s: wireguard %s%s%.12s%s", sp->interface,
		    sp->verb, sp->peer != NULL ? " " : "", sp->peer != NULL ?
		    sp->peer : "", sp->peer != NULL ? "…" : "");
		break;
	case ARC_JOB_KIND_BIRD:
		rc = asprintf(&t, "bird %s%s%s", sp->verb, sp->names.n > 0 ?
		    " " : "", sp->names.n > 0 ? sp->names.v[0] : "");
		break;
	case ARC_JOB_KIND_KMOD:
		rc = strcmp(sp->verb, "keep") == 0 || strcmp(sp->verb,
		    "forget") == 0 ? asprintf(&t, "%s %s kld_list",
		    sp->names.v[0], sp->verb[0] == 'k' ? "into" : "out of") :
		    asprintf(&t, "kld%s %s%s", sp->verb, sp->names.v[0],
		    sp->persist ? " (kept)" : "");
		break;
	case ARC_JOB_KIND_RTADVD:
		rc = asprintf(&t, "rtadvd %s %s%s%s", sp->remove ? "off" : "on",
		    sp->interface, !sp->remove && sp->names.n > 0 ? " " : "",
		    !sp->remove && sp->names.n > 0 ? sp->names.v[0] : "");
		break;
	case ARC_JOB_KIND_NTP:
		rc = asprintf(&t, "ntp %s%s%s%s", sp->remove ? "servers removed" :
		    "servers ", sp->remove || sp->names.n == 0 ? "" :
		    sp->names.v[0], !sp->remove && sp->names.n > 1 ? " and more" :
		    "", sp->persist ? " (kept)" : "");
		break;
	case ARC_JOB_KIND_SYSCTL:
		rc = asprintf(&t, "sysctl %s=%s%s", sp->names.v[0],
		    sp->names.v[1], sp->persist ? " (kept)" : "");
		break;
	case ARC_JOB_KIND_IPFW:
		rc = (t = ipfw_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_PROCESS:
		rc = (t = proc_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_IPSEC:
		rc = asprintf(&t, "ipsec %s%s%s%s%s%s%s%s", sp->verb, sp->conn !=
		    NULL ? " " : "", sp->conn != NULL ? sp->conn : "",
		    sp->child != NULL ? " " : "", sp->child != NULL ? sp->child :
		    "", sp->ipsec_mode != NULL ? " (" : "", sp->ipsec_mode !=
		    NULL ? sp->ipsec_mode : "", sp->ipsec_mode != NULL ? ")" :
		    "");
		break;
	case ARC_JOB_KIND_PKG_INSTALL:
		rc = asprintf(&t, "pkg install %s%s%s%s%s%s%s", sp->names.n > 0 ?
		    sp->names.v[0] : "", sp->names.n > 1 ? " and more" : "",
		    sp->jail != NULL && sp->jail[0] != '\0' ? " in " : "",
		    sp->jail != NULL ? sp->jail : "", sp->pkg_repo != NULL ?
		    " from " : "", sp->pkg_repo != NULL ? sp->pkg_repo : "",
		    sp->force ? " (any OSVERSION)" : "");
		break;
	case ARC_JOB_KIND_PKG_CLEAN:
		rc = asprintf(&t, "pkg clean%s%s%s", sp->force ? " -a" : "",
		    sp->jail != NULL && sp->jail[0] != '\0' ? " in " : "",
		    sp->jail != NULL ? sp->jail : "");
		break;
	case ARC_JOB_KIND_PKG_AUDIT_FETCH:
		rc = asprintf(&t, "pkg audit -F: the vulnerability database "
		    "fetched%s%s", sp->jail != NULL && sp->jail[0] != '\0' ?
		    " in " : "", sp->jail != NULL ? sp->jail : "");
		break;
	case ARC_JOB_KIND_FREEBSD_BUILD:
		rc = asprintf(&t, "FreeBSD build and packages (%s)", sp->kernconf);
		break;
	case ARC_JOB_KIND_NETPERF:
		rc = asprintf(&t, "netperf %s to %s", sp->verb, sp->address);
		break;
	case ARC_JOB_KIND_RUN_TEST_PROFILE:
		rc = asprintf(&t, "test profile %s on %s", sp->profile,
		    testprofile_on_host(sp->jail) ? "the host" : sp->jail);
		break;
	case ARC_JOB_KIND_PKG_BOOTSTRAP:
		rc = asprintf(&t, "pkg bootstrapped in %s", sp->jail != NULL ?
		    sp->jail : "?");
		break;
	case ARC_JOB_KIND_INSTANCE_RESTART:
		rc = asprintf(&t, "%s %s restarted", sp->verb != NULL ?
		    sp->verb : "?", sp->service != NULL ? sp->service : "?");
		break;
	case ARC_JOB_KIND_REBOOT:
		rc = asprintf(&t, "reboot, a minute after");
		break;
	case ARC_JOB_KIND_JAIL_BASE:
		rc = asprintf(&t, "jail %s: %s%s%s", sp->jail != NULL ? sp->jail :
		    "?", sp->verb != NULL && strcmp(sp->verb, "upgrade") == 0 ?
		    "base to " : "to pkgbase", sp->verb != NULL && strcmp(sp->verb,
		    "upgrade") == 0 && sp->release != NULL ? sp->release : "",
		    sp->force ? " (any OSVERSION)" : "");
		break;
	case ARC_JOB_KIND_BRIDGE:
	case ARC_JOB_KIND_GENEVE:
		rc = (t = l2_title(sp)) != NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_ZFS:
	case ARC_JOB_KIND_ZPOOL:
	case ARC_JOB_KIND_MOUNT:
	case ARC_JOB_KIND_GPART:
	case ARC_JOB_KIND_CAM:
		return (storage_title(sp));
	case ARC_JOB_KIND_IF_VNET:
		rc = asprintf(&t, sp->remove ? "take %s back from %s%s%s%s" :
		    "give %s to %s%s%s%s", sp->interface, sp->jail,
		    sp->parent != NULL && sp->parent[0] != '\0' ? ", on " : "",
		    sp->parent != NULL ? sp->parent : "", sp->persist ?
		    " (kept)" : "");
		break;
	default:
		rc = asprintf(&t, "pkg upgrade%s%s%s%s", sp->jail != NULL ?
		    " in " : "", sp->jail == NULL ? "" : strcmp(sp->jail,
		    "*") == 0 ? "every jail" : sp->jail,
		    sp->names.n > 0 ? " of some" : "", sp->force ?
		    ", ignoring OSVERSION" : "");
		break;
	}
	if (rc == -1)
		return (NULL);
	/* A change to a jail's network says whose it is. */
	if ((scoped(sp) || jailed(sp) || sp->kind == ARC_JOB_KIND_CERT ||
	    sp->kind == ARC_JOB_KIND_SSH || sp->kind == ARC_JOB_KIND_RTADVD ||
	    sp->kind == ARC_JOB_KIND_NFS) && sp->jail != NULL &&
	    sp->jail[0] != '\0') {
		in = t;
		rc = asprintf(&t, "%s: %s", sp->jail, in);
		free(in);
		if (rc == -1)
			return (NULL);
	}
	return (t);
}

/*
 * The same, the value of a variable whose name says it is a secret
 * hidden (mask_secrets()): a title is read by every role.  NULL: out
 * of memory.
 */
static char *
title_of(const struct arc_job_spec *sp)
{
	char	*t, *m;

	if ((t = title_words(sp)) == NULL)
		return (NULL);
	m = mask_secrets(t);
	free(t);
	return (m);
}

/* The title in w's pool; out of memory, w is said so. */
static const char *
wtitle(struct work *w, const struct arc_job_spec *sp)
{
	char	*t;

	if ((t = title_of(sp)) == NULL) {
		work_oom(w);
		return ("a job");
	}
	return (wadopt(w, t));
}

/*
 * s's copy, every text its own; false: out of memory, d then fit for
 * job_free() and no more.
 */
static bool
spec_copy(struct arc_job_spec *d, const struct arc_job_spec *s)
{
	struct arc_variable	*vars;
	const char		**names;
	size_t			 i;
	bool			 bad;

	bad = false;
	*d = *s;
	d->jail = xdup(s->jail, &bad);
	d->address = xdup(s->address, &bad);
	d->interface = xdup(s->interface, &bad);
	d->service = xdup(s->service, &bad);
	d->destination = xdup(s->destination, &bad);
	d->gateway = xdup(s->gateway, &bad);
	d->description = xdup(s->description, &bad);
	d->tunnel_local = xdup(s->tunnel_local, &bad);
	d->tunnel_remote = xdup(s->tunnel_remote, &bad);
	d->parent = xdup(s->parent, &bad);
	d->verb = xdup(s->verb, &bad);
	d->peer = xdup(s->peer, &bad);
	d->endpoint = xdup(s->endpoint, &bad);
	d->allowed_ips = xdup(s->allowed_ips, &bad);
	d->source = xdup(s->source, &bad);
	/* Every text the spec can carry: one left pointing into the request
	 * that brought it is freed memory by the time the job runs. */
	d->conn = xdup(s->conn, &bad);
	d->pkg_repo = xdup(s->pkg_repo, &bad);
	d->ipsec_mode = xdup(s->ipsec_mode, &bad);
	d->local_ts = xdup(s->local_ts, &bad);
	d->remote_ts = xdup(s->remote_ts, &bad);
	d->pubkey = xdup(s->pubkey, &bad);
	d->start_action = xdup(s->start_action, &bad);
	d->local_id = xdup(s->local_id, &bad);
	d->remote_id = xdup(s->remote_id, &bad);
	d->child = xdup(s->child, &bad);
	d->local_cert = xdup(s->local_cert, &bad);
	d->remote_cert = xdup(s->remote_cert, &bad);
	d->remote_ca = xdup(s->remote_ca, &bad);
	d->addressing = xdup(s->addressing, &bad);
	d->dataset = xdup(s->dataset, &bad);
	d->snapshot = xdup(s->snapshot, &bad);
	d->copy = xdup(s->copy, &bad);
	d->path = xdup(s->path, &bad);
	d->text = xdup(s->text, &bad);
	d->selection = xdup(s->selection, &bad);
	d->kernconf = xdup(s->kernconf, &bad);
	d->preshared_key = xdup(s->preshared_key, &bad);
	d->lladdr = xdup(s->lladdr, &bad);
	d->user = xdup(s->user, &bad);
	d->release = xdup(s->release, &bad);
	d->profile = xdup(s->profile, &bad);
	d->variables.v = NULL;
	d->names.v = NULL;
	d->accept.v = NULL;
	d->variables.n = d->names.n = d->accept.n = 0;
	if (s->variables.n > 0) {
		if ((vars = calloc(s->variables.n, sizeof(*vars))) == NULL)
			return (false);
		d->variables.v = vars;
		d->variables.n = s->variables.n;
		for (i = 0; i < s->variables.n; i++) {
			vars[i].key = xdup(s->variables.v[i].key, &bad);
			vars[i].value = xdup(s->variables.v[i].value, &bad);
			vars[i].remove = s->variables.v[i].remove;
		}
	}
	if (s->names.n > 0) {
		if ((names = calloc(s->names.n, sizeof(*names))) == NULL)
			return (false);
		d->names.v = names;
		d->names.n = s->names.n;
		for (i = 0; i < s->names.n; i++)
			names[i] = xdup(s->names.v[i], &bad);
	}
	if (s->accept.n > 0) {
		if ((names = calloc(s->accept.n, sizeof(*names))) == NULL)
			return (false);
		d->accept.v = names;
		d->accept.n = s->accept.n;
		for (i = 0; i < s->accept.n; i++)
			names[i] = xdup(s->accept.v[i], &bad);
	}
	return (!bad);
}

static void
job_free(struct qjob *j)
{
	size_t	i;

	for (i = 0; i < j->spec.variables.n; i++) {
		free((char *)(uintptr_t)j->spec.variables.v[i].key);
		free((char *)(uintptr_t)j->spec.variables.v[i].value);
	}
	free((void *)(uintptr_t)j->spec.variables.v);
	for (i = 0; i < j->spec.names.n; i++)
		free((char *)(uintptr_t)j->spec.names.v[i]);
	free((void *)(uintptr_t)j->spec.names.v);
	for (i = 0; i < j->spec.accept.n; i++)
		free((char *)(uintptr_t)j->spec.accept.v[i]);
	free((void *)(uintptr_t)j->spec.accept.v);
	free((char *)(uintptr_t)j->spec.jail);
	free((char *)(uintptr_t)j->spec.profile);
	free((char *)(uintptr_t)j->spec.address);
	free((char *)(uintptr_t)j->spec.interface);
	free((char *)(uintptr_t)j->spec.service);
	free((char *)(uintptr_t)j->spec.destination);
	free((char *)(uintptr_t)j->spec.gateway);
	free((char *)(uintptr_t)j->spec.description);
	free((char *)(uintptr_t)j->spec.tunnel_local);
	free((char *)(uintptr_t)j->spec.tunnel_remote);
	free((char *)(uintptr_t)j->spec.parent);
	free((char *)(uintptr_t)j->spec.verb);
	free((char *)(uintptr_t)j->spec.peer);
	free((char *)(uintptr_t)j->spec.endpoint);
	free((char *)(uintptr_t)j->spec.allowed_ips);
	free((char *)(uintptr_t)j->spec.source);
	free((char *)(uintptr_t)j->spec.conn);
	free((char *)(uintptr_t)j->spec.pkg_repo);
	free((char *)(uintptr_t)j->spec.ipsec_mode);
	free((char *)(uintptr_t)j->spec.local_ts);
	free((char *)(uintptr_t)j->spec.remote_ts);
	free((char *)(uintptr_t)j->spec.pubkey);
	free((char *)(uintptr_t)j->spec.start_action);
	free((char *)(uintptr_t)j->spec.local_id);
	free((char *)(uintptr_t)j->spec.remote_id);
	free((char *)(uintptr_t)j->spec.child);
	free((char *)(uintptr_t)j->spec.local_cert);
	free((char *)(uintptr_t)j->spec.remote_cert);
	free((char *)(uintptr_t)j->spec.remote_ca);
	free((char *)(uintptr_t)j->spec.addressing);
	free((char *)(uintptr_t)j->spec.dataset);
	free((char *)(uintptr_t)j->spec.snapshot);
	free((char *)(uintptr_t)j->spec.copy);
	free((char *)(uintptr_t)j->spec.path);
	free((char *)(uintptr_t)j->spec.release);
	/* A key may ride in either: not left in freed memory. */
	if (j->spec.text != NULL)
		explicit_bzero((char *)(uintptr_t)j->spec.text,
		    strlen(j->spec.text));
	free((char *)(uintptr_t)j->spec.text);
	free((char *)(uintptr_t)j->spec.selection);
	free((char *)(uintptr_t)j->spec.kernconf);
	if (j->spec.preshared_key != NULL)
		explicit_bzero((char *)(uintptr_t)j->spec.preshared_key,
		    strlen(j->spec.preshared_key));
	free((char *)(uintptr_t)j->spec.preshared_key);
	free((char *)(uintptr_t)j->spec.lladdr);
	free((char *)(uintptr_t)j->spec.user);
	free(j->title);
	free(j->peer);
	free(j->user);
	work_free(&j->w);
	free(j);
}

/* Forget the oldest finished jobs beyond JOBS_KEPT.  jobs_lock held. */
static void
trim(void)
{
	struct qjob	*j, *next;
	int		 n;

	n = 0;
	TAILQ_FOREACH(j, &jobs, link)
		if (j->state == ARC_JOB_STATE_DONE ||
		    j->state == ARC_JOB_STATE_CANCELLED)
			n++;
	TAILQ_FOREACH_SAFE(j, &jobs, link, next) {
		if (n <= JOBS_KEPT)
			break;
		if (j->state != ARC_JOB_STATE_DONE &&
		    j->state != ARC_JOB_STATE_CANCELLED)
			continue;
		TAILQ_REMOVE(&jobs, j, link);
		job_free(j);
		n--;
	}
}

/* How long a safe change waits: the console's timer, else the agent's. */
static int
safe_wait(const struct arc_job_spec *sp)
{

	return (sp->has_safe_wait && sp->safe_wait > 0 ? (int)sp->safe_wait :
	    opts.safe_wait);
}

/* Wait for confirmation. Otherwise return the reason for rollback. */
static const char *
await_confirm(struct qjob *j)
{
	struct nat64_guard *guard;
	struct timespec	ts;
	bool		confirmed, rejected, stopping, publish;
	const char	*why;
	int		step;

	guard = j->firewall_change.guard;
	publish = ipsec_route_pending(j->ipsec_change.route);
	step = step_begin(&j->w, STEP_DAEMON, "safe mode", publish ?
	    "pending publication, waiting %d s for confirmation" :
	    "the change is made; waiting %d s to hear from the client again",
	    safe_wait(&j->spec));
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += safe_wait(&j->spec);
	pthread_mutex_lock(&jobs_lock);
	j->state = ARC_JOB_STATE_UNCONFIRMED;
	j->confirm_by = ts.tv_sec;
	yang_changed(YANG_JOBS);
	while (!j->confirmed && !j->rejected && !changes_stopping())
		if (pthread_cond_timedwait(&confirm_cv, &jobs_lock, &ts) != 0)
			break;
	confirmed = j->confirmed;
	rejected = j->rejected;
	stopping = changes_stopping();
	j->state = ARC_JOB_STATE_RUNNING;
	yang_changed(YANG_JOBS);
	pthread_mutex_unlock(&jobs_lock);
	if (guard != NULL && !nat64_guard_stop(guard)) {
		why = "lost the NAT64LSN rollback helper";
		step_end(&j->w, step, false, "%s", why);
		return (why);
	}
	if (confirmed && !rejected) {
		step_end(&j->w, step, true, publish ?
		    "confirmation received, rechecking before publication "
		    "(the timer was %d s)" : "confirmed: it stays (the timer "
		    "was %d s)", safe_wait(&j->spec));
		logmsg(LOG_INFO, "job %ju: %s: confirmed", (uintmax_t)j->id,
		    j->title);
		return (NULL);
	}
	if (rejected)
		why = "cancelled by the client while it waited";
	else if (stopping)
		why = "the agent was stopping while it waited for confirmation";
	else
		why = wfmt(&j->w, "not confirmed within %d s", safe_wait(&j->spec));
	step_end(&j->w, step, false, "%s", why);
	logmsg(LOG_WARNING, "job %ju: %s: %s: undoing it", (uintmax_t)j->id,
	    j->title, why);
	return (why);
}

/* What undoes an action on a service: the one that reverses it. */
static const uint8_t svc_reverse[] = {
	[ARC_SERVICE_ACTION_START] = ARC_SERVICE_ACTION_STOP,
	[ARC_SERVICE_ACTION_STOP] = ARC_SERVICE_ACTION_START,
	[ARC_SERVICE_ACTION_ENABLE] = ARC_SERVICE_ACTION_DISABLE,
	[ARC_SERVICE_ACTION_DISABLE] = ARC_SERVICE_ACTION_ENABLE,
};

/*
 * A file as it is before a safe change (its text, or that there is
 * none), to be put back after; the text may hold a key, so it is
 * malloc'd and zeroed at the job's end.  False when it cannot be read.
 */
static bool
undo_snap_file(struct qjob *j, const char *path)
{
	struct undo_file	*f;
	struct stat		 sb;
	const char		*base;
	char			*text;
	size_t			 len;
	int			 dfd;

	if (j->undo_nfiles == (int)nitems(j->undo_files))
		return (false);
	f = &j->undo_files[j->undo_nfiles];
	f->path = path;
	f->text = NULL;
	f->len = 0;
	f->mode = 0;
	if (j->spec.kind == ARC_JOB_KIND_SYSFILE ||
	    j->spec.kind == ARC_JOB_KIND_IPFW ||
	    j->spec.kind == ARC_JOB_KIND_WIREGUARD) {
		text = scope_slurp_stat(&j->w, path, &len, &sb);
		if (text != NULL) {
			f->mode = sb.st_mode & ALLPERMS;
			if (j->spec.kind == ARC_JOB_KIND_WIREGUARD)
				*j->wg_change.conf_before = sb;
		}
	} else {
		/* Its mode, for the undo to put back with the text. */
		if ((dfd = scope_open_dir(&j->w, path, &base)) != -1) {
			if (fstatat(dfd, base, &sb, AT_SYMLINK_NOFOLLOW) == 0)
				f->mode = sb.st_mode & ALLPERMS;
			close(dfd);
		}
		text = scope_slurp(&j->w, path, &len);
	}
	if (text != NULL) {
		if ((f->text = malloc(len + 1)) == NULL) {
			explicit_bzero(text, len);
			work_oom(&j->w);
			return (false);
		}
		memcpy(f->text, text, len);
		f->text[len] = '\0';
		explicit_bzero(text, len);
		f->len = len;
		f->had = true;
	} else if (errno == ENOENT)
		f->had = false;
	else
		return (false);
	j->undo_nfiles++;
	return (true);
}

/*
 * 1 when the edit still owns the current file, 0 when its original
 * contents are already in place, and -1 when another edit intervened.
 */
static int
undo_file_check(struct qjob *j, struct work *w, const struct undo_file *f,
    int i, const char **errp)
{
	struct stat	 sb;
	const char	*expected, *what;
	char		*current;
	size_t		 len, expected_len;
	bool		 before, after, changed, sysfile;

	sysfile = j->spec.kind == ARC_JOB_KIND_SYSFILE;
	if (sysfile) {
		what = "system-file edit";
		if (j->sysfile_change.wrote_file) {
			expected = j->spec.text;
			expected_len = strlen(expected);
		} else {
			expected = j->sysfile_change.periodic_after;
			expected_len = j->sysfile_change.periodic_len;
		}
		changed = expected != NULL;
		current = scope_slurp_stat(w, f->path, &len, &sb);
	} else {
		what = "IPsec edit";
		expected = j->ipsec_change.after[i];
		expected_len = expected != NULL ? strlen(expected) : 0;
		changed = j->ipsec_change.changed[i];
		current = scope_slurp(w, f->path, &len);
	}
	if (current == NULL && errno != ENOENT) {
		*errp = wfmt(w, "%s could not be checked for rollback (%s)",
		    f->path, strerror(errno));
		return (-1);
	}
	before = f->had ? current != NULL && f->len == len &&
	    memcmp(current, f->text, len) == 0 : current == NULL;
	after = expected != NULL ? current != NULL && expected_len == len &&
	    memcmp(current, expected, len) == 0 : current == NULL;
	if (current != NULL) {
		explicit_bzero(current, len);
		if (sysfile) {
			before &= (sb.st_mode & ALLPERMS) == f->mode;
			after &= (sb.st_mode & ALLPERMS) == j->sysfile_change.mode;
		}
	}
	if (changed && after)
		return (1);
	if (before)
		return (0);
	*errp = wfmt(w, "%s changed since the %s", f->path, what);
	errno = EBUSY;
	return (-1);
}

/* Restore each file independently, keeping the first failure for the job. */
static int
undo_files_back(struct qjob *j, struct work *w, const char **errp)
{
	const struct undo_file	*f;
	const char		*error;
	int			 i, step, rc, e, needed;

	rc = 0;
	for (i = 0; i < j->undo_nfiles; i++) {
		f = &j->undo_files[i];
		step = step_begin(w, STEP_FILE, f->had ? "write" :
		    "remove", "%s, as it was", f->path);
		if (work_dry(w, step))
			continue;
		error = NULL;
		needed = j->spec.kind == ARC_JOB_KIND_IPSEC ||
		    j->spec.kind == ARC_JOB_KIND_SYSFILE ?
		    undo_file_check(j, w, f, i, &error) : 1;
		if (needed == 0) {
			step_end(w, step, true, "already as it was");
			continue;
		}
		if (needed > 0 &&
		    (f->had ? scope_replace(w, f->path, f->text, f->len,
		    f->mode, NULL) == 0 :
		    scope_unlink(w, f->path) == 0 || errno == ENOENT)) {
			step_end(w, step, true, NULL);
			continue;
		}
		e = errno;
		if (error == NULL)
			error = wfmt(w, "%s: %s", f->path, strerror(e));
		step_end(w, step, false, "%s", error);
		undo_report(f->path, e, error);
		if (rc == 0)
			*errp = error;
		rc = -1;
	}
	return (rc);
}

/* What a safe change kept to put things back: gone, keys zeroed. */
static void
undo_forget(struct qjob *j)
{
	int	i;

	ipsec_route_release(j->ipsec_change.route);
	if (j->l2_change.geneve_locked) {
		close(j->l2_change.geneve_lock);
		j->l2_change.geneve_locked = false;
	}
	if (j->undo_secret != NULL) {
		explicit_bzero(j->undo_secret, strlen(j->undo_secret));
		free(j->undo_secret);
		j->undo_secret = NULL;
	}
	for (i = 0; i < j->undo_nfiles; i++)
		if (j->undo_files[i].text != NULL) {
			explicit_bzero(j->undo_files[i].text,
			    j->undo_files[i].len);
			free(j->undo_files[i].text);
			j->undo_files[i].text = NULL;
		}
	j->undo_nfiles = 0;
	if (j->sysctl_change.conf_before != NULL) {
		explicit_bzero(j->sysctl_change.conf_before,
		    strlen(j->sysctl_change.conf_before));
		j->sysctl_change.conf_before = NULL;
	}
	if (j->sysctl_change.conf_after != NULL) {
		explicit_bzero(j->sysctl_change.conf_after,
		    strlen(j->sysctl_change.conf_after));
		j->sysctl_change.conf_after = NULL;
	}
	if (j->sysfile_change.periodic_after != NULL) {
		explicit_bzero(j->sysfile_change.periodic_after,
		    j->sysfile_change.periodic_len);
		j->sysfile_change.periodic_after = NULL;
	}
	if (j->undo_rca != NULL) {
		service_job_forget(j->undo_rca);
		j->undo_rca = NULL;
	}
	jail_address_forget(j->jail_address);
	j->jail_address = NULL;
	if (j->vnet_change.before != NULL)
		explicit_bzero(j->vnet_change.before, j->vnet_change.before_len);
	if (j->vnet_change.after != NULL)
		explicit_bzero(j->vnet_change.after, j->vnet_change.after_len);
	if (j->undo_if != NULL) {
		ucl_object_unref(j->undo_if);
		j->undo_if = NULL;
	}
}

/*
 * The host rebooted by shutdown(8) a minute from now: its parent says
 * the child's pid and goes, so the job is done, and its answer and the
 * console's next read are out before the host stops.
 */
static int
do_reboot(struct work *w, const char **errp)
{
	struct execres	 res;
	const char	*sh;
	char		*argv[5];

	if ((sh = tool(w, "shutdown")) == NULL) {
		*errp = "this host has no shutdown(8)";
		return (-1);
	}
	argv[0] = (char *)(uintptr_t)sh;
	argv[1] = (char *)(uintptr_t)"-r";
	argv[2] = (char *)(uintptr_t)"+1";
	argv[3] = (char *)(uintptr_t)"rebooted from Arcana";
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "shutdown"));
		return (-1);
	}
	return (0);
}

static const char *
undo_destroy_rc_prepare_vars(struct qjob *j)
{
	struct work	*w = &j->w;
	const char	*ifname = j->spec.interface;
	const char	**names, *name, *value, *effective, *e;
	size_t		 i, n;
	int		 error;

	e = NULL;
	if ((names = rc_if_names(w, ifname, &n, &e)) == NULL)
		return (wfmt(w, "not changed: clone settings could not be "
		    "read: %s", e));
	j->undo_vars = wcalloc(w, n, sizeof(*j->undo_vars));
	for (i = 0; i < n; i++) {
		name = names[i];
		exec_set_secret(true);
		error = rc_read_raw_override(w, name, &effective, &value, &e);
		exec_set_secret(false);
		if (error != 0)
			return (wfmt(w, "not changed: %s could not be read: %s",
			    name, e));
		if (!rc_value_ok(value))
			return (wfmt(w, "not changed: %s cannot be put back "
			    "through sysrc", name));
		j->undo_vars[i].key = (char *)(uintptr_t)name;
		j->undo_vars[i].value = (char *)(uintptr_t)value;
	}
	j->undo_nvars = i;
	return (NULL);
}

static const char *
undo_destroy_rc_prepare(struct qjob *j)
{
	struct work	*w = &j->w;
	const char	*e, *base, *value, *override, *raw;
	char		*after;
	int		 error;

	if ((e = undo_destroy_rc_prepare_vars(j)) != NULL)
		return (e);
	j->if_destroy_change.saved = j->undo_vars;
	j->if_destroy_change.nsaved = j->undo_nvars;
	exec_set_secret(true);
	error = rc_read_raw_override(w, "cloned_interfaces", &value, &override,
	    &e);
	raw = override;
	if (error == 0 && override == NULL && value != NULL)
		error = rc_read_raw(w, "cloned_interfaces", &raw, &e);
	exec_set_secret(false);
	if (error != 0)
		return (wfmt(w, "not changed: cloned_interfaces could not be "
		    "read for rollback: %s", e));
	/* sysrc -= works on the raw list, even when it is inherited. */
	if (!rc_same(raw, value) || !rc_value_ok(override))
		return ("not changed: cloned_interfaces cannot be put back "
		    "through sysrc");
	(void)if_clonable(w, j->spec.interface, &base);
	if ((after = cf_minus(raw != NULL ? raw : "", base)) == NULL)
		return ("not changed: could not prepare the clone list rollback");
	if (!rc_value_ok(after)) {
		free(after);
		return ("not changed: cloned_interfaces cannot be changed "
		    "through sysrc");
	}
	j->if_destroy_list_after = wadopt(w, after);
	j->undo_clones = (struct arc_variable){ .key = "cloned_interfaces",
	    .value = override };
	return (NULL);
}

static const char *
undo_wg_prepare(struct qjob *j)
{
	struct work	*w = &j->w;
	const char	*ifname = j->spec.interface, *path, *e;

	e = NULL;
	if (wg_showconf(w, ifname, &j->undo_secret, &e) != 0)
		return (wfmt(w, "not changed: %s could not be read, so it "
		    "could not be put back: %s", ifname, e));
	if (!j->spec.persist)
		return (NULL);
	path = wg_conf_path(w, ifname);
	j->wg_change.conf_before = wcalloc(w, 1, sizeof(struct stat));
	if (!undo_snap_file(j, path))
		return (wfmt(w, "not changed: %s could not be read, so it "
		    "could not be put back: %s", path, strerror(errno)));
	if (wg_boot_prepare(w, ifname, &j->wg_change, &e) != 0)
		return (wfmt(w, "not changed: %s", e));
	return (NULL);
}

static int
undo_destroy_rc_vars(struct work *w, const struct if_destroy_change *change,
    const char **errp)
{
	const char	*e;
	size_t		 i;

	*errp = NULL;
	for (i = 0; i < change->attempted; i++) {
		if (rc_restore_raw_override(w, &change->saved[i], NULL, NULL,
		    "interface removal", &e) != 0 && *errp == NULL)
			*errp = e;
	}
	return (*errp == NULL ? 0 : -1);
}

/* Try each changed boot file even if one assignment cannot be restored. */
static int
undo_boot_settings(struct work *w, const struct rc_boot_setting *settings,
    size_t n, const char *edit, const char **errp)
{
	const char	*e;
	size_t		 i;

	*errp = NULL;
	for (i = 0; i < n; i++)
		if (rc_boot_restore(w, &settings[i], edit, &e) != 0 &&
		    *errp == NULL)
			*errp = e;
	return (*errp == NULL ? 0 : -1);
}

static int
undo_sysfile(struct qjob *j, struct work *w, const char **errp)
{

	if (strcmp(j->spec.verb, "rc") == 0)
		return (undo_boot_settings(w, j->sysfile_change.boot,
		    j->sysfile_change.nboot, "system-file edit", errp));
	if (j->sysfile_change.writes == 0 && !j->sysfile_change.wrote_file)
		return (0);
	if (undo_jail_scope(w, "system-file job", errp) != 0)
		return (-1);
	if (undo_files_back(j, w, errp) != 0)
		return (-1);
	return (sysfile_tell(w, j->spec.verb, errp));
}

static int
undo_service_config(struct qjob *j, struct work *w, const char **errp)
{

	if (j->undo_rca != NULL)
		return (service_job_undo(w, j->undo_rca, errp));
	return (service_boot_undo(w, &j->service_boot_change, errp));
}

static int
undo_service_action(struct qjob *j, struct work *w, const char **errp)
{
	struct service_action_rsp	 rsp;
	const struct arc_job_spec	*sp;
	bool				 restored;

	if (j->undo_rca != NULL)
		return (service_job_undo(w, j->undo_rca, errp));
	sp = &j->spec;
	if (sp->service_action == ARC_SERVICE_ACTION_ENABLE ||
	    sp->service_action == ARC_SERVICE_ACTION_DISABLE)
		return (service_boot_undo(w, &j->service_boot_change, errp));
	if (!j->service_action_attempted)
		return (0);
	if (undo_jail_scope(w, "service job", errp) != 0)
		return (-1);
	if (service_rollback_state(w, sp->service, j->service_was_running,
	    &restored, errp) != 0)
		return (-1);
	if (restored)
		return (0);
	memset(&rsp, 0, sizeof(rsp));
	do_service_action(w, sp->service, svc_reverse[sp->service_action], &rsp);
	*errp = rsp.error;
	return (rsp.ok ? 0 : -1);
}

/*
 * Before a safe change: what it will take to put things back, which
 * afterwards can no longer be read.
 */
static const char *
undo_prepare(struct qjob *j)
{
	const struct arc_job_spec	*sp;
	struct arc_variable		 var;
	const char			*e, *rcv;
	char				 descr[256];
	bool				 running, up;

	/*
	 * What is undone is what the job changed, not what it was asked:
	 * an interface that was up already is not brought down for having
	 * been told to come up.  What cannot be read now cannot be put
	 * back later: the job fails here, before the change.
	 */
	sp = &j->spec;
	switch (sp->kind) {
	case ARC_JOB_KIND_SYSCTL:
		e = NULL;
		if (sysctl_prepare(&j->w, sp->names.v[0], sp->persist,
		    &j->sysctl_change, &e) != 0)
			return (wfmt(&j->w, "not changed: its state could "
			    "not be read, so it could not be put back: %s", e));
		break;
	case ARC_JOB_KIND_WIREGUARD:
		return (undo_wg_prepare(j));
	case ARC_JOB_KIND_IF_DESTROY:
		if (if_snapshot(&j->w, sp->interface, &j->undo_if) != 0)
			return ("not changed: the interface inventory could not "
			    "be read");
		if (j->undo_if == NULL && !sp->persist) {
			j->undo_note = wfmt(&j->w, "%s was not listed before: "
			    "there is nothing to make again", sp->interface);
			break;
		}
		j->undo_fib = (int)ucl_object_toint(ucl_object_lookup(j->undo_if,
		    "fib"));
		j->undo_tunnelfib = (int)ucl_object_toint(ucl_object_lookup(j->undo_if,
		    "tunnelfib"));
		if (sp->persist)
			return (undo_destroy_rc_prepare(j));
		break;
	case ARC_JOB_KIND_SYSFILE:
		/* The file as it is, or rc.conf's variables as they are. */
		if (strcmp(sp->verb, "rc") == 0)
			return (sysfile_rc_prepare(&j->w, sp, &j->sysfile_change,
			    &e) == 0 ? NULL : wfmt(&j->w, "not changed: %s", e));
		if (!undo_snap_file(j, sysfile_path(&j->w, sp->verb)))
			return (wfmt(&j->w, "not changed: %s could not be read, "
			    "so it could not be put back: %s", sysfile_path(&j->w,
			    sp->verb), strerror(errno)));
		if (strcmp(sp->verb, "periodic") == 0) {
			j->sysfile_change.periodic_before = j->undo_files[0].text;
			j->sysfile_change.before_len = j->undo_files[0].len;
			j->sysfile_change.mode = j->undo_files[0].had ?
			    j->undo_files[0].mode : 0644;
		}
		break;
	case ARC_JOB_KIND_IPSEC:
		if (ipsec_route(sp))
			break;
		/* A connection's files as they are (or are not), to go back
		 * before the daemon reads them again; up and down are each
		 * other's undo. */
		if (strcmp(sp->verb, "up") == 0 || strcmp(sp->verb, "down") == 0)
			break;
		{
			const char	*conf, *json, *pub;

			ipsec_conn_files(&j->w, sp->conn, &conf, &json, &pub);
			if (!undo_snap_file(j, conf) || !undo_snap_file(j, json) ||
			    !undo_snap_file(j, pub))
				return (wfmt(&j->w, "not changed: %s's files "
				    "could not be read, so they could not be put "
				    "back: %s", sp->conn, strerror(errno)));
			j->undo_kept = j->undo_files[0].had;
		}
		break;
	case ARC_JOB_KIND_JAIL_ALLOW:
		/* The jail's file, and the live values of the parameters named,
		 * to be set again. */
		{
			const char	*path;

			e = NULL;
			if (jail_allow_undo_prepare(&j->w, sp, &j->jail_allow_change,
			    &path, &j->undo_vars, &j->undo_nvars, &e) != 0)
				return (wfmt(&j->w, "not changed: %s", e));
			if (path != NULL && !undo_snap_file(j, path))
				return (wfmt(&j->w, "not changed: %s could not be read, "
				    "so it could not be put back: %s", path,
				    strerror(errno)));
		}
		break;
	case ARC_JOB_KIND_BIRD:
		/* BIRD reports whether a toggle changed the enabled flag. */
		if (strcmp(sp->verb, "restart") == 0 ||
		    strcmp(sp->verb, "reload") == 0)
			j->undo_note = wfmt(&j->w, "a %s is not undone: there "
			    "is nothing to put back", sp->verb);
		break;
	case ARC_JOB_KIND_IF_STATE:
		if (!if_is_up(&j->w, sp->interface, &up))
			return ("not changed: the current interface state could "
			    "not be read");
		j->undo_none = up == sp->up;
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
		/* Enabled or disabled: the files the change keeps
		 * (service_job_rc()) are what is put back; in a jail, its
		 * rcvar in the jail's rc.conf, as it is. */
		if ((sp->service_action == ARC_SERVICE_ACTION_ENABLE ||
		    sp->service_action == ARC_SERVICE_ACTION_DISABLE) &&
		    jailed(sp)) {
			e = NULL;
			if ((rcv = service_rcvar(&j->w, sp->service, &e)) ==
			    NULL)
				return (wfmt(&j->w, "not changed: %s",
				    e != NULL ? e : "no rcvar"));
			var = (struct arc_variable){ .key = rcv };
			return (service_boot_prepare(&j->w, &j->service_boot_change,
			    &var, 1, &e) == 0 ? NULL : e);
		}
		if (sp->service_action == ARC_SERVICE_ACTION_ENABLE ||
		    sp->service_action == ARC_SERVICE_ACTION_DISABLE)
			break;
		if (!service_state(&j->w, sp->service, &running, NULL))
			return ("not changed: the current service status could "
			    "not be read for rollback");
		j->service_was_running = running;
		if ((sp->service_action == ARC_SERVICE_ACTION_START &&
		    running) || (sp->service_action ==
		    ARC_SERVICE_ACTION_STOP && !running))
			j->undo_none = true;
		break;
	case ARC_JOB_KIND_SERVICE_CONFIG:
		/* A jail's: its variables in the jail's rc.conf, as they
		 * are (the host's are service_job_rc()'s files). */
		if (!jailed(sp))
			break;
		if (sp->variables.n > SERVICE_VARS_MAX)
			return (wfmt(&j->w, "not changed: a safe change of a "
			    "jail's service puts back %d variables at most",
			    SERVICE_VARS_MAX));
		return (service_boot_prepare(&j->w, &j->service_boot_change,
		    sp->variables.v, sp->variables.n, &e) == 0 ? NULL : e);
	case ARC_JOB_KIND_IPFW:
		if (strcmp(sp->verb, "enable") == 0 ||
		    strcmp(sp->verb, "disable") == 0) {
			long	on;

			on = sysctl_int_here(&j->w, "net.inet.ip.fw.enable");
			if (on != 0 && on != 1)
				return ("not changed: the firewall state could "
				    "not be read for rollback");
			j->firewall_change.was_on = on == 1;
			if (!sp->persist)
				break;
			if (rc_boot_prepare(&j->w, &j->firewall_change.boot_enable,
			    "firewall_enable", &e) != 0)
				return (wfmt(&j->w, "not changed: %s", e));
			if (strcmp(sp->verb, "enable") == 0) {
				if (!rc_value_ok(opts.ipfw_rules))
					return ("not changed: firewall_type cannot "
					    "be kept in rc.conf");
				if (rc_boot_prepare(&j->w,
				    &j->firewall_change.boot_type, "firewall_type",
				    &e) != 0)
					return (wfmt(&j->w, "not changed: %s", e));
			}
			break;
		}
		/*
		 * Adding a rule can seed the kept file with live rules.
		 * Save the whole file for either a rule or table change.
		 */
		if (strcmp(sp->verb, "table") != 0 && strcmp(sp->verb, "add") != 0)
			break;
		if (sp->persist && !undo_snap_file(j, opts.ipfw_rules))
			return (wfmt(&j->w, "not changed: %s could not be read, "
			    "so it could not be put back: %s", opts.ipfw_rules,
			    strerror(errno)));
		if (strcmp(sp->verb, "add") == 0)
			break;
		/* Refuse an unreadable table before a safe change. An add
		 * can auto-create a missing table and must own its key. */
		if (strcmp(sp->names.v[1], "add") == 0 ||
		    strcmp(sp->names.v[1], "delete") == 0) {
			bool add = strcmp(sp->names.v[1], "add") == 0;

			e = NULL;
			switch (ipfw_table_entry(&j->w, sp->names.v[0],
			    sp->names.v[2], &j->firewall_change.table_value, &e)) {
			case -1:
				return (wfmt(&j->w, "not changed: table %s could "
				    "not be read, so its entry could not be put "
				    "back: %s", sp->names.v[0], e));
			case 1:
				if (add)
					break;
				return (wfmt(&j->w, "not changed: no matching "
				    "entry %s in table %s to put back",
				    sp->names.v[2], sp->names.v[0]));
			case 0:
				if (add)
					return ("not changed: record already exists");
				break;
			}
		}
		break;
	case ARC_JOB_KIND_CARP: {
		bool		 add, remove;

		/*
		 * Keep the VHID's parameters and key and the old rc.conf
		 * entries. A remove also needs the address's live prefix.
		 */
		add = strcmp(sp->verb, "add") == 0;
		remove = strcmp(sp->verb, "remove") == 0;
		e = NULL;
		if ((add || remove) && carp_addr_snap(&j->w, sp,
		    &j->undo_carp_addr, &e) != 0)
			return (wfmt(&j->w, "not changed: %s", e));
		switch (carp_snap(&j->w, sp, &j->undo_carp, &j->undo_secret,
		    &e)) {
		case -1:
			return (wfmt(&j->w, "not changed: the vhid could not be "
			    "read, so it could not be put back: %s", e));
		case 1:
			if (add)
				break;
			if (strcmp(sp->verb, "set") == 0)
				return (wfmt(&j->w, "not changed: vhid %s is not on "
				    "%s: a set would make it, and a vhid made is "
				    "not taken back; not in safe mode",
				    carp_vhid_of(sp), sp->interface));
			return (wfmt(&j->w, "not changed: vhid %s is not on %s",
			    carp_vhid_of(sp), sp->interface));
		}
		if (sp->persist && carp_boot_prepare(&j->w, sp, &j->carp_boot,
		    &e) != 0)
			return (e);
		break;
	}
	case ARC_JOB_KIND_IF_SET:
		if_current(&j->w, sp->interface, &j->undo_mtu, &j->undo_fib,
		    &j->undo_tunnelfib, descr, sizeof(descr));
		if (j->undo_mtu == 0 || (sp->has_fib && j->undo_fib < 0) ||
		    (sp->has_tunnelfib && j->undo_tunnelfib < 0))
			return ("not changed: the current interface settings "
			    "could not be read for rollback");
		j->undo_descr = wstrdup(&j->w, descr);
		rcv = rc_ifname(&j->w, sp->interface);
		if (sp->addressing != NULL) {
			if (if_addr_state(&j->w, sp->interface, &j->undo_addr,
			    &e) != 0)
				return (wfmt(&j->w, "not changed: %s", e));
			j->undo_addr_rec = if_addr_record_get(&j->w,
			    sp->interface);
		} else if (sp->persist && (sp->has_mtu || sp->has_fib ||
		    sp->has_tunnelfib) && rc_read(&j->w, wfmt(&j->w,
		    "ifconfig_%s", rcv), &j->undo_addr.rc, &e) != 0)
			return (wfmt(&j->w, "not changed: %s", e));
		if (sp->persist && sp->description != NULL && rc_read(&j->w,
		    wfmt(&j->w, "ifconfig_%s_descr", rcv), &j->undo_descr_rc,
		    &e) != 0)
			return (wfmt(&j->w, "not changed: %s", e));
		if (sp->persist && (!rc_value_ok(j->undo_addr.rc) ||
		    !rc_value_ok(j->undo_addr.rc6) ||
		    !rc_value_ok(j->undo_descr_rc)))
			return ("not changed: the saved interface settings cannot "
			    "be written back");
		break;
	case ARC_JOB_KIND_SPEEDER:
		/* The relay of the host or of the jail named: its flags,
		 * whether it is enabled, the profiles and whether it runs,
		 * read where the job works, and put back there (the job's
		 * work stays in the jail). */
		e = NULL;
		if (scope_enter_jail(&j->w, sp->jail, &e, false) != 0)
			return (wfmt(&j->w, "not changed: %s", e));
		if (speeder_snap(&j->w, sp, &j->undo_speeder, &e) != 0)
			return (wfmt(&j->w, "not changed: %s", e));
		break;
	default:
		break;
	}
	return (NULL);
}

/*
 * Keep a new member in the bridge's rc.conf setting. A safe job saves
 * the original override when the setting changes.
 */
static int
bridge_keep(struct qjob *j, const char *bridge, const char *member,
    const char **errp)
{
	struct work	*w;
	const char	*cur, *before, *var, *word, *value;

	w = &j->w;
	var = wfmt(w, "ifconfig_%s", bridge);
	before = NULL;
	if (!j->spec.safe)
		cur = rc_get(w, var);
	else if (rc_read_override(w, var, &cur, &before, errp) != 0)
		return (-1);
	word = wfmt(w, "addm %s", member);
	if (cur != NULL && strstr(wfmt(w, " %s ", cur),
	    wfmt(w, " %s ", word)) != NULL)
		return (0);
	value = wfmt(w, "%s %s", word, cur != NULL && cur[0] != '\0' ?
	    cur : "up");
	if (rc_set(w, var, "=", value, errp) != 0)
		return (-1);
	if (j->spec.safe) {
		j->vnet_bridge.key = var;
		j->vnet_bridge.value = before;
		j->vnet_bridge_after = value;
	}
	return (0);
}

/* Preserve an intervening edit to the host bridge's boot setting. */
static int
bridge_keep_undo(struct work *w, const struct qjob *j, const char **errp)
{
	const struct arc_variable	*saved;
	const char			*effective, *current;

	saved = &j->vnet_bridge;
	if (rc_read_override(w, saved->key, &effective, &current, errp) != 0)
		return (-1);
	if ((current == NULL && saved->value == NULL) ||
	    (current != NULL && saved->value != NULL &&
	    strcmp(current, saved->value) == 0))
		return (0);
	if (current == NULL || strcmp(current, j->vnet_bridge_after) != 0) {
		*errp = wfmt(w, "%s changed since the epair was added",
		    saved->key);
		return (-1);
	}
	return (rc_restore_vars(w, saved, 1, errp));
}

/* The bridge's member on the host, live: in, and up; or out. */
static int
bridge_member(struct work *w, const char *bridge, const char *member,
    bool add, const char **errp)
{
	struct execres	 res;
	char		*argv[5];

	argv[0] = (char *)(uintptr_t)opts.ifconfig_bin;
	argv[1] = (char *)(uintptr_t)bridge;
	argv[2] = (char *)(uintptr_t)(add ? "addm" : "deletem");
	argv[3] = (char *)(uintptr_t)member;
	argv[4] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	if (!add)
		return (0);
	argv[1] = (char *)(uintptr_t)member;
	argv[2] = (char *)(uintptr_t)"up";
	argv[3] = NULL;
	if (run_exec(w, argv, &res) != 0) {
		*errp = wtext(w, exec_error(w, &res, "ifconfig"));
		return (-1);
	}
	return (0);
}

/*
 * A new epair(4) for a jail: made on the host, where its a end stays,
 * in the bridge named by parent when one is, and its b end given to the
 * jail.  A pair that cannot be given is destroyed again.
 */
static bool
give_pair(struct qjob *j, const char **errp)
{
	struct arc_job_spec	 cs;
	const char		*a, *e, *br;
	char			*b;

	memset(&cs, 0, sizeof(cs));
	cs.has_kind = true;
	cs.kind = ARC_JOB_KIND_IF_CREATE;
	cs.interface = (char *)(uintptr_t)"epair";
	cs.persist = j->spec.persist;
	a = NULL;
	if (do_if_create_tracked(&j->w, &cs, &a, &j->if_create_change, errp) != 0)
		return (false);
	if (j->spec.safe)
		j->made = a;
	b = wstrdup(&j->w, a);
	if (b[0] == '\0' || b[strlen(b) - 1] != 'a') {
		*errp = wfmt(&j->w, "ifconfig made %s, which is no end of a "
		    "pair", a);
		goto undo;
	}
	b[strlen(b) - 1] = 'b';
	br = j->spec.parent != NULL && j->spec.parent[0] != '\0' ?
	    j->spec.parent : NULL;
	if ((br != NULL && bridge_member(&j->w, br, a, true, errp) != 0) ||
	    do_if_vnet(&j->w, b, j->spec.jail, false, j->spec.persist,
	    j->spec.safe ? &j->vnet_change : NULL, errp) != 0)
		goto undo;
	if (br != NULL && j->spec.persist && bridge_keep(j, br, a, &e) != 0 &&
	    j->spec.safe) {
		*errp = e;
		goto undo;
	}
	return (true);

undo:
	if (j->spec.safe)
		return (false);
	if (if_create_undo(&j->w, a, &j->if_create_change, &e) != 0)
		*errp = wfmt(&j->w, "%s. Epair rollback failed: %s", *errp, e);
	return (false);
}

/*
 * Confirmed: what was made on a timer of its own is told to stay.  NULL,
 * or the error from applying the confirmation.
 */
static const char *
confirm_apply(struct qjob *j)
{
	const char	*e;
	int		 step;

	if (j->spec.kind == ARC_JOB_KIND_IPFW &&
	    (j->firewall_change.add != NULL || j->firewall_change.nat64 != NULL)) {
		if (undo_jail_scope(&j->w, "firewall change", &e) != 0)
			return (e);
		e = j->firewall_change.nat64 != NULL ?
		    nat64_settle(&j->w, j->firewall_change.nat64, true) :
		    ipfw_add_confirm(&j->w, &j->firewall_change);
		return (e == NULL ? NULL : undo(j, e));
	}
	if (j->l2_change.geneve_tag != NULL ||
	    j->l2_change.geneve_retiring != NULL) {
		if (undo_jail_scope(&j->w, "Geneve change", &e) != 0)
			return (e);
		e = l2_geneve_confirm(&j->w, &j->spec, &j->l2_change);
		if (e != NULL && j->l2_change.created != NULL)
			return (undo(j, e));
		return (e);
	}
	if (j->ipsec_change.route != NULL) {
		if (undo_jail_scope(&j->w, "IPsec route", &e) != 0)
			return (e);
		e = ipsec_route_finish(&j->w, &j->spec,
		    j->ipsec_change.route, true);
		return (e == NULL ? NULL : undo(j, e));
	}
	if (j->spec.kind == ARC_JOB_KIND_IPSEC &&
	    (strcmp(j->spec.verb, "up") == 0 ||
	    strcmp(j->spec.verb, "down") == 0) &&
	    undo_jail_scope(&j->w, "IPsec connection change", &e) != 0)
		return (e);
	if (j->spec.kind == ARC_JOB_KIND_IPSEC && strcmp(j->spec.verb,
	    "unconn") == 0) {
		if (undo_jail_scope(&j->w, "IPsec connection removal", &e) != 0)
			return (wfmt(&j->w, "saved connection removed. IKE "
			    "termination skipped (%s)", e));
		return (ipsec_finish_removal(&j->w, j->spec.conn));
	}
	if (j->spec.kind == ARC_JOB_KIND_SPEEDER)
		return (speeder_confirm(&j->w, &j->undo_speeder));
	if (j->spec.kind != ARC_JOB_KIND_BIRD || strcmp(j->spec.verb,
	    "configure") != 0)
		return (NULL);
	e = NULL;
	step = step_begin(&j->w, STEP_EXEC, "birdc", "configure "
	    "confirm");
	if (bird_configure_confirm(&j->w, &e) == 0) {
		step_end(&j->w, step, true, NULL);
		return (NULL);
	}
	step_end(&j->w, step, false, "%s", e);
	return (wfmt(&j->w, "confirmed, but BIRD did not keep it: %s", e));
}

/*
 * Take a safe change back, why ("not confirmed within 30 s", "out of
 * memory"); returns what to say of the job.
 */
static const char *
undo(struct qjob *j, const char *why)
{
	const char	*e;

	if (j->undo_none)
		return (wfmt(&j->w, "%s; it was so before, and is left so",
		    why));
	if (j->undo_note != NULL)
		return (wfmt(&j->w, "%s; %s", why, j->undo_note));
	if (undo_steps(j, &j->w, &e) != 0) {
		if (j->spec.kind == ARC_JOB_KIND_IPFW &&
		    strcmp(j->spec.verb, "apply") == 0)
			return (wfmt(&j->w, "%s. Firewall rollback incomplete. %s",
			    why, e));
		return (wfmt(&j->w, "%s, and it could not be undone: %s", why,
		    e != NULL ? e : "failed"));
	}
	return (wfmt(&j->w, "%s: undone", why));
}

/* Restore the live fields and the saved settings independently. */
static int
undo_if_set(struct qjob *j, struct work *w, const char **errp)
{
	const char	*ifname, *rcif, *e;
	unsigned int	 done, i;

	ifname = j->spec.interface;
	done = j->if_set_changes;
	*errp = NULL;
	if (done != 0 &&
	    undo_jail_scope(w, "interface settings change", errp) != 0)
		return (-1);
	for (i = IF_SET_MTU; i <= IF_SET_DESCR; i <<= 1) {
		struct if_change ch = { .fib = -1, .tunnelfib = -1 };

		if ((done & i) == 0)
			continue;
		switch (i) {
		case IF_SET_MTU:
			ch.mtu = j->undo_mtu;
			break;
		case IF_SET_FIB:
			ch.fib = j->undo_fib;
			break;
		case IF_SET_TUNFIB:
			ch.tunnelfib = j->undo_tunnelfib;
			break;
		case IF_SET_DESCR:
			ch.descr = j->undo_descr;
			break;
		}
		if (do_if_set(w, ifname, &ch, false, &e) != 0 && *errp == NULL)
			*errp = e;
	}
	rcif = rc_ifname(w, ifname);
	if ((done & IF_SET_RC) != 0 && rc_restore_value(w,
	    wfmt(w, "ifconfig_%s", rcif), j->undo_addr.rc, &e) != 0 && *errp ==
	    NULL)
		*errp = e;
	if ((done & IF_SET_RC6) != 0 && rc_restore_value(w,
	    wfmt(w, "ifconfig_%s_ipv6", rcif), j->undo_addr.rc6, &e) != 0 &&
	    *errp == NULL)
		*errp = e;
	if ((done & IF_SET_RC_DESCR) != 0 && rc_restore_value(w,
	    wfmt(w, "ifconfig_%s_descr", rcif), j->undo_descr_rc, &e) != 0 &&
	    *errp == NULL)
		*errp = e;
	if ((done & IF_SET_ADDR) != 0 && if_addr_restore(w, ifname,
	    &j->undo_addr, false, &e) != 0 && *errp == NULL)
		*errp = e;
	if ((done & IF_SET_ADDR_RECORD) != 0)
		if_addr_record_set(w, ifname, j->undo_addr_rec);
	return (*errp == NULL ? 0 : -1);
}

/* A failed live restore does not prevent restoring the saved aliases. */
static int
undo_if_alias(struct qjob *j, struct work *w, const char **errp)
{
	const struct if_alias_change	*change = &j->alias_change;
	const char			*e;
	int				 rc;

	*errp = NULL;
	if ((change->live || change->kept.attempted != 0) &&
	    undo_jail_scope(w, "interface address change", errp) != 0)
		return (-1);
	rc = 0;
	if (change->live)
		rc = if_alias_undo_live(w, j->spec.interface, change, errp);
	if (rc_alias_undo(w, &change->kept, &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}

/* Restore the live interface, file and boot variables independently. */
static int
undo_wg(struct qjob *j, struct work *w, const char **errp)
{
	const struct wg_change	*change = &j->wg_change;
	const char			*e;
	int				 rc;

	rc = 0;
	*errp = NULL;
	if ((change->flags != 0 || change->attempted != 0) &&
	    undo_jail_scope(w, "WireGuard change", errp) != 0)
		return (-1);
	if ((change->flags & WG_LIVE) != 0 && wg_undo_live(w, change,
	    j->spec.interface, j->undo_secret, errp) != 0)
		rc = -1;
	if ((change->flags & WG_CONF) != 0 && wg_undo_file(w, change,
	    j->undo_files[0].path, j->undo_files[0].text,
	    j->undo_files[0].len, &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	if (wg_boot_undo(w, change, &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}

/* Restore the kernel route and the exact boot variables independently. */
static int
undo_route(struct qjob *j, struct work *w, const char **errp)
{
	const struct arc_job_spec	*sp = &j->spec;
	const struct route_change	*change = &j->route_change;
	struct route_more		 more = {
		.metric = sp->has_metric ? sp->metric : 0,
	};
	const char			*e;
	uint32_t			 fib = sp->has_fib ? sp->fib : 0;
	int				 rc;

	*errp = NULL;
	if ((change->live || change->attempted != 0) &&
	    undo_jail_scope(w, "route change", errp) != 0)
		return (-1);
	rc = 0;
	if (change->live) {
		if (change->multipath != NULL)
			rc = route_undo_multipath(w, change->multipath, errp);
		else if (change->deleted_destination != NULL)
			rc = do_route(w, change->deleted_destination,
			    change->deleted_gateway, false, fib,
			    &change->deleted_more, false, errp);
		else
			rc = do_route(w, sp->destination, sp->gateway, true,
			    fib, &more, false, errp);
	}
	if (route_undo_boot(w, change, &e) != 0) {
		if (rc == 0)
			*errp = e;
		rc = -1;
	}
	return (rc);
}

/* Restore the saved rule file only if it still has what the job wrote. */
static int
undo_ipfw_kept(struct qjob *j, struct work *w, const char **errp)
{
	const struct ipfw_job_change	*change;
	struct stat			 sb;
	const char			*current;
	size_t				 len;

	change = &j->firewall_change;
	current = scope_slurp_stat(w, opts.ipfw_rules, &len, &sb);
	if (current == NULL) {
		*errp = wfmt(w, "could not verify the kept rules for rollback "
		    "(%s)", strerror(errno));
		return (-1);
	}
	if ((sb.st_mode & ALLPERMS) != 0600 || len != strlen(change->kept) ||
	    memcmp(current, change->kept, len) != 0) {
		*errp = "the kept rules changed after the job wrote them";
		return (-1);
	}
	/* If the kept file remains, it can still need its modules. */
	if (undo_files_back(j, w, errp) != 0)
		return (-1);
	return (undo_boot_settings(w, change->modules, change->nmodules,
	    "firewall module change", errp));
}

static int
undo_ipfw_boot(struct qjob *j, struct work *w, const char **errp)
{
	const struct ipfw_job_change	*change = &j->firewall_change;
	const char			*e;

	*errp = NULL;
	(void)rc_boot_restore(w, &change->boot_enable, "firewall switch", errp);
	if (rc_boot_restore(w, &change->boot_type, "firewall switch", &e) != 0 &&
	    *errp == NULL)
		*errp = e;
	return (*errp == NULL ? 0 : -1);
}

static int
undo_if_destroy_live(struct qjob *j, struct work *w, const char **errp)
{
	ucl_object_t	*current;
	const char	*name;

	if ((j->if_destroy_change.flags & (IF_DESTROY_LIVE |
	    IF_DESTROY_LIVE_FAILED)) == 0 || j->undo_if == NULL)
		return (0);
	name = j->spec.interface;
	if ((j->if_destroy_change.flags & IF_DESTROY_LIVE_FAILED) != 0) {
		if (if_snapshot(w, name, &current) != 0) {
			*errp = "the current interface inventory could not be read";
			return (-1);
		}
		if (current != NULL) {
			ucl_object_unref(current);
			return (0);
		}
	}
	return (if_recreate(w, name, j->undo_if, j->undo_fib, j->undo_tunnelfib,
	    errp));
}

static bool
l2_changed(const struct l2_change *change)
{

	return (change->bridge_live || change->member_raised ||
	    change->created != NULL || change->nsaved != 0);
}

/*
 * The steps that take j's change back, in w: the job's own, or a dry
 * run's that says them (jobs_undo_preview()).  -1 and *ep: failed.
 */
static int
undo_steps(struct qjob *j, struct work *w, const char **ep)
{
	const struct arc_job_spec	*sp;
	const char			*e;
	int				 rc;

	sp = &j->spec;
	e = NULL;
	switch (sp->kind) {
	case ARC_JOB_KIND_IF_DESTROY: {
		const char	*ce;

		if (j->if_destroy_change.flags != 0 &&
		    (rc = undo_jail_scope(w, "interface removal", &e)) != 0)
			break;
		rc = undo_if_destroy_live(j, w, &e);
		if ((j->if_destroy_change.flags & IF_DESTROY_CLONE_LIST) != 0 &&
		    rc_restore_raw_override(w, &j->undo_clones,
		    j->if_destroy_list_after, NULL, "interface removal",
		    &ce) != 0) {
			if (rc == 0)
				e = ce;
			rc = -1;
		}
		if (undo_destroy_rc_vars(w, &j->if_destroy_change, &ce) != 0) {
			if (rc == 0)
				e = ce;
			rc = -1;
		}
		break;
	}
	case ARC_JOB_KIND_BRIDGE:
	case ARC_JOB_KIND_GENEVE: {
		const struct l2_change	*change;
		const char		*ce, *edit;
		size_t			 i;

		change = &j->l2_change;
		edit = sp->kind == ARC_JOB_KIND_BRIDGE ? "bridge change" :
		    "Geneve creation";
		if (l2_changed(change) && (rc = undo_jail_scope(w, edit, &e)) != 0)
			break;
		rc = l2_undo_live(w, sp, change, &e);
		for (i = change->nsaved; i > 0; i--)
			if (rc_boot_restore(w, &change->saved[i - 1], edit, &ce)
			    != 0) {
				if (e == NULL)
					e = ce;
				rc = -1;
			}
		break;
	}
	case ARC_JOB_KIND_SYSFILE:
		rc = undo_sysfile(j, w, &e);
		break;
	case ARC_JOB_KIND_CRON:
		rc = cron_undo(w, sp, &j->undo_cron, &e);
		break;
	case ARC_JOB_KIND_IPSEC:
		if (ipsec_route(sp)) {
			rc = undo_jail_scope(w, "IPsec route", &e);
			if (rc == 0) {
				e = ipsec_route_finish(w, sp,
				    j->ipsec_change.route, false);
				rc = e == NULL ? 0 : -1;
			}
			break;
		}
		if (strcmp(sp->verb, "up") == 0 ||
		    strcmp(sp->verb, "down") == 0) {
			rc = undo_jail_scope(w, "IPsec connection change", &e);
			if (rc == 0)
				rc = ipsec_toggle(w, sp->conn,
				    sp->verb[0] == 'd', &e);
		} else {
			rc = undo_files_back(j, w, &e);
			/* The files are beneath the captured root. Check the
			 * live jail before talking to its daemon by ID. */
			if (rc == 0 && j->ipsec_change.reload_attempted) {
				rc = undo_jail_scope(w, "IPsec edit", &e);
				if (rc == 0)
					rc = ipsec_undo(w, sp->conn, !j->undo_kept &&
					    strcmp(sp->verb, "conn") == 0, &e);
				else
					e = wfmt(w, "IPsec files restored. Daemon "
					    "update skipped (%s)", e);
			}
		}
		break;
	case ARC_JOB_KIND_JAIL_ALLOW: {
		const struct jail_allow_change *change;
		const char *le;

		change = &j->jail_allow_change;
		rc = change->file ? undo_files_back(j, w, &e) : 0;
		if (change->live && jail_allow_undo(w, sp, change,
		    j->undo_vars, j->undo_nvars, &le) != 0) {
			if (rc == 0)
				e = le;
			rc = -1;
		}
		break;
	}
	case ARC_JOB_KIND_WIREGUARD:
		rc = undo_wg(j, w, &e);
		break;
	case ARC_JOB_KIND_BIRD:
		if (strcmp(sp->verb, "configure") == 0)
			rc = bird_configure_undo(w, &e);
		else
			rc = bird_proto_toggle(w, sp->names.v[0],
			    strcmp(sp->verb, "disable") == 0, NULL, &e);
		break;
	case ARC_JOB_KIND_IF_ADDRESS:
		rc = undo_if_alias(j, w, &e);
		break;
	case ARC_JOB_KIND_IF_STATE:
		if ((rc = undo_jail_scope(w, "interface state change", &e)) != 0)
			break;
		if (j->if_state_failed) {
			bool up;

			if (!if_is_up(w, sp->interface, &up)) {
				e = "the current interface state could not be read";
				rc = -1;
				break;
			}
			if (up != sp->up) {
				rc = 0;
				break;
			}
		}
		rc = do_if_state(w, sp->interface, !sp->up, &e);
		break;
	case ARC_JOB_KIND_CARP: {
		const char	*ce;

		if ((rc = undo_jail_scope(w, "CARP change", &e)) != 0)
			break;
		if (j->undo_carp_added)
			rc = do_if_address(w, sp->interface, sp->address, true,
			    false, &e);
		else if (j->undo_carp == NULL) {
			rc = -1;
			e = "the new VHID may remain after the address failed";
		}
		if (rc == 0 && j->undo_carp != NULL)
			rc = carp_back(w, sp, j->undo_carp, j->undo_secret,
			    j->undo_carp_addr, &e);
		if (carp_boot_undo(w, j->carp_boot, &ce) != 0) {
			e = e != NULL ? wfmt(w, "%s; and %s", e, ce) : ce;
			rc = -1;
		}
		break;
	}
	case ARC_JOB_KIND_KMOD:
		rc = kmod_undo(w, sp->names.v[0], &j->kmod_change, &e);
		break;
	case ARC_JOB_KIND_NTP:
	case ARC_JOB_KIND_RTADVD:
		rc = service_file_undo(w, &j->service_file_change, &e);
		break;
	case ARC_JOB_KIND_SSH:
		rc = ssh_undo(w, &j->ssh_change, &e);
		break;
	case ARC_JOB_KIND_IPFW:
		/* Both live commands and saved settings use this jail scope. */
		if ((rc = undo_jail_scope(w, "firewall change", &e)) != 0)
			break;
		/*
		 * The rules that were there are swapped back in; a rule
		 * added is deleted. A switch restores the prior settings.
		 */
		if (strcmp(sp->verb, "apply") == 0)
			e = ipfw_settle(w, false);
		else if (strcmp(sp->verb, "nat64lsn") == 0)
			e = nat64_settle(w, j->firewall_change.nat64, false);
		else if (strcmp(sp->verb, "add") == 0 ||
		    strcmp(sp->verb, "managed-add") == 0 ||
		    strcmp(sp->verb, "table") == 0) {
			const struct ipfw_job_change	*change;
			const char			*ce;

			change = &j->firewall_change;
			if (change->live && strcmp(sp->verb, "table") == 0)
				e = ipfw_table_undo(w, sp, change);
			else if (change->live)
				e = ipfw_add_undo(w, change,
				    strtol(sp->names.v[0], NULL, 10));
			if (change->kept != NULL &&
			    undo_ipfw_kept(j, w, &ce) != 0)
				e = e != NULL ? wfmt(w, "%s. %s", e, ce) : ce;
		} else {
			struct arc_job_spec	 back;
			const char		*ce;
			bool			 held;

			if (j->firewall_change.live) {
				back = *sp;
				back.safe = back.persist = false;
				back.verb = j->firewall_change.was_on ?
				    "enable" : "disable";
				(void)do_ipfw_job(w, &back, NULL, &held, &e);
			}
			if (undo_ipfw_boot(j, w, &ce) != 0)
				e = e != NULL ? wfmt(w, "%s; and %s", e, ce) :
				    ce;
		}
		rc = e == NULL ? 0 : -1;
		break;
	case ARC_JOB_KIND_IF_VNET: {
		const char	*ce, *pair;

		rc = if_vnet_undo(w, sp->jail, sp->remove, &j->vnet_change, &e);
		if (j->vnet_bridge.key != NULL &&
		    bridge_keep_undo(w, j, &ce) != 0) {
			e = rc == 0 ? ce : wfmt(w, "%s. %s", e, ce);
			rc = -1;
		}
		/* Destroy a new pair once both ends are on the host. */
		if (j->made != NULL) {
			pair = j->vnet_change.live ? NULL : j->made;
			if (if_create_undo(w, pair, &j->if_create_change, &ce) !=
			    0) {
				e = rc == 0 ? ce : wfmt(w, "%s. %s", e, ce);
				rc = -1;
			}
		}
		break;
	}
	case ARC_JOB_KIND_IF_SET:
		rc = undo_if_set(j, w, &e);
		break;
	case ARC_JOB_KIND_IF_CREATE:
		rc = if_create_undo(w, j->made, &j->if_create_change, &e);
		break;
	case ARC_JOB_KIND_ADDRESS:
		rc = jail_address_undo(w, j->jail_address, &e);
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
		rc = undo_service_action(j, w, &e);
		break;
	case ARC_JOB_KIND_SERVICE_CONFIG:
		rc = undo_service_config(j, w, &e);
		break;
	case ARC_JOB_KIND_ROUTE:
		rc = undo_route(j, w, &e);
		break;
	case ARC_JOB_KIND_SYSCTL:
		rc = sysctl_undo(w, sp->names.v[0], &j->sysctl_change, &e);
		break;
	case ARC_JOB_KIND_SPEEDER:
		rc = speeder_back(w, &j->undo_speeder, &e);
		break;
	default:
		/* A kind with no undo is refused as safe at its check: this
		 * is never reached, and says so rather than doing harm. */
		rc = -1;
		e = "this kind of job cannot be undone";
		break;
	}
	*ep = e;
	return (rc != 0 ? -1 : 0);
}

/*
 * What job j's kind does, in w: the job's own work, or a dry run's
 * (jobs_dry_run()), in which nothing is changed.  *heldp: the
 * firewall's old rules wait (do_ipfw_job()).  False and *errorp: it
 * failed.
 */
static bool
run_kind(struct qjob *j, struct work *w, bool *heldp, const char **errorp)
{
	struct jail_done		 ar;
	struct address_req		 dq;
	struct address_rsp		 dr;
	struct service_action_rsp	 sar;
	struct route_more		 rm;
	struct pkg_upgrade		 uq;
	struct pkg_upgraded		 ur;
	const struct arc_job_spec	*sp;
	const char			*error;
	bool				 ok;

	sp = &j->spec;
	error = NULL;
	switch (sp->kind) {
	case ARC_JOB_KIND_JAIL_ACTION:
		memset(&ar, 0, sizeof(ar));
		do_action(w, sp->jail, sp->action, &ar);
		ok = ar.ok;
		error = ar.error;
		break;
	case ARC_JOB_KIND_ADDRESS:
		memset(&dq, 0, sizeof(dq));
		memset(&dr, 0, sizeof(dr));
		dq.jail = sp->jail;
		dq.address = sp->address;
		dq.interface = sp->interface;
		dq.remove = sp->remove;
		dq.live = sp->live;
		dq.persist = sp->persist;
		do_address_tracked(w, &dq, &dr,
		    sp->safe ? &j->jail_address : NULL);
		ok = dr.ok;
		error = dr.error;
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
		/* Enabled or disabled: Arcana's rc.conf file, as a commit
		 * writes it; a jail's, the jail's rc.conf by sysrc -j
		 * (do_service_action()). */
		if ((sp->service_action == ARC_SERVICE_ACTION_ENABLE ||
		    sp->service_action == ARC_SERVICE_ACTION_DISABLE) &&
		    !jailed(sp)) {
			error = NULL;
			ok = service_job_rc(w, sp, sp->safe ? &j->undo_rca :
			    NULL, &error) == 0;
			break;
		}
		memset(&sar, 0, sizeof(sar));
		j->service_action_attempted = sp->safe && !w->dry;
		do_service_action_tracked(w, sp->service, sp->service_action, &sar,
		    !w->dry && j->service_boot_change.vars != NULL ?
		    &j->service_boot_change : NULL);
		ok = sar.ok;
		if (!ok && j->service_action_attempted)
			j->undo_none = false;
		error = sar.error;
		break;
	case ARC_JOB_KIND_IF_ADDRESS:
		error = NULL;
		ok = do_if_address_tracked(w, sp->interface, sp->address,
		    sp->remove, sp->persist, sp->safe ? &j->alias_change : NULL,
		    &error) == 0;
		if (ok && sp->safe && !w->dry && !j->alias_change.live &&
		    j->alias_change.kept.attempted == 0)
			j->undo_none = true;
		break;
	case ARC_JOB_KIND_IF_SET:
		error = NULL;
		{
			struct if_change	 ch;

			ch.mtu = sp->has_mtu ? sp->mtu : 0;
			ch.descr = sp->description;
			ch.fib = sp->has_fib ? (int)sp->fib : -1;
			ch.tunnelfib = sp->has_tunnelfib ? (int)sp->tunnelfib :
			    -1;
			ch.addressing = sp->addressing;
			ok = do_if_set_tracked(w, sp->interface, &ch, sp->persist,
			    &j->if_set_changes, &error) == 0;
		}
		break;
	case ARC_JOB_KIND_IF_CREATE:
		error = NULL;
		ok = do_if_create_tracked(w, sp, &j->made, &j->if_create_change,
		    &error) == 0;
		break;
	case ARC_JOB_KIND_IF_DESTROY:
		error = NULL;
		ok = do_if_destroy_tracked(w, sp->interface, sp->persist,
		    sp->safe ? &j->if_destroy_change : NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_NETGRAPH:
		error = NULL;
		ok = do_ng(w, sp->verb, sp->names.v, sp->names.n,
		    &error) == 0;
		break;
	case ARC_JOB_KIND_WIREGUARD:
		error = NULL;
		ok = do_wg(w, sp, &j->wg_change, &error) == 0;
		break;
	case ARC_JOB_KIND_JAIL_CONF:
		error = NULL;
		ok = do_jail_conf(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_JAIL_ALLOW:
		error = NULL;
		ok = do_jail_allow(w, sp, sp->safe && !w->dry ?
		    &j->jail_allow_change : NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_NEIGHBOUR:
		error = NULL;
		ok = do_neigh(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_CARP: {
		bool	changed;

		error = NULL;
		ok = do_carp(w, sp, j->carp_boot, &changed, &j->undo_carp_added,
		    &error) == 0;
		if (!ok && sp->safe && changed && !w->dry)
			error = undo(j, error);
		break;
	}
	case ARC_JOB_KIND_SSH:
		/* As a certificate: any jail's. */
		error = NULL;
		ok = scope_enter_jail(w, sp->jail, &error, false) == 0 &&
		    do_ssh_job(w, sp, &j->ssh_change, &error) == 0;
		break;
	case ARC_JOB_KIND_POUDRIERE:
		/* The host's, or a jail's own, which makes its build jails
		 * as its children. */
		error = NULL;
		ok = scope_enter_jail(w, sp->jail, &error, false) == 0 &&
		    do_poudriere_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_BHYVE:
		error = NULL;
		ok = do_bhyve_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_CLAMAV:
		error = NULL;
		ok = do_clamav_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_SURICATA:
		error = NULL;
		ok = do_suricata_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_NFS:
	case ARC_JOB_KIND_ISCSI:
	case ARC_JOB_KIND_HAST:
		error = NULL;
		ok = do_netstore_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_SYSFILE:
		error = NULL;
		ok = do_sysfile_job(w, sp, &j->sysfile_change, &error) == 0;
		break;
	case ARC_JOB_KIND_CRON:
		/* In the jail it names, entered (jailed()). */
		error = NULL;
		ok = do_cron_job(w, sp, sp->safe && !w->dry ? &j->undo_cron :
		    NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_GEOM:
		error = NULL;
		ok = do_geom_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_SMTPD:
		/* A jail's, with or without a network of its own. */
		error = NULL;
		ok = scope_enter_jail(w, sp->jail, &error, false) == 0 &&
		    do_smtpd_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_SPEEDER:
		error = NULL;
		ok = (sp->safe || scope_enter_jail(w, sp->jail, &error, false) ==
		    0) && do_speeder_job(w, sp, sp->safe ? &j->undo_speeder :
		    NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_SSLPROXY:
		/* The host's, or a jail's own, with or without a network of
		 * its own. */
		error = NULL;
		ok = scope_enter_jail(w, sp->jail, &error, false) == 0 &&
		    do_sslproxy_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_CRASH:
		/* A jail's core taken away by the host, beneath the jail's
		 * root. */
		error = NULL;
		ok = do_crash_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_MONITOR:
		/* A jail's is probed from its network by the prober; the
		 * job itself stays on the host. */
		error = NULL;
		ok = do_monitor_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_CERT:
		/* Any jail's: its files, not its network. */
		error = NULL;
		ok = scope_enter_jail(w, sp->jail, &error, false) == 0 &&
		    do_cert(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_BIRD:
		/* Safe, configure runs on BIRD's own timer, a little longer
		 * than the job's wait: the job confirms it, or BIRD takes it
		 * back by itself should the daemon be stopped. */
		error = NULL;
		if (sp->safe && strcmp(sp->verb, "configure") == 0)
			ok = bird_configure_safe(w, safe_wait(sp) + 5,
			    &error) == 0;
		else if (sp->safe && (strcmp(sp->verb, "enable") == 0 ||
		    strcmp(sp->verb, "disable") == 0))
			ok = bird_proto_toggle(w, sp->names.v[0],
			    strcmp(sp->verb, "enable") == 0, &j->undo_none,
			    &error) == 0;
		else
			ok = do_bird_verb(w, sp->verb, sp->names.v,
			    sp->names.n, &error) == 0;
		break;
	case ARC_JOB_KIND_KMOD:
		ok = do_kmod_tracked(w, sp->verb, sp->names.v[0], sp->persist,
		    sp->safe ? &j->kmod_change : NULL, &error) == 0;
		j->undo_none = j->kmod_change.written == NULL &&
		    j->kmod_change.undo_verb == NULL;
		break;
	case ARC_JOB_KIND_NTP:
		error = NULL;
		ok = do_ntp(w, sp->names.v, sp->names.n, sp->remove,
		    sp->persist, sp->safe && !w->dry ? &j->service_file_change :
		    NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_RTADVD:
		/* A vnet jail's, on its own interfaces. */
		error = NULL;
		ok = rtadvd_enter(w, sp->jail, &error) == 0 &&
		    do_rtadvd(w, sp->interface, sp->names.v, sp->names.n,
		    sp->remove, sp->persist, sp->safe && !w->dry ?
		    &j->service_file_change : NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_SYSCTL:
		error = NULL;
		ok = do_sysctl_set(w, sp->names.v[0], sp->names.v[1],
		    sp->persist, sp->safe && !w->dry ? &j->sysctl_change :
		    NULL, &error) == 0;
		if (ok && sp->safe && !w->dry)
			j->undo_none = sysctl_unchanged(&j->sysctl_change);
		break;
	case ARC_JOB_KIND_IPFW:
		error = NULL;
		ok = do_ipfw_job(w, sp, sp->safe && !w->dry ?
		    &j->firewall_change : NULL, heldp, &error) == 0;
		break;
	case ARC_JOB_KIND_PROCESS:
		error = NULL;
		ok = do_proc_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_PKG_CLEAN:
		error = NULL;
		ok = do_pkg_clean(w, sp->jail, sp->force, &error) == 0;
		break;
	case ARC_JOB_KIND_PKG_AUDIT_FETCH:
		error = NULL;
		ok = do_pkg_audit_fetch(w, sp->jail, &error) == 0;
		break;
	case ARC_JOB_KIND_FREEBSD_BUILD:
		error = source_build_run(w, sp);
		ok = error == NULL;
		break;
	case ARC_JOB_KIND_NETPERF:
		error = netperf_run(w, sp);
		ok = error == NULL;
		break;
	case ARC_JOB_KIND_RUN_TEST_PROFILE: {
		struct live *live = NULL;
		size_t nbytes = 0;
		int code = -1, step, rc;
		bool timeout = false, truncated = false;
		char why[256] = "", *out, *av[] = { NULL };

		step = step_begin(w, STEP_EXEC, "run-test-profile", "%s on %s",
		    sp->profile, testprofile_on_host(sp->jail) ? "the host" : sp->jail);
		if (w->dry) {
			step_notrun(w, step, av);
			step_end(w, step, true, "not run: a dry run");
			ok = true;
			break;
		}
		if (w->told && step >= 0 && (live = live_new()) != NULL) {
			pthread_mutex_lock(&w->lock);
			w->steps[step].live = live;
			pthread_mutex_unlock(&w->lock);
		}
		out = wmalloc(w, TESTPROFILE_OUTPUT_MAX);
		rc = testprofile_run(sp->jail, sp->profile, sp->verb,
		    sp->selection, sp->names.v, sp->names.n, live, out,
		    TESTPROFILE_OUTPUT_MAX, &nbytes, &code, &timeout,
		    &truncated, why, sizeof(why));
		live_end(live);
		ok = rc == 0 && !timeout && code == 0;
		if (rc != 0)
			error = wstrdup(w, why[0] != '\0' ? why : strerror(rc));
		else if (timeout)
			error = "test profile timed out";
		else if (code != 0)
			error = wfmt(w, "test profile exited with status %d", code);
		step_exec(w, step, av, code, out, nbytes, NULL, 0);
		step_end(w, step, ok, "%s%s", rc != 0 ? "runner-error" :
		    timeout ? "timed-out" : "exited",
		    truncated ? "; output-truncated" : "");
		break;
	}
	case ARC_JOB_KIND_PKG_BOOTSTRAP:
		error = NULL;
		ok = do_pkg_bootstrap(w, sp->jail, sp->has_pkg_ip ? sp->pkg_ip :
		    0, &error) == 0;
		break;
	case ARC_JOB_KIND_INSTANCE_RESTART:
		/* In the instance's own jail, which its table knows. */
		error = NULL;
		ok = (strcmp(sp->verb, "suricata") == 0 ?
		    suricata_restart(w, sp->service, &error) :
		    squid_restart(w, sp->service, &error)) == 0;
		break;
	case ARC_JOB_KIND_JAIL_BASE:
		error = NULL;
		ok = do_jail_base(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_REBOOT:
		error = NULL;
		ok = do_reboot(w, &error) == 0;
		break;
	case ARC_JOB_KIND_PKG_INSTALL:
		error = NULL;
		ok = do_pkg_install(w, sp, &error) == 0;
		/* A plugin may be there now: asked again, not remembered. */
		plugins_forget();
		break;
	case ARC_JOB_KIND_IPSEC:
		error = NULL;
		if (ipsec_route(sp)) {
			error = ipsec_route_run(w, sp, &j->ipsec_change.route);
			ok = error == NULL;
		} else
			ok = do_ipsec_job(w, sp, sp->safe ? &j->ipsec_change :
			    NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_BRIDGE:
	case ARC_JOB_KIND_GENEVE:
		error = NULL;
		ok = do_l2_job(w, sp, sp->safe ? &j->l2_change : NULL,
		    &error) == 0;
		if (ok && j->l2_change.geneve_retiring != NULL)
			j->undo_none = true;
		break;
	case ARC_JOB_KIND_BOOT_ENVIRONMENT:
		ok = do_bootenv_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_ZFS:
	case ARC_JOB_KIND_ZPOOL:
	case ARC_JOB_KIND_MOUNT:
	case ARC_JOB_KIND_GPART:
	case ARC_JOB_KIND_CAM:
		error = NULL;
		ok = do_storage_job(w, sp, &error) == 0;
		break;
	case ARC_JOB_KIND_IF_VNET:
		error = NULL;
		if (!sp->remove && strcmp(sp->interface, "epair") == 0) {
			ok = give_pair(j, &error);
			break;
		}
		ok = do_if_vnet(w, sp->interface, sp->jail, sp->remove,
		    sp->persist, sp->safe ? &j->vnet_change : NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_IF_STATE:
		error = NULL;
		ok = do_if_state_tracked(w, sp->interface, sp->up,
		    sp->safe && !j->undo_none ? &j->if_state_failed : NULL,
		    &error) == 0;
		if (ok)
			j->if_state_failed = false;
		break;
	case ARC_JOB_KIND_ROUTE:
		error = NULL;
		rm.metric = sp->has_metric ? sp->metric : 0;
		rm.weight = sp->has_weight ? sp->weight : 0;
		rm.source = sp->source;
		rm.name = sp->names.n > 0 ? sp->names.v[0] : NULL;
		rm.rc_only = sp->verb != NULL && strcmp(sp->verb, "keep") == 0;
		ok = do_route_tracked(w, sp->destination, sp->gateway, sp->remove,
		    sp->has_fib ? sp->fib : 0, &rm, sp->persist,
		    sp->safe ? &j->route_change : NULL, &error) == 0;
		break;
	case ARC_JOB_KIND_SERVICE_CONFIG:
		error = NULL;
		if (jailed(sp)) {
			/* The jail's rc.conf, by sysrc -j. */
			struct service_config_req	 cq;
			struct service_config_rsp	 cr;

			memset(&cq, 0, sizeof(cq));
			memset(&cr, 0, sizeof(cr));
			cq.service = sp->service;
			cq.variables.v = sp->variables.v;
			cq.variables.n = sp->variables.n;
			(void)do_service_config(w, &cq, &cr,
			    sp->safe && !w->dry ? &j->service_boot_change :
			    NULL);
			ok = cr.ok;
			error = cr.error;
			break;
		}
		ok = service_job_rc(w, sp, sp->safe ? &j->undo_rca : NULL,
		    &error) == 0;
		break;
	default:
		memset(&uq, 0, sizeof(uq));
		memset(&ur, 0, sizeof(ur));
		uq.jail = sp->jail;
		uq.names.v = sp->names.v;
		uq.names.n = sp->names.n;
		/* Forced: to packages built for a newer FreeBSD too. */
		uq.ignore_osversion = sp->force;
		uq.pkg_ip = sp->has_pkg_ip ? sp->pkg_ip : 0;
		uq.pkg_repo = sp->pkg_repo;
		uq.no_repo_check = sp->no_repo_check;
		do_pkg_upgrade(w, &uq, &ur);
		ok = ur.ok;
		error = ur.error;
		break;
	}
	*errorp = error;
	return (ok);
}

bool
poudriere_image_job(const struct arc_job_spec *sp)
{

	return (sp->kind == ARC_JOB_KIND_POUDRIERE && sp->verb != NULL &&
	    strcmp(sp->verb, "image") == 0);
}

static bool
developer_lane(const struct arc_job_spec *sp)
{

	return (sp->kind == ARC_JOB_KIND_NETPERF ||
	    sp->kind == ARC_JOB_KIND_FREEBSD_BUILD);
}

/*
 * Do what the job says; its outcome goes into the job.  In a lane, the
 * runner holds change_lock for the package lanes. Developer builds and
 * benchmarks run without that lock because they only write their own
 * workspace or send benchmark traffic.
 */
static void
run(struct qjob *j, bool no_change_lock)
{
	const struct arc_job_spec	*sp;
	const char			*error;
	bool				 ok, go, inside, held;
	int				 root;

	held = false;
	sp = &j->spec;
	work_oom_clear();
	/* What it runs watched (pkg) is marked as this job's. */
	exec_set_job(j->id, sp->kind, j->title);
	root = step_begin(&j->w, STEP_DAEMON, "arcana-agent", "job %ju: %s",
	    (uintmax_t)j->id, j->title);
	if (no_change_lock)
		go = !changes_stopping();
	else {
		pthread_mutex_lock(&change_lock);
		go = change_note("job %ju: %s, from %s", (uintmax_t)j->id,
		    j->title, j->peer);
	}
	pthread_mutex_lock(&jobs_lock);
	j->begun = go;
	pthread_mutex_unlock(&jobs_lock);
	/* What changes a network works in the jail named, if one is. */
	error = NULL;
	inside = scoped(sp) || jailed(sp);
	if (go && inside && job_scope(&j->w, sp, &error) != 0) {
		ok = false;
		go = false;
	} else if (go && sp->safe && (error = undo_prepare(j)) != NULL) {
		ok = false;
		go = false;
	}
	if (!go) {
		ok = false;
		if (error == NULL)
			error = "not run: arcana-agent was stopping";
	} else {
		work_fault(&j->w, "job");
		ok = run_kind(j, &j->w, &held, &error);
	}
	/* A failed create never waits for confirmation. Reap its watcher
	 * before the ordinary rollback path can touch the object. */
	if (j->firewall_change.guard != NULL &&
	    (!ok || j->w.oom || work_oom_seen()))
		(void)nat64_guard_stop(j->firewall_change.guard);
	/*
	 * Out of memory at work (work.c): the job fails, whatever its kind
	 * made of what it had, and a safe change is taken back, its undo
	 * free to run programs again.
	 */
	if (j->w.oom || work_oom_seen()) {
		ok = false;
		j->w.oom = false;
		work_oom_clear();
		if (!go)
			error = "not run: out of memory";
		else if (sp->safe) {
			/*
			 * A firewall apply can only be swapped back once it
			 * has installed the new rules.
			 */
			if (sp->kind == ARC_JOB_KIND_IPFW &&
			    strcmp(sp->verb, "apply") == 0 && !held)
				error = "out of memory. Firewall rules in set 0 "
				    "were left in place";
			else
				error = undo(j, "out of memory");
			held = false;
		} else
			error = "out of memory";
		go = false;
	} else if (!ok && go && sp->safe && (j->if_set_changes != 0 ||
	    j->if_state_failed || j->ipsec_change.route != NULL ||
	    j->sysctl_change.live || j->wg_change.flags != 0 ||
	    j->wg_change.attempted != 0 ||
	    j->if_destroy_change.flags != 0 ||
	    j->route_change.live || j->route_change.attempted != 0 ||
	    j->alias_change.live || j->alias_change.kept.attempted != 0 ||
	    jail_address_changed(j->jail_address) || l2_changed(&j->l2_change) ||
	    j->sysfile_change.attempted != 0 ||
	    j->service_file_change.after != NULL ||
	    j->service_boot_change.attempted ||
	    j->service_action_attempted ||
	    j->firewall_change.live ||
	    j->firewall_change.kept != NULL ||
	    j->firewall_change.boot_enable.assigned != NULL ||
	    j->firewall_change.boot_type.assigned != NULL ||
	    j->vnet_change.live || j->vnet_change.write_attempted ||
	    (sp->kind == ARC_JOB_KIND_IF_VNET && j->made != NULL) ||
	    j->kmod_change.written != NULL || j->kmod_change.undo_verb != NULL ||
	    j->undo_speeder.attempted ||
	    j->undo_cron.attempted ||
	    j->ssh_change.config.written || j->ssh_change.companion.written ||
	    j->jail_allow_change.file || j->jail_allow_change.live))
		error = undo(j, error != NULL ? error : "failed");
	/* A safe change stays only when the client is heard from again;
	 * and what runs on a timer of its own (BIRD) is then told so. */
	if (ok && go && sp->safe) {
		if ((error = await_confirm(j)) != NULL) {
			ok = false;
			error = undo(j, error);
			held = false;
		} else if ((error = confirm_apply(j)) != NULL)
			ok = false;
	}
	undo_forget(j);
	/* The firewall's old rules waited for that: now they go. */
	if (ok && held)
		ok = undo_jail_scope(&j->w, "firewall change", &error) == 0 &&
		    (error = ipfw_settle(&j->w, true)) == NULL;
	if (!no_change_lock) {
		(void)change_note(NULL);
		pthread_mutex_unlock(&change_lock);
	}
	/* Cancelled at work: said so, whatever the program said. */
	if (!ok && j->w.cancel)
		error = pkg_lane(sp) ? "cancelled while at work: pkg was stopped" :
		    "cancelled while at work";
	step_end(&j->w, root, ok, NULL);
	exec_set_job(0, 0, NULL);

	/* Said while the job is still ours: once done, it may be forgotten. */
	logmsg(ok ? LOG_INFO : LOG_NOTICE, "%s: job %ju: %s: %s", j->peer,
	    (uintmax_t)j->id, j->title, ok ? "ok" : error != NULL ? error :
	    "failed");
	{
		ucl_object_t	*e;
		char		*js;

		/* An event too, for whoever is told of them (mail). */
		e = ucl_object_typed_new(UCL_OBJECT);
		ucl_object_insert_key(e, ucl_object_fromint((int64_t)j->id),
		    "id", 0, false);
		ucl_object_insert_key(e, ucl_object_fromstring(j->title),
		    "title", 0, false);
		ucl_object_insert_key(e, ucl_object_frombool(ok), "ok", 0,
		    false);
		if (!ok)
			ucl_object_insert_key(e, ucl_object_fromstring(error !=
			    NULL ? error : "failed"), "error", 0, false);
		if (j->user != NULL)
			ucl_object_insert_key(e, ucl_object_fromstring(j->user),
			    "user", 0, false);
		if ((js = (char *)ucl_object_emit(e, UCL_EMIT_JSON_COMPACT)) !=
		    NULL)
			event_add("job", "%s", js);
		free(js);
		ucl_object_unref(e);
	}
	pthread_mutex_lock(&jobs_lock);
	j->ok = ok;
	j->error = error;
	j->finished = time(NULL);
	j->state = ARC_JOB_STATE_DONE;
	trim();
	yang_changed(YANG_JOBS);
	pthread_mutex_unlock(&jobs_lock);
}

/*
 * May the job run beside others in a lane: pkg in a jail named (each
 * jail its own packages, database and lock), not a safe change, which
 * waits for its confirmation alone.
 */
static bool
pkg_lane(const struct arc_job_spec *sp)
{

	return ((sp->kind == ARC_JOB_KIND_PKG_UPGRADE ||
	    sp->kind == ARC_JOB_KIND_PKG_INSTALL ||
	    sp->kind == ARC_JOB_KIND_PKG_CLEAN ||
	    sp->kind == ARC_JOB_KIND_PKG_AUDIT_FETCH ||
	    sp->kind == ARC_JOB_KIND_PKG_BOOTSTRAP ||
	    sp->kind == ARC_JOB_KIND_JAIL_BASE) && !sp->safe &&
	    sp->jail != NULL && sp->jail[0] != '\0' &&
	    strcmp(sp->jail, "*") != 0);
}

/* The first job in the queue still to run, or NULL; jobs_lock held. */
static struct qjob *
next_queued(bool developer)
{
	struct qjob	*j;

	TAILQ_FOREACH(j, &jobs, link)
		if (j->state == ARC_JOB_STATE_QUEUED &&
		    developer_lane(&j->spec) == developer)
			return (j);
	return (NULL);
}

/*
 * The next job for a lane: the first queued one of pkg in a jail not at
 * work already, before the first queued job of another kind; NULL if
 * none.  A jail's own are taken in order: one behind a busy jail's is
 * busy too.  *morep: a job of pkg in a jail is queued there still.
 * jobs_lock held.
 */
static struct qjob *
next_lane(bool *morep)
{
	struct qjob	*j;

	*morep = false;
	TAILQ_FOREACH(j, &jobs, link) {
		if (j->state != ARC_JOB_STATE_QUEUED || developer_lane(&j->spec))
			continue;
		if (!pkg_lane(&j->spec))
			break;
		*morep = true;
		if (!lane_jail_busy(j->spec.jail))
			return (j);
	}
	return (NULL);
}

/* Is a job of pkg in that jail at work in a lane?  jobs_lock held. */
static bool
lane_jail_busy(const char *jail)
{
	struct qjob	*j;

	TAILQ_FOREACH(j, &jobs, link)
		if (j->state == ARC_JOB_STATE_RUNNING && pkg_lane(&j->spec) &&
		    strcmp(j->spec.jail, jail) == 0)
			return (true);
	return (false);
}

static void *
lane(void *arg)
{
	struct qjob	*j = arg;

	run(j, true);
	pthread_mutex_lock(&jobs_lock);
	lanes_busy--;
	pthread_cond_broadcast(&jobs_cv);
	pthread_mutex_unlock(&jobs_lock);
	return (NULL);
}

/*
 * The jobs of pkg in jails at the head of the queue, up to PKG_LANES at
 * once under one hold of change_lock: a jail's download that stalls
 * holds up no other jail.  Taken in the queue's order, a jail's own one
 * after another; the first job of another kind waits for every lane.
 */
static void
lanes(void)
{
	pthread_attr_t	 attr;
	pthread_t	 tid;
	struct qjob	*j;
	bool		 more;
	int		 error;

	pthread_mutex_lock(&change_lock);
	(void)change_note("pkg in jails, %d at once", jobs_lanes());
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	pthread_mutex_lock(&jobs_lock);
	for (;;) {
		j = lanes_busy < lanes_max ? next_lane(&more) : NULL;
		if (lanes_busy >= lanes_max)
			more = true;
		if (j != NULL) {
			j->state = ARC_JOB_STATE_RUNNING;
			j->started = time(NULL);
			lanes_busy++;
			yang_changed(YANG_JOBS);
			/* No thread for it: this job alone fails. */
			if ((error = pthread_create(&tid, &attr, lane, j)) !=
			    0) {
				logmsg(LOG_ERR, "job %ju: %s: no thread for its "
				    "lane: %s", (uintmax_t)j->id, j->title,
				    strerror(error));
				lanes_busy--;
				j->ok = false;
				j->error = "not run: no thread for its lane";
				j->finished = time(NULL);
				j->state = ARC_JOB_STATE_DONE;
				trim();
				yang_changed(YANG_JOBS);
			}
			continue;
		}
		if (lanes_busy == 0 && !more)
			break;
		pthread_cond_wait(&jobs_cv, &jobs_lock);
	}
	pthread_mutex_unlock(&jobs_lock);
	pthread_attr_destroy(&attr);
	(void)change_note(NULL);
	pthread_mutex_unlock(&change_lock);
}

/* How many lanes there are: 1 to 32. */
int
jobs_lanes(void)
{
	int	n;

	pthread_mutex_lock(&jobs_lock);
	n = lanes_max;
	pthread_mutex_unlock(&jobs_lock);
	return (n);
}

/*
 * The lanes set, and kept in jobs.conf for the next start; a lane at
 * work beyond a smaller number finishes, and no new one starts until
 * fewer are busy.  NULL, or why not.
 */
const char *
jobs_set_lanes(int n)
{
	FILE	*fp;
	char	 tmp[PATH_MAX];

	if (n < 1 || n > 32)
		return ("lanes is 1 to 32");
	snprintf(tmp, sizeof(tmp), "%s.new", opts.jobs_conf);
	if ((fp = fopen(tmp, "we")) == NULL)
		return ("jobs.conf could not be written");
	fprintf(fp, "# Written by arcana-agent: arcana-jobs' lanes.\n"
	    "lanes=%d\n", n);
	if (fclose(fp) != 0 || rename(tmp, opts.jobs_conf) == -1) {
		(void)unlink(tmp);
		return ("jobs.conf could not be written");
	}
	pthread_mutex_lock(&jobs_lock);
	lanes_max = n;
	pthread_cond_broadcast(&jobs_cv);
	pthread_mutex_unlock(&jobs_lock);
	logmsg(LOG_INFO, "jobs: pkg in jails, %d at once", n);
	return (NULL);
}

/* jobs.conf read at start: lanes=N; absent or odd, the default. */
void
jobs_conf_load(void)
{
	FILE	*fp;
	char	 line[128];
	long	 n;

	lanes_max = opts.pkg_lanes;
	if ((fp = fopen(opts.jobs_conf, "re")) == NULL)
		return;
	while (fgets(line, sizeof(line), fp) != NULL) {
		if (strncmp(line, "lanes=", 6) != 0)
			continue;
		n = strtol(line + 6, NULL, 10);
		if (n >= 1 && n <= 32)
			lanes_max = (int)n;
	}
	fclose(fp);
}

static void *
runner(void *arg)
{
	struct qjob	*j;
	bool		 developer = arg != NULL;

	for (;;) {
		pthread_mutex_lock(&jobs_lock);
		while ((j = next_queued(developer)) == NULL)
			pthread_cond_wait(&jobs_cv, &jobs_lock);
		if (pkg_lane(&j->spec)) {
			pthread_mutex_unlock(&jobs_lock);
			lanes();
			continue;
		}
		j->state = ARC_JOB_STATE_RUNNING;
		j->started = time(NULL);
		yang_changed(YANG_JOBS);
		pthread_mutex_unlock(&jobs_lock);
		run(j, developer);
	}
	return (NULL);
}

/*
 * A job of the agent before this one, whose program was left running
 * when it went and has been stopped now (exec_orphans()): one more
 * finished job, failed, for the panel to say what became of it.  Its
 * number is this agent's; the other's is in its title and error.
 */
static void
orphan_found(uint64_t oldid, uint8_t kind, const char *title, pid_t pid,
    time_t started, const char *how, void *arg __unused)
{
	struct qjob	*j;
	char		*t;
	int		 root;
	bool		 bad;

	bad = false;
	if ((j = calloc(1, sizeof(*j))) == NULL)
		bad = true;
	else {
		work_init(&j->w);
		j->w.told = true;
		if ((t = strdup(title != NULL && title[0] != '\0' ? title :
		    "a job's pkg")) == NULL)
			bad = true;
		j->title = t;
		j->peer = xdup("arcana-agent", &bad);
	}
	/* Stopped all the same; only its record is not kept. */
	if (bad) {
		logmsg(LOG_NOTICE, "job %ju of the agent before: pid %d, "
		    "stopped by %s; out of memory, not recorded",
		    (uintmax_t)oldid, (int)pid, how);
		if (j != NULL)
			job_free(j);
		return;
	}
	j->spec.has_kind = true;
	j->spec.kind = kind;
	j->ok = false;
	root = step_begin(&j->w, STEP_DAEMON, "arcana-agent", "job %ju of "
	    "the agent before: %s", (uintmax_t)oldid, j->title);
	step_end(&j->w, root, false, "pid %d, left running when that agent "
	    "went, stopped by %s", (int)pid, how);
	j->error = wfmt(&j->w, "stopped: the agent restarted under it (job "
	    "%ju of the agent before; pid %d, %s)", (uintmax_t)oldid,
	    (int)pid, how);
	logmsg(LOG_NOTICE, "job of the agent before: %s: %s", j->title,
	    j->error);
	pthread_mutex_lock(&jobs_lock);
	j->id = nextid++;
	j->created = j->started = started > 0 ? started : time(NULL);
	j->finished = time(NULL);
	j->state = ARC_JOB_STATE_DONE;
	TAILQ_INSERT_TAIL(&jobs, j, link);
	trim();
	yang_changed(YANG_JOBS);
	pthread_mutex_unlock(&jobs_lock);
}

static void *
orphans(void *arg __unused)
{

	(void)exec_orphans(orphan_found, NULL);
	return (NULL);
}

/*
 * What a job of the agent before this one left running looked for,
 * stopped and recorded, by a thread of its own: the grace each is given
 * holds up nothing.  After jobs_init().
 */
void
jobs_orphans_start(void)
{
	pthread_attr_t	attr;
	pthread_t	tid;
	int		error;

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if ((error = pthread_create(&tid, &attr, orphans, NULL)) != 0)
		errc(1, error, "pthread_create");
	pthread_attr_destroy(&attr);
}

/* Start the thread that runs the queue; after daemon(3). */
void
jobs_init(void)
{
	pthread_attr_t	attr;
	pthread_t	tid;
	int		error;

	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if ((error = pthread_create(&tid, &attr, runner, NULL)) != 0)
		errc(1, error, "pthread_create");
	if ((error = pthread_create(&tid, &attr, runner, &jobs_lock)) != 0)
		errc(1, error, "pthread_create (Developer jobs)");
	pthread_attr_destroy(&attr);
}

/* j as a reply structure in w's pool; jobs_lock held. */
static void
fill(struct work *w, struct arc_job *o, struct qjob *j)
{

	memset(o, 0, sizeof(*o));
	o->has_id = true;
	o->id = j->id;
	o->has_kind = true;
	o->kind = j->spec.kind;
	o->title = wtext(w, wstrdup(w, j->title));
	o->has_state = true;
	o->state = j->state;
	o->has_created = true;
	o->created = j->created;
	o->peer = wtext(w, wstrdup(w, j->peer));
	if (j->user != NULL)
		o->user = wtext(w, wstrdup(w, j->user));
	/* The jail it acted on: its spec's. */
	if (j->spec.jail != NULL && j->spec.jail[0] != '\0')
		o->jail = wtext(w, wstrdup(w, j->spec.jail));
	if (j->state != ARC_JOB_STATE_QUEUED &&
	    j->state != ARC_JOB_STATE_CANCELLED) {
		o->has_started = true;
		o->started = j->started;
	}
	if (j->state == ARC_JOB_STATE_UNCONFIRMED) {
		o->has_confirm_by = true;
		o->confirm_by = j->confirm_by;
	}
	/* Running: how far its trace is, steps ended of steps so far. */
	if (j->state == ARC_JOB_STATE_RUNNING) {
		trace_progress(&j->w, &o->steps_done, &o->steps_total);
		o->has_steps_done = o->has_steps_total = true;
	}
	if (j->state == ARC_JOB_STATE_DONE) {
		o->has_ok = true;
		o->ok = j->ok;
		o->error = wtext(w, wstrdup(w, j->error));
		o->has_finished = true;
		o->finished = j->finished;
	}
}

/*
 * Queue n jobs in order, for user (NACM's; NULL: the recovery session)
 * by peer.  The specs have been checked by the caller.  The queued jobs
 * come back in w's pool.
 */
int
jobs_submit(const struct arc_job_spec *specs, size_t n, const char *peer,
    const char *user, struct work *w, const struct arc_job **vp, size_t *np)
{
	struct arc_job	*v;
	struct qjob	*j, **made;
	size_t		 i;
	bool		 bad;

	v = wcalloc(w, n + 1, sizeof(*v));
	made = wcalloc(w, n + 1, sizeof(*made));
	/* Each made whole before any is queued: out of memory, none is. */
	bad = false;
	for (i = 0; i < n && !bad; i++) {
		if ((j = calloc(1, sizeof(*j))) == NULL) {
			bad = true;
			break;
		}
		work_init(&j->w);
		j->w.told = true;
		made[i] = j;
		j->state = ARC_JOB_STATE_QUEUED;
		j->created = time(NULL);
		if (!spec_copy(&j->spec, &specs[i]) ||
		    (j->title = title_of(&j->spec)) == NULL ||
		    (j->peer = xdup(peer, &bad)) == NULL)
			bad = true;
		else if (user != NULL)
			j->user = xdup(user, &bad);
	}
	/* Out of memory before (the request fails): none queued either. */
	if (bad || work_oom_seen()) {
		for (i = 0; i < n && made[i] != NULL; i++)
			job_free(made[i]);
		return (-1);
	}
	pthread_mutex_lock(&jobs_lock);
	for (i = 0; i < n; i++) {
		j = made[i];
		j->id = nextid++;
		TAILQ_INSERT_TAIL(&jobs, j, link);
		fill(w, &v[i], j);
		logmsg(LOG_INFO, "%s%s%s%s: job %ju queued: %s", peer,
		    user != NULL ? " (" : "", user != NULL ? user : "",
		    user != NULL ? ")" : "", (uintmax_t)j->id, j->title);
	}
	yang_changed(YANG_JOBS);
	pthread_cond_broadcast(&jobs_cv);
	pthread_mutex_unlock(&jobs_lock);
	*vp = v;
	*np = n;
	return (0);
}

/* The jobs that have not finished: each holds its trace in memory. */
size_t
jobs_waiting(void)
{
	struct qjob	*j;
	size_t		 n;

	n = 0;
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link)
		if (j->state != ARC_JOB_STATE_DONE &&
		    j->state != ARC_JOB_STATE_CANCELLED)
			n++;
	pthread_mutex_unlock(&jobs_lock);
	return (n);
}

/* Every job known, oldest first, without traces. */
void
jobs_list(struct work *w, const struct arc_job **vp, size_t *np)
{
	struct arc_job	*v;
	struct qjob	*j;
	size_t		 n;

	pthread_mutex_lock(&jobs_lock);
	n = 0;
	TAILQ_FOREACH(j, &jobs, link)
		n++;
	v = wcalloc(w, n + 1, sizeof(*v));
	n = 0;
	TAILQ_FOREACH(j, &jobs, link)
		fill(w, &v[n++], j);
	pthread_mutex_unlock(&jobs_lock);
	*vp = v;
	*np = n;
}

/* One job, and its trace so far in *vp, *np; or NULL. */
const struct arc_job *
jobs_get(struct work *w, uint64_t id, const struct arcana_jobs_step **vp,
    size_t *np)
{
	struct arc_job	*o;
	struct qjob	*j;

	o = NULL;
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link)
		if (j->id == id) {
			o = wcalloc(w, 1, sizeof(*o));
			fill(w, o, j);
			trace_copy(w, &j->w, vp, np);
			break;
		}
	pthread_mutex_unlock(&jobs_lock);
	return (o);
}

/*
 * The live copy of step step of job id, referenced; NULL and *whyp when
 * it has none: no such job or step, not a program's, or one whose output
 * is not kept.
 */
struct live *
jobs_live(uint64_t id, int step, const char **whyp)
{
	struct qjob	*j;
	struct live	*l;

	l = NULL;
	*whyp = "no such job: it may have been forgotten (the last 64 are "
	    "kept)";
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link) {
		if (j->id != id)
			continue;
		pthread_mutex_lock(&j->w.lock);
		if (step >= j->w.nsteps)
			*whyp = "the job has no such step (yet)";
		else if (j->w.steps[step].kind != STEP_EXEC)
			*whyp = "the step runs no program";
		else if ((l = j->w.steps[step].live) == NULL)
			*whyp = "the step's output is not kept (keys in it), "
			    "or its program was not started";
		else
			live_ref(l);
		pthread_mutex_unlock(&j->w.lock);
		break;
	}
	pthread_mutex_unlock(&jobs_lock);
	return (l);
}

/* Once publication starts, a cancellation cannot undo the image. */
bool
jobs_image_publish(struct work *w)
{
	bool	go;

	pthread_mutex_lock(&jobs_lock);
	go = !w->cancel;
	if (go)
		w->image_publishing = true;
	pthread_mutex_unlock(&jobs_lock);
	return (go);
}

/*
 * Take a queued job out of the queue; a safe change waiting to be
 * confirmed is undone now, as it would be when its timer runs out.
 * NULL and *errp if neither can be: a job at work is left to finish,
 * a change stopped half way being what would not be safe.
 */
const struct arc_job *
jobs_cancel(struct work *w, uint64_t id, bool admin, const char **errp)
{
	struct arc_job	*o;
	struct qjob	*j;

	o = NULL;
	*errp = "no such job";
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link) {
		if (j->id != id)
			continue;
		if ((j->spec.kind == ARC_JOB_KIND_BHYVE ||
		    poudriere_image_job(&j->spec)) && !admin) {
			*errp = "image and bhyve jobs require a host administrator";
			break;
		}
		if (j->state == ARC_JOB_STATE_UNCONFIRMED) {
			j->rejected = true;
			pthread_cond_broadcast(&confirm_cv);
			o = wcalloc(w, 1, sizeof(*o));
			fill(w, o, j);
			break;
		}
		/* Watched package, build, benchmark and image jobs support
		 * cancellation. */
		if (j->state == ARC_JOB_STATE_RUNNING && (pkg_lane(&j->spec) ||
		    developer_lane(&j->spec) || poudriere_image_job(&j->spec))) {
			if (j->w.image_publishing) {
				*errp = "the image is being published";
				break;
			}
			j->w.cancel = true;
			o = wcalloc(w, 1, sizeof(*o));
			fill(w, o, j);
			break;
		}
		if (j->state != ARC_JOB_STATE_QUEUED) {
			*errp = j->state == ARC_JOB_STATE_RUNNING ?
			    "the job is running; it cannot be taken back" :
			    "the job has finished";
			break;
		}
		j->state = ARC_JOB_STATE_CANCELLED;
		j->finished = time(NULL);
		yang_changed(YANG_JOBS);
		o = wcalloc(w, 1, sizeof(*o));
		fill(w, o, j);
		break;
	}
	pthread_mutex_unlock(&jobs_lock);
	return (o);
}

/* The jobs that have not started, to the log: they go with the daemon. */
void
jobs_log(int pri)
{
	struct qjob	*j;

	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link)
		if (j->state == ARC_JOB_STATE_QUEUED ||
		    (j->state == ARC_JOB_STATE_RUNNING && !j->begun))
			logmsg(pri, "queued, will not run: job %ju: %s, from %s",
			    (uintmax_t)j->id, j->title, j->peer);
	pthread_mutex_unlock(&jobs_lock);
}

/* The client is still there: an unconfirmed job's change stays. */
const struct arc_job *
jobs_confirm(struct work *w, uint64_t id, const char **errp)
{
	struct arc_job	*o;
	struct qjob	*j;

	o = NULL;
	*errp = "no such job";
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link) {
		if (j->id != id)
			continue;
		if (j->state != ARC_JOB_STATE_UNCONFIRMED || j->rejected) {
			*errp = j->rejected ? "the job was cancelled: it is being "
			    "undone" : "the job is not waiting to be confirmed";
			break;
		}
		j->confirmed = true;
		pthread_cond_broadcast(&confirm_cv);
		o = wcalloc(w, 1, sizeof(*o));
		fill(w, o, j);
		break;
	}
	pthread_mutex_unlock(&jobs_lock);
	return (o);
}

/* The daemon is stopping: those who wait for a confirmation stop. */
void
jobs_wake(void)
{

	pthread_mutex_lock(&jobs_lock);
	pthread_cond_broadcast(&confirm_cv);
	pthread_mutex_unlock(&jobs_lock);
}

/*
 * Whether a job of sp's kind can be run dry, or with undo its change
 * taken back dry: every step it takes only reads, or is a program, a
 * file, a system call or a signal said and not done.  NULL, or why not.
 */
static const char *
dry_refusal(struct work *w, const struct arc_job_spec *sp, bool undo)
{

	switch (sp->kind) {
	case ARC_JOB_KIND_JAIL_ACTION:
	case ARC_JOB_KIND_REBOOT:
	case ARC_JOB_KIND_RUN_TEST_PROFILE:
	case ARC_JOB_KIND_FREEBSD_BUILD:
	case ARC_JOB_KIND_NETPERF:
		if (undo)
			break;
		return (NULL);
	case ARC_JOB_KIND_NEIGHBOUR:
		if (!undo && sp->verb != NULL && strcmp(sp->verb, "rename") == 0)
			return (NULL);
		break;
	case ARC_JOB_KIND_SERVICE_ACTION:
	case ARC_JOB_KIND_SERVICE_CONFIG:
	case ARC_JOB_KIND_ADDRESS:
	case ARC_JOB_KIND_IF_STATE:
	case ARC_JOB_KIND_IF_ADDRESS:
	case ARC_JOB_KIND_ROUTE:
	case ARC_JOB_KIND_SYSCTL:
	case ARC_JOB_KIND_KMOD:
	/* pkg's: its run said, the repository's check named, not asked
	 * (pkg_reach()); what only reads (pkg -vv) is done. */
	case ARC_JOB_KIND_PKG_UPGRADE:
	case ARC_JOB_KIND_PKG_INSTALL:
	case ARC_JOB_KIND_PKG_AUDIT_FETCH:
	case ARC_JOB_KIND_PKG_BOOTSTRAP:
	case ARC_JOB_KIND_INSTANCE_RESTART:
		return (NULL);
	/*
	 * Each of these: its checks done as the job does them, what only
	 * reads run (run_read()), every write, signal and system call
	 * that changes something a step said and not done (work_dry(),
	 * scope.c's files), every other program traced and not started.
	 */
	case ARC_JOB_KIND_PROCESS:
	case ARC_JOB_KIND_CRASH:
	case ARC_JOB_KIND_SMTPD:
	case ARC_JOB_KIND_NFS:
	case ARC_JOB_KIND_JAIL_CONF:
	case ARC_JOB_KIND_JAIL_ALLOW:
	case ARC_JOB_KIND_IF_SET:
		if (undo)
			break;
		return (NULL);
	case ARC_JOB_KIND_NTP:
	case ARC_JOB_KIND_RTADVD:
		if (!undo)
			break;
		return (NULL);
	case ARC_JOB_KIND_WIREGUARD:
		/* Read only showconf and the files. Never stage a sync. */
		return (NULL);
	case ARC_JOB_KIND_CRON:
		/* Its undo is its file or crontab put back, said too. */
		return (NULL);
	case ARC_JOB_KIND_IPSEC:
		if (ipsec_route(sp))
			return (NULL);
		break;
	case ARC_JOB_KIND_IPFW:
		/* Add checks the target's parser. Apply stops before staging. */
		if (sp->verb != NULL && (strcmp(sp->verb, "add") == 0 ||
		    strcmp(sp->verb, "managed-add") == 0 ||
		    (strcmp(sp->verb, "nat64lsn") == 0 && sp->names.n >= 2 &&
		    strcmp(sp->names.v[1], "create") == 0) ||
		    (!undo && strcmp(sp->verb, "apply") == 0)))
			return (NULL);
		/* A table's entries added or deleted, a table made: ipfw
		 * said, the kept file's lines said; their undo the same. */
		if (sp->verb != NULL && strcmp(sp->verb, "table") == 0 &&
		    sp->names.n >= 2 && (strcmp(sp->names.v[1], "add") == 0 ||
		    strcmp(sp->names.v[1], "delete") == 0 ||
		    strcmp(sp->names.v[1], "create") == 0))
			return (NULL);
		break;
	case ARC_JOB_KIND_GENEVE:
		/* Creation and removal of the clone already use traced steps.
		 * Setting options and flushing live entries have no inverse. */
		if (sp->verb != NULL && (strcmp(sp->verb, "create") == 0 ||
		    strcmp(sp->verb, "stage") == 0 ||
		    strcmp(sp->verb, "destroy") == 0))
			return (NULL);
		break;
	case ARC_JOB_KIND_CARP:
		/* A vhid set by the helper, an address by ifconfig, rc.conf
		 * by sysrc: each said; their undo the same. */
		return (NULL);
	case ARC_JOB_KIND_POUDRIERE:
		if (!undo && poudriere_image_job(sp))
			return (NULL);
		break;
	case ARC_JOB_KIND_BHYVE:
	case ARC_JOB_KIND_BOOT_ENVIRONMENT:
		if (!undo)
			return (NULL);
		break;
	case ARC_JOB_KIND_ZFS:
	case ARC_JOB_KIND_ZPOOL:
		/* Those that only build an argv (storage_argv()), checked
		 * as the job checks them, its guard's reads done. */
		if (undo || sp->verb == NULL)
			break;
		if (sp->kind == ARC_JOB_KIND_ZFS ? strcmp(sp->verb,
		    "snapshot") == 0 || strcmp(sp->verb, "destroy") == 0 ||
		    strcmp(sp->verb, "rollback") == 0 || strcmp(sp->verb,
		    "clone") == 0 || strcmp(sp->verb, "create") == 0 ||
		    strcmp(sp->verb, "set") == 0 :
		    strcmp(sp->verb, "scrub") == 0 || strcmp(sp->verb,
		    "scrub-stop") == 0)
			return (NULL);
		break;
	case ARC_JOB_KIND_SSLPROXY:
		/* Its service and its ipfw sets said; conf renders and
		 * writes its files, which a dry run would not say. */
		if (undo || sp->verb == NULL || strcmp(sp->verb, "conf") == 0)
			break;
		return (NULL);
	default:
		break;
	}
	return (wfmt(w, "%s: not previewable: what %s does cannot be said "
	    "without doing it", wtitle(w, sp), undo ?
	    "undoing this kind of job" : "this kind of job"));
}

/* A note on a dry run, in w's pool. */
static void
dry_note(struct work *w, const char ***vp, size_t *np, const char *fmt, ...)
{
	const char	**v;
	va_list		  ap;
	char		 *s;

	va_start(ap, fmt);
	s = wvfmt(w, fmt, ap);
	va_end(ap);
	v = wcalloc(w, *np + 2, sizeof(*v));
	if (*np > 0)
		memcpy(v, *vp, *np * sizeof(*v));
	v[(*np)++] = wtext(w, s);
	*vp = v;
}

/*
 * A dry run of n jobs, checked by the caller as submit's are: each
 * taken as run() takes it, its kind's steps in w, which is dry (struct
 * work): what only reads is done, what would change something is said
 * and not done.  No job is queued, no lock taken: nothing changes.
 * *notesp: what the steps do not say (a safe change's timer, a job
 * that would fail).  -1 and *errp: a kind that cannot be run dry, and
 * nothing is run.
 */
int
jobs_dry_run(const struct arc_job_spec *specs, size_t n, struct work *w,
    const char ***notesp, size_t *nnotesp, const char **errp)
{
	const struct arc_job_spec	*sp;
	struct qjob			*dj;
	const char			*error, *title;
	size_t				 i;
	bool				 ok, held;
	int				 root;

	*notesp = NULL;
	*nnotesp = 0;
	for (i = 0; i < n; i++)
		if ((*errp = dry_refusal(w, &specs[i], false)) != NULL)
			return (-1);
	w->dry = true;
	for (i = 0; i < n; i++) {
		sp = &specs[i];
		title = wtitle(w, sp);
		/* A job of its own, never queued: the kinds' code takes
		 * one.  What it would keep for an undo is let go. */
		dj = wcalloc(w, 1, sizeof(*dj));
		dj->spec = *sp;
		dj->title = (char *)(uintptr_t)title;
		root = step_begin(w, STEP_DAEMON, "arcana-agent", "dry run: %s",
		    title);
		error = NULL;
		held = false;
		if (job_scope(w, sp, &error) != 0)
			ok = false;
		else
			ok = run_kind(dj, w, &held, &error);
		service_job_forget(dj->undo_rca);
		w->jail = NULL;
		w->jid = 0;
		w->jroot = NULL;
		if (ok && sp->safe)
			dry_note(w, notesp, nnotesp, "%s: a safe change: kept "
			    "when it is confirmed within %d s, else undone",
			    title, safe_wait(sp));
		if (!ok)
			dry_note(w, notesp, nnotesp, "%s: would fail: %s",
			    title, error != NULL ? error : "failed");
		step_end(w, root, ok, ok ? NULL : "%s", error != NULL ? error :
		    "failed");
	}
	return (0);
}

/*
 * What undoing job id's change would do now: a safe change waiting to
 * be confirmed, its undo's steps in w, dry as jobs_dry_run()'s.  The
 * job is held (jobs_lock) while they are taken, so that what its undo
 * keeps stays, and is left as it was: neither confirmed nor cancelled.
 * *notesp: what the steps do not say.  -1 and *errp: no such job, none
 * waiting, or an undo that cannot be run dry.
 */
int
jobs_undo_preview(uint64_t id, struct work *w, const char ***notesp,
    size_t *nnotesp, const char **errp)
{
	struct qjob	*j;
	const char	*e;
	int		 root, rc;

	*notesp = NULL;
	*nnotesp = 0;
	*errp = "no such job";
	rc = -1;
	pthread_mutex_lock(&jobs_lock);
	TAILQ_FOREACH(j, &jobs, link) {
		if (j->id != id)
			continue;
		if (j->state != ARC_JOB_STATE_UNCONFIRMED || j->rejected) {
			*errp = "the job is not a change waiting to be "
			    "confirmed: it has no undo to preview";
			break;
		}
		*errp = NULL;
		rc = 0;
		if (j->undo_none) {
			dry_note(w, notesp, nnotesp, "%s: it was so before the "
			    "job: nothing is undone", j->title);
			break;
		}
		if (j->undo_note != NULL) {
			dry_note(w, notesp, nnotesp, "%s: %s", j->title,
			    j->undo_note);
			break;
		}
		if ((*errp = dry_refusal(w, &j->spec, true)) != NULL) {
			rc = -1;
			break;
		}
		/* Where the job worked: a jail's network, or the host. */
		w->dry = true;
		w->jail = j->w.jail;
		w->jid = j->w.jid;
		w->jroot = j->w.jroot;
		root = step_begin(w, STEP_DAEMON, "arcana-agent", "undo of "
		    "job %ju: %s", (uintmax_t)j->id, j->title);
		e = NULL;
		if (undo_steps(j, w, &e) != 0) {
			dry_note(w, notesp, nnotesp, "%s: the undo would fail: "
			    "%s", j->title, e != NULL ? e : "failed");
			step_end(w, root, false, "%s", e != NULL ? e :
			    "failed");
		} else
			step_end(w, root, true, NULL);
		w->jail = NULL;
		w->jid = 0;
		w->jroot = NULL;
		break;
	}
	pthread_mutex_unlock(&jobs_lock);
	return (rc);
}

