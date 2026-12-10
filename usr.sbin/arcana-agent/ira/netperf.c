/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "agent.h"

static const struct {
	const char *name, *protocol, *direction;
} benchmarks[] = {
	{ "tcp-stream", "tcp", "send" },
	{ "tcp-maerts", "tcp", "recv" },
	{ "tcp-rr", "tcp", "rr" },
	{ "udp-stream", "udp", "send" },
	{ "udp-rr", "udp", "rr" },
};

static int
benchmark(const char *name)
{
	for (size_t i = 0; name != NULL && i < nitems(benchmarks); i++)
		if (strcmp(name, benchmarks[i].name) == 0)
			return ((int)i);
	return (-1);
}

static int
peer_family(const char *peer)
{
	struct in_addr a4;
	struct in6_addr a6;

	if (peer != NULL && inet_pton(AF_INET, peer, &a4) == 1 &&
	    a4.s_addr != INADDR_ANY && a4.s_addr != INADDR_BROADCAST &&
	    !IN_MULTICAST(ntohl(a4.s_addr)))
		return (AF_INET);
	if (peer != NULL && inet_pton(AF_INET6, peer, &a6) == 1 &&
	    !IN6_IS_ADDR_UNSPECIFIED(&a6) && !IN6_IS_ADDR_MULTICAST(&a6) &&
	    !IN6_IS_ADDR_V4MAPPED(&a6))
		return (AF_INET6);
	return (AF_UNSPEC);
}

const char *
netperf_check(const struct arc_job_spec *sp)
{
	if (peer_family(sp->address) == AF_UNSPEC)
		return ("enter one unicast IPv4 or IPv6 address for netserver");
	if (benchmark(sp->verb) < 0)
		return ("choose a supported netperf test");
	if ((sp->has_seconds && (sp->seconds == 0 || sp->seconds > 60)) ||
	    (sp->has_port && (sp->port == 0 || sp->port > 65535)))
		return ("duration must be 1–60 seconds and port must be 1–65535");
	return (NULL);
}

const char *
netperf_run(struct work *w, const struct arc_job_spec *sp)
{
	static const char executable[] = "/usr/local/bin/netperf";
	static const char *const unpriv[] = { "/usr/sbin/chroot", "-u", "nobody",
	    "-g", "65534", "-G", "65534", "/" };
	struct execres res;
	const char *argv[30];
	char port[12], seconds[12];
	unsigned int duration = sp->has_seconds ? sp->seconds : 10;
	int k = benchmark(sp->verb);
	size_t n = 0;

	if (!w->dry && !developer_mode_enabled())
		return ("Developer Mode is disabled on this agent");
	if (!w->dry && access(executable, X_OK) == -1)
		return ("install the netperf package on the benchmark client");
	if (geteuid() == 0)
		for (size_t i = 0; i < nitems(unpriv); i++)
			argv[n++] = unpriv[i];
	snprintf(port, sizeof(port), "%u", sp->has_port ? sp->port : 12865);
	snprintf(seconds, sizeof(seconds), "%u", duration);
	argv[n++] = executable;
	argv[n++] = peer_family(sp->address) == AF_INET6 ? "-6" : "-4";
	argv[n++] = "-H";
	argv[n++] = sp->address;
	argv[n++] = "-p";
	argv[n++] = port;
	argv[n++] = "-l";
	argv[n++] = seconds;
	argv[n++] = "-P";
	argv[n++] = "0";
	argv[n++] = "-t";
	argv[n++] = "omni";
	argv[n++] = "--";
	argv[n++] = "-T";
	argv[n++] = benchmarks[k].protocol;
	argv[n++] = "-d";
	argv[n++] = benchmarks[k].direction;
	argv[n++] = "-o";
	argv[n++] = "THROUGHPUT,THROUGHPUT_UNITS";
	argv[n] = NULL;
	exec_set_env(w, "LC_ALL", "C");
	exec_set_limit((int)duration + 15);
	exec_set_watch((int)duration + 15);
	k = run_exec(w, __DECONST(char **, argv), &res);
	exec_set_watch(0);
	exec_set_env(w, NULL, NULL);
	return (k == 0 && !res.cancelled && !res.timedout ? NULL :
	    wtext(w, exec_error(w, &res, "netperf")));
}
