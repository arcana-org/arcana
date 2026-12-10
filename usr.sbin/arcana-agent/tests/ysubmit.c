/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Pouria Mousavizadeh Tehrani <pouria@FreeBSD.org>
 */

/*
 * ysubmit: arcana-jobs' submit rpc over cblink's YANG family, for
 * agent_test.sh: one if-state change per interface named, each brought
 * up, to the agent at uri; the jobs' ids, one a line, or the agent's
 * refusal and exit 1.
 *
 *	ysubmit uri interface ...
 *	ysubmit uri --if-set interface mtu description [jail]
 *		submit one safe, persistent interface change
 *	ysubmit uri --run-test-profile jail profile
 *		submit one provisioned test case in a named jail
 */

#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cblink.h>
#include <cbl_schema.h>

#include "ymodel.h"

typedef struct arcana_jobs_submit_input_change ychange;

/* The rpc's node, and its input's and output's. */
static const struct cbl_ynode *
rpc_node(const char *name, const struct cbl_ynode **in,
    const struct cbl_ynode **out)
{
	const struct cbl_ymodule	*m;
	const struct cbl_ynode		*n;
	uint32_t			 i, k;

	for (i = 0; i < ymodel_schema.nmod; i++) {
		m = ymodel_schema.mod[i];
		if (strcmp(m->name, "arcana-jobs") != 0)
			continue;
		for (k = 0; k < m->ntop; k++) {
			if (strcmp((n = m->top[k])->name, name) != 0)
				continue;
			*in = *out = NULL;
			for (i = 0; i < n->nchild; i++)
				if (n->child[i]->kind == CBL_YN_INPUT)
					*in = n->child[i];
				else if (n->child[i]->kind == CBL_YN_OUTPUT)
					*out = n->child[i];
			return (n);
		}
	}
	return (NULL);
}

/* This order is the enum defined for the typed job. */
static unsigned
kyua_operation(const char *arg)
{
	static const char *const operations[] = {
	    "debug", "list", "config", "test", "prepare", "report", "report-junit"
	};

	for (unsigned i = 0; i < sizeof(operations) / sizeof(operations[0]); i++)
		if (strcmp(arg, operations[i]) == 0)
			return (i);
	errx(2, "unknown Kyua operation %s", arg);
}

int
main(int argc, char **argv)
{
	struct arcana_jobs_submit_input_change_if_state *st;
	struct arcana_jobs_submit_input_change_run_test_profile profile = { 0 };
	struct arcana_jobs_submit_input_change_freebsd_build build = { 0 };
	struct arcana_jobs_submit_input_change_netperf netperf = { 0 };
	struct arcana_jobs_submit_input_change_if_set set = { 0 };
	struct arcana_jobs_submit_input	 in;
	struct arcana_jobs_submit_output out;
	const struct cbl_ynode		*n, *nin, *nout;
	cbl_ctx				*ctx;
	cbl_conn			*c;
	cbl_msg				*req, *rep = NULL;
	cbl_yarena			*a;
	ychange				*v;
	char				 why[256];
	const char			*bad;
	int				 i, error, count;
	bool				 ifset, runprofile, kyua, select, bench, world;

	if (argc < 3)
		errx(2, "usage: ysubmit uri interface ...");
	ifset = strcmp(argv[2], "--if-set") == 0;
	select = strcmp(argv[2], "--kyua-select") == 0;
	kyua = select || strcmp(argv[2], "--kyua") == 0;
	bench = strcmp(argv[2], "--netperf") == 0;
	world = strcmp(argv[2], "--freebsd-build") == 0;
	runprofile = strcmp(argv[2], "--run-test-profile") == 0;
	if (kyua && argc < (select ? 7 : 6))
		errx(2, "usage: ysubmit uri --kyua[-select] jail profile verb [selection] [args ...]");
	if ((bench || world) && argc != 4)
		errx(2, "usage: ysubmit uri --netperf address | --freebsd-build kernconf");
	if (runprofile && argc != 5)
		errx(2, "usage: ysubmit uri --run-test-profile jail profile");
	if (ifset && argc != 6 && argc != 7)
		errx(2, "usage: ysubmit uri --if-set interface mtu description [jail]");
	count = ifset || runprofile || kyua || bench || world ? 1 : argc - 2;
	if ((n = rpc_node("submit", &nin, &nout)) == NULL || nin == NULL ||
	    nout == NULL)
		errx(1, "no arcana-jobs:submit in the tables");
	if ((v = calloc((size_t)count, sizeof(*v))) == NULL ||
	    (st = calloc((size_t)count, sizeof(*st))) == NULL)
		err(1, NULL);
	if (runprofile || kyua) {
		profile.jail = argv[3];
		profile.profile = argv[4];
		if (kyua) {
			profile.has_verb = true;
			profile.verb = kyua_operation(argv[5]);
			profile.selection = select ? argv[6] : NULL;
			profile.args.n = (size_t)(argc - (select ? 7 : 6));
			profile.args.v = __DECONST(const char **, argv + (select ? 7 : 6));
		}
		v[0].kind = ARCANA_JOBS_SUBMIT_INPUT_CHANGE_KIND_RUN_TEST_PROFILE;
		v[0].run_test_profile = &profile;
	} else if (world) {
		build.kernconf = argv[3];
		build.has_parallelism = true;
		build.parallelism = 2;
		v[0].kind = ARCANA_JOBS_SUBMIT_INPUT_CHANGE_KIND_FREEBSD_BUILD;
		v[0].freebsd_build = &build;
	} else if (bench) {
		netperf.has_verb = true;
		netperf.verb = 0;	/* tcp-stream */
		netperf.address = argv[3];
		netperf.has_seconds = true;
		netperf.seconds = 1;
		v[0].kind = ARCANA_JOBS_SUBMIT_INPUT_CHANGE_KIND_NETPERF;
		v[0].netperf = &netperf;
	} else if (ifset) {
		set.interface = argv[3];
		set.has_mtu = true;
		set.mtu = (uint32_t)strtonum(argv[4], 0, UINT32_MAX, &bad);
		if (bad != NULL)
			errx(2, "MTU %s", bad);
		set.description = argv[5];
		set.jail = argc == 7 ? argv[6] : NULL;
		set.has_persist = set.persist = true;
		v[0].kind = ARCANA_JOBS_SUBMIT_INPUT_CHANGE_KIND_IF_SET;
		v[0].if_set = &set;
		v[0].has_safe = v[0].safe = true;
	} else {
		for (i = 0; i < count; i++) {
			st[i].interface = argv[i + 2];
			st[i].has_up = true;
			st[i].up = true;
			v[i].kind = ARCANA_JOBS_SUBMIT_INPUT_CHANGE_KIND_IF_STATE;
			v[i].if_state = &st[i];
		}
	}
	memset(&in, 0, sizeof(in));
	in.change.n = (size_t)count;
	in.change.v = v;
	if ((error = cbl_ctx_new(&ctx)) != 0 ||
	    (error = cbl_conn_new(ctx, argv[1], 0, &c)) != 0 ||
	    (error = cbl_conn_connect(c)) != 0)
		errc(1, error, "%s", argv[1]);
	if ((error = cbl_msg_new(ctx, CBL_YANG_FAMILY, CBL_YCMD_RPC, 0,
	    &req)) != 0 || (error = cbl_msg_put_ynode(req, nin, &in)) != 0)
		errc(1, error, "submit");
	if ((error = cbl_request(c, req, &rep, 5000)) != 0) {
		fprintf(stderr, "ysubmit: %s\n", rep != NULL &&
		    cbl_msg_err_str(rep) != NULL ? cbl_msg_err_str(rep) :
		    strerror(error));
		return (1);
	}
	if ((a = cbl_yarena_new()) == NULL)
		err(1, NULL);
	memset(&out, 0, sizeof(out));
	if ((error = cbl_msg_ydecode(rep, nout, &out, a, CBL_YD_STRICT, why,
	    sizeof(why))) != 0)
		errx(1, "the output: %s", why);
	for (size_t k = 0; k < out.id.n; k++)
		printf("%ju\n", (uintmax_t)out.id.v[k]);
	cbl_yarena_free(a);
	cbl_msg_free(rep);
	cbl_conn_free(c);
	cbl_ctx_free(ctx);
	free(st);
	free(v);
	return (0);
}
