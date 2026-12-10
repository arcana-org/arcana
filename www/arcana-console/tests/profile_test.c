/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "harness.h"

#define CONSOLE "/restconf/data/arcana-console:"
#define HOST "/restconf/data/arcana-fleet:fleet/host=0a0c0001"

static void
sign_in(void)
{
	struct resp r;
	FILE *fp;
	char token[128], body[300];

	ATF_REQUIRE((fp = fopen("data/setup-token", "r")) != NULL);
	ATF_REQUIRE(fgets(token, sizeof(token), fp) != NULL);
	fclose(fp);
	token[strcspn(token, "\n")] = '\0';
	snprintf(body, sizeof(body), "{\"setup_token\":\"%s\",\"user\":"
	    "\"admin\",\"password\":\"correct horse battery\"}", token);
	http("POST", "/api/auth/setup/password", body, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("owner", jstr(&r, "console"));
	resp_free(&r);
}

static void
make_token(const char *kind, char *buf, size_t size)
{
	struct resp r;
	char body[160];
	const char *token;

	snprintf(body, sizeof(body), "{\"arcana-console:input\":{"
	    "\"name\":\"profiles-%s\",\"kind\":\"%s\"}}", kind, kind);
	http("POST", CONSOLE "tokens/create", body, &r);
	EXPECT(&r, 200);
	ATF_REQUIRE((token = jstr(&r, "arcana-console:output.token")) != NULL);
	ATF_REQUIRE(strlcpy(buf, token, size) < size);
	resp_free(&r);
}

ATF_TC_WITH_CLEANUP(developer_mode);
ATF_TC_HEAD(developer_mode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Developer Mode through Console with owner and bearer credentials");
	atf_tc_set_md_var(tc, "require.user", "root");
}

ATF_TC_BODY(developer_mode, tc)
{
	const char *agent, *jail, *ids;
	char body[MAXPATHLEN + 160], write_token[128], read_token[128], job[192];
	struct resp r;
	static const char *const mode = HOST "/arcana-agent:agent/set-developer-mode";
	static const char *const settings = HOST "/arcana-agent:agent/kyua-settings";
	static const char *const save = "{\"arcana-agent:input\":{\"save\":true,"
	    "\"option\":[\"parallelism=4\"]}}";
	static const char *const read = "{\"arcana-agent:input\":{\"save\":false}}";
	static const char *const status = HOST "/arcana-host:host/agent";
	static const char *const jobs = HOST "/arcana-jobs:jobs?fields=job(id)";
	static const char *const submit = HOST "/arcana-jobs:submit";
	static const char *const enable = "{\"arcana-agent:input\":{\"enabled\":true}}";
	static const char *const disable = "{\"arcana-agent:input\":{\"enabled\":false}}";
	char *before;

	agent = getenv("ARCANA_PROFILE_TEST_AGENT");
	jail = getenv("ARCANA_PROFILE_TEST_JAIL");
	if (agent == NULL || jail == NULL)
		atf_tc_skip("run with tests/test-profiles/smoke-job.sh");
	start(tc, 0, NULL);
	sign_in();
	snprintf(body, sizeof(body), "{\"arcana-console:host\":[{\"id\":"
	    "\"0a0c0001\",\"name\":\"profile lab\",\"uri\":\"%s\"}]}", agent);
	http("POST", CONSOLE "hosts", body, &r);
	EXPECT(&r, 201);
	resp_free(&r);
	make_token("read", read_token, sizeof(read_token));
	make_token("write", write_token, sizeof(write_token));

	http_bearer("POST", mode, read_token, enable, &r);
	EXPECT(&r, 403);
	resp_free(&r);
	http_bearer("POST", mode, write_token, enable, &r);
	EXPECT(&r, 403);
	resp_free(&r);

	http("POST", mode, enable, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("true", jstr(&r, "arcana-agent:output.enabled"));
	resp_free(&r);
	http_bearer("POST", settings, read_token, save, &r);
	ATF_CHECK_MSG(r.status == 401 || r.status == 403, "%d %s", r.status,
	    r.body);
	resp_free(&r);
	http("POST", settings, save, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("parallelism=4", jstr(&r, "arcana-agent:output.option.0"));
	resp_free(&r);
	http("POST", settings, read, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("parallelism=4", jstr(&r, "arcana-agent:output.option.0"));
	resp_free(&r);
	http_bearer("GET", status, write_token, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("true", jstr(&r, "arcana-host:agent.developer-mode"));
	resp_free(&r);
	snprintf(body, sizeof(body), "{\"arcana-jobs:input\":{\"change\":["
	    "{\"run-test-profile\":{\"jail\":\"%s\",\"profile\":\"smoke\"}}]}}", jail);
	http_bearer("POST", submit, read_token, body, &r);
	EXPECT(&r, 401);
	ATF_CHECK(strstr(r.body, "an API token reads only") != NULL);
	resp_free(&r);
	http_bearer("POST", submit, write_token, body, &r);
	EXPECT(&r, 200);
	ids = jstr(&r, "arcana-jobs:output.id.0");
	ATF_REQUIRE_MSG(ids != NULL, "%s", r.body);
	snprintf(job, sizeof(job), HOST "/arcana-jobs:jobs/job=%s", ids);
	resp_free(&r);
	for (int i = 0; ; i++) {
		http_bearer("GET", job, write_token, NULL, &r);
		EXPECT(&r, 200);
		ids = jstr(&r, "arcana-jobs:job.0.state");
		if (ids != NULL && strcmp(ids, "done") == 0)
			break;
		ATF_REQUIRE_MSG(i < 100, "test job did not finish: %s", r.body);
		resp_free(&r);
		usleep(100000);
	}
	ATF_CHECK_STREQ("true", jstr(&r, "arcana-jobs:job.0.ok"));
	resp_free(&r);

	http("POST", mode, disable, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("false", jstr(&r, "arcana-agent:output.enabled"));
	resp_free(&r);
	http_bearer("GET", status, write_token, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ("false", jstr(&r, "arcana-host:agent.developer-mode"));
	resp_free(&r);

	http_bearer("GET", jobs, write_token, NULL, &r);
	EXPECT(&r, 200);
	ATF_REQUIRE((before = strdup(r.body)) != NULL);
	resp_free(&r);
	snprintf(body, sizeof(body), "{\"arcana-jobs:input\":{\"change\":["
	    "{\"if-state\":{\"interface\":\"profiletest0\",\"up\":true}},"
	    "{\"run-test-profile\":{\"jail\":\"%s\",\"profile\":\"smoke\"}}]}}", jail);
	http_bearer("POST", submit, write_token, body, &r);
	EXPECT(&r, 403);
	ATF_CHECK(strstr(r.body, "Developer Mode is disabled") != NULL);
	resp_free(&r);
	http_bearer("GET", jobs, write_token, NULL, &r);
	EXPECT(&r, 200);
	ATF_CHECK_STREQ(before, r.body);
	resp_free(&r);
	free(before);
}

ATF_TC_CLEANUP(developer_mode, tc)
{
	(void)tc;
	stop();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, developer_mode);
	return (atf_no_error());
}
