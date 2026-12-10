# Jail test profiles

Arcana can run a provisioned Kyua case in a named FreeBSD jail. The Agent
starts with Developer Mode off. A Console owner with administrator
access to the host can enable it for that host in **Settings → Console
→ Developer Mode**. The setting persists on the Agent.

Install Kyua and the suite in the jail. On the host, create
`/usr/local/etc/arcana/test-profiles/<jail>/<profile>.conf` as a root-owned
regular file. The file and its parent directories must have no group or
other write permission. Use a profile ID containing up to 40 lowercase
letters, digits, underscores or hyphens, beginning with a letter or digit.

```ini
kyuafile=/usr/local/tests/arcana-mcp/Kyuafile
case=smoke_test:smoke
```

The Kyuafile must be under `/usr/tests` or `/usr/local/tests` inside the
jail. A request selects a profile and a Kyua operation. Omit the
operation to debug the configured case, as older clients do. A profile
can select a program or subdirectory instead of a case. Use an empty
`case=` to work with the entire Kyuafile. A debug job needs a single
`program:case` selection.

The **Developer → Kyua** panel lists tests, prepares the suite, runs
tests, debugs a case, inspects configuration, and runs tests with a text
or JUnit report. Report jobs generate the report from the database for
that same run. Arcana keeps the bounded output in the job trace.

A profile reads no Kyua configuration by default. Add `config=system`
to use the jail's `/etc/kyua/kyua.conf`. It can contain Kyua's standard
settings and any suite-specific variables supported by the installed
suite. The file is loaded inside the jail at runtime.

Parallelism can be set per job from 1 to 32. Add `allow-overrides=yes`
to a trusted profile to allow per-job architecture, platform,
unprivileged-user, or FreeBSD suite overrides. These include network
access, devfs and sysctl side effects, disposable disks, and test FIBs.
The options select tests whose requirements are met by the jail. The
test process always runs as UID and GID 65534. A configuration option
does not change jail permissions, expose a device, or grant access to
the host's network.

The runtime limit is 60 seconds for debug and one hour for suite jobs.
Arcana captures at most 16 KiB of output per job. Turning Developer Mode
off blocks new submissions and prevents waiting profiles from starting.
Tests already running can finish.

A RESTCONF client can read the Agent's state at
`/restconf/data/arcana-fleet:fleet/host=<id>/arcana-host:host/agent`.
Submit to the same host's `arcana-jobs:submit` RPC using a write
credential with access to the jail.

```json
{"arcana-jobs:input":{"change":[{"run-test-profile":{"jail":"lab","profile":"smoke","verb":"report","args":["parallelism=2"]}}]}}
```

The returned ID can be used to inspect the job and its trace. The
[Arcana MCP server](https://github.com/arcana-org/arcana-mcp) exposes
the same job submission and inspection.

Run the integration test in a dedicated FreeBSD test VM with Kyua
installed. From the Arcana source tree after building the Agent, Console
and their tests, run as root.

```sh
tests/test-profiles/smoke-job.sh .
```
