# Kyua test profiles

Arcana can run the base suite on a FreeBSD host or a provisioned Kyua test
profile in a running jail. The Agent
starts with Developer Mode off. A Console owner with administrator
access to the host can enable it for that host in **Settings → Console
→ Developer Mode**. The setting persists on the Agent.

**Developer → Kyua** defaults to **Host system** on Agents that advertise
`kyua-host`. The built-in `base` profile uses `/usr/tests/Kyuafile`. Runs
require a host administrator and Kyua runs as root there, so FreeBSD tests
can create their own jails and select an unprivileged user when needed.
Use a named profile in `test-profiles/@host/` for a particular case or a
subset. Host profiles use a Kyuafile under the root-owned `/usr/tests`
tree. For a debug job, specify a single `program:case` in that profile.

**Save host defaults** stores the settings on the Agent in
`/usr/local/etc/arcana/kyua-options`, including parallelism and the
FreeBSD suite options shown in the form. Per-run overrides take precedence
on host profiles that allow them. For `base`, Kyua uses `nobody` as its
unprivileged test user by default. The RESTCONF `arcana-agent:agent/kyua-settings`
action reads the options with an empty input, or replaces them with
`{"arcana-agent:input":{"save":true,"option":["parallelism=4"]}}`.
In a `run-test-profile` job, `"jail":"@host"` selects the host.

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
that same run. Open the job trace to follow the output while Kyua runs.
Arcana keeps bounded output in the trace after completion.

A profile reads no Kyua configuration by default. Add `config=system`
to use the jail's `/etc/kyua/kyua.conf`. It can contain Kyua's standard
settings and any suite-specific variables supported by the installed
suite. The file is loaded inside the jail at runtime.

Parallelism can be set per job from 1 to 32. Add `allow-overrides=yes`
to a trusted profile to allow per-job architecture, platform,
unprivileged-user, or FreeBSD suite overrides. These include network
access, devfs and sysctl side effects, disposable disks, and test FIBs.
The options select tests whose requirements are met by the jail. Jail
tests run as UID and GID 65534. A configuration option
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

## Selecting cases in a profile

Use the optional `selection` field on `run-test-profile` to narrow a profile to a
suite directory, test program or `program:case`. With a provisioned case, only
that case can be selected. List cases before sending a test or debug job.
For a large base suite, list a subtree such as `sys/netinet`. The job trace
keeps bounded output.
