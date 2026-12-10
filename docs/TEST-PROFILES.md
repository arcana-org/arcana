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
jail. A request supplies only the jail and profile ID. The Agent runs the
single case inside the jail as UID and GID 65534 with a 60-second timeout
and a 16 KiB limit on captured output. Turning Developer Mode off blocks
new submissions and prevents waiting test profiles from starting. Tests
already running can finish.

A RESTCONF client can read the Agent's state at
`/restconf/data/arcana-fleet:fleet/host=<id>/arcana-host:host/agent`.
Submit to the same host's `arcana-jobs:submit` RPC using a write
credential with access to the jail.

```json
{"arcana-jobs:input":{"change":[{"run-test-profile":{"jail":"lab","profile":"smoke"}}]}}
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
