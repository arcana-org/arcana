# TODO

## To do

### High priority — Arcana-only route-based IPsec deployment

For an existing external IKEv2 parent and interface, `ipsec route-stage`
can extend a verified `conf.d` configuration with one file on confirmation.
It checks loaded and dormant children and reqids in the supported source
tree. `route-prepare` can create a new down interface, set a fixed reqid,
MTU and both FIBs and stage that same child. Cancellation checks the
interface identity, competing configuration, addresses and route use
before undoing the clone. It leaves boot settings alone. `route-add`
still supports a previously reserved include. `route-transit` can stage a
new IKEv2 parent with a dynamic endpoint and a single dual-stack child.
Staging requires distinct DNS-style IDs and the standard `conf.d` include.
It does not load or initiate the IKE.
Reconcile an installed child once with `route-sync` or enroll it with `route-watch`.
Confirmed watches survive agent restarts. The agent checks at startup,
periodically, on host address and PF_KEY hints, and on strongSwan VICI
events in the selected VNET. In 0.352.52, an explicit `-p` on a new
`route-transit` clone also records a down-only restore request in the
generated file. No previous configuration opts in on upgrade.

#### Disposable FreeBSD results

Two private VNETs running strongSwan 6.2.0 used separate test-only certificates
for GRE and transit, a static reqid range below the dynamic allocation
base, and `install_routes = no`. The link had no external connectivity.
The test harness loaded and unloaded one dedicated parent using VICI.
Arcana staged the file and clone and followed the installed endpoints.

- Routed IPv4 and IPv6 traffic crossed the same ESP child. OSPFv3
  reached Full and BFD reached Up. Rekeying either child changed only
  its own child ID on both peers. GRE packet counters advanced both ways.
- Neither address family's routes changed during activation or endpoint
  binding. After binding and after each rekey, `setkey -DPg` still showed
  the original global selectors and `setkey -DPt` showed the four broad
  policies only on the transit interface.
- Removing the initiator's old IPv4 address triggered MOBIKE and automatic
  reconciliation on both sides. The test re-established the transit IKE
  after a disconnect and verified traffic again. Cancelling a sync after
  address loss restored the previous inactive binding. Re-enrollment
  recovered both traffic families and routing sessions.
- Separate cancellation and expiry removed only the pending clones.
  The one-shot boot helper restored both down interfaces and refused
  to adopt an existing name. The opt-in native ATF case
  `agent_root_test:ipsec_clone_vnet` checks the fresh kernel reqid, distinct
  MTU and FIBs, interface indices and sibling isolation. It needs
  `test_suites.FreeBSD.ipsec_vnet_lab=yes` in a disposable lab.

#### Dedicated transit control and addressing in 0.352.53

The agent now supports opt-in, single-parent VICI control. See
[UPDATING](UPDATING.md) for the approval scope and recovery procedure.
A load, stop or unload runs only after confirmation. Initiation has
a timed inverse guarded by the daemon, IKE and child IDs and installed
ESP SPIs. A changed or ambiguous result blocks automatic replay.
A separate confirmed watch is required for live dual-stack addressing
and removal. Neither operation writes address settings to boot files.

The disposable two-peer FreeBSD lab exercised an existing GRE child
and two distinct transit identities. Arcana staged, loaded, initiated,
watched, numbered, unnumbered, stopped, unloaded and withdrew the file
without reloading the daemon. IPv4 and IPv6 traffic crossed the link.
Cancelling a load or stop sent no mutation. Cancelling or timing out
initiation removed only the new IKE. Cancelling addressing restored
the empty down interface. The harness verified stable GRE identifiers
and global selectors, and four interface policies on each numbered
transit clone. Both payload families also passed in FIB 1 with the
outer tunnel in FIB 0 before and after a transit child rekey. A stop
queued before another rekey refused the replacement child. A restarted
agent refused to unload a parent without its original load receipt.

#### Guarded clone retirement in 0.352.54

`route-retire` can remove the exact tagged clone and staged file after
confirmed unaddress, unwatch, stop and unload. It requires exclusive
delegation before staging and the same agent and daemon through the
unload and retirement. The agent rechecks the clone, watch, competing
configuration, SAD, SPD and all FIBs at confirmation. See
[UPDATING](UPDATING.md) for the confirmation and recovery procedure.

In disposable VNETs, preview, cancellation and expiry left the file
and interface intact. Changed tags blocked retirement. A replacement
with the same name blocked both retirement and a fresh load. File-only
withdrawal preserved that replacement. Retirement removed the file, clone
and its four interface policies while preserving the unrelated GRE
state. When a test wrapper reported failure after a successful destroy,
Arcana flagged an uncertain outcome and did not recreate either resource.

#### Isolated transit staging in 0.352.55

The previous staging format exposed the dedicated responder to an
independent strongSwan connection load before Arcana confirmed activation.
A disposable two-peer run reproduced this while the GRE child remained
installed. New `route-transit` plans are comment-only `.vici` files.
Preview shows the scoped digest for the reviewed plan. Legacy transit
`.conf` files remain in place and require verified withdrawal before
restaging. See [UPDATING](UPDATING.md).

The native `swanctl` loader submitted only GRE to a private test socket
with the standard include, a broader wildcard and an explicit include of
the new plan. The old rendering submitted both parents. A VNET fixture
verified that a rename suspended reconciliation and closed the event
stream. A periodic check recovered the subscription and updated the
endpoints after the original file returned. These tests do not establish
exclusive access to the running daemon.

#### Restart checks in 0.352.56

A saved watch no longer authorizes address changes when the endpoint
worker is disabled. The agent also refuses to begin removal in this
state because its rollback could bring the interface back up.

In one offline FreeBSD VM, two VNET peers verified that the private
plans stayed inert through an ordinary strongSwan connection reload.
Targeted load, initiation, enrollment, dual-stack traffic in FIB 1,
child rekey and confirmed retirement preserved the existing GRE SAs
and global policy selectors. Both clones and plans were removed.
The independent clone isolation test also completed.

Interrupting the agent after clone setup but before confirmation left
the down clone in place without a published plan. A fresh agent refused
to adopt it. With a confirmed plan and the original clone absent, the
one-shot boot helper restored a down, unbound interface with the expected
reqid, MTU and FIBs. A second invocation refused the existing name.
An orphaned clone still requires inspection.

On the restored interface, the load preview rejected a synthetic stale
registration. After explicit revocation, targeted load, initiation, fresh
enrollment and addressing restored IPv4 and IPv6 traffic with GRE intact.
The new agent refused to retire a clone created by the boot helper.
File-only withdrawal succeeded. The lab independently verified and removed that
idle clone during cleanup.

#### Deployment gates

- Keep activation blocked. Verify suitable dedicated public-key identities
  and mutual trust on both peers, reserved reqids, a disjoint dynamic
  allocator, the actual include tree and disabled route installation.
  The local certificate check does not prove peer trust. Obtain approved
  endpoints, interfaces, FIBs, MTUs and all inner addresses.
- Establish operationally exclusive VICI ownership. Inventory legacy
  plans before startup. A separate reload can withdraw a VICI-only
  parent, and the daemon can replace a parent by name. The agent will
  not claim one it did not load in the current process. Test recovery
  after ambiguous replies and an agent or daemon crash at each publication
  boundary.
- Resolve the FreeBSD network epoch wait previously observed during
  interface destruction. Successful teardown in one isolated kernel
  does not establish that the underlying issue is fixed.
- Verify a full rc boot with a real prior enrollment. A durable clone
  receipt now guards creation and later retirement of new restored clones.
  Retirement still requires a fresh confirmed load and verified unload.
  Fixture tests cover interrupted creation, replaced receipts and uncertain
  receipt publication.
- A managed address job interrupted before its first helper can retry once
  Arcana verifies the same watch registry, clone, addresses and FIB routes.
  An address job now records a durable guard in the scoped plan before
  running a helper. After interruption, a second Agent with another
  watch registry cannot continue the change. Arcana can now resume
  managed address additions from verified helper boundaries on explicit
  resubmission. The checkpoint binds the original transaction,
  clone, exact aliases and routes in every FIB. Arcana invalidates it
  before the next helper. Updates without verified readback still
  need inspection. Verify restart, cancellation and expiry against
  native interfaces in an offline VM before allowing persistent
  address intent. Boot restoration remains down-only.
- Arcana records retirement before withdrawing the private boot plan.
  A repeated confirmed retirement can finish file cleanup after proving
  that the original clone, its routes and matching IPsec state are absent
  in that VNET. Verify crash boundaries with native VICI and rc boot in an
  offline VM.
- Keep opt-in verified inner address intent in a separate scoped
  record. Replay must be explicit after verifying a fresh targeted
  load, watch, installed child and current clone. Revoke intent
  under the same address guard before withdrawing the plan. Test
  uncertain publication and withdrawal before rollout.
- Exercise actual CGNAT, lost subscriptions, peer restarts and routed
  transit beyond the point-to-point peers. Verify OSPFv3 and BFD across
  the complete Arcana procedure. Keep rollout on hold until the path
  is proven.

#### FreeBSD L3 Geneve fallback

Managed Geneve L3 staging now previews the operation and its inverse.
One safe job verifies the outer FIB, interface FIB and MTU, stages the
inner /31 and /127, and brings up the tunnel. Confirmation can publish
boot intent. The rc service restores it inside a VNET when installed
there. Confirmed removal verifies the clone is down, unnumbered and
unused. The offline FreeBSD lab exercised the staged lifecycle.

Before using this as a fallback, verify that the matching Agent and
rc service are installed in each target VNET and plan the migration
away from any existing rc.conf owner.

### Other work

- Verify the unified WebAuthn sign-in on physical devices: a discoverable
  YubiKey, a phone passkey used locally and from a nearby computer, and
  a non-discoverable security key with an explicitly entered username.
  The PWA now offers one submit button for all of these flows.

- cron, jail-aware (2026-11-20; agent_test:cron_entries, cron_crontab,
  cron_jail; pwa_test:pwa_cron_jail): arcana-cron's read (/etc/crontab,
  the cron.d files, the users' crontabs by crontab -l -u, the host's or
  a running jail's), cron jobs add, delete and replace in Arcana's
  /usr/local/etc/cron.d/arcana or between Arcana's markers in a user's
  crontab by crontab(1), the System tab's cron(8) section, `arcanactl
  cron`.  Done since (2026-11-20, same cases): cron started, stopped
  and enabled from the section (the service-action job, with the jail
  picked; enabled on the host by a commit, as the Services tab does);
  each entry's next three runs (next-run, worked out by the helper in
  the host's or the jail's time zone, its /etc/localtime on the
  helper's standard input, beneath the jail's root); each file's
  variables shown (variable), Arcana's set and unset by the cron job
  (setvar, unsetvar) at the top of its file or just after its first
  marker; cron's log beside the entries (arcana-log's read of cron,
  the jail's log directory). Next-run predictions follow FreeBSD cron's
  -s and -o behavior across offset changes, using cron_dst and cron_flags
  from the host or jail (agent_test:cron_dst, cron_entries). They assume
  the daemon and crontab stay in place across the change. FreeBSD cron
  shows and sets CRON_TZ as an environment variable and schedules all
  entries in the daemon's time zone.
- SSL inspection in jails (the user's rule: every service feature of
  Arcana in a jail too), built 2026-11-19 (docs/notes/ssl-inspection.md,
  Jails; agent_test:sslproxy_jail, sslproxy_rc; console_test:
  sdwan_inspect_jail; pwa_test:pwa_security_tls_jail). Left:
  - Done (agent_test:record_jail; agent_root_test:sdwan_record_jail):
    a vnet jail's cleartext-HTTP reset (a bound MBSF's) logs to the
    jail's own routing socket, which the record now listens on too:
    one socket a vnet jail whose ipfw logs there, made by the helper
    in the jail (rtsock-socket), followed by jailwatch.c, closed when
    the jail goes; entries and events tagged with the jail (the
    record's last/jail in arcana-sdwan, SID 96696).  Done since
    (console_test:sdwan_sen_jail; pwa_test:pwa_sdwan_record_jail): the
    console's SEN says the jail (kept, its CSV's jail column, the
    mail's and Telegram's "Edge: <edge>, jail <jail>"); the SD-WAN
    Security section's record and SEN tables have a Jail column, the
    record sorted and filtered by tbl.c, picked by its jail (the
    hosts' own, "-"); sdwan/record?jail= and its CSV's jail column; the
    host's event log says an sdwan-security event's rule.
  - The host's fwd to a jail of its network's address, and SSLproxy's
    getsockname(2) there, were read from the kernel's path, not tried on
    a real one: the root suite's next round (a jail with an address of
    its own, a client in a vnet jail before it).
- From FreeBSD main (2026-11-19, a8fd8a5a):
  - Done (agent_test:host_kernel; pwa_test:pwa_security_tls_fwd6): IPv6
    `ipfw fwd` was lost on the fast-forwarding path whenever
    net.inet6.ip6.redirect is 0, which Arcana's sysctl hardening sets
    (fixed in fb9969ca61ca, 2026-11-18, at __FreeBSD_version 1600031,
    main's commit 291371).  arcana-host's host says the running
    kernel's version line (kernel-version) and net.inet6.ip6.redirect
    (ip6-redirect); the SSL inspection read says the redirect of the
    network its rules are in (a vnet jail's own).  The console notes,
    never refuses: in the SSL inspection tab beside the rules when IPv6
    is fwd'ed, and in the SD-WAN plan for a host edge given IPv6 fwd
    rules (steering from an _6 table, SSL inspection's), when the
    redirect is 0 and the kernel predates the fix (osreldate below
    1600031, or main-n below 291371, or built before the commit) or
    may (a build of 1600031 with uncertain ancestry: said dimmer).
    The first newer osreldate, 1600032 (c65af38c4f43, 2026-11-27),
    identifies a kernel with the fix. The SD-WAN plan reads an affected
    vnet jail edge's own redirect setting (pwa_test:pwa_sdwan_fwd6_jail).
    A kernel after the fix was tested in the root suite.
  - Done (agent_test:pkg_bootstrap; pwa_test:pwa_pkg_bootstrap): pkg(7)
    takes -j and -r (cad99ff75342).  A jail's packages read says
    whether pkg(8) is in it (jail-pkg, /usr/local/sbin/pkg beneath its
    root) and, if not, whether the host's pkg(7) takes -j
    (bootstrap-jail, its usage's "[-j jail]"); the Packages tab and its
    Install box say so, with a Bootstrap pkg button the admin presses
    (job pkg-bootstrap: pkg -j <jail> bootstrap -y; `arcanactl
    pkg-bootstrap`), or the way by hand with an older pkg(7).  Done
    since (agent_test:pkg_bootstrap, yang_jails;
    pwa_test:pwa_pkg_bootstrap_installs): with a pkg(7) that takes -j,
    `pkg -j <jail> install -y` execs the jail's own pkg(8) and
    bootstraps one by itself (-y) where there is none, so the agent
    refuses an install, upgrade, clean or audit fetch in a jail without
    pkg until it is bootstrapped, saying so; arcana-jails' jail says
    pkg and pkg-bootstrap, and every other Install button for a jail
    (the Security section's plugins, SSL inspection, SD-WAN's needs,
    Mail, the Relay, a network view's plugin, the builder) gives way
    to the same notice and Bootstrap pkg button (pkb-go, a
    pkg-bootstrap job), never pressed by Arcana.  SD-WAN's needs of a
    jail edge install in the jail now (pkg -j), and c-icap's three
    packages as three.
- Found running Arcana on its own hosts (2026-11-18), each worked
  around by ssh:
  - Done (agent_test:services_jail, pwa_test:pwa_service_jail): a
    jail's service by a job (2026-11-19, crowdsec's had been started
    by `jexec <jail> service <name> start` over ssh).  service-action
    and service-config take a jail: the jail's own service(8) runs the
    script (`service -j <jid>`), enable, disable and the variables are
    the jail's rc.conf by `sysrc -j`, put back as they were in safe
    mode; a jail not running and a script it has not are refused.
    A running jail's services are read by
    arcana-services' read action on arcana-jails' jail (the scripts
    and whether each is enabled read by the helper attached to the
    jail, never through a link out of its root), kept by the
    collector and the watcher as the host's, the event service-state
    saying the jail; the Services tab picks the host or a running
    jail, and a jail's page links to its services; `arcanactl
    services -j`, `service -j`.  A jail's stale pidfile is looked for
    in the jail: the probe run by the jail's own sh and rc.subr
    (jexec), the jail's processes and its pidfile by the helper
    attached to it (rc-stale), and Mend pidfile writes it beneath the
    jail's root through no link, refused as on the host. The watcher
    reads a stopped service's pidfile beneath the jail's root and checks
    the process and its jail before refreshing status. The start and
    exit events name the jail (agent_test:services_jail_watch).
  - Upgrading every jail of the fleet by the panel's jobs (2026-11-18),
    all done (agent_test:pkg_watch, packages; pwa_test's Packages):
    - Done: the read of what is pending after an upgrade (ira/packages.c
      do_pkg_upgrade) is `pkg version -U -vRl <`, from the catalogue pkg
      has: the upgrade read the repository just now, or could not, and
      a jail that cannot reach it waits no second watchdog.
    - Done: the silence watchdog knows pkg's phase (exec_set_busy(),
      pkg_watch()).  While pkg fetches, silence past --pkg-idle is a
      stalled download and pkg is killed as before.  Once it has printed
      "[n/m] Upgrading/Installing/.../Extracting", a silence past
      --pkg-idle is a step of the job's trace ("pkg waits on a
      package's script", with what pkg printed last), and pkg is killed
      only once silent PKG_BUSY_TIMES (3) times as long, 30 minutes by
      default, its error saying that the package may be half installed.
      The hour every program has (EXEC_TIMEOUT_SEC) still holds.
    - Done: a running job's read (arcana-jobs job/read, arcanactl job)
      carries each running program's output so far, the last 16 KiB of
      both outputs as they came (ira/live.c's tail, kept past the live
      copy's bound), from the start of a line; the page's raw output says
      "running" for it.
    - Done: pkg's "An error occurred while fetching package" comes with
      pkg's lines before it on standard error (the URL, libfetch's or
      curl's reason), six at most (pkg_error()).
    - Done: beside "Upgrade the jails", the host's lanes and how many of
      its jobs run now; its confirm says both.
    - Done: the host's packages read and refresh name its running jails
      on pkgbase (arcana-packages pkgbase-jail, pkg -j info -q
      FreeBSD-runtime each); the confirm says that their FreeBSD base
      packages are upgraded too.
  - Done (agent_test:agent_pidfile, agent_restart_nopidfile): the
    agent keeps its pidfile its own (main.c own_pidfile()): every few
    seconds (gula/hostwatch.c) and before its restart after an update,
    a pidfile removed, written over or replaced by another file is
    written back with its pid, a `pidfile` fault set and cleared; one
    another arcana-agent holds is left, the fault saying so.  Still
    running 10 s after `service arcana_agent restart`, the restart is
    done by its pid (helper service-replace, ira/update.c): if rc says
    the service is enabled, the daemon is stopped by SIGTERM, then
    started by rc unless rc says it runs; not enabled, the old program
    stays and the log says why.  The fleet workflow's agents step is
    done only once each host answers as the build sent (60 s), failed
    otherwise (console workflows.c).
  - Done (agent_test:services_stale_pidfile, pwa_test:pwa_host_gaps):
    an enabled service rc says is stopped is looked at again
    (ira/services.c svc_stale()): its script read after rc.subr with
    run_rc_command stood in for gives its pidfile and program
    (${name}_program, procname, interpreter, service jail); its
    program's processes where rc looks (jid 0 or its svcj), matched as
    rc.subr matches them.  Running while the pidfile is missing, names
    no pid, or a pid gone or another program's: arcana-services'
    pidfile-stale, pidfile, pidfile-pid, pid the process when alone.
    The page says "running, its pidfile is stale" with Mend pidfile,
    the service-action job `pidfile`, which checks the process again
    and writes its pid (a file of the same mode renamed over; refused
    for a symbolic link, for two processes or none, in safe mode).
  - Done (agent_test:storage_dev, pwa_test:pwa_host_gaps): the mounts'
    read has arcana-storage's dev: devfs-mounts (mount -p -t devfs on
    /dev), hidden (devctl; mdctl with md, vmmctl with vmm, not in
    /dev) and devd (its socket answers).  The Storage page's mounts
    say each, with what to do on the host (no button: a forced umount
    of /dev is the admin's to choose).
  - Done (agent 0.302.0): a job's watched program (pkg) has
    ARCANA_AGENT_JOB=<agent pid>:<job>:<kind> and ARCANA_AGENT_JOB_TITLE
    in its environment and runs in its own process group.  At start the
    agent stops such a group left by a predecessor that is gone
    (SIGTERM, then SIGKILL after 5 s) and lists it as a failed job,
    "stopped: the agent restarted under it".  Stopped, not adopted: a
    process not the agent's child cannot be waited on, read or watched
    for silence, and the job's queue went with the old agent.  It skips
    groups that started this agent (a pkg upgrade that restarts it) and
    groups that left for a session of their own (daemons).
- ipfw's table swap (IP_FW_TABLE_XSWAP) of two `number valtype dscp`
  tables corrupts their values, and a flush of them then panics
  (`Refcount is 0 on kidx`, unref_table_value): a kernel fix, the
  user's.  Alternate marking (PLAN-SDN-YANG 5.5) is refused until then
  (agent 0.292.1, console 0.443.1); agent_root_test:sdwan_altmark_lab
  skips.  The plain-ipfw reproducer is in the arcana-lab VM's
  /root/repro.
- IPFIX export in ng_netflow(4), kernel work and the user's:
  ng_netflow exports NetFlow v5 and v9 only (both hooks at once,
  nothing else); pflow(4) has IPFIX but serves pf.  The flow records
  (PLAN-SDN-YANG 5.6.1, agent 0.292.0) take v9.  An expired flow
  waits in a partly filled export datagram until it fills or the node
  shuts down, with no timer to send it; a flush belongs to the same
  work. NetFlow v9 collectors accept IPv4 and unscoped IPv6 addresses
  (agent_test:sdwan_flowexp, console_test:sdwan_flowexp). The opt-in
  lab case checks UDP delivery over both families. Flow records use ng_ipfw's node in the host network.
  agent_root_test:sdwan_flowexp_lab runs in the VM round (it skips in
  a vnet jail).
- Done (agent_test:archive_large): read and reopen daily archive files
  over 64 MiB. The reader holds one record at a time and the writer
  resumes after the last complete record.
- Done (agent_test:datastores, pwa_test:pwa_plugins_bird): the running
  routing datastore can be read and the BGP neighbour form can commit
  while a live route dump returns ENOMEM. The browser case verifies the
  new neighbour in BIRD's saved configuration.
- Done (agent_test:yang_rc_routes_large, yang_rc_route_apply_large):
  large static route lists round-trip through rc.conf. The kernel apply
  passes changes for hops beyond the first 1,024 to the route helper.
- Done (agent_test:yang_rc_routes_fibs, datastores): a static route
  commit preserves other FIBs' saved routes, including shared prefixes
  and route arguments read from a different rc.conf file.
- Done (agent_test:datastores_route_rollback): a failed static route
  commit undoes only live changes that took effect, skips retry after
  a failed rollback and preserves later edits to the saved routes.
- Done (agent_test:crash_dumps): the bounded kernel-dump list keeps the
  64 highest-numbered dumps independent of directory order. It reads
  the retained headers and tells the caller when older numbers were
  omitted.
- Done (agent_test:native_jailconf_dry_run, native_smtpd_dry_run):
  dry runs exercise jail(8)'s parser and smtpd -n with valid and
  invalid input, checking that the kept files are unchanged. Parallel
  jail.conf previews use separate files, and a failed validation write
  releases its descriptor.
- Done (console_test:drift_nodes): an oversized top-level firewall reply
  yields one too-large drift row with its path and reason. The Console
  keeps the earlier rows and continues comparing subsequent nodes.
  Concurrent drift reads share a synchronized lookup of the origin
  annotation and report the interface origin in both replies.
- The SDN and YANG redesign: docs/PLAN-SDN-YANG.md. Open decisions:
  D-5, D-11, D-12 (D-6 taken: a FIB per vpn-node).
  The datastore engine has candidate and confirmed commits and writes
  Arcana's rc.conf fragment under the safety design in 2.3. Remaining
  datastore work includes live-only edits (2.3.6). See Y-4 for the
  RESTCONF work. Live-only edits need cblink datastore support for
  arcana:live. The current transport defines running, candidate and
  operational.
  The interim family is gone (3.8, 0.238.0/0.336.0): every operation
  is a YANG module's, its task's { } Schema panel showing the
  module's tree.
  For the user: the CORECONF draft's examples number some
  ietf-interfaces items otherwise than SIDS.md.
- MEF 138's SENs of the daemons (agent luxuria/sdblock.c), what is
  left: a PDNS's A and AAAA entries and its No-match are unbound's
  response-ip, which logs only its inform actions (none of which
  answers NXDOMAIN), so they are told by no SEN.
  An Unbound 1.26.2 loopback test logged RPZ response-address matches.
  With those triggers in place of the view's response-ip rules, an
  RPZ Allow on the query name let a blocked address through.
  A No-match Block now generates a catch-all only for address families
  without an explicit catch-all (agent_test:sdwan_forms).
  The log lines read are unbound's, from its source
  (log-local-actions, rpz-log), Squid's in the arcana format, and
  c-icap virus_scan's "VIRUS DETECTED"; only stand-ins wrote them in the
  tests: what a real Squid logs for an ssl_bump terminate is to be
  checked on an edge.
- For Squid URLF denials, the Agent matches the logged host against
  the applied named lists and reports the domain and notification
  category. Applied deny files created before the Console marked
  Quarantine entries report matches as Block (agent_test:sdwan_blocks;
  console_test:sdwan_sfp).
- Squid's DNF events name the Block or Quarantine list that matched an
  internal wildcard and honor the policy's notification selection
  (agent_test:sdwan_blocks; console_test:sdwan_sfp).
- The SD-WAN log watcher reads a replacement log from the start even
  if it has grown past the previous file's offset. Daemon block events
  from a jail carry its name, and the Console looks up the UNI on that
  jail's edge (agent_test:sdwan_blocks, sdwan_jail_proxy_ids;
  console_test:sdwan_jail).
- The Suricata EVE reader also follows replacement files. Alerts from
  a jail name it in the Agent's event and in the Console's SEN
  (agent_test:sdwan_jail_proxy_ids; console_test:sdwan_apply_security).
- MEF 138's model, what stays undone and why (docs/PLAN-119-SASE.md,
  SASE-6): the middlebox for IPsec (no IPsec proxy on FreeBSD) and
  DLP (no engine). The book's conformance rows are to be brought up to
  SASE-6: SEN and SAN, MD+R hashes, DNF's inner wildcards, PDNS's
  CNAME and NS entries and DNS over TLS, DPF's message types.
- The Security section in a jail (agent_test:security_jail,
  console_test:sdwan_apply_security, pwa_test:pwa_security_jail): a
  URL filter (Squid, its c-icap and ClamAV) or an intrusion detection
  (Suricata) runs in a running jail, its files beneath the jail's root
  (/var/db/arcana-security), its programs the jail's own, by jexec;
  one that prevents needs a vnet jail, its divert rules placed in the
  jail's own ipfw (set 25 by set 24, rule 6, `// secids:`), and is
  refused in a jail of the host's network (divert(4) sockets are a
  vnet jail's alone).  Done since (agent_test:security_jail,
  pwa_test:pwa_security_rules_jail): its command socket reached by the
  helper attached to the jail (unix-socket, the jail's path), its
  pcap-log, captures, replays (the jail's Suricata, a capture the jail
  has) and profiling beneath the jail's root; a vnet jail's interfaces'
  offloading read there (ifconfig -j); started again when its jail
  comes back, Suricata and Squid alike (agent_test:security_jail,
  agent_root_test:security_jail_follow): jailwatch.c's EVFILT_JAIL
  tells each jail made and removed to the services that follow jails
  (jail_follow()), and a jail made is waited for until it has settled
  (the interfaces its instances watch inside it, ifconfig -j JID -l;
  none named, one up besides the loopback; 30 s at most) before its
  group's kept list is applied again, a jail not running kept; no
  polling of jail_getv for it; the suricata job, Rules and Sources take
  a jail (its own suricata-update by jexec, /var/lib/suricata beneath
  its root, the rules set for it kept as NAME.JAIL), the page's
  following Runs in.
- SD-WAN's URL filter and IPS at an edge that is a vnet jail
  (agent_test:sdwan_jail_proxy_ids, console_test:sdwan_jail_security):
  the services' Squid with c-icap and Suricata run in the jail as its
  dnsmasq and unbound do, files in /var/db/arcana-sdwan beneath its
  root, the MD+R's hashes its own ClamAV's, what Suricata prevents
  diverted by the edge's own rules (rule 9 in the jail's ipfw), no
  idsfw.c rule; started again from the edge's own kept files when the
  jail is made again (jail_follow(), as the Security section's).  Its
  dnsmasq, unbound and BIRD the same since 2026-11-20
  (agent_test:sdwan_dhcp_dns, sdwan_bird): a jail made that keeps
  their list (sdwan-dhcp@, sdwan-dns@, sdwan-bird@JAIL.json) and runs
  none of them is waited for until the interfaces its forms name are
  in it (a UNI's, a UCS's BIRD's; none named: one up besides the
  loopback), then the list applied again, the files rendered again in
  the jail's /var/run its start empties; an apply at a time each (the
  console's, a start's, a jail followed's).  BIRD's watch still starts
  an instance that does not answer on its file as it is.  rtadvd at a
  jail edge follows by the jail's own rc: rtadvd_enable and
  rtadvd_interfaces in its rc.conf (sysrc -j), its rtadvd.conf beneath
  its root.  Run in a real vnet jail of its own root since 2026-11-20
  (agent_root_test:sdwan_jail_edge_dhcp_dns, _bird, _proxy, _ids; the
  base by read-only nullfs, an epair to the host's side): the base's
  local-unbound answering NXDOMAIN for a blocked name and its block an
  event from its real log, the devenv's BIRD answering birdc on its
  socket, dnsmasq (a DHCP stand-in: a lease to the host's side), Squid
  and c-icap (stand-ins: a fetch through it, OPTIONS answered); each
  started again by itself when the jail is made again.  Suricata's
  rendered YAML is taken by the real suricata -T there; its start on
  the jail's interface is refused in the devenv (no bpf in its devfs,
  no divert) with pcap's reason said, so its alert and its following
  are left for a host with bpf(4).  Left: dnsmasq, Squid, c-icap and
  ClamAV real (none installed in the devenv).
- Each a task of its own, in no order yet:
  - Disaster recovery across Console clusters. Within one configured
    Raft membership, a lagging or empty member can recover from the
    leader's snapshot. Console 0.495.21 preserves the receiving node's
    CA rotation and source-update records. Recovery into a separate
    cluster still needs a decision about whether it replaces the
    original site or coexists with it, and how control of the Agents
    transfers at cutover.
  - Agents in an HA pair on identical hardware and ports, the pair's
    state shared; ipfw has no pfsync, which is pf's: how the state is
    shared is the user's to decide.
- A geneve tunnel's forwarding table: if_geneve keeps one and shows
  no way to read it from userland (no sysctl as vxlan has, no dump
  through netlink); once it does, shown as a bridge's addresses are.
- The alerts' cases (Settings, Notifications; mail-case and
  telegram-case) are named in the page (actions.c, known_cases) after
  the agent's fault types (gula/yalarms.c, kinds[]), by hand, for their
  labels; since console 0.442.2 a type a host's alarm inventory (RFC
  8632) has and the page does not name has a row too, by the host's
  description. Console 0.495.23 reads the alarm inventories on entry
  to Notifications, including a direct link. Other Settings sections
  and the host rollback timer avoid the fleet-wide read. Reentering
  Notifications retries the currently visible hosts
  (pwa_test:pwa_notify_inventory). The last successful inventory
  for each visible host contributes its labels. Removing a host drops
  its unsaved types, even if an older request finishes later
  (pwa_test:pwa_notify_inventory_removed). Settings has a { } Schema panel
  with the generated arcana-console tree (pwa_test:pwa_shell).
- The mesh: agents joined by SCTP associations, each to at least a
  configured number of others (2 unless set), so that the console
  reaches an agent it has lost through one it still has. SCTP only,
  with no fallback to TCP: a blocked or failed association is a state
  to show and to route around. No module is loaded for it and no
  interface made; an agent on a host without `sctp` in its kernel does
  not try until the console tells it to try again. Who the agents are
  and how they are joined is agreed among them with DNCP (RFC 7787),
  from `libdncp`, a repository of its own.
  To be done, in this order:
  - Certificates with a role: joining the events group, which cblink
    admits below the handlers, is not covered; to be closed in cblink
    with the mesh.
  - Arcana's DNCP profile: over cblink on SCTP with DTLS, its own TLVs
    (an agent's name and mesh addresses, when it last heard the
    console), SCTP's heartbeats instead of keep-alives.
  - The mesh listener, the switch and "try again" for each host in the
    console, and the associations drawn on the map and listed, with
    their state, their paths, their round-trip time and their streams.
  - Relaying, and the console falling back to it; the path named by
    the console from the topology the agents hold.
  Not decided:
  - How an agent picks its neighbours, which DNCP leaves open. The
    proposal: the next ones on a ring ordered by node identifier,
    until enough associations work.
  - Whether a node's data carries its signature. DNCP secures each
    hop, not the data: an agent could publish for another until that
    one publishes again.
  - How a relayed session is carried: end to end, the console's own
    TLS session with the agent inside a stream through the relay,
    which only copies bytes; or hop by hop, the relay reading and
    sending on. End to end needs a cblink connection that runs over a
    cblink stream, which cblink has not got, or a bridge through a
    local socket at both ends.
- The console's store_write() got EBADF once, on the descriptor
  mkstemp(3) had just given it (console 0.275.0, on Kore): another
  thread closed a number it did not own.  Looked for again on
  2026-10-28 and not found in the console as it is now:
  - every console_test case under `ktrace -i -t c`: no system call of
    arcana-console or arcana-agent failed with EBADF;
  - every case again, and console_test:churn twenty times, with a
    preload in the console that reports a close(2) or libc's _close()
    of a descriptor mkstemp(3) gave another thread, any close that
    fails with EBADF, and libwebsockets called off the thread of
    lws_service(): none;
  - read: cblink closes a connection's descriptor in cbl_conn_fail()
    alone, once (its state under the lock), on the loop's thread for a
    connection on a loop; its TLS and DTLS BIOs are BIO_NOCLOSE.
    libwebsockets is built LWS_MAX_SMP 1 and the console calls it
    from the service thread only, lws_cancel_service() aside.
  The likeliest cause was Kore's: kore_log() from threads that were
  not the worker queued on the worker's message connection with no
  lock (the 2026-10-22 review), gone with Kore on 2026-10-25.  Seen
  again, store_write() now says which step failed and on which
  number, and does not close a descriptor EBADF says is no longer
  its own; start from that line, ktrace and the preload.
- arcana-sdwan's instances all have their form as the module says it
  (spec, a container of bird-form, dhcp-form, dns-form, proxy-form or
  ids-form) and the text the agent rendered of it as the conf state
  leaf (Suricata's YAML whole is no longer taken), a Squid's c-icap
  file as icap-conf.  The SD-WAN page and the Security page's URL
  filters and Suricata instances fold each instance's form and files
  below its row (sd_inst_fold(), pwa_flows_security,
  pwa_security_jail). Operational reads show rendered files beneath
  the jail's root for BIRD, dnsmasq, unbound, Squid, and Suricata
  (agent_test:sdwan_bird, sdwan_dhcp_dns).
- Done (agent_test:probe_steer_burst, probe_jail_sockets): the
  steering is made again on the prober's worker when a target's state
  changes or a BFD session's, a burst of both in one run (BFD's reader,
  luxuria/sdbird.c, publishes its sessions, then counts its changes
  into the worker's steer_due, gula/probe_engine.c); a jail's echo
  targets share one socket a jail, FIB and family, made by the helper
  in the jail with its FIB set there, and while one is in another
  table than 0 the jail has every FIB's socket of its family kept for
  the replies, as the host does (gula/probe_icmp.c).  Those FIBs are
  the jail's own net.fibs (a vnet jail may have fewer than the host),
  read in the jail by the helper once a jail started (kept by its jid);
  a FIB it lacks is not asked for, nor asked again.
- Done (agent_test:out_of_memory): a request or a job that runs out of
  memory fails alone, "out of memory", and the daemon goes on.
  wmalloc() and the rest serve a malloc(3) that fails from a reserve
  mapped at the start and mark the work (work.c); it runs no program
  more (run_exec()), and its end fails it: each model handler's guard
  (yserve.c) answers ENOMEM and takes an edit back, a job (run()) fails
  and a safe change is undone.  pipe2(2), or a capture's realloc(3), in
  ira/exec.c fails that program alone; the job and terminal tables, the
  live copies, the masks and BIRD's confirmed commit fail their own
  request.  What still ends the daemon: the reserve spent too,
  wcalloc()'s product past SIZE_MAX, poll(2) or waitpid(2) failing
  (EFAULT, EINVAL, ECHILD: a bug), and what fails at the start.
- Faults follow what the agent watches. `agent_test:faults_owners_gone`
  checks cleanup on restart. `agent_test:sdwan_bird_faults` checks a
  missing BGP peer after restart and removal of a faulted instance at
  runtime while another BIRD instance is unreachable. The unreachable
  instance retains its peer alarms. `agent_test:sdwan_ids` checks IPS
  recovery after restart and removal while faulted. The mail watcher
  reconciles every eligible jail. `agent_test:smtpd_watch_jail_gone`
  checks live removal beyond the statistics cache limit and covers jails
  that share the host network. `agent_test:ikeless_lists` checks that
  removing manual IPsec keys clears an open rotation fault.
- The hosts' default for reads stays permit (Settings, AAA, Roles has
  the default for actions alone, agent 0.287.0): read-default deny
  would want a permit of every data node a viewer reads today, and no
  list of the agent's names them (nacm-allow names actions and the
  text leaves); the page and RESTCONF would have to be gone through
  for a viewer node by node first.
- Done (agent_test:services_watch, pwa_test:pwa_service_told): a
  viewer's service read, what the agent last saw (ira/services.c), is
  kept as services start and stop, by one thread on one kqueue(2): a
  running service's main process (rc's status pid, or its pidfile's)
  watched for its exit (EVFILT_PROC NOTE_EXIT). For a stopped service
  with a known pidfile, vnode notifications cover creation, replacement
  and writes on the host or in the jail. Directory changes share a
  75 ms timer. The watcher checks the process as rc checks it before
  refreshing status. The existing checks also run when host processes
  start, each second for three seconds after a start or exit, and every
  15 s. An operator's action keeps what it
  read too.  A change is the event service-state ({service, state,
  pid}), which the page's Services tab reads again on, and a
  workflow's trigger (a service starts, stops).  Left: a service that
  says no pid while it runs and has no pidfile, or has no pidfile
  while stopped, is seen within a minute (its status run every 60 s).
  The same check retries a status command that could not run on its
  previous attempt. It uses elapsed timer intervals even when the
  system clock moves backward (agent_test:services_status_retry).
  Known pidfiles on missing or unwatchable paths and those beyond the
  descriptor budget keep the 15 s polling fallback. Covered by
  agent_test:services_pidfile_late, services_pidfile_reused_root,
  services_pidfile_fallback, services_pidfile_timer_fallback,
  services_pidfile_fd_limit, services_pidfile_effective_ceiling and
  services_pidfile_host_after_jail.
- The kernel message reader (gula/kmsg.c) now matches the longest
  overlap of successive complete snapshots. `agent_test:kmsg_tail`
  checks a repeated 256-byte tail, partial lines and wrap. Identical
  overlapping runs can still hide a write because kern.msgbuf has no
  sequence number. A sequenced reader could distinguish those runs.
- The routing socket record.c reads carries every routing message:
  FreeBSD has no ROUTE_MSGFILTER (OpenBSD's) to have the kernel send
  RTM_IPFWLOG alone; the others are read and passed over.
- To decide (the user's): BIRD that stops answering while a safe
  change waits leaves the unconfirmed file in place, as bird.c says
  ("one that died is not undone after"), so BIRD's next start reads a
  change nobody confirmed.  Safe mode takes an unconfirmed change back
  elsewhere: put the file back here too?

## Verified in a disposable FreeBSD VM

- Native NAT64LSN creation and single IPv6 rule changes passed preview,
  timeout rollback and explicit confirmation in one VNET. Independent
  inventories showed the host and sibling stayed unchanged. Fakes cover
  NAT64LSN agent loss, state use and drift.
- Native ping verified that the global FIB reaches a peer reachable only
  from that FIB and that an explicit subcommand FIB takes precedence.
- A real WireGuard pair passed traffic through UDPspeeder with fresh
  handshakes. Arcana classified the loopback target as local-only and a
  separate remote relay target as remote. Both probes returned replies.

## Not yet run for real

Written and tested with stand-ins only:

- Ping in a jail and a FIB (agent_root_test:ping_fib, pending a
  privileged lab run). The case creates two vnets with one epair and
  checks that Arcana reaches the peer only with the source jail's
  FIB 1. The command nesting is covered by agent_test:troubleshoot_ping.
- Cron run-now in a jail (agent_root_test:cron_run_jail, pending a
  privileged lab run). The case checks attachment, the jail account's
  uid and groups, its home, cron variables and input, and dry-run
  behavior. The stand-in case is agent_test:cron_run.
- Safe ipfw table changes in a vnet jail
  (agent_root_test:safe_ipfw_table_jail, pending a privileged lab run).
  The case observes pending and expired jobs in the kernel table and
  the jail's rules file, then checks that a confirmed entry stays.
- Safe CARP set and remove (agent_root_test:carp, pending a privileged
  lab run). The case checks that expiry restores the live key, skew
  and removed address, with neither key in the job trace.

- The map with a real vnet jail as a node.
- Suricata's packet profiling: the VM's Suricata is the port's, built
  without `--enable-profiling`; packet_stats.log is parsed from its
  format as util-profiling.c writes it (8.0), with files written by
  hand.
- A jail's share of the CPUs and its memory from rctl_get_racct(2).
  The disabled-accounting case ran on the earlier lab VM. Accounting
  is enabled on both current development systems, but their jailed
  users cannot read accounting for their own processes and have no
  visible child jail. The remaining check needs a lab Agent with
  permission to read counters for a disposable child jail.
- SD-WAN still needs lab checks for BFD steering, fullness faults on
  non-ZFS mounts, DHCPv6 at a UNI (dnsmasq's enable-ra), undoing
  rtadvd and dnsmasq setup, SLAAC on a UCS, a UCS in a VRF, and BGP with
  the underlay. The ipfw `fwd` rule for the service's resolver loads,
  but no DNS query has gone through it.
  The aggregate CPU fault was raised and cleared in a disposable
  unprivileged Agent using native `kern.cp_time` samples at ambient
  load. The check changed and restored only the fixture's threshold.
  A disposable Agent's swap sample matched the kernel's `vm.swap_info`
  at 5.915% usage. Lowering its threshold to 2% raised one Major swap
  fault. Restoring the threshold cleared the same fault once.
  `agent_test:history_hold_mem` uses native active, wired, laundry
  and total VM page counts. A crossing shorter than the three-second
  hold raises no event. A sustained crossing raises one Major memory
  fault. A sustained reading more than five percentage points below
  the threshold clears it once.
  A disposable Agent matched the pool capacity from native `zpool list`.
  At 85.756% use, its allocated bytes fell between the native readings
  taken before and after the sample. Its 2% threshold raised one Major
  storage fault. Restoring the 100% threshold cleared the same fault once.
  The regular storage-fullness tests use a stand-in for `zpool list`.
  The storage inventory tests cover unavailable pools, interrupted or
  incomplete inventories, and the alarm hold after restart. Neither current
  development host exposes an eligible writable local non-ZFS data mount.
- The Security section (URL filters, Antivirus, IDS/IPS) without
  SD-WAN, with the real plugins; and in a real jail: Suricata in a vnet
  jail taking what its own ipfw diverts, by pcap in a jail of the
  host's network whose devfs shows bpf(4), Squid and c-icap on a
  jail's addresses (its loopback the jail's first address), freshclam
  run there (service -j).
- Suricata's queue interrupts on a NIC with RSS queues. The current
  development jails expose interrupt descriptions and readable IRQ
  affinity, but none of the descriptions match a visible interface.
  The remaining check needs a lab NIC with interface-prefixed queue
  interrupt names and readable affinity.
- Firefox: the console is tested in headless Chromium only.
- The install offer on a real phone: Chrome's prompt on Android, the
  wording for Safari on iOS and for Firefox.
- A login from an Android app named in web.conf's android block, on a
  real phone: the tests sign as Credential Manager would, with its
  origin (android:apk-key-hash:...), and read
  /.well-known/assetlinks.json, but Android has not been seen to accept
  the file or to sign for the console's rp_id.
- Notifications on a real phone. A message sent with the console's code
  is delivered to headless Firefox through Mozilla's push service;
  Google's service accepts the console's signature, but the Chromium
  build the tests run cannot receive from it.
- `arcana-enrol -s` on a real host and the container image.
- A disposable Console checked the default Arcana release feed on
  GitHub. The public repository had no published releases. The Console
  reported the feed's Not Found response and cached the check without
  advertising a version. With libyang's public GitHub feed selected in
  the disposable Console, the update-status read returned v6.4.13
  and `newer=true`. Chromium displayed the banner and linked to the
  same release URL. A newer release from Arcana's own feed is still
  to verify.

## Verified for real

- Agent 0.352.30 read savecore metadata from two reported FreeBSD
  panics through `arcanactl crashes dumps`. Sanitized copies of the
  published headers retained the panic string, kernel version, dump
  time and status. The inventory returned all four fields and the
  staged file sizes and modification times. Chromium also verified
  the core Console’s System → Crashes table and its info disclosure
  against the staged FreeBSD 12.1 header. [FreeBSD 12.1 info.0](https://lists.freebsd.org/pipermail/freebsd-bugs/2020-April/093685.html) · [FreeBSD 14.1 dump header](https://lists.freebsd.org/archives/freebsd-bugs/2024-December/024583.html)
- HTTP/1.1 and HTTP/2 preserve literal and encoded equals signs in
  Console query values, including a literal percent escape. RESTCONF
  accepts `with-origin` after another parameter and retains the origin
  metadata with `depth` or `fields` (console_test:restconf_paths_tls,
  restconf_write).
- The host page switches a live Agent from TCP to SCTP and back in
  Chromium on the development jail's loopback interface. The test
  checks the saved address, the authenticated session and the active
  SCTP path (pwa_test:pwa_transport_switch, console_test:mtls_sctp).
- A service written as L3NM through RESTCONF alone (PLAN-SDN-YANG
  4.10.1; 2026-11-06, the lab VM as root, console 0.380.0, agent
  0.248.1, the root test console_test:sdwan_l3nm_lab): two vnet jails,
  each an agent's host, an epair(4) their Internet and another their
  UNIs.  The UCS and the edges PUT at `ietf-l3vpn-ntw:l3vpn-ntw` with
  If-None-Match, the service PATCHed with If-Match (a stale tag 412);
  branch's access placed on b's UNI, a free SAP of
  `ietf-network:networks`, by `arcana-console:sdwan/attach`.  Planned
  and applied at `sdwan/plan` and `sdwan/apply`, rc-conf-files
  accepted: gre(4) both ends with their /31 in FIB 1, both UNIs
  addressed in it, hq's static route, kept in Arcana's rc.conf file; a
  ping through the tunnel and one UNI to UNI.  Read back as `ietf-vn`:
  one VN, its member hq to branch, the gre tunnel its underlay, up and
  selected by the edges' probes; as SAP: both UNIs the service's,
  made, op-up, not free.  Exported at `sdwan/document` and PUT back:
  the L3NM node for node as it was, the document the same but its
  version, a second plan making nothing.  Taken away by DELETE with
  If-Match: the jails' addresses, tunnels and routes as before, the
  SAP free again.
- STAMP against two other implementations (PLAN-SDN-YANG 5.1.9;
  2026-11-11, on the loopback, stamp d983c96, agent 0.276.0):
  - teaparty (Rust, GPLv3, 7fb2bde), a full STAMP sender and
    reflector.  Its sender to stampd: the base, an SSID, the
    Timestamp Information, Class of Service, Location, Extra Padding
    and HMAC TLVs each answered, as long as asked, every field as it
    reads them; the authenticated mode verified under a shared key, a
    wrong key dropped and counted.  stamp(1) to its reflector,
    stateless and stateful (told so by the first reply): the base and
    each TLV ours sends answered; its Direct Measurement not known
    (none said, rightly).  Found and fixed in stamp: the TLV flags
    (ours sent U 0 and the reflector left the sender's flags, which
    cancelled out between two of ours; RFC 8972 4 wants a sender's U
    1, a reflector's U, M and I 0 for what it knows), and a Location
    port the reflector leaves 0 taken for NAT.  Theirs: our error
    estimate (scale 32, multiplier 140: 140 s) read as 2.56 s; TLVs
    in the authenticated mode sent without the HMAC TLV RFC 8972 4.8
    asks for (ours marks them I, as the RFC says).
  - twampy (Python, BSD-3-Clause, 885b986), TWAMP Light (RFC 5357
    Appendix I).  Its sender to stampd at 44 octets, stateful: every
    packet answered, delay each way; at its default 22 octets none,
    the 44-octet floor against amplification.  stamp(1) to its
    reflector, either mode asked: every packet answered (it pads the
    reply to 46 octets of its own zeros and leaves the Sender TTL 0,
    TWAMP Light's ways; ours takes them).

## Known limits

- A plain tunnel's STAMP key when one end's pair is made again (agent
  0.277.0): each end derives its key from its own pair and the far
  end's public half, which the console puts in the target
  (`stamp_peer`, `${stamp:SID:IF}` read from the far end's sdwan read
  when the apply runs).  The agent tells a pair made, turned or put
  back as the event sdwan-key (arcana-events' key case); the console
  keeps what each edge's targets were given (sdwan-state's stamp_sent)
  and what each end's half is (from the apply that made the pair, the
  far end's sdwan-key events the SD-WAN manager reads each tick, or its
  sdwan read when its events were never read, its agent started again
  or more happened than it keeps), and an edge given another half than
  the one known has its probes alone made again by the console's own
  apply (apply_console(): the same steps, locks and fencing), said in
  the audit trail with why (console_test:sdwan_apply_stamp_half,
  agent_test:sdwan_key_event).  Until that apply, a tick or two, the
  far end's STAMP fails authentication and stamp-unauthenticated is
  raised. Agent 0.352.33 checks pair files used by authenticated
  plain host tunnels every five seconds. A new or changed X25519
  public half reaches the console through the same event when the
  pair is replaced by hand. Console 0.495.20 retries a failed public
  half read and reads newly referenced interfaces on an existing host.
  It retries a refused apply after a minute. Console 0.495.26
  compares event histories when the Agent supports them and rechecks
  the referenced public halves on a change, including when the
  restarted Agent has already caught up to the previous event number
  (console_test:sdwan_apply_stamp_history).
- libwebsockets 5.1 ends a whole HTTP/2 connection (GOAWAY
  PROTOCOL_ERROR, "Another stream not allowed", lib/sansio/h2/http2.c
  in lws_h2_parse_frame_header()) for a HEADERS frame that would open
  one stream past SETTINGS_MAX_CONCURRENT_STREAMS; RFC 9113 5.1.2 has
  it a stream error, and REFUSED_STREAM tells the client to send it
  again.  A client sends its first requests before it has the server's
  SETTINGS, so with libwebsockets' 24 a browser with more waiting lost
  every new connection; the console allows 100 (web.c, H2_STREAMS),
  what clients take for granted till then.  What would change in
  libwebsockets: there, refuse the stream as lws_h2_refuse_stream()
  does for a full header pool (RST_STREAM REFUSED_STREAM, its block
  decoded into the sink for the HPACK table, its sid recorded closed),
  and drop the same test in __lws_wsi_server_new(); a stream that is
  closing (flushing what waits on the connection, or its completion
  put off behind it) to count no more once its END_STREAM is out.  And
  each new stream queues a window update (lws_pps_schedule()), 50 of
  them at most before it ends the connection with ENHANCE_YOUR_CALM:
  a frame's worth of new streams beyond that would want the window
  given by SETTINGS_INITIAL_WINDOW_SIZE rather than per stream.  Not
  patched here: the port's.

- XPath filters below a host entry are available through `arcanactl get -x`
  and cblink. libwebsockets decodes path escapes before the Console sees them
  (HTTP/2's :path too; lws 5.1 keeps no raw URI): restconf.c finds a
  key's "/" and "," again by the host's schema (key_rest()), but a key
  segment that is also the name of a node below its entry still ends
  the key, and a "," in a key of an entry of several keys is refused.
  An lws option to keep the URI undecoded would end both.

- FreeBSD 16-CURRENT: an interface given an IPv6 address in FIB 0,
  moved to another FIB (ifconfig fib), then destroyed, leaves its
  link-local prefix route (fe80::%N/64) in FIB 0 on an interface index
  that no longer exists (netstat shows "---"); route(8) cannot delete
  it, the index not resolving.  The detach purges the interface's FIB
  at that time, not the one its routes were added in.  The collectors
  show such a route with no interface.  A FIB set before the addresses
  avoids it.  For a kernel fix (in6_ifdetach / rt_flushifroutes over
  every FIB).

- NAT64 (nat64lsn) through a vnet jail answered only with
  net.inet.ip.fw.nat64_direct_output=1: with 0, the translated replies
  are counted as "discarded due to some errors" and go nowhere.  Not
  looked into further.  With the well-known prefix 64:ff9b::/96 an
  IPv4 address that is not global (RFC 1918, the documentation
  ranges) is translated only with allow_private.

- FreeBSD 16-CURRENT, if_geneve: geneve_init() marks the softc
  running (geneve_init_complete()) even when it failed to set up its
  socket, so a failed start is never retried until the interface goes
  down and up again.  The first geneve of a network started by an
  address given to it (SIOCSIFADDR, under in_control) fails so; one
  brought up first does not.  The agent brings a geneve up as it makes
  it, and keeps "up" in its rc.conf line.  For a kernel fix.

- RFC 4364 VPN routes are not written for the control plane: the
  FreeBSD port of BIRD 3 does not build its l3vpn protocol
  (docs/PLAN-119-SASE.md, 119-5).
- IPsec: a FreeBSD kernel bug (sys/netipsec/xform_esp.c): with an AEAD
  cipher (AES-GCM, ChaCha20) and ESN, esp_input adds the ESN high bits
  to the separate AAD only when the SA has a replay window (wsize !=
  0), while esp_output adds them whenever the SA has replay state; an
  SA without a window (sadb_sa_replay 0, setkey without -r) sends an
  ICV over four more bytes than the receiver checks, and every packet
  is a bad authentication. The agent gives every SA a window of 128
  bytes (setkey's -r 128, by PF_KEY since PLAN-SDN-YANG 6.2.1), which
  is right anyway (R47), and then GCM with ESN works
  (agent_root_test:ipsec_sa_vnet); worth a fix upstream (the same test
  on both paths).
- net.inet.tcp.bind_all_fibs (and udp's) is 1 by default in main (a
  change to 0 was reverted on 2026-10-29 and may come back).  Arcana
  reads both ways: the BMP stations listen a port apart per FIB for it
  (gula/bmp.c), but c-icap's place (sdconf.c icap_conf_render) and its
  comment take 0 (nothing in a service's table can bind the loopback),
  and with 1 a service's table could reach a Security-section c-icap
  on the loopback.  To decide: set the value Arcana needs on an edge
  (rc.conf.d), or make the c-icap rendering safe under 1.
- The standard models have no place for a vxlan's or geneve's VNI and
  ends.  ifconfig(8) does not set an ipsec(4) interface's ends from
  addresses that are not the host's, and says nothing (exit 0).
- In a vnet jail, devfs hides bpf, which dnsmasq's DHCP and dhclient
  need; no default ruleset unhides it.  Netgraph in a jail needs the
  jail to allow its sockets (`allow.socket_af`) and the node types
  loaded on the host: a jail cannot load a module.

- The manual GitHub OCI build still needs a native test run and a final
  runtime-image build on a supported FreeBSD kernel and userland pair.
  On the 15.1 runner with the October 16.0-CURRENT image, utilities
  using libcasper failed to fork during the Agent tests. FreeBSD later
  fixed a libcasper fork path. The December CodeQL capture compiled
  Arcana on the 15.1 runner with a newer image and skipped native tests
  by design. A matching 16-CURRENT runner or suitable 15.1 base images
  would allow the full build to be verified before enabling automatic
  publication. Both development jails run 16-CURRENT and lack Buildah
  and Podman. A successful manual OCI dispatch publishes the image.
  [October OCI run](https://github.com/arcana-org/arcana/actions/runs/38156729262) ·
  [FreeBSD libcasper change](https://cgit.freebsd.org/src/commit/?id=d0fd70983b6b93d4a6a4671457619eb34786b38d) ·
  [December CodeQL capture](https://github.com/arcana-org/arcana/actions/runs/47436656296/job/145403436315) ·
  [FreeBSD jail compatibility](https://docs.freebsd.org/en/books/handbook/jails/#jails-host-configuration)

- Arcana stores relay flags in /usr/local/etc/rc.conf.d/arcana_relay
  (0600), beneath the jail's root for a jailed relay. Reads fall back to
  rc.conf, and the next flags write removes the legacy assignment.
  Safe rollback restores the previous flags in the service file.
  Configuration exports include its contents only when secrets are
  requested (agent_test:speeder, relay_rc, config_bundle;
  console_test:speeder; pwa_test:pwa_storage_relay).
  Speederv2 takes the key on its command line.
- The Mail and Relay editors keep a draft when a job in another jail
  finishes, even when a jail and its host share a name. Service reads
  and changes preserve all 255 bytes of a jail name
  (pwa_test:pwa_mail_jail_scope, pwa_relay_jail_scope, pwa_mail_relay_long_jail).
- The Devices page offers an explicit downgrade to host administrators
  for a newer Agent with signed and compressed update support. Settings
  distinguishes known newer, older, equal and unknown Agent versions
  (`pwa_agent_downgrade`).
- The console signs an update's program alone for an agent without
  `signed-update` (zprog.h): the one compatibility the update path
  keeps. It goes once no deployed agent predates 0.284.0.
- The build of the agent runs as `_arcanabuild`, a user nothing else is,
  in its own 0700 directory, root taking the program and the deploy
  key's public half through a pinned directory (agent 0.284.0). A
  console update's `make install` still runs as root in the build
  user's tree, held to the commit fetched (agent 0.285.0,
  tree_unchanged()); what an object directory holds (a `.depend` file
  make reads, among them) is still the build user's.  The staged
  install that would close it: the build user runs `make install
  DESTDIR=<stage>` with `-DNO_ROOT` and a METALOG (install(1) `-U -M`),
  which the tree's makefiles and the submodules' (cblink, jailconf,
  stamp) do not do yet for their own install targets (`beforeinstall`'s
  `${INSTALL} -d`, the rc.d scripts, the page's files); root then copies
  out of the stage through a pinned directory, each name O_NOFOLLOW, a
  path a METALOG line names only, under PREFIX, LOCALBASE's etc/rc.d,
  WWWDIR or the man pages and nowhere else (no absolute name, no "..",
  no link out), modes and owners from the METALOG, no setuid or setgid
  bit at all (Arcana installs none), each program's SHA-256 logged.
  The host keys and the deploy key still sit where the build user
  writes; the directory still outlives the build.
- A security key is asked for its owner's presence, not for a PIN or a
  fingerprint: keys without either still work, and a key found works
  for whoever found it. Removing a registered key revokes sessions
  opened with that key. Sessions opened with another key remain usable
  (`console_test:key_removed`).
- Somebody who can log in can make the console connect to port 443 of
  any host by naming it as a push service's address; the certificate
  must be valid for the name, and nothing of the answer is shown but a
  status and the start of an error.
- Safe `if-set` jobs roll back completed steps after a later command
  fails. `agent_test:safe_if_set_partial` checks live and saved MTU
  restoration after a description is refused, including in a vnet jail.
  Rollback checks that the jail still owns its original ID.
  The interface form leaves the tunnel FIB blank when the agent omits
  it and keeps a reported 0 (`pwa_test:pwa_nettab_ifaces`).
- Safe `sysctl` jobs restore the live value if saving it fails.
  `agent_test:safe_sysctl` checks a refused save on the host and in a
  vnet jail, and a refusal before the live change.
- Safe kernel module tests cover a boot write that takes effect before
  reporting failure and a boot list changed during the live command
  (`safe_kmod_save_after_write`, `safe_kmod_live_list_changed`).
- Shared-network address rollback checks jail identity and reports failed
  lookups while independently restoring the managed file (`address_safe`).
- Safe WireGuard jobs track individual boot assignments, preserve already
  satisfied lists and detect boot settings changed before apply.
  `agent_test:safe_wireguard` checks a failed save on the host and in
  a vnet jail and a boot settings failure after the file was written.
  Cancellation checks that the same jail still owns its ID and root
  before restoring peers, the wg-quick file or boot settings.
  Cancellation preview and rollback check the saved file and the complete
  live configuration independently. The `safe_wg_*` tests cover a changed
  file during save, a later peer, and file edits, mode changes and links.
- Safe interface deletion snapshots all clone variables it removes.
  `agent_test:safe_if_destroy` checks alias restoration, a failed boot
  cleanup after live deletion, and a refusal when a jail's interface
  inventory cannot be read. Boot restoration still runs if live
  recreation fails. Live recreation handles clones with unset tunnel
  endpoints and preserves IPv4 and IPv6 point-to-point destinations.
  Rollback also restores a `cloned_interfaces` removal that took effect
  before sysrc reported failure, and preserves an intervening list edit.
  A failed live destroy restores the clone when the current inventory
  confirms it is gone from the original scope. Live and boot rollback
  both check jail identity before using the original jail ID.
  Clone boot rollback preserves edits to individual interface settings
  made while deletion is waiting for confirmation.
  After a failed unset, it restores only the settings cleanup reached.
  The `safe_if_destroy` and `safe_if_destroy_rc_expression` cases
  check shell expressions in the clone list and interface settings,
  including later edits with the same expanded value.
- Boot-only route rename preserves the route arguments, FIB and list
  position. The `route_rename*` cases exercise IPv4, IPv6, ambiguous
  defaults, occupied names, boot references, failed writes and rollback.
  Static ARP and NDP pairs share this operation. Their later persistent
  updates resolve the selected name by address and zone. The console
  tests submit both kinds of rename over RESTCONF.
- Safe route jobs track live changes and boot writes independently.
  `agent_test:safe_route_persist` checks failed list updates on the host
  and in a vnet jail, a failed deletion, and an unconfirmed rename of a
  route already in the kernel. It also checks list writes and unsets that
  take effect before sysrc reports failure, a rename interrupted on its
  second list edit, and preservation of a later independent assignment.
  `agent_test:safe_route_ecmp` checks timeout rollback of weighted IPv4
  paths and an IPv6 default route in a vnet jail. It covers unreadable
  route lists and overlapping paths at submission and at cancellation.
  `agent_test:safe_route_delete` checks that a gateway-specific delete
  restores the previous metric, weight and source, including on an IPv6
  default route. Ambiguous selectors and incomplete listings are refused.
- Safe interface alias edits restore the live prefix and the original
  boot alias slots independently. The `safe_alias_*` cases cover a
  failed save, a timed-out point-to-point removal, jail replacement and
  a boot-only save. They also check a write or unset that takes effect
  before failure, inherited slots and later independent edits. The
  terminal-slot cases cover inherited defaults, service files in the
  target jail and later aliases past a gap. The sparse-alias cases
  remove and restore one literal alias beyond a gap in /etc/rc.conf,
  preserve neighboring settings and file ownership, and reject
  duplicate addresses or a netif service override on a shifted slot.
- Safe shared-network jail address jobs restore the live address order
  and the edited jail.conf file independently. `agent_test:address_safe`
  checks included files, failed verification and later edits to either
  the live list or the file.
- Safe bridge additions restore the original member state on timeout
  and after a failed member-up command or boot write. The
  `bridge_recovery_*` cases check the live and saved state in a vnet
  jail fixture. `agent_test:geneve_recovery_partial` checks that a
  failed tunnel configuration removes the clone the job created.
  The bridge_recovery_boot_write and geneve_recovery_boot_write cases cover
  sysrc failing before or after it changes the boot file, including a later
  edit to that file.
  The `bridge_noop_*` cases check that timeout leaves VLAN filtering
  and STP as they were when they already match the request.
- The `safe_sysfile_partial_*` cases check that a refused second write
  restores the prior boot setting or the original host or jail
  `periodic.conf`. `agent_test:safe_sysfile_read_failure` checks that a
  safe batch stops before writing to an unreadable configuration.
- System-file jobs retain the old file if its backup cannot be saved.
  A daemon refusal restores the old file or removes a new one. The
  `sysfile_unavailable_backup` and `sysfile_reload_new_failure` cases
  check the files after the failure.
- Safe jail permission jobs roll back saved and live changes
  independently. The `jail_allow_partial`, `jail_allow_undo_file_failure`
  and `jail_allow_restarted` cases cover a refused live update, a blocked
  file restore and a replacement jail with the same name.
  The live rollback also verifies the recorded root of the jail.
- `agent_test:safe_if_state_read_failure` checks that an unreadable live
  up/down state stops a safe interface job before it changes anything.
  `agent_test:safe_if_state_partial` checks the live state after a failed
  command and restores it only when it changed. A refused restore is
  reported in the job result. Rollback checks jail identity even after
  a successful state change that was canceled while unconfirmed.
- The `safe_clone_*` cases check that clone creation restores the
  original boot settings after a failed save or cancellation. They
  cover auto-assigned units, a refused live clone removal and jail
  replacement during failed setup or before cancellation.
  `safe_epair_give_failed` checks the same boot settings when a new
  pair cannot be assigned to a jail.
- Safe vnet moves restore the live assignment and the original saved
  configuration independently. The live inverse also checks the jail's
  original root when a replacement reuses its name and ID. The
  `agent_test:safe_vnet_move` case checks both give and take, plus
  boot entries that already match, a refused save or live undo, a
  replacement jail and an intervening edit. `safe_epair_give_cancel`
  covers removal of a newly created pair and restoration of its host
  bridge setting, including a later edit to that setting.
- IPsec file rollback covers failed removals, failed authentication
  switches and a removal interrupted by an obstructed backup path.
  `safe_ipsec_jail_undo` and `safe_ipsec_jail_confirm` check both
  jails' files and the replacement's daemon commands and IKE session.
  `safe_ipsec_undo_file_conflict` checks that rollback preserves later
  edits, restores the remaining files, and skips the strongSwan reload
  if any file could not be restored. `safe_ipsec` checks that explicit IKE
  termination waits for confirmation of a safe removal, including
  removal of a connection without a saved definition.
  `ipsec_termination_status` covers failures to terminate an IKE session
  after a saved removal, removal with no matching session, and reloading
  the restored configuration after a termination failure during rollback.
- Safe ipfw table jobs restore the boot rules file even when the
  kernel refuses the live undo. `agent_test:safe_ipfw_table` checks
  the file, the live entry and the job error after that refusal. A
  failed module setting rolls back a completed save. Cancellation
  preserves later edits and files the job did not write. The same
  fixture checks live rollback conflicts, an immediate replacement
  before readback, native value formatting, MAC masks and truncated
  listings. The fake VNET case checks the host and sibling jail too.
  IPFW still has a race between the last read and the inverse command.
- Firewall Apply stops before swapping the running rules when the
  staging set cannot be cleared or a staged threat-feed table fails.
  `agent_test:firewall_apply` and `firewall_feeds` check those refusals,
  staged table cleanup, and removal of the load file inside a jail.
  Apply reports which rules are active if the post-swap deletion is
  refused, including after confirmation or rollback. Allocation failure
  before the swap leaves the rules in set 0 in place (`firewall_apply`).
- Safe firewall switches record the live state and the boot settings
  separately. `agent_test:safe_ipfw_switch` checks timeout, a refused
  state read, a refused live undo, and a partial boot write in a vnet jail.
  Rollback checks the original host or jail boot file for each attempted
  setting. The fake sysrc cases cover layered files, inherited and empty
  values, independent edits, and errors before and after a write.
- A newly added firewall rule reports a failed live rollback if its
  rule listing is unavailable. `agent_test:firewall` checks that the boot
  file is restored and the job reports that the live rule could remain.
  It also checks that an expired first addition restores the original
  rules, file mode and boot module settings, and that a refused module
  setting rolls back a kept-only addition. If the file was edited
  during confirmation, the live rule is still removed and Arcana
  reports that the saved file could not be restored.
  `safe_ipfw_modules_failed_save` and `safe_ipfw_modules_conflict`
  check a failed write that took effect, an edited assignment and a
  later override in a different jail boot file. `safe_ipfw_kept_mode`
  checks that a permissions change protects the rules and their modules.
  `safe_ipfw_table` refuses a symlink before the live change.
- Safe CARP jobs check the original jail before rollback
  (`safe_carp_jail_replaced`) and refuse a change when the saved
  aliases cannot be read.
  `agent_test:safe_carp` also checks that rollback restores the boot
  aliases and the prior `kld_list` override independently of a live
  failure, while keeping keys out of the job report.
  The safe_carp_alias_edit, safe_carp_boot_conflict, safe_carp_failed_save
  and safe_carp_jail_layers fixtures check attempted writes in each boot
  file, changes made during confirmation and a failure after writing.
  The safe_carp_boot_guard and safe_carp_boot_address cases check a
  conflicting saved VHID, an expression, an address-shaped pass word and
  equivalent IPv6 spellings in the numbered aliases. These checks cover
  the contiguous alias list, not entries beyond a numbering gap.
- Safe service settings in a jail restore completed writes after a
  refusal and stop before writing if the saved settings cannot be read.
  `agent_test:services_jail` checks a rejected write, a rejected removal,
  and an absent variable removed with no change.
  `services_jail_rollback` covers conflicts with later overrides, a
  write or start that reports failure after taking effect, and a
  replacement jail under the same name.
  Safe jail service jobs record the original assignment in each
  configured rc.conf file. The `services_jail_rc_layers`,
  `services_jail_rc_layer_conflict` and `services_jail_rc_layer_guard`
  cases cover layered removals, independent edits, partial writes
  and refusal when the original jail or assignment cannot be verified.
- Safe host service jobs check the files they installed before undoing
  them, including the ledger in system config mode. The host rollback
  cases cover intervening edits, independent restoration and symlinks.
- NTP and router advertisement jobs support safe mode. They restore
  the previous file, boot overrides and daemon state after cancellation
  or expiry. `agent_test:ntp_safe` and `rtadvd_safe` cover an intervening
  file edit, an absent original file and a replacement vnet jail.
- Failed NTP and router advertisement jobs restore boot assignments
  that took effect before sysrc reported an error. Rollback checks the
  attempted value and preserves an intervening override
  (agent_test:ntp_failed_save, rtadvd_failed_save).
  The check uses the literal boot assignment so an expression can be
  distinguished from its current value.
- Persisted router advertisement jobs preserve automatic interface
  selection on hosts and in vnet jails. With an explicit list, removing
  the last Arcana-managed record leaves other listed interfaces in service
  (agent_test:rtadvd_rc_interfaces, rtadvd_jail).
- NFS server jobs validate flags before changing the minor version.
  Failed writes or restarts restore boot settings and the live and
  saved minor version, preserving intervening edits. Rollback restores
  the daemon and stops mountd if the failed restart started it.
  `agent_test:nfs_server_rollback` and `netstore_jail` cover the host
  and jail paths.
- Safe service starts and stops refuse when the status probe fails.
  If an operator has already restored the original state, rollback
  publishes its scoped status observation to viewers. An unreadable
  status or replacement jail prevents publication
  (agent_test:safe_service_status).
  `agent_test:safe_mode_restore` and `agent_test:services_jail` check that
  Arcana leaves the running service alone on the host and in a jail.
  `agent_test:dry_run` checks refusal of the Agent's own safe stop.
  A jail's service with the same name can still be stopped safely.
- Safe BIRD protocol toggles use BIRD's acknowledgment to record whether
  the enabled setting changed. The safe_bird case checks cancellation
  while a protocol is enabled and operationally down, including a no-op
  enable and a refused undo.
- Safe relay enable and disable restore the original boot override and
  the live state of every affected profile. The speeder_safe_enable and
  speeder_safe_disable_jail cases cover partial failures, unreadable
  status, intervening configuration edits and rollback in a jail.
- Safe relay profile jobs restore the flags, completed rc.conf edits and
  prior live state after a failure or cancellation. The speeder_safe_profile
  case covers a refused restart and service-jail setting, removal of the
  last profile, confirmation of legacy migration and a later flags edit.
- SSH configuration jobs restore completed writes after a failed reload
  or safe cancellation. The sshd_rollback cases cover companion files,
  later edits, original file modes and a replacement jail.
- Safe cron edits restore an unchanged managed file or crontab and keep
  later edits outside an intact managed crontab block. The cron_rollback_guard
  case checks conflicts, failed installs and the distinction between empty
  and absent crontabs. Cron edits reject input beyond the read limit.
- Safe system-file jobs compare the installed file and mode during
  rollback. The safe_sysfile_conflict case covers later file edits,
  refused reloads and replacement jails. Securelevel rollback preserves
  a later override and restores inherited defaults independently.
  The safe_sysfile_rc_original_expression and safe_sysfile_rc_later_expression
  cases cover refusal before the first write and recovery after a partial write.
  The safe_sysfile_rc_layers and safe_sysfile_rc_layer_failure cases check
  that rollback restores only the rc.conf file the job changed.
- Safe sysctl rollback checks the applied kernel value and the saved
  assignment independently. The safe_sysctl case covers normalized
  live values, later edits, unreadable files and failed saves in jails.
- Check partial failures in the remaining safe job kinds.

- Luxuria in the agent is the plugins, BIRD among them (WireGuard's
  `wg` is the base system's and Invidia's); what reaches outside (the
  release check, notifications) is the console's.  A plugin is still
  built into the agent and the page: what makes it one is that it is
  there only where its program is installed.
- The Agent looks up jails with jail_getv(3) and lists them with
  jailparam_get(3). The unprivileged tests preload libfakejail.so and
  set `FAKEJAIL` to a fixture file. The shim answers lookups by name
  or JID and enumerates the fixture in JID order on a `lastjid` walk.
  When it cannot open the fixture file, a walk lists the jails visible
  to the test process (`agent_test:list_names` covers a fixture jail).

## Authorization (console 0.429.0), left

- The SD-WAN document and the L3NM are one for the whole fleet, so a
  user of a tenant is refused them (and the virtual networks made of
  them) rather than shown a part, and so is a token its maker's
  (console 0.434.0).  Tenant-scoped services need a
  design: a document a tenant (its SWVCs, end points and edges among
  its hosts), the shared underlays and the provider's edges between
  them, and who applies what of whose.
- The prefix lists and the threat feeds' definitions are every
  tenant's alike: refused to a tenant's user and to their tokens
  (cnodes.c's T_ALL, console 0.434.0, the tenants plan's T-0.1) until
  they are a tenant's own.
- A cluster's audit trail and SENs/SANs are each node's own, each
  record naming its node: one trail would want appends through the
  log (an entry kind idempotent by a record id).
- The SD-WAN apply renews its two-minute cluster lease in the background,
  including while an agent request waits for a reply. The worker checks
  the lease before starting more work. The schedulers check their lease
  each tick.
- A unix listener's client is known by its uid (console 0.434.0); the
  threat feeds protect addresses, so a local user signing in is not one
  of theirs (`feeds_signin()` keeps IP addresses alone).
- Directory users are fleet-wide (console 0.432.0): a user the
  directory keeps is of no tenant, and a role whose directory group
  has them, with "*" for its hosts, gives them every tenant's hosts.
  The directory design in [PLAN-TENANTS.md](PLAN-TENANTS.md) uses the
  role's own tenant for its LDAP group mapping. T-1.5 depends on the
  tenant-scoped roles in T-1.3. Sign-in would refuse groups spanning
  two scopes. Tenant administrators could map groups under their
  configured directory base. Until then owners should give directory
  groups roles that name their hosts explicitly.
  Sign-in rechecks the role mappings before saving the account or
  opening a session (console_test:ldap_mapping_race).
- Done (console_test:telegram_workflow): workflow history reports a
  Telegram delivery failure without exposing the sender or the chat,
  including when it reads a run saved by an older console.
  The settings test still reports delivery details to the administrator.
- Adding a host whose URI is another's is refused saying so, the host
  unnamed: that a URI is registered is told to whoever may add one.
- Host registry edits, enrolment, moves and transport switches resolve
  the names needed for duplicate checks in a task. The loop checks the
  current host list before saving. A move client that disconnects while
  DNS waits has its tentative listener closed unless that listener
  is already the host's registered destination
  (console_test:host_dns, mtls_move, mtls_sctp, enrol, cluster_enrol).
- Host registry edits, moves, enrolments and notification-token changes
  stage their entries and publish the table only after saving. Failed
  RESTCONF changes preserve the live hosts and ETag. Connection cleanup
  and terminal-change audit events follow publication
  (console_test:host_store_atomic, terminal_mapped, notif_token).
- RESTCONF host edits save in a task under the registry lock. Validation
  can wait for DNS while other host requests proceed. In a cluster the
  leader checks the latest registry and saved access before accepting
  a queued save. A lagging follower can acknowledge the commit, with a
  warning until it applies it
  (console_test:host_store_order, host_dns, cluster_behind).
- Moves, transport switches, enrolment and receiver-token rotation
  save the registry in a task. A saved move finishes changing the
  listeners even when its request disconnects. Cluster enrolment waits
  for its token to be spent in the same task
  (console_test:mtls_move, mtls_sctp, cluster_enrol, notif_token).
- A queued transport-status read resolves the current endpoint by host
  ID and checks access in the same snapshot (console_test:mtls_move).
- Local-agent discovery probes its socket and saves the registry in a
  task. Host reads report the latest observed sampling state while an
  ordered task persists it. Sampling saves release the table mutex
  before waiting for disk (console_test:local_agent, local_same,
  sampling_switch).
- Template, prefix-list and interface-label saves wait for their document
  locks and write in tasks. RESTCONF requests for the same document run
  in order so a read returns the right ETag and a queued edit checks the
  saved version. A template batch checks its final count and publishes
  all changes together (console_test:cyang_template_batch, cyang_pfxlists,
  cyang_labels).
- Plugin-store writes wait for their lock in a task and check the caller
  and If-Match under that lock. Reads can still return the saved object
  and its ETag while a write waits (console_test:console_plugins).
- Plugin enablement waits for its store lock in a task, rechecks that the
  caller is still an owner, and saves a batch of toggles together with
  the latest saved state. A queued edit with a specific If-Match tag
  refuses a peer's intervening change (console_test:cplug_enable_order).
- A deleted user's plugin stores are cleaned up in a task. The deletion
  reply waits for cleanup, which still runs if the client leaves. The
  Console holds the username for that cleanup (console_test:console_plugins).
- Settings edits merge with the latest saved overrides under the store
  lock in a task. The loop applies a successful save before answering or
  moving to the next settings request (console_test:cyang_settings).
- Push subscription edits and expiry after delivery run in order and
  update the latest saved subscriptions under the store lock. A delivery
  removes only the registration it used. Subscription edits leave the
  Console responsive while waiting for the lock (console_test:cyang_push).
- Threat-feed edits and actions wait for the feed lock in tasks. An edit
  checks every change and saves the whole document before queueing work.
  A duplicate table in one batch leaves the saved feeds untouched
  (console_test:feeds, cyang_feeds, feeds_operator).
- A feed whose fetched entries cannot be saved keeps its previous list
  on disk and on its Agents. The Console reports the failure and can
  deliver the new entries after a successful retry
  (console_test:feeds_save_failure).
- A threat-feed refresh checks the saved definition and previous list
  before publishing. A replaced source is fetched without the old
  source's validator (console_test:feeds_source_order).
- Threat-feed cleanup rechecks who uses an Agent table before dropping
  it. It removes entries under the feed lock only while the definition
  is absent (console_test:feeds_recreate).
- A threat-feed table rename keeps the last delivered table until the
  Agent loads the replacement. The Console records and retries failed
  cleanup of the old table (console_test:feeds_rename).
- A failed Agent threat-feed save closes its temporary file and keeps
  the previous entries on disk and in the live table. A retry can save
  and load the new entries (agent_test:firewall_feeds).
- Sign-in addresses used by threat feeds are saved in order in tasks.
  Each save merges with the latest list under the store lock, and the
  Console can answer other requests while the sign-in reply waits
  (console_test:signin_addresses).
- An unreadable sign-in address list survives a login. Threat-feed
  refreshes report the read failure and keep the old list on disk and
  on the Agent until the address list is readable again
  (console_test:signin_addresses, feeds_signins_unreadable).
- A cluster notification for one session reloads that document alone.
  Session reloads keep newer local activity for sessions still in the
  store, and a replicated sign-out removes its session
  (console_test:cluster_session_activity, cluster_catchup).
- Session creation, activity saves and removals run in order in tasks.
  Sign-in and sign-out replies wait for their store changes. A sign-out
  refuses the session locally even while its file removal waits, and an
  activity save cannot recreate a removed file
  (console_test:session_restart, session_refresh, cluster_catchup).
- API token creation, deletion and usage saves run in order in tasks.
  They work from the latest saved tokens under the store lock. Creation
  replies with the new token after the save succeeds. A queued usage
  save updates only tokens still present. Updating a last-used timestamp
  leaves the authorization revision alone. An unreadable token store
  blocks edits and is preserved, including a dangling store link
  (console_test:token_store_order, cyang_tokens, cluster, feeds).
- Key registration, key edits and authenticator counters publish the
  new credentials after saving. A failed removal leaves sessions open,
  and a failed counter save refuses the sign-in or password change
  (console_test:credential_store_failure, key_removed, password_proof).
- Credential writes from requests run in tasks. Sign-in and password
  proofs check the saved key and counter under the same lock as edits
  and removals. Account removal reserves the username while its keys
  are being removed
  (console_test:credential_counter_order, credential_cleanup).
- User, role and group edits save as a batch before publishing access
  changes or removing keys, sessions and plugin stores. Password and
  invitation changes publish only after saving
  (console_test:account_store_atomic, password_proof, cyang_users).
- Account edits, invitation creation and redemption, password saves and
  LDAP role updates run in tasks. Local requests wait their turn before
  preparing a save. Each save checks its account document under the
  store lock. Cluster password setup saves through the log entry that
  spends the setup token (console_test:account_store_order,
  auth_store_order, cluster_setup_race_password).
- The account store preserves deletions of built-in users and roles
  across restart and cluster reload. A replica updates the account
  ETags when it publishes a peer's saved document
  (console_test:account_restart, cluster_account_reload).
- Workflow definition edits are staged as a batch and saved in a task.
  The task keeps unrelated changes, refuses to overwrite entries that
  changed while the request waited, and rechecks the caller before saving.
  A refused batch leaves the file untouched
  (console_test:workflow_store_order, cyang_workflows, authz_workflows).
  Concurrent readers share a background check of the definitions file.
  A successful save publishes its revision before the next queued edit,
  including when the writer disconnects (console_test:workflow_reads_responsive).
- Snapshot transfer starts and stops save in tasks. A start saves its
  record before contacting either host. Progress and stops share the
  store lock, and completed entries leave the history before running
  transfers do (console_test:transfer_store_order, transfers, cluster).
- Workflow runs save their index before starting work. Manual starts,
  approvals, stops and history clears save in tasks, under the same
  store lock as progress. A failed clear keeps the traces, and history
  expiry keeps active runs (console_test:run_store_order,
  workflow_approval, cluster).
- The workflow scheduler releases interval slots when a workflow is
  removed or its interval is disabled. A replacement runs without a
  Console restart even after all slots were used
  (console_test:workflows_every_replace).
- L3NM and SD-WAN document edits save in tasks. They share the services
  store lock with SAP attachments and legacy imports. Reads use the
  saved snapshot while a write waits. L3NM and virtual-network RESTCONF
  tags follow the saved version across replicas. Both write paths
  check the version under the lock (console_test:l3nm_store_order,
  l3nm_mef, l3nm_vn, cluster).
- SD-WAN identity issuance and revocation edit the latest document
  under the L3NM lock in a worker. They recheck access before saving,
  then audit the change and attempt the edge apply. Issuance returns
  the private key in its response only
  (console_test:sdwan_identity_store_order, sdwan_apply_identities).
- SD-WAN Apply plans and starts in a worker. It rechecks access after
  taking the apply lease. State reads return the last committed snapshot
  while a save waits, and a second apply cannot start while the lease
  is held (console_test:sdwan_apply_state_responsive, cluster_apply_lock).
- Manual SD-WAN rekey obtains the shared lease in a worker. The status
  reads can proceed while it waits. The worker rechecks the applied
  tunnel and the caller's access on both edges before starting the
  rotation (console_test:cluster_rekey_lock, cluster_snapshot_lease).
- The SD-WAN apply, steering and rekey status reads load saved state in
  a worker. Health can respond while those reads wait for the state
  file (console_test:sdwan_state_reads_responsive).
- SD-WAN list edits and fetches run off the loop. An edit saves pasted
  entries and removes deleted records in one write. Manual and scheduled
  fetches publish only results whose source and saved record are still
  current (console_test:sdwan_list_fetch_order, sdwan_list_urls, cluster).
- Steering pin and unpin wait for the Agent in a Console worker. The
  Console serializes its pin edits because the Agent replaces the pin
  list. Each request rechecks access to the edge and replies after the
  Agent's result and the audit append (console_test:sdwan_apply_steer,
  authz_sdwan).
- The SD-WAN plan and ledger build in workers, including live Agent
  reads. VN reads and vn-compute also use workers. The RESTCONF data
  root builds its L3NM and VN entries from one saved snapshot.
- The SD-WAN security record, alternate-marking and identity views
  collect Agent replies in workers. The Console checks access again
  before returning the plan, ledger, VN entries, or live SD-WAN views
  (console_test:sdwan_reads_responsive, cyang_sdwan, l3nm_vn_compute,
  sdwan_sen_jail, sdwan_apply_identities).
- Transfer history reads run in a task on the collection, individual
  transfer and RESTCONF root routes. The reply filters against current
  access to both hosts (console_test:transfer_reads_responsive,
  transfer_reads_revoked).
- Prefix Lists loads its saved document in a worker after the request
  enters the document queue. Collection and entry reads, writes with
  an ETag, and the RESTCONF root keep the HTTP loop responsive during
  a delayed filesystem lookup. An edit whose caller loses access
  while waiting leaves the saved document intact
  (console_test:pfxlists_reads_responsive, pfxlists_read_revoked).
  Interface Labels, Templates and template preview and apply also load
  their saved documents off the HTTP loop. Tests cover a held lookup,
  disconnect, stale ETag, and loss of host or template access.
  Other request handlers still need a call-path review for blocking
  document access, including durable writes through store.c.
- The settings mail test waits for sendmail in a task and replies with
  the recipients from that send. Health and settings edits continue
  while the mailer is held (console_test:cyang_settings_actions).
- Settings, interface labels, prefix lists and templates refuse to
  merge into an unreadable or malformed store. The tests cover invalid
  documents, a dangling link and a FIFO (config_store_unreadable).
- Push subscriptions and plugin stores preserve unreadable documents
  on edit. Threat-feed edits check the definitions, state and request
  queue before saving. The worker leaves requests pending while the
  saved state is unusable (cyang_push, cyang_plugins,
  feeds_store_unreadable).
- The Console hashes its selected Agent and reads its version in a
  worker. Concurrent health requests share a probe, and other requests
  proceed while it waits (console_test:agent_health_probe).
- Agent builds save version metadata by program hash before publishing
  the binary. A failed metadata save keeps the previous build. The
  Console reads existing saved builds with a plain version file
  (console_test:agent_build_publish).
- The Console fetches release notes in a task and rechecks the reader's
  access before replying. Cached notes belong to the selected host and
  repository settings (console_test:update_notes).
- The release status cache follows the configured feed. Concurrent reads
  share one HTTPS fetch, and a response from a superseded feed cannot
  populate the cache (console_test:update_feed).
- Cluster setup-token replication and file maintenance run in a task.
  The leader answers health requests while publication of its token
  file waits (console_test:cluster_setup_token).
- The cluster reload timer collects notifications without taking the
  Raft lock. A follower answers health requests while a replicated
  account write waits for disk. Snapshot installation still gates
  requests until the local caches reload, including when a queued
  host write delays the registry reload (console_test:cluster_account_reload,
  cluster_snapshot_io, cluster_snapshot_reload).
- A snapshot without a host registry clears the replica's cached hosts
  and lets the next host edit use the empty registry as its base
  (console_test:cluster_snapshot_empty_hosts).
- SD-WAN notification history scans run in a task and keep up to 500
  matching records in memory. The Console checks access again before
  replying (console_test:sdwan_notice_reads).
- Audit appends use an ordered writer. The HTTP reply waits for its
  append, and audit reads verify the trail in a task after earlier
  appends (console_test:cyang_sdwan).
- CA requests run their file reads and writes in tasks (pki.c,
  console_test:ca_responsive). The console continues to answer while
  an import waits for its key, and refuses other CA changes until it
  finishes.
- LDAP sign-in runs in a task. It reads one settings snapshot and
  releases the copied settings when the attempt ends. The account save
  checks the directory settings under their lock, and sign-in checks the
  published values again before opening a session
  (console_test:ldap_settings_race). A failed group lookup refuses the
  sign-in and preserves the saved roles. A directory reply that the group
  is absent leaves that role unassigned (console_test:ldap).
  Mail and Telegram also read their settings from one snapshot.
- A workflow started by a write token confirms its safe job as the
  token's maker (`hosts_job()`, `console_test:token_safe_jobs`).
- HTTP/2 streams (`h2_streams`, default 100): nghttp2's h2load, which
  sends a first flight whole, has the connection ended by libwebsockets
  from 48 streams at once (its 50 queued window updates); browsers and
  curl pace theirs and 100 pass.

## FreeBSD GRE endpoint changes

- Add an in-place `interface NAME tunnel LOCAL REMOTE` form using the
  existing interface-set job. For example, preview a timed change with
  `arcanactl -n -s -p interface gre0 tunnel 2001:db8::1 2001:db8::2`.
  Validate both outer addresses in the target VNET and give native
  `ifconfig` an explicit address family. Preview shows the old and new
  pair, its inverse, and the named boot assignment that would change.
- Snapshot the clone's index and tunables before changing the pair.
  Read back the native effect and preserve the inner addresses,
  UDP encapsulation, fixed source port, MTU, both FIBs and description.
  On cancellation, expiry or a reported command failure, restore the
  original pair only when readback identifies the same clone and the
  requested change. Report an uncertain or competing change explicitly.
- Publish boot intent on confirmation by replacing only the endpoints
  and their family in the existing FreeBSD interface setting. Preserve
  the other words and unrelated rc.conf assignments. Refuse ambiguous
  boot ownership or concurrent edits.
- Test IPv4 and IPv6 in isolated FreeBSD fixtures, including a UDPENCAP
  tunnel with source port 55000 and MTU 1392. Compare interface index,
  settings and all inner addresses before and after. Exercise a native
  command failure, timer expiry, configuration-write failure and boot
  readback. Verify host and sibling VNET isolation.

## Deferred work

- Keep DNCP integration deferred.
- Prepare a separate rollout for the headless Raft witness. The FreeBSD
  lab exercised two full Consoles and a witness, failover in both
  directions after witness restart, replay of an interrupted snapshot
  installation and write refusal on the minority side of a partition.
  A lagging survivor recovered 144 MiB from a restarted witness through
  a throttled mutual-TLS connection before it took over.
  Existing voters need an approved migration to the fixed membership.
  Confirm one ordered seed and role mapping, an atomic or stopped backup
  of each member, and a private witness directory with a pre-issued
  cluster certificate. Verify recovery capacity on the intended links.
  See the [cluster notes](notes/console-cluster.md) for lab measurements.
- Add a FreeBSD BIND DNS server plugin for Arcana.
- Add jail migration support to Arcana.
- Add a NetBox API integration plugin after jail migration.
