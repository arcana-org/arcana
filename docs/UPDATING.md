# Updating Arcana

The console asks GitHub's release feed every six hours and shows a
banner when a newer version is out; `update_check = false` in `web.conf`
turns that off. It does not replace itself, since it runs unprivileged:

- the container image carries `io.containers.autoupdate=registry`, so
  `podman auto-update` (from cron, say) pulls a newer `ghcr.io/arcana-org/arcana`
  and restarts the container;
- a native install is updated with `pkg upgrade arcana`, or
  `make install` from a newer tree, then `service arcana_console restart`.

Certificates stay valid across updates.

## Console 0.495.67

[Remember this Deck v1](DECK-REMEMBER.md) adds optional owner-selected
durations and full write access. Update the Console and its pairing
stylesheet together. Read-only, temporary access remains the default.
Existing clients keep the original response format. A client must opt
in to v1 and verify the returned scope before saving any grant.

## Agent 0.352.72

The reviewed-start RPC requires a named administrator. A preview lasts
at most 60 seconds and holds a non-owning jail descriptor in a helper.
An agent restart invalidates previews. Submission requires the same
identity, target, generation, JID, expiry and warning. Keep the private
/var/db/arcana-service-start directory across upgrades. After an
interrupted request, look up the original ID and check the service
independently. A missing receipt is inconclusive while a submission
may be in flight. Never automatically resubmit. Alternate-root agents
refuse the RPC. This release alone does not enable Deck dispatch.

## Agent 0.352.71

The service review child closes inherited host descriptors before
attaching to the jail. FreeBSD refuses attachment with an open host
directory, including the private submission directory. The parent keeps
its receipt directory and jail descriptor. This change does not enable
Deck dispatch.

## Agent 0.352.70

The internal service guard now supports durable Start receipts in a
private host directory. Only the first submission of an ID within the
same console, tenant, owner and host can run. Later submissions with
different review data conflict. An interrupted submission stays unknown
until independent inspection. Never delete its receipt to force a retry.
An acknowledgement records the command result. It does not establish
that the daemon is running. Deck dispatch remains disabled.

## Agent 0.352.69

The agent now includes the internal guard for a reviewed Start in one
jail. It holds a non-owning FreeBSD jail descriptor and consumes a review
even when the check fails or a child exits unexpectedly. The first case
requires an enabled native daemon named for its rc.d script, an absent
pidfile and no matching process. Interpreted services and nested service
jails are excluded. The existing service job interface is unchanged.
Deck execution remains disabled pending durable submission and integration.

## Console 0.495.66 and agent 0.352.72

### Deck service approval and capability discovery

Standalone consoles can review a separate grant to start one service in
one named jail. Existing Deck tokens remain read-only. Configured clusters
return HTTP 404 for these routes. Deploy the agent first. Discovery
reports the grant's permissions. Preview must also succeed on the
selected agent before the Deck can offer Start.

1. Send the paired read bearer to `GET /api/auth/device/capabilities`.
   The response gives `scope` (read), `expires` (Unix seconds) and the
   booleans `fleet_read`, `preview`, `submit` and `lookup`. Keep actions disabled if
   discovery fails or the required capability is absent or false.
2. To request separate review, send the same bearer to
   `POST /api/auth/device/start` with a JSON body like
   `{"client":"deck-management","host":"0123ac01","jail":"gw","service":"deckprobe","action":"start"}`.
   The console derives the tenant. The original owner must compare the
   console and code at `/pair`, verify the host name and ID, jail, service
   and remaining lifetime, then approve or deny.
3. Use `deck-management` and the device code in the existing poll or cancel
   request body. Polling also requires the original read bearer. Approval
   can be redeemed once. Keep both credentials out of URLs and logs.
4. Use the separate bearer for discovery and the following JSON POSTs
   under `/api/auth/device/`. Check `scope` is `service-start`, plus the
   tenant (empty for the console fleet), host ID, jail, service, action
   and expiry. Continue using the read bearer for Fleet. Neither bearer
   authorizes general jobs.
5. Persist a fresh random 128-bit submission ID as 32 lowercase hex digits
   before sending `preview` with only `{"submission_id":"…"}`. One preview
   attempt consumes that permission, even if disconnected. Require
   `outcome` equal to `enabled-stopped`. Show the target, JID, agent
   generation, expiry and warning. The warning `start-enabled-jail-service`
   means starting an enabled, stopped daemon in the selected jail. The
   daemon may expose network services. There is no automatic rollback.
6. After explicit confirmation, send `submit` once. Echo `submission_id`,
   `review`, `generation` (decimal string), `jid` and `expires` (integers)
   from preview. Add `"accept":"start-enabled-jail-service"` and
   `"approve":true`. Never put review data in a URL or log. The agent
   checks its generation, the original jail descriptor, service state,
   pidfile and absence of a matching process again. Only supported native
   daemons with unambiguous status qualify. The agent serializes its own
   changes. Keep independent service controllers idle during the review.
7. On a lost response, `lookup_required` or any uncertainty, send
   `lookup` with only the original submission ID. Reauthorize the same
   scope if needed. Receipts are local to the agent and scoped to the
   same console, tenant, owner, host and target. Never retry Start
   automatically, including for `unknown` or `not-found`. A pending
   submission may still complete. `refused` records a failed guard.
   `acknowledged` records a successful command. Check the actual process,
   JID and service status independently. Review restoration separately.

The grant ends at most five minutes after the request. It also requires
the approving browser session, host administrator rights, matching tenant
and a live parent token. Sign out, revoke the paired token in Settings or
restart the console to invalidate the grant. No migration is required.

## Agent 0.352.68

A service preview treats the standard FreeBSD stopped response as a
successful status check. The step still records exit code 1. The requested
start remains unexecuted. Unexpected output or errors still fail the
check. Preview results do not grant permission to submit a job.

## Console 0.495.64

### API token expiration and Settings navigation

In Settings under AAA, choose an expiration when creating a read or
write API token. The default **Never** preserves the previous behavior.
The RESTCONF action `tokens/create` accepts an optional integer `lifetime`
from 1 through 31536000 seconds. Its response and the token list include
`expires` for time-limited tokens. Use the new action only after all
console nodes are upgraded. Older versions can ignore unknown inputs.

Expiration also ends access through a write token's sign-in session.
Existing tokens retain their original lifetimes. Paired Deck grants
remain read-only with their separate eight-hour limit.

Settings keeps its own button when a plugin inserts a launcher in the
sidebar and the console redraws it.

## Console 0.495.63 and Agent 0.352.67

### Troubleshoot packet size and IPFW NAT64

**Follow it** still uses routing and firewall data without sending test
packets. Each direction shows the smallest reported egress MTU and where
it was observed. This estimate can miss smaller links beyond the agents.
An active IPFW NAT64 match marks the translation boundary. Arcana cannot
verify the mapping or infer delivery from the original route.

Upgrade the source agent for **Test PMTUD** and each intermediate agent
whose route MTU you want to see. The source must own the selected address.
Enter the total IP packet size, including IP and ICMP headers. The test
sends a small control echo and, if answered, a no-fragment echo of the
selected size from the same address, jail and FIB. ICMP can follow a
different route from the selected application traffic. Silence alone is
inconclusive. A successful echo tests only the requested size.

## Console 0.495.62

### Trace a hostname in Troubleshoot

Enter a hostname or IP address in either **From** or **To**. For example,
an IPv6 source and a destination name select an AAAA address. An IPv4
source selects an A address. Short names use the Console's resolver and
search domains. A Fleet label must also resolve to work as a hostname.

For two names, the Console takes the first destination address with a
matching source family in resolver order. Each name is resolved once
per trace. The results show the selected addresses and offer alternatives
from up to 16 answers per family. Choose **Trace** beside an alternative
to replace that name with the selected IP and run the trace again.

The RESTCONF `trace-path` operation accepts names in `src` and `dst`.
The result keeps those fields numeric and adds `src_name`, `src_answers`,
`dst_name` and `dst_answers` for named endpoints. Shared links resolve
names again when opened. Agents receive only the selected IP addresses.

Update the Console and web assets together. Existing agents need no update.

## Console 0.495.61

### Scan a pairing code in the PWA

Update the Console and web assets together, including `pair.js`. On the
configured HTTPS origin, an owner can choose **Pair a device → Scan QR
code** if the browser supports camera access and native QR detection.
The browser reads frames locally. Scanning fills the short code only.
Compare both the code and the console address before approving.

If the scanner is unavailable, enter the code or open the pairing link
with the phone's camera app. The camera stops on cancellation, after a
successful scan, when the page is hidden, or after one minute.

## Console 0.495.60

### Discover forwarding jails in Troubleshoot

Enter the source and destination in **Troubleshoot → Packet path**.
Leave **Where to look** empty to include readable hosts and their running
VNET jails. Selecting places restricts the survey to those entries.
The Console reports incomplete discovery at its 64-place limit.

A link-local gateway's zone names the outgoing interface. The Console
looks for the address on the receiving side and uses a matching IPv6
/127 or IPv4 /31 to distinguish parallel links. Equally likely interfaces
stop the trace with an ambiguity warning. The path predicts forwarding
using the agents' current route and firewall checks. No probes are sent.

Update the Console and web assets together. Existing agents support this
change.

## Console 0.495.59

### Pair Arcana Deck or enroll a FreeBSD host

Update the Console and its web assets together. On a standalone Console,
sign in as an owner and choose **Pair a device** or open `/pair`. Compare
the HTTPS origin and short code on both displays. Check the requested
access and, for a host, its name, advertised address and port before
approving. Deny any request you did not start.

Requests expire after five minutes or a Console restart. A Deck gets
read-only access for up to eight hours. Revoke it under **Settings →
API tokens**. Host enrollment instead uses a single-use CA enrollment
credential. Configured clusters do not support either flow.

Build `arcana-enrol` with `DEVICE_PAIRING=yes` or enable the FreeBSD
port's `DEVICE_PAIRING` option. This requires libcurl 7.85 or later with
TLS and asynchronous DNS. Existing token enrollment remains available.
For example, to enroll a host without starting its service, run

```sh
arcana-enrol -P -n lab -H host.example -p 4310 https://console.example
```

## Console 0.495.57

### Manage bhyve guests from a device

Select the device in the Console and open **Virtualization** next to
**Jails**. The tab lists the device's Arcana-managed bhyve guests and
published images. Viewers can inspect both lists. Changes require the
administrator role on that host. An older agent may be unable to report
inventory. Check the agent version before treating a missing list as
an empty one.

This Console update works with Agent 0.352.66. It needs no agent
restart on devices already at that version. Deploy the Console and its
web files together, then reload the page. The [walkthrough](USING.md#virtualization)
covers image selection, creating a guest and verifying boot. The host
requirements in the next section still apply.

## Agent 0.352.66 and Console 0.495.56

### Poudriere images and bhyve guests

Update the agent and `arcanactl` together to use the new job and
inventory operations. On the target amd64 FreeBSD host, provision
Poudriere with a registered FreeBSD amd64 build jail and the host
permissions needed by its `image -t usb` command. For guest execution
the host needs hardware virtualization, a FreeBSD `bhyve` with `-M`
support, and `vmm` available to the agent. Place trusted bhyve UEFI
firmware at `/usr/local/share/uefi-firmware/BHYVE_UEFI.fd`. Budget space
for Poudriere's working files, the published image and each guest disk.
The build jail needs an amd64 kernel, UEFI loader and GPT boot files.
Poudriere uses the base image utilities and its configured storage.
The private `builder-images/host` registry and `vms` directory sit
beside the agent's history configuration. Image builds and guest
changes require host administrator clearance. A deliberately jailed
agent needs `allow.vmm` and a private devfs ruleset exposing
`vmmctl`, the parent directories and its own `vmm/arcana-bhyve-*`
and `vmm.io/arcana-bhyve-*` instances. Keep PCI passthrough off.
The agent's jail configuration is separate from the CLI's `-j`
request scope.

For a registered build jail named `amd64-build`, preview the image job
and queue it. Use the job number printed by the queue command in place
of `JOB_ID`, then confirm the image is listed. A preview can return
success with a `would fail` note. Resolve that preflight finding
before queuing the job. Use `arcanactl job-cancel JOB_ID` if you need
to stop an image job before publication begins.

```sh
arcanactl -n poudriere image jail=amd64-build name=lab-image size=4
arcanactl -q poudriere image jail=amd64-build name=lab-image size=4
arcanactl job -w JOB_ID
arcanactl poudriere images
```

The size is in GiB. `jail=` selects a Poudriere build jail. Run the
commands against the host agent without `-j`. Create the guest with
512 MiB of memory and one vCPU, start it and check its status. The
agent supports up to eight guests, with 1–4 vCPUs and 256–4096 MiB of
memory per guest.

```sh
arcanactl -n bhyve create name=lab-vm image=lab-image cpus=1 memory=512
arcanactl bhyve create name=lab-vm image=lab-image cpus=1 memory=512
arcanactl -n bhyve start name=lab-vm
arcanactl bhyve start name=lab-vm
arcanactl bhyve status
```

The guest uses a private copy of the published disk and has no network
interface. Running state reflects observation of the monitor and VMM
instance. Check for `booted: true` to confirm that Arcana saw the
FreeBSD/amd64 banner and login prompt. Use an image with serial console
output and a `ttyu0` getty, such as the default `onifconsole` setup
when the guest uses the serial console. An agent restart can
rediscover a supervised guest.

The agent refuses changes if it cannot verify the ownership record,
disk or monitor. Have a host administrator compare the private record
and disk with the observed monitor and VMM instance before choosing
a recovery action. Preserve the disk and any running instance while
ownership is uncertain.

To retire the guest, stop it and remove it. Stop is a hard power-off.
Remove deletes the guest disk. The image remains available for other
guests.

```sh
arcanactl -n bhyve stop name=lab-vm
arcanactl bhyve stop name=lab-vm
arcanactl -n bhyve remove name=lab-vm
arcanactl bhyve remove name=lab-vm
```

## Console 0.495.55

Set `event_syslog = true;` in the Console's `web.conf` to send a local
`local0` summary for recognized Arcana events newly retained from HTTPS
subscriptions. Each summary includes the validated host ID, event
number and kind. Delivery is best effort. An identical consecutive
event in the same Console's per-host journal produces no new summary.

## Console 0.495.54

### Headless Console witness

Build all three members with `WITH_CLUSTER=yes` or the port's
`CLUSTER` option. Maintain the same ordered member list and witness
designation in each `web.conf`. Compare all three configurations
before startup. The first member is a full Console
and supplies the seed documents. The witness needs a private data
directory, the public cluster CA, and an issued Console node
certificate and private key. It starts the Raft transport and durable
writer. Browser traffic, agent polling and schedulers run on the full
Consoles.

Before updating a witness cluster, back up the configuration and
member data, and keep each member with its original membership, log,
snapshots and certificates. Plan a coordinated upgrade over the same
cluster protocol before restoring writes. Switching an existing voter
list to witness mode is a separate migration. Do not delete Raft
state or start a witness-mode directory as a standalone Console.

Verify both failover directions with an acknowledged test record that
the survivor has not received, restart the witness from its existing
data directory, and check the minority refuses writes. See the
[witness tutorial](https://arcana-org.github.io/arcana-docs/install/witness.html)
and [lab measurements](notes/console-cluster.md#isolated-freebsd-checks).

## Agent 0.352.65

### Save and replay transit interface addresses

Use safe `route-address -p` with the IPv4 /31, IPv6 /127 and link-local
address. In the CLI put `-p -s` before `ipsec`. Confirmation saves the
verified addresses in the private `conf.d/.arcana.intent.REQID` record for
that exact transit plan. Without `-p`, address changes are live only.
Use the matching `route-unaddress` with `-p` to remove the saved tuple
on confirmation. A confirmed withdrawal of the transit plan also
withdraws its saved addresses.

Boot restores the interface down and unnumbered. After verifying the
boot clone, confirm a fresh targeted load, install the child and confirm
the current endpoint watch. For a managed VNET, supply `-j JAIL` on
each command. Then preview and explicitly confirm replay.

```sh
arcanactl -n -s ipsec route-replay transit internet ipsec7 reqid 77
arcanactl -q -s -W 90 ipsec route-replay transit internet ipsec7 reqid 77
arcanactl job JOB_ID
arcanactl action jobs/job JOB_ID confirm
```

Replay verifies the scoped plan, current clone, load receipt,
installed child, watch and all FIBs. It applies only the saved addresses
and stages the same inverse as a live address addition. An address fence
or uncertain intent publication requires inspection before replay.
Pin the reviewed `--ipsec-owner` scope and verify both peers before
advertising transit routes.

## Agent 0.352.64

### Resume interrupted transit address setup

Preview the same safe `route-address` with the original VNET, interface,
connection, child, reqid and all three addresses. If the preview reports
`verified IPsec address checkpoint`, submit it with `-q -s -W 90`.
Arcana repeats its checks, runs the remaining helpers and waits for
confirmation. Cancellation or expiry restores the original down,
unnumbered interface when the inverse verifies.

The checkpoint binds the completed step to the original watch transaction,
clone receipt, IPv6 state and relevant routes in every FIB. Arcana also
verifies the installed ESP child before continuing. Keep the watch and
private address record in place. Arcana invalidates
a checkpoint before the next helper. If a helper may have run without
verified readback, inspect the clone, installed child, aliases and routes
before resuming service. After a helper starts, interrupted removal and
rollback also require inspection. Boot restore continues to leave the clone
down and unnumbered.

## Agent 0.352.63

### Persistent evidence for new transit clones

A new `route-transit` clone records creation intent in the private
comment-only `conf.d/.arcana.clone.REQID` file before the bare create.
Arcana records the observed clone index after verifying the random
description, reqid, MTU, FIBs and down, unbound state. Keep the plan and
its receipt in their original private configuration tree. Use a separate
tree for each VNET. New managed plans require their matching receipt for
endpoint updates and targeted control.

An interrupted create can leave a raw or configured interface and a
receipt without a published plan. Wait for any outstanding helper,
then inspect the receipt, plan, actual interface, all FIBs and installed
IPsec state. An incomplete receipt cannot authorize adoption or removal.
Do not edit the receipt or tag to make an interface match.

For a new opt-in boot plan, the one-shot helper requires the previous
complete receipt and an absent interface name and reqid. It records the
fresh down clone. A clone originally created with exclusive delegation
can then qualify for retirement after a fresh confirmed load and a
verified unload through the same running agent and daemon. Existing
plans use their previous rules. The receipt confers no authority to
resume a connection already loaded in strongSwan.

Managed transit clones record a prepared address transaction before
any address helper can start. If Arcana is interrupted at that point,
preview and resubmit the same safe `route-address` or `route-unaddress`
operation with the same canonical addresses. Arcana checks the original
watch registry, clone receipt, interface state and routes in every FIB
before retrying. The reissued job uses the usual confirmation timer.
An `addressing-` marker means a helper may have started and requires the
inspection described below. For a managed clone the Agent also keeps a
private `.arcana.address.REQID` record next to the plan. This record
blocks address changes from another watch registry while the job is
unresolved. Targeted stop, unload and retirement also refuse the
outstanding change. Wait for any helper to finish before inspecting the
interface, then renew the watch through the original registry. A
verified address change or inverse is required to clear the record.
Complete or recover pending edits before downgrading.

### Finish an interrupted transit retirement

Before destroying a verified idle clone, `route-retire` writes a private
`conf.d/.arcana.retire.REQID` record and withdraws its staged plan. While
the record exists, boot skips that reqid and Arcana refuses to publish
another plan for it. Keep the record in place if confirmation fails.

After verifying both peers, preview recovery using the original connection,
child, interface, reqid and VNET. Keep the approved `--ipsec-owner` scope
and digest of the original plan.

```sh
arcanactl -n -s ipsec route-retire transit internet ipsec7 reqid 77
```

If preview reports `finish file-only retirement`, queue the same operation
with `-q -s -W 90`, inspect `arcanactl job ID` and confirm it separately
with `arcanactl action jobs/job ID confirm`. Before removing any files,
Arcana checks that the old clone name and index are absent, no route in any
FIB refers to that index, and the VNET, watch, daemon and kernel inventories
still match the recovery checks. Recovery can also remove verified saved
addresses when the original staged plan and clone receipt remain in place.
An address record found after the staged plan was withdrawn requires
inspection.
A clone that still exists, an occupied index or conflicting state requires
inspection. Keep boot intent withdrawn and retain the record during that
inspection.

## Agent 0.352.62

### Managed L3 Geneve fallback

Use a numeric Geneve unit and safe mode to stage an L3 fallback.
Supply both FIBs and the two inner addresses explicitly.

```sh
arcanactl -n -s -p -W 90 -j edge geneve geneve8 stage id 63 \
    local 198.51.100.11 remote 198.51.100.12 fib 0 tunnelfib 1 \
    mtu 1420 inet 192.0.2.4/31 inet6 2001:db8:8::2/127
```

Replace `-n` with `-q` to queue the stage and test the link before
confirmation. Read its status with `arcanactl job ID` and preview
the inverse with `arcanactl -n job-cancel ID`. Confirm explicitly with
`arcanactl action jobs/job ID confirm` to record ownership. A synchronous
submission or `arcanactl job -w ID` confirms as soon as the job is ready. With `-p`, the `arcana_geneve` service reads the record at
boot after ordinary interfaces have been configured. A VNET managed
from its parent needs the matching agent and rc service installed
inside that VNET for boot restore. Existing rc.conf owners block
managed persistence.

Use `arcanactl -q -s -j edge geneve geneve8 destroy` on a down,
unnumbered and unused managed tunnel. Confirm the job to withdraw boot intent and
remove the verified clone. If destruction reports an uncertain result,
the retiring record prevents recreation at boot while the operator
checks the live interface.

Install the matching Agent, CLI and `arcana_geneve` rc service together.
A managed tunnel owns its persistent settings. Legacy `geneve ... set -p`
refuses to add competing rc.conf settings, and boot defers restoration
while a safe Geneve operation holds the scoped lock.

## Console 0.495.53 and Agent 0.352.61

**Device → System → Boot environments** lists ZFS boot environments on
FreeBSD hosts and shows which one is running or selected for boot.
The panel and `arcanactl bectl` support create, rename, delete, and
default or one-time activation. Activation leaves the running system
up. Rename and delete require an unmounted environment with no active
or boot selection flag. Use `arcanactl -n bectl` before a change to
check its prerequisites and see the native command.

## Console 0.495.52 and Agent 0.352.60

Rename a listed boot route with
`arcanactl -n -F 1 route keep add 192.0.2.0/24 name edge4`.
Remove `-n` to save the change. The console offers **Rename** under
kept routes. A RESTCONF `arcana-jobs:submit` change has this form.

```json
{"route":{"destination":"192.0.2.0/24","fib":1,"verb":"keep","persist":true,"route-name":["edge4"]}}
```

Omit the gateway. Arcana preserves the route arguments and list position.
It compares destinations numerically, including separate netmasks and
prefix lengths. Equivalent IPv6 spellings in the same FIB count as
duplicate routes. It refuses unreadable or ambiguous destinations,
occupied names, shadowed assignments and detected shell references. Use an explicit IPv4 or IPv6 /0 when
both families have a named default. The boot edit has no confirmation
timer. A failed save attempts to restore the original assignments in
reverse order. If restoration fails, inspect the reported key before retrying.
External scripts and indirect shell references require manual review.

Use `arcanactl -n neigh rename 192.0.2.2 name edge4` for a static ARP
or NDP pair. The neighbour job adds the rename verb and a one-element
pair-name list. Update the agent and client together before using this
form. Interface, jail and service profile names also identify runtime
objects and are outside this boot-only operation.

The global `-F` now selects the ping routing table. An option after
`ping` takes precedence, including `-F 0`.

An individual live IPFW add preview under a custom boot script compares
the ordered set 0 text without parsing the old snapshot. The candidate
still goes through the native parser. Preview and safe add require
an enabled set 0 and the complete ordered listing through the default
rule in set 31. Safe add checks that every rule sharing the requested
number can be replayed exactly. Choose an unused number if any peer
fails that check. A concurrent change in any set stops rollback before
it can reorder rules. Review the live listing if the job reports that
it could not undo the change. Full apply retains its validation.

Preview a live NAT64LSN creation with
`arcanactl -n -s -W 300 -j edge ipfw set 1 nat64lsn demo create prefix4 192.0.2.0/28`.
An equivalent job uses `verb=nat64lsn` and the argument list
`demo create set 1 prefix4 192.0.2.0/28`. Omit the set for set 0.
The agent compares all ordered rules and the NAT64LSN inventory across
sets. It refuses a collision, an incomplete read, a stateful destroy or
replacement, and safe persistence. Only the log and allow_private flags
are supported alongside the prefixes. Inspect the job before confirming
it. A failed or interrupted creation with uncertain ownership requires
manual review. Avoid concurrent writers. The kernel has no atomic
compare-and-delete for these checks.

Safe creation requires a rollback helper that can watch the agent before
the create runs. The agent arms the helper only after verifying the exact
new object and unchanged rules. If the agent dies while confirmation is
pending, the helper immediately rechecks the original VNET, rules,
inventory and state activity before attempting removal. Review the
target manually if the agent died before arming, the helper also died,
or a check failed. The watch does not survive a reboot.

In **Firewall → NAT**, preview a live NAT64LSN create on the selected
host or VNET. Leave the rollback interval blank for the default, or
choose 10 to 3600 seconds. Review the addition and timer, then submit.
Press **Confirm** in the activity dock to keep it. Opening a job from
another client under **Jobs** leaves its rollback timer running. The
agent attempts rollback on expiry, cancellation or orderly shutdown.

To repair a **local copy** containing IPv6 extension header descriptions,
run `arcanactl ipfw repair-ext6hdr < snapshot > candidate` with a fresh
output path. Compare the files. This offline filter only translates known
display labels on add lines and never submits a job. Arcana now uses the
same conversion when replaying listed rules.

Underlay monitor reads report `local-only` when the target is loopback or
the probing host or VNET owns the address. Missing means unknown.
For a local WireGuard relay, enter the remote relay address in Overlay
Quality. The view shows handshake age separately.
Its remote charts require a probe identified as remote. Existing monitor settings stay in place.

## Agent 0.352.59

Use `arcanactl -n job-cancel ID` to check a pending WireGuard rollback.
The agent checks the complete `wg showconf` output and the saved file
separately before restoring them. A later peer change, including a roaming
endpoint, can prevent a full sync. Review any reported conflict in the
target jail or host. Unchanged parts can still be restored.

## Agent 0.352.58 and Console 0.495.51

### GRE over UDP and UDPspeeder

Install the agent, CLI and `arcana_relay` rc script from the same
revision in each participating host or VNET. The agent binary updater
installs the executable alone. Keep an existing relay running during
the software upgrade. Adding the first named profile sets
`arcana_relay_plain=YES` when the unnamed relay is running or enabled
at boot. The agent refuses the transition with the old rc script or
an overlapping listener.

Use `udpencap udpport 49152` on GRE creation when the target's high
ephemeral range includes 49152. The receive port is 4754. With `-p`,
Arcana keeps the settings in `rc.conf`. Use `net interfaces` to read
the kernel settings and `speeder conf ... fib=N` to select each
relay's routing table. Check the local handoff FIB separately from
the IPv6 relay path. With `net.inet.udp.bind_all_fibs=0`, the
handoff must reach the FIB of the kernel's GRE receive socket.

Before reinstating an older relay script, remove or move the named
profiles if the unnamed relay still needs to start at boot. The
older script starts only the named profiles when their list is set.

## Agent 0.352.57

### Inspect interrupted IPsec address changes before resuming the watch

Before changing any live transit address or interface flag, the agent
suspends the matching endpoint watch in its private registry. A verified
confirmation or complete rollback clears the suspension. Preview leaves
the file unchanged. The suspension covers both `route-address` and
`route-unaddress`, including the period awaiting confirmation.

If the agent exits during the change or cannot verify its inverse, the
interface may still be up and partially numbered. A later endpoint move
must not reconnect this partial configuration. The agent refuses further
address changes and automatic endpoint updates on this binding. Other
registrations remain usable.

1. Identify the original host or VNET and wait for any outstanding
   helper to exit. Check the interface index, reqid, MTU, both FIBs,
   installed child, tunnel endpoints, aliases, IPv6 flags and routes.
   Do not assume the last command completed.
2. Reconcile any partial configuration under exclusive control. Keep
   transit out of service until its state is verified. The agent does
   not infer ownership of individual aliases after a restart.
3. Once safe, use `ipsec route-unwatch` on the exact binding and confirm
   a fresh `ipsec route-watch` against the verified installed child.
   Recheck the endpoints and preview the next address change.

Ordinary watch rows keep their previous format. A suspended row adds
a final `addressing-` field with a random transaction identifier. Older
agents reject a registry containing this field. Finish or recover any
pending changes before downgrading. Never delete the marker by hand.

## Agent 0.352.56

### Endpoint monitoring is required for transit address changes

An agent started with `--ipsec-watch 0` or unable to start its watch
worker refuses both `ipsec route-address` and `ipsec route-unaddress`.
A saved watch can survive a restart. On its own it cannot safely authorize
bring-up, including restoration after a cancelled or expired removal.
Existing addresses and registrations are left alone. Restore endpoint
monitoring and verify the installed child and watched endpoints before
retrying either operation.

After a one-shot boot restore, check that the new interface is down,
unbound and unnumbered with the approved reqid, MTU and both FIBs.
A stale registration blocks `route-load`. Verify the exact old binding
before confirming `route-unwatch`. Then follow the targeted load and
initiation sequence below and confirm a fresh `route-watch` before
adding addresses. If the parent is already loaded or ownership is
uncertain, stop and reconcile it before issuing control commands.

The boot helper and the running agent are separate processes.
`route-retire` requires the creating agent's in-memory proof. After
verified withdrawal, `route-remove` can revoke the plan and its boot
request while leaving the restored interface in place.

## Agent 0.352.55

### Keep staged transit out of the strongSwan loader

New `ipsec route-transit` plans use `conf.d/arcana.route.REQID.vici`.
The standard `include conf.d/*.conf` excludes the plan. Its body consists
entirely of comments, so even an accidental wider include cannot load
a staged responder. Arcana still rejects unsupported include trees.
Only a separately confirmed `route-load` can publish the reviewed plan
to the selected daemon. Keep all other connection loaders disabled during
control. A separate full reload can withdraw a VICI-loaded parent.

Preview the exact staging command with `-n -s`, including the intended
`-j` and `-p` choices. Review its scope, selectors, identities, endpoint
addresses, reqid, MTU and FIBs. Preview shows the `--ipsec-owner` argument
for the resulting file. Verify the lowercase SHA-256 against the complete
file after staging. The agent must already have that delegation when it
creates a clone to qualify for guarded retirement. The digest binds
the agent to a plan. It does not establish trust or exclude other writers.

Upgrades leave existing files untouched. Older transit `.conf` files
remain visible to the ordinary loader, even with `start_action = none`.
Inventory them before startup or reload. Legacy boot restoration, watches
and guarded file removal remain available. Targeted control requires a
new private plan. Arrange verified withdrawal of the old parent and child,
revoke its watch, then remove the old reservation and preview a fresh
plan. Never rename a file or strip its comment markers to activate it.
A conflicting file with the same reqid blocks publication and boot.
An existing watch cannot follow a plan across formats. Ordinary
`route-stage` and `route-prepare` child overlays still use `.conf`.

## Agent 0.352.54

### Retire an agent-created transit clone

`ipsec route-retire` removes a dedicated transit clone and its staged
file on confirmation. Choose `route-remove` for file-only withdrawal.
Confirm `route-unaddress`, `route-unwatch`, `route-stop` and
`route-unload` first, using the withdrawal sequence below. Start the
agent with the exclusive `--ipsec-owner` delegation before staging.
The running agent must have created the tagged clone and verified a
successful unload through the same VICI daemon. If a clone known to
this process is replaced, the agent refuses both retirement and a new
load on the replacement.

```sh
arcanactl -n -s ipsec route-retire transit internet ipsec7 reqid 77
```

Use the original `-j JAIL` selection for a VNET. Queue with
`-q -s -W 90` for separate confirmation with `arcanactl job -w ID`.
Preview and cancellation before confirmation leave both resources in
place. At confirmation, the clone must be down, unnumbered and idle,
with the recorded scope, index, description, reqid, MTU, FIBs and tunnel
endpoints. A renewed watch or competing configuration blocks retirement.
The agent checks the staged file, kernel SAD and SPD, and routes in
every FIB.

Retirement authorization is held in the agent process and tied to the
daemon it used for the unload. Keep exclusive control of the interface
name through confirmation because the checks and destruction are separate
operations. An ambiguous destroy requires manual recovery. Inspect the
live interface, staged file and kernel state before attempting restoration
or another change.

## Agent 0.352.53

### Single-parent IPsec control on FreeBSD

Upgrading does not load, start or change a tunnel. The new control
commands are disabled by default. Do not enable them on a shared
strongSwan control plane. The examples below describe an isolated lab.

Stage the dedicated parent with `route-transit` as described in 0.352.52.
A trusted operator must verify both public-key identities, distinct from
the GRE identities, mutual trust and endpoint selection. Reserve the
fixed reqid outside the daemon's dynamic allocation range. Verify the
effective include tree, disable automatic route installation, and ensure
the dedicated VNET has one writer for the connection. Loading makes a
responder reachable even with `start_action = none`. In 0.352.53 and 0.352.54 the
file is also visible to an independent startup or configuration reload.
See the 0.352.55 section for new plans and legacy withdrawal.

The optional agent argument is `--ipsec-owner host:HEX`, or
`--ipsec-owner jail/NAME:HEX` for a managed VNET. HEX is the lowercase
SHA-256 of the complete reviewed file, including the marker, boot line
if present, whitespace and final newline. Only one delegation is accepted.
Use the default local VICI socket and a root-owned charon. The option
records an operator decision about exclusive access, trust and allocation.
There is no VICI atomic create-if-absent operation. A concurrent loader
can overwrite state between inspection and mutation.

Use the same tuple on each side. Preview one step at a time with
`arcanactl -n -s ipsec VERB transit internet ipsec7 reqid 77`.
With `-q -s -W 90`, inspect the queued job and confirm it separately
with `arcanactl job -w ID`. A successful preview reserves nothing.

1. Use `route-load` on the responder, then the initiator. The agent
   verifies the exact staged file, idle clone, loaded identities, kernel
   state and a current local certificate reporting one dedicated SAN and
   a private key. It queries public metadata only. It cannot establish
   mutual trust from one peer. Confirmation sends a single VICI
   `load-conn` with one child, `policies = no` and the fixed reqid.
2. Use `route-initiate` only on the side with a fixed remote endpoint.
   It starts the child immediately. Cancellation or expiry requests
   termination by verified numeric IKE ID only if the original daemon,
   IKE, child, ESP pair, unrelated state and idle interface still match.
   An uncertain acknowledgement or replacement blocks that inverse.
3. Confirm `route-watch` on both peers. Check the installed endpoints
   before bringing either interface up. The watch follows endpoint
   changes independently of address management.
4. To withdraw, first remove dependent routing, then use
   `route-unaddress` and `route-unwatch` on both peers. Confirm
   `route-stop` on one peer and verify absence on both. Confirm
   `route-unload` separately on each peer. Stop and unload do nothing
   before confirmation. Neither attempts to recreate a terminated SA.
   Use `route-remove` only to withdraw the file and boot request.
   The down clone remains.

The agent checks daemon process identity and VNET, unrelated connections,
policies, IKE and child IDs, ESP SAD, SPD and both address families in
each FIB across control changes. Unstable or unsupported inventories can
block a step. Keep the operator in the recovery loop. If the agent or
charon restarts, the receipt for that load is lost. The agent refuses to
adopt a loaded parent or infer the omitted settings from its name.
After a lost response, inspect the daemon, kernel, GRE service, clone,
pending job and source file on both peers before another action.
Never replay a load or terminate an IKE by name to resolve ambiguity.

### Live dual-stack transit addresses

After a dedicated `route-transit` child is installed and its endpoint
watch is confirmed, preview live numbering in that network stack.

```sh
arcanactl -n -s ipsec route-address transit internet ipsec7 reqid 77 \
    inet 10.77.0.0/31 inet6 2001:db8:77::/127 linklocal fe80::1/64
```

Select a VNET jail with `-j JAIL`. Supply all three literal addresses.
The IPv4 point-to-point destination is the other address in the `/31`.
The IPv6 `/127` must be in `2000::/3` or `fc00::/7`. Use a nonzero
host address in `fe80::/64` and let the agent supply its interface zone.

The interface must be administratively down and RUNNING with no IP
addresses, IPv6 disabled and automatic link-local assignment enabled.
The job sets the three live addresses and checks IPv6 duplicate address
detection. The agent verifies the watch, installed ESP tunnel, interface
index, reqid, MTU, both FIBs, outer endpoints and address ownership. It
checks both address families in every FIB for overlapping non-default
prefixes and unexpected routes through the interface, then verifies the
connected routes created by the kernel.

Use `-q -s -W 90` for separate confirmation. Inspect the live interface,
its connected routes and `arcanactl job ID` before confirming with
`arcanactl job -w ID`. To remove the exact configuration, use
`route-unaddress` with the same arguments while the watch and installed
child still verify. Withdraw dependent routes first. The job removes the
addresses, brings the interface down, disables IPv6 and enables
automatic link-local assignment. These jobs apply to the live interface.

A failed, cancelled or expired job attempts to restore the verified
prior address and interface state. Restoring addresses after a removal
requires a fresh check of the watch and installed child. An unexpected
address, route or interface change can block undo. The rollback state is
held in memory. After a refused inverse or an agent interruption,
inspect the interface, watch, installed child and every FIB before
retrying or repairing the configuration. After a reboot, verify and
enroll the restored interface before numbering it again.

`agent_test:ipsec_address_job` exercises dry run, conflict in a different
FIB, rollback after an address write reports failure, confirmed addition
and removal, cancellation of removal, and refusal when an address
prefix has drifted. `agent_test:ipsec_transit_gate` checks that both
commands require a matching watch.

## Agent 0.352.52

### Opt-in boot restoration for a new transit interface

A newly created FreeBSD `ipsec` clone may initially report reqid zero.
The agent now distinguishes that successful read from a failed ioctl.
Configured tunnels still require the exact nonzero reqid.

Use `-p` only with `route-transit` and an explicit new interface, MTU
and both FIBs. This preview does not load or start the connection.

```sh
arcanactl -n -p -s ipsec route-transit transit internet ipsec7 reqid 77 \
    local %any remote 192.0.2.9 \
    local-id transit-a.invalid remote-id transit-b.invalid \
    local-ts 0.0.0.0/0,::/0 remote-ts 0.0.0.0/0,::/0 \
    mtu 1380 fib 0 tunnelfib 2
```

Confirmation publishes the boot request and the dedicated IKE together
in one private file. The `arcana_ipsec` rc script runs after `netif` and
`ldconfig`. The agent and script must be installed in the target network
stack, including inside a VNET jail. The helper expects the standard
swanctl directory and an existing top-level `include conf.d/*.conf`.
For a nonstandard agent `-5` directory, set `arcana_ipsec_swanctl_dir`
to the same absolute path in the target stack's rc configuration.
Shared-stack jails are excluded. `arcana_ipsec_enable=NO` disables the
boot helper. Existing unmarked files never request restoration.

The helper creates only missing, down, unbound interfaces. It checks all
boot requests before creating any clone and refuses competing claims.
It does not edit `rc.conf` or start strongSwan. An error does not block a
separately configured daemon from starting. A new interface index needs
fresh enrollment. The agent refuses to update endpoints if the MTU
or either FIB has drifted from the boot request. If restoration fails,
inspect any reported retained clone. For an inactive, unloaded transit
parent, `route-remove` can revoke an unchanged boot file even if the
interface and reqid are absent. It never destroys a confirmed interface.

Keep deployment gated on distinct usable identities for both peers, an
exclusive owner for connection changes, and disjoint reqid allocation.
A fixed child needs a single instance. Review
[strongSwan's automatic reqid allocation](https://docs.strongswan.org/docs/latest/config/strongswanConf.html)
before selecting a static ID. The agent does not alter global allocation
or route settings. Verify global policy separately with `setkey -DPg`.
FreeBSD creates per-interface policies when tunnel endpoints are bound.
Check their interface names and reqids with `setkey -DPt`. An unfiltered
policy dump combines both scopes. See the [deployment checks](TODO.md).

## Agent 0.352.51

The new `ipsec route-stage` can add one child to an existing IKEv2
parent without editing its file or installing a marker. It requires an
existing `ipsecN` with the matching reqid. The parent must have explicit
IKE identities and be present both on disk and in strongSwan. The main
`swanctl.conf` must include `conf.d/*.conf` once at top level. See
[strongSwan configuration files](https://docs.strongswan.org/docs/latest/swanctl/swanctlDir.html)
and [section merging](https://docs.strongswan.org/docs/latest/config/strongswanConf.html#_including_files).

Preview a disjoint pair of selectors with this command.

```sh
arcanactl -n -s ipsec route-stage edge routed ipsec7 reqid 77 \
    local-ts 10.0.1.0/24 remote-ts 10.0.2.0/24
```

For dual-stack transit use `0.0.0.0/0,::/0` explicitly on both sides and
a separately selectable parent without sibling children. Use `-j JAIL`
for a VNET. Replace `-n -s` with `-q -s -W 90` for separate confirmation.
Check `arcanactl job ID` before `arcanactl job -w ID`. Until confirmation
there is no new file. Cancellation, expiry or a change to the source
inventory leaves the pending change unpublished. A confirmed job creates
only `conf.d/arcana.route.77.conf`. After revoking any watch and stopping
the child, `route-remove` can remove the unchanged file on confirmation.

If the numbered interface does not yet exist in the target VNET, use
`ipsec route-prepare`. It runs the same parent and selector checks as
`route-stage`. Specify the MTU and both FIBs, including zero. Preview
both interface commands and the proposed child with

```sh
arcanactl -n -s ipsec route-prepare edge routed ipsec7 reqid 77 \
    local-ts 10.0.1.0/24 remote-ts 10.0.2.0/24 mtu 1380 fib 0 tunnelfib 2
```

Replace `-n -s` with `-q -s -W 90` to create the interface down and
unbound. Inspect its random description and `arcanactl job ID` before
`arcanactl job -w ID` publishes the child file. The interface stays down.
The operator handles reload, activation and boot persistence. Arcana
leaves `rc.conf` alone. A later `route-remove` leaves the interface intact.

Cancellation or timeout removes the clone only while its index,
description and settings match and it remains down, unbound and free
of addresses, referring routes and active strongSwan children. The kernel
does not lock the interface across the checks and deletion. Avoid concurrent
interface and routing edits. A refused rollback or agent crash
can leave a clone behind. Inspect it before manual cleanup. See the
disposable FreeBSD lab results under [route-based IPsec](TODO.md).

### Dedicated IKE for dual-stack transit

Use `ipsec route-transit` to stage a **new** parent when narrower GRE
selectors would overlap a full-range child. This form requires the same
existing top-level `include conf.d/*.conf`. It never adopts a parent,
rewrites an existing child, reloads the daemon or installs a route.

```sh
arcanactl -n -s ipsec route-transit transit internet ipsec7 reqid 77 \
    local %any remote 192.0.2.9 \
    local-id transit-a.invalid remote-id transit-b.invalid \
    local-ts 0.0.0.0/0,::/0 remote-ts 0.0.0.0/0,::/0 \
    mtu 1380 fib 0 tunnelfib 2
```

Omit the final three settings together for an existing interface with
the same reqid. At most one endpoint can be `%any`. A responder can use
a fixed local address and `remote %any`. The two explicit DNS-style IKE
identities must differ from each other and from the corresponding IDs
of all other connections and active SAs. Unrelated peers may also have
literal address identities. Ambiguous identities block publication.
The daemon must already have suitable credentials on each peer.
Arcana adds no keys, certificates or trust settings. A preview cannot
prove that authentication will succeed.

Confirmation publishes the dedicated IKEv2 parent and its only child
as one file. It specifies `unique = keep`, `auth = pubkey` on each side,
a fixed reqid, `policies = no` and `start_action = none`. Once loaded,
a responder can still accept a connection. See the
[strongSwan connection settings](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html).
Keep rollout on hold. The
[daemon's connection listing](https://github.com/strongswan/strongswan/blob/master/src/libcharon/plugins/vici/vici_query.c)
does not establish the child's effective policy settings, configured
reqid or absence of a global kernel route. A matching installed ESP
child is required for synchronization. `route-remove` requires this
dedicated parent to be unloaded and its SAs gone. It leaves the interface
in place.

While a reserved or generated route file is present, the agent blocks
legacy IPsec edits that require a global reload in that VNET. It also
blocks legacy up/down operations on the protected names, including an
inverse requested after the reservation appeared.

### Configuration checks and endpoint watches

The scanner accepts a restricted, multiline configuration with a single
definition per parent, ordinary local and remote authentication blocks
and simple sibling CIDRs. It refuses references, nested includes, unsafe
files and ambiguous definitions. The check covers the selected configuration
directory only. It cannot detect other configurations loaded via an
alternate path or verify both peers. Do not mix this mode with a reserved
include for the same reqid. File changes leave the daemon alone. An outside
reload can consume a confirmed file. Keep the parent, identities and
configuration path stable until removal.

Endpoint updates are opt-in for an existing `ipsecN` interface and
managed child include. Loading the configuration and bringing up the
child are still outside these jobs. Generated overlays are checked
against their source tree again during synchronization and enrollment. Keep rollout on hold pending the
[remaining IPsec work](TODO.md). No connection is enrolled on upgrade.

Preview enrollment with `arcanactl -n -s ipsec route-watch edge routed ipsec7 reqid 77`.
Use `-j JAIL` for a VNET jail. Both IKE identities must be explicit and
the matching ESP tunnel must already be installed. For separate
confirmation, replace `-n -s` with `-q -s -W 90`. Check the initial
endpoint change before confirming with `arcanactl job -w ID`. Cancellation
or timeout attempts to undo that change and leaves no registration.

Confirmed watches persist in the host's private
`/usr/local/etc/arcana/ipsec-watch.conf` (up to 32 entries). The agent
checks at startup, every 30 seconds by default, on host address and
PF_KEY notifications and on strongSwan IKE and CHILD_SA events.
The agent subscribes in each enrolled VNET. Events trigger fresh SA
reads. Their contents never supply addresses. If the event stream fails,
polling continues while the agent tries to reconnect. Use
`--ipsec-vici off` to rely on polling and kernel notifications.
Set `--ipsec-watch 0` to suspend checks and
new enrollment. Use `--ipsec-watch-file` to select a different host file.

A scoped helper verifies the interface index, reqid, MTU and both FIBs.
A missing FIB in the interface listing counts as zero only if the kernel
reports zero. A changed index blocks confirmation or endpoint rollback.
The agent records the index in the digest of the last verified endpoints.
An independent tunnel edit or change of index, jail root, IKE identities
or managed include, or an interruption between a tunnel change and
saving its digest suspends
updates for that registration. Inspect the live tunnel and installed SAs
before resuming. Before editing the include, syncing manually, removing
the child or enrolling again, confirm `arcanactl -s ipsec route-unwatch edge routed ipsec7 reqid 77`
with the original jail selection. This removes only the host registration,
even if the jail is offline. The live endpoints stay in place.

## Agent 0.352.50

The new `ipsec route-add`, `route-remove` and `route-sync` jobs work with
operator-managed IKEv2 connections, including dynamic `%any` endpoints.
These jobs alone are insufficient for unattended deployment.
The remaining prerequisites are tracked in the high-priority IPsec
section of [TODO.md](TODO.md). Updating Arcana leaves existing configurations alone. Before use, reserve
a unique child name and fixed reqid (1–16383), prepare the matching
`ipsecN` interface and add the marker file and child include described in
`arcanactl(8)` on each peer. Check inactive configurations separately.

For routed IPv4 and IPv6 transit, use a dedicated connection without
sibling children. Check that each peer selects it by distinct IKE
identities. Overlapping GRE selectors can match during negotiation
regardless of the local reqid or `policies = no`. Preview the explicit
dual-stack pair with a command like this one.

```sh
arcanactl -n -s ipsec route-add edge routed ipsec7 reqid 77 \
    local-ts 0.0.0.0/0,::/0 remote-ts 0.0.0.0/0,::/0
```

For separate confirmation, replace `-n -s` with `-q -s -W 90`. Inspect
the include and `arcanactl job ID` before `arcanactl job -w ID`. After
confirmation the owner can reload and initiate just the new child.
Check GRE and routed SAs on both peers through rekey. Arcana installs no
routes. The owner must stop the dedicated child before staging removal
and reload after confirmation.

Run `arcanactl -n -s ipsec route-sync edge routed ipsec7 reqid 77` to
preview the live endpoint change. This command runs once. For automatic
updates see Agent 0.352.51 above. Verify the endpoints,
FIBs and MTU independently. Use `arcanactl -n job-cancel ID` to preview
rollback. Cancellation or timeout attempts to restore the previous file
or endpoints if the job's result is still in place. Compare the final
state against the original and check the job for conflicts. The timer
does not survive agent restart. After activation the owner must also
reverse any daemon changes and verify the SAs.

## Agent 0.352.49

Safe, persistent CARP jobs check the numbered boot aliases and module
list before changing the live interface. Use `arcanactl -n -s -p carp`
with the intended action to preview the boot changes. Cancellation,
timeout and failed saves restore only the assignments the job attempted
in each file. Later edits are preserved and conflicts reported.
A conflicting saved VHID or an assignment that cannot be restored
safely prevents the change.

## Agent 0.352.48

Safe IPFW rule and table jobs now track each required module setting
in the boot file they changed, even when sysrc reports a failure after
writing. Rollback preserves later edits and reports conflicts. It
leaves the module settings in place if the saved rules or their
permissions have changed. The saved rules path must be a regular file
or absent. A symbolic link stops the job before the live change.

## Agent 0.352.47

Safe IPFW table jobs verify additions against the native response and
the live entry before saving. Cancellation and timeout preserve a
changed entry or a newly populated table and report the conflict.
Rollback still checks the saved rules independently. A safe add or
delete requires a readable table listing within the 1 MiB limit.

## Console 0.495.49

The dashboard opens a single settings dialog for the selected widget.
Its title and the **•••** button name the widget. Only **Add widget**
lists other panels. Status refreshes preserve unfinished size edits.

## Agent 0.352.46

The kernel log reader checks the full overlap of consecutive reads
after the ring wraps. This prevents a repeated 256-byte tail from
hiding a new message when the earlier context distinguishes the two.
The reader retains one prior snapshot and uses temporary matching
space on wrap. No configuration changes are required.

## Console 0.495.48

In **Dashboard → Edit layout**, neighboring widgets now move as you
drag or resize a panel. They fill available space beside it or below
it. Escape cancels the current drag. Use **Add widget** to bring in a
hidden panel. Each widget’s **•••** menu offers width presets, exact
width and height, and **Remove widget**. Removing a panel closes gaps.

**Save layout** stores visibility, sizes and positions together in this
browser for the current user and fleet. **Cancel** discards all three
changes. Existing layouts and widget choices load automatically.

## Console 0.495.47

Choose **Dashboard → Edit layout**. Drag a panel header to move it or
its bottom-right corner to resize it. Each handle also accepts arrow
keys. Panels snap to a 24-column grid with 32-pixel row spacing. A
panel you move takes priority and overlapping panels move down.
**Compact** closes vertical gaps. **Configure widgets** shows or hides
panels.

**Save layout** keeps positions and sizes for this user and fleet in
this browser. **Cancel** discards the draft. **Reset layout** followed
by **Save layout** restores the earlier size presets and default order.
Narrow displays stack saved panels in reading order outside edit mode.

## Agent 0.352.45

Safe IPFW table jobs check that the saved rules still match what the
job wrote before restoring them. A later edit is reported and preserved.
Rollback still attempts the live undo independently. A failed boot
module setting after a save now triggers rollback too.

## Console 0.495.46 and Agent 0.352.44

Dashboard widget settings now include width and height. Link quality
and Routing neighbors start at half width and stack on small screens.
OSPF shows the ready count alone until you set a target.

`arcanactl monitor` now returns a summary. Use `monitor after SECONDS`
for samples newer than a Unix timestamp. Use `monitor after 0` for the
previous full read, which can exceed the reply limit.

Preview a rule with `arcanactl -n ipfw add NUMBER RULE ...`. For a VNET
jail, select it with `-j NAME`. Safe additions check the ordered rule
listing after the change, at confirmation and after rollback.

For a custom boot script, `-s ipfw managed-add` appends one rule to
an explicitly prepared include only after confirmation. See
arcanactl(8) for the required header and boot integration. The script
and the whole-ruleset file stay untouched. A full Apply is a separate
operation. Inspect `-n ipfw apply` first. A custom boot policy and
occupied staging set now require separate acknowledgments.

## Console 0.495.45

The Kyua case browser now builds with Emscripten. The search uses
`strcasestr()`, whose declaration needs the GNU feature macros.

## Console 0.495.44 and Agent 0.352.43

Source updates retain the start and end of long make output in the
operation trace. Select the failed make step to see its final lines,
or open **Raw output** to see everything the Agent kept.

## Console 0.495.43

The Dashboard routing widget compares established BGP sessions with the
configured peers reported by BIRD. Set an expected OSPF neighbor count in
the widget to compare it with the number in Full or 2-Way state.

## Console 0.495.42 and Agent 0.352.42

Developer Mode adds a Kyua suite browser, netperf benchmarks and FreeBSD
source builds. Upgrade both components to use case selection, benchmarks
and builds. Arcana builds from the selected host's existing /usr/src as
its dedicated build user. The host's checked-out source must be readable
by that account. Objects and the pkgbase repository live under the
Agent's build directory.

## Console 0.495.41 and Agent 0.352.41

Console owners can create organizations, invite their initial device
administrators, and assign devices under **Settings → Access →
Organizations**. Existing tenant names appear in the list. The initial
administrator receives access to every device in the organization.
Console-local Agents stay in the platform fleet. Publishing shared Agent
binaries with **Build only** requires a Console owner and a platform
device. Organization administrators can install and restart their Agents.
Poudriere repository cleanup removes the published catalog when clearing
packages, including an empty repository left by an earlier cleanup.

## The page and the installed app

The page keeps its files in the browser, through a service worker, so
that it opens without a network. It looks for a newer set on the
console whenever it comes back into view, which for the app installed
on a phone is every time it is opened, and every half hour while it
stays open. When there is one it takes it and loads itself again; there
is nothing to reinstall. The new files are fetched from the console
itself, past the browser's own cache.

## Updating the console from the repository

Console owners can change the Git repository, branch or tag, build key,
agent binary and release feed under **Settings → Update**. The Console
saves its overrides in its data directory and applies them immediately.
Reset a field to restore its startup value from `web.conf`.

The same settings can be read with `GET` and edited with `PATCH` at
`/restconf/data/arcana-console:settings` using an owner session. For
example, send this body as `application/yang-data+json`.

```json
{"arcana-console:settings":{"agent-source":"https://github.com/arcana-org/arcana.git","agent-ref":"main"}}
```

The settings endpoint also manages Console session policy, WebAuthn
display name, notifications and other application settings. The Console
reads its listener addresses, TLS key paths and sign-in origin at startup
from `web.conf`.

### Automatic updates

In **Settings → Update**, choose Agent updates, Console updates, or both,
then review and save the workflow. Set its interval in the workflow editor.
The schedule runs as its author and records each run in **Workflows**. A
source update runs when the configured repository has a different commit.

The Agent step checks the source commit and builds and installs the Agent
on each managed host that still needs that commit. A newly added host or
a failed install is picked up on the next run. Hosts need the source build
dependencies and the build user described below. The workflow updates
Agents before restarting the Console when both are selected. A container
deployment can use the image's existing Podman registry auto-update.

### Installing the complete Agent from source

Use **Devices → Reinstall Agent → Install and restart** to build and install the Agent on a host
from the configured repository. This installs the Agent's rc.d scripts
and supporting components with the program and then restarts the Agent.
The host's `rc.conf` and Arcana data remain local to the installation.
**Update binary** sends the signed executable and can bootstrap an older
Agent that does not yet support source installation.

To request a complete Agent installation through RESTCONF, invoke the
host's `arcana-console:console-update` action with
`{"agent-only":true}` in its input. For private repositories, confirm
the Git server's SSH key on the target host before scheduling an update.

### Manual Console update

With a repository set (`agent_source`, under **Settings → Update**), the header
of the host the console runs on, the one added by its local socket
(`unix:/var/run/arcana-agent.sock`), has **Update console**. The agent
there clones the repository, builds all of Arcana as the build user
(`_arcanabuild`, below), runs
`make install` as root over what is installed (the console's module,
the page, the agent and the tools), and restarts the `arcana_console`
service and then itself, `arcana_agent`: the console and the agent of
one host are of one version, and read each other. Updating by hand,
restart both too. The agent the console then sends to the other hosts
is the one installed with it, unless one a host built for it is newer.
The page reconnects by itself, still logged in: the console keeps its
sessions over a restart. When the console answers with another version
than the page was loaded from, the page loads itself again, after
letting its service worker take the new files. A repository over SSH
asks for its host key as a build does. From a shell: `arcanactl
console-update [-y] [-i key] repository [ref]`.

The build's programs run with the build directory
(`/var/cache/arcana-build`) as their home: emcc keeps its cache there,
and builds its system libraries into it the first time, which takes a
few minutes more.

`make install` runs as root in the tree the build user built, so before
it does the agent holds the tree to the commit it fetched (agent
0.285.0): no process of the build user's still running, `git status`
(as the build user) saying nothing changed, `HEAD` the commit fetched,
and no file changed since the fetch but beneath an `obj` directory;
otherwise nothing is installed, and the reply says what changed. A
build whose makefiles write into the source tree is refused so.

It needs on that host what building Arcana needs (see the README),
Emscripten included, and its settings in
`/usr/local/etc/arcana/config.mk`. A console in a container is updated
with its image instead. The agent on that host is installed too, and
runs from its next restart.

## Updating the agents

The console marks a host whose `arcana-agent` is not the one it has,
and can update it: **Update agent** beside the version on the host's
page, or **Update N agents** on the fleet page for every such host.
Builds are told apart by the program's SHA-256, which each agent
reports, so a rebuilt agent of the same version counts as another. The
console sends the `arcana-agent` installed with it (`agent_binary` in
`web.conf` names another), by arcana-agent's `update` action. It sends
the program compressed with gzip (the base system's zlib) to an agent
that says it takes it so (`gzip-update` in arcana-host's agent
features), and as it is to an agent before: within the agent's cblink
frame, 8 MiB less 64 KiB, which the agent (6.1 MB) fits, and compressed
it is a quarter of that. Each host

1. inflates a compressed program, to no more than the size sent with it
   and never past 32 MiB (`max-program`),
2. checks the program, inflated, against the SHA-256 sent with it, and
   against its signature by the console's CA key (over a network
   connection, and from the socket's group, the console's user; root,
   or the agent's own user, on the local socket is root already),
3. writes it beside the installed one and runs it with `-V`: a program
   built for another machine or FreeBSD version does not run, and is
   dropped,
4. puts it in place of the installed one, which stays as
   `arcana-agent.old`.

An agent with no features in arcana-host (0.236.0 and before) takes
the program as it is, within its frame. Once the agent is bigger than
that, such a host cannot be sent it, and the console says so; `pkg
upgrade arcana` there updates it instead.

### Console 0.495.40 and Agent 0.352.40

- **Dashboard → Configure widgets** controls the summary, cards and
  topology and adds optional link quality and routing neighbor widgets.
- **Developer → Kyua** defaults to the host's FreeBSD test suite. Host
  administrators can save Kyua defaults on the Agent.
- **Poudriere Builder** has separate **Configuration** and **Repositories**
  tabs. Repository jobs can preview and apply package cleanup.

### Console 0.495.39

- **Dashboard** lists network-connected Agents and summarizes reachability,
  running jails and Agent updates. Host cards show the Agent version and
  when it last answered. Unix-socket Agents are managed in **Devices**.
- **Reinstall Agent** in **Devices** offers a build for distribution or a
  complete installation followed by an Agent restart.

### Console 0.495.38 and Agent 0.352.39

- The root Agent provisions its dedicated `_arcanabuild` account on
  startup if it is missing. Git and make run with the account's UID
  and group credentials.
- The Console requires HTTPS on every TCP listener, including loopback.
  The Agent requires authenticated TLS on TCP and DTLS on SCTP.
- The Console can schedule Agent and Console updates. A full Agent
  installation includes the supporting files and rc.d scripts.

### Console 0.495.37

- Mounted host requests and live host read streams leave one worker
  available for local Console requests when the pool has two or more
  workers. Local sign-in and plugin catalogue reads can continue while
  slow hosts occupy the other workers.

### Console 0.495.36

- The Console reads and hashes plugin assets in a worker. While a file
  loads, other requests can proceed. The Console checks access again
  before serving the bytes.
- A worker now reads and saves each host's notification history. A
  queued notification survives a client disconnect or a normal Console
  shutdown.
- When a notification journal reaches its size limit, the Console keeps
  its newer records and the new record together. A failed append keeps
  the prior records. A retry can finish a missing newline without
  duplicating the record.

### Console 0.495.35 and Agent 0.352.38

- In Settings → Notifications, the Telegram editor keeps its draft and
  keyboard focus when the mail relay settings finish loading.
- The Console checks saved plugin enablement in a worker when reading
  the plugin list, an individual plugin, the RESTCONF root, assets or
  plugin stores. Other requests can proceed during that file lookup.
- Before restoring a running jail’s permission settings, the Agent now
  verifies the saved jail ID and root directory. It reports when it
  cannot verify the live target and handles the saved host file separately.
- On older FreeBSD systems, a boot setting could be created even when
  the installed `sysrc` could not read back its literal value for rollback.
  The Agent now checks for that raw read before applying affected changes
  to the running system or its boot configuration.

### Console 0.495.34

- The Console reads saved Threat Feeds definitions and status in a worker.
  Concurrent reads share the work. Requests arriving after a lookup
  starts get a fresh view, including when the feed is read through the
  RESTCONF root. A slow lookup leaves other workers available.

### Console 0.495.33 and Agent 0.352.37

- RESTCONF host reads now check for Settings file changes in a worker.
  A slow file lookup leaves the HTTP loop and other workers available
  for unrelated requests. Each read checks the current session and host
  permissions after the Settings check finishes.
- A bridge or Geneve change now restores the boot settings it wrote if
  sysrc reports failure after writing them. Rollback also restores the
  live bridge membership or removes a newly created tunnel as appropriate.

### Agent 0.352.36

- A failed storage inventory now keeps existing fullness alarms open.
  Pool and mount checks recover independently. A pool with unavailable
  capacity keeps its alarm while healthy pools in the same list continue
  to update. A complete inventory can still clear a resource that is gone.
  After a restart, a low reading must remain below the clear threshold
  for the configured hold before an existing alarm clears.
- A safe securelevel edit now records which rc.conf file it writes.
  Rollback restores that file and preserves a later override in another
  file, including an override with the same value.

### Agent 0.352.35

- Safe edits to securelevel boot settings now check the literal rc.conf
  assignments before writing. If an original expression cannot be
  restored, the job stops before its first write. Rollback preserves a
  later expression even when it evaluates to the value Arcana wrote,
  and still restores the other setting when it can.

### Console 0.495.32

- Reading a host through RESTCONF now skips two Settings file lookups
  for the rollback timer. Only job requests use that timer.

### Console 0.495.31

- Reading a plugin’s personal or shared data now runs in a background
  worker. Reads of the same file take turns. When the Console has more
  than one worker, plugin data reads leave one available for other tasks.
- After a Settings edit is saved, a worker reads the committed file. The
  Console applies those settings before replying. Publication also
  completes when the client disconnects during the read.

### Console 0.495.30

- When Mail or Relay detects that its plugin moved to another jail, it
  clears the previous jail’s configuration, draft and pending confirmation
  before loading the new jail. An inventory update that keeps the same
  selection preserves the draft and keyboard focus.

### Console 0.495.29

- Mail and Relay keep an unsaved form open when a job finishes in a
  different jail on the same host. A job for the jail being edited
  still refreshes its configuration when it finishes.
- Both tabs now use the full jail name for reads and submitted changes,
  including names up to 255 bytes that differ only at the end.
- Job completion messages retain the submitted title when the Console
  starts background reads to refresh the host.

### Console 0.495.28

- Reading and saving Workflow definitions leaves the Console responsive
  while storage is busy. Concurrent readers share a file check, and a
  completed save publishes its revision even if the client disconnects.
- In Mail and Relay, a job finishing on another host preserves the current
  host's unsaved form and keyboard focus. Switching hosts in Relay also
  clears the previous host's tunnel comparison while the new readings load.

### Console 0.495.27

- When a Settings save fails, the page keeps unsaved fields and keyboard
  focus. Retrying sends the original edit. A delayed error from
  Notifications also preserves edits made after switching to Console.
- A live read or terminal now delivers the final queued output when its
  worker finishes. A closing WebSocket drains its last frame and closes.

### Console 0.495.26

- Interface Labels and Templates let other requests proceed while
  the Console loads their saved data. Template preview and apply
  use the caller's current access to the host and template.
- Notifications drops alarm types learned only from a host that
  leaves the fleet. An edit in another row keeps its value and keyboard
  focus. Saved mail and Telegram rules stay available.
- A STAMP peer whose Agent restarts can reuse event numbers. When
  the Agent provides a history identifier, the Console detects the
  new history and reads the public halves used by its tunnel probes.
- Reading or editing Prefix Lists now lets the Console answer other
  requests while it waits for the saved document. This covers an
  individual list, the collection and the RESTCONF data root. A queued
  edit still checks the caller's current access and the document ETag.
- A request that closes as its worker finishes now releases the
  worker's result through the route's cleanup function.

### Console 0.495.24 and Agent 0.352.34

- Workflow subscriptions can distinguish a restarted Agent even when
  its event counter has caught up to the previous one. The Console
  checks the Agent's advertised support once per new connection and
  requests the identifier for its current event history. When that
  history changes, the Console resumes at its new head and skips
  retained events. Reconnecting to the same history still catches up
  on missed events. With an older Agent, or when feature discovery is
  unavailable, the Console still detects a lower counter.

### Console 0.495.23

- Settings requests each visible Agent's alarm inventory when you open
  Notifications. Look, AAA, and other Settings pages load without those
  requests. Returning to Notifications retries discovery for the hosts
  you can currently see.

### Console 0.495.22

- After an Agent restarts and reports a lower event counter, workflow
  subscriptions resume at the new counter. New sensor events can start
  a workflow immediately. Reconnecting to the same event history still
  catches up on events the Console missed. An Agent whose counter has
  already caught up to the old value cannot be identified by its event
  number alone.

### Console 0.495.21

- Installing a cluster snapshot preserves the receiving Console's CA
  rotation record and its source-update workflow history. A replica
  gains this protection as soon as it runs the updated Console, even
  while its leader runs an older version.

### Console 0.495.20

- The SD-WAN manager retries a failed read of a peer's STAMP public
  half and reads newly referenced interfaces on hosts it already
  follows. An edge waits until all its peer halves are known before
  the Console reapplies its probes. Other edges can update meanwhile.

### Agent 0.352.33

- For authenticated STAMP on a plain host tunnel, the Agent checks the
  configured pair path every five seconds. When a regular X25519 pair
  file appears or its public half changes, the Agent reports the half
  so the Console can update the far end's probes. This also covers
  pairs replaced by hand.

### Agent 0.352.32

- Service monitoring uses elapsed time for its one-minute status
  check. Adjusting the system clock backward no longer postpones a
  retry on the host or in a jail.

### Console 0.495.19

- Settings shows which hosts run an older, equal, newer or unknown
  Agent version. A host administrator can choose to downgrade a single
  compatible Agent. The confirmation shows the installed and offered
  versions. Bulk updates keep their previous behavior.

### Agent 0.352.31

- Safe jail service jobs restore each boot assignment in its original
  rc.conf file. Cancelling an unset restores the affected layers and
  preserves later operator edits. The Agent checks before writing that
  it can restore the assignments, including their effect on other
  settings that read them.

### Console 0.495.18

- Search host now sends all 128 supported characters even when the
  selected VNET jail has a 255-character name. Longer searches show
  the limit before sending a request.

### Agent 0.352.30

- A route search for a single hyphen now finds matching rows in paged
  and streamed reads. A custom network helper needs the read-only
  `route-filter` command to handle this search.
- Safe service configuration and enable/disable jobs in jails check
  the literal rc.conf assignment. If a later edit inserts a shell
  expression with the same effective value, rollback preserves it.

### Console 0.495.17

- Changing address family or searching the host's routing table now
  shows rows for that selection as they arrive. If the read fails,
  the search can still be cleared. More continues from the last row
  received for the same search, family and FIB. The final page shows
  the latest route count and removes the More prompt.
- An incremental Console build picks up changes to `WITH_WEBGPU` or
  its Dawn port. It rebuilds the map renderer and refreshes the web
  assets, including the service worker used by installed Consoles.

### Agent 0.352.29

- A viewer reading services in a replacement jail sees unknown state
  until the Agent observes that jail. A slow read from the earlier
  jail can no longer overwrite the replacement's service list.
- When a service status command is interrupted or times out, the Agent
  reports its diagnostic and leaves the state and PID unknown. A later
  confirmed change still emits a service-state event.

### Console 0.495.16

- Switching routing tables in Routes or Each nexthop now shows rows
  and errors for the selected FIB. A late reply from a previous read
  cannot replace the current rows. When reading a new FIB, Routes
  shows its first rows as they arrive.

### Agent 0.352.28

- A safe firewall job in a jail rechecks the jail before rollback or
  finalising an Apply after confirmation. If the jail is gone or its
  recorded identity has changed, the Agent reports the failure and
  leaves the firewall and saved settings alone.

### Console 0.495.15

- The fleet map reuses its links when an interface sample changes only
  traffic counters. Rates, charts and node positions still update.
  Zooming a large fleet no longer rebuilds its topology on every draw.
- Screen readers announce the Enrol a host dialog using its visible
  heading.

### Agent 0.352.27

- A safe firewall switch records which boot file holds each setting.
  If sysrc writes a value and then reports failure, the Agent checks
  that file during rollback. Settings in other files and later edits
  to a different value are preserved. If the boot file cannot be
  identified, the Agent refuses the job before changing the firewall.

### Agent 0.352.26

- When a service status command could not start, viewers used to see
  a blank state until the next five-minute collection. The watcher
  now retries on its one-minute check for unknown states, on the host
  and in jails.

### Console 0.495.14

- When a host joins while Network is open, the fleet map can start
  reading its interfaces on the next tick. Discovery uses up to two
  slots in the existing background queue after scheduled inventory
  work, so links can appear before the next five-second poll.

### Agent 0.352.25

- Services on the host or in a jail can now report a start as soon
  as their known pidfile appears or is written, even well after the
  daemon forks. The Agent checks the process before refreshing its
  status. It polls paths it cannot watch and reserves descriptors
  for management connections and helper processes.
- Canceling a safe service action now refreshes the service state
  shown to viewers when an operator has already restored it. The
  Agent reuses the status it read while checking the rollback.

### Console 0.495.13

- The fleet map groups redraws as jail and host details arrive for
  newly discovered hosts. The host list appears immediately, and
  errors and user actions still update the page immediately.

### Console 0.495.12

- A UI build now fails if it cannot checksum the application shell or
  finish generating the service worker. The previous service worker
  stays available, and the next build retries generation.

### Console 0.495.11

- The UI build stages the JavaScript loader and WebAssembly module
  together. A failed link preserves the previous pair. If publication
  is interrupted, rerunning make restores both files.

### Agent 0.352.24

- During steady-state probing, the Agent schedules each probe a full
  configured interval after the previous attempt. A monotonic timer
  improves pacing at short intervals under load. If the timer is
  unavailable the Agent uses a timed poll.
- AUTO probing respects the configured attempt count when a STAMP
  request times out or its UDP send is refused. Once the last attempt
  is spent, fallback does not send an extra echo.

### Agent 0.352.23

- Safe removal of an interface address now finds numbered boot aliases
  after a gap. It removes a single literal assignment in the host or
  jail's `/etc/rc.conf` and preserves the numbering of neighboring
  entries. Cancellation restores that assignment. If the address has
  multiple definitions or netif gets a shifted alias from a service
  file, the job reports the conflict before changing the live address.
- Incremental Console UI builds pick up changes to bundled fonts and
  relink when either the JavaScript loader or its WASM module is missing.

### Console 0.495.10

- The fleet network map combines background replies received within
  32 milliseconds into a single redraw. Each host's data is still
  processed as it arrives, and navigation and user actions draw
  immediately.

### Agent 0.352.22

- Safe removal of a saved interface address checks what netif will read
  at boot. When removing the last alias would expose an inherited
  address, the Agent writes an empty local setting. Cancellation
  restores the previous setting. The job refuses the removal before
  changing the live address if a service file owns that slot or the
  empty setting would hide a later alias.

### Agent 0.352.21, Console 0.495.9

- Safe interface address changes restore individual boot alias entries
  after an interrupted save. Rollback preserves inherited settings and
  reports any entry edited by an operator while the job was pending.
- The Console checks installed plugin files in a worker. Unrelated
  requests can continue during a slow catalogue refresh.
  Overlapping catalogue readers share the completed scan and receive
  the updated asset digests.

### Agent 0.352.20

- Safe IPsec configuration jobs check the original jail before asking
  its daemon to reload or terminate a connection. If the jail was
  replaced, rollback can still restore its original configuration files.
  Confirming a saved removal reports that IKE termination was skipped
  and leaves the replacement jail's sessions alone.

### Agent 0.352.19

- Safe VNET interface moves remember the original jail's root. If a
  replacement jail reuses its name and ID at another root, rollback
  leaves the live interfaces alone and restores any jail.conf edit the
  job still owns.

### Agent 0.352.18

- Safe interface removal checks the literal boot settings before deleting
  a clone. If rollback would replace a shell expression with its expanded
  value, the Agent leaves the interface in place. It also preserves an
  expression an operator adds while removal is waiting for confirmation.

### Agent 0.352.17

- Safe static-route jobs restore boot settings when sysrc changes a route
  entry or list and then reports failure. If an operator edits the list
  before rollback, the Agent preserves that edit, identifies the conflict
  and continues restoring the other settings it changed.

### Console 0.495.8

- On narrow screens, Tab skips the closed navigation drawer. Opening it
  from the keyboard places focus inside. Escape closes the drawer and
  returns focus to the menu button. Selecting a destination places
  focus on the page.

### Agent 0.352.16, Console 0.495.7

- Agent and Console versions have their own headers. A version bump
  rebuilds the files that report or compare the version. On the measured
  development build, an Agent version bump took 2.14 seconds and a
  Console version bump took 2.59 seconds.

### Agent 0.352.15

- Safe WireGuard edits preserve boot lists whose membership already
  matches the request. Rollback restores only the assignments attempted
  by the job and checks for later edits before writing.
- Safe kernel module jobs recheck the boot list after the live command.
  If saving the list fails after writing it, rollback restores the
  previous override or resumes using the inherited setting.
- CARP and shared-network address rollback check the original jail ID
  and root. A replacement jail keeps its own addresses and settings.

### Agent 0.352.14, Console 0.495.6

- A service's NetFlow v9 collector can use an IPv6 address. The
  Agent retains the existing IPv4 command on older and newer kernels.
- Transfer history loads in a Console worker. Other requests can finish
  while it reads, and the reply checks current access to both endpoints.
- A failed router advertisement edit checks the original jail before
  restoring its file and boot settings, including immediate rollback.
- A safe job's result names the reason for rollback. Cancelling a job
  reports cancellation, including when restoring the change fails.

### Agent 0.352.13

- A safe WireGuard change checks the original jail before rollback.
  A replacement jail keeps its own peers and boot configuration.
- NTP and router advertisement jobs preserve shell expressions in
  boot settings. If a requested assignment would replace an expression
  the Agent cannot restore, the job stops before changing the file.

### Console 0.495.5

- On a clustered Console with a registered key or local password,
  sign-in status can respond while replication is writing to disk.

### Agent 0.352.12, Console 0.495.4

- Interface creation rolls back boot settings after partial writes and
  preserves overrides changed while a job waited for confirmation.
- Bridge, Geneve and route rollback verify the original jail. Route
  lookup reports failed or incomplete helper replies. Sysctl persistence
  recognizes both assignment delimiters accepted by FreeBSD.
- Fleet destinations in the sidebar work with the keyboard. Choosing one
  on a narrow screen leaves focus at the destination.
- The Packages view keeps the last results visible during a check,
  shows failures and empty or filtered results, and ignores stale replies.
- Browser tests serve the built UI directly. The shell update test keeps
  its own copy for the files it changes.

### Agent 0.352.11, Console 0.495.3

- The source updater builds in parallel according to the host's CPU
  count and free memory. Installation remains serial.
- Native builds compile the generated YANG schema and codec adapters
  without optimization. The codec library keeps its usual flags.
- The Console reads workflow run indexes and traces in worker tasks so
  other requests can proceed during storage reads.
- The browser reads panel fold preferences once per render.

### Agent 0.352.10

- Rollback of interface address changes, interface settings and clone
  creation checks the original jail before touching live or saved
  settings.

### Agent 0.352.9

- Safe interface up/down rollback checks that the original jail still
  owns its ID before restoring the interface state.

### Agent 0.352.8

- After a partial boot cleanup failure, safe clone removal rolls back
  only the settings it attempted to remove.

### Agent 0.352.7

- Safe clone removal preserves interface boot settings edited while the
  job waits for confirmation. Rollback still restores the live clone and
  the remaining saved settings.

### Agent 0.352.6

- Safe clone removal checks jail identity before rolling back live and
  boot settings. A restarted jail or a reused jail ID stops the rollback.

### Agent 0.352.5

- Safe clone removal recreates a missing interface if `ifconfig` reported
  failure after removing it. Rollback checks that the jail is still the
  same and that its interface inventory can confirm the removal.

### Agent 0.352.4

- Safe clone removal restores the boot list if `sysrc` changes it
  before reporting failure. Rollback preserves intervening edits to
  the list and still restores the live interface independently.

### Agent 0.352.3

- Safe interface up/down jobs restore the previous state if a command
  changes it and then reports failure. Refused restores are reported
  in the job result.

### Agent 0.352.2, console 0.495.2

- Static-route commits preserve other FIBs' saved routes, apply large
  route lists, and report failed rollbacks. A rollback preserves later
  edits to the saved configuration.
- LDAP sign-in rechecks directory settings and role mappings. If a group
  lookup fails, the Console declines sign-in and keeps the saved roles.
- SD-WAN apply, steering and rekey status reads leave the Console
  responsive during slow state-file reads.
- A protective DNS No-match Block keeps explicitly configured catch-all
  rules for each address family.

### Agent 0.352.1, console 0.495.1

- Cron Run Now handles percent input, command options and HOME the same
  way as the scheduler. The entry runs with its account's LOGNAME and USER.
  The console also checks that the entry at the selected line still
  matches what was shown at confirmation.
- Safe IPFW table edits preserve existing entries and undo a live change
  when the rules file cannot be updated.
- Deleting a live and saved IPFW rule restores the live rule if saving
  fails. Renumbering stops before touching live rules if the saved file
  cannot be read.
- IPFW rule replacement publishes the saved rules in one write and
  restores both live rule numbers if saving fails.
- IPFW renumbering saves the entire batch at once and reverses completed
  live moves if a later move or the save fails.
- IPFW edits reject truncated live rule lists. Saving the first rule
  requires a complete live ruleset.
- IPFW rejects a non-regular kept rules file without waiting for a writer.
- The agent retries interrupted file reads and rejects snapshots when the
  file changes during the read.
- A safe sysctl job restores the live value if it cannot save the new
  value in the host's or vnet jail's `sysctl.conf`. The job reports a
  rollback refusal from the kernel.
- Safe `rc.conf` and `periodic.conf` jobs roll back completed writes
  when a later setting fails. An unreadable `rc.conf` value stops a
  safe batch before it writes.
- A system-file job saves the backup of an existing file before putting
  its replacement in place. If the daemon refuses a newly created file,
  the job removes it and reports any failure to restore the previous
  state.
- NTP and router-advertisement jobs restore the previous daemon file
  and boot settings when a save or service action fails. If the job
  already attempted to restart or stop the daemon, it also restores
  whether the daemon was running. Router-advertisement rollback uses
  the selected vnet jail's file, boot settings and service.
- Kernel module keep and forget jobs preserve the boot list when it
  cannot be read. Forget reports a failed attempt to remove the last
  entry.
- Safe kernel-module jobs put back the original boot list, including
  its order and spelling, unless it was edited after the job wrote it.
  Forgetting the last module leaves an empty override so its original
  definition can be put back in place. A failed boot save takes back a
  completed live load or unload.
- Releasing a drag on the network map applies any queued pointer
  movement before saving the new position.
- The console handles CA file reads and writes in worker tasks, so
  waiting for certificate storage leaves other requests responsive.
- The audit trail publishes its signing key only after the key is
  complete. If an existing trail's key is missing or unreadable, the
  console shows the trail as unverified and leaves its records alone.
- Audit appends and verification run off the console's request loop.
  HTTP changes still wait for their audit append before replying.
- Template, interface-label and prefix-list saves run in worker tasks.
  RESTCONF requests for the same document run in order and unrelated
  requests continue while its save waits. Template batches save together
  and apply the template limit to the final count.
- Plugin-store writes wait for disk and the store lock in a worker task.
  A waiting edit rechecks the caller and its ETag before saving.
- User deletion cleans up the former user's plugin stores in a worker
  before replying. Other requests can continue during cleanup.
- Settings saves run in a worker and merge with the latest saved
  overrides. The Console applies the saved settings before replying.
- A safe WireGuard job rolls back completed stages after a later failure.
  Rollback covers the live interface, its `wg-quick` file, and the boot
  settings handled by the job, including clone aliases.
- Safe interface deletion checks that it can read the live inventory
  before proceeding. It restores all clone aliases on rollback and
  attempts to restore boot settings even if live recreation fails.
  Live recreation supports tunnels with unset endpoints and restores
  point-to-point destinations before applying the saved up or down state.
- A safe route job rolls back failed boot writes and restores earlier
  route definitions as written. Timeout rollback keeps a live route
  that was already present before the job.
- Safe multipath route additions roll back each gateway in the job's
  routing table. The agent refuses an add if a matching path already
  exists and reports any path it cannot distinguish during rollback.
- A safe route deletion restores the selected path's metric, weight and
  source address. The agent requires a complete listing that identifies
  exactly one path in the selected address family and routing table.
- Safe interface alias changes restore the live prefix and point-to-point
  destination, along with affected boot settings in their original slots.
  An address that is already live can be saved without recreating it.
- Safe jail address jobs restore the original address order and jail.conf
  contents, including files reached through an include. Later edits to
  either the live list or the file are preserved and reported.
- Safe jail permission changes restore the saved file when a live update
  fails. File and live rollback run independently. Live rollback checks
  the jail ID and leaves a replacement jail's permissions alone.
- A safe interface up or down job requires a readable current state
  before changing the interface.
- Failed or cancelled interface creation restores only the boot settings
  the job wrote, including when the kernel assigned the unit number.
  Boot settings are restored even if the live clone cannot be removed.
  A failed epair assignment to a jail also preserves prior clone
  settings.
- A failed IPsec edit restores the affected connection files and peer
  key before retrying the daemon reload. For a safe connection removal,
  Arcana sends its explicit IKE termination command after confirmation.
- A safe bridge addition restores membership, the member's prior up or
  down state, and boot settings if the job fails or times out. Safe
  bridge jobs leave VLAN filtering and member flags alone when they
  already match the requested values. A safe Geneve creation removes
  its new tunnel if configuration fails.
- File replacement stages the backup before replacing its previous copy.
  Host and jail IPFW edits use the same replacement path and keep backups
  named after their respective rules files.
- CARP removal verifies the address's VHID, and CARP add refuses duplicate
  addresses. Safe CARP rollback restores the live prefix, original key,
  previous VHID settings, and rc.conf entries.
- Dump deletion tidies matching savecore links only. Dump listing skips
  non-regular metadata files.
- The console loads kernel dumps independently of process cores and reuses
  an in-flight dump request during a redraw.
- Ping preserves IPv6 reply addresses ending in `::`. Resolver diagnostics
  read the value of `forward-tls-upstream` without its comments.
  The console sends diagnostic requests over HTTP and displays results
  for the selected host and jail. Ping completes even after the user
  opens another host while a reply is pending. Viewers can use Ping and
  Resolvers on hosts they can access.
- An SD-WAN rules edit refused during validation leaves the existing
  firewall and flow-export graph alone.
- SD-WAN enables flow-export rules only after their graph is ready.
- SD-WAN stops a reload if IPFW cannot disable or clear the old rule set.
- SD-WAN stages the complete firewall script before changing the live
  firewall.
- Background SD-WAN polling and key-rotation status updates preserve the
  record of completed applies.
- A failed SD-WAN BIRD poll preserves that instance's BGP alarms. The
  agent still clears alarms for removed instances and for neighbours
  confirmed absent by other instances.
- The OpenSMTPD watcher tracks alarms for every eligible jail, including
  jails that share the host network and jails beyond the statistics
  cache limit. It clears a jail's alarms when that jail stops.
- SD-WAN checks the plan against the current applied state after taking
  the apply lock. An apply can wait briefly for a state publication to
  finish. If the applied state changed, the console asks for a new plan.
- SD-WAN background maintenance uses the policy from the last successful
  full apply, including after a later apply rolls back.
- The cluster leader checks the SD-WAN apply lease and token before it
  records progress. A background thread renews the lease while the worker
  waits for agent replies. If the lease is lost, the worker stops at its
  next lease check and leaves the next apply's records alone. Update
  cluster nodes together so every node can accept lease-protected writes.
- Manual and scheduled SD-WAN key rotation use the apply lease. Background
  steering checks that its observations still match the current apply
  before it sends changes or records them.
- Console edits to labels, prefix lists, templates, threat feeds, plugin
  stores and inspection roots require their store lock. The cluster leader
  verifies the lock token before accepting a write. A feed request is
  processed once its removal from the shared queue is committed.
- A clustered write authorized against saved account permissions carries
  the account state checked by the writer. The leader refuses the write
  if that state differs from its own or an earlier account proposal is pending.
- Cluster snapshots carry the committed leases and their fencing tokens.
  A replica retains them after restarting and can enforce them after
  election. Let active cluster operations finish before updating the nodes
  together.
- A replica with a failed document write reports that it is behind and
  retries the committed change in order. A leader with a failed write
  yields leadership so healthy replicas can continue.
- Cluster snapshot transfers require every replicated document to be
  readable. A replica with an interrupted installation retains the
  complete stage, resumes after restart, and resumes serving data once
  the snapshot is durable and the console has reloaded its stores.
- A Raft log rewrite switches the log, base, and lease checkpoint
  together. On restart the console trims an incomplete append before
  adding new log records. Use an updated console to reopen a cluster
  data directory after its first log rewrite in this format.
- Configuration commits can proceed even when a live routing table is
  too large to read. Running and candidate routing reads keep the RIB
  definitions and configured static routes without dumping the live table.
- Console account and host-registry saves run in worker tasks. Account
  deletions survive restarts and cluster reloads. A lagging Console
  acknowledges a host edit after the leader commits it and warns until
  the local copy catches up.
- Cluster host-registry edits use conditional replacement. Update all
  Console nodes together to enable host-registry writes across the cluster.
- Transport-status reads queued during a move use the host's published
  address and recheck access when the worker starts.
- L3NM and SD-WAN document saves run in workers. L3NM RESTCONF ETags now
  identify the saved version, including on other Console nodes.
- SD-WAN identity issuance and revocation run in workers. Concurrent
  edits use the latest saved identities and recheck the caller's access.
- SD-WAN Apply plans and starts in a worker. Status and steering reads
  can return the previous saved state while the next save waits.
- Manual SD-WAN rekey waits for the lease in a worker and checks access
  to both tunnel edges again before starting the rotation.
- SD-WAN lists can be edited while a fetch is in progress. Results from
  an old source cannot overwrite a newer edit.
- Steering pin and unpin no longer hold the Console request loop while
  waiting for the Agent.
- The SD-WAN plan and ledger build in Console workers, so a slow Agent
  read no longer holds the request loop.
- Virtual-network reads and computations also use Console workers. The
  RESTCONF data root uses the same saved L3NM snapshot for its L3NM and
  virtual-network entries.
- The SD-WAN security record, alternate-marking and identity views
  collect Agent replies in Console workers.
- A threat-feed refresh that cannot save its entries reports the error
  and leaves the previous list on the Console and Agents.
- Threat-feed responses that finish after their definition is replaced
  are discarded. A new source is fetched without the old source's
  validator.
- A recreated threat feed keeps its saved entries and any Agent table
  still requested by the current configuration.
- A threat-feed table rename keeps the previous Agent table until the
  replacement loads. The Console retries failed cleanup of the old table.
- When the Agent cannot save new threat-feed entries, it closes the
  temporary file and keeps the previous entries and live table.
- The Agent stages each jail.conf validation in its own file. A failed
  write closes the temporary descriptor and leaves the saved file in place.
- The kernel dump list keeps the 64 highest-numbered dumps and reports
  when it omits older entries. The list and its actions accept the full
  dump number range defined in YANG.
- Cluster setup-token replication and file writes run off the Console
  request loop, so bootstrap can wait for Raft while requests continue.
- The Console collects cluster reload notifications without waiting
  on Raft disk writes. A replica finishing a snapshot waits for its
  host registry to reload before serving requests again. A snapshot
  without a registry clears the replica's saved view of its hosts.
- RESTCONF preserves `with-origin` when it follows `depth` or `fields`.
  It checks the numeric depth range before narrowing the value.
- Release-note fetches run off the Console request loop. The cache
  follows the selected host and repository settings.
- Changing or disabling the Console release feed clears its cached status.
  Concurrent requests share a fetch for the configured feed.
- The Console reuses scheduler slots freed by removed or disabled interval
  workflows, so replacements can run while the Console stays up.
- The Console reads the Agent build hash and version off the request loop.
- A failed Agent build publication keeps the previous program. The
  Console uses each saved binary's hash to look up its version.
- The Agent watches pidfiles in jails for services started by hand and
  checks the process is in the expected jail before refreshing status.
- Settings has a Schema panel for the Console's YANG model.
- The Console reads SD-WAN notification history off the request loop.
  It keeps only the 500 newest matching records in memory.

### More dry runs, ipfw tables and carp safe, run now, dumps, ping; agent 0.352.0, console 0.495.0

- The agent runs more jobs dry (arcanactl -n, arcana-jobs dry-run):
  process, crash, cron, smtpd, zfs rollback/clone/create/set, nfs,
  jail-conf, jail-allow, if-set, wireguard, carp and ipfw table
  add/delete/create.  Each runs the job's own checks and its read-only
  programs, and shows every write, signal and other program without
  doing it; jail-conf alone writes a hidden check file beside its target
  for `jail -e` and removes it at once.
- In safe mode, ipfw table add/delete/create (one entry per job) and
  carp set/remove are now undone by the host if not confirmed: the entry
  deleted or added back with its old value, the table destroyed, the
  vhid's words and key set back and its address put back, the kept file
  and rc.conf alias lines restored.  carp-set with no key now keeps the
  vhid's key instead of clearing it.
- New: the cron job's run verb (a listed entry run now as its user, in
  its jail); the crash job's dump-delete and the crashes/dumps read of
  savecore's directory; tag and severity inputs on arcana-log's read;
  troubleshoot/ping and troubleshoot/resolvers; the agent's TLS
  certificate expiry in arcana-host (agent/tls-not-after,
  tls-days-left), shown in the host's header.
- Update the agent and the console together.

### Refusals say where, job progress, a commit waiting to be kept; agent 0.351.0, console 0.494.0

- arcana-history's rule now requires limit (1 to 999999999999999), its
  name is 1 to 23 of [A-Za-z0-9._:-], and there are at most 32 rules: a
  rule without a limit, which the agent always refused, is refused by
  the model at the edit.
- An agent edit handler's refusal (history, sysctl, kernel, firewall,
  sdwan, jails, services, jobs) names the node at fault; the console's
  RESTCONF answer to a refused commit carries it as error-path, and
  arcanactl says "(at /path)".
- A running job gives steps-done and steps-total (arcana-jobs; wire job
  attributes 74847/74848), shown as a bar in the Jobs tab and the trace.
- A confirmed commit made through the console is listed at
  arcana-console:hosts/host=<id>/pending-commit (who made it, when, its
  timeout, seconds left; never its persist-id) and kept or undone by its
  maker or a console owner with keep-commit / undo-commit, so a page
  that reloads no longer loses it; host pages show it as a banner.  Kept
  in the console's memory: after a console restart the host undoes such
  a commit at its timeout as before.
- smtpd that runs but whose `smtpctl show stats` cannot be read no
  longer keeps the Major "enabled and not running" fault: it gets a
  Warning of its own.
- Update the agent and the console together.

### Security instances' forms and files; agent 0.350.0, console 0.493.0

- The Security page's URL filters and Suricata instances fold, below
  each row, the instance's form as arcana-sdwan says it (its spec) and
  the files the agent rendered of it: Squid's squid.conf and, where it
  scans for malware, c-icap.conf, or Suricata's YAML; the SD-WAN page's
  fold, shared.
- An instance in a jail (the Security section's, or a jail edge's Squid
  and Suricata) now has its rendered files read beneath the jail's root;
  before, its conf leaf was empty.
- arcana-sdwan's proxy-instance has a new state leaf, icap-conf: c-icap's
  file (SIDs 96697 and 96698).
- Nothing to do on deployed hosts: the files appear once the updated
  agent runs.

### SENs and the record say the jail; drift asked node by node; console 0.492.0

- A Security Event Notification from a vnet jail's own rules now names
  the jail (agent 0.347.0 already tags the event): kept with the notice,
  the last column of sdwan/sen's CSV, and a line "Edge: <edge>, jail
  <jail>" in its mail and Telegram text.  SENs kept before have no jail.
- The SD-WAN Security section's record and SEN tables have a Jail
  column; the record table sorts and filters like the console's other
  tables and picks one jail or the hosts' own entries.  sdwan/record
  takes ?jail=<name> (- for the hosts' own), and its CSV gains a final
  jail column.
- Fixed: the record's and the audit trail's filter boxes now filter.
- A host's drift asks the agent for each top-level node alone, as a
  whole host's GET has done since console 0.490.0: a large host's check
  no longer fails with "Message too long".  A node too large for a
  message alone is listed as such (kind too-large) and the rest is still
  compared; a list the host cut that drift compares is reported in
  warnings beside the rows.
- Update the console; the agents are unchanged.

### SD-WAN jail edges followed, pkg bootstrap offered by every Install; agent 0.349.0, console 0.491.0

- SD-WAN at a jail edge: dnsmasq, unbound and BIRD follow their jail as
  Squid and Suricata do (EVFILT_JAIL).  When the jail is made again, the
  agent waits for the interfaces its UNIs name, then applies the edge's
  kept list again, the files rendered anew in the jail's /var/run; no
  apply from the console is needed.  rtadvd at a jail edge already
  followed by the jail's own rc.conf.
- A jail without pkg(8), where the host's pkg(7) takes -j: `pkg -j
  <jail> install -y` would bootstrap pkg there by itself, so the agent
  now refuses an install, upgrade, clean or audit fetch in that jail
  until it is bootstrapped, saying so.  arcana-jails' jail tells pkg and
  pkg-bootstrap (SIDs 62156-62157), and every Install button for such a
  jail (Security, SSL inspection, SD-WAN's needs, Mail, Relay, the
  network views' plugins, the builder) shows the Packages tab's notice
  and Bootstrap pkg button instead; Arcana never presses it.
- Fixed: SD-WAN's needs of a jail edge are installed in the jail, not on
  its host; c-icap's Install did nothing; a jail picked in Where while
  the host's read was loading showed the host's data.
- Update the agent and the console together.

### RESTCONF: encoded keys, keys at depth's end, a whole host's GET; agent 0.348.0, console 0.490.0

- A list entry whose key has "/" or "," in it is named as RFC 8040 says,
  percent-encoded (.../arcana-storage:storage/dataset=zroot%2FROOT%2Fdefault).
  libwebsockets decodes the path before the console sees it, over
  HTTP/1.1 and HTTP/2 alike, so the console finds the key again from the
  host's schema: what follows an entry and names no node below it
  belongs to its last key.  A key part that is also the name of a node
  below the entry still ends the key, and a "," in a key of an entry of
  several keys is refused.  %00 in a body's path is refused.
- depth keeps a list entry's keys at its end (RFC 8040 section 4.8.2):
  ?depth=1 on an entry gives its keys, not {}.
- A GET of a host's entry asks the agent for each top-level node alone,
  their warnings (a list cut) gathered beside the data.  Asked whole, a
  large host's answer went past a cblink message and came back 502
  "Message too long".  A node that alone is past it is answered 413
  too-big, naming it.
- Over HTTP/2 a request that waits a minute or more for its host is no
  longer cut off by the connection's idle timer (curl reported a framing
  error).
- cblink 0.2.34: over SCTP, a frame larger than the socket's send buffer
  (bounded by kern.ipc.maxsockbuf) is refused with EMSGSIZE when queued,
  and the association stays up (it was ended).
- Update the console and the agents (both rebuilt against cblink).

### A vnet jail's routing socket recorded; agent 0.347.0, console 0.489.0

- The security record now hears what a vnet jail's own ipfw logs to the
  jail's routing socket (logdst rtsock), such as a bound MBSF's reset of
  cleartext HTTP in a vnet jail's SSLproxy: the agent opens one routing
  socket inside each vnet jail whose rules log there (made by its helper
  in the jail) and closes it when the jail is removed or its rules stop
  logging there.
- Entries and sdwan-security events from a jail carry its name (the
  event's jail; arcana-sdwan's record/last/jail, SID 96696).
- Nothing to do on deployed hosts; a jail's SSL inspection rules start
  being recorded once the agent sees the jail running.

### IPv6 fwd and the kernel, pkg bootstrap in a jail; agent 0.346.0, console 0.488.0

- arcana-host's host says the running kernel's version line
  (kernel-version) and net.inet6.ip6.redirect (ip6-redirect);
  arcana-sslproxy's read says ip6-redirect where its fwd rules are (a
  vnet jail's own).  Where IPv6 is sent by `ipfw fwd` and the redirect
  is 0 (the sysctl hardening's), the SSL inspection tab and the SD-WAN
  plan note a kernel before FreeBSD main fb9969ca61ca, which loses an
  IPv6 fwd rule's next hop on ip6_tryforward(): osreldate below
  1600031, main-n below 291371, or built before 2026-11-18 21:36 UTC; a
  1600031 kernel built later outside main "may predate".  Only a note;
  net.inet6.ip6.redirect=1 avoids the bug until the kernel is updated.
- A jail's packages read says whether pkg(8) is in the jail (jail-pkg)
  and whether the host's pkg(7) takes -j (bootstrap-jail, FreeBSD main
  cad99ff75342).  A new job kind, pkg-bootstrap (jail, pkg_ip), runs
  `pkg -j <jail> bootstrap -y` and is refused with an older pkg(7); the
  Packages tab and its Install box offer it as a button the admin
  presses, and `arcanactl pkg-bootstrap` does the same.  With such a
  pkg(7) a jail without pkg reads as empty until it is bootstrapped.
- Update the agent and the console together (a new job kind, new
  leaves).

### A list entry read by its key, a cut list said; agent 0.345.0, console 0.487.0

- A GET of one entry of a list the agent cuts short now returns that
  entry wherever it is, and 404 when there is none: arcana-sysctl's
  value (the first 4000 of some 30000 values), arcana-storage's dataset
  and snapshot (4000 each); e.g.
  .../arcana-sysctl:sysctl/value=net.inet.ip.forwarding.  Before, an
  entry past the first 4000 answered "no such resource".  A GET of kept
  alone no longer reads the kernel's values.
- A GET of the whole list, when cut, says so: the console's answer
  carries "arcana-fleet:warnings":[{"tag":"list-cut",...}] beside the
  data, and `arcanactl get` prints it on stderr.  The rest is read with
  the read action (prefix, after, count), or one entry by its key.
- cblink 0.2.33: get handlers see a GET's XPath filter
  (cbl_req_yxpath()), and the warnings they give go into the GET's
  answer.
- A key containing / (a ZFS dataset) still cannot be named in a
  RESTCONF path (libwebsockets decodes %2F): read it with an XPath
  filter through arcanactl.

### cron: next runs, variables, its log, started from the section; agent 0.344.0, console 0.486.0

- The System tab's cron(8) section starts, stops and enables cron itself
  (the service-action job, with the jail picked; on the host enabling
  is a commit, as in the Services tab), shows each entry's next three
  runs in the host's or the jail's time zone (/etc/localtime beneath
  its root), the variables each file sets, and cron's log
  (/var/log/cron, the jail's beneath its root).
- arcana-cron's read gains entry/next-run, timezone and the variable
  list (SIDs 98621-98630).  The cron job takes two new verbs, setvar
  (text NAME=value) and unsetvar (text NAME), which set variables at the
  top of Arcana's /usr/local/etc/cron.d/arcana or just after Arcana's
  first marker in a user's crontab; `arcanactl cron setvar|unsetvar
  [crontab=user]`.  The agent's helper has a new verb, cron-next.
- FreeBSD's cron has no CRON_TZ: one can be set and moves no schedule.
- Update the agent and the console together.

### Jails followed by EVFILT_JAIL; agent 0.343.0

- A Suricata or Squid instance that runs in a jail (the Security
  section's, or a jail edge's SD-WAN services) is started again when
  its jail is made again, as jailwatch.c is told (EVFILT_JAIL), no
  longer by a reader looking the jail up every second.  A jail made is
  waited for until it has settled: the interfaces its instances watch
  inside it (ifconfig -j JID -l; none named, one up besides the
  loopback), 30 seconds at most, then its kept list is applied again;
  an apply that fails is tried again three times, later each time.
- Squid in a jail now follows its jail too (before, it waited for the
  next apply), and a jail edge's Suricata is started again from the
  edge's own kept list (sdwan-ids@JAIL.json), not the host edge's.
- Nothing to do: update the agent.

### Dry runs, vulnerable packages, instance restart, a job's jail; agent 0.342.0, console 0.485.0

- Dry runs (arcanactl -n, arcana-jobs dry-run) take pkg-upgrade,
  pkg-install, pkg-audit-fetch, sslproxy (not conf), zfs
  snapshot/destroy and zpool scrub/scrub-stop; pkg's repository check is
  named, not asked.  The Mend pidfile dry run names the pid it would
  write.  A running step's read has its argv.
- Packages read and refresh report vulnerable packages (vulnerable,
  vulnerability) from pkg audit's database, or audit-error when it was
  never fetched; a new job kind, pkg-audit-fetch (pkg audit -F, jail),
  fetches it.  The Packages tab lists vulnerable packages first, with a
  fetch button.  pkg audit runs niced, never with -F but by that job.
- A new job kind, instance-restart (verb suricata|squid, service NAME),
  restarts one Suricata or Squid instance, in its jail when it has one.
- Jobs carry their jail; ietf-alarms entries carry arcana-alarms:jail
  for jail:<name>/... resources.  arcana-host agent/terminal-users says
  whether mapped logins can work.  arcana-storage pools report
  scan-percent, -examined, -issued and -total while a scrub or resilver
  runs (the Storage page shows "NN% done").
- sdwan/apply takes edges, and sdwan/plan ?edges=, to apply or preview
  some edges alone; the others' changes stay waiting.
- The console's Permissions-Policy allows screen-wake-lock for itself.
  A Nintendo controller confirms with its right button
  (window.Arcana.pad.confirm overrides it).
- Update the agent and the console together (new job kinds, a job's
  jail on the wire).

### SD-WAN keys as IKE-less entries, ipsec-sa retired (6.2.5); agent 0.341.0, console 0.484.0

- The ipsec-sa job is gone (PLAN-SDN-YANG 6.2.5).  The job kinds after
  it are renumbered on the wire: update the agent and the console
  together; a console and an agent of different releases misread each
  other's job kinds.
- An SD-WAN uswe tunnel's SAs and every tunnel end's X25519 pair are now
  entries of RFC 9061's IKE-less lists, with the new module
  arcana-ikeless (SIDs from 98 800):
  - key-pairs: made with their entry, made anew when the generation
    changes, the one before kept as sdwan-key-<if>-prev.pem;
  - derived sad-entries: the agent derives the SPI and keys with the
    same derivation as before, keeps them in ikeless.cbor and never
    shows them (a viewer's read has no key);
  - a jail leaf on sad- and spd-entries: a vnet jail's pair is
    <if>@<jail> and its SAs are put in the jail's network, so a vnet
    jail's SD-WAN edge has uswe tunnels.
- arcana-ikeless-deviations no longer requires an SPI.  arcanactl
  ipsec-sa and the page's manual SAs form are gone: set the lists
  instead (arcanactl set /ietf-i2nsf-ikeless:ipsec-ikeless ...).  The
  sdwan read's keys lose next and gain generation.
- A far end's public half is taken only as 44 characters of base64,
  put into the near end's edit as a value, never as text; a host that
  tells anything else fails the apply.
- After updating the console and every SD-WAN agent, apply SD-WAN once.
  Each uswe tunnel's pair is kept (the job's sdwan-key-<if>.pem is taken
  as it is), its SAs are derived again to the same SPIs and keys, and
  the agent takes over the kernel's SAs as they are, so no packet is
  lost; the plan shows them remade.  A plain tunnel's STAMP pair is kept
  the same way.
- A rotation the job left half done (an sdwan-key-<if>-next.pem) is not
  carried over: delete that file.  If setkey -D still shows SAs on the
  tunnel's reqid beyond the two the lists name, delete them with setkey
  (delete <src> <dst> esp <spi>).

### poudriere in a jail; agent 0.340.0, console 0.483.0

- The poudriere job and arcana-builder's read take a jail (job SIDs
  63156-63157; arcana-builder's read is now an action, its SIDs
  reassigned): a running jail's own poudriere, vnet or not, its
  poudriere.conf, poudriere.d, logs and packages beneath the jail's
  root, its build jails made there, its runs kept on the host.
- A jail without what poudriere needs is refused and listed as
  jail_unfit, naming the jail.conf(5) parameters to set (children.max,
  enforce_statfs below 2, allow.mount with devfs, nullfs, procfs,
  fdescfs, tmpfs or zfs as poudriere.conf uses them, allow.chflags,
  allow.raw_sockets, allow.socket_af, allow.sysvipc).
- The Builder tab has a Runs in picker; `arcanactl -j jail poudriere`.
- Update the agent and the console together.

### Jail loose ends, a Crashes view; agent 0.339.0, console 0.482.0

- A new job kind, crash (53): verb delete takes away a core the kernel
  dumped, only one in kern.corefile's directory (a running jail's
  beneath its root with jail), a regular file of one link; not undone,
  so never in safe mode.  `arcanactl [-j jail] crashes delete core`.
- The page has a Crashes section under System: the host's and each
  jail's cores, a backtrace on demand, delete.
- SD-WAN: an edge that is a vnet jail now takes rtadvd (SLAAC on its
  UNI) and a uswe tunnel's manual SAs, its keys read as the jail's own;
  NTP stays the host's edge's alone (the clock is the kernel's).
- arcanactl(8) and its usage name every command -j applies to.
- Update the agent and the console together.

### cblink 0.2.32; agent 0.338.0, console 0.481.0

- cblink 0.2.32: a RESTCONF action target whose path names a keyed list
  or leaf-list without its keys or value, or a key that is not UTF-8,
  is refused by the console with 400 instead of by the agent.  A
  connection freed from another thread gets no more frames (one could
  still be answered).  New fuzzers (make fuzz in cblink).

### SSL inspection: wildcard names; agent 0.337.0, console 0.480.0

- SSLproxy zones (the SSL inspection tab's never-opened hosts and an
  SD-WAN MBSF's pass-through) take *.example.org.  It is written as
  `Pass to sni example.org` and `Pass to sni .example.org*` (and the
  `Pass to cn` pair under VerifyPeer yes).  SSLproxy matches it as a
  substring: example.org and its subdomains pass, and so would a name
  such as www.example.org.attacker.example.  The form, the bound view,
  the SD-WAN plan (a note, no longer a refusal) and sslproxy.conf say
  so; a zone opened by Squid has an exact wildcard.  A * alone, or a *
  anywhere but a leading *., is still refused.
- Re-save the tab or apply SD-WAN again to use wildcards; exact names
  are unchanged.

### cron; agent 0.336.0, console 0.479.0

- A new module, arcana-cron (SIDs 98 600), reads cron(8)'s entries, the
  host's or a running jail's: /etc/crontab, the cron.d files and the
  users' crontabs (crontab -l -u).  A new job kind, cron, adds, deletes
  and replaces Arcana's own entries in /usr/local/etc/cron.d/arcana or,
  with user, between Arcana's markers in that user's crontab, written
  by crontab(1) alone (arcana-jobs 63134-63147); undone in safe mode.
  The admin's own files and lines are read only.
- The System tab has a cron(8) section that follows its Where picker;
  arcanactl has `cron`.  The agent takes --crontab.
- Update the agent and the console together.

### The Security section's Suricata in a jail, in full; agent 0.335.0, console 0.478.0

- A jailed Suricata works as one on the host does: its Statistics'
  socket commands reach its command socket through a helper attached to
  the jail; its pcap-log files, captures, replays (by the jail's own
  Suricata; a capture's path is the jail's) and profiling are read
  beneath the jail's root; a vnet jail's interfaces' offloading is read
  there; an instance is started again by itself when its jail comes
  back (an SD-WAN jail edge's too).
- The suricata job, the Rules and Sources tabs and `arcanactl -j ...
  suricata` act on a jail's own ruleset: its suricata-update runs in
  the jail into /var/lib/suricata, and the rules set for a jail are kept
  apart from the host's (NAME.JAIL).  arcana-suricata's read-rules and
  read-sources take an optional jail (85632-85633); the suricata job
  takes jail (arcana-jobs 63132-63133).
- Update the agent and the console together.

### SSL inspection's do-not-decrypt list; agent 0.334.0, console 0.477.0

- SSL inspection gains a do-not-decrypt list, on the Security tab and in
  SD-WAN MBSFs (SSLproxy's and Squid's zones): hosts by exact name,
  destinations, ports, clients, clients from the console's prefix lists
  (in an MBSF, by name, written out at each apply), and two optional
  categories of Arcana's, os-updates and pinned, off unless ticked.
- Where SSLproxy opens a zone, an MBSF's pass-through takes exact host
  names only: a `*.example.org` entry now fails the plan (and the tab's
  form), since SSLproxy can only match it as a substring and a name
  made to contain it would escape inspection.  List each host, or keep
  the pattern only in a zone Squid opens.  Where the server's
  certificate is not verified, hosts pass by SNI alone.
- Update the agent and the console together.

### SD-WAN URL filter and IPS in a jail edge; agent 0.333.0, console 0.476.0

- An SD-WAN edge that is a vnet jail has its own URL filters (Squid,
  with c-icap and ClamAV) and intrusion detection or prevention
  (Suricata), run in the jail by jexec(8): the console no longer refuses
  sdwan-proxy and sdwan-ids at a jail edge, and names those instances
  sw<fib>-<jail>.  arcana-sdwan's jail list gains proxy-instance and
  ids-instance (SIDs 97 216 to 97 299 and 96 655 to 96 687); the
  Security section's instances stay the host's edge's, each naming its
  own jail.
- The agent keeps a jail edge's lists in sdwan-proxy@<jail>.json and
  sdwan-ids@<jail>.json, the instances' files in /var/db/arcana-sdwan
  beneath the jail's root, Squid's and c-icap's logs in the jail's
  /var/log (read there for blocks), and the MD+R's hashes in the jail's
  own ClamAV.  A Suricata that prevents takes what the edge's own rules
  divert to it in the jail's ipfw.  Squid, c-icap and Suricata must be
  installed in the jail (pkg -j <jail> install ...).
- Update the agent and the console together.

### A jail's stale pidfile, a jail's own net.fibs; agent 0.332.0, console 0.475.0

- A jail's stale pidfile is looked for in the jail (its script read by
  the jail's own sh and rc.subr through jexec, its processes and
  pidfile by the helper attached to the jail, verb rc-stale), and the
  Services tab shows it with a jail picked; Mend pidfile
  (service-action pidfile) works for a jail, writing beneath the jail's
  root through no link, refused as on the host.  The jail services read
  carries pidfile-stale, pidfile and pidfile-pid.
- A jail's echo sockets kept for every FIB's replies are as many as the
  jail's own net.fibs (read in the jail once per jail start), not the
  host's: a vnet jail with fewer FIBs is no longer asked again and
  again for sockets of FIBs it lacks.

### BMP's loopback route looked up first; agent 0.331.0

- The loopback route agent 0.323.0 puts in a BMP station's FIB is now
  looked up first (RTM_GETROUTE, no privilege needed) and added only
  where it is missing: an agent without route privilege refused even a
  route that was there, and its BMP station had no listener.

### The Security section's filters and detections in jails; agent 0.330.0, console 0.474.0

- The Security section's URL filters (Squid, with c-icap and ClamAV)
  and intrusion detections (Suricata) may run in a jail.
  arcana-sdwan's proxy-instance and ids-instance take a jail leaf; the
  state's proxy and ids lists say it, and clamav-jail gives each such
  jail's ClamAV (SIDs 97 200 to 97 215).  A jailed instance's files
  live in /var/db/arcana-security beneath the jail's root, and its
  programs are the jail's own (pkg -j).
- Prevention needs a vnet jail: Arcana places its divert rules in the
  jail's own ipfw, set 25 (staged in set 24) at rule 6, and refuses if
  a rule of the jail's is there.  The clamav job takes a jail, with a
  new verb start (the jail's clamav_freshclam enabled and restarted;
  arcana-jobs 63130-63131).
- Update the agent and the console together.

### SSL inspection in jails; agent 0.329.0, console 0.473.0

- SSL inspection runs in jails too: pick a jail on Security > SSL
  inspection (or arcanactl -j <jail> sslproxy ...); install sslproxy
  there with the tab's button (pkg -j), issue its CA, save the form.  A
  vnet jail's fwd rules are its own ipfw's set 27; a jail of the host's
  network listens at its own address and the host's set 27 carries its
  rules (tagged @<jail>), with a rule refusing direct connections to
  it.
- The rc script arcana_sslproxy changed: arcana_sslproxy_fwd set empty
  loads no rules (it no longer falls back to the default), and the new
  arcana_sslproxy_jails names the directory of the jails' started
  rules.
- SD-WAN: an MBSF at a vnet jail's edge is served by the jail's own
  SSLproxy instead of failing the plan; the apply asks for sslproxy on
  an edge that lacks it.
- Update the agent and the console together (arcana-sslproxy 97400+,
  arcana-console 97420).

### NFS and router advertisements in a vnet jail; agent 0.328.0, console 0.472.0

- The nfs and rtadvd jobs take a jail: a vnet jail's own NFS server
  (jail(8)'s allow.nfsd; its exports(5), rc.conf, sysctl.conf and
  daemons; TCP alone, no pNFS, no sharenfs) and its router
  advertisements on its own interfaces (its rtadvd.conf, rc.conf and
  rtadvd).  arcana-netstore's read takes a jail and says why nfsd may
  not serve from it (jail-error, jail-warning).  A jail without vnet,
  without allow.nfsd or with enforce_statfs 0 is refused with what to
  set.  iSCSI and HAST stay the host's, and a jail given to them is
  refused with why.  The Storage page's NFS tab and the Network tab's
  RA view work on a jail.
- Update the agent and the console together (arcana-netstore
  97800-97802, arcana-jobs 63124-63127).

### A jail's own syslogd, periodic, dma and krb5; agent 0.327.0, console 0.471.0

- sysfile jobs and arcana-system's read take a jail (arcanactl -j
  <jail> sysfile|system, and the System, Security and Logs tabs'
  "Where" picker): syslog.conf, newsyslog.conf, periodic.conf and
  periodic's variables, krb5.conf and dma's files, and ipsec.conf in a
  vnet jail, written beneath the jail's root and never through a link
  out of it, the jail's daemon told through jexec.  loader.conf(.d),
  devd, rctl.conf, the audit files, devfs.rules and securelevel at boot
  are the host's and refused for a jail with the reason.
- Each running jail's syslogd is ietf-syslog in arcana-syslog's
  jail-syslog, the jail's root an RFC 8528 mount point (arcanactl -j
  <jail> get|edit syslog).  arcanactl.8 lists exactly the commands that
  take -j.
- Update the agent and the console together (arcana-system 98000-98001,
  arcana-syslog 98020-98024, arcana-jobs 63122-63123).

### SD-WAN DHCP and DNS in a jail edge; agent 0.326.0, console 0.470.0

- An SD-WAN edge that is a vnet jail has its own DHCP (dnsmasq) and DNS
  (local-unbound) instances, run in the jail by jexec(8): the console no
  longer refuses sdwan-dhcp and sdwan-dns at a jail edge, and names
  those instances sw<fib>-<jail> like BIRD's.  arcana-sdwan's jail list
  gains dhcp-instance and dns-instance, and state/dhcp and state/dns a
  jail leaf (SIDs in the 95 600 and 96 600 ranges).
- The agent keeps a jail's lists in sdwan-dhcp@<jail>.json and
  sdwan-dns@<jail>.json, and the instances' files in the jail's
  /var/run, /var/db (leases, the DoT key and certificate) and /var/log
  (unbound's log, read for blocks).  A jail edge's dnsmasq must be
  installed in the jail (pkg -j <jail> install dnsmasq).
- A host edge's sdwan read no longer lists its jails' BIRD instances;
  each edge's read lists its own BIRD, dnsmasq and unbound instances.
- Update the agent and the console together.

### Jails: cores, relays, manual SAs, signals; agent 0.325.0, console 0.469.0

- crashes lists each running jail's cores, found beneath its root where
  kern.corefile puts them (each with "jail"), and reads a jail's
  backtrace with the jail's own program and libraries (arcanactl -j
  <jail> crashes backtrace <core>); a jail's core only of a crash the
  kernel said was in that jail.
- The FEC relays' rates in the history and archive come from each
  jail's log too, named <jail>:<tag>; a jail's relay may be changed in
  safe mode, undone in the jail.
- ipsec-sa takes a vnet jail (arcanactl -j): its SAs and policies by
  PF_KEY in the jail's network, its key pair and state kept on the host
  as <interface>@<jail> (so named in the sdwan read, the sdwan-key
  event and the key-rotation fault).
- A jail's process signalled or reniced from the Processes page names
  its jail in the job.  arcanactl: geom, zfs, zpool, gpart, cam, mount,
  umount, swapon, swapoff, iscsi and hast refuse -j before sending.
- Update the agent and the console together (arcana-jobs 63120-63121,
  arcana-crashes 85222-85224).

### Services of a running jail; agent 0.324.0, console 0.468.0

- arcana-services' read action on arcana-jails' jail lists a jail's
  rc.d scripts, read in the jail by the agent attached to it, with
  status from the jail's own service(8) (`service -j`).  The
  service-action and service-config jobs take `jail`: the script runs
  in the jail, and enable, disable and the variables go to the jail's
  rc.conf (`sysrc -j`), put back in safe mode.  The event service-state
  carries `jail`.  The Services tab picks the host or a running jail,
  and a jail's page links to its services.  `arcanactl services -j
  <jail>` and `service -j <jail> <name> <verb>`.
- Update the agent and the console together (arcana-services
  97100-97131, arcana-events 94922-94924, arcana-jobs 63116-63119).

### BMP's station reached in any FIB; agent 0.323.0

- A BIRD instance's BMP station in a FIB other than 0 (on the host, or
  in a vnet jail) now has 127.0.0.1 by lo0 in that FIB: the agent puts
  rc.d/routing's loopback route there when the FIB has none (one made
  after boot, or a vnet jail's when net.add_addr_allfibs is 0), where
  BIRD's BMP session could not connect before.

### Running reads no state (cblink 0.2.30); agent 0.322.0, console 0.467.0

- A read of running or the candidate no longer runs the handlers of
  state-only nodes (config false, or containers holding only state):
  an edit's read of running no longer runs the storage read (zpool,
  zfs, camcontrol, smart) and the other state reads twice, and a state
  read that fails cannot fail an edit.  Operational reads are as
  before.

### Mapped terminal logins; agent 0.321.0, console 0.466.0

- A host's admin can map a console user to an account of the host, or
  of one of its jails (Terminal tab, Mapped logins; arcana-console's
  host terminal-login): that user's Terminal then runs `login -f` of
  the account, no password asked.  The host must allow it in
  /usr/local/etc/arcana/terminal-users, root's and mode 0600, every
  directory above it root's and not group or world writable; lines
  `host|jail:<name> <account> [+root] <console user>...`, uid 0 only
  with +root.  Without the file nothing changes (mapped logins are off,
  and the page says so).  The checks login -f skips are made by the
  agent: expired or locked accounts, a nologin shell, /var/run/nologin
  (not for uid 0), the login class's limits, an expired password.  A
  session counts only once utmpx shows exactly that account; the file
  is checked again every 2 s and a session it no longer allows is hung
  up, as one whose mapping is removed is within a second.
- Changing a mapping or the per-host terminal-prompt (allowed|never)
  needs a security-key session of the host's admin and If-Match on the
  request; both are audited.  The page's host forms (mute, rollback
  timer, readdress, repositories) write their own nodes by YANG Patch.
- New stream command terminal-as (7), nacm:default-deny-all.  The
  operator rule-list gains the protocol-operation rules terminal and
  terminal-as only on hosts whose exec-default is permit.  New fault
  empty-password (Major): a count of the accounts that log in with no
  password, their names only in the host's auth log.  New agent options
  --terminal-users (none turns it off), --terminal-getent,
  --terminal-nologin.
- Update the agents before mapping anyone: an older agent answers "this
  host's agent cannot do mapped logins".

### RFC 9061's IKE-less lists by PF_KEY (6.2.4); agent 0.320.0, console 0.465.0

- ietf-i2nsf-ikeless's ipsec-ikeless is served: running holds the
  controller's SAs and policies, kept in ikeless.cbor beside the agent's
  files (0600, the keys in it), each put in by PF_KEY as it is
  configured, an edit changing what differs alone and undone whole when
  a step is refused; the operational datastore lists every ESP SA and
  policy of the host's network, the controller's by their names, the
  rest (setkey's, an IKE daemon's, an interface's, the ipsec-sa job's)
  read only as esp/<destination>/0x<SPI> and spd/<id>.
- The notifications name the controller's entries by their names, and
  sadb-acquire's local prefix is the policy's source.
  arcana-ikeless-deviations is revision 2026-11-19: the lists are no
  longer deviated away, the per-SA replay statistics FreeBSD lacks are.
  net.key.preferred_oldsa is set to 0 when an SA is put in.  At the
  start the controller's policies are put back; its SAs the kernel lost
  leave running.
- Network > Base system > IPsec shows both lists, Arcana's entries with
  Edit and Remove, + SA and + policy by the model's form.  The ipsec-sa
  job is unchanged; its clear leaves the lists' SAs.

### SSL inspection, phase 2; agent 0.319.0, console 0.464.0

- An SD-WAN MBSF bound to zones is SSLproxy's: a zone whose only Squid
  function is its MBSF (no URLF, no MD+R, no DNF name with a `*`
  inside) has its TLS opened by SSLproxy (security/sslproxy, installed
  by the admin) instead of Squid's ssl-bump.  The apply issues the
  edge's CA from the tenant fleet's root where it has none, compiles
  the edge's sslproxy form (the zones' prefixes and UNIs), enables
  arcana_sslproxy and runs it in the service's FIB
  (arcana_sslproxy_fib).  Zones with a URLF or MD+R stay on Squid.  One
  service and one MBSF per edge; not a vnet-jail edge.  Install
  sslproxy on those edges before deploying.
- The inspection roots are the console's replicated document
  inspection-roots.json; a root made before in <datadir>/inspection/ is
  not read: press Renew on each edge's SSL inspection tab and have the
  clients trust the new root.
- New agent option --sslproxy-watch (default 30 s): set 27 is loaded
  again after an ipfw restart while SSLproxy runs.  A rule of SSL
  inspection's is any whose comment contains `sslproxy:`; the rc script
  also refuses to load when another set has a rule at 7.

### Suricata's forms in the module; agent 0.318.0, console 0.463.0

- arcana-sdwan's Suricata instances (ids-instance), SD-WAN's and the
  Security section's, have their form (spec) as the module says it: a
  container of ids-form (SIDs 96 600 to 96 638), no longer JSON text;
  conf is now state, Suricata's YAML as the agent rendered it, shown
  under each instance on the SD-WAN page.  Suricata's YAML is no longer
  taken whole (arcanactl sdwan ids without a spec is refused).
- Update the agent and the console together.  Nothing to save again: a
  kept form loads as it is, its name, divert and stopped (the
  instance's own) left out of it.

### No pools without ZFS in the kernel; agent 0.317.0

- A host whose kernel has no ZFS (zfs.ko not loaded, a UFS root) reads
  its pools, datasets and snapshots as none, where the storage read
  failed and with it every edit of the running datastore ("reading it
  failed: Input/output error").

### Updates taken and builds sent compressed alone; agent 0.316.0, console 0.462.0

- The agent takes arcana-agent's update only compressed (program-size
  is mandatory) and always sends its build back compressed;
  arcana-agent's build input has no compress leaf any more (SID 83100
  obsolete).  No client sends otherwise since agent 0.312.0 and
  console 0.460.0.

### Service starts and stops told at once; agent 0.315.0, console 0.461.0

- A service started or stopped by hand (or by anything else) is noticed
  within a second or two: a running service's main process is watched
  for its exit (kqueue EVFILT_PROC), and a stopped one's pidfile is
  checked when the host's processes start and every 15 s; only the
  service that changed has its status run again.  The change updates
  what viewers read and is sent as the new arcana-events event
  service-state ({service, state, pid}, SIDs 94909 to 94921); the
  Services tab re-reads on it, and workflows can trigger on "a service
  starts" or "a service stops".  The services collector's first look is
  10 s after the agent starts.  Services with no pid in their status and
  no pidfile are checked every 60 s.

### RFC 9899's ACL actions; agent 0.314.0

- RFC 9899's ACL actions are compiled to ipfw (PLAN-SDN-YANG 6.1.7).  A
  rate-limit is a dummynet pipe of the ACE's own (pipes 41000 to 44999
  and 51000 to 54999 are now the ACLs', two generations swapped with
  the rules; SD-WAN keeps 3000 up).  An edit with a rate-limit is
  refused where dummynet is not loaded (the agent does not load it for
  ACLs) or net.inet.ip.fw.one_pass is 0.  log-action is the rule's `log
  logdst` (syslog, bpf, rtsock).  counter-action is a count rule per
  name, read back by the new module arcana-acl (SIDs 96 800) as
  acls/counters.
- Move any rule of yours that sends to a pipe in those ranges first; a
  host with pipes of its own in 41000 to 54999 should renumber them.

### BFD in the prober's steering, a jail's echo socket every FIB; agent 0.313.0

- BFD session changes no longer remake the SD-WAN steering on BFD's
  reader thread: they are counted into the prober's worker with the
  probes' state changes, so a burst of both is one ipfw run.
- A jail's echo sockets are made by the helper with their FIB set
  inside the jail (helper verb icmp-socket takes family:fib); while a
  jail's target is in a table other than 0 the jail gets an echo socket
  for every FIB (up to 16), as the host already did.

### Updates only compressed; agent 0.312.0, console 0.460.0

- The console and arcanactl send an agent update only compressed, to
  an agent that says gzip-update in arcana-host's agent features; an
  agent before is refused ("this host's arcana-agent is too old for an
  update by the console: update it by hand (arcana-agent's port or the
  package)"), and is asked for no build either.  `arcanactl
  agent-update -p` is gone.  Every agent since compressed updates
  takes them.

### SSL inspection by SSLproxy, phase 1; agent 0.311.0, console 0.459.0

- Security > SSL inspection (docs/notes/ssl-inspection.md).  SSLproxy
  is a plugin (`pkg install sslproxy` from the tab's button); Arcana's
  rc script `arcana_sslproxy` runs it (the port has none).  The form
  renders /usr/local/etc/sslproxy.conf, checked by `sslproxy -Q`.  The
  clients' traffic reaches it by ipfw `fwd` rules in set 27 at rule 7
  (staged in set 26), loaded at start and removed at stop; a host whose
  ipfw sets 26 or 27, or rule 7, hold rules of its own is refused until
  they are moved.
- The edge's CA key is made on the host; the console signs it with one
  root per tenant fleet, kept in datadir/inspection/ (new action
  hosts/host/inspection-ca); clients install that root once (download
  on the tab).
- New: job kind `sslproxy`, module arcana-sslproxy (SIDs 96 500+),
  arcanactl `sslproxy`, agent options --sslproxy-conf and
  --sslproxy-dir.  Update the agent and the console together.

### IPsec a part of Network's Base system; console 0.458.0

- The base system's IPsec (manual SAs and policies by PF_KEY, setkey's
  ipsec.conf) is no longer a section of the Network tab of its own: it
  is a part of Base system, the IPsec button in its row after
  WireGuard, at #/hosts/<id>/network/base/ipsec.
  #/hosts/<id>/network/ipsec now opens Base system.  strongSwan stays
  its own section.

### SD-WAN instances' forms in the module; agent 0.310.0, console 0.457.0

- arcana-sdwan's BIRD, dnsmasq, unbound and Squid instances have their
  form (spec) as the module says it: a container of bird-form,
  dhcp-form, dns-form or proxy-form (SIDs 93 227 to 93 299 and 95 600
  to 95 842), no longer JSON text; the text the agent rendered stays
  the conf state leaf, shown under each instance on the SD-WAN page.
- Update the agent and the console together.  The agent's kept forms
  now write a BGP community as "AS:value" (was [AS, value]) and a
  Security URL filter's listen as entries of an address (was words):
  after updating, apply SD-WAN again (fresh) on each edge and save each
  Security URL filter again; until then such an instance kept the old
  way is refused when the agent starts.

### Out of memory fails one request; agent 0.309.0

- A request or a job that runs out of memory fails alone, "out of
  memory", instead of ending the daemon: allocations that fail come
  from an 8 MiB reserve mapped at the start, the request runs no more
  programs, a YANG edit is taken back and a safe-mode job is undone
  ("out of memory: undone").  A pipe2(2) that fails fails only that
  program.  The daemon still exits if the reserve runs out too.  The
  new option --alloc-fault is for tests only.

### RFC 9899 matches, PF_KEY news; agent 0.308.0

- ACL matches (PLAN-SDN-YANG 6.1.6): RFC 9899's ipv4-fragment,
  ipv6-fragment, extension-header and TCP flags-bitmask are compiled to
  ipfw (frag's df/mf/offset, `ext6hdr frag` and `frag offset`,
  `tcpflags`, `ext6hdr`); alternatives become an or-block.  Refused,
  nothing loaded: IPv6's last fragment; its first fragment unless
  net.inet6.ip6.fw.permit_single_frag6=0 and deny_unknown_exthdrs=1
  (the admin's to set); the ECE, CWR, AE and reserved flags (so RFC
  9899 Appendix B.1 as written); mobility, HIP and shim6 headers; match
  and any at once.
- IPsec news (6.2.3): the agent registers a PF_KEY socket and tells the
  kernel's SADB_ACQUIRE and SADB_EXPIRE as RFC 9061's sadb-acquire and
  sadb-expire, and sadb-seq-overflow once for an SA without ESN whose
  counter nears its end (read every 10 s); names `esp/<dst>/0x<SPI>`
  and `spd/<id>` until 6.2.4.  New modules: ietf-i2nsf-ikeless
  (SIDs from 95 200) and arcana-ikeless-deviations (95 400).  Where
  ipsec.ko is not loaded the agent logs once and retries every minute.

### A remade STAMP pair reaches the far end; agent 0.307.0, console 0.456.0

- The agent tells a tunnel interface's pair made, turned or put back as
  arcana-events' new event sdwan-key (its key case: interface, public;
  SIDs 80199 and 94900 to 94908, a third range of arcana-events).
- The console keeps the far halves each edge's targets were given
  (sdwan-state's stamp_sent), reads the far ends' sdwan-key events each
  manager tick, and makes an edge's probes alone again by its own apply
  when a far end's half changed, said in the audit trail
  (policies-applied, "the console, by itself").  Until then, a tick and
  an apply, stamp-unauthenticated is raised as before.
- Update the agents and the console together: an older agent tells no
  sdwan-key, and an older console cannot read the event.

### Sign-in retried when unanswered; console 0.455.0

- A page that cannot reach the console as it opens says so ("Cannot
  reach the console") and tries again by itself after 1, 2, 4, 8 s,
  then every 15 s; a sign-in, enrolment or added key whose request got
  no answer is sent again up to five times, the page saying it tries
  again, before an error is shown.
- Security, IDS/IPS: an instance's own rules, thresholds and Lua
  scripts cannot be changed again while the last change is being
  applied (their buttons wait), where such a change used to be dropped
  with only a toast.

### Steering on the prober's worker; agent 0.306.0

- When a probe target's state changes, the SD-WAN steering is made
  again on the prober's worker thread, not a thread of its own, so ipfw
  runs no longer delay probes.  Changes that arrive while a steering
  runs are applied together in the next run, on the states they end in
  (the same tables as one by one); a burst that ends where it began
  runs no ipfw; a choice that came and went within one run is not
  reported as steer-changed.
- A vnet jail's echo targets share one raw socket per jail, FIB and
  family, made once by the helper inside the jail and handed over;
  replies are matched to targets by ICMP id and sequence.

### arcana-enrol checks the CA first; agent 0.305.0, console 0.454.0

- arcana-enrol first asks the console for its CA (`GET /api/enrol`, no
  token) and stops, the token unsent and still good, unless each root
  is one the token pins.  An `-f` given with a token must be one of the
  token's fingerprints, or nothing is sent.  Update the console before
  running the new arcana-enrol against it: an older console has no
  `GET /api/enrol`, and the new arcana-enrol stops there (the token
  stays unused).  Tokens already made keep working.

### The agent's own pidfile, stale pidfiles, /dev; agent 0.304.0, console 0.453.0

- The agent keeps /var/run/arcana-agent.pid its own: written back if
  removed or replaced (fault `pidfile` meanwhile).  After an update, a
  restart rc cannot do is done by the agent's pid when
  arcana_agent_enable is YES.  The fleet workflow's `agents` step waits
  up to 60 s for each host to answer as the new build and fails
  otherwise.
- Services: an enabled service rc says is stopped while its program
  runs is shown "running, its pidfile is stale" (arcana-services
  pidfile-stale, pidfile, pidfile-pid); the service-action job `pidfile`
  (arcanactl service NAME pidfile, Mend pidfile on the page) writes the
  found process's pid, after checking its jail and argv.
- Storage mounts carry arcana-storage `dev`: devfs mounts on /dev, the
  nodes they hide (devctl, mdctl, vmmctl) and whether devd answers; the
  page explains each and how to mend it by hand, with no button.
- New agent options for tests: --rc-subr, --dev, --devd-pipe.
- Update the agents with the console: arcana-services, arcana-storage
  and the service-action job gained leaves.

### pkg jobs that know their phase; agent 0.303.0, console 0.452.0

- pkg's silence watchdog knows pkg's phase.  While pkg fetches, silence
  past --pkg-idle (600 s) still stops it; once it has begun installing,
  the job's trace says pkg waits on a package's script (with what pkg
  printed last), and pkg is stopped only after three times --pkg-idle
  of silence (30 minutes).  After an upgrade, what is still pending is
  read from pkg's catalogue (pkg version -U), without asking the
  repository again (a jail that cannot reach it no longer waits a second
  watchdog).  A failed fetch's error carries pkg's lines of it (URL and
  reason).  A running job's read carries what its program has printed
  so far (the last 16 KiB).
- The host's packages read and refresh name its running jails on
  pkgbase (arcana-packages pkgbase-jail, new SIDs).  Beside "Upgrade the
  jails", the host's lanes and how many of its jobs run now; its confirm
  says both, and names the jails on pkgbase whose FreeBSD base moves
  with the upgrade.  The raw output says "running" for a program still
  at work.  The pkgbase list needs the agent of the same change.

### Manual IPsec in the core, console 0.451.0

- Manual IPsec (the ipsec-sa SAs and SPD policies by PF_KEY, setkey's
  ipsec.conf and the kernel's SPD) is a core section of the host's
  Network tab, IPsec (#/hosts/<id>/network/ipsec), shown whether or not
  strongSwan is installed: it is the base system's (pfkey(4), ipsec(4),
  rc.d/ipsec), not strongSwan's.  Its form gains the policy and
  unpolicy verbs.  The strongSwan plugin's section is now strongSwan
  (network/strongswan) and has IKE alone (swanctl, VICI); a link to
  network/ipsec now opens the base system's section.

### pkg asks its repository first; agent 0.302.0, console 0.450.0

- Before pkg update, upgrade, install, or a jail's base by pkg, the
  agent fetches the repository's meta.conf from where pkg runs:
  attached to the jail, the SRV record followed, PKG_ENV's proxies
  used, IPv6 and IPv4 raced.  If nothing answers within `--repo-reach`
  seconds (8), pkg is not started and the job fails saying what was
  tried and which address families the jail or host has.  A job's
  `no-repo-check` skips this (arcana-jobs pkg-upgrade, pkg-install and
  jail-base; arcana-packages refresh and upgrade; `arcanactl -R`; the
  package boxes' "Don't check the repository").  A pkg stopped for
  silence now says whether the repository answered when asked after.
- Watched pkg runs carry ARCANA_AGENT_JOB and ARCANA_AGENT_JOB_TITLE; at
  start the agent stops what a predecessor left of them (SIGTERM, then
  SIGKILL after 5 s) and lists each as a job that failed, "stopped: the
  agent restarted under it".
- arcana-bird gains a channel's family, preferred and filtered, and a
  BGP neighbour's interface; a link-local neighbour's address no longer
  carries `%iface`; routes counts are read when BIRD prints filtered, and
  a since of date and time is kept whole.  The BIRD tab shows the
  neighbour's interface and local AS, and each channel's family with
  its counts.
- Update the agents with the console: the jobs and packages actions
  gained a leaf, and arcana-bird four.

### IPsec policies by PF_KEY; agent 0.301.0, console 0.449.1

- **Policies** (PLAN-SDN-YANG 6.2.2): `ipsec-sa policy` sends a
  selector's traffic through an ipsec(4) interface's manual SAs as well,
  both ways (out at level unique on its reqid, in at level use), and
  `ipsec-sa unpolicy` takes them out; `clear` takes Arcana's policies
  after the SAs.  They are global PF_KEY policies of a priority of
  Arcana's own (0x7fa2c000), after ipsec.conf's; ipsec.conf's, an IKE
  daemon's and the interfaces' own are never touched (a selector of
  theirs fails the job), and policies are deleted by the id a dump
  read, never by selector.
- `ipsec-sa set` and `derive` now fail, before anything changes, when
  the reqid given is not the one the interface's own policies have.
- The ipsec.conf read shows the kernel's SPD read by PF_KEY, each policy
  told whose it is; the agent no longer runs setkey(8) at all
  (ipsec.conf itself is still rc.d/ipsec's).

### A host's terminal, agent 0.300.0, console 0.449.0

- A host's **Terminal** tab runs that host's own login(1) on a
  pseudo-terminal (arcana-stream's new terminal command), or a jail's
  own login through jexec(8), in xterm.js (5.5.0, with addon-fit
  0.10.0, vendored; MIT).  The person logs in with an account and
  password the host checks with PAM; Arcana picks no user and runs no
  shell of its own.  Only console users signed in with a security key
  who are operators or admins of the host may open one (no API tokens),
  and each session is in the audit trail (terminal-refused,
  terminal-opened, terminal-closed with bytes each way, its length,
  the login name when the host tells it, and why it ended).  The agent
  allows 8 sessions at once and hangs up one nobody types in for 30
  minutes (`--terminal-idle`); `--terminal-login` names the program for
  tests.  Hosts whose NACM exec-default is deny give terminals to group
  admin only until a rule permits `arcana-stream:terminal`.  Update the
  agents before using the tab: an older agent refuses the stream.  The
  plan is docs/PLAN-TERMINAL.md.

### SD-WAN's plan after a keep, console 0.448.3

- SD-WAN: the Edges tab no longer shows a loader for good when the plan
  answered before the document's reread after a form's keep; a plan
  asked before a keep is dropped and asked again.  Deploy, when
  refused, says why on the button and in its title (no plan, an apply
  runs, packages missing, nothing to do).

### RFC 9899's defined sets, agent 0.299.0, console 0.448.2

- RFC 9899's defined sets (ietf-acl-enh; PLAN-SDN-YANG 6.1.5) are
  served with the ACLs and compiled to ipfw: prefix sets (and aliases'
  prefixes) as tables named acl-0-*/acl-1-*, which the ACLs own like
  sets 28 and 29 (an admin's rule naming one refuses an ACL edit, as
  does net.inet.ip.fw.tables_sets=1); port sets as lists or number
  tables, protocol sets as or-blocks, ICMP type sets as lists, aliases
  decomposed.  An edit fills the other generation's tables and swaps
  sets 28 and 29; no table is ever swapped.  RFC 9899's fragment,
  extension-header, flags-bitmask, log-action, counter-action and
  rate-limit are refused until compiled.  The new module
  arcana-acl-deviations lets RFC 8519's IPv4 flags stand alone again
  (RFC 9899's ipv4-fragment must refused them).  SIDs 94 600 to 94 899.
  Update the agents together with the console.

### IPsec SAs by PF_KEY, agent 0.298.0

- Manually keyed IPsec SAs (`ipsec-sa` set, derive, commit, clear;
  PLAN-SDN-YANG 6.2.1) are set by PF_KEY (pfkey(4) messages, as
  setkey(8) builds them) from the agent's own process, and each SA is
  read back after it is added: the job fails and says what differs.
  setkey(8) is no longer run for them; the agent's `-9 setkey` option
  is gone and `--pfkey socket` points it at a test's stand-in.  A clear
  deletes each SA between the two ends by its SPI, found by a dump,
  rather than with setkey's deleteall.  Otherwise unchanged (the same
  window, ESN, NAT-T and algorithms); needs ipsec.ko loaded, as before.

### ACL refusals, logging and statistics; agent 0.297.0, console 0.448.1

- **ACLs** (PLAN-SDN-YANG 6.1.3, 6.1.4): what ipfw cannot match is
  refused with the node at fault as the error-path and the reason in
  the message (operation-not-supported; invalid-value, in-use and
  resource-denied for the rest); arcanactl says the node after a
  refusal at commit, "(at /module:...)".  log-syslog compiles to the
  rule's `log logdst syslog` (syslogd(8), LOG_SECURITY, capped by
  net.inet.ip.fw.verbose_limit).  Feature acl-aggregate-stats: each
  ACE's statistics in the operational datastore are its rules'
  counters, counted from the last edit.  The console rebuilds for the
  feature.
- **libcblink 0.2.29**: the node a handler names is kept as the
  error-path at commit (it was replaced by the handler's top node, so
  every handler's error-path was lost).

### The archive's settings on the page, console 0.448.0

- A host's Monitoring tab has an Archive form under Sampling
  (PLAN-SDN-YANG 5.6.3): whether the agent archives its samples, the
  budget in MiB, and each class's step (10 to 3600 s, 60 when empty)
  and retention (1 to 3660 days, 30 for host and 7 for the others when
  empty), checked as the agent checks them and saved with the sampling
  in one commit of arcana-history, so neither form loses the other's
  settings.  Kept in history.conf as `archive=`, `budget=` and
  `class=name:step:retention`; before, only RESTCONF or the file set
  them.

### BIRD's Configuration button, console 0.447.1

- The BIRD tab's Configuration button stays disabled until the host's
  configuration has been read (its title says so); before, a click
  while it was still loading did nothing.

### SEN of the daemons' blocks, SAN on every path; agent 0.296.0, console 0.447.0

- **SEN for blocks by unbound, Squid and c-icap** (MEF 138, SASE-6):
  the agent reads the SD-WAN daemons' own logs of what they blocked
  (DNF and PDNS by unbound, URLF, MBSF and DNF's inner wildcards by
  Squid, MD+R and malware by c-icap and ClamAV), matches each line back
  to its zone, function policy and list, and tells it as the new event
  sdwan-block (arcana-events' block case, SIDs 80162 and up); the
  console makes a SEN of it as of ipfw's denies and Suricata's alerts.
  Update the console with the agents.  The services' Squid now logs in
  its own arcana format to `-v`'s directory (`/var/log` by default)
  `/squid/sdwan-sw<fib>-access.log`, c-icap to
  `/c-icap/sdwan-sw<fib>-server.log`, and their unbound to
  `sdwan-dns-<name>.log` beside the agent's kept files, not to syslog;
  the next apply renders these files again.  A PDNS's A and AAAA
  entries and its no-match make no SEN yet (unbound logs none).
- **SAN on every path**: SANs are made where the L3NM is kept, so a
  RESTCONF write of it and the SAP network's merge make them too, not
  the document's PUT alone.

### ACL match table, agent 0.295.0

- **ACL match table** (RFC 8519, PLAN-SDN-YANG 6.1.2): the agent now
  compiles DSCP, length, IPv4's TTL, ECN not-ECT/CE, flags and
  identification, IPv6's flow label, TCP's sequence/acknowledgement
  numbers, flags (not CWR/ECE) and window, the ingress and egress
  interface, and Ethernet MAC addresses, masks and the IPv4/IPv6
  ethertype; the eth and mixed ACL types and features are served.  An
  ACL with an Ethernet match tags frames on ipfw's layer-2 pass and
  decides on the IP pass: it needs `net.link.ether.ipfw=1`, set by the
  admin (the agent never sets it), and is refused on an egress
  attachment.  Matches ipfw cannot express are still refused by name,
  nothing loaded.  No new SIDs.

### The long run on the page, console 0.446.0

- A host's Monitoring tab shows its long run from the agent's archive
  (PLAN-SDN-YANG 5.6.3b): pick a class (host, interfaces, disks, jails,
  FEC relays, probes) and a range (1 h, 6 h, 1 d, 7 d or all the class
  keeps); a class of many series is a table to pick one from; a gap is
  drawn as a gap; what the agent keeps per class is a table too.
  Setting the sampling on that tab no longer resets the archive's
  settings to their defaults.  Needs an agent with read-archive
  (0.294.0).

### Streams closed offline, console 0.445.1

- The page closes its fleet event stream and subscriptions while the
  browser is offline, and opens them again (reading what came in
  meanwhile) when it is back: before, they stayed open, and each event
  redrew the map under a drag on a large fleet.  And while the hand
  drags a host, bends a line or pans the map, the page draws nothing
  else until it lets go (or holds still 3 s): a tick, a late answer or
  an event no longer rebuilds the map under it, which on a large fleet
  also stalled the drag.  Found by the flaky pwa_test:pwa_map_fleet,
  which now runs in a few minutes and says what it saw when it fails.

### The archive, ACLs, rtadvd; agent 0.294.0, console 0.445.0

- **The archive** (PLAN-SDN-YANG 5.6.3): the agent keeps the long run
  of its samples on disk, in `archive/` beside history.conf
  (`/usr/local/etc/arcana/archive`; `--archive` moves it): the host's
  figures, each interface's, disk's, jail's and FEC relay's, and each
  probe target's, a point every 60 s per class, a file per class per
  UTC day.  The host is kept 30 days and the others 7, the whole
  within 128 MiB, the oldest day of any class going first.  Settings in
  history.conf (`archive=`, `budget=`, `class=name:step:retention`)
  and in arcana-history's new `archive` container; read with
  arcana-history's `read-archive` action (`arcanactl action history
  read-archive class=host`), also over the console's RESTCONF, which a
  viewer may use.  The history state gains `archive`.  Expect up to
  about 50 MB a week on a host with many probe targets.  The page's
  long-run view is not made yet.
- **Access control lists** (RFC 8519, PLAN-SDN-YANG 6.1.1): the agent
  serves ietf-access-control-list and compiles it to ipfw: set 29,
  staged in set 28 and swapped in whole, rule 8 and rules 60000 to
  64999.  An ACL change is refused while an admin rule sits at those
  numbers or in those sets.  The ACLs are kept in acls.cbor beside the
  agent's files and applied again at its start; nothing changes on a
  host until ACLs are configured.  New SIDs: 93 400 to 93 599.  The
  console's schema carries the module; nothing in the page reads it
  yet.
- **Router advertisements by commit**: `rtadvd_interfaces` is read as
  rc.d/rtadvd reads it.  With rtadvd enabled and the list unset or
  `auto`, a record's change leaves rc.conf alone and reloads rtadvd; it
  no longer stops rtadvd or narrows the list to one interface.  A
  change auto cannot express is refused: name the interfaces in
  `rtadvd_interfaces` first.  Taking the last interface off sets
  `rtadvd_enable=NO`.  A host already left with `rtadvd_enable="YES"`
  and an empty `rtadvd_interfaces` in /usr/local/etc/rc.conf.d/arcana
  runs rtadvd on every IPv6 interface at its next boot: set
  `rtadvd_enable="NO"` there.
- **BGP routes on the page**: the SD-WAN Paths tab now shows each
  service's BGP routes (BMP) from the agents' reads, which the page's
  own read had left out, so the view showed nothing before; its tables
  have a filter, cleared when SD-WAN opens or the tab changes; a host's
  edge no longer shows its vnet jails' BIRD instances.
- **BMP of a vnet jail's edge**: a station's listener, made in the
  jail, is closed when the jail stops (it held the jail dying) and made
  again in the jail's new network when it runs again, so the station
  hears BIRD after a jail restart without the service applied again.
- **libcblink 0.2.28**: a list's keys, `unique` statements and a
  leaf-list's values are checked in linear time (they were quadratic
  in a peer's edit); an optional connection limit per source address
  (`CBL_LIM_MAX_CONNS_PER_SRC`, off unless set); a union's string
  member chosen by the validator's own patterns, in C.UTF-8; a mounted
  node keyed twice refused.

### Route monitoring, agent 0.293.0, console 0.444.0

- **BMP** (RFC 7854, PLAN-SDN-YANG 5.6.2): a service's **Route
  monitoring** (the service form's last fieldset; arcana-l3nm's
  route-monitoring, updates-kept 64 unless set) has each of its BIRD
  instances send BMP to the edge's agent, on 127.0.0.1 port 1790 plus
  the instance's FIB (arcana-agent's new `--bmp-port` moves the base).
  The agent keeps each BGP peer, up or down, its prefixes announced and
  withdrawn before and after the import policy, and the last updates;
  the console reads them with the edge's state (arcana-sdwan's bmp
  under each BIRD instance) and the service's page shows them under
  **BGP routes**.  A monitoring instance's BGP channels keep their
  import table, which BIRD needs for the pre-policy view: more memory,
  a full table's worth for a full table.
- arcana-sdwan has a third SID range (93 200); arcana-l3nm two new
  items.

### libcblink 0.2.27, agent 0.292.2, console 0.443.2

- **libcblink 0.2.27**: once `cbl_conn_free()` returns on a thread other
  than the connection's loop, nothing more is delivered on it (before,
  the loop could still answer a request already arriving before the
  posted teardown ran).  Found by the VM round.
- Agent root tests: `routes` opens a socket of its own (a host with no
  listener had none to list), `probe_dscp_packets` reads tcpdump's IPv6
  lines that leave out a class of 0, `jail_make` expects the refusal of
  a file with another jail's block.

### Alternate marking off, agent 0.292.1, console 0.443.1

- **Alternate marking is refused** (the service form's block, the
  rules' `altmark`): it swaps two ipfw tables of `valtype dscp` each
  block (`IP_FW_TABLE_XSWAP`), and the kernel's ipfw corrupts their
  values when it does (three swaps leave `62 61` where `62 63` was) and
  panics when they are flushed (`Refcount is 0 on kidx`, in
  unref_table_value; on a kernel with INVARIANTS).  Found in the VM
  round with plain ipfw commands.  The code stays, refused at the
  console's check and at the agent, until ipfw is fixed.

### Flow records, agent 0.292.0, console 0.443.0

- **A service may record its flows** (NetFlow version 9, RFC 3954;
  PLAN-SDN-YANG 5.6.1): the service form's **Flow records** (an IPv4
  collector, its UDP port, 2055 by default; one packet recorded in N;
  the active and inactive timeouts, 1800 and 15 s), arcana-l3nm's
  `flow-export`.  Each edge then has, for each such service, an
  ng_netflow(4) node `arcnfK` given a copy of each packet into and out
  of the service's tunnels by ipfw `ngtee` through ng_ipfw(4) (rule 9
  of the SD-WAN set, hooks 61000 and up), its records sent by an
  ng_ksocket(4) over UDP from FIB 0.  The console has each such edge
  load and keep ng_ipfw, ng_netflow and ng_ksocket; the agent refuses
  the records where ng_ipfw is not loaded, since an `ngtee` rule then
  drops what it matches.  The nodes go and come with the set.
- **Host edges alone**: ng_ipfw's netgraph node is the host network's,
  so an edge that is a vnet jail (or an agent itself in one) cannot
  record flows; the console leaves such edges out and the agent
  refuses flowexp there.
- ng_netflow sends a datagram once it is full: a quiet service's
  expired flows wait until more come (a flush is kernel work, TODO.md).
- An agent before 0.292.0 refuses the rules' `flowexp`: update the
  agents before turning it on.  arcana-sdwan and arcana-l3nm are
  numbered again.

### A commit's warning always said, console 0.442.3

- What the host warns of in a commit it took (a condition it had
  before, a reference to an interface not there yet) is a toast of its
  own after any save of the page's (ycommit.c); before, a form that
  closed on success and toasted its own words (the generic YANG form,
  the job lanes, router advertisements, a tunnel's monitors, sampling)
  dropped it.

### Every alarm type a row of the alerts' cases, console 0.442.2

- Settings, Notifications: the mail's and Telegram's cases have a row
  for each type a host's alarm inventory (`ietf-alarms:alarms/
  alarm-inventory`, RFC 8632) has that the page does not name, labelled
  with the host's description; before, a newer agent's type had no row
  until a case was kept for it (the agent's `alarm-list-full` had none).

### A job's program followed while it runs, agent 0.291.0, console 0.442.0

- **Follow output**: a job's program step, picked in its trace while it
  runs, has **Follow output**: what the program has written so far,
  standard output and standard error, at once, then each piece as it
  comes, until it exits ("The program has exited"); **Stop** lets it
  go.  One step at a time on a page.
- On the agent, arcana-stream's command 5, `exec-follow` (names `job=`
  and `step=`, the step's number in the job's trace): a job's program
  keeps a live copy of its output while it runs (ira/live.c) and sends
  it to each follower, sixteen at once at most; the copy is let go once
  the program has exited and no one follows, the output being in the
  trace from then on.  A program whose output is not kept (keys in its
  words) has none to follow.  Every role that reads a job's trace may
  follow it (NACM's default; no rule needed).
- On the console, a page's stream takes the source
  `out-<host>.<job>.<step>`, judged as a read of the host is: each piece
  an event of that name, `{"text": ...}`, whole UTF-8 characters; the
  end `<name>.end` with `{"done": true}`.  Taken again it starts from
  the program's start.
- `arcanactl job-follow id step` writes the same to its standard
  output.
- A service job that ended no longer reads the settings of a service
  with no name (no service open) and takes the trace with that read's
  error.
- A program's output comes as the program writes it: one that holds its
  output back while it writes to a pipe (stdio's buffer) comes in
  pieces of that buffer.

### Alternate marking, agent 0.290.0, console 0.441.0

- **A service may measure its tunnels by alternate marking** (RFC 9341):
  the service form's **Alternate marking block, s** (arcana-l3nm's probe
  `alt-marking-period`, 2 to 3600 s; none, off).  The edges' ipfw then
  has, in the SD-WAN set (30): on the way out of each tunnel, first of
  all (rule 9), two `count` rules and a `setdscp` that clears the
  colour bit; on the way in, last (rule 11, after the console's rules
  there that only count or mark, before its first that ends the pass:
  a flow's dummynet queue or pipe, the skip to the way out), a
  `setdscp tablearg` that sets the DSCP's lowest bit in every other
  block, two `count` rules, and a `setdscp` that clears the bit on the
  outer header of the tunnel's own packets alone (GRE; IP in IP or IPv6
  for gif; UDP to the far end's port for wg and GENEVE; ESP too when
  IPsec carries it; a uswe or relayed tunnel's outer packets keep the
  colour on the underlay); two colour tables a service and
  `arcam_even`, made and destroyed with the set.  A flow's queue or pipe
  by DSCP matches the class and its coloured neighbour (`dscp 46,47`):
  nothing follows dummynet (`net.inet.ip.fw.one_pass`), so the colour
  comes before it, and its count of what went into the tunnel counts
  what dummynet then drops (a full queue, a pipe's rate) as lost in the
  tunnel.  The admin's own rules are not touched: the marking goes and
  comes with the SD-WAN set, its kept file, its undo and safe mode.
- **DSCPs**: the standard classes (CS, AF, EF, VA) keep their codepoints
  on the underlay and past the far end; inside a tunnel an odd block's
  packets carry the class's DSCP plus one.  What came with the lowest bit
  set (LE, RFC 8622's 1; the local and experimental pools) is carried as
  its even neighbour (LE as CS0).  A service with alternate marking takes
  only even DSCPs for its probes and classes (refused otherwise).  What
  remains so while a service has alternate marking on: an admin's own
  rule after Arcana's band (past rule 99) that matches a DSCP on the way
  out by a tunnel sees the colour in odd blocks (`dscp 46` misses half
  the EF; write `dscp 46,47`), and one that sets a DSCP there overrides
  the colour (those blocks show everything lost one way); traffic that
  arrives with the low bit set (LE, the local-use codepoints) is
  delivered as its even neighbour.
- **Blocks are the wall clock's**: both ends of a tunnel number them by
  CLOCK_REALTIME over the block's length, so the edges' clocks are kept
  within a quarter of a block of each other (ntpd, chronyd); a block read
  outside its guard band is marked not valid.
- The loss of each tunnel's each way by block and RFC 9342's clusters
  are the Paths tab's **Alternate marking** tables and
  `/restconf/data/arcana-console:sdwan/alt-marking`; each edge's blocks
  are arcana-sdwan's state (`alt-marking`) and the event `sdwan-altmark`.
  An agent before 0.290.0 refuses the rules' `alt-marking`: update the
  agents before turning it on.  arcana-sdwan, arcana-events, arcana-l3nm
  and arcana-console are numbered again.

### A cluster's setup and enrolment tokens through its log, console 0.440.0

- **A cluster's setup token is its leader's.**  The node that leads
  makes it, writes its text to its own `setup-token` alone, and puts its
  SHA-256 through the log; every node takes it, and its sign-in page
  says which node has it (`setup_node` in `/api/auth/status`).  A
  follower that had a `setup-token` of its own takes it away.  Before
  there is a leader a node says so (503, `setup_waiting`) instead of
  making one.  The first owner, by a key or by a password, is the write
  of the log that spends the token: one registered on another node at
  the same time is refused, "set up already".
- **Enrolment tokens are the cluster's**: made on one node, a host
  enrols with it through any node, once; one sent to two nodes at once
  enrols once.  A token lasts `enrol_ttl` seconds (web.conf, 3600 by
  default) by the leader's clock.  An enrolment token made before the
  update was in one node's memory and is gone: make another.
- **Every node of a cluster is updated before a token is made**: an
  older node passes over the new writes of the log, and would not know
  the tokens.  A cluster set up before keeps its owners; one not yet set
  up is set up with the token its leader makes once all are updated
  (`cluster-tokens.json` in each node's data directory is the cluster's
  and is written by the log alone).  Without `WITH_CLUSTER` nothing
  changes.

### libcblink 0.2.24: rules held whole, the configuration held whole, agent 0.289.0, console 0.439.0

- **Access rules with a path that does not compile** (a prefix such as
  `/if:interfaces` where the module's name goes, a typo) are no longer
  passed over.  A deny rule of them denies, to its rule-list's groups and
  for its operations, all of the module its `module-name` names (or its
  path's first step, where that is a module; else every module); a
  permit rule never matches.  The agent raises the fault `nacm-rules`
  (Major for a deny, Minor for a permit) on `nacm` with the rule and why,
  and clears it once the rules are written whole.  Writing such a rule
  is refused; the access rules form says why.
- **A path rule with key predicates** is held to an action's target
  (`$USER` too), and a delete is checked for every node it takes away.
- **A commit holds the whole configuration** to its `when`s, `must`s and
  references: a change that leaves another node's leafref dangling is
  refused.  What a host had failing before, left as it was by the
  change, is not: the commit's answer warns of it, and the page says the
  warning with the save.  A reference to what is not there (a route by
  an interface a service, a clone or a jail makes later) never refuses a
  commit on a host: running is the live system's, and the commit warns
  of it, naming the leaf.
- **JSON to a host** is stricter: a member name that is a path, one
  child named twice (`x` and `m:x`), a decimal64 number with more
  fraction digits than its type has, are refused rather than taken
  otherwise.

### The page's streams on one EventSource, console 0.438.0

- **Each page holds one event stream**, `GET
  /restconf/streams/page/json?fleet=1&sub=<id>,<id>`, instead of one for
  the fleet's stream and one for each subscription: every tab shares the
  browser's one HTTP/2 connection, and the streams held on it are few.
  Each event is named by its source, `fleet` or `sub-<id>` (and
  `<name>.open`, `.end`, `.error`, `.info`); a subscription established
  later, or given up, is said to the stream by `POST
  /restconf/streams/page/<stream id>` from the same session.
- **A plugin that listened to `window.arcanaStreams[<id>]`** (an
  EventSource each) listens on `window.arcanaStream` for the source's
  name instead; `window.arcanaStreams` now maps the page's ids to those
  names.
- `/restconf/streams/<host>/json`, `/restconf/streams/fleet/json` and
  `/restconf/subscriptions/<id>` stay as they were, for RESTCONF clients.

### Console plugins: themes and guide packs as data, code only when trusted, console 0.437.0

- **A plugin with scripts or styles must say `"trusted": true`** in its
  `plugin.json`, or the console lists it as refused, with why, and
  serves none of it: its scripts run as every user who opens the page,
  with their session.  An enabled plugin that does not say so stops
  being served at the console's first look after the update (open pages
  keep its code until they are loaded again).  Settings, Plugins shows
  trusted plugins apart, under a warning, and asks the owner before
  enabling one; an owner who enabled one before has it enabled still,
  once its manifest says it is trusted.
- **Themes and guide packs are data**: the manifest names them
  (`themes: [{id, name, file}]`, `guide-packs: [{id, name, expressions,
  lines}]`), the console checks their JSON (a theme's tokens by name and
  grammar, no `url()` or anything that fetches; a pack's pictures files
  the plugin lists; every string text) and the page applies them with
  its own code, with no script of the plugin's.  `provides` says
  `theme` and `guide-pack` exactly when the manifest has them, and a
  plugin of data alone provides nothing else.  `plugin.json` is now
  served too (the page reads it).  A data plugin disabled is put away
  at once, in open pages too.
- **What an admin does**: a script plugin that only provided a theme or
  a guide pack loads again only once marked `"trusted": true`; better,
  rewrite it as data (its manifest names its files, its script goes).
  The first-party ones are converted: `template` 0.2.0 and
  `guide-after-hours` 1.1.0 are data, `game-mode` 0.31.0 is trusted and
  takes the guide packs of data (`Arcana.on("guide-packs")`); each needs
  this console.  Install the new copies over the old directories.
- An SVG of a plugin is served with a policy of its own (`sandbox`,
  nothing fetched) and as an attachment: a picture for an `<img>`.
- A theme picked from a plugin is kept in the browser as
  `p:<plugin>/<id>`; when its plugin is disabled the page wears the
  default until it is enabled again.

### The cluster chosen at the build, and Raft made safer, console 0.436.0

- **A console has no cluster unless it is built with one.**  From this
  version a console built from a tree or from the port is built
  without the cluster (`nodes.c`, its Raft, the consoles' family):
  `WITH_CLUSTER=yes` in `config.mk` (`make config` offers it) or the
  port's `CLUSTER` option (off by default, `make config` in the port)
  builds it.  A console that stands alone needs nothing: its data
  loads as before, and nothing of the cluster listens.  **A deployed
  cluster must choose it before updating**: a node built without it
  refuses to start with its `cluster` block, saying "built without the
  cluster: build with WITH_CLUSTER=yes".  For **Update console** the
  line goes in `/usr/local/etc/arcana/config.mk` of the host the
  console runs on.
- **A cluster's nodes are updated together.**  The consoles' family
  changed (a pre-vote, when an append was sent, a lock's write and its
  token) and so did a lock's write in the log (how long, not until
  when): stop every node, update every node, start them again.  The
  data directories, `cluster/` among them, stay as they are.
- **Raft.**  A node that heard from the leader within the least
  election time (1.5 s) votes for no other, and a node asks whether
  it would be elected before it raises its term (the pre-vote): one
  cut off from the leader alone, or from all, no longer unseats it.  A
  leader's lease is reckoned from what a majority answered in its
  term, never whole at its election, so two nodes never both run the
  schedulers or grant a lock.  The term, the vote and the log are
  written by a thread of their own, the votes and acknowledgements
  sent once they are kept, the directory fsync'ed with each rename.
  The documents a node is sent never take it back past what it
  applied, and it keeps the writes after them it holds.
- **Locks** are held once their own write is applied as it was
  given (a leader that loses its place first gave nothing), and each
  node keeps a lock's time by its own clock.  An **SD-WAN apply** is
  one in the cluster at a time: another node's apply is refused with
  409 while one runs, and an apply whose lock is lost (renewed before
  each step's jobs) stops rather than go on beside another.
- **A change a follower made, not yet written on it in five seconds**,
  is accepted all the same (it is the cluster's); until the follower
  has written it, every reply of that node carries `Warning: 110` and
  its `arcana-console:cluster` says `behind`.
- **The audit trail and the SENs and SANs are each node's own** in a
  cluster: each record says the `node` that kept it (a console of no
  cluster writes them as before).

### Feeds held back, viewers' reads, the hosts' default for actions, console 0.435.0, agent 0.287.0

- **Threat feeds.**  The agent loads a feed's table by libipfeeds' own
  sh(1) script, under the same lock as `ipfeeds(8)`
  (`/var/run/ipfeeds.<table>.lock`, lockf(1)): a cron job of
  ipfeeds(8) on the same table waits for the agent's load and the
  agent for it.  The console no longer delivers a list of fewer than
  half the entries of the one delivered last: the feed says *held
  back* with both counts, the hosts keep the last list, and a console
  owner, or whoever last saved the feed, presses **Take it anyway**
  (arcana-console's `threat-feeds/feed=<id>/take`).
- **Viewers and the hosts' programs.**  A viewer's service read, and
  the services list's running state, come from what the agent last saw
  (an operator's or the admin's read, or the agent's own look every
  five minutes): no rc.d script runs for a viewer, and the detail has
  no description for one.  A vnet jail's own ipfw, swanctl, ifmcstat,
  birdc, wg and sysctl are run for an operator of the host alone.
  Viewers who read those in jails now see why they are refused; give
  them an operator's role on the host where they need them.
- **The hosts' default for actions** (Settings, AAA, Roles): permit, as
  before, or deny, written by the next **Synchronize roles to the
  hosts**: exec-default deny, and every action Arcana lets every role
  run permitted by name for every user.  Nothing changes on a host
  until its roles are synchronized; reads stay permit.
- **stampd's keys.**  A tunnel whose derived SSID already has four
  keys in the key file (the admin's counted) has none written: logged,
  and a Warning fault `stamp-unauthenticated` on `reflector:<target>`.
  A key file stampd would refuse (an admin's fifth key of an SSID) is
  not written, nor stampd told: a fault on `reflector:<key file>` until
  it is mended.
- **HAST.**  `hastctl create` and a role are refused for a resource
  whose local provider is the system's (mounted, swapped on, a pool's).
- **Faults** of SD-WAN BIRD instances, their neighbours and BFD
  sessions, IDS instances, the mail watch and manual IPsec key
  rotation that an agent before left open for a subject since gone
  are cleared at the new agent's first look.

### Tokens as themselves, sign-in, enrolment, console 0.434.0, agent 0.286.0

- **API tokens on the hosts.**  A read token is said to a host as the
  NACM user `token-read` (in no group: a viewer, secrets masked, BIRD's
  texts and the services' values left out), a write token as its
  maker, no longer as `console`.  A write token whose maker the host's
  rules have in no group (an owner made after the host's roles were
  last synchronized) is refused there what the maker would be: an
  owner synchronizes the roles once (Settings, AAA, Roles, or each
  host's nacm-sync) and it is let.  A token reaches no more of the
  console than its maker's console role and tenant allow either: the
  token of a tenant's user no longer reads the SD-WAN, the L3NM, the
  virtual networks, the prefix lists or the threat feeds.  `console`
  and `token-read` are no user's names.
- **Signing in.**  The sign-in start names no key.  A passkey (a key
  registered as a discoverable credential, as the console has asked
  since keys were first registered, when the authenticator could)
  signs in with **Sign in with a key** and no name.  A security key that
  keeps no passkey is asked for by its user's name: the browser that
  signed in before remembers it and the button works as it did; on
  another browser, **An older key? Sign in by name** with the user's name
  (`admin` for the built-in owner).  The owner who signed in only with a
  key sees no change on the same browser.
- **One's own password** is changed with the current one, or, for one
  with none yet, with one's key (the browser asks for it); an owner
  sets another's as before.
- **Enrolment tokens** (`arce1_...`) carry the CA's fingerprints: the
  console's command is `arcana-enrol -s <url> <token>` alone, and the new
  `arcana-enrol` needs such a token (or `-f`, or `-i`).  Tokens made
  before the update no longer work: make another.
- **The unix listener** is 0660, owned by the console's user, its group
  the console's own unless `listen_group` names another (a reverse proxy
  that connects over it must be in it, or named); `listen_mode` sets
  another mode.

### Links in the files the agent writes, agent 0.281.0

A file the agent changes through libvarconf (rc.conf and its
rc.conf.d files, sysctl.conf, loader.conf, rtadvd.conf) that is a
symbolic link stays one when root made it: the file it names is
written, beside itself, where before the link was replaced by a plain
file. Anyone else's link is refused, neither followed nor replaced.
The directory written in must be root's and writable by no one else
(not group, not other, sticky or not), else the write is refused with
why. One of several hard links is refused: make it one file, or the
others symbolic links. A string written
into rtadvd.conf holds no control character, and after a ":" (where
rtadvd splits a field) addresses' hex digits, dots, "/" and ","
alone, never another field. The agent and the console are built with
`_FORTIFY_SOURCE=2` and full RELRO.

### The build user, reads by role, signed versions, agent 0.284.0

Update the console first, to 0.433.0 or later, then the agents: from
agent 0.284.0 on, an update's signature covers the host it is for (its
hostname), its version, its SHA-256 and whether it may replace a newer
agent (downgrade), and an agent refuses a program a console before
signed. The console of 0.433.0 signs the new way.

An agent builds (**Build agent here**, **Update console**, `arcanactl
agent-build`) as `_arcanabuild`, a user of its own, no longer as
`nobody`, whose processes are every daemon's; what it builds is signed
by the console and run as root on every host. The package supplies the
account. The current Agent also provisions the default account at startup
when running as root, including on a host upgraded by **Update binary**.
It uses UID and GID 863, with password login disabled and no home. A UID
or GID conflict is reported in the Agent log. An administrator supplies an
account explicitly named with `--build-user`.

A build requires a dedicated account with no running processes and no
home of its own. `nobody` and root are rejected. The build
directory, `/var/cache/arcana-build`, becomes `_arcanabuild`'s, mode
0700, at the next build; the deploy key in it stays as it was (its
public half needs no change on the repository's server). A key of your
own for git (`agent_ssh_key`) must be readable by `_arcanabuild`.

The reads every role has give a viewer less: a log that is not
world-readable on the host (auth.log, security, cron's) and the audit
trail are an operator's; BIRD's configuration texts and services'
variable values are left out of a viewer's GET (`nacm:default-deny-all`;
an operator's too, unless the host's rules permit them); a process's
argv, jail.conf's text, sshd's key options, smtpd.conf and its tables,
a relay's log, a storage keylocation, a rule source's url and a
poudriere make.conf have their secrets masked (`<hidden>`) below an
operator, and a job's steps for everyone; a core's backtrace is an
operator's; ipsec.conf's keys are masked below an admin. Nothing is to
be done by hand.

### Modes, secrets and guards, agent 0.283.0

Agent 0.283.0 runs with umask 077, the programs it runs with 022 as
before. At its start the SD-WAN's kept and rendered files beside its
own (`sdwan-*` in `/usr/local/etc/arcana`) an agent before left 0644
become 0600 (a proxy's that Squid reads, of group squid, 0640), and
the directory 0711. A jail's rc.conf is read and written by `sysrc -j`
and the jail's number, no longer `-R` and its root. ctl.conf's CHAP
secrets are read as `"********"`, and a write that gives the marker
back keeps the file's; a job's title and trace hide the value of a
variable whose name says it is a secret, and a bundle exported without
secrets withholds a file that holds one. A dataset or provider of the
system's (a pool's root, its boot environments and bootfs, what is
mounted where the system lives, mountpoint none or legacy, swap, a
pool's devices) is refused for destroy, rollback, a jail's removal and
GEOM's wiping verbs, with why. Nothing is to be done by hand.

### Faults held to what is watched, agent 0.280.0

At its first start, agent 0.280.0 clears the open faults an agent
before it left of what it no longer watches: a probe's target or link
gone, a threshold taken away, a file system gone, a session BIRD no
longer has; each with its line ("...: no longer measured"). Those of
what it still watches stay open, and are cleared when their cause is,
as ones it raised itself. A kept `alarm-control.json` whose shelves
are not the model's arrays (a hand's edit) is refused with why, and
the agent starts with no shelves; set them again. A samples file whose
head is cut short is put aside as `.bad`, and sampling starts anew.

### The console's role, agent 0.279.0

From agent 0.279.0 on, a peer over TLS is the console only when its
certificate says `URI:urn:arcana:role:console` in its subjectAltName;
one that says neither role, as a certificate from before the roles
does (hosts' among them, valid 825 days), asks nothing and is refused.
Update the console first, to 0.427.0 or later, then the agents:

1. The console, at its start, reads its own client certificate. Where
   it holds its CA's key (its own CA, or `tls.ca_key`), one without the
   role is signed again for the same key, which stays where it is, the
   one before kept beside it as `.before-roles`; the log says so. Each
   node of a cluster has its own data directory and certificate, and
   does the same for its own. Without the CA's key it logs what to do,
   at each start: sign the certificate again by the CA with
   `URI:urn:arcana:role:console` in its subjectAltName and `clientAuth`,
   put it in place of `tls.cert` and restart the console.
2. Then the agents, from the console (**Update N agents**): the console
   reaches them with the new certificate, which the agents before took
   as well.

An agent updated first refuses a console whose certificate has not the
role yet, until the console is updated (or its certificate signed
again by hand) and restarted.

### The switch to YANG alone

Console 0.336.0 and agent 0.238.0 speak only cblink's YANG family
(and the agent's own stream families): the interim protocol, the
`arcana` family of `arcana.yaml`, is gone, and no release keeps it. A
console of the switch reaches an agent before it (0.236.0, 0.237.x)
for two things alone: its `hello` (a read of arcana-host's host, which
those serve, with their version and build) and the update
(arcana-agent's `update` action, which they serve: the program as it
is, signed, within its frame). Everything else such an agent serves
through the interim protocol alone fails against it until it is
updated. So, on the flag day:

1. Update the console first (**Update console** on its own host, or
   `pkg upgrade arcana`, or the container image). The agent of the
   console's host is updated with it.
2. Then every other agent, from the console's **Devices** page:
   **Update N agents**, with **Restart the agent now** on. The console
   sends each the agent installed with it, as it is; each answers as
   the new build once it has restarted, and from then on takes its
   updates compressed.

In between, a host whose agent is still of before shows only its hello
(its version and build) and offers the update, and every other page of it (jails,
services, networks, the firewall, SD-WAN, jobs) fails until that host
is updated. `arcanactl` of the switch is the same: `hello` and
`agent-update` reach an agent of before, nothing else. A host the console
cannot send the agent to (another architecture, another FreeBSD
version) is updated with `pkg upgrade arcana` on the host.

With **Restart the agent now**, on by default, the host then restarts
its `arcana_agent` service. The console watches for it to answer as the
new build and says when it does; if it has not after 45 seconds, it
says the service did not restart, which is what happens when
`arcana_agent_enable` is not set or the agent was started by hand (the
host's log says which); without it, the new program runs from the next
start of the service. A restart drops jobs still queued on the host; one that is
running finishes first. From a shell, `arcanactl agent-update [-r]
program` does the same for one host, compressed when the agent takes it
so; `-p` sends it as it is.

The program has to suit the host: the same architecture, a FreeBSD
version it runs on, and `devel/libcbor` installed (libcblink is linked
into the agent). Hosts that differ
from the console's machine are updated with `pkg upgrade arcana`
instead, which the Packages tab can do. If an update goes wrong, put
`arcana-agent.old` back and restart the service.

## Building the agent on a host

The console need not have the agent it sends: it can have a host build
it. Name the repository in `web.conf`,

```
agent_source = "https://github.com/arcana-org/arcana.git";
agent_ref = "main";            # a branch or tag; optional
```

and each host's header gets **Build agent here**. That host clones the
repository afresh into `/var/cache/arcana-build`, builds cblink, the
libraries and `arcana-agent` with `make`, and sends the program back, compressed
when it can (as above); nothing is installed there. The console inflates
it, checks it against its SHA-256, keeps it in
`agent/` under its data directory, and sends that one from then on, so
the hosts that run another build are offered the update. The build is
in the activity bar with the output of git and make.

When git fails, the entry in the activity bar says everything git said
(its last line alone is only the end of its advice), and **Raw output**
has it verbatim.

A repository reached over SSH (`git@host:path`, `ssh://…`) takes two
more things, since git runs there as a user with no known hosts and no
key:

- **The server's host key.** The host that builds never takes it on
  trust. The first build stops and the console shows the fingerprints
  of the keys the server presented; compare one with what the server's
  administrator gives, and confirm. The host keeps the confirmed keys
  in `known_hosts` in its build directory and checks the server against
  them from then on. If the server later shows another key, the build
  fails and says so in capitals, and the dialog asks again.
- **A key for the host.** By default the host makes one for itself
  (`id_ed25519` in the build directory) and the dialog shows its public
  half: add it to the repository's server as a read-only deploy key.
  To use a key of your own instead, put its path on the build host in
  **Settings**, "SSH key for git" (`agent_ssh_key`); it has to be
  readable by `_arcanabuild`, whom git runs as.

From a shell, `arcanactl agent-build -y` confirms the keys shown, and
`-i key` names the key.

The host that builds needs what the build needs: `git`, the base
compiler, `devel/libcbor` and `net/libyang3` (for cblink-gen, which
reads the wire's YANG modules); cblink is cloned with the tree, a
submodule, and built with it. If the linker or a library is somewhere
else on it, `/usr/local/etc/arcana/config.mk` there is copied into the
tree as its `config.mk`. When the agent is root, git, make and
ssh-keygen run as `_arcanabuild`, a user nothing else is (below). From
a shell, `arcanactl agent-build [-o file] repository [ref]` builds and
saves the program.

## Versions

The agent and the console have versions of their own, and every change
to one bumps it: `ARCANA_AGENT_VERSION` in
`usr.sbin/arcana-agent/agent_version.h`, `ARCW_VERSION` in
`www/arcana-console/console_version.h`. A host's header and the tree
show the agent version. The update dialog shows the agent version the
console would send.
