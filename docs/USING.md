# Using the console

The console is described in the book,
https://arcana-org.github.io/arcana-docs/, a chapter for each part of
it, with pictures:

| Part | Chapter |
|---|---|
| The tree, the top bar, the activity bar and the queue, tables, phones | [The panel](https://arcana-org.github.io/arcana-docs/sections/panel.html) |
| A host's summary, how it is reached, its rollback timer, jails, services | [A host](https://arcana-org.github.io/arcana-docs/sections/host.html) |
| Build an image, start a bhyve guest and verify boot | [Virtualization](#virtualization) |
| Routes, nexthops, interfaces, netgraph, bridges, geneve, a jail's own network, safe mode | [Network](https://arcana-org.github.io/arcana-docs/sections/network.html) |
| ipfw, the kept rules, following a packet, tables, NAT and pipes | [Firewall](https://arcana-org.github.io/arcana-docs/sections/firewall.html) |
| Packages and the host's jobs | [Packages and jobs](https://arcana-org.github.io/arcana-docs/sections/packages-jobs.html) |
| Pools, datasets, snapshots, disks, mounts, health | [Storage](https://arcana-org.github.io/arcana-docs/sections/storage.html) |
| Kernel modules, sysctl, processes | [Kernel, sysctl and processes](https://arcana-org.github.io/arcana-docs/sections/kernel.html) |
| The log, dmesg and events | [Log and events](https://arcana-org.github.io/arcana-docs/sections/log.html) |
| WireGuard | [Network › WireGuard](https://arcana-org.github.io/arcana-docs/sections/network.html#wireguard) |
| IPsec, BIRD | [The plugins](https://arcana-org.github.io/arcana-docs/sections/plugins.html) |
| The fleet's map, route lookup, traceroute | [The network map](https://arcana-org.github.io/arcana-docs/sections/map.html) |
| Usage over time, sampling, limits | [Utilization](https://arcana-org.github.io/arcana-docs/sections/utilization.html) |
| Workflows, their steps, triggers and runs | [Workflows](https://arcana-org.github.io/arcana-docs/sections/workflows.html) |
| Settings, API tokens, What's new | [Settings](https://arcana-org.github.io/arcana-docs/sections/settings.html) |
| Two full Consoles and a headless voter | [Raft witness tutorial](https://arcana-org.github.io/arcana-docs/install/witness.html) |

SD-WAN, in MEF 70.2's terms with Mplify 119 and MEF 138:

| Part | Chapter |
|---|---|
| The terms, how it works on the edges, the tabs | [MEF 70.2 in a page](https://arcana-org.github.io/arcana-docs/sdwan/index.html) |
| The example document, walked through to an applied service | [A service with two edges](https://arcana-org.github.io/arcana-docs/sdwan/example.html) |
| Every attribute of the document | [The document](https://arcana-org.github.io/arcana-docs/sdwan/document.html) |
| Dashboard, Check and Keep, the Edges tab, Deploy, §12.1's steps | [Check, plan and apply](https://arcana-org.github.io/arcana-docs/sdwan/apply.html) |
| Paths, the probes, the rules, the steering and the manager | [Probes, rules and steering](https://arcana-org.github.io/arcana-docs/sdwan/steering.html) |
| Internet breakout, NAT, bandwidth, importance, egress | [Breakout, bandwidth and egress](https://arcana-org.github.io/arcana-docs/sdwan/traffic.html) |
| Static, BGP and OSPF at a UNI, BFD, the control plane, the hosts' addresses, the WAN links | [Routing and addresses at the UNIs](https://arcana-org.github.io/arcana-docs/sdwan/routing.html) |
| Tunnel MTU, several transports per pair, WireGuard behind NAT or a relay, ECMP, an edge in its own table, loopback iBGP and transit, breakout failover, NAT64 and CLAT, destination sets by BGP, neighbours at a UNI, the safe apply | [Several uplinks, several tunnels: the mesh](https://arcana-org.github.io/arcana-docs/sdwan/mesh.html) |
| Security policies, lists and feeds, the record, URL filters, identities, malware, intrusion detection, zero trust and the audit trail | [Security](https://arcana-org.github.io/arcana-docs/sdwan/security.html) |
| Where Arcana stands against Mplify 117.1, MEF 138 and MEF 118.1 | [Conformance: SASE](https://arcana-org.github.io/arcana-docs/sdwan/conformance.html) |
| The routing domains, uswe tunnels and their keys, conformance | [Mplify 119](https://arcana-org.github.io/arcana-docs/sdwan/mplify.html) |
| Faults, and what to look at when something is wrong | [Faults and troubleshooting](https://arcana-org.github.io/arcana-docs/sdwan/faults.html) |

The book's source is https://github.com/arcana-org/arcana-docs.

## Virtualization

Select a device and open **Virtualization**. The lists belong to that
host. They include only images and guests managed by Arcana. Anyone
with viewer access to the device can inspect them. A host administrator
can change them.

### Start a guest from a published image

1. Check the [FreeBSD host requirements](UPDATING.md#poudriere-images-and-bhyve-guests).
   Use an amd64 build jail on the host with Poudriere and a guest image
   that sends its boot output and login prompt to the serial console.
2. If the host already has a ready image, choose it when creating the VM.
   Otherwise, fill in **Build Poudriere image**. For example, use the
   registered build jail `amd64-build`, name the image `lab-image` and
   request 4 GiB. Choose **Build image**, check the preview, confirm the
   build and follow it in **Jobs**.
   Wait for the image to appear as ready.
3. In **Create VM**, enter `lab-vm`, select `lab-image`, and use
   1 vCPU and 512 MiB of memory. Choose **Create VM** and check the device
   and settings in the preview before confirming. Each guest needs space
   for its own disk copy. A host supports up to eight guests, each with
   1–4 vCPUs and 256–4096 MiB of memory.
4. Once the guest is stopped and ready, choose **Start**. Review the
   preview and confirm. Refresh the inventory to check the result. A
   running VM has a live monitor and VMM instance. Boot confirmation
   requires the FreeBSD/amd64 banner and a login prompt on the serial
   port. These guests have no network interface.

If a preview reports a failed check, resolve it before retrying. Image
and VM jobs have no timed rollback.

With the Console queue enabled, choose **Run** to submit reviewed
changes. If the device connection or your administrator access changes,
the Console can hold the entire batch for that device. Remove the stale
entry, verify the target and preview the change again. Run or remove
VM and image changes before saving the queue as a workflow.

### Retire a guest

Save any work before choosing **Power off**. Confirming this action
cuts power immediately. Once the guest is stopped, choose **Remove**
and type the guest name to confirm. Removal deletes its private disk
and leaves the published image intact.

If the state is unknown, preserve the guest and disk. Have a host
administrator check the monitor, VMM instance and disk ownership
record before attempting recovery. If the inventory request failed,
check connectivity and the agent version, then refresh the device.
