# u6e-shaper

The access point's rate-limit helper. It puts the controller's per-client and per-SSID limits on the NSS processor's shaper, so the hardware enforces them and the CPU never does. The agent cannot do this itself (`tc` and nftables need `CAP_NET_ADMIN`, and ECM's deceleration is root's), so this small root helper does it for the agent and nothing else.

**Contents:** [Commands](#commands) · [How it runs](#how-it-runs) · [How limits are shaped](#how-limits-are-shaped) · [Protocol](#protocol) · [Checks and limits](#checks-and-limits) · [Failure behaviour](#failure-behaviour)

## Commands

```text
u6e-shaper serve     # answer one request on the connection systemd passes as stdin
u6e-shaper revert    # the unit's last step: undo a sync the helper died in
```

## How it runs

`u6e-shaper.socket` listens on `/run/u6e-shaper/sock` (`root:u6e-agent`, 0660, `Accept=yes`, at most 4 connections); each connection starts one `u6e-shaper@.service`.

| Aspect | Value |
|---|---|
| User | root, `CapabilityBoundingSet=CAP_NET_ADMIN` only |
| Writes | `/run/u6e-shaper`, and ECM's `/proc/sys/net/ecm/defunct_by_mac` and `defunct_by_iface` only |
| Network | `IPAddressDeny=any`; `AF_UNIX` and `AF_NETLINK` only |
| Runtime limit | 1 minute: a sync, and the 20 s its confirmation may take |
| Kernel modules | `nf_tables` is loaded at boot, since neither this sandbox nor `u6e-capture`'s or `u6e-qos`'s loads a module |
| Last step | `u6e-shaper revert`, whatever ended the helper |

`tc` and `nft` are run by argument vector, never through a shell. Every other sandbox setting is at its most restrictive; `ProcSubset=all` stays because `tc` reads its clock rate from `/proc/net/psched`.

## How limits are shaped

**Where.** Download is shaped on each BSS's interface, and upload on the uplink (`lan`). A per-VLAN 802.1Q interface takes no shaper (its firmware node refuses one); its BSS's interface carries its traffic.

**The trees.** Each is an NSS `nsshtb` tree of the shape the firmware takes:

| Class | Download (on a BSS) | Upload (on the uplink) |
|---|---|---|
| Root | `1:` | `2:` |
| Line rate (2.4 Gbit/s) | `1:1` | `2:1` |
| Default (unlimited traffic, and an SSID's download limit) | `1:ffff` | `2:ffff` |
| An SSID's upload limit | | `2:100+k` |
| A client's own limit | `1:1000+n` | `2:1000+n` |

A client's own limit replaces its SSID's, direction by direction. On a BSS, the SSID's download limit is the default class's rate, shared by the clients without a limit of their own; an SSID's download limit therefore holds on each of its radios apart. A client keeps its slot `n` as long as it is limited, so the classes its connections are tagged with stay.

**Tagging.** The NSS takes a connection's class from its QoS tag, which ECM takes from the first packet of each direction (`skb->priority`; our ECM patch `903` lets a bridged flow without conntrack opt in this way).

The QoS tag is the shaper's alone. The user priority a client asks for with MSCS or SCS ([u6e-qos](../u6e-qos/README.md)) travels in another field, the DSCP the NSS rewrites (ECM patch `905`), and the NSS rule of a connection carries both, so a limited client's flows keep their class and their requested priority alike. The radio's HLOS TID override, which would take the TID from the tag, stays off: it reads the low 3 bits of every tag, a class handle included.

An nftables `netdev` table, `u6e-shaper`, tags the limited clients' packets as they come in from the Wi-Fi ports (upload) and the VLAN interfaces (download), in both directions, an unlimited direction with its tree's default class, so every connection of the client opts in with its first packet. The ports of an SSID with an upload limit are tagged with its class.

**Applying a sync**, one limit at a time and never half of one:

1. Classes no limit wants go first (they free the firmware's nodes).
2. Trees are built where none is, each whole or not at all; an existing tree's classes change in place, which leaves its other classes' traffic alone. A recreated interface (a new index) has lost its tree, so it is built again.
3. A limit whose tree or class the firmware refuses is refused with the firmware's reason, and its own classes are taken back. It is never shaped by the CPU instead.
4. Trees no limit uses go last, with their classes.
5. The tags change in one nftables transaction, and the connections whose tags changed are decelerated, so ECM accelerates them again with the new tags.

**Firmware capacity.** On its own the NSS firmware's shaper pool holds one interface shaper and about 410 classes, and refuses a second tree. A client limited both ways needs two trees (its BSS's and the uplink's). `NSS_SHAPERS` in `site.conf` gives the firmware more memory; see [Configuration](../../docs/configuration.md#experimental-settings).

## Protocol

One request per connection, in the framing of [u6e-proto](../u6e-proto/README.md) (`u6e_proto::shaper`), from a member of the agent's group only, within 10 s.

| Request | What it does |
|---|---|
| `Sync(spec)` | Makes the shaping the spec's; answers each limit's outcome |
| `SyncAway(spec)` | The same while the agent has no controller: a limit that needs the uplink's tree built is refused for now, so nothing needs confirming |
| `Confirm` | Keeps the sync just made: the uplink still carries the agent's link |
| `Counters` | The bytes each limit's classes passed |

**The uplink is guarded.** Building the uplink's tree could cut the agent's own link to the controller. A sync that built it waits on the same connection for the agent's `Confirm` within 20 s, and is undone without it. The agent confirms only once the controller has acknowledged the bytes the agent sent after the sync.

**Undoing is a rebuild.** A sync keeps the state before it in a pending file until it is done. Undoing tears every tree and tag down and syncs the state before again from its spec, so every limit lapses for those moments, not only the ones the sync changed. It builds the uplink's tree only if that state had it, since nothing confirms an undoing. The state lives in `/run`: a reboot clears it, and the NSS with it.

## Checks and limits

What the agent asks is checked before anything runs:

- every interface name is one of the access point's own kinds (`wlan5`, `wlan5-1`, `wlan5-1.20`, `vlan20`), safe in an argument vector and an nftables ruleset;
- each port belongs to a BSS of its SSID, and a BSS carries one SSID;
- every client is a station of a listed SSID;
- every rate is in range and the counts are bounded.

| Bound | Value |
|---|---|
| Rate | 64 to 2 000 000 kbit/s per direction |
| Client limits | 64 |
| SSID limits | 16 |
| VLANs | 64 |
| Ports | 128 |
| Concurrent connections | 4 |

## Known issue

Every limit is currently refused. Each class gets a leaf qdisc, the line-rate class (`x:1`) included, and that leaf's handle is `1:`, the download tree's own root on a BSS, so tc refuses it ("Cannot move an existing qdisc to a different parent") and the whole limit is taken back. Giving the line-rate class no leaf avoids the error, but an access point running that change hung while it applied a limit, so the change is not in the image until that hang is understood.

## Failure behaviour

| Situation | What happens |
|---|---|
| The firmware refuses a tree or class | That limit is refused with the firmware's reason; the others go on |
| No `Confirm` within 20 s | The sync is undone |
| The helper dies mid-sync | `revert` undoes it |
| The controller is away | The agent keeps the limits and syncs with `SyncAway`; limits follow roaming clients and recreated BSSs, and only a limit that needs the uplink's tree waits for the controller |
| The access point reboots | All shaping is gone until the controller gives the agent its set again |
