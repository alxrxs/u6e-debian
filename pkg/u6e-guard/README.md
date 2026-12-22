# u6e-guard

The access point's client guards: ARP inspection, a rogue-DHCP guard, an RA guard, an IP source guard and a ban on VLAN-tagged frames, on every Wi-Fi port. They report every violation to the agent and, on the VLANs the controller names, drop exactly the offending frames with `tc`, never the client. The same packet socket also feeds a bounded table of the mDNS services devices offer.

**Contents:** [Commands](#commands) · [How it runs](#how-it-runs) · [The guards](#the-guards) · [What it reads](#what-it-reads) · [Bindings](#bindings) · [Reporting](#reporting) · [Enforcing](#enforcing) · [The mDNS table](#the-mdns-table) · [Interface with the agent](#interface-with-the-agent) · [Limits](#limits) · [Failure behaviour](#failure-behaviour) · [Tests](#tests)

## Commands

```text
u6e-guard serve    # serve the agent on the socket systemd passes, until stopped
u6e-guard clear    # remove the guards' qdiscs and actions; fail if tc cannot
```

## How it runs

`u6e-guard.service` starts at boot (and through `u6e-guard.socket`) and is restarted 5 s after it exits.

| Aspect | Value |
|---|---|
| User | Its own, `u6e-guard` |
| Capabilities | `CAP_NET_RAW` and `CAP_NET_ADMIN` only, ambient so that `tc` has them too |
| First and last step | `u6e-guard clear` (`ExecStopPost`, and before serving), so nothing drops while the guards are not running |
| Socket | `/run/u6e-guard/sock`, `root:u6e-agent` 0660 |
| Network | `IPAddressDeny=any`; `AF_UNIX`, `AF_PACKET` and `AF_NETLINK` only |
| Hidden paths | `/etc/u6e-agent`, `/etc/ssh` and `/run/u6e-wifi`: no key of the image's is any of theirs |
| Kernel modules | `sch_ingress`, `cls_flower`, `cls_u32`, `cls_matchall` and `act_gact` load at boot, since the sandbox loads none |

Every other sandbox setting is at its most restrictive (`ProtectSystem=strict`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, `NoNewPrivileges=yes`, a `@system-service` system call filter). `ProcSubset=all` stays because `tc` reads its clock rate from `/proc/net/psched`.

## The guards

Each guard names only what is provably wrong, so a client the guards know nothing of (a static address nobody listed, a lease from before the seed) is never in its way. Every frame enforcement drops is one they report.

| Guard | Reports |
|---|---|
| ARP inspection | A client's ARP naming as its sender an address bound to another MAC; or, when either MAC holds an address, naming another MAC than the frame's own as its sender. An ARP packet the filters cannot parse names none. |
| Rogue DHCP | Any DHCP or DHCPv6 message, malformed or not, from a server port to a client port. On the uplink, only the site's servers' acknowledgements (through its relays) bind addresses; any other server's message is reported. |
| RA guard | A client's router advertisement that offers a default route, names DNS servers or domains, carries a prefix or route that is not unique local, sits behind an extension header or is malformed (see below) |
| IP source guard | A connection a client opens (a TCP SYN, a UDP datagram or any fragment of one) from an address bound to another MAC. The rest of its traffic, its DHCP to the servers included, is not this guard's. |
| VLAN tags | Any tagged frame from a client, since Wi-Fi ports are untagged |

The RA guard allows a unique local route of /48 or longer, which is what a Thread border router (a phone or a smart speaker) advertises for its mesh. ICMPv6 whose type the filters cannot read (a first fragment, too many extension headers, cut short) may hide an advertisement, so it is reported too.

The guards read each frame as the kernel's flow dissector reads it for `tc`'s flower classifier, so what they name is what the filters can match.

## What it reads

One packet socket on every interface, receiving only (outgoing frames are not even copied), behind a classic BPF program that passes just the frames of interest. It taps the ports before the bridge and before any `tc` filter.

- **ARP, DHCP and router advertisements** never ride the NSS fast path, so they always reach the host.
- **A client's connections** reach the host only until ECM offloads them, which is after their first packets (a TCP SYN, a UDP datagram) are seen.
- **Tagged frames**, whether the tag is in the data or the kernel took it off before the tap (the socket's auxiliary data then holds it).
- **From the uplink**: the DHCP servers' answers and mDNS.
- **mDNS** over either IP version, whole, from the Wi-Fi ports and the uplink. It is multicast, which the NSS never offloads, so every message reaches the host.

Headers are kept up to 96 bytes; DHCP messages, mDNS messages and router advertisements whole, up to 1600.

Unicast between two clients of one BSS is forwarded inside the NSS and never reaches the host, so ARP inspection sees a client's broadcast ARP and its ARP to anything outside its BSS.

**Ports.** Each VLAN's bridge is `br<id>`; its Wi-Fi ports are the BSSs and the per-VLAN 802.1Q interfaces hostapd makes on them, and its other port is the uplink's VLAN interface, where the DHCP servers' answers arrive. Ports come and go with clients and Wi-Fi restarts, so they are looked at again every 2 s, and the BPF program, which names their interface indices, is rebuilt when they change. The program names at most 160 ports; the journal says when an access point has more, and those past it are neither read nor enforced on.

## Bindings

A binding ties a client's MAC to an IPv4 address. Addresses are bound by:

| Source | Lifetime |
|---|---|
| A DHCP acknowledgement from one of the site's servers, seen on the access point | The lease's length (1 hour when it states none), counted on the boot clock: the access point has no RTC, and its wall clock jumps at the first synchronization |
| The controller's seed from the DHCP servers' leases | Until their expiry, on the wall clock the controller stated them in; each seed replaces the one before |
| The controller's static list | Until changed |

A client's own DHCP release or decline unbinds what was learnt or seeded. A seed or mode carries at most 16 384 bindings, and a table that holds as many learns no more leases, which the journal says.

## Reporting

- A violation is reported at most once a minute per client and guard, with the repeats in between counted, and says whether enforcement dropped the frame.
- The guards keep the newest 256 violations for the agent, which forwards them to the controller as events.
- A client whose advertisement broke the RA guard is remembered for an hour: while enforcing, all its advertisements are dropped and reported.

**Sleep proxies.** A Bonjour Sleep Proxy claiming a sleeping device's address is reported like any client using another's address. The controller tells those reports apart, but where the guards enforce they drop the proxy's frames, so enforcing on a VLAN with a sleep proxy on it needs the same exemption here first.

## Enforcing

The guards only report until the controller says to enforce on a VLAN, and an access point that has not heard from the controller since it booted only reports.

On an enforced VLAN, the Wi-Fi ports get an ingress qdisc on one shared filter block, whose filters drop exactly what the guards report:

| Chain | Drops |
|---|---|
| 0 | Tagged frames; DHCP and DHCPv6 from a server port to a client port; ICMPv6 whose type flower cannot read; client advertisements (see below). ARP goes on to chain 1, IPv4 to chain 3. |
| 1 | ARP whose sender address is bound, from another MAC than its own |
| 2 | ARP from a MAC that holds an address naming another sender, or naming as its sender a MAC that holds one |
| 3 | A TCP SYN or UDP datagram from a bound address, from another MAC than its own |

Chain 0 drops every advertisement of a client that sent a rogue one in the last hour, and every other advertisement but one with router lifetime 0 and no extension header (`u32` reads the lifetime field). ICMPv6 whose type flower cannot read is a first fragment of ICMPv6 or of more extension headers, more extension headers than flower walks, or a type it reads as 0. A DHCP client's own message always passes.

- Each guard's drops go through one standalone counted action, so the counts outlive the filters; they are read every 30 s while enforcing.
- A binding's filters are added and removed with it, each by its own handle, the passes before the drops.
- Enforcement follows every change that bears on it (bindings, enforced VLANs, ports, rogue advertisers) at once.

## The mDNS table

The guards keep what they read of mDNS (RFC 6762, DNS-SD RFC 6763) as one bounded table, for the agent and the controller:

- **Devices heard**, by source MAC: their port and VLAN, host name, and address records (the newest 16, each with its TTL and when it last came, which show whose addresses a sleep proxy answers for).
- **Services they offer**, from their PTR, SRV and TXT records, each extending the offer's life. Of the TXT data only the keys `model`, `md`, `gid`, `igl`, `gpn` and `tsid` are kept. A PTR, or an SRV naming the offer's target, with TTL 0 is a goodbye.
- **Queries they send.** Nothing else of a message is kept.

**Whether a device answers.** A query (not a probe) opens a one-second window per question name, which copies of the same query and other devices' queries for it join. When it closes, each live offer it asked for either answered, was listed by an asker as a known answer (so its owner rightly kept quiet, RFC 6762 §7.1), or missed.

The answer to a query that asked for a unicast one (QU), was sent unicast or came from another port than 5353 may never reach the host, so such a query is never counted as unanswered, and a window of nothing but such queries counts no miss; nor does one whose lists of names filled up. A query's lists of who answered, missed or was known hold 16 devices each, the first by address, the rest counted. A query past the 64 open windows, or past the 16 a window tells what came of it, is counted with no lists of its own.

An offer past its TTL is unconfirmed, not gone (a device may stay quiet while nobody asks). It is withdrawn by its goodbye, or by a query it does not answer after the lapse.

**Hostile input stays bounded.** Every read is checked against the end of the payload; a compression pointer must point strictly back, so decompression always ends; a name is at most 255 bytes on the wire; a message yields at most 64 questions and 128 records, and its names take at most 2048 labels and pointers in all. A name is read as a hash, its text made only for the names the table keeps (at most 160 bytes). Messages are taken at most 40 a second in bursts of 200; the rest are counted and dropped, so a flood costs a bounded share of a core.

## Interface with the agent

The agent connects to `/run/u6e-guard/sock` (members of its group only), one request per connection, each with a second to say what it wants and read the answer. The protocol is `u6e_proto::guard` (see [u6e-proto](../u6e-proto/README.md)):

| Request | Answer |
|---|---|
| `Bindings` | The current bindings, each guard's drop count, and when the guards started (so a restart shows) |
| `Violations { after }` | The violations numbered after `after`, oldest first; a gap in the numbers is what a full record dropped |
| `Services { since }` | The mDNS entries changed and forgotten since that generation (from a log of the last 256), or the whole table when the reader is further behind or the guards restarted |
| `Seed` | Every client's leased addresses, replacing the previous seed |
| `Mode` | Which VLANs to enforce on, the static clients, the site's DHCP servers and relays |

## Limits

| Bound | Value |
|---|---|
| Report rate | One per client and guard per minute (4096 clients and guards tracked; past them the tracking starts over) |
| Violations kept | 256 |
| RA offender memory | 1 hour, 256 clients |
| Bindings in a seed or mode, and those past which none is learnt | 16 384 |
| Ports guarded | 160 |
| Port rescan | Every 2 s |
| Drop count read | Every 30 s while enforcing |
| mDNS devices, offers, queries | 96, 256, 256 (32 offers and 32 queries per device) |
| mDNS open windows | 64, each noting up to 32 names and 16 askers |
| mDNS idle expiry | 1 hour for devices with no live offer, dead offers and queries |
| mDNS rate | 40 messages a second, bursts of 200 |
| mDNS parse | 64 questions, 128 records, 2048 labels and pointers, 255-byte names |
| Address records per device | 16 |

The least recently heard device, offer or query is evicted for a new one. The whole table at every cap encodes in under half a frame.

## Failure behaviour

- `clear` runs before serving and after stopping, and fails loudly when `tc` cannot remove the qdiscs and actions, so a guard that is not running drops nothing.
- When `tc` refuses a change, everything the guards had it hold is taken out again: nothing drops, the violations say so, and the whole is tried again every 2 s.
- Restarted guards forget their seed and mode; the agent hands both back, seed first, so no enforcing mode meets an empty table.
- Frames of interest that come faster than the guards read them are lost to them (`tc` still drops what it should); the journal says how many, at most every 30 s.
- A malformed or truncated mDNS message yields what was read whole before the fault, marked incomplete.

## Tests

`cargo test -p u6e-guard` runs the parsers, rules, enforcement plans (against a stand-in for `tc`) and the mDNS table offline, including a recorded capture (`tests/fixtures/mdns.pcap`).

The `live` tests run the guards against a real kernel in a network namespace of the test's own: a veth pair for a Wi-Fi port and its client in a bridge `br42`. They check that reporting passes everything, that enforcing drops exactly the reported frames and counts them, and that an unknown client and non-connection traffic from another's address pass. They need `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `ip` and `tc`; without them they say so and pass.
