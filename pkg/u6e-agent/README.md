# u6e-agent

The access point's resident agent: one unprivileged process for the periodic work of an access point, and, when a controller is configured, its side of the controller link. It runs as its own user with no capabilities; root helpers do the few things it may not do, each on a socket only its group may open.

**Contents:** [Command line](#command-line) · [How it runs](#how-it-runs) · [What it does on its own](#what-it-does-on-its-own) · [The controller link](#the-controller-link) · [Commands](#commands) · [Radio measurements](#radio-measurements) · [Spectrum scans](#spectrum-scans) · [Captures](#captures) · [Rate limits](#rate-limits) · [Client guards](#client-guards) · [Speed tests](#speed-tests) · [Live Wi-Fi configuration](#live-wi-fi-configuration) · [Failure behaviour](#failure-behaviour) · [Source layout](#source-layout)

## Command line

```text
u6e-agent --listen <address> --port <port> --gateway <address> [--arm]
          [--peer <address>]...
          [--controller <host:port> --key <path> --controller-key <hex>
           [--config-key <hex>]]
u6e-agent --print-snapshot
u6e-agent --print-flows [--full]
u6e-agent --config-helper [--config-key <hex>]
u6e-agent --publish-config-hash
```

| Form | What it is |
|---|---|
| The first | The resident agent. `prep-rootfs.sh` fills it in from `site.conf`: the management address, port 8211, the gateway, `--arm` with `U6E_PERSIST=1`, a `--peer` for every other access point, and the controller options when `CONTROLLER` is set. |
| `--print-snapshot` | Prints the snapshot the agent would send now. |
| `--print-flows [--full]` | Prints the per-client flows the link would send now (every connection with `--full`), and what reading them cost. |
| `--config-helper` | The root helper that classifies and installs live Wi-Fi configurations; see [below](#live-wi-fi-configuration). |
| `--publish-config-hash` | Publishes the hash of the installed configuration; `u6e-wifi` runs it at boot. |

## How it runs

`u6e-agent.service` runs it as user `u6e-agent` with no capabilities, restarted 10 s after it exits. Every sandbox setting is at its most restrictive except where its work needs otherwise:

| What it needs | How it gets it |
|---|---|
| hostapd's control sockets | hostapd gives the `u6e-agent` group its sockets (`ctrl_interface_group`) |
| The NSS load (`/sys/kernel/debug/qca-nss-drv/stats/cpu_load_ubi`, root's) | systemd opens it for the agent (`OpenFile=`); an access point without it reads 0 |
| Its controller-link key (root's) | systemd hands it a copy (`LoadCredential=`) |
| ECM's connection table | `u6e-nss` creates `/dev/ecm_state` for its group (mode 0440); the agent opens it itself, since each open is a new dump (`DeviceAllow=char-ecm_state r`) |
| The kernel log (firmware crashes) | `DeviceAllow=/dev/kmsg r` |
| Its place in the guards' violations | `/run/u6e-agent-state`, which outlives the agent |
| `u6e-arm` and `u6e-fallback` | It creates `/run/u6e-agent/arm` or `/run/u6e-agent/fallback`, which path units watch; it may start no unit itself |
| Network | `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK` only |

The other notable settings are `ProtectSystem=strict`, `PrivateDevices=yes`, `PrivateUsers=yes`, `ProtectProc=invisible`, `MemoryDenyWriteExecute=yes`, `NoNewPrivileges=yes` and a `@system-service` system call filter without `@privileged`, `@mount`, `@module` and others. `ProcSubset=all` stays, for `/proc/uptime`, `loadavg`, `meminfo`, `net/arp` and `sys/kernel`.

It talks to these local sockets, each served by a helper on a socket of its group's (`root:u6e-agent`, 0660):

| Socket | Helper | Purpose |
|---|---|---|
| `/run/hostapd/<iface>` | hostapd | Station details, events, commands |
| `/run/u6e-spectral/sock` | [u6e-spectral](../u6e-spectral/README.md) | Spectrum scans |
| `/run/u6e-wifi-helper/sock` | `u6e-agent --config-helper` | Live configurations and transmit power |
| `/run/u6e-guard/sock` | [u6e-guard](../u6e-guard/README.md) | Client guards and mDNS |
| `/run/u6e-shaper/sock` | [u6e-shaper](../u6e-shaper/README.md) | Rate limits |
| `/run/u6e-capture/sock` | [u6e-capture](../u6e-capture/README.md) | Client captures |

Its own hostapd client sockets live in its run directory, each named with the process id and a counter, so a second instance (`--print-snapshot`) never takes the resident agent's; the sockets of dead processes are swept at the next bind.

## What it does on its own

These run with or without a controller:

- **802.11k across access points.** Every 10 s it reads this access point's own neighbor report entries (of the radios that are up) from hostapd, serves them to the other access points on TCP port 8211, reads theirs (whole within 3 s, or not at all), and makes each BSS's neighbor list carry the other access points' BSSs of its SSID, changing hostapd only where something differs. An access point that stops answering drops out within a round. A round its own hostapd does not answer in full changes nothing. These entries are also OCE's AP Channel Report, and the BSSs of a round are the targets a client may be steered to.
- **The management network check.** From 3 minutes after boot, once a minute, the gateway must resolve over ARP (not ICMP, which a gateway may drop). See [Booting](../../docs/booting.md#persistent-mode).
- **The state line.** 2 minutes after start and then every 5 minutes, one log line: load, free memory, Wi-Fi firmware crashes, the stations of each BSS and the thermal zones.

## The controller link

With `--controller`, `--key` and `--controller-key`, the agent streams the access point's Wi-Fi state to the controller over the TLS of [u6e-proto](../u6e-proto/README.md): TLS 1.3, X25519MLKEM768, each end pinning the other's Ed25519 key.

| Aspect | Value |
|---|---|
| Connect timeout | 5 s for each address |
| Each read and write | 10 s (the handshake, the controller's version frame, each buffer) |
| Protocol | A controller of another protocol is not spoken to |
| Redial | The wait doubles from 1 s to 30 s until a session is useful (the controller said something), so a controller that drops each session is not redialed at once |
| Silence | A session silent for 60 s is dropped, with its scans and its capture |
| Tick | 15 s unless the controller sets it; a full key frame at least every 60 s, deltas between |
| Flows | Every minute unless the controller sets it, at most every 10 s, stretched to a second per 30 connections in the table (33 s at 1000), up to a minute |
| Coalescing | An event or frame due within 50 ms of the tick rides in its record |
| Event ring | The newest 256 events, kept whether or not the link is up; how many older ones an outage cost is logged |

One thread owns the connection and waits with `poll` for the socket, an event, a spectrum frame or the next tick. Received bytes are decrypted into a buffer and cut into frames only when whole.

### What it sends

**Snapshots.** Radios, BSSs and stations from nl80211 (interfaces, stations, survey), hostapd (whether a radio is up), sysfs and procfs (load, memory, temperatures, NSS load), the installed configuration's hash and each radio's asked-for power, whether the clock is synchronized and whether a capture holds the offload back. The `Hello` carries the image's identity from `/etc/u6e-image`.

A radio seen once stays in every snapshot, reported down while it serves no network or is on no channel, so a hostapd that exits reads as radios down rather than no radios. A source that is missing reads as zeros, a temperature that cannot be read is left out, and a dump of nl80211 that fails leaves what the last one said and is logged; collecting never fails. A radio's channels and rules are read again when nl80211 announces a change of them, and every 10 minutes.

**How each station authenticated**, from hostapd's `STA` answer, asked once per association and again each tick until hostapd authorizes it, and once more when its BSS changes width (at most 16 a tick, the stations taking turns, nothing more that tick from a hostapd that did not answer in time, STATUS included; an answer about another station is not taken):

- its AKM suite, whether the association was a fast transition, whether hostapd authorized it;
- over 802.1X, the EAP identity, the EAP method and the reauthentication period RADIUS set;
- the VLAN hostapd put it in, the only record of it once every station sits on its BSS's interface;
- what it supports, as it announced it when it associated: its newest PHY mode (HE, VHT, HT or legacy), and from that mode the most spatial streams it receives, the highest MCS it receives with that many (both as it announced them for the width its BSS runs at: an HE client has a set of its own for 160 MHz), and its widest channel.

The identity is the client's own text. Keys hostapd prints before the identity keep their first value and those after keep their last, and which capability lines count goes by the flags printed before it, so an identity holding newlines cannot forge another value or claim a mode its client did not.

**Rates.** nl80211 reports the rate of the last frame each way, so an HT/VHT/HE client would read "legacy" whenever a management or control frame went last. The agent keeps a client's last HT/VHT/HE rate for up to a minute over legacy samples.

**Events**, from hostapd's event stream (one attached control socket per BSS) and the kernel log: associations and departures, EAP starting, succeeding, failing and timing out, a passphrase that does not match, a client asking for BSS transition candidates (with its reason), a client's answer to a BSS transition request (its status, and the BSS it names when accepting), radios going up or down, and Wi-Fi firmware crashes; a client's 802.11k measurement report goes out the same way (see [Radio measurements](#radio-measurements)). The thread re-attaches to a restarted hostapd and picks up new BSSs; one it cannot attach to is tried again, less and less often while hostapd is silent, and logged once. An event names its BSS by its place in the snapshot sent before it, so one of a BSS that came up since brings the next snapshot at once and follows it.

**Flows**, per client, from ECM's connection table, so no packet is looked at on the CPU:

- ECM writes each connection in brief (output mask 4097, our patch `nss/patches/qca-nss-ecm/902`): 14 lines where the full record has 175, which would cost about 0.4 ms of CPU per connection.
- Per client: the connection count, how many the NSS hardware forwards, bytes and packets each way, and the 6 largest connections; every connection (up to 4096) on request.
- A connection counts as offloaded when ECM's mode is accelerated now, or when fewer than half its packets took the slow path (an ended connection is decelerated yet keeps its totals for minutes).
- A connection between two clients of the access point counts for both. A record missing a field is dropped whole, and the table says when it is incomplete.

## Commands

All of a command is checked before hostapd is told anything: the address must be a station's, associated with a BSS of this access point as hostapd has it at that moment, and a steer target must be a BSS of the latest 802.11k round, of the station's SSID.

A client is asked to move only if it said when it associated that it supports BSS transition management; the standard forbids asking any other. An Agile Multiband client is not asked to move to a channel it reported as one it cannot operate on (preference 0 in its non-preferred channel report); one it only ranks low is allowed. A steer this rules out, forced or not, fails with the reason, and nothing is sent. The same rules hold for the clients steered before a [live configuration](#live-wi-fi-configuration) restarts the Wi-Fi, each to the other access points' BSSs of its SSID on its band, or else on another.

| Command | Behaviour |
|---|---|
| Kick | Deauthenticates the station on the BSS hostapd has it on |
| Block, unblock | Every BSS's deny list, which disconnects a client it comes to hold; blocks live in RAM and are made good on a BSS whose hostapd started again without them or missed a change |
| Sync blocks | Makes every deny list hold exactly the controller's list (at most 1024) |
| Steer | An 802.11v BSS Transition Management request naming the target; the client may decline and stay. Forced: disassociation imminent, about 10 s later. An Agile Multiband client is also sent a transition reason (0, unspecified) and, when forced, told to stay off the BSS for 30 s. The answer is awaited 3 s. |
| Channel switch | Announced over 5 beacons; refused onto a DFS channel that still needs its radar check, which a switch cannot run |
| Transmit power | Set by the config helper, at most 36 dBm, held to the primary channel's limit by the radio's own regulatory rules |
| Measure | An 802.11k beacon request or link measurement request; see [Radio measurements](#radio-measurements) |

A channel switch is allowed only onto a block of enabled 20 MHz channels, at a width each allows and the rules allow. Neither a channel switch nor a power command changes the installed configuration.

## Radio measurements

The controller can ask one client what it hears (an 802.11k Beacon Request: `passive`, `active`, or `table`, what it holds from earlier scans) or how it hears this access point (a Link Measurement Request), on the BSS hostapd has it on now (`measure.rs`).

- **The request.** hostapd's `REQ_BEACON` or `REQ_LINK_MEASUREMENT`. hostapd sends one only to an authorized client whose RM Enabled Capabilities advertise that measurement, and answers `FAIL` otherwise, which is the command's refusal. A beacon request's operating class is of the client's band, with channel 255 and AP Channel Report subelements naming every 2.4 and 5 GHz 20 MHz channel and the 6 GHz preferred scanning channels; it asks for the SSID alone of each BSS's frame body and for the Last Beacon Report Indication. Each channel is measured 50 TU active, 110 TU passive.
- **The answer.** The command is answered once hostapd sent the request; a beacon request's acknowledgement (`BEACON-REQ-TX-STATUS`) is awaited a second, and one the client did not acknowledge fails it. A thread of its own then reads the BSS's events (`BEACON-RESP-RX`, one per BSS the client reports, or `LINK-MSR-RESP-RX`) until the client marks its last report, declines, sends its link report, or the wait ends: 3 s for the table, 10 s active, 15 s passive, 5 s for a link measurement (hostapd forgets a link measurement request after 5 s). What came goes out as a `Measured` event of the command's id; one with no report says so.
- **Bounds.** At most 4 measurements run, one per client, and one link measurement per BSS, since hostapd takes only its latest request's report. A report is the client's own: each event's hex is at most 255 bytes, every subelement is checked against its length, a group address as a BSSID is refused, an SSID longer than 32 bytes is dropped and the rest cleaned, at most 64 BSSs are kept and the rest counted, an unreadable one is counted, an empty one (no body, or an all-zero BSSID) is no BSS heard but its last report mark counts, and at most 512 events are read for one measurement.
- **Tested** against a real client (Intel BE200, wpa_supplicant 2.11) in all three beacon modes and for a link measurement: an active scan answered in 4.3 s with 21 BSSs, a passive one in 8.2 s with 17, the table at once with 16, each last report marked. Those answers, their BSSIDs and SSIDs replaced, are the parser's fixtures (`tests/fixtures/rrm-*.txt`), and the requests are byte for byte those the client answered.

## Spectrum scans

The controller starts and stops a radio's scan; [u6e-spectral](../u6e-spectral/README.md) runs it. Each scan is a connection of its own to the helper, and closing it stops the scan, so none outlives the session that asked for it, the agent, or the controller's limit of 10 minutes by more than half a minute. The agent forwards at most 10 frames a second per radio, each within 600 bytes, and holds at most 4 KiB of a frame not yet whole.

## Captures

The controller asks for one client's capture; [u6e-capture](../u6e-capture/README.md) runs it.

- One capture per session, as a connection to the helper. Shutting the agent's writing side down stops it and still brings its tail; dropping the connection, or the session ending, ends it at once.
- Chunks are forwarded under the controller's credit: while 4 chunks wait for acknowledgement, the agent reads nothing more, and the helper drops packets rather than hold them.
- Every frame is checked: a chunk of this capture, next in order, within 80 KiB and the capture's size. Past its time and 30 s, the capture is dropped.
- The snapshot says whether a capture holds the NSS offload back (from ECM's switches and the helper's restore file).

## Rate limits

The controller gives the whole set of limits; [u6e-shaper](../u6e-shaper/README.md) puts them on the NSS.

- **Kept across sessions**, so the limits stay while the controller is away. None is given to the helper before the controller's first set, so a restarted agent never wipes the NSS's limits.
- **Resolved each tick** against the access point: a client limit on the BSSs of the SSID the client is on now, an SSID's on its BSSs, every port with its interface index. A client that is not here, or an SSID with no BSS here, waits. The helper is asked again whenever that changes, also between sessions (then without building the uplink's tree, which the next session's sync builds).
- **The uplink's tree is confirmed by the link.** A sync that built the uplink's tree is confirmed only once the controller has acknowledged, by TCP, the bytes the agent sent after it, within 10 s. Unconfirmed, the helper undoes it, and the agent asks for the same limits without the tree: those that need it are refused, the rest hold. A set that comes meanwhile waits for the confirmation.
- **No retry loops.** A failed or unconfirmed sync is not tried again until the controller gives a changed set (not the same set a new session gives) or the access point changes. A confirmation left waiting by a session that ended expires at the next tick.
- **No helper for nothing.** An empty set starts no helper while nothing is in place.
- **State per limit**, sent when it changes: enforced with its classes' bytes, waiting, refused, or not enforced when its classes counted nothing while the client moved a megabyte in that direction over a minute (either direction, or both, is named).

## Client guards

[u6e-guard](../u6e-guard/README.md) runs the guards; the agent is their link to the controller.

- Each tick it reads their bindings and drop counts (sent when they change and at each session's start), the violations recorded since the last read (sent as events), and their mDNS table (whole at each session's start and from guards that restarted, then what changed).
- It hands them the seed of the leases and then the mode the controller sends, each until they took it, and both again, seed first, to guards that restarted.
- Violations are read across sessions, so those of an outage leave once the link is back (the newest of them: the guards keep 256; how many more there were is logged), and its place is kept in `/run/u6e-agent-state`, so a restarted agent sends none twice.
- What the guards do not answer, as in an image without them, is logged once each.

## Speed tests

When the controller asks, a thread of its own dials the controller's agent listener again with the link's TLS and keys and opens the test instead of a Hello. One test at a time; the command is answered at once, started or refused.

- It takes the download and times it from its first byte to its end, then sends its upload, each direction held to 10 s and 2 GiB whatever is asked.
- It reports both, with the access point's CPU over each direction (`/proc/stat`, all cores) and the test thread's own (`/proc/thread-self/stat`).
- The whole test ends 40 s after the command whatever the controller does: every read and write is held to that one deadline, not each system call. Only looking up the controller's name, when it is given by one, may take as long as the resolver does. A download past its bounds or a controller that stalls ends it sooner.

The access point listens on nothing for it, and outside a test it costs nothing.

## Live Wi-Fi configuration

With `--config-key`, the agent applies the Wi-Fi configurations the controller signs with its configuration key. [Operations](../../docs/operations.md#live-wi-fi-configuration) gives the user's view.

### The agent's side

1. **Check** the whole request before anything is installed: signed by the pinned configuration key, for this access point, with a sequence number past the last applied and the image's build time, within its validity by a synchronized clock, its SHA-256, each radio's file, and any new channel or power one the radio may take now.
2. **Ask the helper** how each radio takes it, since only the helper reads the installed configuration.
3. **Apply each radio** the least disruptive way: settings hostapd rereads at each use are `SET` on their BSS and the beacons rebuilt; a channel or width change is a channel switch announced over 5 beacons; a power change alone is set by the helper; anything else, and a move onto a DFS channel that needs a radar check, is a restart of `u6e-wifi` by the helper, after every client that may be is asked to move to another access point (the answer counts them).
4. **Answer** in this session or the next. A step that fails is undone and the previous configuration put back.

Applies run on a thread of their own, because a restart takes most of a minute and the link goes on meanwhile. The configuration passes through the agent in memory only: it goes to the helper's socket and nowhere else, is never shown or logged, and is wiped after use.

### The configuration helper

`u6e-agent --config-helper` is a root helper started by `u6e-wifi-config.socket` (`/run/u6e-wifi-helper/sock`, `Accept=yes`), one helper per connection, one request per connection. The agent can do none of its work itself: `u6e-wifi`'s files and `systemctl` are root's, and setting power needs `CAP_NET_ADMIN`.

| Aspect | Value |
|---|---|
| User | root, `CapabilityBoundingSet=CAP_NET_ADMIN` (for `ip` and `iw`) |
| Writes | `/run/u6e-wifi`, `/run/u6e-wifi-helper`, `/run/hostapd-u6e` only |
| Network | `IPAddressDeny=any`; `AF_UNIX` and `AF_NETLINK` only |
| Runtime limit | 35 minutes |
| Agent's wait for an answer | 31 minutes: a restart, and the one putting the previous configuration back, each with the longest radar check |
| Radios up after a restart | 30 s; a radar check may take 11 minutes |

What it does:

- **Checks everything again** itself, whatever the agent checked: signature, sequence number and every file. A compromised controller or agent can neither install a configuration of its own nor replay an old one. The last sequence number outlives the agent until the next boot; the image's build time outlives the boot.
- **Rejects dangerous files**: nothing that could make root write or read outside hostapd's own run directories, no radio but this access point's, and `ctrl_interface` and its group only as the image sets them.
- **Installs file by file atomically** (written beside, renamed over) into `/run/u6e-wifi` (root's alone), then renders hostapd's files and sets the new powers, or restarts `u6e-wifi` and puts the previous configuration back if the radios do not come up.
- **Publishes the hash** of what is installed in `/run/u6e-wifi-helper`, the only thing the agent reads.
- **Sets a commanded power** as the radio runs, without changing the installed configuration.

hostapd's own `RELOAD` and `RELOAD_CONFIG` are not used: `RELOAD` deauthenticates every station of the radio, and `RELOAD_CONFIG` deauthenticates stations, keeps the old channel and re-keys every group without telling the stations, which breaks beacon protection.

## Failure behaviour

| Situation | What happens |
|---|---|
| The controller is unreachable or drops sessions | Redials with backoff up to 30 s; the access point works on, limits and blocks stay in place |
| A helper is missing or does not answer | That feature reports it; the rest goes on |
| hostapd restarts | The events thread re-attaches; blocks go back onto its BSSs |
| The agent restarts | Limits are not touched until the controller gives a set; guard violations are not sent twice |
| A snapshot source is missing | It reads as zeros or empty lists |
| An nl80211 dump fails | What the last one said stands, and nl80211 is opened afresh |
| A configuration step fails | It is undone, and the previous configuration put back |

## Source layout

| Module | Role |
|---|---|
| `main.rs`, `passed.rs` | Command line, threads, files the service manager passes |
| `neighbors.rs`, `netcheck.rs`, `stats.rs` | 802.11k exchange, network check, state line |
| `collect.rs`, `nl80211.rs`, `stainfo.rs`, `rates.rs`, `regdomain.rs` | Snapshots |
| `hostapd.rs`, `clientsock.rs` | hostapd's control interface: requests, and the events of a BSS |
| `events.rs`, `kmsg.rs` | Events |
| `ecm.rs` | Flows from ECM |
| `link.rs`, `dial.rs`, `deadline.rs` | The controller link |
| `command.rs`, `steer.rs`, `measure.rs`, `spectrum.rs`, `capture.rs`, `limits.rs`, `guards.rs`, `speedtest.rs` | Commands, radio measurements and helpers' clients |
| `apply.rs`, `helper.rs`, `wificonf.rs` | Live configuration and the config helper |
| `examples/record.rs` | Run on an access point: records the collectors' raw inputs (nl80211 replies, hostapd status, part of ECM's dump) as test fixtures, with MACs, addresses, SSIDs and the country replaced by neutral values |
| `tests/fixtures/` | Recorded replies for the parsers' tests |
