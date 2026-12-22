# u6e-controller

The Wi-Fi controller for u6e-debian access points. The agents dial in over a key-pinned, post-quantum TLS link; their snapshots, flows and events become a live state in RAM, served to a web UI and to Prometheus. Operators act on clients, set rate limits, capture traffic, plan channels and roll out images from it.

For a guided introduction, read [The controller](../../docs/controller.md) first. This page is the reference.

**Contents**

- Basics: [Running it](#running-it) · [Configuration](#configuration) · [Access control](#access-control) · [Agent sessions](#agent-sessions)
- Clients: [Client identity](#client-identity) · [Sessions and timelines](#sessions-and-timelines) · [RADIUS verdicts](#radius-verdicts) · [Operator actions](#operator-actions) · [Rate limits](#rate-limits) · [Captures](#captures) · [Radio measurements](#radio-measurements)
- Insight: [Client guards](#client-guards) · [mDNS services](#mdns-services) · [Traffic](#traffic) · [Roaming analytics](#roaming-analytics) · [Wi-Fi experience score](#wi-fi-experience-score) · [Spectrum](#spectrum) · [Speed tests](#speed-tests)
- Change management: [Live configurations](#live-configurations) · [Image rollouts](#image-rollouts) · [RF planner](#rf-planner)
- Integrations: [Presence](#presence) · [MAC authentication mapping](#mac-authentication-mapping) · [Monitoring and metrics](#monitoring-and-metrics)
- Interface: [Web UI](#web-ui) · [HTTP API](#http-api) · [The replay example](#the-replay-example) · [Source layout](#source-layout)

## Running it

```text
u6e-controller [--config <path>]
u6e-controller apply <ap> [--config <path>]       < <u6e-wifi script>
u6e-controller image add <dir> [--config <path>]
u6e-controller hold <ap> <reason> [--config <path>]
u6e-controller release <ap> [--config <path>]
```

Without a command, it is the controller, until stopped. On SIGTERM it saves the clients' history and traffic and exits. The default configuration is `/etc/wifi-controller/config.toml`.

The commands reach the running controller on its local socket (`socket`, 0600), which serves only root and the controller's own user, checked by the peer's credentials. Each connection carries one request.

| Command | What it does |
|---|---|
| `apply <ap>` | Reads the script `boot/wifi-up.sh --print` renders for the access point on stdin, and has the controller sign and send its radios' configuration. Exits 0 only when the access point applied exactly that, printing how each radio took it. |
| `image add <dir>` | Hands the controller an image as the build keeps it (`images/<id>/`), kept under the directory's name once every file is the one its `MANIFEST` lists. |
| `hold <ap> <reason>` | Keeps the controller off the access point for 30 minutes: no rollout of any access point, and no live configuration or radio command to it. Refused while a rollout runs. |
| `release <ap>` | Ends a hold. |

### Files it keeps

Every file is written whole beside the old one and renamed over it, so a crash leaves either the old or the new file. A file it cannot decode is set aside as `<name>.corrupt-<ms>` and the controller starts without it.

| Setting | Default | Mode | Content |
|---|---|---|---|
| `policy_path` | `/var/lib/wifi-controller/policy.json` | 0600 | Blocks, admins' rate limits, each access point's acknowledged configuration (hash and sequence number only), the images each runs, recent rollouts |
| `history_path` | `/var/lib/wifi-controller/history` | 0600 | Clients' sessions and timelines; saved every 5 minutes when changed, and on SIGTERM |
| `traffic_path` | `/var/lib/wifi-controller/traffic` | 0600 | Clients' traffic; saved every 5 minutes when changed, and on SIGTERM |
| `captures_path` | `/var/lib/wifi-controller/captures` | 0600 files | Client captures, `<id>.pcapng` |
| `[configs] state` | `/var/lib/wifi-controller/configs` | 0700 directory, 0600 files | The latest configuration signed for each access point (holds the site's secrets) |
| `[rollouts] images` | `/var/lib/wifi-controller/images` | 0700 | Kept images |
| `[rf] repo` | (required with `[rf]`) | | The controller's clone of the site repository |

## Configuration

The file is TOML. Unknown keys are refused.

### Top level

| Key | Default | Meaning |
|---|---|---|
| `listen_agents` | `[::]:8443` | The agents' listener |
| `listen_http` | `[::]:8080` | The web listener, reached only through the sign-in proxy |
| `listen_metrics` | `[::]:9810` | Prometheus `/metrics` |
| `key` | `/etc/wifi-controller/key.pem` | The link's Ed25519 private key (PKCS#8 PEM) |
| `public_origin` | (required) | The origin the UI is served at, such as `https://wifi.example.org` |
| `admin_group` | `wifi-admins` | The group whose members may act |
| `policy_path`, `history_path`, `traffic_path`, `captures_path` | see [Files it keeps](#files-it-keeps) | |
| `sticky_dbm` | `-72` | The signal below which a client another access point hears better is sticky (−90 to −50) |
| `socket` | `/run/wifi-controller/sock` | The local socket |

### `[aps.<name>]`

One table per access point. The name is the access point's name in `site.conf` (`ap1`), of at most 64 bytes and without a slash.

| Key | Required | Meaning |
|---|---|---|
| `public_key` | yes | Its Ed25519 public key, 64 lowercase hex digits. Two access points cannot share a key. |
| `hostname` | no | The host name its agent must name itself by (the table's name unless set) |
| `address` | with `[rollouts]` | The address its SSH answers on, for staging |

### Optional sections

| Section | Keys |
|---|---|
| `[configs]` | `signing_key` (default `/etc/wifi-controller/signing-key.pem`, must differ from `key`), `state` (default `/var/lib/wifi-controller/configs`) |
| `[rollouts]` | `images` (default `/var/lib/wifi-controller/images`), `gate_secs` (default 420, 1 to 1800), `keep` (default 3), `root_key`, `stock_user` (default `ubnt`), `stock_password` (a file `sshpass -f` reads), `known_hosts` |
| `[rf]` | `remote`, `repo`, `branch` (`main`), `file` (`site.yml`), `ssh_key` and `known_hosts` (together), `author_email`, `window_hours` (24, at most 168), `dfs` (false), `client_dbm` (15), `widths`, `channels.<country>` |
| `[leases]` | `exporters` (list of `host:port`), `tls` (default false) |
| `[radius]` | `loki` (one `host:port` or a list), `selector` (a LogQL stream selector), `tls` (default false) |
| `[monitoring_tls]` | `cert` (the chain, leaf first), `key`, `ca`, `metrics_clients` (DNS names) |
| `[limits]` | `ssids`: a list of `{ ssid, down_kbit, up_kbit }` |
| `[guards]` | `enforce` (VLANs), `static` (a list of `{ mac, ip }`), `dhcp_servers`, `dhcp_relays` |
| `[presence]` | `url`, `ca`, `token`, `leave_after_secs` (default 300, 60 to 3600), `devices` |
| `[mac_auth]` | `url`, `ca`, `token`, `mount` (default `secret`), `path`, `vlans`, `ssids`, `entries_max` (default 512) |
| `[ui]` | `brand` (1 to 64 characters), `theme` (an absolute directory) |

`ca` defaults to the system bundle, `/etc/ssl/certs/ca-certificates.crt`. Each section's behaviour is described below.

### Example

```toml
listen_agents = "[::]:8443"
listen_http = "[::]:8080"
listen_metrics = "[::]:9810"
key = "/etc/wifi-controller/key.pem"
public_origin = "https://wifi.example.org"
admin_group = "wifi-admins"

[aps.ap1]
public_key = "<64 lowercase hex digits>"
hostname = "u6e-ap1"
address = "192.0.2.16"

[configs]
signing_key = "/etc/wifi-controller/signing-key.pem"

[rollouts]
root_key = "/etc/wifi-controller/ap-root-key"
stock_password = "/etc/wifi-controller/ap-stock-password"
known_hosts = "/etc/wifi-controller/ap-known-hosts"

[leases]
exporters = ["dhcp1.example.org:9100", "[2001:db8::53]:9100"]
tls = true

[radius]
loki = ["logs1.example.org:3100", "logs2.example.org:3100"]
selector = '{job="radius-auth"}'
tls = true

[monitoring_tls]
cert = "/etc/ssl/monitoring/fullchain.pem"
key = "/etc/ssl/monitoring/key.pem"
ca = "/etc/ssl/monitoring/chain.pem"
metrics_clients = ["prometheus1.example.org"]

[limits]
ssids = [{ ssid = "guest", down_kbit = 50000, up_kbit = 10000 }]

[guards]
enforce = [20]
static = [{ mac = "02:00:00:00:00:01", ip = "192.0.2.5" }]
dhcp_servers = ["192.0.2.53"]
dhcp_relays = ["192.0.2.2"]

[presence]
url = "https://ha.example.org"
token = "/etc/wifi-controller/ha-token"
devices = [{ mac = "02:00:00:00:00:01", name = "phone_one" }]

[mac_auth]
url = "https://bao.example.org"
token = "/run/wifi-controller/bao-token"
path = "mac-auth"
vlans = [20, 30]
ssids = ["iot"]

[ui]
brand = "Example"
theme = "/etc/wifi-controller/theme"
```

## Access control

The web listener is reached only through a reverse proxy that signs users in. It names the user in `X-Forwarded-Preferred-Username` and their groups in `X-Auth-Request-Groups`, and strips both from what clients send.

- **Viewing** needs a signed-in user.
- **Acting** needs a request from the UI's own page and an admin, checked in that order:
  - its `Origin` is `public_origin`, and a POST says `Content-Type: application/json`, which no cross-site form can send without a preflight this listener never grants (otherwise 403 `cross-site`);
  - the groups header names `admin_group` (otherwise 403 `not an admin`).
- The same check gates starting a spectrum scan over the WebSocket and applying an RF plan.
- `/api/me` tells the UI who the user is and whether they are an admin.

## Agent sessions

| Aspect | Behaviour |
|---|---|
| Admission | The TLS handshake admits only the keys of configured access points; the key says which access point the peer is. At most 64 handshakes run at once, each for at most 10 s; more connections wait. |
| Identity | An agent that names itself by another host name than its access point's, in its Hello or later, is turned away and counted (`wifi_agent_identity_refused_total`). |
| Protocol | Each end sends its version frame first. An agent of another protocol is turned away, logged once and shown as a protocol mismatch in the metrics and the UI. |
| Tick | Every 2 s while a UI watches the access point, otherwise every 15 s. |
| Flows | Every 10 s while a UI watches them (an access point stretches that for a large connection table, up to a minute), otherwise every minute. The whole table on request, at most every 10 s. |
| Liveness | The controller pings every 15 s and drops a session silent for 60 s. Each read and write is held to 10 s. |
| After the first key frame | The access point is given the policy's blocks, the rate limits, its client guards' mode and the leases they are seeded with, and is checked for running the latest configuration signed for it. |
| Speed tests | A connection whose first message opens a speed test instead of saying Hello is that test's. |

Everything an access point reports that a person reads (its manifest, SSIDs, identities, guard details, mDNS names) is cleaned of control and Unicode format characters before it reaches the state, so no access point, and no client through one, can reorder or hide text in the UI.

## Client identity

Each client is named by the first of:

1. the device the DHCP server knows its MAC as;
2. the host name of its lease;
3. the reverse DNS of the addresses its flows show.

The UI shows its MAC when it has none of these. Beside its name it shows its addresses (the leased ones, then those only its flows show, such as self-made IPv6 ones), its lease's expiry and its MAC's vendor.

**Leases** (`[leases]`). Every minute each DHCP node's node exporter is read over HTTP/1.0: its `kea_lease_expiry_timestamp_seconds` samples, plain or, with `tls = true`, over mutual TLS by the name each is listed with. A client's addresses are the union over the nodes, each with its newest expiry. A node that does not answer keeps its last leases until they expire. The controller never speaks to the DHCP servers themselves. Metrics: `wifi_leases_exporter_up`, `wifi_leases_exporter_last_success_timestamp_seconds`, `wifi_leases_active`.

**Vendors.** From the IEEE registry's MA-L, MA-M and MA-S listings as Wireshark compiles them, vendored in `oui/manuf.tsv` by `oui/update.py` (Wireshark's `epan/manuf-data.c` at a pinned commit, checked against its SHA-256) and compacted into the binary by `build.rs`, which reads nothing else and writes only into `OUT_DIR`. The narrowest block wins. A locally administered MAC shows as a private address.

**Reverse DNS**, through the system resolver:

| Bound | Value |
|---|---|
| Lookups at once | 8 |
| Addresses known | 4096 (the one going stale first forgotten for a new one) |
| A confirmed name kept | 1 hour |
| A name not confirmed, or the lack of one, kept | 10 minutes |

A name is forward-confirmed (FCrDNS) when its own forward lookup gives the address back; the UI tags it green (FCrDNS) or amber (rDNS). Reverse DNS also names the far end of each flow a page watches (`remote_name`), and never holds up what is sent. Which end opened a flow is shown where the ports tell (`opened`: one ephemeral port, 32768 and up, against one below).

## Sessions and timelines

Each client has one **session** per association with a network: where, how it authenticated and as whom, its bytes, and how it ended. A session ends when the client:

- left, roamed (an association elsewhere while one is open, or within 10 s of one ending),
- was kicked or blocked (an operator's action within 30 s) and by whom,
- failed EAP, or went inactive (silent for more than 60 s),
- or ended unobserved, while its access point's link or the controller was away (also for an access point not heard for an hour).

Each client also has a **timeline**: associations and roams (fast transition or not, and how long the client was on neither access point), EAP's steps and RADIUS's verdicts, its leases granted and renewed, its first traffic, operators' actions, client guard reports, sleep-proxy changes and changes of the services it offers.

An identity (an EAP identity, or the MAC of a MAC-authenticated client) counts only once its access point authorized it in that session; until then it is shown as claimed. A session begun by a fast transition carries over the identity and certificate of the session that signed in.

| Bound | Value |
|---|---|
| Sessions | The last 30 days, at most 10 000 |
| A client's timeline | 7 days, at most 2000 entries |
| All timelines | 100 000 entries |
| Identities with totals | The 256 seen last within 30 days |
| Client certificates | As many, each by its common name (never by the User-Name a client chooses), with its last expiry |

`/api/clients/{mac}/history` gives a client's sessions and timeline, newest first (at most 100 and 500, `more_sessions` and `more` the older ones left out), and how it authenticated last. `/api/auth-problems` gives the clients that failed to get on in the last day, each with the access points' side (EAP rejected or timed out, by the client or by RADIUS, and whether it reached RADIUS; or a passphrase that did not match), RADIUS's last rejection with its reason and the User-Name claimed (never shown as who the client is), and whether it got on since; at most 200, `more` those left out.

Metrics, per identity only: `wifi_identity_sessions_total`, `wifi_identity_rx_bytes_total`, `wifi_identity_tx_bytes_total`, `wifi_identity_clients`; per certificate: `wifi_client_cert_expiry_timestamp_seconds{cn}`.

## RADIUS verdicts

With `[radius]`, the controller reads RADIUS's verdicts from the Loki its authentication log is shipped to. It never speaks to the RADIUS servers, and nothing waits on Loki: without it, only RADIUS's side of the timelines is missing.

The log has one line per verdict, nine fields split by `|`:

```text
time|ACCEPT or REJECT|User-Name|Calling-Station-Id|NAS name|NAS address|detail|cert expiry|cert CN
```

- The detail is the method on an accept and the reason on a reject; the last two fields are the EAP-TLS client certificate's expiry and common name.
- What a client chooses is escaped by FreeRADIUS's `%{escape:}` (`=XX`), so no field holds a `|`.
- A line of seven fields (without the certificate fields) is also read. A line of any other count, or whose expiry is not a time, is no verdict.
- Only lines whose Calling-Station-Id is a MAC are asked for.

How it reads:

| Aspect | Behaviour |
|---|---|
| Cadence | Every minute, over HTTP/1.0, plain or mutual TLS with `tls = true` |
| Several Lokis | Each must receive the whole log. Each page is asked of the one that answered last, and of the next only when it fails; the change is logged once. |
| Paging | Each page goes on from the newest line returned, a verdict or not, so lines that are none cannot hold the reader in place. A full page of one instant is stepped past, the rest of that instant unread, said in the journal. |
| Per poll | At most 10 pages of 1000 lines; each answer within 10 s and 4 MiB |
| Overlap | Each poll starts 5 minutes before the newest line returned once it read to the end, or where it stopped when it hit its cap |
| Rescan | Every hour, the last two hours again, over as many polls as that takes, for lines stamped behind the reader (a shipper's backlog, the repeated hour of the autumn clock change) |
| At start | From the newest line the history holds, at most 7 days back |
| Once only | The lines delivered over the last two hours and since the reader's position are remembered (at most 200 000), and only once a whole poll worked |

Metrics: `wifi_radius_log_up`, `wifi_radius_log_last_success_timestamp_seconds`, `wifi_radius_last_verdict_timestamp_seconds` (absent before a verdict is read).

## Operator actions

| Action | API | Effect |
|---|---|---|
| Kick | `POST /api/clients/{mac}/kick` | Deauthenticates the client on the access point it is on |
| Block | `POST /api/clients/{mac}/block` | Saved in the policy first, then sent to every connected access point |
| Unblock | `POST /api/clients/{mac}/unblock` | Likewise |
| Steer | `POST /api/clients/{mac}/steer` with `{"target_bssid": "<mac>"}` | An 802.11v request to move to another network of its SSID; `"force": true` disassociates it about 10 s later if it declines |

- Each access point's result is awaited 5 s (504 past it); 502 says it is not connected, 503 that it does not keep up. Each action is an event and a journal line.
- A steer's result says whether the client accepted, declined and why, or did not answer within 3 s; or that it was not asked, and why (it does not support BSS transition management, or reported that it cannot operate on the target's channel).
- Access points keep blocks in RAM only. On every connection the controller sends its whole list, which every network's deny list is then made to hold exactly, so a client unblocked while an access point could not be told is let on there too.
- The UI lists every blocked client, associated or not, so one kept off every access point can still be found and unblocked.

## Rate limits

Limits are in kbit/s per direction, from 64 kbit/s to 2 000 000 kbit/s.

| Source | Scope | Set by |
|---|---|---|
| `[limits] ssids` | Per SSID | The configuration file |
| An admin's SSID limit | Per SSID, overriding the file's for that SSID | `POST /api/ssids/limit` `{"ssid", "down_kbit", "up_kbit"}` |
| An admin's client limit | Per client, replacing its SSID's direction by direction | `POST /api/clients/{mac}/limit` `{"down_kbit", "up_kbit"}` |

- Admins' limits are kept in `policy_path`; `null` clears a direction.
- The whole effective set goes to every access point on each change and as it connects (at most 64 client limits and 16 SSID limits). Each change is an event naming who made it.
- How each limit stands on each access point (enforced with its bytes, waiting, refused with the firmware's reason, or not enforced) is in `/api/limits`, the UI and `wifi_limits`.

The access point's side is [u6e-shaper](../u6e-shaper/README.md).

## Captures

An admin can capture one client's traffic:

```text
POST /api/clients/{mac}/capture  {"secs": 60, "max_mb": 10, "snaplen": 128,
                                  "filter": {"proto": "tcp", "port": 443, "host": null}}
POST /api/captures/{id}/stop
GET  /api/captures/{id}/file
```

| Bound | Value |
|---|---|
| Duration | At most 600 s |
| Size | 1 to 50 MB |
| Snaplen | 64 to 65535 bytes |
| Filter | Protocol, port and host, a closed structure |
| At once | One per access point, on the access point the client is on |
| Kept | 24 hours, 250 MB in all and the newest 32 captures, the oldest going first; a running capture counts at the most it may write, and one that could take the running ones past the total is refused |

- Chunks are written in order and within the capture's size to `<id>.pcapng` in `captures_path`, each acknowledged after it is written, which lets the access point send the next.
- A capture the access point does not end within its time and a minute is ended as lost; one whose access point's link goes ends with it. None is kept across a restart.
- Every viewer sees in the events and timeline who captured which client, where and when; only admins see its filter, size and outcome, and only they can download it.
- `wifi_offload_held` says when a capture holds an access point's offload back.

The access point's side is [u6e-capture](../u6e-capture/README.md).

## Radio measurements

An admin can ask a client, by 802.11k, what it hears or how it hears its access point:

```text
POST /api/clients/{mac}/measure  {"kind": "beacon", "mode": "active"}
                                 {"kind": "beacon", "mode": "passive"}
                                 {"kind": "beacon", "mode": "table"}
                                 {"kind": "link"}
```

| Kind | What the client reports |
|---|---|
| Beacon, `active` or `passive` | Every BSS it hears on every channel of the three bands, by probing or by listening for beacons: BSSID, operating class and channel, RCPI and RSNI, SSID |
| Beacon, `table` | The same, from what it holds of its earlier scans, at once |
| Link | How it heard the access point's request (RCPI, RSNI), the power it answered with and its link margin |

- The request goes to the access point the client is on and is answered 202 with `{"id", "ap", "detail"}` once the access point sent it; 404 when the client is on no access point, 409 when the access point or hostapd refused it (hostapd asks only a client whose RM Enabled Capabilities advertise that measurement), 429 past a bound, 502, 503 and 504 as for any action.
- The client's report comes as the access point's `Measured` event, kept with its measurement rather than in the access point's events. One still unreported a minute after its request is ended as lost; one whose access point's link goes ends with it. The agent waits at most 15 s.
- The request and the report are each an action `measure`, in the events and the timeline and counted in `wifi_actions_total`.
- The live view carries the measurements to admins only, as `measurements`, newest first: each with its status (`asked`, `sent`, `reported`, `failed`), and each BSS heard with its band, channel, `rcpi_dbm` and `rsni_db`, the site's own named by access point, BSS and SSID from the access points' snapshots.

| Bound | Value |
|---|---|
| Per client | One at a time, at most one every 5 s |
| Per access point | At most 2 at once (the agent runs at most 4) |
| Kept | The newest 24, in RAM |
| A beacon report | At most 64 BSSs, the rest counted |

The access point's side is in [u6e-agent](../u6e-agent/README.md#radio-measurements).

## Client guards

With `[guards]`, the controller sets the access points' [client guards](../u6e-guard/README.md):

| Key | Meaning |
|---|---|
| `enforce` | The VLANs the guards drop offending frames on. Sent only with `[leases]`: without the seed of the leases, a client that roamed in would be unknown to its new access point. |
| `static` | Clients with a static address (`{ mac, ip }`) |
| `dhcp_servers`, `dhcp_relays` | The site's DHCP servers and relays, whose acknowledgements alone bind addresses |

Without `[guards]`, the guards only report.

- Each access point is seeded after its first key frame with every client's leased IPv4 addresses (never before a read of the leases has worked), then given its mode, and seeded again whenever the leases change.
- Bindings show on each client (`bound`) and are counted (`wifi_guard_bindings`).
- Violations are events of kind `guard` on the Events page and the client's timeline, counted by access point, guard and VLAN (`wifi_guard_violations_total`); dropped frames are counted per access point and guard (`wifi_guard_dropped_total`).

**Sleep proxies.** A Bonjour Sleep Proxy (a HomePod or Apple TV answering for a sleeping device) claims the sleeper's address, which ARP inspection and the IP source guard report. The controller treats a report as a sleep proxy's when the client advertises `_sleep-proxy._udp` itself (within the offer's TTL) and sent an address record of that address within the last two hours, newer than any its owner sent. The proxy's goodbye of the address, or the owner announcing it again, ends it.

Such reports show as `sleep_proxy` on the Events page (`sleep_proxy_for`), are counted apart per access point (`wifi_guard_sleep_proxy_total`), and each start and end goes on both devices' timelines. The access points' guards know nothing of this: where they enforce, they still drop the proxy's frames.

## mDNS services

The client guards read the mDNS the bridges carry. The controller shows:

- each access point's table as its reads build it, and the site's view: each device as the access point whose Wi-Fi hears it reads it;
- AirPlay groups: offers sharing a `gid` (else a `tsid`), the leader the one with `igl=1`, shown while one member is still heard;
- events when a service goes (a goodbye, or a query unanswered after its TTL ran out; past its TTL alone it is only unconfirmed) or comes back, and when a device stops answering the queries for it (three missed in a row) or answers again, also on the device's timeline when it is a client.

A device keeps its home access point while that one holds it, unless another's Wi-Fi hears it and its own does not. A device moving home, an access point's whole table after it came back, a service whose instance names rotate, and an instance first heard less than 10 minutes before make no event. The newest 1000 events are kept.

APIs: `/api/services` (the site, `?ap=` one access point, or `?device=` one device and those it relates to) and `/api/services/see?from=&to=` (whether one device's queries for what another offers are answered, missed, held already as known answers, or beyond what its lists could name). Metrics: `wifi_mdns_*`, per access point only.

## Traffic

Each client's traffic over the last 7 days, from what the access points already send:

- **Volumes by hour** from the station counters, shown to every viewer.
- **Destinations by far end** (address, protocol and port) from the per-connection bytes of the flows, named by reverse DNS when a page shows them, shown to admins only. A connection first listed when older than the summaries' interval is taken as a baseline, so nothing counts twice; what the destinations do not account for is shown as "other".

| Bound | Value |
|---|---|
| Clients | 512 (the least recently heard dropped for a new one) |
| Days | 7, older ones dropped at every save |
| Destinations | A day's 40 largest |
| Connection counters | 16 384, forgotten after 15 minutes unlisted |

API: `/api/clients/{mac}/traffic`. Metric: `wifi_traffic_clients`. Kept in `traffic_path` (0600: it says where people go online).

## Roaming analytics

All of it is in RAM, since the controller started.

**Roams.** Each roam the sessions decide, onto another access point or another band of one, with:

- **How the client signed in where it went**: `ft` (fast transition), `eap` (a full EAP sign-in, when an EAP exchange started there within the roam), `cached` (802.1X without one: cached keys), `psk` (passphrase with MAC authentication), `sae`, `open` (an open network or Enhanced Open), `other`; unknown until the new access point authorized it.
- **How long it was between the two**: from the old access point's last sign of it to the new one authorizing it.
- Its bands, its average signal on the old access point last and on the new one first, and the steering request it followed.
- **Whether it failed**: a sign-in refused or timed out, or a passphrase that did not match, on another access point or band while the client is on one or within 10 s of leaving one (once per network within 30 s); or a roam whose session ended within 30 s other than by another roam, an admin or unobserved.

**Sticky time.** A client is sticky while it is below `sticky_dbm` (−72 dBm by default) on one access point and another access point's view of it on the same band is at least 8 dB stronger. Each step between two sticky readings counts, at most 30 s, kept per client in 5-minute buckets over the last day.

No access point hears a client associated elsewhere (no probe request reaches hostapd on these radios), so another access point's view of a client is its last reading of it in the session the client's current one replaced, taken only while it can still hold: at most 24 hours old, that access point's radio on the band up at the same power (within 1 dB), and the client within 6 dB of its first reading where it is now. Nothing is sent to a client to ask.

**Steering.** Each steering request (an admin's steer, the access point's answer to a client's query, or the access point's own), with the client's answer (`accepted` naming a BSS, `rejected` with its reason, or `none`) and what it did within 10 s (moved, stayed, left).

| Bound | Value |
|---|---|
| Roams | 2000 |
| Steering requests | 1000, at most 50 per client |
| Age | A week |
| Readings | Of the 512 clients heard last, one per access point and band |

API: `/api/roaming?client=` (per access point the roams in over the last day by kind, the failed ones, the clients sticky now and the steering by who asked, the answer and the outcome; the newest 200 roams and 100 steering requests; or one client's). Metrics, per access point, every kind and answer always exported: `wifi_roams_total{ap,kind}`, `wifi_roam_failures_total`, `wifi_sticky_seconds_total`, `wifi_clients_sticky`, `wifi_steering_total{ap,answer}`, `wifi_steering_moved_total`.

## Wi-Fi experience score

How well the Wi-Fi serves a client now, from 0 to 100, worked out at each read from its access point's last two snapshots, its capabilities and its roaming, so it costs the access points nothing. Five parts, each from 0 to 100 and each shown with its figure:

| Part | Weight | Formula |
|---|---|---|
| Signal | 30 | (average dBm + 80) × 5: −60 dBm and better is 100, −80 and worse is 0 |
| Retries | 20 | 100 − 2.5 × retries as a percentage of every transmission to it (frames sent and their retries); needs at least 20 frames sent |
| Contention | 15 | (70 − the percentage of its radio's time busy with anything but the radio's own transmissions) × 2 |
| Rate | 20 | The access point's last rate to it, over the best its capabilities allow on its radio, × 100 / 0.75; needs at least 20 frames sent and a best rate the tables hold |
| Roaming | 15 | 100 − 100 × its sticky share of the last hour − 25 × its failed roams in the last hour |

- The best rate uses the client's mode, its most streams and their highest MCS on the narrower of its and the radio's widths, with the short guard interval (54 Mbit/s for legacy clients).
- Each part is clamped to 0–100 and rounded. A part without its figure (an idle client sends no frames) is left out, not counted as 0.
- The score is the weighted mean of the parts it has, never more than 40 above its worst part, rounded.
- Under the NSS offload an access point's retry counter seldom moves, so the retries part is mostly 100: it says what the counter says.
- An access point's score is the mean of its clients' scores, each part the mean of theirs. An access point without clients has none.

Metrics: `wifi_ap_experience{ap}`, `wifi_ap_experience_part{ap,part}`, `wifi_client_experience{mac,name}` (at most 64 associated clients that have a name, the first by name, so one series per named device).

## Spectrum

A radio scans only while someone watches it:

- An admin starts a scan over the WebSocket (`{"spectrum":"<ap>/<radio>"}`) from the UI's own page; `{"spectrum":null}` stops watching.
- However many watch a radio, it scans once, and each frame is sent to every watcher as one binary WebSocket message.
- The scan stops 4 s after the last watcher leaves or goes silent (a watching socket is pinged every second and dropped after 3 s of silence), and 10 minutes after it started in any case; a watcher restarts it by asking again.

A frame's layout, little-endian:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Layout version (1) |
| 1 | 1 | Noise floor, dBm (i8) |
| 2 | 2 | Centre of the channel, MHz |
| 4 | 2 | Width of the channel, MHz |
| 6 | 2 | n, the number of bins |
| 8 | 4 | Frequency of the first bin, 0.1 MHz |
| 12 | 4 | Step between bins, kHz |
| 16 | 8 | When the access point took it, Unix ms |
| 24 | 1 | k, the length of the key |
| 25 | k | The key, `<ap>/<radio>`, UTF-8 |
| 25 + k | n | The bins, dBm (i8) each |

The access point's side is [u6e-spectral](../u6e-spectral/README.md).

## Speed tests

**An access point to the controller** (`POST /api/aps/{ap}/speedtest`, an admin's, answered 202 once the access point said it started):

- The agent opens a connection of its own to the agent listener with its own key; its first message names the test (once, within 15 s); the test is over within 30 s of opening.
- The controller sends the download for 10 s or 2 GiB, times the upload, and takes the agent's report of the download and of the access point's CPU.
- It measures TCP over TLS from the access point's CPU through its uplink and the network to the controller. That connection ends on the access point, so the NSS does not offload it.
- One at a time across the access points, and none during a rollout, a hold, or with a configuration or radio command on its way.

**A viewer's own device** (the UI's Test page):

```text
POST /api/speedtest               {}  → {"id", "secs", "max_bytes", "body_max", "in_flight", "client"}
GET  /api/speedtest/{id}/down     filler for `secs` (10) or `max_bytes` (1 GB)
POST /api/speedtest/{id}/up       bodies of at most `body_max` (8 MiB), `in_flight` (two) at a time
POST /api/speedtest/{id}/done     {"down_bytes", "down_ms"} → the result
GET  /api/speedtest               the user's own tests, and how many an hour (`per_hour`)
```

- The download is timed by the browser, its bytes held to what was sent and its time to no less than the sending took; the upload is timed by the controller, read as it comes and never held, for 10 s from the first body and 2 s after.
- The device is found by the last `X-Forwarded-For` entry (the sign-in proxy's) among the associated clients' addresses. Its access point, band, SSID, signal and rates are taken at the start, and a move during the test is noted. The path includes the Wi-Fi, the access point's bridging, the routers and the proxy.
- One test per user at a time, six an hour, two across the site; one unfinished a minute after it started is abandoned. The test id is random and its user's alone.

Each test's end is an action `speedtest` on its access point or client. Tests are kept for a week (the newest 100 access point tests and 500 client tests). Metrics: `wifi_speedtests_total{kind,result}`, `wifi_ap_speedtest_bytes_per_second{ap,direction}`, `wifi_ap_speedtest_cpu_busy_ratio{ap,direction}`, `wifi_ap_speedtest_timestamp_seconds{ap}`, `wifi_client_speedtest_bytes_per_second{ap,band,direction}`, `wifi_client_speedtest_timestamp_seconds{ap,band}`.

## Live configurations

With `[configs]`, root's `u6e-controller apply <ap>` signs a configuration and sends it:

- **Signing**: with the configuration key, under its signing time in milliseconds as the sequence number (newer than every image built before it, and one past the last if the clock has not moved), valid for ten minutes.
- **Sending**: one at a time per access point, none to one under a rollout, a hold or a speed test; refused before anything is signed when it cannot go. The access point's answer is awaited 33 minutes: the longest it takes (31, see u6e-agent's README) and some. An access point that restarted meanwhile has lost it: the wait ends as it comes back, and the latest configuration goes to it again.
- **Keeping**: the latest one signed for each access point is kept in `state` (each file 0600); elsewhere only its hash and sequence number are kept. A file it cannot read is set aside, recorded and counted (`wifi_config_state_discarded_files`).
- **Re-signing**: when an access point runs another configuration than the latest (unless its image was built after its radios were first signed), it is signed again under a new sequence number, never an older one: when it comes back, when it reports its clock synchronized, and when a rollout of it ends.

`/api/config` shows each access point's installed, acknowledged, latest and last-sent hashes and whether it drifts from the latest. Metrics: `wifi_config_applies_total`, `wifi_config_drift`.

## Image rollouts

With `[rollouts]` (without it, `address` is not needed):

**Kept images.** Each is added by root's `u6e-controller image add <dir>`: an image as the build keeps it, whose `MANIFEST` names a configured access point and lists the four files a staging boots. It is written into a dot-named directory, each file checked against its SHA-256, and renamed to its id once complete, so it is added whole or not at all. Images are pruned after each add and each rollout, keeping what each access point runs (and may run, after a rollout that failed part way), both images of a rollout under way, and the newest `keep` of each access point. Metric: `wifi_images_kept`.

**A rollout** of an access point's newest kept image (`POST /api/aps/{ap}/upgrade` with `{"image_id"}`, an admin's, answered 202 once the policy file holds it, 409 when it cannot start):

| Step | Behaviour |
|---|---|
| Check | Both images (the new one, and the one it runs as its way back, which must also be kept) are checked against their `MANIFEST`s |
| Stage | Over SSH as the controller's own user: into stock, write only the changed 64 KiB chunks of each payload (checked), map their ext4 extents, arm one CRC-gated self-disarming boot, reboot. A fixed few commands, each bounded; 48 minutes in all. |
| Gate | Healthy once a new session runs the image with every radio up, at least as many as before (and one), and, if the site had clients, at least half as many on any access point. Fails at once on another protocol. `gate_secs` (7 minutes) to pass. |
| Roll back | The image it ran before is staged again when the gate fails or times out, or the staging fails part way. If that fails too, the rollout ends failed. |

- One rollout at a time across all access points, and none while root holds one.
- Each step is kept in `policy_path` before it is taken, so a restarted controller goes on: one restarted during a staging stages again, one restarted during the gate gives the access point at least 2 minutes to come back.
- `/api/rollouts` shows each rollout's log, step and result. Metrics: `wifi_rollouts_total`, `wifi_rollout_last_failure_timestamp_seconds` (timed from the rollouts the policy file keeps, so its alert outlives a restart).

## RF planner

With `[rf]`, the controller proposes each radio's channel, width and power from what it measured, and commits an admin's choice to the site's repository.

### The site file

The planner reads a YAML site file in a git repository (`remote`, `branch`, `file`), cloned to `repo`:

- every access point's radios under `u6e.aps.<ap>.radios.<band>` as hostapd keys (an access point without its own takes the fleet's, `u6e.wifi.radios.<band>`);
- their power in dBm under `u6e.aps.<ap>.txpower.<band>`, else `u6e.wifi.txpower.<band>`;
- the country under `u6e.wifi.country`. Bands are keyed `"24"`, `"5"` and `"6"`; a file with another key there, or without `u6e.aps`, is refused, as is one that states a setting on that path in YAML the controller does not read (an anchor, a merged mapping, a value on several lines).

A comment holding `planner: fixed` keeps a setting from the planner: on an access point's line all its radios, on a radio's line that radio, on a `channel` line its channel and width, and on a `txpower` line the power of the bands it holds. A radio with `no_pri_sec_switch: 1` keeps its primary channel.

### Channels the planner may use

```toml
[rf]
remote = "ssh://git@git.example.org/team/site.git"
repo = "/var/lib/wifi-controller/site"
branch = "main"
file = "wifi/site.yml"
ssh_key = "/etc/wifi-controller/git-key"
known_hosts = "/etc/wifi-controller/git-known-hosts"
author_email = "wifi-controller@example.org"
window_hours = 24
dfs = false
client_dbm = 15
widths = { "24" = [20], "5" = [20, 40, 80], "6" = [20, 40, 80, 160] }

[rf.channels.ZZ]
"24" = [{ channels = "1-13" }]
"5" = [{ channels = "36-48" }, { channels = "52-64", dfs = true }]
"6" = [{ channels = "1-93" }]
```

A range holds every channel of its band from its first to its last. `dfs = true` marks channels the planner leaves alone unless `dfs` allows them. The default widths are 20 MHz on 2.4 GHz, up to 80 MHz on 5 GHz and up to 160 MHz on 6 GHz. `ssh_key` and `known_hosts` go together, as plain absolute paths, and the key must be its owner's alone (checked at start). The power limits are each radio's own, as its access point reports them.

### How it scores

- **Measured history.** Each radio's survey busy time, its own airtime, the noise floor and its clients' signals, per hour, kept in RAM over `window_hours`; a restarted controller starts over.
- **Constraints.** One of the country's channels at a configured width; on 6 GHz a preferred scanning channel; no two access points' radios on shared spectrum; within the radio's power limit. A band where the site file states a width the planner does not handle (40 MHz on 2.4 GHz, 80+80) is left as it is.
- **Score.** The airtime-fair (harmonic mean) throughput of its clients: per signal bin, the Shannon rate with a 6 dB implementation gap, capped at 1024-QAM 5/6, at the width and the SNR the clients hear, times the air other networks leave.
- **Power.** What clients hear of the access point is estimated from their signal less an assumed client power (`client_dbm`). Power is set so the weakest tenth of clients hear it at 25 dB SNR or more, and given back while even that tenth would hear it 15 dB above that, within the limit and 6 dB under it. A change under 3 dB is not proposed; a power above the limit counts as the limit (shown "clamped").
- **Measured only.** A radio moves only onto spectrum one of the site's radios measured, or off a conflict, and only for a 15 % better score. A move onto a DFS channel is marked as needing a radar check, which the next configuration push runs.
- **Groups.** Proposals that move onto spectrum another radio leaves form a group, applied whole or not at all.

### Applying a plan

`GET /api/rf/plan` shows each radio's proposal with its predicted busy time and client SNR, the site file's power as the radio takes it (`planned_power`), the assumed client power, and the plan's hash. It reads the site file from the clone, fetched at most once a minute.

An admin's `POST /api/rf/apply` (`{"plan": "<hash>", "radios": [{"key", "channel", "width", "center", "power"}, …]}`) applies exactly the confirmed proposals while they are still the plan's (409 when the plan, any proposal or the site file changed, when a group is applied in part, or when the result would put two access points on one spectrum):

1. The controller edits only the keys that state the change, keeping every other line and comment, in its own clone.
2. It commits as `wifi-controller` naming the user, and pushes with its deploy key over SSH checked against its own known_hosts, never forced, each git command bounded in time (see [u6e-git](../u6e-git/README.md)). A push turned down because the branch moved is made again on the new branch, the proposals checked again there, never rebased; at most 3 attempts.
3. Each radio applied is an event and a journal line with the commit's id, and is then moved there live.

### Keeping radios as planned

Every 30 s the controller compares each radio with where its clone of the site file plans it (the clone is fetched every 5 minutes and after each push). A radio that runs otherwise (back on its image's channel after a reboot, say) is moved there live with the agent's channel switch and power commands, asked at most once in 5 minutes, and shown "not as planned" in the plan, the events and `wifi_radio_not_as_planned_since_timestamp_seconds` until it runs so, with what its access point answered or why it was not asked.

Nothing is asked while the clone's last fetch failed or is older than 10 minutes, of an access point signed a configuration since the clone was fetched, or under a rollout. A way onto a block that needs a radar check (DFS) is only shown; the next configuration push takes the radio there. A site file that cannot be read or planned is an event.

## Presence

With `[presence]`, the listed devices' comings and goings are sent to Home Assistant as `wifi_presence` events.

| Key | Meaning |
|---|---|
| `url` | `https://host[:port]` |
| `ca` | The PEM bundle its certificate chains to (the system's unless set), read at each connection |
| `token` | The file holding its long-lived access token, read at each request |
| `leave_after_secs` | 300 unless set, 60 to 3600 |
| `devices` | At most 64, each `{ mac, name }`, the name of `a-z`, `0-9` and `_` |

- A listed device is **home** while it has an open session on any access point, and **away** once its last session has been closed for `leave_after_secs`, so a roam or a shorter gap announces nothing.
- An access point the controller cannot hear keeps its devices home until it is heard again, or for an hour.
- The state at start counts as announced, so a restart announces nothing.
- Each change is its device's one pending event (name, MAC, `home` or `not_home`, the access point, band and SSID, and when it was last seen); a newer change replaces it and one undoing it cancels it.
- Events are sent every second when due, one request at a time, over TLS 1.3, backing off from 2 s to a minute while Home Assistant fails, dropped when undelivered 5 minutes after the change, and none sent after a 401 or 403 until the token file changes.
- Once an event was dropped, each such device's state is sent again as soon as Home Assistant may be tried, so it is put right when it is back.
- Nothing else waits for it. Each event delivered or dropped is an action `presence` on its device's timeline.

Metrics: `wifi_presence_home{device}`, `wifi_presence_events_total{result}`, `wifi_presence_pending`, `wifi_presence_refused`, `wifi_presence_last_delivery_timestamp_seconds`.

## MAC authentication mapping

With `[mac_auth]`, admins can set the VLAN that RADIUS's MAC authentication puts a device in. The mapping is an OpenBao KV-v2 secret that every RADIUS server reads on its own, so neither the controller nor OpenBao is ever in the authentication path:

```json
{"vlans": {"<group>": {"id": 20, "devices": [{"mac": "aa-bb-cc-dd-ee-ff", "description": "printer"}]}}}
```

| Key | Meaning |
|---|---|
| `url` | OpenBao's `https://host[:port]` |
| `ca` | The system bundle unless set |
| `token` | The file of the token it reads and writes with, re-read at each request (the site keeps it fresh) |
| `mount`, `path` | The KV-v2 mount (`secret` unless set) and the secret's path |
| `vlans` | The VLANs an admin may choose |
| `ssids` | The SSIDs whose clients MAC authentication places |
| `entries_max` | The most entries the mapping may hold, 512 unless set |

**Reading.** Every minute, over HTTP/1.0 and TLS 1.3, an answer of at most 1 MiB within 10 s. The last mapping read is kept, and shown as old, when a read fails. `GET /api/mac-auth` and the VLANs page show it by VLAN.

**Changing** (`POST /api/clients/{mac}/vlan` with `{"vlan": n | null, "expect": n | null, "description"}`):

- `expect` is the VLAN the admin saw: a change made meanwhile by someone else is refused rather than undone.
- The mapping is read afresh, that one entry edited and everything else kept, and written with check-and-set on the version read, again after another writer came first (three writes at most). One change at a time; a write whose answer is lost is settled by reading the mapping again.
- The MAC is written as RADIUS keys it (`aa-bb-cc-dd-ee-ff`); any spelling is read. A description is at most 64 characters with no control or format character (the client's name when none is given).
- No change is made while the mapping holds anything RADIUS refuses (a MAC that is no station's or in two groups, a group with no VLAN, devices that are not a list, a VLAN not in `vlans`), which makes every RADIUS server keep its last good one; the VLANs page says what to fix in OpenBao.
- A device moved while it is on one of `ssids` is kicked once, 90 s later (by when every RADIUS server has the change), and the VLAN it comes back on within two minutes is recorded. A removed device stays on until it leaves.

Each change is an action `vlan` on the client with the admin's name. Metrics: `wifi_mac_auth_read_up`, `wifi_mac_auth_last_read_timestamp_seconds`, `wifi_mac_auth_entries`, `wifi_mac_auth_version`, `wifi_mac_auth_changes_total{result}` (`ok`, `unchanged`, `conflict`, `refused`, `failed`).

## Monitoring and metrics

`/metrics` on `listen_metrics` is rendered from the live state at each scrape, in the Prometheus text format. Series are bounded: client series exist only for associated clients, identity series only for the identities the sessions keep, and every family that counts by result, kind or answer exports all of them.

**Mutual TLS** (`[monitoring_tls]`), switched on per path:

- `/metrics` is served only to clients whose certificate chains to `ca` and names one of `metrics_clients`; plain HTTP while none is listed.
- The RADIUS log and lease readers present the certificate with `tls = true` and verify the name they dial.
- The files are read at every connection, so a renewal counts from the next connection with no restart. A missing, unreadable or mismatched file fails that connection alone, logged and counted (`wifi_monitoring_tls_failures_total{endpoint,reason}`), never served or read in plain HTTP instead.
- TLS 1.3 only, rustls on aws-lc-rs (which verifies P-521 chains), X25519MLKEM768 offered first.

Metric families by area:

| Area | Families |
|---|---|
| Access points | `wifi_ap_up`, `wifi_ap_uptime_seconds`, `wifi_ap_mem_available_bytes`, `wifi_ap_nss_load_ratio`, `wifi_temperature_celsius`, `wifi_firmware_crashes_total` |
| Agents | `wifi_agent_last_seen_timestamp_seconds`, `wifi_agent_received_bytes_total`, `wifi_agent_protocol`, `wifi_agent_compatible`, `wifi_controller_protocol`, `wifi_agent_identity_refused_total` |
| Radios | `wifi_radio_up`, `wifi_radio_channel`, `wifi_radio_width_mhz`, `wifi_radio_txpower_dbm`, `wifi_radio_noise_dbm`, `wifi_radio_{active,busy,rx,tx}_seconds_total`, `wifi_radio_not_as_planned_since_timestamp_seconds` |
| Clients | `wifi_bss_stations`, `wifi_client_signal_dbm`, `wifi_client_tx_rate_bps`, `wifi_client_{rx,tx}_bytes_total`, `wifi_client_tx_retries_total`, `wifi_client_conns`, `wifi_client_offloaded_conns`, `wifi_blocked_clients`, `wifi_actions_total` |
| Spectrum | `wifi_spectrum_scans_running`, `wifi_spectrum_frames_total` |
| Others | See each section above |

## Web UI

The UI is embedded in the binary (`ui/`, hand-written JavaScript and CSS). Its files are served under `/assets/<version>/`, the version a hash of them all, so they are cached for good and a new binary reaches every browser at once.

**Views**: devices and clients (and those blocked off every access point); a client's page (its session, largest connections, actions, how it signed in, sessions and timeline, rate limit, captures, radio measurements, VLAN, presence); the clients that failed to get on (Auth); flows; spectrum with a waterfall of the last minute; the RF plan; each access point's configuration and images with the Upgrade action and its rollout; roaming; services; traffic; the Test page; VLANs; events.

**Live updates.** The WebSocket's first message names the access points it watches (`{"subscribe":["ap1"]}` or `{"subscribe":"*"}`, with `"flows":true` for their flows), within 10 s. It then gets their state as one JSON key frame, a JSON merge patch of what changed after each update, and their new events. It is served for at most an hour, after which the page reconnects and its user's groups are judged again. A web connection whose writes make no progress for 30 s is ended.

**Theming** (`[ui]`):

- `brand`: the name shown before "Wi-Fi" in the header and the tab's title (1 to 64 characters).
- `theme`: a directory served at `/theme/` (plain names only; `.css`, `.woff2`, `.woff`, `.svg`, `.png`, `.webp`, `.jpg` and `.ico`; each inside the directory, read at its request and revalidated by its hash). Its `theme.css`, if present at start, loads after the built-in stylesheet and restyles the UI by overriding the custom properties on `:root`; its `url()`s resolve beside it.

Every colour, font and radius is a custom property on `:root`, with light and dark sets that follow the system's scheme and the header's theme button.

## HTTP API

All on `listen_http`, behind the sign-in proxy. POSTs marked admin need an admin request from the UI's own page.

| Method and path | Who | What |
|---|---|---|
| `GET /api/me` | any | The user and whether they are an admin |
| `GET /api/aps` | any | The access points' state |
| `GET /api/clients` | any | The clients, with identity and authentication |
| `GET /api/events` | any | Recent events |
| `GET /api/flows?ap=&client=` | any | The latest flows |
| `GET /api/flows/full?ap=` | any | Every connection an access point forwards (asked of it at most every 10 s; 429 when asked too soon, or when 32 requests wait for the answer) |
| `GET /api/clients/{mac}/history` | any | Sessions and timeline |
| `GET /api/clients/{mac}/traffic` | any (destinations: admin) | Traffic over 7 days |
| `GET /api/auth-problems` | any | Clients that failed to get on in the last day |
| `GET /api/services`, `GET /api/services/see` | any | mDNS services |
| `GET /api/roaming?client=` | any | Roaming analytics |
| `GET /api/limits` | any | How each rate limit stands |
| `GET /api/config` | any | Configurations by hash |
| `GET /api/manage`, `GET /api/rollouts` | any | Signing, kept images and rollouts |
| `GET /api/mac-auth` | any | The MAC-authentication mapping |
| `GET /api/rf/plan` | any | The RF plan |
| `POST /api/clients/{mac}/kick`, `/block`, `/unblock`, `/steer` | admin | Operator actions |
| `POST /api/clients/{mac}/limit`, `POST /api/ssids/limit` | admin | Rate limits |
| `POST /api/clients/{mac}/capture`, `POST /api/captures/{id}/stop`, `GET /api/captures/{id}/file` | admin | Captures |
| `POST /api/clients/{mac}/measure` | admin | A client's 802.11k measurement |
| `POST /api/clients/{mac}/vlan` | admin | MAC-authentication VLAN |
| `POST /api/aps/{ap}/upgrade` | admin | Image rollout |
| `POST /api/aps/{ap}/speedtest` | admin | Access point speed test |
| `POST /api/rf/apply` | admin | Apply an RF plan |
| `POST /api/speedtest`, `GET /api/speedtest`, `…/{id}/down`, `…/{id}/up`, `…/{id}/done` | any | A viewer's own speed test |
| `GET /ws` | any (scans: admin) | The live WebSocket |
| `GET /metrics` | (metrics listener) | Prometheus |

## The replay example

```sh
cargo run -p u6e-controller --example replay [-- [<web address>] [--viewer] [--ha-down] [--bao-down] [--mapping-refused] [--brand=<name>] [--theme=<directory>]]
```

A controller fed by two simulated access points (`ap1`, `ap2`) that dial it over the real link with the tests' throwaway keys, for working on the UI without hardware. The web address defaults to `127.0.0.1:8080`.

- Its clients join and leave, roam between access points and bands, sign in as their network has it (EAP-TLS or PEAP, MAC authentication, SAE), sometimes fail (rejected, timed out, a wrong passphrase, unknown to RADIUS), and obey the actions.
- `ap1` reboots early in each cycle; its clients move to `ap2` and come back by fast transition, except three speakers that stay sticky until asked back.
- It serves its own Loki with a week of RADIUS log, its own node exporter with leases, its own site repository for the planner, signing key and kept images, its own Home Assistant and its own OpenBao.
- Radios scan on request (Wi-Fi bursts, a narrowband sender, a microwave oven), clients answer radio measurements as a laptop does (the thermostat advertises none), guards report violations and drop them on the VLAN they enforce on, a HomePod pair's mDNS and sleep proxy show, and speed tests run paced to a gigabit access point.
- Its files are in `u6e-replay` in the temporary directory, one replay at a time: the policy, the history and the traffic are kept for the next one, the rest is made afresh. `managed/sock` there is the local commands' socket.
- The web listener acts as the sign-in proxy: the user is an admin unless `--viewer`, and requests come from the simulated laptop's address unless they name one.
- `--ha-down` and `--bao-down` make those services answer 503; `--mapping-refused` gives a mapping RADIUS refuses; `--brand` and `--theme` are the `[ui]` settings.

## Source layout

| Module | Role |
|---|---|
| `main.rs`, `config.rs`, `local.rs` | Process, configuration, local socket |
| `agents.rs`, `state.rs`, `view.rs`, `clean.rs` | Agent sessions, live state, the UI's JSON |
| `http.rs`, `actions.rs`, `stall.rs`, `theme.rs` | Web listener, actions, stalled connections, theming |
| `identity.rs`, `leases.rs`, `names.rs`, `oui.rs`, `build.rs` | Client naming |
| `sessions.rs`, `timeline.rs`, `radius.rs` | History and RADIUS verdicts |
| `policy.rs`, `store.rs` | Persistent decisions and crash-safe files |
| `limits.rs`, `captures.rs`, `measure.rs`, `spectrum.rs`, `speedtest/` | Limits, captures, radio measurements, scans, speed tests |
| `services.rs`, `sleep_proxy.rs`, `traffic.rs`, `roaming.rs`, `experience.rs` | Insight |
| `configs.rs`, `script.rs`, `images.rs`, `rollout.rs`, `stage.rs` | Live configurations and rollouts |
| `rf/` | The RF planner |
| `presence.rs`, `macauth.rs`, `fetch.rs`, `mtls.rs` | Integrations and their HTTP/TLS clients |
| `metrics.rs` | Prometheus |
| `time.rs`, `room.rs`, `secret.rs`, `frames.rs` | What the others share: Unix time, bounded maps, secrets in RAM, the local socket's frames |
| `ui/` | The embedded web UI |
| `examples/replay/` | The simulated site |
| `tests/` | Integration tests (controller, mutual TLS, RF planner) |
