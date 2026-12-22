# The controller

What the optional Wi-Fi controller does, how to set it up, and how it talks to the access points. The full reference is [u6e-controller](../pkg/u6e-controller/README.md).

**Contents:** [What it does](#what-it-does) · [How it fits together](#how-it-fits-together) · [Keys](#keys) · [Setting it up](#setting-it-up) · [Who may do what](#who-may-do-what) · [Optional features](#optional-features) · [Live configuration](#live-configuration) · [Image rollouts](#image-rollouts) · [Trying it without hardware](#trying-it-without-hardware)

## What it does

`u6e-controller` is a single Rust binary. The access points' agents dial in to it; it keeps their live state in RAM, serves a web UI and Prometheus metrics, and carries out what operators ask. Every access point works the same without it.

- **Live view**: every access point's radios, networks, clients, connections and events, kept up to date over a WebSocket.
- **Client identity**: each client named from the DHCP servers' leases, reverse DNS and its MAC's vendor.
- **History**: each client's sessions and timeline, including RADIUS's verdicts read from its log.
- **Actions**: kick, block, unblock and steer a client; per-client and per-SSID rate limits; a client's packet capture; asking a client what it hears and how it hears its access point (802.11k).
- **Insight**: roaming analytics, a Wi-Fi experience score, per-client traffic, the mDNS services devices offer, and live spectrum scans.
- **Client guards**: their bindings, violations and enforcement, per VLAN.
- **Change management**: signed live Wi-Fi configuration changes, an RF planner, and health-gated image rollouts with automatic rollback.
- **Integrations**: presence events to Home Assistant and the MAC-authentication VLAN mapping RADIUS reads from OpenBao.

## How it fits together

```mermaid
sequenceDiagram
  participant A as u6e-agent (access point)
  participant C as u6e-controller
  A->>C: TLS 1.3 (X25519MLKEM768), both ends pin each other's Ed25519 key
  A->>C: version frame (protocol)
  C->>A: version frame (protocol)
  A->>C: Hello (host name, image)
  loop every tick (2 s while watched, else 15 s)
    A->>C: snapshot (key frame or delta), events
  end
  A->>C: flows (every minute, every 10 s while watched)
  C->>A: blocks, rate limits, guard mode and leases
  C->>A: commands (kick, steer, measure, channel, power, capture, scan, speed test)
  A->>C: results
  C->>A: signed Wi-Fi configuration
  A->>C: how each radio took it
```

- **The link** is TLS 1.3 with a post-quantum hybrid key exchange (X25519MLKEM768). There are no certificates: each end authenticates the other by an Ed25519 public key it already knows.
- **The protocol** is versioned: each end sends a frozen version frame first, and an agent of another protocol is turned away and shown as a protocol mismatch. See [u6e-proto](../pkg/u6e-proto/README.md).
- **The agent dials out**; the access point listens on nothing for the controller. A controller that drops each session is redialed ever more slowly, up to every 30 s.
- **State the access point keeps only in RAM** (blocks, rate limits, the guards' mode) is sent again after each session's first key frame.

## Keys

Three kinds of Ed25519 key are involved. Generate each with OpenSSL:

```sh
openssl genpkey -algorithm ed25519 -out key.pem
# its public key as 64 hex digits:
openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'
```

| Key | Private half | Public half |
|---|---|---|
| Controller link key | The controller's `key` (default `/etc/wifi-controller/key.pem`) | `CONTROLLER_KEY` in `site.conf` |
| Access point key, one per access point | `agent_key` in the access point's block of `site.conf` | `public_key` under `[aps.<name>]` in the controller's configuration |
| Configuration key | `[configs] signing_key` (default `/etc/wifi-controller/signing-key.pem`) | `CONFIG_KEY` in `site.conf` |

The configuration key must differ from the link key; the controller refuses to start otherwise. The link key is used in every handshake, while the configuration key only signs configurations, so someone who can only speak on the link cannot make an access point run a configuration of their own.

## Setting it up

1. **Build it.** It is a member of the cargo workspace, so it uses the pinned toolchain. The toolchain includes the `x86_64-unknown-linux-musl` target for a static build:

   ```sh
   cargo zigbuild --release --locked --target x86_64-unknown-linux-musl -p u6e-controller
   ```

2. **Write its configuration**, by default `/etc/wifi-controller/config.toml`. Only `public_origin` and the access points are required:

   ```toml
   public_origin = "https://wifi.example.org"   # where the UI is served

   [aps.ap1]
   public_key = "<64 lowercase hex digits>"

   [aps.ap2]
   public_key = "<64 lowercase hex digits>"
   hostname = "u6e-ap2"     # the name its agent must use, if not the table's
   address = "192.0.2.17"   # needed for rollouts
   ```

3. **Put it behind a sign-in proxy.** The web listener trusts the proxy's `X-Forwarded-Preferred-Username` and `X-Auth-Request-Groups` headers, so only the proxy may reach it, and the proxy must strip those headers from what clients send.

4. **Point the access points at it**: set `CONTROLLER`, `CONTROLLER_KEY` and each `agent_key` in `site.conf`, and deploy.

5. **Run it as its own unprivileged user.** It keeps its decisions and history under `/var/lib/wifi-controller/` (files 0600) and saves the clients' history and traffic when it receives SIGTERM.

Its listeners, by default:

| Listener | Default | Serves |
|---|---|---|
| `listen_agents` | `[::]:8443` | The access points' agents |
| `listen_http` | `[::]:8080` | The web UI, its JSON API and WebSocket, for the sign-in proxy |
| `listen_metrics` | `[::]:9810` | Prometheus `/metrics` |
| `socket` | `/run/wifi-controller/sock` | Root's local commands |

The [reference](../pkg/u6e-controller/README.md#configuration) lists every setting.

## Who may do what

- **Viewers**: anyone the sign-in proxy lets through sees the live state and history, and can speed-test their own device.
- **Admins**: members of `admin_group` (default `wifi-admins`) can act: kick, block, steer, set limits, capture, measure a client, scan, apply an RF plan, roll out an image, run an access point's speed test and edit the MAC-authentication mapping. A client's destinations, capture details and radio measurements are shown to admins only.
- **Every action** must come as JSON from the UI's own page (its `Origin` is `public_origin`), so no other site can trigger one.
- **Root on the controller's host** can use the local commands below; they reach the controller on its local socket, which serves root and the controller's own user only.

| Local command | What it does |
|---|---|
| `u6e-controller apply <ap> < <script>` | Signs and sends a Wi-Fi configuration; see [Live configuration](#live-configuration) |
| `u6e-controller image add <dir>` | Adds a kept image; see [Image rollouts](#image-rollouts) |
| `u6e-controller hold <ap> <reason>` | Keeps the controller off that access point for 30 minutes while something else reboots it |
| `u6e-controller release <ap>` | Ends a hold |

## Optional features

Each feature is off until its section is in the configuration.

| Section | Feature |
|---|---|
| `[leases]` | Read the DHCP servers' leases from their node exporters, to name clients and seed the client guards |
| `[radius]` | Read RADIUS's verdicts from the Loki its authentication log is shipped to |
| `[guards]` | Have the client guards enforce on chosen VLANs (needs `[leases]`) |
| `[limits]` | Site-wide per-SSID rate limits |
| `[configs]` | Sign and send live Wi-Fi configurations |
| `[rollouts]` | Keep images and roll them out |
| `[rf]` | The RF planner and keeping radios where the site file plans them |
| `[presence]` | Presence events to Home Assistant |
| `[mac_auth]` | Edit the MAC-authentication VLAN mapping in OpenBao |
| `[monitoring_tls]` | Mutual TLS for `/metrics`, the Loki reader and the lease reader |
| `[ui]` | A brand name and a theme for the web UI |

## Asking a client what it hears

A client's page has a **Radio measurement** panel for admins. It asks the client, by 802.11k, one of:

- **What it hears: active scan** or **passive scan**: the client scans every channel of the three bands (about 5 s active, 10 s passive) and reports each access point it hears, with its signal, signal-to-noise ratio, channel and SSID.
- **What it heard last**: the same from what the client already holds, at once.
- **How it hears this AP**: the signal the client receives from its access point, the power it sends with and its link margin.

The answer shows beside the request, the site's own access points named by access point and network, the strongest first. Only a client that advertises the measurement is asked; any other is refused at once. A client is asked one measurement at a time, at most every 5 s, and each access point carries at most two at once. See the [reference](../pkg/u6e-controller/README.md#radio-measurements).

## Live configuration

With `[configs]` set, and `CONFIG_KEY` in the access points' images, root on the controller's host can change an access point's Wi-Fi configuration without a reboot:

1. On the build machine, render the access point's Wi-Fi script. It holds the site's secrets, so move it with care:

   ```sh
   U6E_AP=ap1 boot/wifi-up.sh --print > ap1-wifi.sh
   ```

2. On the controller's host, as root, send it:

   ```sh
   u6e-controller apply ap1 < ap1-wifi.sh
   ```

The controller signs the radios' configuration, sends it, waits for the access point's answer (seconds, a minute or so for a Wi-Fi restart, up to 33 minutes when a restart needs a radar check and fails), and prints how each radio took it. The command exits 0 only when the access point applied exactly that configuration. [Operations](operations.md#live-wi-fi-configuration) explains how each radio takes a change.

The controller keeps the latest configuration it signed for each access point, and signs it again under a new sequence number when the access point runs another (after a reboot back onto its image's, say), when it reports its clock synchronized, and when a rollout of it ends. The UI's Config page shows each access point's installed, acknowledged, latest and last-sent configuration by hash.

## Image rollouts

With `[rollouts]` set, the controller keeps images and rolls an access point onto its newest one when an admin asks.

```mermaid
flowchart TD
  add["Root: u6e-controller image add"] --> kept["Kept image<br/>(checked against its MANIFEST)"]
  kept --> ask["Admin: Upgrade"]
  ask --> check["Check the new image and the running one"]
  check --> stage["Stage the new image over SSH"]
  stage --> gate{"Health gate<br/>within gate_secs (7 min)"}
  gate -- healthy --> done["Done"]
  gate -- "unhealthy, timed out<br/>or staging failed" --> back["Stage the previous image again"]
  back --> rolled["Rolled back<br/>(or failed if that fails too)"]
```

1. **Build** with `BOOT=0` and **add** each image as root: `u6e-controller image add images/<id>`. The image is kept only when every file matches its `MANIFEST`.
2. **An admin asks** for an access point's upgrade on the UI. One rollout runs at a time across all access points.
3. **Both images are checked** against their `MANIFEST`s, the new one and the one the access point runs (its way back), so a rollout that could not be undone never starts.
4. **The controller stages the image itself**, as its own unprivileged user, over SSH with the image's root key and the stock password, checking each host key as `boot/lib.sh` does. It does what `boot/stage.sh` does, with a fixed few commands, each bounded in time, and the whole staging within 48 minutes.
5. **The health gate** passes once a new session of the access point runs the image with every radio up, at least as many as before, and, if the site had clients, at least half as many on any access point. It fails at once if the agent speaks another protocol.
6. **On failure** (unhealthy, out of time, or a staging that failed part way), the image the access point ran before is staged again.

Each step is saved before it is taken, so a restarted controller carries on. Use `u6e-controller hold <ap> <reason>` before anything else reboots an access point; a held access point gets no rollout, configuration or radio command for 30 minutes or until `release`.

`deploy.sh` and the controller do not know about each other's stagings, so boot a site's access points through one of them only.

## Trying it without hardware

The `replay` example runs a controller fed by two simulated access points, with clients that join, roam, fail to sign in and break guard rules, a RADIUS log, DHCP leases, a Home Assistant and an OpenBao of its own:

```sh
cargo run -p u6e-controller --example replay              # UI at http://127.0.0.1:8080, as an admin
cargo run -p u6e-controller --example replay -- --viewer  # as a viewer
```

The [reference](../pkg/u6e-controller/README.md#the-replay-example) lists its options.
