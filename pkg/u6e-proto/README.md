# u6e-proto

The wire protocol shared by the access point's agent and the controller, and the local protocols between the agent and its root helpers. It also holds the small pieces they share: see [Shared modules](#shared-modules).

**Contents:** [Features](#features) · [The link](#the-link) · [Framing](#framing) · [The version frame](#the-version-frame) · [Messages](#messages) · [Delta coding](#delta-coding) · [Configurations and signatures](#configurations-and-signatures) · [Speed test streams](#speed-test-streams) · [Local sockets](#local-sockets) · [Shared modules](#shared-modules) · [Changing the protocol](#changing-the-protocol)

## Features

| Feature | Adds | Default |
|---|---|---|
| (none) | Messages, framing, delta coding, MAC and hex parsing, local socket protocols | |
| `digest` | A configuration's SHA-256 and its Ed25519 signature (aws-lc-rs) | |
| `tls` | The link's TLS configuration (rustls), and `digest` | yes |
| `testing` | What the crates' tests share: a scratch directory, and a network namespace of the test's own | only as a dev-dependency |

## The link

TLS 1.3, configured by `tls`:

- **One key exchange**: the hybrid post-quantum X25519MLKEM768.
- **Raw public keys** (RFC 7250): each end authenticates the other by an Ed25519 public key it already knows. There are no certificates, no CA and no clock to be wrong about; trust is the pinned key and nothing else.
- **No session resumption**: a resumed session would skip the client-key check, so a key removed from the controller's list could still get in. No session is offered or kept, and no tickets are sent.
- Keys are loaded from the PKCS#8 PEM that `openssl genpkey -algorithm ed25519` writes.

## Framing

Every message is a frame: a `u32` little-endian length, then the [postcard](https://docs.rs/postcard) encoding of one message, at most 1 MiB. A frame read is wiped once decoded, and a frame that holds secrets (a Wi-Fi configuration) can be written the same way.

## The version frame

postcard does not describe what it encodes, so a message of one layout read as another would fail, or decode as something else. Each end therefore sends a version frame first: the four bytes `u6ep` and the protocol number as a `u16`, little-endian, in the usual framing. The version frame itself is frozen and never changes with the protocol.

Each end reads the other's before it decodes a message, and only two ends of the same protocol go on. Any first frame not of this form counts as protocol 0.

The current protocol is **13** (`PROTOCOL` in `src/version.rs`).

## Messages

**Agent to controller** (`AgentMsg`):

| Message | Content |
|---|---|
| `Hello` | Who the agent is: its host name, its image's identity and build time |
| `Key`, `Delta` | A full snapshot, or the changes since the previous one |
| `Event` | Associations, departures, EAP steps, passphrase mismatches, radios up and down, firmware crashes, guard violations, BSS transition queries and responses, a client's 802.11k measurement report (`Measured`) |
| `Flows` | Per-client connection summaries |
| `Result` | A command's outcome |
| `Pong` | The answer to a ping |
| `Spectrum`, `SpectrumState` | Scan frames and a scan's state |
| `ConfigApplied` | How each radio took a configuration |
| `Bindings`, `GuardDrops`, `Services` | The client guards' bindings, drop counts and mDNS table |
| `Limits` | Each rate limit's state and bytes |
| `Capture`, `CaptureChunk` | A capture's state and its pcapng chunks |
| `SpeedTestOpen`, `SpeedTestReport` | A speed test's own connection |

**Controller to agent** (`CtlMsg`):

| Message | Content |
|---|---|
| `SetTick`, `FlowCadence` | How often to send snapshots and flows |
| `WantKey`, `WantFlows`, `Ping` | Ask for a key frame, the flows (or the full table), a pong |
| `Command` | `Kick`, `Block`, `Unblock`, `Steer`, `SyncBlocks`, `ChannelSwitch`, `TxPower`, `SyncLimits`, `SpeedTest`, `Measure` (an 802.11k beacon report, passive, active or table, or a link measurement, of one client) |
| `SpectrumStart`, `SpectrumStop` | A radio's scan |
| `ApplyConfig` | A signed Wi-Fi configuration |
| `Guards`, `SeedBindings` | The client guards' mode, and the leases they are seeded with |
| `CaptureStart`, `CaptureStop`, `CaptureAck` | A capture, and the acknowledgement of each chunk |

Bounds the messages carry:

| Bound | Value |
|---|---|
| Stations in a snapshot | 1024 |
| EAP identity | 253 bytes |
| Rate limits | 64 per client set, 16 SSIDs, 64 to 2 000 000 kbit/s |
| SSID | 32 bytes |
| Capture | At most 600 s, 1 to 50 MB, snaplen at least 64, chunks of at most 80 KiB |
| Beacon report | At most 64 BSSs (`HEARD_MAX`), the rest counted |
| mDNS | 96 devices, 256 offers, 256 queries, 16 names per list, 16 addresses per device |

Text a person reads (a client's identity, an SSID, a guard's detail) is cleaned of control characters and Unicode format characters (bidirectional overrides, zero-width characters, the byte order mark, tag characters), so no string can reorder or hide what is shown around it.

## Delta coding

A snapshot is sent as a delta against the previous one where possible: only the fields that changed since the previous tick, as zigzag-varint differences under a change mask. This keeps a 2 s snapshot of 20 clients near 400 bytes.

A delta addresses stations by their index in the base, so both ends must hold the same list in the same order. `diff` declines and `apply` refuses anything that is not valid, so a broken snapshot costs a key frame instead of misattributed counters. Stations' authentications and capabilities travel whole, only when new or changed.

## Configurations and signatures

With `digest`, a Wi-Fi configuration is known by its SHA-256, and the controller signs it with its configuration key (not its link key). The signed bytes cover the protocol, the access point's name, the sequence number, the end of its validity and the hash.

- **Sequence number**: the signing time in milliseconds. An access point takes one past both the last it applied and its image's build time (`replayed`).
- **Validity**: ten minutes from signing (`VALIDITY_MS`), by a synchronized clock (`expired`).

## Speed test streams

A speed test runs on a connection of its own, which the agent opens to the controller's agent listener. After the version frames and the agent's `SpeedTestOpen`, the controller sends the download, then the agent the upload, then the agent its `SpeedTestReport`.

A chunk is its length (`u32` little-endian) and that many filler bytes, at most 64 KiB; an empty chunk ends its direction. Each direction is timed by its receiver, and held to 10 s and 2 GiB whatever is asked. One parser (`Chunks`) reads them at both ends.

## Local sockets

The agent talks to its root helpers over sockets only its group may open. Both ends ship in one image, so these are not part of `PROTOCOL`:

| Module | Helper | Shape |
|---|---|---|
| `guard` | [u6e-guard](../u6e-guard/README.md) | One request per connection, answered once |
| `shaper` | [u6e-shaper](../u6e-shaper/README.md) | One request per connection; a sync that built the uplink's tree waits for `Confirm` (within 20 s) on the same connection |
| `capture` | [u6e-capture](../u6e-capture/README.md) | One `CaptureRequest`, then state and chunk frames; a half close stops the capture, closing ends it |

The spectrum helper speaks a line-based request and answers with `AgentMsg` frames; see [u6e-spectral](../u6e-spectral/README.md).

## Shared modules

| Module | What it holds |
|---|---|
| `channel` | The 20 MHz channels of the three bands, their frequencies, and the 40, 80 and 160 MHz blocks they make |
| `local` | The agent's connection to a helper and its request there, every wait bounded, the socket or connection systemd passes a helper, the agent's group and the check that a peer is in it, the signals that end a process gracefully, the wait on descriptors, the CPU time used |
| `log` | The log lines of a failure that goes on: one, and another only when it changes or comes back |
| `bpf` | The classic BPF opcodes the helpers use, an assembler that resolves labels into forward jumps, and an interpreter of that subset for their tests |
| `packet` | The packet socket the helpers read frames from, with what the kernel says of each beside its bytes and the count of those lost for want of room, and the EtherTypes and IP protocols their programs name |
| `ecm` | How the helpers decelerate a client's or an interface's connections, and the marks that keep one off the NSS (`0x75360000`) or have the NSS rewrite its DSCP (`0x75370000`) |
| `netdev` | The access point's own interfaces, and their names as the helpers accept them: a BSS (`wlan5-1`, at most eight on a radio), its per-VLAN interface (`wlan5-1.20`), a client VLAN (`vlan20`) and its bridge (`br20`). A name that passes is safe in an argument vector and an nftables ruleset as it is. |
| `cmd` | How the helpers run `tc` and `nft`, and the controller `git`: from an argument vector, never through a shell, at most 16 MiB of output, killed past its time (30 s for `tc` and `nft`) with all it started |
| `nft` | nftables as the helpers drive it: a script run by `nft -f -` as one transaction, the ingress chains of their tables |
| `file` | A file replaced whole: written beside the old one, synced, renamed over it. A lock file, held by one process at a time |
| `mac` | Strict MAC and hex parsing: exactly the digits asked for, no sign, padding or trailing text, so what parses can go into a command line |
| `text` | The cleaning of text a person reads |

## Changing the protocol

Every change to the messages' layout (a field, a variant, an order, a delta bit) bumps `PROTOCOL`. A golden test pins the wire format: an instance of every message and variant, encoded and compared with `golden/protocol-<PROTOCOL>.txt`, together with the hash of a sample configuration and the bytes the controller signs for it. Which bit of a delta stands for which field is pinned by a test of `delta` (`every_field_has_its_bit`).

- Bytes that differ while `PROTOCOL` did not change fail the test, as does a variant with no instance.
- After a change, bump `PROTOCOL` and write the new golden file:

  ```sh
  U6E_GOLDEN=write cargo test -p u6e-proto golden
  ```

  The write refuses to replace an existing protocol's golden file with other bytes.

An agent and a controller of different protocols do not talk: the controller shows a protocol mismatch, and a rollout's health gate fails at once.
