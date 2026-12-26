# u6e-capture

The access point's capture helper. It captures one client's traffic for the agent and streams it as pcapng, taking the client's flows from the NSS offload for the capture and always giving them back. The agent may neither open a packet socket nor touch the offload, so this root helper does both, and nothing else.

**Contents:** [Commands](#commands) · [How it runs](#how-it-runs) · [What a capture sees](#what-a-capture-sees) · [Taking the flows from the offload](#taking-the-flows-from-the-offload) · [Filter and output](#filter-and-output) · [Protocol](#protocol) · [Limits](#limits) · [How a capture ends](#how-a-capture-ends) · [Tests](#tests)

## Commands

```text
u6e-capture serve      # run the capture asked for on the connection systemd passes as stdin
u6e-capture restore    # the unit's last step: give the flows back unless a live capture holds them
```

## How it runs

`u6e-capture.socket` listens on `/run/u6e-capture/sock` (`root:u6e-agent`, 0660, `Accept=yes`, at most 4 connections); each connection starts one `u6e-capture@.service`. Only one capture runs at a time on the access point (a lock, `/run/u6e-capture/lock`).

| Aspect | Value |
|---|---|
| User | root, with `CAP_NET_RAW` (its packet sockets) and `CAP_NET_ADMIN` (nft, and its sockets' 2 MiB receive buffers past `net.core.rmem_max`) only |
| Writes | `/run/u6e-capture`, ECM's `/proc/sys/net/ecm/defunct_by_mac`, and `u6e-pcc`'s files (a debugfs holding those alone) |
| Network | `IPAddressDeny=any`; `AF_UNIX`, `AF_PACKET` and `AF_NETLINK` only |
| Runtime limit | 11 minutes: a capture's longest (10 minutes) and its end |
| Last step | `u6e-capture restore`, whatever ended the helper |

Every other sandbox setting is at its most restrictive. `ProcSubset=all` stays because ECM's deceleration file lives in `/proc/sys`.

## What a capture sees

The capture reads the client's frames on the Wi-Fi ports (its BSS and per-VLAN interfaces, looked at again every 2 s so a new per-VLAN interface is read within that), each frame once: as it comes in from the client, or as it goes out to it. A frame between two clients of the access point is kept on whichever side the client is.

A per-VLAN interface is an 802.1Q interface over its BSS's, so its frames pass both. They are kept on the per-VLAN one alone, untagged; the BSS's own are those of a client with no VLAN interface, and those of a new per-VLAN interface until it is read. The kernel's filter tells them apart as they pass, because a frame sent loses its tag below the BSS's interface in the very buffer the capture reads later: a BSS's copy of a tagged frame can be damaged. The per-VLAN interface's copy cannot, since the kernel puts the tag in a buffer of its own.

Traffic between two clients of one BSS never reaches the host (the radio and the NSS forward it), so no capture holds it. The radios capture nothing on the air: there is no monitor interface, because one cuts an associated client's traffic while it exists.

## Taking the flows from the offload

Most of a client's traffic is forwarded by the NSS and never reaches the host. The capture takes the client's flows, and no other client's, in one of two ways:

| Image | How |
|---|---|
| With `U6E_PCC=1` (`u6e-pcc` loaded and `mirror.0` there; it is up only while a client is mirrored) | The client's TCP and UDP connections are accelerated again with an NSS mirror rule: they stay offloaded and the NSS copies each packet, cut at the snaplen, to `mirror.0`, where the capture reads it. |
| Otherwise | An nftables `netdev` table, `u6e-capture`, marks the client's frames both ways with `0x75360000`, which ECM keeps off the NSS (our ECM patch `904`), and the client's connections are decelerated. |

**Always given back.** Before it changes anything, the capture writes what it is about to change to `/run/u6e-capture/restore`. A restore puts those back in order, and removes the file only once all of them are. Whatever ends the helper, its unit's last step restores; the next capture restores a file left behind before it takes anything; the capture's own deadline ends it; and the unit's runtime limit backs that up. A restore changes only what a capture changed. The agent reports an offload held back, and the controller shows it.

The packet sockets are opened with their programs before the flows are taken, so nothing in between is missed.

## Filter and output

**Filter.** A closed structure: every field set must match.

| Field | Matches |
|---|---|
| `proto` | `tcp`, `udp`, `icmp` (ICMP and ICMPv6) or `arp` |
| `port` | Either end's TCP or UDP port; a fragment past the first has none |
| `host` | Either end's address; with ARP, the sender's or the target's protocol address |

The filter is compiled into classic BPF programs, so the kernel keeps only what passes, cut at the snaplen, and copies nothing else to the helper. IPv6 is read at its fixed header: a packet behind extension headers has no protocol or port the filter can see. On the mirror interface every copy is the client's; it is a frame when the client's address is where a frame has its addresses, else an IP packet.

**Output.** pcapng: a section header saying where it was taken, an interface description per interface and link type as first seen (nanosecond timestamps), and an enhanced packet block per packet with its direction. Every block is written whole, so the file can be cut into chunks anywhere between blocks.

## Protocol

The agent sends one `CaptureRequest` frame on the connection and reads back `Capture` state frames and `CaptureChunk` frames, which it forwards to the controller (`u6e_proto::capture`; see [u6e-proto](../u6e-proto/README.md)). Only a member of the agent's group is served.

- Chunks of about 64 KiB (at most 80 KiB) go out at least every second.
- At most two of the largest chunks' bytes wait in the helper; packets past them are dropped and counted rather than held. The agent reads them only as the controller acknowledges them.
- Shutting the agent's writing side down stops the capture, and its last chunks and state still come. Closing the connection ends it at once.

## Limits

| Bound | Value |
|---|---|
| Duration | At most 600 s |
| Size | 1 MB to 50 MB of pcapng (no block written past it) |
| Snaplen | 64 to 65535 bytes |
| Captures at once | One per access point |
| Waiting for the agent | Two of the largest chunks (160 KiB) |
| Socket receive buffer | 2 MiB |

## How a capture ends

A capture ends at its deadline, at its size limit, when the agent shuts its side down, when the agent goes, or on a signal. The flows are given back first, then the rest is sent. One thread, one `poll`.

## Tests

`cargo test -p u6e-capture` runs the filter programs (through the BPF interpreter in `u6e-proto`), the pcapng writer and the offload's restore logic offline.

The `live` tests run a capture against a real kernel and nftables in a network namespace of the test's own, with veth pairs for a BSS port and a per-VLAN port. They check that the client's frames are captured once each (also with 802.1Q interfaces over a BSS's, one of them made during the capture) and another client's not, that only the client's are marked, and that the flows are given back however the capture ends. They need `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, `ip` and `nft`; without them they say so and pass.

`test/helper-units.sh` checks the unit's sandbox on a real systemd; see [Testing](../../docs/testing.md).
