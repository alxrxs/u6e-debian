# u6e-qos

The access point's Wi-Fi QoS Management helper. It applies the MSCS and SCS classification hostapd agrees with each client, so the client's matching downlink frames go out at the user priority it asked for, the ones the NSS offloads included. hostapd checks and answers the requests (`pkg/hostapd/mscs-scs.patch`); this small root helper does the part that needs nftables and ECM's deceleration, and nothing else.

**Contents:** [Commands](#commands) · [How it runs](#how-it-runs) · [How a priority reaches the air](#how-a-priority-reaches-the-air) · [The table](#the-table) · [Protocol](#protocol) · [Checks and limits](#checks-and-limits) · [Failure behaviour](#failure-behaviour)

## Commands

```text
u6e-qos serve     # answer one request on the connection systemd passes as stdin
```

## How it runs

`u6e-qos.socket` listens on `/run/u6e-qos/sock` (`root:root`, 0600, `Accept=yes`, at most 4 connections); each connection starts one `u6e-qos@.service`. hostapd names the socket in `qos_mgmt_socket` (`boot/wifi-up.sh`), and the agent's configuration check allows no other.

| Aspect | Value |
|---|---|
| Caller | root only (hostapd), checked on the connection |
| User | root, `CapabilityBoundingSet=CAP_NET_ADMIN` only |
| Writes | `/run/u6e-qos` (its lock and state), and ECM's `/proc/sys/net/ecm/defunct_by_mac` only |
| Network | `IPAddressDeny=any`; `AF_UNIX` and `AF_NETLINK` only |
| Runtime limit | 10 s; hostapd declines a request not answered within 0.8 s |

`nft` is run by argument vector, never through a shell. Every other sandbox setting is at its most restrictive; `ProcSubset=all` stays because ECM's deceleration file lives in `/proc/sys`.

## How a priority reaches the air

The radio takes an offloaded frame's TID from the DSCP it carries, through its DSCP-to-TID table (`backports/patches/0187`, RFC 8325's mapping; `0207` keeps the 2.4 GHz radio's table from being overwritten). Measured on an access point, nothing else the host can set changes it: not the QoS tag of the connection's NSS rule, not the priority of a frame the host sends, not the 802.1Q PCP. The NSS Wi-Fi vdev's HLOS TID override takes the TID from the low 3 bits of every frame's QoS tag instead; it would drop the DSCP mapping for every other frame and turn [u6e-shaper](../u6e-shaper/README.md)'s classes into TIDs, so it stays off.

So a frame gets the priority asked for by carrying the DSCP the table maps to it:

| User priority | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| DSCP | 0 (CS0) | 8 (CS1) | 17 | 18 (AF21) | 32 (CS4) | 40 (CS5) | 46 (EF) | 48 (CS6) |

No standard code point maps to user priority 2 there. All three radios use this table, so `boot/wifi-up.sh` offers MSCS and SCS on every band. The first frames of a connection take the CPU path, where the table's rules rewrite their DSCP and mark them (`0x75370000`). ECM's patch `905` then gives the connection's NSS rule each direction's DSCP as its first marked frame carried it, so the NSS rewrites every later downlink frame alike while the uplink keeps the DSCP it has. Such a connection is accelerated once both directions have been seen; one whose return direction stays silent stays on the CPU, where the rules rewrite each frame. The client receives its downlink frames with the rewritten DSCP; nothing beyond the access point does.

The QoS tag of the same NSS rule stays u6e-shaper's, so a rate-limited client's flows keep their class and their requested priority alike.

## The table

One nftables `netdev` table, `u6e-qos`, holds every client's classification. Each request replaces it whole, in one transaction, and the clients it changed are then decelerated (`defunct_by_mac`), so ECM accelerates their connections again under the new rules.

- **MSCS.** An uplink frame of the client whose UP is in its bitmap adds its stream to the set of the mirrored UP (the UP, at most the limit): the fields the TCLAS mask names, source and destination swapped. The entry lasts for the stream timeout from the last such frame the CPU saw. A downlink frame of a stream in a set gets that set's DSCP. The uplink UP is read where the frame enters, on the BSS's netdev, from the PCP of the 802.1Q tag the NSS fills in with the received frame's UP.
- **SCS.** A downlink frame matching a classifier gets its UP's DSCP. The uplink frames of the same stream are marked too, so the connection opts in whichever side ECM sees first. SCS comes after MSCS, so it decides for a frame both classify.

Downlink frames are read as they come in from the uplink, on the VLAN's netdev (`vlan<id>`): traffic between two clients of the access point is not classified. The chains run before [u6e-capture](../u6e-capture/README.md)'s, whose mark keeps a captured client's flows on the CPU, where these rules still rewrite each frame.

## Protocol

One request line per connection, then one answer line: `ok`, or `err <why>`. hostapd makes one connection at a time, the next once the last is answered, and keeps serving its clients meanwhile.

| Request | What it does |
|---|---|
| `set <BSS> <VLAN ID> <client> mscs=<UP bitmap>/<UP limit>/<timeout ms>/<mask>` or `mscs=-`, then `scs=<SCSID>/<UP>/<mask>/<4\|6>/<source IP>/<destination IP>/<source port>/<destination port>/<DSCP>/<protocol>` for each classifier | The client's whole classification, replacing any it had |
| `del <BSS> <client>` | Removes the client's classification |
| `flush <BSS>` | Removes every client's of a BSS, which hostapd sends when the BSS starts |

Bitmaps and masks are two hex digits; the masks are of TCLAS Frame Classifier Type 4 (bit 0 version, 1 source IP, 2 destination IP, 3 source port, 4 destination port, 5 DSCP, 6 protocol). The state is the `set` lines of the clients, in `/run/u6e-qos/state`.

## Checks and limits

What hostapd sends is checked before anything runs:

- the BSS is one of the access point's own (`wlan5-2`), the client an individual address, the VLAN ID 1 to 4094;
- every number is in range, every address of the classifier's IP version, and the masks have no bit the classification cannot apply (no IPv6 flow label);
- an MSCS mask names a field besides the version, or all uplink frames would be one stream.

| Bound | Value |
|---|---|
| Request line | 4096 bytes |
| SCS classifiers per client | 32 (hostapd keeps 8 streams of up to 4) |
| Clients | 512 |
| Streams per MSCS set | 4096 |
| Concurrent connections | 4 |

## Failure behaviour

| Situation | What happens |
|---|---|
| A request fails a check, or nftables refuses the table | `err <why>`; the table and the state stay as they were, and hostapd declines the client's request |
| The helper does not answer within 0.8 s | hostapd declines the request and keeps the client's classification as it was |
| A client leaves or associates again | hostapd sends `del` |
| hostapd restarts | Each BSS it starts sends `flush` |
| The access point reboots | The table and the state are gone, as are the clients' associations |
