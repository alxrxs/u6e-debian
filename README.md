# Debian on the Ubiquiti UniFi U6 Enterprise

u6e-debian turns a UniFi U6 Enterprise access point into a small Debian 13 (trixie) computer running Linux 7.2.8, with all three radios working as a full Wi-Fi 6/6E access point and packet forwarding offloaded to Qualcomm's network processor.

Debian runs entirely from RAM and is started next to the untouched stock firmware, so the stock system is always one reboot away. The only thing ever written to the SPI flash (the small chip that holds the boot loader) is the boot loader's settings, which carry the command that starts Debian.

The repository also contains a resident agent for the access point and an optional Wi-Fi controller, both written in Rust.

## The hardware and how it fits together

| Part | What it is |
|---|---|
| SoC | Qualcomm IPQ5018: two ARM cores and the internal 2.4 GHz radio |
| Radios | Two Qualcomm QCN9074, one for 5 GHz and one for 6 GHz |
| Network | One 2.5 GbE port, the uplink (`lan`) |
| NSS | Qualcomm's Network Subsystem: a separate network processor inside the SoC that forwards packets, including Wi-Fi traffic, without the CPU |

```mermaid
flowchart LR
  subgraph AP["Access point: Debian in RAM"]
    radios["Three radios<br/>ath11k + NSS Wi-Fi offload"]
    hostapd["hostapd<br/>(SSIDs, keys, roaming)"]
    nss["NSS core<br/>forwarding, ECM"]
    bridges["One bridge per client VLAN"]
    agent["u6e-agent and its helpers"]
    radios --- nss --- bridges
    hostapd --- radios
    agent --- hostapd
  end
  bridges --- uplink["Uplink: management VLAN<br/>and client VLANs"]
  hostapd -->|"RadSec"| radius["RADIUS server"]
  AP -->|"syslog"| syslog["Syslog collector"]
  agent -->|"post-quantum TLS, pinned keys"| controller["u6e-controller (optional)"]
```

Each access point is self-contained: Wi-Fi starts on every boot with nothing else needed, and the optional controller adds monitoring and management on top.

## Highlights

- **Wi-Fi 6 and 6E on all three radios**, with beamforming, target wake time and spatial reuse.
- **Three kinds of SSID**: WPA3-Personal, WPA3-Enterprise checked by RADIUS over TLS, and WPA2-Personal with MAC authentication for old devices.
- **Per-client VLANs kept apart inside the hardware offload**, with a group key per VLAN.
- **Roaming help**: 802.11r fast transition, 802.11k neighbor reports across access points, 802.11v transition management.
- **Client assistance**: Optimized Connectivity (OCE), Agile Multiband (MBO), Wi-Fi QoS Management and beacon protection.
- **6 GHz discovery**: announcements on the 2.4 and 5 GHz beacons and FILS Discovery frames, with optional Multiple BSSID.
- **Hardware forwarding**: packet forwarding, Wi-Fi offload and encryption run on the NSS processor.
- **Client guards**: ARP inspection, a rogue-DHCP guard, an RA guard, an IP source guard and a ban on VLAN-tagged frames.
- **Rate limits** per client and per SSID, enforced by the NSS shaper rather than the CPU (currently every limit is refused: see [the known issue](pkg/u6e-shaper/README.md#known-issue)).
- **Client captures and spectrum scans** on demand, from the controller.
- **Self-healing**: a hardware watchdog, firmware crash dumps kept across reboots and an automatic fallback to stock when the network is lost.
- **Optional controller**: live state, client sessions and timelines, roaming analytics, an RF planner, signed live configuration changes and health-gated image rollouts.

## 802.11 standards

These are the 802.11 amendments and Wi-Fi Alliance programs the access points use, what each gives clients, and how it is confirmed on this hardware. Several are implemented or completed here, in [our hostapd patches](docs/components/hostapd.md) or our ath11k patches (`backports/patches`), because stock hostapd or the driver lacked them for an access point.

**Status key:** *on air*: seen working on the current image, in captures or with a test client; *measured*: timed or counted on the access points; *hwsim*: the patch also carries hostapd hwsim tests; *advertised*: offered to clients, but the test client cannot use it, so it is unverified here.

**Security**

| Standard | What it gives clients | How it is done here | Status |
|---|---|---|---|
| WPA3-Personal: SAE with hash-to-element, SAE-EXT-KEY (AKMs 24/25), groups 19–21, GCMP-256 | Password logins that resist offline guessing, with 256-bit ciphers for clients that support them | hostapd, on every band; clients without GCMP-256 keep SAE with CCMP | On air: SAE-EXT-KEY with GCMP-256 and groups 19, 20 and 21; plain SAE with CCMP |
| WPA3-Enterprise: 802.1X with the SHA-256 AKM, RADIUS over TLS (RFC 6614) | Per-user logins checked by your RADIUS server over an encrypted link | hostapd's own RadSec client; our `radius-tls-stream-framing` and `openssl-keep-pending-tls-data` keep several RADIUS messages in flight correct | On air with real clients |
| Protected management frames (802.11w), operating channel validation, SSID protection (802.11-2024) | Forged disconnects, channel-switch tricks and SSID downgrades are rejected | Required on WPA3 SSIDs; our `sa-query-replace-assoc` ends a stale association cleanly when a client returns | On air |
| Enhanced Open (OWE, RFC 8110), with transition mode; an option, off by default | Encryption on a network without a password; in transition mode, clients without OWE use an open network beside it | `owe` SSIDs: groups 19–21, protected management frames required, each client in the SSID's VLAN (our `default-vlanid`); option `transition` adds a visible open BSS beside a hidden OWE one on 2.4 and 5 GHz | On air: an OWE client joins the hidden BSS through the open one's transition element and gets a lease in its VLAN, tagged. An open-BSS client also gets a lease in its VLAN: the driver authorizes an open station in the NSS when it is authorized (`backports/patches/0201`) |
| SAE-PK (WPA3); an option, off by default | Clients check the network's own key, so someone who knows the password still cannot impersonate the network | Option `sae-pk` on `sae` SSIDs: the AP holds the key whose fingerprint the password carries (made with `sae_pk_gen`), and tells clients to require SAE-PK for the SSID | On air: a client with SAE-PK verifies the key and joins in its VLAN; one facing the wrong key refuses it (fingerprint mismatch) |
| Beacon protection (BIGTK) | Clients can reject forged beacons | Our ath11k patches 0180, 0190 and 0191: the radio firmware signs beacons with the current BIGTK | On air on 5 and 6 GHz: every captured beacon's signature verifies against the client's key; not offered on 2.4 GHz, whose firmware's signatures do not verify |
| In-place pairwise rekey (PTK0 replacement); no Extended Key ID | A client keeps its connection and its traffic when its pairwise key is renewed, by an EAP reauthentication or at its own request | Our ath11k patch 0202: the new key is installed over the old one, which the radio switches to without a gap, and the downlink block-ack agreements the rekey ends are restarted; hostapd rekeys in place on every band (`wpa_deny_ptk0_rekey=1`) and `ent` SSIDs reauthenticate hourly. On 2.4 GHz our patch 0203 sends the rekey's first message without the Secure bit, which the radio's firmware otherwise drops. Extended Key ID is not offered: the firmware holds one pairwise key per client and sends with the last one installed | Measured on 5 GHz: rekeys asked for by the client, by the access point and by EAP reauthentication over RADIUS, none ending in a disconnection; per rekey 0 to 1 pings lost at 50 ms intervals on an idle link; during a 130 to 200 Mbit/s download 1 to 11 (median 3, where the download alone loses 1 to 6 in any 2 s) and the rekey's second at a median 0.59 of the rate, because the client ends its downlink block-ack agreements at its rekey and the restart sets them up again 0.08 to 0.6 s later. Twice in 28 rekeys the download then stayed slower (55 to 176 Mbit/s against about 190) until the next rekey, for a reason not found. Measured on 2.4 GHz: 6 rekeys asked for by the client and 2 by the access point, none ending in a disconnection, 0 to 8 of the 100 pings at 50 ms intervals around each lost |

**Roaming and network selection**

| Standard | What it gives clients | How it is done here | Status |
|---|---|---|---|
| Fast BSS transition (802.11r), over the air | Roaming without a full new login | FT-SAE and FT-EAP; keys pulled between access points over the SSID's VLAN bridge (our `ft-iface`); our `ft-pmksa-xxkey` and `mbssid-nontx-mde` | Measured: 180–250 ms per roam between access points, 140–260 ms between radios of one |
| Radio resource management (802.11k): neighbor reports, link measurement, beacon reports | Clients learn the other access points and can measure their link; operators can ask a client what it hears and how it hears its access point | `u6e-agent` exchanges neighbor lists between access points; our `nr-mobility-domain`, `nr-ftm-responder` (every entry marks its access point an FTM responder) and `rrm-link-measurement-responder`; `u6e-agent` and `u6e-controller` ask a client for a beacon report (passive, active or its table, every channel of the three bands) or a link measurement and show its answer | On air: link measurement answered both ways in under 10 ms; the FTM bit in the candidate lists clients receive; AP-requested beacon reports (all three modes, the last report marked) and link measurements answered by a real client and shown in the controller's live view, end to end through the agent |
| Hotspot 2.0 (Wi-Fi Passpoint); an option, off by default | Devices with a Passpoint credential recognise the network and join it on their own, checked by your RADIUS server | Option `hs20` on `ent` SSIDs: the HS 2.0 indication and the ANQP domain list, NAI realms with their EAP methods, roaming consortium OIs, venue and operator name of `WIFI_HS20_*` | On air: the ANQP answers as configured; a client with a Passpoint credential selects the network as its home network and joins it over the site's RADIUS (PEAP) in its VLAN |
| Wireless network management (802.11v): BSS transition | The network can suggest a better access point | hostapd; our `btm-query-candidates` answers a client's query with a candidate list | On air: a query gets a candidate list in under 7 ms |
| Interworking (802.11u): ANQP, QoS map | Clients query network details before joining, and mark their traffic as the network does (RFC 8325) | Our `anqp-neighbor-report` adds the Neighbor Report ANQP-element | On air: the neighbor reports and the QoS map reach the client |
| Agile Multiband (MBO) | Band and access point steering hints | hostapd; our `mbo-cell-pref-optional` sends the cellular preference only to cellular clients | On air |
| Optimized Connectivity (OCE) | Faster, more reliable connections: broadcast probe responses, RSSI-based rejection, transmit power and IP subnet hints | Our `oce-ap-probe-handling`, `oce-tx-power-ip-subnet`, `oce-colocated-rnr-ap-channel-report`, `oce-rssi-reject-single-ie`; OFDM-only beacons on WPA3 2.4 GHz SSIDs | On air: capability, transmit power and IP subnet attributes, OFDM-only beacons; RSSI rejection and broadcast probe responses untested |

**Speed, QoS and efficiency**

| Standard | What it gives clients | How it is done here | Status |
|---|---|---|---|
| 802.11ax (Wi-Fi 6/6E): MU-MIMO, BSS color, OBSS-PD spatial reuse, TWT responder | Higher throughput in busy air, longer battery life | hostapd and ath11k; 802.11n/ac capabilities listed per radio so older clients use LDPC, STBC and beamforming | On air: HE, BSS color and the spatial reuse parameters; TWT advertised (the test client cannot request it) |
| WMM (802.11e) with U-APSD and admission control | Priority queues and power save | Our `wmm-downlink-medium-time` admits downlink traffic streams with a medium time of zero, as the spec requires | Unused: admission control is off on every access category, so clients never ask; the radio firmware drops a traffic stream request (a WMM Action frame) before it reaches the host, on both radio chips, so none is answered |
| Wi-Fi QoS Management: DSCP policy | The network tells clients how to mark their traffic | Our `dscp-policy-fixes`; our ath11k patch 0187 maps DSCP to the radio's queues for offloaded frames as cfg80211 does, and 0207 programs only the 32 tables the 2.4 GHz radio holds, so the rest no longer overwrite the one it uses | On air: a policy reaches a client that supports it; few clients do. The 2.4 and 5 GHz radios send offloaded DSCP 0, CS1, CS2, CS3, CS4, CS5, EF, CS6 and CS7 at TID 0, 1, 0, 4, 4, 5, 6, 7 and 7, as 0187 maps them |
| Wi-Fi QoS Management: MSCS and SCS | A client asks for the priority of its downlink streams: mirrored from its uplink (MSCS) or set for the streams it names (SCS) | Our `mscs-scs` answers the requests in hostapd; [u6e-qos](pkg/u6e-qos/README.md) rewrites the matching downlink frames' DSCP to the one the radio maps to the priority asked for, and our ECM patch 905 has the NSS rewrite the rest of each connection alike, so offloaded frames carry it too; offered on every band | On air with a test client: on 2.4, 5 and 6 GHz MSCS sent its downlink streams of uplink UP 5 and 6 at TID 5 and 6; on 2.4 and 5 GHz a UP outside the bitmap stayed at TID 0 and SCS sent a named 5-tuple at TID 6, each stream offloaded after a few slow-path packets; on 5 GHz the UP limit was honoured, a Change answered with success and an Add during a session with REQUEST_DECLINED. On 5 GHz, as the client timed it: an Add answered with success in 60 to 69 ms and a Remove with TCLAS_PROCESSING_TERMINATED in 55 to 88 ms; with u6e-qos stopped, a request declined (status 37) in 0.56 to 0.80 s and what u6e-qos applied late withdrawn once it ran again; a client that left had its classification removed |
| BSS Load and Estimated Service Parameters | Clients estimate load and throughput when choosing an access point | Our `esp-element` (the element is new in hostapd), `esp-probe-resp-only` and `bss-load-unchanged`; the ESP element goes in probe responses only, because the radio firmware rewrites it in every beacon with values of its own, no available airtime among them | On air: BSS Load in beacons and probe responses, ESP in probe responses |
| Airtime fairness (not a standard) | No slow client takes the airtime of the others | Our ath11k patch 0183: the radio firmware schedules airtime per station | Measured: a fair share costs no throughput |

**6 GHz, regulatory and location**

| Standard | What it gives clients | How it is done here | Status |
|---|---|---|---|
| Reduced Neighbor Report (802.11ax) | Clients find the 6 GHz networks from the 2.4 and 5 GHz beacons, without scanning 6 GHz | hostapd; our `rnr-6ghz-psd` and `rnr-member-colocated-6ghz-ess` fill the fields that let clients skip 6 GHz scans | On air |
| FILS Discovery (802.11ai) | Faster 6 GHz scans | Every 20 ms on 6 GHz; our `fils-req-params-length` accepts short FILS Request Parameters, and our `fils-discovery-mbssid-present` marks a Multiple BSSID set in the frame's capabilities | On air: one frame every 20 ms, marked with Multiple BSSID where enabled |
| 6 GHz transmit power (Transmit Power Envelope, low-power indoor) | Correct power limits under 6 GHz rules | Our ath11k patches 0186 and 0188 send the per-20 MHz limits for an access point | On air |
| Multiple BSSID (optional) | All 6 GHz SSIDs in one beacon | hostapd with `WIFI_6_MBSSID`; our `mbssid-aid-pool` and `mbssid-nontx-mde` | On air where enabled |
| 802.11d and 802.11h | The country on every band, and a power constraint on 5 and 6 GHz | hostapd | On air |
| Fine timing measurement (802.11mc) responder | Time-of-flight ranging for indoor location | All three radios offer it | Advertised (the test client's driver has no ranging support) |
| Time Advertisement (802.11v) | Clients can tell the UTC time from the timestamp of any frame of the network, with its error, before they join | Every 5 and 6 GHz BSS (`time_advertisement=2`) once the site's time zone is set (`WIFI_TIME_ZONE`), which has to be advertised with it; not on 2.4 GHz, whose radio firmware cannot report a TSF. Our ath11k patch 0206 reads a BSS's TSF from the radio firmware, our patches 0204 and 0205 hand it to user space with the time it was read, and our `nl80211-get-tsf` and `time-adv-tsf` build the element from it and the clock chronyd keeps, whose maximum error includes the NTP server's root distance | On air on 5 and 6 GHz: in every BSS's beacons (a Multiple BSSID set's through its transmitted BSS), the Time Value plus the beacon's timestamp gives the UTC time within 4.7 ms of an NTP-synchronized capture (1212 beacons of four BSSs), inside the advertised error (50 ms, the kernel's maximum error 28 to 42 ms); after a radio's disable and enable its BSSs' Time Update Counter is one higher; probe responses untested |

The full list of our hostapd patches is in [hostapd](docs/components/hostapd.md), and the feature settings are explained in [Wi-Fi](docs/wifi.md).

## Quick start

You need a Linux build machine, a private repository with the proprietary firmware files, and SSH access to the stock firmware of each access point. [Getting started](docs/getting-started.md) lists everything.

```sh
cp site.conf.example site.conf    # then edit it
sudo ./deploy.sh                  # build everything and boot every access point in U6E_APS
sudo ./deploy.sh ap1 ap2          # or only the named ones
sudo BOOT=0 ./deploy.sh           # build everything, each image included, but boot nothing yet
sudo FORCE=1 ./deploy.sh ap1      # boot ap1 again even though it already runs the current build
```

`deploy.sh` rebuilds only what changed since its last run and leaves an access point that already runs the current build alone.

## Good to know

- **One-shot boots by default.** Each boot into Debian is armed once by the staging tooling; the next reboot returns to stock. With `U6E_PERSIST=1` (persistent mode) the image re-arms its own boot once the management network is reachable, so reboots and power cuts come back into Debian. See [Persistent mode](docs/booting.md#persistent-mode).
- **Automatic fallback.** An image that cannot reach its gateway disarms its boot and reboots into stock rather than staying unreachable. See [Fallback to stock](docs/booting.md#fallback-to-stock).
- **Experimental options.** `NSS_SHAPERS`, `U6E_PCC` and `ATH11K_ATF` change what an image does and are off unless set. See [Experimental settings](docs/configuration.md#experimental-settings).
- **The proprietary files are not here.** Wi-Fi and Bluetooth firmware and board data come from a separate private repository named by `BLOBS`. See [The proprietary files](docs/getting-started.md#the-proprietary-files-blobs).

## Documentation

**Guides**

| Page | What it covers |
|---|---|
| [Getting started](docs/getting-started.md) | Build-host requirements, the pinned toolchain, the proprietary files, the first deploy and what `deploy.sh` does |
| [Configuration](docs/configuration.md) | Every `site.conf` setting, grouped by purpose |
| [Booting](docs/booting.md) | The boot chain, staging, host keys, persistent mode, fallback and recovery |
| [Wi-Fi](docs/wifi.md) | SSID kinds, RADIUS, roaming, 6 GHz, multicast, radio naming, thermal limits, calibration, LED and Bluetooth |
| [VLANs and the NSS offload](docs/vlans-and-offload.md) | How per-client VLANs stay separate when the hardware forwards the traffic |
| [Operations](docs/operations.md) | Logs, telemetry, the watchdog, crash dumps, image retention and live configuration changes |
| [The controller](docs/controller.md) | What the controller does, how to set it up and how it talks to the access points |
| [Development](docs/development.md) | Source trees and patch series, the cargo workspace, build steps and conventions |
| [Testing](docs/testing.md) | The on-air test tools and the offline tests |

**Component reference**

| Component | What it is |
|---|---|
| [u6e-agent](pkg/u6e-agent/README.md) | The access point's resident agent and its configuration helper |
| [u6e-controller](pkg/u6e-controller/README.md) | The Wi-Fi controller: settings, APIs, limits and behaviour |
| [u6e-proto](pkg/u6e-proto/README.md) | The wire protocol between agent and controller, and the helpers' local sockets |
| [u6e-guard](pkg/u6e-guard/README.md) | The client guards and the mDNS table |
| [u6e-shaper](pkg/u6e-shaper/README.md) | The rate-limit helper |
| [u6e-capture](pkg/u6e-capture/README.md) | The client capture helper |
| [u6e-qos](pkg/u6e-qos/README.md) | The Wi-Fi QoS Management helper: MSCS and SCS on the data path |
| [u6e-spectral](pkg/u6e-spectral/README.md) | The spectrum scan helper |
| [u6e-git](pkg/u6e-git/README.md) | The bounded `git` runner the controller's RF planner uses |
| [hostapd](docs/components/hostapd.md) | The hostapd package and its patches |
| [NSS drivers](docs/components/nss.md) | The NSS host drivers, ECM, the NSS firmware and `u6e-pcc` |
| [iproute2 with NSS qdiscs](docs/components/iproute2-nss.md) | `tc` with the NSS shaping options |
| [systemd-netlogd](docs/components/netlogd.md) | The log forwarder with its rotation fix |

## Repository layout

| Path | Contents |
|---|---|
| `deploy.sh` | Builds and boots everything, step by step |
| `ap-image.sh`, `prune-images.py`, `prune.sh` | The image key and choice, and image pruning |
| `trees.sh`, `export.sh`, `kernel/`, `backports/` | The kernel and wireless stack as release plus patches |
| `config-u6e.sh` | The kernel configuration |
| `nss/` | The NSS drivers, the wireless stack build, the NSS firmware download and `u6e-pcc` |
| `fw/` | Builds the radios' board data files |
| `mkrootfs.sh`, `prep-rootfs.sh`, `u6e-caldata` | The Debian root filesystem, each access point's image, and radio calibration |
| `shim/`, `boot/` | The boot shim, staging and recovery tools, the Wi-Fi configuration generator |
| `pkg/` | The Debian packages we rebuild and the Rust workspace members |
| `test/`, `docs/` | Tests and this documentation |
| `site.conf.example` | Template for your site settings |

## Licence

The scripts and the Rust code are GPL-2.0-only (see `LICENSE`). Patches keep their authors' licences. `fw/ath11k-bdencoder` is from qca-swiss-army-knife (ISC).
