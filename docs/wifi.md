# Wi-Fi

What the access point's Wi-Fi does, how each kind of network is set up, and the radio-level details.

**Contents:** [How Wi-Fi starts](#how-wi-fi-starts) · [Kinds of SSID](#kinds-of-ssid) · [RADIUS over TLS](#radius-over-tls) · [VLANs](#vlans) · [Roaming](#roaming) · [Client assistance](#client-assistance) · [6 GHz](#6-ghz) · [Multicast and broadcast](#multicast-and-broadcast) · [Radio features](#radio-features) · [Channels and power](#channels-and-power) · [Radio names](#radio-names) · [Firmware and board data](#firmware-and-board-data) · [Thermal throttling](#thermal-throttling) · [Status LED](#status-led) · [Bluetooth](#bluetooth)

## How Wi-Fi starts

Wi-Fi starts by itself on every boot, with nothing else on the network needed. `boot/wifi-up.sh` renders the site's Wi-Fi plan into a script, `/usr/local/sbin/u6e-wifi`, which `prep-rootfs.sh` builds into the image. It holds the Wi-Fi secrets, so it is root's alone.

`u6e-wifi.service` runs it in four phases:

| Phase | What happens |
|---|---|
| `prepare` | Installs the radios' configuration in `/run/u6e-wifi` (unless a live one is installed), writes hostapd's files and the RadSec certificates, moves the radios from their firmware's default (US) to the site's country, and waits for the client bridges. |
| `run` | Starts hostapd with the three radios' files, the 6 GHz one first, so the 2.4 and 5 GHz radios announce it from their first beacon. |
| `post` | Waits for the radios to be enabled, sets each radio's transmit power, and makes each SSID's BSSs list each other in their neighbor reports. |
| `stop` | Tells associated clients that their BSSs terminate imminently (an 802.11v request with BSS termination), then stops. |

The access point has no battery-backed clock, and hostapd checks the RADIUS server's certificate against the time, so Wi-Fi first waits up to 60 seconds for chronyd to synchronize the clock with NTP. An access point that cannot reach NTP still starts its Wi-Fi after that wait. hostapd is restarted 5 seconds after it exits.

## Kinds of SSID

Each SSID in `WIFI_SSIDS` has one of four kinds, and some kinds take options, each off unless the SSID names it (see [Configuration](configuration.md#the-ssid-list)).

| | `sae` | `ent` | `psk-mab` | `owe` |
|---|---|---|---|---|
| Security | WPA3-Personal | WPA3-Enterprise Only Mode | WPA2-Personal plus RADIUS MAC authentication | Enhanced Open: no password, a key of each client's own |
| Key management | SAE and SAE-EXT-KEY, with FT | 802.1X with SHA-256, with FT | WPA-PSK | OWE, groups 19, 20 and 21 |
| Ciphers | CCMP and GCMP-256 for clients; group traffic CCMP-128 | CCMP and GCMP-256; group traffic CCMP-128 | CCMP | CCMP and GCMP-256; group traffic CCMP-128 |
| Protected management frames | Required | Required | Off | Required |
| Client VLAN | The SSID's VLAN, through the password | Assigned by RADIUS; refused without one | Assigned by RADIUS; refused without one | The SSID's VLAN (`default_vlanid`) |
| Bands | 2.4, 5, 6 GHz | 2.4, 5, 6 GHz | 2.4 and 5 GHz only | 2.4, 5, 6 GHz |
| OCE, MBO, FT | Yes | Yes | No | OCE and MBO; no FT, which OWE does not have |
| Options | `sae-pk` | `hs20`, `td` | | `transition` |

**`sae`.** SAE runs with groups 19, 20 and 21 and hash-to-element only (`sae_pwe=1`), as 6 GHz admits no other method. Clients that support SAE-EXT-KEY with GCMP-256 use it; the others keep SAE. WPA3 is used on every band, because 6 GHz admits nothing else and clients only treat the 6 GHz network as the same one when 2.4 and 5 GHz offer the same security.

**`ent`.** Every client is reauthenticated over EAP an hour after its last full EAP authentication (hostapd's default period), wherever it is by then. One that is still at the access point where it authenticated gets a new pairwise key in place and stays connected. One that has roamed there by fast transition from the other access point, or whose last in-place rekey failed (HomePods send message 4 of such a rekey unencrypted, which has to be discarded), is disconnected with reason 2 and joins again with EAP. Cached keys (PMKSA, PMK-R0 and PMK-R1) expire on both access points 30 s after that hour, so a client RADIUS refuses cannot return with them, and RADIUS refusing a client removes its keys on the access point at once. hostapd asks RADIUS for a Chargeable User Identity.

**`psk-mab`.** This is for clients that can do nothing newer. RADIUS checks the client's MAC address and assigns its VLAN. Without protected management frames, it offers no Agile Multiband, Optimized Connectivity or fast transition.

**`owe`.** Enhanced Open (RFC 8110) is for networks without a password, such as a guest network: each client agrees a key of its own with the access point, so its traffic is encrypted, but nothing is authenticated. Every client lands in the SSID's VLAN through `default_vlanid` (our hostapd patch). OWE has no fast transition, so a roam is a full, password-free association.

The transition-disable indication, which makes clients stop falling back to older modes, is set on `sae`, on `ent` with `td`, and on `owe` without `transition`.

### Options

**`sae-pk` (on `sae`).** SAE-PK (WPA3): the SSID's password carries the fingerprint of a key the access point holds, and the access point proves it holds that key in every SAE exchange. Someone who knows the password cannot produce the key, so clients that support SAE-PK refuse a lookalike network. The password is made from the key by `sae_pk_gen` (see [SAE-PK keys](configuration.md#sae-pk-keys)).

The transition-disable indication carries the SAE-PK bit too, so a client that joined once requires SAE-PK for the SSID from then on. Clients without SAE-PK join with the same password as plain SAE.

**`hs20` (on `ent`).** Hotspot 2.0 (Wi-Fi Passpoint): the beacons carry the HS 2.0 indication, and the access point answers clients' ANQP queries (over the Interworking every BSS runs) with the operator's domains, NAI realms and the EAP methods each takes, roaming consortium OIs, the venue and the operator's name (`WIFI_HS20_*`). A device with a Passpoint credential for one of those realms or domains selects the network and joins it without a user choosing it; the authentication is the SSID's own 802.1X over RadSec, with the VLAN from RADIUS.

**`td` (on `ent`).** Transition disable for WPA3-Enterprise: a client that joined once remembers it and never takes the SSID with WPA2-Enterprise again, so a lookalike network cannot talk it down. The access point cannot undo it on the client, and the client then refuses any access point that still serves the SSID with WPA2-Enterprise, so it is off unless named.

**`transition` (on `owe`).** OWE transition mode, for sites with clients that lack OWE: on 2.4 and 5 GHz the SSID is a visible open BSS plus a hidden OWE BSS. Each names the other in its OWE Transition Mode element, so an OWE client that sees the open SSID joins the OWE BSS instead, and a client without OWE joins the open BSS. Both put their clients in the SSID's VLAN. 6 GHz admits no open network, so there the OWE BSS runs alone under the SSID's name. Neighbor reports pair the OWE BSSs with each other and the open ones with each other.

## RADIUS over TLS

`ent` and `psk-mab` SSIDs use RADIUS over TLS (RadSec, RFC 6614), spoken directly by hostapd:

- The server is `WIFI_RADSEC_SERVER`, port 2083, for authentication and accounting.
- The connection is mutually authenticated: the server's certificate must chain to `radsec_ca`, and the access point presents `radsec_cert` with its key.
- hostapd takes only addresses, so the server's name is resolved to IPv4 at build time.
- The certificate files live in `/run/hostapd-u6e/radsec/`, readable by root only.

Our hostapd patches let RADIUS over TLS carry several messages in flight; see [hostapd](components/hostapd.md).

## VLANs

Every client is in a VLAN: a `sae` or `owe` client in its SSID's, an `ent` or `psk-mab` client in the one RADIUS assigns from `WIFI_VLANS`. Each VLAN is an 802.1Q interface on the client's BSS and a port of that VLAN's bridge `br<id>`.

With the NSS offload, keeping VLANs apart takes several cooperating pieces in the driver, the radio firmware and hostapd. [VLANs and the NSS offload](vlans-and-offload.md) explains them.

## Roaming

**Fast transition (802.11r).** Every access point serving an SSID derives the same mobility domain from its name, and all radios share the roaming key (`wifi_ft_key`), so a radio pulls a roaming client's keys from the one it came from. Fast transition runs over the air only (`ft_over_ds=0`). Each BSS has a unique NAS identifier (`<address>-<interface>`).

**The old access point lets go.** A client that roams does not tell the access point it leaves. The new access point's kernel sends a Layer 2 Update frame for each association, on the client's VLAN (see [VLANs and the NSS offload](vlans-and-offload.md)), so the wired network learns where the client is. With `prune_roamed_sta` (our hostapd patch), the old access point removes the client when that frame arrives over the wire, unless the client still sends it a frame in the two seconds after the first second. Measured: after a fast transition between two access points, the one the client left removed it 3.0 s after the new one's Layer 2 Update frame.

This matters because a client that still acknowledges some frames on the old channel (as Apple devices do when they visit it for AWDL) would otherwise stay associated there, and the NSS would keep sending traffic for it into the air.

**Neighbor reports (802.11k).** Every 10 seconds, `u6e-agent` reads this access point's own neighbor report entries from hostapd, serves them to the other access points (TCP port 8211), reads theirs, and makes each BSS's neighbor list carry the other access points' BSSs of its SSID. It changes hostapd only where something differs, and an access point that stops answering drops out within a round. Within one access point, an SSID's BSSs list each other, marked co-located.

**Transition management (802.11v).** BSS transition management is on. WNM sleep mode is not offered: the driver has no state for it and would go on sending to a client that sleeps. The controller can ask a client to move, politely or by force; see [The controller](controller.md).

## Client assistance

These features help clients choose the best band and mark their traffic correctly:

| Feature | Setting | What it does |
|---|---|---|
| Agile Multiband (MBO) | `mbo=1` | Helps clients choose a band and an access point |
| Optimized Connectivity (OCE) | `oce=4` | Faster connection setup; hostapd answers probes. An IP subnet identifier, made from the VLAN and the controller's public key, is shared by every BSS on a VLAN across the site's access points and differs from other sites', without revealing the subnet. |
| Wi-Fi QoS Management | `enable_dscp_policy_capa=1` | DSCP policies for clients |
| MSCS and SCS (Wi-Fi QoS Management) | `mscs=1`, `scs=1`, `qos_mgmt_socket=/run/u6e-qos/sock` | A client asks for the user priority of its downlink streams: the one its uplink frames of each stream carry (MSCS, mirrored up to a limit it sets), or one it names for the streams its classifiers describe (SCS). hostapd answers the requests, and [u6e-qos](../pkg/u6e-qos/README.md) gives the matching downlink frames the DSCP the radio's DSCP-to-TID table maps to that priority, offloaded frames included through ECM's patch 905; the client receives them with that DSCP. hostapd answers a request within 0.5 s (u6e-qos applies one in well under 0.1 s), or at once in the association response for MSCS requested when associating, which never waits for u6e-qos and is canceled if u6e-qos does not apply it, ends a stream on the client's Remove whatever happens, and has u6e-qos drop a client's classification when it leaves. Offered on every BSS with protected management frames; streams between two clients of the access point are not classified. |
| QoS map | `qos_map_set` | RFC 8325's DSCP to user-priority mapping (CS6 and CS7 stay best effort), so clients mark their uplink as the network does |
| Beacon protection | `beacon_prot=1` | Stops forged beacons. It takes effect on 5 and 6 GHz; hostapd drops it on the 2.4 GHz radio, whose firmware cannot sign beacons. |
| Operating channel validation, SSID protection | `ocv=1`, `ssid_protection=1` | Bind the channel and the SSID into the key exchange |
| Fine timing measurement | `ftm_responder=1` | Time-of-flight ranging for indoor location; every neighbor report entry marks the access point an FTM responder |
| Time advertisement | `time_advertisement=2`, `time_zone` | On 5 and 6 GHz, beacons and probe responses carry the UTC time at which the BSS's TSF timer was 0 (the Time Advertisement element), so a client adds a frame's timestamp to it and has the time; a Multiple BSSID set's other BSSs inherit it. hostapd reads the TSF from the radio firmware with the time of the reading (`backports/patches/0204` to `0206`) every 10 seconds and updates the beacon when the value moves by more than a millisecond or its error crosses a 1-2-5 step; a reading that fails keeps the element for up to 15 seconds after the last good one, tried again every second. The advertised error, in milliseconds as 802.11 has it for this element, is the clock's maximum error as the kernel keeps it, plus the reading's, a millisecond for the Time Value and the drift over those 15 seconds: at each NTP update, chronyd sets the kernel's maximum error to the root distance (the server's own distance from UTC, plus half the delay to it, as `chronyc tracking` shows) and the offset it has yet to slew, and the kernel grows it by 500 ppm until the next, so the error is a bound, typically tens to hundreds of milliseconds. Probe responses carry the time zone too, which 802.11 requires with the time: without `WIFI_TIME_ZONE`, and until NTP has synchronized the clock, neither is advertised. Not on 2.4 GHz: that radio's firmware (WLAN.HK.2.7) cannot report a TSF. |
| Estimated service parameters | `esp=2` | Lets clients estimate their throughput. Probe responses only: the radio firmware rewrites the element in every beacon with values of its own, no available airtime among them. |
| BSS load | `bss_load_update_period=50` | Advertises the channel load |
| Link measurement | `rrm_link_measurement_report=1` | Answers link measurement requests |

Two settings protect clients from disruptive rekeys:

- **In-place pairwise rekeys** (`wpa_deny_ptk0_rekey=1`): the driver installs a client's new pairwise key over the old one, which the radio switches to without a gap (`backports/patches/0202`), so an EAP reauthentication at the access point where the client authenticated, or a rekey the client asks for, leaves its traffic flowing. The 2.4 GHz radio's firmware (WLAN.HK.2.7) drops the first EAPOL-Key message of a rekey when its Secure bit is set, as hostapd sets it since 2.10, so the driver sends that message without the bit there, as hostapd did before (`backports/patches/0203`). Extended Key ID is not offered: the radio firmware holds one pairwise key per client and sends with the last one installed.
- **No group rekey on every departure** (no `wpa_strict_rekey`): each one would wake every client, and sleeping phones that miss the retries would be disconnected.

## 6 GHz

- **WPA3 and OWE only**, with hash-to-element SAE; an `owe` SSID's OWE BSS runs there alone, without the open BSS of transition mode.
- **Discovery**: the 2.4 and 5 GHz beacons announce the 6 GHz BSSs (Reduced Neighbor Report), which is how most clients find 6 GHz at all, and 6 GHz sends FILS Discovery frames every 20 ms between beacons.
- **Co-located ESS**: every 6 GHz BSS has its SSID on 2.4 or 5 GHz of the same access point, which it says (`member_of_colocated_6ghz_ess`), so clients that know it can skip scanning 6 GHz for it.
- **Multiple BSSID** (`WIFI_6_MBSSID=1`): all 6 GHz networks share one beacon. Only the transmitted BSS sends FILS Discovery. Every 6 GHz client must parse the set.

Further BSSs get locally administered BSSIDs derived from the radio's address. A Multiple BSSID set's BSSIDs follow the standard's numbering, which can change the radio's own address; the address they derive from is the one the radio had at its first render since boot.

## Multicast and broadcast

Multicast and broadcast (mDNS, SSDP, ARP, IPv6 neighbor discovery) reach every client of a VLAN, and a client's broadcasts reach the other clients on its network. Nothing is isolated, proxied or snooped, so AirPlay and HomeKit devices find each other.

- **Group frames go per VLAN.** Each VLAN's group frames reach its clients under that VLAN's own group key. ARP, IPv4 and IPv6 group frames go to each client of the VLAN as unicast instead (`multicast_to_unicast`). On 5 and 6 GHz the QCN9074's firmware sends one group frame per DTIM beacon while a client of the BSS sleeps and drops those that have waited 5 seconds, so sleeping clients would miss most broadcasts. On every band a group frame is sent once and never retried, so clients with a weak signal would miss some.
- **Clients on one BSS hear each other.** `bridge_hairpin` has the bridge send a client's group frames back out of its own interface to the other clients there. There is no `ap_isolate` and no proxy ARP.
- **The bridges do not snoop.** See [Configuration](configuration.md#client-vlans).

## Radio features

Every radio runs 802.11n and 802.11ax; 5 GHz also runs 802.11ac when its site lines enable it, as the template's do:

- **Beamforming**: HE single-user beamformer and beamformee, HE multi-user beamformer; VHT single- and multi-user beamforming on 5 GHz.
- **Target wake time**: TWT responder.
- **Spatial reuse**: non-SRG OBSS packet detection at an offset of up to 10 dB.
- **HT and VHT capabilities** read from the radios (LDPC, STBC, short guard interval and others), so Wi-Fi 4 and 5 clients get them.
- **802.11d and 802.11h**: country information on every band; spectrum management with a 0 dB power constraint on every channel of 5 and 6 GHz.
- **DTIM**: 1 on 2.4 GHz, 3 on 5 and 6 GHz.
- **2.4 GHz basic rates**: the WPA3 and OWE networks are OFDM only, so their beacons and management frames go at 6 Mbit/s rather than 1 (OCE wants at least 5.5). `psk-mab` keeps the 802.11b rates for the cheapest IoT radios.

## Channels and power

Each radio's channel and width come from `WIFI_24`, `WIFI_5` and `WIFI_6`, and its power from `WIFI_TXPOWER`. The regulatory limit of the site's country always applies; the image uses the upstream-signed regulatory database.

`no_pri_sec_switch=1` (our hostapd option) keeps the primary channel where you set it: hostapd's 20/40 MHz coexistence scan would otherwise swap it with the secondary when something beacons there. 802.11-2024 makes avoiding that a "should" but following an existing 20/40 MHz network's primary a "shall", so drop the option if such a network shares your block.

For 6 GHz, choose a block with a preferred scanning channel as its primary, inside the band your clients' region allows, and clear of any other 6 GHz access point in range.

The controller can switch a radio's channel and power at run time; see [Operations](operations.md#live-wi-fi-configuration).

## Radio names

Each radio is named after its band, by the device it sits on:

| Band | Radio (wiphy) | First interface | Device |
|---|---|---|---|
| 2.4 GHz | `radio24` | `wlan24` | IPQ5018 internal radio |
| 5 GHz | `radio5` | `wlan5` | QCN9074 on the first PCIe bus |
| 6 GHz | `radio6` | `wlan6` | QCN9074 on the second PCIe bus |

The kernel numbers radios in the order they probe, which can swap the two QCN9074s from one boot to the next. A name derived from that number would carry another radio's history after a reboot, so a udev rule names each radio and creates its interface instead. `iw` and the agent show these names.

## Firmware and board data

| Radio | Firmware | Source |
|---|---|---|
| 2.4 GHz (IPQ5018) | WLAN.HK.2.7.0.1-01744 | `$BLOBS`; carries the user-PD segments the Wi-Fi firmware runs in |
| 5 and 6 GHz (QCN9074) | WLAN.HK.2.13-01309 | `$BLOBS`; its beacon protection signatures verify, and it retries a probe response 3 times, as OCE allows |

**Board data.** `fw/mk-board2.sh` builds each chip's `board-2.bin` from linux-firmware's board files plus the U6 Enterprise's own from the stock firmware, under the variant names the device tree selects.

**Calibration.** Each radio's own calibration is written at every boot by `u6e-caldata`, before any Wi-Fi driver loads: it extracts each radio's data from the ART flash partition and gives it its own MAC address (the board's base MAC plus 1, 2 and 3, as stock assigns them), keeping the data's checksum valid.

## Thermal throttling

Each radio reports its temperature (`/sys/class/ieee80211/radio*/hwmon*/temp1_input`). Its firmware throttles transmission when it runs hot, in steps with hysteresis:

| Radio | Off 50 % of the time | Off 90 % | Off entirely |
|---|---|---|---|
| 5 and 6 GHz | above 100 °C (back below 95 °C) | above 105 °C (back below 100 °C) | above 110 °C (back below 105 °C) |
| 2.4 GHz | above 105 °C (back below 95 °C) | above 110 °C (back below 100 °C) | above 115 °C (back below 105 °C) |

The agent reports the radios' and the SoC's temperatures; see [Operations](operations.md#telemetry).

## Status LED

`AP_LED` sets the status LED to `off`, `blue` or `white` at boot. The device tree lights the blue LED until then.

## Bluetooth

Bluetooth (LE and Classic) works with BlueZ, using the stock firmware's Bluetooth firmware.

- **Address**: the controller's firmware carries only a placeholder address and stays unconfigured until it has one, so `u6e-btaddr` gives it the stock firmware's address (the board's base MAC plus 4) before `bluetoothd` starts.
- **Power**: `BT_POWERED=0` leaves it off until powered by hand (`bluetoothctl power on`).

> **Warning:** never unload `btqcomipc` on a running access point. The SoC hangs until the watchdog resets it.
