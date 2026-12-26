# hostapd

The hostapd package the images run: a pinned upstream development snapshot, built as a Debian package with every hostapd feature the access point can use and our patch series.

## The build

`pkg/hostapd/build.sh` builds `pkg/hostapd/out/hostapd_<version>_arm64.deb`, which `mkrootfs.sh` installs and holds so apt cannot replace it. It runs as root, on arm64 or with qemu-user binfmt (`deploy.sh` uses the native builder when there is one).

| Input | Value |
|---|---|
| Upstream source | hostap `main` at commit `5b156e272a0266ca6be0f394192bad42b0ff176c` (newer than the 2.12 release: AP-side Wi-Fi QoS Management) |
| Packaging | Debian's `wpa` 2.11-2 (experimental), fetched from snapshot.debian.org and checked against its SHA-256 |
| Package version | `2:2.13~git20261001-0+u6e46` |
| Build profile | `pkg.wpa.nogui noudeb nodoc`, `nocheck`, without hostapd's testing options |
| Extra features | `pkg/hostapd/hostapd.config`: RADIUS over TLS, proxy ARP, `prune_roamed_sta`, PASN, DPP 3, EAP-TEAP, PMKSA privacy, taxonomy, encrypted association, 802.11be, NAN USD, SQLite, epoll, syslog debug, robust AV |
| Features of Debian's configuration | OWE, SAE-PK, Hotspot 2.0 and Interworking, among others |
| SAE-PK key tool | `sae_pk_gen`, which the package installs as `/usr/libexec/hostapd/sae_pk_gen`; see [Configuration](../configuration.md#sae-pk-keys) |

A few of Debian's patches are dropped because upstream fixed them differently or because they only concern `wpa_supplicant` units this package does not ship.

hostapd's own unit stays disabled in the image: `u6e-wifi.service` runs hostapd; see [Wi-Fi](../wifi.md#how-wi-fi-starts).

To build a new package, change `REV`, `UP` and `VER` in `pkg/hostapd/build.sh`; `deploy.sh` rebuilds when the version changes.

## The patches

73 patches in `pkg/hostapd/`, applied in the order `build.sh` lists them. 66 are ours, written for upstream submission; each patch's message says what and why. Five are upstream commits newer than the pinned snapshot, and two (`ft-first-sta-group-init` and its test) are Pyry Kontio's from the hostap list.

**Radio and discovery**

| Patch | What it does |
|---|---|
| `no-pri-sec-switch-option` | `no_pri_sec_switch`: skip the 20/40 MHz coexistence scan before a 40 MHz or wider channel starts, which can swap the primary channel with the secondary or, on 2.4 GHz, fall back to 20 MHz |
| `rnr-6ghz-psd` | 6 GHz power spectral density in the Reduced Neighbor Report |
| `rnr-member-colocated-6ghz-ess` | `member_of_colocated_6ghz_ess` for the RNR and Neighbor Report subfield that lets clients skip 6 GHz scans |
| `mbssid-nontx-mde` | A Multiple BSSID set's non-transmitted BSSs carry their own Mobility Domain element, which fast transition needs |
| `mbssid-aid-pool` | A Multiple BSSID set's association IDs return to the pool they came from, so a new client never gets the ID of one still associated |
| `bss-load-unchanged` | The BSS Load refresh updates the beacon only when the element changes |
| `esp-element` | The Estimated Service Parameters element |
| `esp-probe-resp-only` | `esp=2`: the Estimated Service Parameters element in probe responses only, for radio firmware that rewrites it in every beacon with values of its own |
| `fils-discovery-mbssid-present` | FILS Discovery frames of a Multiple BSSID set say so in their capabilities (the Multiple BSSIDs Presence Indicator) |
| `time-adv-tsf` | `time_advertisement=2` advertises the UTC time at which the BSS's TSF timer was 0, from a TSF reading and the system time, with a Time Error (in milliseconds) from the system time's maximum error; refreshed every 10 seconds, the beacon updated only when the element changes. An element holds for up to 15 seconds after its reading, a failed reading tried again every second meanwhile; without a TSF reading, without `time_zone`, or while the system time is not synchronized, no element is sent and the UTC TSF Offset capability is not advertised, since a BSS that advertises it owes both the Time Advertisement and the Time Zone element. |

**Roaming and steering**

| Patch | What it does |
|---|---|
| `roam-prune` | `prune_roamed_sta`: remove a client that associated with another access point of the ESS when that access point's Layer 2 Update frame arrives from the wire (a port of the bridge the client's interface is in that is neither a wireless interface nor a VLAN device on one), unless the client still transmits here in the two seconds after the next one |
| `btm-query-candidates` | A BSS Transition Management Query is answered with the network's BSSs as candidates, each with a preference; the BSSs the client itself proposes come first, in its order, unless the neighbor report database has a preference of its own for one, and a proposed BSS the database does not have is not listed. The client's candidates are in the events of its query and its response. |
| `rrm-link-measurement-responder` | A Link Measurement responder |
| `nr-mobility-domain` | The Mobility Domain bit in neighbor reports |
| `nr-ftm-responder` | The FTM bit in the own neighbor report of an FTM responder, so every neighbor report, candidate list and ANQP neighbor report entry marks it |
| `anqp-neighbor-report` | The Neighbor Report ANQP-element: the network's BSSs, each with a preference, and on 2.4 and 5 GHz every 6 GHz BSS of the access point, whatever its SSID, with its SSID |
| `ft-pmksa-xxkey` | An FT 4-way handshake keeps the key it took from a PMKSA cache entry, which a client returning to a stale association would otherwise replace mid-handshake |
| `ft-delete-superseded-keys` | A client's fast transition keys from before its latest full authentication are deleted once it has shown that it has the new ones, instead of staying usable until they expire |
| `ft-first-sta-group-init`, `ft-first-sta-group-init-test` | The group keys are made anew before the first client of a BSS gets them by fast transition, not after, when the next client joins and the first one would lose group frames |
| `vlan-first-sta-group-init` | The same for each VLAN's group keys, as its first client is put in it: with 802.1X the VLAN is known only after the point where hostapd did this. The beacon key, which all VLANs share, is no longer replaced under them |
| `ft-mbssid-bigtk` | A client that comes by fast transition to a nontransmitted BSS of a Multiple BSSID set gets the beacon key of the transmitting BSS, whose beacons it receives |
| `ft-refused-sta-keys` | A client that RADIUS refuses loses its cached keys (PMKSA, PMK-R0, PMK-R1) on every BSS of the access point, so it cannot return with them |
| `ft-eap-reauth-new-assoc` | A client that came by fast transition is not thrown off without EAP at its hourly reauthentication: it is told with a protected Deauthentication (reason 2) to join again, with EAP, as 802.11-2024 13.4.2 provides |
| `ft-eap-rekey-failed` | A client whose in-place rekey after a reauthentication timed out is remembered and joins anew at the next one instead of failing it again |
| `ft-eap-reauth-r0kh` | A client that has come back by fast transition to the access point it authenticated at is reauthenticated in place |
| `ft-rrb-lifetime-cap` | A PMK-R1 lifetime too long for the 16-bit field of the FT messages between access points is sent as the longest that fits, not wrapped (which can mean "never expires") |
| `ft-key-lifetime-remaining` | Message 3 tells the client how long its key really has left, not the configured maximum |
| `eap-reauth-key-lifetime` | Cached keys from an EAP authentication expire on both access points 30 s after the next reauthentication is due |
| `eap-reauth-cached-keys` | A client that joined with cached keys is reauthenticated before they expire, not an hour after it joined |
| `eap-reauth-key-lifetime-test`, `ft-eap-reauth-test-wait` | Tests of the above, and their wait for the access point's events in either order |
| `sa-query-replace-assoc` | A client returning after the SA Query timed out starts a new association instead of being refused or disconnected |
| `sa-query-disassoc` | When that new association is accepted, a protected Disassociation frame within the old one tells a client that still has the old keys, whose name someone else used, that the association has ended. It is sent once: a repeated request must not cause a second one, which would be unprotected and disconnect the client that is associating |

**Optimized Connectivity, Agile Multiband and QoS**

| Patch | What it does |
|---|---|
| `oce-ap-probe-handling` | OCE access point probe handling: which probe requests get no response (Probe Suppression BSSIDs on every band; Probe Suppression SSIDs and a beacon due in time on 2.4 and 5 GHz) and which a broadcast one |
| `oce-tx-power-ip-subnet` | OCE Transmit Power and IP Subnet attributes |
| `oce-colocated-rnr-ap-channel-report` | Co-located RNR and AP Channel Report, the beacons of every OCE BSS refreshed when another radio starts |
| `oce-rssi-reject-single-ie` | A single MBO-OCE element on RSSI rejection |
| `fils-req-params-length` | FILS Request Parameters parsing |
| `mbo-cell-pref-optional` | The BTM cellular preference only for cellular clients |
| `dscp-policy-fixes` | DSCP policy (Wi-Fi QoS Management) fixes |
| `dscp-policy-length` | A DSCP policy too long for its element (a long domain name, say) is refused when it is set, instead of being sent with a wrong length |
| `mscs-scs` | MSCS and SCS (Wi-Fi QoS Management) on an AP: `mscs`, `scs` and `qos_mgmt_socket`. Each request of a client with PMF is checked, answered and kept per client; the client's whole classification goes, one line per change, to the service on `qos_mgmt_socket` ([u6e-qos](../../pkg/u6e-qos/README.md)), and an Add or Change succeeds once that service has applied it. hostapd asks the service one line at a time, in order, each once the service has closed the last, and does not wait for it: a request is answered within 0.5 s, with the service's answer or, without an "ok" by then, declined (a Remove always ends the stream, answered TCLAS_PROCESSING_TERMINATED), and the service is sent the client's classification again whenever it may hold another. The request frames are registered only for a BSS with `mscs` or `scs`; a request the BSS does not take is declined. MSCS requested in a (Re)Association Request is accepted in the response without waiting for the service, which is asked once the client is authorized; if the service refuses, or says nothing for 10 s, hostapd cancels the session with an unsolicited MSCS Response. A client that leaves or associates again loses its streams, at the service too |
| `wmm-downlink-medium-time` | A zero Medium Time for downlink TSPECs |

**Keys and associations**

| Patch | What it does |
|---|---|
| `group-key-link-up` | A BSS whose group key was changed while its interface was down accepts clients again once the interface is up; upstream refuses all of them until hostapd restarts. `group-key-link-up-test` is its test |
| `group-rekey-sta-freed` | A group rekey that waited only for a client that is removed, or that roams away and back with FT before its handshake times out, completes at once. Otherwise the radio kept sending with the old key, and a client joining with FT received no group frame. Needs `group-key-link-up`, since the key may now be set while the interface goes down. `group-rekey-sta-freed-test` is its test |
| `ft-pmf-separate-sm` | Upstream commit 2c5e9972e: an FT Authentication frame, which nothing protects, no longer touches the association of a client that uses PMF; it is replaced only once the Reassociation Request has proved that it comes from the client. A replayed frame could cut the client off, and a client that came back with FT while a group rekey was about to give up on it was disconnected |
| `ft-pmf-sa-query` | Upstream commit 8254a37a0, the follow-up: only such a proved request skips the SA Query |
| `group-rekey-overlap` | A group rekey that starts while a client still has the previous one to answer sends that client the new keys, and an answer to the older message no longer counts for them; a key that is in use is not overwritten |
| `vlan-igtk` | All VLANs of a BSS use one IGTK, as they already do one BIGTK, so every client can verify a group addressed Management frame, such as a Deauthentication frame for all. A client can forge such frames to clients in other VLANs of its BSS, as it can to any client of a BSS without VLANs |
| `mgmt-group-keys-delay` | A new IGTK and BIGTK are used five seconds after they were sent, when each client has either confirmed them or been disconnected, instead of before any client in a VLAN has them. A rekey of a transmitted BSS includes the nontransmitted ones, whose clients need its BIGTK. A client that joins within those seconds cannot verify Beacon frames until they are over |
| `eap-authorized-after-tk` (upstream 58c3c78de) | A client that returns with cached keys is authorized only once its new pairwise key is set, and is no longer disconnected for a state left from its last association |
| `radius-abandoned-exchange` | A login that a client broke off leaves nothing behind: its RADIUS State attribute no longer goes out with the client's next login, which FreeRADIUS rejects |
| `eap-restart-new-assoc` | A client that associates again in the middle of its login gets a new EAP request at once, not the old one's next retransmission up to 20 s later |
| `gtk-rekey-defer` | Upstream commit 6be3d1e31: a group rekey that a client asks for runs after its request has been handled, not within it, where it could free the client's state while still in use |
| `wpa-deny-ptk0-ptk-valid` | A PTK0 rekey is refused only for a client that has a pairwise key, not one that has just (re)associated |
| `assoc-resp-implicit-ack` | A Class 3 frame completes an association whose response lost its acknowledgement |
| `eapol-logoff-restart` | Upstream commit 77d1229c5: an EAPOL authenticator starts again when a client that sent an EAPOL-Logoff associates again before its entry is removed |

**RADIUS over TLS**

| Patch | What it does |
|---|---|
| `openssl-keep-pending-tls-data` | OpenSSL keeps pending records, so several RADIUS messages can be in flight |
| `radius-tls-stream-framing` | The RADIUS client frames the TLS stream |
| `openssl-pkcs11-on-demand` | The optional PKCS#11 provider is loaded only for a connection that uses it |

**VLANs and the driver interface**

| Patch | What it does |
|---|---|
| `vlan-offload-8021q` | With a driver that offloads VLANs: 802.1Q interfaces on the BSS, stations bound by VLAN ID, per-VLAN group keys, no unicast flooding and a static forwarding entry per client. See [VLANs and the NSS offload](../vlans-and-offload.md). |
| `vlan-fdb-unpin` | With VLAN offload, a station pinned to a VLAN interface is first deleted from the bridge's other ports, so the NSS connection manager drops the offloaded connections of a station that moved between BSSs. |
| `ft-iface` | `ft_iface` names the interface FT's frames to other access points (RRB and the FT OUI frames) use, instead of the bridge: with VLAN offload no BSS is in a bridge, and these frames must reach the other access points. |
| `default-vlanid` | `default_vlanid`: the VLAN of a station that gets none from RADIUS, a password or the MAC address lists, so an open or OWE BSS puts its clients in a VLAN |
| `vlan-br-port-attrs` | Bridge port parameters (`bridge_hairpin`) on dynamic VLAN interfaces too |
| `vlan-file-keep` | The VLANs of `vlan_file` survive a `DISABLE` and `ENABLE` of the radio's BSSs: they keep their interfaces and bridges, where before the configuration lost them and a client's VLAN became a dynamic one in a bridge of its own (`brvlan<VLAN ID>`) |
| `nl80211-sta-dump-mac` | Station reads use only the requested station of a dump, which a kernel without per-link station stats returns whole; a client's MLO connection is read under the AP MLD address |
| `nl80211-sta-vlan-get` | A station on an AP_VLAN interface, which such a dump leaves out, is read with a get |
| `nl80211-spurious-link-id` | Unexpected-frame events of a non-MLD BSS are not dropped as coming from an unknown link |
| `nl80211-get-tsf` | The `get_tsf` driver operation: the BSS's TSF timer with the system time it was read at, through `NL80211_ATTR_TSF` in a `NL80211_CMD_GET_INTERFACE` request, which our backports patch 0204 adds to the kernel |
