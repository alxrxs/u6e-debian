# VLANs and the NSS offload

How each Wi-Fi client is kept in its own VLAN while Qualcomm's network processor forwards its traffic, and why each piece exists.

**Contents:** [Terms](#terms) · [The problem](#the-problem) · [The data path](#the-data-path) · [The pieces](#the-pieces) · [What it means for the rest of the system](#what-it-means-for-the-rest-of-the-system) · [Sources](#sources)

## Terms

| Term | Meaning |
|---|---|
| NSS | Qualcomm's Network Subsystem: a network processor in the SoC that forwards packets without the CPU. |
| Wi-Fi offload (wifili) | The NSS firmware's Wi-Fi data path: it moves frames between the radios and the network without the host. |
| BSS | One Wi-Fi network on one radio, with its own interface (`wlan5`, `wlan5-1`, …). |
| Multipass | The NSS firmware's mode for several VLANs on one BSS: each station belongs to a VLAN, and frames carry an 802.1Q tag between host and NSS. |
| C-tag | An 802.1Q VLAN header (EtherType `0x8100`). |
| FDB | A bridge's forwarding database: which port a MAC address is behind. |
| Station (STA) | A Wi-Fi client associated with a BSS. |

## The problem

Every client is in a VLAN, and clients of one BSS can be in different VLANs. Without the offload, Linux would give each VLAN its own `AP_VLAN` interface and keep the traffic apart in software.

With the offload, the radio and the NSS move frames themselves, and the NSS delivers a unicast frame to whichever station has its destination MAC address, whatever that station's VLAN. Separation therefore has to hold at three points:

1. **Into the host**: every frame a station sends must arrive tagged with that station's VLAN.
2. **Out of the host**: a VLAN's frames must reach only that VLAN's stations, unicast and group traffic alike.
3. **In the bridges**: a VLAN's bridge must never hand unicast to a Wi-Fi port where the destination station is not.

## The data path

```mermaid
flowchart LR
  sta["Client in VLAN 20"] -->|"frame"| radio["Radio<br/>pads a C-tag (TCI 0)"]
  radio --> nss["NSS multipass<br/>fills in VLAN 20"]
  nss -->|"802.1Q-tagged<br/>on the BSS netdev"| bss["wlan5"]
  bss --> vif["wlan5.20<br/>(802.1Q interface)"]
  vif --> br["br20<br/>no unicast flooding to Wi-Fi ports,<br/>static FDB entry per client"]
  br --> up["vlan20 on the uplink"]
```

In the other direction, `br20` sends a frame to `wlan5.20` only for a station pinned there (or for group traffic), the frame leaves tagged on `wlan5`, and the NSS delivers it untagged to the station, under VLAN 20's group key for group frames.

## The pieces

### 1. The radio pads each VLAN station's frames

With multipass on, the NSS expects every frame received from a station in a VLAN to carry a C-tag (`0x8100`, TCI 0) that it fills in with the VLAN, and it drops a frame without one. The radio inserts that padding only when told to, per station, with `WMI_PEER_CONFIG_VLAN`.

The driver sends this command, with the receive settings that enable the padding, before the NSS learns the station's VLAN. A station moved out of every VLAN gets the receive settings without the padding. (`backports/patches/0199`)

### 2. The NSS runs in multipass mode

ath11k enables multipass on every access point vdev (the firmware's per-BSS object):

- The NSS learns each station's VLAN (`NSS_WIFILI_PEER_SET_VLAN_ID`) once the station is authorized, and again whenever mac80211 reports that it moved.
- Each VLAN's group key gets a firmware key slot of its own, which the NSS maps to the VLAN (`NSS_WIFI_VDEV_SET_GROUP_KEY`). The slot is picked before the key is installed, and the VLAN keeps it through every rekey, until its last key is removed. (`backports/patches/0209`)
- Frames cross between the host and the NSS with an 802.1Q tag on the BSS interface.
- EAPOL frames from a station in a VLAN arrive tagged; the driver removes the tag, so hostapd still receives them on the BSS interface.

(`backports/patches/0198`)

### 3. mac80211 keeps each station's VLAN

A driver that advertises `NL80211_EXT_FEATURE_VLAN_OFFLOAD` keeps every station on the BSS interface and separates VLANs itself, so it must know each station's VLAN ID. mac80211 keeps the ID hostapd passes (`NL80211_ATTR_VLAN_ID`) when it adds or updates a station, and a new driver operation, `sta_set_vlan`, tells the driver when an uploaded station moves. (`backports/patches/0197`)

It also keeps each VLAN's group keys apart. The group keys of a BSS and of all its VLANs are installed on the BSS interface and all use Key IDs 1 and 2, so a new key replaces only the key of the same VLAN with the same Key ID. A BSS with two VLANs therefore holds up to six group keys, and all of them are installed again after a firmware recovery. (`backports/patches/0210`)

The keys for group-addressed management frames (IGTK) and for Beacon frames (BIGTK) are not kept per VLAN: such a frame is sent once for the whole BSS, so hostapd gives all its VLANs the same ones (`vlan-igtk` and `mgmt-group-keys-delay` in [hostapd](components/hostapd.md#the-patches)). A client can therefore forge a group-addressed management frame, such as a Deauthentication, to clients in other VLANs of its BSS.

The Layer 2 Update frame mac80211 sends when a station is authorized, which tells the wired network where the station now is, carries the station's VLAN tag, so it reaches the VLAN's 802.1Q interface and from there the VLAN's bridge and the uplink; untagged on the BSS interface, it reached no bridge, and the access point the station left never learned that it had roamed. (`backports/patches/0208`)

### 4. mac80211 sends a VLAN's frames only to that VLAN's stations

A unicast frame sent on one interface is matched only against stations of that interface, except control-port (EAPOL) frames, which may be sent for VLAN stations directly on the BSS interface. This is an upstream mac80211 fix; in this tree the 802.3 path sends EAPOL through the offload itself, so there the lookup matches any station of the BSS for EAPOL only. (`backports/patches/0200`)

Every BSS has an interface in every VLAN's bridge, so the host hands each BSS the group frames of all VLANs. mac80211 drops those of a VLAN that has no station on the BSS: the NSS would send them as they are, tagged and under the BSS's own group key, or in the clear on an open BSS. (`backports/patches/0211`)

With `multicast_to_unicast`, mac80211 sends a copy of a group frame to each authorized station of the frame's VLAN, with the station's address as destination, and none to the others. The NSS hands a unicast frame to its station whatever the tag, so mac80211 is what keeps the VLANs apart here. (`backports/patches/0212`)

For a VLAN that has a station, each frame sent as a group frame goes on air twice: untagged under the VLAN's group key, and still tagged under the BSS's own. The host hands the NSS one frame, and the NSS interface has no documented setting against the second copy. Every client gets its VLAN's group key and none the BSS's own, so no client can read that copy, but it takes air time.

### 5. hostapd builds 802.1Q interfaces and pins each station

With a driver that offloads VLANs, our hostapd patch changes how VLANs are set up:

- **A VLAN's interface is an 802.1Q interface on the BSS interface** (`wlan5.20` on `wlan5`, `wlan5-1.30` on `wlan5-1`), bridged into the VLAN's bridge.
- **A station is bound by VLAN ID**: hostapd names the BSS interface and passes the VLAN as `NL80211_ATTR_VLAN_ID`.
- **A VLAN's group key is installed on the BSS interface** with its VLAN ID, so the NSS gets a group key per VLAN.
- **No unicast flooding**: each VLAN interface is a bridge port with `unicast_flood` off.
- **Each station is pinned**: hostapd adds a static FDB entry for the station's address on its VLAN interface while it is bound there, and removes it when the station leaves the VLAN or the BSS.
- **A station that moves is unpinned first**: before pinning a station to a VLAN interface, hostapd deletes its entry on the bridge's other ports. The deletion is what tells the NSS connection manager (ECM) to drop the station's offloaded connections, so a station that moves between two BSSs of the access point (from 5 GHz to 6 GHz, say) keeps its connections; moving the entry in place would leave them pointed at the BSS it left. (`pkg/hostapd/vlan-fdb-unpin.patch`)

The last two matter because the NSS hands a unicast frame to whichever station has its destination address. A frame a VLAN's bridge flooded out of its Wi-Fi port would otherwise reach a station of another VLAN, still carrying the foreign VLAN tag. (`pkg/hostapd/vlan-offload-8021q.patch`)

Since no BSS interface is in a bridge, fast roaming needs one more setting: hostapd sends the frames it exchanges with the other access points during a fast transition (RRB and the FT OUI frames) on the BSS's bridge by default. `ft_iface=br<VLAN>` (our `pkg/hostapd/ft-iface.patch`) sends them on the SSID's VLAN bridge instead, which reaches the other access points over the uplink.

### 6. The Wi-Fi configuration ties it together

`boot/wifi-up.sh` gives every SSID a VLAN file that maps each of `WIFI_VLANS` to an interface `<bss>.<id>` in bridge `br<id>`:

- A `sae` client's password carries its SSID's VLAN (`sae_password=…|vlanid=<id>`), so it is tagged like a RADIUS-assigned one.
- An `owe` client, which has no password, gets its SSID's VLAN from `default_vlanid=<id>` (our `pkg/hostapd/default-vlanid.patch`): the VLAN of every station that gets none from RADIUS or a password. It is tagged the same way.
- `ent` and `psk-mab` SSIDs require a VLAN from RADIUS (`dynamic_vlan=2`); a client without one is refused.
- Group frames go out per VLAN under the VLAN's group key. `multicast_to_unicast` has mac80211 send the ARP, IPv4 and IPv6 ones to each authorized client of the VLAN as unicast.
- `bridge_hairpin` lets a client's group frames reach the other clients of its own BSS and VLAN.

## What it means for the rest of the system

- **Unicast between two clients of one BSS** is forwarded inside the NSS and never reaches the host. Neither the client guards nor a capture can see it.
- **The client guards** treat each per-VLAN 802.1Q interface as a Wi-Fi port of its VLAN's bridge, and ban VLAN-tagged frames from clients, since Wi-Fi ports are untagged. See [u6e-guard](../pkg/u6e-guard/README.md).
- **Rate limits**: a per-VLAN interface takes no NSS shaper, so download limits are shaped on the BSS interface, which carries its VLANs' traffic. See [u6e-shaper](../pkg/u6e-shaper/README.md).
- **Open stations are authorized without a key.** The NSS passes a station's data only once the driver authorizes it, which happens when the station's key is installed. A station of an open BSS (an `owe` SSID's transition mode) has no key, so the driver authorizes it when mac80211 marks it authorized. (`backports/patches/0201`)
- **The agent** reads each station's VLAN from hostapd, the only record of it once every station sits on its BSS's interface. See [u6e-agent](../pkg/u6e-agent/README.md).

## Sources

| File | Role |
|---|---|
| `backports/patches/0197-wifi-mac80211-keep-a-station-s-VLAN-for-drivers-that.patch` | mac80211 keeps each station's VLAN ID |
| `backports/patches/0198-wifi-ath11k-separate-an-offloaded-AP-s-VLANs-with-NS.patch` | ath11k runs the NSS in multipass mode |
| `backports/patches/0199-wifi-ath11k-have-the-radio-pad-a-VLAN-station-s-fram.patch` | The radio pads VLAN stations' frames |
| `backports/patches/0200-wifi-mac80211-prevent-AP-VLAN-tx-from-other-interfac.patch` | mac80211 sends a VLAN's frames only to its stations (upstream fix) |
| `backports/patches/0201-wifi-ath11k-authorize-an-open-BSS-s-stations-in-the-.patch` | ath11k authorizes an open BSS's stations in the NSS, which install no key |
| `backports/patches/0208-wifi-mac80211-send-an-offloaded-VLAN-station-s-Layer.patch` | mac80211 sends a station's Layer 2 Update frame on its VLAN |
| `backports/patches/0209-wifi-ath11k-keep-a-VLAN-s-group-key-slot-while-it-ha.patch` | ath11k keeps a VLAN's firmware key slot while the VLAN has a group key |
| `backports/patches/0210-wifi-mac80211-keep-each-offloaded-VLAN-s-group-keys-.patch` | mac80211 keeps each VLAN's group keys apart |
| `backports/patches/0211-wifi-mac80211-drop-group-frames-of-a-VLAN-without-st.patch` | mac80211 drops the group frames of a VLAN without stations on the BSS |
| `backports/patches/0212-wifi-mac80211-convert-group-frames-to-unicast-only-w.patch` | mac80211 converts a group frame to unicast only for the authorized stations of its VLAN |
| `pkg/hostapd/vlan-offload-8021q.patch` | 802.1Q interfaces, binding by VLAN ID, per-VLAN group keys, no unicast flooding, static FDB entries |
| `pkg/hostapd/default-vlanid.patch` | `default_vlanid`: the VLAN of a station that gets none from RADIUS or a password |
| `boot/wifi-up.sh` | VLAN files, `sae` VLAN passwords, `owe` default VLANs, `dynamic_vlan`, multicast-to-unicast, hairpin |
