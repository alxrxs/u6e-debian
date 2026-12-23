# NSS drivers

The drivers for Qualcomm's Network Subsystem (NSS), the network processor that forwards packets and Wi-Fi traffic without the CPU: how they are built, how they start on the access point, and our additions.

**Contents:** [Terms](#terms) · [What is built](#what-is-built) · [The NSS firmware](#the-nss-firmware) · [Start-up on the access point](#start-up-on-the-access-point) · [Our ECM patches](#our-ecm-patches) · [u6e-pcc](#u6e-pcc) · [Changing the NSS sources](#changing-the-nss-sources)

## Terms

| Term | Meaning |
|---|---|
| NSS | The network processor core in the IPQ5018 and its firmware |
| ECM | Qualcomm's Enhanced Connection Manager: it watches connections on the host and offloads ("accelerates") them to the NSS, or takes them back ("decelerates") |
| Wi-Fi offload | The NSS firmware's Wi-Fi data path, which ath11k uses with `nss_offload=1` |
| GMAC | The Ethernet controller; `qca-dwmac-nss` hands it to the NSS firmware |
| PCC | ECM's per-connection classifier, which one registered module may answer |

## What is built

`nss/build.sh` builds, out of tree against `linux-7.2.8`, in dependency order:

| Package | Source | Role |
|---|---|---|
| `qca-dwmac-nss` | kuncy7's openwrt-nss-edma | Hands the GMAC to the NSS firmware |
| `qca-nss-drv` | Qualcomm (CodeLinaro) | The NSS host driver |
| `qca-nss-crypto`, `qca-nss-cfi` | Qualcomm | The NSS crypto engine and its kernel crypto API |
| `nat46` | ayourtch/nat46 | The MAP-T and 464XLAT translator whose flows the NSS offloads |
| `qca-mcs` | Qualcomm | Multicast snooping support for ECM |
| `qca-nss-ecm` | Qualcomm | ECM, in NSS mode |
| `qca-nss-clients` | Qualcomm | The offload managers: qdisc, VLAN, LAG, VXLAN, GRE, PPPoE, PPTP, L2TPv2, IPsec, MAP-T, match, mirror, Wi-Fi mesh and others |
| `u6e-pcc` | `nss/u6e-pcc/` (ours) | Mirrors one client's offloaded flows; see [below](#u6e-pcc) |
| `backports` | `backports-7.2/` from `trees.sh` | The Linux 7.2 wireless stack (cfg80211, mac80211, ath11k with NSS Wi-Fi offload); the kernel's own are off |
| `firmware` | qosmio/qca-sdk-nss-fw | The NSS firmware, see [below](#the-nss-firmware) |

Each source is cloned on first use into `nss/src/`, reset to its commit pinned in `nss/sources.txt`, and given its patch set from `nss/patches/<package>/` (kuncy7's nss-packages series, qosmio's fixes, and ours). Headers a later package includes are staged in `nss/stage/`; modules land in `nss/out/<kernel release>/`. The build flags mirror the OpenWrt package recipes, with every engine the IPQ5018 firmware ships switched on. The SoC has no PPE switch, so there is no `qca-ssdk` and no PPE virtual ports.

## The NSS firmware

| Item | Value |
|---|---|
| Release | `nss-firmware-2025.05.01` from qosmio/qca-sdk-nss-fw (Qualcomm's own repository stops at 12.0) |
| Build | QSDK 12.2 for the IPQ5018, `NSS.FW.12.2-156-MP.R` (`retail_router0.bin`) |
| Checksum | SHA-256 `10a4b1e6…abb0`, checked after every download |
| Installed as | `qca-nss0-retail.bin` (and `qca-nss0.bin`) in the image's firmware directory |

12.2 is the newest build for this SoC; 12.5 ignores the host's transmit checksum flags. Every package is built for the 12.2 message layout (`NSS_FIRMWARE_VERSION_12_2`).

## Start-up on the access point

Nothing NSS loads on its own. `u6e-nss.service` brings the data plane up in order once systemd-networkd has configured the uplink, then loads the radios:

1. Load `qca-dwmac-nss` and `qca-nss-drv`, and wait (up to 120 s) until `lan` is up, its management VLAN exists and the default client VLAN is bridged: the GMAC's receive filter only reaches the hardware while the host owns it.
2. Hand the GMAC to the firmware and wait for the NSS core and the firmware data plane.
3. Pin the NSS queues' interrupts one per core and enable receive steering.
4. Set the host buffer pools and queue limits to the values the vendor firmware runs this access point with (the NSS starves for receive buffers on the driver defaults), with clock auto-scaling off.
5. Load `ath11k_ahb` and `ath11k_pci`, which register the Wi-Fi offload with the running core. A udev rule names each radio and creates its interface.
6. Load every offload manager (`vlan-mgr` replays the existing VLANs onto the interfaces the takeover created). The crypto and GRE test harnesses ship but are not loaded.
7. Load conntrack (`nf_conntrack_max` 32768, no TCP window check) and ECM in NSS mode (`front_end_selection=1`).
8. Set ECM's state output to the brief record (mask 4097) and create `/dev/ecm_state` for the agent's group (mode 0440); see [u6e-agent](../../pkg/u6e-agent/README.md).
9. With `U6E_PCC=1`, create the mirror instance `mirror.0` and load `u6e-pcc`.
10. Load `qca-nss-netlink`.

Each step reports its own failure in the journal. The module options live in `/etc/modprobe.d/u6e-nss.conf`: `ath11k nss_offload=1 frame_mode=2` (and `atf=` with `ATH11K_ATF`), `qca-dwmac-nss ifname=lan fw_if=1 fw_csum=1` (the firmware computes transmit checksums, so checksum offload and TSO stay on `lan`), and `qca-nss-drv qos_mem_size=<MB>` with `NSS_SHAPERS`. The plain `ath11k_ahb` and `ath11k_pci` are blacklisted so they load only at step 5.

Two more ath11k options: `atf=0` turns the firmware's airtime fairness off and is read when the firmware starts; the root filesystem is in RAM, so an image sets it from `site.conf`'s `ATH11K_ATF` ([Experimental settings](../configuration.md#experimental-settings)). `cabq_maxdur` is the most airtime, in percent, of the group frames sent after a DTIM beacon. It can be changed in `/sys/module/ath11k/parameters/` until the next boot and is sent when a BSS starts; 0 sends nothing, so a BSS goes back to the firmware's default only once its interface has been down. They exist because a BSS on the QCN9074 with a sleeping client holds its group frames and sends them in bursts, seconds late. (`backports/patches/0212`)

## Our ECM patches

| Patch | What it does | Used by |
|---|---|---|
| `902` | Writes each connection in brief on request (output mask bit 4096): addresses, ports, nodes, protocol, totals, age, acceleration mode and slow-path count, 14 lines instead of about 175 (the full record costs about 0.4 ms of CPU per connection) | The agent's flows |
| `903` | Tags a bridged flow without conntrack by its `tc` class (a priority with a non-zero major), so the NSS shaper can classify offloaded packets | [u6e-shaper](../../pkg/u6e-shaper/README.md) |
| `904` | Keeps a connection whose packets carry the mark `0x75360000` off the NSS | [u6e-capture](../../pkg/u6e-capture/README.md) |
| `905` | Has the NSS rewrite the DSCP of a bridged flow without conntrack whose packets carry the mark `0x75370000`: each direction leaves with the DSCP of its first packet, so the radio's DSCP-to-TID table gives an offloaded flow the user priority a client asked for. Such a flow is accelerated once both directions have been seen; a tc class still sets its QoS tag in the same rule | [u6e-qos](../../pkg/u6e-qos/README.md) |

Patches `900` and `901` make ECM build on kernel 7.2 and without MLO bonds on the mainline bonding driver.

## u6e-pcc

`nss/u6e-pcc/u6e-pcc.c` is our kernel module: ECM's per-connection classifier registrant. While a target MAC is set, the target's TCP and UDP connections are accelerated with an NSS mirror rule for both directions, so the NSS core copies the first `snaplen` bytes of each of their packets to the mirror interface while they stay offloaded. The target's other connections stay on the CPU; every other connection is unaffected, and with no target the callback costs one comparison.

```sh
echo create > /proc/sys/dev/nss/mirror/config       # makes mirror.0
modprobe u6e-pcc [mirror=mirror.0]
echo 128 > /sys/kernel/debug/u6e-pcc/snaplen        # 64-65535, default 128
echo 02:00:00:00:00:01 > /sys/kernel/debug/u6e-pcc/target
echo none > /sys/kernel/debug/u6e-pcc/target
```

All its files are root's only; `u6e-capture` drives them. The snaplen can change only while there is no target. Each target change decelerates the previous target's connections and the new one's, which ECM then accelerates again without and with the mirror rule.

It is in every image, but loaded only with `U6E_PCC=1`, because registering it has costs: ECM drops every connection from the hardware once, keeps every DNS (port 53) connection on the CPU while it is registered, and holds the module until the next boot. See [Configuration](../configuration.md#experimental-settings).

## Changing the NSS sources

- **A pinned source**: change its commit in `nss/sources.txt`.
- **A patch**: add or edit files in `nss/patches/<package>/`; they are applied in name order with `patch -p1`.
- **The firmware**: change `NSSFW`, `NSSFW_SHA256` and `NSSFW_URL` in `nss/build.sh`.

`deploy.sh` rebuilds the NSS step when the kernel, the backports tree or anything under `nss/` changes. `nss/` is one of the image's inputs, so every access point gets a new image.
