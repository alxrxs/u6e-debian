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
- **Experimental options.** `NSS_SHAPERS` and `U6E_PCC` change what an image does and are off unless set. See [Experimental settings](docs/configuration.md#experimental-settings).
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
