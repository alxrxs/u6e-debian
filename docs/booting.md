# Booting

How an image gets onto an access point and starts, how it returns to stock, and how to recover when something goes wrong.

**Contents:** [Overview](#overview) · [The boot chain](#the-boot-chain) · [Staging an image](#staging-an-image) · [The boot tools](#the-boot-tools) · [Host keys](#host-keys) · [Persistent mode](#persistent-mode) · [Fallback to stock](#fallback-to-stock) · [Recovery](#recovery)

## Overview

Debian never replaces the stock firmware. It is staged as files on stock's own data partition and started by a one-shot boot command in U-Boot's settings, the only thing written to the SPI flash. The command removes itself as it runs, so by default the next reboot returns to stock.

Both systems answer SSH on the access point's management address: stock with its device password, our image with root's key.

## The boot chain

Ubiquiti's U-Boot runs in 32-bit mode and boots 32-bit ARM kernels (`bootz`). Our kernel is 64-bit, so a tiny shim bridges the gap.

```mermaid
flowchart TD
  uboot["U-Boot (32-bit)<br/>runs the armed boot command"] --> disarm["Disarms the command<br/>(saveenv)"]
  disarm --> load["Reads the four payloads<br/>from the eMMC"]
  load --> crc{"Every CRC matches?"}
  crc -- no --> stock["Boots stock (bootubnt)"]
  crc -- yes --> shim["shim.bin (208 bytes, 32-bit)"]
  shim --> smc{"TrustZone accepts<br/>the switch?"}
  smc -- yes --> kernel["Linux 7.2.8 (64-bit)<br/>with its initrd, from RAM"]
  smc -- no --> reset["System reset: back to stock"]
```

1. **U-Boot** runs the armed command: it resets its boot command to stock's (`bootubnt`) and saves its settings, reads each payload from the eMMC into RAM and checks its CRC-32.
2. **If any payload's CRC does not match**, it boots stock instead.
3. **The shim** (`shim/shim.s`, 208 bytes) is started like a 32-bit kernel. It asks TrustZone, the chip's built-in secure firmware, to restart the core in 64-bit mode at our kernel's entry point: the same SIP call Qualcomm's own U-Boot makes for a 64-bit kernel.
4. **If TrustZone refuses**, the shim requests a system reset, so the access point falls back to stock rather than hanging.
5. **Linux** starts with the device tree and the initial RAM filesystem (initrd). The whole Debian system runs from that initrd.

The payloads land at fixed addresses:

| Payload | File | Load address |
|---|---|---|
| Shim | `shim.bin` | `0x44000000` |
| Device tree | `u6e.dtb` | `0x47f00000` |
| Initial RAM filesystem | `u6e.initrd` | `0x52200000` |
| 64-bit kernel | `Image` | `0x41000000` (the shim's `KERNEL_ENTRY`) |

The device tree carries the initrd's location (`linux,initrd-start` and `linux,initrd-end`), written by `prep-rootfs.sh`. `shim/build.sh` builds the shim for another entry address when given one.

## Staging an image

`boot/go8.sh` stages an image while the stock firmware runs. Stock refuses raw writes to the eMMC, so each payload becomes a file in stock's `/tmp/log/.u6e/` (an ext4 filesystem on the eMMC's data partition), kept between cycles.

1. **Only what changed is written.** Each payload is compared in 64 KiB chunks with the file already staged, and only the chunks that differ are rewritten, passing through stock's RAM. The staged file is then checked chunk by chunk against its SHA-256.
2. **The file's sectors are found.** `boot/ext4map.py` reads the file's extents from the ext4 structures on the partition, over SSH, and turns them into the eMMC sectors U-Boot must read.
3. **One write arms the boot.** A single `fw_setenv` batch writes the 64 KiB U-Boot settings once. It sets `bootcmd_real` to disarm itself (`setenv bootcmd_real bootubnt; saveenv`), then run one `mmc read` step per payload, then boot the shim only if every payload's CRC-32 matches.

`prep-rootfs.sh` packs the initrd reproducibly (fixed timestamps, the files it rewrites last placed at the end), so a rebuilt image usually differs from the staged one only in its tail, and a staging writes little.

## The boot tools

All tools act on the access point that `U6E_AP` names (default `ap1`) and read `site.conf`.

| Tool | What it does |
|---|---|
| `boot/stage.sh [<image dir>]` | The whole cycle, from either system: from our image, disarm and reboot into stock (up to 400 s); stage the image (default `out/`) with `go8.sh`, logging to `log/go8-<host>.log`; reboot and wait up to 600 s for our image. |
| `boot/go8.sh` | Stages the payloads and arms the one-shot boot, from stock. Called by `stage.sh`. |
| `boot/ext4map.py` | Maps a staged file to its eMMC sectors. Called by `go8.sh`. |
| `boot/apstate.sh` | Prints which system answers: `debian`, `stock` or `down`. Both sshds refuse the other's login with the same message, so only a successful login tells them apart. |
| `boot/powercycle.sh` | Cuts and restores the access point's power through the site's `power_off` and `power_on`. |
| `boot/ramoops.sh [lines]` | Reads our kernel's crash records from stock after a failed boot. See [Recovery](#recovery). |
| `boot/wifi-up.sh` | Generates the Wi-Fi configuration; see [Configuration](configuration.md#applying-changes). |
| `boot/lib.sh` | Shared by the others: the site configuration and the SSH logins to both systems. |

Example:

```sh
U6E_AP=ap2 boot/stage.sh images/<id>
U6E_AP=ap2 boot/apstate.sh
```

## Host keys

An image never carries the root filesystem's own SSH host keys, which every image built from it would share.

- **With `ssh_host_key`** in the access point's block, the image carries that Ed25519 key, the same in every image of that access point.
- **Without it**, the image makes new keys at every boot, because it lives in RAM.

With `AP_KNOWN_HOSTS` set, the boot tooling (and the controller's own staging) checks every host key against that file and refuses a key it does not hold. Both systems answer on the same address, so each access point has entries under two aliases:

```text
u6e-ap1 ssh-ed25519 AAAA…          # our image (its ssh_host_key's public half)
u6e-ap1-stock ssh-rsa AAAA…        # each of the stock firmware's keys
```

The alias is `AP_HOSTNAME` for our image and `AP_HOSTNAME-stock` for stock. Without `AP_KNOWN_HOSTS`, no host key is checked.

## Persistent mode

By default every boot into Debian is one-shot: U-Boot disarms the command before starting it, so the next reboot or power cut returns to stock.

With `U6E_PERSIST=1`, the image re-arms its own boot once the management network is reachable, so reboots and power cuts come back into Debian:

1. From 3 minutes after boot, once a minute, `u6e-agent` checks that the gateway answers over ARP.
2. The first time it does, the agent asks for `u6e-arm` (by creating `/run/u6e-agent/arm`, which a path unit watches; the agent may start no unit itself).
3. `u6e-arm.service` rebuilds the boot command from the steps `go8.sh` staged and writes it, retrying every minute until it succeeds.

```mermaid
flowchart LR
  boot["Debian boots<br/>(command disarmed)"] --> check{"Gateway reachable?<br/>(from 3 min, every minute)"}
  check -- "yes, first time<br/>(U6E_PERSIST=1)" --> arm["u6e-arm: boot re-armed"]
  check -- no --> fallback["u6e-fallback: disarm,<br/>save evidence, reboot to stock"]
  arm --> check
```

A persistent image's device tree leaves the U-Boot settings partition writable; every other SPI partition stays read-only, in every image. Each Debian boot in persistent mode writes the 64 KiB U-Boot settings area twice: U-Boot's disarm and `u6e-arm`'s re-arm.

`u6e-arm disarm` hands the next boot to stock by hand.

## Fallback to stock

Every image, persistent or not, falls back to stock when it loses its management network, rather than staying up unreachable:

- When the gateway check fails, the agent asks for `u6e-fallback`.
- `u6e-fallback.service` disarms the boot command, writes a snapshot of the links, addresses, NSS state and the journal's tail into pstore (the kernel's RAM-backed crash store, which survives a warm reboot), and reboots.
- The access point comes back in stock, where `boot/ramoops.sh` reads the evidence.

`u6e-fallback` is retried while the agent keeps asking.

## Recovery

**Return to stock.** In one-shot mode, reboot. In persistent mode, run `u6e-arm disarm` on the access point, then reboot. `boot/stage.sh` does this itself before staging another image.

**Read what happened after a failed boot.** Once stock runs again, `boot/ramoops.sh` reads our kernel's pstore region (ramoops at `0x4e000000`, 1 MiB) through a small static helper it copies to stock's `/tmp` (`boot/memdump.c`), and prints the console log's tail, any oops or panic records, and the snapshot `u6e-fallback` left.

```sh
U6E_AP=ap1 boot/ramoops.sh 200    # the last 200 console lines
```

A power cycle wipes the RAM that pstore lives in, so read it before cutting power. `boot/ramoops.sh` waits up to 5 minutes for stock to answer.

**Boot traces on the eMMC.** Each boot also writes traces to raw eMMC sectors past the last partition, which stock never uses, so they survive the fallback:

| Sector | Content |
|---|---|
| 5000000 | An early marker as soon as the eMMC exists, and the pending jobs and kernel log 120 s later |
| 5001000 | The full boot trace once the system is up (links, addresses, routes, failed units, kernel log) |
| 5010000 | The last radio firmware crash dump, see [Operations](operations.md#radio-firmware-crashes) |

**A hang.** The hardware watchdog resets a hung system, which comes back in stock unless persistent mode re-armed it. Its kernel messages also go out live over netconsole; see [Operations](operations.md#kernel-log-on-the-wire).

**An access point that does not answer at all.** `boot/powercycle.sh` cuts and restores its power through your `power_off` and `power_on` functions. It comes back in stock unless a persistent image had re-armed its boot.
