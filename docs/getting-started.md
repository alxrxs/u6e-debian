# Getting started

How to set up a build machine, gather the inputs and run your first deploy.

**Contents:** [What you need](#what-you-need) · [The pinned toolchain](#the-pinned-toolchain) · [The proprietary files](#the-proprietary-files-blobs) · [First deploy](#first-deploy) · [What deploy.sh does](#what-deploysh-does) · [Images](#images) · [Next steps](#next-steps)

## What you need

- **A build machine**: x86 Linux with root access (`deploy.sh` runs as root and builds the sources as the checkout's owner).
- **Disk space**: `deploy.sh` refuses to start with less than 15 GiB free on the checkout's filesystem (`MIN_FREE_GIB` changes this).
- **SSH access to each access point's stock firmware**: the device-authentication user and password your UniFi controller set, which `site.conf` names.
- **A `site.conf`**: your site's settings, copied from `site.conf.example`. See [Configuration](configuration.md).
- **The proprietary files**: a separate private repository, see [below](#the-proprietary-files-blobs).
- **Optionally, an Apple silicon Mac with OrbStack**, reachable over SSH. The arm64 builds (the Debian packages and the root filesystem) then run there natively, many times faster than under emulation. Set `NATIVE_BUILD` in `site.conf`.

The build machine needs these tools:

| Tool | Used for |
|---|---|
| `aarch64-linux-gnu-` cross compiler | The kernel, the NSS drivers and the wireless stack |
| `arm-linux-gnueabihf-` cross compiler | The 32-bit boot shim and `boot/memdump` |
| `mmdebstrap`, `qemu-user-static` (binfmt) | The Debian packages and root filesystem, when no native builder answers |
| `fdtput` (device-tree-compiler), `zstd`, `cpio` | Packing each image |
| `sshpass` | Logging in to the stock firmware with its password |
| `git`, `curl`, `python3` (3.11 or newer) | Source trees, downloads, the image key and the staging helpers |
| The usual kernel build dependencies | Building Linux |
| `rustup`, `zig`, `cargo-zigbuild` | The agent and its helpers, at the versions below |

## The pinned toolchain

The agent and the controller are built with a pinned toolchain, because another version of any part of it produces a different binary.

| Tool | Version | Pinned by |
|---|---|---|
| Rust | 1.97.1, with the `aarch64-unknown-linux-musl` and `x86_64-unknown-linux-musl` targets, `clippy` and `rustfmt` | `rust-toolchain.toml` |
| zig | 0.17.0 (the official release tarball) | `toolchain.env` |
| cargo-zigbuild | 0.24.0 | `toolchain.env` |

rustup installs the Rust toolchain by itself on the first `cargo` run in the checkout. Install the other two by hand:

```sh
# zig: unpack the official 0.17.0 release tarball and put zig on your PATH
cargo install --locked cargo-zigbuild --version 0.24.0
```

cargo-zigbuild uses zig as the C compiler for the musl builds (the `aws-lc-sys` crate needs one). `deploy.sh` checks all three versions before it builds the agent and stops on any other.

## The proprietary files (`$BLOBS`)

Some files the build needs are not redistributable, so they live in a separate private git repository. `BLOBS` in `site.conf` points to its checkout (for example `../u6e-blobs`).

| Path under `$BLOBS/` | What it is |
|---|---|
| `wifi/firmware/ipq5018-WLAN.HK.2.7.0.1-01744/` | Wi-Fi firmware for the internal 2.4 GHz radio (`q6_fw.*`, `m3_fw.*`) |
| `wifi/firmware/qcn9074-WLAN.HK.2.13-01309/` | Wi-Fi firmware for the 5 GHz and 6 GHz radios (`amss.bin`, `m3.bin`) |
| `wifi/board/linux-firmware/{IPQ5018,QCN9074}/` | Board data (calibration tables) from linux-firmware |
| `wifi/board/stock-a654/` | Board data for this model, taken from the stock firmware |
| `bt/firmware/` | Bluetooth firmware (`bt_fw_patch.*`, `mpnv10.bin`), taken from the stock firmware |

The build records the commit of the `$BLOBS` checkout, so a new commit there rebuilds the board files and the images.

The NSS firmware is not among these: the build downloads it and checks it against a pinned checksum (see [NSS drivers](components/nss.md)).

## First deploy

1. Copy the template and fill it in. [Configuration](configuration.md) explains every setting.

   ```sh
   cp site.conf.example site.conf
   ```

2. Make sure each access point runs its stock firmware and answers SSH on its management address with the stock login.

3. Build everything and boot every access point listed in `U6E_APS`:

   ```sh
   sudo ./deploy.sh
   ```

4. Follow the progress on the terminal; each step writes its log to `log/<step>.log`.

Other forms:

```sh
sudo ./deploy.sh ap1 ap2          # only the named access points
sudo BOOT=0 ./deploy.sh           # build every image but boot none; a later run boots the same images
sudo FORCE=1 ./deploy.sh ap1      # boot ap1 again even though it already runs the current build
```

The first run downloads the kernel, the wireless stack, the NSS sources and firmware, and the Debian package sources, so it takes a while. Later runs rebuild only what changed.

## What deploy.sh does

`deploy.sh` runs these steps in order. Each step after the first runs only when its inputs changed since it last ran: the inputs are recorded in `stamps/<step>`, and the logs go to `log/`.

```mermaid
flowchart TD
  trees["trees.sh<br/>kernel + backports trees"] --> board["fw/mk-board2.sh<br/>board data"]
  board --> kernel["config-u6e.sh + make<br/>kernel"]
  kernel --> nss["nss/build.sh<br/>NSS drivers, wireless stack, NSS firmware"]
  nss --> pkgs["pkg/*/build.sh<br/>hostapd, iproute2, systemd-netlogd (arm64)"]
  pkgs --> rootfs["mkrootfs.sh<br/>Debian root filesystem (arm64)"]
  rootfs --> agent["cargo zigbuild<br/>u6e-agent and helpers"]
  agent --> image["prep-rootfs.sh<br/>one image per access point"]
  image --> stage["boot/stage.sh<br/>boot it, wait for three radios"]
  stage --> prune["prune-images.py<br/>drop images nothing needs"]
```

| # | Step | What it does | Rebuilt when |
|---|---|---|---|
| 1 | `trees.sh` | Prepares the kernel and wireless-stack source trees from the release plus our patches (see [Development](development.md#sources-as-release-plus-patches)) | Always run; it skips a tree whose series is unchanged |
| 2 | `fw/mk-board2.sh` | Assembles each radio's `board-2.bin` | The `$BLOBS` commit changes |
| 3 | `config-u6e.sh`, `make` | Configures and builds the kernel, its modules and the device tree | The kernel tree or `config-u6e.sh` changes |
| 4 | `nss/build.sh` | Builds the NSS drivers, `u6e-pcc` and the wireless stack, and fetches the NSS firmware | The kernel, the backports tree or `nss/` changes |
| 5 | `pkg/hostapd/build.sh` | Builds hostapd as a Debian package | Its pinned version changes |
| 6 | `pkg/iproute2-nss/build.sh` | Builds `iproute2` with the NSS qdiscs in `tc` | Its pinned version changes |
| 7 | `pkg/netlogd/build.sh` | Builds `systemd-netlogd` with its rotation fix | Its pinned version changes |
| 8 | `mkrootfs.sh` | Creates the Debian root filesystem | A package version or `mkrootfs.sh` changes |
| 9 | `cargo zigbuild` | Builds `u6e-agent`, `u6e-spectral`, `u6e-guard`, `u6e-shaper`, `u6e-capture` and `u6e-qos` as static arm64 binaries | The workspace files, the toolchain pins or any of their packages change |
| 10 | `prep-rootfs.sh`, `boot/stage.sh` | Builds each access point's image if needed, boots it and waits until all three radios are up | The access point runs an image of other inputs |
| 11 | `prune-images.py` | Removes the kept images nothing needs | After every access point went through |

Steps 5 to 8 need arm64 userland. They run on the native builder when `NATIVE_BUILD` answers (OrbStack and the build machine are started if needed, within 5 minutes), and here under `qemu-user` otherwise.

### Which access points are booted

An image's inputs are: the parts of this repository that go into an image (the list `IMAGE_PATHS` in `ap-image.sh`, plus the `Cargo.lock` entries of the agent and its helpers alone), the `$BLOBS` commit, `site.conf` with the root logins it names (`ROOT_AUTHORIZED_KEYS`) and the two source trees.

What `site.conf`'s functions print (passphrases, keys, certificates) and the RadSec server's address are not among them, so a change of only those boots nothing: delete `stamps/built-<ap>` and run `FORCE=1 ./deploy.sh <ap>`.

For each access point, `deploy.sh` compares these inputs with those of the image it runs (`stamps/ap-<ap>`):

- **Same inputs**: the access point is left alone, unless `FORCE=1`.
- **Other inputs**: it boots the image already built for these inputs if it is still kept (`stamps/built-<ap>`), else `prep-rootfs.sh` builds a new one. Delete `stamps/built-<ap>` to force a fresh build.
- **`BOOT=0`**: each image is built and kept but not booted, so the access points keep running until a later run boots that same image.

A change to the documentation, the tests, the controller or the agent's tests changes no image input, so it reboots no access point.

Before the first access point, `deploy.sh` takes a lock on `images/` (which `prune.sh` takes too) and refuses to go on while another holds it, so two deploys of one tree never have two access points down at once.

A site whose controller rolls images out builds with `BOOT=0` and hands each image to the controller (`u6e-controller image add`), which then stages it itself. `deploy.sh` and the controller do not know about each other's stagings, so boot a site's access points through one of them only. See [The controller](controller.md#image-rollouts).

## Images

Every image is kept in `images/<time>-<kernel>-<backports>-<ap>/` (the build time in UTC; about 85 MB) with a `MANIFEST` of versions and checksums, so an earlier build can be booted again without rebuilding. An image holds four files: `shim.bin`, `Image`, `u6e.dtb` and `u6e.initrd`.

The image itself carries its name, its build time (`built_ms:`, milliseconds since the epoch) and the same versions in `/etc/u6e-image`. Retention and pruning are described in [Operations](operations.md#image-retention-and-pruning).

To boot a kept image by hand:

```sh
U6E_AP=ap1 boot/stage.sh images/<id>
```

## Next steps

- [Configuration](configuration.md) for every setting, including the controller keys.
- [Booting](booting.md) to understand staging, persistent mode and recovery.
- [Operations](operations.md) for day-to-day running.
