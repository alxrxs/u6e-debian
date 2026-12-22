# Development

How the sources are kept, how to change each part, and the conventions the repository follows.

**Contents:** [Where things live](#where-things-live) · [Sources as release plus patches](#sources-as-release-plus-patches) · [Changing the kernel or the wireless stack](#changing-the-kernel-or-the-wireless-stack) · [Changing the Debian packages](#changing-the-debian-packages) · [The root filesystem and the images](#the-root-filesystem-and-the-images) · [The cargo workspace](#the-cargo-workspace) · [Build steps and stamps](#build-steps-and-stamps) · [Conventions](#conventions) · [Documentation](#documentation)

## Where things live

| To change | Edit | Then |
|---|---|---|
| The kernel | A commit in `linux-7.2.8/`, exported to `kernel/patches/` | `./export.sh kernel` |
| The kernel configuration | `config-u6e.sh` | |
| The wireless stack (cfg80211, mac80211, ath11k) | A commit in `backports-7.2/`, exported to `backports/patches/` | `./export.sh backports` |
| The NSS drivers, ECM, the NSS firmware | `nss/sources.txt`, `nss/patches/<package>/`, `nss/build.sh` | See [NSS drivers](components/nss.md#changing-the-nss-sources) |
| hostapd | `pkg/hostapd/*.patch` and the list in `pkg/hostapd/build.sh` | Bump the package version |
| `tc`, `systemd-netlogd` | `pkg/iproute2-nss/`, `pkg/netlogd/` | Bump the package version |
| The Debian system | `mkrootfs.sh` (packages), `prep-rootfs.sh` (units, configuration) | |
| The Wi-Fi configuration | `boot/wifi-up.sh` | |
| The agent, the helpers, the controller | `pkg/u6e-*/` | |
| The boot path | `shim/`, `boot/` | |

## Sources as release plus patches

The kernel and the wireless stack are kept as a download address plus a series of patches, not as copies of the upstream code:

| Series | Release (`<series>/source`) | Patches |
|---|---|---|
| `kernel/` | Linux 7.2.8 from kernel.org | 126 in `kernel/patches/`: board support for the IPQ5018 and the U6 Enterprise, NSS hooks, remoteproc, ath11k, Bluetooth |
| `backports/` | OpenWrt's backports of the Linux 7.2 wireless stack | 207 in `backports/patches/`: NSS Wi-Fi offload for ath11k and fixes to ath11k and mac80211 |

Each `source` file names the release's URL and SHA-256, and the identity and date of the base commit.

**`./trees.sh [kernel|backports]...`** (default both) builds the working trees `linux-7.2.8/` and `backports-7.2/`:

1. It downloads the release into `dl/` (once) and checks its SHA-256.
2. It unpacks it, commits it as the base with a fixed author, date and committer, and applies the patches with `git am`, each commit dated by its author date.
3. Identities and dates are fixed, so a series always gives the same commit IDs.
4. A tree is rebuilt only when its series changed, and never while it holds work not yet exported: `trees.sh` refuses and leaves it alone. A tree whose series did not apply in full (a patch that conflicts with a new release) is left for you to finish with `git am --continue` and export, or to remove.

**`./export.sh kernel|backports`** turns the commits in a tree back into its series: every commit after the base becomes `<series>/patches/NNNN-*.patch` (the old files are replaced, and subjects carry no `[PATCH n/m]` numbering, so a new commit changes only its own file). It refuses while the tree has uncommitted changes or is in the middle of a `git am` or rebase.

Patches keep their original authors and licences.

## Changing the kernel or the wireless stack

```sh
./trees.sh kernel                 # make sure the tree matches the series
cd linux-7.2.8
# edit, then commit with a message that says what and why
git commit -a
cd ..
./export.sh kernel                # back into kernel/patches/
git add kernel/patches            # commit the series in this repository
```

To change an existing patch, edit its commit in the tree (an interactive rebase in the tree, for example) and export again. Every exported tree change is an image input, so the next `deploy.sh` rebuilds and boots every access point.

The kernel configuration is `config-u6e.sh`: arm64 `defconfig` plus the IPQ5018 platform, Ethernet, PCIe, the NSS hooks, watchdog, netfilter and the modules the image loads. The device tree is `qcom/ipq5018-ubnt-u6-enterprise.dtb`. The kernel's own cfg80211 and mac80211 are not used; the wireless stack comes from the backports build in `nss/build.sh`.

## Changing the Debian packages

hostapd, `iproute2` and `systemd-netlogd` are Debian source packages, fetched by `pkg/fetch-debian.sh` from snapshot.debian.org at a pinned time and checked against their SHA-256 (the snapshot keeps every file the archive had). Each `build.sh` adds our patches and builds in a clean `mmdebstrap` chroot; those of `iproute2` and `systemd-netlogd`, one patch each, do it through `pkg/build-debian.sh`.

To add a hostapd patch:

1. Write it against the pinned upstream commit (`REV`), with a message that says what and why.
2. Add its name to the list in `pkg/hostapd/build.sh`.
3. Bump the package version (`VER`, the `+u6eNN` suffix), since `deploy.sh` rebuilds a package when its version changes.

See [hostapd](components/hostapd.md) for the current series.

## The root filesystem and the images

`mkrootfs.sh` bootstraps a minimal Debian trixie (arm64) with the packages the access point uses and installs our three packages, held so apt cannot replace them. Documentation, manual pages and translations are left out, since the image lives in RAM.

`prep-rootfs.sh` turns it into one access point's image:

- host name, root's authorized key, SSH host key, serial console;
- networking (the management VLAN, the client VLAN bridges, the uplink named `lan`);
- every unit: boot traces, watchdog, netconsole, LED, journal forwarding, time (chronyd), Wi-Fi, the agent and its helpers with their sandboxes, `u6e-arm` and `u6e-fallback`, calibration, Bluetooth, crash dumps, NSS start-up;
- firmware and board data, and only the kernel modules the access point uses (the closure of a fixed list and the NSS and wireless modules);
- `/etc/u6e-image`, then a reproducible zstd initrd, the kernel, the shim and the device tree, kept under `images/` with a `MANIFEST`.

`prep-rootfs.sh` is the place to look for how any service on the access point is started and sandboxed.

## The cargo workspace

| Member | Builds | Runs on |
|---|---|---|
| [`u6e-proto`](../pkg/u6e-proto/README.md) | Library | Both |
| [`u6e-agent`](../pkg/u6e-agent/README.md) | `u6e-agent` | Access point |
| [`u6e-spectral`](../pkg/u6e-spectral/README.md) | `u6e-spectral` | Access point |
| [`u6e-guard`](../pkg/u6e-guard/README.md) | `u6e-guard` | Access point |
| [`u6e-shaper`](../pkg/u6e-shaper/README.md) | `u6e-shaper` | Access point |
| [`u6e-capture`](../pkg/u6e-capture/README.md) | `u6e-capture` | Access point |
| [`u6e-qos`](../pkg/u6e-qos/README.md) | `u6e-qos` | Access point |
| [`u6e-git`](../pkg/u6e-git/README.md) | Library | Controller |
| [`u6e-controller`](../pkg/u6e-controller/README.md) | `u6e-controller` | Controller host |

Every member is edition 2024 and GPL-2.0-only. The release profile optimizes for size (`opt-level = "s"`), with LTO, one codegen unit, `panic = "abort"` and stripped symbols. The access point's binaries are static `aarch64-unknown-linux-musl` builds, linked by `rust-lld`, with zig as the C compiler through cargo-zigbuild (see [the pinned toolchain](getting-started.md#the-pinned-toolchain)):

```sh
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl \
  -p u6e-agent -p u6e-spectral -p u6e-guard -p u6e-shaper -p u6e-capture -p u6e-qos
```

Day to day, on the build machine:

```sh
cargo test --workspace            # unit and offline tests; privileged ones skip themselves
cargo clippy --workspace --all-targets
cargo fmt --all
cargo run -p u6e-controller --example replay   # the controller UI with simulated access points
```

See [Testing](testing.md) for what the tests cover and which need privileges.

## Build steps and stamps

[Getting started](getting-started.md#what-deploysh-does) lists `deploy.sh`'s steps. Two keys decide what is rebuilt:

- **Step stamps** (`stamps/<step>`): each step's inputs (commit IDs of trees and paths, package versions). A step runs only when they changed.
- **The image key** (`ap-image.sh`'s `image_tree`): a hash of the paths in `IMAGE_PATHS` at `HEAD` and of the `Cargo.lock` entries of the access point's binaries and their dependencies. Together with the `$BLOBS` commit, `site.conf` with the root logins it names (`ROOT_AUTHORIZED_KEYS`) and the two trees, it decides whether an access point needs a new image.

The keys are computed from committed content (`HEAD`), so commit a change before deploying it.

**A new input of the image goes into `IMAGE_PATHS`.** Otherwise a change to it would not reach the access points. Conversely, files under a listed directory change the key: that is why the component pages for `pkg/hostapd`, `pkg/iproute2-nss`, `pkg/netlogd` and `nss` live under `docs/components/` rather than beside the code. `test/ap-image.sh` checks which changes move the key.

## Conventions

These are the conventions the code follows:

- **Shell scripts** are bash or POSIX sh with `set -euo pipefail` (or `set -eu`), carry a header comment saying what the script does and how to run it, and are written for shellcheck (its directives are in the files).
- **Comments say why**, not what: a value, an order or a workaround is explained where it is not obvious.
- **Every bound is a named constant** in the Rust code, with a comment, and every list, table or queue that a peer or a client can grow is bounded.
- **Least privilege.** Each root helper does one thing for the agent, on a socket only the agent's group may open, in a systemd sandbox set to its most restrictive, with a comment for each relaxation its work needs. `test/helper-units.sh` checks that the sandboxes start.
- **Crash safety.** Files are written beside the old one and renamed over it; state that must be restored (offload, shaping) is written down before it is changed.
- **The wire format is pinned.** A message change bumps `PROTOCOL` and writes a new golden file; see [u6e-proto](../pkg/u6e-proto/README.md#changing-the-protocol).
- **Patches** keep their authors, say what and why in their message, and are written for upstream submission where they apply upstream.
- **Public repository.** Nothing site-specific is committed: `site.conf` stays local, test fixtures are recorded with MACs, addresses and SSIDs replaced (`02:00:00:00:00:NN`, `192.0.2.0/24`, `2001:db8::/64`, `ssid-a`), and examples use documentation addresses and `example.org` names.
- **Reproducibility.** Downloads are pinned by checksum, toolchains by version, trees by fixed commit identities, and the initrd is packed reproducibly.

## Documentation

| Where | What |
|---|---|
| `README.md` | The landing page |
| `docs/*.md` | Guides, one per concern |
| `pkg/<crate>/README.md` | The reference for each Rust crate |
| `docs/components/*.md` | The reference for components whose directory is an image input |

Documentation describes the code as it is now. Each paragraph or list item is one line, links are relative, and examples use neutral names (`ap1`, `192.0.2.x`, `example.org`, VLAN 10 and 20).
