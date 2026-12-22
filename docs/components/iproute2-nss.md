# iproute2 with NSS qdiscs

Debian's `iproute2`, rebuilt so that `tc` can configure the NSS processor's own queueing disciplines.

## What it adds

OpenWrt's `400-add-nss-qdisc.patch` (`pkg/iproute2-nss/nss-qdisc.patch`) teaches `tc` the NSS qdiscs: `nsshtb`, `nsstbl`, `nssprio`, `nssbf`, `nsswrr`, `nsswfq`, `nssfq`, `nsscodel`, `nssred`, `nsswred`, `nssfifo`, `nsspfifo`, `nssbfifo` and `nssblackhole`. The kernel side is `qca-nss-qdisc` from the NSS clients (see [NSS drivers](nss.md)).

[u6e-shaper](../../pkg/u6e-shaper/README.md) uses `nsshtb` trees for the controller's rate limits.

## The build

`pkg/iproute2-nss/build.sh` builds `pkg/iproute2-nss/out/iproute2_<version>+nss1_arm64.deb`, which `mkrootfs.sh` installs and holds. It runs as root, on arm64 or with qemu-user binfmt.

| Input | Value |
|---|---|
| Source | Debian's `iproute2` 6.15.0-1, fetched from snapshot.debian.org and checked against each file's SHA-256 |
| Package version | `6.15.0-1+nss1` |
| Build options | `nocheck nodoc` |

To build a new version, change `VER` and `DEB` (and the checksums), or `REV` for a change to the patch, in the script; `deploy.sh` rebuilds when the version changes.
