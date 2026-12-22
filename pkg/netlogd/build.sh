#!/bin/bash
# Build Debian's systemd-netlogd with the journal-rotation fix (the patch's
# header says what and why): out/systemd-netlogd_<ver>+u6e1_arm64.deb, which
# mkrootfs.sh installs and holds. Run as root, on arm64 or with qemu-user binfmt.
set -euo pipefail
cd "$(dirname "$0")"
export NAME=systemd-netlogd VER=1.4.4 DEB=1 REV=+u6e1
../build-debian.sh journal-rotation-cursor.patch \
	"Keep the last cursor when the current entry was rotated away." \
	20250216T205656Z main/s/systemd-netlogd \
	51fbb0eaeaaa68ef6b80b01049200e8d93c7765a378e1d920a186bf14f44acf4=systemd-netlogd_$VER-$DEB.dsc \
	041144dbc3196d657fba494a288dee7afcef8719a0c5c2573086f77cabff986a=systemd-netlogd_$VER.orig.tar.gz \
	dee0e6cb2793bcfaa2c46c6eda03f8d805e37c7bb8bde08f95005ba80b33c6b4=systemd-netlogd_$VER-$DEB.debian.tar.xz
