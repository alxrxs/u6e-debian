#!/bin/bash
# Build Debian's iproute2 with the Qualcomm NSS qdiscs in tc (OpenWrt's
# 400-add-nss-qdisc.patch): out/iproute2_<ver>+nss1_arm64.deb, which
# mkrootfs.sh installs and holds. Run as root, on arm64 or with qemu-user binfmt.
set -euo pipefail
cd "$(dirname "$0")"
export NAME=iproute2 VER=6.15.0 DEB=1 REV=+nss1
../build-debian.sh nss-qdisc.patch \
	"tc: add the Qualcomm NSS qdiscs, from OpenWrt's 400-add-nss-qdisc.patch." \
	20250527T022950Z main/i/iproute2 \
	2558690474d6cdda5e2c4022b520935623ddd41fbf8e936315e3f4314f6f21dd=iproute2_$VER-$DEB.dsc \
	8041854a882583ad5263466736c9c8c68c74b1a35754ab770d23343f947528fb=iproute2_$VER.orig.tar.xz \
	780375193dffeb85f310a918b806f2f4e480f76b815a1f0f1eac5d0488ea1a8f=iproute2_$VER-$DEB.debian.tar.xz
