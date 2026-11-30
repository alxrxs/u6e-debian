#!/bin/bash
# Bootstrap the Debian trixie (arm64) root filesystem the images are built
# from: mkrootfs.sh <iproute2.deb> <hostapd.deb> <systemd-netlogd.deb> ->
# rootfs/ (deploy.sh names the builds pkg/*/build.sh pin). Run as root, on
# arm64 or with qemu-user binfmt.
# prep-rootfs.sh then adds the kernel, the firmware and the AP's configuration.
# iproute2 comes from pkg/iproute2-nss (tc with the NSS qdiscs), hostapd from
# pkg/hostapd (pinned upstream main, every feature) and systemd-netlogd from
# pkg/netlogd (the journal-rotation fix), all held so apt cannot swap them for
# Debian's; hostapd's own unit stays off, since u6e-wifi.service
# (prep-rootfs.sh) runs hostapd. The image lives in RAM: dpkg leaves out the
# documentation (but the copyright files), manual pages and translations.
# shellcheck disable=SC2016 # each mmdebstrap hook gets the chroot as its own $1
set -euo pipefail
cd "$(dirname "$0")"
[ ! -e rootfs ] || { echo "rootfs exists; remove it first" >&2; exit 1; }
[ $# = 3 ] && [ -f "$1" ] && [ -f "$2" ] && [ -f "$3" ] ||
	{ echo "usage: $0 <iproute2.deb> <hostapd.deb> <systemd-netlogd.deb>" >&2; exit 2; }
tc=$1 ap=$2 nl=$3
# apt inside the chroot cannot see host paths: copy the packages in.
mmdebstrap --variant=minbase --architectures=arm64 --components=main,non-free-firmware \
	--dpkgopt='path-exclude=/usr/share/doc/*' --dpkgopt='path-include=/usr/share/doc/*/copyright' \
	--dpkgopt='path-exclude=/usr/share/man/*' --dpkgopt='path-exclude=/usr/share/info/*' \
	--dpkgopt='path-exclude=/usr/share/locale/*' --dpkgopt='path-include=/usr/share/locale/locale.alias' \
	--customize-hook="mkdir -p \"\$1/tmp/u6e-debs\"" \
	--customize-hook="copy-in $PWD/$tc $PWD/$ap $PWD/$nl /tmp/u6e-debs" \
	--customize-hook='chroot "$1" sh -c "apt-get install -y /tmp/u6e-debs/*.deb && rm -r /tmp/u6e-debs"' \
	--customize-hook='chroot "$1" apt-mark hold iproute2 hostapd systemd-netlogd' \
	--include=systemd-sysv,udev,kmod,procps,iproute2,iputils-ping,less,vim-tiny,tzdata,ca-certificates \
	--include=openssh-server,systemd-timesyncd,ethtool,pciutils,mmc-utils,mtd-utils,nftables,tcpdump,iperf3 \
	--include=iw,hostapd,wireless-regdb,firmware-atheros,qrtr-tools,libubootenv-tool,fastfetch,bluez \
	--include=systemd-netlogd \
	--customize-hook='chroot "$1" systemctl disable hostapd' \
	trixie rootfs http://deb.debian.org/debian
