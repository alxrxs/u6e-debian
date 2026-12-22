#!/bin/bash
# Build whatever the checked-out commits need and boot it on the APs. Run as
# root:
#   ./deploy.sh [<ap>...]      (default: every AP in U6E_APS)
#   FORCE=1 ./deploy.sh ...    (boot even an AP that already runs this build)
#   BOOT=0 ./deploy.sh ...     (build everything, each AP's image included,
#                               but boot nothing: a later run boots it)
# First the source trees (trees.sh: the kernel and backports releases with our
# patch series). Then each step runs only when its inputs changed since it
# last ran (stamps/ records them): the board files ($BLOBS), the kernel
# (kernel/ and config-u6e.sh), the NSS drivers and wireless stack (backports/,
# nss/ and the kernel), the Debian packages of pkg/*/build.sh (their versions)
# and the rootfs (those packages and mkrootfs.sh); the packages and the rootfs
# on the native builder if it answers (arm64 below), and the access point's
# binaries (ap-image.sh's AP_CRATES, only by the toolchain rust-toolchain.toml
# and toolchain.env pin). Then each AP whose running image was built from other
# inputs (stamps/ap-<ap>) gets its image of the current inputs (ap-image.sh:
# the one an earlier run kept under images/, else a new one from
# prep-rootfs.sh), boots it (boot/stage.sh) and must bring its radios up by
# itself; FORCE=1 boots it even on an AP that already runs it. Last, the kept
# images no AP and no rollback needs go (ap-image.sh's prune_images). Sources
# and trees are built as the checkout's owner, the packages and images as
# root. Nothing runs with less than MIN_FREE_GIB free. Logs go to log/.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
. ./site.conf
. ./ap-image.sh
. ./toolchain.env
L=$PWD/log
mkdir -p "$L"
fail() { echo "$*" >&2; exit 1; }
# A build needs room: with less than MIN_FREE_GIB (site.conf, default 15)
# free on this tree's filesystem, nothing is built.
free=$(df -B1 --output=avail . | tail -1 | tr -d ' ')
[ "$free" -ge $(("${MIN_FREE_GIB:-15}" << 30)) ] ||
	fail "only $((free >> 20)) MiB free on $(df --output=target . | tail -1 | tr -d ' '), less than the ${MIN_FREE_GIB:-15} GiB a build may take; free some first (./prune.sh --dry-run lists the kept images the retention rule would remove, ./prune.sh removes them)"
as_owner() { sudo -u "$(stat -c %U .)" "$@"; }
head_of() { git -c safe.directory='*' -C "$1" rev-parse --verify "${2:-HEAD}"; }
# whole <name> <inputs>: stop when a tree or path among the inputs has no
# commit. head_of prints nothing for it, which is also what a stamp never
# written reads as.
whole() {
	case /$2/ in *//*) fail "$1: an input has no commit (git's error is above)" ;; esac
}
# step <name> <inputs> <command>...: run the command unless stamps/<name>
# already records these inputs.
mkdir -p stamps
step() {
	local name=$1 stamp=stamps/$1 inputs=$2
	shift 2
	whole "$name" "$inputs"
	[ "$(cat "$stamp" 2>/dev/null)" = "$inputs" ] && return
	"$@" > "$L/$name.log" 2>&1 || fail "$name: failed, see $L/$name.log"
	echo "$inputs" > "$stamp"
	echo "$name: built"
}
# pkg_version <dir>: the version pkg/<dir>/build.sh gives build-debian.sh.
pkg_version() {
	sed -n 's/^export NAME=[^ ]* VER=\([^ ]*\) DEB=\([^ ]*\) REV=\([^ ]*\)$/\1-\2\3/p' "pkg/$1/build.sh"
}
# arm64 <result> <command> <input>...: run a build that needs arm64 userland
# and leaves <result>. When NATIVE_BUILD ("<ssh login> <OrbStack machine>", an
# Apple silicon Mac) answers, it runs in that machine (OrbStack started and the
# machine created first if need be, within 5 minutes) with the inputs sent and
# the result fetched; else here, under qemu-user, several times slower.
arm64() {
	local result=$1 cmd=$2 mac vm job
	shift 2
	read -r mac vm <<<"${NATIVE_BUILD:-}"
	# A Mac that sleeps or leaves mid-build fails the step within 5 minutes.
	local remote=(ssh -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 "$mac")
	if [ -z "$mac" ] || ! "${remote[@]}" true 2>/dev/null; then
		echo "arm64: no native builder, building under emulation"
		sh -c "$cmd"
		return
	fi
	echo "arm64: building on $mac in $vm"
	local orb='PATH=$PATH:$HOME/.orbstack/bin:/usr/local/bin:/opt/homebrew/bin orb'
	local deps='command -v mmdebstrap > /dev/null || { apt-get update -qq &&
		DEBIAN_FRONTEND=noninteractive apt-get install -qq -y git curl xz-utils ca-certificates dpkg-dev mmdebstrap > /dev/null; }'
	# A machine that does not come up in time (OrbStack can wedge one in
	# "starting") is no builder: the build runs here instead of hanging.
	if ! timeout 300 "${remote[@]}" "$orb status | grep -qx Running || open -ga OrbStack
		for _ in \$(seq 60); do $orb status | grep -qx Running && break; sleep 2; done
		$orb list -q | grep -qx $vm || $orb create -a arm64 debian:trixie $vm
		$orb start $vm && $orb -m $vm -u root sh -c $(printf %q "$deps")"; then
		echo "arm64: $vm on $mac did not come up, building under emulation"
		sh -c "$cmd"
		return
	fi
	job="rm -rf /root/u6e && mkdir /root/u6e && cd /root/u6e && tar -xf - &&
		{ $cmd; } >&2 && tar --xattrs --numeric-owner -cf - $result"
	rm -rf -- "./$result"
	tar -cf - --exclude='*/work' "$@" |
		"${remote[@]}" "$orb -m $vm -u root sh -c $(printf %q "$job")" |
		tar --xattrs --xattrs-include='*' --numeric-owner -xpf -
	local rc="${PIPESTATUS[*]}"
	[ "$rc" = "0 0 0" ] && [ -e "$result" ]
}

as_owner ./trees.sh > "$L/trees.log" 2>&1 || fail "trees: failed, see $L/trees.log"
step board-files "$(head_of "$BLOBS")" as_owner fw/mk-board2.sh
K=$(. kernel/source; echo "$DIR") BP=$(. backports/source; echo "$DIR")
kernel=$(head_of "$K")/$(head_of . HEAD:config-u6e.sh)
step kernel "$kernel" as_owner sh -c "./config-u6e.sh &&
	make -C $K ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- -j$(nproc) Image modules qcom/ipq5018-ubnt-u6-enterprise.dtb"
step nss "$kernel/$(head_of "$BP")/$(head_of . HEAD:nss)" as_owner nss/build.sh

hostapd=$(sed -n 's/.* VER=2:\([^ ]*\).*/\1/p' pkg/hostapd/build.sh)
iproute2=$(pkg_version iproute2-nss)
netlogd=$(pkg_version netlogd)
[ -n "$hostapd" ] && [ -n "$iproute2" ] && [ -n "$netlogd" ] || fail "no package versions in pkg/*/build.sh"
ap_deb=pkg/hostapd/out/hostapd_${hostapd}_arm64.deb
[ -f "$ap_deb" ] || step hostapd "$hostapd" arm64 "$ap_deb" 'rm -rf pkg/hostapd/work && pkg/hostapd/build.sh' pkg/hostapd pkg/fetch-debian.sh
tc_deb=pkg/iproute2-nss/out/iproute2_${iproute2}_arm64.deb
[ -f "$tc_deb" ] || step iproute2 "$iproute2" arm64 "$tc_deb" 'rm -rf pkg/iproute2-nss/work && pkg/iproute2-nss/build.sh' pkg/iproute2-nss pkg/build-debian.sh pkg/fetch-debian.sh
nl_deb=pkg/netlogd/out/systemd-netlogd_${netlogd}_arm64.deb
[ -f "$nl_deb" ] || step netlogd "$netlogd" arm64 "$nl_deb" 'rm -rf pkg/netlogd/work && pkg/netlogd/build.sh' pkg/netlogd pkg/build-debian.sh pkg/fetch-debian.sh
# The rootfs gets exactly the builds pkg/*/build.sh pin: out/ keeps older and
# newer ones (another checkout's), so only these three are sent and named.
step rootfs "$hostapd/$iproute2/$netlogd/$(head_of . HEAD:mkrootfs.sh)" arm64 rootfs \
	"rm -rf rootfs && ./mkrootfs.sh $tc_deb $ap_deb $nl_deb" mkrootfs.sh "$tc_deb" "$ap_deb" "$nl_deb"
# The access point's binaries (ap-image.sh's AP_CRATES): static arm64 ones from
# the cargo workspace, cross-built here (cargo-zigbuild: zig is the C toolchain
# for musl crates such as aws-lc-sys), only by the pinned toolchain: any other
# builds another binary.
export PATH=$PATH:$HOME/.cargo/bin
rust=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
[ "$(rustc --version 2>/dev/null | cut -d' ' -f2)" = "$rust" ] ||
	fail "rustc $rust needed (rust-toolchain.toml, through rustup), found: $(rustc --version 2>&1)"
[ "$(zig version 2>/dev/null)" = "$ZIG_VERSION" ] ||
	fail "zig $ZIG_VERSION needed (toolchain.env), found: $(zig version 2>&1)"
[ "$(cargo-zigbuild --version 2>/dev/null)" = "cargo-zigbuild $CARGO_ZIGBUILD_VERSION" ] ||
	fail "cargo-zigbuild $CARGO_ZIGBUILD_VERSION needed (toolchain.env), found: $(cargo-zigbuild --version 2>&1)"
packages=()
for c in "${AP_CRATES[@]}"; do
	[ -x "target/aarch64-unknown-linux-musl/release/$c" ] || rm -f stamps/agent
	packages+=(-p "$c")
done
agent=
for p in Cargo.toml Cargo.lock .cargo rust-toolchain.toml toolchain.env "${AP_CRATES[@]/#/pkg/}" pkg/u6e-proto; do
	agent+=/$(head_of . "HEAD:$p")
done
step agent "${agent#/}" cargo zigbuild --release --locked --target aarch64-unknown-linux-musl "${packages[@]}"

if [ $# = 0 ]; then
	read -ra aps <<<"$U6E_APS"
	set -- "${aps[@]}"
fi
# What an AP's image is built from: what this repository puts into it
# (ap-image.sh's image_tree), the blobs, the site (site.conf and the root
# logins it names, which site.conf holds only the path of) and the two source
# trees. Not what site.conf's functions print (passphrases, keys,
# certificates) nor the RadSec server's address: after a change of those,
# remove stamps/built-<ap> and run with FORCE=1.
tree=$(image_tree) || fail "image_tree: cannot read this checkout's image inputs"
site=$(cat site.conf "$ROOT_AUTHORIZED_KEYS" | sha256sum | cut -c1-16) ||
	fail "cannot read site.conf or ROOT_AUTHORIZED_KEYS ($ROOT_AUTHORIZED_KEYS)"
image=$tree/$(head_of "$BLOBS")/$site/$(head_of "$K")/$(head_of "$BP")
whole image "$image"
# One deploy of this tree at a time (prune.sh takes the same lock), so two
# never have two APs down at once.
mkdir -p images
exec {lock}<images
flock -n "$lock" ||
	fail "images/ is locked: another deploy or a prune is under way; run again once it is over"
for ap in "$@"; do
	export U6E_AP=$ap
	boot_ap "$ap" "$image"
done
# Only once every AP went through: the images no one needs go.
prune_images
