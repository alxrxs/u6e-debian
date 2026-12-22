#!/bin/bash
# Build a Debian source package with a patch of ours in a clean chroot:
# out/<name>_<version>_arm64.deb in the current directory. Called by the
# build.sh of the packages that need no more than that, as root, on arm64 or
# with qemu-user binfmt.
#   NAME=<source package> VER=<upstream> DEB=<Debian revision> REV=<our suffix> \
#     pkg/build-debian.sh <patch> <changelog line> <fetch-debian.sh's arguments after the directory>...
set -euo pipefail
patch=$1 change=$2
shift 2
src=$NAME-$VER
[ ! -e work ] || { echo "work exists; remove it first" >&2; exit 1; }
mkdir work; mkdir -p out
"$(dirname "$0")/fetch-debian.sh" work "$@"
dpkg-source -x "work/${NAME}_$VER-$DEB.dsc" "work/$src"
cp "$patch" "work/$src/debian/patches/"
echo "$patch" >> "work/$src/debian/patches/series"
{ printf '%s (%s) trixie; urgency=medium\n\n' "$NAME" "$VER-$DEB$REV"
  printf '  * %s\n\n' "$change"
  printf ' -- Andrei-Alexandru Bleortu <me@andrei-z.com>  %s\n\n' "$(date -R)"
  cat "work/$src/debian/changelog"; } > work/changelog
mv work/changelog "work/$src/debian/changelog"
# Build-Depends and its continuation lines.
deps=$(awk '/^Build-Depends:/{f=1; sub(/^Build-Depends:/, ""); print; next} f && /^[ \t]/{print; next} {f=0}' \
	"work/$src/debian/control" | tr ',' '\n' |
	sed 's/[[(<].*//; s/ //g' | grep -vE '^$|^dh-sequence-' | sed 's/^debhelper-compat$/debhelper/' | paste -sd,)
mmdebstrap --variant=buildd --architectures=arm64 --include="$deps" trixie work/chroot http://deb.debian.org/debian
cp -a "work/$src" work/"${NAME}_$VER".orig.tar.* work/chroot/
chroot work/chroot sh -c "cd '/$src' && DEB_BUILD_OPTIONS='nocheck nodoc' dpkg-buildpackage -b -uc -us"
cp "work/chroot/${NAME}_$VER-$DEB${REV}_arm64.deb" out/
rm -rf work
