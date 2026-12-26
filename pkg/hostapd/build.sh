#!/bin/bash
# Build hostapd from a pinned upstream main commit (newer than the 2.12
# release: AP-side Wi-Fi QoS Management, the 2026-5 RADIUS fix) as a Debian
# package, from Debian's newest packaging (wpa 2.11-2, experimental) with
# every hostapd feature built in: out/hostapd_<ver>_arm64.deb, which
# mkrootfs.sh installs and holds. Run as root, on arm64 or with qemu-user binfmt.
set -euo pipefail
cd "$(dirname "$0")"
REV=5b156e272a0266ca6be0f394192bad42b0ff176c  # hostap main, 2026-10-01
UP=2.13~git20261001 DEBVER=2.11-2 VER=2:2.13~git20261001-0+u6e46
[ ! -e work ] || { echo "work exists; remove it first" >&2; exit 1; }
mkdir work; mkdir -p out
git clone -q https://w1.fi/hostap.git work/src
git -C work/src archive --prefix=wpa-$UP/ "$REV" | xz > work/wpa_$UP.orig.tar.xz
tar -xJf work/wpa_$UP.orig.tar.xz -C work
../fetch-debian.sh work 20260216T203826Z main/w/wpa \
	3e695e586bdcd8c708aebfc87a327559d9faf6d2f2e7f673548c0710a9a368bc=wpa_$DEBVER.debian.tar.xz
tar -xJf work/wpa_$DEBVER.debian.tar.xz -C work/wpa-$UP
D=work/wpa-$UP/debian
# Fixed upstream since 2.11 (the CVE, extra-IEs and sae_pk_gen ones differently), or wpa_supplicant-only
# unit changes this package does not ship.
sed -i '/^Bump-DEFAULT_BSS_MAX_COUNT-to-1000.patch$/d; /^CVE-2024-5290-lib_engine_trusted_path.patch$/d;
	/^upstream-fixes\/0001-nl80211-add-extra-ies-only-if-allowed-by-driver.patch$/d;
	/^0014-sae_pk_gen-needs-random_get_bytes-wpa_key_mgmt_txt-w.patch$/d;
	/^systemd-add-reload-support.patch$/d; /^wpa_service_netdev.patch$/d' $D/patches/series
# Our patches, in the order they apply; docs/components/hostapd.md says what each does, its message also why. Four are
# upstream's, newer than REV: eapol-logoff-restart (77d1229c5), ft-pmf-separate-sm (2c5e9972e),
# ft-pmf-sa-query (8254a37a0) and gtk-rekey-defer (6be3d1e31).
for p in no-pri-sec-switch-option rnr-6ghz-psd \
	btm-query-candidates rrm-link-measurement-responder dscp-policy-fixes \
	nr-mobility-domain esp-element anqp-neighbor-report fils-req-params-length \
	oce-ap-probe-handling oce-tx-power-ip-subnet \
	oce-colocated-rnr-ap-channel-report oce-rssi-reject-single-ie \
	mbo-cell-pref-optional wmm-downlink-medium-time \
	openssl-keep-pending-tls-data radius-tls-stream-framing \
	rnr-member-colocated-6ghz-ess mbssid-nontx-mde vlan-br-port-attrs \
	sa-query-replace-assoc nl80211-sta-dump-mac bss-load-unchanged nl80211-sta-vlan-get \
	nl80211-spurious-link-id assoc-resp-implicit-ack ft-pmksa-xxkey openssl-pkcs11-on-demand \
	roam-prune wpa-deny-ptk0-ptk-valid mbssid-aid-pool vlan-offload-8021q ft-iface \
	nr-ftm-responder fils-discovery-mbssid-present esp-probe-resp-only default-vlanid vlan-fdb-unpin \
	eapol-logoff-restart nl80211-get-tsf time-adv-tsf mscs-scs vlan-file-keep \
	dscp-policy-length sa-query-disassoc ft-delete-superseded-keys \
	ft-first-sta-group-init ft-first-sta-group-init-test vlan-first-sta-group-init ft-mbssid-bigtk \
	ft-refused-sta-keys ft-eap-reauth-new-assoc ft-eap-rekey-failed ft-eap-reauth-r0kh ft-rrb-lifetime-cap \
	ft-key-lifetime-remaining eap-reauth-key-lifetime eap-reauth-cached-keys eap-reauth-key-lifetime-test \
	ft-eap-reauth-test-wait \
	group-key-link-up group-key-link-up-test group-rekey-sta-freed group-rekey-sta-freed-test \
	ft-pmf-separate-sm ft-pmf-sa-query gtk-rekey-defer \
	group-rekey-overlap vlan-igtk mgmt-group-keys-delay \
	eap-authorized-after-tk radius-abandoned-exchange eap-restart-new-assoc; do
	cp $p.patch $D/patches/
	echo $p.patch >> $D/patches/series
done
cat hostapd.config >> $D/config/hostapd/linux
# nodoc installs no examples, which this rule's glob assumes.
sed -i 's#^\tsed -e .s="includes.h"#\t-sed -e \x27s="includes.h"#' $D/rules
sed -i '/^CONFIG_TESTING_OPTIONS=y$/d' $D/config/hostapd/linux
{ printf 'wpa (%s) experimental; urgency=medium\n\n' "$VER"
  printf '  * hostapd from upstream main %s with every hostapd feature built in\n' "${REV:0:9}"
  printf '    (hostapd.config); no testing options.\n\n'
  printf ' -- Andrei-Alexandru Bleortu <me@andrei-z.com>  %s\n\n' "$(date -R)"
  cat $D/changelog; } > work/changelog
mv work/changelog $D/changelog
# Build-Depends and its continuation lines, without the GUI/doc-only ones;
# first of any alternatives.
deps=$(awk '/^Build-Depends:/{f=1; sub(/^Build-Depends:/, ""); print; next} f && /^[ \t]/{print; next} {f=0}' $D/control |
	tr ',' '\n' | grep -v '<!pkg.wpa.nogui>\|<!nodoc>' | sed 's/|.*//; s/[[(<].*//; s/ //g' |
	grep -vE '^$|^dh-sequence-' | sed 's/^debhelper-compat$/debhelper/' | paste -sd,)
mmdebstrap --variant=buildd --architectures=arm64 --include="$deps,dh-sequence-installsysusers,libsqlite3-dev" \
	trixie work/chroot http://deb.debian.org/debian
cp -a work/wpa-$UP work/wpa_$UP.orig.tar.xz work/chroot/
chroot work/chroot sh -c "cd /wpa-$UP && DEB_BUILD_PROFILES='pkg.wpa.nogui noudeb nodoc' \
	DEB_BUILD_OPTIONS='nocheck nodoc' dpkg-buildpackage -b -uc -us"
cp work/chroot/hostapd_${VER#2:}_arm64.deb out/
rm -rf work
