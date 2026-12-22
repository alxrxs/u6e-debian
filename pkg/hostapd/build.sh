#!/bin/bash
# Build hostapd from a pinned upstream main commit (newer than the 2.12
# release: AP-side Wi-Fi QoS Management, the 2026-5 RADIUS fix) as a Debian
# package, from Debian's newest packaging (wpa 2.11-2, experimental) with
# every hostapd feature built in: out/hostapd_<ver>_arm64.deb, which
# mkrootfs.sh installs and holds. Run as root, on arm64 or with qemu-user binfmt.
set -euo pipefail
cd "$(dirname "$0")"
REV=5b156e272a0266ca6be0f394192bad42b0ff176c  # hostap main, 2026-10-01
UP=2.13~git20261001 DEBVER=2.11-2 VER=2:2.13~git20261001-0+u6e35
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
# Ours, for upstream (each patch's message says what and why): no_pri_sec_switch, RNR 6 GHz PSD, BSS TM Query candidates
# (the ones a STA proposes first), Link Measurement responder, DSCP policy
# fixes, the Mobility Domain bit, the
# ESP element, the Neighbor Report ANQP-element (with the SSIDs of all
# co-located 6 GHz BSSs), FILS Request Parameters
# parsing, and OCE AP: probe handling, Transmit Power and IP Subnet attributes,
# co-located RNR and AP Channel Report, and a single MBO-OCE element on RSSI
# rejection; the BTM cellular preference only for cellular STAs; a zero
# Medium Time for downlink TSPECs; and RADIUS/TLS with several messages in
# flight (OpenSSL keeps pending records, the client frames the stream); and
# member_of_colocated_6ghz_ess for the RNR/Neighbor Report subfield that lets
# STAs skip 6 GHz scans; and a Multiple BSSID set's nontransmitted BSSs
# carrying their own Mobility Domain element, which FT needs; the bridge
# port parameters (bridge_hairpin) on dynamic VLAN interfaces too; and a
# STA returning after the SA Query timed out (it left by FT, say) starting a
# new association instead of being refused or disconnected as a rekey; and
# station reads using only the requested STA of a station dump, which a
# kernel without NL80211_ATTR_STA_DUMP_LINK_STATS returns whole; and a STA
# joining during a group rekey getting the group keys in use, then the new
# ones; the BSS Load refresh updating the Beacon frame only when the
# element changes; a STA on an AP_VLAN interface read with a get, which
# such a dump leaves out; unexpected-frame events of a non-MLD BSS no longer
# dropped as coming from an unknown link; a Class 3 frame completing an
# association whose (Re)Association Response frame lost its ACK; and an FT
# 4-way handshake keeping the key it took from a PMKSA cache entry, which a
# STA returning to its stale association replaced mid-handshake; and the
# optional PKCS#11 provider loaded only for a connection that uses it; and a
# STA that associated with another AP of the ESS removed when that AP's
# Layer 2 Update frame arrives from the distribution system; and a PTK0
# rekey refused only for a STA that has a PTK, not one (re)associating
# before its first 4-way handshake; and a Multiple BSSID set's AIDs released
# into the pool they came from, which gave a new STA the AID of a STA still
# associated; and with a driver that offloads VLANs, a VLAN's interface an
# 802.1Q one on the BSS interface, a STA bound and a VLAN's group key
# installed on the BSS interface with the VLAN ID, so the driver separates
# the VLANs itself, and each STA pinned in its VLAN's bridge, which floods
# no unicast to such an interface, a STA that moves to another port of the
# bridge removed from its old one first (so the NSS connection manager drops
# its offloaded connections); and the interface FT's frames to other
# APs (RRB, the FT OUI frames) use set by ft_iface, which a BSS in no bridge
# needs to roam between APs; and the FTM bit in the own neighbor report of
# an FTM responder; the Multiple BSSIDs Presence Indicator in the FILS
# Discovery frames of a Multiple BSSID set; and esp=2, the ESP element in
# Probe Response frames only, for firmware that replaces it in beacons; and
# default_vlanid, the VLAN of a STA that gets none from RADIUS or a password
# (an open or OWE BSS's); and the TSF timer of a BSS read with the time it
# was read (NL80211_ATTR_TSF, which our backports series adds), from which
# the Time Advertisement element is built: the UTC time at which the TSF
# timer was 0 and its error, sent and its capability advertised only together
# with the Time Zone element; and MSCS and SCS on an AP, each request checked,
# answered and kept per STA, a STA's classification applied by the service on
# qos_mgmt_socket, asked one line at a time without hostapd waiting, a request
# answered within 0.5 s and the service told again what the STA has when it
# may hold something else, and MSCS asked for in a (Re)Association Request
# accepted without the service, which is asked once the STA is authorized and
# whose refusal cancels it; and the VLANs of vlan_file kept over a DISABLE and
# ENABLE, which had put a STA's VLAN in a bridge of its own; and a DSCP policy
# that does not fit in its element refused; and a protected Disassociation
# frame, within the old association, when one is accepted after the SA Query
# timed out; and a STA's PMK-R0 and PMK-R1 from before its latest full
# authentication deleted.
# Upstream commits newer than REV, unchanged: 77d1229c5 (eapol-logoff-restart),
# an EAPOL authenticator that stayed stopped after an EAPOL-Logoff when the STA
# associated again before its STA entry was removed.
for p in no-pri-sec-switch-option rnr-6ghz-psd \
	btm-query-candidates rrm-link-measurement-responder dscp-policy-fixes \
	nr-mobility-domain esp-element anqp-neighbor-report fils-req-params-length \
	oce-ap-probe-handling oce-tx-power-ip-subnet \
	oce-colocated-rnr-ap-channel-report oce-rssi-reject-single-ie \
	mbo-cell-pref-optional wmm-downlink-medium-time \
	openssl-keep-pending-tls-data radius-tls-stream-framing \
	rnr-member-colocated-6ghz-ess mbssid-nontx-mde vlan-br-port-attrs \
	sa-query-replace-assoc nl80211-sta-dump-mac gtk-rekey-join bss-load-unchanged nl80211-sta-vlan-get \
	nl80211-spurious-link-id assoc-resp-implicit-ack ft-pmksa-xxkey openssl-pkcs11-on-demand \
	roam-prune wpa-deny-ptk0-ptk-valid mbssid-aid-pool vlan-offload-8021q ft-iface \
	nr-ftm-responder fils-discovery-mbssid-present esp-probe-resp-only default-vlanid vlan-fdb-unpin \
	eapol-logoff-restart nl80211-get-tsf time-adv-tsf mscs-scs vlan-file-keep \
	dscp-policy-length sa-query-disassoc ft-delete-superseded-keys; do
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
