#!/bin/bash
# Offline check of boot/wifi-up.sh: the hostapd configuration it renders from
# site.conf.example with invented secrets, in a scratch directory.
#   test/wifi-up.sh
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$dir"' EXIT
cp -r "$repo/boot" "$dir/" || exit 1

# render: the access point's script of the example site.
render() {
	{
		cat "$repo/site.conf.example"
		cat <<'EOF'
wifi_psk() { echo invented-passphrase; }
wifi_ft_key() { printf '%064d\n' 1; }
radsec_ca() { echo invented; }
radsec_cert() { echo invented; }
radsec_key() { echo invented; }
radsec_key_pass() { echo invented; }
WIFI_RADSEC_SERVER=192.0.2.5
EOF
	} > "$dir/site.conf"
	bash "$dir/boot/wifi-up.sh" --print
}
# conf <band>: that radio's hostapd configuration, of the render on stdin.
conf() { sed -n "/^cat > \/run\/u6e-wifi\/wlan$1\.conf /,/^EOF\$/p"; }

bad=0
# check <what> <expected> <got>
check() {
	if [ "$3" = "$2" ]; then echo "ok:   $1"; else echo "FAIL: $1: got '$3', want '$2'"; bad=1; fi
}

example=$(render) || { echo "FAIL: site.conf.example does not render"; exit 1; }
for b in 24 5 6; do
	check "wlan$b has a BSS" 1 "$(conf $b <<<"$example" | grep -c '^interface=')"
done
check "no BSS offers WNM sleep mode, which the driver has no state for" 0 \
	"$(grep -c '^wnm_sleep_mode=1' <<<"$example")"
for b in 24 5 6; do
	h=ieee80211d=1
	[ $b = 24 ] || h="$h ieee80211h=1 local_pwr_constraint=0 spectrum_mgmt_required=1"
	check "802.11d and 802.11h on wlan$b" "$h" "$(conf $b <<<"$example" |
		grep -E '^(ieee80211[dh]|local_pwr_constraint|spectrum_mgmt_required)=' | sort | xargs)"
done
exit $bad
