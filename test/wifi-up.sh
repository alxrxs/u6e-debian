#!/bin/bash
# Offline check of boot/wifi-up.sh: the hostapd configuration it renders from
# site.conf.example with invented secrets, in a scratch directory.
#   test/wifi-up.sh
set -u
repo=$(cd "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d) || exit 1
trap 'rm -rf -- "$dir"' EXIT
cp -r "$repo/boot" "$dir/" || exit 1

# render [<site.conf line>...]: the access point's script of the example site
# with these lines added.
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
		printf '%s\n' "$@"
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
# frame: the lines of the script on stdin that install the configurations,
# without what is in them.
frame() { sed -n '/^install_confs() {$/,/^}$/p' | sed "/<<'EOF'\$/,/^EOF\$/{/EOF/!d}"; }
check "the controller's tests read a script of this shape" "$(frame <<<"$example")" \
	"$(frame < "$repo/pkg/u6e-controller/tests/fixtures/u6e-wifi.sh")"
check "no BSS offers WNM sleep mode, which the driver has no state for" 0 \
	"$(grep -c '^wnm_sleep_mode=1' <<<"$example")"
for b in 24 5 6; do
	h=ieee80211d=1
	[ $b = 24 ] || h="$h ieee80211h=1 local_pwr_constraint=0 spectrum_mgmt_required=1"
	check "802.11d and 802.11h on wlan$b" "$h" "$(conf $b <<<"$example" |
		grep -E '^(ieee80211[dh]|local_pwr_constraint|spectrum_mgmt_required)=' | sort | xargs)"
done

# Only the QCN9074's bands: its firmware holds group frames for sleeping clients.
for b in 24 5 6; do
	bss=$(conf $b <<<"$example" | grep -cE '^(interface|bss)=')
	[ $b != 24 ] || bss=0
	check "multicast_to_unicast on every BSS of wlan$b" "$bss" \
		"$(conf $b <<<"$example" | grep -c '^multicast_to_unicast=1')"
done

# td <kind> [<options>]: that SSID's transition disable setting on 5 GHz.
td() {
	render "WIFI_SSIDS=('ssid-a|$1|5|42|${2:-}')" 'WIFI_HS20_DOMAINS=example.org' \
		'WIFI_HS20_REALMS=example.org:peap' | sed -n 's/^transition_disable=//p'
}
check "ent does not set transition disable" "" "$(td ent)"
check "ent with another option does not either" "" "$(td ent hs20)"
check "ent with td does" 0x04 "$(td ent td)"
check "ent with td beside another option does" 0x04 "$(td ent 'hs20 td')"
check "sae sets its own" 0x01 "$(td sae)"
for k in sae psk-mab owe; do
	if render "WIFI_SSIDS=('ssid-a|$k|5|42|td')" > /dev/null 2>&1; then r=taken; else r=refused; fi
	check "td on $k" refused $r
done

# A site that cannot be rendered is refused, rather than rendered without.
if render "WIFI_SSIDS=('ssid-a|sea|5|42')" > /dev/null 2>&1; then r=taken; else r=refused; fi
check "an unknown kind" refused $r
for k in sae psk-mab; do
	if render "WIFI_SSIDS=('ssid-a|$k|5|42')" 'wifi_psk() { return 1; }' > /dev/null 2>&1; then r=taken; else r=refused; fi
	check "$k without its passphrase" refused $r
done

# subnet <VLAN> [<site.conf line>...]: the OCE IP subnet identifier there.
subnet() {
	local vlan=$1
	shift
	render "WIFI_SSIDS=('ssid-a|sae|5|$vlan')" "$@" | sed -n 's/^oce_ip_subnet_id=//p'
}
# differ <what> <got> <other>: two identifiers, not the same.
differ() {
	if [[ $2 =~ ^[0-9a-f]{12}$ && $3 =~ ^[0-9a-f]{12}$ && $2 != "$3" ]]; then echo "ok:   $1"; else echo "FAIL: $1: '$2' and '$3'"; bad=1; fi
}
id=$(subnet 42)
check "another AP of the site has the same subnet identifier" "$id" \
	"$(subnet 42 MGMT_ADDR=192.0.2.17/24 AP_HOSTNAME=u6e-ap2 'WIFI_COLORS="44 55 66"')"
differ "another VLAN has another" "$id" "$(subnet 43)"
differ "another site's VLAN of the same number has another" "$id" \
	"$(subnet 42 "CONTROLLER_KEY=$(printf '%064d' 7)")"
differ "without a controller, VLANs still differ" \
	"$(subnet 42 'unset CONTROLLER CONTROLLER_KEY')" "$(subnet 43 'unset CONTROLLER CONTROLLER_KEY')"
exit $bad
