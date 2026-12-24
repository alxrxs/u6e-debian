#!/bin/bash
# Start the site's SSIDs (WIFI_SSIDS in site.conf) on the radios of the AP
# running our image, each a line name|kind|bands|VLAN[|options]:
#   sae      WPA3-Personal with FT; option sae-pk: SAE-PK, the AP proves its
#            key to clients
#   ent      WPA3-Enterprise with FT, authenticated over RadSec (RADIUS over
#            TLS, RFC 6614) to the site's RADIUS server; option hs20: Hotspot
#            2.0 (Passpoint) with the site's WIFI_HS20_* settings; option td:
#            tell clients never to take this SSID with WPA2 again
#   psk-mab  WPA2-Personal plus RADIUS MAC authentication, for clients that can
#            do nothing newer
#   owe      Enhanced Open (OWE); option transition: OWE transition mode, an
#            open BSS for clients without OWE beside a hidden OWE BSS
# on the bands named (24 5 6). An sae or owe client goes into the SSID's VLAN;
# an ent or psk-mab client into the one of WIFI_VLANS that RADIUS assigns, and
# without one it is refused. Each VLAN is an 802.1Q interface on the BSS,
# bridged into br<its VLAN>, which floods no unicast to it and knows each of
# its clients by a static entry (hostapd), and the NSS offload keeps every
# client's VLAN itself (multipass). Passphrases, keys and
# certificates come from the site's functions. With --print it prints the AP
# side (u6e-wifi, which prep-rootfs.sh builds into the image); without, it
# installs that on the running AP, drops any configuration installed live
# since boot, and restarts u6e-wifi.service.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
FTKEY=$(wifi_ft_key)
# 802.11r: every AP serving an SSID derives the same mobility domain from it.
mdid() { printf %s "$1" | md5sum | cut -c1-4; }
# OCE IP Subnet Identifier: the same for every BSS on a VLAN, on every AP of
# the site, without revealing the subnet. The controller's public key sets it
# apart from another site's VLAN of the same number, where a client that kept
# its address would have the wrong one; without a controller nothing does.
subnet_id() { printf '%svlan/%s' "${CONTROLLER_KEY:+$CONTROLLER_KEY/}" "$1" | md5sum | cut -c1-12; }

# Per radio.
radio="country_code=$WIFI_COUNTRY
ieee80211d=1
ieee80211n=1
ieee80211ax=1
he_su_beamformer=1
he_su_beamformee=1
he_mu_beamformer=1
he_twt_responder=1
he_spr_sr_control=5
he_spr_non_srg_obss_pd_max_offset=10"
# he_spr_sr_control=5: non-SRG OBSS-PD spatial reuse at
# he_spr_non_srg_obss_pd_max_offset (parameterized SR disallowed).

# Every BSS. The control sockets are u6e-agent's group's too: the agent runs
# as that user (prep-rootfs.sh).
bss="ctrl_interface=/run/hostapd
ctrl_interface_group=u6e-agent
wmm_enabled=1
uapsd_advertisement_enabled=1
wpa=2
stationary_ap=1
ftm_responder=1
rrm_neighbor_report=1
rrm_link_measurement_report=1
bss_transition=1
bridge_hairpin=1
prune_roamed_sta=1
bss_load_update_period=50
esp=2
interworking=1
access_network_type=0
internet=1
qos_map_set=8,1,18,3,20,3,22,3,24,4,26,4,28,4,30,4,32,4,34,4,36,4,38,4,40,5,44,6,46,6,0,63,255,255,255,255,255,255,255,255,255,255,255,255,255,255"
# ftm_responder: Fine Timing Measurement responder (802.11-2024 11.21.6), so
# clients can range to the AP for indoor location. esp=2: Estimated Service
# Parameters, so clients can estimate their throughput, in probe responses
# only: the radio firmware rewrites the element in every beacon with its own
# values, no available airtime among them (pkg/hostapd/esp-probe-resp-only.patch).
# qos_map_set: RFC 8325's DSCP to user priority mapping (CS6/CS7 stay best
# effort), so clients mark their uplink the way the network does.
# bridge_hairpin: the bridge sends a client's group frames
# back out its own interface to the other clients there, so clients on one BSS
# find each other (no ap_isolate). No proxy_arp: it needs ap_isolate. No wpa_strict_rekey: a group rekey on every
# departure (dozens an hour) has to wake every client, and sleeping phones
# that miss hostapd's ~3.5 s of retries are disconnected.
# prune_roamed_sta (pkg/hostapd/roam-prune.patch): a client that roamed to
# the other AP is dropped here when that AP's Layer 2 Update frame arrives;
# otherwise one that still ACKs some frames on this channel (Apple devices
# on AWDL) stays a ghost the NSS forwards its BSS neighbours' traffic to.

# Every BSS with protected management frames (sae, ent, owe): Agile Multiband
# and Optimized Connectivity require them. OWE has no FT.
pmf() { # <VLAN> [noft]
	cat <<PMF
rsn_pairwise=CCMP GCMP-256
group_mgmt_cipher=AES-128-CMAC
ieee80211w=2
ocv=1
ssid_protection=1
PMF
	[ "${2:-}" = noft ] || cat <<FT
ft_over_ds=0
r0kh=ff:ff:ff:ff:ff:ff * $FTKEY
r1kh=00:00:00:00:00:00 00:00:00:00:00:00 $FTKEY
FT
	cat <<PMF
mbo=1
oce=4
oce_ip_subnet_id=$(subnet_id "$1")
enable_dscp_policy_capa=1
beacon_prot=1
PMF
}
# ocv (802.11-2020) and ssid_protection (802.11-2024) bind the channel and SSID
# into the key exchange; ft_over_ds=0 keeps 802.11r roaming over the air only.
# FT's PMK-R0 comes from each SAE or EAP exchange, so a radio pulls a roaming
# client's keys from the one it came from (r0kh/r1kh wildcards with one shared
# key); the R0KH-ID (nas_identifier) is unique per BSS in the mobility domain.
# oce=4: Wi-Fi Optimized Connectivity AP (hostapd answers the probes here).
# enable_dscp_policy_capa: Wi-Fi QoS Management DSCP policies. beacon_prot:
# hostapd drops it on a radio whose firmware cannot sign beacons (the driver
# advertises it from WLAN.HK.2.12 on), so it takes effect on 5 and 6 GHz only.

# RADIUS over TLS (ent, psk-mab): hostapd speaks it itself, mutually
# authenticated with the site's RadSec client certificate; hostapd takes only
# addresses, so the server's name is resolved here.
radius=
for e in "${WIFI_SSIDS[@]}"; do
	case $e in *"|ent|"* | *"|psk-mab|"*) radius=y ;; esac
done
if [ -n "$radius" ]; then
	RADSEC=$(getent ahostsv4 "$WIFI_RADSEC_SERVER" | awk 'NR == 1 {print $1}')
	[ -n "$RADSEC" ] || { echo "$WIFI_RADSEC_SERVER: no IPv4 address" >&2; exit 1; }
	RADSEC_PASS=$(radsec_key_pass)
	radius="own_ip_addr=$AP"
	for s in auth acct; do
		radius="$radius
${s}_server_addr=$RADSEC
${s}_server_port=2083
${s}_server_type=TLS
${s}_server_shared_secret=radsec
${s}_server_ca_cert=/run/hostapd-u6e/radsec/ca.pem
${s}_server_client_cert=/run/hostapd-u6e/radsec/client.pem
${s}_server_private_key=/run/hostapd-u6e/radsec/client.key
${s}_server_private_key_passwd=$RADSEC_PASS"
	done
fi

# Whether an SSID line's options name one.
has() { case " $1 " in *" $2 "*) ;; *) return 1 ;; esac; }

# Hotspot 2.0 (Passpoint) for the ent SSIDs with the hs20 option: the
# Interworking every BSS has, plus the HS 2.0 indication and the ANQP answers a
# client picks its credential by: the operator's domains, its NAI realms with
# the EAP methods each takes, roaming consortium OIs, the venue and the
# operator's name.
hs20=
for e in "${WIFI_SSIDS[@]}"; do
	IFS='|' read -r _ k _ _ o <<<"$e"
	[ "$k" != ent ] || ! has "$o" hs20 || hs20=y
done
if [ -n "$hs20" ]; then
	: "${WIFI_HS20_DOMAINS:?needed by the hs20 option}"
	: "${WIFI_HS20_REALMS:?needed by the hs20 option}"
	hs20="hs20=1
domain_name=$(tr ' ' , <<<"$WIFI_HS20_DOMAINS")"
	# NAI Realm EAP methods (802.11-2024 9.4.5.10): EAP-TLS with a
	# certificate; EAP-TTLS with MSCHAPv2 and PEAP with EAP-MSCHAPv2, each
	# with a username and password.
	for r in $WIFI_HS20_REALMS; do
		case $r in
		?*:?*) ;;
		*) echo "WIFI_HS20_REALMS: $r is not <realm>:<methods>" >&2; exit 1 ;;
		esac
		m=
		for x in $(tr , ' ' <<<"${r#*:}"); do
			case $x in
			tls) m="$m,13[5:6]" ;;
			ttls) m="$m,21[2:4][5:7]" ;;
			peap) m="$m,25[3:26][5:7]" ;;
			*) echo "WIFI_HS20_REALMS: $r: unknown EAP method $x" >&2; exit 1 ;;
			esac
		done
		hs20="$hs20
nai_realm=0,${r%%:*}$m"
	done
	for oi in ${WIFI_HS20_OIS:-}; do
		hs20="$hs20
roaming_consortium=$oi"
	done
	if [ -n "${WIFI_HS20_VENUE:-}" ]; then
		read -r vg vt vn <<<"$WIFI_HS20_VENUE"
		hs20="$hs20
venue_group=$vg
venue_type=$vt${vn:+
venue_name=$vn}"
	fi
	[ -z "${WIFI_HS20_OPERATOR:-}" ] || hs20="$hs20
hs20_oper_friendly_name=$WIFI_HS20_OPERATOR"
fi

# One SSID's own lines, by kind, or a failure when a passphrase or key cannot
# be had; open is the open BSS of an owe SSID in
# transition mode, given its OWE BSS's interface, and an owe BSS given the
# open one's is the hidden OWE BSS beside it.
kind() { # <name> <kind> <VLAN> <iface> <options> [<transition iface>]
	local psk pk='' td=0x01
	if [ "$2" = owe ] && [ -n "${6:-}" ]; then
		echo "ssid=owe-$(mdid "$1")"
	else
		echo "ssid=$1"
	fi
	case $2 in
	sae)
		# WPA3-Personal on every band: 6 GHz admits nothing else, and clients
		# (iOS) only treat the 6 GHz BSS as the same network when 2.4/5 GHz
		# offer the same security. SAE-EXT-KEY (AKMs 24/25, WPA3 3.5) with
		# GCMP-256 and SAE groups 20/21 next to SAE/CCMP: clients that support
		# it use it, the rest keep SAE; group traffic stays CCMP-128 and
		# BIP-CMAC-128, which every client supports. Hash-to-element only
		# (sae_pwe=1): 6 GHz admits no hunting-and-pecking, and SAE-PK needs
		# it. The password puts every client in the SSID's VLAN, tagged like a
		# RADIUS-assigned one. With sae-pk the AP proves the key whose
		# fingerprint the password carries, and tells clients to take this
		# SSID with SAE-PK only (transition disable bit 1).
		psk=$(wifi_psk "$1") || return
		if has "$5" sae-pk; then
			pk=$(wifi_sae_pk "$1") || return
			pk="|pk=$pk" td=0x03
		fi
		cat <<SAE
sae_password=$psk|vlanid=$3$pk
vlan_file=/run/hostapd-u6e/$4.vlan
ft_iface=br$3
mobility_domain=$(mdid "$1")
transition_disable=$td
wpa_key_mgmt=SAE SAE-EXT-KEY FT-SAE FT-SAE-EXT-KEY
sae_groups=19 20 21
sae_pwe=1
SAE
		pmf "$3" ;;
	ent)
		# WPA3-Enterprise Only Mode (WPA3 3.5 3.2): 802.1X with SHA-256 plus
		# FT, never SHA-1. Transition disable (bit 2) only when asked for
		# (WPA3 8.2): a client that saw it refuses the SSID wherever another
		# access point still serves it with WPA2.
		cat <<ENT
mobility_domain=$(mdid "$1")
ft_iface=br$3
wpa_key_mgmt=WPA-EAP-SHA256 FT-EAP
ieee8021x=1
radius_request_cui=1
dynamic_vlan=2
vlan_file=/run/hostapd-u6e/$4.vlan
$radius
ENT
		! has "$5" td || echo transition_disable=0x04
		! has "$5" hs20 || echo "$hs20"
		pmf "$3" ;;
	psk-mab)
		# WPA2-Personal without PMF, plus RADIUS MAC authentication (which
		# also assigns the VLAN): for clients that can do nothing newer, so no
		# Agile Multiband, Optimized Connectivity or FT either.
		psk=$(wifi_psk "$1") || return
		cat <<MAB
wpa_passphrase=$psk
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
ieee80211w=0
macaddr_acl=2
dynamic_vlan=2
vlan_file=/run/hostapd-u6e/$4.vlan
$radius
MAB
		;;
	owe)
		# Enhanced Open (OWE, RFC 8110): no password, but each client agrees
		# a key of its own with the AP (groups 19-21). default_vlanid
		# (pkg/hostapd/default-vlanid.patch) puts every client in the SSID's
		# VLAN, tagged like a RADIUS-assigned one. OWE has no FT. Alone, it
		# tells clients never to take this SSID open (transition disable bit
		# 3); in transition mode it is hidden, and the open BSS names it.
		cat <<OWE
default_vlanid=$3
vlan_file=/run/hostapd-u6e/$4.vlan
wpa_key_mgmt=OWE
owe_groups=19 20 21
OWE
		if [ -n "${6:-}" ]; then
			printf 'ignore_broadcast_ssid=1\nowe_transition_ifname=%s\n' "$6"
		else
			echo transition_disable=0x08
		fi
		pmf "$3" noft ;;
	open)
		# OWE transition mode's open BSS, for clients without OWE: no
		# encryption (wpa=0 over the common wpa=2) and no PMF, its clients in
		# the SSID's VLAN. Its beacons name the OWE BSS, which OWE clients
		# join instead.
		cat <<OPEN
wpa=0
default_vlanid=$3
vlan_file=/run/hostapd-u6e/$4.vlan
owe_transition_ifname=$6
OPEN
		;;
	*) echo "$1: unknown SSID kind $2" >&2; return 1 ;;
	esac
}

# The radios' HT/VHT capabilities (iw phy): hostapd advertises only what is
# listed, and without them Wi-Fi 4/5 clients get no LDPC, STBC, short guard
# interval or beamforming. The site's ht_capab carries the channel width.
HT_CAPS="[LDPC][SHORT-GI-20][SHORT-GI-40][TX-STBC][RX-STBC1]"
VHT_CAPS_5="[MAX-MPDU-11454][RXLDPC][SHORT-GI-80][TX-STBC-2BY1][RX-STBC-1][SU-BEAMFORMER][SU-BEAMFORMEE][MU-BEAMFORMER][BF-ANTENNA-4][SOUNDING-DIMENSION-4][MAX-A-MPDU-LEN-EXP7][RX-ANTENNA-PATTERN][TX-ANTENNA-PATTERN]"
ht() { # <band lines> <capabilities>: append them to the site's ht_capab
	if grep -q '^ht_capab=' <<<"$1"; then
		sed "s/^ht_capab=.*/&$2/" <<<"$1"
	else
		printf '%s\nht_capab=%s\n' "$1" "$2"
	fi
}

# Each radio's own lines and its BSS extras (DTIM as on the UniFi controller).
# On 2.4 GHz the WPA3 BSSs are OFDM only, so their beacons and management
# frames go at 6 Mbit/s rather than 1 (Wi-Fi Optimized Connectivity wants at
# least 5.5); psk-mab keeps the 802.11b rates for the cheapest IoT radios.
# hostapd takes rates per BSS. rnr: 2.4 and 5 GHz
# beacons announce the 6 GHz BSSs (Reduced Neighbor Report), which is how most
# clients find 6 GHz at all; hostapd only reports a 6 GHz BSS it runs in the
# same process. FILS Discovery (802.11ai) every 20 ms between beacons speeds
# up 6 GHz scans. member_of_colocated_6ghz_ess: every 6 GHz BSS of the site's
# ESSs has its SSID on 2.4 or 5 GHz of the same AP, so STAs that have its RNR
# entry or neighbor report can skip scanning 6 GHz for it.
read -r COLOR_24 COLOR_5 COLOR_6 <<<"$WIFI_COLORS"
# 802.11h on 5 and 6 GHz, the bands it is for: spectrum management and a 0 dB
# Power Constraint outside DFS channels too, where hostapd sets neither on its
# own.
dot11h="ieee80211h=1
local_pwr_constraint=0
spectrum_mgmt_required=1"
radio_lines() { # <band>
	case $1 in
	24) printf '%s\nhe_bss_color=%s\n' "$(ht "$WIFI_24" "$HT_CAPS")" "$COLOR_24" ;;
	5) printf '%s\n%s\nvht_capab=%s\nhe_bss_color=%s\n' "$dot11h" "$(ht "$WIFI_5" "${HT_CAPS}[MAX-AMSDU-7935]")" "$VHT_CAPS_5" "$COLOR_5" ;;
	6) printf '%s\n%s\nhe_bss_color=%s\n' "$dot11h" "$WIFI_6" "$COLOR_6"
	   [ "${WIFI_6_MBSSID:-0}" != 1 ] || echo mbssid=1 ;;
	esac
}
# A client's pairwise key is rekeyed in place (an EAP reauthentication, the
# client's request), which the driver does safely (wpa_deny_ptk0_rekey=1;
# backports/patches/0202, and 0203 for the 2.4 GHz radio's firmware).
# time_advertisement=2 on 5 and 6 GHz: the UTC time at which the BSS's TSF
# timer was 0, and its error, in beacons and probe responses, so a client can
# tell the time from any frame's timestamp (pkg/hostapd/time-adv-tsf.patch),
# and the time zone in probe responses. The two go together, so without
# WIFI_TIME_ZONE hostapd sends neither. The driver reads the TSF from the radio
# firmware (backports/patches/0206), which the 2.4 GHz radio's
# (WLAN.HK.2.7) cannot report.
# mscs, scs on BSSs with protected management frames: Wi-Fi QoS Management
# MSCS and SCS (pkg/hostapd/mscs-scs.patch). hostapd answers a client's
# requests and u6e-qos (pkg/u6e-qos), on qos_mgmt_socket, gives its matching
# downlink frames, offloaded ones too, the DSCP the radio's DSCP-to-TID table
# (backports/patches/0187, 0207) maps to the user priority asked for.
# multicast_to_unicast: the QCN9074's firmware (5 and 6 GHz) sends one group
# frame per DTIM beacon while a client sleeps and drops what waits 5 s, and on
# every band a group frame is never retried, so weak clients miss some. Each
# client gets its own VLAN's frames (backports/patches/0212).
bss_extra() { # <band> <kind> <BSS number on the radio>
	printf 'wpa_deny_ptk0_rekey=1\nmulticast_to_unicast=1\n'
	if [ "$1" != 24 ]; then
		echo time_advertisement=2
		[ -z "${WIFI_TIME_ZONE:-}" ] || echo "time_zone=$WIFI_TIME_ZONE"
	fi
	[ "$2" = psk-mab ] ||
		printf 'mscs=1\nscs=1\nqos_mgmt_socket=/run/u6e-qos/sock\n'
	case $1 in
	24)
		printf 'rnr=1\ndtim_period=1\n'
		[ "$2" = psk-mab ] ||
			printf 'supported_rates=60 90 120 180 240 360 480 540\nbasic_rates=60 120 240\n' ;;
	5) printf 'rnr=1\ndtim_period=3\n' ;;
	6)
		printf 'dtim_period=3\nmember_of_colocated_6ghz_ess=1\n'
		# In a Multiple BSSID set only the transmitted BSS sends FILS Discovery.
		[ "${WIFI_6_MBSSID:-0}" != 1 ] || [ "$3" = 0 ] &&
			echo fils_discovery_max_interval=20 ;;
	esac
}

# A radio's config: its first SSID on the radio's own interface, every further
# one a BSS on a locally administered address derived from the radio's (set on
# the AP). Prints the AP-side commands; collects each SSID's interfaces in
# group[] for the neighbor reports.
declare -a group
bss_name() { # <band> <BSS number on the radio>
	if [ "$2" = 0 ]; then echo "wlan$1"; else echo "wlan$1-$2"; fi
}
radio_conf() { # <band>
	local n=0 e name kind bands vlan opts o subs sub iface other own g
	echo "cat > /run/u6e-wifi/wlan$1.conf <<'EOF'"
	for i in "${!WIFI_SSIDS[@]}"; do
		e=${WIFI_SSIDS[$i]}
		IFS='|' read -r name kind bands vlan opts <<<"$e"
		case " $bands " in *" $1 "*) ;; *) continue ;; esac
		[ "$1:$kind" != 6:psk-mab ] || { echo "$name: 6 GHz admits only WPA3" >&2; exit 1; }
		for o in $opts; do
			case $kind:$o in
			sae:sae-pk | ent:hs20 | ent:td | owe:transition) ;;
			*) echo "$name: no option $o for kind $kind" >&2; exit 1 ;;
			esac
		done
		# OWE transition mode: the open BSS, then the hidden OWE BSS, each
		# naming the other. 6 GHz admits no open BSS, so there the OWE BSS
		# runs alone, visible.
		subs=$kind
		[ "$1:$kind" = 6:owe ] || ! has "$opts" transition || subs="open owe"
		for sub in $subs; do
			# The firmware's bound (BSS_MAX in pkg/u6e-proto/src/netdev.rs).
			[ $n -lt 8 ] || { echo "wlan$1: more than 8 BSSs" >&2; exit 1; }
			iface=$(bss_name "$1" $n) other=
			case $sub:$subs in
			"open:open owe") other=$(bss_name "$1" $((n + 1))) ;;
			"owe:open owe") other=$(bss_name "$1" $((n - 1))) ;;
			esac
			own=$(kind "$name" $sub $vlan $iface "$opts" $other) ||
				{ echo "$name: no $kind configuration" >&2; exit 1; }
			if [ $n = 0 ]; then
				printf 'interface=%s\n%s\n%s\n' $iface "$radio" "$(radio_lines $1)"
			else
				printf 'bss=%s\n' $iface
			fi
			if [ "$1:${WIFI_6_MBSSID:-0}" = 6:1 ]; then
				echo "bssid=@MB$n@"
			elif [ $n != 0 ]; then
				echo "bssid=@LA$n@"
			fi
			printf '%s\n%s\n%s\nnas_identifier=%s-%s\n' "$bss" \
				"$own" "$(bss_extra $1 $sub $n)" "$AP" $iface
			# The OWE BSSs of an SSID in transition mode report each other,
			# not the open ones: a group of their own, after the SSIDs'.
			g=$i
			[ "$sub" != owe ] || ! has "$opts" transition || g=$((i + ${#WIFI_SSIDS[@]}))
			group[$g]="${group[$g]:-} $iface"
			n=$((n + 1))
		done
	done
	echo "EOF"
}

# The AP-side script: /usr/local/sbin/u6e-wifi, which prep-rootfs.sh puts in
# the image (--print) and u6e-wifi.service runs on every boot, so the AP brings
# its Wi-Fi up on its own. prepare writes hostapd's files, run is hostapd, post
# sets what needs the BSSs up, stop is the unit's stop; render makes hostapd's
# configuration files of the radios' installed ones, which the agent's helper
# runs after installing new ones live. It holds the site's Wi-Fi secrets, so
# it is root-only, as is the image.
wifi_script() {
	echo '#!/bin/sh'
	echo '# Generated by boot/wifi-up.sh; holds the Wi-Fi secrets.'
	echo "WIFI_VLANS='$WIFI_VLANS'"
	# The radios' configurations, each its hostapd file and its transmit power
	# (dBm), installed in /run/u6e-wifi, root's alone: the image's at boot,
	# until the agent's config helper installs others live
	# (pkg/u6e-agent/src/wificonf.rs), which then outlast a restart of
	# u6e-wifi until the next boot. The site's power still meets the
	# regulatory limit.
	read -r tx24 tx5 tx6 <<<"$WIFI_TXPOWER"
	echo 'install_confs() {'
	for b in 24 5 6; do radio_conf $b; done
	echo "echo $tx24 > /run/u6e-wifi/wlan24.txpower; echo $tx5 > /run/u6e-wifi/wlan5.txpower; echo $tx6 > /run/u6e-wifi/wlan6.txpower"
	echo '}'
	echo 'prepare() {'
	echo "mkdir -p /run/hostapd-u6e && chmod 700 /run/hostapd-u6e && rm -f /run/hostapd-u6e/*.conf /run/hostapd-u6e/*.vlan"
	# hostapd refuses a ctrl_interface_group that does not exist, as on an AP
	# still running an image from before the agent had its own user.
	echo "getent group u6e-agent >/dev/null || groupadd -r u6e-agent"
	echo "install -d -m 700 /run/u6e-wifi"
	if [ -n "$radius" ]; then
		echo "mkdir -p /run/hostapd-u6e/radsec"
		for f in ca:radsec_ca client:radsec_cert client.key:radsec_key; do
			n=${f%%:*}; [ "$n" = client.key ] || n=$n.pem
			echo "cat > /run/hostapd-u6e/radsec/$n <<'EOF'"
			"${f#*:}"
			echo "EOF"
		done
		echo "chmod 600 /run/hostapd-u6e/radsec/*"
	fi
	# The radios regulate themselves (firmware default: US); move them to the
	# site's country before hostapd reads its channel list. ath11k only passes a
	# country to a radio's firmware once that radio is started, i.e. has an
	# interface up. udev creates the interfaces as the radios register, which
	# can be after u6e-nss has loaded the drivers.
	echo "for i in wlan24 wlan5 wlan6; do
	for _ in \$(seq 60); do [ -e /sys/class/net/\$i ] && break; sleep 0.5; done
	ip link set \$i up
done
iw reg set $WIFI_COUNTRY
for _ in \$(seq 20); do [ \"\$(iw reg get | grep -c '^country $WIFI_COUNTRY')\" -ge 3 ] && break; sleep 0.5; done
iw reg get | grep -E '^(phy|country)' | paste - - | sed 's/^/reg: /'"
	# The agent reports the installed configuration by its hash, which the
	# helper publishes after each install and u6e-agent here at boot.
	echo 'ls /run/u6e-wifi/wlan*.conf >/dev/null 2>&1 || (umask 077; install_confs)
render
/usr/local/sbin/u6e-agent --publish-config-hash
# The bridges the VLAN files name, and the BSSs of a previous hostapd gone from
# the radios (they outlast the process, and a radio that still has one refuses
# the new beacon).
for id in $WIFI_VLANS; do
	for _ in $(seq 60); do [ -e /sys/class/net/br$id ] && break; sleep 0.5; done
done
for _ in $(seq 20); do
	iw dev | grep -q "^[[:space:]]*ssid " || break
	sleep 0.5
done'
	echo '}'
	# Each file replaced whole (written beside, then renamed), so a hostapd
	# reading it at any moment reads one or the other. The BSSIDs: the radio's
	# address with the locally administered bit set and the BSS's number in its
	# fifth octet; with WIFI_6_MBSSID, the 6 GHz BSSs form a Multiple BSSID
	# set, whose BSSID n is the transmitted one's plus n in its low bits
	# (802.11 9.4.2.44), so they take the radio's address with the locally
	# administered bit, the fifth octet XOR 3 (clear of the others) and those
	# low bits cleared, plus n. That set's transmitted BSS changes the radio's
	# address, so the address they derive from is the one the radio had at the
	# first render since boot. The VLAN files: a RADIUS-assigned client's
	# interface goes into that VLAN's bridge.
	echo 'render() (
set -e
for b in 24 5 6; do
	s=/run/u6e-wifi/wlan$b.conf c=/run/hostapd-u6e/wlan$b.conf a=/run/hostapd-u6e/wlan$b.address
	[ -e $s ] || continue
	[ -s $a ] || cat /sys/class/net/wlan$b/address > $a
	set -- $(sed "s/:/ /g" $a)
	cp $s $c.new
	for n in $(sed -n "s/^bssid=@LA\([0-9]*\)@$/\1/p" $c.new); do
		sed -i "s/^bssid=@LA$n@$/bssid=$(printf %02x:%s:%s:%s:%02x:%s $((0x$1 | 2)) $2 $3 $4 $((0x$5 ^ n)) $6)/" $c.new
	done
	k=0
	while [ $((1 << k)) -lt "$(grep -c "^bssid=@MB" $c.new)" ]; do k=$((k + 1)); done
	for n in $(sed -n "s/^bssid=@MB\([0-9]*\)@$/\1/p" $c.new); do
		sed -i "s/^bssid=@MB$n@$/bssid=$(printf %02x:%s:%s:%s:%02x:%02x $((0x$1 | 2)) $2 $3 $4 $((0x$5 ^ 3)) $(((0x$6 & ~((1 << k) - 1)) + n)))/" $c.new
	done
	# hostapd takes the transmitted BSS'"'"'s address from the interface.
	t=$(sed -n "s/^bssid=//p" $c.new | head -1)
	if [ $k -gt 0 ] && [ "$(cat /sys/class/net/wlan$b/address)" != "$t" ]; then
		ip link set wlan$b down
		ip link set wlan$b address "$t"
		ip link set wlan$b up
	fi
	for v in $(sed -n "s#^vlan_file=/run/hostapd-u6e/\(wlan[0-9-]*\)\.vlan\$#\1#p" $c.new); do
		for id in $WIFI_VLANS; do echo "$id $v.$id br$id"; done > /run/hostapd-u6e/$v.vlan.new
		mv /run/hostapd-u6e/$v.vlan.new /run/hostapd-u6e/$v.vlan
	done
	chmod 600 $c.new
	mv $c.new $c
done
)'
	# 6 GHz first, so 2.4 and 5 GHz announce it in their RNR from their first
	# beacon (hostapd also refreshes them once a later interface starts).
	echo 'run() {
confs=
for i in wlan6 wlan24 wlan5; do
	[ -e /sys/class/net/$i ] && confs="$confs /run/hostapd-u6e/$i.conf" || echo "$i: no such radio"
done
exec hostapd -s -P /run/hostapd-u6e/hostapd.pid $confs
}'
	echo 'post() {
for i in wlan24 wlan5 wlan6; do
	for _ in $(seq 60); do
		hostapd_cli -p /run/hostapd -i $i status 2>/dev/null | grep -qx state=ENABLED && break
		sleep 0.5
	done
done'
	# Each radio's installed transmit power (the regulatory limit still
	# applies).
	echo 'for b in 24 5 6; do
	[ -e /run/u6e-wifi/wlan$b.txpower ] && iw dev wlan$b set txpower fixed $(($(cat /run/u6e-wifi/wlan$b.txpower) * 100))
done'
	# 802.11k: each of an SSID's BSSs also reports its others in its neighbor
	# reports, marked co-located (BSSID Information bit 16) and, for 2.4/5 GHz,
	# co-located with the 6 GHz AP they announce (bit 20): byte 8 of the report.
	# hostapd sets bit 18 of a 6 GHz BSS itself (member_of_colocated_6ghz_ess).
	for g in "${group[@]}"; do
		echo "ifs='${g# }'"
		echo 'for i in $ifs; do
	own=$(hostapd_cli -p /run/hostapd -i $i show_neighbor 2>/dev/null | grep " stat$") || continue
	nr=${own#*nr=}; nr=${nr%% *}
	case $i in wlan6*) bits=0x01 ;; *) bits=0x11 ;; esac
	b8=$(printf %02x $((0x$(echo "$nr" | cut -c17-18) | bits)))
	nr=$(echo "$nr" | cut -c1-16)$b8$(echo "$nr" | cut -c19-)
	for j in $ifs; do
		[ $j = $i ] || hostapd_cli -p /run/hostapd -i $j set_neighbor ${own%% *} ssid=$(echo "$own" | sed "s/.*ssid=\([0-9a-f]*\).*/\1/") nr=$nr >/dev/null
	done
done'
	done
	echo 'for i in wlan24 wlan5 wlan6; do
	echo "== $i: $(hostapd_cli -p /run/hostapd -i $i status 2>/dev/null | grep -E "^(state|freq|channel|ssid\[[0-9]\]|num_sta\[[0-9]\])=" | tr "\n" " ")"
done
}'
	# Agile Multiband 3.5.2: tell associated clients that the BSSs terminate
	# imminently (BSS Termination TSF 0, back in about a minute).
	echo 'stop() {
for c in /run/hostapd/*; do
	i=${c##*/}
	for sta in $(hostapd_cli -p /run/hostapd -i $i list_sta 2>/dev/null); do
		hostapd_cli -p /run/hostapd -i $i bss_tm_req $sta bss_term=0,1 mbo=0:0 >/dev/null
	done
done
sleep 1
}'
	echo '"$1"'
}

[ "${1:-}" = --print ] && { wifi_script; exit; }
# Whole before the AP gets any of it: a failure midway must not replace the
# script it runs.
wifi_script > "$U6E_TMP/u6e-wifi"
T=30 ap_root 'umask 077; cat > /usr/local/sbin/u6e-wifi.new && mv /usr/local/sbin/u6e-wifi.new /usr/local/sbin/u6e-wifi && chmod 700 /usr/local/sbin/u6e-wifi' < "$U6E_TMP/u6e-wifi"
T=180 ap_root -n 'rm -f /run/u6e-wifi/wlan*.conf /run/u6e-wifi/wlan*.txpower; systemctl restart u6e-wifi; journalctl -u u6e-wifi -b -o cat --no-pager | grep -E "^(reg|== )" | tail -6'

