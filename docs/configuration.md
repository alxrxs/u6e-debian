# Configuration

Every setting in `site.conf`, grouped by purpose, with what it does.

**Contents:** [How site.conf works](#how-siteconf-works) · [Management network](#management-network) · [Client VLANs](#client-vlans) · [Wi-Fi plan](#wi-fi-plan) · [Secrets](#secrets) · [Controller link](#controller-link) · [Per access point](#per-access-point) · [Build and boot tooling](#build-and-boot-tooling) · [Hardware](#hardware) · [Test client](#test-client) · [Experimental settings](#experimental-settings) · [Applying changes](#applying-changes)

## How site.conf works

`site.conf` is a bash file that the build, the boot tooling and the test tools source. It is never committed (`.gitignore` excludes it). Start from the template:

```sh
cp site.conf.example site.conf
```

It holds three kinds of entries:

- **Plain values**, such as `MGMT_VLAN=10`.
- **Shell functions that print a secret**, such as `wifi_psk() { cat ~/.config/u6e/"$1".psk; }`. A secret is read only when a script needs it, so it can come from a file, a password manager or anything else that prints it.
- **One block per access point**, inside `case ${U6E_AP:-ap1} in … esac`. Every script picks the access point named by `U6E_AP` (default `ap1`) and reads that block.

The examples on this page use documentation addresses (`192.0.2.x`) and `example.org` names. Replace them with your own.

## Management network

The access point is managed over a tagged VLAN on its uplink with a static address, as the stock firmware runs with a UniFi controller's static network settings. Nothing is addressed on the untagged side.

| Setting | Example | What it does |
|---|---|---|
| `MGMT_VLAN` | `10` | The management VLAN on the uplink. Its interface is `vlan<id>`. |
| `MGMT_ADDR` | `192.0.2.16/24` | The access point's address with prefix length. Set in each access point's block. |
| `MGMT_GW` | `192.0.2.1` | The default gateway. The agent's [network check](booting.md#fallback-to-stock) also watches it. |
| `MGMT_DNS` | `192.0.2.53` | The resolver written to `/etc/resolv.conf` (no resolver daemon runs). |
| `MGMT_DOMAIN` | `example.net` | The search domain in `/etc/resolv.conf`. |
| `MGMT_NTP` | `192.0.2.123` | The NTP server(s), names or addresses separated by spaces, which chronyd keeps the time from. The access point has no battery-backed clock. |
| `LOG_SERVER` | `192.0.2.10:514` | The syslog collector (`address:port`) the whole journal is sent to, over UDP in RFC 5424 format. |
| `ROOT_AUTHORIZED_KEYS` | `/root/.ssh/id_ed25519.pub` | The file installed as root's `authorized_keys` in the image. |

## Client VLANs

Every Wi-Fi client lands in a VLAN. Each VLAN is bridged, unaddressed, from the uplink into a bridge `br<id>`, and hostapd adds the radios' interfaces to those bridges.

| Setting | Example | What it does |
|---|---|---|
| `CLIENT_VLAN` | `20` | The default client VLAN. It must be one of `WIFI_VLANS`. |
| `WIFI_VLANS` | `"20 30"` | Every VLAN a client can land in, including those RADIUS assigns. Defaults to `CLIENT_VLAN`. |

The bridges run without multicast snooping: with no multicast querier on a VLAN, memberships would expire and the bridge would stop forwarding groups such as mDNS to the radios. [VLANs and the NSS offload](vlans-and-offload.md) explains how clients are kept in their VLAN.

## Wi-Fi plan

`boot/wifi-up.sh` turns these settings into hostapd configuration. [Wi-Fi](wifi.md) describes what each kind of SSID and radio feature does.

| Setting | Example | What it does |
|---|---|---|
| `WIFI_COUNTRY` | `KR` | The regulatory country, applied to every radio before hostapd starts. Check what your country allows. |
| `WIFI_SSIDS` | see below | One line per SSID: `name\|kind\|bands\|VLAN[\|options]`. |
| `WIFI_24` | `"hw_mode=g`<br>`channel=13"` | The 2.4 GHz radio's own hostapd lines (mode, channel, width). |
| `WIFI_5` | `hw_mode=a`, `channel=149`, … | The 5 GHz radio's hostapd lines. The template sets it per access point. |
| `WIFI_6` | `op_class=134`, `channel=53`, … | The 6 GHz radio's hostapd lines. The template sets it per access point. |
| `WIFI_TXPOWER` | `"22 26 26"` | Transmit power in dBm for the 2.4, 5 and 6 GHz radios. The regulatory limit still applies. |
| `WIFI_6_MBSSID` | `1` | `1` puts all 6 GHz networks in one Multiple BSSID set (one beacon for all). `0` gives each its own. |
| `WIFI_TIME_ZONE` | `EST5EDT,M3.2.0,M11.1.0` | Optional. The local time zone, a POSIX TZ string, which every 5 and 6 GHz BSS advertises in its probe responses beside the UTC time (the Time Zone element). Unset, no time is advertised: 802.11 wants both or neither. |
| `WIFI_COLORS` | `"11 22 33"` | Each radio's HE BSS colour (2.4, 5, 6 GHz), different from any access point in range on the same channel. Set per access point. |
| `WIFI_RADSEC_SERVER` | `radius.example.org` | The RADIUS server for `ent` and `psk-mab` SSIDs, reached over TLS (RadSec) on port 2083. Its IPv4 address is resolved at build time. |
| `WIFI_HS20_*` | see below | Hotspot 2.0 (Passpoint) for the `ent` SSIDs with the `hs20` option. Unset unless such an SSID exists. |

### The SSID list

Each line of `WIFI_SSIDS` is `name|kind|bands|VLAN`, optionally followed by `|options`:

```sh
WIFI_SSIDS=(
	"example-enterprise|ent|5 6|20"
	"example-iot|psk-mab|24 5|20"
	"example|sae|24 5 6|20"
)
```

| Field | Values |
|---|---|
| `name` | The SSID |
| `kind` | `sae` (WPA3-Personal), `ent` (WPA3-Enterprise over RadSec), `psk-mab` (WPA2-Personal plus RADIUS MAC authentication) or `owe` (Enhanced Open) |
| `bands` | Any of `24`, `5` and `6`. 6 GHz admits only WPA3 and OWE, so `psk-mab` cannot use it. |
| `VLAN` | The SSID's default VLAN. A `sae` or `owe` client always lands here; RADIUS assigns `ent` and `psk-mab` clients to one of `WIFI_VLANS`. |
| `options` | Optional, space-separated; each is off unless named. `sae-pk` on a `sae` SSID, `hs20` and `td` on an `ent` SSID, `transition` on an `owe` SSID (see below). Any other option is refused. |

The first SSID on a radio uses the radio's own interface (`wlan5`); each further one gets a BSS of its own (`wlan5-1`, `wlan5-2`, …). An `owe` SSID with `transition` takes two BSSs on 2.4 and 5 GHz. A radio carries at most eight.

| Option | Kind | What it does |
|---|---|---|
| `sae-pk` | `sae` | SAE-PK: the access point proves it holds the key whose fingerprint the password carries. `wifi_psk` prints the SAE-PK password and `wifi_sae_pk` its key; see [SAE-PK keys](#sae-pk-keys). |
| `hs20` | `ent` | Hotspot 2.0 (Passpoint), described by `WIFI_HS20_*`; see [Hotspot 2.0](#hotspot-20-passpoint). Authentication stays the SSID's 802.1X over RadSec. |
| `td` | `ent` | Transition disable: a client that joined once never takes the SSID with WPA2-Enterprise again. Name it only when every access point that serves the SSID runs WPA3-Enterprise. |
| `transition` | `owe` | OWE transition mode: on 2.4 and 5 GHz, a visible open BSS for clients without OWE beside a hidden OWE BSS (SSID `owe-<4 hex digits>`, from the name). 6 GHz runs the OWE BSS alone. |

Both BSSs of transition mode put their clients in the SSID's VLAN. [Wi-Fi](wifi.md#options) describes each option.

```sh
WIFI_SSIDS=(
	"example-enterprise|ent|5 6|20|hs20"
	"example-open|owe|24 5 6|20|transition"
	"example|sae|24 5 6|20|sae-pk"
)
```

### SAE-PK keys

An `sae-pk` SSID needs an SAE-PK password and the key pair it is derived from. hostapd's `sae_pk_gen` makes the password from a P-256 key and the SSID; the hostapd package installs it as `/usr/libexec/hostapd/sae_pk_gen`:

```sh
openssl ecparam -name prime256v1 -genkey -noout -outform der -out example.der
/usr/libexec/hostapd/sae_pk_gen example.der 3 example
```

The second argument is `Sec`, how hard a key with the same fingerprint is to find: `3` takes seconds to generate, `5` far longer. The tool prints a line `sae_password=<password>|pk=<m>:<key>` and, in comments, longer forms of the same password. Have `wifi_psk` print the password and `wifi_sae_pk` print everything after `pk=`; both are secrets, and the key is bound to the SSID's name, so a renamed SSID needs a new one. Clients type the password as it is, hyphens included.

### Hotspot 2.0 (Passpoint)

Settings for the `ent` SSIDs with the `hs20` option, as plain values. With such an SSID, `WIFI_HS20_DOMAINS` and `WIFI_HS20_REALMS` are required and the build stops without them.

| Setting | Example | What it does |
|---|---|---|
| `WIFI_HS20_DOMAINS` | `"example.org"` | The operator's domains, space-separated (the ANQP Domain Name list). A client whose credential names one treats the network as its home network. |
| `WIFI_HS20_REALMS` | `"example.org:peap,ttls"` | The NAI realms, space-separated, each `<realm>:<methods>` with the EAP methods comma-separated: `tls` (EAP-TLS), `ttls` (EAP-TTLS with MSCHAPv2), `peap` (PEAP with EAP-MSCHAPv2). List those your RADIUS server accepts. |
| `WIFI_HS20_OIS` | `"aabbcc"` | Optional. Roaming consortium OIs, hex, space-separated. |
| `WIFI_HS20_VENUE` | `"2 7 eng:Example office"` | Optional. The venue group and type (IEEE 802.11 venue codes; `2 7` is a professional office) and its name as `<language>:<name>`. |
| `WIFI_HS20_OPERATOR` | `"eng:Example"` | Optional. The operator's friendly name, `<language>:<name>`. |

### Radio lines

`WIFI_24`, `WIFI_5` and `WIFI_6` are raw hostapd lines. The template's 5 GHz block shows a typical 80 MHz setup:

```sh
WIFI_5="hw_mode=a
channel=149
no_pri_sec_switch=1
ht_capab=[HT40+]
ieee80211ac=1
vht_oper_chwidth=1
vht_oper_centr_freq_seg0_idx=155
he_oper_chwidth=1
he_oper_centr_freq_seg0_idx=155"
```

`boot/wifi-up.sh` adds the radios' HT and VHT capabilities itself, so the site's `ht_capab` only needs to carry the channel width. `no_pri_sec_switch=1` (one of our hostapd patches) keeps the primary channel where you put it; see [Wi-Fi](wifi.md#channels-and-power).

## Secrets

Secrets are shell functions that print the secret on standard output. The build calls them when it renders an image; the images are root-only for that reason.

| Function | Prints | Used for |
|---|---|---|
| `stock_password` | The stock firmware's SSH password | The boot tooling's login to stock |
| `wifi_psk <SSID>` | The passphrase of one SSID | `sae` and `psk-mab` SSIDs; for an `sae-pk` SSID, its SAE-PK password |
| `wifi_sae_pk <SSID>` | `<m>:<base64 key>`, as `sae_pk_gen` prints it after `pk=` | The access point's SAE-PK key, for `sae-pk` SSIDs only |
| `wifi_ft_key` | 64 hex digits | The key the radios exchange 802.11r roaming keys with |
| `radsec_ca` | PEM | The CA the RADIUS server's certificate must chain to |
| `radsec_cert` | PEM | This access point's RadSec client certificate |
| `radsec_key` | PEM (encrypted) | Its private key |
| `radsec_key_pass` | Text | The passphrase of that key |
| `agent_key` | PKCS#8 PEM, Ed25519 | The access point's own key for the controller link. Per access point. |
| `ssh_host_key` | OpenSSH private key, unencrypted Ed25519 | The image's SSH host key. Per access point, optional. |
| `wifi_test_eap` | Identity and password, one per line | The test client's RADIUS account |
| `wifi_eap_ca` | PEM | The EAP server's CA, for the test client |

## Controller link

These are optional. Without `CONTROLLER`, the access point runs no controller link.

| Setting | Example | What it does |
|---|---|---|
| `CONTROLLER` | `controller.example.org:8443` | The controller's agent listener (`host:port`). |
| `CONTROLLER_KEY` | 64 hex digits | The controller's Ed25519 public key, which the agent pins. A plain value, not a secret. It also sets the site's OCE IP subnet identifiers apart from other sites'; without it, another site with the same VLAN number advertises the same ones. |
| `CONFIG_KEY` | 64 hex digits | The public half of the controller's configuration key, which signs live Wi-Fi configurations. Without it, the access point applies none. |
| `agent_key` | function, per access point | The access point's Ed25519 private key (PKCS#8 PEM). The controller lists its public half. |

`CONFIG_KEY` is a different key from the link's `CONTROLLER_KEY`: someone who can only speak on the link cannot make an access point run a configuration. See [The controller](controller.md#keys).

## Per access point

`U6E_APS` lists every access point; `U6E_AP` (default `ap1`) picks the one a script works on. Each has a block in the `case` statement:

```sh
U6E_APS="ap1 ap2"
case ${U6E_AP:-ap1} in
ap1)
	AP_HOSTNAME=u6e-ap1
	MGMT_ADDR=192.0.2.16/24
	AP_LED=off
	WIFI_COLORS="11 22 33"
	agent_key() { cat ~/.config/u6e/agent-ap1.pem; }
	ssh_host_key() { cat ~/.config/u6e/ssh-host-ap1; }
	power_off() { echo "power_off: not configured" >&2; return 1; }
	power_on() { echo "power_on: not configured" >&2; return 1; }
	WIFI_5="…"
	WIFI_6="…"
	;;
*) echo "site.conf: unknown U6E_AP '$U6E_AP'" >&2; return 1 ;;
esac
```

| Setting | What it does |
|---|---|
| `AP_HOSTNAME` | The image's host name, and the alias its host keys are checked under. |
| `MGMT_ADDR` | Its management address. The other access points' addresses become its peers for the 802.11k neighbor exchange. |
| `AP_LED` | The status LED: `off`, `blue` or `white`. |
| `WIFI_COLORS` | Its radios' HE BSS colours. |
| `agent_key` | Its controller-link key (with `CONTROLLER`). |
| `ssh_host_key` | Optional. Its SSH host key, the same in every image of it. Without it, the image makes new keys at every boot. |
| `power_off`, `power_on` | Optional. Cut and restore its power, for example through the smart plug of its PoE injector (`boot/powercycle.sh`). |
| `WIFI_5`, `WIFI_6` (and `WIFI_24`) | Its radios' lines, when they differ from the site-wide ones. |

## Build and boot tooling

| Setting | Default | What it does |
|---|---|---|
| `BLOBS` | (required) | The checkout of the [proprietary files](getting-started.md#the-proprietary-files-blobs), relative to the repository. |
| `NATIVE_BUILD` | empty | `"<ssh login> <OrbStack machine>"` on an Apple silicon Mac, where the arm64 builds run natively whenever it answers. Empty or unreachable: they run here under `qemu-user`. |
| `STOCK_USER` | (required) | The stock firmware's SSH user (your UniFi controller's device-authentication user). |
| `AP_KNOWN_HOSTS` | unset | The known_hosts file the boot tooling checks each access point's host keys against. Unset, no host key is checked. See [Host keys](booting.md#host-keys). |
| `U6E_PERSIST` | `0` | `1`: the image re-arms its own boot once the management network is up. `0`: every boot is one-shot. See [Persistent mode](booting.md#persistent-mode). |
| `KEEP_IMAGES` | `3` | The newest kept images of each access point that pruning always keeps. |
| `MIN_FREE_GIB` | `15` | The free space in GiB a run needs on the checkout's filesystem. |

## Hardware

| Setting | Default | What it does |
|---|---|---|
| `AP_LED` | (per access point) | The status LED colour, `off`, `blue` or `white`. |
| `BT_POWERED` | `1` | `1`: BlueZ powers the Bluetooth controller at boot. `0`: it stays off until powered by hand (`bluetoothctl power on`). |

## Test client

The tools in `test/` drive a separate Linux machine with a Wi-Fi card. See [Testing](testing.md).

| Setting | Example | What it does |
|---|---|---|
| `TEST_CLIENT` | `user@192.0.2.50` | SSH target of the test client. Its host key must be in your known_hosts. |
| `TEST_NETNS` | `wifi` | The network namespace the card lives in. |
| `TEST_IFACE` | `wlan0` | The card's interface. |
| `TEST_SUPPLICANT` | `/usr/sbin/wpa_supplicant` | Its wpa_supplicant, 2.11 or newer; built with `CONFIG_SAE_PK` to check an `sae-pk` SSID's key. |
| `wifi_test_eap`, `wifi_eap_ca` | functions | The RADIUS test account and the EAP server's CA, for joining `ent` SSIDs. |

## Experimental settings

These are under test. They change what an image does, so an image built without them does none of this. Each is off unless set.

| Setting | What it does |
|---|---|
| `NSS_SHAPERS=<MB>` | Gives the NSS firmware that many MB of host RAM for its shapers at boot (`qca-nss-drv qos_mem_size`), kept until the next boot. A whole number, 1 or more. |
| `U6E_PCC=1` | Has `u6e-nss` create the NSS mirror device `mirror.0` and load `u6e-pcc`, so a client capture can copy a client's offloaded traffic without taking it off the offload. |
| `ATH11K_ATF=0` | Loads `ath11k` with `atf=0`, so the radios' firmware runs without airtime fairness. `1` sets it on explicitly; unset, the driver's default (on) applies. |

**`NSS_SHAPERS`.** On its own, the firmware's shaper pool holds one interface shaper and about 410 classes, and refuses a second shaper tree. A client limited in both directions needs two trees (its BSS's and the uplink's), so per-client limits in both directions need `NSS_SHAPERS`. Every MB comes out of the access point's own RAM. Unset, the firmware gets no host RAM for its shapers. See [u6e-shaper](../pkg/u6e-shaper/README.md).

**`U6E_PCC`.** Loading the module costs every access point something, whether a capture runs or not: while it is registered, ECM keeps every DNS (port 53) connection on the CPU; registering drops every connection from the hardware once; and it cannot be unloaded, because ECM holds it until the next boot. Unset, the module is in the image but nothing loads it and no mirror device is created. See [u6e-capture](../pkg/u6e-capture/README.md).

**`ATH11K_ATF`.** A BSS on the QCN9074 with a sleeping client holds its group frames and sends them in bursts, seconds late, so broadcasts reach sleeping clients late or not at all. Airtime fairness is one suspect: the firmware reads `atf` when it starts, so only an image that sets it can test it. See [NSS](components/nss.md).

## Applying changes

- **Any edit to `site.conf` or to the file `ROOT_AUTHORIZED_KEYS` names changes every image.** Their checksum is one of each image's inputs, so the next `deploy.sh` builds new images and boots every access point.
- **Wi-Fi changes without a reboot.** `U6E_AP=ap1 boot/wifi-up.sh` installs the current Wi-Fi configuration on a running access point and restarts `u6e-wifi`. This drops any configuration the controller applied live since boot, and clients reconnect.
- **Live changes through the controller.** With `CONFIG_KEY` set, the controller can apply a new Wi-Fi configuration with the least disruption each radio allows. See [Operations](operations.md#live-wi-fi-configuration).
