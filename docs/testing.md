# Testing

The tools that check access points on the air, and the tests that need no access point.

**Contents:** [On-air tools](#on-air-tools) · [The test client](#the-test-client) · [Offline checks of the build tooling](#offline-checks-of-the-build-tooling) · [Rust tests](#rust-tests) · [The controller without hardware](#the-controller-without-hardware)

## On-air tools

The tools in `test/` drive a separate Linux machine with a Wi-Fi card (the test client) and the access point named by `U6E_AP`, using `site.conf`.

| Tool | What it does |
|---|---|
| `test/join.sh "<SSID>" [<BSSID>]` | Joins a network as its kind requires, gets an address, pings the gateway 20 times, and reports the association, connects, disconnects and unprotected beacons; it fails when the gateway never answered. `KEYS=1` also prints the beacon protection key. |
| `test/sniff.sh <MHz> <width> [<center MHz>] <seconds> <out.pcap>` | Captures on the test client's card in monitor mode for that long, then returns it to managed mode. The arguments are `iw`'s `set freq` ones, for example `5745 80 5775`. |
| `test/bip-verify.py <pcap> <BSSID> <key>` | Checks the beacon protection signature (BIP-CMAC-128, IEEE 802.11-2024 §12.5.3) of every beacon of a BSS in a capture. |
| `U6E_AP=<ap> test/oce-retry.sh <interface> [<count>]` | Counts how many times a radio sends an unacknowledged probe response and action frame (OCE allows at most 3 retries of a probe response). |

`join.sh` uses FT-SAE or SAE for `sae` networks (requiring SAE-PK for an `sae-pk` one), FT-EAP or EAP-SHA256 with the test account for `ent`, WPA2-PSK for `psk-mab`, and OWE for `owe`. Checking an AP's SAE-PK key takes a wpa_supplicant built with `CONFIG_SAE_PK`; one without it accepts `sae_pk=1` and joins without checking. With protected management frames, beacon protection is enforced, so a beacon that fails its check shows as a disconnect.

`oce-retry.sh` sends `<count>` (default 200) of each frame to an absent station with `test/mgmtsend.c` (built for the access point and copied there), and reads the firmware's over-the-air attempt counter around them, minus the background rate over the same time.

A typical beacon protection check:

```sh
KEYS=1 test/join.sh "example" 02:00:00:00:00:10      # note the BIGTK key ID and key
test/sniff.sh 5745 80 5775 10 /tmp/beacons.pcap
test/bip-verify.py /tmp/beacons.pcap 02:00:00:00:00:10 <key>
```

## The test client

Set it up in `site.conf` (see [Configuration](configuration.md#test-client)):

- **`TEST_CLIENT`**: an SSH target whose host key is in your known_hosts. It is sent the test account.
- **`TEST_NETNS`** and **`TEST_IFACE`**: its Wi-Fi card, in a network namespace of its own.
- **`TEST_SUPPLICANT`**: wpa_supplicant 2.11 or newer.
- **`wifi_test_eap`**, **`wifi_eap_ca`**: a RADIUS account (identity and password) and the EAP server's CA, for `ent` networks.

The client also needs `iw`, `dhcpcd` and `tcpdump`, and `sudo` for the test user. The build machine needs `tshark` (for `sniff.sh` and `bip-verify.py`), Python's `cryptography` module (for `bip-verify.py`) and the aarch64 cross compiler (for `mgmtsend`).

The tools remove what they write on the client (configuration, keys, logs) when they finish.

## Offline checks of the build tooling

**`test/ap-image.sh`** needs no access point. In a scratch directory with a stub `prep-rootfs.sh`, it checks which image `ap-image.sh` picks:

- an image built with `BOOT=0` is the one booted next;
- changed inputs, or a deleted image, mean a new build;
- `FORCE=1` reuses the kept image;
- a failed build stops `deploy.sh` and records nothing.

Over commits to a scratch clone of the repository, it also checks that only a change to what goes into an image changes its key: a README, test, controller or controller-only dependency change does not; an agent or helper source, an agent dependency or a `prep-rootfs.sh` change does.

```sh
test/ap-image.sh
```

**`test/wifi-up.sh`** needs no access point either. In a scratch directory, it renders `site.conf.example` with invented secrets through `boot/wifi-up.sh --print` and checks the hostapd configuration that comes out:

- no BSS offers WNM sleep mode;
- every radio has the country (802.11d), and only the 5 and 6 GHz ones have the 802.11h options;
- an `ent` SSID sets transition disable only with the option `td`, which no other kind takes;
- the OCE IP subnet identifier is the same on every access point of a site and differs between VLANs and between sites;
- the lines that install the radios' configurations are those of the script the controller's tests read (`pkg/u6e-controller/tests/fixtures/u6e-wifi.sh`).

```sh
test/wifi-up.sh
```

**`test/helper-units.sh`** needs no access point either, but root, systemd and host builds of the helpers:

```sh
cargo build -p u6e-shaper -p u6e-capture -p u6e-qos
sudo test/helper-units.sh
```

It starts the `u6e-shaper@`, `u6e-capture@` and `u6e-qos` units with their sandboxes exactly as `prep-rootfs.sh` writes them, and checks that each one's command and, where it has one, its last step ran (and that `u6e-qos`, which keeps running, answers a request), so a sandbox systemd cannot set up (`226/NAMESPACE`) fails here rather than on an access point. Only what an access point has and a build machine lacks is swapped: the binaries, the sockets' group and, where ECM is not loaded, its `/proc/sys` files. It removes everything it adds.

## Rust tests

```sh
cargo test --workspace
```

| Crate | Notable tests |
|---|---|
| `u6e-proto` | The golden test of the wire format, the configuration hash and the signed bytes (see [Changing the protocol](../pkg/u6e-proto/README.md#changing-the-protocol)); delta coding; strict parsing |
| `u6e-agent` | Parsers against recorded nl80211 replies, hostapd answers and ECM dumps in `tests/fixtures/`; the link against a local controller |
| `u6e-guard` | Rules, enforcement plans and the mDNS table offline; the `live` tests against a real kernel in a network namespace of their own |
| `u6e-capture` | Filters (through the BPF interpreter), pcapng, restore logic; the `live` tests in a network namespace |
| `u6e-shaper` | Planning and applying against a faked host |
| `u6e-qos` | Strict parsing of hostapd's requests; the nftables table rendered for MSCS and SCS, and the DSCP of each user priority checked against the radio's DSCP-to-TID table; applying and undoing against a faked host; connections answered one at a time in the order they came, root's only |
| `u6e-spectral` | Decoding a recorded 80 MHz scan (`tests/fixtures/radio5-80mhz.relay`) |
| `u6e-controller` | Integration tests of the controller, one program with a file for each subject (`tests/controller/`), mutual TLS with generated certificates (`tests/fixtures/mtls/make.sh`) and the RF planner against scratch git repositories among them. With `promtool` (Debian's `prometheus`) they check the metrics' format, without it they skip that |

The `live` tests need `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`, `ip`, and `tc` (the guards') or `nft` (the capture's, the shaper's and the QoS helper's); without them they say so and pass.

New fixtures from a real access point come from the agent's `record` example (`pkg/u6e-agent/examples/record.rs`), run on the access point with a directory to write to. It replaces every MAC, address, SSID and the regulatory country with neutral values as it writes them.

## The controller without hardware

`cargo run -p u6e-controller --example replay` serves the controller's UI fed by two simulated access points; see [u6e-controller](../pkg/u6e-controller/README.md#the-replay-example).
