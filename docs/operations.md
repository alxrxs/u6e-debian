# Operations

Running access points day to day: logs, telemetry, the watchdog, firmware crashes, kept images and live configuration changes.

**Contents:** [Logs](#logs) · [Kernel log on the wire](#kernel-log-on-the-wire) · [Telemetry](#telemetry) · [Watchdog](#watchdog) · [Radio firmware crashes](#radio-firmware-crashes) · [Image retention and pruning](#image-retention-and-pruning) · [Live Wi-Fi configuration](#live-wi-fi-configuration) · [Updating access points](#updating-access-points) · [Useful commands](#useful-commands)

## Logs

The access point keeps logs only in RAM: the journal is volatile and holds at most 8 MB. Everything goes to your syslog collector instead:

- `systemd-netlogd` sends the whole journal to `LOG_SERVER` over UDP in RFC 5424 format.
- It starts once the management network is routable, and then forwards what was logged before from the journal, so nothing from early boot is lost.
- It is our rebuild of Debian's package, without a spurious error at each journal file rotation; see [systemd-netlogd](components/netlogd.md).

Debian's maintenance timers (`apt-daily`, `apt-daily-upgrade`, `dpkg-db-backup`, `fstrim`) are masked: an image built from held packages and living in RAM gives them nothing to do.

## Kernel log on the wire

The kernel log also goes out live over netconsole, as UDP to port 6666 on the management VLAN's broadcast address. A hang that ends without a reset or a pstore record still leaves its last messages there. Capture them on any host on that segment:

```sh
tcpdump -A 'vlan <MGMT_VLAN> and udp port 6666'
```

Debug-level kernel messages stay off the consoles (console level 7), because consoles are written synchronously and a flood of debug messages could stall the access point. The journal still has them.

## Telemetry

`u6e-agent` writes one line of the access point's state to the log 2 minutes after it starts and then every 5 minutes: load, free memory, Wi-Fi firmware crashes so far, the stations of each BSS, and the thermal zones (the SoC's sensors and each radio's own). A long run can be read back from the syslog collector.

With a controller configured, the agent also streams the full Wi-Fi state (radios, networks, clients, events, flows) to it; see [The controller](controller.md) and [u6e-agent](../pkg/u6e-agent/README.md).

## Watchdog

A hang ends in a warm reset, which keeps pstore so the crash can be read back from stock:

- systemd pets the hardware watchdog (`RuntimeWatchdogSec=30s`, `RebootWatchdogSec=2min`).
- The kernel panics on soft and hard lockups and on an oops (`kernel.panic_on_oops = 1`), and reboots 10 seconds after a panic.

After the reset, the access point comes back in stock (unless persistent mode re-armed it), where `boot/ramoops.sh` prints the records; see [Booting](booting.md#recovery).

## Radio firmware crashes

When a radio's firmware crashes, the access point keeps the crash dump and reboots, because a radio the driver recovers comes back serving clients with almost no downlink (iPhones leave it every 20 to 60 seconds), and restarting hostapd does not help.

1. **Keep the dump.** A udev rule hands the device coredump to `u6e-coredump`, which compresses it into `/var/lib/u6e-coredump/<time>-<device>.gz` (the latest one only, readable by root only: firmware memory holds the session keys) and logs where it is. A dump left in sysfs disappears after five minutes.
2. **Not within 10 minutes of boot.** If the access point has been up for less than 10 minutes, it does not reboot, and the radio runs on as the driver recovered it. A radio that crashes at every start therefore cannot keep the access point rebooting.
3. **Save it across the reboot.** Otherwise the dump goes to raw eMMC sectors past the boot traces (data from sector 5010001, then a header at sector 5010000, so a torn write leaves no header), up to 32 MiB, and the access point reboots.
4. **Put it back.** At the next boot, `u6e-coredump-restore` copies it back into `/var/lib/u6e-coredump/` and wipes the raw copy.

Each step is logged under the tag `u6e-coredump`. A compressed dump of a 5 or 6 GHz radio is about 4 MB. The agent counts the crashes from the kernel log and reports them.

Fetch a dump with `scp root@<ap>:/var/lib/u6e-coredump/*.gz .`, but remember that it contains key material.

## Image retention and pruning

Every image `deploy.sh` builds is kept in `images/`. After a run that went through for every access point, `deploy.sh` prunes them with `prune-images.py`. It keeps:

- each access point's running image (`stamps/running-<ap>`);
- its image of the current inputs (`stamps/built-<ap>`);
- the newest `KEEP_IMAGES` (default 3) of each access point.

It prunes nothing while what an access point runs is not known, which includes a stamp, or `stamps/` itself, that it cannot read.

The pruner is safe to run as root in a directory another user can write:

- It opens every directory and file through a descriptor of the one it is in, never following a link and never waiting on a FIFO.
- It reads a stamp or a `MANIFEST` only if it is a small regular file.
- It first renames an image to `.<id>.pruning`, then empties and removes it, so a prune cut short leaves nothing under an image's name; the next prune removes the leftover. Nothing takes a dot-name for an image.
- An error on one image skips that image, with a message, never the whole run.

To free room by the same rule outside a run, as root:

```sh
./prune.sh --dry-run    # list what the rule would remove
./prune.sh              # remove it, under the lock deploy.sh takes
```

To prune another checkout's images by this checkout's rule and script, source `site.conf` and `ap-image.sh` and run `prune_images <tree>`.

A build needs `MIN_FREE_GIB` (default 15) GiB free on the checkout's filesystem; `deploy.sh` refuses to start with less and tells you to prune.

The controller keeps its own copy of the images it rolls out and prunes them by a similar rule; see [The controller](controller.md#image-rollouts).

## Live Wi-Fi configuration

With `CONFIG_KEY` set and a controller with `[configs]`, the controller can change the radios' configuration without a reboot. This is the only way the radios' configuration changes on a running image, so the configuration hash an access point reports always says what runs.

**What is sent.** Each radio's hostapd file, as `boot/wifi-up.sh` renders it, and its transmit power. The controller signs them with its configuration key, for one access point, under a sequence number and with ten minutes of validity.

**What the access point checks.** The signature, that the configuration is for this access point, that its sequence number is newer than the last one applied and than the image's build time, that it is still valid by a synchronized clock, its SHA-256, every file (nothing outside hostapd's own run directories) and every new channel or power against what the radio and the regulatory domain allow now.

**How each radio takes it**, the least disruptive way:

| Change | How it is applied |
|---|---|
| BSS settings hostapd rereads at each use (BSS load period, DTIM, FILS Discovery, multicast-to-unicast, RNR, inactivity and low-ACK limits) | Set in place on the running hostapd, then the beacons are rebuilt |
| A new channel or width | A channel switch announced over 5 beacons |
| A DFS channel that needs a radar check first | A restart of `u6e-wifi`, whose hostapd runs the check off the air (a minute, ten on weather-radar channels) |
| A new power alone | Set through nl80211 |
| Anything else | A restart of `u6e-wifi`, after every client that supports it is asked to move to another access point (802.11v) |

A step that fails is undone, and the previous configuration is put back if the radios do not come up after a restart. hostapd's own reloads are not used: they disconnect the clients or give their networks new group keys without telling them.

**Where it lives.** The configuration is installed in `/run/u6e-wifi`, root's alone (it holds the passphrases and keys). A restart of `u6e-wifi` keeps it; the next boot returns to the image's own. Running `boot/wifi-up.sh` against the access point drops it.

**Replay protection.** Sequence numbers are the controller's signing times in milliseconds, and the image's build time is their floor: a configuration signed before the image was built never applies on it, not even after a reboot has forgotten the last one applied. Nothing applies until chronyd has synchronized the clock, because the access point boots with its clock at its image's build date.

See [u6e-agent](../pkg/u6e-agent/README.md#live-wi-fi-configuration) for the agent's and its helper's side, and [The controller](controller.md#live-configuration) for how to send one.

## Updating access points

There are two ways to boot new images. Use one of them per site:

- **`deploy.sh`** builds and boots, one access point after another; see [Getting started](getting-started.md#what-deploysh-does).
- **Controller rollouts**: build with `BOOT=0`, hand each image to the controller with `u6e-controller image add`, and let an admin roll each access point onto its newest image with a health gate and automatic rollback; see [The controller](controller.md#image-rollouts).

## Useful commands

Run these on an access point as root:

| Command | What it shows |
|---|---|
| `cat /etc/u6e-image` | The image's name, build time and versions |
| `systemctl status u6e-wifi u6e-agent u6e-nss u6e-guard` | The main services |
| `journalctl -u u6e-wifi -b` | hostapd's log since boot |
| `hostapd_cli -p /run/hostapd -i wlan5 status` | One radio's state |
| `iw dev` | Every BSS and VLAN interface |
| `u6e-agent --print-snapshot` | The snapshot the agent would send now |
| `u6e-agent --print-flows [--full]` | The per-client flows the agent would send now, and what reading them cost |
| `u6e-arm disarm` | Hand the next boot to stock |
