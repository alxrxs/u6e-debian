#!/bin/bash
# Turn the Debian rootfs into the RAM-boot set of the AP that U6E_AP names:
#   prep-rootfs.sh -> out/{shim.bin,Image,u6e.dtb,u6e.initrd}
# from rootfs/, the kernel in trees.sh's tree and the NSS drivers, wireless stack
# and NSS firmware from nss/build.sh. Run as root after those builds (deploy.sh
# runs it); boot the output with boot/stage.sh.
# Site details (addresses, VLANs, keys, the blobs checkout) come from site.conf.
set -euo pipefail
cd "$(dirname "$0")"
. ./site.conf
MGMT_IF=vlan$MGMT_VLAN CLIENT_IF=vlan$CLIENT_VLAN
WIFI_VLANS=${WIFI_VLANS:-$CLIENT_VLAN}
case " $WIFI_VLANS " in *" $CLIENT_VLAN "*) ;; *) echo "WIFI_VLANS must include CLIENT_VLAN" >&2; exit 1 ;; esac
MGMT_IP=${MGMT_ADDR%/*}
MGMT_BCAST=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_interface(sys.argv[1]).network.broadcast_address)' "$MGMT_ADDR")
INITRD_ADDR=0x52200000   # must match go8.sh
K=$(. kernel/source; echo "$DIR") BP=$(. backports/source; echo "$DIR")
RF=rootfs.ap X=aarch64-linux-gnu- OUT=out
# Each image starts from mkrootfs.sh's rootfs/, so nothing this script wrote
# for an earlier image, or for the other AP, carries over.
rm -rf $RF
cp -a rootfs $RF
DTB=$K/arch/arm64/boot/dts/qcom/ipq5018-ubnt-u6-enterprise.dtb
R=$(cat $K/include/config/kernel.release)

# Identity, access, console.
echo "$AP_HOSTNAME" > $RF/etc/hostname
install -d -m0700 $RF/root/.ssh
install -m0600 "$ROOT_AUTHORIZED_KEYS" $RF/root/.ssh/authorized_keys
# SSH host key: never the rootfs's own, which every image built from it would
# share. ssh_host_key (site.conf) gives the AP its own Ed25519 key, the same in
# every image, for the boot tooling to pin (AP_KNOWN_HOSTS); without it the
# image makes new keys at every boot, as it lives in RAM.
rm -f $RF/etc/ssh/ssh_host_*
if declare -F ssh_host_key > /dev/null; then
	(umask 077; ssh_host_key > $RF/etc/ssh/ssh_host_ed25519_key)
	ssh-keygen -y -P '' -f $RF/etc/ssh/ssh_host_ed25519_key > $RF/etc/ssh/ssh_host_ed25519_key.pub ||
		{ echo "ssh_host_key: no unencrypted OpenSSH private key" >&2; exit 1; }
	grep -q '^ssh-ed25519 ' $RF/etc/ssh/ssh_host_ed25519_key.pub || { echo "ssh_host_key: not an Ed25519 key" >&2; exit 1; }
	printf 'HostKey /etc/ssh/ssh_host_ed25519_key\n' > $RF/etc/ssh/sshd_config.d/u6e-host-key.conf
else
	# sshd-keygen runs on a first boot only (ConditionFirstBoot), and the
	# image's empty machine-id makes none a first boot.
	install -d $RF/etc/systemd/system/sshd-keygen.service.d
	printf '[Unit]\nConditionFirstBoot=\n' > $RF/etc/systemd/system/sshd-keygen.service.d/u6e.conf
fi
install -d $RF/etc/systemd/system/serial-getty@ttyMSM0.service.d
printf '[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200 %%I $TERM\n' \
	> $RF/etc/systemd/system/serial-getty@ttyMSM0.service.d/autologin.conf
rm -f $RF/init
ln -s /sbin/init $RF/init

# Network: mirror stock - management is a tagged VLAN on the uplink with the
# controller's static config (no address on the untagged side).
N=$RF/etc/systemd/network
rm -f $N/*.network $N/*.netdev $N/*.link
{
	printf '[Match]\nType=ether\n\n[Network]\nVLAN=%s\n' $MGMT_IF
	printf 'VLAN=vlan%s\n' $WIFI_VLANS
	printf 'LinkLocalAddressing=no\n'
} > $N/10-uplink.network
# Wi-Fi clients: each VLAN they can land in is bridged, unaddressed; hostapd
# adds the radios (and RADIUS-assigned clients' interfaces) to the bridges.
for v in $WIFI_VLANS; do
	printf '[NetDev]\nName=vlan%s\nKind=vlan\n\n[VLAN]\nId=%s\n' $v $v > $N/20-vlan$v.netdev
	printf '[Match]\nName=vlan%s\n\n[Network]\nBridge=br%s\nLinkLocalAddressing=no\n' $v $v > $N/20-vlan$v.network
	# No multicast snooping: with no querier on the VLAN, memberships expire and
	# the bridge stops forwarding groups such as mDNS to the radios.
	printf '[NetDev]\nName=br%s\nKind=bridge\n\n[Bridge]\nMulticastSnooping=false\n' $v > $N/25-br$v.netdev
	printf '[Match]\nName=br%s\n\n[Network]\nLinkLocalAddressing=no\nConfigureWithoutCarrier=yes\n' $v > $N/25-br$v.network
done
# The uplink GMAC is lan, which the NSS glue arms by name. The radios need no
# .link: the udev rule below creates each one's interface under its name, and a
# .link matching the radio's path would also try to rename its BSS and VLAN
# interfaces.
printf '[Match]\nPath=platform-39d00000.ethernet\n\n[Link]\nName=lan\n' > $N/30-lan.link
printf '[NetDev]\nName=%s\nKind=vlan\n\n[VLAN]\nId=%s\n' $MGMT_IF $MGMT_VLAN > $N/20-$MGMT_IF.netdev
printf '[Match]\nName=%s\n\n[Network]\nAddress=%s\nGateway=%s\n' \
	$MGMT_IF "$MGMT_ADDR" "$MGMT_GW" > $N/20-$MGMT_IF.network
# The AP resolves a name only now and then (the NTP server): the static
# resolver, no resident daemon.
rm -f $RF/etc/resolv.conf
printf 'nameserver %s\nsearch %s\n' "$MGMT_DNS" "$MGMT_DOMAIN" > $RF/etc/resolv.conf
W=$RF/etc/systemd/system/multi-user.target.wants
ln -sf /usr/lib/systemd/system/systemd-networkd.service $W/systemd-networkd.service

# Boot traces on raw eMMC sectors past the last partition (survive the
# fallback to stock): early marker at 5000000, full log at 5001000; the last
# firmware crash dump goes at 5010000 (up to 32 MiB, see u6e-coredump).
cat > $RF/usr/local/sbin/u6e-bootlog <<'LOG'
#!/bin/sh
# Full boot trace once the system is up; raw sectors only, never stock's filesystems.
{
	echo "=== U6E Debian boot $(date -u +%FT%TZ) ==="
	uname -a
	echo "--- cmdline"; cat /proc/cmdline
	echo "--- links"; ip -br link
	echo "--- addrs"; ip -br addr
	echo "--- routes"; ip route
	echo "--- failed units"; systemctl --no-pager --failed | head -20
	echo "--- dmesg"; dmesg
} 2>&1 | head -c 1000000 | dd of=/dev/mmcblk0 bs=512 seek=5001000 conv=fsync,sync 2>/dev/null
LOG
chmod 0755 $RF/usr/local/sbin/u6e-bootlog
cat > $RF/etc/systemd/system/u6e-bootlog.service <<'UNIT'
[Unit]
Description=U6E boot trace to eMMC
After=multi-user.target network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/u6e-bootlog
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-bootlog.service $W/u6e-bootlog.service
cat > $RF/usr/local/sbin/u6e-bootmark <<'MARK'
#!/bin/sh
# Proof of life independent of systemd ordering: a marker as soon as the eMMC
# exists, then at 120 s the pending jobs and dmesg (shows what a stall waits on).
for _ in $(seq 120); do [ -b /dev/mmcblk0 ] && break; sleep 1; done
mark() { head -c 500000 | dd of=/dev/mmcblk0 bs=512 seek=5000000 conv=fsync,sync 2>/dev/null; }
{ echo "=== U6E early $(date -u +%FT%TZ) $(uname -r)"; dmesg; } | mark
sleep 120
{ echo "=== U6E +120s $(uname -r)"; systemctl list-jobs --no-pager 2>&1 | head -40; systemctl --failed --no-pager 2>&1 | head -20; dmesg; } | mark
MARK
chmod 0755 $RF/usr/local/sbin/u6e-bootmark
cat > $RF/etc/systemd/system/u6e-bootmark.service <<'UNIT'
[Unit]
Description=U6E early boot marker on eMMC
DefaultDependencies=no

[Service]
Type=exec
ExecStart=/usr/local/sbin/u6e-bootmark

[Install]
WantedBy=sysinit.target
UNIT
install -d $RF/etc/systemd/system/sysinit.target.wants
ln -sf /etc/systemd/system/u6e-bootmark.service $RF/etc/systemd/system/sysinit.target.wants/u6e-bootmark.service

# A hang must end in a warm reset (back to stock, pstore kept): systemd pets the
# hardware watchdog, the kernel panics on soft/hard lockups and on an oops
# (panic=10 reboots).
install -d $RF/etc/systemd/system.conf.d
printf '[Manager]\nRuntimeWatchdogSec=30s\nRebootWatchdogSec=2min\n' > $RF/etc/systemd/system.conf.d/u6e-watchdog.conf
printf 'kernel.panic_on_oops = 1\n' > $RF/etc/sysctl.d/u6e-panic.conf
# hostapd's netlink sockets take the default receive buffer, which the burst of
# link events at Wi-Fi start-up (every BSS, VLAN and bridge port) overruns.
printf 'net.core.rmem_default = 1048576\n' > $RF/etc/sysctl.d/u6e-netlink.conf
# pam_env reads it on every login.
echo LANG=C.UTF-8 > $RF/etc/default/locale

# Kernel log live on the wire: netconsole to the management VLAN's broadcast
# address, so a hang that ends in the vendor's crash-dump mode (no reset, no
# pstore) still leaves its last messages; capture them on any host on that
# segment with tcpdump -A 'vlan <MGMT_VLAN> and udp port 6666'. Debug messages
# stay off the consoles (level 7): they are written synchronously, and a flood
# of them (ath11k's per-frame debug) stalled an AP until its watchdog reset it;
# the journal still has them.
cat > $RF/etc/systemd/system/u6e-netconsole.service <<UNIT
[Unit]
Description=U6E kernel log to the management VLAN's broadcast (netconsole)
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=oneshot
RemainAfterExit=yes
# A oneshot unit has no start timeout of its own.
TimeoutStartSec=5min
ExecStartPre=/bin/sh -c 'until ip -4 addr show $MGMT_IF 2>/dev/null | grep -q $MGMT_IP; do sleep 1; done'
ExecStart=/usr/sbin/modprobe netconsole
ExecStart=/bin/sh -c 'T=/sys/kernel/config/netconsole/u6e; mkdir -p \$T && echo $MGMT_IF > \$T/dev_name && echo $MGMT_IP > \$T/local_ip && echo $MGMT_BCAST > \$T/remote_ip && echo 6666 > \$T/remote_port && echo 1 > \$T/enabled'
ExecStart=/usr/bin/dmesg -n 7

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-netconsole.service $RF/etc/systemd/system/multi-user.target.wants/u6e-netconsole.service

# Status LED as the site sets it (AP_LED: off, blue or white); the DTS lights
# the blue one from boot (default-state "on").
case $AP_LED in off | blue | white) ;; *) echo "AP_LED must be off, blue or white" >&2; exit 1 ;; esac
cat > $RF/etc/systemd/system/u6e-leds.service <<'UNIT'
[Unit]
Description=U6E status LED
DefaultDependencies=no
After=systemd-udev-settle.service systemd-udevd.service
Before=sysinit.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for l in /sys/class/leds/*; do echo none > $l/trigger; echo 0 > $l/brightness; done; [ @LED@ = off ] || echo 1 > /sys/class/leds/@LED@:status/brightness'

[Install]
WantedBy=sysinit.target
UNIT
install -d $RF/etc/systemd/system/sysinit.target.wants
sed -i "s/@LED@/$AP_LED/g" $RF/etc/systemd/system/u6e-leds.service
ln -sf /etc/systemd/system/u6e-leds.service $RF/etc/systemd/system/sysinit.target.wants/u6e-leds.service

# The AP keeps no logs (the journal is in RAM, 8 MB at most): systemd-netlogd
# sends the whole journal to the site's syslog collector (LOG_SERVER,
# address:port), and u6e-agent logs the AP's state every 5 minutes, so a long
# run can be read back.
install -d $RF/etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=8M\n' > $RF/etc/systemd/journald.conf.d/u6e.conf
# Nothing for Debian's maintenance timers to do on an image built from held
# packages, in RAM.
for t in apt-daily apt-daily-upgrade dpkg-db-backup fstrim; do ln -sf /dev/null $RF/etc/systemd/system/$t.timer; done
install -d $RF/etc/systemd/netlogd.conf.d
printf '[Network]\nAddress=%s\nProtocol=udp\nLogFormat=rfc5424\n' "$LOG_SERVER" \
	> $RF/etc/systemd/netlogd.conf.d/u6e.conf
# It starts once the management network is routable, rather than failing to
# send until then (it forwards what was logged before from the journal).
install -d $RF/etc/systemd/system/systemd-netlogd.service.d
printf '[Unit]\nWants=systemd-networkd-wait-online@%s:routable.service\nAfter=systemd-networkd-wait-online@%s:routable.service\n' \
	$MGMT_IF $MGMT_IF > $RF/etc/systemd/system/systemd-netlogd.service.d/u6e.conf
ln -sf /usr/lib/systemd/system/systemd-netlogd.service $W/systemd-netlogd.service

# Time: chronyd, from the site's NTP server(s). At each update it hands the
# kernel the clock's maximum error, the server's root distance and the offset
# still to slew included (the kernel grows it by 500 ppm in between), which
# hostapd advertises with the time (the Time Advertisement element). The AP
# has no RTC and boots at systemd's build date, so the first updates step the
# clock; rtcsync is what lets chronyd mark the kernel's clock synchronized on
# Linux (there is no RTC to copy to). It starts once the management network
# is routable, as a name it fails to resolve is retried only 28 s later, and
# takes commands on its root-only socket alone (cmdport 0).
for s in $MGMT_NTP; do printf 'server %s iburst\n' "$s"; done > $RF/etc/chrony/chrony.conf
printf 'makestep 1 3\nrtcsync\ncmdport 0\n' >> $RF/etc/chrony/chrony.conf
install -d $RF/etc/systemd/system/chrony.service.d
printf '[Unit]\nWants=systemd-networkd-wait-online@%s:routable.service\nAfter=systemd-networkd-wait-online@%s:routable.service\n' \
	$MGMT_IF $MGMT_IF > $RF/etc/systemd/system/chrony.service.d/u6e.conf
# hostapd checks the RADIUS server's certificate, so Wi-Fi waits for the clock
# (time-sync.target): u6e-clock-synced holds the target until chronyd reports
# its first synchronization, for 60 s at most, so an AP that cannot reach NTP
# still starts its Wi-Fi; restarted, it waits on. Once synchronized, it creates
# /run/systemd/timesync/synchronized (systemd's flag for it), which stays until
# the next boot: the agent and its config helper, which cannot read the
# kernel's clock state (no @clock system calls), go by it. It asks chronyd on
# its socket, as chronyd's user; every other sandbox setting is at its most
# restrictive.
cat > $RF/etc/systemd/system/u6e-clock-synced.service <<'UNIT'
[Unit]
Description=U6E clock synchronized (time-sync.target), once chronyd has synchronized the clock
Wants=chrony.service time-sync.target
After=chrony.service
Before=time-sync.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/chronyc -n -h /run/chrony/chronyd.sock waitsync 0 0.1 0 1
ExecStartPost=/usr/bin/touch /run/systemd/timesync/synchronized
TimeoutStartSec=60
Restart=on-failure
RestartSec=1
StandardOutput=null
User=_chrony
Group=_chrony
RuntimeDirectory=systemd/timesync
RuntimeDirectoryPreserve=yes
# chronyc's own socket, which chronyd answers to.
ReadWritePaths=/run/chrony
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
RemoveIPC=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
ProcSubset=pid
PrivateDevices=yes
DevicePolicy=closed
PrivateNetwork=yes
IPAddressDeny=any
PrivateIPC=yes
PrivateUsers=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-clock-synced.service $W/u6e-clock-synced.service

# Wi-Fi comes up on its own on every boot: u6e-wifi is boot/wifi-up.sh's AP
# side (with the site's Wi-Fi secrets, so root-only, as is the image), and the
# unit runs hostapd under it, restarted if it exits.
(umask 077; boot/wifi-up.sh --print > $RF/usr/local/sbin/u6e-wifi)
chmod 0700 $RF/usr/local/sbin/u6e-wifi
cat > $RF/etc/systemd/system/u6e-wifi.service <<'UNIT'
[Unit]
Description=U6E Wi-Fi (hostapd)
After=u6e-nss.service systemd-networkd.service time-sync.target

[Service]
ExecStartPre=/usr/local/sbin/u6e-wifi prepare
ExecStart=/usr/local/sbin/u6e-wifi run
ExecStartPost=-/usr/local/sbin/u6e-wifi post
ExecStop=/usr/local/sbin/u6e-wifi stop
Restart=always
RestartSec=5
TimeoutStartSec=180

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-wifi.service $W/u6e-wifi.service

# u6e-agent (pkg/u6e-agent): one resident process for the AP's periodic work.
# 802.11k across APs: every 10 s it reads this AP's own neighbor report entries
# (of the radios that are up) from hostapd, serves them to the other APs
# (U6E_APS) on NR_PORT, reads theirs and makes each BSS's neighbor list carry
# the other APs' BSSs of its SSID, changing hostapd only where something
# differs; an AP that stops answering drops out within a round. These entries
# are also OCE's AP Channel Report. It also checks the management network
# (below) and logs the AP's state.
NR_PORT=8211
peers=$(for a in $U6E_APS; do (U6E_AP=$a; . ./site.conf; echo "${MGMT_ADDR%/*}"); done | { grep -vx "$MGMT_IP" || true; } | sed 's/^/--peer /' | tr '\n' ' ')
arm=; [ "${U6E_PERSIST:-0}" = 1 ] && arm=--arm
# With CONTROLLER set, it also streams the AP's Wi-Fi state to the controller,
# which it pins by CONTROLLER_KEY; this AP's own key (agent_key) is root's only,
# and systemd hands the agent a copy (LoadCredential). With CONFIG_KEY too, it
# and its config helper (below) take the live Wi-Fi configurations the
# controller signs with that key (its configuration key, not its link's).
link=
cred=
signer=
if [ -n "${CONTROLLER:-}" ]; then
	[[ ${CONTROLLER_KEY:-} =~ ^[0-9a-fA-F]{64}$ ]] || { echo "CONTROLLER_KEY must be 64 hex digits" >&2; exit 1; }
	install -d -m0700 $RF/etc/u6e-agent
	(umask 077; agent_key > $RF/etc/u6e-agent/key.pem)
	grep -q -- '-----BEGIN PRIVATE KEY-----' $RF/etc/u6e-agent/key.pem || { echo "agent_key: no PKCS#8 private key" >&2; exit 1; }
	link="--controller $CONTROLLER --key %d/key.pem --controller-key $CONTROLLER_KEY"
	cred=LoadCredential=key.pem:/etc/u6e-agent/key.pem
	if [ -n "${CONFIG_KEY:-}" ]; then
		[[ $CONFIG_KEY =~ ^[0-9a-fA-F]{64}$ ]] || { echo "CONFIG_KEY must be 64 hex digits" >&2; exit 1; }
		signer="--config-key $CONFIG_KEY"
		link="$link $signer"
	fi
fi
# The agent runs as its own user with no capabilities: hostapd gives that
# user's group its control sockets (ctrl_interface_group, boot/wifi-up.sh),
# u6e-nss its ECM state device, systemd opens the root-only NSS load file
# for it, u6e-spectral (below) runs the radios' spectral scans for it on a
# socket of that group's, its config helper (below) installs Wi-Fi
# configurations and sets transmit power for it on another, u6e-shaper and
# u6e-capture (below) put its rate limits on the NSS and capture a client for
# it on two more (it reads whether a capture holds the offload back: ECM's
# switches and u6e-capture's restore file), and it asks for
# u6e-arm/u6e-fallback by a file (below) rather than starting them. Every
# sandbox setting is at its most restrictive but where a comment says what
# the agent's work needs instead.
install -d $RF/usr/lib/sysusers.d
printf 'u u6e-agent - "U6E agent" -\n' > $RF/usr/lib/sysusers.d/u6e-agent.conf
chroot $RF systemd-sysusers
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-agent $RF/usr/local/sbin/
cat > $RF/etc/systemd/system/u6e-agent.service <<UNIT
[Unit]
Description=U6E agent: neighbor reports across APs, management network check, state, controller link
After=u6e-nss.service u6e-wifi.service

[Service]
ExecStart=/usr/local/sbin/u6e-agent --listen $MGMT_IP --port $NR_PORT --gateway $MGMT_GW $arm $peers $link
User=u6e-agent
Group=u6e-agent
$cred
# graceful: an AP without NSS stats still starts its agent, reading 0.
OpenFile=/sys/kernel/debug/qca-nss-drv/stats/cpu_load_ubi:nss-load:read-only,graceful
RuntimeDirectory=u6e-agent
RuntimeDirectoryMode=0755
# Where it keeps its place in the client guards' violations, which outlives
# it (tmpfiles, below), so a restarted agent sends none twice.
ReadWritePaths=-/run/u6e-agent-state
Restart=always
RestartSec=10
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
RemoveIPC=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=disconnected
ProtectProc=invisible
# /proc/uptime, loadavg, meminfo, net/arp and sys/kernel: the state it reports.
ProcSubset=all
PrivateDevices=yes
# The Wi-Fi firmware crashes are counted from the kernel log, and the
# clients' flows read from ECM's state device, its major looked up by name.
DeviceAllow=/dev/kmsg r
DeviceAllow=char-ecm_state r
BindReadOnlyPaths=/dev/kmsg -/dev/ecm_state
ProtectKernelLogs=no
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=strict
PrivateMounts=yes
PrivateIPC=yes
PrivateUsers=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# hostapd's control sockets, its own, u6e-spectral's, the config helper's,
# u6e-shaper's and u6e-capture's (UNIX), nl80211 (NETLINK), the peer
# exchange, the controller link and the gateway check (INET, INET6).
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-agent.service $W/u6e-agent.service

# u6e-spectral (pkg/u6e-spectral): a radio's spectral scan for the agent, which
# cannot run one (the scan's debugfs and relay files are root's own, 0600).
# Socket-activated: the agent connects to /run/u6e-spectral/sock (its group's
# alone) to start a scan, the helper ends 10 s after its last client, and
# every scan stops with the client that asked for it. It runs as root for
# those files' owner, with no capabilities, no network and a debugfs that
# holds each radio's four spectral files and nothing else; every other sandbox
# setting is at its most restrictive. Its last step disables every radio's
# scan, however it ended.
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-spectral $RF/usr/local/sbin/
install -d $RF/usr/lib/tmpfiles.d
printf 'd /run/u6e-spectral 0750 root u6e-agent -\n' > $RF/usr/lib/tmpfiles.d/u6e-spectral.conf
spectral_files=
for r in radio24 radio5 radio6; do
	d=/sys/kernel/debug/ieee80211/$r/ath11k
	spectral_files+="BindReadOnlyPaths=-$d/spectral_scan0
BindPaths=-$d/spectral_scan_ctl -$d/spectral_bins -$d/spectral_count
"
done
cat > $RF/etc/systemd/system/u6e-spectral.socket <<'UNIT'
[Unit]
Description=U6E spectrum helper socket, for u6e-agent

[Socket]
ListenStream=/run/u6e-spectral/sock
SocketUser=root
SocketGroup=u6e-agent
SocketMode=0660

[Install]
WantedBy=sockets.target
UNIT
install -d $RF/etc/systemd/system/sockets.target.wants
ln -sf /etc/systemd/system/u6e-spectral.socket $RF/etc/systemd/system/sockets.target.wants/u6e-spectral.socket
cat > $RF/etc/systemd/system/u6e-spectral.service <<UNIT
[Unit]
Description=U6E spectrum helper: radio spectral scans for u6e-agent
After=u6e-wifi.service

[Service]
ExecStart=/usr/local/sbin/u6e-spectral serve
ExecStopPost=/usr/local/sbin/u6e-spectral disable-all
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
RemoveIPC=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
ProcSubset=pid
PrivateDevices=yes
DevicePolicy=closed
PrivateNetwork=yes
IPAddressDeny=any
PrivateIPC=yes
# Identity-mapped rather than root alone, so the agent's group, which the
# helper checks on each client, reads as itself and not as nobody.
PrivateUsers=identity
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
TemporaryFileSystem=/sys/kernel/debug:ro
$spectral_files
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create
UNIT

# The agent's config helper (u6e-agent --config-helper): the live Wi-Fi
# configurations the controller signs (CONFIG_KEY), installed in
# /run/u6e-wifi, root's alone (they hold the secrets; the helper tells the
# agent how each radio takes a new one, the agent never reads them), then
# rendered for the running hostapd with the new powers set, or u6e-wifi
# restarted with them and the previous one put back if the radios do not come
# up. The agent can do none of it (u6e-wifi's files and systemctl are root's,
# the power wants CAP_NET_ADMIN). Socket-activated, one helper per
# connection, on a socket in /run/u6e-wifi-helper, where it also publishes
# the installed configuration's hash for the agent, both its group's alone;
# the helper checks every configuration itself, signature and sequence
# number included. It runs as root for those files and for systemctl, with
# CAP_NET_ADMIN alone (the render's ip, iw) and writes only u6e-wifi's run
# directories and its own; every other sandbox setting is at its most
# restrictive but where a comment says what it needs instead.
printf 'd /run/u6e-wifi 0700 root root -\nd /run/u6e-wifi-helper 2750 root u6e-agent -\n' \
	> $RF/usr/lib/tmpfiles.d/u6e-wifi.conf
cat > $RF/etc/systemd/system/u6e-wifi-config.socket <<'UNIT'
[Unit]
Description=U6E Wi-Fi configuration helper socket, for u6e-agent

[Socket]
ListenStream=/run/u6e-wifi-helper/sock
SocketUser=root
SocketGroup=u6e-agent
SocketMode=0660
Accept=yes

[Install]
WantedBy=sockets.target
UNIT
ln -sf /etc/systemd/system/u6e-wifi-config.socket $RF/etc/systemd/system/sockets.target.wants/u6e-wifi-config.socket
cat > $RF/etc/systemd/system/u6e-wifi-config@.service <<UNIT
[Unit]
Description=U6E Wi-Fi configuration helper: classifies and installs a configuration for u6e-agent

[Service]
ExecStart=/usr/local/sbin/u6e-agent --config-helper $signer
StandardInput=socket
StandardOutput=socket
StandardError=journal
# A restart and the one putting the previous configuration back, each with its
# radar check (INSTALL_MAX in pkg/u6e-proto/src/config.rs, and some).
RuntimeMaxSec=35min
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0027
KeyringMode=private
ProtectSystem=strict
ReadWritePaths=/run/u6e-wifi /run/u6e-wifi-helper /run/hostapd-u6e
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
PrivateDevices=yes
DevicePolicy=closed
# ip and iw act on the AP's own interfaces; nothing is sent anywhere.
IPAddressDeny=any
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# hostapd's control sockets and systemd's (UNIX), ip and iw (NETLINK).
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
# @privileged stays: sed -i gives its copy the file's owner (fchown), which
# the capability bounding set already keeps to root's own.
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @resources @swap memfd_create
UNIT

# u6e-guard (pkg/u6e-guard): the client guards on the Wi-Fi ports (ARP
# inspection, rogue DHCP, RA guard, IP source guard, no VLAN tags). They read
# the frames that bear on them as they reach the host through a packet
# socket, bind each client's MAC to the addresses the site's DHCP server
# acknowledges (and those the controller seeds from the DHCP servers' leases,
# or makes static), and report each violation to the agent on a socket only
# its group may open; on the VLANs the controller says to enforce on they drop
# exactly the frames they report with tc ingress filters, which nothing else
# on the Wi-Fi ports uses. The same packet socket brings them the mDNS the
# bridges carry, which they keep as a bounded table of the services devices
# offer and whether they answer for them, for the agent to read: no other
# privilege. Started at boot (and by its socket), it runs as its
# own user with CAP_NET_RAW and CAP_NET_ADMIN alone, ambient so tc has them
# too; its first and last steps remove its qdiscs and actions, and fail
# loudly when they cannot, so a guard that is not running drops nothing.
# tc's modules are loaded at boot, as the sandbox loads none. Every sandbox
# setting is at its most restrictive but where a comment says what the
# guards need instead. The agent's state directory is created here too.
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-guard $RF/usr/local/sbin/
printf 'u u6e-guard - "U6E client guards" -\n' > $RF/usr/lib/sysusers.d/u6e-guard.conf
chroot $RF systemd-sysusers
printf 'd /run/u6e-guard 0750 root u6e-agent -\nd /run/u6e-agent-state 0700 u6e-agent u6e-agent -\n' \
	> $RF/usr/lib/tmpfiles.d/u6e-guard.conf
install -d $RF/etc/modules-load.d
printf 'sch_ingress\ncls_flower\ncls_u32\ncls_matchall\nact_gact\n' > $RF/etc/modules-load.d/u6e-guard.conf
cat > $RF/etc/systemd/system/u6e-guard.socket <<'UNIT'
[Unit]
Description=U6E client guards socket, for u6e-agent

[Socket]
ListenStream=/run/u6e-guard/sock
SocketUser=root
SocketGroup=u6e-agent
SocketMode=0660

[Install]
WantedBy=sockets.target
UNIT
ln -sf /etc/systemd/system/u6e-guard.socket $RF/etc/systemd/system/sockets.target.wants/u6e-guard.socket
cat > $RF/etc/systemd/system/u6e-guard.service <<'UNIT'
[Unit]
Description=U6E client guards: ARP inspection, rogue DHCP, RA guard, IP source guard and no VLAN tags on the Wi-Fi ports
Requires=u6e-guard.socket
After=u6e-guard.socket u6e-wifi.service

[Service]
ExecStart=/usr/local/sbin/u6e-guard serve
ExecStopPost=/usr/local/sbin/u6e-guard clear
User=u6e-guard
Group=u6e-guard
Restart=always
RestartSec=5
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
# No key of the image's is any of theirs.
InaccessiblePaths=-/etc/u6e-agent -/etc/ssh -/run/u6e-wifi
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
RemoveIPC=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
# tc reads its clock's rate from /proc/net/psched.
ProcSubset=all
PrivateDevices=yes
DevicePolicy=closed
# The packet socket and tc act on the AP's own interfaces; no address is
# ever sent to.
IPAddressDeny=any
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# The agent's socket (UNIX), the frames (PACKET), tc (NETLINK).
RestrictAddressFamilies=AF_UNIX AF_PACKET AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-guard.service $W/u6e-guard.service

# u6e-shaper (pkg/u6e-shaper): the controller's rate limits on the NSS shaper,
# for the agent, which can do none of it (tc and nft want CAP_NET_ADMIN, ECM's
# deceleration is root's). Socket-activated, one helper per connection, on a
# socket only the agent's group may open: nsshtb trees on the BSSs' netdevs
# and the uplink, their classes, and the nftables netdev table that tags the
# limited clients' packets (nf_tables is loaded at boot, as neither its
# sandbox nor u6e-capture's or u6e-qos's, whose tables need it too, loads a
# module). A sync that built the uplink's tree waits for the agent's
# confirmation and is undone without it (a teardown and a rebuild of the
# shaping before from its spec); its last step undoes a sync it died in. It
# runs as root with CAP_NET_ADMIN alone and writes only its run directory and
# ECM's two deceleration files; every other sandbox setting is at its most
# restrictive but where a comment says what it needs instead.
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-shaper $RF/usr/local/sbin/
printf 'd /run/u6e-shaper 0750 root u6e-agent -\n' > $RF/usr/lib/tmpfiles.d/u6e-shaper.conf
printf 'nf_tables\n' > $RF/etc/modules-load.d/u6e-shaper.conf
cat > $RF/etc/systemd/system/u6e-shaper.socket <<'UNIT'
[Unit]
Description=U6E rate-limit helper socket, for u6e-agent

[Socket]
ListenStream=/run/u6e-shaper/sock
SocketUser=root
SocketGroup=u6e-agent
SocketMode=0660
Accept=yes
MaxConnections=4

[Install]
WantedBy=sockets.target
UNIT
ln -sf /etc/systemd/system/u6e-shaper.socket $RF/etc/systemd/system/sockets.target.wants/u6e-shaper.socket
cat > $RF/etc/systemd/system/u6e-shaper@.service <<'UNIT'
[Unit]
Description=U6E rate-limit helper: the NSS shaper for u6e-agent

[Service]
ExecStart=/usr/local/sbin/u6e-shaper serve
ExecStopPost=/usr/local/sbin/u6e-shaper revert
StandardInput=socket
StandardOutput=journal
StandardError=journal
# A sync, and the 20 s its confirmation may take.
RuntimeMaxSec=1min
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
ProtectSystem=strict
ReadWritePaths=/run/u6e-shaper /proc/sys/net/ecm/defunct_by_mac /proc/sys/net/ecm/defunct_by_iface
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
# tc reads its clock's rate from /proc/net/psched.
ProcSubset=all
PrivateDevices=yes
DevicePolicy=closed
# tc and nft act on the AP's own interfaces; nothing is sent anywhere.
IPAddressDeny=any
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# The agent's connection (UNIX), tc and nft (NETLINK).
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create
UNIT

# u6e-capture (pkg/u6e-capture): a client's capture for the agent, which may
# open no packet socket and take no client's flows from the NSS offload.
# Socket-activated, one helper per connection, one capture at a time, on a
# socket only the agent's group may open. It takes the client's flows where
# the image loads u6e-pcc by its mirror, else off the offload: a nftables
# netdev table marks the client's frames, which ECM (patch 904) keeps on the
# CPU, and the client is decelerated; no other client's flows are touched. It
# always gives them back: what it changes is written first to
# /run/u6e-capture/restore, its own deadline ends it, the runtime limit below
# backs that up, and its last step puts back what a capture left, whatever
# ended it (u6e-agent reports a held offload). It runs as root with
# CAP_NET_RAW (its packet sockets) and CAP_NET_ADMIN (nft, and its sockets' 2
# MiB past net.core.rmem_max) alone, writes only its run directory, ECM's
# deceleration file and u6e-pcc's files (a debugfs that holds those and
# nothing else); every other sandbox setting is at its most restrictive but
# where a comment says what it needs instead.
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-capture $RF/usr/local/sbin/
printf 'd /run/u6e-capture 0750 root u6e-agent -\n' > $RF/usr/lib/tmpfiles.d/u6e-capture.conf
cat > $RF/etc/systemd/system/u6e-capture.socket <<'UNIT'
[Unit]
Description=U6E capture helper socket, for u6e-agent

[Socket]
ListenStream=/run/u6e-capture/sock
SocketUser=root
SocketGroup=u6e-agent
SocketMode=0660
Accept=yes
MaxConnections=4

[Install]
WantedBy=sockets.target
UNIT
ln -sf /etc/systemd/system/u6e-capture.socket $RF/etc/systemd/system/sockets.target.wants/u6e-capture.socket
cat > $RF/etc/systemd/system/u6e-capture@.service <<'UNIT'
[Unit]
Description=U6E capture helper: one client's capture for u6e-agent

[Service]
ExecStart=/usr/local/sbin/u6e-capture serve
ExecStopPost=/usr/local/sbin/u6e-capture restore
StandardInput=socket
StandardOutput=journal
StandardError=journal
# A capture's longest (10 minutes) and its end.
RuntimeMaxSec=11min
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
ProtectSystem=strict
ReadWritePaths=/run/u6e-capture /proc/sys/net/ecm/defunct_by_mac
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
# ECM's deceleration file lives in /proc/sys, which ProcSubset=pid hides:
# the ReadWritePaths above could not be mounted (226/NAMESPACE).
ProcSubset=all
PrivateDevices=yes
DevicePolicy=closed
# The packet sockets read the AP's own interfaces and nft marks frames on
# them; nothing is sent anywhere.
IPAddressDeny=any
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
TemporaryFileSystem=/sys/kernel/debug:ro
BindPaths=-/sys/kernel/debug/u6e-pcc
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# The agent's connection (UNIX), the packets (PACKET), the interfaces'
# names and indices and nft (NETLINK).
RestrictAddressFamilies=AF_UNIX AF_PACKET AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create
UNIT

# u6e-qos (pkg/u6e-qos): the MSCS and SCS classification hostapd agrees with
# each client (pkg/hostapd/mscs-scs.patch), which hostapd hands it whole, one
# line per change (hostapd's qos_mgmt_socket, boot/wifi-up.sh): a nftables
# netdev table that learns MSCS streams from the clients' uplink UPs and
# rewrites matching downlink frames' DSCP to the one the radio maps to the UP
# asked for, marking them so ECM (patch 905) has the NSS rewrite the rest of
# each connection alike; the changed clients are decelerated. Socket-
# activated on first use and then left running (starting one per request took
# 0.6 s, more than the 0.5 s hostapd has to answer a client), on a socket only
# root (hostapd) may open, it answers one connection at a time in the order
# they came. It runs as root with CAP_NET_ADMIN (nft) alone and writes only its
# run directory and ECM's deceleration file; every other sandbox setting is
# at its most restrictive but where a comment says what it needs instead.
install -m0755 target/aarch64-unknown-linux-musl/release/u6e-qos $RF/usr/local/sbin/
printf 'd /run/u6e-qos 0700 root root -\n' > $RF/usr/lib/tmpfiles.d/u6e-qos.conf
cat > $RF/etc/systemd/system/u6e-qos.socket <<'UNIT'
[Unit]
Description=U6E Wi-Fi QoS Management helper socket, for hostapd

[Socket]
ListenStream=/run/u6e-qos/sock
SocketUser=root
SocketGroup=root
SocketMode=0600

[Install]
WantedBy=sockets.target
UNIT
ln -sf /etc/systemd/system/u6e-qos.socket $RF/etc/systemd/system/sockets.target.wants/u6e-qos.socket
cat > $RF/etc/systemd/system/u6e-qos.service <<'UNIT'
[Unit]
Description=U6E Wi-Fi QoS Management helper: MSCS and SCS classification for hostapd

[Service]
ExecStart=/usr/local/sbin/u6e-qos serve
Restart=on-failure
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=
NoNewPrivileges=yes
UMask=0077
KeyringMode=private
ProtectSystem=strict
ReadWritePaths=/run/u6e-qos /proc/sys/net/ecm/defunct_by_mac
ProtectHome=yes
PrivateTmp=yes
ProtectProc=invisible
# ECM's deceleration file lives in /proc/sys, which ProcSubset=pid hides:
# the ReadWritePaths above could not be mounted (226/NAMESPACE).
ProcSubset=all
PrivateDevices=yes
DevicePolicy=closed
# nft acts on the AP's own interfaces; nothing is sent anywhere.
IPAddressDeny=any
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=strict
PrivateMounts=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
# hostapd's connection (UNIX), nft (NETLINK).
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallErrorNumber=EPERM
SystemCallFilter=@system-service
SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @privileged @raw-io @reboot @resources @swap memfd_create
UNIT

# The boot that brought this image up was one-shot: U-Boot disarmed it before
# starting us. u6e-arm re-arms it from the steps go8.sh staged, or with "disarm"
# hands the next boot to stock; fw_setenv writes only the U-Boot env (mtd6).
printf '/dev/mtd6 0x0 0x10000 0x1000\n' > $RF/etc/fw_env.config

# fastfetch shows the board, so it shows the board's logo too. A config file
# replaces the default module list, so let fastfetch write out its own.
install -d $RF/etc/xdg/fastfetch
rm -f $RF/etc/xdg/fastfetch/config.jsonc
chroot $RF fastfetch -c none -l unifi --gen-config /etc/xdg/fastfetch/config.jsonc >/dev/null
cat > $RF/usr/local/sbin/u6e-arm <<'ARM'
#!/bin/sh
set -e
cur=$(fw_printenv -n bootcmd_real 2>/dev/null || true)
if [ "${1:-}" = disarm ]; then
	[ "$cur" = bootubnt ] || fw_setenv bootcmd_real bootubnt
	exit 0
fi
fw_printenv -n u8b >/dev/null 2>&1 || { echo "u6e-arm: no staged boot (u8b)" >&2; exit 1; }
steps=$(fw_printenv | sed -n 's/^\(u8[0-9]\)=.*/\1/p' | sort | sed 's/.*/run &;/' | tr '\n' ' ')
want="setenv bootcmd_real bootubnt; saveenv; ${steps}run u8b"
[ "$cur" = "$want" ] || fw_setenv bootcmd_real "$want"
ARM
chmod 0755 $RF/usr/local/sbin/u6e-arm

# Management network: u6e-agent checks from 3 minutes after boot, once a minute,
# that the gateway resolves over ARP. With U6E_PERSIST the first success starts
# u6e-arm.service, so a reboot or power cut comes back here; a failure starts
# u6e-fallback.service: disarm, put the journal into pstore and warm-reboot, so
# the fallback to stock keeps the evidence (boot/ramoops.sh). Both run as root,
# outside the agent's sandbox: the agent asks for each by creating
# /run/u6e-agent/<arm|fallback>, which a path unit watches. u6e-arm is retried
# every minute until it succeeds, as is u6e-fallback while the agent asks.
install -d $RF/etc/systemd/system/paths.target.wants
for u in arm fallback; do
	printf '[Unit]\nDescription=U6E %s, when u6e-agent asks\n\n[Path]\nPathExists=/run/u6e-agent/%s\n' $u $u \
		> $RF/etc/systemd/system/u6e-$u.path
	ln -sf /etc/systemd/system/u6e-$u.path $RF/etc/systemd/system/paths.target.wants/u6e-$u.path
done
printf '[Unit]\nDescription=U6E boot re-armed into this image\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/u6e-arm\nRestart=on-failure\nRestartSec=60\n' \
	> $RF/etc/systemd/system/u6e-arm.service
cat > $RF/usr/local/sbin/u6e-fallback <<'FALLBACK'
#!/bin/sh
rm -f /run/u6e-agent/fallback
/usr/local/sbin/u6e-arm disarm
{ echo "u6e-fallback: no gateway at $(cut -d' ' -f1 /proc/uptime)s; links:"; ip -br link; ip -br addr; ip neigh
  mount -t debugfs none /sys/kernel/debug 2>/dev/null; D=/sys/kernel/debug/qca-nss-drv/stats
  grep -iE 'uniphy|gmac1|cmn_pll|ubi32' /sys/kernel/debug/clk/clk_summary; head -20 /sys/kernel/debug/clk/clk_orphan_summary
  ip -s -d link show lan; tc -s qdisc show dev lan; ethtool -S lan | grep -vE ': 0$'
  echo "== dwmac-nss"; cat /sys/kernel/debug/qca-dwmac-nss/status 2>&1 | head -n 40
  for f in n2h drv eth_rx gmac dma unaligned; do echo "== nss $f"; grep -vE ' = 0 ' "$D/$f" 2>/dev/null | head -40; done
  echo "== nss irqs"; grep -E 'nss' /proc/interrupts
  echo "== nss n2hcfg"; sysctl -a 2>/dev/null | grep -E '^dev\.nss\.(n2hcfg|clock)'
  echo "== nss meminfo"; grep -vE '^\s*$' /sys/kernel/debug/qca-nss-drv/meminfo/core0 2>&1 | head -n 40
  echo "== nss stats nodes"; ls "$D" | tr '\n' ' '; echo
  echo "== lan offloads"; ethtool -k lan | grep -E 'vlan|rx-|scatter'
  echo "== @MGMT_IF@"; cat /proc/net/vlan/@MGMT_IF@ 2>&1 | grep -iE 'total|bytes|packets'
  echo "== arp on lan"; timeout 8 tcpdump -nn -e -c 20 -i lan arp 2>&1 | tail -n 22
  journalctl -b --no-pager -o short-monotonic | grep -vE 'mem_seg|board name|: 000000[0-9a-f]0: ' | tail -n 700
} | head -c 120000 > /dev/pmsg0
systemctl reboot
FALLBACK
sed -i "s/@MGMT_IF@/$MGMT_IF/g" $RF/usr/local/sbin/u6e-fallback
chmod 0755 $RF/usr/local/sbin/u6e-fallback
printf '[Unit]\nDescription=U6E reboot to stock when the management network is lost\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/u6e-fallback\n' \
	> $RF/etc/systemd/system/u6e-fallback.service

# Wi-Fi: per-unit calibration is written from ART at every boot, before anything
# loads ath11k; board-2.bin adds the U6-Enterprise BDF variants (fw/mk-board2.sh).
install -m0755 u6e-caldata $RF/usr/local/sbin/u6e-caldata
cat > $RF/etc/systemd/system/u6e-caldata.service <<'UNIT'
[Unit]
Description=U6E ath11k calibration data from ART
DefaultDependencies=no
Before=systemd-modules-load.service systemd-udev-trigger.service sysinit.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/u6e-caldata
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target
UNIT
ln -sf /etc/systemd/system/u6e-caldata.service $RF/etc/systemd/system/sysinit.target.wants/u6e-caldata.service
for c in IPQ5018 QCN9074; do
	install -m0644 fw/out/$c/board-2.bin $RF/usr/lib/firmware/ath11k/$c/hw1.0/board-2.bin
done
# IPQ5018 WCSS: Qualcomm's newest published build (quic/upstream-wifi-fw); unlike
# linux-firmware's 2.6.0.1 it carries the user-PD segments the Wi-Fi firmware runs in.
rm -f $RF/usr/lib/firmware/ath11k/IPQ5018/hw1.0/q6_fw.* $RF/usr/lib/firmware/ath11k/IPQ5018/hw1.0/m3_fw.*
WCSS=$BLOBS/wifi/firmware/ipq5018-WLAN.HK.2.7.0.1-01744
install -m0644 "$WCSS"/q6_fw.* "$WCSS"/m3_fw.* $RF/usr/lib/firmware/ath11k/IPQ5018/hw1.0/
# QCN9074: WLAN.HK.2.13 (qosmio/upstream-wifi-fw), newer than linux-firmware's
# 2.9.0.1: its beacon protection MICs verify and it retries a probe response
# 3 times, as OCE allows, not 8. (IPQ5018's 2.12 build needs out-of-tree
# remoteproc support, so that radio stays on 2.7.)
install -m0644 "$BLOBS"/wifi/firmware/qcn9074-WLAN.HK.2.13-01309/{amss,m3}.bin $RF/usr/lib/firmware/ath11k/QCN9074/hw1.0/

# The controller stays unconfigured until it has an address (its NVM carries
# only a placeholder); give it the one the stock firmware uses, the board's
# base MAC + 4, before bluetoothd starts.
cat > $RF/usr/local/sbin/u6e-btaddr <<'BTADDR'
#!/bin/sh
base=$(cat /sys/class/net/lan/address) || exit 1
addr=$(printf '%012x' $((0x$(echo "$base" | tr -d :) + 4)) | sed 's/../&:/g; s/:$//')
# btmgmt is an interactive shell: it only answers on a terminal, hence script.
mgmt() { timeout 5 script -qec "btmgmt --index 0 $*" /dev/null; }
for _ in $(seq 30); do
	mgmt info | grep -qi "addr $addr" && exit 0
	mgmt public-addr "$addr" >/dev/null
	sleep 2
done
echo "u6e-btaddr: could not set $addr" >&2
exit 1
BTADDR
chmod 0755 $RF/usr/local/sbin/u6e-btaddr
cat > $RF/etc/systemd/system/u6e-btaddr.service <<'UNIT'
[Unit]
Description=U6E Bluetooth public address (base MAC + 4)
After=systemd-udev-settle.service systemd-networkd.service
Before=bluetooth.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/u6e-btaddr
RemainAfterExit=yes

[Install]
WantedBy=bluetooth.target
UNIT
install -d $RF/etc/systemd/system/bluetooth.target.wants
# BT_POWERED=0 leaves the controller off until someone powers it.
bt_auto=true
[ "${BT_POWERED:-1}" = 1 ] || bt_auto=false
sed -i "s/^#\?AutoEnable=.*/AutoEnable=$bt_auto/" $RF/etc/bluetooth/main.conf
ln -sf /etc/systemd/system/u6e-btaddr.service $RF/etc/systemd/system/bluetooth.target.wants/u6e-btaddr.service

# wireless-regdb defaults to a database re-signed with Debian's key, which only
# Debian kernels trust; ours trusts the upstream signers, so use their copy.
ln -sf /lib/firmware/regulatory.db-upstream $RF/etc/alternatives/regulatory.db
ln -sf /lib/firmware/regulatory.db.p7s-upstream $RF/etc/alternatives/regulatory.db.p7s

# Kernel modules: only the closure of what this AP uses. The NSS drivers and
# the backports wireless stack go in updates/ first, so the closure also pulls
# in the kernel modules they need.
rm -rf modstage $RF/usr/lib/modules/*
make -s -C $K ARCH=arm64 CROSS_COMPILE=$X INSTALL_MOD_PATH=$PWD/modstage INSTALL_MOD_STRIP=1 modules_install
M=$PWD/modstage/lib/modules/$R
WANT="netconsole qcom_q6v5_mpd qcom_q6v5_wcss_sec qrtr-smd qcrypto st_accel_i2c qrtr qrtr-mhi vxlan macsec bridge 8021q nf_tables nft_ct nft_chain_nat nft_nat nft_masq nft_reject_inet nft_fib_inet nft_log nft_limit nf_conntrack tun wireguard sch_htb sch_tbf sch_fq_codel sch_prio sch_ingress cls_u32 cls_fw cls_matchall cls_flower act_gact act_police act_skbedit act_connmark act_mirred ifb btqcomipc"
install -d "$M/updates"
cp nss/out/$R/*.ko "$M/updates/"
depmod -b modstage "$R"
WANT="$WANT $(ls "$M/updates" | sed 's/\.ko$//')"
for m in $WANT; do /sbin/modprobe -S "$R" -d modstage --show-depends $m; done | awk '/^insmod/{print $2}' | sort -u > modules.keep
install -d $RF/usr/lib/modules/$R
(cd "$M" && cp modules.order modules.builtin modules.builtin.modinfo "$OLDPWD/$RF/usr/lib/modules/$R/")
while read -r f; do install -D -m0644 "$f" "$RF/usr/lib/modules/$R/${f#"$M"/}"; done < modules.keep
rm -rf modstage
# Nothing NSS loads on its own: u6e-nss.service brings the plane up in
# order once networkd has configured lan, and only then loads the radios.
# The firmware computes the TX checksums (12.2 honours the host's flags),
# so the glue keeps checksum offload and TSO on lan. The firmware's shapers
# come from a pool that holds one interface shaper and about 410 classes on
# its own; NSS_SHAPERS (site.conf, experimental) gives it that many MB of
# host RAM more, for good, through qos_mem_size. Unset, it gets none.
# ATH11K_ATF (site.conf, experimental) sets ath11k's atf, which the radios'
# firmware reads when it starts: 0 turns its airtime fairness off.
shapers=
if [ -n "${NSS_SHAPERS:-}" ]; then
	[[ $NSS_SHAPERS =~ ^[1-9][0-9]*$ ]] || { echo "NSS_SHAPERS must be a whole number of MB, 1 or more" >&2; exit 1; }
	shapers="options qca-nss-drv qos_mem_size=$NSS_SHAPERS"
fi
atf=
if [ -n "${ATH11K_ATF:-}" ]; then
	[[ $ATH11K_ATF =~ ^[01]$ ]] || { echo "ATH11K_ATF must be 0 or 1" >&2; exit 1; }
	atf=" atf=$ATH11K_ATF"
fi
printf '%s\n' "options ath11k nss_offload=1 frame_mode=2$atf" 'options qca-dwmac-nss ifname=lan fw_if=1 fw_csum=1' \
	${shapers:+"$shapers"} 'blacklist ath11k_ahb' 'blacklist ath11k_pci' > $RF/etc/modprobe.d/u6e-nss.conf
# The OpenWrt wireless stack makes no default interface (a station vif
# taken through NSS offload hangs the NSS core); add each radio's as an AP.
# First the radio's wiphy is named after its band, by the device it sits on:
# the kernel numbers wiphys in the order they probe, which can swap the two
# PCI radios from one boot to the next, and the agent reports a radio, so
# its history, by its wiphy's name.
for r in c000000.wifi:24 0000:01:00.0:5 0001:01:00.0:6; do
	b=${r##*:}
	printf 'ACTION=="add", SUBSYSTEM=="ieee80211", KERNELS=="%s", RUN+="/usr/sbin/iw phy %%k set name radio%s", RUN+="/usr/sbin/iw phy radio%s interface add wlan%s type __ap"\n' \
		"${r%:*}" $b $b $b
done > $RF/etc/udev/rules.d/80-u6e-wlan.rules
# The qrtr module runs the QRTR name service in the kernel: qrtr-tools' own
# daemon would only find it taken and log an error at every boot.
rm -f $RF/etc/systemd/system/multi-user.target.wants/qrtr-ns.service
# A radio's firmware crash dump stays in sysfs for five minutes only: keep the
# latest one (about 4 MB compressed) for scp, and log where it is. Firmware
# memory holds the session keys, so it is root's only.
# A radio the driver recovered from a crash comes back serving clients but
# starved of downlink (iPhones flee it every 20-60 s; restarting hostapd does
# not help), so the access point reboots instead: the dump goes to raw eMMC
# sectors past the boot traces first (data, then the header naming it, so a
# torn write leaves no header), and u6e-coredump-restore puts it back at boot.
# Not within 10 minutes of boot, so a radio that crashes at every start cannot
# turn the access point into a reboot loop.
cat > $RF/usr/local/sbin/u6e-coredump <<'DUMP'
#!/bin/sh
set -eu
umask 077
dir=/var/lib/u6e-coredump dev=$(basename "$(readlink -f "$1/failing_device")")
mkdir -p $dir
rm -f $dir/*.gz
f=$dir/$(date -u +%Y%m%dT%H%M%SZ)-$dev.gz
gzip -1 < "$1/data" > "$f"
echo 1 > "$1/data"
size=$(stat -c %s "$f")
logger -t u6e-coredump -p daemon.warning "firmware crash dump of $dev saved: $f ($size bytes)"
up=$(cut -d. -f1 /proc/uptime)
if [ "$up" -lt 600 ]; then
	logger -t u6e-coredump -p daemon.err "not rebooting: up only ${up}s, so $dev runs on as the driver recovered it"
	exit 0
fi
if [ "$size" -gt $(((32 << 20) - 512)) ]; then
	logger -t u6e-coredump -p daemon.err "crash dump of $dev too large to keep across the reboot ($size bytes)"
elif ! { dd if="$f" of=/dev/mmcblk0 bs=512 seek=5010001 conv=fsync,sync 2>/dev/null &&
	printf 'U6EDUMP %s %s\n' "${f##*/}" "$size" | dd of=/dev/mmcblk0 bs=512 seek=5010000 conv=fsync,sync 2>/dev/null; }; then
	logger -t u6e-coredump -p daemon.err "crash dump of $dev not kept across the reboot: eMMC write failed"
fi
logger -t u6e-coredump -p daemon.warning "rebooting: $dev crashed and a recovered radio is not trusted"
systemctl --no-block reboot
DUMP
chmod 0755 $RF/usr/local/sbin/u6e-coredump
printf '%s\n' 'ACTION=="add", SUBSYSTEM=="devcoredump", RUN+="/usr/local/sbin/u6e-coredump /sys%p"' \
	> $RF/etc/udev/rules.d/80-u6e-coredump.rules
# The dump the last crash kept on eMMC back into /var/lib/u6e-coredump, and
# the raw copy wiped (it holds firmware memory, so the session keys).
cat > $RF/usr/local/sbin/u6e-coredump-restore <<'RESTORE'
#!/bin/sh
set -eu
umask 077
read -r magic name size <<EOF || true
$(dd if=/dev/mmcblk0 bs=512 skip=5010000 count=1 2>/dev/null | tr -d '\0' | head -n1)
EOF
[ "$magic" = U6EDUMP ] || exit 0
case $name in *[!0-9A-Za-z.:_-]* | '' | .*) exit 1 ;; esac
case $size in *[!0-9]* | '') exit 1 ;; esac
[ "$size" -le $(((32 << 20) - 512)) ]
dir=/var/lib/u6e-coredump
mkdir -p $dir
dd if=/dev/mmcblk0 bs=512 skip=5010001 count=$(((size + 511) / 512)) 2>/dev/null | head -c "$size" > "$dir/$name"
# Read short: the raw copy stays, for another try at the next boot.
[ "$(stat -c %s "$dir/$name")" = "$size" ] || {
	logger -t u6e-coredump -p daemon.err "firmware crash dump $dir/$name is cut short: eMMC read failed"
	exit 1
}
dd if=/dev/zero of=/dev/mmcblk0 bs=512 seek=5010000 count=$(((size + 511) / 512 + 1)) conv=fsync 2>/dev/null
logger -t u6e-coredump -p daemon.warning "firmware crash dump from before the reboot restored: $dir/$name ($size bytes)"
RESTORE
chmod 0755 $RF/usr/local/sbin/u6e-coredump-restore
cat > $RF/etc/systemd/system/u6e-coredump-restore.service <<'UNIT'
[Unit]
Description=U6E firmware crash dump from before the reboot, back from eMMC
Requires=dev-mmcblk0.device
After=dev-mmcblk0.device local-fs.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/u6e-coredump-restore

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-coredump-restore.service $W/u6e-coredump-restore.service
depmod -b $RF "$R"

# Firmware: ath11k for this board's radios, its Bluetooth, and regdb only.
FW=$RF/usr/lib/firmware
find $FW -mindepth 1 -maxdepth 1 ! -name ath11k ! -name 'regulatory.db*' -exec rm -rf {} +
find $FW/ath11k -mindepth 1 -maxdepth 1 ! -name 'IPQ5018*' ! -name QCN9074 -exec rm -rf {} +
# Bluetooth: the stock firmware (the split image TrustZone authenticates, and
# the NVM) under the qca/ names btqcomipc and btqca ask for.
install -d $FW/qca
install -m0644 "$BLOBS"/bt/firmware/bt_fw_patch.* "$BLOBS"/bt/firmware/mpnv10.bin $FW/qca/
install -m0644 nss/out/$R/firmware/qca-nss0-retail.bin $FW/
ln -sf qca-nss0-retail.bin $FW/qca-nss0.bin
# NSS start-up in the order kuncy7's nss-dwmac-up measured for the dwmac
# data plane, for this 1 GB, 2-core board; each step reports its own failure.
cat > $RF/usr/local/sbin/u6e-nss <<'NSS'
#!/bin/sh
s() { sysctl -q -w "$@" || echo "u6e-nss: sysctl $* failed" >&2; }
wait_for() { # <seconds> <what> <test...>
	t=$1 what=$2; shift 2
	until "$@"; do
		t=$((t - 1)); [ $t -gt 0 ] || { echo "u6e-nss: timed out waiting for $what" >&2; return 1; }
		sleep 1
	done
}
pin() { # <irq name> <cpu mask>
	irq=$(awk -v n="$1" '$NF == n {sub(":", "", $1); print $1; exit}' /proc/interrupts)
	{ [ -n "$irq" ] && echo "$2" > "/proc/irq/$irq/smp_affinity"; } || echo "u6e-nss: IRQ $1 not pinned" >&2
}
# The GMAC's RX filter (promiscuous for the client bridge, the VLAN filter) only
# reaches the hardware while the host owns it, and a takeover on a link networkd
# is still bouncing never delivers ingress: arm once lan is up, VLAN'd and bridged.
lan_ready() {
	[ "$(cat /sys/class/net/lan/operstate 2>/dev/null)" = up ] && [ -d /sys/class/net/@MGMT_IF@ ] &&
		[ -d /sys/class/net/@CLIENT_IF@/brport ] && [ $(($(cat /sys/class/net/lan/flags) & 0x100)) -ne 0 ]
}
core_up() { [ -r /sys/kernel/debug/qca-nss-drv/stats/n2h ]; }
plane_started() { grep -q started /sys/kernel/debug/qca-dwmac-nss/status; }
# The pool sysctls refuse writes until the core reports INITIALIZED.
pools() { sysctl -q -w dev.nss.n2hcfg.extra_pbuf_core0=3203072 2>/dev/null; }
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
modprobe -a qca-dwmac-nss qca-nss-drv
wait_for 120 "lan configured" lan_ready || exit 1
sleep 2
echo 2 > /sys/kernel/debug/qca-dwmac-nss/fw_mask
wait_for 30 "the NSS core" core_up || exit 1
wait_for 30 "lan on the firmware data plane" plane_started
# Receive steering: one NSS queue per core.
pin nss_queue0 1; pin nss_queue1 2; pin nss_empty_buf_sos 1; pin nss_empty_buf_queue 1
s dev.nss.rps.enable=1 dev.nss.rps.hash_bitmap=3
# Host buffer pool and queue limits: the values the vendor firmware runs this
# AP with (its NSS starves for receive buffers on the driver defaults).
s dev.nss.clock.auto_scale=0
wait_for 30 "the pbuf sysctls" pools
s dev.nss.n2hcfg.n2h_empty_pool_buf_core0=8704 dev.nss.n2hcfg.n2h_low_water_core0=4352
s dev.nss.n2hcfg.n2h_high_water_core0=31648 dev.nss.n2hcfg.n2h_wifi_pool_buf=4096
s dev.nss.n2hcfg.n2h_queue_limit_core0=256
s dev.nss.general.logbuf=1024
# Wi-Fi offload registers wifili with the running core.
modprobe -a ath11k_ahb ath11k_pci
# Every offload manager; vlan-mgr replays the existing VLANs onto the
# interface numbers the takeover created. The crypto and GRE test harnesses
# ship but are not loaded.
modprobe -a qca-nss-crypto qca-nss-cfi-cryptoapi qca-mcs nat46 qca-nss-qdisc act_nssmirred qca-nss-vlan \
	qca-nss-lag-mgr qca-nss-vxlanmgr qca-nss-pvxlanmgr qca-nss-gre qca-nss-eogremgr qca-nss-clmapmgr \
	qca-nss-pppoe qca-nss-pptp qca-nss-l2tpv2 qca-nss-tunipip6 qca-nss-tun6rd qca-nss-map-t \
	qca-nss-ipsecmgr qca-nss-ipsec-xfrm qca-nss-match qca-nss-mirror qca-nss-wifi-meshmgr
# Flow offload: ECM in NSS mode; its conntrack settings need conntrack loaded.
modprobe nf_conntrack
s net.netfilter.nf_conntrack_tcp_no_window_check=1 net.netfilter.nf_conntrack_max=32768
modprobe ecm front_end_selection=1
# For u6e-agent's flows (pkg/u6e-agent/src/ecm.rs): ECM's state dump of
# connections in brief (4096, patches/qca-nss-ecm/902: 14 lines of the full
# record's 175), and its device, which ECM registers with a dynamic major
# and no uevent, for the agent's group (each open is a new dump, so the
# agent opens it itself, rather than being passed it once).
s net.ecm.ecm_state.state_file_output_mask=4097
major=$(awk '$2 == "ecm_state" {print $1}' /proc/devices)
rm -f /dev/ecm_state
if [ -n "$major" ] && mknod -m 0440 /dev/ecm_state c "$major" 0; then
	chgrp u6e-agent /dev/ecm_state
else
	echo "u6e-nss: no ECM state device" >&2
fi
NSS
# U6E_PCC=1 (site.conf, experimental): u6e-nss also loads u6e-pcc, which
# keeps every DNS connection on the CPU and stays until reboot, and
# u6e-capture then has the NSS mirror a client's flows rather than take them
# off the offload; otherwise the module ships but nothing loads it.
if [ "${U6E_PCC:-0}" = 1 ]; then
	cat >> $RF/usr/local/sbin/u6e-nss <<'PCC'
# One client's capture (nss/u6e-pcc): the mirror instance mirror.0, then
# ECM's PCC registrant; registering defuncts every connection, cheap at boot.
if echo create > /proc/sys/dev/nss/mirror/config && [ -d /sys/class/net/mirror.0 ]; then
	modprobe u6e-pcc || echo "u6e-nss: u6e-pcc did not load" >&2
else
	echo "u6e-nss: no mirror instance mirror.0" >&2
fi
PCC
fi
echo 'modprobe qca-nss-netlink' >> $RF/usr/local/sbin/u6e-nss
sed -i "s/@MGMT_IF@/$MGMT_IF/g; s/@CLIENT_IF@/$CLIENT_IF/g" $RF/usr/local/sbin/u6e-nss
chmod 0755 $RF/usr/local/sbin/u6e-nss
cat > $RF/etc/systemd/system/u6e-nss.service <<'UNIT'
[Unit]
Description=U6E NSS offload: data plane, Wi-Fi offload, managers, ECM flow acceleration
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/u6e-nss

[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/u6e-nss.service $RF/etc/systemd/system/multi-user.target.wants/u6e-nss.service

# The image's identity: images/<time>-<kernel>-<backports>-<AP>/ is where it
# is kept, its time in UTC, as the pruner and the controller take the greatest
# name for the newest. /etc/u6e-image carries that name, its build time in
# milliseconds and its versions (u6e-agent reports them to the controller),
# and MANIFEST adds the checksums. The build time is the floor of the live
# configurations' sequence numbers (the controller's signing times): one
# signed before the image was built never applies on it, not even after a
# reboot.
g() { git -c safe.directory='*' -C "$1" log -1 --format='%h %s'; }
built_ms=$(date +%s%3N)
A=images/$(date -u -d "@${built_ms%???}" +%Y%m%d-%H%M%S)-$(git -c safe.directory='*' -C $K rev-parse --short HEAD)-$(git -c safe.directory='*' -C $BP rev-parse --short HEAD)
A=$A-${U6E_AP:-default}
versions="kernel:    $(g $K)
backports: $(g $BP)
debian-ap: $(g .)
hostapd:   $(dpkg-query --admindir=$RF/var/lib/dpkg -W -f '${Version}' hostapd)"
printf 'image:     %s\nbuilt_ms:  %s\n%s\n' "${A#images/}" "$built_ms" "$versions" > $RF/etc/u6e-image

# Pack: a reproducible zstd initrd (fixed mtimes, renumbered inodes) with the
# paths this script rewrites last, so go8.sh's chunk compare only rewrites the
# tail of the image on the eMMC; and the DTB carrying its location.
rm -rf $OUT; install -d -m 0700 $OUT
TAIL='usr/lib/firmware usr/lib/modules etc usr/local'
find $RF -exec touch -h -d @1767225600 {} +
(cd $RF && {
	find . -print0 | sort -z | grep -zvE "^\./(${TAIL// /|})(/|\$)"
	for d in $TAIL; do find ./$d -print0 | sort -z; done
} | cpio --null -o -H newc --quiet --reproducible) | (umask 077; zstd -q -19 -T0 > $OUT/u6e.initrd)
cp $K/arch/arm64/boot/Image $OUT/Image
shim/build.sh
cp shim/shim.bin $OUT/shim.bin
cp $DTB $OUT/u6e.dtb
S=$(stat -c %s $OUT/u6e.initrd)
fdtput -t x $OUT/u6e.dtb /chosen linux,initrd-start $INITRD_ADDR
fdtput -t x $OUT/u6e.dtb /chosen linux,initrd-end "$(printf '%#x' $((INITRD_ADDR + S)))"
# A persistent image re-arms its own boot, so the U-Boot env (and only it) must
# be writable; every other SPI partition stays read-only.
[ "${U6E_PERSIST:-0}" = 1 ] && fdtput -d $OUT/u6e.dtb /soc@0/spi@78b5000/flash@0/partitions/partition@110000 read-only
echo "release $R, modules $(wc -l < modules.keep), rootfs $(du -sh $RF | cut -f1)"
ls -la $OUT; sha256sum $OUT/*

# Keep every image (~85 MB): images/<time>-<kernel>-<backports>-<AP>/ can be staged
# again with go8.sh without a rebuild; MANIFEST records what went into it.
install -d -m 0700 "$A"; cp -a $OUT/. "$A"/
{ echo "ap:        ${U6E_AP:-default} ($AP_HOSTNAME, $MGMT_ADDR)"
  echo "$versions"
  sha256sum $OUT/*; } > "$A"/MANIFEST
rm -rf $RF
echo "kept as $A"
