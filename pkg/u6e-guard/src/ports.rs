//! The bridge ports the guards watch, from sysfs: each VLAN's bridge is
//! `br<vid>` (`boot/wifi-up.sh`), its Wi-Fi ports the BSSs and the per-VLAN
//! interfaces hostapd makes for its RADIUS-assigned clients (a BSS has a
//! `phy80211`; a per-VLAN interface is an 802.1Q one on its BSS, its lower
//! device), its other port the uplink's VLAN interface, where the DHCP
//! servers' answers come in. Interfaces come and go with clients and Wi-Fi
//! restarts, so they are looked at again every few seconds.

use std::fs;
use std::io;
use std::path::Path;

use u6e_proto::netdev::bridge_vlan;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub ifindex: i32,
    pub name: String,
    pub vlan: u16,
    /// A Wi-Fi port, its clients' side; else the uplink.
    pub wifi: bool,
}

/// The ports of the VLAN bridges under `net` (`/sys/class/net`), by name.
pub fn scan(net: &Path) -> io::Result<Vec<Port>> {
    let mut ports = Vec::new();
    for entry in fs::read_dir(net)? {
        let dir = entry?.path();
        let Some(master) = fs::read_link(dir.join("master")).ok() else {
            continue;
        };
        let master = master
            .file_name()
            .and_then(|m| m.to_str())
            .unwrap_or_default();
        let Some(vlan) = bridge_vlan(master) else {
            continue;
        };
        let ifindex = fs::read_to_string(dir.join("ifindex"))
            .ok()
            .and_then(|i| i.trim().parse().ok());
        let (Some(ifindex), Some(name)) = (ifindex, dir.file_name().and_then(|n| n.to_str()))
        else {
            continue;
        };
        ports.push(Port {
            ifindex,
            name: name.to_owned(),
            vlan,
            wifi: wifi(&dir),
        });
    }
    ports.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(ports)
}

/// Whether the netdev at `dir` is a BSS's, or an 802.1Q interface on one.
fn wifi(dir: &Path) -> bool {
    let bss = |d: &Path| fs::symlink_metadata(d.join("phy80211")).is_ok();
    bss(dir)
        || fs::read_dir(dir).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with("lower_") && bss(&e.path()))
        })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use u6e_proto::testing::TestDir;

    /// A network interface as sysfs has it under `net`, on the bridge `master`.
    pub fn netdev(net: &Path, name: &str, ifindex: i32, master: Option<&str>, wifi: bool) {
        let d = net.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("ifindex"), format!("{ifindex}\n")).unwrap();
        if let Some(m) = master {
            symlink(format!("../{m}"), d.join("master")).unwrap();
        }
        if wifi {
            symlink("../../ieee80211/radio5", d.join("phy80211")).unwrap();
        }
    }

    #[test]
    fn the_vlan_bridges_ports_are_found() {
        let t = TestDir::new();
        let net = t.path();
        netdev(net, "lan", 2, None, false);
        netdev(net, "br42", 3, None, false);
        netdev(net, "vlan42", 7, Some("br42"), false);
        netdev(net, "wlan5", 10, Some("br42"), true);
        netdev(net, "wlan5.43", 20, Some("br43"), true);
        netdev(net, "wlan24", 8, None, true);
        netdev(net, "wlan24.43", 21, Some("br43"), false);
        symlink("../wlan24", net.join("wlan24.43/lower_wlan24")).unwrap();
        symlink("../lan", net.join("vlan42/lower_lan")).unwrap();
        netdev(net, "tap0", 30, Some("bridge"), false);
        let port = |name: &str, ifindex, vlan, wifi| Port {
            ifindex,
            name: name.into(),
            vlan,
            wifi,
        };
        assert_eq!(
            scan(net).unwrap(),
            [
                port("vlan42", 7, 42, false),
                port("wlan24.43", 21, 43, true),
                port("wlan5", 10, 42, true),
                port("wlan5.43", 20, 43, true),
            ]
        );
    }
}
