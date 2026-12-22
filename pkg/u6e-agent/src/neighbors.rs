//! 802.11k across APs. Every round (10 s): read this AP's own neighbor report
//! entries (of the radios that are up) from hostapd, serve them to the other
//! APs, read theirs, and make each BSS's neighbor list carry the other APs'
//! BSSs of its SSID, changing hostapd only where something differs. An AP that
//! stops answering drops out within a round. The BSSs of a round, this AP's
//! serving ones and the other APs', are the targets a client may be steered to.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use u6e_proto::mac;

use crate::hostapd::{Hostapd, enabled};

/// How often a round runs: how soon an AP that stops answering drops out.
pub const ROUND: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(3);

/// A neighbor report entry: BSSID, and SSID and element in hex.
struct Entry {
    bssid: String,
    ssid: String,
    nr: String,
}

fn hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn bssid(s: &str) -> bool {
    mac::parse(s).is_some()
}

/// The BSS's own entry in SHOW_NEIGHBOR: "<BSSID> ssid=<hex> nr=<hex> ... stat".
fn own_entry(line: &str) -> Option<Entry> {
    let mut f = line.split(' ');
    let (b, s, n) = (
        f.next()?,
        f.next()?.strip_prefix("ssid=")?,
        f.next()?.strip_prefix("nr=")?,
    );
    (bssid(b) && hex(s) && hex(n) && f.next_back()? == "stat").then(|| Entry {
        bssid: b.into(),
        ssid: s.into(),
        nr: n.into(),
    })
}

/// A line a peer served: "<BSSID> <SSID hex> <element hex>"; nothing else
/// reaches hostapd.
fn peer_entry(line: &str) -> Option<Entry> {
    let mut f = line.split(' ');
    let (b, s, n) = (f.next()?, f.next()?, f.next()?);
    (f.next().is_none() && bssid(b) && hex(s) && hex(n)).then(|| Entry {
        bssid: b.into(),
        ssid: s.into(),
        nr: n.into(),
    })
}

/// The fixed fields of a neighbor report element (802.11-2024 9.4.2.35),
/// which name a BSS in a BSS Transition Management Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Element {
    pub bssid: [u8; 6],
    pub bssid_info: u32,
    pub op_class: u8,
    pub channel: u8,
    pub phy_type: u8,
}

impl Element {
    /// The element body as SHOW_NEIGHBOR prints it after `nr=`: BSSID, BSSID
    /// Information (little-endian), Operating Class, Channel Number, PHY Type,
    /// then optional subelements.
    pub fn parse(hex: &str) -> Option<Element> {
        let b: [u8; 13] = mac::unhex(hex.get(..26)?)?;
        Some(Element {
            bssid: b[..6].try_into().ok()?,
            bssid_info: u32::from_le_bytes(b[6..10].try_into().ok()?),
            op_class: b[10],
            channel: b[11],
            phy_type: b[12],
        })
    }
}

/// A BSS a client may be steered to: its SSID in hex, as the reports carry
/// it, and its element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub ssid: String,
    pub nr: Element,
}

/// The target of an entry whose element names the entry's own BSSID.
fn target(e: &Entry) -> Option<Target> {
    let nr = Element::parse(&e.nr)?;
    (mac::parse(&e.bssid) == Some(nr.bssid)).then(|| Target {
        ssid: e.ssid.clone(),
        nr,
    })
}

fn fetch(peer: &SocketAddr) -> Vec<Entry> {
    let Ok(s) = TcpStream::connect_timeout(peer, TIMEOUT) else {
        return Vec::new();
    };
    let _ = s.set_read_timeout(Some(TIMEOUT));
    let mut data = String::new();
    let _ = s.take(65536).read_to_string(&mut data);
    data.lines().filter_map(peer_entry).collect()
}

/// One round; returns each BSS's number of stations, and leaves this AP's
/// serving entries in `own` and the round's steering targets in `targets`.
pub fn round(
    h: &mut Hostapd,
    own: &Mutex<String>,
    targets: &Mutex<Vec<Target>>,
    peers: &[SocketAddr],
) -> Vec<(String, u32)> {
    let (mut lists, mut mine, mut up) = (Vec::new(), HashSet::new(), String::new());
    let (mut stations, mut found) = (Vec::new(), Vec::new());
    for iface in h.bsss() {
        let list = h.request(&iface, "SHOW_NEIGHBOR").unwrap_or_default();
        let status = h.request(&iface, "STATUS").unwrap_or_default();
        let serving = enabled(&status);
        stations.push((iface.clone(), num_sta(&status, &iface)));
        let mut ssid = None;
        for e in list.lines().filter_map(own_entry) {
            if serving {
                up += &format!("{} {} {}\n", e.bssid, e.ssid, e.nr);
                found.extend(target(&e));
            }
            mine.insert(e.bssid);
            ssid.get_or_insert(e.ssid);
        }
        lists.push((iface, list, ssid));
    }
    *crate::lock(own) = up;

    let theirs: Vec<Entry> = peers.iter().flat_map(fetch).collect();
    found.extend(theirs.iter().filter_map(target));
    *crate::lock(targets) = found;
    for (iface, list, ssid) in lists {
        if let Some(ssid) = ssid {
            for cmd in changes(&list, &ssid, &mine, &theirs) {
                let _ = h.request(&iface, &cmd);
            }
        }
    }
    stations
}

/// The hostapd commands that make a BSS's neighbor list (its SHOW_NEIGHBOR
/// output) carry exactly the other APs' BSSs of its SSID, besides this AP's
/// own; none when it already does.
fn changes(list: &str, ssid: &str, mine: &HashSet<String>, theirs: &[Entry]) -> Vec<String> {
    let want: HashMap<&str, &Entry> = theirs
        .iter()
        .filter(|e| e.ssid == ssid)
        .map(|e| (e.bssid.as_str(), e))
        .collect();
    let have: HashMap<&str, &str> = list.lines().filter_map(|l| l.split_once(' ')).collect();
    let mut cmds: Vec<String> = have
        .keys()
        .filter(|b| !mine.contains(**b) && !want.contains_key(**b))
        .map(|b| format!("REMOVE_NEIGHBOR {b}"))
        .collect();
    for (b, e) in &want {
        let line = format!("ssid={} nr={}", e.ssid, e.nr);
        if have.get(b) != Some(&line.as_str()) {
            cmds.push(format!("SET_NEIGHBOR {b} {line}"));
        }
    }
    cmds.sort();
    cmds
}

/// A BSS's station count in its radio's STATUS: "bss[i]=<name>" and
/// "num_sta[i]=<n>".
fn num_sta(status: &str, iface: &str) -> u32 {
    let field = |key: &str| status.lines().find_map(|l| l.strip_prefix(key));
    let i = status
        .lines()
        .find_map(|l| l.strip_prefix("bss[")?.strip_suffix(&format!("]={iface}")));
    i.and_then(|i| field(&format!("num_sta[{i}]=")))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

/// Serve this AP's entries to whoever connects. The management address may
/// come up after us, so binding is retried every round.
pub fn serve(addr: SocketAddr, own: Arc<Mutex<String>>) {
    let listener = loop {
        match TcpListener::bind(addr) {
            Ok(l) => break l,
            Err(_) => thread::sleep(ROUND),
        }
    };
    for conn in listener.incoming().flatten() {
        let data = crate::lock(&own).clone();
        let _ = conn.set_write_timeout(Some(TIMEOUT));
        let _ = (&conn).write_all(data.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: &str = "aa:aa:aa:aa:aa:01 ssid=4775657374 nr=aa01 stat";

    fn peer(b: &str, s: &str, n: &str) -> Entry {
        peer_entry(&format!("{b} {s} {n}")).unwrap()
    }

    #[test]
    fn parses_own_and_peer_entries() {
        let e = own_entry(OWN).unwrap();
        assert_eq!(
            (e.bssid.as_str(), e.ssid.as_str(), e.nr.as_str()),
            ("aa:aa:aa:aa:aa:01", "4775657374", "aa01")
        );
        assert!(own_entry("bb:bb:bb:bb:bb:01 ssid=4775657374 nr=bb01").is_none());
        assert!(peer_entry("bb:bb:bb:bb:bb:01 4775657374 bb01").is_some());
    }

    /// An element as hostapd builds it (an AP's SHOW_NEIGHBOR, on a
    /// documentation BSSID): the fixed fields, BSSID Information little-endian.
    #[test]
    fn reads_the_fixed_fields_of_an_element() {
        const NR: &str = "02000000000aff5c000080950e0603029b00";
        let e = own_entry(&format!("02:00:00:00:00:0a ssid=73736964 nr={NR} stat")).unwrap();
        let nr = Element {
            bssid: [0x02, 0, 0, 0, 0, 0x0a],
            bssid_info: 0x5cff,
            op_class: 128,
            channel: 149,
            phy_type: 14,
        };
        let ssid = "73736964".to_owned();
        assert_eq!(target(&e), Some(Target { ssid, nr }));
        // One naming a BSS other than its entry's, and one cut short.
        assert_eq!(target(&peer("02:00:00:00:00:0b", "73736964", NR)), None);
        assert_eq!(
            target(&peer("02:00:00:00:00:0a", "73736964", &NR[..24])),
            None
        );
    }

    #[test]
    fn rejects_what_could_change_a_command() {
        for l in [
            "bb:bb:bb:bb:bb:01 4775657374 bb01 extra",
            "bb:bb:bb:bb:bb:01 47756573 74 bb01",
            "bb:bb:bb:bb:bb:01 4775657374 bb01;REMOVE_NEIGHBOR",
            "bb:bb:bb:bb:bb:0 4775657374 bb01",
            "bbbb:bb:bb:bb::01 4775657374 bb01",
            "bb:bb:bb:bb:bb:01  bb01",
        ] {
            assert!(peer_entry(l).is_none(), "{l}");
        }
    }

    #[test]
    fn adds_updates_and_removes() {
        let mine = HashSet::from([
            "aa:aa:aa:aa:aa:01".to_string(),
            "aa:aa:aa:aa:aa:02".to_string(),
        ]);
        let list = format!(
            "{OWN}\naa:aa:aa:aa:aa:02 ssid=4775657374 nr=aa02\n\
             bb:bb:bb:bb:bb:01 ssid=4775657374 nr=old\ncc:cc:cc:cc:cc:01 ssid=4775657374 nr=cc01"
        );
        let theirs = [
            peer("bb:bb:bb:bb:bb:01", "4775657374", "bb01"),
            peer("bb:bb:bb:bb:bb:02", "4775657374", "bb02"),
            peer("bb:bb:bb:bb:bb:03", "49726978", "bb03"),
        ];
        assert_eq!(
            changes(&list, "4775657374", &mine, &theirs),
            [
                "REMOVE_NEIGHBOR cc:cc:cc:cc:cc:01",
                "SET_NEIGHBOR bb:bb:bb:bb:bb:01 ssid=4775657374 nr=bb01",
                "SET_NEIGHBOR bb:bb:bb:bb:bb:02 ssid=4775657374 nr=bb02",
            ]
        );
    }

    #[test]
    fn converged_needs_nothing() {
        let mine = HashSet::from(["aa:aa:aa:aa:aa:01".to_string()]);
        let list = format!("{OWN}\nbb:bb:bb:bb:bb:01 ssid=4775657374 nr=bb01");
        let theirs = [peer("bb:bb:bb:bb:bb:01", "4775657374", "bb01")];
        assert!(changes(&list, "4775657374", &mine, &theirs).is_empty());
    }

    #[test]
    fn counts_the_stations_of_its_own_bss() {
        let status = "state=ENABLED\nbss[0]=wlan5\nnum_sta[0]=8\nbss[1]=wlan5-1\nnum_sta[1]=3\nbss[2]=wlan5-2\nnum_sta[2]=1";
        assert_eq!(num_sta(status, "wlan5-1"), 3);
        assert_eq!(num_sta(status, "wlan5"), 8);
        assert_eq!(num_sta(status, "wlan6"), 0);
    }

    #[test]
    fn a_silent_peer_drops_out() {
        let mine = HashSet::from(["aa:aa:aa:aa:aa:01".to_string()]);
        let list = format!("{OWN}\nbb:bb:bb:bb:bb:01 ssid=4775657374 nr=bb01");
        assert_eq!(
            changes(&list, "4775657374", &mine, &[]),
            ["REMOVE_NEIGHBOR bb:bb:bb:bb:bb:01"]
        );
    }
}
