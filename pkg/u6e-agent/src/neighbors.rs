//! 802.11k across APs. Each round reads this AP's own neighbor report entries
//! (of the radios that are up) from hostapd, serves them to the other APs,
//! reads theirs, and makes each BSS's neighbor list carry the other APs' BSSs
//! of its SSID, changing hostapd only where something differs. An AP that
//! stops answering drops out within a round. The BSSs of a round, this AP's
//! serving ones and the other APs', are the targets a client may be steered to.

use std::collections::{HashMap, HashSet};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use u6e_proto::log::Failures;
use u6e_proto::mac;

use crate::deadline::Deadline;
use crate::hostapd::{Hostapd, enabled};

/// How often a round runs: how soon an AP that stops answering drops out.
pub const ROUND: Duration = Duration::from_secs(10);
/// How long another AP has to take the connection, and then to send its
/// entries: it holds them ready, a network's round trip away.
const PEER_WAIT: Duration = Duration::from_secs(3);
/// The most an AP's entries may be: some 700 BSSs.
const ENTRIES_MAX: u64 = 64 << 10;

/// A neighbor report entry, as text hostapd takes: the BSSID, and the element
/// in hex; and what they say.
struct Entry {
    bssid: String,
    nr: String,
    target: Target,
}

fn hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit())
}

impl Entry {
    /// `None` unless each part is what it should be and the element names
    /// the BSSID: nothing else reaches hostapd, or a client through it.
    fn new(bssid: &str, ssid: &str, nr: &str) -> Option<Entry> {
        let element = Element::parse(nr)?;
        let whole = hex(ssid) && hex(nr) && mac::parse(bssid)? == element.bssid;
        whole.then(|| Entry {
            bssid: bssid.into(),
            nr: nr.into(),
            target: Target {
                ssid: ssid.into(),
                nr: element,
            },
        })
    }
}

/// The BSS's own entry in SHOW_NEIGHBOR: "<BSSID> ssid=<hex> nr=<hex> ... stat".
fn own_entry(line: &str) -> Option<Entry> {
    let mut f = line.split(' ');
    let (bssid, ssid, nr) = (
        f.next()?,
        f.next()?.strip_prefix("ssid=")?,
        f.next()?.strip_prefix("nr=")?,
    );
    Entry::new(bssid, ssid, nr).filter(|_| f.next_back() == Some("stat"))
}

/// A line a peer served: "<BSSID> <SSID hex> <element hex>".
fn peer_entry(line: &str) -> Option<Entry> {
    let mut f = line.split(' ');
    let (bssid, ssid, nr) = (f.next()?, f.next()?, f.next()?);
    Entry::new(bssid, ssid, nr).filter(|_| f.next().is_none())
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

/// The entries `peer` serves, all of them or an error.
fn fetch(peer: &SocketAddr) -> io::Result<Vec<Entry>> {
    let sock = TcpStream::connect_timeout(peer, PEER_WAIT)?;
    let mut data = String::new();
    Deadline::new(&sock, Instant::now() + PEER_WAIT)
        .take(ENTRIES_MAX + 1)
        .read_to_string(&mut data)?;
    if data.len() as u64 > ENTRIES_MAX {
        return Err(ErrorKind::FileTooLarge.into());
    }
    Ok(data.lines().filter_map(peer_entry).collect())
}

/// Each BSS's number of stations.
pub type Counts = Vec<(String, u32)>;

/// What the rounds keep from one to the next.
pub struct Exchange {
    /// The other APs.
    peers: Vec<SocketAddr>,
    /// This AP's serving entries, as [`serve`] hands them out.
    own: Arc<Mutex<String>>,
    /// Where a client may be steered to.
    targets: Arc<Mutex<Vec<Target>>>,
    failed: Failures,
}

impl Exchange {
    pub fn new(
        peers: Vec<SocketAddr>,
        own: Arc<Mutex<String>>,
        targets: Arc<Mutex<Vec<Target>>>,
    ) -> Self {
        Exchange {
            peers,
            own,
            targets,
            failed: Failures::new("u6e-agent: neighbor reports"),
        }
    }

    /// One round, with the stations it counted. A round hostapd does not
    /// answer in full changes nothing, and is `None`.
    pub fn round(&mut self, h: &mut Hostapd) -> Option<Counts> {
        match self.try_round(h) {
            Ok((stations, refused)) => {
                self.failed.note(refused);
                Some(stations)
            }
            Err(e) => {
                self.failed.note(Some(e.to_string()));
                None
            }
        }
    }

    /// The round, with what hostapd refused of it, if anything.
    fn try_round(&self, h: &mut Hostapd) -> io::Result<(Counts, Option<String>)> {
        // A BSS missed for a busy moment would be taken off the neighbor
        // lists of this AP's other BSSs, where nothing would put it back
        // (u6e-wifi does once, as it starts), and off every other AP's; one
        // whose hostapd is gone is not here.
        let bsss = h.bsss();
        let mut ask = |iface: &str, cmd| match h.request(iface, cmd) {
            Err(e) if e.kind() == ErrorKind::TimedOut => Err(e),
            r => Ok(r.unwrap_or_default()),
        };
        let (mut lists, mut mine, mut up) = (Vec::new(), HashSet::new(), String::new());
        let (mut stations, mut found) = (Vec::new(), Vec::new());
        for iface in bsss {
            let list = ask(&iface, "SHOW_NEIGHBOR")?;
            let status = ask(&iface, "STATUS")?;
            stations.push((iface.clone(), num_sta(&status, &iface)));
            let mut ssid = None;
            for e in list.lines().filter_map(own_entry) {
                if enabled(&status) {
                    up += &format!("{} {} {}\n", e.bssid, e.target.ssid, e.nr);
                    found.push(e.target.clone());
                }
                mine.insert(e.bssid);
                ssid.get_or_insert(e.target.ssid);
            }
            lists.push((iface, list, ssid));
        }
        *crate::lock(&self.own) = up;

        // One that does not answer whole is taken for gone.
        let theirs: Vec<Entry> = self
            .peers
            .iter()
            .filter_map(|p| fetch(p).ok())
            .flatten()
            .collect();
        found.extend(theirs.iter().map(|e| e.target.clone()));
        *crate::lock(&self.targets) = found;
        let mut refused = None;
        for (iface, list, ssid) in lists {
            for cmd in ssid.iter().flat_map(|s| changes(&list, s, &mine, &theirs)) {
                if let Err(e) = h.command(&iface, &cmd) {
                    refused = Some(format!("{iface}: {cmd}: {e}"));
                }
            }
        }
        Ok((stations, refused))
    }
}

/// The hostapd commands that make a BSS's neighbor list (its SHOW_NEIGHBOR
/// output) carry exactly the other APs' BSSs of its SSID, besides this AP's
/// own; none when it already does.
fn changes(list: &str, ssid: &str, mine: &HashSet<String>, theirs: &[Entry]) -> Vec<String> {
    let want: HashMap<&str, &Entry> = theirs
        .iter()
        .filter(|e| e.target.ssid == ssid)
        .map(|e| (e.bssid.as_str(), e))
        .collect();
    let have: HashMap<&str, &str> = list.lines().filter_map(|l| l.split_once(' ')).collect();
    let mut cmds: Vec<String> = have
        .keys()
        .filter(|b| !mine.contains(**b) && !want.contains_key(**b))
        .map(|b| format!("REMOVE_NEIGHBOR {b}"))
        .collect();
    for (b, e) in &want {
        let line = format!("ssid={ssid} nr={}", e.nr);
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
    loop {
        let Ok((mut conn, _)) = listener.accept() else {
            // Out of descriptors, say: asked again at once, it would spin.
            thread::sleep(ROUND);
            continue;
        };
        let data = crate::lock(&own).clone();
        let _ = conn.set_write_timeout(Some(PEER_WAIT));
        let _ = conn.write_all(data.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostapd::tests::fake;
    use u6e_proto::testing::TestDir;

    /// ssid-a and ssid-b, in hex.
    const A: &str = "737369642d61";
    const B: &str = "737369642d62";

    fn bssid(n: u8) -> String {
        mac::format([2, 0, 0, 0, 0, n])
    }

    /// The element of BSS `n` as hostapd builds it: its fixed fields (5 GHz,
    /// channel 149, HE) and an 80 MHz Wide Bandwidth Channel subelement.
    fn nr(n: u8) -> String {
        format!("0200000000{n:02x}ff5c000080950e0603029b00")
    }

    /// BSS `n`'s own line in SHOW_NEIGHBOR, and another's.
    fn own(n: u8) -> String {
        format!("{} ssid={A} nr={} stat", bssid(n), nr(n))
    }

    fn listed(n: u8) -> String {
        format!("{} ssid={A} nr={}", bssid(n), nr(n))
    }

    fn peer(n: u8, ssid: &str) -> Entry {
        peer_entry(&format!("{} {ssid} {}", bssid(n), nr(n))).unwrap()
    }

    fn mine(own: &[u8]) -> HashSet<String> {
        own.iter().map(|&n| bssid(n)).collect()
    }

    /// The fixed fields, BSSID Information little-endian.
    #[test]
    fn an_entry_holds_what_its_element_says() {
        let e = own_entry(&own(0x0a)).unwrap();
        let element = Element {
            bssid: [2, 0, 0, 0, 0, 0x0a],
            bssid_info: 0x5cff,
            op_class: 128,
            channel: 149,
            phy_type: 14,
        };
        assert_eq!((e.bssid, e.nr), (bssid(0x0a), nr(0x0a)));
        assert_eq!((e.target.ssid.as_str(), e.target.nr), (A, element));
        assert!(own_entry(&listed(0x0a)).is_none(), "another BSS's");
    }

    #[test]
    fn a_line_that_is_no_entry_is_dropped() {
        let (b, n) = (bssid(1), nr(1));
        assert!(peer_entry(&format!("{b} {A} {n}")).is_some());
        for l in [
            format!("{b} {A} {n} extra"),
            format!("{b} 7373 69 {n}"),
            format!("{b} {A} {n};REMOVE_NEIGHBOR"),
            format!("02:00:00:00:00:1 {A} {n}"),
            format!("0200:00:00:00::01 {A} {n}"),
            format!("{b}  {n}"),
            // An element of another BSS, and one cut short.
            format!("{b} {A} {}", nr(2)),
            format!("{b} {A} {}", &n[..24]),
        ] {
            assert!(peer_entry(&l).is_none(), "{l}");
        }
    }

    #[test]
    fn adds_updates_and_removes() {
        let old = format!("{} ssid={A} nr=0011", bssid(0x11));
        let list = [own(1), listed(2), old, listed(0x21)].join("\n");
        let theirs = [peer(0x11, A), peer(0x12, A), peer(0x13, B)];
        assert_eq!(
            changes(&list, A, &mine(&[1, 2]), &theirs),
            [
                format!("REMOVE_NEIGHBOR {}", bssid(0x21)),
                format!("SET_NEIGHBOR {}", listed(0x11)),
                format!("SET_NEIGHBOR {}", listed(0x12)),
            ]
        );
        // A peer that fell silent drops out; a converged list needs nothing.
        let list = [own(1), listed(0x11)].join("\n");
        assert_eq!(
            changes(&list, A, &mine(&[1]), &[]),
            [format!("REMOVE_NEIGHBOR {}", bssid(0x11))]
        );
        assert!(changes(&list, A, &mine(&[1]), &[peer(0x11, A)]).is_empty());
    }

    #[test]
    fn counts_the_stations_of_its_own_bss() {
        let status = "state=ENABLED\nbss[0]=wlan5\nnum_sta[0]=8\nbss[1]=wlan5-1\nnum_sta[1]=3\nbss[2]=wlan5-2\nnum_sta[2]=1";
        assert_eq!(num_sta(status, "wlan5-1"), 3);
        assert_eq!(num_sta(status, "wlan5"), 8);
        assert_eq!(num_sta(status, "wlan6"), 0);
    }

    /// Two BSSs of ssid-a, each listing the other, as u6e-wifi leaves them.
    /// While hostapd does not answer for one of them, nothing changes: not
    /// the other's list, nor what the other APs read.
    #[test]
    fn a_round_hostapd_does_not_answer_changes_nothing() {
        let t = TestDir::new();
        let dir = t.path().join("hostapd");
        let silent = Arc::new(Mutex::new(false));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let (s, log) = (Arc::clone(&silent), Arc::clone(&asked));
        fake(&dir, &["wlan5", "wlan6"], move |bss, req| {
            let (own_n, other) = if bss == "wlan5" { (1, 2) } else { (2, 1) };
            match req {
                _ if bss == "wlan6" && *s.lock().unwrap() => None,
                "SHOW_NEIGHBOR" => Some([own(own_n), listed(other)].join("\n")),
                "STATUS" => Some(format!("state=ENABLED\nbss[0]={bss}\nnum_sta[0]=3\n")),
                _ => {
                    log.lock().unwrap().push(format!("{bss} {req}"));
                    Some("OK\n".into())
                }
            }
        });
        let mut h = Hostapd::bind(t.path(), "ctrl", &dir).unwrap();
        let (own, targets) = (Arc::default(), Arc::default());
        let mut x = Exchange::new(Vec::new(), Arc::clone(&own), Arc::clone(&targets));
        let stations = vec![("wlan5".to_owned(), 3), ("wlan6".to_owned(), 3)];
        assert_eq!(x.round(&mut h), Some(stations));
        let served = own.lock().unwrap().clone();
        assert_eq!(served.lines().count(), 2);
        *silent.lock().unwrap() = true;
        assert_eq!(x.round(&mut h), None);
        assert_eq!(*own.lock().unwrap(), served);
        assert_eq!(targets.lock().unwrap().len(), 2);
        assert_eq!(*asked.lock().unwrap(), [""; 0]);
    }

    /// Another AP's entries count only as a whole, and in time: one that
    /// trickles them holds no round.
    #[test]
    fn a_peers_entries_come_whole_and_in_time() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let feeder = thread::spawn(move || {
            let (mut whole, _) = l.accept().unwrap();
            writeln!(whole, "{} {A} {}", bssid(1), nr(1)).unwrap();
            drop(whole);
            let (mut slow, _) = l.accept().unwrap();
            writeln!(slow, "{} {A} {}", bssid(1), nr(1)).unwrap();
            while slow.write_all(b"\n").is_ok() {
                thread::sleep(Duration::from_millis(200));
            }
        });
        assert_eq!(fetch(&addr).unwrap().len(), 1);
        let start = Instant::now();
        assert!(fetch(&addr).is_err());
        assert!(start.elapsed() < PEER_WAIT + Duration::from_secs(2));
        feeder.join().unwrap();
    }
}
