//! The AP's state as a `Snapshot`: nl80211 for the interfaces, stations and
//! survey, hostapd for whether a radio is up, sysfs and procfs for the rest.
//! A source that is missing reads as zeros and empty lists, and a dump that
//! fails leaves what the last one said; collecting never fails.
//!
//! A radio seen once stays in every snapshot, down while its BSSs are gone, so
//! a hostapd that exits reads as radios down rather than as no radios. Its
//! limit comes from its own channels and rules and from the power asked of it,
//! which the config helper publishes, like the hash of the installed
//! configuration: the configuration itself is root's alone.
//!
//! How each station authenticated, and what it supports, is hostapd's answer
//! to `STA` (`stainfo`), kept with the association (see `authentications`). A
//! station's rate goes through `rates`, which keeps its HT/VHT/HE rate over
//! the legacy samples between its data frames. The clients' connections come
//! from ECM (`ecm`), at the link's cadence.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use u6e_proto::msg::{
    Band, Bss, Flows, PowerLimit, Radio, Snapshot, Station, StationAuth, StationCaps, Temp,
};
use u6e_proto::netdev::bridge_vlan;
use u6e_proto::{capture, mac};

use crate::ecm;
use crate::hostapd::{self, Hostapd, bss_order};
use crate::kmsg::{self, Kmsg};
use crate::nl80211::{self, Iface, Nl80211, Survey, Watch};
use crate::rates::RateHold;
use crate::{regdomain, stainfo, wificonf};

/// The most stations hostapd is asked about in one tick, so that a crowd that
/// joins at once is spread over a few: each is a round trip to the process that
/// also serves the clients.
const ASK_MAX: usize = 16;

/// Where the collectors and the events thread look, so tests can point them
/// at a scratch tree.
#[derive(Debug, Clone)]
pub struct Paths {
    /// The prefix of /sys, /proc and the debugfs under it.
    pub root: PathBuf,
    pub hostapd: PathBuf,
    pub kmsg: PathBuf,
    /// Where this agent binds its client sockets.
    pub run: PathBuf,
    /// Where the config helper publishes the installed configuration's hash.
    pub wifi: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Paths {
            root: "/".into(),
            hostapd: hostapd::DIR.into(),
            kmsg: "/dev/kmsg".into(),
            run: crate::clientsock::run_dir(),
            wifi: wificonf::STATE.into(),
        }
    }
}

/// The published hash of the installed configuration and what its file was
/// when read: modification time, length and inode, which a publication (a
/// rename over it) always changes.
#[derive(Default)]
struct ConfigHash {
    file: Option<Option<(SystemTime, u64, u64)>>,
    hash: Option<[u8; 32]>,
}

impl ConfigHash {
    fn get(&mut self, state: &Path) -> Option<[u8; 32]> {
        let file = fs::metadata(state.join(wificonf::HASH))
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len(), m.ino())));
        if self.file != Some(file) {
            self.hash = wificonf::read_hash(state);
            self.file = Some(file);
        }
        self.hash
    }
}

impl Paths {
    /// Where the absolute path `path` is, under the root.
    pub fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn sys(&self) -> PathBuf {
        self.at("/sys")
    }

    /// Those of a scratch AP in `dir`.
    #[cfg(test)]
    pub fn under(dir: &Path) -> Self {
        Paths {
            root: dir.join("root"),
            hostapd: dir.join("hostapd"),
            kmsg: dir.join("kmsg"),
            run: dir.join("run"),
            wifi: dir.join("wifi"),
        }
    }
}

/// The NSS cores' load, under the debugfs; root-only, so the unit passes it
/// open (as [`NSS_LOAD_NAME`]).
const NSS_LOAD: &str = "/sys/kernel/debug/qca-nss-drv/stats/cpu_load_ubi";
/// The name of the NSS load file the service manager passes.
pub const NSS_LOAD_NAME: &str = "nss-load";

/// A source that may not be there yet, or may break: opened again at every
/// snapshot until it opens, dropped when it fails so the next snapshot opens
/// it afresh. A failure is logged once, and its end once a use succeeds.
struct Source<T> {
    name: &'static str,
    inner: Option<T>,
    reported: bool,
    /// It failed in use, so opening it again proves nothing until a use
    /// succeeds.
    failed_in_use: bool,
}

impl<T> Source<T> {
    fn new(name: &'static str) -> Self {
        Source {
            name,
            inner: None,
            reported: false,
            failed_in_use: false,
        }
    }

    fn get(&mut self, open: impl FnOnce() -> io::Result<T>) -> Option<&mut T> {
        if self.inner.is_none() {
            match open() {
                Ok(v) => {
                    self.inner = Some(v);
                    if !self.failed_in_use {
                        self.ok();
                    }
                }
                Err(e) => self.report(&e),
            }
        }
        self.inner.as_mut()
    }

    /// The source failed in use: it is opened again next time.
    fn fail(&mut self, e: &io::Error) {
        self.inner = None;
        self.failed_in_use = true;
        self.report(e);
    }

    /// A use of the source succeeded.
    fn ok(&mut self) {
        self.failed_in_use = false;
        if self.reported {
            eprintln!("u6e-agent: {} is available again", self.name);
            self.reported = false;
        }
    }

    fn report(&mut self, e: &io::Error) {
        if !self.reported {
            eprintln!("u6e-agent: {}: {e}", self.name);
            self.reported = true;
        }
    }
}

/// How long the interface list stands without a notification: the transmit
/// power, which nothing announces, is at most this old.
const IFACES_FOR: Duration = Duration::from_secs(60);
/// How long a radio's channels and regulatory rules are taken as read: a
/// change of either is announced, so this only bounds a missed one.
const REGS_FOR: Duration = Duration::from_secs(600);

/// The interfaces as of their last dump. A dump costs a firmware round trip
/// per AP interface under the RTNL lock (for the transmit power), so it is
/// repeated only when nl80211 announces a change, the hostapd sockets
/// change, or [`IFACES_FOR`] has passed.
#[derive(Default)]
struct Ifaces {
    list: Vec<Iface>,
    /// The BSS order the list was read for.
    order: Vec<String>,
    read_at: Option<Instant>,
}

impl Ifaces {
    fn stale(&self, order: &[String], reconfigured: bool, now: Instant) -> bool {
        reconfigured
            || self.order != order
            || self
                .read_at
                .is_none_or(|t| now.duration_since(t) >= IFACES_FOR)
    }

    fn store(&mut self, list: Vec<Iface>, order: Vec<String>, now: Instant) {
        *self = Ifaces {
            list,
            order,
            read_at: Some(now),
        };
    }
}

/// What each interface's dump last said, by its index. It stands in for a dump
/// that fails: a list of stations read as empty would say that every client
/// left, and a survey as zeros that its counters went back.
#[derive(Default)]
struct Dumps<T>(HashMap<u32, T>);

impl<T: Clone + Default> Dumps<T> {
    fn take(&mut self, ifindex: u32, dump: io::Result<T>, failed: &mut Option<io::Error>) -> T {
        match dump {
            Ok(v) => drop(self.0.insert(ifindex, v)),
            Err(e) => *failed = Some(e),
        }
        self.0.get(&ifindex).cloned().unwrap_or_default()
    }
}

/// A radio's channels and the regulatory rules it is under.
type Reg = (regdomain::BandCaps, Vec<regdomain::RegRule>);

/// Each radio's, by wiphy, and when they were read.
#[derive(Default)]
struct Regs(HashMap<u32, (Instant, Reg)>);

impl Regs {
    /// Those of `wiphy`, by `read` if they are not known or [`REGS_FOR`] old;
    /// a read that fails leaves the last, to be tried again.
    fn get(
        &mut self,
        wiphy: u32,
        now: Instant,
        read: impl FnOnce() -> io::Result<Reg>,
        failed: &mut Option<io::Error>,
    ) -> Option<&Reg> {
        let known = self.0.get(&wiphy);
        if known.is_none_or(|(at, _)| now.duration_since(*at) >= REGS_FOR) {
            match read() {
                Ok(r) => drop(self.0.insert(wiphy, (now, r))),
                Err(e) => *failed = Some(e),
            }
        }
        self.0.get(&wiphy).map(|(_, r)| r)
    }

    /// Fills in the most each of `radios` sends, by the channel of its
    /// interface (`iface`) and the power `asked` of it; the limits of all its
    /// channels.
    fn limits<'a>(
        &mut self,
        radios: &mut [Radio],
        iface: impl Fn(&str) -> Option<&'a Iface>,
        asked: &[(Band, i8)],
        mut read: impl FnMut(u32, Band) -> io::Result<Reg>,
        failed: &mut Option<io::Error>,
    ) -> Vec<PowerLimit> {
        let mut all = Vec::new();
        for r in radios {
            let Some(i) = iface(&r.phy) else { continue };
            let read = || read(i.wiphy, r.band);
            let Some((caps, rules)) = self.get(i.wiphy, Instant::now(), read, failed) else {
                continue;
            };
            all.extend(regdomain::power_limits(r.band, caps, rules));
            let asked = asked.iter().find(|(b, _)| *b == r.band).map(|(_, d)| *d);
            let sends = i8::try_from((r.txpower_mbm + 50).div_euclid(100)).unwrap_or(0);
            let limit = regdomain::limit_at(caps, rules, i.freq_mhz);
            r.max_txpower_dbm = limit.map_or(0, |l| regdomain::held_to(l, asked, sends));
        }
        all
    }
}

/// Collects the state; whatever cannot be read yet reads as empty, so the
/// agent's other duties never depend on the collectors.
pub struct Collector {
    nl: Source<Nl80211>,
    watch: Source<Watch>,
    ifaces: Ifaces,
    hostapd: Source<Hostapd>,
    /// ECM's state device, opened afresh for each dump; held for its log.
    ecm: Source<()>,
    kmsg: Kmsg,
    paths: Paths,
    /// The NSS load file as passed open; without it, it is opened by path.
    nss_load: Option<File>,
    crashes: u64,
    /// Whether each BSS's radio was up at the last answer.
    up: HashMap<String, bool>,
    /// Every radio seen since the agent started, by phy, as last seen.
    seen: BTreeMap<String, Radio>,
    rates: RateHold,
    config: ConfigHash,
    stations: Dumps<Vec<Station>>,
    surveys: Dumps<Vec<Survey>>,
    regs: Regs,
    /// How each station authenticated, by MAC, and where among the
    /// stations to ask about the next tick starts.
    auth: HashMap<[u8; 6], Known>,
    ask_from: usize,
}

/// A station's authentication and capabilities as hostapd answered for its
/// association: the BSS it was on and its connected time at the last tick,
/// which going back says it associated again, and the channel its capabilities
/// were read for.
#[derive(Debug, Clone, PartialEq)]
struct Known {
    bss: u16,
    channel: Option<stainfo::Channel>,
    connected_s: u32,
    auth: StationAuth,
    caps: Option<StationCaps>,
    vlan: u16,
}

/// The stations' authentications and capabilities, by MAC, sorted.
type Answers = (Vec<([u8; 6], StationAuth)>, Vec<([u8; 6], StationCaps)>);

impl Collector {
    /// The collector of the AP itself, reading the NSS load from `nss_load`
    /// when the service manager passed it.
    pub fn new(nss_load: Option<File>) -> Self {
        Collector {
            nss_load,
            ..Self::with_paths(Paths::default())
        }
    }

    pub fn with_paths(paths: Paths) -> Self {
        let mut kmsg = Kmsg::open(&paths.kmsg, false);
        let crashes = kmsg.drain().iter().filter(|m| kmsg::is_fw_crash(m)).count() as u64;
        Collector {
            nl: Source::new("nl80211"),
            watch: Source::new("nl80211 notifications"),
            ifaces: Ifaces::default(),
            hostapd: Source::new("hostapd control socket"),
            ecm: Source::new("ECM connection table"),
            kmsg,
            paths,
            nss_load: None,
            crashes,
            up: HashMap::new(),
            seen: BTreeMap::new(),
            rates: RateHold::default(),
            config: ConfigHash::default(),
            stations: Dumps::default(),
            surveys: Dumps::default(),
            regs: Regs::default(),
            auth: HashMap::new(),
            ask_from: 0,
        }
    }

    /// The Wi-Fi firmware crashes in the kernel log, as of the last snapshot.
    pub fn fw_crashes(&self) -> u64 {
        self.crashes
    }

    /// Whether nl80211 is open (after a snapshot).
    pub fn has_nl80211(&self) -> bool {
        self.nl.inner.is_some()
    }

    /// Opens nl80211 if need be and reads the interfaces again if they are
    /// stale.
    fn refresh_ifaces(&mut self, order: &[String]) {
        let Some(nl) = self.nl.get(Nl80211::open) else {
            return;
        };
        // Notifications are read before the dump, so one that follows it
        // brings the next.
        let watch = self.watch.get(|| nl.watch());
        let reconfigured = watch.is_some_and(|w| w.reconfigured());
        if reconfigured {
            self.regs = Regs::default();
        }
        let now = Instant::now();
        if !self.ifaces.stale(order, reconfigured, now) {
            return;
        }
        match nl.interfaces() {
            Ok(list) => {
                let there = |i: &u32| list.iter().any(|l| l.ifindex == *i);
                self.stations.0.retain(|i, _| there(i));
                self.surveys.0.retain(|i, _| there(i));
                self.ifaces.store(list, order.to_vec(), now);
            }
            Err(e) => self.nl_failed(&e),
        }
    }

    /// A dump failed (the family registered again under a new id, say, or an
    /// interface gone since the list): the socket and its watch are opened
    /// afresh, and the interfaces listed again.
    fn nl_failed(&mut self, e: &io::Error) {
        self.ifaces = Ifaces::default();
        self.nl.fail(e);
        self.watch.inner = None;
    }

    pub fn snapshot(&mut self, seq: u64) -> Snapshot {
        let sys = self.paths.sys();
        self.crashes += self
            .kmsg
            .drain()
            .iter()
            .filter(|m| kmsg::is_fw_crash(m))
            .count() as u64;
        let order = bss_order(&self.paths.hostapd);
        self.refresh_ifaces(&order);
        let (mut nl, mut failed) = (self.nl.inner.as_mut(), None);
        let ifaces = &self.ifaces.list;
        let bsss = bsss(&sys, &order, ifaces);
        let mut per_iface = Vec::new();
        for i in ifaces {
            if matches!(i.kind, nl80211::IFTYPE_AP | nl80211::IFTYPE_AP_VLAN)
                && let Some(nl) = &mut nl
            {
                let dump = nl.stations(i.ifindex);
                let stas = self.stations.take(i.ifindex, dump, &mut failed);
                per_iface.push((i.name.as_str(), stas));
            }
        }
        let mut stations = stations(&sys, &order, per_iface);
        self.rates.apply(&mut stations, Instant::now());
        let (run, dir) = (&self.paths.run, &self.paths.hostapd);
        let mut hostapd = self.hostapd.get(|| Hostapd::bind(run, "collect", dir));
        // One that did not answer in time is asked nothing more this tick.
        let mut silent = false;
        let mut ask = |iface: &str, cmd: &str| {
            let h = hostapd.as_mut().ok_or(io::ErrorKind::NotFound)?;
            if silent {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let answer = h.request(iface, cmd);
            let timed_out = |e: &io::Error| e.kind() == io::ErrorKind::TimedOut;
            silent = answer.as_ref().is_err_and(timed_out);
            answer
        };
        let mut radios = radios(
            &bsss,
            ifaces,
            |i| match &mut nl {
                Some(nl) => self
                    .surveys
                    .take(i.ifindex, nl.survey(i.ifindex), &mut failed),
                None => Vec::new(),
            },
            |bss| {
                let up = radio_up(ask(bss, "STATUS"), self.up.get(bss).copied());
                self.up.insert(bss.to_owned(), up);
                up
            },
        );
        self.up.retain(|bss, _| order.contains(bss));
        let channel = |bss: u16| {
            let phy = &bsss.get(usize::from(bss))?.phy;
            let r = radios.iter().find(|r| &r.phy == phy)?;
            Some((r.band, r.width_mhz))
        };
        let ask = |bss, mac| {
            let ifname = order.get(usize::from(bss)).ok_or(io::ErrorKind::NotFound)?;
            ask(ifname, &format!("STA {}", mac::format(mac)))
        };
        let (auth, caps) =
            authentications(&mut self.auth, &stations, &mut self.ask_from, channel, ask);
        vlans(&self.auth, &mut stations);
        let asked = wificonf::read_asked(&self.paths.wifi);
        let iface = |phy: &str| on_channel(phy, &bsss, ifaces);
        let read = |wiphy, band| {
            let nl = nl.as_mut().ok_or(io::ErrorKind::NotFound)?;
            let caps = nl80211::parse_band(nl.dump_wiphy(wiphy)?, band);
            Ok((caps, nl80211::parse_reg(nl.get_reg(wiphy)?)))
        };
        let power_limits = self
            .regs
            .limits(&mut radios, iface, &asked, read, &mut failed);
        match failed {
            Some(e) => self.nl_failed(&e),
            None if self.nl.inner.is_some() => self.nl.ok(),
            None => {}
        }
        let radios = with_gone(&mut self.seen, radios);
        let paths = &self.paths;
        Snapshot {
            seq,
            uptime_s: first_field(&paths.at("/proc/uptime")).map_or(0, |v| v as u32),
            load_milli: first_field(&paths.at("/proc/loadavg"))
                .map_or(0, |v| (v * 1000.0).round() as u32),
            mem_avail_kb: mem_available_kb(&paths.at("/proc/meminfo")),
            nss_load_pct: nss_load_pct(&match &self.nss_load {
                Some(f) => read_from_start(f),
                None => fs::read_to_string(paths.at(NSS_LOAD)).unwrap_or_default(),
            }),
            temps: temps(&sys, &radios),
            radios,
            bsss,
            stations,
            config_sha256: self.config.get(&paths.wifi),
            clock_synced: paths.at(wificonf::SYNCHRONIZED).exists(),
            power_limits,
            auth,
            caps,
            // Its restore not done: a capture holds a client's flows off the NSS.
            offload_held: paths.at(capture::RESTORE).exists(),
        }
    }

    /// The connections of `stations`, as [`ecm::EcmTable::flows`] sums
    /// them, and how many connections the table read held; `None` while ECM
    /// cannot be read.
    pub fn flows(&mut self, seq: u64, stations: &[[u8; 6]], full: bool) -> Option<(Flows, usize)> {
        let t = self.connections()?;
        Some((t.flows(seq, stations, full), t.conns.len()))
    }

    /// ECM's connections, as far as they could be read.
    pub fn connections(&mut self) -> Option<ecm::EcmTable> {
        let table = ecm::read(&self.paths.at(ecm::DEVICE), ecm::CAP);
        match table.as_ref().map(|t| t.broke_off.as_ref()) {
            Ok(None) => self.ecm.ok(),
            Ok(Some(e)) | Err(e) => self.ecm.report(e),
        }
        table.ok()
    }
}

/// The authentications and capabilities of `stations` (sorted by MAC, each
/// once), in their order, as `known` holds them.
///
/// hostapd is asked (`ask`: a BSS's index and a MAC, its answer to `STA`) about
/// a station `known` holds nothing of, one it has not authorized yet, one that
/// associated again and one whose BSS changed width (`channel`: the band and
/// width of a BSS). It is asked about [`ASK_MAX`] of them at most, and about
/// none more once it has not answered in time. They take turns: `*from` moves
/// on past those asked, so that some that stay unauthorized hold up no other.
/// `known` keeps only the stations present.
fn authentications(
    known: &mut HashMap<[u8; 6], Known>,
    stations: &[Station],
    from: &mut usize,
    channel: impl Fn(u16) -> Option<stainfo::Channel>,
    mut ask: impl FnMut(u16, [u8; 6]) -> io::Result<String>,
) -> Answers {
    known.retain(|mac, _| stations.binary_search_by_key(mac, |t| t.mac).is_ok());
    let mut due = Vec::new();
    for st in stations {
        let current = known
            .get_mut(&st.mac)
            .filter(|k| k.bss == st.bss && k.connected_s <= st.connected_s);
        match current {
            Some(k) => {
                k.connected_s = st.connected_s;
                if k.auth.authorized && k.channel == channel(st.bss) {
                    continue;
                }
            }
            None => {
                known.remove(&st.mac);
            }
        }
        due.push(st);
    }
    if !due.is_empty() {
        let first = *from % due.len();
        let mut asked = 0;
        for st in due.iter().cycle().skip(first).take(due.len().min(ASK_MAX)) {
            let answer = match ask(st.bss, st.mac) {
                Ok(a) => a,
                // A busy hostapd is asked nothing more this tick.
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => String::new(),
            };
            asked += 1;
            let on = channel(st.bss);
            if let Some((auth, caps, vlan)) = stainfo::parse(&answer, st.mac, on) {
                let k = Known {
                    bss: st.bss,
                    channel: on,
                    connected_s: st.connected_s,
                    auth,
                    caps,
                    vlan,
                };
                known.insert(st.mac, k);
            }
        }
        *from = first + asked;
    }
    let held = || {
        stations
            .iter()
            .filter_map(|st| Some((st.mac, known.get(&st.mac)?)))
    };
    let auth = held().map(|(m, k)| (m, k.auth.clone())).collect();
    let caps = held().filter_map(|(m, k)| Some((m, k.caps?))).collect();
    (auth, caps)
}

/// The VLAN hostapd put each station in, where it says: with VLAN offload a
/// station stays on its BSS's interface, which is in no VLAN's bridge.
fn vlans(known: &HashMap<[u8; 6], Known>, stations: &mut [Station]) {
    for st in stations {
        if let Some(k) = known.get(&st.mac).filter(|k| k.vlan != 0) {
            st.vlan = k.vlan;
        }
    }
}

/// Whether a radio serves, from its hostapd's answer to STATUS. A hostapd
/// too busy to answer in time keeps the radio as it last was, rather than
/// flapping it down for a tick.
fn radio_up(status: io::Result<String>, last: Option<bool>) -> bool {
    match status {
        Ok(s) => hostapd::enabled(&s),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => last.unwrap_or(false),
        Err(_) => false,
    }
}

fn first_field(path: &Path) -> Option<f64> {
    fs::read_to_string(path)
        .ok()?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn mem_available_kb(path: &Path) -> u32 {
    fs::read_to_string(path)
        .ok()
        .and_then(|m| {
            let l = m.lines().find(|l| l.starts_with("MemAvailable:"))?;
            l.split_whitespace().nth(1)?.parse().ok()
        })
        .unwrap_or(0)
}

/// A file held open, read afresh from its start: a debugfs file renders its
/// text again at every read.
fn read_from_start(f: &File) -> String {
    let (mut out, mut buf) = (Vec::new(), [0; 4096]);
    while let Ok(n @ 1..) = f.read_at(&mut buf, out.len() as u64) {
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The average of the per-core "Avg" figures; the file lists, per core, a
/// "Min Avg Max" header and a line of percentages.
fn nss_load_pct(text: &str) -> u8 {
    let mut lines = text.lines();
    let mut avgs = Vec::new();
    while let Some(l) = lines.next() {
        if l.contains("Avg") {
            let avg = lines.next().and_then(|v| v.split_whitespace().nth(1));
            avgs.extend(avg.and_then(|a| a.trim_end_matches('%').parse::<u32>().ok()));
        }
    }
    let n = avgs.len() as u32;
    if n == 0 {
        0
    } else {
        (avgs.iter().sum::<u32>() as f64 / f64::from(n)).round() as u8
    }
}

/// Every thermal zone by its type, and a radio's own sensor as the zone named
/// after its phy, where the driver exposes one: ath11k registers its hwmon on
/// the wiphy, a class device, so sysfs puts it in the phy's own directory.
/// Each name is used once, as the snapshot requires: a zone whose type is
/// empty or taken goes by its directory's name.
fn temps(sys: &Path, radios: &[Radio]) -> Vec<Temp> {
    let milli_c = |p: PathBuf| fs::read_to_string(p).ok()?.trim().parse().ok();
    let mut zones: Vec<_> = fs::read_dir(sys.join("class/thermal"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("thermal_zone"))
        })
        .collect();
    zones.sort();
    let mut out: Vec<Temp> = Vec::new();
    let taken = |out: &[Temp], name: &str| name.is_empty() || out.iter().any(|t| t.zone == name);
    for z in &zones {
        let kind = fs::read_to_string(z.join("type")).unwrap_or_default();
        let mut zone = kind.trim().to_owned();
        if taken(&out, &zone) {
            zone = z
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
        }
        // One that cannot be read is left out, as a radio's sensor is: 0 is a
        // temperature.
        out.extend(milli_c(z.join("temp")).map(|milli_c| Temp { zone, milli_c }));
    }
    for r in radios {
        if taken(&out, &r.phy) {
            continue;
        }
        let mut hwmons: Vec<_> = fs::read_dir(sys.join("class/ieee80211").join(&r.phy))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("hwmon"))
            .map(|e| e.path())
            .collect();
        hwmons.sort();
        let sensor = hwmons.iter().find_map(|h| milli_c(h.join("temp1_input")));
        out.extend(sensor.map(|milli_c| Temp {
            zone: r.phy.clone(),
            milli_c,
        }));
    }
    out
}

/// The number N of the bridge `brN` an interface is enslaved to; 0 for none.
fn vlan_of(sys: &Path, ifname: &str) -> u16 {
    fs::read_link(sys.join("class/net").join(ifname).join("master"))
        .ok()
        .and_then(|m| bridge_vlan(m.file_name()?.to_str()?))
        .unwrap_or(0)
}

/// The name of the wiphy an interface belongs to, from sysfs.
/// Never derived from the wiphy's number: the kernel numbers radios in the
/// order they probe, which can change between boots, so the image names each
/// one by the device it sits on.
pub fn phy_of(sys: &Path, ifname: &str) -> Option<String> {
    let link = fs::read_link(sys.join("class/net").join(ifname).join("phy80211"));
    Some(link.ok()?.file_name()?.to_string_lossy().into_owned())
}

/// One BSS per name in `order`; an interface nl80211 does not list (hostapd
/// not yet through starting it) keeps its place, empty, so indices hold.
fn bsss(sys: &Path, order: &[String], ifaces: &[Iface]) -> Vec<Bss> {
    order
        .iter()
        .map(|name| {
            let iface = ifaces
                .iter()
                .find(|i| i.name == *name && i.kind == nl80211::IFTYPE_AP);
            Bss {
                ifname: name.clone(),
                bssid: iface.map_or([0; 6], |i| i.mac),
                ssid: iface.map_or_else(String::new, |i| i.ssid.clone()),
                phy: iface.and_then(|_| phy_of(sys, name)).unwrap_or_default(),
                vlan: vlan_of(sys, name),
            }
        })
        .collect()
}

/// The stations of all interfaces, sorted by MAC, each once. A dynamic
/// VLAN's stations sit on an AP_VLAN interface `<bss>.<vlan>`, whose BSS is
/// the part before the dot; one that belongs to no BSS is dropped.
fn stations(sys: &Path, order: &[String], per_iface: Vec<(&str, Vec<Station>)>) -> Vec<Station> {
    let mut out = Vec::new();
    for (ifname, stas) in per_iface {
        let parent = ifname.split('.').next().unwrap_or(ifname);
        let Some(bss) = order.iter().position(|n| n == parent) else {
            continue;
        };
        let vlan = vlan_of(sys, ifname);
        out.extend(stas.into_iter().map(|s| Station {
            bss: bss as u16,
            vlan,
            ..s
        }));
    }
    // A client roaming between BSSs is listed by both until the old entry
    // ages out; the newest association is the one it is on.
    out.sort_by_key(|s| (s.mac, s.connected_s));
    out.dedup_by_key(|s| s.mac);
    out
}

/// The interface that says where the radio `phy` operates: its first BSS's that
/// is on a channel, as hostapd brings them up one by one.
fn on_channel<'a>(phy: &str, bsss: &[Bss], ifaces: &'a [Iface]) -> Option<&'a Iface> {
    let own = bsss.iter().filter(|b| b.phy == phy);
    own.filter_map(|b| ifaces.iter().find(|i| i.name == b.ifname))
        .find(|i| i.freq_mhz != 0)
}

/// One radio per phy with a BSS on a channel, by phy name; one without is not
/// told by its frequency, and is taken for gone ([`with_gone`]). The survey of
/// the channel in use gives the noise and the times, and that BSS's hostapd
/// says whether it is up.
fn radios(
    bsss: &[Bss],
    ifaces: &[Iface],
    mut survey: impl FnMut(&Iface) -> Vec<Survey>,
    mut enabled: impl FnMut(&str) -> bool,
) -> Vec<Radio> {
    let phys: BTreeSet<&str> = bsss.iter().map(|b| b.phy.as_str()).collect();
    phys.into_iter()
        .filter(|phy| !phy.is_empty())
        .filter_map(|phy| {
            let iface = on_channel(phy, bsss, ifaces)?;
            let s = survey(iface)
                .into_iter()
                .find(|s| s.in_use)
                .unwrap_or_default();
            Some(Radio {
                phy: phy.to_owned(),
                band: regdomain::band_of(iface.freq_mhz),
                channel: regdomain::channel_of(iface.freq_mhz),
                width_mhz: iface.width_mhz,
                txpower_mbm: iface.txpower_mbm,
                noise_dbm: s.noise_dbm,
                active_ms: s.active_ms,
                busy_ms: s.busy_ms,
                rx_ms: s.rx_ms,
                tx_ms: s.tx_ms,
                up: enabled(&iface.name),
                max_txpower_dbm: 0,
            })
        })
        .collect()
}

/// The radios of this snapshot and, down, every one seen before that has no
/// BSS now: hostapd exited, or the driver took its interfaces away.
fn with_gone(seen: &mut BTreeMap<String, Radio>, live: Vec<Radio>) -> Vec<Radio> {
    let mut all: BTreeMap<String, Radio> =
        seen.iter().map(|(phy, r)| (phy.clone(), gone(r))).collect();
    for r in live {
        seen.insert(r.phy.clone(), r.clone());
        all.insert(r.phy.clone(), r);
    }
    all.into_values().collect()
}

/// A radio without a BSS: on no channel, its band kept so its series stay
/// one, and its survey times held so the counters never step back.
fn gone(r: &Radio) -> Radio {
    Radio {
        channel: 0,
        width_mhz: 0,
        txpower_mbm: 0,
        noise_dbm: 0,
        up: false,
        ..r.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixDatagram;

    use crate::hostapd::tests::fake;
    use u6e_proto::msg::RateMode;
    use u6e_proto::testing::TestDir;

    const INTERFACES: &[u8] = include_bytes!("../tests/fixtures/interfaces.bin");
    const STATIONS: &[u8] = include_bytes!("../tests/fixtures/station-wlan5.42.bin");
    const SURVEYS: [&[u8]; 3] = [
        include_bytes!("../tests/fixtures/survey-wiphy0.bin"),
        include_bytes!("../tests/fixtures/survey-wiphy1.bin"),
        include_bytes!("../tests/fixtures/survey-wiphy2.bin"),
    ];
    const STATUS: &str = include_str!("../tests/fixtures/status-wlan5.txt");

    const ORDER: [&str; 7] = [
        "wlan24", "wlan24-1", "wlan5", "wlan5-1", "wlan5-2", "wlan6", "wlan6-1",
    ];

    fn order() -> Vec<String> {
        ORDER.iter().map(|s| s.to_string()).collect()
    }

    /// A /sys with every interface of the fixture enslaved to br42, but the
    /// dynamic VLAN 43 ones.
    fn sys(t: &TestDir) -> PathBuf {
        let sys = t.path().join("sys");
        link_radios(&sys);
        for i in nl80211::parse_interfaces(INTERFACES) {
            let bridge = if i.name.ends_with(".43") {
                "br43"
            } else {
                "br42"
            };
            symlink(
                format!("../../../../virtual/net/{bridge}"),
                sys.join("class/net").join(&i.name).join("master"),
            )
            .unwrap();
        }
        fs::create_dir_all(sys.join("class/net/eth0")).unwrap();
        sys
    }

    /// Every interface of the fixture linked to its radio's wiphy, which
    /// the image names after the band (`wlan5-1` is on `radio5`).
    fn link_radios(sys: &Path) {
        for i in nl80211::parse_interfaces(INTERFACES) {
            let dir = sys.join("class/net").join(&i.name);
            fs::create_dir_all(&dir).unwrap();
            let band = i.name["wlan".len()..].split(['-', '.']).next().unwrap();
            symlink(format!("../../ieee80211/radio{band}"), dir.join("phy80211")).unwrap();
        }
    }

    #[test]
    fn a_bss_carries_its_interface_and_bridge() {
        let t = TestDir::new();
        let all = bsss(&sys(&t), &order(), &nl80211::parse_interfaces(INTERFACES));
        assert_eq!(all.len(), 7);
        let b = &all[2];
        assert_eq!(
            (
                b.ifname.as_str(),
                b.bssid,
                b.ssid.as_str(),
                b.phy.as_str(),
                b.vlan
            ),
            ("wlan5", [2, 0, 0, 0, 0, 5], "ssid-a", "radio5", 42)
        );
        assert_eq!(
            (all[0].ssid.as_str(), all[0].phy.as_str()),
            ("ssid-b", "radio24")
        );
        assert_eq!(
            (all[6].ssid.as_str(), all[6].phy.as_str()),
            ("ssid-c", "radio6")
        );
    }

    /// The kernel numbers the wiphys in the order the radios probe, and the
    /// two PCI radios can swap from one boot to the next: a radio's name, so
    /// its history, is its wiphy's, whatever number the kernel gave it.
    #[test]
    fn a_radio_keeps_its_name_whatever_order_the_radios_probe_in() {
        let devices = [
            ("radio24", "platform/soc@0/c000000.wifi"),
            (
                "radio5",
                "platform/soc@0/a0000000.pcie/pci0000:00/0000:00:00.0/0000:01:00.0",
            ),
            (
                "radio6",
                "platform/soc@0/80000000.pcie/pci0001:00/0001:00:00.0/0001:01:00.0",
            ),
        ];
        let boot = |numbers: [u32; 3]| {
            let t = TestDir::new();
            let sys = sys(&t);
            for ((name, device), n) in devices.iter().zip(numbers) {
                let dir = sys.join("class/ieee80211").join(name);
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("index"), format!("{n}\n")).unwrap();
                symlink(format!("../../../devices/{device}"), dir.join("device")).unwrap();
            }
            let mut ifaces = nl80211::parse_interfaces(INTERFACES);
            for i in &mut ifaces {
                let radio = phy_of(&sys, &i.name).unwrap();
                i.wiphy = numbers[devices.iter().position(|d| d.0 == radio).unwrap()];
            }
            let all = radios(
                &bsss(&sys, &order(), &ifaces),
                &ifaces,
                |_| Vec::new(),
                |_| true,
            );
            all.into_iter()
                .map(|r| (r.phy, r.band, r.channel))
                .collect::<Vec<_>>()
        };
        let want = [
            ("radio24".to_owned(), Band::B24, 13),
            ("radio5".to_owned(), Band::B5, 149),
            ("radio6".to_owned(), Band::B6, 85),
        ];
        assert_eq!(boot([0, 1, 2]), want);
        assert_eq!(boot([0, 2, 1]), want);
    }

    #[test]
    fn a_bss_hostapd_has_but_nl80211_lacks_keeps_its_index() {
        let t = TestDir::new();
        let mut names = order();
        names.insert(0, "wlan0".into());
        let all = bsss(&sys(&t), &names, &nl80211::parse_interfaces(INTERFACES));
        assert_eq!(
            (all[0].ifname.as_str(), all[0].phy.as_str(), all[0].bssid),
            ("wlan0", "", [0; 6])
        );
        assert_eq!(all[3].ifname, "wlan5");
    }

    /// A client roaming between two BSSs of the AP is listed by both until
    /// the old entry ages out: it belongs to the newer association.
    #[test]
    fn a_station_listed_twice_belongs_to_its_newest_association() {
        let t = TestDir::new();
        let sys = sys(&t);
        let mut old = nl80211::parse_stations(STATIONS);
        old.truncate(1);
        old[0].connected_s = 600;
        let mut new = old.clone();
        new[0].connected_s = 2;
        let all = stations(&sys, &order(), vec![("wlan24", old), ("wlan6", new)]);
        assert_eq!(all.len(), 1);
        assert_eq!((all[0].bss, all[0].connected_s), (5, 2));
    }

    /// A station on BSS `bss` connected for `connected_s`.
    fn on(last: u8, bss: u16, connected_s: u32) -> Station {
        Station {
            mac: [2, 0, 0, 0, 0, last],
            bss,
            connected_s,
            ..nl80211::parse_stations(STATIONS)[0].clone()
        }
    }

    /// hostapd's answers, by MAC: authorized or not; every question is
    /// counted.
    struct Hostapd {
        authorized: HashMap<[u8; 6], bool>,
        asked: Vec<(u16, [u8; 6])>,
        /// The station whose question hostapd does not answer in time.
        busy: Option<[u8; 6]>,
        from: usize,
    }

    impl Hostapd {
        fn new(authorized: HashMap<[u8; 6], bool>) -> Self {
            Hostapd {
                authorized,
                asked: Vec::new(),
                busy: None,
                from: 0,
            }
        }

        fn ask(&mut self, bss: u16, mac: [u8; 6]) -> io::Result<String> {
            self.asked.push((bss, mac));
            if self.busy == Some(mac) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let Some(&authorized) = self.authorized.get(&mac) else {
                return Ok("FAIL\n".into());
            };
            let text = include_str!("../tests/fixtures/sta-he.txt");
            let text = text.replacen("02:00:00:00:00:23", &mac::format(mac), 1);
            Ok(if authorized {
                text
            } else {
                text.replace("[AUTHORIZED]", "")
            })
        }

        /// The authentications of `stations` after one tick, as (last byte
        /// of the MAC, authorized).
        fn tick(
            &mut self,
            known: &mut HashMap<[u8; 6], Known>,
            stations: &[Station],
        ) -> Vec<(u8, bool)> {
            self.asked.clear();
            let mut from = self.from;
            let (auth, caps) = authentications(known, stations, &mut from, five, |bss, mac| {
                self.ask(bss, mac)
            });
            self.from = from;
            let with_caps: Vec<[u8; 6]> = caps.iter().map(|(m, _)| *m).collect();
            let with_auth: Vec<[u8; 6]> = auth.iter().map(|(m, _)| *m).collect();
            assert_eq!(with_caps, with_auth, "capabilities go with the answers");
            auth.iter().map(|(m, a)| (m[5], a.authorized)).collect()
        }
    }

    /// Every BSS on an 80 MHz channel of 5 GHz.
    fn five(_: u16) -> Option<stainfo::Channel> {
        Some((Band::B5, 80))
    }

    /// hostapd is asked once per association, again each tick until it
    /// authorizes the station, and again when it associates anew (another
    /// BSS, or a connected time that went back); a station that left is
    /// forgotten, and one hostapd does not know has no authentication.
    #[test]
    fn each_association_is_asked_about_until_it_is_authorized() {
        let mut known = HashMap::new();
        let sta = |n| [2, 0, 0, 0, 0, n];
        let mut hostapd = Hostapd::new(HashMap::from([(sta(1), true), (sta(2), false)]));
        let stations = [on(1, 0, 10), on(2, 0, 10), on(3, 1, 10)];
        let got = hostapd.tick(&mut known, &stations);
        assert_eq!(got, [(1, true), (2, false)]);
        assert_eq!(hostapd.asked.len(), 3);
        // Only the one not authorized yet, and the one hostapd did not know.
        let stations = [on(1, 0, 25), on(2, 0, 25), on(3, 1, 25)];
        hostapd.tick(&mut known, &stations);
        let mut asked = hostapd.asked.clone();
        asked.sort_unstable();
        assert_eq!(asked, [(0, sta(2)), (1, sta(3))]);
        hostapd.authorized.insert(sta(2), true);
        let got = hostapd.tick(&mut known, &stations);
        assert_eq!(got, [(1, true), (2, true)]);
        hostapd.tick(&mut known, &stations);
        assert_eq!(hostapd.asked, [(1, sta(3))]);
        // 1 roams to another BSS, 2 associates again on its own; 3 leaves.
        let stations = [on(1, 1, 2), on(2, 0, 3)];
        hostapd.tick(&mut known, &stations);
        let mut asked = hostapd.asked.clone();
        asked.sort_unstable();
        assert_eq!(asked, [(0, sta(2)), (1, sta(1))]);
        assert_eq!(known.len(), 2);
    }

    /// A crowd joining at once is asked about over several ticks; a
    /// reassociation not asked about yet holds no stale authentication.
    #[test]
    fn at_most_sixteen_stations_are_asked_about_a_tick() {
        let mut known = HashMap::new();
        let mut hostapd = Hostapd::new((1..=40).map(|i| ([2, 0, 0, 0, 0, i], true)).collect());
        let stations: Vec<Station> = (1..=40).map(|i| on(i, 0, 5)).collect();
        let held: Vec<usize> = (0..3)
            .map(|_| hostapd.tick(&mut known, &stations).len())
            .collect();
        assert_eq!(held, [16, 32, 40]);
        let mut again = stations.clone();
        for st in &mut again {
            st.connected_s = 1;
        }
        let mut from = 0;
        let no_answer = |_, _| Ok(String::new());
        let (auth, caps) = authentications(&mut known, &again, &mut from, five, no_answer);
        assert!(auth.is_empty() && caps.is_empty());
    }

    /// With VLAN offload a station sits on its BSS's interface, in no
    /// bridge: its VLAN is the one hostapd names; a station hostapd puts in
    /// none keeps its interface's.
    #[test]
    fn a_station_is_in_the_vlan_hostapd_names() {
        let psk = include_str!("../tests/fixtures/sta-psk.txt");
        let mut known = HashMap::new();
        let mut stations = vec![on(0x21, 0, 5), on(0x30, 0, 5)];
        stations[1].vlan = 42;
        let mut from = 0;
        let answer = |_, mac: [u8; 6]| {
            Ok(if mac[5] == 0x21 {
                psk.into()
            } else {
                String::new()
            })
        };
        authentications(&mut known, &stations, &mut from, five, answer);
        vlans(&known, &mut stations);
        assert_eq!((stations[0].vlan, stations[1].vlan), (43, 42));
    }

    /// Stations that stay unauthorized (a client stuck in EAP) take turns:
    /// every one is asked about within two ticks, not the same sixteen.
    #[test]
    fn stations_left_unauthorized_take_turns() {
        let mut known = HashMap::new();
        let mut hostapd = Hostapd::new((1..=20).map(|i| ([2, 0, 0, 0, 0, i], false)).collect());
        let stations: Vec<Station> = (1..=20).map(|i| on(i, 0, 5)).collect();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..2 {
            hostapd.tick(&mut known, &stations);
            seen.extend(hostapd.asked.iter().map(|(_, m)| m[5]));
        }
        assert_eq!(seen.len(), 20);
    }

    /// A hostapd that does not answer one question in time is asked nothing
    /// more that tick.
    #[test]
    fn a_busy_hostapd_is_asked_nothing_more_that_tick() {
        let mut known = HashMap::new();
        let mut hostapd = Hostapd::new((1..=5).map(|i| ([2, 0, 0, 0, 0, i], true)).collect());
        hostapd.busy = Some([2, 0, 0, 0, 0, 2]);
        let stations: Vec<Station> = (1..=5).map(|i| on(i, 0, 5)).collect();
        hostapd.tick(&mut known, &stations);
        assert_eq!(hostapd.asked.len(), 2);
        // A late answer about another station is not taken for this one.
        let mut from = 0;
        let late = include_str!("../tests/fixtures/sta-eap.txt");
        let one = [on(9, 0, 5)];
        let answer = |_, _| Ok(late.into());
        let (held, _) = authentications(&mut HashMap::new(), &one, &mut from, five, answer);
        assert!(held.is_empty());
    }

    /// A station's capabilities are read for its BSS's channel, kept with its
    /// association and gone with it; a BSS of no known channel reads none.
    #[test]
    fn capabilities_are_kept_per_association() {
        let mut known = HashMap::new();
        let answer = include_str!("../tests/fixtures/sta-he.txt");
        let mut from = 0;
        let channel = |bss| [Some((Band::B24, 20)), Some((Band::B6, 160)), None][usize::from(bss)];
        let stations = [on(0x23, 0, 5)];
        let ask = |_, _| Ok(answer.to_owned());
        let (_, caps) = authentications(&mut known, &stations, &mut from, channel, ask);
        assert_eq!(caps.len(), 1);
        assert_eq!((caps[0].1.mode, caps[0].1.width_mhz), (RateMode::He, 20));
        // Roamed to the 6 GHz BSS: read again, for its channel.
        let stations = [on(0x23, 1, 1)];
        let (_, caps) = authentications(&mut known, &stations, &mut from, channel, ask);
        assert_eq!(caps[0].1.width_mhz, 160);
        let stations = [on(0x23, 2, 1)];
        let (auth, caps) = authentications(&mut known, &stations, &mut from, channel, ask);
        assert_eq!((auth.len(), caps.len()), (1, 0));
        let (auth, caps) = authentications(&mut known, &[], &mut from, channel, ask);
        assert!(auth.is_empty() && caps.is_empty() && known.is_empty());
    }

    /// A BSS that moves to a channel of another width has its stations asked
    /// about again, once; until hostapd answers, what is held stays.
    #[test]
    fn a_new_channel_width_reads_the_capabilities_again() {
        // Two streams of MCS 11 up to 80 MHz, one of MCS 9 at 160 MHz.
        let answer = include_str!("../tests/fixtures/sta-he.txt")
            .replace("fafffafffafffaff", "fafffafffdfffdff");
        let (mut known, mut from) = (HashMap::new(), 0);
        let mut tick = |s, width, answer: &str| {
            let mut asked = 0;
            let (auth, caps) = authentications(
                &mut known,
                &[on(0x23, 0, s)],
                &mut from,
                |_| Some((Band::B5, width)),
                |_, _| {
                    asked += 1;
                    Ok(answer.to_owned())
                },
            );
            assert_eq!(auth.len(), 1);
            (asked, caps[0].1.nss, caps[0].1.mcs)
        };
        assert_eq!(tick(5, 80, &answer), (1, 2, 11));
        assert_eq!(tick(6, 80, &answer), (0, 2, 11));
        assert_eq!(tick(7, 160, ""), (1, 2, 11));
        assert_eq!(tick(8, 160, &answer), (1, 1, 9));
        assert_eq!(tick(9, 160, &answer), (0, 1, 9));
    }

    #[test]
    fn stations_are_sorted_and_belong_to_their_parent_bss() {
        let t = TestDir::new();
        let sys = sys(&t);
        let mut reversed = nl80211::parse_stations(STATIONS);
        reversed.reverse();
        let stray = nl80211::parse_stations(STATIONS);
        let all = stations(
            &sys,
            &order(),
            vec![
                ("wlan5.43", reversed),
                ("wlan9.42", stray),
                ("wlan5.42", nl80211::parse_stations(STATIONS)),
            ],
        );
        let macs: Vec<u8> = all.iter().map(|s| s.mac[5]).collect();
        assert_eq!(macs, [8, 9, 10]);
        assert!(all.iter().all(|s| s.bss == 2), "wlan5 is the third BSS");
        assert!(
            all.iter().all(|s| s.vlan == 43),
            "the first copy of each MAC is kept"
        );
        let again = stations(
            &sys,
            &order(),
            vec![("wlan5.42", nl80211::parse_stations(STATIONS))],
        );
        assert!(again.iter().all(|s| s.vlan == 42));
        assert_eq!((again[0].signal, again[0].tx_rate_kbps), (-54, 72_200));
    }

    #[test]
    fn radios_come_from_the_first_bss_of_each_phy() {
        let t = TestDir::new();
        let ifaces = nl80211::parse_interfaces(INTERFACES);
        let all_bsss = bsss(&sys(&t), &order(), &ifaces);
        let survey = |i: &Iface| nl80211::parse_survey(SURVEYS[i.wiphy as usize]);
        let mut asked = Vec::new();
        let enabled = |bss: &str| {
            asked.push(bss.to_owned());
            bss == "wlan5"
        };
        let all = radios(&all_bsss, &ifaces, survey, enabled);
        assert_eq!(asked, ["wlan24", "wlan5", "wlan6"]);
        let phys: Vec<_> = all.iter().map(|r| r.phy.as_str()).collect();
        assert_eq!(phys, ["radio24", "radio5", "radio6"]);
        assert_eq!(
            all[1],
            Radio {
                phy: "radio5".into(),
                band: Band::B5,
                channel: 149,
                width_mhz: 80,
                txpower_mbm: 2300,
                noise_dbm: -109,
                active_ms: 73_173_292,
                busy_ms: 5_242_301,
                rx_ms: 358_101,
                tx_ms: 3_555_556,
                up: true,
                max_txpower_dbm: 0,
            }
        );
        assert_eq!(
            (all[0].band, all[0].channel, all[0].width_mhz, all[0].up),
            (Band::B24, 13, 20, false)
        );
        assert_eq!(
            (
                all[2].band,
                all[2].channel,
                all[2].width_mhz,
                all[2].noise_dbm
            ),
            (Band::B6, 85, 160, -108)
        );
    }

    #[test]
    fn a_radio_is_up_by_its_status_and_a_silent_one_keeps_its_last() {
        let timeout = || Err(io::ErrorKind::TimedOut.into());
        assert!(radio_up(Ok(STATUS.to_owned()), None));
        assert!(!radio_up(Ok("state=DISABLED\n".into()), Some(true)));
        assert!(radio_up(timeout(), Some(true)));
        assert!(!radio_up(timeout(), None));
        let refused = Err(io::ErrorKind::ConnectionRefused.into());
        assert!(!radio_up(refused, Some(true)));
    }

    /// hostapd brings a radio's BSSs up one by one: until the first is on its
    /// channel, the radio's channel comes from one that is.
    #[test]
    fn a_radio_takes_its_channel_from_a_bss_that_has_one() {
        let t = TestDir::new();
        let mut ifaces = nl80211::parse_interfaces(INTERFACES);
        ifaces
            .iter_mut()
            .filter(|i| i.name == "wlan5")
            .for_each(|i| i.freq_mhz = 0);
        let all_bsss = bsss(&sys(&t), &order(), &ifaces);
        let all = radios(&all_bsss, &ifaces, |_| Vec::new(), |_| true);
        assert_eq!(
            (all[1].phy.as_str(), all[1].band, all[1].channel),
            ("radio5", Band::B5, 149)
        );
    }

    /// Until a radio is on a channel, its band is not known: it is left out,
    /// and so stays as it was last seen, down.
    #[test]
    fn a_radio_on_no_channel_is_not_taken_for_a_2_4_ghz_one() {
        let t = TestDir::new();
        let mut ifaces = nl80211::parse_interfaces(INTERFACES);
        let live = |ifaces: &[Iface]| {
            let all_bsss = bsss(&sys(&t), &order(), ifaces);
            radios(&all_bsss, ifaces, |_| Vec::new(), |_| true)
        };
        let mut seen = BTreeMap::new();
        with_gone(&mut seen, live(&ifaces));
        fs::remove_dir_all(t.path().join("sys")).unwrap();
        for i in ifaces.iter_mut().filter(|i| i.name.starts_with("wlan5")) {
            i.freq_mhz = 0;
        }
        let now = live(&ifaces);
        assert_eq!(now.len(), 2);
        let all = with_gone(&mut seen, now);
        assert_eq!(
            (all[1].phy.as_str(), all[1].band, all[1].up),
            ("radio5", Band::B5, false)
        );
    }

    /// A dump that fails leaves what the last said, and is reported.
    #[test]
    fn a_failed_dump_leaves_the_last() {
        let (mut d, mut failed) = (Dumps::default(), None);
        let broken = || Err(io::Error::other("broken"));
        assert_eq!(d.take(1, Ok(vec![7]), &mut failed), [7]);
        assert!(failed.is_none());
        assert_eq!(d.take(1, broken(), &mut failed), [7]);
        assert!(failed.is_some());
        assert_eq!(d.take(2, broken(), &mut failed), [0; 0]);
        assert_eq!(d.take(1, Ok(vec![]), &mut failed), [0; 0]);
    }

    /// A radio's rules are read once in a while, and again at once after a
    /// read that failed.
    #[test]
    fn a_failed_read_of_the_rules_is_not_kept() {
        let (mut regs, mut failed) = (Regs::default(), None);
        let (t0, reads) = (Instant::now(), std::cell::Cell::new(0));
        let mut get = |s: u64, ok: bool| {
            let read = || {
                reads.set(reads.get() + 1);
                let rules = vec![regdomain::RegRule::default(); reads.get()];
                ok.then(|| (regdomain::BandCaps::default(), rules))
                    .ok_or(io::Error::other("broken"))
            };
            let now = t0 + Duration::from_secs(s);
            let got = regs.get(0, now, read, &mut failed);
            (got.map(|(_, rules)| rules.len()), reads.get())
        };
        assert_eq!(get(0, false), (None, 1));
        assert_eq!(get(15, true), (Some(2), 2));
        assert_eq!(get(599, true), (Some(2), 2));
        assert_eq!(get(615, false), (Some(2), 3));
        assert_eq!(get(630, true), (Some(4), 4));
        assert!(failed.is_some());
    }

    /// Each radio's limit is its own channel's, and one that sends less than
    /// it was asked is held there by itself; a radio whose rules cannot be
    /// read has none.
    #[test]
    fn a_radios_limit_is_that_of_the_channel_it_is_on() {
        let ifaces = nl80211::parse_interfaces(INTERFACES);
        let on = |phy: &str| {
            let name = phy.replace("radio", "wlan");
            ifaces.iter().find(|i| i.name == name)
        };
        let read = |_, band| match band {
            Band::B5 => {
                let r = regdomain::tests::radio5();
                Ok((r.caps, r.rules))
            }
            _ => Err(io::Error::other("broken")),
        };
        let limits = |sends, asked| {
            let mut radios = [radio("radio5"), radio("radio6")];
            radios[0].txpower_mbm = sends;
            radios[1].band = Band::B6;
            let (mut regs, mut failed) = (Regs::default(), None);
            let all = regs.limits(&mut radios, on, &[(Band::B5, asked)], read, &mut failed);
            assert!(failed.is_some() && all.iter().all(|l| l.band == Band::B5));
            assert_eq!((all[0].first, all[0].dbm), (36, 23));
            assert_eq!(radios[1].max_txpower_dbm, 0);
            radios[0].max_txpower_dbm
        };
        // wlan5 is on 149, at 30 dBm.
        assert_eq!(limits(2300, 23), 30);
        assert_eq!(limits(1950, 26), 20);
    }

    #[test]
    fn a_radio_without_a_survey_reads_as_zeros() {
        let t = TestDir::new();
        let ifaces = nl80211::parse_interfaces(INTERFACES);
        let all_bsss = bsss(&sys(&t), &order(), &ifaces);
        let all = radios(&all_bsss, &ifaces, |_| Vec::new(), |_| false);
        assert_eq!(all.len(), 3);
        assert!(
            all.iter()
                .all(|r| r.noise_dbm == 0 && r.active_ms == 0 && !r.up)
        );
        assert!(radios(&[], &ifaces, |_| Vec::new(), |_| true).is_empty());
    }

    #[test]
    fn a_radio_without_a_bss_stays_down_on_no_channel() {
        let mut seen = BTreeMap::new();
        let live = |phys: &[&str]| phys.iter().map(|p| radio(p)).collect::<Vec<_>>();
        let mut busy = radio("phy1");
        busy.busy_ms = 9_000;
        assert_eq!(with_gone(&mut seen, vec![radio("phy0"), busy]).len(), 2);
        let all = with_gone(&mut seen, live(&["phy0"]));
        assert_eq!(all[0], radio("phy0"));
        assert_eq!(
            all[1],
            Radio {
                channel: 0,
                width_mhz: 0,
                up: false,
                busy_ms: 9_000,
                ..radio("phy1")
            }
        );
        let none = with_gone(&mut seen, Vec::new());
        assert!(none.iter().all(|r| !r.up && r.channel == 0));
        assert_eq!(none.len(), 2);
        assert_eq!(with_gone(&mut seen, live(&["phy1"]))[1], radio("phy1"));
    }

    /// The fixture's interfaces, stored as if nl80211 had just listed them
    /// for the hostapd sockets in `paths`. The test has no nl80211 of its
    /// own: the interfaces outlast hostapd, so the list stays whole while
    /// its sockets go.
    fn store_ifaces(c: &mut Collector, paths: &Paths) {
        c.ifaces.store(
            nl80211::parse_interfaces(INTERFACES),
            bss_order(&paths.hostapd),
            Instant::now(),
        );
    }

    /// hostapd exiting unlinks its control sockets: the radios stay, down,
    /// with no BSS and no station.
    #[test]
    fn a_radio_whose_hostapd_exits_reads_as_down() {
        let t = TestDir::new();
        let paths = Paths::under(t.path());
        fake(&paths.hostapd, &ORDER, |_, _| {
            Some("state=ENABLED\n".into())
        });
        link_radios(&paths.sys());
        let mut c = Collector::with_paths(paths.clone());
        store_ifaces(&mut c, &paths);
        let state = |s: &Snapshot| {
            s.radios
                .iter()
                .map(|r| (r.phy.clone(), r.band, r.channel, r.up))
                .collect::<Vec<_>>()
        };
        let snap = c.snapshot(1);
        assert_eq!(
            state(&snap),
            [
                ("radio24".into(), Band::B24, 13, true),
                ("radio5".into(), Band::B5, 149, true),
                ("radio6".into(), Band::B6, 85, true),
            ]
        );

        for bss in ["wlan6", "wlan6-1"] {
            fs::remove_file(paths.hostapd.join(bss)).unwrap();
        }
        // The sockets changed, so the collector would read the interfaces
        // again. Give it the fixture list for the shorter order.
        store_ifaces(&mut c, &paths);
        let snap = c.snapshot(2);
        assert_eq!(state(&snap)[2], ("radio6".into(), Band::B6, 0, false));
        assert!(snap.radios[..2].iter().all(|r| r.up));
        assert!(snap.bsss.iter().all(|b| b.phy != "radio6"));

        for bss in ORDER {
            let _ = fs::remove_file(paths.hostapd.join(bss));
        }
        store_ifaces(&mut c, &paths);
        let snap = c.snapshot(3);
        assert_eq!(
            state(&snap),
            [
                ("radio24".into(), Band::B24, 0, false),
                ("radio5".into(), Band::B5, 0, false),
                ("radio6".into(), Band::B6, 0, false),
            ]
        );
        assert!(snap.bsss.is_empty() && snap.stations.is_empty());
    }

    #[test]
    fn a_source_that_fails_is_opened_again_and_reported_once() {
        let mut s = Source::new("test");
        assert!(s.get(|| Err(io::Error::other("absent"))).is_none());
        assert!(s.reported);
        let mut opens = 0;
        let mut open = || {
            opens += 1;
            Ok(opens)
        };
        assert_eq!(s.get(&mut open).copied(), Some(1));
        assert!(!s.reported, "it opened: it is back");
        assert_eq!(s.get(&mut open).copied(), Some(1));
        s.fail(&io::Error::other("broken"));
        assert!(s.reported);
        assert_eq!(s.get(&mut open).copied(), Some(2));
        // Opening is not working: still reported until a use succeeds, so
        // a source that keeps failing is not logged at every tick.
        s.fail(&io::Error::other("broken"));
        assert_eq!(s.get(&mut open).copied(), Some(3));
        assert!(s.reported);
        s.ok();
        assert!(!s.reported);
    }

    #[test]
    fn interfaces_are_read_again_on_a_change_or_after_a_minute() {
        let t0 = Instant::now();
        let s = Duration::from_secs;
        let mut cache = Ifaces::default();
        assert!(cache.stale(&order(), false, t0));
        cache.store(nl80211::parse_interfaces(INTERFACES), order(), t0);
        assert!(!cache.stale(&order(), false, t0 + s(59)));
        assert!(cache.stale(&order(), true, t0 + s(1)));
        assert!(cache.stale(&order()[1..], false, t0 + s(1)));
        assert!(cache.stale(&order(), false, t0 + s(60)));
    }

    fn radio(phy: &str) -> Radio {
        Radio {
            phy: phy.into(),
            band: Band::B5,
            channel: 36,
            width_mhz: 80,
            txpower_mbm: 0,
            noise_dbm: 0,
            active_ms: 0,
            busy_ms: 0,
            rx_ms: 0,
            tx_ms: 0,
            up: true,
            max_txpower_dbm: 0,
        }
    }

    #[test]
    fn temperatures_without_hwmon_are_just_the_zones() {
        let t = TestDir::new();
        for (z, name, milli) in [
            (0, "cpu-thermal", "61000"),
            (1, "top-glue-thermal", "58000"),
        ] {
            let dir = t.path().join(format!("class/thermal/thermal_zone{z}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("type"), format!("{name}\n")).unwrap();
            fs::write(dir.join("temp"), format!("{milli}\n")).unwrap();
        }
        fs::create_dir_all(t.path().join("class/ieee80211/phy1/device/hwmon")).unwrap();
        let zones = |all: Vec<Temp>| {
            all.into_iter()
                .map(|t| (t.zone, t.milli_c))
                .collect::<Vec<_>>()
        };
        let radios = [radio("phy1"), radio("phy7")];
        assert_eq!(
            zones(temps(t.path(), &radios)),
            [
                ("cpu-thermal".to_owned(), 61_000),
                ("top-glue-thermal".to_owned(), 58_000)
            ]
        );

        let hwmon = t.path().join("class/ieee80211/phy1/hwmon3");
        fs::create_dir_all(&hwmon).unwrap();
        fs::write(hwmon.join("temp1_input"), "47500\n").unwrap();
        assert_eq!(
            zones(temps(t.path(), &radios)).last(),
            Some(&("phy1".to_owned(), 47_500))
        );
        assert!(temps(&t.path().join("absent"), &radios).is_empty());
    }

    /// Two zones of one type would be two series of one name at the
    /// controller; the second goes by its directory's name.
    #[test]
    fn temperature_zones_are_named_once() {
        let t = TestDir::new();
        for (z, name) in [(0, "cpu-thermal"), (1, "cpu-thermal"), (2, ""), (3, "phy1")] {
            let dir = t.path().join(format!("class/thermal/thermal_zone{z}"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("type"), format!("{name}\n")).unwrap();
            fs::write(dir.join("temp"), "50000\n").unwrap();
        }
        let hwmon = t.path().join("class/ieee80211/phy1/hwmon0");
        fs::create_dir_all(&hwmon).unwrap();
        fs::write(hwmon.join("temp1_input"), "47500\n").unwrap();
        let names: Vec<_> = temps(t.path(), &[radio("phy1")])
            .into_iter()
            .map(|t| t.zone)
            .collect();
        assert_eq!(
            names,
            ["cpu-thermal", "thermal_zone1", "thermal_zone2", "phy1"]
        );
    }

    #[test]
    fn nss_load_averages_the_cores() {
        let t = TestDir::new();
        let file = t.path().join("cpu_load_ubi");
        fs::write(&file, "CPU Utilization:\nNote: Averaged over 1 second\n\nCore 0:\nMin\tAvg\tMax\n 1%\t 10%\t 30%\n\nCore 1:\nMin\tAvg\tMax\n 1%\t 21%\t 30%\n").unwrap();
        let open = File::open(&file).unwrap();
        assert_eq!(nss_load_pct(&read_from_start(&open)), 16);
        fs::write(&file, "CPU Utilization:\nNote: Averaged over 1 second\n\nCore 0:\nMin\tAvg\tMax\n 1%\t 1%\t 1%\n").unwrap();
        assert_eq!(
            nss_load_pct(&read_from_start(&open)),
            1,
            "read again from the start"
        );
        assert_eq!(nss_load_pct(""), 0);
    }

    #[test]
    fn procfs_values_read_and_default_to_zero() {
        let t = TestDir::new();
        fs::write(t.path().join("loadavg"), "0.57 0.40 0.30 1/200 999\n").unwrap();
        fs::write(t.path().join("uptime"), "73173.46 140000.00\n").unwrap();
        fs::write(
            t.path().join("meminfo"),
            "MemTotal: 2000 kB\nMemAvailable:    812345 kB\n",
        )
        .unwrap();
        assert_eq!(first_field(&t.path().join("loadavg")), Some(0.57));
        assert_eq!(
            first_field(&t.path().join("uptime")).map(|v| v as u32),
            Some(73_173)
        );
        assert_eq!(mem_available_kb(&t.path().join("meminfo")), 812_345);
        assert_eq!(first_field(&t.path().join("absent")), None);
        assert_eq!(mem_available_kb(&t.path().join("absent")), 0);
    }

    #[test]
    fn a_collector_without_its_sources_still_reports_and_picks_them_up() {
        let t = TestDir::new();
        let paths = Paths::under(t.path());
        let mut c = Collector::with_paths(paths.clone());
        let snap = c.snapshot(7);
        assert_eq!(snap.seq, 7);
        assert!(snap.bsss.is_empty() && snap.stations.is_empty() && snap.temps.is_empty());
        assert_eq!(
            (snap.uptime_s, snap.load_milli, snap.nss_load_pct),
            (0, 0, 0)
        );
        assert_eq!(c.fw_crashes(), 0);

        fs::create_dir_all(&paths.hostapd).unwrap();
        let _sock = UnixDatagram::bind(paths.hostapd.join("wlan5")).unwrap();
        fs::write(
            &paths.kmsg,
            "4,1,1,-;ath11k_pci 0000:01:00.0: firmware crashed: x\n",
        )
        .unwrap();
        let snap = c.snapshot(8);
        assert_eq!(snap.bsss.len(), 1);
        assert_eq!(snap.bsss[0].ifname, "wlan5");
        assert_eq!(c.fw_crashes(), 1);
        assert_eq!(snap.config_sha256, None);

        // The hash the helper publishes, and each one it publishes after.
        fs::create_dir_all(&paths.wifi).unwrap();
        wificonf::write_hash(&paths.wifi, Some([0xab; 32])).unwrap();
        assert_eq!(c.snapshot(9).config_sha256, Some([0xab; 32]));
        wificonf::write_hash(&paths.wifi, Some([0xcd; 32])).unwrap();
        assert_eq!(c.snapshot(10).config_sha256, Some([0xcd; 32]));
        assert_eq!(c.snapshot(11).config_sha256, Some([0xcd; 32]));
        wificonf::write_hash(&paths.wifi, None).unwrap();
        assert_eq!(c.snapshot(12).config_sha256, None);

        // The clock, synchronized once it is marked so.
        assert!(!c.snapshot(13).clock_synced);
        let synced = paths.at(wificonf::SYNCHRONIZED);
        fs::create_dir_all(synced.parent().unwrap()).unwrap();
        fs::write(&synced, "").unwrap();
        assert!(c.snapshot(14).clock_synced);

        // A client's offload, held while a capture's restore is pending.
        assert!(!c.snapshot(15).offload_held);
        let restore = paths.at(capture::RESTORE);
        fs::create_dir_all(restore.parent().unwrap()).unwrap();
        fs::write(&restore, "").unwrap();
        assert!(c.snapshot(16).offload_held);
    }

    /// The flows come from the ECM device under the root; without it there
    /// are none to send.
    #[test]
    fn flows_read_the_ecm_device() {
        let t = TestDir::new();
        let paths = Paths::under(t.path());
        let mut c = Collector::with_paths(paths.clone());
        let station = [2, 0, 0, 0, 0, 8];
        assert_eq!(c.flows(1, &[station], false), None);
        let device = paths.at(ecm::DEVICE);
        fs::create_dir_all(device.parent().unwrap()).unwrap();
        let dump = include_str!("../tests/fixtures/ecm-state.txt");
        fs::write(device, dump).unwrap();
        let (f, table) = c.flows(2, &[station], false).unwrap();
        assert_eq!((f.seq, f.clients.len(), f.clients[0].conns), (2, 1, 3));
        assert_eq!(table, 13);
    }
}
