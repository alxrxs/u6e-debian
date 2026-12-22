//! Each client's traffic over the last [`DAYS`] days: its volumes per hour,
//! from the byte counters its AP's snapshots carry (the radio's own count of
//! what it sent and received), and per day where they went, from the flows
//! the APs already report (the NSS connection manager's per-connection
//! bytes): no packet is looked at for it.
//!
//! A flows summary lists each client's largest connections; each one's bytes
//! since it was last listed go to its far end (address, protocol and port),
//! named by its reverse DNS when the controller has looked it up (as it does
//! those a page shows, and those of the flows a page watches). A
//! connection first listed when it is older than the time since its AP's
//! previous summary had bytes before it was listed that the volumes counted
//! but no destination did: those stay "other", and only what it moves from
//! then on goes to its far end, so nothing counts twice. A counter that went
//! back is a new connection on the same addresses. "Other" is a day's
//! volume less what its destinations account for, never below nothing.
//!
//! Bounded: [`CLIENTS`] clients (the one heard of least recently dropped for
//! a new one), [`DAYS`] days (older ones dropped at every save, and a client
//! left with none, so a client gone for a week leaves nothing; and never
//! shown), 24 hourly volumes a day, a day's
//! [`DESTS_KEPT`] largest destinations (the smallest dropped for a new one,
//! its bytes left to "other"), and [`CONNS`] connections' last counters
//! (forgotten after [`CONN_IDLE_MS`] unlisted, or at the end of a summary
//! that brings more, those listed longest ago first). It is saved in one
//! file (`traffic_path`, as `store` keeps it: it says where people go
//! online) whenever it changed and when the controller stops.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use u6e_proto::mac;
use u6e_proto::msg::{Flows, Snapshot, Station};

use crate::names::Name;
use crate::room::make_room;
use crate::state::Shared;
use crate::store::StateFile;
use crate::time::{DAY_MS, HOUR_MS, now_ms, unix_ms};

/// As long as the timelines beside it go back.
pub const DAYS: usize = 7;
/// Several times what the access points of one site serve in a day.
pub const CLIENTS: usize = 512;
/// The destinations the UI shows of a client's day, and of all its days; and
/// those kept, twice as many, as one small on every day may be among the
/// largest over them all.
pub const DESTS_SHOWN: usize = 20;
pub const DESTS_KEPT: usize = 2 * DESTS_SHOWN;
/// Room for every client kept with a few times what a summary lists of it.
pub const CONNS: usize = 16_384;
/// A connection unlisted for this long is over, or too small to matter; its
/// counters would only stand for a later one on the same addresses.
pub const CONN_IDLE_MS: u64 = 15 * 60 * 1000;
/// What a summary's interval is allowed to run over, the link's delays.
const SLACK_MS: u64 = 5000;
static FILE: StateFile = StateFile::new("the traffic", b"U6CT", 1, 64 << 20);

/// Bytes a client sent (`up`) and received (`down`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bytes {
    pub up: u64,
    pub down: u64,
}

impl Bytes {
    fn add(&mut self, b: Bytes) {
        self.up = self.up.saturating_add(b.up);
        self.down = self.down.saturating_add(b.down);
    }

    fn total(self) -> u64 {
        self.up.saturating_add(self.down)
    }

    /// What a counter that stands here counted since it stood at `before`:
    /// all of it if it went back, as only a new one does.
    fn since(self, before: Bytes) -> Bytes {
        let up = self.up.checked_sub(before.up);
        let down = self.down.checked_sub(before.down);
        match (up, down) {
            (Some(up), Some(down)) => Bytes { up, down },
            _ => self,
        }
    }
}

/// A far end: its address, the IP protocol and its port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct End {
    pub ip: IpAddr,
    pub proto: u8,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dest {
    pub end: End,
    pub name: Option<String>,
    pub bytes: Bytes,
}

/// One UTC day of a client: its hourly volumes and its destinations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    /// Days since the epoch.
    pub day: u64,
    pub hours: BTreeMap<u8, Bytes>,
    pub dests: Vec<Dest>,
}

impl Day {
    pub fn volume(&self) -> Bytes {
        let mut v = Bytes::default();
        self.hours.values().for_each(|b| v.add(*b));
        v
    }

    /// What its destinations do not account for.
    pub fn other(&self) -> Bytes {
        let (mut v, mut d) = (self.volume(), Bytes::default());
        self.dests.iter().for_each(|x| d.add(x.bytes));
        v.up = v.up.saturating_sub(d.up);
        v.down = v.down.saturating_sub(d.down);
        v
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    /// Oldest first.
    pub days: VecDeque<Day>,
    pub last_ms: u64,
}

/// One connection of one client on one AP.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ConnKey {
    ap: String,
    mac: [u8; 6],
    proto: u8,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
}

/// A connection's counters as last listed, and when.
struct Seen {
    bytes: Bytes,
    at_ms: u64,
}

#[derive(Default)]
pub struct Traffic {
    clients: BTreeMap<[u8; 6], Client>,
    conns: BTreeMap<ConnKey, Seen>,
    /// When each AP's previous summary came.
    flows_at: BTreeMap<String, u64>,
    pub dirty: bool,
}

/// What the file holds.
#[derive(Serialize, Deserialize)]
struct Saved {
    clients: Vec<([u8; 6], Client)>,
}

impl Traffic {
    /// The client `mac`'s day at `now_ms`, made (and the days past [`DAYS`]
    /// dropped) if it is new.
    fn day(&mut self, mac: [u8; 6], now_ms: u64) -> &mut Day {
        make_room(&mut self.clients, &mac, CLIENTS, |c| c.last_ms);
        self.dirty = true;
        let c = self.clients.entry(mac).or_default();
        c.last_ms = c.last_ms.max(now_ms);
        let today = now_ms / DAY_MS;
        if c.days.back().is_none_or(|d| d.day < today) {
            c.days.push_back(Day {
                day: today,
                ..Day::default()
            });
        }
        while c.days.front().is_some_and(|d| d.day + DAYS as u64 <= today) {
            c.days.pop_front();
        }
        c.days
            .back_mut()
            .expect("today's day, just made if it was not")
    }

    /// Takes the station counters of a snapshot of an AP at `at`, its
    /// previous one at `then`: each station's bytes since then go to its
    /// client's hour.
    pub fn snapshot(&mut self, prev: &Snapshot, then: SystemTime, now: &Snapshot, at: SystemTime) {
        let at_ms = unix_ms(at);
        let gap_s = at.duration_since(then).map_or(0, |d| d.as_secs());
        for st in &now.stations {
            let counted = |st: &Station| Bytes {
                up: st.rx_bytes,
                down: st.tx_bytes,
            };
            let bytes = match prev.stations.iter().find(|p| p.mac == st.mac) {
                Some(p) => counted(st).since(counted(p)),
                // It associated since the previous snapshot.
                None if u64::from(st.connected_s) <= gap_s + SLACK_MS / 1000 => counted(st),
                None => continue,
            };
            if bytes.total() == 0 {
                continue;
            }
            let hour = ((at_ms % DAY_MS) / HOUR_MS) as u8;
            self.day(st.mac, at_ms)
                .hours
                .entry(hour)
                .or_default()
                .add(bytes);
        }
    }

    /// Takes `ap`'s flows summary at `now_ms`, naming far ends by `name`.
    pub fn flows(
        &mut self,
        ap: &str,
        f: &Flows,
        now_ms: u64,
        name: impl Fn(&IpAddr) -> Option<String>,
    ) {
        let interval = self
            .flows_at
            .insert(ap.to_owned(), now_ms)
            .map(|t| now_ms.saturating_sub(t));
        for c in &f.clients {
            for fl in &c.top {
                let key = ConnKey {
                    ap: ap.to_owned(),
                    mac: c.mac,
                    proto: fl.proto,
                    src: fl.src,
                    sport: fl.sport,
                    dst: fl.dst,
                    dport: fl.dport,
                };
                let now = Bytes {
                    up: fl.tx_bytes,
                    down: fl.rx_bytes,
                };
                let new = match self.conns.get(&key) {
                    Some(s) => now.since(s.bytes),
                    None => match interval {
                        Some(i) if u64::from(fl.age_s) * 1000 <= i + SLACK_MS => now,
                        _ => Bytes::default(),
                    },
                };
                self.conns.insert(
                    key,
                    Seen {
                        bytes: now,
                        at_ms: now_ms,
                    },
                );
                if new.total() == 0 {
                    continue;
                }
                let (ip, port) = fl.remote();
                let end = End {
                    ip,
                    proto: fl.proto,
                    port,
                };
                let named = name(&ip);
                add_dest(self.day(c.mac, now_ms), end, named, new);
            }
        }
        self.prune_conns(now_ms);
    }

    /// Forgets the connections unlisted for long, and the oldest beyond
    /// [`CONNS`].
    fn prune_conns(&mut self, now_ms: u64) {
        self.conns
            .retain(|_, s| now_ms.saturating_sub(s.at_ms) <= CONN_IDLE_MS);
        let excess = self.conns.len().saturating_sub(CONNS);
        if excess > 0 {
            let mut ages: Vec<u64> = self.conns.values().map(|s| s.at_ms).collect();
            ages.sort_unstable();
            // Those older than the cut go, and as many of its time as are
            // still to go.
            let cut = ages[excess];
            let mut ties = excess - ages.partition_point(|t| *t < cut);
            self.conns.retain(|_, s| {
                let tied = s.at_ms == cut && ties > 0;
                ties -= usize::from(tied);
                s.at_ms >= cut && !tied
            });
        }
    }

    /// Drops the days past [`DAYS`] at `now_ms`, and the clients left with
    /// none.
    pub fn prune(&mut self, now_ms: u64) {
        let today = now_ms / DAY_MS;
        let before = self.clients.len();
        let mut dropped = false;
        for c in self.clients.values_mut() {
            let kept = c.days.len();
            c.days.retain(|d| d.day + DAYS as u64 > today);
            dropped |= c.days.len() != kept;
        }
        self.clients.retain(|_, c| !c.days.is_empty());
        self.dirty |= dropped || self.clients.len() != before;
    }

    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    pub fn of(&self, mac: &[u8; 6]) -> Option<&Client> {
        self.clients.get(mac)
    }

    /// What the file is to hold.
    fn saved(&self) -> Saved {
        let clients = self.clients.iter().map(|(m, c)| (*m, c.clone()));
        Saved {
            clients: clients.collect(),
        }
    }

    /// What `path` holds; nothing without the file, or with one it is not.
    pub fn load(path: &Path) -> io::Result<Traffic> {
        let saved = FILE.load::<Saved>(path)?;
        let clients = saved.map(|s| s.clients.into_iter().collect());
        Ok(Traffic {
            clients: clients.unwrap_or_default(),
            ..Traffic::default()
        })
    }
}

/// Adds `bytes` to the far end `end` of `day`, naming it `named` when that
/// is known; a new one beyond [`DESTS_KEPT`] takes the place of the
/// smallest.
fn add_dest(day: &mut Day, end: End, named: Option<String>, bytes: Bytes) {
    if let Some(d) = day.dests.iter_mut().find(|d| d.end == end) {
        d.bytes.add(bytes);
        if named.is_some() {
            d.name = named;
        }
        return;
    }
    if day.dests.len() >= DESTS_KEPT {
        let smallest = day
            .dests
            .iter()
            .enumerate()
            .min_by_key(|(_, d)| d.bytes.total());
        if let Some(i) = smallest.map(|(i, _)| i) {
            day.dests.swap_remove(i);
        }
    }
    day.dests.push(Dest {
        end,
        name: named,
        bytes,
    });
}

/// Saves the traffic at `path` if it changed, after dropping what is past
/// its keeping; a save that fails is tried again at the next. The state is
/// held only while the traffic is copied.
pub async fn save(state: &Shared, path: &Path) {
    let saved = {
        let mut s = state.write();
        s.traffic.prune(now_ms());
        if !std::mem::take(&mut s.traffic.dirty) {
            return;
        }
        s.traffic.saved()
    };
    if !FILE.save(path, saved).await {
        state.write().traffic.dirty = true;
    }
}

/// What names a far end: its reverse DNS, as last looked up, and the
/// client whose own address it is.
pub trait Look {
    fn dns_name(&self, ip: &IpAddr) -> Option<Name>;
    fn client_at(&self, ip: &IpAddr) -> Option<([u8; 6], Option<String>)>;
}

fn dest_json(end: End, name: Option<&str>, bytes: Bytes, look: &dyn Look) -> Value {
    let mut o = json!({
        "ip": end.ip.to_string(),
        "proto": end.proto,
        "port": end.port,
        "up": bytes.up,
        "down": bytes.down,
    });
    // The name it was seen by first; confirmed while its lookup now says so.
    let live = look.dns_name(&end.ip);
    if let Some(n) = name.or(live.as_ref().map(|l| l.name.as_str())) {
        let confirmed = live.as_ref().is_some_and(|l| l.confirmed && l.name == n);
        o["name"] = n.into();
        o["name_confirmed"] = confirmed.into();
    }
    if let Some((m, n)) = look.client_at(&end.ip) {
        o["client"] = mac::format(m).into();
        if let Some(n) = n {
            o["client_name"] = n.into();
        }
    }
    o
}

/// The days of `c` within the last [`DAYS`] at `now_ms`, oldest first.
fn week(c: &Client, now_ms: u64) -> impl Iterator<Item = &Day> {
    let today = now_ms / DAY_MS;
    c.days.iter().filter(move |d| d.day + DAYS as u64 > today)
}

/// The largest destinations of `d`, as many as are shown.
fn largest(d: &Day) -> Vec<&Dest> {
    let mut dests: Vec<&Dest> = d.dests.iter().collect();
    dests.sort_by_key(|x| Reverse(x.bytes.total()));
    dests.truncate(DESTS_SHOWN);
    dests
}

/// A far end over the days: its name, its bytes and each day's.
#[derive(Default)]
struct Over<'a> {
    name: Option<&'a str>,
    bytes: Bytes,
    days: Vec<(u64, u64)>,
}

/// The largest destinations of `c` over the days, as many as are shown.
fn largest_over(c: &Client, now_ms: u64) -> Vec<(End, Over<'_>)> {
    let mut all: BTreeMap<End, Over> = BTreeMap::new();
    for d in week(c, now_ms) {
        for x in &d.dests {
            let e = all.entry(x.end).or_default();
            e.name = x.name.as_deref().or(e.name);
            e.bytes.add(x.bytes);
            e.days.push((d.day * DAY_MS, x.bytes.total()));
        }
    }
    let mut top: Vec<_> = all.into_iter().collect();
    top.sort_by_key(|(_, o)| Reverse(o.bytes.total()));
    top.truncate(DESTS_SHOWN);
    top
}

/// The addresses of the far ends the view of `mac` at `now_ms` shows.
pub fn shown(t: &Traffic, mac: &[u8; 6], now_ms: u64) -> BTreeSet<IpAddr> {
    let Some(c) = t.of(mac) else {
        return BTreeSet::new();
    };
    let days = week(c, now_ms).flat_map(largest).map(|d| d.end.ip);
    let top = largest_over(c, now_ms).into_iter().map(|(end, _)| end.ip);
    days.chain(top).collect()
}

/// The view `/api/clients/{mac}/traffic` serves at `now_ms`: each day's of
/// the last [`DAYS`] hourly volumes (Unix milliseconds of the hour), volume,
/// "other" and largest destinations, newest last, and the largest
/// destinations over them all with each day's bytes. Where a client went
/// online is an admin's to see, as its captures are: without `destinations`
/// there are the volumes alone (`destinations: false`).
pub fn view(t: &Traffic, mac: &[u8; 6], now_ms: u64, look: &dyn Look, destinations: bool) -> Value {
    let Some(c) = t.of(mac) else {
        return json!({ "days": [], "top": [], "destinations": destinations });
    };
    let days = week(c, now_ms).map(|d| {
        let hours = d.hours.iter();
        let hours = hours.map(|(h, b)| (d.day * DAY_MS + u64::from(*h) * HOUR_MS, b.up, b.down));
        let dests = if destinations { largest(d) } else { Vec::new() };
        let dests = dests.iter();
        let dests = dests.map(|x| dest_json(x.end, x.name.as_deref(), x.bytes, look));
        let (v, o) = (d.volume(), d.other());
        json!({
            "day": d.day * DAY_MS,
            "up": v.up,
            "down": v.down,
            "other_up": o.up,
            "other_down": o.down,
            "hours": hours.collect::<Vec<_>>(),
            "dests": dests.collect::<Vec<_>>(),
        })
    });
    let top = destinations.then(|| largest_over(c, now_ms));
    let top = top.into_iter().flatten().map(|(end, o)| {
        let mut v = dest_json(end, o.name, o.bytes, look);
        v["days"] = json!(o.days);
        v
    });
    json!({
        "days": days.collect::<Vec<_>>(),
        "top": top.collect::<Vec<_>>(),
        "destinations": destinations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::time::{Duration, UNIX_EPOCH};
    use u6e_proto::msg::{ClientFlows, Flow, RateMode};
    use u6e_proto::testing::TestDir;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    /// Midnight UTC, a day of the epoch.
    const T0: u64 = 20_000 * DAY_MS;

    fn far(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, last))
    }

    fn flow(last: u8, sport: u16, tx: u64, rx: u64, age_s: u32) -> Flow {
        Flow {
            proto: 6,
            src: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            sport,
            dst: far(last),
            dport: 443,
            tx_bytes: tx,
            rx_bytes: rx,
            tx_packets: 1,
            rx_packets: 1,
            offloaded: true,
            age_s,
            client_is_src: true,
        }
    }

    fn summary(flows: Vec<Flow>) -> Flows {
        Flows {
            seq: 1,
            complete: true,
            clients: vec![ClientFlows {
                mac: MAC,
                conns: flows.len() as u32,
                offloaded: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
                top: flows,
            }],
        }
    }

    fn named(ip: &IpAddr) -> Option<String> {
        (*ip == far(1)).then(|| "one.example.org".into())
    }

    fn dests(t: &Traffic) -> Vec<(u8, Bytes, Option<String>)> {
        let day = t.of(&MAC).unwrap().days.back().unwrap();
        let mut out: Vec<_> = (day.dests.iter())
            .map(|d| {
                let IpAddr::V4(v4) = d.end.ip else { panic!() };
                (v4.octets()[3], d.bytes, d.name.clone())
            })
            .collect();
        out.sort_by_key(|x| x.0);
        out
    }

    fn b(up: u64, down: u64) -> Bytes {
        Bytes { up, down }
    }

    #[test]
    fn a_connections_new_bytes_go_to_its_far_end_once() {
        let mut t = Traffic::default();
        // The first summary of an AP is only where its connections stand.
        t.flows(
            "ap1",
            &summary(vec![flow(1, 1000, 100, 1000, 5)]),
            T0,
            named,
        );
        assert!(t.of(&MAC).is_none());
        // A minute later: its bytes since, and a new connection's all.
        let next = vec![flow(1, 1000, 150, 3000, 65), flow(2, 1001, 10, 20, 30)];
        t.flows("ap1", &summary(next), T0 + 60_000, named);
        assert_eq!(
            dests(&t),
            [
                (1, b(50, 2000), Some("one.example.org".into())),
                (2, b(10, 20), None)
            ]
        );
        // A connection first listed older than the summaries' interval had
        // bytes nobody counted for it: only what it moves from now on.
        let next = vec![
            flow(1, 1000, 150, 3000, 125),
            flow(2, 1001, 10, 20, 90),
            flow(3, 1002, 7000, 9000, 600),
        ];
        t.flows("ap1", &summary(next), T0 + 120_000, named);
        let next = vec![flow(3, 1002, 7100, 9500, 660)];
        t.flows("ap1", &summary(next), T0 + 180_000, named);
        assert_eq!(dests(&t)[2], (3, b(100, 500), None));
        // Counters that went back: a new connection on the same addresses.
        t.flows(
            "ap1",
            &summary(vec![flow(3, 1002, 40, 60, 10)]),
            T0 + 240_000,
            named,
        );
        assert_eq!(dests(&t)[2], (3, b(140, 560), None));
        // The same connection on another AP (a roam) is its own.
        t.flows(
            "ap2",
            &summary(vec![flow(3, 1002, 40, 60, 10)]),
            T0 + 250_000,
            named,
        );
        t.flows(
            "ap2",
            &summary(vec![flow(3, 1002, 50, 70, 70)]),
            T0 + 310_000,
            named,
        );
        assert_eq!(dests(&t)[2], (3, b(150, 570), None));
    }

    fn station(rx: u64, tx: u64, connected_s: u32) -> Station {
        Station {
            mac: MAC,
            signal: -50,
            signal_avg: -50,
            rx_bytes: rx,
            tx_bytes: tx,
            tx_mode: RateMode::He,
            rx_mode: RateMode::He,
            connected_s,
            ..Station::default()
        }
    }

    fn snap(stations: Vec<Station>) -> Snapshot {
        Snapshot {
            seq: 1,
            stations,
            clock_synced: true,
            ..Snapshot::default()
        }
    }

    fn at(ms: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    #[test]
    fn volumes_come_from_the_station_counters_by_hour() {
        let mut t = Traffic::default();
        let s0 = snap(vec![station(1000, 5000, 600)]);
        let s1 = snap(vec![station(1500, 9000, 602)]);
        t.snapshot(&s0, at(T0 + 3_598_000), &s1, at(T0 + 3_600_000));
        // Counters that went back (a new association), in the next hour.
        let s2 = snap(vec![station(10, 20, 1)]);
        t.snapshot(&s1, at(T0 + 3_600_000), &s2, at(T0 + 3_602_000));
        let day = t.of(&MAC).unwrap().days.back().unwrap();
        assert_eq!(day.hours[&1], b(510, 4020));
        // A station that associated within the gap counts whole; one the
        // previous snapshot did not hold for longer is not counted.
        let mut t = Traffic::default();
        let empty = snap(vec![]);
        t.snapshot(
            &empty,
            at(T0),
            &snap(vec![station(30, 40, 1)]),
            at(T0 + 2000),
        );
        t.snapshot(
            &empty,
            at(T0),
            &snap(vec![station(3000, 4000, 900)]),
            at(T0 + 4000),
        );
        assert_eq!(t.of(&MAC).unwrap().days[0].volume(), b(30, 40));
    }

    #[test]
    fn other_is_what_the_destinations_leave_never_below_nothing() {
        let mut d = Day::default();
        d.hours.insert(3, b(100, 1000));
        add_dest(
            &mut d,
            End {
                ip: far(1),
                proto: 6,
                port: 443,
            },
            None,
            b(60, 1500),
        );
        assert_eq!(d.other(), b(40, 0));
    }

    #[test]
    fn days_destinations_and_clients_stay_bounded() {
        let mut t = Traffic::default();
        for day in 0..10 {
            t.day(MAC, T0 + day * DAY_MS);
        }
        let days: Vec<u64> = t.of(&MAC).unwrap().days.iter().map(|d| d.day).collect();
        assert_eq!(
            days,
            (T0 / DAY_MS + 3..T0 / DAY_MS + 10).collect::<Vec<_>>()
        );
        let mut d = Day::default();
        for i in 0..DESTS_KEPT as u64 + 5 {
            let end = End {
                ip: far(1),
                proto: 6,
                port: i as u16,
            };
            add_dest(&mut d, end, None, b(i + 100, 0));
        }
        assert_eq!(d.dests.len(), DESTS_KEPT);
        assert!(d.dests.iter().all(|x| x.bytes.up >= 105));
        for i in 0..CLIENTS as u64 + 3 {
            let m = [2, 1, 0, 0, (i >> 8) as u8, i as u8];
            t.day(m, T0 + 10 * DAY_MS + i);
        }
        assert_eq!(t.clients(), CLIENTS);
        assert!(t.of(&MAC).is_none());
        // The connections' counters: unlisted ones go, the oldest beyond
        // the cap.
        let flows: Vec<Flow> = (0..CONNS as u16 + 10)
            .map(|p| flow(1, p, 1, 1, 0))
            .collect();
        t.flows("ap1", &summary(flows), T0, named);
        assert_eq!(t.conns.len(), CONNS);
        // Those of the newest summary stay.
        let next = summary(vec![flow(2, 1, 1, 1, 0)]);
        t.flows("ap1", &next, T0 + 1000, named);
        assert_eq!(t.conns.len(), CONNS);
        assert!(t.conns.keys().any(|k| k.dst == far(2)));
        t.flows(
            "ap1",
            &summary(vec![flow(1, 1, 1, 1, 0)]),
            T0 + 1000 + CONN_IDLE_MS + 1,
            named,
        );
        assert_eq!(t.conns.len(), 1);
    }

    #[test]
    fn only_an_admin_sees_where_a_client_went() {
        let mut t = Traffic::default();
        t.flows("ap1", &summary(vec![]), T0, named);
        t.flows(
            "ap1",
            &summary(vec![flow(1, 1000, 10, 20, 30)]),
            T0 + 60_000,
            named,
        );
        t.snapshot(
            &snap(vec![]),
            at(T0),
            &snap(vec![station(60, 300, 1)]),
            at(T0 + 60_000),
        );
        let v = view(&t, &MAC, T0 + 60_000, &Lan, false);
        assert_eq!(
            (
                v["destinations"].as_bool(),
                v["top"].as_array().map(Vec::len)
            ),
            (Some(false), Some(0))
        );
        assert_eq!(v["days"][0]["dests"], json!([]));
        assert_eq!(
            (
                v["days"][0]["down"].as_u64(),
                v["days"][0]["hours"][0][2].as_u64()
            ),
            (Some(300), Some(300))
        );
        assert!(!v.to_string().contains("198.51.100") && !v.to_string().contains("example.org"));
    }

    #[test]
    fn a_week_is_kept_and_shown_and_no_more() {
        let mut t = Traffic::default();
        let other = [2, 0, 0, 0, 0, 2];
        t.day(MAC, T0).hours.insert(1, b(1, 2));
        t.day(other, T0).hours.insert(1, b(1, 2));
        t.day(other, T0 + 5 * DAY_MS).hours.insert(1, b(3, 4));
        t.dirty = false;
        // A week on, the first day is no longer shown, before any save.
        let later = T0 + 7 * DAY_MS;
        assert_eq!(view(&t, &MAC, later, &Lan, true)["days"], json!([]));
        assert_eq!(
            view(&t, &other, later, &Lan, true)["days"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // The save's prune drops it, and the client left with no day.
        t.prune(later);
        assert!(t.dirty && t.of(&MAC).is_none());
        assert_eq!(t.of(&other).unwrap().days.len(), 1);
        t.dirty = false;
        t.prune(later);
        assert!(!t.dirty);
    }

    /// A far end that no day shows, among twenty larger, may be the largest
    /// over the days: it is looked up as the days' are.
    #[test]
    fn every_far_end_shown_is_looked_up() {
        let mut t = Traffic::default();
        let end = |last| End {
            ip: far(last),
            proto: 6,
            port: 443,
        };
        for day in 0..2u8 {
            let now = T0 + u64::from(day) * DAY_MS;
            let d = t.day(MAC, now);
            for i in 0..DESTS_SHOWN as u8 {
                add_dest(d, end(1 + day * 100 + i), None, b(100, 0));
            }
            add_dest(d, end(250), None, b(90, 0));
        }
        let now = T0 + DAY_MS;
        let v = view(&t, &MAC, now, &Lan, true);
        let listed = |l: &Value| -> Vec<IpAddr> {
            let l = l.as_array().unwrap().iter();
            l.map(|d| d["ip"].as_str().unwrap().parse().unwrap())
                .collect()
        };
        let days = v["days"].as_array().unwrap();
        let days = days.iter().flat_map(|d| listed(&d["dests"]));
        let top = listed(&v["top"]);
        assert_eq!(top[0], far(250));
        let all: BTreeSet<IpAddr> = days.chain(top).collect();
        assert_eq!(shown(&t, &MAC, now), all);
    }

    #[test]
    fn it_is_saved_whole_and_a_corrupt_file_set_aside() {
        let dir = TestDir::new();
        let path = dir.path().join("traffic");
        let mut t = Traffic::default();
        t.flows("ap1", &summary(vec![flow(1, 1000, 0, 0, 0)]), T0, named);
        t.flows(
            "ap1",
            &summary(vec![flow(1, 1000, 10, 20, 60)]),
            T0 + 60_000,
            named,
        );
        FILE.write(&path, &t.saved()).unwrap();
        assert_eq!(fs::read(&path).unwrap()[..6], *b"U6CT\x01\x00");
        assert_eq!(Traffic::load(&path).unwrap().clients, t.clients);
        fs::write(&path, b"U6CT\x01\x00garbage").unwrap();
        assert!(Traffic::load(&path).unwrap().clients.is_empty());
        assert!(!path.exists());
        assert!(Traffic::load(&path).unwrap().clients.is_empty());
    }

    struct Lan;

    impl Look for Lan {
        fn dns_name(&self, ip: &IpAddr) -> Option<Name> {
            (*ip == far(3)).then(|| Name {
                name: "three.example.org".into(),
                confirmed: true,
            })
        }

        fn client_at(&self, ip: &IpAddr) -> Option<([u8; 6], Option<String>)> {
            (*ip == far(2)).then(|| ([2, 0, 0, 0, 0, 9], Some("Speaker".into())))
        }
    }

    #[test]
    fn the_view_names_its_destinations() {
        let mut t = Traffic::default();
        t.flows("ap1", &summary(vec![]), T0, named);
        let next = vec![flow(1, 1000, 10, 2000, 30), flow(2, 1001, 500, 5, 30)];
        t.flows("ap1", &summary(next), T0 + 60_000, named);
        t.snapshot(
            &snap(vec![]),
            at(T0),
            &snap(vec![station(600, 3000, 1)]),
            at(T0 + 60_000),
        );
        let v = view(&t, &MAC, T0 + 60_000, &Lan, true);
        let day = &v["days"][0];
        assert_eq!(
            (day["up"].as_u64(), day["down"].as_u64()),
            (Some(600), Some(3000))
        );
        assert_eq!(
            (day["other_up"].as_u64(), day["other_down"].as_u64()),
            (Some(90), Some(995))
        );
        assert_eq!(day["hours"][0][0].as_u64(), Some(T0));
        assert_eq!(day["dests"][0]["name"], "one.example.org");
        assert_eq!(v["top"][1]["client"], "02:00:00:00:00:09");
        assert_eq!(v["top"][1]["client_name"], "Speaker");
        assert_eq!(v["top"][0]["days"][0][1].as_u64(), Some(2010));
        assert_eq!(
            view(&t, &[2, 0, 0, 0, 0, 7], T0, &Lan, true)["days"],
            json!([])
        );
    }
}
