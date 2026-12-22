//! What the APs' client guards read of mDNS (`AgentMsg::Services`): each AP's
//! table as its whole reads and changes build it, timed on the controller's
//! clock, and the site's view of it. A device is taken whole (its offers and
//! its queries too) from its home AP: every AP on a VLAN hears the same
//! multicast, the one a client is on first hand. A device's home is the AP
//! whose Wi-Fi port heard it, else the one that heard it last, and stays so
//! until that AP no longer holds it or another's Wi-Fi port hears it while
//! its own does not: the APs' counts of one device differ (each counts from
//! its own start), so a home moving back and forth would read as changes.
//!
//! The site view's offers are watched for what the UI and the timeline tell
//! of: a service gone (its goodbye, or a query it did not answer once its
//! TTL ran out; past its TTL alone it is only unconfirmed) and back, a device
//! that stopped answering the queries for one ([`SILENT_AFTER`] missed in a
//! row) and that answers again; each change once, the newest [`EVENTS`]
//! kept. An offer first seen, one whose device moved home, and those of an
//! AP's whole table (its session, or its guards, began again) are no
//! change: their counts start afresh. Nor is a service gone or back when
//! its instance's name is one that rotates ([`ROTATING`]), or was first heard
//! less than [`SETTLED_MS`] before. `see` answers whether one device's queries
//! for what another offers are answered.
//!
//! Bounded as the APs bound their tables (`u6e_proto::msg::MDNS_*`): what
//! an AP sends past those is dropped, and counted with what the AP itself
//! dropped for room. An AP's table goes with its session.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde_json::{Map, Value, json};
use u6e_proto::mac;
use u6e_proto::msg::{
    MDNS_DEVICES, MDNS_OFFERS, MDNS_QUERIES, MdnsDevice, MdnsKey, MdnsOffer, MdnsQuery,
    Services as Read, Withdrawn,
};

use crate::timeline::{ServiceChange as Change, ServiceTurn};

/// Misses in a row that make a device one that stopped answering: multicast
/// over Wi-Fi is not acknowledged, so one or two are lost on a good link too.
pub const SILENT_AFTER: u16 = 3;
/// The service events kept: days of them at a site whose services come and go
/// a few times an hour, in well under a megabyte.
pub const EVENTS: usize = 1000;
/// Service types whose instances are named anew now and then (Apple's nearby
/// presence, remote pairing and device sync): their comings and goings are no
/// change.
const ROTATING: [&str; 3] = [
    "_nearbypresence._tcp.local",
    "_remotepairing._tcp.local",
    "_apple-mobdev2._tcp.local",
];
/// An instance heard for less than this is not yet one whose comings and
/// goings are changes: a device that just started announces, withdraws and
/// renames its services for its first minutes.
const SETTLED_MS: u64 = 10 * 60 * 1000;
/// The service type whose TXT records group speakers (a stereo pair).
const AIRPLAY: &str = "_airplay._tcp.local";

type OfferKey = ([u8; 6], String);
type QueryKey = ([u8; 6], String, u16);
/// Who offers a service type, and who asks for it.
type Parties = (BTreeSet<[u8; 6]>, BTreeSet<[u8; 6]>);

/// One AP's table, times in Unix milliseconds.
#[derive(Debug, Default, Clone)]
pub struct Table {
    pub devices: BTreeMap<[u8; 6], MdnsDevice>,
    pub offers: BTreeMap<OfferKey, MdnsOffer>,
    pub queries: BTreeMap<QueryKey, MdnsQuery>,
    pub packets: u64,
    pub malformed: u64,
    /// The entries there was no room for, at the AP or here.
    pub evicted: u64,
    pub limited: u64,
    pub at_ms: u64,
    /// Those of them there was no room for here, over the AP's whole session.
    refused: u64,
}

impl Table {
    /// The offers that live (not withdrawn, TTL not run out) and miss every
    /// query in a row now.
    pub fn silent(&self, now_ms: u64) -> usize {
        let silent = |o: &&MdnsOffer| Standing::of(o, now_ms) == Standing::Silent;
        self.offers.values().filter(silent).count()
    }
}

/// How an offer stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Gone,
    /// Past its TTL, and nobody asked for it since.
    Unconfirmed,
    /// It missed every query in a row lately, [`SILENT_AFTER`] or more.
    Silent,
    /// It missed the queries for it and never answered one.
    Missing,
    Answering,
}

impl Standing {
    fn of(o: &MdnsOffer, now_ms: u64) -> Standing {
        if o.withdrawn.is_some() {
            Standing::Gone
        } else if !o.live(now_ms) {
            Standing::Unconfirmed
        } else if o.missed_in_row >= SILENT_AFTER {
            Standing::Silent
        } else if o.answered_ms.is_none() && o.missed > 0 {
            Standing::Missing
        } else {
            Standing::Answering
        }
    }

    /// As the UI reads it.
    fn name(self) -> &'static str {
        match self {
            Standing::Gone => "gone",
            Standing::Unconfirmed => "unconfirmed",
            Standing::Silent => "silent",
            Standing::Missing => "missing",
            Standing::Answering => "answering",
        }
    }
}

/// An offer at the last look: how it stood, since when it was silent if it
/// was, and its device's home.
#[derive(Debug)]
struct Seen {
    standing: Standing,
    silent_since: Option<u64>,
    home: String,
}

fn change_name(c: Change) -> &'static str {
    match c {
        Change::Gone | Change::Goodbye => "gone",
        Change::Back => "back",
        Change::Silent => "silent",
        Change::Answering => "answering",
    }
}

/// A change of an offer of `mac`, as the site saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub at_ms: u64,
    pub mac: [u8; 6],
    /// Whether the AP heard the device on a Wi-Fi port: a client.
    pub wifi: bool,
    pub turn: ServiceTurn,
}

#[derive(Debug, Default)]
pub struct Services {
    aps: BTreeMap<String, Table>,
    /// Each device's home, as the last look left it.
    home: BTreeMap<[u8; 6], String>,
    status: HashMap<OfferKey, Seen>,
    /// Each AirPlay offer's group as it last told it, kept while a member
    /// of that group is at the site: a pair stays one while a member is
    /// silent, gone or forgotten.
    members: BTreeMap<OfferKey, Member>,
    pub events: VecDeque<Event>,
}

/// `t` of the AP's boot clock as Unix milliseconds, the AP's read at `now`
/// of that clock having come at `at_ms`.
fn unix(t: u64, now: u64, at_ms: u64) -> u64 {
    at_ms.saturating_sub(now.saturating_sub(t))
}

/// Moves what `s` holds onto the controller's clock.
fn retime(s: &mut Read, at_ms: u64) {
    let now = s.now_ms;
    let t = |v: &mut u64| *v = unix(*v, now, at_ms);
    let t_opt = |v: &mut Option<u64>| {
        if let Some(v) = v {
            *v = unix(*v, now, at_ms);
        }
    };
    for d in &mut s.devices {
        t(&mut d.first_ms);
        t(&mut d.last_ms);
        d.addrs.iter_mut().for_each(|a| t(&mut a.at_ms));
    }
    for o in &mut s.offers {
        t(&mut o.first_ms);
        t(&mut o.announced_ms);
        t_opt(&mut o.answered_ms);
        t_opt(&mut o.missed_ms);
    }
    for q in &mut s.queries {
        t(&mut q.last_ms);
    }
}

/// Puts `v` under `k` in a table of at most `max` entries; 1 when it did not
/// fit.
fn put<K: Ord, V>(table: &mut BTreeMap<K, V>, k: K, v: V, max: usize) -> u64 {
    if table.len() >= max && !table.contains_key(&k) {
        return 1;
    }
    table.insert(k, v);
    0
}

impl Services {
    pub fn ap(&self, ap: &str) -> Option<&Table> {
        self.aps.get(ap)
    }

    pub fn aps(&self) -> impl Iterator<Item = (&str, &Table)> {
        self.aps.iter().map(|(n, t)| (n.as_str(), t))
    }

    /// Takes `ap`'s read `s`, which came at `at_ms`; the changes it made to
    /// the site's view.
    pub fn apply(&mut self, ap: &str, mut s: Read, at_ms: u64) -> Vec<Event> {
        retime(&mut s, at_ms);
        let table = self.aps.entry(ap.to_owned()).or_default();
        if s.full {
            *table = Table {
                refused: table.refused,
                ..Table::default()
            };
        }
        for k in s.gone {
            match k {
                MdnsKey::Device(mac) => {
                    table.devices.remove(&mac);
                }
                MdnsKey::Offer(mac, i) => {
                    table.offers.remove(&(mac, i));
                }
                MdnsKey::Query(mac, n, t) => {
                    table.queries.remove(&(mac, n, t));
                }
            }
        }
        for d in s.devices {
            table.refused += put(&mut table.devices, d.mac, d, MDNS_DEVICES);
        }
        for o in s.offers {
            let k = (o.mac, o.instance.clone());
            table.refused += put(&mut table.offers, k, o, MDNS_OFFERS);
        }
        for q in s.queries {
            let k = (q.mac, q.name.clone(), q.qtype);
            table.refused += put(&mut table.queries, k, q, MDNS_QUERIES);
        }
        (table.packets, table.malformed) = (s.packets, s.malformed);
        (table.evicted, table.limited) = (s.evicted.saturating_add(table.refused), s.limited);
        table.at_ms = at_ms;
        self.look(at_ms, s.full.then_some(ap))
    }

    /// Forgets what `ap` said: its session ended.
    pub fn drop_ap(&mut self, ap: &str) {
        self.aps.remove(ap);
    }

    /// The AP each device is taken from: its home as the last look left it
    /// while that AP holds it and no other's Wi-Fi port hears it instead,
    /// else the one whose Wi-Fi port heard it last, else the one that heard
    /// it last.
    pub fn homes(&self) -> BTreeMap<[u8; 6], &str> {
        let mut best: BTreeMap<[u8; 6], (bool, u64, &str)> = BTreeMap::new();
        for (ap, t) in &self.aps {
            for d in t.devices.values() {
                let rank = (d.wifi, d.last_ms, ap.as_str());
                let e = best.entry(d.mac).or_insert(rank);
                if (rank.0, rank.1) > (e.0, e.1) {
                    *e = rank;
                }
            }
        }
        best.into_iter()
            .map(|(m, (wifi, _, ap))| {
                let kept = self.home.get(&m).and_then(|h| {
                    let d = self.aps.get(h)?.devices.get(&m)?;
                    (d.wifi || !wifi).then_some(h.as_str())
                });
                (m, kept.unwrap_or(ap))
            })
            .collect()
    }

    /// The site's view: each device with its AP, and what that AP says it
    /// offers and asks.
    pub fn site(&self) -> Site<'_> {
        let mut site = Site::default();
        for (mac, ap) in self.homes() {
            let t = &self.aps[ap];
            site.devices.push((ap, &t.devices[&mac]));
            let offers = t.offers.range((mac, String::new())..);
            site.offers
                .extend(offers.take_while(|(k, _)| k.0 == mac).map(|(_, o)| (ap, o)));
            let queries = t.queries.range((mac, String::new(), 0)..);
            site.queries
                .extend(queries.take_while(|(k, _)| k.0 == mac).map(|(_, q)| q));
        }
        site
    }

    /// Looks at the site's offers at `now_ms`: what changed since the last
    /// look becomes an event.
    pub fn watch(&mut self, now_ms: u64) -> Vec<Event> {
        self.look(now_ms, None)
    }

    /// The look, `fresh` being the AP whose whole table just came.
    fn look(&mut self, now_ms: u64, fresh: Option<&str>) -> Vec<Event> {
        let site = self.site();
        let mut seen: HashMap<OfferKey, Seen> = HashMap::new();
        let mut out = Vec::new();
        for (ap, o) in &site.offers {
            let key = (o.mac, o.instance.clone());
            // Counts of another AP, or begun again, are no change.
            let was = (self.status.get(&key)).filter(|w| w.home == *ap && fresh != Some(*ap));
            let since = was.and_then(|w| w.silent_since);
            let now = Standing::of(o, now_ms);
            let change = match (was.map(|w| w.standing), now) {
                (None | Some(Standing::Gone), Standing::Gone) => None,
                (Some(_), Standing::Gone) => Some(match o.withdrawn {
                    Some(Withdrawn::Goodbye) => Change::Goodbye,
                    _ => Change::Gone,
                }),
                (_, Standing::Unconfirmed) => None,
                (Some(Standing::Gone), _) => Some(Change::Back),
                (Some(Standing::Answering | Standing::Missing), Standing::Silent) => {
                    Some(Change::Silent)
                }
                (Some(Standing::Silent), Standing::Answering | Standing::Missing) => {
                    Some(Change::Answering)
                }
                _ => None,
            };
            let settled = !ROTATING.contains(&o.service.to_ascii_lowercase().as_str())
                && now_ms.saturating_sub(o.first_ms) >= SETTLED_MS;
            let quiet = |c: &Change| matches!(c, Change::Silent | Change::Answering);
            let change = change.filter(|c| settled || quiet(c));
            if let Some(change) = change {
                let wifi = site.device(o.mac).is_some_and(|d| d.wifi);
                let silent_ms = since
                    .filter(|_| change == Change::Answering)
                    .map(|since| now_ms.saturating_sub(since));
                out.push(Event {
                    at_ms: now_ms,
                    mac: o.mac,
                    wifi,
                    turn: ServiceTurn {
                        ap: (*ap).to_owned(),
                        instance: o.instance.clone(),
                        service: o.service.clone(),
                        change,
                        by: o.missed_by,
                        misses: o.missed_in_row,
                        silent_ms,
                    },
                });
            }
            let silent_since =
                (now == Standing::Silent).then(|| since.or(o.missed_ms).unwrap_or(now_ms));
            let home = (*ap).to_owned();
            seen.insert(
                key,
                Seen {
                    standing: now,
                    silent_since,
                    home,
                },
            );
        }
        let home: BTreeMap<[u8; 6], String> = site
            .devices
            .iter()
            .map(|(ap, d)| (d.mac, (*ap).to_owned()))
            .collect();
        let told: Vec<(OfferKey, Member)> = (site.offers.iter())
            .filter_map(|(_, o)| Some(((o.mac, o.instance.clone()), member(o, now_ms)?)))
            .collect();
        // An offer that tells no group now keeps the one it told last.
        self.members.extend(told);
        let alive: BTreeSet<(&str, String)> = (self.members.iter())
            .filter(|((mac, _), _)| home.contains_key(mac))
            .map(|(_, m)| (m.by, m.id.clone()))
            .collect();
        self.members
            .retain(|_, m| alive.contains(&(m.by, m.id.clone())));
        // The APs' tables bound what is told now, so what is over their
        // room is of members not heard since, the longest first.
        let room = MDNS_OFFERS * self.aps.len();
        if self.members.len() > room {
            let mut ages: Vec<_> = self.members.iter().collect();
            ages.sort_by_key(|(_, m)| Reverse(m.seen_ms));
            let old: Vec<OfferKey> = ages[room..].iter().map(|(k, _)| (*k).clone()).collect();
            for k in old {
                self.members.remove(&k);
            }
        }
        (self.status, self.home) = (seen, home);
        for e in &out {
            self.events.push_back(e.clone());
        }
        while self.events.len() > EVENTS {
            self.events.pop_front();
        }
        out
    }
}

/// An AirPlay offer's group, as it last told it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    /// `gid`, else `tsid`, and its value.
    by: &'static str,
    id: String,
    name: Option<String>,
    leader: bool,
    seen_ms: u64,
}

fn txt<'a>(o: &'a MdnsOffer, key: &str) -> Option<&'a str> {
    let v = (o.txt.iter())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str());
    v.filter(|v| !v.is_empty())
}

/// The group `o` tells at `now_ms`, when it is an AirPlay offer that tells
/// one.
fn member(o: &MdnsOffer, now_ms: u64) -> Option<Member> {
    if !o.service.eq_ignore_ascii_case(AIRPLAY) {
        return None;
    }
    let (by, id) =
        (txt(o, "gid").map(|g| ("gid", g))).or_else(|| txt(o, "tsid").map(|t| ("tsid", t)))?;
    Some(Member {
        by,
        id: id.to_owned(),
        name: txt(o, "gpn").map(str::to_owned),
        leader: txt(o, "igl") == Some("1"),
        seen_ms: now_ms,
    })
}

/// The site's view of the APs' tables: each device from its AP.
#[derive(Debug, Default)]
pub struct Site<'a> {
    pub devices: Vec<(&'a str, &'a MdnsDevice)>,
    pub offers: Vec<(&'a str, &'a MdnsOffer)>,
    pub queries: Vec<&'a MdnsQuery>,
}

impl Site<'_> {
    pub fn device(&self, mac: [u8; 6]) -> Option<&MdnsDevice> {
        self.devices
            .iter()
            .find(|(_, d)| d.mac == mac)
            .map(|(_, d)| *d)
    }
}

/// What `from`'s last query for one of `to`'s offers came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Answered,
    Missed,
    /// `from` listed it as a known answer: it holds it already.
    Known,
    /// Neither: it asked for a unicast answer, or the offer was not live.
    Unclear,
    /// More devices than its lists name answered, missed or were known.
    Unlisted,
    NotAsked,
}

pub fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Answered => "answered",
        Outcome::Missed => "missed",
        Outcome::Known => "known",
        Outcome::Unclear => "unclear",
        Outcome::Unlisted => "unlisted",
        Outcome::NotAsked => "not-asked",
    }
}

/// For each of `to`'s offers, `from`'s last query for its service type or
/// its instance and what came of it.
pub fn see<'a>(
    site: &Site<'a>,
    from: [u8; 6],
    to: [u8; 6],
) -> Vec<(&'a MdnsOffer, Option<&'a MdnsQuery>, Outcome)> {
    let mut out = Vec::new();
    for (_, o) in site.offers.iter().filter(|(_, o)| o.mac == to) {
        let asked = site
            .queries
            .iter()
            .filter(|q| q.mac == from)
            .filter(|q| {
                q.name.eq_ignore_ascii_case(&o.service) || q.name.eq_ignore_ascii_case(&o.instance)
            })
            .max_by_key(|q| q.last_ms)
            .copied();
        let outcome = match asked {
            None => Outcome::NotAsked,
            Some(q) if q.answered_by.contains(&to) => Outcome::Answered,
            Some(q) if q.missed_by.contains(&to) => Outcome::Missed,
            Some(q) if q.known.contains(&to) => Outcome::Known,
            Some(q) if q.unlisted > 0 => Outcome::Unlisted,
            Some(_) => Outcome::Unclear,
        };
        out.push((*o, asked, outcome));
    }
    out
}

/// What the UI is told of names and places.
pub trait Look {
    /// A client's name, as the controller knows it.
    fn name(&self, mac: &[u8; 6]) -> Option<String>;
    /// The band of `ap`'s port `port`, when it is a BSS's.
    fn band(&self, ap: &str, port: &str) -> Option<&'static str>;
}

/// The first label of an instance, as a person reads it.
pub fn instance_label(instance: &str) -> String {
    let mut out = String::new();
    let mut chars = instance.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            '.' => break,
            _ => out.push(c),
        }
    }
    out
}

fn macs<'a>(list: impl IntoIterator<Item = &'a [u8; 6]>) -> Value {
    let named = list.into_iter().map(|m| Value::from(mac::format(*m)));
    named.collect()
}

fn offer_json(o: &MdnsOffer, now_ms: u64) -> Value {
    let txt: Map<String, Value> = (o.txt.iter())
        .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
        .collect();
    json!({
        "mac": mac::format(o.mac),
        "instance": o.instance,
        "label": instance_label(&o.instance),
        "service": o.service,
        "target": o.target,
        "port": o.port,
        "txt": txt,
        "ttl": o.ttl_s,
        "announced": o.announced_ms,
        "withdrawn": o.withdrawn.map(|w| match w {
            Withdrawn::Goodbye => "goodbye",
            Withdrawn::Unanswered => "unanswered",
        }),
        "status": Standing::of(o, now_ms).name(),
        "answered": o.answered,
        "missed": o.missed,
        "missed_in_row": o.missed_in_row,
        "answered_at": o.answered_ms,
        "missed_at": o.missed_ms,
        "missed_by": o.missed_by.map(mac::format),
    })
}

fn query_json(q: &MdnsQuery) -> Value {
    json!({
        "name": q.name,
        "qtype": q.qtype,
        "unicast": q.unicast,
        "count": q.count,
        "last": q.last_ms,
        "answered_by": macs(&q.answered_by),
        "missed_by": macs(&q.missed_by),
        "known": macs(&q.known),
        "unlisted": q.unlisted,
        "unanswered": q.unanswered,
    })
}

/// The view `/api/services` serves: every device (of `ap`'s table alone,
/// when given; only `device` and those it relates to, when given) with its
/// offers and queries, the AirPlay groups (offers sharing a `gid`), and per
/// service type who offers it and who asks for it.
pub fn view(
    services: &Services,
    ap: Option<&str>,
    device: Option<[u8; 6]>,
    look: &dyn Look,
    now_ms: u64,
) -> Value {
    let site = match ap {
        None => services.site(),
        Some(ap) => {
            let Some(t) = services.ap(ap) else {
                let aps = aps_json(services, now_ms);
                return json!({ "aps": aps, "devices": [], "groups": [], "services": [] });
            };
            Site {
                devices: t.devices.values().map(|d| (ap, d)).collect(),
                offers: t.offers.values().map(|o| (ap, o)).collect(),
                queries: t.queries.values().collect(),
            }
        }
    };
    // Per service type: who offers it, who asks for it.
    let mut by_type: BTreeMap<String, Parties> = BTreeMap::new();
    for (_, o) in &site.offers {
        by_type
            .entry(o.service.to_ascii_lowercase())
            .or_default()
            .0
            .insert(o.mac);
    }
    for q in &site.queries {
        if let Some(e) = by_type.get_mut(&q.name.to_ascii_lowercase()) {
            e.1.insert(q.mac);
        }
    }
    let related = |m: [u8; 6]| -> bool {
        let Some(d) = device else { return true };
        m == d
            || by_type.values().any(|(offer, ask)| {
                (offer.contains(&d) && ask.contains(&m)) || (ask.contains(&d) && offer.contains(&m))
            })
    };
    let devices: Vec<Value> = (site.devices.iter())
        .filter(|(_, d)| related(d.mac))
        .map(|(ap, d)| {
            let offers: Vec<Value> = (site.offers.iter())
                .filter(|(_, o)| o.mac == d.mac)
                .map(|(_, o)| offer_json(o, now_ms))
                .collect();
            let queries: Vec<Value> = (site.queries.iter())
                .filter(|q| q.mac == d.mac)
                .map(|q| query_json(q))
                .collect();
            let mut o = json!({
                "mac": mac::format(d.mac),
                "ap": ap,
                "port": d.port,
                "vlan": d.vlan,
                "wifi": d.wifi,
                "host": d.host,
                "addrs": d.addrs.iter().map(|a| a.ip.to_string()).collect::<Vec<_>>(),
                "first": d.first_ms,
                "last": d.last_ms,
                "queries_sent": d.queries,
                "responses_sent": d.responses,
                "offers": offers,
                "queries": queries,
            });
            if let Some(n) = look.name(&d.mac) {
                o["name"] = n.into();
            }
            if let Some(b) = look.band(ap, &d.port) {
                o["band"] = b.into();
            }
            o
        })
        .collect();
    let services_json: Vec<Value> = (by_type.iter())
        .filter(|(_, (offer, ask))| device.is_none_or(|d| offer.contains(&d) || ask.contains(&d)))
        .map(|(t, (offer, ask))| {
            json!({
                "service": t,
                "offered_by": macs(offer),
                "asked_by": macs(ask),
            })
        })
        .collect();
    json!({
        "aps": aps_json(services, now_ms),
        "devices": devices,
        "groups": groups(services, &site, device, now_ms),
        "services": services_json,
    })
}

/// Each AP's table: its size and counts.
fn aps_json(services: &Services, now_ms: u64) -> Value {
    let aps: Map<String, Value> = services
        .aps()
        .map(|(n, t)| {
            let v = json!({
                "devices": t.devices.len(),
                "offers": t.offers.len(),
                "queries": t.queries.len(),
                "silent": t.silent(now_ms),
                "packets": t.packets,
                "malformed": t.malformed,
                "evicted": t.evicted,
                "limited": t.limited,
                "at": t.at_ms,
            });
            (n.to_owned(), v)
        })
        .collect();
    Value::Object(aps)
}

/// The AirPlay groups: offers of `_airplay._tcp` from two devices or more
/// sharing a group, named by their `gpn`, the leader `igl=1`. A group is its
/// `gid` (the AirPlay group, which a stereo pair's members share), else its
/// `tsid` (the timing group, which they share too); both are read, as which
/// one a HomePod pair sets is to be seen on the real pair. Each member is
/// the group as its offer last told it, with how that offer stands now, as
/// `site` has it, else as the member's home does (`gone` once no AP holds
/// it), and since when a silent one has been; a group shows while one of its
/// members is at `site`.
fn groups(services: &Services, site: &Site, device: Option<[u8; 6]>, now_ms: u64) -> Value {
    let here: BTreeSet<[u8; 6]> = site.devices.iter().map(|(_, d)| d.mac).collect();
    let whole = services.site();
    let offers: BTreeMap<(&[u8; 6], &str), (&str, &MdnsOffer)> =
        (whole.offers.iter().chain(&site.offers))
            .map(|(ap, o)| ((&o.mac, o.instance.as_str()), (*ap, *o)))
            .collect();
    let mut by_group: BTreeMap<(&str, &str), Vec<(&OfferKey, &Member)>> = BTreeMap::new();
    for (k, m) in &services.members {
        by_group.entry((m.by, &m.id)).or_default().push((k, m));
    }
    let list: Vec<Value> = (by_group.into_iter())
        .filter(|(_, ms)| ms.iter().map(|(k, _)| k.0).collect::<BTreeSet<_>>().len() > 1)
        .filter(|(_, ms)| ms.iter().any(|(k, _)| here.contains(&k.0)))
        .filter(|(_, ms)| device.is_none_or(|d| ms.iter().any(|(k, _)| k.0 == d)))
        .map(|((by, id), ms)| {
            let name = (ms.iter())
                .filter(|(_, m)| m.name.is_some())
                .max_by_key(|(_, m)| m.seen_ms)
                .and_then(|(_, m)| m.name.clone());
            let members: Vec<Value> = (ms.iter())
                .map(|(k, m)| {
                    let held = offers.get(&(&k.0, k.1.as_str()));
                    let standing = held.map_or(Standing::Gone, |(_, o)| Standing::of(o, now_ms));
                    // The look's word is of the counts of the member's home.
                    let since = held
                        .filter(|_| standing == Standing::Silent)
                        .and_then(|(ap, _)| services.status.get(*k).filter(|s| s.home == *ap))
                        .and_then(|s| s.silent_since);
                    json!({
                        "mac": mac::format(k.0),
                        "instance": k.1,
                        "label": instance_label(&k.1),
                        "leader": m.leader,
                        "status": standing.name(),
                        "since": since,
                    })
                })
                .collect();
            // Under `gid` or `tsid`, whichever names it.
            json!({ (by): id, "name": name, "members": members })
        })
        .collect();
    Value::Array(list)
}

/// The view `/api/services/see` serves: for each of `to`'s offers, `from`'s
/// last query for it and what came of it.
pub fn see_view(services: &Services, from: [u8; 6], to: [u8; 6], now_ms: u64) -> Value {
    let site = services.site();
    let verdicts: Vec<Value> = see(&site, from, to)
        .into_iter()
        .map(|(o, q, outcome)| {
            json!({
                "offer": offer_json(o, now_ms),
                "query": q.map(query_json),
                "outcome": outcome_name(outcome),
            })
        })
        .collect();
    json!({
        "from": mac::format(from),
        "to": mac::format(to),
        "verdicts": verdicts,
    })
}

/// A change of a service as the UI shows it, in the feed and on a client's
/// timeline.
pub fn turn_json(t: &ServiceTurn) -> Map<String, Value> {
    [
        ("change", change_name(t.change).into()),
        ("ap", t.ap.as_str().into()),
        ("instance", t.instance.as_str().into()),
        ("label", instance_label(&t.instance).into()),
        ("service", t.service.as_str().into()),
        ("by", t.by.map(mac::format).into()),
        ("misses", t.misses.into()),
        ("goodbye", (t.change == Change::Goodbye).into()),
        ("silent_for", t.silent_ms.into()),
    ]
    .map(|(k, v): (&str, Value)| (k.to_owned(), v))
    .into_iter()
    .collect()
}

/// A service event as the feed shows it.
pub fn event_json(e: &Event) -> Value {
    let mut o = turn_json(&e.turn);
    o.insert("kind".into(), "service".into());
    o.insert("at".into(), e.at_ms.into());
    o.insert("mac".into(), mac::format(e.mac).into());
    Value::Object(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use u6e_proto::msg::MdnsAddr;

    const PHONE: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const LEFT: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const RIGHT: [u8; 6] = [2, 0, 0, 0, 0, 3];
    /// The APs' boot clocks read 1 000 000 when the controller's reads
    /// T0.
    const T0: u64 = 1_800_000_000_000;
    const BOOT: u64 = 1_000_000;

    const RAOP: &str = "_raop._tcp.local";

    fn device(mac: [u8; 6], wifi: bool, last: u64) -> MdnsDevice {
        MdnsDevice {
            mac,
            port: if wifi { "wlan5.42" } else { "vlan42" }.into(),
            vlan: 42,
            wifi,
            host: String::new(),
            addrs: Vec::new(),
            first_ms: 0,
            last_ms: last,
            queries: 0,
            responses: 0,
        }
    }

    fn offer(mac: [u8; 6], label: &str, gid: &str, leader: bool) -> MdnsOffer {
        MdnsOffer {
            mac,
            instance: format!("{label}.{AIRPLAY}"),
            service: AIRPLAY.into(),
            target: format!("{label}.local"),
            port: 7000,
            first_ms: 0,
            txt: vec![
                ("gid".into(), gid.into()),
                ("igl".into(), if leader { "1" } else { "0" }.into()),
                ("gpn".into(), "Room".into()),
            ],
            ttl_s: 4500,
            announced_ms: BOOT,
            withdrawn: None,
            answered: 1,
            missed: 0,
            missed_in_row: 0,
            answered_ms: Some(BOOT),
            missed_ms: None,
            missed_by: None,
        }
    }

    fn browse(mac: [u8; 6]) -> MdnsQuery {
        MdnsQuery {
            mac,
            name: AIRPLAY.into(),
            qtype: 12,
            unicast: false,
            count: 1,
            last_ms: BOOT,
            answered_by: vec![LEFT],
            missed_by: vec![RIGHT],
            known: vec![],
            unlisted: 0,
            unanswered: 0,
        }
    }

    fn full(devices: Vec<MdnsDevice>, offers: Vec<MdnsOffer>, queries: Vec<MdnsQuery>) -> Read {
        Read {
            full: true,
            now_ms: BOOT,
            devices,
            offers,
            queries,
            ..Read::default()
        }
    }

    fn pair_table() -> Read {
        full(
            vec![
                device(PHONE, true, BOOT),
                device(LEFT, true, BOOT),
                device(RIGHT, true, BOOT),
            ],
            vec![
                offer(LEFT, "Left", "G", true),
                offer(RIGHT, "Right", "G", false),
            ],
            vec![browse(PHONE)],
        )
    }

    #[test]
    fn reads_are_timed_on_the_controllers_clock_and_deltas_build_on_them() {
        let mut s = Services::default();
        assert!(s.apply("ap1", pair_table(), T0).is_empty());
        let t = s.ap("ap1").unwrap();
        assert_eq!(t.devices[&PHONE].last_ms, T0);
        assert_eq!(
            t.offers[&(LEFT, format!("Left.{AIRPLAY}"))].announced_ms,
            T0
        );
        // A delta 10 s later: the right is gone from the AP, the phone
        // asked again 2 s before the read and answered for its address 1 s
        // before.
        let mut q = browse(PHONE);
        q.last_ms = BOOT + 8000;
        let mut phone = device(PHONE, true, BOOT + 9000);
        phone.addrs = vec![MdnsAddr {
            ip: "192.0.2.3".parse().unwrap(),
            ttl_s: 120,
            at_ms: BOOT + 9000,
        }];
        let delta = Read {
            full: false,
            now_ms: BOOT + 10_000,
            devices: vec![phone],
            queries: vec![q],
            gone: vec![MdnsKey::Offer(RIGHT, format!("Right.{AIRPLAY}"))],
            ..Read::default()
        };
        s.apply("ap1", delta, T0 + 10_000);
        let t = s.ap("ap1").unwrap();
        assert_eq!(t.offers.len(), 1);
        assert_eq!(t.queries[&(PHONE, AIRPLAY.into(), 12)].last_ms, T0 + 8000);
        assert_eq!(t.devices[&PHONE].addrs[0].at_ms, T0 + 9000);
        // A full read replaces it all.
        s.apply("ap1", full(vec![], vec![], vec![]), T0 + 20_000);
        assert!(s.ap("ap1").unwrap().devices.is_empty());
    }

    #[test]
    fn a_device_is_taken_from_the_ap_whose_wifi_hears_it() {
        let mut s = Services::default();
        let mut on_ap1 = offer(LEFT, "Left", "G", true);
        on_ap1.missed_in_row = 5;
        s.apply(
            "ap1",
            full(vec![device(LEFT, false, BOOT + 500)], vec![on_ap1], vec![]),
            T0,
        );
        s.apply(
            "ap2",
            full(
                vec![device(LEFT, true, BOOT)],
                vec![offer(LEFT, "Left", "G", true)],
                vec![],
            ),
            T0,
        );
        let site = s.site();
        assert_eq!(
            site.devices,
            [("ap2", &s.ap("ap2").unwrap().devices[&LEFT])]
        );
        assert_eq!(site.offers[0].1.missed_in_row, 0);
    }

    #[test]
    fn each_change_of_an_offer_is_one_event() {
        let mut s = Services::default();
        s.apply("ap1", pair_table(), T0);
        // Both APs report the right missing three in a row: one event.
        let mut right = offer(RIGHT, "Right", "G", false);
        (right.missed, right.missed_in_row, right.missed_by) = (3, 3, Some(PHONE));
        right.missed_ms = Some(BOOT + 1000);
        let delta = |o: MdnsOffer| Read {
            now_ms: BOOT + 2000,
            offers: vec![o],
            ..Read::default()
        };
        let ev = s.apply("ap1", delta(right.clone()), T0 + 2000);
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (
                ev[0].turn.change,
                ev[0].turn.by,
                ev[0].turn.misses,
                ev[0].wifi
            ),
            (Change::Silent, Some(PHONE), 3, true)
        );
        s.apply(
            "ap2",
            full(
                vec![device(RIGHT, false, BOOT)],
                vec![right.clone()],
                vec![],
            ),
            T0 + 2000,
        );
        assert!(s.apply("ap1", delta(right.clone()), T0 + 3000).is_empty());
        // It answers again a minute after its first miss.
        (right.missed_in_row, right.answered_ms) = (0, Some(BOOT + 61_000));
        let mut later = delta(right.clone());
        later.now_ms = BOOT + 62_000;
        let ev = s.apply("ap1", later, T0 + 62_000);
        assert_eq!(ev[0].turn.change, Change::Answering);
        assert_eq!(ev[0].turn.silent_ms, Some(61_000));
        // A goodbye, then back.
        right.withdrawn = Some(Withdrawn::Goodbye);
        let ev = s.apply("ap1", delta(right.clone()), T0 + 63_000);
        assert_eq!(ev[0].turn.change, Change::Goodbye);
        right.withdrawn = None;
        let ev = s.apply("ap1", delta(right.clone()), T0 + 64_000);
        assert_eq!(ev[0].turn.change, Change::Back);
        assert_eq!(s.events.len(), 4);
    }

    #[test]
    fn a_lapse_is_unconfirmed_and_no_event_until_withdrawn() {
        let mut s = Services::default();
        let mut table = pair_table();
        table.offers.iter_mut().for_each(|o| o.ttl_s = 120);
        s.apply("ap1", table, T0);
        // Past its TTL, with nobody asking: shown unconfirmed, no event.
        assert!(s.watch(T0 + 121_000).is_empty());
        let v = view(&s, None, None, &Names, T0 + 121_000);
        assert_eq!(v["devices"][1]["offers"][0]["status"], "unconfirmed");
        // A query it did not answer since: gone.
        let mut right = offer(RIGHT, "Right", "G", false);
        (right.ttl_s, right.withdrawn) = (120, Some(Withdrawn::Unanswered));
        let delta = Read {
            now_ms: BOOT + 130_000,
            offers: vec![right],
            ..Read::default()
        };
        let ev = s.apply("ap1", delta, T0 + 130_000);
        assert_eq!(
            ev.iter()
                .map(|e| (e.mac, e.turn.change))
                .collect::<Vec<_>>(),
            [(RIGHT, Change::Gone)]
        );
    }

    /// A wired device both APs hear, counted by each from its own start.
    fn bridge(missed_in_row: u16, last: u64) -> Read {
        let mut o = offer(LEFT, "Bridge", "", false);
        (o.missed, o.missed_in_row, o.missed_by) =
            (u32::from(missed_in_row), missed_in_row, Some(PHONE));
        o.missed_ms = Some(BOOT);
        full(vec![device(LEFT, false, last)], vec![o], vec![])
    }

    #[test]
    fn an_ap_coming_back_moves_no_home_and_makes_no_event() {
        let mut s = Services::default();
        // ap1 has seen the bridge miss three; ap2, newer, counts none.
        assert!(s.apply("ap1", bridge(3, BOOT), T0).is_empty());
        assert!(s.apply("ap2", bridge(0, BOOT + 10), T0).is_empty());
        assert_eq!(s.homes()[&LEFT], "ap1");
        // ap1 reboots: the bridge moves to ap2, whose counts are its own.
        s.drop_ap("ap1");
        assert!(s.watch(T0 + 1000).is_empty());
        assert_eq!(s.homes()[&LEFT], "ap2");
        // ap1 is back, newer: the bridge stays on ap2.
        assert!(
            s.apply("ap1", bridge(0, BOOT + 100), T0 + 60_000)
                .is_empty()
        );
        assert_eq!(s.homes()[&LEFT], "ap2");
        // ap2's own counts still make changes.
        let mut miss = bridge(3, BOOT + 200);
        miss.full = false;
        let ev = s.apply("ap2", miss, T0 + 61_000);
        assert_eq!(
            ev.iter().map(|e| e.turn.change).collect::<Vec<_>>(),
            [Change::Silent]
        );
        // A client heard on ap1's Wi-Fi now moves home there, quietly.
        let mut roamed = bridge(0, BOOT + 300);
        (roamed.full, roamed.devices[0].wifi) = (false, true);
        assert!(s.apply("ap1", roamed, T0 + 62_000).is_empty());
        assert_eq!(s.homes()[&LEFT], "ap1");
    }

    #[test]
    fn a_rotating_or_new_name_comes_and_goes_quietly() {
        let mut s = Services::default();
        let mut nearby = offer(LEFT, "n-1234", "", false);
        (nearby.instance, nearby.service) = (
            "n-1234._nearbypresence._tcp.local".into(),
            "_nearbypresence._tcp.local".into(),
        );
        // First heard just before the read: not yet settled.
        let mut fresh = offer(RIGHT, "Fresh", "", false);
        fresh.first_ms = BOOT - 60_000;
        let settled = offer(PHONE, "Settled", "", false);
        let devices = vec![
            device(LEFT, true, BOOT),
            device(RIGHT, true, BOOT),
            device(PHONE, true, BOOT),
        ];
        s.apply(
            "ap1",
            full(
                devices,
                vec![nearby.clone(), fresh.clone(), settled.clone()],
                vec![],
            ),
            T0,
        );
        let mut gone = Read {
            now_ms: BOOT + 1000,
            ..Read::default()
        };
        for mut o in [nearby, fresh, settled] {
            o.withdrawn = Some(Withdrawn::Goodbye);
            gone.offers.push(o);
        }
        let ev = s.apply("ap1", gone, T0 + 1000);
        assert_eq!(ev.iter().map(|e| e.mac).collect::<Vec<_>>(), [PHONE]);
    }

    #[test]
    fn an_aps_session_ending_takes_its_table_without_events() {
        let mut s = Services::default();
        s.apply("ap1", pair_table(), T0);
        s.drop_ap("ap1");
        assert!(s.watch(T0 + 1000).is_empty());
        assert!(s.apply("ap1", pair_table(), T0 + 2000).is_empty());
    }

    #[test]
    fn what_one_device_sees_of_another() {
        let mut s = Services::default();
        let mut table = pair_table();
        let mut raop = browse(PHONE);
        (raop.name, raop.answered_by, raop.missed_by, raop.known) =
            (RAOP.into(), vec![], vec![], vec![RIGHT]);
        let mut raop_offer = offer(RIGHT, "Right", "", false);
        (raop_offer.instance, raop_offer.service) = (format!("Right.{RAOP}"), RAOP.into());
        table.offers.push(raop_offer);
        table.queries.push(raop);
        s.apply("ap1", table, T0);
        let site = s.site();
        let left: Vec<Outcome> = see(&site, PHONE, LEFT).iter().map(|v| v.2).collect();
        assert_eq!(left, [Outcome::Answered]);
        let mut right: Vec<(String, Outcome)> = see(&site, PHONE, RIGHT)
            .iter()
            .map(|v| (v.0.service.clone(), v.2))
            .collect();
        right.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            right,
            [
                (AIRPLAY.into(), Outcome::Missed),
                (RAOP.into(), Outcome::Known)
            ]
        );
        // One the lists did not hold.
        let mut s2 = Services::default();
        let mut many = pair_table();
        (many.queries[0].missed_by, many.queries[0].unlisted) = (vec![], 3);
        s2.apply("ap1", many, T0);
        assert_eq!(see(&s2.site(), PHONE, RIGHT)[0].2, Outcome::Unlisted);
        // One on none of the lists, which hold them all.
        many = pair_table();
        many.queries[0].missed_by = vec![];
        s2.apply("ap1", many, T0);
        assert_eq!(see(&s2.site(), PHONE, RIGHT)[0].2, Outcome::Unclear);
        let none: Vec<Outcome> = see(&site, LEFT, RIGHT).iter().map(|v| v.2).collect();
        assert!(none.iter().all(|o| *o == Outcome::NotAsked));
    }

    struct Names;

    impl Look for Names {
        fn name(&self, mac: &[u8; 6]) -> Option<String> {
            (*mac == PHONE).then(|| "Phone".into())
        }

        fn band(&self, _: &str, port: &str) -> Option<&'static str> {
            port.starts_with("wlan5").then_some("5")
        }
    }

    #[test]
    fn the_view_names_groups_and_relations() {
        let mut s = Services::default();
        let mut table = pair_table();
        table.devices.push(device([2, 0, 0, 0, 0, 9], false, BOOT));
        s.apply("ap1", table, T0);
        let v = view(&s, None, None, &Names, T0);
        assert_eq!(v["devices"].as_array().unwrap().len(), 4);
        let phone = &v["devices"][0];
        assert_eq!(
            (phone["name"].as_str(), phone["band"].as_str()),
            (Some("Phone"), Some("5"))
        );
        assert_eq!(phone["queries"][0]["missed_by"][0], "02:00:00:00:00:03");
        let group = &v["groups"][0];
        assert_eq!(
            (group["gid"].as_str(), group["name"].as_str()),
            (Some("G"), Some("Room"))
        );
        assert_eq!(group["members"][0]["leader"], true);
        assert_eq!(group["members"][0]["label"], "Left");
        assert_eq!(v["services"][0]["asked_by"][0], "02:00:00:00:00:01");
        assert_eq!(v["aps"]["ap1"]["devices"], 4);
        // One device: it and those it relates to, not the bystander.
        let v = view(&s, None, Some(RIGHT), &Names, T0);
        let macs: Vec<&str> = v["devices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["mac"].as_str().unwrap())
            .collect();
        assert_eq!(macs, ["02:00:00:00:00:01", "02:00:00:00:00:03"]);
        // One AP's own table; an AP without one shows nothing.
        assert_eq!(
            view(&s, Some("ap1"), None, &Names, T0)["devices"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert!(
            view(&s, Some("ap2"), None, &Names, T0)["devices"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_pair_without_a_gid_is_grouped_by_its_tsid() {
        let mut s = Services::default();
        let mut table = pair_table();
        for o in &mut table.offers {
            o.txt = vec![("tsid".into(), "T1".into()), ("igl".into(), "0".into())];
        }
        s.apply("ap1", table, T0);
        let v = view(&s, None, None, &Names, T0);
        assert_eq!(v["groups"][0]["tsid"], "T1");
        assert_eq!(v["groups"][0]["members"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn a_group_outlives_a_member_that_stops_answering_or_leaves() {
        let mut s = Services::default();
        s.apply("ap1", pair_table(), T0);
        let members = |s: &Services| {
            let v = view(s, None, None, &Names, T0 + 9000);
            (v["groups"][0]["members"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .map(|m| {
                    (
                        m["label"].as_str().unwrap().to_owned(),
                        m["status"].clone(),
                        m["since"].clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        // The right misses three in a row: silent since its first miss.
        let mut right = offer(RIGHT, "Right", "G", false);
        (right.missed, right.missed_in_row) = (3, 3);
        right.missed_ms = Some(BOOT + 1000);
        let delta = |r: Read| Read {
            now_ms: BOOT + 2000,
            ..r
        };
        s.apply(
            "ap1",
            delta(Read {
                offers: vec![right],
                ..Read::default()
            }),
            T0 + 2000,
        );
        assert_eq!(
            members(&s),
            [
                ("Left".into(), json!("answering"), Value::Null),
                ("Right".into(), json!("silent"), json!(T0 + 1000)),
            ]
        );
        // The left stops telling its group, the right leaves the AP: still
        // one group, the right gone from it.
        let mut left = offer(LEFT, "Left", "G", true);
        left.txt.retain(|(k, _)| k != "gid");
        let gone = Read {
            offers: vec![left],
            gone: vec![
                MdnsKey::Offer(RIGHT, format!("Right.{AIRPLAY}")),
                MdnsKey::Device(RIGHT),
            ],
            ..Read::default()
        };
        s.apply("ap1", delta(gone), T0 + 3000);
        assert_eq!(
            members(&s),
            [
                ("Left".into(), json!("answering"), Value::Null),
                ("Right".into(), json!("gone"), Value::Null),
            ]
        );
        // With the left gone too, the group is.
        let both = Read {
            gone: vec![MdnsKey::Device(LEFT)],
            ..Read::default()
        };
        s.apply("ap1", delta(both), T0 + 4000);
        assert!(members(&s).is_empty());
        assert!(s.members.is_empty());
    }

    /// Two APs hear a pair on the uplink; ap1, its home, counts misses that
    /// ap2 does not. ap2's own table shows ap2's counts, and a member only
    /// ap1 holds as ap1 has it.
    #[test]
    fn an_aps_own_view_of_a_group_is_of_its_own_counts() {
        let mut s = Services::default();
        let wired = |offers| {
            let devices = vec![device(LEFT, false, BOOT), device(RIGHT, false, BOOT)];
            full(devices, offers, vec![])
        };
        let mut right = offer(RIGHT, "Right", "G", false);
        (right.missed_in_row, right.missed_ms) = (3, Some(BOOT - 1000));
        let left = offer(LEFT, "Left", "G", true);
        s.apply("ap1", wired(vec![left.clone(), right.clone()]), T0);
        right.missed_ms = Some(BOOT - 5000);
        s.apply("ap2", wired(vec![right]), T0);
        assert_eq!(s.homes()[&RIGHT], "ap1");
        let members = |ap| {
            let v = view(&s, ap, None, &Names, T0);
            let ms = v["groups"][0]["members"].as_array().cloned().unwrap();
            let of = |m: &Value| (m["status"].clone(), m["since"].clone());
            ms.iter().map(of).collect::<Vec<_>>()
        };
        let answers = (json!("answering"), Value::Null);
        let since = (json!("silent"), json!(T0 - 1000));
        assert_eq!(members(None), [answers.clone(), since.clone()]);
        assert_eq!(members(Some("ap1")), [answers.clone(), since]);
        // Silent by ap2's counts too, which say not since when.
        assert_eq!(
            members(Some("ap2")),
            [answers, (json!("silent"), Value::Null)]
        );
    }

    fn nth(i: usize) -> [u8; 6] {
        [2, 9, 0, 0, (i >> 8) as u8, i as u8]
    }

    #[test]
    fn an_ap_cannot_hold_more_than_the_caps_and_what_did_not_fit_is_counted() {
        let mut s = Services::default();
        let devices = (0..MDNS_DEVICES + 5).map(|i| device(nth(i), true, BOOT));
        let offers = (0..MDNS_OFFERS + 3).map(|i| offer(nth(i), "Speaker", "G", false));
        let queries = (0..MDNS_QUERIES + 2).map(|i| browse(nth(i)));
        let mut read = full(devices.collect(), offers.collect(), queries.collect());
        read.evicted = 7;
        s.apply("ap1", read, T0);
        let t = s.ap("ap1").unwrap();
        let sizes = (t.devices.len(), t.offers.len(), t.queries.len());
        assert_eq!(sizes, (MDNS_DEVICES, MDNS_OFFERS, MDNS_QUERIES));
        assert_eq!(t.evicted, 7 + 5 + 3 + 2);
        // A whole table that fits takes nothing back from the count.
        s.apply("ap1", pair_table(), T0);
        assert_eq!(s.ap("ap1").unwrap().evicted, 10);
        // An entry it holds is changed even in a full table.
        let offers = (0..MDNS_OFFERS).map(|i| offer(nth(i), "Speaker", "G", false));
        s.apply("ap1", full(vec![], offers.collect(), vec![]), T0);
        let mut last = offer(nth(MDNS_OFFERS - 1), "Speaker", "G", false);
        last.port = 1;
        let key = (last.mac, last.instance.clone());
        let delta = Read {
            now_ms: BOOT,
            offers: vec![last],
            ..Read::default()
        };
        s.apply("ap1", delta, T0);
        assert_eq!(s.ap("ap1").unwrap().offers[&key].port, 1);
    }

    /// More members of one group than the APs' tables hold: the ones heard
    /// now all stay, and of those gone the ones heard last.
    #[test]
    fn a_groups_members_are_bounded_and_the_present_ones_stay() {
        let mut s = Services::default();
        let table = |range: std::ops::Range<usize>| {
            let at = |i: usize| nth(i / 4);
            let devices = range.clone().step_by(4).map(|i| device(at(i), true, BOOT));
            let offers = range.map(|i| offer(at(i), &format!("S{i:03}"), "G", false));
            full(devices.collect(), offers.collect(), vec![])
        };
        s.apply("ap1", table(400..600), T0);
        s.apply("ap1", table(200..400), T0 + 1000);
        s.apply("ap1", table(0..200), T0 + 2000);
        assert_eq!(s.members.len(), MDNS_OFFERS);
        let since = |t| s.members.values().filter(|m| m.seen_ms == T0 + t).count();
        assert_eq!((since(2000), since(1000)), (200, MDNS_OFFERS - 200));
    }

    #[test]
    fn an_instance_reads_as_its_first_label() {
        assert_eq!(
            instance_label("Living Room._airplay._tcp.local"),
            "Living Room"
        );
        assert_eq!(instance_label("a\\.b\\\\c._raop._tcp.local"), "a.b\\c");
    }
}
