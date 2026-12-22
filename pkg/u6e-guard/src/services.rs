//! What the guards read of the mDNS the bridges carry (`mdns`), as one
//! bounded table: the devices heard, the services they offer and the queries
//! they send. The README's "The mDNS table" says what is kept of each and
//! how a query's one-second window tells whether a device answers what it
//! offers; the types of `u6e_proto::msg` say it field by field.
//!
//! Messages are taken at most [`RATE`] a second, in bursts of [`BURST`]; the
//! rest are counted and dropped, so a client flooding mDNS costs the guards'
//! thread a bounded share of a core whatever it sends. A new device, offer
//! or query takes the place of the least recently heard one at its cap; a
//! query past the open windows, or past the askers of one, goes unwatched; a
//! window whose lists of names fill up counts no miss. Each change numbers a
//! generation; a reader gets the entries changed since its last and those
//! forgotten since, from a log of the last [`GONE`], or the whole table when
//! it is further behind.
//!
//! The maps are ordered, so the same traffic always gives the same table.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use u6e_proto::msg::{
    MDNS_ADDRS, MDNS_DEVICES, MDNS_LISTED, MDNS_OFFERS, MDNS_QUERIES, MdnsAddr, MdnsDevice,
    MdnsKey, MdnsOffer, MdnsQuery, Services, Withdrawn,
};

use crate::mdns::{self, Data, Kind, Message, Section};
use crate::ports::Port;

/// The most offers and queries one device holds: an eighth of either table,
/// so that no one device pushes the others' out.
pub const PER_DEVICE: usize = 32;
/// The windows open at once: more names than the devices of an AP ask for in
/// one second.
pub const WINDOWS: usize = 64;
/// The names a window notes as answers, and as known (its own and the
/// instances of its service type): as many as one device may offer.
pub const WINDOW_KEYS: usize = PER_DEVICE;
/// The queries a window tells what came of it: a query's lists name as many
/// devices.
const ASKERS: usize = MDNS_LISTED;
/// How long a window waits for answers: responders answer a shared record
/// within 20–120 ms, or 400–500 ms after a truncated query.
pub const WINDOW_MS: u64 = 1000;
/// How long a device, a dead offer or a query is kept unheard: long enough
/// to look into what stopped answering, not to show what left for good.
pub const IDLE_MS: u64 = 3600 * 1000;
/// The forgotten entries logged for readers: a whole table of offers at
/// once, between two reads of the agent's.
pub const GONE: usize = 256;
/// The messages taken a second, and in a burst: an AP's VLANs carry about
/// one a second, a device waking a few dozen at once.
pub const RATE: u64 = 40;
pub const BURST: u64 = 200;

struct Device {
    wire: MdnsDevice,
    changed: u64,
}

struct Offer {
    wire: MdnsOffer,
    changed: u64,
    service: u64,
}

impl Offer {
    /// When it was last heard of.
    fn active(&self) -> u64 {
        self.wire
            .announced_ms
            .max(self.wire.answered_ms.unwrap_or(0))
    }
}

struct Query {
    wire: MdnsQuery,
    changed: u64,
}

/// A query a window tells what came of it.
struct Asker {
    mac: [u8; 6],
    qtype: u16,
    /// It asked for a unicast answer each time.
    unicast: bool,
    /// It listed known answers.
    knows: bool,
}

/// One question name's window.
struct Window {
    name: u64,
    deadline: u64,
    /// Every question that joined asked for a unicast answer.
    unicast: bool,
    askers: Vec<Asker>,
    /// The names response records gave within the window (their owners and
    /// the instances PTR records point to), and those the askers listed as
    /// known.
    answered: Vec<u64>,
    known: Vec<u64>,
    /// A name did not fit in those lists: whoever it was may have answered,
    /// so no miss is counted.
    overflowed: bool,
}

/// Whether a query is its asker's first for the name and type in the window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    First,
    Again,
}

type OfferKey = ([u8; 6], u64);
type QueryKey = ([u8; 6], u64, u16);

#[derive(Default)]
pub struct Table {
    devices: BTreeMap<[u8; 6], Device>,
    offers: BTreeMap<OfferKey, Offer>,
    queries: BTreeMap<QueryKey, Query>,
    windows: Vec<Window>,
    generation: u64,
    gone: VecDeque<(u64, MdnsKey)>,
    /// A reader from a generation before this may have missed a forgotten
    /// entry the log no longer holds.
    floor: u64,
    packets: u64,
    malformed: u64,
    evicted: u64,
    limited: u64,
    /// The messages' allowance used and not yet given back, in thousandths
    /// of a message, and when it was last given back.
    spent: u64,
    spent_at: u64,
}

/// Adds `v` to `list` unless it holds it; false when it is full.
fn push_unique<T: PartialEq>(list: &mut Vec<T>, v: T, cap: usize) -> bool {
    if list.contains(&v) {
        return true;
    }
    if list.len() < cap {
        list.push(v);
        return true;
    }
    false
}

/// What must go from `map` before `src` adds an entry: the least recently
/// `active` of its own (`owner`) when it holds [`PER_DEVICE`], else of all
/// at `cap`.
fn victim<K: Copy, V>(
    map: &BTreeMap<K, V>,
    cap: usize,
    src: [u8; 6],
    owner: impl Fn(&K) -> [u8; 6],
    active: impl Fn(&V) -> u64,
) -> Option<K> {
    let own = || map.iter().filter(|(k, _)| owner(k) == src);
    let oldest = if own().count() >= PER_DEVICE {
        own().min_by_key(|(_, v)| active(v))
    } else if map.len() >= cap {
        map.iter().min_by_key(|(_, v)| active(v))
    } else {
        None
    };
    oldest.map(|(k, _)| *k)
}

impl Table {
    fn bump(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    fn forget(&mut self, key: MdnsKey) {
        let g = self.bump();
        self.gone.push_back((g, key));
        if self.gone.len() > GONE
            && let Some((g, _)) = self.gone.pop_front()
        {
            self.floor = g;
        }
    }

    /// Takes one mDNS message `payload`, sent by `src` and read on `port`,
    /// `direct` when it was sent unicast or from another port than 5353, at
    /// `now` (the boot clock, in milliseconds).
    pub fn take(&mut self, port: &Port, src: [u8; 6], payload: &[u8], direct: bool, now: u64) {
        self.close(now);
        self.packets += 1;
        let back = now.saturating_sub(self.spent_at) * RATE;
        (self.spent, self.spent_at) = (self.spent.saturating_sub(back), now);
        if self.spent + 1000 > BURST * 1000 {
            self.limited += 1;
            return;
        }
        self.spent += 1000;
        let Some(m) = mdns::parse(payload) else {
            self.malformed += 1;
            return;
        };
        if !m.complete {
            self.malformed += 1;
        }
        self.touch(port, src, m.response, now);
        if m.response {
            self.response(src, &m, payload, now);
        } else if !m.is_probe() {
            self.query(src, &m, payload, direct, now);
        }
    }

    /// The device `src`, made if it is new, heard now.
    fn touch(&mut self, port: &Port, src: [u8; 6], response: bool, now: u64) {
        if !self.devices.contains_key(&src) && self.devices.len() >= MDNS_DEVICES {
            let oldest = self.devices.values().min_by_key(|d| d.wire.last_ms);
            if let Some(mac) = oldest.map(|d| d.wire.mac) {
                self.evicted += self.drop_device(mac);
            }
        }
        let g = self.bump();
        let d = self.devices.entry(src).or_insert_with(|| Device {
            wire: MdnsDevice {
                mac: src,
                port: String::new(),
                vlan: 0,
                wifi: false,
                host: String::new(),
                addrs: Vec::new(),
                first_ms: now,
                last_ms: now,
                queries: 0,
                responses: 0,
            },
            changed: g,
        });
        let w = &mut d.wire;
        w.port.clone_from(&port.name);
        (w.vlan, w.wifi, w.last_ms) = (port.vlan, port.wifi, now);
        if response {
            w.responses = w.responses.saturating_add(1);
        } else {
            w.queries = w.queries.saturating_add(1);
        }
        d.changed = g;
    }

    /// Forgets device `mac` and what it offers and asks; how many entries
    /// that was.
    fn drop_device(&mut self, mac: [u8; 6]) -> u64 {
        self.devices.remove(&mac);
        self.forget(MdnsKey::Device(mac));
        let offers: Vec<OfferKey> = self.offers.keys().filter(|k| k.0 == mac).copied().collect();
        let queries: Vec<QueryKey> = self
            .queries
            .keys()
            .filter(|k| k.0 == mac)
            .copied()
            .collect();
        let n = 1 + offers.len() + queries.len();
        offers.into_iter().for_each(|k| self.drop_offer(k));
        queries.into_iter().for_each(|k| self.drop_query(k));
        n as u64
    }

    fn drop_offer(&mut self, k: OfferKey) {
        if let Some(o) = self.offers.remove(&k) {
            self.forget(MdnsKey::Offer(k.0, o.wire.instance));
        }
    }

    fn drop_query(&mut self, k: QueryKey) {
        if let Some(q) = self.queries.remove(&k) {
            self.forget(MdnsKey::Query(k.0, q.wire.name, k.2));
        }
    }

    /// The offer of `src` for `name` of message `msg`, which a record of
    /// `ttl` names, made if it is new; none when `name` is no instance, or
    /// for a goodbye (TTL 0) to one not held.
    fn offer(
        &mut self,
        src: [u8; 6],
        name: &mdns::Name,
        msg: &[u8],
        ttl: u32,
        now: u64,
    ) -> Option<&mut Offer> {
        let (service, service_text) = (name.service?, name.service_text(msg)?);
        let key = (src, name.key);
        if !self.offers.contains_key(&key) {
            if ttl == 0 {
                return None;
            }
            if let Some(k) = victim(&self.offers, MDNS_OFFERS, src, |k| k.0, Offer::active) {
                self.drop_offer(k);
                self.evicted += 1;
            }
        }
        let g = self.bump();
        let o = self.offers.entry(key).or_insert_with(|| Offer {
            wire: MdnsOffer {
                mac: src,
                instance: name.text(msg),
                service: service_text,
                target: String::new(),
                port: 0,
                txt: Vec::new(),
                first_ms: now,
                ttl_s: 0,
                announced_ms: now,
                withdrawn: None,
                answered: 0,
                missed: 0,
                missed_in_row: 0,
                answered_ms: None,
                missed_ms: None,
                missed_by: None,
            },
            changed: g,
            service,
        });
        o.changed = g;
        Some(o)
    }

    fn response(&mut self, src: [u8; 6], m: &Message, msg: &[u8], now: u64) {
        for r in &m.records {
            match &r.data {
                Data::Ptr(instance)
                    if r.name.kind == Kind::Service && instance.service == Some(r.name.key) =>
                {
                    if let Some(o) = self.offer(src, instance, msg, r.ttl, now) {
                        announce(&mut o.wire, r.ttl, now);
                    }
                }
                Data::Srv { port, target } => {
                    if let Some(o) = self.offer(src, &r.name, msg, r.ttl, now) {
                        let target = target.text(msg);
                        // A goodbye of another target is of an SRV record
                        // the offer no longer has.
                        let same = o.wire.target.is_empty()
                            || (o.wire.target == target && o.wire.port == *port);
                        if r.ttl > 0 || same {
                            announce(&mut o.wire, r.ttl, now);
                        }
                        if r.ttl > 0 {
                            (o.wire.port, o.wire.target) = (*port, target);
                        }
                    }
                }
                // A TXT record's goodbye alone withdraws nothing.
                Data::Txt(txt) if r.ttl > 0 => {
                    if let Some(o) = self.offer(src, &r.name, msg, r.ttl, now) {
                        announce(&mut o.wire, r.ttl, now);
                        o.wire.txt.clone_from(txt);
                    }
                }
                Data::A(a) => self.address(src, &r.name, msg, (*a).into(), r.ttl, now),
                Data::Aaaa(a) => self.address(src, &r.name, msg, (*a).into(), r.ttl, now),
                _ => {}
            }
            // What answers each window: its own name, and an instance of
            // its service type.
            for w in &mut self.windows {
                let mut kept = true;
                if r.name.key == w.name {
                    kept &= push_unique(&mut w.answered, w.name, WINDOW_KEYS);
                    if let Data::Ptr(instance) = &r.data {
                        kept &= push_unique(&mut w.answered, instance.key, WINDOW_KEYS);
                    }
                } else if r.name.service == Some(w.name) {
                    kept &= push_unique(&mut w.answered, r.name.key, WINDOW_KEYS);
                }
                w.overflowed |= !kept;
            }
        }
    }

    /// `src`'s address record of `host` (of message `msg`) for `ip`, of TTL
    /// `ttl` (0, a goodbye), at `now`: the newest first, the least recently
    /// sent dropped for room.
    fn address(
        &mut self,
        src: [u8; 6],
        host: &mdns::Name,
        msg: &[u8],
        ip: IpAddr,
        ttl: u32,
        now: u64,
    ) {
        if host.kind != Kind::Other || !host.local {
            return;
        }
        let g = self.bump();
        let Some(d) = self.devices.get_mut(&src) else {
            return;
        };
        let w = &mut d.wire;
        w.host = host.text(msg);
        w.addrs.retain(|a| a.ip != ip);
        let a = MdnsAddr {
            ip,
            ttl_s: ttl,
            at_ms: now,
        };
        w.addrs.insert(0, a);
        w.addrs.truncate(MDNS_ADDRS);
        d.changed = g;
    }

    fn query(&mut self, src: [u8; 6], m: &Message, msg: &[u8], direct: bool, now: u64) {
        let answers: Vec<&mdns::Record> = (m.records.iter())
            .filter(|r| r.section == Section::Answer)
            .collect();
        for q in &m.questions {
            // The known answers for this name: the instances its PTR
            // records point to, or the name itself.
            let known: Vec<u64> = (answers.iter())
                .filter(|r| r.name.key == q.name.key)
                .map(|r| match &r.data {
                    Data::Ptr(instance) => instance.key,
                    _ => r.name.key,
                })
                .collect();
            // An answer to a direct query goes back to it alone, which
            // the host may never see, as a QU question's may not.
            let unicast = q.unicast || direct;
            let watched = self.window(src, q.name.key, q.qtype, unicast, &known, now);
            let key = (src, q.name.key, q.qtype);
            if !self.queries.contains_key(&key)
                && let Some(k) = victim(
                    &self.queries,
                    MDNS_QUERIES,
                    src,
                    |k| k.0,
                    |q| q.wire.last_ms,
                )
            {
                self.drop_query(k);
                self.evicted += 1;
            }
            let g = self.bump();
            let entry = self.queries.entry(key).or_insert_with(|| Query {
                wire: MdnsQuery {
                    mac: src,
                    name: q.name.text(msg),
                    qtype: q.qtype,
                    unicast,
                    count: 0,
                    last_ms: now,
                    answered_by: Vec::new(),
                    missed_by: Vec::new(),
                    known: Vec::new(),
                    unlisted: 0,
                    unanswered: 0,
                },
                changed: g,
            });
            let w = &mut entry.wire;
            // The IPv6 copy of a query, or its repeat in the window, is
            // the same query.
            if watched != Some(Asked::Again) {
                w.count = w.count.saturating_add(1);
            }
            if watched.is_none() {
                // What came of an earlier one says nothing of this one.
                (w.answered_by, w.missed_by, w.known) = Default::default();
                w.unlisted = 0;
            }
            (w.unicast, w.last_ms) = (unicast, now);
            entry.changed = g;
        }
    }

    /// Opens the window of `name`, or joins it, as `src` asking for
    /// `qtype` (an answer it may not see when `unicast`) with `known`
    /// answers. With every window taken, or as many askers in it as it
    /// holds, the query goes unwatched, counted as evicted: `None`.
    fn window(
        &mut self,
        src: [u8; 6],
        name: u64,
        qtype: u16,
        unicast: bool,
        known: &[u64],
        now: u64,
    ) -> Option<Asked> {
        let at = match self.windows.iter().position(|w| w.name == name) {
            Some(at) => at,
            None if self.windows.len() < WINDOWS => {
                self.windows.push(Window {
                    name,
                    deadline: now + WINDOW_MS,
                    unicast: true,
                    askers: Vec::new(),
                    answered: Vec::new(),
                    known: Vec::new(),
                    overflowed: false,
                });
                self.windows.len() - 1
            }
            None => {
                self.evicted += 1;
                return None;
            }
        };
        let w = &mut self.windows[at];
        w.unicast &= unicast;
        for k in known {
            w.overflowed |= !push_unique(&mut w.known, *k, WINDOW_KEYS);
        }
        let same = |a: &&mut Asker| a.mac == src && a.qtype == qtype;
        if let Some(a) = w.askers.iter_mut().find(same) {
            a.unicast &= unicast;
            a.knows |= !known.is_empty();
            return Some(Asked::Again);
        }
        if w.askers.len() == ASKERS {
            self.evicted += 1;
            return None;
        }
        w.askers.push(Asker {
            mac: src,
            qtype,
            unicast,
            knows: !known.is_empty(),
        });
        Some(Asked::First)
    }

    /// Closes the windows past their deadline at `now`.
    fn close(&mut self, now: u64) {
        while let Some(at) = self.windows.iter().position(|w| w.deadline <= now) {
            let w = self.windows.swap_remove(at);
            self.settle(&w, now);
        }
    }

    /// Counts what each offer the window asked for did, and tells its
    /// askers: a live one answered, was known or missed; an unconfirmed one
    /// that did not answer is withdrawn.
    fn settle(&mut self, w: &Window, now: u64) {
        let (mut answered, mut missed, mut known) =
            (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let g = self.bump();
        // An answer to who asked for a unicast one may have gone unheard.
        let asker = w.askers.iter().find(|a| !a.unicast).map(|a| a.mac);
        let asked = self
            .offers
            .iter_mut()
            .filter(|(k, o)| (o.service == w.name || k.1 == w.name) && o.wire.withdrawn.is_none());
        for ((mac, instance), o) in asked {
            if w.answered.contains(instance) {
                o.wire.answered = o.wire.answered.saturating_add(1);
                (o.wire.missed_in_row, o.wire.answered_ms) = (0, Some(now));
                answered.insert(*mac);
            } else if w.known.contains(instance) {
                known.insert(*mac);
                continue;
            } else if w.unicast || w.overflowed {
                continue;
            } else if !o.wire.live(now) {
                o.wire.withdrawn = Some(Withdrawn::Unanswered);
            } else {
                o.wire.missed = o.wire.missed.saturating_add(1);
                o.wire.missed_in_row = o.wire.missed_in_row.saturating_add(1);
                (o.wire.missed_ms, o.wire.missed_by) = (Some(now), asker);
                missed.insert(*mac);
            }
            o.changed = g;
        }
        let mut unlisted = 0;
        let mut list = |macs: BTreeSet<[u8; 6]>| -> Vec<[u8; 6]> {
            unlisted += macs.len().saturating_sub(MDNS_LISTED) as u16;
            macs.into_iter().take(MDNS_LISTED).collect()
        };
        let (answered, missed, known) = (list(answered), list(missed), list(known));
        let silent = !w.answered.contains(&w.name) && !w.overflowed;
        for a in &w.askers {
            let Some(q) = self.queries.get_mut(&(a.mac, w.name, a.qtype)) else {
                continue;
            };
            q.wire.answered_by.clone_from(&answered);
            q.wire.missed_by.clone_from(&missed);
            q.wire.known.clone_from(&known);
            q.wire.unlisted = unlisted;
            if silent && !a.knows && !a.unicast {
                q.wire.unanswered = q.wire.unanswered.saturating_add(1);
            }
            q.changed = g;
        }
    }

    /// Closes what is due and forgets what idled past [`IDLE_MS`] at `now`.
    pub fn expire(&mut self, now: u64) {
        self.close(now);
        let idle = |t: u64| now.saturating_sub(t) > IDLE_MS;
        let offers: Vec<OfferKey> = self
            .offers
            .iter()
            .filter(|(_, o)| !o.wire.live(now) && idle(o.active()))
            .map(|(k, _)| *k)
            .collect();
        offers.into_iter().for_each(|k| self.drop_offer(k));
        let queries: Vec<QueryKey> = self
            .queries
            .iter()
            .filter(|(_, q)| idle(q.wire.last_ms))
            .map(|(k, _)| *k)
            .collect();
        queries.into_iter().for_each(|k| self.drop_query(k));
        let offering = |mac: [u8; 6]| {
            self.offers
                .iter()
                .any(|(k, o)| k.0 == mac && o.wire.live(now))
        };
        let devices: Vec<[u8; 6]> = self
            .devices
            .values()
            .filter(|d| idle(d.wire.last_ms) && !offering(d.wire.mac))
            .map(|d| d.wire.mac)
            .collect();
        for mac in devices {
            self.drop_device(mac);
        }
    }

    /// The generation reached and what changed after `since`, or the whole
    /// table without one or when the log of what was forgotten no longer
    /// reaches back to it.
    pub fn read(&mut self, since: Option<u64>, now: u64) -> (u64, Services) {
        self.expire(now);
        let after = since.filter(|s| *s >= self.floor && *s <= self.generation);
        let newer = |changed: u64| after.is_none_or(|s| changed > s);
        let devices: Vec<MdnsDevice> = (self.devices.values())
            .filter(|d| newer(d.changed))
            .map(|d| d.wire.clone())
            .collect();
        let mut offers: Vec<MdnsOffer> = (self.offers.values())
            .filter(|o| newer(o.changed))
            .map(|o| o.wire.clone())
            .collect();
        let mut queries: Vec<MdnsQuery> = (self.queries.values())
            .filter(|q| newer(q.changed))
            .map(|q| q.wire.clone())
            .collect();
        offers.sort_by(|a, b| (a.mac, &a.instance).cmp(&(b.mac, &b.instance)));
        queries.sort_by(|a, b| (a.mac, &a.name, a.qtype).cmp(&(b.mac, &b.name, b.qtype)));
        let gone = match after {
            Some(s) => self
                .gone
                .iter()
                .filter(|(g, _)| *g > s)
                .map(|(_, k)| k.clone())
                .collect(),
            None => Vec::new(),
        };
        let read = Services {
            full: after.is_none(),
            now_ms: now,
            devices,
            offers,
            queries,
            gone,
            packets: self.packets,
            malformed: self.malformed,
            evicted: self.evicted,
            limited: self.limited,
        };
        (self.generation, read)
    }
}

/// An offer announced or answered by a record of `ttl`, which lives until the
/// latest expiry its records give (a PTR's 75 minutes outlast its SRV's 2),
/// or withdrawn by one of TTL 0 (a goodbye).
fn announce(o: &mut MdnsOffer, ttl: u32, now: u64) {
    if ttl == 0 {
        (o.announced_ms, o.withdrawn) = (now, Some(Withdrawn::Goodbye));
        return;
    }
    let held = match o.withdrawn {
        Some(_) => now,
        None => o.expires_ms(),
    };
    let until = held.max(now + u64::from(ttl) * 1000);
    o.ttl_s = u32::try_from((until - now) / 1000).unwrap_or(u32::MAX);
    (o.announced_ms, o.withdrawn) = (now, None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mdns::tests::{Builder, Rd, airplay_response, recorded};
    use crate::mdns::{A, PTR, SRV, TXT};

    const PHONE: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const LEFT: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const RIGHT: [u8; 6] = [2, 0, 0, 0, 0, 3];
    const AIRPLAY: &str = "_airplay._tcp.local";

    fn wifi() -> Port {
        Port {
            ifindex: 10,
            name: "wlan5.42".into(),
            vlan: 42,
            wifi: true,
        }
    }

    fn browse(service: &str, unicast: bool, known: &[&str]) -> Vec<u8> {
        let mut b = Builder::new(false);
        b.question(service, PTR, unicast);
        for k in known {
            b.record(1, service, PTR, 4500, Rd::Ptr(&format!("{k}.{service}")));
        }
        b.bytes()
    }

    /// The pair, each announcing its AirPlay service at 0.
    fn pair() -> Table {
        let mut s = Table::default();
        s.take(
            &wifi(),
            LEFT,
            &airplay_response("Left", "Left", &["gid=G", "igl=1"]),
            false,
            0,
        );
        s.take(
            &wifi(),
            RIGHT,
            &airplay_response("Right", "Right", &["gid=G", "igl=0"]),
            false,
            0,
        );
        s
    }

    fn offer(r: &Services, mac: [u8; 6]) -> &MdnsOffer {
        r.offers.iter().find(|o| o.mac == mac).unwrap()
    }

    fn query(r: &Services, mac: [u8; 6]) -> &MdnsQuery {
        r.queries.iter().find(|q| q.mac == mac).unwrap()
    }

    #[test]
    fn offers_come_from_their_records() {
        let mut s = pair();
        let (_, r) = s.read(None, 10);
        assert!(r.full);
        assert_eq!(r.devices.len(), 2);
        let left = offer(&r, LEFT);
        assert_eq!(left.instance, "Left._airplay._tcp.local");
        assert_eq!(left.service, AIRPLAY);
        assert_eq!((left.target.as_str(), left.port), ("Left.local", 7000));
        assert_eq!(
            left.txt,
            [("gid".into(), "G".into()), ("igl".into(), "1".into())]
        );
        assert_eq!((left.ttl_s, left.withdrawn), (4500, None));
        let d = r.devices.iter().find(|d| d.mac == LEFT).unwrap();
        assert_eq!(d.host, "Left.local");
        assert_eq!(d.addrs.len(), 2);
        assert_eq!(
            (d.port.as_str(), d.vlan, d.wifi, d.responses),
            ("wlan5.42", 42, true, 1)
        );
        // A goodbye withdraws it.
        let mut bye = Builder::new(true);
        bye.record(1, AIRPLAY, PTR, 0, Rd::Ptr("Left._airplay._tcp.local"));
        s.take(&wifi(), LEFT, &bye.bytes(), false, 20);
        let (_, r) = s.read(None, 30);
        assert_eq!(offer(&r, LEFT).withdrawn, Some(Withdrawn::Goodbye));
    }

    #[test]
    fn a_window_tells_who_answered_who_kept_quiet_and_who_missed() {
        let mut s = pair();
        // The phone browses, listing neither; only the left answers.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 100);
        s.take(
            &wifi(),
            LEFT,
            &airplay_response("Left", "Left", &[]),
            false,
            180,
        );
        let (_, r) = s.read(None, 1200);
        let q = query(&r, PHONE);
        assert_eq!(
            (q.count, q.answered_by.as_slice(), q.missed_by.as_slice()),
            (1, &[LEFT][..], &[RIGHT][..])
        );
        assert_eq!(q.unanswered, 0);
        let right = offer(&r, RIGHT);
        assert_eq!(
            (right.missed, right.missed_in_row, right.missed_by),
            (1, 1, Some(PHONE))
        );
        assert_eq!(
            (offer(&r, LEFT).answered, offer(&r, LEFT).answered_ms),
            (1, Some(1200))
        );
        // Two more misses in a row; then the right answers, which resets
        // the row.
        for t in [2000, 4000] {
            s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, t);
        }
        let (_, r) = s.read(None, 5100);
        assert_eq!(offer(&r, RIGHT).missed_in_row, 3);
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 6000);
        s.take(
            &wifi(),
            RIGHT,
            &airplay_response("Right", "Right", &[]),
            false,
            6100,
        );
        let (_, r) = s.read(None, 7100);
        assert_eq!(
            (offer(&r, RIGHT).missed, offer(&r, RIGHT).missed_in_row),
            (3, 0)
        );
        assert_eq!(query(&r, PHONE).count, 4);
    }

    #[test]
    fn a_known_answer_is_no_miss_nor_is_a_unicast_question() {
        let mut s = pair();
        s.take(
            &wifi(),
            PHONE,
            &browse(AIRPLAY, false, &["Left", "Right"]),
            false,
            100,
        );
        let (_, r) = s.read(None, 1200);
        let q = query(&r, PHONE);
        assert_eq!(q.known, [LEFT, RIGHT]);
        assert!(q.missed_by.is_empty() && q.unanswered == 0);
        // Unicast: nothing heard is no miss, and nothing unanswered.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, true, &[]), false, 2000);
        let (_, r) = s.read(None, 3100);
        assert_eq!(offer(&r, RIGHT).missed, 0);
        assert_eq!(query(&r, PHONE).unanswered, 0);
        // Asked from scratch and answered by nobody: unanswered.
        s.take(
            &wifi(),
            PHONE,
            &browse("_raop._tcp.local", false, &[]),
            false,
            4000,
        );
        let (_, r) = s.read(None, 5100);
        let raop = r
            .queries
            .iter()
            .find(|q| q.name == "_raop._tcp.local")
            .unwrap();
        assert_eq!(raop.unanswered, 1);
    }

    /// An instance's SRV record (TTL 120) and nothing else, at `t`.
    fn srv_only(target: &str, port: u16, ttl: u32) -> Vec<u8> {
        let mut b = Builder::new(true);
        let instance = format!("Left.{AIRPLAY}");
        b.record(1, &instance, SRV, ttl, Rd::Srv(port, target));
        b.bytes()
    }

    #[test]
    fn every_record_of_an_instance_extends_its_life() {
        let mut s = Table::default();
        s.take(&wifi(), LEFT, &srv_only("Left.local", 7000, 120), false, 0);
        let mut txt = Builder::new(true);
        txt.record(
            1,
            &format!("Left.{AIRPLAY}"),
            TXT,
            4500,
            Rd::Txt(&["model=M"]),
        );
        s.take(&wifi(), LEFT, &txt.bytes(), false, 0);
        let (_, r) = s.read(None, 200_000);
        assert_eq!(
            (offer(&r, LEFT).ttl_s, offer(&r, LEFT).withdrawn),
            (4500, None)
        );
    }

    #[test]
    fn a_lapse_is_unconfirmed_until_a_query_goes_unanswered() {
        let mut s = Table::default();
        s.take(&wifi(), LEFT, &srv_only("Left.local", 7000, 120), false, 0);
        // Nobody asks: past its TTL it is unconfirmed, not withdrawn.
        let (_, r) = s.read(None, 121_000);
        assert_eq!(offer(&r, LEFT).withdrawn, None);
        // A browse it does not answer withdraws it, and is no miss.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 130_000);
        let (_, r) = s.read(None, 131_100);
        let o = offer(&r, LEFT);
        assert_eq!((o.withdrawn, o.missed), (Some(Withdrawn::Unanswered), 0));
        // It announces again: back.
        s.take(
            &wifi(),
            LEFT,
            &srv_only("Left.local", 7000, 120),
            false,
            140_000,
        );
        let (_, r) = s.read(None, 141_000);
        assert_eq!(offer(&r, LEFT).withdrawn, None);
    }

    #[test]
    fn a_goodbye_of_another_target_withdraws_nothing() {
        let mut s = Table::default();
        s.take(&wifi(), LEFT, &srv_only("Left.local", 7000, 120), false, 0);
        s.take(&wifi(), LEFT, &srv_only("Old.local", 7001, 0), false, 1000);
        let (_, r) = s.read(None, 1000);
        assert_eq!(offer(&r, LEFT).withdrawn, None);
        s.take(&wifi(), LEFT, &srv_only("Left.local", 7000, 0), false, 2000);
        let (_, r) = s.read(None, 2000);
        assert_eq!(offer(&r, LEFT).withdrawn, Some(Withdrawn::Goodbye));
    }

    /// Each device once, however many offers of the type it holds: the
    /// first of them by address, and how many more there are.
    #[test]
    fn a_query_lists_the_first_devices_and_counts_the_rest() {
        let mut s = Table::default();
        let mac = |i| [2, 1, 0, 0, 0, i];
        for i in (0..MDNS_LISTED as u8 + 4).rev() {
            for n in ["a", "b"] {
                let msg = airplay_response(&format!("S{i}{n}"), &format!("s{i}"), &[]);
                s.take(&wifi(), mac(i), &msg, false, 0);
            }
        }
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 1000);
        let (_, r) = s.read(None, 2100);
        let q = query(&r, PHONE);
        let first: Vec<_> = (0..MDNS_LISTED as u8).map(mac).collect();
        assert_eq!((&q.missed_by, q.unlisted), (&first, 4));
    }

    /// A query a full window does not hold: counted, its earlier lists gone.
    #[test]
    fn an_unwatched_query_shows_no_earlier_answers() {
        let mut s = pair();
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 100);
        let (_, r) = s.read(None, 1200);
        assert_eq!(query(&r, PHONE).missed_by, [LEFT, RIGHT]);
        for i in 0..ASKERS as u8 {
            let mac = [2, 1, 0, 0, 0, i];
            s.take(&wifi(), mac, &browse(AIRPLAY, false, &[]), false, 2000);
        }
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 2001);
        let (_, r) = s.read(None, 3100);
        let q = query(&r, PHONE);
        assert_eq!((q.count, q.missed_by.len(), r.evicted), (2, 0, 1));
        assert_eq!(query(&r, [2, 1, 0, 0, 0, 0]).missed_by, [LEFT, RIGHT]);
    }

    /// Making room for a goodbye would drop an offer still announced.
    #[test]
    fn a_goodbye_to_an_offer_not_held_changes_nothing() {
        let mut s = Table::default();
        let ptr = |i: usize, ttl| {
            let mut b = Builder::new(true);
            b.record(1, AIRPLAY, PTR, ttl, Rd::Ptr(&format!("I{i}.{AIRPLAY}")));
            b.bytes()
        };
        for i in 0..PER_DEVICE {
            s.take(&wifi(), LEFT, &ptr(i, 4500), false, 0);
        }
        s.take(&wifi(), LEFT, &ptr(PER_DEVICE, 0), false, 1);
        let (_, r) = s.read(None, 2);
        assert_eq!((r.offers.len(), r.evicted), (PER_DEVICE, 0));
        assert!(r.offers.iter().all(|o| o.withdrawn.is_none()));
    }

    #[test]
    fn the_whole_table_at_its_caps_fits_well_within_a_frame() {
        use std::net::{IpAddr, Ipv6Addr};
        use u6e_proto::frame::{MAX_FRAME, write_frame};
        // Every name at its longest, every list full: what the caps allow.
        let name = || "x".repeat(mdns::TEXT_MAX);
        let macs = vec![[0xff; 6]; MDNS_LISTED];
        let device = MdnsDevice {
            mac: [0xff; 6],
            port: "x".repeat(15),
            vlan: u16::MAX,
            wifi: true,
            host: name(),
            addrs: vec![
                MdnsAddr {
                    ip: IpAddr::V6(Ipv6Addr::from([0xff; 16])),
                    ttl_s: u32::MAX,
                    at_ms: u64::MAX,
                };
                MDNS_ADDRS
            ],
            first_ms: u64::MAX,
            last_ms: u64::MAX,
            queries: u32::MAX,
            responses: u32::MAX,
        };
        let offer = MdnsOffer {
            mac: [0xff; 6],
            instance: name(),
            service: name(),
            target: name(),
            port: u16::MAX,
            txt: mdns::TXT_KEYS
                .iter()
                .map(|k| ((*k).to_owned(), "x".repeat(mdns::TXT_VALUE_MAX)))
                .collect(),
            first_ms: u64::MAX,
            ttl_s: u32::MAX,
            announced_ms: u64::MAX,
            withdrawn: Some(Withdrawn::Unanswered),
            answered: u32::MAX,
            missed: u32::MAX,
            missed_in_row: u16::MAX,
            answered_ms: Some(u64::MAX),
            missed_ms: Some(u64::MAX),
            missed_by: Some([0xff; 6]),
        };
        let query = MdnsQuery {
            mac: [0xff; 6],
            name: name(),
            qtype: u16::MAX,
            unicast: true,
            count: u32::MAX,
            last_ms: u64::MAX,
            answered_by: macs.clone(),
            missed_by: macs.clone(),
            known: macs,
            unlisted: u16::MAX,
            unanswered: u32::MAX,
        };
        let worst = Services {
            full: true,
            now_ms: u64::MAX,
            devices: vec![device; MDNS_DEVICES],
            offers: vec![offer; MDNS_OFFERS],
            queries: vec![query; MDNS_QUERIES],
            gone: vec![MdnsKey::Query([0xff; 6], name(), u16::MAX); GONE],
            packets: u64::MAX,
            malformed: u64::MAX,
            evicted: u64::MAX,
            limited: u64::MAX,
        };
        let mut frame = Vec::new();
        write_frame(&mut frame, &worst).unwrap();
        eprintln!("the largest reply: {} bytes", frame.len());
        assert!(
            frame.len() < MAX_FRAME as usize / 2,
            "{} bytes",
            frame.len()
        );
    }

    #[test]
    fn a_window_too_full_to_tell_counts_no_miss() {
        let mut s = Table::default();
        // 40 instances of one type, of two devices; the browse's answers
        // name them all, more than a window holds.
        let mut answers = Builder::new(true);
        for (mac, base) in [(LEFT, 0), (RIGHT, 20)] {
            let mut b = Builder::new(true);
            for i in base..base + 20 {
                let instance = format!("S{i}.{AIRPLAY}");
                b.record(1, AIRPLAY, PTR, 4500, Rd::Ptr(&instance));
                answers.record(1, AIRPLAY, PTR, 4500, Rd::Ptr(&instance));
            }
            s.take(&wifi(), mac, &b.bytes(), false, 0);
        }
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 1000);
        // A third device answers for them all, as a sleep proxy would.
        s.take(&wifi(), [2, 0, 0, 0, 0, 9], &answers.bytes(), false, 1100);
        let (_, r) = s.read(None, 2100);
        let owned = |m| r.offers.iter().filter(|o| o.mac == m).count();
        assert_eq!((owned(LEFT), owned(RIGHT)), (20, 20));
        assert!(r.offers.iter().all(|o| o.missed == 0), "{:?}", r.offers);
    }

    #[test]
    fn a_direct_query_is_no_miss() {
        let mut s = pair();
        // Sent unicast, or from another port: answers go back to it alone.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), true, 100);
        let (_, r) = s.read(None, 1200);
        assert_eq!(offer(&r, RIGHT).missed, 0);
        assert!(query(&r, PHONE).unicast && query(&r, PHONE).unanswered == 0);
        // A multicast query joining it is answered to all: that one was
        // missed, and went unanswered, not the direct one.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), true, 2000);
        s.take(&wifi(), LEFT, &browse(AIRPLAY, false, &[]), false, 2100);
        let (_, r) = s.read(None, 3200);
        let right = offer(&r, RIGHT);
        assert_eq!((right.missed, right.missed_by), (1, Some(LEFT)));
        assert_eq!(query(&r, PHONE).unanswered, 0);
        assert_eq!(query(&r, LEFT).unanswered, 1);
    }

    #[test]
    fn copies_and_probes_are_not_new_queries() {
        let mut s = pair();
        let q = browse(AIRPLAY, false, &[]);
        s.take(&wifi(), PHONE, &q, false, 100);
        s.take(&wifi(), PHONE, &q, false, 101);
        let mut probe = Builder::new(false);
        probe
            .question("Left._airplay._tcp.local", 255, true)
            .record(
                2,
                "Left._airplay._tcp.local",
                SRV,
                120,
                Rd::Srv(7000, "Left.local"),
            );
        s.take(&wifi(), LEFT, &probe.bytes(), false, 102);
        let (_, r) = s.read(None, 1200);
        assert_eq!(query(&r, PHONE).count, 1);
        assert!(r.queries.iter().all(|q| q.mac != LEFT));
        assert_eq!(
            r.devices.iter().find(|d| d.mac == PHONE).unwrap().queries,
            2
        );
    }

    #[test]
    fn a_dead_offer_is_not_missed_and_an_answer_for_it_counts() {
        let mut s = Table::default();
        let mut short = Builder::new(true);
        short.record(1, AIRPLAY, PTR, 2, Rd::Ptr("Left._airplay._tcp.local"));
        s.take(&wifi(), LEFT, &short.bytes(), false, 0);
        // Past its TTL by the time the window closes.
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 1500);
        let (_, r) = s.read(None, 2600);
        assert_eq!(offer(&r, LEFT).missed, 0);
        // Another device answering for it (a sleep proxy) answers it.
        s.take(&wifi(), LEFT, &short.bytes(), false, 3000);
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 3100);
        s.take(&wifi(), RIGHT, &short.bytes(), false, 3200);
        let (_, r) = s.read(None, 4200);
        assert_eq!(offer(&r, LEFT).answered, 1);
    }

    #[test]
    fn reads_carry_changes_and_what_went() {
        let mut s = pair();
        let (g, full) = s.read(None, 10);
        assert!(full.full && full.gone.is_empty());
        let (g2, none) = s.read(Some(g), 20);
        assert_eq!((g2, none.full), (g, false));
        assert!(none.devices.is_empty() && none.offers.is_empty() && none.queries.is_empty());
        s.take(&wifi(), PHONE, &browse(AIRPLAY, false, &[]), false, 100);
        let (g3, delta) = s.read(Some(g2), 1200);
        assert_eq!(
            delta.devices.iter().map(|d| d.mac).collect::<Vec<_>>(),
            [PHONE]
        );
        assert_eq!(delta.queries.len(), 1);
        // Both offers were settled: the right missed, the left too (it
        // did not answer).
        assert_eq!(delta.offers.len(), 2);
        // An hour later the phone and its query are forgotten; the pair's
        // offers live on (4500 s) and so do they.
        let later = 1200 + IDLE_MS + 1;
        let (_, gone) = s.read(Some(g3), later);
        assert_eq!(
            gone.gone,
            [
                MdnsKey::Query(PHONE, AIRPLAY.into(), PTR),
                MdnsKey::Device(PHONE)
            ]
        );
        // A place past the table's own gets it all.
        let (_, behind) = s.read(Some(g3 + 1000), later);
        assert!(behind.full);
    }

    #[test]
    fn a_gone_log_that_overflowed_makes_the_next_read_whole() {
        let mut s = Table::default();
        let (g, _) = s.read(None, 0);
        for i in 0..=GONE {
            let q = browse(&format!("_s{i}._tcp.local"), true, &[]);
            s.take(&wifi(), PHONE, &q, false, i as u64 * 1000);
        }
        let (_, r) = s.read(Some(g), IDLE_MS + 400_000);
        assert!(r.full && r.queries.is_empty() && r.devices.is_empty());
    }

    #[test]
    fn the_table_stays_within_its_caps() {
        let mut s = Table::default();
        // Devices: the least recently heard goes, with what it held.
        for i in 0..=MDNS_DEVICES as u64 {
            let mac = [2, 1, 0, 0, (i >> 8) as u8, i as u8];
            let msg = airplay_response(&format!("D{i}"), &format!("d{i}"), &[]);
            s.take(&wifi(), mac, &msg, false, i);
        }
        let (_, r) = s.read(None, 1000);
        assert_eq!(
            (r.devices.len(), r.offers.len()),
            (MDNS_DEVICES, MDNS_DEVICES)
        );
        assert!(r.devices.iter().all(|d| d.mac != [2, 1, 0, 0, 0, 0]));
        assert_eq!(r.evicted, 2);
        // One device's offers and queries.
        let mut s = Table::default();
        let mut b = Builder::new(true);
        for i in 0..PER_DEVICE + 5 {
            b.record(
                1,
                AIRPLAY,
                PTR,
                4500,
                Rd::Ptr(&format!("I{i}._airplay._tcp.local")),
            );
        }
        s.take(&wifi(), LEFT, &b.bytes(), false, 0);
        let mut q = Builder::new(false);
        for i in 0..PER_DEVICE + 5 {
            q.question(&format!("_s{i}._tcp.local"), PTR, false);
        }
        s.take(&wifi(), PHONE, &q.bytes(), false, 0);
        let (_, r) = s.read(None, 0);
        assert_eq!((r.offers.len(), r.queries.len()), (PER_DEVICE, PER_DEVICE));
        // Windows: one name too many finds none open.
        let mut s = Table::default();
        for (i, mac) in [PHONE, LEFT, RIGHT].into_iter().enumerate() {
            let mut q = Builder::new(false);
            for n in (0..WINDOWS + 1).skip(i * PER_DEVICE).take(PER_DEVICE) {
                q.question(&format!("n{n}.local"), A, false);
            }
            s.take(&wifi(), mac, &q.bytes(), false, 0);
        }
        assert_eq!((s.windows.len(), s.evicted), (WINDOWS, 1));
        assert_eq!(s.queries.len(), WINDOWS + 1);
        // Address records: the newest, each with its TTL and time;
        // one sent again moves to the front, and a goodbye stays as TTL 0.
        let mut s = Table::default();
        let mut b = Builder::new(true);
        for i in 0..MDNS_ADDRS as u8 + 2 {
            b.record(1, "h.local", A, 120, Rd::A([192, 0, 2, i]));
        }
        b.record(1, "h.local", TXT, 120, Rd::Txt(&[]));
        s.take(&wifi(), LEFT, &b.bytes(), false, 0);
        let mut b = Builder::new(true);
        b.record(1, "h.local", A, 4500, Rd::A([192, 0, 2, 9]));
        b.record(1, "h.local", A, 0, Rd::A([192, 0, 2, 4]));
        s.take(&wifi(), LEFT, &b.bytes(), false, 5);
        let (_, r) = s.read(None, 5);
        let d = &r.devices[0];
        let addrs: Vec<(String, u32, u64)> = (d.addrs.iter())
            .map(|a| (a.ip.to_string(), a.ttl_s, a.at_ms))
            .collect();
        assert_eq!(addrs.len(), MDNS_ADDRS);
        assert_eq!(
            addrs[..3],
            [
                ("192.0.2.4".into(), 0, 5),
                ("192.0.2.9".into(), 4500, 5),
                ("192.0.2.17".into(), 120, 0),
            ]
        );
        assert_eq!(addrs.last().unwrap().0, "192.0.2.2");
        assert_eq!(d.host, "h.local");
    }

    #[test]
    fn real_traffic_reads_whole() {
        let mut s = Table::default();
        let frames = recorded();
        let start = frames[0].0;
        for (ms, f) in &frames {
            let m = mdns::payload(f).unwrap();
            assert!(!m.direct);
            s.take(
                &wifi(),
                f[6..12].try_into().unwrap(),
                m.payload,
                m.direct,
                ms - start,
            );
            assert!(mdns::parse(m.payload).unwrap().complete);
        }
        let end = frames.last().unwrap().0 - start + WINDOW_MS;
        let (_, r) = s.read(None, end);
        assert_eq!((r.packets, r.malformed, r.evicted), (42, 0, 0));
        assert_eq!(r.devices.len(), 7);
        let services: std::collections::BTreeSet<&str> =
            r.offers.iter().map(|o| o.service.as_str()).collect();
        assert!(
            [
                "_companion-link._tcp.local",
                "_hap._tcp.local",
                "_raop._tcp.local",
                "_googlecast._tcp.local"
            ]
            .iter()
            .all(|s| services.contains(s)),
            "{services:?}"
        );
        // The HomeKit browse lists what it knows: their owners it has heard
        // are known, never missed.
        let hap = r
            .queries
            .iter()
            .find(|q| q.name == "_hap._tcp.local" && q.qtype == PTR)
            .unwrap();
        assert!(hap.missed_by.is_empty());
        // Each query and its IPv6 copy are one.
        assert!(r.queries.iter().all(|q| q.count <= 2), "{:?}", r.queries);
        // Reverse names give no offer; host names give addresses.
        assert!(r.offers.iter().all(|o| !o.instance.ends_with(".arpa")));
        assert!(
            r.devices
                .iter()
                .any(|d| !d.addrs.is_empty() && d.host.ends_with(".local"))
        );
    }

    #[test]
    fn a_flood_is_cut_to_the_rate() {
        let msg = browse(AIRPLAY, false, &[]);
        let mut s = Table::default();
        // A burst at once: the first BURST are taken.
        for _ in 0..BURST + 50 {
            s.take(&wifi(), PHONE, &msg, false, 1000);
        }
        assert_eq!((s.packets, s.limited), (BURST + 50, 50));
        // A second later RATE more are taken, no more.
        for _ in 0..RATE + 10 {
            s.take(&wifi(), PHONE, &msg, false, 2000);
        }
        assert_eq!(s.limited, 60);
        let (_, r) = s.read(None, 2000);
        assert_eq!(r.limited, 60);
    }
}
