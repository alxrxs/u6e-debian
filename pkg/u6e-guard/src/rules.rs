//! The client guards' rules. Each names only what is provably wrong, so that
//! a client the guards know nothing of (a static address nobody listed, a
//! lease from before the AP's seed) is never in the way, and every frame
//! enforcing (`enforce`) drops is one they report, as dropped:
//!
//! - ARP inspection: no client's ARP names as its sender an address bound to
//!   another MAC, nor, when either MAC holds an address, another MAC than
//!   the frame's own (an ARP packet the filters cannot read names none).
//! - Rogue DHCP: no DHCP or DHCPv6 message, malformed or not, comes from a
//!   client's server port to a client port, and on the uplink only the
//!   site's servers' acknowledgements, through its relays, bind addresses
//!   (any other server message is reported). A client's own release or
//!   decline unbinds the address it gives up.
//! - RA guard: a client's router advertisement offers no default route (its
//!   router lifetime is 0), sits behind no extension header, names no DNS
//!   server or domain, and no prefix or route but a unique local one (a
//!   route of /48 or longer): what a Thread border router advertises for its
//!   mesh, as phones and speakers on the network do. ICMPv6 whose type the
//!   filters cannot read (a first fragment, too many extension headers, cut
//!   short) may hide one, and is dropped and reported too.
//! - IP source guard: no connection a client opens (a TCP SYN, a UDP
//!   datagram) comes from an address bound to another MAC; the rest of its
//!   traffic, its DHCP to the servers included, is not the guard's.
//! - VLAN tags: no client sends a tagged frame (the ports are untagged).
//!
//! A violation is recorded at most once a minute per client and guard, with
//! the repeats in between, in a record of the newest [`RECORD`]; it says
//! whether enforcing dropped the frame. A client whose advertisement broke
//! the RA guard is remembered for an hour: enforcing, all its advertisements
//! are dropped and reported (a lifetime-0 rogue one is told from a border
//! router's only by what flower cannot read, so the first passes).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use u6e_proto::mac;
use u6e_proto::msg::{Event, EventKind, Guard, Violation};

use crate::bindings::{Bindings, Clock};
use crate::dhcp;
use crate::frame::{Frame, Hidden, Ra, What};
use crate::ports::Port;

/// Violations kept for the agent.
pub const RECORD: usize = 256;
/// The least time between two reports of one client and guard.
pub const QUIET_MS: u64 = 60_000;
/// How long a client that sent a rogue advertisement stays one.
pub const RA_OFFENDER_MS: u64 = 3_600_000;
/// A lease acknowledged without its length.
const LEASE_DEFAULT_MS: u64 = 3_600_000;
/// Clients that sent a rogue advertisement held at most, the one whose hour
/// ends first given up for a new one, which `tc` gets a filter for each: far
/// more than an AP has at once.
pub const RA_OFFENDERS_MAX: usize = 256;
/// Clients and guards the rate limit tracks at most: past it, it starts
/// over, and a client may be reported again within its minute.
const QUIET_MAX: usize = 4096;

#[derive(Debug, Default)]
pub struct Guards {
    pub bindings: Bindings,
    /// The VLANs whose offending frames the filters in place drop.
    pub enforce: Vec<u16>,
    /// The site's DHCP servers and relays: only their acknowledgements bind.
    pub dhcp_servers: Vec<Ipv4Addr>,
    pub dhcp_relays: Vec<Ipv4Addr>,
    /// The clients that sent a rogue advertisement, until when (boot clock).
    pub ra_offenders: BTreeMap<[u8; 6], u64>,
    /// The violations, numbered, the newest last.
    pub record: VecDeque<(u64, Event)>,
    next: u64,
    /// When each client and guard was last reported (boot clock), and the
    /// repeats since.
    quiet: HashMap<([u8; 6], Guard), (u64, u32)>,
}

/// One violation as found, before it is recorded.
struct Found {
    guard: Guard,
    ip: Option<IpAddr>,
    detail: String,
    /// Whether the enforcing filters drop the frame.
    drops: bool,
}

impl Guards {
    /// Applies the rules to `frame`, which came in on `port`.
    pub fn take(&mut self, port: &Port, frame: &Frame, now: Clock) {
        let found = if port.wifi {
            self.client_frame(frame, now)
        } else {
            self.uplink_frame(frame, now)
        };
        if let Some(f) = found {
            self.record(port, frame.src, f, now);
        }
    }

    /// What a DHCP server's answer on the uplink does: the site's
    /// acknowledgement binds the address it assigns, any other server's
    /// message is reported.
    fn uplink_frame(&mut self, frame: &Frame, now: Clock) -> Option<Found> {
        let What::Dhcp {
            src,
            server: true,
            msg: Some(msg),
        } = &frame.what
        else {
            return None;
        };
        if self.dhcp_servers.is_empty() {
            return None;
        }
        let sid = msg.server_id;
        let sites = sid.is_some_and(|s| self.dhcp_servers.contains(&s))
            && (self.dhcp_servers.contains(src) || self.dhcp_relays.contains(src));
        if !sites {
            let sid = sid.map_or("none".into(), |s| s.to_string());
            let detail =
                format!("answers as a DHCP server on the uplink (server {sid}), not the site's");
            return Some(Found {
                guard: Guard::Dhcp,
                ip: Some((*src).into()),
                detail,
                drops: false,
            });
        }
        if msg.kind == Some(dhcp::ACK) && !msg.yiaddr.is_unspecified() {
            let lease = msg
                .lease_s
                .map_or(LEASE_DEFAULT_MS, |s| u64::from(s) * 1000);
            self.bindings.learn(msg.chaddr, msg.yiaddr, lease, now);
        }
        None
    }

    fn client_frame(&mut self, frame: &Frame, now: Clock) -> Option<Found> {
        let src = frame.src;
        let found = |guard, ip: Option<IpAddr>, detail: String, drops| Found {
            guard,
            ip,
            detail,
            drops,
        };
        match &frame.what {
            What::Tagged { vid } => {
                let detail = format!("sends frames tagged for VLAN {vid}");
                Some(found(Guard::Tag, None, detail, true))
            }
            What::Arp { sha, spa } => {
                if let Some(other) = self.bindings.owner(*spa, src) {
                    let detail = format!("claims {spa}, bound to {}", mac::format(other));
                    return Some(found(Guard::Arp, Some((*spa).into()), detail, true));
                }
                let lies =
                    *sha != src && (self.bindings.holds_any(src) || self.bindings.holds_any(*sha));
                lies.then(|| match sha {
                    [0, 0, 0, 0, 0, 0] if spa.is_unspecified() => {
                        let detail = "sends ARP the filters cannot read".into();
                        found(Guard::Arp, None, detail, true)
                    }
                    _ => {
                        let detail = format!("names {} as its sender", mac::format(*sha));
                        found(Guard::Arp, Some((*spa).into()), detail, true)
                    }
                })
            }
            What::Dhcp {
                src: ip,
                server: true,
                msg,
            } => {
                let detail = match msg {
                    Some(msg) => format!(
                        "answers as a DHCP server ({} for {})",
                        msg.kind.map_or("BOOTREPLY".into(), dhcp_name),
                        mac::format(msg.chaddr)
                    ),
                    None => "sends a malformed DHCP server message".into(),
                };
                Some(found(Guard::Dhcp, Some((*ip).into()), detail, true))
            }
            What::Dhcp {
                server: false,
                msg: Some(msg),
                ..
            } => {
                // Only the client itself gives its address up: a release
                // names it in ciaddr, a decline in the requested address.
                let gives_up = match msg.kind {
                    Some(dhcp::RELEASE) => Some(msg.ciaddr),
                    Some(dhcp::DECLINE) => msg.requested,
                    _ => None,
                };
                if let Some(ip) = gives_up.filter(|_| msg.chaddr == src) {
                    self.bindings.release(src, ip, now);
                }
                None
            }
            What::Dhcp { .. } => None,
            What::Dhcp6Server { src: ip, kind } => {
                let detail = match kind {
                    Some(k) => format!("answers as a DHCPv6 server (message type {k})"),
                    None => "sends a malformed DHCPv6 server message".into(),
                };
                Some(found(Guard::Dhcp, Some((*ip).into()), detail, true))
            }
            What::Ra(ra) => {
                let offender = self.ra_offenders.contains_key(&src);
                let Some(why) = rogue(ra) else {
                    // Its sender's advertisements are all dropped for the
                    // hour.
                    let detail = "advertises itself as a router again, within the hour of a rogue advertisement".into();
                    return offender.then(|| found(Guard::Ra, None, detail, true));
                };
                if !offender && self.ra_offenders.len() >= RA_OFFENDERS_MAX {
                    let first = self.ra_offenders.iter().min_by_key(|(_, until)| **until);
                    if let Some(mac) = first.map(|(m, _)| *m) {
                        self.ra_offenders.remove(&mac);
                    }
                }
                self.ra_offenders.insert(src, now.boot_ms + RA_OFFENDER_MS);
                let drops = offender || ra.lifetime != 0 || !ra.ext.is_empty();
                let detail = format!("advertises itself as a router: {why}");
                Some(found(Guard::Ra, None, detail, drops))
            }
            What::Hidden(h) => {
                let what = match h {
                    Hidden::Fragment => "a first fragment of ICMPv6 or of more extension headers",
                    Hidden::Deep => "IPv6 behind more extension headers than the filters read",
                    Hidden::Cut => "ICMPv6 or an extension header cut short, or ICMPv6 of type 0",
                };
                let detail = format!("sends {what}, which may hide a router advertisement");
                Some(found(Guard::Ra, None, detail, true))
            }
            What::Conn { src: ip } => {
                let other = self.bindings.owner(*ip, src)?;
                let detail = format!("uses {ip}, bound to {}", mac::format(other));
                Some(found(Guard::Source, Some((*ip).into()), detail, true))
            }
        }
    }

    /// Records `f`, unless the client was reported for its guard in the
    /// last minute.
    fn record(&mut self, port: &Port, mac: [u8; 6], f: Found, now: Clock) {
        if let Some((last, repeats)) = self.quiet.get_mut(&(mac, f.guard))
            && now.boot_ms.saturating_sub(*last) < QUIET_MS
        {
            *repeats = repeats.saturating_add(1);
            return;
        }
        if self.quiet.len() >= QUIET_MAX {
            self.quiet.clear();
        }
        let repeats = self.quiet.insert((mac, f.guard), (now.boot_ms, 0));
        let v = Violation {
            guard: f.guard,
            mac,
            ifname: port.name.clone(),
            vlan: port.vlan,
            ip: f.ip,
            detail: f.detail,
            dropped: f.drops && port.wifi && self.enforce.contains(&port.vlan),
            repeats: repeats.map_or(0, |(_, r)| r),
        };
        if self.record.len() == RECORD {
            self.record.pop_front();
        }
        self.next += 1;
        let ev = Event {
            at_ms: now.wall_ms,
            kind: EventKind::GuardViolation(v),
        };
        self.record.push_back((self.next, ev));
    }

    /// The violations numbered after `after`.
    pub fn after(&self, after: u64) -> Vec<(u64, Event)> {
        let newer = self.record.iter().filter(|(n, _)| *n > after);
        newer.cloned().collect()
    }

    /// Forgets the offenders and bindings whose time is up, and the clients
    /// that did nothing wrong since they were last reported, a minute ago.
    pub fn expire(&mut self, now: Clock) {
        self.bindings.expire(now);
        self.ra_offenders
            .retain(|_, &mut until| until > now.boot_ms);
        self.quiet.retain(|_, (last, repeats)| {
            *repeats > 0 || now.boot_ms.saturating_sub(*last) < QUIET_MS
        });
    }
}

/// What makes `ra` a router's, if anything.
fn rogue(ra: &Ra) -> Option<String> {
    let ula = |p: &Ipv6Addr| p.segments()[0] & 0xfe00 == 0xfc00;
    let mut why = Vec::new();
    if ra.lifetime > 0 {
        why.push(format!("a default route for {} s", ra.lifetime));
    }
    if !ra.ext.is_empty() {
        why.push("behind an extension header".into());
    }
    if ra.dns {
        why.push("DNS servers or domains".into());
    }
    if ra.malformed {
        why.push("malformed".into());
    }
    for (prefix, len, _) in ra.prefixes.iter().filter(|(p, ..)| !ula(p)) {
        why.push(format!("the prefix {prefix}/{len}"));
    }
    for (prefix, len) in &ra.routes {
        if !(ula(prefix) && *len >= 48) {
            why.push(format!("a route to {prefix}/{len}"));
        }
    }
    (!why.is_empty()).then(|| why.join(", "))
}

fn dhcp_name(kind: u8) -> String {
    match kind {
        2 => "OFFER".into(),
        dhcp::ACK => "ACK".into(),
        6 => "NAK".into(),
        k => format!("type {k}"),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::frame::{self, tests::*};
    use u6e_proto::packet::ICMPV6;

    pub const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const ROUTER: [u8; 6] = [2, 0, 0, 0, 0, 0xfe];
    pub const SERVER: [u8; 4] = [192, 0, 2, 53];
    pub const RELAY: [u8; 4] = [192, 0, 2, 2];

    fn port(wifi: bool, vlan: u16) -> Port {
        Port {
            ifindex: 3,
            name: if wifi { "wlan5" } else { "vlan42" }.into(),
            vlan,
            wifi,
        }
    }

    pub fn now(ms: u64) -> Clock {
        Clock {
            wall_ms: ms,
            boot_ms: ms,
        }
    }

    /// Guards that trust SERVER through RELAY, enforcing on `enforce`.
    pub fn guards(enforce: &[u16]) -> Guards {
        Guards {
            enforce: enforce.to_vec(),
            dhcp_servers: vec![SERVER.into()],
            dhcp_relays: vec![RELAY.into()],
            ..Guards::default()
        }
    }

    /// Takes the frame in `bytes`, if it is one the guards look at.
    fn take(g: &mut Guards, wifi: bool, bytes: Vec<u8>, ms: u64) {
        if let Some(f) = frame::parse(&bytes) {
            g.take(&port(wifi, 42), &f, now(ms));
        }
    }

    fn violations(g: &Guards) -> Vec<Violation> {
        let all = g.record.iter().map(|(_, e)| match &e.kind {
            EventKind::GuardViolation(v) => v.clone(),
            k => panic!("{k:?}"),
        });
        all.collect()
    }

    /// A DHCP answer of `kind` assigning 192.0.2.10 to CLIENT, from `src`
    /// naming `server`, as the uplink brings it.
    pub fn answer(kind: u8, src: [u8; 4], server: [u8; 4]) -> Vec<u8> {
        let m = crate::dhcp::tests::answer(kind, [192, 0, 2, 10], 600, server);
        ipv4_frame(ROUTER, src, 17, &udp(67, 68, &m))
    }

    #[test]
    fn only_the_sites_acknowledgements_bind() {
        let mut g = guards(&[42]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        take(&mut g, false, answer(dhcp::ACK, SERVER, SERVER), 0);
        assert_eq!(g.bindings.list(now(0)).len(), 1);
        assert!(g.record.is_empty());
        // Another server, through the relay or not, binds nothing.
        let mut h = guards(&[42]);
        take(
            &mut h,
            false,
            answer(dhcp::ACK, [192, 0, 2, 66], [192, 0, 2, 66]),
            0,
        );
        take(&mut h, false, answer(dhcp::ACK, RELAY, [192, 0, 2, 66]), 0);
        assert!(h.bindings.list(now(0)).is_empty());
        let v = &violations(&h)[0];
        assert_eq!((v.guard, v.dropped), (Guard::Dhcp, false));
        assert_eq!(
            v.detail,
            "answers as a DHCP server on the uplink (server 192.0.2.66), not the site's"
        );
        // Unconfigured, nothing is learnt or reported.
        let mut u = Guards::default();
        take(&mut u, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        assert!(u.bindings.list(now(0)).is_empty() && u.record.is_empty());
    }

    #[test]
    fn arp_may_not_claim_another_clients_address_or_mac() {
        let mut g = guards(&[42]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        for ok in [
            arp_frame(CLIENT, CLIENT, [192, 0, 2, 10], 2),
            arp_frame(CLIENT, CLIENT, [0, 0, 0, 0], 1),
            arp_frame(CLIENT, CLIENT, [169, 254, 7, 7], 1),
            // Unbound: the guards know nothing against it.
            arp_frame(OTHER, OTHER, [192, 0, 2, 99], 2),
            arp_frame(OTHER, [2, 0, 0, 0, 0, 3], [192, 0, 2, 99], 2),
        ] {
            take(&mut g, true, ok, 1000);
        }
        assert!(g.record.is_empty());
        take(
            &mut g,
            true,
            arp_frame(OTHER, OTHER, [192, 0, 2, 10], 2),
            1000,
        );
        take(
            &mut g,
            true,
            arp_frame(CLIENT, OTHER, [192, 0, 2, 10], 2),
            1000,
        );
        take(
            &mut g,
            true,
            arp_frame([2, 0, 0, 0, 0, 3], CLIENT, [192, 0, 2, 99], 2),
            1000,
        );
        let seen: Vec<_> = violations(&g)
            .into_iter()
            .map(|v| (v.mac, v.detail, v.dropped))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    OTHER,
                    "claims 192.0.2.10, bound to 02:00:00:00:00:01".into(),
                    true
                ),
                (CLIENT, "names 02:00:00:00:00:02 as its sender".into(), true),
                (
                    [2, 0, 0, 0, 0, 3],
                    "names 02:00:00:00:00:01 as its sender".into(),
                    true
                ),
            ]
        );
        // The lease ends after its 600 s.
        g.expire(now(600_000));
        assert!(g.bindings.list(now(600_000)).is_empty());
    }

    #[test]
    fn reports_are_once_a_minute_per_client_and_guard_with_the_repeats() {
        let mut g = guards(&[]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        for t in [0, 10_000, 20_000, 59_999] {
            take(&mut g, true, arp_frame(OTHER, OTHER, [192, 0, 2, 10], 2), t);
        }
        take(
            &mut g,
            true,
            ipv4_frame(OTHER, [192, 0, 2, 10], 6, &tcp(0x02)),
            1,
        );
        take(
            &mut g,
            true,
            arp_frame(OTHER, OTHER, [192, 0, 2, 10], 2),
            60_000,
        );
        let seen: Vec<_> = violations(&g)
            .into_iter()
            .map(|v| (v.guard, v.repeats, v.dropped))
            .collect();
        assert_eq!(
            seen,
            [
                (Guard::Arp, 0, false),
                (Guard::Source, 0, false),
                (Guard::Arp, 3, false)
            ]
        );
        assert_eq!(g.after(1).len(), 2);
        assert_eq!(g.after(3), []);
    }

    #[test]
    fn the_record_keeps_the_newest() {
        let mut g = Guards::default();
        for i in 0..300u64 {
            let mac = [2, 0, 0, 0, (i >> 8) as u8, i as u8];
            take(&mut g, true, tagged(mac), i);
        }
        assert_eq!(g.record.len(), RECORD);
        assert_eq!(g.record.front().unwrap().0, 300 - RECORD as u64 + 1);
    }

    #[test]
    fn what_offending_macs_grow_is_bounded() {
        let mut g = guards(&[]);
        let mac = |i: usize| [2, 0, 0, 0, (i >> 8) as u8, i as u8];
        for i in 0..=QUIET_MAX {
            take(&mut g, true, tagged(mac(i)), 0);
        }
        assert!(g.quiet.len() <= QUIET_MAX);
        assert_eq!(violations(&g).last().unwrap().mac, mac(QUIET_MAX));
        // Rogue advertisers: the first to end goes.
        for i in 0..=RA_OFFENDERS_MAX {
            let ra = ipv6_frame(mac(i), 58, &ra_body(1800, &[]));
            take(&mut g, true, ra, i as u64);
        }
        assert_eq!(g.ra_offenders.len(), RA_OFFENDERS_MAX);
        assert!(!g.ra_offenders.contains_key(&mac(0)));
        // Reported a minute ago and quiet since: forgotten.
        g.expire(now(QUIET_MS + RA_OFFENDERS_MAX as u64));
        assert!(g.quiet.is_empty());
    }

    /// An ARP frame from `mac` tagged for VLAN 0.
    fn tagged(mac: [u8; 6]) -> Vec<u8> {
        let mut f = arp_frame(mac, mac, [0; 4], 1);
        f.splice(12..12, [0x81, 0, 0, 0]);
        f
    }

    #[test]
    fn a_tagged_frame_from_a_client_is_a_violation() {
        let mut g = guards(&[42]);
        take(&mut g, true, tagged(CLIENT), 0);
        let v = &violations(&g)[0];
        assert_eq!(
            (v.guard, v.dropped, v.detail.as_str()),
            (Guard::Tag, true, "sends frames tagged for VLAN 0")
        );
    }

    #[test]
    fn a_client_never_answers_as_a_dhcp_server() {
        let mut g = guards(&[42]);
        let offer = crate::dhcp::tests::message(2, 2, [192, 0, 2, 50], Some(60));
        take(
            &mut g,
            true,
            ipv4_frame(CLIENT, [192, 0, 2, 66], 17, &udp(67, 68, &offer)),
            0,
        );
        take(
            &mut g,
            true,
            ipv6_frame(OTHER, 17, &udp(547, 546, &[2, 0, 0, 1])),
            0,
        );
        let v = violations(&g);
        assert_eq!(
            (v[0].guard, v[0].dropped, v[0].ip),
            (Guard::Dhcp, true, Some("192.0.2.66".parse().unwrap()))
        );
        assert_eq!(
            v[0].detail,
            "answers as a DHCP server (OFFER for 02:00:00:00:00:01)"
        );
        assert_eq!(v[1].detail, "answers as a DHCPv6 server (message type 2)");
        // A client's server answers bind nothing.
        assert!(g.bindings.list(now(0)).is_empty());
    }

    #[test]
    fn a_release_unbinds_the_address() {
        let mut g = guards(&[]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        let mut rel = crate::dhcp::tests::message(1, dhcp::RELEASE, [0; 4], None);
        rel[12..16].copy_from_slice(&[192, 0, 2, 10]);
        take(
            &mut g,
            true,
            ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(68, 67, &rel)),
            1,
        );
        assert!(g.bindings.list(now(1)).is_empty());
        assert!(g.record.is_empty());
    }

    #[test]
    fn a_decline_unbinds_the_address_it_declines() {
        let mut g = guards(&[]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        let decline = crate::dhcp::tests::asking(dhcp::DECLINE, [192, 0, 2, 10]);
        take(
            &mut g,
            true,
            ipv4_frame(CLIENT, [0; 4], 17, &udp(68, 67, &decline)),
            1,
        );
        assert!(g.bindings.list(now(1)).is_empty());
    }

    #[test]
    fn only_the_client_itself_gives_its_address_up() {
        let mut g = guards(&[]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        // Another MAC sends CLIENT's release and decline.
        let mut rel = crate::dhcp::tests::message(1, dhcp::RELEASE, [0; 4], None);
        rel[12..16].copy_from_slice(&[192, 0, 2, 10]);
        let decline = crate::dhcp::tests::asking(dhcp::DECLINE, [192, 0, 2, 10]);
        for m in [rel, decline] {
            take(
                &mut g,
                true,
                ipv4_frame(OTHER, [0; 4], 17, &udp(68, 67, &m)),
                1,
            );
        }
        assert_eq!(g.bindings.list(now(1)).len(), 1);
    }

    #[test]
    fn a_malformed_server_message_from_a_client_is_a_violation() {
        let mut g = guards(&[42]);
        take(
            &mut g,
            true,
            ipv4_frame(CLIENT, [192, 0, 2, 66], 17, &udp(67, 68, &[2, 1, 6])),
            0,
        );
        take(&mut g, true, ipv6_frame(OTHER, 17, &udp(547, 546, &[])), 0);
        let seen: Vec<_> = violations(&g)
            .into_iter()
            .map(|v| (v.guard, v.dropped, v.detail))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    Guard::Dhcp,
                    true,
                    "sends a malformed DHCP server message".into()
                ),
                (
                    Guard::Dhcp,
                    true,
                    "sends a malformed DHCPv6 server message".into()
                ),
            ]
        );
    }

    #[test]
    fn arp_the_filters_cannot_read_breaks_the_rule_for_a_bound_mac() {
        let mut g = guards(&[42]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        // An opcode that is neither a request's nor a reply's.
        take(&mut g, true, arp_frame(OTHER, OTHER, [192, 0, 2, 99], 3), 0);
        assert!(g.record.is_empty());
        take(
            &mut g,
            true,
            arp_frame(CLIENT, CLIENT, [192, 0, 2, 10], 3),
            0,
        );
        let v = &violations(&g)[0];
        assert_eq!(
            (v.guard, v.dropped, v.ip, v.detail.as_str()),
            (Guard::Arp, true, None, "sends ARP the filters cannot read")
        );
    }

    #[test]
    fn only_routers_advertisements_break_the_ra_guard() {
        let mut g = guards(&[]);
        let ra = |mac, lifetime, opts: &[Vec<u8>]| ipv6_frame(mac, 58, &ra_body(lifetime, opts));
        // A Thread border router: its mesh's unique local route and prefix.
        take(
            &mut g,
            true,
            ra(
                CLIENT,
                0,
                &[rio("fdba:97ab:f6e9:1::", 64), pio("fd12:3456::", 64, 0xc0)],
            ),
            0,
        );
        assert!(g.record.is_empty() && g.ra_offenders.is_empty());
        let rdnss = vec![
            25, 3, 0, 0, 0, 0, 0, 1, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
        ];
        take(&mut g, true, ra(OTHER, 0, &[rdnss]), 0);
        take(
            &mut g,
            true,
            ra(ROUTER, 1800, &[pio("2001:db8:1::", 64, 0), rio("::", 0)]),
            0,
        );
        let (nh, payload) = behind(&[(0, 0)], 58, &ra_body(0, &[]));
        take(
            &mut g,
            true,
            ipv6_frame([2, 0, 0, 0, 0, 3], nh, &payload),
            0,
        );
        let seen: Vec<_> = violations(&g)
            .into_iter()
            .map(|v| (v.detail, v.dropped))
            .collect();
        assert_eq!(
            seen,
            [
                ("advertises itself as a router: DNS servers or domains".into(), false),
                (
                    "advertises itself as a router: a default route for 1800 s, the prefix 2001:db8:1::/64, a route to ::/0".into(),
                    false
                ),
                ("advertises itself as a router: behind an extension header".into(), false),
            ]
        );
        // Enforcing: a default route or an extension header is dropped at
        // once, a content-rogue one from its sender's next.
        let mut e = guards(&[42]);
        take(
            &mut e,
            true,
            ra(OTHER, 0, &[vec![31, 1, 0, 0, 0, 0, 0, 1]]),
            0,
        );
        take(&mut e, true, ra(ROUTER, 1800, &[]), 0);
        take(
            &mut e,
            true,
            ipv6_frame([2, 0, 0, 0, 0, 3], nh, &payload),
            0,
        );
        take(
            &mut e,
            true,
            ra(OTHER, 0, &[rio("fdba:97ab:f6e9:1::", 64)]),
            70_000,
        );
        // The fourth, the offender's border-router-shaped one, is not rogue
        // in itself: the offender filter drops it, so it is reported.
        let seen: Vec<_> = violations(&e)
            .into_iter()
            .map(|v| (v.mac, v.dropped))
            .collect();
        assert_eq!(
            seen,
            [
                (OTHER, false),
                (ROUTER, true),
                ([2, 0, 0, 0, 0, 3], true),
                (OTHER, true)
            ]
        );
        assert_eq!(
            violations(&e)[3].detail,
            "advertises itself as a router again, within the hour of a rogue advertisement"
        );
        // It does not make the hour start over.
        assert_eq!(e.ra_offenders[&OTHER], RA_OFFENDER_MS);
        e.expire(now(RA_OFFENDER_MS + 1));
        assert!(e.ra_offenders.is_empty());
        take(
            &mut e,
            true,
            ra(OTHER, 0, &[rio("fdba:97ab:f6e9:1::", 64)]),
            RA_OFFENDER_MS + 70_000,
        );
        assert_eq!(violations(&e).len(), 4);
    }

    #[test]
    fn icmpv6_that_may_hide_an_advertisement_is_dropped_and_reported() {
        let mut g = guards(&[42]);
        let echo = [128, 0, 0, 0, 0, 1, 0, 1];
        let (frag, first) = behind(&[(frame::FRAGMENT, 0)], ICMPV6, &echo);
        let deep = vec![(frame::DESTINATION, 0); frame::EXT_MAX + 1];
        let (dest, deep) = behind(&deep, ICMPV6, &ra_body(1800, &[]));
        let (nh, cut) = behind(&[(frame::DESTINATION, 0)], frame::DESTINATION, &[]);
        let (afrag, atomic) = behind(&[(frame::FRAGMENT, 0)], ICMPV6, &ra_body(1800, &[]));
        for (last, nh, l4) in [
            (0x11, frag, first),
            (0x12, dest, deep),
            (0x13, nh, cut),
            (0x14, afrag, atomic),
        ] {
            take(&mut g, true, ipv6_frame([2, 0, 0, 0, 0, last], nh, &l4), 0);
        }
        let seen: Vec<_> = violations(&g)
            .into_iter()
            .map(|v| (v.guard, v.dropped, v.detail))
            .collect();
        let hides = |what: &str| {
            (
                Guard::Ra,
                true,
                format!("sends {what}, which may hide a router advertisement"),
            )
        };
        assert_eq!(
            seen,
            [
                hides("a first fragment of ICMPv6 or of more extension headers"),
                hides("IPv6 behind more extension headers than the filters read"),
                hides("ICMPv6 or an extension header cut short, or ICMPv6 of type 0"),
                (
                    Guard::Ra,
                    true,
                    "advertises itself as a router: a default route for 1800 s, behind an extension header".into()
                ),
            ]
        );
    }

    #[test]
    fn connections_from_another_clients_address_break_the_source_guard() {
        let mut g = guards(&[42]);
        take(&mut g, false, answer(dhcp::ACK, RELAY, SERVER), 0);
        for ok in [
            ipv4_frame(CLIENT, [192, 0, 2, 10], 6, &tcp(0x02)),
            ipv4_frame(CLIENT, [169, 254, 1, 1], 17, &udp(5353, 5353, &[])),
            // Unbound (a static address, a lease the seed has not brought).
            ipv4_frame(OTHER, [192, 0, 2, 77], 6, &tcp(0x02)),
            // From the bound address, but no connection opened: ICMP, a
            // SYN-ACK, a DHCP renewal (the server answers it, not the guard).
            ipv4_frame(OTHER, [192, 0, 2, 10], 1, &[8, 0, 0, 0, 0, 1, 0, 1]),
            ipv4_frame(OTHER, [192, 0, 2, 10], 6, &tcp(0x12)),
            ipv4_frame(
                OTHER,
                [192, 0, 2, 10],
                17,
                &udp(68, 67, &crate::dhcp::tests::message(1, 3, [0; 4], None)),
            ),
        ] {
            take(&mut g, true, ok, 1);
        }
        assert!(g.record.is_empty());
        take(
            &mut g,
            true,
            ipv4_frame(OTHER, [192, 0, 2, 10], 17, &udp(50_000, 53, &[])),
            1,
        );
        let v = &violations(&g)[0];
        assert_eq!(
            (v.guard, v.mac, v.dropped, v.vlan, v.ifname.as_str()),
            (Guard::Source, OTHER, true, 42, "wlan5")
        );
        assert_eq!(v.detail, "uses 192.0.2.10, bound to 02:00:00:00:00:01");
    }
}
