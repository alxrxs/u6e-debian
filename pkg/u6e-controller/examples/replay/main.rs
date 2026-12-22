//! A controller fed by two simulated APs, for working on the web UI without
//! hardware: the controller runs in this process, and `ap1` and `ap2` dial it
//! over the real link with the tests' throwaway keys. Each AP has three
//! radios; ten clients move about in a two-minute script that repeats (joins
//! and leaves, roams between the APs and between bands, by fast transition
//! on the EAP SSID, a 6 GHz radio going down and up, one AP's link dropping
//! for a while), their signals, rates, traffic and connections drifting all
//! the while. Each signs in as its SSID has it (`radius`): EAP-TLS or PEAP
//! with an identity, MAC authentication, SAE; and some do not get on: one
//! RADIUS rejects before it is let on, one that stops answering EAP, one
//! with a wrong passphrase, one RADIUS does not know at all. RADIUS's log of
//! it all, a week of it from the start, is served by a Loki of the replay's
//! own, and the client history is kept in the temporary directory.
//! The agents keep to the tick and flow cadence the controller sets, as real
//! ones do, and carry out its commands: a kicked client rejoins a few seconds
//! later, a blocked one stays away until it is unblocked, a steered one moves
//! to its target, a radio switches channel or power at once, a configuration
//! is taken in place, a measured client reports what it hears as a laptop
//! does and as late (`measure`), and the thermostat (`02:00:00:00:00:06`)
//! never answers a kick, for the timeout, and advertises no measurement.
//! Each client but one has a DHCP lease with its
//! host name, three a device name too, renewed every ten minutes, which a
//! node exporter of the replay's own publishes as the DHCP nodes' do; their addresses have DNS names, as do
//! most far ends of their connections. Clients with an odd last byte have a
//! universally administered MAC (RFC 7042's documentation block, whose vendor
//! is IANA), the others a made-up private one. Each AP's client guards bind
//! the leases the controller seeds them with, and three times a cycle a
//! client breaks a guard's rule (an ARP for another client's address, a
//! router advertisement, VLAN-tagged frames, which the AP drops as one
//! enforcing on that VLAN does); the left HomePod claims the laptop's
//! address twice a cycle, as its sleep proxy while the laptop sleeps and
//! once more after it woke, a violation then.
//! A radio asked to scan sends eight spectra a second until it is told to stop
//! or goes down (`spectrum`: Wi-Fi bursts, a narrowband sender on 5 GHz, a
//! microwave oven and Bluetooth on 2.4 GHz, a quiet 6 GHz channel).
//! The rate limits the controller gives stand on the AP of their client or
//! SSID, and a capture streams a made-up pcapng file (`tools`). Both APs
//! read the mDNS of a HomePod stereo pair (`0e`, `0f`, with leases of their
//! own) whose right speaker stops answering the iPhone's browses for part of
//! each cycle, of a TV, a printer and a wired HomeKit bridge (`services`);
//! each client's traffic builds up from its flows and counters. Early in
//! each cycle `ap1` reboots: its clients go to `ap2`, signing in there in
//! full, and come back by fast transition once it is up, but for the
//! speakers (the pair and a kitchen speaker), which stay on `ap2` 18 dB
//! weaker, sticky, until `ap1` asks them back late in the cycle; one client
//! fails to sign in on the other AP while it is on one, another asks for a
//! better AP and declines what it is offered, and the doorbell declines
//! every steer. Every steer is answered as a client answers it, and every
//! station says what it supports (`roaming`).
//! The RF planner commits to a site repository of its own in the temporary
//! directory, made afresh at each start, and the radios' history starts a
//! day full (`rf`). The controller signs configurations (`u6e-controller
//! apply` reaches it on the socket in the temporary directory) and keeps
//! images of each AP, whose staging is made up (`manage`).
//! An AP asked for a speed test runs it over a connection of its own, paced
//! to a gigabit AP's rates (`speedtest`). The printer and the client that
//! leaves late in each cycle are listed for presence, which goes to a Home
//! Assistant of the replay's own (`ha`) after a minute unseen: the printer's
//! 40 s away announces nothing, the other's minute and more a leave; with
//! `--ha-down` that Home Assistant answers every event 503, so presence
//! events waiting and dropped show. RADIUS's MAC authentication mapping of
//! the clients on `ssid-b` is kept by an OpenBao of the replay's own
//! (`vlans`), which puts each on its entry's VLAN as it joins; with
//! `--bao-down` it answers every request 503, as a sealed one does, and
//! with `--mapping-refused` the mapping has a group RADIUS refuses.
//! `--brand=<name>` and `--theme=<directory>` are the `[ui]` section's, to
//! see a theme as it is served.
//! The web listener adds what the sign-in proxy in front of a controller
//! would: a user, a member of the admin group unless `--viewer` is given,
//! and, unless the request names one, the address of the laptop
//! (`02:00:00:00:00:02`) as the one it came from, so the Test page tests it.
//!
//!   cargo run -p u6e-controller --example replay [-- [<web address>] [--viewer] [--ha-down] [--bao-down] [--mapping-refused] [--brand=<name>] [--theme=<directory>]]
//!
//! The web address defaults to 127.0.0.1:8080.

#[path = "../../tests/common/bao.rs"]
mod bao;
mod flows;
mod ha;
#[path = "../../tests/common/https.rs"]
mod https;
#[path = "../../tests/common/keys.rs"]
mod keys;
mod manage;
mod measure;
mod radius;
mod rf;
mod roaming;
mod services;
mod spectrum;
mod speedtest;
mod tools;
mod vlans;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::middleware;
use keys::{KEY_AP1, KEY_AP2, KEY_CONTROLLER};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{MissedTickBehavior, interval, sleep, sleep_until};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use u6e_controller::actions::{GROUPS_HEADER, USER_HEADER};
use u6e_controller::agents::Timing;
use u6e_controller::config::Config;
use u6e_controller::http;
use u6e_controller::names::Resolve;
use u6e_controller::stage::Stage;
use u6e_proto::frame::{decode_frame, frame_body, write_frame};
use u6e_proto::msg::{
    AgentMsg, Band, Bss, CaptureState, CommandKind, CommandResult, ConfigApplied, CtlMsg, Event,
    EventKind, Flows, Guard, Hello, Limit, Measure, Measurement, Mechanism, PowerLimit, RADIOS,
    Radio, RadioApplied, RateMode, Snapshot, SpectrumFrame, Station, Temp, Violation,
};
use u6e_proto::tls::{self, Identity};
use u6e_proto::{PROTOCOL, delta, mac, version};

/// The script's length; it starts over after.
const CYCLE: f64 = 120.0;
const NOISE: [i8; 3] = [-92, -95, -96];
/// Airtime other networks and interference take on each band, in percent.
const FOREIGN_BUSY: [f64; 3] = [24.0, 5.0, 0.8];

/// One AP of the simulation: its radios and BSSs.
struct ApSim {
    name: &'static str,
    /// Its `/etc/u6e-image`, which a staging changes.
    manifest: String,
    kernel: &'static str,
    /// Uptime when the replay starts.
    booted_s: u32,
    /// Whether the image reports the radios' own temperatures.
    radio_temps: bool,
    radios: Vec<Radio>,
    events: Vec<Event>,
    /// Until when (seconds since the start) its link is down.
    away_until: f64,
    /// The hash of the Wi-Fi configuration it was sent last.
    installed: Option<[u8; 32]>,
}

/// (interface, SSID, radio index, VLAN), the same on both APs.
const BSSS: [(&str, &str, usize, u16); 4] = [
    ("wlan24", "ssid-b", 0, 20),
    ("wlan5", "ssid-a", 1, 10),
    ("wlan5c", "ssid-c", 1, 30),
    ("wlan6", "ssid-a", 2, 10),
];
/// The SSID that authenticates with EAP.
const EAP_SSID: &str = "ssid-a";

/// Each client's DNS name and the connections it usually keeps open, by the
/// last byte of its MAC (from 1); one has no name.
const PROFILES: [(Option<&str>, u32); 10] = [
    (Some("pixel-8.home.arpa"), 42),
    (Some("macbook-air.home.arpa"), 64),
    (Some("iphone-15.home.arpa"), 31),
    (Some("living-room-tv.home.arpa"), 18),
    (Some("galaxy-tab.home.arpa"), 26),
    (Some("thermostat.home.arpa"), 5),
    (Some("printer.home.arpa"), 7),
    (Some("workstation-with-a-rather-long-name.home.arpa"), 80),
    (Some("doorbell.home.arpa"), 9),
    (None, 22),
];
/// The devices the DHCP server knows three of the clients as, by the last
/// byte of their MAC.
const DEVICES: [(u8, &str); 3] = [
    (4, "Living room TV"),
    (6, "Bedroom thermostat"),
    (7, "Office printer"),
];
/// The speakers, by the last byte of their MAC: the HomePod pair
/// (`services`) and the kitchen speaker (`roaming`), their leases' host
/// names and devices.
const SPEAKERS: [(u8, &str, &str); 3] = [
    (services::LEFT, "homepod-left", "Living room speaker L"),
    (services::RIGHT, "homepod-right", "Living room speaker R"),
    (roaming::KITCHEN, "kitchen-speaker", "Kitchen speaker"),
];

/// The reverse DNS (`flows`): of the clients' addresses, their profiles'
/// names; of the far ends, made-up names, but for every seventh address.
struct Names;

impl Resolve for Names {
    fn reverse(&self, ip: IpAddr) -> Option<String> {
        let last = match ip {
            IpAddr::V4(v4) if v4.octets()[..3] == [192, 0, 2] => v4.octets()[3].checked_sub(10)?,
            IpAddr::V6(v6) if v6.segments()[..3] == [0x2001, 0xdb8, 0x10] => {
                u8::try_from(v6.segments()[7]).ok()?
            }
            IpAddr::V4(v4) if v4.octets()[3] == 53 => return Some("resolver.example.net".into()),
            IpAddr::V4(v4) if v4.octets()[3] % 7 != 0 => {
                let o = v4.octets();
                return Some(format!("edge-{}-{}.cdn.example.com", o[2], o[3]));
            }
            IpAddr::V6(v6) if v6.segments()[7] % 7 != 0 => {
                return Some(format!("host-{:x}.example.org", v6.segments()[7]));
            }
            _ => return None,
        };
        let (name, _) = PROFILES.get(usize::from(last).checked_sub(1)?)?;
        name.map(str::to_owned)
    }

    /// The clients' names, the resolver's and the even edges' resolve back;
    /// the odd edges' and the v6 hosts' do not.
    fn forward(&self, name: &str) -> Vec<IpAddr> {
        if name == "resolver.example.net" {
            return vec![IpAddr::from([198, 51, 100, 53])];
        }
        if let Some(edge) = name
            .strip_prefix("edge-")
            .and_then(|n| n.strip_suffix(".cdn.example.com"))
        {
            let Some((c, d)) = edge.split_once('-') else {
                return Vec::new();
            };
            let (Ok(c), Ok(d)) = (c.parse::<u8>(), d.parse::<u8>()) else {
                return Vec::new();
            };
            let net = if c == 100 { [198, 51] } else { [203, 0] };
            return if d % 2 == 0 {
                vec![IpAddr::from([net[0], net[1], c, d])]
            } else {
                Vec::new()
            };
        }
        let at = PROFILES.iter().position(|(n, _)| *n == Some(name));
        at.map(|i| vec![IpAddr::from([192, 0, 2, 11 + i as u8])])
            .unwrap_or_default()
    }
}

/// The DHCP leases, as a DHCP node's exporter publishes them: each client
/// with a name has its address leased under its host name (and its device,
/// for those that have one) for twenty minutes, renewed every ten, each
/// client at a moment of its own.
fn leases() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut out = String::from("# TYPE kea_lease_expiry_timestamp_seconds gauge\n");
    let profiled = PROFILES.iter().enumerate().filter_map(|(i, (name, _))| {
        let last = i as u8 + 1;
        let host = (*name)?.split('.').next()?;
        let device = DEVICES
            .iter()
            .find(|(l, _)| *l == last)
            .map_or("", |(_, d)| d);
        Some((last, host, device))
    });
    for (last, host, device) in profiled.chain(SPEAKERS) {
        let offset = u64::from(last) * 37;
        let renewed = (now - offset) - (now - offset) % 600 + offset;
        let expires = renewed + 1200;
        out.push_str(&format!(
            "kea_lease_expiry_timestamp_seconds{{device=\"{device}\",family=\"ipv4\",hostname=\"{host}\",\
             ip=\"192.0.2.{}\",mac=\"{}\",subnet_id=\"1\"}} {expires}\n",
            10 + last,
            mac::format(World::mac(last)),
        ));
    }
    out
}

/// The replay's DHCP node exporter: every scrape gets the leases as they are.
fn exporter() -> io::Result<SocketAddr> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut ask = [0; 1024];
            let _ = std::io::Read::read(&mut s, &mut ask);
            let answer = format!(
                "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n{}",
                leases()
            );
            let _ = std::io::Write::write_all(&mut s, answer.as_bytes());
        }
    });
    Ok(addr)
}

/// Frames an AP sends a client each second however idle it is (keepalives,
/// null data), which its retry ratio is counted over too.
const IDLE_FRAMES: f64 = 10.0;
/// The client that never answers a kick.
const SILENT: u8 = 6;
/// How long a kicked or unblocked client takes to come back, and a steered
/// one to move.
const REJOIN_S: f64 = 6.0;
const STEER_S: f64 = 3.0;
/// How long a client stuck in EAP stays associated before hostapd gives up.
const EAP_GIVE_UP_S: f64 = 25.0;

/// One simulated client: where it is, how it is heard, and its counters.
struct Client {
    last: u8,
    /// The newest PHY mode it speaks.
    phy: RateMode,
    nss: u8,
    /// Mean download while active, bit/s.
    traffic: f64,
    at: Option<(usize, usize)>,
    /// Its mean signal where it is.
    base: f64,
    phase: f64,
    since: f64,
    rx_bytes: f64,
    tx_bytes: f64,
    rx_packets: f64,
    tx_packets: f64,
    tx_retries: f64,
    tx_airtime_us: f64,
    rx_airtime_us: f64,
    idle_s: f64,
    /// Its association was a fast transition.
    ft: bool,
    /// Whether its AP has authorized it (one stuck in EAP is not).
    authorized: bool,
    /// The VLAN it joined on.
    vlan: u16,
}

/// What the script does at a moment of its cycle.
#[derive(Clone, Copy)]
enum Act {
    Join(u8, usize, usize, f64),
    Leave(u8),
    EapFail(u8, usize, usize),
    /// A client associates with an AP, claims an identity and stops
    /// answering EAP, never reaching RADIUS (`GiveUp`, a few seconds on).
    EapTimeout(u8, usize, usize),
    GiveUp(u8, usize, usize),
    /// A client gives a passphrase that does not match.
    PskMismatch(u8, usize, usize),
    /// The device RADIUS does not know tries MAC authentication on an AP,
    /// which hears nothing of it.
    Unknown(usize),
    RadioDown(usize, usize),
    RadioUp(usize, usize),
    /// The AP's link drops for so many seconds.
    LinkDown(usize, f64),
    /// A client on an AP breaks a client guard's rule.
    Violation(u8, usize, Guard),
    /// The first client claims the second's address in ARP, on its own AP:
    /// a sleep proxy answering for it while it sleeps, or not.
    Claim(u8, u8),
    /// The AP reboots, its link down for so many seconds: its clients go to
    /// the other AP, and all but the sticky speakers come back after.
    ApReboot(usize, f64),
    /// A client asks its AP for a better one, and declines what it gets.
    Query(u8),
    /// The AP asks a client on the other AP to come back to its BSS, where
    /// it is heard at that signal, and the client does.
    HomeBy(u8, usize, usize, f64),
    /// A client's report of the measurement the command of that id asked
    /// of it on that AP (`measure`).
    Measured(usize, u64, u8, Measure),
}

/// The script, by second of the cycle and in that order; clients by the last
/// byte of their MAC, APs and BSSs by index. A join of a client already
/// somewhere is a roam.
const SCRIPT: [(f64, Act); 26] = [
    (3.0, Act::ApReboot(0, 15.0)),
    (20.0, Act::Join(3, 1, 1, -58.0)),
    (25.0, Act::Query(5)),
    (30.0, Act::EapTimeout(11, 0, 1)),
    (35.0, Act::Leave(7)),
    (40.0, Act::PskMismatch(12, 1, 0)),
    (45.0, Act::Violation(9, 0, Guard::Arp)),
    (47.0, Act::EapFail(2, 1, 1)),
    (50.0, Act::EapFail(10, 1, 1)),
    (53.0, Act::Join(10, 1, 1, -67.0)),
    (60.0, Act::RadioDown(1, 2)),
    (65.0, Act::Unknown(1)),
    (61.0, Act::Join(8, 1, 1, -61.0)),
    (70.0, Act::Violation(2, 0, Guard::Ra)),
    (72.0, Act::Claim(services::LEFT, services::LAPTOP)),
    (75.0, Act::Join(7, 1, 0, -74.0)),
    (80.0, Act::RadioUp(1, 2)),
    (86.0, Act::Join(8, 1, 3, -56.0)),
    (90.0, Act::Violation(9, 0, Guard::Tag)),
    (93.0, Act::Claim(services::LEFT, services::LAPTOP)),
    (95.0, Act::Join(3, 0, 1, -63.0)),
    (96.0, Act::HomeBy(services::LEFT, 0, 1, -60.0)),
    (97.0, Act::HomeBy(services::RIGHT, 0, 1, -64.0)),
    (98.0, Act::HomeBy(roaming::KITCHEN, 0, 0, -58.0)),
    (100.0, Act::LinkDown(1, 12.0)),
    (110.0, Act::Leave(10)),
];

struct World {
    start: Instant,
    /// Seconds since the start the counters are brought up to.
    t: f64,
    /// The cycle's start and the next step of its script.
    cycle: f64,
    step: usize,
    aps: [ApSim; 2],
    clients: Vec<Client>,
    /// The clients blocked, by MAC: they join nowhere.
    blocked: BTreeSet<[u8; 6]>,
    /// Where each client a block put off was, to go back to when unblocked.
    homes: BTreeMap<[u8; 6], (usize, usize)>,
    /// Joins the commands have set off, at seconds since the start.
    later: Vec<(f64, Act)>,
    rng: u64,
    /// RADIUS's log of the clients' sign-ins.
    pub radius: radius::Log,
    /// The OpenBao holding the MAC authentication mapping.
    pub bao: Arc<Mutex<bao::Store>>,
}

fn client(
    last: u8,
    phy: RateMode,
    nss: u8,
    traffic: f64,
    at: Option<(usize, usize, f64)>,
) -> Client {
    Client {
        last,
        phy,
        nss,
        traffic,
        at: at.map(|(a, b, _)| (a, b)),
        base: at.map_or(-60.0, |(.., s)| s),
        phase: f64::from(last) * 1.7,
        since: 0.0,
        rx_bytes: 0.0,
        tx_bytes: 0.0,
        rx_packets: 0.0,
        tx_packets: 0.0,
        tx_retries: 0.0,
        tx_airtime_us: 0.0,
        rx_airtime_us: 0.0,
        idle_s: 0.0,
        ft: false,
        authorized: true,
        vlan: 0,
    }
}

/// What the simulated radios' own rules allow: 23 dBm on 2.4 and 5 GHz, 24
/// on 6 GHz, whose radio holds itself to 18 at 160 MHz.
fn power_limits() -> Vec<PowerLimit> {
    let limit = |band, first, last, dbm| PowerLimit {
        band,
        first,
        last,
        dbm,
    };
    vec![
        limit(Band::B24, 1, 13, 23),
        limit(Band::B5, 36, 177, 23),
        limit(Band::B6, 1, 93, 24),
    ]
}

fn radios(channels: [(u16, u16); 3]) -> Vec<Radio> {
    let bands = [Band::B24, Band::B5, Band::B6];
    let power = [2000, 2300, 1800];
    (0..3)
        .map(|i| Radio {
            phy: RADIOS[i].into(),
            band: bands[i],
            channel: channels[i].0,
            width_mhz: channels[i].1,
            txpower_mbm: power[i],
            noise_dbm: NOISE[i],
            active_ms: 0,
            busy_ms: 0,
            rx_ms: 0,
            tx_ms: 0,
            up: true,
            max_txpower_dbm: [23, 23, 18][i],
        })
        .collect()
}

impl World {
    fn new() -> World {
        let ap = |name, manifest: &str, kernel, booted_s, channels, radio_temps| ApSim {
            name,
            manifest: manifest.to_owned(),
            kernel,
            booted_s,
            radio_temps,
            radios: radios(channels),
            events: Vec::new(),
            away_until: 0.0,
            installed: None,
        };
        let mut w = World {
            start: Instant::now(),
            t: 0.0,
            cycle: 0.0,
            step: 0,
            aps: [
                ap(
                    "ap1",
                    "image:     20261024-213000-5f0c2a1-9e1d3b7-ap1\nkernel:    5f0c2a1 kernel: thermal and spectral\nbackports: 9e1d3b7 ath11k: radio hwmon\ndebian-ap: 58e88f8 prep-rootfs: image identity\nhostapd:   2:2.10-21",
                    "6.12.57-u6e",
                    3 * 86_400 + 4_310,
                    [(6, 20), (36, 80), (37, 160)],
                    true,
                ),
                ap(
                    "ap2",
                    "image:     20261019-090500-c41d77e-2b80f15-ap2\nkernel:    c41d77e kernel: nss qdisc\nbackports: 2b80f15 ath11k: firmware 2.9\ndebian-ap: 33fe039 prep-rootfs: lone AP image\nhostapd:   2:2.10-21",
                    "6.12.52-u6e",
                    9 * 3_600 + 1_200,
                    [(6, 20), (149, 80), (69, 160)],
                    false,
                ),
            ],
            clients: vec![
                client(1, RateMode::He, 2, 60e6, Some((0, 1, -52.0))),
                client(2, RateMode::He, 2, 8e6, Some((0, 3, -58.0))),
                client(3, RateMode::He, 2, 3e6, Some((0, 1, -63.0))),
                client(4, RateMode::Vht, 2, 12e6, Some((1, 1, -60.0))),
                client(5, RateMode::He, 1, 18e6, Some((1, 2, -70.0))),
                client(6, RateMode::Ht, 1, 4e3, Some((0, 0, -71.0))),
                client(7, RateMode::Legacy, 1, 40e3, Some((1, 0, -74.0))),
                client(8, RateMode::He, 2, 90e6, Some((1, 3, -56.0))),
                client(9, RateMode::Ht, 1, 30e3, Some((0, 0, -66.0))),
                client(10, RateMode::He, 2, 2e6, None),
                client(11, RateMode::He, 2, 1e6, None),
                client(services::LEFT, RateMode::He, 2, 3e5, Some((0, 1, -60.0))),
                client(services::RIGHT, RateMode::He, 2, 3e5, Some((0, 1, -64.0))),
                client(roaming::KITCHEN, RateMode::Ht, 1, 2e5, Some((0, 0, -58.0))),
            ],
            blocked: BTreeSet::new(),
            homes: BTreeMap::new(),
            later: Vec::new(),
            rng: 0x9e37_79b9_7f4a_7c15,
            radius: radius::Log::new(now_ms()),
            bao: vlans::store(),
        };
        for i in 0..w.clients.len() {
            if let Some((ap, bss)) = w.clients[i].at {
                w.announce_join(i, ap, bss);
            }
        }
        w
    }

    fn noise(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng % 10_000) as f64 / 10_000.0 - 0.5
    }

    fn event(&mut self, ap: usize, kind: EventKind) {
        self.event_at(ap, now_ms(), kind);
    }

    fn event_at(&mut self, ap: usize, at_ms: u64, kind: EventKind) {
        self.aps[ap].events.push(Event { at_ms, kind });
    }

    fn mac(last: u8) -> [u8; 6] {
        if last % 2 == 1 {
            [0x00, 0x00, 0x5e, 0xef, 0x10, last]
        } else {
            [0x02, 0, 0, 0, 0, last]
        }
    }

    /// The client `i` associates with BSS `bss` of AP `ap`: over EAP it
    /// signs in first, RADIUS's log saying so (as it does of a MAC
    /// authentication), unless it comes by fast transition.
    fn announce_join(&mut self, i: usize, ap: usize, bss: usize) {
        let last = self.clients[i].last;
        let mac = World::mac(last);
        let b = bss as u16;
        let ssid = BSSS[bss].1;
        // MAC authentication puts it where its entry says, as RADIUS does.
        let entry = (ssid == vlans::SSID).then(|| vlans::vlan_of(&self.bao, mac));
        self.clients[i].vlan = entry.flatten().unwrap_or(BSSS[bss].3);
        if !self.clients[i].ft {
            // EAP takes about a second, which it was given before the join.
            if ssid == EAP_SSID {
                let started = now_ms() - 600 - u64::from(last) * 70;
                self.event_at(ap, started, EventKind::EapStart { mac, bss: b });
                self.event(ap, EventKind::EapOk { mac, bss: b });
            }
            self.radius.accept(now_ms(), last, ap, ssid);
        }
        self.event(ap, EventKind::Assoc { mac, bss: b });
    }

    fn leave(&mut self, i: usize) {
        if let Some((ap, bss)) = self.clients[i].at.take() {
            let mac = World::mac(self.clients[i].last);
            let bss = bss as u16;
            self.event(ap, EventKind::Disassoc { mac, bss });
        }
    }

    fn act(&mut self, act: &Act) {
        let find = |w: &World, last: u8| w.clients.iter().position(|c| c.last == last);
        match *act {
            Act::Join(last, ap, bss, signal) => {
                let Some(i) = find(self, last) else { return };
                if self.blocked.contains(&World::mac(last)) {
                    return;
                }
                // On the EAP SSID a roam is a fast transition: the new AP
                // has it before the old one lets it go.
                let from = self.clients[i].at;
                let ft =
                    from.is_some_and(|(_, b)| BSSS[b].1 == EAP_SSID) && BSSS[bss].1 == EAP_SSID;
                if !ft {
                    self.leave(i);
                }
                let c = &mut self.clients[i];
                // A new association: the station's counters start over.
                *c = client(c.last, c.phy, c.nss, c.traffic, Some((ap, bss, signal)));
                c.since = self.t;
                c.ft = ft;
                self.announce_join(i, ap, bss);
                if let Some((old_ap, old_bss)) = from.filter(|_| ft) {
                    let mac = World::mac(last);
                    let bss = old_bss as u16;
                    self.event(old_ap, EventKind::Disassoc { mac, bss });
                }
            }
            Act::Leave(last) => {
                if let Some(i) = find(self, last) {
                    self.leave(i);
                }
            }
            Act::EapFail(last, ap, bss) => {
                let (mac, bss) = (World::mac(last), bss as u16);
                self.event(ap, EventKind::EapStart { mac, bss });
                let why = "Not authorized for Wi-Fi: group membership required";
                self.radius.reject(now_ms(), last, ap, why);
                self.event(ap, EventKind::EapFail { mac, bss });
            }
            Act::EapTimeout(last, ap, bss) => {
                let Some(i) = find(self, last) else { return };
                let c = &mut self.clients[i];
                *c = client(c.last, c.phy, c.nss, c.traffic, Some((ap, bss, -64.0)));
                c.since = self.t;
                c.authorized = false;
                let mac = World::mac(last);
                self.event(
                    ap,
                    EventKind::EapStart {
                        mac,
                        bss: bss as u16,
                    },
                );
                self.later
                    .push((self.t + EAP_GIVE_UP_S, Act::GiveUp(last, ap, bss)));
            }
            // hostapd reports no disassociation of a client it never
            // authorized.
            Act::GiveUp(last, ap, bss) => {
                let Some(i) = find(self, last) else { return };
                self.clients[i].at = None;
                let (mac, bss) = (World::mac(last), bss as u16);
                let server = false;
                self.event(ap, EventKind::EapTimeout { mac, bss, server });
            }
            Act::PskMismatch(last, ap, bss) => {
                let (mac, bss) = (World::mac(last), bss as u16);
                self.event(ap, EventKind::PskMismatch { mac, bss });
            }
            Act::Unknown(ap) => self.radius.unknown(now_ms(), ap),
            Act::RadioDown(ap, radio) => {
                self.aps[ap].radios[radio].up = false;
                let phy = RADIOS[radio].into();
                self.event(ap, EventKind::RadioDown { phy });
                let gone: Vec<_> = (0..self.clients.len())
                    .filter(|&i| {
                        self.clients[i]
                            .at
                            .is_some_and(|(a, b)| a == ap && BSSS[b].2 == radio)
                    })
                    .collect();
                for i in gone {
                    self.leave(i);
                }
            }
            Act::LinkDown(ap, secs) => {
                self.aps[ap].away_until = self.start.elapsed().as_secs_f64() + secs;
            }
            Act::RadioUp(ap, radio) => {
                self.aps[ap].radios[radio].up = true;
                let phy = RADIOS[radio].into();
                self.event(ap, EventKind::RadioUp { phy });
            }
            Act::ApReboot(ap, secs) => {
                self.aps[ap].away_until = self.start.elapsed().as_secs_f64() + secs;
                let on: Vec<usize> = (0..self.clients.len())
                    .filter(|&i| self.clients[i].at.is_some_and(|(a, _)| a == ap))
                    .collect();
                for i in on {
                    // Gone with the AP, which says nothing of it.
                    let Some((_, bss)) = self.clients[i].at.take() else {
                        continue;
                    };
                    let (last, base) = (self.clients[i].last, self.clients[i].base);
                    self.act(&Act::Join(last, 1 - ap, bss, base - roaming::FAR_DB));
                    if !roaming::STICKY.contains(&last) {
                        let back = Act::Join(last, ap, bss, base);
                        self.later.push((self.t + secs + 3.0, back));
                    }
                }
            }
            Act::Query(last) => {
                let Some((ap, bss)) = find(self, last).and_then(|i| self.clients[i].at) else {
                    return;
                };
                let (mac, bss) = (World::mac(last), bss as u16);
                let reason = roaming::LOW_SIGNAL;
                self.event(ap, EventKind::BtmQuery { mac, bss, reason });
                let status = roaming::DECLINED;
                let target = None;
                self.event(
                    ap,
                    EventKind::BtmResponse {
                        mac,
                        bss,
                        status,
                        target,
                    },
                );
            }
            Act::Measured(ap, id, last, m) => {
                let Some(i) = find(self, last) else { return };
                let Some((at, bss)) = self.clients[i].at.filter(|(a, _)| *a == ap) else {
                    return;
                };
                let (base, band) = (self.clients[i].base, BSSS[bss].2);
                // Another band a little weaker, the other AP much weaker.
                let mut ours = Vec::new();
                for (a, sim) in self.aps.iter().enumerate() {
                    if self.t < sim.away_until {
                        continue;
                    }
                    for (b, &(_, ssid, r, _)) in BSSS.iter().enumerate() {
                        let radio = &sim.radios[r];
                        if !radio.up {
                            continue;
                        }
                        let dbm =
                            base - 3.0 * r.abs_diff(band) as f64 - if a == at { 0.0 } else { 14.0 };
                        let class = [81, 128, 131][r];
                        ours.push(measure::heard(
                            bssid(a, b),
                            class,
                            radio.channel as u8,
                            dbm,
                            ssid,
                        ));
                    }
                }
                let report = measure::report(m, ours, base);
                let mac = World::mac(last);
                let bss = bss as u16;
                self.event(
                    ap,
                    EventKind::Measured(Measurement {
                        id,
                        mac,
                        bss,
                        report,
                    }),
                );
            }
            Act::HomeBy(last, home, home_bss, signal) => {
                let Some((ap, bss)) = find(self, last).and_then(|i| self.clients[i].at) else {
                    return;
                };
                if ap == home {
                    return;
                }
                let mac = World::mac(last);
                let answer = EventKind::BtmResponse {
                    mac,
                    bss: bss as u16,
                    status: 0,
                    target: Some(bssid(home, home_bss)),
                };
                self.event(ap, answer);
                let join = Act::Join(last, home, home_bss, signal);
                self.later.push((self.t + 1.0, join));
            }
            Act::Violation(last, ap, guard) => {
                let at = find(self, last).and_then(|i| self.clients[i].at);
                let (ifname, _, _, vlan) = BSSS[at.map_or(1, |(_, b)| b)];
                let (ip, detail, dropped) = match guard {
                    Guard::Arp => (
                        Some(IpAddr::from([192, 0, 2, 13])),
                        "claims 192.0.2.13, bound to 00:00:5e:ef:10:03".to_owned(),
                        false,
                    ),
                    Guard::Tag => (None, "sends frames tagged for VLAN 0".to_owned(), true),
                    _ => (
                        None,
                        "advertises itself as a router: a default route for 1800 s, the prefix 2001:db8:66::/64"
                            .to_owned(),
                        false,
                    ),
                };
                let v = Violation {
                    guard,
                    mac: World::mac(last),
                    ifname: ifname.into(),
                    vlan,
                    ip,
                    detail,
                    dropped,
                    repeats: 2,
                };
                self.event(ap, EventKind::GuardViolation(v));
            }
            Act::Claim(proxy, owner) => {
                let Some((ap, bss)) = find(self, proxy).and_then(|i| self.clients[i].at) else {
                    return;
                };
                let (ifname, _, _, vlan) = BSSS[bss];
                let ip = services::leased(owner);
                let v = Violation {
                    guard: Guard::Arp,
                    mac: World::mac(proxy),
                    ifname: ifname.into(),
                    vlan,
                    ip: Some(ip.into()),
                    detail: format!("claims {ip}, bound to {}", mac::format(World::mac(owner))),
                    dropped: false,
                    repeats: 1,
                };
                self.event(ap, EventKind::GuardViolation(v));
            }
        }
    }

    /// Runs the script and the counters up to now.
    fn advance(&mut self) {
        let now = self.start.elapsed().as_secs_f64();
        while self.cycle + SCRIPT[self.step].0 <= now {
            let act = &SCRIPT[self.step].1;
            self.act(act);
            self.step += 1;
            if self.step == SCRIPT.len() {
                self.step = 0;
                self.cycle += CYCLE;
            }
        }
        let (due, later) = self.later.drain(..).partition(|(at, _)| *at <= now);
        self.later = later;
        for (_, act) in due {
            self.act(&act);
        }
        let dt = now - self.t;
        self.t = now;
        if dt <= 0.0 {
            return;
        }
        let mut airtime = [[(0.0, 0.0); 3]; 2];
        for i in 0..self.clients.len() {
            let wobble = self.noise();
            let burst = self.noise();
            let t = self.t;
            let c = &mut self.clients[i];
            let Some((ap, bss)) = c.at else { continue };
            let radio = BSSS[bss].2;
            let signal = c.base + 4.0 * (t / 9.0 + c.phase).sin() + 3.0 * wobble;
            // Bursts of traffic on a slow swell, quiet in between.
            let swell = ((t / 23.0 + c.phase).sin() + 1.0) / 2.0;
            let active = swell > 0.35 || burst > 0.3;
            let down = if active {
                c.traffic * (0.4 + swell + burst)
            } else {
                c.traffic * 0.002
            };
            let up = down * 0.12;
            let (tx_mbps, _, _) = rate(c.phy, c.nss, signal, radio, true);
            let (rx_mbps, _, _) = rate(c.phy, c.nss, signal, radio, false);
            let down_b = down / 8.0 * dt;
            let up_b = up / 8.0 * dt;
            c.tx_bytes += down_b;
            c.rx_bytes += up_b;
            let sent = c.tx_packets.floor();
            c.tx_packets += down_b / 1200.0 + IDLE_FRAMES * dt;
            c.rx_packets += up_b / 900.0;
            let snr = signal - f64::from(NOISE[radio]);
            let retry = (0.02 + (32.0 - snr) * 0.012).clamp(0.01, 0.35);
            // Retries of the frames sent whole, as the counters a station
            // reports have it, so the ratio stays within the frames sent.
            c.tx_retries += (c.tx_packets.floor() - sent) * retry;
            let tx_us = down * dt / tx_mbps;
            let rx_us = up * dt / rx_mbps;
            c.tx_airtime_us += tx_us;
            c.rx_airtime_us += rx_us;
            c.idle_s = if active {
                0.05 + burst.abs() * 0.3
            } else {
                c.idle_s + dt
            };
            airtime[ap][radio].0 += tx_us / 1000.0;
            airtime[ap][radio].1 += rx_us / 1000.0;
        }
        for (ap, air) in airtime.iter().enumerate() {
            for (r, &(tx, rx)) in air.iter().enumerate() {
                let n = self.noise();
                let radio = &mut self.aps[ap].radios[r];
                if !radio.up {
                    continue;
                }
                let ms = dt * 1000.0;
                // Beacons and management on top of the clients' own airtime.
                let tx = tx + ms * 0.012;
                let rx = rx + ms * 0.02;
                let foreign = ms * (FOREIGN_BUSY[r] * (1.0 + n)) / 100.0;
                radio.active_ms += ms as u64;
                radio.tx_ms += tx as u64;
                radio.rx_ms += rx as u64;
                radio.busy_ms += (tx + rx + foreign).min(ms) as u64;
                radio.noise_dbm = NOISE[r] + (n * 2.4).round() as i8;
            }
        }
    }

    /// The flows of the AP's clients: each one's largest connections, or
    /// every one when `full`.
    fn flows(&mut self, ap: usize, seq: u64, full: bool) -> Flows {
        self.advance();
        let t = self.t;
        let clients = self
            .clients
            .iter()
            .filter(|c| c.at.is_some_and(|(x, _)| x == ap))
            .map(|c| {
                let traffic = flows::Traffic {
                    mac: World::mac(c.last),
                    last: c.last,
                    conns: PROFILES.get(usize::from(c.last) - 1).map_or(3, |p| p.1),
                    down: c.tx_bytes,
                    up: c.rx_bytes,
                    connected_s: t - c.since,
                    t,
                };
                flows::client(&traffic, if full { usize::MAX } else { flows::TOP })
            })
            .collect();
        Flows {
            seq,
            complete: true,
            clients,
        }
    }

    /// Carries out a command on the AP as its hostapd would: its result, or
    /// `None` for one the AP never answers.
    fn command(&mut self, ap: usize, id: u64, kind: &CommandKind) -> Option<(bool, String)> {
        self.advance();
        let mac = match kind {
            CommandKind::Kick { mac }
            | CommandKind::Block { mac }
            | CommandKind::Unblock { mac }
            | CommandKind::Steer { mac, .. }
            | CommandKind::Measure { mac, .. } => *mac,
            // The list the AP's deny lists are made to hold: whoever is on
            // it and here goes.
            CommandKind::SyncBlocks { macs } => {
                self.blocked = macs.iter().copied().collect();
                let gone: Vec<usize> = (0..self.clients.len())
                    .filter(|&i| {
                        let c = &self.clients[i];
                        c.at.is_some_and(|(a, _)| a == ap)
                            && self.blocked.contains(&World::mac(c.last))
                    })
                    .collect();
                for i in gone {
                    self.leave(i);
                }
                return Some((true, "OK".into()));
            }
            // The radio moves at once, as a switch its clients follow.
            CommandKind::ChannelSwitch {
                radio,
                channel,
                width_mhz,
                ..
            } => {
                let r = self.aps[ap].radios.iter_mut().find(|r| r.band == *radio)?;
                (r.channel, r.width_mhz) = (*channel, *width_mhz);
                return Some((true, format!("on channel {channel}")));
            }
            CommandKind::TxPower { radio, dbm } => {
                let r = self.aps[ap].radios.iter_mut().find(|r| r.band == *radio)?;
                r.txpower_mbm = i32::from(*dbm) * 100;
                return Some((true, format!("{dbm} dBm")));
            }
            CommandKind::SyncLimits { limits } => {
                return Some((true, format!("{} limits", limits.len())));
            }
            CommandKind::SpeedTest { .. } => unreachable!("the agent runs it"),
        };
        let i = self.clients.iter().position(|c| World::mac(c.last) == mac);
        let here = i.and_then(|i| {
            let at = self.clients[i].at.filter(|(a, _)| *a == ap)?;
            Some((i, at.1))
        });
        let ok = Some((true, "OK".to_owned()));
        match *kind {
            CommandKind::Block { .. } => {
                self.blocked.insert(mac);
                if let Some((i, bss)) = here {
                    self.homes.insert(mac, (ap, bss));
                    self.leave(i);
                }
                ok
            }
            CommandKind::Unblock { .. } => {
                // A client a block put off goes back to where it was.
                self.blocked.remove(&mac);
                if let (Some((a, b)), Some(i)) = (self.homes.remove(&mac), i) {
                    let c = &self.clients[i];
                    self.later
                        .push((self.t + REJOIN_S, Act::Join(c.last, a, b, c.base)));
                }
                ok
            }
            CommandKind::SyncBlocks { .. }
            | CommandKind::ChannelSwitch { .. }
            | CommandKind::TxPower { .. }
            | CommandKind::SyncLimits { .. }
            | CommandKind::SpeedTest { .. } => unreachable!("answered above"),
            _ if here.is_none() => Some((false, "not associated here".into())),
            CommandKind::Measure { measure, .. } => {
                let (i, bss) = here?;
                let last = self.clients[i].last;
                let (ok, detail) = measure::answer(last != SILENT, measure, BSSS[bss].0);
                if ok {
                    let report = Act::Measured(ap, id, last, measure);
                    self.later.push((self.t + measure::delay(measure), report));
                }
                Some((ok, detail))
            }
            CommandKind::Kick { .. } if mac[5] == SILENT => None,
            CommandKind::Kick { .. } => {
                let (i, bss) = here?;
                let c = &self.clients[i];
                let join = Act::Join(c.last, ap, bss, c.base);
                self.later.push((self.t + REJOIN_S, join));
                self.leave(i);
                ok
            }
            CommandKind::Steer { target_bssid, .. } => {
                let (i, bss) = here?;
                // Only a BSS on a radio that is up is in the neighbor reports.
                let target = (0..self.aps.len()).find_map(|a| {
                    let b = (0..BSSS.len()).find(|&b| bssid(a, b) == target_bssid)?;
                    let up = self.t >= self.aps[a].away_until && self.aps[a].radios[BSSS[b].2].up;
                    up.then_some((a, b))
                });
                let Some((a, b)) = target else {
                    return Some((
                        false,
                        "unknown target BSS: not in the neighbor reports".into(),
                    ));
                };
                let (last, base) = (self.clients[i].last, self.clients[i].base);
                let bss = bss as u16;
                if last == roaming::DECLINER {
                    let status = roaming::DECLINED;
                    let target = None;
                    self.event(
                        ap,
                        EventKind::BtmResponse {
                            mac,
                            bss,
                            status,
                            target,
                        },
                    );
                    return Some((
                        false,
                        format!(
                            "{}: declined: no suitable candidates",
                            BSSS[usize::from(bss)].0
                        ),
                    ));
                }
                let target = Some(target_bssid);
                self.event(
                    ap,
                    EventKind::BtmResponse {
                        mac,
                        bss,
                        status: 0,
                        target,
                    },
                );
                let join = Act::Join(last, a, b, base + 3.0);
                self.later.push((self.t + STEER_S, join));
                ok
            }
        }
    }

    /// The next spectrum of the AP's radio of that name, or why it cannot
    /// scan: it has none, or it is down.
    fn spectrum(&mut self, ap: usize, radio: &str) -> Result<SpectrumFrame, &'static str> {
        self.advance();
        let i = RADIOS
            .iter()
            .position(|r| *r == radio)
            .ok_or("no such radio")?;
        let r = self.aps[ap].radios[i].clone();
        if !r.up {
            return Err("the radio is down");
        }
        let clients = self
            .clients
            .iter()
            .filter(|c| c.at.is_some_and(|(a, b)| a == ap && BSSS[b].2 == i));
        let busy = FOREIGN_BUSY[i] / 200.0 + 0.04 * clients.count() as f64;
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let t = self.t;
        Ok(spectrum::frame(radio, &r, busy, t, at_ms, &mut || {
            self.noise()
        }))
    }

    /// The AP of `name` reboots, its link down for `secs`, onto `image`
    /// unless the image is a bad one, which leaves it on what it ran.
    fn reboot(&mut self, name: &str, image: &str, secs: f64) {
        self.advance();
        let Some(a) = self.aps.iter_mut().find(|a| a.name == name) else {
            return;
        };
        a.away_until = self.t + secs;
        if !image.contains("-bad-") {
            let rest: Vec<&str> = a.manifest.lines().skip(1).collect();
            a.manifest = format!("image:     {image}\n{}", rest.join("\n"));
        }
    }

    /// Whether the AP's link is down by the script.
    fn away(&mut self, ap: usize) -> bool {
        self.advance();
        self.t < self.aps[ap].away_until
    }

    fn snapshot(&mut self, ap: usize, seq: u64) -> Snapshot {
        self.advance();
        let t = self.t;
        let jitter = self.noise();
        let a = &self.aps[ap];
        let load: f64 = self
            .clients
            .iter()
            .filter(|c| c.at.is_some_and(|(x, _)| x == ap))
            .map(|c| c.traffic)
            .sum();
        let mut temps = vec![
            ("cpu-thermal", 51.0 + 2.0 * (t / 40.0).sin()),
            ("nss-top-thermal", 57.0 + 1.5 * (t / 55.0).sin()),
            ("gephy-thermal", 46.0 + (t / 70.0).sin()),
        ];
        if a.radio_temps {
            temps.extend([(RADIOS[0], 54.0), (RADIOS[1], 63.5), (RADIOS[2], 61.0)]);
        }
        let mut stations: Vec<Station> = self
            .clients
            .iter()
            .filter_map(|c| {
                let (x, bss) = c.at?;
                (x == ap).then(|| station(c, bss, t))
            })
            .collect();
        stations.sort_by_key(|s| s.mac);
        let mut auth: Vec<_> = self
            .clients
            .iter()
            .filter_map(|c| {
                let (x, bss) = c.at?;
                let mut auth = radius::auth(c.last, bss, c.ft);
                auth.authorized = c.authorized;
                (x == ap).then(|| (World::mac(c.last), auth))
            })
            .collect();
        auth.sort_by_key(|(m, _)| *m);
        let mut caps: Vec<_> = self
            .clients
            .iter()
            .filter(|c| c.at.is_some_and(|(x, _)| x == ap))
            .map(|c| (World::mac(c.last), roaming::caps(c.phy, c.nss)))
            .collect();
        caps.sort_by_key(|(m, _)| *m);
        Snapshot {
            seq,
            uptime_s: a.booted_s + t as u32,
            load_milli: (120.0 + 90.0 * (t / 17.0).sin().abs() + 40.0 * jitter) as u32,
            mem_avail_kb: 212_000 - (t as u32 % 600) * 3,
            nss_load_pct: (2.0 + load / 12e6 + 2.0 * jitter).clamp(1.0, 60.0) as u8,
            temps: temps
                .into_iter()
                .map(|(zone, c)| Temp {
                    zone: zone.into(),
                    milli_c: (c * 1000.0 + 300.0 * jitter) as i32,
                })
                .collect(),
            radios: a.radios.clone(),
            bsss: BSSS
                .iter()
                .enumerate()
                .map(|(i, &(ifname, ssid, radio, vlan))| Bss {
                    ifname: ifname.into(),
                    bssid: bssid(ap, i),
                    ssid: ssid.into(),
                    phy: RADIOS[radio].into(),
                    vlan,
                })
                .collect(),
            stations,
            config_sha256: self.aps[ap].installed,
            clock_synced: true,
            power_limits: power_limits(),
            auth,
            caps,
            offload_held: false,
        }
    }
}

/// Milliseconds since the epoch.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn bssid(ap: usize, bss: usize) -> [u8; 6] {
    [0x02, 0, 0, 0x0a, ap as u8 + 1, bss as u8]
}

/// The rate a client is heard at: Mbit/s, MCS and mode, from its signal on
/// the radio's band and width; uplink a little slower than downlink.
fn rate(phy: RateMode, nss: u8, signal: f64, radio: usize, tx: bool) -> (f64, u8, RateMode) {
    const LEGACY: [f64; 8] = [6.0, 9.0, 12.0, 18.0, 24.0, 36.0, 48.0, 54.0];
    const HT20: [f64; 8] = [6.5, 13.0, 19.5, 26.0, 39.0, 52.0, 58.5, 65.0];
    const VHT80: [f64; 10] = [
        32.5, 65.0, 97.5, 130.0, 195.0, 260.0, 292.5, 325.0, 390.0, 433.3,
    ];
    const HE80: [f64; 12] = [
        36.0, 72.1, 108.1, 144.1, 216.2, 288.2, 324.3, 360.3, 432.4, 480.4, 540.4, 600.5,
    ];
    let width = [0.239, 1.0, 2.0][radio];
    let snr = signal - f64::from(NOISE[radio]) - if tx { 0.0 } else { 4.0 };
    let step = |n: usize| ((snr - 6.0) / 3.0).clamp(0.0, (n - 1) as f64) as usize;
    let streams = f64::from(nss);
    match phy {
        RateMode::Legacy => (LEGACY[step(8)], 0, RateMode::Legacy),
        RateMode::Ht => {
            let m = step(8);
            (
                HT20[m] * streams,
                (m + 8 * (usize::from(nss) - 1)) as u8,
                RateMode::Ht,
            )
        }
        RateMode::Vht => {
            let m = step(10);
            (VHT80[m] * streams, m as u8, RateMode::Vht)
        }
        RateMode::He => {
            let m = step(12);
            (HE80[m] * streams * width, m as u8, RateMode::He)
        }
    }
}

fn station(c: &Client, bss: usize, t: f64) -> Station {
    let radio = BSSS[bss].2;
    let signal = c.base + 4.0 * (t / 9.0 + c.phase).sin();
    let (tx, tx_mcs, tx_mode) = rate(c.phy, c.nss, signal, radio, true);
    let (rx, rx_mcs, rx_mode) = rate(c.phy, c.nss, signal, radio, false);
    let streams = |mode| match mode {
        RateMode::Vht | RateMode::He => c.nss,
        _ => 0,
    };
    Station {
        mac: World::mac(c.last),
        bss: bss as u16,
        signal: signal.round() as i8,
        signal_avg: c.base.round() as i8,
        rx_bytes: c.rx_bytes as u64,
        tx_bytes: c.tx_bytes as u64,
        rx_packets: c.rx_packets as u64,
        tx_packets: c.tx_packets as u64,
        tx_retries: c.tx_retries as u32,
        tx_failed: (c.tx_retries / 40.0) as u32,
        tx_rate_kbps: (tx * 1000.0) as u32,
        rx_rate_kbps: (rx * 1000.0) as u32,
        tx_mcs,
        rx_mcs,
        tx_mode,
        rx_mode,
        tx_nss: streams(tx_mode),
        rx_nss: streams(rx_mode),
        tx_airtime_us: c.tx_airtime_us as u64,
        rx_airtime_us: c.rx_airtime_us as u64,
        inactive_ms: (c.idle_s * 1000.0) as u32,
        connected_s: (t - c.since) as u32,
        vlan: c.vlan,
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, msg: &AgentMsg) -> io::Result<()> {
    let mut out = Vec::new();
    write_frame(&mut out, msg)?;
    w.write_all(&out).await?;
    w.flush().await
}

/// A connection to the controller's agent listener at `addr` with the key
/// `pem`, once both ends stated the same protocol, and what came after that.
async fn dial(addr: SocketAddr, pem: &str) -> io::Result<(TlsStream<TcpStream>, Vec<u8>)> {
    let me = Identity::from_pem(pem).map_err(io::Error::other)?;
    let controller = Identity::from_pem(KEY_CONTROLLER).map_err(io::Error::other)?;
    let connector = TlsConnector::from(tls::client_config(&me, controller.public_key()));
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("controller").map_err(io::Error::other)?;
    let mut link = connector.connect(name, tcp).await?;
    link.write_all(&version::frame(PROTOCOL)).await?;
    let (mut buf, mut chunk) = (Vec::new(), [0; 4096]);
    loop {
        if let Some((body, n)) = frame_body(&buf)? {
            let theirs = version::decode(body);
            if theirs != PROTOCOL {
                let why = format!("controller speaks protocol {theirs}");
                return Err(io::Error::other(why));
            }
            buf.drain(..n);
            return Ok((link, buf));
        }
        let n = read(&mut link, &mut chunk).await?;
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// One AP's agent for as long as the controller keeps it.
async fn agent(
    addr: SocketAddr,
    ap: usize,
    pem: &'static str,
    world: Arc<Mutex<World>>,
) -> io::Result<()> {
    let (link, mut buf) = dial(addr, pem).await?;
    let (mut rd, mut wr) = tokio::io::split(link);
    let mut chunk = [0; 4096];
    let hello = {
        let w = world.lock().unwrap_or_else(|e| e.into_inner());
        let a = &w.aps[ap];
        Hello {
            ap: a.name.into(),
            manifest: a.manifest.clone(),
            kernel: a.kernel.into(),
            hostapd: "2:2.10-21".into(),
            agent: env!("CARGO_PKG_VERSION").into(),
        }
    };
    send(&mut wr, &AgentMsg::Hello(hello)).await?;

    let mut tick = Duration::from_secs(15);
    let mut next = tokio::time::Instant::now();
    let mut cadence = Duration::from_secs(60);
    let mut next_flows = next;
    let mut events = interval(Duration::from_millis(250));
    // The radios scanning, and the eighth of a second their frames come at.
    let mut scans = BTreeSet::new();
    let mut frames = interval(Duration::from_millis(125));
    frames.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let (mut seq, mut last, mut want_key) = (0, None::<Snapshot>, true);
    let mut flows_seq = 0;
    // The limits the controller gave and their states as last sent, and the
    // capture being made up, a chunk a second.
    let (mut limits, mut sent_states) = (None::<Vec<Limit>>, None);
    let mut capture = None::<tools::Capture>;
    let mut chunks = interval(Duration::from_secs(1));
    let mut mdns = services::Sent::default();
    let unix_s = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    let flows = |seq: &mut u64, full| {
        *seq += 1;
        let mut w = world.lock().unwrap_or_else(|e| e.into_inner());
        AgentMsg::Flows(w.flows(ap, *seq, full))
    };
    loop {
        // What came with the version frame too.
        while let Some((msg, used)) = decode_frame::<CtlMsg>(&buf)? {
            buf.drain(..used);
            match msg {
                CtlMsg::SetTick { secs } => {
                    tick = Duration::from_secs(secs.into());
                    next = tokio::time::Instant::now();
                }
                CtlMsg::WantKey => want_key = true,
                CtlMsg::Ping(n) => send(&mut wr, &AgentMsg::Pong(n)).await?,
                CtlMsg::FlowCadence { secs } => {
                    cadence = Duration::from_secs(secs.into());
                    next_flows = tokio::time::Instant::now();
                }
                CtlMsg::WantFlows { full } => send(&mut wr, &flows(&mut flows_seq, full)).await?,
                CtlMsg::Command(cmd) => {
                    if let CommandKind::SpeedTest { secs, max_bytes } = cmd.kind {
                        let (time, bytes) = u6e_proto::speedtest::bounds(secs, max_bytes);
                        let detail = format!(
                            "started: {} s and {} MiB each way at most",
                            time.as_secs(),
                            bytes >> 20
                        );
                        let r = CommandResult {
                            id: cmd.id,
                            ok: true,
                            detail,
                        };
                        send(&mut wr, &AgentMsg::Result(r)).await?;
                        tokio::spawn(async move {
                            if let Err(e) = speedtest::run(addr, pem, ap, cmd.id, time, bytes).await
                            {
                                eprintln!("replay: ap{}: speed test: {e}", ap + 1);
                            }
                        });
                        continue;
                    }
                    if let CommandKind::SyncLimits { limits: given } = &cmd.kind {
                        limits = Some(given.clone());
                        sent_states = None;
                    }
                    let done = world
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .command(ap, cmd.id, &cmd.kind);
                    if let Some((ok, detail)) = done {
                        let r = CommandResult {
                            id: cmd.id,
                            ok,
                            detail,
                        };
                        send(&mut wr, &AgentMsg::Result(r)).await?;
                    }
                }
                CtlMsg::SpectrumStart { radio } => {
                    let can = world
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .spectrum(ap, &radio)
                        .map(|_| "started");
                    if can.is_ok() {
                        scans.insert(radio.clone());
                    }
                    let (running, reason) = (can.is_ok(), can.unwrap_or_else(|why| why).into());
                    let state = AgentMsg::SpectrumState {
                        radio,
                        running,
                        reason,
                    };
                    send(&mut wr, &state).await?;
                }
                CtlMsg::SpectrumStop { radio } => {
                    scans.remove(&radio);
                    let state = AgentMsg::SpectrumState {
                        radio,
                        running: false,
                        reason: "stopped".into(),
                    };
                    send(&mut wr, &state).await?;
                }
                // The guards bind what they are seeded with.
                CtlMsg::SeedBindings(b) => send(&mut wr, &AgentMsg::Bindings(b)).await?,
                CtlMsg::CaptureStart(req) if capture.is_some() => {
                    let busy = AgentMsg::Capture(CaptureState {
                        id: req.id,
                        running: false,
                        mechanism: None,
                        bytes: 0,
                        packets: 0,
                        dropped: 0,
                        reason: "refused: a capture runs on this AP".into(),
                    });
                    send(&mut wr, &busy).await?;
                }
                CtlMsg::CaptureStart(req) => {
                    let (c, state) = tools::Capture::start(ap, req, unix_s());
                    send(&mut wr, &state).await?;
                    capture = Some(c);
                }
                CtlMsg::CaptureStop { id } => {
                    if let Some(c) = capture.take_if(|c| c.request.id == id) {
                        let stopped = c.state(false, u6e_proto::capture::STOPPED);
                        send(&mut wr, &stopped).await?;
                    }
                }
                CtlMsg::CaptureAck { id, seq } => {
                    if let Some(c) = capture.as_mut().filter(|c| c.request.id == id) {
                        c.ack(seq);
                    }
                }
                // Taken as is, in place: the AP reports it installed.
                CtlMsg::ApplyConfig(c) => {
                    let radios = c.radios.iter().map(|r| RadioApplied {
                        radio: r.radio,
                        mechanism: Mechanism::InPlace,
                    });
                    let applied = ConfigApplied {
                        sha256: c.sha256,
                        ok: true,
                        radios: radios.collect(),
                        detail: "set in place".into(),
                    };
                    world.lock().unwrap_or_else(|e| e.into_inner()).aps[ap].installed =
                        Some(c.sha256);
                    send(&mut wr, &AgentMsg::ConfigApplied(applied)).await?;
                }
                _ => {}
            }
        }
        tokio::select! {
            () = sleep_until(next) => {
                if world.lock().unwrap_or_else(|e| e.into_inner()).away(ap) {
                    return Err(io::Error::other("link down by the script"));
                }
                seq += 1;
                let snap = world.lock().unwrap_or_else(|e| e.into_inner()).snapshot(ap, seq);
                let msg = match (&last, want_key) {
                    (Some(prev), false) => delta::diff(prev, &snap).map(AgentMsg::Delta),
                    _ => None,
                };
                send(&mut wr, &msg.unwrap_or_else(|| AgentMsg::Key(snap.clone()))).await?;
                if let Some(l) = &limits {
                    let now = tools::states(l, &snap);
                    if sent_states.as_ref() != Some(&now) {
                        send(&mut wr, &AgentMsg::Limits(now.clone())).await?;
                        sent_states = Some(now);
                    }
                }
                (last, want_key) = (Some(snap), false);
                let read = {
                    let w = world.lock().unwrap_or_else(|e| e.into_inner());
                    let boot_ms = u64::from(w.aps[ap].booted_s) * 1000 + (w.t * 1000.0) as u64;
                    let at = |l: u8| w.clients.iter().find(|c| c.last == l).and_then(|c| c.at);
                    services::table(w.t, boot_ms, ap, at)
                };
                if let Some(m) = mdns.next(read) {
                    send(&mut wr, &AgentMsg::Services(m)).await?;
                }
                next += tick;
            }
            () = sleep_until(next_flows) => {
                send(&mut wr, &flows(&mut flows_seq, false)).await?;
                next_flows += cadence;
            }
            _ = events.tick() => {
                // Looked at here too: the snapshot ticks follow the
                // controller's cadence, slow while nobody watches.
                if world.lock().unwrap_or_else(|e| e.into_inner()).away(ap) {
                    return Err(io::Error::other("link down by the script"));
                }
                let due = {
                    let mut w = world.lock().unwrap_or_else(|e| e.into_inner());
                    w.advance();
                    std::mem::take(&mut w.aps[ap].events)
                };
                for ev in due {
                    send(&mut wr, &AgentMsg::Event(ev)).await?;
                }
            }
            _ = frames.tick(), if !scans.is_empty() => {
                let mut stopped = Vec::new();
                for radio in &scans {
                    let frame = world.lock().unwrap_or_else(|e| e.into_inner()).spectrum(ap, radio);
                    match frame {
                        Ok(f) => send(&mut wr, &AgentMsg::Spectrum(f)).await?,
                        // A radio that went down ends its scan, as the helper would.
                        Err(why) => stopped.push((radio.clone(), why)),
                    }
                }
                for (radio, why) in stopped {
                    scans.remove(&radio);
                    let state = AgentMsg::SpectrumState {
                        radio,
                        running: false,
                        reason: why.into(),
                    };
                    send(&mut wr, &state).await?;
                }
            }
            _ = chunks.tick(), if capture.is_some() => {
                let (data, end) = capture.as_mut().map_or((None, None), |c| c.next(unix_s()));
                if let Some(m) = data {
                    send(&mut wr, &m).await?;
                }
                if let Some(m) = end {
                    send(&mut wr, &m).await?;
                    capture = None;
                }
            }
            n = read(&mut rd, &mut chunk) => buf.extend_from_slice(&chunk[..n?]),
        }
    }
}

async fn read<R: AsyncRead + Unpin>(r: &mut R, chunk: &mut [u8]) -> io::Result<usize> {
    match r.read(chunk).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        n => Ok(n),
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let admin = !args.iter().any(|a| a == "--viewer");
    let ha_down = args.iter().any(|a| a == "--ha-down");
    let bao_down = args.iter().any(|a| a == "--bao-down");
    let refused = args.iter().any(|a| a == "--mapping-refused");
    let flag = |name: &str| args.iter().find_map(|a| a.strip_prefix(name));
    let mut ui = String::new();
    if let Some(b) = flag("--brand=") {
        ui += &format!("brand = {b:?}\n");
    }
    if let Some(t) = flag("--theme=") {
        ui += &format!("theme = {t:?}\n");
    }
    let web = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map_or("127.0.0.1:8080", String::as_str);
    let public = |pem| Identity::from_pem(pem).map(|i| mac::hex(&i.public_key()));
    // The actions' decisions and the clients' history, kept for the next
    // replay like a controller's.
    let policy = std::env::temp_dir().join("u6e-replay-policy.json");
    let history = std::env::temp_dir().join("u6e-replay-history");
    let (remote, clone) = rf::repository()?;
    // Its signing key and kept images, the staging of one made up.
    let managed = std::env::temp_dir().join("u6e-replay-manage");
    // OpenBao's token, as the controller's timer keeps it.
    let bao_token = std::env::temp_dir().join("u6e-replay-bao-token");
    std::fs::write(&bao_token, vlans::TOKEN)?;
    // Home Assistant's token, as the role installs it.
    let token = std::env::temp_dir().join("u6e-replay-ha-token");
    std::fs::write(&token, "replay-token\n")?;
    let world = Arc::new(Mutex::new(World::new()));
    let mapping = Arc::clone(&world.lock().unwrap_or_else(|e| e.into_inner()).bao);
    mapping.lock().unwrap_or_else(|e| e.into_inner()).down = bao_down;
    if refused {
        vlans::refuse(&mapping);
    }
    let stager: Arc<dyn Stage> = Arc::new(manage::SimStage(Arc::clone(&world)));
    // The controller's own web listener goes unused: the one below is its
    // router behind what the sign-in proxy adds. The planner's channel table
    // is a made-up country's.
    let config = format!(
        "listen_agents = \"127.0.0.1:0\"\nlisten_http = \"127.0.0.1:0\"\nlisten_metrics = \"127.0.0.1:0\"\n\
         public_origin = \"http://{web}\"\npolicy_path = \"{}\"\nhistory_path = \"{}\"\n\
         captures_path = \"{}\"\nsocket = \"{}\"\n\
         [aps.ap1]\npublic_key = \"{}\"\naddress = \"192.0.2.16\"\n\
         [aps.ap2]\npublic_key = \"{}\"\naddress = \"192.0.2.17\"\n{}\
         [rf]\nremote = \"{}\"\nrepo = \"{}\"\nfile = \"{}\"\n\
         [rf.channels.ZZ]\n\"24\" = [{{ channels = \"1-13\" }}]\n\
         \"5\" = [{{ channels = \"36-48\" }}, {{ channels = \"52-64\", dfs = true }}, \
         {{ channels = \"149-177\" }}]\n\
         \"6\" = [{{ channels = \"1-93\" }}]\n\
         [leases]\nexporters = [\"{}\"]\n\
         [radius]\nloki = \"{}\"\nselector = '{{job=\"radius-auth\"}}'\n\
         [presence]\nurl = \"https://127.0.0.1:{}\"\nca = \"{}/ca.pem\"\ntoken = \"{}\"\n\
         leave_after_secs = 60\ndevices = [{{ mac = \"{}\", name = \"office_printer\" }}, \
         {{ mac = \"{}\", name = \"spare_phone\" }}]\n\
         [mac_auth]\nurl = \"https://127.0.0.1:{}\"\nca = \"{}/ca.pem\"\ntoken = \"{}\"\n\
         path = \"mac-auth\"\nvlans = [{}]\nssids = [\"{}\"]\n[ui]\n{}",
        policy.display(),
        history.display(),
        managed.join("captures").display(),
        managed.join("sock").display(),
        public(KEY_AP1).map_err(io::Error::other)?,
        public(KEY_AP2).map_err(io::Error::other)?,
        manage::sections(&managed)?,
        remote.display(),
        clone.display(),
        rf::FILE,
        exporter()?,
        radius::serve(Arc::clone(&world))?,
        ha::serve(ha_down).await?.port(),
        https::TLS,
        token.display(),
        mac::format(World::mac(7)),
        mac::format(World::mac(10)),
        bao::serve(mapping).await?.port(),
        https::TLS,
        bao_token.display(),
        vlans::VLANS.map(|v| v.to_string()).join(", "),
        vlans::SSID,
        ui,
    );
    let config = Config::parse(&config).map_err(io::Error::other)?;
    let identity = Identity::from_pem(KEY_CONTROLLER).map_err(io::Error::other)?;
    // On loopback a gigabyte goes by in a blink, and a headless browser
    // takes long to hand it to the page: a fifth of it keeps the Test page's
    // run as long as a real one.
    let mut timing = Timing::default();
    timing.speedtest.client.max_bytes = 200_000_000;
    let c =
        u6e_controller::start(&config, &identity, timing, Arc::new(Names), Some(stager)).await?;
    let user = HeaderValue::from_static(if admin { "operator" } else { "viewer" });
    let groups = HeaderValue::from_str(&config.admin_group).map_err(io::Error::other)?;
    let laptop = HeaderValue::from_static("192.0.2.12");
    let signed_in = move |mut req: Request| {
        let h = req.headers_mut();
        h.insert(USER_HEADER, user.clone());
        if !h.contains_key("x-forwarded-for") {
            h.insert("x-forwarded-for", laptop.clone());
        }
        if admin {
            h.insert(GROUPS_HEADER, groups.clone());
        } else {
            h.remove(GROUPS_HEADER);
        }
        async move { req }
    };
    let web_router =
        http::router(c.state.clone(), c.access.clone()).layer(middleware::map_request(signed_in));
    let listener = tokio::net::TcpListener::bind(web).await?;
    eprintln!(
        "replay: the UI is on http://{}/, its user {}",
        listener.local_addr()?,
        if admin { "an admin" } else { "not an admin" }
    );
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, web_router).await {
            eprintln!("replay: web listener: {e}");
        }
    });
    rf::seed(
        &c.state,
        &mut world.lock().unwrap_or_else(|e| e.into_inner()),
    );
    for (ap, pem) in [KEY_AP1, KEY_AP2].into_iter().enumerate() {
        let world = Arc::clone(&world);
        tokio::spawn(async move {
            // An AP that drops reconnects, as the real agent does.
            loop {
                while world.lock().unwrap_or_else(|e| e.into_inner()).away(ap) {
                    sleep(Duration::from_secs(1)).await;
                }
                if let Err(e) = agent(c.agents, ap, pem, Arc::clone(&world)).await {
                    eprintln!("replay: ap{}: {e}", ap + 1);
                }
                sleep(Duration::from_secs(1)).await;
            }
        });
    }
    std::future::pending().await
}
