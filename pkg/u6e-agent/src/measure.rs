//! The 802.11k measurements the controller asks of a client
//! (`CommandKind::Measure`), through hostapd: a Beacon Request (`REQ_BEACON`)
//! for every BSS the client hears, or a Link Measurement Request
//! (`REQ_LINK_MEASUREMENT`) for how it hears the AP. hostapd sends one only to
//! a client whose RM Enabled Capabilities advertise it, and reports the
//! answers as events on the BSS's control socket: `BEACON-REQ-TX-STATUS`,
//! then a `BEACON-RESP-RX` per Measurement Report element, or
//! `LINK-MSR-RESP-RX`.
//!
//! A Beacon Request names every channel of the three bands in AP Channel
//! Report subelements (the 2.4 and 5 GHz 20 MHz channels, the 6 GHz
//! preferred scanning channels), asks for each BSS's SSID alone of its frame
//! body, and for the Last Beacon Report Indication, which ends the wait for
//! more reports. The wait otherwise ends at the measurement's own bound
//! ([`wait`]), and so does a link measurement's.
//!
//! What a report holds is the client's: each event is read within bounds
//! (its hex, its subelements, an SSID of 32 bytes, cleaned), at most
//! [`MESSAGES_MAX`] events are read for one measurement and at most
//! `HEARD_MAX` BSSs kept, the rest counted.

use std::io::{self, ErrorKind};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use u6e_proto::msg::{
    Band, BeaconMode, BeaconReport, Event, EventKind, HEARD_MAX, HeardBss, LinkReport, Measure,
    MeasureReport, Measurement,
};
use u6e_proto::{mac, text};

use crate::clientsock::ClientSocket;
use crate::events::unprefixed;

/// The measurements that may run on the AP at once.
pub const RUNNING_MAX: usize = 4;
/// How long the request's acknowledgement is waited for, while the command
/// is answered: the controller waits 5 s for the whole command.
pub const ACK_WAIT: Duration = Duration::from_secs(1);
/// The most hostapd events read for one measurement: a client sends one
/// per BSS it heard, a few dozen.
pub const MESSAGES_MAX: usize = 512;
/// The longest Measurement Report element hostapd prints, in bytes.
const ELEMENT_MAX: usize = 255;
/// How long each channel is measured, in TUs: active, a probe's responses;
/// passive, a beacon at the usual 100 TU interval.
const ACTIVE_TU: u16 = 50;
const PASSIVE_TU: u16 = 110;
/// The channels a Beacon Request names, by global operating class.
const CHANNELS: [(u8, &[u8]); 6] = [
    (81, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]),
    (115, &[36, 40, 44, 48]),
    (118, &[52, 56, 60, 64]),
    (
        121,
        &[100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144],
    ),
    (125, &[149, 153, 157, 161, 165, 169, 173, 177]),
    (
        131,
        &[
            5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229,
        ],
    ),
];
/// Beacon Request subelements (IEEE 802.11-2020, table 9-107).
const SUB_DETAIL: u8 = 2;
const SUB_REQUEST: u8 = 10;
const SUB_AP_CHANNEL: u8 = 51;
const SUB_LAST_INDICATION: u8 = 164;
/// Beacon report subelements (table 9-127).
const SUB_FRAME_BODY: u8 = 1;
/// The Measurement Report Mode bits of a declined measurement: late,
/// incapable, refused.
const DECLINED: u8 = 0x07;
/// The fixed fields a Beacon report holds before its subelements, and those
/// a reported frame body holds before its elements.
const FIXED: usize = 26;
const BODY_FIXED: usize = 12;
const SSID_MAX: usize = 32;
const EID_SSID: u8 = 0;
const EID_TPC_REPORT: u8 = 35;

/// How long a client's report is waited for: a scan of every channel takes
/// a laptop 4 s active and 8 s passive; hostapd forgets a link measurement
/// request after 5 s.
pub fn wait(m: Measure) -> Duration {
    Duration::from_secs(match m {
        Measure::Beacon(BeaconMode::Table) => 3,
        Measure::Beacon(BeaconMode::Active) => 10,
        Measure::Beacon(BeaconMode::Passive) => 15,
        Measure::Link => 5,
    })
}

/// hostapd's request for `m` of `mac`, a client of a BSS on `band`.
pub fn request(mac: [u8; 6], m: Measure, band: Band) -> String {
    let mode = match m {
        Measure::Link => return format!("REQ_LINK_MEASUREMENT {}", mac::format(mac)),
        Measure::Beacon(mode) => mode,
    };
    let (code, tu) = match mode {
        BeaconMode::Passive => (0, PASSIVE_TU),
        BeaconMode::Active => (1, ACTIVE_TU),
        BeaconMode::Table => (2, 0),
    };
    // The operating class must be one of the client's bands; channel 255
    // leaves the channels to the AP Channel Reports.
    let op_class = match band {
        Band::B24 => 81,
        Band::B5 => 115,
        Band::B6 => 131,
    };
    let mut r = vec![op_class, 255, 0, 0];
    r.extend(tu.to_le_bytes());
    r.push(code);
    r.extend([0xff; 6]);
    let mut sub = |id: u8, data: &[u8]| {
        r.push(id);
        r.push(data.len() as u8);
        r.extend(data);
    };
    // The fixed fields and the requested elements: the SSID alone.
    sub(SUB_DETAIL, &[1]);
    sub(SUB_REQUEST, &[EID_SSID]);
    sub(SUB_LAST_INDICATION, &[1]);
    for (class, channels) in CHANNELS {
        sub(SUB_AP_CHANNEL, &[&[class][..], channels].concat());
    }
    format!("REQ_BEACON {} {}", mac::format(mac), mac::hex(&r))
}

/// What hostapd says of a measurement.
#[derive(Debug, PartialEq)]
enum Heard {
    /// The request went out, and the client acknowledged it or not.
    Sent { mac: [u8; 6], token: u8, ack: bool },
    /// One Measurement Report element of a beacon report: its mode and, for
    /// a measurement made, its body.
    Beacon {
        mac: [u8; 6],
        token: u8,
        mode: u8,
        body: Vec<u8>,
    },
    Link {
        mac: [u8; 6],
        token: u8,
        body: Vec<u8>,
    },
}

/// The measurement event `msg` is, if it is one.
fn heard(msg: &str) -> Option<Heard> {
    let mut f = unprefixed(msg).split_whitespace();
    let name = f.next()?;
    let mac = mac::parse(f.next()?)?;
    let token = f.next()?.parse().ok()?;
    let h = match name {
        "BEACON-REQ-TX-STATUS" => Heard::Sent {
            mac,
            token,
            ack: match f.next()? {
                "ack=1" => true,
                "ack=0" => false,
                _ => return None,
            },
        },
        "BEACON-RESP-RX" => Heard::Beacon {
            mac,
            token,
            mode: u8::from_str_radix(f.next()?, 16).ok()?,
            // A declined measurement has no body.
            body: f.next().map_or(Some(Vec::new()), unhex)?,
        },
        "LINK-MSR-RESP-RX" => Heard::Link {
            mac,
            token,
            body: unhex(f.next()?)?,
        },
        _ => return None,
    };
    f.next().is_none().then_some(h)
}

/// The bytes of `s`, hex of at most [`ELEMENT_MAX`] bytes.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.len() > 2 * ELEMENT_MAX {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The subelements of `b`, id and body each; an error for one that runs
/// past the end.
fn subelements(mut b: &[u8]) -> impl Iterator<Item = Result<(u8, &[u8]), ()>> {
    std::iter::from_fn(move || {
        let (&[id, len], rest) = b.split_first_chunk()?;
        let Some((body, rest)) = rest.split_at_checked(usize::from(len)) else {
            b = &[];
            return Some(Err(()));
        };
        b = rest;
        Some(Ok((id, body)))
    })
}

/// The BSS a Beacon report element's body (IEEE 802.11-2020, 9.4.2.21.7)
/// names, and its Last Beacon Report Indication when it has one.
fn beacon_entry(b: &[u8]) -> Result<(HeardBss, Option<bool>), &'static str> {
    let (fixed, subs) = b.split_at_checked(FIXED).ok_or("shorter than a report")?;
    let bssid: [u8; 6] = fixed[15..21].try_into().map_err(|_| "no BSSID")?;
    if bssid[0] & 1 != 0 {
        return Err("a group address as its BSSID");
    }
    let mut heard = HeardBss {
        bssid,
        op_class: fixed[0],
        channel: fixed[1],
        rcpi: fixed[13],
        rsni: fixed[14],
        ssid: None,
    };
    let mut last = None;
    for s in subelements(subs) {
        let (id, body) = s.map_err(|()| "a subelement runs past its end")?;
        match (id, body) {
            (SUB_FRAME_BODY, _) => heard.ssid = ssid(body),
            (SUB_LAST_INDICATION, &[v]) => last = Some(v == 1),
            _ => {}
        }
    }
    Ok((heard, last))
}

/// The SSID a reported frame body carries: its fixed fields, then elements
/// that may be cut short.
fn ssid(body: &[u8]) -> Option<String> {
    let elements = body.get(BODY_FIXED..)?;
    let (_, s) = subelements(elements)
        .map_while(Result::ok)
        .find(|(id, _)| *id == EID_SSID)?;
    (s.len() <= SSID_MAX).then(|| text::clean(&String::from_utf8_lossy(s)))
}

/// A Link Measurement Report's fields after its dialog token (IEEE
/// 802.11-2020, 9.6.6.5): the TPC Report element, the antennas, RCPI, RSNI.
fn link_report(b: &[u8]) -> Result<LinkReport, &'static str> {
    match b {
        &[EID_TPC_REPORT, 2, power, margin, _rx, _tx, rcpi, rsni, ..] => Ok(LinkReport {
            tx_power_dbm: power as i8,
            link_margin_db: margin as i8,
            rcpi,
            rsni,
        }),
        [EID_TPC_REPORT, 2, ..] => Err("shorter than a report"),
        _ => Err("no TPC Report element"),
    }
}

/// One measurement's answer as it comes: what hostapd reports of `mac`'s
/// answer to request `token`.
#[derive(Debug)]
pub struct Collect {
    mac: [u8; 6],
    token: u8,
    measure: Measure,
    /// Whether the client acknowledged the beacon request, once known.
    pub acked: Option<bool>,
    beacon: Option<BeaconReport>,
    link: Option<LinkReport>,
    messages: usize,
    /// The answer is whole: the client's last report, its refusal, its link
    /// report, or all the messages one measurement may read.
    pub whole: bool,
}

impl Collect {
    pub fn new(mac: [u8; 6], token: u8, measure: Measure) -> Self {
        Collect {
            mac,
            token,
            measure,
            acked: None,
            beacon: None,
            link: None,
            messages: 0,
            whole: false,
        }
    }

    /// Takes in one hostapd message.
    pub fn take(&mut self, msg: &str) {
        self.messages += 1;
        self.whole |= self.messages >= MESSAGES_MAX || self.answer(msg);
    }

    /// Takes in one hostapd message; whether it made the answer whole.
    fn answer(&mut self, msg: &str) -> bool {
        let ours = |mac, token| mac == self.mac && token == self.token;
        match (heard(msg), self.measure) {
            (Some(Heard::Sent { mac, token, ack }), Measure::Beacon(_)) if ours(mac, token) => {
                self.acked = Some(ack);
                false
            }
            (
                Some(Heard::Beacon {
                    mac,
                    token,
                    mode,
                    body,
                }),
                Measure::Beacon(m),
            ) if ours(mac, token) => self.element(m, mode, &body),
            (Some(Heard::Link { mac, token, body }), Measure::Link) if ours(mac, token) => {
                match link_report(&body) {
                    Ok(r) => {
                        self.link = Some(r);
                        true
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }

    /// One element of a beacon report; whether it was the last.
    fn element(&mut self, mode: BeaconMode, rep_mode: u8, body: &[u8]) -> bool {
        let r = self.beacon.get_or_insert(BeaconReport {
            mode,
            heard: Vec::new(),
            more: 0,
            unreadable: 0,
            declined: 0,
            last: false,
        });
        if rep_mode & DECLINED != 0 {
            r.declined |= rep_mode & DECLINED;
            return true;
        }
        match beacon_entry(body) {
            Ok((heard, last)) => {
                if r.heard.len() < HEARD_MAX {
                    r.heard.push(heard);
                } else {
                    r.more = r.more.saturating_add(1);
                }
                r.last = last == Some(true);
                r.last
            }
            Err(_) => {
                r.unreadable = r.unreadable.saturating_add(1);
                false
            }
        }
    }

    /// What came of it.
    pub fn report(self) -> MeasureReport {
        match (self.beacon, self.link) {
            (Some(b), _) => MeasureReport::Beacon(b),
            (_, Some(l)) => MeasureReport::Link(l),
            _ => MeasureReport::NoAnswer,
        }
    }

    /// Reads `sock`'s events into it until the answer is whole, `until`,
    /// or `done` says so of it.
    pub fn read(
        &mut self,
        sock: &ClientSocket,
        until: Instant,
        done: impl Fn(&Self) -> bool,
    ) -> io::Result<()> {
        let mut buf = [0; 4096];
        while !self.whole && !done(self) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            sock.set_read_timeout(Some(left))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            self.take(&String::from_utf8_lossy(&buf[..n]));
        }
        Ok(())
    }
}

/// The measurements running: the client, its BSS and what is measured.
pub type Running = Mutex<Vec<([u8; 6], String, Measure)>>;

/// A measurement's place among those running, given up when it is dropped.
pub struct Claim {
    running: Arc<Running>,
    mac: [u8; 6],
}

impl Claim {
    /// A place for `m` of `mac` on `iface`: at most [`RUNNING_MAX`] run,
    /// one per client, and one link measurement per BSS, since hostapd
    /// takes only its latest request's report.
    pub fn take(
        running: &Arc<Running>,
        mac: [u8; 6],
        iface: &str,
        m: Measure,
    ) -> Result<Self, String> {
        let mut held = crate::lock(running);
        if held.len() >= RUNNING_MAX {
            return Err(format!("{RUNNING_MAX} measurements run"));
        }
        if held.iter().any(|r| r.0 == mac) {
            return Err("a measurement of the client runs".into());
        }
        if m == Measure::Link && held.iter().any(|r| r.1 == iface && r.2 == m) {
            return Err(format!("{iface}: a link measurement runs"));
        }
        held.push((mac, iface.to_owned(), m));
        Ok(Claim {
            running: Arc::clone(running),
            mac,
        })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        crate::lock(&self.running).retain(|r| r.0 != self.mac);
    }
}

/// Sends the event of command `id`'s measurement of `mac` on BSS `bss`.
pub fn report(tx: &SyncSender<Event>, id: u64, mac: [u8; 6], bss: u16, report: MeasureReport) {
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let kind = EventKind::Measured(Measurement {
        id,
        mac,
        bss,
        report,
    });
    // A full channel drops it, as it drops any event.
    let _ = tx.try_send(Event { at_ms, kind });
}

#[cfg(test)]
mod tests {
    use super::*;
    use u6e_proto::msg::{rcpi_dbm, rsni_db};

    /// The client the fixtures' events are of, a real one.
    const CLIENT: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x61];
    const TABLE: &str = include_str!("../tests/fixtures/rrm-beacon-table.txt");
    const ACTIVE: &str = include_str!("../tests/fixtures/rrm-beacon-active.txt");
    const PASSIVE: &str = include_str!("../tests/fixtures/rrm-beacon-passive.txt");
    const LINK: &str = include_str!("../tests/fixtures/rrm-link.txt");

    /// The events of a fixture, its comments left out.
    fn events(fixture: &str) -> impl Iterator<Item = &str> {
        fixture.lines().filter(|l| !l.starts_with('#'))
    }

    /// What `fixture`'s events come to, for request `token` of `m`.
    fn collected(fixture: &str, token: u8, m: Measure) -> Collect {
        let mut c = Collect::new(CLIENT, token, m);
        for l in events(fixture) {
            assert!(!c.whole, "more after the answer was whole: {l}");
            c.take(l);
        }
        c
    }

    /// A BSS heard, as a person reads it.
    fn line(h: &HeardBss) -> String {
        let dbm = rcpi_dbm(h.rcpi).map_or("-".into(), |d| format!("{d} dBm"));
        let snr = rsni_db(h.rsni).map_or("-".into(), |d| format!("{d} dB"));
        format!(
            "{}/{} {} {dbm} {snr} {}",
            h.op_class,
            h.channel,
            mac::format(h.bssid),
            h.ssid.as_deref().unwrap_or("?")
        )
    }

    /// A Beacon report element's body: BSSID 02:00:00:00:00:<last>, its
    /// frame body with `ssid`, and its Last Beacon Report Indication, if
    /// any.
    fn element(last: u8, ssid: &[u8], indication: Option<u8>) -> String {
        let mut b = vec![81, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0x32, 0, 0x04, 120, 255];
        b.extend([2, 0, 0, 0, 0, last, 0, 0, 0, 0, 0]);
        let mut body = vec![0; BODY_FIXED];
        body.extend([EID_SSID, ssid.len() as u8]);
        body.extend(ssid);
        b.extend([SUB_FRAME_BODY, body.len() as u8]);
        b.extend(body);
        if let Some(v) = indication {
            b.extend([SUB_LAST_INDICATION, 1, v]);
        }
        mac::hex(&b)
    }

    fn beacon_event(token: u16, mode: &str, body: &str) -> String {
        format!(
            "<3>BEACON-RESP-RX {} {token} {mode} {body}",
            mac::format(CLIENT)
        )
    }

    fn beacon(c: Collect) -> BeaconReport {
        match c.report() {
            MeasureReport::Beacon(b) => b,
            r => panic!("not a beacon report: {r:?}"),
        }
    }

    /// The requests a real client answered (`tests/fixtures/rrm-*.txt`),
    /// byte for byte.
    #[test]
    fn the_requests_are_those_a_client_answered() {
        let tail = "ffffffffffff0201010a0100a40101330e510102030405060708090a0b0c0d33057324282c\
                    3033057634383c40330d7964686c7074787c8084888c9033097d95999da1a5a9adb1331083\
                    05152535455565758595a5b5c5d5e5";
        for (mode, head) in [
            (BeaconMode::Passive, "83ff00006e0000"),
            (BeaconMode::Active, "83ff0000320001"),
            (BeaconMode::Table, "83ff0000000002"),
        ] {
            assert_eq!(
                request(CLIENT, Measure::Beacon(mode), Band::B6),
                format!("REQ_BEACON 02:00:00:00:00:61 {head}{tail}")
            );
        }
        // The operating class is of the client's band.
        let active = Measure::Beacon(BeaconMode::Active);
        assert!(request(CLIENT, active, Band::B24).contains(" 51ff"));
        assert!(request(CLIENT, active, Band::B5).contains(" 73ff"));
        assert_eq!(
            request(CLIENT, Measure::Link, Band::B5),
            "REQ_LINK_MEASUREMENT 02:00:00:00:00:61"
        );
    }

    #[test]
    fn decodes_a_real_table_report() {
        let c = collected(TABLE, 1, Measure::Beacon(BeaconMode::Table));
        assert_eq!((c.acked, c.whole), (Some(true), true));
        let b = beacon(c);
        assert_eq!(
            (b.mode, b.more, b.unreadable, b.declined, b.last),
            (BeaconMode::Table, 0, 0, 0, true)
        );
        let lines: Vec<String> = b.heard.iter().map(line).collect();
        assert_eq!(
            lines,
            [
                "131/85 02:00:00:00:01:01 -35 dBm - example-corp",
                "131/85 02:00:00:00:01:02 -35 dBm - example-guest",
                "128/149 02:00:00:00:01:03 -31 dBm - example-corp",
                "128/149 02:00:00:00:01:04 -31 dBm - example-guest",
                "81/13 02:00:00:00:01:05 -36 dBm - example-guest",
                "81/13 02:00:00:00:01:06 -64 dBm - example-guest",
                "128/149 02:00:00:00:01:07 -31 dBm - example-iot",
                "81/13 02:00:00:00:01:08 -36 dBm - example-iot",
                "81/13 02:00:00:00:01:09 -58 dBm - example-iot",
                "81/6 02:00:00:00:02:01 -62 dBm - neighbor-1",
                "128/44 02:00:00:00:01:0a -79 dBm - example-corp",
                "128/44 02:00:00:00:01:0b -79 dBm - example-iot",
                "128/44 02:00:00:00:01:0c -80 dBm - example-guest",
                "128/36 02:00:00:00:02:02 -81 dBm - neighbor-2",
                "81/10 02:00:00:00:02:03 -79 dBm - neighbor-3",
                "81/6 02:00:00:00:02:04 -77 dBm - neighbor-4",
            ]
        );
    }

    #[test]
    fn decodes_real_scans() {
        for (fixture, token, mode, n, first) in [
            (
                ACTIVE,
                2,
                BeaconMode::Active,
                21,
                "131/85 02:00:00:00:01:01 -35 dBm - example-corp",
            ),
            (
                PASSIVE,
                3,
                BeaconMode::Passive,
                17,
                "131/85 02:00:00:00:01:01 -36 dBm - example-corp",
            ),
        ] {
            let c = collected(fixture, token, Measure::Beacon(mode));
            assert!(c.whole, "{mode:?}");
            let b = beacon(c);
            assert_eq!((b.heard.len(), b.unreadable, b.last), (n, 0, true));
            assert_eq!(line(&b.heard[0]), first);
            assert!(b.heard.iter().all(|h| h.ssid.is_some()));
        }
    }

    #[test]
    fn decodes_a_real_link_report() {
        let c = collected(LINK, 1, Measure::Link);
        assert!(c.whole);
        assert_eq!(
            c.report(),
            MeasureReport::Link(LinkReport {
                tx_power_dbm: 7,
                link_margin_db: 0,
                rcpi: 150,
                rsni: 255,
            })
        );
        assert_eq!((rcpi_dbm(150), rsni_db(255)), (Some(-35.0), None));
    }

    #[test]
    fn only_the_answer_to_its_request_counts() {
        // Another request's token, another client, another kind.
        let c = collected(TABLE, 2, Measure::Beacon(BeaconMode::Table));
        assert_eq!((c.acked, c.whole), (None, false));
        assert_eq!(c.report(), MeasureReport::NoAnswer);
        let mut c = Collect::new([2, 0, 0, 0, 0, 9], 1, Measure::Beacon(BeaconMode::Table));
        events(TABLE).for_each(|l| c.take(l));
        assert_eq!(c.report(), MeasureReport::NoAnswer);
        let c = collected(TABLE, 1, Measure::Link);
        assert_eq!((c.acked, c.whole), (None, false));
        let c = collected(LINK, 1, Measure::Beacon(BeaconMode::Active));
        assert_eq!(c.report(), MeasureReport::NoAnswer);
    }

    #[test]
    fn an_unacknowledged_request_says_so() {
        let mut c = Collect::new(CLIENT, 4, Measure::Beacon(BeaconMode::Active));
        c.take("<3>BEACON-REQ-TX-STATUS 02:00:00:00:00:61 4 ack=0");
        assert_eq!((c.acked, c.whole), (Some(false), false));
    }

    #[test]
    fn malformed_events_are_not_read() {
        let ok = element(1, b"ssid", Some(1));
        assert!(heard(&beacon_event(1, "00", &ok)).is_some());
        for bad in [
            beacon_event(1, "00", &ok[1..]),
            beacon_event(1, "00", &format!("{ok}zz")),
            beacon_event(1, "00", &"00".repeat(ELEMENT_MAX + 1)),
            beacon_event(1, "zz", &ok),
            beacon_event(1, "100", &ok),
            beacon_event(256, "00", &ok),
            format!("{} trailing", beacon_event(1, "00", &ok)),
            format!("<3>BEACON-RESP-RX 02:00:00:00:00 1 00 {ok}"),
            "<3>BEACON-REQ-TX-STATUS 02:00:00:00:00:61 1 ack=2".into(),
            "<3>BEACON-REQ-TX-STATUS 02:00:00:00:00:61 1".into(),
            "<3>LINK-MSR-RESP-RX 02:00:00:00:00:61 1".into(),
            "<3>BEACON-RESP-RX".into(),
        ] {
            assert_eq!(heard(&bad), None, "{bad}");
        }
        // The longest element hostapd prints is read.
        let full = "00".repeat(ELEMENT_MAX);
        assert!(heard(&beacon_event(1, "00", &full)).is_some());
    }

    #[test]
    fn malformed_reports_are_counted_unreadable() {
        let mut c = Collect::new(CLIENT, 1, Measure::Beacon(BeaconMode::Passive));
        let ok = element(1, b"ssid", None);
        // The frame body subelement's length, one past its end.
        let mut overrun = ok.clone();
        let at = 2 * FIXED + 2;
        let len = u8::from_str_radix(&overrun[at..at + 2], 16).unwrap();
        overrun.replace_range(at..at + 2, &format!("{:02x}", len + 1));
        // A group address as the BSSID.
        let mut group = ok.clone();
        group.replace_range(30..32, "01");
        for bad in [&ok[..2 * (FIXED - 1)], overrun.as_str(), group.as_str()] {
            c.take(&beacon_event(1, "00", bad));
        }
        c.take(&beacon_event(1, "00", &ok));
        assert!(!c.whole);
        let b = beacon(c);
        assert_eq!((b.heard.len(), b.unreadable), (1, 3));
        assert_eq!(b.heard[0].bssid, [2, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn an_ssid_is_bounded_and_cleaned() {
        let ssid_of = |s: &[u8]| {
            let (h, _) = beacon_entry(&unhex(&element(1, s, None)).unwrap()).unwrap();
            h.ssid
        };
        assert_eq!(ssid_of(&[b'a'; 32]), Some("a".repeat(32)));
        assert_eq!(ssid_of(&[b'a'; 33]), None);
        assert_eq!(ssid_of("x\u{202e}y\nz\0".as_bytes()), Some("xyz".into()));
        assert_eq!(ssid_of(&[0xff, b'a']), Some("\u{fffd}a".into()));
        // A frame body cut before its elements names no SSID.
        let mut b = unhex(&element(1, b"ssid", None)).unwrap();
        b.truncate(FIXED + 2 + 4);
        b[FIXED + 1] = 4;
        assert_eq!(beacon_entry(&b).unwrap().0.ssid, None);
    }

    #[test]
    fn a_refusal_ends_the_wait() {
        let mut c = Collect::new(CLIENT, 1, Measure::Beacon(BeaconMode::Active));
        // hostapd prints a declined element with an empty body.
        c.take(&beacon_event(1, "04", ""));
        assert!(c.whole);
        let b = beacon(c);
        assert_eq!((b.declined, b.heard.len()), (4, 0));
    }

    #[test]
    fn what_a_client_sends_is_bounded() {
        let mut c = Collect::new(CLIENT, 1, Measure::Beacon(BeaconMode::Table));
        for i in 0..HEARD_MAX + 6 {
            c.take(&beacon_event(1, "00", &element(i as u8, b"s", Some(0))));
        }
        c.take(&beacon_event(1, "00", &element(0xfe, b"s", Some(1))));
        assert!(c.whole);
        let b = beacon(c);
        assert_eq!((b.heard.len(), b.more, b.last), (HEARD_MAX, 7, true));
        // A client that never says its last is read only so far.
        let mut c = Collect::new(CLIENT, 1, Measure::Beacon(BeaconMode::Table));
        for _ in 0..MESSAGES_MAX - 1 {
            c.take("<3>AP-STA-CONNECTED 02:00:00:00:00:02");
        }
        assert!(!c.whole);
        c.take("<3>AP-STA-CONNECTED 02:00:00:00:00:02");
        assert!(c.whole);
    }

    #[test]
    fn link_reports_are_checked() {
        let report = |hex: &str| {
            let mut c = Collect::new(CLIENT, 1, Measure::Link);
            c.take(&format!("<3>LINK-MSR-RESP-RX 02:00:00:00:00:61 1 {hex}"));
            (c.whole, c.report())
        };
        let link = LinkReport {
            tx_power_dbm: -2,
            link_margin_db: -11,
            rcpi: 10,
            rsni: 20,
        };
        assert_eq!(
            report("2302fef500000a14"),
            (true, MeasureReport::Link(link))
        );
        for bad in [
            "2302fef500000a",
            "2402fef500000a14",
            "2303fef500000a14",
            "23",
        ] {
            assert_eq!(report(bad), (false, MeasureReport::NoAnswer), "{bad}");
        }
    }

    #[test]
    fn claims_bound_what_runs() {
        let running = Arc::<Running>::default();
        let sta = |n| [2, 0, 0, 0, 0, n];
        let beacon = Measure::Beacon(BeaconMode::Active);
        let link = Claim::take(&running, sta(1), "wlan5", Measure::Link).unwrap();
        let refused = |mac, iface, m| Claim::take(&running, mac, iface, m).err();
        assert_eq!(
            refused(sta(1), "wlan6", beacon).as_deref(),
            Some("a measurement of the client runs")
        );
        assert_eq!(
            refused(sta(2), "wlan5", Measure::Link).as_deref(),
            Some("wlan5: a link measurement runs")
        );
        let others: Vec<Claim> = (2..=RUNNING_MAX as u8)
            .map(|n| Claim::take(&running, sta(n), "wlan6", beacon).unwrap())
            .collect();
        assert_eq!(
            refused(sta(9), "wlan24", beacon),
            Some(format!("{RUNNING_MAX} measurements run"))
        );
        drop(link);
        drop(others);
        assert!(crate::lock(&running).is_empty());
        assert!(Claim::take(&running, sta(2), "wlan5", Measure::Link).is_ok());
    }
}
