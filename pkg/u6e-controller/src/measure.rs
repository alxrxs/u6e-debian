//! The 802.11k measurements admins ask of a client: what it hears (a Beacon
//! Request, passive, active, or the table it holds) or how it hears its AP
//! (a Link Measurement Request).
//!
//!   POST /api/clients/{mac}/measure  {"kind": "beacon", "mode": "passive" | "active" | "table"}
//!                                    {"kind": "link"}
//!
//! Admins only, from the UI's own page (`actions::refusal`). The request
//! goes to the AP the client is on as a `Measure` command and is answered
//! 202 with the measurement's id once the AP sent it to the client; 404
//! when the client is on no AP, 409 when the AP or hostapd refused it (the
//! client does not advertise that measurement), 429 past a bound, 502 and
//! 504 as for any command. The client's report comes as the AP's `Measured`
//! event; one that has not come a minute after the request (the AP waits
//! 15 s at most) is ended as lost, and one whose AP's link goes ends with
//! it. The request and the report are each an action `measure`.
//!
//! Bounded: a client is asked one measurement at a time and at most once
//! every [`INTERVAL`], an AP carries at most [`PER_AP`] at once (the agent
//! runs at most 4), and the newest [`RECORDS_MAX`] are kept, in RAM. They
//! are shown to admins in the live view as `measurements`, newest first,
//! each BSS heard with its band and power, and named by AP, BSS and SSID
//! when it is one of the site's.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant, SystemTime};

use axum::body::Bytes;
use axum::extract::{Path, State as Ext};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::time::timeout;
use u6e_proto::mac;
use u6e_proto::msg::{
    Band, BeaconMode, BeaconReport, CommandKind, HeardBss, LinkReport, Measure, MeasureReport,
    Measurement, rcpi_dbm, rsni_db,
};

use crate::actions::{Via, Web, refusal, user};
use crate::http::{error, json_response};
use crate::sessions::unix_ms;
use crate::state::{Action, Change, State, Waiter};

/// The least time between two measurements of one client.
pub const INTERVAL: Duration = Duration::from_secs(5);
/// The measurements an AP carries at once.
pub const PER_AP: usize = 2;
/// The measurements kept, newest last.
pub const RECORDS_MAX: usize = 24;
/// How long after its request a measurement's report may still come.
pub const LOST_AFTER: Duration = Duration::from_secs(60);

/// Where a measurement is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Sent to the AP, its answer awaited.
    Asked,
    /// Sent to the client, its report awaited.
    Sent,
    /// The client's report came, or that none did.
    Reported,
    Failed,
}

/// One measurement, from an admin's request to the client's report.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The id of its command.
    pub id: u64,
    pub ap: String,
    pub mac: [u8; 6],
    pub user: Option<String>,
    pub measure: Measure,
    pub at: SystemTime,
    asked: Instant,
    pub status: Status,
    /// The AP's answer, or why it failed.
    pub detail: String,
    /// The BSS the client was measured on, as its AP named it.
    pub bss: Option<String>,
    pub report: Option<MeasureReport>,
    pub ended: Option<SystemTime>,
}

impl Record {
    pub fn open(&self) -> bool {
        matches!(self.status, Status::Asked | Status::Sent)
    }
}

#[derive(Debug, Default)]
pub struct Measurements {
    pub list: VecDeque<Record>,
    /// When each client was last asked, within [`INTERVAL`].
    asked: HashMap<[u8; 6], Instant>,
}

impl Measurements {
    /// Why `mac` on `ap` may not be measured at `now`: one of it runs, the
    /// AP carries as many as it may, or it was asked too lately.
    pub fn why_not(
        &mut self,
        ap: &str,
        mac: [u8; 6],
        now: Instant,
    ) -> Option<(StatusCode, String)> {
        self.asked
            .retain(|_, at| now.duration_since(*at) < INTERVAL);
        let open = || self.list.iter().filter(|r| r.open());
        if open().any(|r| r.mac == mac) {
            return Some((StatusCode::CONFLICT, "a measurement of it runs".into()));
        }
        if open().filter(|r| r.ap == ap).count() >= PER_AP {
            let why = format!("{ap} carries {PER_AP} measurements already");
            return Some((StatusCode::TOO_MANY_REQUESTS, why));
        }
        self.asked.get(&mac).map(|_| {
            let why = format!("at most one measurement every {} s", INTERVAL.as_secs());
            (StatusCode::TOO_MANY_REQUESTS, why)
        })
    }

    /// Records command `id`, `m` of `mac` on `ap`, as asked at `now`; the
    /// oldest ended record goes past [`RECORDS_MAX`].
    pub fn begin(
        &mut self,
        id: u64,
        ap: &str,
        mac: [u8; 6],
        m: Measure,
        user: Option<String>,
        now: Instant,
    ) {
        self.asked.insert(mac, now);
        if self.list.len() >= RECORDS_MAX
            && let Some(i) = self.list.iter().position(|r| !r.open())
        {
            self.list.remove(i);
        }
        self.list.push_back(Record {
            id,
            ap: ap.to_owned(),
            mac,
            user,
            measure: m,
            at: SystemTime::now(),
            asked: now,
            status: Status::Asked,
            detail: String::new(),
            bss: None,
            report: None,
            ended: None,
        });
    }

    fn open_mut(&mut self, ap: &str, id: u64) -> Option<&mut Record> {
        let r = self.list.iter_mut().find(|r| r.ap == ap && r.id == id);
        r.filter(|r| r.open())
    }

    /// Takes in the AP's answer to command `id`; whether it was awaited.
    pub fn answered(&mut self, ap: &str, id: u64, ok: bool, detail: String) -> bool {
        let Some(r) = self.open_mut(ap, id).filter(|r| r.status == Status::Asked) else {
            return false;
        };
        r.detail = detail;
        if ok {
            r.status = Status::Sent;
        } else {
            r.status = Status::Failed;
            r.ended = Some(SystemTime::now());
        }
        true
    }

    /// Takes in `ap`'s report `m`, on its BSS `bss`; the measurement it
    /// ends. One of another AP, client, kind, or of none open is dropped.
    pub fn reported(&mut self, ap: &str, m: Measurement, bss: Option<String>) -> Option<Record> {
        let r = self.open_mut(ap, m.id).filter(|r| r.mac == m.mac)?;
        let fits = match (&m.report, r.measure) {
            (MeasureReport::Beacon(b), Measure::Beacon(mode)) => b.mode == mode,
            (MeasureReport::Link(_), Measure::Link) | (MeasureReport::NoAnswer, _) => true,
            _ => false,
        };
        if !fits {
            return None;
        }
        r.status = Status::Reported;
        r.bss = bss;
        r.report = Some(m.report);
        r.ended = Some(SystemTime::now());
        Some(r.clone())
    }

    /// Ends the open measurement `id` of `ap` for `why`; the record.
    pub fn end(&mut self, ap: &str, id: u64, why: &str) -> Option<Record> {
        let r = self.open_mut(ap, id)?;
        r.status = Status::Failed;
        r.detail = why.into();
        r.ended = Some(SystemTime::now());
        Some(r.clone())
    }

    /// The open measurements, of `ap` or past [`LOST_AFTER`] at `now`.
    pub fn ending(&self, ap: Option<&str>, now: Instant) -> Vec<(String, u64)> {
        let due = |r: &Record| match ap {
            Some(ap) => r.ap == ap,
            None => now.duration_since(r.asked) >= LOST_AFTER,
        };
        let open = self.list.iter().filter(|r| r.open() && due(r));
        open.map(|r| (r.ap.clone(), r.id)).collect()
    }
}

fn mode_name(m: BeaconMode) -> &'static str {
    match m {
        BeaconMode::Passive => "passive",
        BeaconMode::Active => "active",
        BeaconMode::Table => "table",
    }
}

/// What a report says, in a line.
fn summary(r: &Record) -> String {
    let what = r.measure.name();
    match &r.report {
        Some(MeasureReport::Beacon(b)) if b.declined != 0 => {
            format!(
                "{what} report: the client declined ({})",
                declined(b.declined).join(", ")
            )
        }
        Some(MeasureReport::Beacon(b)) => {
            let n = b.heard.len() + usize::from(b.more);
            let cut = if b.last {
                ""
            } else {
                ", its last report not marked"
            };
            format!(
                "{what} report: {n} BSS{} heard{cut}",
                if n == 1 { "" } else { "s" }
            )
        }
        Some(MeasureReport::Link(l)) => {
            let rcpi = rcpi_dbm(l.rcpi).map_or("unknown".into(), |d| format!("{d} dBm"));
            format!(
                "{what}: the client heard the AP at {rcpi}, sending at {} dBm with a {} dB margin",
                l.tx_power_dbm, l.link_margin_db
            )
        }
        Some(MeasureReport::NoAnswer) => format!("{what}: no report from the client"),
        None => r.detail.clone(),
    }
}

/// The reasons a Measurement Report Mode gives for declining.
fn declined(mode: u8) -> Vec<&'static str> {
    [(1, "late"), (2, "incapable"), (4, "refused")]
        .into_iter()
        .filter(|(bit, _)| mode & bit != 0)
        .map(|(_, n)| n)
        .collect()
}

/// Records the AP's answer to `r`'s request, or its end, as an action of
/// its user's.
fn record(state: &mut State, r: &Record) {
    let (ok, detail) = match r.status {
        Status::Reported => (
            !matches!(r.report, Some(MeasureReport::NoAnswer)),
            summary(r),
        ),
        Status::Asked | Status::Sent | Status::Failed => (
            r.status != Status::Failed,
            format!("{}: {}", r.measure.name(), r.detail),
        ),
    };
    state.record(Action {
        at: SystemTime::now(),
        user: r.user.clone(),
        action: "measure",
        mac: Some(r.mac),
        ap: Some(r.ap.clone()),
        ok,
        detail,
    });
}

/// Takes in `ap`'s report `m`.
pub fn reported(state: &mut State, ap: &str, m: Measurement) {
    let bss = state
        .ap(ap)
        .and_then(|a| a.naming.bsss.get(usize::from(m.bss)))
        .map(|b| b.ifname.clone());
    if let Some(r) = state.measurements.reported(ap, m, bss) {
        record(state, &r);
        state.notify(Change::Measurements);
    }
}

/// Ends the measurements of `ap`, whose link went (`Some`), or those whose
/// report is lost.
pub fn end(state: &mut State, ap: Option<&str>, now: Instant) {
    let why = match ap {
        Some(_) => "the AP's link went",
        None => "lost: no report came",
    };
    let ending = state.measurements.ending(ap, now);
    for (ap, id) in &ending {
        if let Some(r) = state.measurements.end(ap, *id, why) {
            record(state, &r);
        }
    }
    if !ending.is_empty() {
        state.notify(Change::Measurements);
    }
}

/// The band of a global operating class (IEEE 802.11-2020, table E-4).
fn band_of(op_class: u8) -> Option<Band> {
    match op_class {
        81..=84 => Some(Band::B24),
        115..=130 => Some(Band::B5),
        131..=137 => Some(Band::B6),
        _ => None,
    }
}

/// One BSS a client heard, named by the AP and BSS of the site's it is.
fn heard_json(state: &State, h: &HeardBss) -> Value {
    let mut o = json!({
        "bssid": mac::format(h.bssid),
        "band": band_of(h.op_class).map(crate::view::band),
        "op_class": h.op_class,
        "channel": h.channel,
        "rcpi_dbm": rcpi_dbm(h.rcpi),
        "rsni_db": rsni_db(h.rsni),
        "ssid": h.ssid,
    });
    let ours = state.aps().find_map(|(name, a)| {
        let b = a
            .snapshot
            .as_ref()?
            .bsss
            .iter()
            .find(|b| b.bssid == h.bssid)?;
        Some((name, b))
    });
    if let Some((ap, b)) = ours {
        o["ap"] = ap.into();
        o["bss"] = b.ifname.clone().into();
        o["ssid"] = b.ssid.clone().into();
    }
    o
}

fn beacon_json(state: &State, b: &BeaconReport) -> Value {
    json!({
        "heard": b.heard.iter().map(|h| heard_json(state, h)).collect::<Vec<_>>(),
        "more": b.more,
        "unreadable": b.unreadable,
        "declined": declined(b.declined),
        "last": b.last,
    })
}

fn link_json(l: &LinkReport) -> Value {
    json!({
        "tx_power_dbm": l.tx_power_dbm,
        "link_margin_db": l.link_margin_db,
        "rcpi_dbm": rcpi_dbm(l.rcpi),
        "rsni_db": rsni_db(l.rsni),
    })
}

/// The measurements as the UI shows them, newest first.
pub fn view(state: &State) -> Value {
    let list = state.measurements.list.iter().rev().map(|r| {
        let (kind, mode) = match r.measure {
            Measure::Beacon(m) => ("beacon", Some(mode_name(m))),
            Measure::Link => ("link", None),
        };
        let mut o = json!({
            "id": r.id.to_string(),
            "ap": r.ap,
            "mac": mac::format(r.mac),
            "user": r.user,
            "at": unix_ms(r.at),
            "kind": kind,
            "mode": mode,
            "status": match r.status {
                Status::Asked => "asked",
                Status::Sent => "sent",
                Status::Reported => "reported",
                Status::Failed => "failed",
            },
            "detail": r.detail,
            "bss": r.bss,
            "ended": r.ended.map(unix_ms),
        });
        match &r.report {
            Some(MeasureReport::Beacon(b)) => o["beacon"] = beacon_json(state, b),
            Some(MeasureReport::Link(l)) => o["link"] = link_json(l),
            Some(MeasureReport::NoAnswer) => o["no_answer"] = true.into(),
            None => {}
        }
        o
    });
    Value::Array(list.collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    kind: String,
    mode: Option<String>,
}

/// The measurement a body asks for.
fn measure_of(b: &Body) -> Result<Measure, &'static str> {
    match (b.kind.as_str(), b.mode.as_deref()) {
        ("beacon", Some("passive")) => Ok(Measure::Beacon(BeaconMode::Passive)),
        ("beacon", Some("active")) => Ok(Measure::Beacon(BeaconMode::Active)),
        ("beacon", Some("table")) => Ok(Measure::Beacon(BeaconMode::Table)),
        ("beacon", _) => Err("a beacon measurement's mode is passive, active or table"),
        ("link", None) => Ok(Measure::Link),
        ("link", Some(_)) => Err("a link measurement has no mode"),
        _ => Err("the kind is beacon or link"),
    }
}

/// `POST /api/clients/{mac}/measure`.
pub async fn start(
    Ext(web): Ext<Web>,
    Path(m): Path<String>,
    req: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(why) = refusal(&req, &web.access, Via::Post, &format!("measure {m}")) {
        return error(StatusCode::FORBIDDEN, why);
    }
    let Some(m) = mac::parse(&m).filter(|m| mac::is_station(*m)) else {
        return error(StatusCode::BAD_REQUEST, "not a station's MAC");
    };
    let Ok(b) = serde_json::from_slice::<Body>(&body) else {
        return error(StatusCode::BAD_REQUEST, "not {\"kind\", \"mode\"}");
    };
    let measure = match measure_of(&b) {
        Ok(x) => x,
        Err(why) => return error(StatusCode::BAD_REQUEST, why),
    };
    let who = user(&req);
    let (tx, rx) = oneshot::channel();
    let (ap, id) = {
        let mut state = web.state.write();
        let count = |state: &mut State, result| {
            *state.action_counts.entry(("measure", result)).or_default() += 1;
        };
        let clients = state.clients();
        let Some(ap) = clients
            .into_iter()
            .find(|c| c.station.mac == m)
            .map(|c| c.ap)
        else {
            count(&mut state, "failed");
            return error(StatusCode::NOT_FOUND, "not associated");
        };
        if let Some((status, why)) = state.measurements.why_not(&ap, m, Instant::now()) {
            count(&mut state, "failed");
            return error(status, &why);
        }
        let kind = CommandKind::Measure { mac: m, measure };
        let Some(id) = state.command(&ap, kind, Waiter::Reply(tx)) else {
            count(&mut state, "failed");
            return error(StatusCode::BAD_GATEWAY, "the AP is not connected");
        };
        state
            .measurements
            .begin(id, &ap, m, measure, who, Instant::now());
        state.notify(Change::Measurements);
        (ap, id)
    };
    let wait = web.access.timeout;
    let answer = timeout(wait, rx).await;
    let mut state = web.state.write();
    let (result, status, detail) = match answer {
        Ok(Ok(r)) if r.ok => ("ok", StatusCode::ACCEPTED, r.detail),
        Ok(Ok(r)) => ("failed", StatusCode::CONFLICT, r.detail),
        Ok(Err(_)) => ("failed", StatusCode::BAD_GATEWAY, "the AP went away".into()),
        Err(_) => {
            state.forget(id);
            let why = format!("no answer from the AP in {wait:?}");
            ("timeout", StatusCode::GATEWAY_TIMEOUT, why)
        }
    };
    *state.action_counts.entry(("measure", result)).or_default() += 1;
    let ok = status == StatusCode::ACCEPTED;
    // Unless it ended meanwhile, with its AP's link.
    if state.measurements.answered(&ap, id, ok, detail.clone())
        && let Some(r) = state
            .measurements
            .list
            .iter()
            .find(|r| r.id == id && r.ap == ap)
    {
        let r = r.clone();
        record(&mut state, &r);
        state.notify(Change::Measurements);
    }
    drop(state);
    if !ok {
        return error(status, &detail);
    }
    let body = json!({ "id": id.to_string(), "ap": ap, "detail": detail });
    (StatusCode::ACCEPTED, json_response(&body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use u6e_proto::msg::{AgentMsg, Bss, Event, EventKind, Hello, Snapshot};

    const STA: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const ACTIVE: Measure = Measure::Beacon(BeaconMode::Active);
    /// A BSS of ap1's and one of nobody's here.
    const OURS: [u8; 6] = [2, 0, 0, 0, 1, 0];
    const THEIRS: [u8; 6] = [2, 0, 0, 0, 2, 0];

    fn sta(n: u8) -> [u8; 6] {
        [2, 0, 0, 0, 0, n]
    }

    fn heard(bssid: [u8; 6], op_class: u8, channel: u8, ssid: Option<&str>) -> HeardBss {
        HeardBss {
            bssid,
            op_class,
            channel,
            rcpi: 150,
            rsni: 255,
            ssid: ssid.map(str::to_owned),
        }
    }

    fn beacon(mode: BeaconMode) -> MeasureReport {
        MeasureReport::Beacon(BeaconReport {
            mode,
            heard: vec![
                heard(OURS, 128, 149, Some("reported")),
                heard(THEIRS, 81, 6, Some("neighbor")),
            ],
            more: 0,
            unreadable: 0,
            declined: 0,
            last: true,
        })
    }

    fn report(id: u64, mac: [u8; 6], report: MeasureReport) -> Measurement {
        Measurement {
            id,
            mac,
            bss: 0,
            report,
        }
    }

    #[test]
    fn a_client_an_ap_and_the_site_are_bounded() {
        let mut m = Measurements::default();
        let now = Instant::now();
        assert_eq!(m.why_not("ap1", STA, now), None);
        m.begin(1, "ap1", STA, ACTIVE, None, now);
        let refused = |m: &mut Measurements, mac, at| m.why_not("ap1", mac, at).map(|(s, _)| s);
        assert_eq!(refused(&mut m, STA, now), Some(StatusCode::CONFLICT));
        m.begin(2, "ap1", sta(2), Measure::Link, None, now);
        assert_eq!(
            m.why_not("ap1", sta(3), now),
            Some((
                StatusCode::TOO_MANY_REQUESTS,
                "ap1 carries 2 measurements already".into()
            ))
        );
        assert_eq!(m.why_not("ap2", sta(3), now), None);
        // Once it ended, a client waits out the interval.
        m.answered("ap1", 1, false, "refused".into());
        assert_eq!(
            m.why_not("ap1", STA, now + INTERVAL / 2),
            Some((
                StatusCode::TOO_MANY_REQUESTS,
                "at most one measurement every 5 s".into()
            ))
        );
        assert_eq!(m.why_not("ap1", STA, now + INTERVAL), None);
        // The oldest ended records go; the open ones stay.
        for id in 10..10 + RECORDS_MAX as u64 {
            m.begin(id, "ap2", sta(9), ACTIVE, None, now);
            m.end("ap2", id, "done");
        }
        assert_eq!(m.list.len(), RECORDS_MAX);
        assert!(m.list.iter().any(|r| r.id == 2 && r.open()));
        assert!(!m.list.iter().any(|r| r.id == 1));
    }

    #[test]
    fn a_report_ends_only_its_own_measurement() {
        let mut m = Measurements::default();
        let now = Instant::now();
        m.begin(1, "ap1", STA, ACTIVE, Some("alice".into()), now);
        assert!(m.answered("ap1", 1, true, "wlan5: active beacon request 3 sent".into()));
        assert!(!m.answered("ap1", 1, true, "again".into()));
        for (ap, r) in [
            ("ap2", report(1, STA, beacon(BeaconMode::Active))),
            ("ap1", report(2, STA, beacon(BeaconMode::Active))),
            ("ap1", report(1, sta(2), beacon(BeaconMode::Active))),
            ("ap1", report(1, STA, beacon(BeaconMode::Table))),
            ("ap1", report(1, STA, MeasureReport::Link(link()))),
        ] {
            assert_eq!(m.reported(ap, r, None), None);
        }
        let done = m.reported(
            "ap1",
            report(1, STA, beacon(BeaconMode::Active)),
            Some("wlan5".into()),
        );
        let done = done.unwrap();
        assert_eq!(
            (done.status, done.bss.as_deref()),
            (Status::Reported, Some("wlan5"))
        );
        assert_eq!(summary(&done), "active beacon report: 2 BSSs heard");
        // Reported once.
        assert_eq!(
            m.reported("ap1", report(1, STA, beacon(BeaconMode::Active)), None),
            None
        );
        // No answer ends any measurement.
        m.begin(2, "ap1", sta(2), Measure::Link, None, now);
        let r = m.reported("ap1", report(2, sta(2), MeasureReport::NoAnswer), None);
        assert_eq!(
            summary(&r.unwrap()),
            "link measurement: no report from the client"
        );
    }

    #[test]
    fn a_lost_report_and_a_lost_link_end_the_measurement() {
        let mut m = Measurements::default();
        let now = Instant::now();
        m.begin(1, "ap1", STA, ACTIVE, None, now);
        m.begin(2, "ap2", sta(2), ACTIVE, None, now + Duration::from_secs(1));
        assert!(m.ending(None, now + LOST_AFTER / 2).is_empty());
        assert_eq!(m.ending(None, now + LOST_AFTER), [("ap1".to_owned(), 1)]);
        assert_eq!(m.ending(Some("ap2"), now), [("ap2".to_owned(), 2)]);
        let r = m.end("ap2", 2, "the AP's link went").unwrap();
        assert_eq!(
            (r.status, r.detail.as_str()),
            (Status::Failed, "the AP's link went")
        );
        assert!(m.ending(Some("ap2"), now).is_empty());
    }

    fn link() -> LinkReport {
        LinkReport {
            tx_power_dbm: 7,
            link_margin_db: 0,
            rcpi: 150,
            rsni: 255,
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            seq: 1,
            uptime_s: 0,
            load_milli: 0,
            mem_avail_kb: 0,
            nss_load_pct: 0,
            temps: Vec::new(),
            radios: Vec::new(),
            bsss: vec![Bss {
                ifname: "wlan5".into(),
                bssid: OURS,
                ssid: "Guest".into(),
                phy: "phy1".into(),
                vlan: 0,
            }],
            stations: Vec::new(),
            config_sha256: None,
            clock_synced: true,
            power_limits: Vec::new(),
            auth: Vec::new(),
            caps: Vec::new(),
            offload_held: false,
        }
    }

    /// ap1 connected with one BSS; its session's id.
    fn state() -> (State, u64) {
        let mut s = State::new([("ap1".to_owned(), "ap1".to_owned())]);
        let hello = Hello {
            ap: "ap1".into(),
            manifest: String::new(),
            kernel: String::new(),
            hostapd: String::new(),
            agent: String::new(),
        };
        let id = s.connect("ap1", hello).unwrap().id;
        s.apply("ap1", id, AgentMsg::Key(snapshot())).unwrap();
        (s, id)
    }

    fn measured(m: Measurement) -> AgentMsg {
        AgentMsg::Event(Event {
            at_ms: 1,
            kind: EventKind::Measured(m),
        })
    }

    #[test]
    fn a_report_is_shown_with_the_sites_bsss_named() {
        let (mut s, session) = state();
        let now = Instant::now();
        s.measurements
            .begin(7, "ap1", STA, ACTIVE, Some("alice".into()), now);
        s.measurements
            .answered("ap1", 7, true, "wlan5: sent".into());
        s.apply(
            "ap1",
            session,
            measured(report(7, STA, beacon(BeaconMode::Active))),
        )
        .unwrap();
        // The report is the measurement's, not one of the AP's events.
        assert!(s.ap("ap1").unwrap().events.is_empty());
        let a = s.actions.back().unwrap();
        assert_eq!((a.action, a.ok), ("measure", true));
        assert_eq!(a.detail, "active beacon report: 2 BSSs heard");
        let v = view(&s);
        let r = &v[0];
        assert_eq!(
            (&r["status"], &r["kind"], &r["mode"], &r["bss"]),
            (
                &json!("reported"),
                &json!("beacon"),
                &json!("active"),
                &json!("wlan5")
            )
        );
        assert_eq!(
            r["beacon"]["heard"],
            json!([
                {"bssid": "02:00:00:00:01:00", "band": "5", "op_class": 128, "channel": 149,
                 "rcpi_dbm": -35.0, "rsni_db": null, "ssid": "Guest", "ap": "ap1", "bss": "wlan5"},
                {"bssid": "02:00:00:00:02:00", "band": "2.4", "op_class": 81, "channel": 6,
                 "rcpi_dbm": -35.0, "rsni_db": null, "ssid": "neighbor"},
            ])
        );
        assert_eq!(
            (&r["beacon"]["last"], &r["beacon"]["declined"]),
            (&json!(true), &json!([]))
        );
    }

    #[test]
    fn a_link_report_and_a_refusal_are_shown() {
        let (mut s, session) = state();
        let now = Instant::now();
        s.measurements
            .begin(7, "ap1", STA, Measure::Link, None, now);
        s.measurements
            .answered("ap1", 7, true, "wlan5: sent".into());
        s.apply(
            "ap1",
            session,
            measured(report(7, STA, MeasureReport::Link(link()))),
        )
        .unwrap();
        assert_eq!(
            view(&s)[0]["link"],
            json!({"tx_power_dbm": 7, "link_margin_db": 0, "rcpi_dbm": -35.0, "rsni_db": null})
        );
        assert_eq!(
            s.actions.back().unwrap().detail,
            "link measurement: the client heard the AP at -35 dBm, sending at 7 dBm with a 0 dB margin"
        );
        s.measurements.begin(8, "ap1", sta(2), ACTIVE, None, now);
        s.measurements
            .answered("ap1", 8, true, "wlan5: sent".into());
        let refused = MeasureReport::Beacon(BeaconReport {
            mode: BeaconMode::Active,
            heard: Vec::new(),
            more: 0,
            unreadable: 0,
            declined: 6,
            last: false,
        });
        s.apply("ap1", session, measured(report(8, sta(2), refused)))
            .unwrap();
        assert_eq!(
            view(&s)[0]["beacon"]["declined"],
            json!(["incapable", "refused"])
        );
        assert_eq!(
            s.actions.back().unwrap().detail,
            "active beacon report: the client declined (incapable, refused)"
        );
        // The AP's link going ends what it carries.
        s.measurements.begin(9, "ap1", sta(3), ACTIVE, None, now);
        s.disconnect("ap1", session);
        assert_eq!(view(&s)[0]["status"], "failed");
        assert_eq!(view(&s)[0]["detail"], "the AP's link went");
    }

    #[test]
    fn a_body_names_one_measurement() {
        let body = |s: &str| {
            serde_json::from_str::<Body>(s)
                .map_err(|_| "not json")
                .and_then(|b| measure_of(&b))
        };
        assert_eq!(
            body(r#"{"kind":"beacon","mode":"table"}"#),
            Ok(Measure::Beacon(BeaconMode::Table))
        );
        assert_eq!(body(r#"{"kind":"link"}"#), Ok(Measure::Link));
        for bad in [
            r#"{"kind":"beacon"}"#,
            r#"{"kind":"beacon","mode":"loud"}"#,
            r#"{"kind":"link","mode":"active"}"#,
            r#"{"kind":"lci"}"#,
            r#"{"kind":"link","extra":1}"#,
        ] {
            assert!(body(bad).is_err(), "{bad}");
        }
    }
}
