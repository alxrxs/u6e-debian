//! The agent's side of the rate limits (`u6e-shaper`, a helper on a socket
//! of the agent's group). The controller gives the whole set (`SyncLimits`);
//! the agent keeps it across sessions, so the limits stay while the controller
//! is away, and gives none to the helper until the controller has given one,
//! so a restarted agent never wipes the NSS's.
//!
//! Each tick resolves the set against the AP as the snapshot and sysfs show
//! it: a client limit on the BSSs of the SSID the client is on now, an SSID's
//! on its BSSs, every port with its index (a netdev made again has lost its
//! tree); a client that is not here, or an SSID with no BSS here, waits. The
//! helper is asked whenever that changes, also while the controller is away
//! (between dials): then the uplink's tree is not built, and a limit that
//! needs it waits for the next session's sync. An empty set starts no helper
//! while there is nothing in place to undo.
//!
//! A sync that built the uplink's tree is confirmed only once the controller
//! has acknowledged, by TCP, the bytes the agent sent after it: the uplink
//! still carries the link. Meanwhile nothing else is asked of the helper,
//! which does one thing at a time. One not confirmed within [`ACKED_WITHIN`],
//! or whose confirmation fails, the helper undoes; the agent then asks for the
//! same limits without the tree. What failed, that tree included, is not tried
//! again until the controller gives another set or the AP changes.
//!
//! Every [`COUNT_EVERY`] the helper's counters are read: a limit whose classes
//! counted nothing while the client moved [`UNCOUNTED`] bytes in that direction
//! is not enforced by the NSS, and says so.

use std::collections::BTreeSet;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use u6e_proto::frame::{read_frame, write_frame};
use u6e_proto::local;
use u6e_proto::log::Failures;
use u6e_proto::msg::{
    AgentMsg, CommandResult, Limit, LimitState, LimitStatus, LimitTarget, Rate, Snapshot,
    check_limits,
};
use u6e_proto::netdev::{self, port_of, vlan, wifi_port};
use u6e_proto::shaper::{
    ACKED_WITHIN, ClientSpec, Netdev, Outcome, Reply, Request, STATE, Spec, SsidSpec,
};
use u6e_proto::text;

/// The longest a sync may take: a tree is about 2 ms a firmware node.
const WAIT: Duration = Duration::from_secs(10);
/// How often the counters are read: the helper runs `tc` for each class.
const COUNT_EVERY: Duration = Duration::from_secs(60);
/// What a client moves in a direction while its class counts nothing
/// before that direction is said not to be enforced: far past the first
/// packets of a connection, which the NSS does not see.
const UNCOUNTED: u64 = 1 << 20;
/// How often the controller's acknowledgement is looked for, which nothing
/// announces.
const ACKED_POLL: Duration = Duration::from_millis(100);

/// The set the controller gave, as it resolved on the AP.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shaping {
    given: Vec<Limit>,
    spec: Spec,
    /// The limits that wait, with why.
    waiting: Vec<(LimitTarget, String)>,
}

/// A sync that built the uplink's tree, waiting for its confirmation.
struct Pending {
    conn: UnixStream,
    since: Instant,
    /// The session sent something after it, which the controller is to
    /// acknowledge.
    wrote: bool,
}

/// One count of the enforced clients.
struct Count {
    at: Instant,
    clients: Vec<Counted>,
}

/// The bytes a client's classes passed, and those its station received and
/// sent.
#[derive(Clone, Copy)]
struct Counted {
    mac: [u8; 6],
    down: u64,
    up: u64,
    received: u64,
    sent: u64,
}

pub struct Limits {
    socket: PathBuf,
    net: PathBuf,
    given: Option<Vec<Limit>>,
    synced: Option<Shaping>,
    /// The last sync was made with no controller to confirm with.
    away: bool,
    /// What the helper did not do, or whose tree was undone.
    failed: Option<Shaping>,
    states: Vec<LimitState>,
    /// What this session was sent last.
    sent: Option<Vec<LimitState>>,
    pending: Option<Pending>,
    count: Option<Count>,
    failure: Failures,
}

fn state(target: LimitTarget, status: LimitStatus, detail: impl Into<String>) -> LimitState {
    LimitState {
        target,
        status,
        detail: detail.into(),
        down_bytes: 0,
        up_bytes: 0,
    }
}

/// The AP's Wi-Fi ports and VLAN netdevs in `net`.
fn netdevs(net: &Path) -> Vec<Netdev> {
    netdev::list(net, |n| wifi_port(n) || vlan(n))
}

/// What the helper is to shape for `limits` on the AP `snap` and `devs`
/// show, and the limits that wait, with why.
fn resolve(
    limits: &[Limit],
    snap: &Snapshot,
    devs: &[Netdev],
) -> (Spec, Vec<(LimitTarget, String)>) {
    let mut waiting = Vec::new();
    let ssid_of = |m: [u8; 6]| {
        let st = snap.stations.iter().find(|s| s.mac == m)?;
        snap.bsss.get(usize::from(st.bss)).map(|b| b.ssid.clone())
    };
    let vaps = |ssid: &str| -> Vec<Netdev> {
        let names = snap
            .bsss
            .iter()
            .filter(|b| b.ssid == ssid)
            .map(|b| &b.ifname);
        names
            .filter_map(|n| devs.iter().find(|d| d.name == *n).cloned())
            .collect()
    };
    let mut wanted: Vec<(String, Rate)> = Vec::new();
    let mut clients: Vec<([u8; 6], Rate, String)> = Vec::new();
    for l in limits {
        match &l.target {
            LimitTarget::Ssid(s) if vaps(s).is_empty() => {
                waiting.push((l.target.clone(), "no BSS of it on this AP".into()));
            }
            LimitTarget::Ssid(s) => wanted.push((s.clone(), l.rate)),
            LimitTarget::Client(m) => match ssid_of(*m).filter(|s| !vaps(s).is_empty()) {
                Some(s) => clients.push((*m, l.rate, s)),
                None => waiting.push((l.target.clone(), "not on this AP".into())),
            },
        }
    }
    let mut names: BTreeSet<String> = wanted.iter().map(|(s, _)| s.clone()).collect();
    names.extend(clients.iter().map(|(_, _, s)| s.clone()));
    let ssids: Vec<SsidSpec> = names
        .iter()
        .map(|s| {
            let v = vaps(s);
            let ports = devs
                .iter()
                .filter(|d| v.iter().any(|vap| port_of(&d.name, &vap.name)))
                .cloned()
                .collect();
            let rate = wanted.iter().find(|(n, _)| n == s).map(|(_, r)| *r);
            SsidSpec {
                ssid: s.clone(),
                rate: rate.unwrap_or_default(),
                vaps: v,
                ports,
            }
        })
        .collect();
    clients.sort_by_key(|(m, ..)| *m);
    let clients = clients
        .into_iter()
        .map(|(mac, rate, s)| ClientSpec {
            mac,
            rate,
            ssid: ssids.iter().position(|x| x.ssid == s).expect("listed"),
        })
        .collect();
    let used: BTreeSet<u16> = snap
        .bsss
        .iter()
        .map(|b| b.vlan)
        .chain(snap.stations.iter().map(|s| s.vlan))
        .filter(|v| *v != 0)
        .collect();
    let vlans = devs
        .iter()
        .filter(|d| used.iter().any(|v| d.name == format!("vlan{v}")))
        .cloned()
        .collect();
    (
        Spec {
            ssids,
            clients,
            vlans,
        },
        waiting,
    )
}

fn cut(s: &str) -> String {
    text::clean_to(s, CommandResult::DETAIL_MAX)
}

impl Limits {
    pub fn new(socket: PathBuf, net: PathBuf) -> Self {
        Limits {
            socket,
            net,
            given: None,
            synced: None,
            away: false,
            failed: None,
            states: Vec::new(),
            sent: None,
            pending: None,
            count: None,
            failure: Failures::new("u6e-agent: rate limits"),
        }
    }

    /// The controller's `SyncLimits`: the set is kept and synced at once, or
    /// once the sync before it is confirmed; what came of it in the result.
    pub fn command(
        &mut self,
        id: u64,
        limits: Vec<Limit>,
        last: Option<&Snapshot>,
    ) -> CommandResult {
        if let Err(why) = check_limits(&limits) {
            return CommandResult::new(id, false, &format!("refused: {why}"));
        }
        if self.pending.is_some() && self.given.as_ref() != Some(&limits) {
            let why = "the change before it is not confirmed yet";
            let waits = |l: &Limit| state(l.target.clone(), LimitStatus::Waiting, why);
            self.states = limits.iter().map(waits).collect();
        }
        self.given = Some(limits);
        if let Some(snap) = last {
            self.settle(snap, false);
        }
        let count = |s: LimitStatus| self.states.iter().filter(|x| x.status == s).count();
        let refused = self
            .states
            .iter()
            .find(|s| s.status == LimitStatus::Refused);
        let detail = format!(
            "{} enforced, {} waiting, {} refused{}",
            count(LimitStatus::Enforced),
            count(LimitStatus::Waiting),
            count(LimitStatus::Refused),
            refused.map_or(String::new(), |r| format!(": {}", r.detail))
        );
        CommandResult::new(id, refused.is_none(), &detail)
    }

    /// Whether the controller has given a set, which is kept.
    pub fn kept(&self) -> bool {
        self.given.is_some()
    }

    /// A tick in a session: the set synced again if the AP changed under
    /// it, and counted once a minute.
    pub fn tick(&mut self, snap: &Snapshot) {
        self.expire();
        if !self.settle(snap, false) && self.pending.is_none() && self.count_due() {
            self.counted(snap);
        }
    }

    /// A tick with no session: the set synced again if the AP changed under
    /// it, the uplink's tree left as it is.
    pub fn tick_away(&mut self, snap: &Snapshot) {
        self.expire();
        self.settle(snap, true);
    }

    fn count_due(&self) -> bool {
        let counts =
            |s: &LimitState| matches!(s.status, LimitStatus::Enforced | LimitStatus::NotEnforced);
        let last = self.count.as_ref();
        self.states.iter().any(counts) && last.is_none_or(|c| c.at.elapsed() >= COUNT_EVERY)
    }

    /// Syncs the set, unless it is in place as it resolves now, failed so, or
    /// a confirmation is awaited: the helper would keep a second request, and
    /// the link with it, waiting for the first. Whether it did.
    fn settle(&mut self, snap: &Snapshot, away: bool) -> bool {
        let Some(given) = self.given.clone().filter(|_| self.pending.is_none()) else {
            return false;
        };
        let (spec, waiting) = resolve(&given, snap, &netdevs(&self.net));
        let shaping = Shaping {
            given,
            spec,
            waiting,
        };
        let known = Some(&shaping);
        if self.synced.as_ref() == known || self.failed.as_ref() == known {
            return false;
        }
        self.sync(shaping, away);
        true
    }

    fn ask(&self, req: &Request) -> io::Result<(UnixStream, Reply)> {
        local::ask(&self.socket, WAIT, req)
    }

    fn sync(&mut self, shaping: Shaping, away: bool) {
        self.away = away;
        self.count = None;
        let left = || self.socket.with_file_name(STATE).exists();
        let spec = shaping.spec.clone();
        let outcomes = if shaping.given.is_empty() && self.synced.is_none() && !left() {
            // Nothing to make and nothing a helper left to undo.
            Ok(Vec::new())
        } else {
            let req = if away {
                Request::SyncAway(spec)
            } else {
                Request::Sync(spec)
            };
            match self.ask(&req) {
                Ok((conn, Reply::Synced { outcomes, confirm })) => {
                    self.pending = confirm.then(|| Pending {
                        conn,
                        since: Instant::now(),
                        wrote: false,
                    });
                    Ok(outcomes)
                }
                Ok((_, Reply::Refused(why))) => Err(format!("the shaper refused: {why}")),
                Ok((_, other)) => Err(format!("the shaper answered {other:?}")),
                Err(e) => Err(format!("no shaper: {e}")),
            }
        };
        self.failure.note(outcomes.as_ref().err().cloned());
        let state_of = |l: &Limit| {
            let refused = |why: &str| state(l.target.clone(), LimitStatus::Refused, cut(why));
            let mut waiting = shaping.waiting.iter();
            if let Some((_, why)) = waiting.find(|(t, _)| *t == l.target) {
                return state(l.target.clone(), LimitStatus::Waiting, why.clone());
            }
            match &outcomes {
                Ok(o) => match o.iter().find(|o| o.target == l.target) {
                    Some(o) => from_outcome(o),
                    None => refused("the shaper did not answer for it"),
                },
                Err(e) => refused(e),
            }
        };
        self.states = shaping.given.iter().map(state_of).collect();
        // A failure is not tried again every tick: the next change of the
        // AP or of the set is.
        (self.synced, self.failed) = match outcomes {
            Ok(_) => (Some(shaping), None),
            Err(_) => (None, Some(shaping)),
        };
    }

    /// Reads the counters, and says which limits the NSS does not enforce.
    fn counted(&mut self, snap: &Snapshot) {
        let outcomes = match self.ask(&Request::Counters) {
            Ok((_, Reply::Counters(o))) => o,
            Ok((_, other)) => {
                return self
                    .failure
                    .note(Some(format!("the shaper's counters: {other:?}")));
            }
            Err(e) => {
                return self
                    .failure
                    .note(Some(format!("the shaper's counters: {e}")));
            }
        };
        let prev = self.count.take();
        let mut count = Count {
            at: Instant::now(),
            clients: Vec::new(),
        };
        let given = self.given.as_deref().unwrap_or_default();
        for s in &mut self.states {
            let Some(o) = outcomes.iter().find(|o| o.target == s.target && o.ok) else {
                continue;
            };
            (s.down_bytes, s.up_bytes) = (o.down_bytes, o.up_bytes);
            let LimitTarget::Client(mac) = s.target else {
                continue;
            };
            let Some(st) = snap.stations.iter().find(|st| st.mac == mac) else {
                continue;
            };
            let now = Counted {
                mac,
                down: o.down_bytes,
                up: o.up_bytes,
                received: st.tx_bytes,
                sent: st.rx_bytes,
            };
            count.clients.push(now);
            let rate = given.iter().find(|l| l.target == s.target).map(|l| l.rate);
            let before = prev.iter().flat_map(|p| &p.clients).find(|c| c.mac == mac);
            let (Some(rate), Some(then)) = (rate, before) else {
                continue;
            };
            let mut passed = Vec::new();
            let received = now.received.saturating_sub(then.received);
            if rate.down_kbit.is_some() && received >= UNCOUNTED && now.down == then.down {
                passed.push(format!("{} it received", text::bytes(received)));
            }
            let sent = now.sent.saturating_sub(then.sent);
            if rate.up_kbit.is_some() && sent >= UNCOUNTED && now.up == then.up {
                passed.push(format!("{} it sent", text::bytes(sent)));
            }
            (s.status, s.detail) = if passed.is_empty() {
                (LimitStatus::Enforced, o.detail.clone())
            } else {
                let passed = passed.join(" or the ");
                let detail = format!("its NSS classes counted none of the {passed} in a minute");
                (LimitStatus::NotEnforced, detail)
            };
        }
        self.count = Some(count);
        self.failure.note(None);
    }

    /// The states, if this session has not had them as they are.
    pub fn update(&mut self) -> Option<AgentMsg> {
        if self.given.is_none() || self.sent.as_ref() == Some(&self.states) {
            return None;
        }
        self.sent = Some(self.states.clone());
        Some(AgentMsg::Limits(self.states.clone()))
    }

    /// A new session: it is sent the states, and a sync made away is made
    /// again, the uplink's tree with it.
    pub fn session(&mut self) {
        self.sent = None;
        if self.away {
            self.synced = None;
            self.away = false;
        }
    }

    /// The session sent something the controller is to acknowledge.
    pub fn wrote(&mut self) {
        if let Some(p) = &mut self.pending {
            p.wrote = true;
        }
    }

    /// When a waiting confirmation is to be looked at again.
    pub fn deadline(&self) -> Option<Instant> {
        let p = self.pending.as_ref()?;
        Some((Instant::now() + ACKED_POLL).min(p.since + ACKED_WITHIN))
    }

    /// Confirms a sync once `unacked` (the link's bytes the controller has
    /// not acknowledged) is none after the session wrote; past the wait,
    /// lets the helper undo it.
    pub fn confirm(&mut self, unacked: io::Result<usize>) {
        let acked = matches!(unacked, Ok(0));
        let Some(p) = self.pending.as_mut().filter(|p| p.wrote && acked) else {
            return self.expire();
        };
        let done = write_frame(&mut p.conn, &Request::Confirm)
            .and_then(|()| read_frame::<_, Reply>(&mut p.conn));
        match done {
            Ok(Reply::Done) => self.pending = None,
            Ok(other) => self.undone(&format!("undone: the shaper answered {other:?}")),
            Err(e) => self.undone(&format!("undone: the shaper took no confirmation: {e}")),
        }
    }

    /// Gives up a confirmation past its wait, one whose session ended too.
    fn expire(&mut self) {
        let late = |p: &Pending| p.since.elapsed() >= ACKED_WITHIN;
        if self.pending.as_ref().is_some_and(late) {
            self.undone(
                "undone: the controller did not hear the AP once its shaper tree was in place",
            );
        }
    }

    /// A sync that was not confirmed. With its connection gone the helper puts
    /// back the shaping before it, which may be another set's: this one is
    /// asked for again without the uplink's tree, and not tried with it until
    /// the set or the AP changes.
    fn undone(&mut self, why: &str) {
        eprintln!("u6e-agent: rate limits: {why}");
        self.pending = None;
        let Some(shaping) = self.synced.clone() else {
            return;
        };
        if self.given.as_ref() == Some(&shaping.given) {
            let before = std::mem::take(&mut self.states);
            self.sync(shaping.clone(), true);
            let was = |t: &LimitTarget| {
                let enforced = |b: &LimitState| b.target == *t && b.status == LimitStatus::Enforced;
                before.iter().any(enforced)
            };
            if self.synced.is_some() {
                for s in &mut self.states {
                    if s.status == LimitStatus::Refused && was(&s.target) {
                        s.detail = cut(why);
                    }
                }
            }
        } else {
            // The set given meanwhile is synced at the next tick.
            self.synced = None;
        }
        self.failed = Some(shaping);
    }
}

fn from_outcome(o: &Outcome) -> LimitState {
    let status = if o.ok {
        LimitStatus::Enforced
    } else {
        LimitStatus::Refused
    };
    LimitState {
        target: o.target.clone(),
        status,
        detail: cut(&o.detail),
        down_bytes: o.down_bytes,
        up_bytes: o.up_bytes,
    }
}

/// The bytes the controller has not acknowledged on the socket `fd`.
pub fn unacked(fd: std::os::fd::RawFd) -> io::Result<usize> {
    let mut n: libc::c_int = 0;
    // SAFETY: TIOCOUTQ (SIOCOUTQ) writes one int through the pointer.
    if unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut n) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::tests::station;
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc::{Receiver, channel};
    use std::thread;
    use u6e_proto::msg::Bss;
    use u6e_proto::testing::TestDir;

    /// How long a test waits for what should come.
    const SOON: Duration = Duration::from_secs(5);
    const C1: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const C2: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn bss(ifname: &str, ssid: &str) -> Bss {
        Bss {
            ifname: ifname.into(),
            bssid: [2, 0, 0, 0, 1, 1],
            ssid: ssid.into(),
            phy: String::new(),
            vlan: 42,
        }
    }

    /// An AP with "ent" on wlan5 and wlan6, "guest" on wlan5-1; C1 on
    /// wlan5's VLAN 43 netdev.
    fn snap() -> Snapshot {
        let mut c1 = station(C1, 0);
        c1.vlan = 43;
        Snapshot {
            seq: 1,
            bsss: vec![
                bss("wlan5", "ent"),
                bss("wlan6", "ent"),
                bss("wlan5-1", "guest"),
            ],
            stations: vec![c1],
            clock_synced: true,
            ..Snapshot::default()
        }
    }

    /// A sysfs of the AP's netdevs, each with its index.
    fn sysfs(t: &TestDir, devs: &[(&str, u32)]) -> PathBuf {
        let net = t.path().join("net");
        let _ = fs::remove_dir_all(&net);
        for (n, i) in devs {
            fs::create_dir_all(net.join(n)).unwrap();
            fs::write(net.join(n).join("ifindex"), format!("{i}\n")).unwrap();
        }
        net
    }

    const DEVS: [(&str, u32); 8] = [
        ("wlan5", 10),
        ("wlan5.43", 11),
        ("wlan6", 12),
        ("wlan5-1", 13),
        ("vlan42", 20),
        ("vlan43", 21),
        ("vlan11", 22),
        ("lan", 2),
    ];

    fn limit(target: LimitTarget, down: Option<u32>, up: Option<u32>) -> Limit {
        Limit {
            target,
            rate: Rate {
                down_kbit: down,
                up_kbit: up,
            },
        }
    }

    fn nd(name: &str, ifindex: u32) -> Netdev {
        Netdev {
            name: name.into(),
            ifindex,
        }
    }

    #[test]
    fn a_limit_resolves_to_the_bsss_of_the_ssid_the_client_is_on() {
        let t = TestDir::new();
        let devs = netdevs(&sysfs(&t, &DEVS));
        assert!(
            !devs.iter().any(|d| d.name == "lan"),
            "not a Wi-Fi port or VLAN"
        );
        let limits = [
            limit(LimitTarget::Client(C1), Some(1_000), None),
            limit(LimitTarget::Client(C2), Some(1_000), None),
            limit(LimitTarget::Ssid("guest".into()), None, Some(500)),
            limit(LimitTarget::Ssid("gone".into()), None, Some(500)),
        ];
        let (spec, waiting) = resolve(&limits, &snap(), &devs);
        assert_eq!(
            waiting,
            [
                (LimitTarget::Client(C2), "not on this AP".to_owned()),
                (
                    LimitTarget::Ssid("gone".into()),
                    "no BSS of it on this AP".to_owned()
                )
            ]
        );
        let names: Vec<&str> = spec.ssids.iter().map(|s| s.ssid.as_str()).collect();
        assert_eq!(names, ["ent", "guest"]);
        let ent = &spec.ssids[0];
        assert_eq!(ent.rate, Rate::default());
        assert_eq!(ent.vaps, [nd("wlan5", 10), nd("wlan6", 12)]);
        assert_eq!(
            ent.ports,
            [nd("wlan5", 10), nd("wlan5.43", 11), nd("wlan6", 12)]
        );
        assert_eq!(spec.ssids[1].ports, [nd("wlan5-1", 13)]);
        assert_eq!((spec.clients[0].mac, spec.clients[0].ssid), (C1, 0));
        // The BSSs' VLAN and the client's, not the management one.
        assert_eq!(spec.vlans, [nd("vlan42", 20), nd("vlan43", 21)]);
    }

    /// A helper that answers each connection by `answer`, and tells the
    /// test each request it took.
    fn helper(
        t: &TestDir,
        mut answer: impl FnMut(Request, &mut UnixStream) + Send + 'static,
    ) -> (PathBuf, Receiver<Request>) {
        let path = t.path().join("shaper.sock");
        let l = UnixListener::bind(&path).unwrap();
        let (tx, rx) = channel();
        thread::spawn(move || {
            for c in l.incoming() {
                let mut c = c.unwrap();
                let Ok(req) = read_frame::<_, Request>(&mut c) else {
                    continue;
                };
                let _ = tx.send(req.clone());
                answer(req, &mut c);
            }
        });
        (path, rx)
    }

    /// The helper's answer to `req`: every client limit made but, away, one
    /// that needs the uplink's tree (an upload's), and `confirm` of a sync
    /// that built it.
    fn answer(req: &Request, confirm: bool) -> Reply {
        let (spec, away) = match req {
            Request::Sync(spec) => (spec, false),
            Request::SyncAway(spec) => (spec, true),
            _ => return Reply::Counters(Vec::new()),
        };
        let outcome = |c: &ClientSpec| Outcome {
            ok: !(confirm && away && c.rate.up_kbit.is_some()),
            ..ok(LimitTarget::Client(c.mac))
        };
        Reply::Synced {
            outcomes: spec.clients.iter().map(outcome).collect(),
            confirm: confirm && !away,
        }
    }

    /// A helper that makes every limit, nothing to confirm.
    fn making(t: &TestDir) -> (PathBuf, Receiver<Request>) {
        helper(t, |req, c| write_frame(c, &answer(&req, false)).unwrap())
    }

    /// A helper whose syncs build the uplink's tree. It tells the test how
    /// each ended: whether it was asked to keep it, which it answers unless
    /// it is `mute`.
    fn building(t: &TestDir, mute: bool) -> (PathBuf, Receiver<Request>, Receiver<bool>) {
        let (tx, ends) = channel();
        let (path, rx) = helper(t, move |req, c| {
            let reply = answer(&req, true);
            write_frame(c, &reply).unwrap();
            if matches!(reply, Reply::Synced { confirm: true, .. }) {
                let kept = matches!(read_frame(c), Ok(Request::Confirm));
                tx.send(kept).unwrap();
                if kept && !mute {
                    write_frame(c, &Reply::Done).unwrap();
                }
            }
        });
        (path, rx, ends)
    }

    fn ok(target: LimitTarget) -> Outcome {
        Outcome {
            target,
            ok: true,
            detail: "download on wlan5".into(),
            down_bytes: 0,
            up_bytes: 0,
        }
    }

    #[test]
    fn nothing_is_synced_before_the_controller_gives_a_set_and_then_on_a_change() {
        let t = TestDir::new();
        let net = sysfs(&t, &DEVS);
        let (sock, rx) = making(&t);
        let mut l = Limits::new(sock, net.clone());
        l.tick(&snap());
        assert!(l.update().is_none());
        assert!(
            rx.try_recv().is_err(),
            "a restarted agent leaves the NSS alone"
        );
        let r = l.command(
            9,
            vec![limit(LimitTarget::Client(C1), Some(1_000), None)],
            Some(&snap()),
        );
        assert!(
            r.ok && r.detail == "1 enforced, 0 waiting, 0 refused",
            "{r:?}"
        );
        assert!(matches!(rx.recv_timeout(SOON).unwrap(), Request::Sync(_)));
        let Some(AgentMsg::Limits(s)) = l.update() else {
            panic!()
        };
        assert_eq!(s[0].status, LimitStatus::Enforced);
        assert!(l.update().is_none(), "sent once");
        // The same AP: nothing to sync, the counters read.
        l.tick(&snap());
        assert_eq!(rx.recv_timeout(SOON).unwrap(), Request::Counters);
        l.tick(&snap());
        assert!(rx.try_recv().is_err(), "once a minute");
        // wlan5 made again: a new index, a sync.
        let mut devs = DEVS;
        devs[0].1 = 40;
        sysfs(&t, &devs);
        l.tick(&snap());
        let Ok(Request::Sync(spec)) = rx.recv_timeout(SOON) else {
            panic!()
        };
        assert_eq!(spec.ssids[0].vaps[0], nd("wlan5", 40));
        // The client roams to the guest SSID's BSS: a sync there.
        let mut roamed = snap();
        roamed.stations[0].bss = 2;
        l.tick(&roamed);
        let Ok(Request::Sync(spec)) = rx.recv_timeout(SOON) else {
            panic!()
        };
        assert_eq!(spec.ssids[spec.clients[0].ssid].ssid, "guest");
        // A new session is sent the states again.
        l.session();
        assert!(l.update().is_some());
    }

    #[test]
    fn away_the_limits_follow_the_ap_and_the_next_session_syncs_them_again() {
        let t = TestDir::new();
        let (sock, rx) = making(&t);
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        // Nothing is kept before the controller gives a set.
        l.tick_away(&snap());
        assert!(!l.kept() && rx.try_recv().is_err());
        l.command(
            1,
            vec![limit(LimitTarget::Client(C1), Some(1_000), Some(500))],
            Some(&snap()),
        );
        assert!(matches!(rx.recv_timeout(SOON).unwrap(), Request::Sync(_)));
        // The controller goes; the client roams to the guest SSID's BSS.
        let mut roamed = snap();
        roamed.stations[0].bss = 2;
        l.tick_away(&roamed);
        let Ok(Request::SyncAway(spec)) = rx.recv_timeout(SOON) else {
            panic!()
        };
        assert_eq!(spec.ssids[spec.clients[0].ssid].ssid, "guest");
        l.tick_away(&roamed);
        assert!(rx.try_recv().is_err(), "nothing changed, nothing asked");
        // The next session syncs it again, the uplink's tree with it.
        l.session();
        l.tick(&roamed);
        assert!(matches!(rx.recv_timeout(SOON).unwrap(), Request::Sync(_)));
        l.tick(&roamed);
        assert_eq!(rx.recv_timeout(SOON).unwrap(), Request::Counters);
    }

    #[test]
    fn a_failed_sync_is_not_tried_again_every_tick() {
        let t = TestDir::new();
        let (sock, rx) = helper(&t, |_, c| {
            write_frame(c, &Reply::Refused("busy".into())).unwrap();
        });
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        let r = l.command(
            1,
            vec![limit(LimitTarget::Client(C1), Some(1_000), None)],
            Some(&snap()),
        );
        assert!(!r.ok && r.detail.contains("busy"), "{r:?}");
        assert!(rx.recv_timeout(SOON).is_ok());
        for _ in 0..3 {
            l.tick(&snap());
            l.tick_away(&snap());
        }
        assert!(
            rx.try_recv().is_err(),
            "the helper is not started each tick"
        );
        // A change of the AP is tried.
        let mut roamed = snap();
        roamed.stations[0].bss = 2;
        l.tick(&roamed);
        assert!(rx.recv_timeout(SOON).is_ok());
    }

    #[test]
    fn an_empty_set_starts_no_helper_unless_one_left_shaping_in_place() {
        let t = TestDir::new();
        let (sock, rx) = making(&t);
        let mut l = Limits::new(sock.clone(), sysfs(&t, &DEVS));
        let r = l.command(1, Vec::new(), Some(&snap()));
        assert!(
            r.ok && r.detail == "0 enforced, 0 waiting, 0 refused",
            "{r:?}"
        );
        l.tick(&snap());
        assert!(rx.try_recv().is_err(), "no helper for nothing");
        assert!(matches!(l.update(), Some(AgentMsg::Limits(s)) if s.is_empty()));
        // A helper's state from before the agent restarted: it is undone.
        fs::write(sock.with_file_name(STATE), "").unwrap();
        let mut again = Limits::new(sock, sysfs(&t, &DEVS));
        again.command(2, Vec::new(), Some(&snap()));
        assert!(matches!(rx.recv_timeout(SOON).unwrap(), Request::Sync(s) if s.clients.is_empty()));
    }

    #[test]
    fn a_bad_set_is_refused_and_no_shaper_refuses_every_limit() {
        let t = TestDir::new();
        let mut l = Limits::new(t.path().join("none.sock"), sysfs(&t, &DEVS));
        let twice = vec![
            limit(LimitTarget::Client(C1), Some(1_000), None),
            limit(LimitTarget::Client(C1), None, Some(1_000)),
        ];
        assert!(!l.command(1, twice, Some(&snap())).ok);
        assert!(l.update().is_none(), "nothing was given");
        let r = l.command(
            2,
            vec![limit(LimitTarget::Client(C1), Some(1_000), None)],
            Some(&snap()),
        );
        assert!(!r.ok && r.detail.contains("no shaper"), "{r:?}");
        let Some(AgentMsg::Limits(s)) = l.update() else {
            panic!()
        };
        assert_eq!(s[0].status, LimitStatus::Refused);
    }

    /// C1's upload limited, which takes the uplink's tree.
    fn upload(kbit: u32) -> Vec<Limit> {
        vec![limit(LimitTarget::Client(C1), None, Some(kbit))]
    }

    #[test]
    fn a_tree_is_confirmed_only_once_the_controller_acknowledged() {
        let t = TestDir::new();
        let (sock, _rx, ends) = building(&t, false);
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        l.command(1, upload(1_000), Some(&snap()));
        assert!(l.deadline().is_some());
        // Bytes not acknowledged yet, or nothing written since: no confirmation.
        l.confirm(Ok(0));
        l.wrote();
        l.confirm(Ok(120));
        assert!(l.pending.is_some());
        l.confirm(Ok(0));
        assert_eq!(ends.recv_timeout(SOON), Ok(true));
        assert!(l.pending.is_none() && l.deadline().is_none());
        assert_eq!(l.states[0].status, LimitStatus::Enforced);
    }

    /// The helper went back to the shaping before, so the limits that need no
    /// tree are asked for again without it.
    #[test]
    fn an_unconfirmed_tree_is_undone_and_not_tried_again_until_a_new_set() {
        let t = TestDir::new();
        let (sock, rx, ends) = building(&t, false);
        let mut both = snap();
        both.stations.push(station(C2, 0));
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        let mut set = upload(1_000);
        set.push(limit(LimitTarget::Client(C2), Some(500), None));
        l.command(1, set.clone(), Some(&both));
        assert!(matches!(rx.recv_timeout(SOON), Ok(Request::Sync(_))));
        l.pending.as_mut().unwrap().since -= ACKED_WITHIN;
        l.wrote();
        l.confirm(Ok(77));
        assert_eq!(ends.recv_timeout(SOON), Ok(false));
        assert!(matches!(rx.recv_timeout(SOON), Ok(Request::SyncAway(_))));
        assert!(l.pending.is_none());
        let status: Vec<_> = l.states.iter().map(|s| s.status).collect();
        assert_eq!(status, [LimitStatus::Refused, LimitStatus::Enforced]);
        assert!(l.states[0].detail.starts_with("undone"));
        // Not again for the same shaping, nor for the same set from a
        // reconnect's controller.
        l.tick(&both);
        assert_eq!(rx.try_recv(), Ok(Request::Counters));
        l.session();
        l.command(2, set, Some(&both));
        l.tick(&both);
        assert!(rx.try_recv().is_err());
        l.command(3, upload(900), Some(&both));
        assert!(
            matches!(rx.recv_timeout(SOON), Ok(Request::Sync(_))),
            "a new set is"
        );
    }

    /// A helper that does not say it kept the tree may have undone it.
    #[test]
    fn a_confirmation_the_helper_does_not_answer_is_an_undoing() {
        let t = TestDir::new();
        let (sock, rx, ends) = building(&t, true);
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        l.command(1, upload(1_000), Some(&snap()));
        l.wrote();
        l.confirm(Ok(0));
        assert_eq!(ends.recv_timeout(SOON), Ok(true));
        assert!(matches!(rx.recv_timeout(SOON), Ok(Request::Sync(_))));
        assert!(matches!(rx.recv_timeout(SOON), Ok(Request::SyncAway(_))));
        assert_eq!(l.states[0].status, LimitStatus::Refused);
        assert!(l.states[0].detail.contains("no confirmation"));
    }

    /// A set that comes while a tree waits for its confirmation is not asked
    /// for before that: the helper would keep the link waiting.
    #[test]
    fn a_set_given_while_a_tree_waits_is_synced_after_it() {
        let t = TestDir::new();
        let (sock, rx, ends) = building(&t, false);
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        l.command(1, upload(1_000), Some(&snap()));
        assert!(rx.recv_timeout(SOON).is_ok());
        let start = Instant::now();
        let r = l.command(2, upload(900), Some(&snap()));
        assert_eq!(r.detail, "0 enforced, 1 waiting, 0 refused");
        l.tick(&snap());
        assert!(rx.try_recv().is_err() && start.elapsed() < WAIT / 2);
        l.wrote();
        l.confirm(Ok(0));
        assert_eq!(ends.recv_timeout(SOON), Ok(true));
        l.tick(&snap());
        let Ok(Request::Sync(spec)) = rx.recv_timeout(SOON) else {
            panic!()
        };
        assert_eq!(spec.clients[0].rate.up_kbit, Some(900));
        assert_eq!(l.states[0].status, LimitStatus::Enforced);
    }

    #[test]
    fn a_confirmation_the_session_left_waiting_expires_away() {
        let t = TestDir::new();
        let (sock, rx, ends) = building(&t, false);
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        l.command(1, upload(1_000), Some(&snap()));
        assert!(rx.recv_timeout(SOON).is_ok());
        // The session ends before the controller acknowledged anything.
        l.tick_away(&snap());
        assert!(l.pending.is_some(), "it waits its time");
        l.pending.as_mut().unwrap().since -= ACKED_WITHIN;
        l.tick_away(&snap());
        assert_eq!(ends.recv_timeout(SOON), Ok(false));
        assert!(l.pending.is_none());
        assert!(l.states[0].detail.starts_with("undone"));
        assert!(matches!(rx.recv_timeout(SOON), Ok(Request::SyncAway(_))));
        let mut roamed = snap();
        roamed.stations[0].bss = 2;
        l.tick_away(&roamed);
        let Ok(Request::SyncAway(spec)) = rx.recv_timeout(SOON) else {
            panic!()
        };
        assert_eq!(
            spec.ssids[0].ssid, "guest",
            "the limits follow the AP again"
        );
    }

    /// What failed is remembered only as long as it is what is wanted: once
    /// another shaping took its place, it is tried again.
    #[test]
    fn a_shaping_that_failed_is_tried_again_after_another() {
        let t = TestDir::new();
        let mut first = true;
        let (sock, rx) = helper(&t, move |req, c| {
            let reply = if std::mem::take(&mut first) {
                Reply::Refused("busy".into())
            } else {
                answer(&req, false)
            };
            write_frame(c, &reply).unwrap();
        });
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        l.command(1, upload(1_000), Some(&snap()));
        let mut roamed = snap();
        roamed.stations[0].bss = 2;
        for s in [&roamed, &snap()] {
            l.tick_away(s);
            assert_eq!(l.states[0].status, LimitStatus::Enforced);
        }
        assert_eq!(rx.try_iter().count(), 3);
    }

    #[test]
    fn a_class_that_counts_nothing_while_the_client_moves_traffic_is_not_enforced() {
        let t = TestDir::new();
        let bytes = std::sync::Arc::new(std::sync::Mutex::new(0u64));
        let b = bytes.clone();
        let (sock, _rx) = helper(&t, move |req, c| {
            let o = |down_bytes| Outcome {
                down_bytes,
                ..ok(LimitTarget::Client(C1))
            };
            let reply = match req {
                Request::Sync(_) => Reply::Synced {
                    outcomes: vec![o(0)],
                    confirm: false,
                },
                _ => Reply::Counters(vec![o(*b.lock().unwrap())]),
            };
            write_frame(c, &reply).unwrap();
        });
        let mut l = Limits::new(sock, sysfs(&t, &DEVS));
        let mut s = snap();
        l.command(
            1,
            vec![limit(LimitTarget::Client(C1), Some(1_000), Some(500))],
            Some(&s),
        );
        l.tick(&s);
        assert!(l.count.is_some());
        // A minute on: 5 MB to the client and 2 from it, nothing through its
        // classes.
        l.count.as_mut().unwrap().at -= COUNT_EVERY;
        s.stations[0].tx_bytes += 5 << 20;
        s.stations[0].rx_bytes += 2 << 20;
        l.tick(&s);
        assert_eq!(
            l.states[0].status,
            LimitStatus::NotEnforced,
            "{:?}",
            l.states[0]
        );
        assert_eq!(
            l.states[0].detail,
            "its NSS classes counted none of the 5.2 MB it received or the 2.1 MB it sent in a \
             minute"
        );
        // Its class counts again: enforced, with its bytes.
        l.count.as_mut().unwrap().at -= COUNT_EVERY;
        s.stations[0].tx_bytes += 5 << 20;
        *bytes.lock().unwrap() = 5 << 20;
        l.tick(&s);
        assert_eq!(l.states[0].status, LimitStatus::Enforced);
        assert_eq!(l.states[0].down_bytes, 5 << 20);
    }
}
