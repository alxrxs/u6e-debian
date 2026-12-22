//! The live view of the APs: per AP what it runs, its latest snapshot rebuilt
//! from key frames and deltas, its clients' latest flows, and its recent
//! events. All of that is in RAM; an AP sends it all again when it
//! reconnects. Beside it are the operator's side: the clients blocked (kept
//! on disk by `policy`), the commands waiting for their results, the actions
//! taken; what names the clients (`identity`): the DHCP servers' leases
//! (`leases`), the reverse DNS of the clients' addresses and of the far ends
//! of the flows a UI watches (`names`); the client guards' mode, given each
//! AP after its first key frame with the leases they are seeded with (seeded
//! again whenever the leases change), and each AP's bindings and violations;
//! the clients' sessions and timelines (`sessions`), fed from all of it and
//! from RADIUS's verdicts (`radius`), and the roams, sticky clients and
//! steering they and the agents' snapshots and events say (`roaming`); the
//! live Wi-Fi
//! configurations, signed here (`configs`) for the AP whose configured host
//! name they name and known here by hash only once sent (each AP's last
//! acknowledged one kept on disk too), the latest one of each AP signed again
//! when the AP runs another; and the image rollouts with their health gate,
//! which `rollout` carries out, and the images each AP runs (kept on disk
//! too). Each pair of snapshots also feeds the radios' hourly history the RF
//! planner scores (`rf::history`).
//!
//! The state also sets each AP's tick and flow cadence. While a UI client
//! watches an AP it reports every 2 s, otherwise at the 15 s scrape interval;
//! while one watches its flows they come every 10 s (an AP stretches that
//! for a large connection table, up to the minute), otherwise every minute.
//! The session follows per-AP channels holding what the watchers want. The
//! scans of the APs' radios are kept here too, watched as `spectrum` says,
//! and so are the speed tests (`speedtest`), the listed devices'
//! presence (`presence`) and RADIUS's MAC authentication mapping
//! (`macauth`), and the connections over mutual TLS that failed (`mtls`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque, btree_map};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use u6e_proto::delta::{self, Gap};
use u6e_proto::msg::{
    self, AgentMsg, Band, Binding, Bss, Command, CommandKind, CommandResult, ConfigApplied, CtlMsg,
    Event, EventKind, Flows, Guard, GuardConfig, Hello, LimitState, Mechanism, RadioConfig, Rate,
    Snapshot, Station,
};
use u6e_proto::{PROTOCOL, mac};

use crate::actions::NO_USER;
use crate::captures::{self, Captures};
use crate::configs::Signer;
use crate::fetch::Server;
use crate::identity::Identity;
use crate::leases::{self, Leases};
use crate::limits::{self, RateLimits};
use crate::macauth::{self, MacAuth};
use crate::measure::{self, Measurements};
use crate::mtls;
use crate::names::{self, Name, Names};
use crate::oui;
use crate::policy::{
    ApImages, Blocked, ConfigId, Ended, Hold, Outcome, Phase, Policy, Rollout, Verdict,
};
use crate::presence::{self, Presence};
use crate::radius::{self, Line};
use crate::rf::history::{self, History};
use crate::roaming::Roaming;
use crate::room::make_room;
use crate::services::{self, Services};
use crate::sessions::Sessions;
use crate::sleep_proxy;
use crate::spectrum::{Limits, Scan, Stopped};
use crate::speedtest::SpeedTests;
use crate::time::{now_ms, unix_ms};
use crate::traffic::{self, Traffic};

/// Events kept per AP, newest last.
pub const EVENTS_CAP: usize = 1000;
/// The radios of an AP whose firmware crashes are counted, by the name it
/// gives them: it has three, and a driver may name them anew.
const CRASHED_MAX: usize = 8;
/// Operator actions kept, newest last.
pub const ACTIONS_CAP: usize = 1000;
/// The tick of an AP someone is watching.
pub const TICK_WATCHED: u16 = 2;
/// The tick of an unwatched AP: the scrape interval, which is also the
/// agent's tick until it is told one.
pub const TICK_IDLE: u16 = 15;
/// The flow cadence of an AP whose flows someone is watching.
pub const FLOWS_WATCHED: u16 = 10;
/// The flow cadence otherwise, which is the agent's until it is told one.
pub const FLOWS_IDLE: u16 = 60;
/// The least time between two requests to an AP for its whole flow table:
/// each costs the AP a dump of every connection.
pub const FULL_INTERVAL: Duration = Duration::from_secs(10);
/// An AP's event time this far from the controller's clock is of a clock not
/// set yet (an AP boots at its image's build time): the event happened when
/// it came.
const SKEW_MS: u64 = 5 * 60 * 1000;
/// How long a hold lasts unless it is released or taken again (its holder
/// takes it again while it needs it), so a lost caller holds nothing for
/// good.
pub const HOLD_TTL: Duration = Duration::from_secs(30 * 60);
/// How long a client's addresses are remembered after its flows last showed
/// them, so that a client quiet for a while keeps its name.
const ADDRESSES_KEPT: Duration = Duration::from_secs(3600);
/// The clients whose addresses are, at most: as many as four APs may list
/// together. A client past them goes by its lease or its MAC.
const ADDRESSES_MAX: usize = 4096;
const CHANGES_CAP: usize = 256;
/// Messages queued for a session; a session that far behind is stalled.
const OUTBOX_CAP: usize = 64;
/// Rollouts kept, newest last.
pub const ROLLOUTS_CAP: usize = 20;
/// Lines of a rollout's log kept, newest last.
pub const ROLLOUT_LOG_CAP: usize = 400;

/// What changed, for the UI to fetch.
#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Up(String),
    Down(String),
    Snapshot(String),
    Event(String, Logged),
    Flows(String),
    /// What names a client (its lease, a DNS name) or a flow's far end
    /// came or changed.
    Names,
    Action(Action),
    /// The scan of a radio (AP, radio) started, stopped or was joined.
    Spectrum(String, String),
    /// A configuration, a rollout or the kept images changed.
    Deploy,
    /// The AP's client guards' bindings changed.
    Bindings(String),
    /// The rate limits, or how they stand on an AP, changed.
    Limits,
    /// A capture started, moved on or ended, or its file went.
    Captures,
    /// A measurement of a client was asked for, sent, reported or ended.
    Measurements,
    /// A service a device offers over mDNS changed.
    Service(services::Event),
    /// A speed test started, or ended.
    SpeedTests,
    /// A listed device came or went, or what Home Assistant was told of it
    /// changed.
    Presence,
    /// The MAC authentication mapping was read or written, or a device's
    /// kick to join its new VLAN moved on.
    MacAuth,
}

/// One action on one AP (or on none, when no AP was connected to carry a
/// block out), with what came of it: an operator's on a client (`mac`), or
/// one of the controller's own (`apply`, `repush`, `rollout`, `image`) or an
/// admin's (`upgrade`, `rf-plan`: an RF plan committed to the site file) on
/// an AP.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    pub at: SystemTime,
    /// The signed-in user, as the proxy named them, or the local caller.
    pub user: Option<String>,
    pub action: &'static str,
    pub mac: Option<[u8; 6]>,
    pub ap: Option<String>,
    pub ok: bool,
    pub detail: String,
}

/// The operators' requests that are counted, for the metrics.
pub const ACTIONS: [&str; 9] = [
    "kick",
    "block",
    "unblock",
    "steer",
    "limit",
    "unlimit",
    "ssid-limit",
    "capture",
    "measure",
];
/// What a request, or a configuration sent to an AP, is counted to have
/// ended in.
pub const RESULTS: [&str; 3] = ["ok", "failed", "timeout"];

/// What came of the last configuration sent to an AP.
#[derive(Debug, Clone, PartialEq)]
pub struct Applied {
    pub at: SystemTime,
    pub result: ConfigApplied,
}

/// Who waits for an AP's answer to a configuration.
enum ApplyWaiter {
    /// A local caller's apply.
    Local(oneshot::Sender<ConfigApplied>),
    /// The latest one signed again, whose answer only the events hear.
    Repush,
}

/// A configuration sent to an AP and not answered yet: who waits for the
/// answer, and since when.
struct Relay {
    waiter: ApplyWaiter,
    config: ConfigId,
    since: Instant,
}

/// The name of a mechanism, as the API and the events spell it.
pub fn mechanism_name(m: Mechanism) -> &'static str {
    match m {
        Mechanism::Unchanged => "unchanged",
        Mechanism::InPlace => "in place",
        Mechanism::ChannelSwitch => "channel switch",
        Mechanism::Power => "power",
        Mechanism::Restart => "restart",
    }
}

/// An answer that a configuration was not applied.
fn not_applied(sha256: [u8; 32], detail: String) -> ConfigApplied {
    ConfigApplied {
        sha256,
        ok: false,
        radios: Vec::new(),
        detail,
    }
}

/// A hash, short, for logs and events.
fn short(sha256: Option<[u8; 32]>) -> String {
    sha256.map_or_else(|| "none".into(), |h| mac::hex(&h[..6]))
}

/// The name of a command's kind, as the API and the metrics spell it.
pub fn action_name(kind: &CommandKind) -> &'static str {
    match kind {
        CommandKind::Kick { .. } => "kick",
        CommandKind::Block { .. } => "block",
        CommandKind::Unblock { .. } => "unblock",
        CommandKind::Steer { .. } => "steer",
        CommandKind::SyncBlocks { .. } => "sync",
        CommandKind::ChannelSwitch { .. } => "channel",
        CommandKind::TxPower { .. } => "power",
        CommandKind::SyncLimits { .. } => "limits",
        CommandKind::SpeedTest { .. } => "speedtest",
        CommandKind::Measure { .. } => "measure",
    }
}

/// A radio that runs otherwise than the site file plans (`rf::live`).
#[derive(Debug, Clone, PartialEq)]
pub struct NotAsPlanned {
    /// Since when it is found so.
    pub since: SystemTime,
    /// How it differs, or what came of the last ask to move it.
    pub detail: String,
    /// When it was last asked to move.
    pub tried: Option<Instant>,
}

/// Who waits for a command's result.
pub enum Waiter {
    /// An operator's request.
    Reply(oneshot::Sender<CommandResult>),
    /// Nobody: the policy's blocks or limits (as it names them) given to an
    /// AP that reconnected, whose failure is only logged.
    Resent(&'static str),
}

struct Pending {
    ap: String,
    waiter: Waiter,
    /// A channel switch or a power change, which a configuration waits out:
    /// its channel switch announcement and beacon updates would interleave.
    radio: bool,
}

/// A client's addresses as its flows last showed them.
struct Addresses {
    ips: Vec<IpAddr>,
    at: SystemTime,
}

/// An AP's event as the controller took it, at the time it goes by
/// everywhere: a client guard's report that is a sleep proxy's names the
/// device it answers for (`sleep_proxy`).
#[derive(Debug, Clone, PartialEq)]
pub struct Logged {
    pub ev: Event,
    pub sleep_proxy_for: Option<[u8; 6]>,
}

/// What names an AP's events: its BSSs and its radios' bands, as its last
/// snapshot had them.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Naming {
    pub bsss: Vec<Bss>,
    pub bands: Vec<(String, Band)>,
}

impl Naming {
    fn of(s: &Snapshot) -> Self {
        Naming {
            bsss: s.bsss.clone(),
            bands: s.radios.iter().map(|r| (r.phy.clone(), r.band)).collect(),
        }
    }
}

/// One configured AP.
pub struct Ap {
    /// The host name its agent names itself by, and configurations are
    /// signed for: bound to its key by the configuration.
    pub hostname: String,
    /// The sessions refused because the agent named another host.
    pub identity_refused: u64,
    /// What it last said it runs; kept while it is down.
    pub hello: Option<Hello>,
    /// The protocol its agent stated when it last dialed in.
    pub protocol: Option<u16>,
    /// The current snapshot, only while connected.
    pub snapshot: Option<Snapshot>,
    /// What names its events, kept while it is down, so that they read the
    /// same whenever they are shown.
    pub naming: Naming,
    /// When `snapshot` was last brought up to date.
    pub snapshot_at: Option<SystemTime>,
    /// The snapshot before it in this session and when it came: the base
    /// the UI's rates are worked out from.
    pub previous: Option<(Snapshot, SystemTime)>,
    pub connected_since: Option<SystemTime>,
    /// When the agent last sent anything.
    pub last_seen: Option<SystemTime>,
    pub events: VecDeque<Logged>,
    /// Firmware crashes per phy since the controller started.
    pub crashes: BTreeMap<String, u64>,
    /// Its clients' latest flows and when they came, only while connected.
    pub flows: Option<(Flows, SystemTime)>,
    /// Its client guards' bindings, only while connected.
    pub bindings: Vec<Binding>,
    /// Its client guards' violations by guard and VLAN, and the reports
    /// that were a sleep proxy's instead, repeats included, since the
    /// controller started.
    pub violations: BTreeMap<(Guard, u16), u64>,
    pub sleep_proxied: u64,
    /// The frames its client guards dropped, by guard, since they started.
    pub guard_drops: BTreeMap<Guard, u64>,
    /// How each rate limit stands on it, only while connected.
    pub limit_states: Vec<LimitState>,
    rx_bytes: Arc<AtomicU64>,
    watchers: usize,
    tick: watch::Sender<u16>,
    flow_watchers: usize,
    cadence: watch::Sender<u16>,
    /// Requests for the whole table, answered by the next flows that hold it.
    full: Vec<oneshot::Sender<Flows>>,
    /// When the agent was last asked for it.
    full_asked: Option<Instant>,
    /// Its radios' scans, by radio, once one was watched.
    pub scans: BTreeMap<String, Scan>,
    /// The configuration it last acknowledged (kept in the policy), the
    /// latest one signed for it (what it should run), the one sent to it
    /// last, and what came of that.
    pub acked: Option<ConfigId>,
    pub latest: Option<ConfigId>,
    pub wanted: Option<ConfigId>,
    pub last_apply: Option<Applied>,
    relay: Option<Relay>,
    pub(crate) session: Option<Live>,
}

/// The connection currently serving an AP; dropping `stop` ends it.
pub(crate) struct Live {
    id: u64,
    _stop: oneshot::Sender<()>,
    outbox: mpsc::Sender<CtlMsg>,
}

impl Live {
    pub(crate) fn send(&self, msg: CtlMsg) -> Result<(), Unsent> {
        self.outbox.try_send(msg).map_err(|_| Unsent::Behind)
    }
}

impl Ap {
    fn new(hostname: String) -> Self {
        Ap {
            hostname,
            identity_refused: 0,
            hello: None,
            protocol: None,
            snapshot: None,
            naming: Naming::default(),
            snapshot_at: None,
            previous: None,
            connected_since: None,
            last_seen: None,
            events: VecDeque::new(),
            crashes: BTreeMap::new(),
            flows: None,
            bindings: Vec::new(),
            violations: BTreeMap::new(),
            sleep_proxied: 0,
            guard_drops: BTreeMap::new(),
            limit_states: Vec::new(),
            rx_bytes: Arc::new(AtomicU64::new(0)),
            watchers: 0,
            tick: watch::Sender::new(TICK_IDLE),
            flow_watchers: 0,
            cadence: watch::Sender::new(FLOWS_IDLE),
            full: Vec::new(),
            full_asked: None,
            scans: BTreeMap::new(),
            acked: None,
            latest: None,
            wanted: None,
            last_apply: None,
            relay: None,
            session: None,
        }
    }

    /// The hash of the configuration it reports installed, while connected.
    pub fn installed(&self) -> Option<[u8; 32]> {
        self.snapshot.as_ref()?.config_sha256
    }

    /// Whether it runs another configuration than the latest one signed for
    /// it, while connected. An image built after that one's radios were
    /// first signed carries a newer configuration of its own, which stands,
    /// however often they were signed again since.
    pub fn drifts(&self) -> bool {
        let (Some(latest), Some(snap), Some(hello)) = (self.latest, &self.snapshot, &self.hello)
        else {
            return false;
        };
        snap.config_sha256 != Some(latest.sha256)
            && hello.built_ms().is_none_or(|b| b < latest.signed_ms)
    }

    pub fn is_up(&self) -> bool {
        self.session.is_some()
    }

    /// The protocol of its agent, when that is not this controller's and the
    /// agent is therefore turned away.
    pub fn mismatch(&self) -> Option<u16> {
        self.protocol.filter(|&p| p != PROTOCOL)
    }

    /// Bytes received from the agent on the wire, TLS included, over every
    /// connection since the controller started.
    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes.load(Ordering::Relaxed)
    }

    fn push_event(&mut self, ev: Logged) {
        if self.events.len() == EVENTS_CAP {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    /// Hands `msg` to the session serving it.
    pub(crate) fn send(&self, msg: CtlMsg) -> Result<(), Unsent> {
        self.session.as_ref().ok_or(Unsent::NotConnected)?.send(msg)
    }

    /// Makes `next` the current snapshot, the current one its predecessor.
    fn advance(&mut self, next: Snapshot, now: SystemTime) {
        let naming = Naming::of(&next);
        if naming != self.naming {
            self.naming = naming;
        }
        let prev = self.snapshot.replace(next);
        self.previous = prev.zip(self.snapshot_at);
        self.snapshot_at = Some(now);
    }

    /// Forgets what only a live connection knows; the radios whose scans
    /// ended with it, which its agent stops as the link goes.
    fn reset_session(&mut self) -> Vec<String> {
        self.snapshot = None;
        self.snapshot_at = None;
        self.previous = None;
        self.connected_since = None;
        self.flows = None;
        self.bindings.clear();
        self.limit_states.clear();
        self.full.clear();
        let scans = self.scans.iter_mut();
        let ended =
            scans.filter_map(|(radio, scan)| scan.end(Stopped::Link).then(|| radio.clone()));
        ended.collect()
    }

    /// One more watcher (`more`) or one fewer, of the AP or its flows.
    fn watched(&mut self, flows: bool, more: bool) {
        let (count, channel, watched, idle) = if flows {
            (
                &mut self.flow_watchers,
                &self.cadence,
                FLOWS_WATCHED,
                FLOWS_IDLE,
            )
        } else {
            (&mut self.watchers, &self.tick, TICK_WATCHED, TICK_IDLE)
        };
        if more {
            *count += 1;
            if *count == 1 {
                channel.send_replace(watched);
            }
        } else {
            *count -= 1;
            if *count == 0 {
                channel.send_replace(idle);
            }
        }
    }
}

/// Why an AP was not sent a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsent {
    /// No session serves it.
    NotConnected,
    /// Its session has as many messages waiting as it may.
    Behind,
}

impl Unsent {
    pub fn why(self) -> &'static str {
        match self {
            Unsent::NotConnected => "the AP is not connected",
            Unsent::Behind => "the AP is not keeping up",
        }
    }
}

/// Why a request for the whole flow table is not made.
#[derive(Debug, PartialEq, Eq)]
pub enum Full {
    Unsent(Unsent),
    /// The AP was asked less than [`FULL_INTERVAL`] ago: this much is left.
    TooSoon(Duration),
}

/// Whether `f` lists every connection it counts, as an answer to a request
/// for the whole table does.
fn lists_everything(f: &Flows) -> bool {
    f.clients
        .iter()
        .all(|c| c.top.len() as u64 == u64::from(c.conns))
}

/// A client as the UI and the metrics see it: once, on the AP that heard it last.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientView {
    pub ap: String,
    /// The BSS's interface name.
    pub bss: String,
    pub ssid: String,
    pub station: Station,
    /// When the AP last heard from the client.
    pub last_seen: SystemTime,
}

/// A station of an AP's snapshot, and when the AP last heard from it.
struct Heard<'a> {
    ap: &'a str,
    bss: &'a Bss,
    station: &'a Station,
    at: SystemTime,
}

impl From<Heard<'_>> for ClientView {
    fn from(h: Heard) -> Self {
        ClientView {
            ap: h.ap.to_owned(),
            bss: h.bss.ifname.clone(),
            ssid: h.bss.ssid.clone(),
            station: h.station.clone(),
            last_seen: h.at,
        }
    }
}

/// What a session gets when it takes over an AP.
pub struct Registration {
    pub id: u64,
    /// The tick the AP should report at.
    pub tick: watch::Receiver<u16>,
    /// The flow cadence the AP should keep.
    pub cadence: watch::Receiver<u16>,
    /// What else to send the agent: commands and requests for the flows.
    pub outbox: mpsc::Receiver<CtlMsg>,
    /// Resolves when a newer connection of the same AP takes over.
    pub stop: oneshot::Receiver<()>,
    /// The AP's received-bytes counter.
    pub rx_bytes: Arc<AtomicU64>,
}

/// The live state of every configured AP.
pub struct State {
    pub(crate) aps: BTreeMap<String, Ap>,
    next_id: u64,
    changes: broadcast::Sender<Change>,
    /// The clients blocked, as saved in the policy file.
    pub blocked: Blocked,
    next_command: u64,
    pending: HashMap<u64, Pending>,
    /// Operator actions, newest last.
    pub actions: VecDeque<Action>,
    /// Operator requests by action and result, for the metrics.
    pub action_counts: BTreeMap<(&'static str, &'static str), u64>,
    names: Names,
    addresses: BTreeMap<[u8; 6], Addresses>,
    /// The DHCP servers' leases, as their exporters last gave them.
    pub leases: Leases,
    /// How the APs' client guards run.
    pub guards: GuardConfig,
    /// When the scans stop.
    pub spectrum: Limits,
    /// Wakes `spectrum::supervise` when a scan's deadline may have moved.
    pub(crate) wake: Arc<Notify>,
    /// What signs the configurations, when they are on.
    pub(crate) signer: Option<Signer>,
    /// The kept images of each AP, oldest first, when rollouts are on.
    pub kept: Option<BTreeMap<String, Vec<String>>>,
    /// The images each AP runs (kept in the policy).
    pub images: BTreeMap<String, ApImages>,
    /// The rollouts, newest last.
    pub rollouts: VecDeque<Rollout>,
    /// The holds on APs, as saved in the policy file; one past its time
    /// holds nothing.
    pub holds: BTreeMap<String, Hold>,
    last_rollout: u64,
    /// The radios not as the site file plans them, by key (`ap/radio`).
    pub not_as_planned: BTreeMap<String, NotAsPlanned>,
    /// Configurations sent and rollouts ended, by result, for the metrics.
    pub apply_counts: BTreeMap<&'static str, u64>,
    pub rollout_counts: BTreeMap<&'static str, u64>,
    /// The policy changed since it was saved: whoever changed it, or else
    /// the next message of any AP, has it saved (`policy::Store`).
    policy_dirty: bool,
    /// What each radio's snapshots said over the RF planner's window.
    pub history: History,
    /// The clients' sessions and timelines.
    pub sessions: Sessions,
    /// The roams, sticky clients and steering.
    pub roaming: Roaming,
    /// How the reads of RADIUS's log go, when it is read.
    pub radius: Option<radius::Health>,
    /// The rate limits admins set (kept in the policy), and the site
    /// file's per SSID.
    pub limits: RateLimits,
    pub site_limits: BTreeMap<String, Rate>,
    /// The client captures.
    pub captures: Captures,
    /// The 802.11k measurements of clients.
    pub measurements: Measurements,
    /// What the APs read of mDNS.
    pub services: Services,
    /// Which clients answer for which address as a sleep proxy.
    pub sleep_proxies: sleep_proxy::Pairs,
    /// Each client's volumes and destinations.
    pub traffic: Traffic,
    /// The speed tests.
    pub speedtests: SpeedTests,
    /// The listed devices' presence, when it goes to Home Assistant.
    pub presence: Option<Presence>,
    /// RADIUS's MAC authentication mapping, when admins edit it.
    pub mac_auth: Option<MacAuth>,
    /// The connections over mutual TLS not made.
    pub tls_failures: mtls::Failures,
}

impl State {
    /// The state of the APs `aps` names, each with the host name its agent
    /// names itself by.
    pub fn new(aps: impl IntoIterator<Item = (String, String)>) -> Self {
        State {
            aps: aps.into_iter().map(|(n, h)| (n, Ap::new(h))).collect(),
            next_id: 0,
            changes: broadcast::Sender::new(CHANGES_CAP),
            blocked: Blocked::new(),
            next_command: 0,
            pending: HashMap::new(),
            actions: VecDeque::new(),
            action_counts: BTreeMap::new(),
            names: Names::default(),
            addresses: BTreeMap::new(),
            leases: Leases::default(),
            guards: GuardConfig::default(),
            spectrum: Limits::default(),
            wake: Arc::new(Notify::new()),
            signer: None,
            kept: None,
            images: BTreeMap::new(),
            rollouts: VecDeque::new(),
            last_rollout: 0,
            holds: BTreeMap::new(),
            not_as_planned: BTreeMap::new(),
            apply_counts: BTreeMap::new(),
            rollout_counts: BTreeMap::new(),
            policy_dirty: false,
            history: History::new(history::WINDOW),
            sessions: Sessions::default(),
            roaming: Roaming::default(),
            radius: None,
            limits: RateLimits::default(),
            site_limits: BTreeMap::new(),
            captures: Captures::default(),
            measurements: Measurements::default(),
            services: Services::default(),
            sleep_proxies: sleep_proxy::Pairs::default(),
            traffic: Traffic::default(),
            speedtests: SpeedTests::default(),
            presence: None,
            mac_auth: None,
            tls_failures: mtls::Failures::default(),
        }
    }

    /// The state keeping the client captures in `captures`.
    pub fn with_captures(self, captures: Captures) -> Self {
        State { captures, ..self }
    }

    /// Hands `msg` to the session serving `ap`.
    pub fn tell(&self, ap: &str, msg: CtlMsg) -> Result<(), Unsent> {
        self.aps.get(ap).ok_or(Unsent::NotConnected)?.send(msg)
    }

    /// Counts an operator's request of `action`, one of [`ACTIONS`], that
    /// ended in `result`, one of [`RESULTS`].
    pub fn count_action(&mut self, action: &'static str, result: &'static str) {
        debug_assert!(ACTIONS.contains(&action) && RESULTS.contains(&result));
        *self.action_counts.entry((action, result)).or_default() += 1;
    }

    /// Tells the UI the captures changed.
    pub fn captures_changed(&self) {
        self.notify(Change::Captures);
    }

    /// The state with the site file's per-SSID rate limits.
    pub fn with_site_limits(self, site_limits: BTreeMap<String, Rate>) -> Self {
        State {
            site_limits,
            ..self
        }
    }

    /// The state telling Home Assistant of the devices `settings` lists.
    pub fn with_presence(mut self, settings: &presence::Settings) -> Self {
        self.presence = Some(Presence::new(settings));
        self
    }

    /// The state whose admins edit the MAC authentication mapping `settings`
    /// names.
    pub fn with_mac_auth(mut self, settings: &macauth::Settings, waits: macauth::Waits) -> Self {
        self.mac_auth = Some(MacAuth::new(settings, waits));
        self
    }

    /// The state whose speed tests take `limits`.
    pub fn with_speedtests(mut self, limits: crate::speedtest::Limits) -> Self {
        self.speedtests.limits = limits;
        self
    }

    /// The state going on from the sessions and timelines `sessions`.
    pub fn with_sessions(self, sessions: Sessions) -> Self {
        State { sessions, ..self }
    }

    /// The state taking a client below `sticky_dbm` for sticky.
    pub fn with_sticky(self, sticky_dbm: i8) -> Self {
        State {
            roaming: Roaming::new(sticky_dbm),
            ..self
        }
    }

    /// The state keeping the clients' traffic as `traffic` holds it.
    pub fn with_traffic(self, traffic: Traffic) -> Self {
        State { traffic, ..self }
    }

    /// The state reading RADIUS's log, its newest verdict the newest its
    /// history holds.
    pub fn with_radius(self) -> Self {
        let health = radius::Health {
            newest_ms: self.sessions.radius_newest(),
            ..radius::Health::default()
        };
        State {
            radius: Some(health),
            ..self
        }
    }

    /// The state counting the failures of the endpoints `on` mutual TLS.
    pub fn with_tls(self, on: impl IntoIterator<Item = mtls::Endpoint>) -> Self {
        State {
            tls_failures: mtls::Failures::new(on),
            ..self
        }
    }

    /// The state with a saved policy's blocks, acknowledged configurations
    /// and images run (of the APs still configured) and recent rollouts, the
    /// gates of those not over going on: every session of this process is
    /// one the AP came back with.
    pub fn with_policy(mut self, policy: Policy) -> Self {
        for (name, config) in policy.configs {
            if let Some(ap) = self.aps.get_mut(&name) {
                ap.acked = Some(config);
            }
        }
        let mut images = policy.images;
        images.retain(|ap, _| self.aps.contains_key(ap));
        let mut holds = policy.holds;
        holds.retain(|ap, _| self.aps.contains_key(ap));
        State {
            blocked: policy.blocked,
            limits: policy.limits,
            images,
            holds,
            rollouts: policy.rollouts.into(),
            last_rollout: policy.last_rollout,
            ..self
        }
    }

    /// The state signing configurations with `signer`.
    pub fn with_signer(mut self, signer: Signer) -> Self {
        for ap in self.aps.values_mut() {
            ap.latest = signer.latest(&ap.hostname);
        }
        State {
            signer: Some(signer),
            ..self
        }
    }

    /// The state rolling out the kept images of `index`.
    pub fn with_rollouts(self, index: BTreeMap<String, Vec<String>>) -> Self {
        State {
            kept: Some(index),
            ..self
        }
    }

    /// What the policy file is to hold now.
    pub fn policy(&self) -> Policy {
        let acked = self
            .aps
            .iter()
            .filter_map(|(n, a)| Some((n.clone(), a.acked?)));
        Policy {
            blocked: self.blocked.clone(),
            limits: self.limits.clone(),
            configs: acked.collect(),
            images: self.images.clone(),
            rollouts: self.rollouts.iter().cloned().collect(),
            last_rollout: self.last_rollout,
            holds: self.holds.clone(),
        }
    }

    /// Whether the agent holding `ap`'s key may name itself `claimed` in its
    /// Hello: only by the AP's own host name. Every refusal is counted, for
    /// the metrics and their alert.
    pub fn check_identity(&mut self, ap: &str, claimed: &str) -> Result<(), String> {
        let entry = self.aps.get_mut(ap).ok_or("not a configured AP")?;
        if entry.hostname == claimed {
            return Ok(());
        }
        entry.identity_refused += 1;
        Err(format!(
            "it holds {ap}'s key, whose host name is {}, and named itself {claimed:.64}",
            entry.hostname
        ))
    }

    /// Whether the policy changed since it was last saved.
    pub fn is_dirty(&self) -> bool {
        self.policy_dirty
    }

    /// Takes off the mark that the policy changed, to save it.
    pub(crate) fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.policy_dirty)
    }

    /// Marks the policy as still to be saved, after a save that failed.
    pub(crate) fn mark_dirty(&mut self) {
        self.policy_dirty = true;
    }

    /// The state with its scans stopped after `spectrum`.
    pub fn with_spectrum(self, spectrum: Limits) -> Self {
        State { spectrum, ..self }
    }

    /// The state keeping `hours` of its radios' history.
    /// The state reading the leases of the exporters `exporters`.
    pub fn with_leases(mut self, exporters: &[Server]) -> Self {
        self.leases = Leases::new(exporters);
        self
    }

    /// The state running the APs' client guards as `guards` says.
    pub fn with_guards(mut self, guards: GuardConfig) -> Self {
        self.guards = guards;
        self
    }

    pub fn with_history(self, hours: u64) -> Self {
        let history = History::new(hours);
        State { history, ..self }
    }

    /// Every configured AP by name, connected or not.
    pub fn aps(&self) -> impl Iterator<Item = (&str, &Ap)> {
        self.aps.iter().map(|(n, a)| (n.as_str(), a))
    }

    pub fn ap(&self, name: &str) -> Option<&Ap> {
        self.aps.get(name)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Change> {
        self.changes.subscribe()
    }

    pub fn watchers(&self, ap: &str) -> usize {
        self.aps.get(ap).map_or(0, |a| a.watchers)
    }

    pub fn flow_watchers(&self, ap: &str) -> usize {
        self.aps.get(ap).map_or(0, |a| a.flow_watchers)
    }

    pub(crate) fn notify(&self, change: Change) {
        // No receiver is not an error: nobody has the UI open.
        let _ = self.changes.send(change);
    }

    /// Hands the AP to a new connection, which said `hello`. A connection
    /// already serving it is told to stop. Outside a rollout of it, the
    /// image it names is the one it runs.
    pub fn connect(&mut self, ap: &str, hello: Hello) -> Option<Registration> {
        let rolling = self.rollouts.iter().any(|r| r.ap == ap && r.is_open());
        let image = hello.image();
        if !rolling && !image.is_empty() && self.aps.contains_key(ap) {
            let runs = ApImages {
                running: Some(image.to_owned()),
                either: None,
            };
            if self.images.get(ap) != Some(&runs) {
                self.images.insert(ap.to_owned(), runs);
                self.policy_dirty = true;
            }
        }
        let entry = self.aps.get_mut(ap)?;
        self.next_id += 1;
        let id = self.next_id;
        let (stop_tx, stop) = oneshot::channel();
        let (outbox_tx, outbox) = mpsc::channel(OUTBOX_CAP);
        entry.session = Some(Live {
            id,
            _stop: stop_tx,
            outbox: outbox_tx,
        });
        // Each connection numbers its snapshots from 1 again, so a delta must
        // never meet the previous connection's snapshot.
        let ended = entry.reset_session();
        let now = SystemTime::now();
        entry.connected_since = Some(now);
        entry.last_seen = Some(now);
        entry.hello = Some(hello);
        entry.protocol = Some(PROTOCOL);
        let reg = Registration {
            id,
            tick: entry.tick.subscribe(),
            cadence: entry.cadence.subscribe(),
            outbox,
            stop,
            rx_bytes: Arc::clone(&entry.rx_bytes),
        };
        // The previous connection's commands and capture went with it.
        self.session_ended(ap, ended);
        self.notify(Change::Up(ap.to_owned()));
        Some(reg)
    }

    /// Records that the AP dialed in speaking `protocol`, not this
    /// controller's, and ends any session it held: it no longer runs what
    /// that session said. True when its protocol was another before, so that
    /// a change is told once and not at each redial.
    pub fn refuse(&mut self, ap: &str, protocol: u16) -> bool {
        let Some(entry) = self.aps.get_mut(ap) else {
            return false;
        };
        entry.last_seen = Some(SystemTime::now());
        // An image whose agent this controller turns away can never pass a
        // rollout's gate.
        let why = format!("its agent speaks protocol {protocol}, this controller {PROTOCOL}");
        self.gate_fails(ap, why);
        let Some(entry) = self.aps.get_mut(ap) else {
            return false;
        };
        if entry.protocol == Some(protocol) {
            return false;
        }
        entry.protocol = Some(protocol);
        entry.hello = None;
        entry.session = None;
        let ended = entry.reset_session();
        self.session_ended(ap, ended);
        self.notify(Change::Down(ap.to_owned()));
        true
    }

    /// Ends session `id`; a no-op when a newer connection has taken over.
    pub fn disconnect(&mut self, ap: &str, id: u64) {
        let Some(entry) = self.live(ap, id) else {
            return;
        };
        entry.session = None;
        let ended = entry.reset_session();
        self.session_ended(ap, ended);
        self.notify(Change::Down(ap.to_owned()));
    }

    /// What ends with a session of `ap`: its commands, the scans of
    /// `radios`, its capture, its measurements.
    fn session_ended(&mut self, ap: &str, radios: Vec<String>) {
        self.drop_pending(ap);
        measure::end(self, Some(ap), Instant::now());
        self.scans_ended(ap, radios);
        self.services.drop_ap(ap);
        let running = self
            .captures
            .list
            .iter()
            .filter(|c| c.ap == ap && c.running);
        let ids: Vec<u64> = running.map(|c| c.id).collect();
        for id in ids {
            if let Some(c) = self.captures.end(ap, id, "the AP's link went") {
                captures::record(self, &c, false);
                self.captures_changed();
            }
        }
    }

    /// Tells the watchers of the scans of `radios` on `ap` they ended.
    fn scans_ended(&self, ap: &str, radios: Vec<String>) {
        for radio in radios {
            self.notify(Change::Spectrum(ap.to_owned(), radio));
        }
    }

    /// Forgets the commands sent to `ap`: their waiters hear it went away.
    fn drop_pending(&mut self, ap: &str) {
        self.pending.retain(|_, p| p.ap != ap);
    }

    /// The AP, while session `id` is the one serving it.
    fn live(&mut self, ap: &str, id: u64) -> Option<&mut Ap> {
        self.aps
            .get_mut(ap)
            .filter(|a| a.session.as_ref().is_some_and(|s| s.id == id))
    }

    /// Takes in one message of session `id`. `Err(Gap)` means a delta did not
    /// fit the snapshot held, or a key frame was not valid; nothing was
    /// applied and the session asks for a key frame. Every snapshot held is
    /// therefore valid.
    pub fn apply(&mut self, ap: &str, id: u64, msg: AgentMsg) -> Result<(), Gap> {
        let Some(entry) = self.live(ap, id) else {
            return Ok(());
        };
        let now = SystemTime::now();
        entry.last_seen = Some(now);
        // The first snapshot of a session of the AP's link.
        let fresh = entry.snapshot.is_none();
        let change = match msg {
            AgentMsg::Hello(h) => {
                entry.hello = Some(h);
                None
            }
            AgentMsg::Key(s) => {
                // Deltas must be able to build on it.
                if !delta::valid(&s) {
                    return Err(Gap);
                }
                // An AP whose clock was not synchronized refused every
                // configuration; now it can take the latest.
                let clock_came =
                    s.clock_synced && entry.snapshot.as_ref().is_some_and(|p| !p.clock_synced);
                let uptime = Duration::from_secs(s.uptime_s.into());
                entry.advance(s, now);
                if fresh {
                    self.answer_lost(ap, uptime);
                }
                self.gate(ap);
                if clock_came {
                    self.check_installed(ap, id);
                }
                Some(Change::Snapshot(ap.to_owned()))
            }
            AgentMsg::Delta(d) => {
                let next = delta::apply(entry.snapshot.as_ref().ok_or(Gap)?, &d)?;
                entry.advance(next, now);
                self.gate(ap);
                Some(Change::Snapshot(ap.to_owned()))
            }
            // A measurement's report is its own, not the AP's event.
            AgentMsg::Event(Event {
                kind: EventKind::Measured(m),
                ..
            }) => {
                measure::reported(self, ap, m);
                None
            }
            AgentMsg::Event(mut ev) => {
                let now_ms = unix_ms(now);
                if ev.at_ms.abs_diff(now_ms) > SKEW_MS {
                    ev.at_ms = now_ms;
                }
                let sleep_proxy_for = self.sleep_proxy(ap, &ev, now_ms);
                let Some(entry) = self.live(ap, id) else {
                    return Ok(());
                };
                match &ev.kind {
                    EventKind::FwCrash { phy } => {
                        // An event all the same.
                        let known = entry.crashes.contains_key(phy);
                        if known || entry.crashes.len() < CRASHED_MAX {
                            *entry.crashes.entry(phy.clone()).or_default() += 1;
                        }
                    }
                    EventKind::GuardViolation(v) if sleep_proxy_for.is_some() => {
                        entry.sleep_proxied += 1 + u64::from(v.repeats);
                    }
                    EventKind::GuardViolation(v) => {
                        let n = entry.violations.entry((v.guard, v.vlan)).or_default();
                        *n += 1 + u64::from(v.repeats);
                    }
                    _ => {}
                }
                let logged = Logged {
                    ev,
                    sleep_proxy_for,
                };
                entry.push_event(logged.clone());
                Some(Change::Event(ap.to_owned(), logged))
            }
            AgentMsg::Flows(f) => {
                entry.full.retain(|w| !w.is_closed());
                // The whole table goes to those who asked for it; the UI's
                // view keeps to the summaries.
                if !entry.full.is_empty() && lists_everything(&f) {
                    for w in entry.full.drain(..) {
                        let _ = w.send(f.clone());
                    }
                    None
                } else {
                    entry.flows = Some((f, now));
                    self.learn_addresses(ap, now);
                    Some(Change::Flows(ap.to_owned()))
                }
            }
            AgentMsg::Result(r) => {
                self.result(ap, r);
                None
            }
            // Frames go to the watchers apart from the changes: they are
            // not part of the view.
            AgentMsg::Spectrum(f) => {
                if msg::radio(&f.radio).is_some() {
                    let key = format!("{ap}/{}", f.radio);
                    entry
                        .scans
                        .entry(f.radio.clone())
                        .or_default()
                        .frame(&key, &f);
                }
                None
            }
            AgentMsg::SpectrumState {
                radio,
                running,
                reason,
            } => {
                if msg::radio(&radio).is_none() {
                    return Ok(());
                }
                let scan = entry.scans.entry(radio.clone()).or_default();
                scan.report(running, reason);
                Some(Change::Spectrum(ap.to_owned(), radio))
            }
            AgentMsg::ConfigApplied(c) => {
                self.applied(ap, c);
                None
            }
            AgentMsg::Bindings(b) => {
                entry.bindings = b;
                Some(Change::Bindings(ap.to_owned()))
            }
            AgentMsg::GuardDrops(d) => {
                entry.guard_drops = d.into_iter().collect();
                None
            }
            AgentMsg::Limits(l) => {
                entry.limit_states = l;
                Some(Change::Limits)
            }
            AgentMsg::Capture(s) => {
                if let Some(c) = self.captures.report(ap, s) {
                    captures::record(self, &c, c.ended_well());
                }
                Some(Change::Captures)
            }
            AgentMsg::Services(s) => {
                let changed = self.services.apply(ap, s, unix_ms(now));
                self.service_events(changed);
                None
            }
            // A Pong only proves the agent is alive; the rest go to those
            // who asked for them (`agents`).
            AgentMsg::Pong(_)
            | AgentMsg::CaptureChunk(_)
            | AgentMsg::SpeedTestOpen { .. }
            | AgentMsg::SpeedTestReport(_) => None,
        };
        if let Some(Change::Snapshot(_)) = &change
            && let Some(a) = self.aps.get(ap)
            && let (Some((prev, then)), Some(now), Some(at)) =
                (&a.previous, &a.snapshot, a.snapshot_at)
        {
            self.history.observe(ap, prev, *then, now, at);
            self.traffic.snapshot(prev, *then, now, at);
        }
        let now_ms = unix_ms(now);
        if let Some(a) = self.aps.get(ap) {
            match &change {
                Some(Change::Event(
                    _,
                    Logged {
                        ev,
                        sleep_proxy_for,
                    },
                )) => {
                    // A sleep proxy's report is on the timelines as the
                    // change it made, if any.
                    if sleep_proxy_for.is_none() {
                        self.sessions.event(ap, &a.naming, ev);
                    }
                    for r in self.sessions.take_roams() {
                        self.roaming.roamed(r);
                    }
                    self.roaming.event(ap, &a.naming, ev, &self.sessions);
                }
                Some(Change::Snapshot(_)) => {
                    if let Some(snap) = &a.snapshot {
                        self.sessions.snapshot(ap, snap, &a.naming, now_ms, fresh);
                        for r in self.sessions.take_roams() {
                            self.roaming.roamed(r);
                        }
                        let aps = &self.aps;
                        let radio = |name: &str, band| {
                            let s = aps.get(name)?.snapshot.as_ref()?;
                            let r = s.radios.iter().find(|r| r.band == band)?;
                            Some((r.up, r.txpower_mbm))
                        };
                        self.roaming
                            .snapshot(ap, snap, now_ms, &self.sessions, &radio);
                        self.roaming.settle(now_ms, &self.sessions);
                    }
                }
                Some(Change::Flows(_)) => {
                    if let Some((f, _)) = &a.flows {
                        self.sessions.flows(ap, f, now_ms);
                        let names = &self.names;
                        self.traffic
                            .flows(ap, f, now_ms, |ip| names.get(ip).map(|n| n.name.clone()));
                    }
                }
                _ => {}
            }
        }
        if let Some(c) = change {
            self.notify(c);
        }
        Ok(())
    }

    /// Hands a command's result to whoever waits for it. A result of another
    /// AP's command, or of one given up on, is dropped.
    fn result(&mut self, ap: &str, r: CommandResult) {
        if self.pending.get(&r.id).is_none_or(|p| p.ap != ap) {
            return;
        }
        let Some(Pending { waiter, radio, .. }) = self.pending.remove(&r.id) else {
            return;
        };
        // A repush it held off goes now.
        let session = self
            .aps
            .get(ap)
            .and_then(|a| a.session.as_ref())
            .map(|s| s.id);
        if let Some(id) = session.filter(|_| radio) {
            self.check_installed(ap, id);
        }
        match waiter {
            Waiter::Reply(tx) => {
                let _ = tx.send(r);
            }
            Waiter::Resent(_) if r.ok => {}
            Waiter::Resent(what) => {
                eprintln!(
                    "u6e-controller: {ap}: the policy's {what} failed: {}",
                    r.detail
                );
            }
        }
    }

    /// Queues `kind` for the session serving `ap`, its result for `waiter`;
    /// the command's id.
    pub fn command(&mut self, ap: &str, kind: CommandKind, waiter: Waiter) -> Result<u64, Unsent> {
        let radio = matches!(
            kind,
            CommandKind::ChannelSwitch { .. } | CommandKind::TxPower { .. }
        );
        let id = self.next_command + 1;
        self.tell(ap, CtlMsg::Command(Command { id, kind }))?;
        self.next_command = id;
        let ap = ap.to_owned();
        self.pending.insert(id, Pending { ap, waiter, radio });
        Ok(id)
    }

    /// Forgets command `id`, whose waiter gave up on it.
    pub fn forget(&mut self, id: u64) {
        self.pending.remove(&id);
    }

    /// The command that makes a reconnected AP's blocks the policy's, for
    /// its session `id` to send: all of them at once, so that a client
    /// unblocked while the AP could not be told is let on there too.
    pub fn sync_blocks(&mut self, ap: &str, id: u64) -> Option<CtlMsg> {
        let macs = self.blocked.iter().copied().collect();
        self.resend(ap, id, "blocks", CommandKind::SyncBlocks { macs })
    }

    /// The command that makes a reconnected AP's rate limits the effective
    /// set, for its session `id` to send: an agent restarted with its AP
    /// holds none.
    pub fn sync_limits(&mut self, ap: &str, id: u64) -> Option<CtlMsg> {
        let kind = limits::sync(self);
        self.resend(ap, id, "limits", kind)
    }

    /// `kind` as a command for session `id` of `ap` to send, its failure
    /// only logged, as the policy's `what`.
    fn resend(
        &mut self,
        ap: &str,
        id: u64,
        what: &'static str,
        kind: CommandKind,
    ) -> Option<CtlMsg> {
        self.live(ap, id)?;
        self.next_command += 1;
        let cmd = Command {
            id: self.next_command,
            kind,
        };
        let pending = Pending {
            ap: ap.to_owned(),
            waiter: Waiter::Resent(what),
            radio: false,
        };
        self.pending.insert(cmd.id, pending);
        Some(CtlMsg::Command(cmd))
    }

    /// What a reconnected AP's client guards are told, for its session
    /// `id` to send: their mode, and the leases they are seeded with.
    pub fn guard_setup(&mut self, ap: &str, id: u64) -> Vec<CtlMsg> {
        if self.live(ap, id).is_none() {
            return Vec::new();
        }
        let seed = self.seed().map(CtlMsg::SeedBindings);
        seed.into_iter()
            .chain([CtlMsg::Guards(self.guard_mode())])
            .collect()
    }

    /// The guards' mode as sent: enforcing on no VLAN without the leases,
    /// since without their seed a client that roamed in is unknown to its
    /// new AP.
    pub fn guard_mode(&self) -> GuardConfig {
        let mut mode = self.guards.clone();
        if self.leases.exporters.is_empty() {
            mode.enforce.clear();
        }
        mode
    }

    /// Every client's leased IPv4 addresses, as the guards are seeded; none
    /// until a read of the leases has worked, so no AP is seeded with an
    /// empty table after a restart.
    pub fn seed(&self) -> Option<Vec<Binding>> {
        if !self.leases.exporters.values().any(|e| e.last_ok.is_some()) {
            return None;
        }
        let leased = self.leases.all(SystemTime::now());
        let mut seed: Vec<Binding> = leased
            .flat_map(|(mac, l)| {
                l.addresses
                    .into_iter()
                    .filter_map(move |(ip, expires)| match ip {
                        IpAddr::V4(ip) => Some(Binding {
                            mac,
                            ip,
                            expires_ms: Some(expires.saturating_mul(1000)),
                        }),
                        IpAddr::V6(_) => None,
                    })
            })
            .collect();
        seed.sort();
        Some(seed)
    }

    /// The APs a session serves.
    pub fn connected(&self) -> Vec<String> {
        let up = self.aps.iter().filter(|(_, a)| a.is_up());
        up.map(|(n, _)| n.clone()).collect()
    }

    /// A request for the whole flow table of `ap`, answered by the agent's
    /// next table that lists every connection. A request while one is out
    /// waits for the same answer; otherwise the agent is asked, at most once
    /// per [`FULL_INTERVAL`].
    pub fn want_full(&mut self, ap: &str, now: Instant) -> Result<oneshot::Receiver<Flows>, Full> {
        let not_connected = Full::Unsent(Unsent::NotConnected);
        let entry = self.aps.get_mut(ap).filter(|a| a.is_up());
        let entry = entry.ok_or(not_connected)?;
        entry.full.retain(|w| !w.is_closed());
        if entry.full.is_empty() {
            let since = entry.full_asked.map(|t| now.saturating_duration_since(t));
            let left = since.and_then(|s| FULL_INTERVAL.checked_sub(s));
            if let Some(left) = left.filter(|l| !l.is_zero()) {
                return Err(Full::TooSoon(left));
            }
            let ask = CtlMsg::WantFlows { full: true };
            entry.send(ask).map_err(Full::Unsent)?;
            entry.full_asked = Some(now);
        }
        let (tx, rx) = oneshot::channel();
        entry.full.push(tx);
        Ok(rx)
    }

    /// Records an action, for the events and the journal.
    pub fn record(&mut self, action: Action) {
        let on = action.ap.as_deref().map(|ap| format!(" on {ap}"));
        let client = action.mac.map(|m| format!(" {}", mac::format(m)));
        eprintln!(
            "u6e-controller: {} {}{}{}: {}: {}",
            action.user.as_deref().unwrap_or(NO_USER),
            action.action,
            client.unwrap_or_default(),
            on.unwrap_or_default(),
            if action.ok { "ok" } else { "failed" },
            action.detail
        );
        if self.actions.len() == ACTIONS_CAP {
            self.actions.pop_front();
        }
        self.sessions.action(&action);
        self.roaming.action(&action);
        self.actions.push_back(action.clone());
        self.notify(Change::Action(action));
    }

    /// Records one of the controller's own actions (or an admin's request
    /// of one) on `ap`, or on none.
    pub(crate) fn record_deploy(
        &mut self,
        action: &'static str,
        ap: Option<&str>,
        user: Option<String>,
        ok: bool,
        detail: String,
    ) {
        self.record(Action {
            at: SystemTime::now(),
            user,
            action,
            mac: None,
            ap: ap.map(str::to_owned),
            ok,
            detail,
        });
    }

    /// Why `ap` may not be sent a configuration or a radio command now; it
    /// must be connected, have no configuration on its way and not be under
    /// a rollout or a speed test.
    pub(crate) fn sendable(&self, ap: &str) -> Result<(), String> {
        let entry = self.aps.get(ap).ok_or_else(|| format!("no AP {ap:.64}"))?;
        if let Some(h) = self.held(ap) {
            return Err(format!("{ap} is held: {}", h.reason));
        }
        if self.rollouts.iter().any(|r| r.ap == ap && r.is_open()) {
            return Err(format!("{ap} is being rolled out to"));
        }
        if self.speedtests.ap_running(ap) {
            return Err(format!("a speed test of {ap} runs"));
        }
        if entry.session.is_none() {
            return Err(format!("{ap} is not connected"));
        }
        if entry.relay.is_some() {
            return Err(format!("a configuration for {ap} is on its way already"));
        }
        if self.radio_pending(ap) {
            return Err(format!("a channel or power command to {ap} is on its way"));
        }
        Ok(())
    }

    /// Whether a channel switch or a power change to `ap` is unanswered.
    pub fn radio_pending(&self, ap: &str) -> bool {
        self.pending.values().any(|p| p.ap == ap && p.radio)
    }

    /// A local caller's configuration for `ap`: signed under the next
    /// sequence number, kept as the AP's latest and sent; the AP's answer
    /// comes on the receiver. Refused, nothing is signed.
    pub fn apply_config(
        &mut self,
        ap: &str,
        radios: Vec<RadioConfig>,
    ) -> Result<oneshot::Receiver<ConfigApplied>, String> {
        if self.signer.is_none() {
            return Err("live configuration is off: the controller has no [configs]".into());
        }
        self.sendable(ap)?;
        let (tx, rx) = oneshot::channel();
        self.sign_and_send(ap, Some(radios), ApplyWaiter::Local(tx))?;
        Ok(rx)
    }

    /// Signs `radios` for `ap`, or its latest again with `None`, and sends
    /// them, the answer to `waiter`.
    fn sign_and_send(
        &mut self,
        ap: &str,
        radios: Option<Vec<RadioConfig>>,
        waiter: ApplyWaiter,
    ) -> Result<(), String> {
        let (Some(signer), Some(entry)) = (self.signer.as_mut(), self.aps.get_mut(ap)) else {
            return Err("live configuration is off".into());
        };
        let live = entry.session.as_ref();
        let live = live.ok_or_else(|| format!("{ap} is not connected"))?;
        // Its place first: what cannot go is not signed, nor the AP's latest.
        let place = live.outbox.try_reserve();
        let place = place.map_err(|_| format!("{ap} is not keeping up"))?;
        let signed = match radios {
            Some(r) => signer.sign(&entry.hostname, r),
            None => signer.resign(&entry.hostname),
        };
        let (config, signed) =
            signed.map_err(|e| format!("the configuration of {ap} was not signed: {e}"))?;
        place.send(CtlMsg::ApplyConfig(config));
        entry.latest = Some(signed);
        entry.relay = Some(Relay {
            waiter,
            config: signed,
            since: Instant::now(),
        });
        entry.wanted = Some(signed);
        eprintln!(
            "u6e-controller: {ap}: signed {} under {}",
            mac::hex(&signed.sha256),
            signed.seq
        );
        self.notify(Change::Deploy);
        Ok(())
    }

    /// The AP's answer to a configuration: its waiter's, recorded, and when
    /// it applied, the one the AP acknowledged. An answer that comes after
    /// its wait was given up on still says what the AP runs.
    fn applied(&mut self, ap: &str, c: ConfigApplied) {
        let Some(entry) = self.aps.get_mut(ap) else {
            return;
        };
        let relay = entry.relay.take_if(|r| r.config.sha256 == c.sha256);
        let wanted = entry.wanted.filter(|w| w.sha256 == c.sha256);
        let config = relay.as_ref().map(|r| r.config).or(wanted);
        if c.ok
            && let Some(config) = config
            && entry.acked != Some(config)
        {
            entry.acked = Some(config);
            self.policy_dirty = true;
        }
        entry.last_apply = Some(Applied {
            at: SystemTime::now(),
            result: c.clone(),
        });
        let how: Vec<String> = c
            .radios
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    crate::view::band(r.radio),
                    mechanism_name(r.mechanism)
                )
            })
            .collect();
        let detail = format!(
            "{} ({}): {}",
            short(Some(c.sha256)),
            how.join(", "),
            c.detail
        );
        let (ok, result) = (c.ok, if c.ok { "ok" } else { "failed" });
        if let Some(Relay {
            waiter: ApplyWaiter::Local(tx),
            ..
        }) = relay
        {
            let _ = tx.send(c);
        }
        *self.apply_counts.entry(result).or_default() += 1;
        self.record_deploy("apply", Some(ap), None, ok, detail);
        self.notify(Change::Deploy);
    }

    /// Gives up on the configurations sent `wait` or longer ago. The AP may
    /// still apply one; its hash then says so.
    pub fn expire_relays(&mut self, now: Instant, wait: Duration) {
        let names: Vec<String> = self.aps.keys().cloned().collect();
        for ap in names {
            let late = |r: &Relay| now.saturating_duration_since(r.since) >= wait;
            let why = format!("no answer from {ap} in {wait:?}");
            self.give_up(&ap, "timeout", why, late);
        }
    }

    /// Gives up on a configuration sent to `ap` before it booted, `uptime`
    /// ago: its answer went with the boot, and waiting on would hold off the
    /// latest configuration, which the AP needs again.
    fn answer_lost(&mut self, ap: &str, uptime: Duration) {
        // Whole seconds on both sides: only a boot that is surely later.
        let before = |r: &Relay| uptime.as_secs() < r.since.elapsed().as_secs();
        self.give_up(
            ap,
            "failed",
            format!("{ap} restarted before it answered"),
            before,
        );
    }

    /// Ends the wait for the answer of `ap` to a configuration, if `over`
    /// says it is over, counted as `result`: its waiter hears `why`.
    fn give_up(
        &mut self,
        ap: &str,
        result: &'static str,
        why: String,
        over: impl FnOnce(&Relay) -> bool,
    ) {
        let relay = self
            .aps
            .get_mut(ap)
            .and_then(|a| a.relay.take_if(|r| over(r)));
        let Some(relay) = relay else { return };
        if let ApplyWaiter::Local(tx) = relay.waiter {
            let _ = tx.send(not_applied(relay.config.sha256, why.clone()));
        }
        *self.apply_counts.entry(result).or_default() += 1;
        self.record_deploy("apply", Some(ap), None, false, why);
    }

    /// At the first key frame of session `id`, when its clock comes, and
    /// when a rollout of the AP ends: whether the AP runs the latest
    /// configuration signed for it ([`Ap::drifts`]). If not, that one is
    /// signed again, under a new sequence number, and sent: never an older
    /// one, whatever the AP acknowledged.
    pub fn check_installed(&mut self, ap: &str, id: u64) {
        let drifts = self.live(ap, id).is_some_and(|e| e.drifts());
        if !drifts || self.sendable(ap).is_err() {
            return;
        }
        let entry = &self.aps[ap];
        let (installed, latest) = (entry.installed(), entry.latest);
        let sent = self.sign_and_send(ap, None, ApplyWaiter::Repush);
        let detail = format!(
            "runs {}, not the latest {}: {}",
            short(installed),
            short(latest.map(|l| l.sha256)),
            match &sent {
                Ok(()) => "signed again".to_owned(),
                Err(why) => format!("not signed again: {why}"),
            }
        );
        self.record_deploy("repush", Some(ap), None, sent.is_ok(), detail);
    }

    /// Records the state files the signer set aside, unreadable, with why.
    pub fn set_aside(&mut self, files: crate::configs::SetAside) {
        for (file, why) in files {
            let detail = format!(
                "its configuration file {file} could not be read ({why}) and was set aside"
            );
            self.record_deploy("configs", None, None, false, detail);
        }
    }

    /// An admin's rollout of `image_id` to `ap`, the AP's newest kept image,
    /// recorded at its first step; refused when it could not start, or
    /// could not be undone: the image the AP runs must be kept too.
    pub fn upgrade(&mut self, ap: &str, image_id: &str, user: &str) -> Result<u64, String> {
        let kept = self
            .kept
            .as_ref()
            .ok_or("rollouts are off: the controller has no [rollouts]")?;
        // One AP down at a time: none while another is being rebooted.
        let now = now_ms();
        if let Some((held, h)) = self.holds.iter().find(|(_, h)| h.until_ms > now) {
            return Err(format!("{held} is held: {}", h.reason));
        }
        let entry = self.aps.get(ap).ok_or_else(|| format!("no AP {ap:.64}"))?;
        let mine = kept.get(ap).map(Vec::as_slice).unwrap_or_default();
        let Some(newest) = mine.last() else {
            return Err(format!("no image of {ap} is kept"));
        };
        if newest != image_id {
            return Err(format!(
                "only {ap}'s newest kept image, {newest}, rolls out"
            ));
        }
        let running = self.images.get(ap).and_then(|i| i.running.as_deref());
        let hello = entry
            .hello
            .as_ref()
            .map(Hello::image)
            .filter(|i| !i.is_empty());
        let Some(previous) = running.or(hello).map(str::to_owned) else {
            return Err(format!(
                "what {ap} runs is not known, so it could not be rolled back"
            ));
        };
        if previous == image_id {
            return Err(format!("{ap} runs {image_id} already"));
        }
        if !mine.contains(&previous) {
            return Err(format!(
                "{ap} runs {previous}, which is not kept, so it could not be rolled back"
            ));
        }
        if let Some(r) = self.rollouts.iter().find(|r| r.is_open()) {
            return Err(format!(
                "the rollout of {} to {} is not over",
                r.image_id, r.ap
            ));
        }
        if self.speedtests.ap_running(ap) {
            return Err(format!("a speed test of {ap} runs"));
        }
        let snap = entry.snapshot.as_ref();
        let radios = snap.map_or(0, |s| s.radios.iter().filter(|r| r.up).count());
        let clients = self.site_clients();
        self.last_rollout += 1;
        let id = self.last_rollout;
        if self.rollouts.len() == ROLLOUTS_CAP {
            self.rollouts.pop_front();
        }
        self.rollouts.push_back(Rollout {
            id,
            ap: ap.to_owned(),
            image_id: image_id.to_owned(),
            previous,
            user: user.to_owned(),
            at: SystemTime::now(),
            phase: Phase::Checking,
            after: self.next_id,
            radios,
            clients,
            gate: None,
            result: None,
            log: VecDeque::new(),
        });
        self.policy_dirty = true;
        let detail = format!("{image_id} asked");
        self.record_deploy("upgrade", Some(ap), Some(user.to_owned()), true, detail);
        self.notify(Change::Deploy);
        Ok(id)
    }

    /// Rollout `id`, as it is now.
    pub fn rollout(&self, id: u64) -> Option<&Rollout> {
        self.rollouts.iter().find(|r| r.id == id)
    }

    /// Moves rollout `id` on to `phase`.
    pub fn set_phase(&mut self, id: u64, phase: Phase) {
        if let Some(r) = self.rollouts.iter_mut().find(|r| r.id == id) {
            r.phase = phase;
            self.policy_dirty = true;
            self.notify(Change::Deploy);
        }
    }

    /// The clients associated with any AP now.
    fn site_clients(&self) -> usize {
        let snaps = self.aps.values().filter_map(|a| a.snapshot.as_ref());
        snaps.map(|s| s.stations.len()).sum()
    }

    /// A line of rollout `id`'s log, to the journal too.
    pub fn rollout_log(&mut self, id: u64, line: String) {
        let Some(r) = self.rollouts.iter_mut().find(|r| r.id == id) else {
            return;
        };
        eprintln!(
            "u6e-controller: rollout {id} of {} to {}: {line}",
            r.image_id, r.ap
        );
        if r.log.len() == ROLLOUT_LOG_CAP {
            r.log.pop_front();
        }
        r.log.push_back(line);
        self.notify(Change::Deploy);
    }

    /// Ends rollout `id`: what the AP runs is recorded (after a staging
    /// that failed part way, either image), and the AP is checked again for
    /// its configuration, which nothing was signed for during the rollout.
    pub fn rollout_end(&mut self, id: u64, outcome: Outcome, detail: String) {
        let Some(r) = self.rollouts.iter_mut().find(|r| r.id == id && r.is_open()) else {
            return;
        };
        r.result = Some(Ended {
            outcome,
            detail: detail.clone(),
            at: SystemTime::now(),
        });
        self.policy_dirty = true;
        let (ap, user, image, previous) = (
            r.ap.clone(),
            r.user.clone(),
            r.image_id.clone(),
            r.previous.clone(),
        );
        let runs = match outcome {
            Outcome::Done => Some((image.clone(), None)),
            Outcome::RolledBack => Some((previous, None)),
            Outcome::Failed => Some((previous, Some(image.clone()))),
            Outcome::Refused => None,
        };
        if let Some((running, either)) = runs {
            let running = Some(running);
            self.images.insert(ap.clone(), ApImages { running, either });
        }
        let name = outcome.name();
        *self.rollout_counts.entry(name).or_default() += 1;
        let ok = outcome == Outcome::Done;
        let detail = format!("{image}: {}: {detail}", name.replace('_', " "));
        self.record_deploy("rollout", Some(&ap), Some(user), ok, detail);
        self.notify(Change::Deploy);
        let session = self.aps.get(&ap).and_then(|a| a.session.as_ref());
        if let Some(id) = session.map(|s| s.id) {
            self.check_installed(&ap, id);
        }
    }

    /// The hold on `ap`, while it lasts.
    pub fn held(&self, ap: &str) -> Option<&Hold> {
        let now = now_ms();
        self.holds.get(ap).filter(|h| h.until_ms > now)
    }

    /// Holds `ap` for [`HOLD_TTL`] (again, if it is held), as root asks
    /// before something else reboots it; refused while any rollout runs,
    /// which would take a second AP down.
    pub fn hold(&mut self, ap: &str, reason: &str) -> Result<String, String> {
        if !self.aps.contains_key(ap) {
            return Err(format!("no AP {ap:.64}"));
        }
        let plain = |c: char| !c.is_control();
        if reason.trim().is_empty() || reason.len() > 200 || !reason.chars().all(plain) {
            return Err("a hold needs a reason of one line, at most 200 bytes".into());
        }
        if let Some(r) = self.rollouts.iter().find(|r| r.is_open()) {
            return Err(format!(
                "a rollout of {} to {} is under way",
                r.image_id, r.ap
            ));
        }
        let ttl = u64::try_from(HOLD_TTL.as_millis()).unwrap_or(u64::MAX);
        let hold = Hold {
            reason: reason.to_owned(),
            until_ms: now_ms().saturating_add(ttl),
        };
        self.holds.insert(ap.to_owned(), hold);
        self.policy_dirty = true;
        let detail = format!("{ap} held for {} min: {reason}", HOLD_TTL.as_secs() / 60);
        self.record_deploy("hold", Some(ap), Some("root".into()), true, detail.clone());
        Ok(detail)
    }

    /// Ends the hold on `ap`, if it has one.
    pub fn release(&mut self, ap: &str) -> Result<String, String> {
        if !self.aps.contains_key(ap) {
            return Err(format!("no AP {ap:.64}"));
        }
        let detail = match self.holds.remove(ap) {
            Some(h) => format!("{ap} released ({})", h.reason),
            None => format!("{ap} was not held"),
        };
        self.policy_dirty = true;
        self.record_deploy("hold", Some(ap), Some("root".into()), true, detail.clone());
        self.check_held_off(ap);
        Ok(detail)
    }

    /// Ends the holds whose time is up, as release would.
    pub fn expire_holds(&mut self) {
        let now = now_ms();
        let ended: Vec<(String, Hold)> = self
            .holds
            .extract_if(.., |_, h| h.until_ms <= now)
            .collect();
        for (ap, h) in ended {
            self.policy_dirty = true;
            let detail = format!("{ap}'s hold ended, its time up ({})", h.reason);
            self.record_deploy("hold", Some(&ap), None, true, detail);
            self.check_held_off(&ap);
        }
    }

    /// What a hold kept from `ap` goes now: the latest configuration, if it
    /// runs another (something rebooted it meanwhile, say).
    fn check_held_off(&mut self, ap: &str) {
        let session = self.aps.get(ap).and_then(|a| a.session.as_ref());
        if let Some(id) = session.map(|s| s.id) {
            self.check_installed(ap, id);
        }
    }

    /// The kept images that must stay: what each AP runs or may run, and
    /// both of the rollout under way.
    pub fn images_needed(&self) -> BTreeSet<String> {
        let runs = self.images.values();
        let mut needed: BTreeSet<String> = runs
            .flat_map(|i| i.running.iter().chain(&i.either).cloned())
            .collect();
        for r in self.rollouts.iter().filter(|r| r.is_open()) {
            needed.extend([r.image_id.clone(), r.previous.clone()]);
        }
        needed
    }

    /// The kept images are now those of `index`.
    pub fn set_kept(&mut self, index: BTreeMap<String, Vec<String>>) {
        self.kept = Some(index);
        self.notify(Change::Deploy);
    }

    /// The open rollout of `ap` whose gate has not spoken yet, if any.
    fn gating(&mut self, ap: &str) -> Option<&mut Rollout> {
        let r = self
            .rollouts
            .iter_mut()
            .rev()
            .find(|r| r.ap == ap && r.is_open())?;
        r.gate.is_none().then_some(r)
    }

    /// The health gate of the open rollout of `ap`, after a snapshot: healthy
    /// once a session newer than the request runs the image with as many
    /// radios up as before (at least one) and, if the site had clients then,
    /// at least half as many associated with any AP (clients roam to the
    /// other AP while this one reboots, and need not come back to it).
    fn gate(&mut self, ap: &str) {
        let Some(entry) = self.aps.get(ap) else {
            return;
        };
        let (Some(live), Some(hello), Some(snap)) = (&entry.session, &entry.hello, &entry.snapshot)
        else {
            return;
        };
        let (session, image) = (live.id, hello.image().to_owned());
        let up = snap.radios.iter().filter(|r| r.up).count();
        let all_up = snap.radios.iter().all(|r| r.up);
        let clients = self.site_clients();
        let Some(r) = self.gating(ap) else {
            return;
        };
        if session <= r.after
            || image != r.image_id
            || !all_up
            || up < r.radios.max(1)
            || clients * 2 < r.clients
        {
            return;
        }
        r.gate = Some(Verdict {
            healthy: true,
            detail: format!("back with {image}: {up} radios up, {clients} clients on the site"),
        });
        self.policy_dirty = true;
        self.notify(Change::Deploy);
    }

    /// Fails the gate of the open rollout of `ap`, which cannot pass: `why`.
    fn gate_fails(&mut self, ap: &str, why: String) {
        let Some(r) = self.gating(ap) else {
            return;
        };
        r.gate = Some(Verdict {
            healthy: false,
            detail: why,
        });
        self.policy_dirty = true;
        self.notify(Change::Deploy);
    }

    /// Takes the addresses the flows of `ap` show its clients at.
    fn learn_addresses(&mut self, ap: &str, now: SystemTime) {
        let Some((flows, _)) = self.aps.get(ap).and_then(|a| a.flows.as_ref()) else {
            return;
        };
        let learnt: Vec<_> = flows
            .clients
            .iter()
            .map(|c| (c.mac, names::addresses(&c.top)))
            .filter(|(_, ips)| !ips.is_empty())
            .collect();
        for (mac, ips) in learnt {
            make_room(&mut self.addresses, &mac, ADDRESSES_MAX, |a| a.at);
            self.addresses.insert(mac, Addresses { ips, at: now });
        }
        let kept = |a: &Addresses| now.duration_since(a.at).is_ok_and(|d| d < ADDRESSES_KEPT);
        self.addresses.retain(|_, a| kept(a));
    }

    /// The addresses to look up now, marked as in flight: the clients' own,
    /// and the far ends of the flows of every AP whose flows a UI watches.
    pub fn names_due(&mut self, now: Instant) -> Vec<IpAddr> {
        self.names.prune(now);
        let own = self.addresses.values().flat_map(|a| a.ips.iter().copied());
        let watched = self.aps.values().filter(|a| a.flow_watchers > 0);
        let flows = watched
            .filter_map(|a| a.flows.as_ref())
            .flat_map(|(f, _)| &f.clients);
        let remote = flows.flat_map(|c| c.top.iter().map(|f| f.remote().0));
        self.names.due(own.chain(remote).collect::<Vec<_>>(), now)
    }

    /// Of `shown`, the far ends a page shows, those to look up now, marked
    /// as in flight.
    pub fn shown_due(&mut self, shown: BTreeSet<IpAddr>, now: Instant) -> Vec<IpAddr> {
        self.names.due(shown, now)
    }

    /// Takes the answer of a lookup of `ip`.
    pub fn named(&mut self, ip: IpAddr, name: Option<Name>, now: Instant) {
        if self.names.answer(ip, name, now) {
            self.notify(Change::Names);
        }
    }

    /// Takes a read of the leases of `exporter`; a change goes to every
    /// connected AP's client guards as their new seed.
    pub fn take_leases(&mut self, exporter: &str, read: Result<leases::Read, ()>, now: SystemTime) {
        if !self.leases.take(exporter, read, now) {
            return;
        }
        self.sessions.leases(&self.leases, unix_ms(now));
        let Some(seed) = self.seed() else { return };
        for ap in self.aps.values() {
            // A session that far behind is stalled; its next one is seeded.
            let _ = ap.send(CtlMsg::SeedBindings(seed.clone()));
        }
        self.notify(Change::Names);
    }

    /// Takes a read of RADIUS's log at `now`: its new lines, or a failure.
    pub fn take_radius(&mut self, read: Result<Vec<Line>, ()>, now: SystemTime) {
        let Some(health) = &mut self.radius else {
            return;
        };
        health.up = Some(read.is_ok());
        if let Ok(lines) = read {
            health.last_ok = Some(now);
            let newest = lines.iter().map(|l| l.at_ms).max();
            health.newest_ms = health.newest_ms.max(newest);
            self.sessions.radius(&lines);
        }
    }

    /// Looks at the services again at `now`: a TTL that ran out is a change
    /// no message brings.
    pub fn services_tick(&mut self, now: SystemTime) {
        let changed = self.services.watch(unix_ms(now));
        self.service_events(changed);
    }

    /// The device whose address the client of guard report `ev` on `ap`
    /// answers for as its sleep proxy, at `now_ms`; each change of that on
    /// the proxy's and the owner's timelines.
    fn sleep_proxy(&mut self, ap: &str, ev: &Event, now_ms: u64) -> Option<[u8; 6]> {
        let EventKind::GuardViolation(v) = &ev.kind else {
            return None;
        };
        let ip = sleep_proxy::address(v)?;
        let bindings = &self.aps.get(ap)?.bindings;
        let owner = sleep_proxy::owner(v, bindings, &self.services.site(), now_ms);
        if let Some(turn) = self.sleep_proxies.report(v.mac, ip, owner, ev.at_ms) {
            self.sessions.sleep_proxy(ap, &turn, ev.at_ms);
        }
        owner
    }

    /// Tells the UI of each change of a service, and the timeline of a
    /// client's.
    fn service_events(&mut self, changed: Vec<services::Event>) {
        for e in changed {
            if e.wifi {
                self.sessions.service(&e);
            }
            self.notify(Change::Service(e));
        }
    }

    /// Drops what the sessions keep past its time, at `now`.
    pub fn sessions_tick(&mut self, now: SystemTime) {
        let aps = &self.aps;
        let up = |ap: &str| aps.get(ap).is_some_and(Ap::is_up);
        self.sessions.tick(unix_ms(now), up);
    }

    /// The DNS name of `ip`, as last looked up.
    pub fn dns_name(&self, ip: &IpAddr) -> Option<&Name> {
        self.names.get(ip)
    }

    /// Who the client `mac` is, as of now.
    pub fn identity(&self, mac: &[u8; 6]) -> Identity {
        let leased = self.leases.of(mac, SystemTime::now()).unwrap_or_default();
        let seen = self.addresses.get(mac).map_or(&[][..], |a| &a.ips[..]);
        let mut addresses: Vec<IpAddr> = leased.addresses.iter().map(|&(ip, _)| ip).collect();
        addresses.extend(
            seen.iter()
                .filter(|ip| !addresses.contains(ip))
                .collect::<Vec<_>>(),
        );
        Identity {
            dns: seen.iter().find_map(|ip| self.names.get(ip)).cloned(),
            vendor: oui::vendor(mac),
            lease_expires: leased.expires(),
            device: leased.device,
            hostname: leased.hostname,
            addresses,
        }
    }

    /// Every associated client, sorted by MAC. A MAC in two snapshots (a roam
    /// the old AP has not reported yet) is listed once, where it was heard
    /// last: the snapshot's time less the station's inactive time.
    pub fn clients(&self) -> Vec<ClientView> {
        let mut by_mac: BTreeMap<[u8; 6], Heard> = BTreeMap::new();
        for h in self.heard() {
            match by_mac.entry(h.station.mac) {
                btree_map::Entry::Vacant(e) => {
                    e.insert(h);
                }
                btree_map::Entry::Occupied(mut e) if h.at > e.get().at => {
                    e.insert(h);
                }
                btree_map::Entry::Occupied(_) => {}
            }
        }
        by_mac.into_values().map(ClientView::from).collect()
    }

    /// The associated client `mac`, as [`State::clients`] has it.
    pub fn client(&self, mac: &[u8; 6]) -> Option<ClientView> {
        let heard = self.heard().filter(|h| h.station.mac == *mac);
        let last = heard.reduce(|a, b| if b.at > a.at { b } else { a });
        last.map(ClientView::from)
    }

    /// Every station on every AP that has it.
    fn heard(&self) -> impl Iterator<Item = Heard<'_>> {
        let snaps = self
            .aps
            .iter()
            .filter_map(|(ap, a)| Some((ap, a.snapshot.as_ref()?, a.snapshot_at?)));
        snaps.flat_map(|(ap, snap, at)| {
            snap.stations.iter().filter_map(move |station| {
                let idle = Duration::from_millis(u64::from(station.inactive_ms));
                Some(Heard {
                    ap,
                    // A valid snapshot has every station on a BSS of its list.
                    bss: snap.bsss.get(usize::from(station.bss))?,
                    station,
                    at: at.checked_sub(idle).unwrap_or(SystemTime::UNIX_EPOCH),
                })
            })
        })
    }
}

/// A far end is named by its reverse DNS, and a client's own address by
/// that client.
impl traffic::Look for State {
    fn dns_name(&self, ip: &IpAddr) -> Option<Name> {
        self.names.get(ip).cloned()
    }

    /// An address handed on is the client's whose flows showed it last, or
    /// whose lease of it runs longest.
    fn client_at(&self, ip: &IpAddr) -> Option<([u8; 6], Option<String>)> {
        let had = self.addresses.iter().filter(|(_, a)| a.ips.contains(ip));
        let seen = had.max_by_key(|(_, a)| a.at).map(|(m, _)| *m);
        let leased = || {
            let all = self.leases.all(SystemTime::now());
            let until = all.filter_map(|(m, l)| {
                let lease = l.addresses.iter().find(|(a, _)| a == ip)?;
                Some((lease.1, m))
            });
            until.max().map(|(_, m)| m)
        };
        let mac = seen.or_else(leased)?;
        Some((mac, self.identity(&mac).name().map(str::to_owned)))
    }
}

/// The state as the sessions, the metrics and the UI share it.
#[derive(Clone)]
pub struct Shared(Arc<RwLock<State>>);

impl Shared {
    pub fn new(state: State) -> Self {
        Shared(Arc::new(RwLock::new(state)))
    }

    pub fn read(&self) -> RwLockReadGuard<'_, State> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts a watcher of `ap` until the guard is dropped; the first one
    /// moves the AP to the 2 s tick, the last one to leave moves it back.
    pub fn watch(&self, ap: &str) -> Option<WatchGuard> {
        self.watching(ap, false)
    }

    /// Counts a watcher of the flows of `ap` likewise: the first one moves
    /// the AP to the 10 s flow cadence, the last one back to the minute.
    pub fn watch_flows(&self, ap: &str) -> Option<WatchGuard> {
        self.watching(ap, true)
    }

    fn watching(&self, ap: &str, flows: bool) -> Option<WatchGuard> {
        let mut state = self.write();
        let entry = state.aps.get_mut(ap)?;
        entry.watched(flows, true);
        Some(WatchGuard {
            shared: self.clone(),
            ap: ap.to_owned(),
            flows,
        })
    }
}

/// One watcher of an AP or its flows; see [`Shared::watch`].
pub struct WatchGuard {
    shared: Shared,
    ap: String,
    flows: bool,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        let mut state = self.shared.write();
        if let Some(entry) = state.aps.get_mut(&self.ap) {
            entry.watched(self.flows, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::Ed25519KeyPair;
    use u6e_proto::msg::{Bss, FieldDelta, SnapshotDelta};
    use u6e_proto::testing::TestDir;

    fn hello(ap: &str) -> Hello {
        Hello {
            ap: ap.into(),
            manifest: String::new(),
            kernel: String::new(),
            hostapd: String::new(),
            agent: String::new(),
        }
    }

    fn station(last: u8, bss: u16, inactive_ms: u32) -> Station {
        Station {
            mac: [2, 0, 0, 0, 0, last],
            bss,
            signal: -50,
            signal_avg: -50,
            inactive_ms,
            ..Station::default()
        }
    }

    fn snap(seq: u64, stations: Vec<Station>) -> Snapshot {
        Snapshot {
            seq,
            bsss: vec![Bss {
                ifname: "wlan0".into(),
                bssid: [2, 0, 0, 0, 1, 0],
                ssid: "Guest".into(),
                phy: "phy0".into(),
                vlan: 0,
            }],
            stations,
            clock_synced: true,
            ..Snapshot::default()
        }
    }

    fn delta(seq: u64, base: u64) -> SnapshotDelta {
        SnapshotDelta {
            seq,
            base,
            scalars: FieldDelta::default(),
            radios: Vec::new(),
            stations: Vec::new(),
            removed: Vec::new(),
            added: Vec::new(),
            bsss: None,
            auth: Vec::new(),
            caps: Vec::new(),
        }
    }

    fn state(names: &[&str]) -> State {
        State::new(names.iter().map(|n| (n.to_string(), n.to_string())))
    }

    #[test]
    fn delta_applies_only_to_its_base() {
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        assert_eq!(s.apply("ap1", id, AgentMsg::Delta(delta(2, 1))), Err(Gap));
        assert_eq!(s.ap("ap1").unwrap().snapshot, None);
        s.apply("ap1", id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        assert_eq!(s.apply("ap1", id, AgentMsg::Delta(delta(5, 4))), Err(Gap));
        assert_eq!(s.ap("ap1").unwrap().snapshot.as_ref().unwrap().seq, 1);
        s.apply("ap1", id, AgentMsg::Delta(delta(2, 1))).unwrap();
        assert_eq!(s.ap("ap1").unwrap().snapshot.as_ref().unwrap().seq, 2);
    }

    /// A configuration an AP too far behind cannot be sent is not its latest,
    /// which it would be given at its next session.
    #[test]
    fn a_configuration_that_cannot_go_is_not_signed() {
        let dir = TestDir::new();
        let settings = crate::configs::Settings {
            signing_key: "/unused".into(),
            state: dir.path().join("configs"),
        };
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let (signer, _) = Signer::open(&settings, key, ["ap1"]).unwrap();
        let mut s = state(&["ap1"]).with_signer(signer);
        let mut reg = s.connect("ap1", hello("ap1")).unwrap();
        while s.tell("ap1", CtlMsg::WantKey).is_ok() {}
        let refused = s.apply_config("ap1", Vec::new());
        assert_eq!(refused.err().as_deref(), Some("ap1 is not keeping up"));
        assert_eq!(s.ap("ap1").unwrap().latest, None);
        assert_eq!(s.signer.as_ref().unwrap().latest("ap1"), None);
        // It reads on: the same goes.
        reg.outbox.try_recv().unwrap();
        s.apply_config("ap1", Vec::new()).unwrap();
        assert!(s.ap("ap1").unwrap().latest.is_some());
    }

    /// A link that went is not the end of an answer, which the agent keeps
    /// for the next one; a restart of the AP is.
    #[test]
    fn an_answer_is_awaited_until_the_ap_restarted() {
        let mut s = state(&["ap1"]);
        let (tx, mut rx) = oneshot::channel();
        s.aps.get_mut("ap1").unwrap().relay = Some(Relay {
            waiter: ApplyWaiter::Local(tx),
            config: ConfigId {
                sha256: [1; 32],
                seq: 1,
                signed_ms: 1,
            },
            since: Instant::now() - Duration::from_secs(60),
        });
        let mut back = |uptime_s| {
            let id = s.connect("ap1", hello("ap1")).unwrap().id;
            let key = Snapshot {
                uptime_s,
                ..snap(1, Vec::new())
            };
            s.apply("ap1", id, AgentMsg::Key(key)).unwrap();
            s.sendable("ap1")
        };
        let on_its_way = Err("a configuration for ap1 is on its way already".to_owned());
        assert_eq!(back(3600), on_its_way);
        assert!(rx.try_recv().is_err());
        assert_eq!(back(20), Ok(()));
        let answer = rx.try_recv().unwrap();
        let why = "ap1 restarted before it answered";
        assert_eq!((answer.ok, answer.detail.as_str()), (false, why));
        assert_eq!(s.apply_counts["failed"], 1);
    }

    #[test]
    fn the_previous_snapshot_is_kept_for_the_session() {
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        let seq = |s: &State| {
            let ap = s.ap("ap1").unwrap();
            let prev = ap.previous.as_ref().map(|(p, _)| p.seq);
            (ap.snapshot.as_ref().map(|s| s.seq), prev)
        };
        s.apply("ap1", id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        assert_eq!(seq(&s), (Some(1), None));
        s.apply("ap1", id, AgentMsg::Delta(delta(2, 1))).unwrap();
        assert_eq!(seq(&s), (Some(2), Some(1)));
        s.apply("ap1", id, AgentMsg::Key(snap(3, Vec::new())))
            .unwrap();
        assert_eq!(seq(&s), (Some(3), Some(2)));
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        assert_eq!(seq(&s), (None, None));
        s.apply("ap1", id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        assert_eq!(seq(&s), (Some(1), None));
    }

    #[test]
    fn reconnect_forgets_the_old_snapshot() {
        let mut s = state(&["ap1"]);
        let old = s.connect("ap1", hello("ap1")).unwrap();
        s.apply("ap1", old.id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        let mut new = s.connect("ap1", hello("ap1")).unwrap();
        // The new connection's seq 2 is not the old connection's.
        assert_eq!(
            s.apply("ap1", new.id, AgentMsg::Delta(delta(2, 1))),
            Err(Gap)
        );
        // The old session is told to stop and can no longer write.
        let mut stop = old.stop;
        assert!(matches!(
            stop.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        assert!(matches!(
            new.stop.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        s.apply("ap1", old.id, AgentMsg::Key(snap(9, Vec::new())))
            .unwrap();
        s.disconnect("ap1", old.id);
        assert!(s.ap("ap1").unwrap().is_up());
        assert_eq!(s.ap("ap1").unwrap().snapshot, None);
        s.disconnect("ap1", new.id);
        assert!(!s.ap("ap1").unwrap().is_up());
        assert_eq!(s.ap("ap1").unwrap().hello, Some(hello("ap1")));
    }

    /// An AP's clock that is not set yet dates nothing: its events are told
    /// at the time they came, on the Events page as in the timelines.
    #[test]
    fn an_event_of_an_unset_clock_is_timed_as_it_comes() {
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        s.apply("ap1", id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        let mac = [2, 0, 0, 0, 0, 1];
        let before = now_ms();
        for at_ms in [1_000, before - 60_000] {
            let kind = EventKind::PskMismatch { mac, bss: 0 };
            s.apply("ap1", id, AgentMsg::Event(Event { at_ms, kind }))
                .unwrap();
        }
        let shown: Vec<u64> = crate::view::events(&s, None, true)
            .iter()
            .map(|e| e["at"].as_u64().unwrap())
            .collect();
        assert_eq!(shown[0], before - 60_000);
        assert!((before..before + 60_000).contains(&shown[1]), "{shown:?}");
        let timeline = s.sessions.timeline.of(&mac).map(|e| e.at_ms);
        assert_eq!(timeline.collect::<Vec<_>>(), shown);
    }

    #[test]
    fn the_newest_events_are_kept_and_crashes_counted() {
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        let first = now_ms();
        let sent = EVENTS_CAP as u64 + 5;
        for i in 0..sent {
            let kind = EventKind::FwCrash { phy: "phy1".into() };
            let ev = Event {
                at_ms: first + i,
                kind,
            };
            s.apply("ap1", id, AgentMsg::Event(ev)).unwrap();
        }
        let ap = s.ap("ap1").unwrap();
        assert_eq!(ap.events.len(), EVENTS_CAP);
        assert_eq!(ap.events.front().unwrap().ev.at_ms, first + 5);
        assert_eq!(ap.crashes["phy1"], sent);
        // However many names an AP makes up, each a metric's series.
        for i in 0..100 {
            let kind = EventKind::FwCrash {
                phy: format!("made-up{i}"),
            };
            let ev = Event { at_ms: 0, kind };
            s.apply("ap1", id, AgentMsg::Event(ev)).unwrap();
        }
        let drops = vec![(Guard::Arp, 1), (Guard::Arp, 2)];
        s.apply("ap1", id, AgentMsg::GuardDrops(drops)).unwrap();
        let ap = s.ap("ap1").unwrap();
        assert_eq!(ap.crashes.len(), CRASHED_MAX);
        assert_eq!(ap.guard_drops, BTreeMap::from([(Guard::Arp, 2)]));
    }

    #[test]
    fn clients_dedup_by_last_heard() {
        let mut s = state(&["ap1", "ap2"]);
        let a = s.connect("ap1", hello("ap1")).unwrap().id;
        let b = s.connect("ap2", hello("ap2")).unwrap().id;
        // ap2 reports first, but the client went quiet there 10 s ago.
        let quiet = vec![station(1, 0, 10_000), station(2, 0, 0)];
        s.apply("ap2", b, AgentMsg::Key(snap(1, quiet))).unwrap();
        s.apply("ap1", a, AgentMsg::Key(snap(1, vec![station(1, 0, 0)])))
            .unwrap();
        let c = s.clients();
        let seen: Vec<_> = c
            .iter()
            .map(|c| (c.station.mac[5], c.ap.as_str()))
            .collect();
        assert_eq!(seen, [(1, "ap1"), (2, "ap2")]);
        assert_eq!((c[0].bss.as_str(), c[0].ssid.as_str()), ("wlan0", "Guest"));
        for c in c {
            assert_eq!(s.client(&c.station.mac), Some(c));
        }
        assert_eq!(s.client(&[2, 0, 0, 0, 0, 9]), None);
    }

    #[test]
    fn invalid_key_frame_is_refused() {
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        s.apply("ap1", id, AgentMsg::Key(snap(1, vec![station(1, 0, 0)])))
            .unwrap();
        let unsorted = vec![station(2, 0, 0), station(1, 0, 0)];
        let duplicate = vec![station(1, 0, 0), station(1, 0, 0)];
        let off_the_list = vec![station(1, 7, 0)];
        for stations in [unsorted, duplicate, off_the_list] {
            assert_eq!(
                s.apply("ap1", id, AgentMsg::Key(snap(2, stations))),
                Err(Gap)
            );
            assert_eq!(s.ap("ap1").unwrap().snapshot.as_ref().unwrap().seq, 1);
        }
    }

    #[test]
    fn changes_are_broadcast() {
        let mut s = state(&["ap1"]);
        let mut rx = s.subscribe();
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        s.apply("ap1", id, AgentMsg::Key(snap(1, Vec::new())))
            .unwrap();
        s.apply("ap1", id, AgentMsg::Pong(1)).unwrap();
        s.disconnect("ap1", id);
        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let ap1 = || "ap1".to_owned();
        assert_eq!(
            got,
            [
                Change::Up(ap1()),
                Change::Snapshot(ap1()),
                Change::Down(ap1())
            ]
        );
    }

    #[test]
    fn a_refused_protocol_is_told_once_per_change() {
        let mut s = state(&["ap1"]);
        let mut rx = s.subscribe();
        let reg = s.connect("ap1", hello("ap1")).unwrap();
        assert_eq!(s.ap("ap1").unwrap().mismatch(), None);
        assert!(s.refuse("ap1", 0));
        // An old agent redials: nothing new to tell.
        assert!(!s.refuse("ap1", 0));
        let mut stop = reg.stop;
        assert!(matches!(
            stop.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        let ap = s.ap("ap1").unwrap();
        assert!(!ap.is_up());
        assert_eq!((ap.mismatch(), &ap.hello), (Some(0), &None));
        assert!(s.refuse("ap1", PROTOCOL + 1));
        s.connect("ap1", hello("ap1")).unwrap();
        assert_eq!(s.ap("ap1").unwrap().mismatch(), None);
        assert!(s.refuse("ap1", PROTOCOL + 1));
        assert!(!s.refuse("ap9", 0));
        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let (up, down) = (Change::Up("ap1".into()), Change::Down("ap1".into()));
        assert_eq!(got, [up.clone(), down.clone(), down.clone(), up, down]);
    }

    #[test]
    fn watchers_drive_the_tick() {
        let shared = Shared::new(state(&["ap1"]));
        let mut tick = shared.write().connect("ap1", hello("ap1")).unwrap().tick;
        assert_eq!(*tick.borrow(), TICK_IDLE);
        let first = shared.watch("ap1").unwrap();
        assert!(tick.has_changed().unwrap());
        assert_eq!(*tick.borrow_and_update(), TICK_WATCHED);
        let second = shared.watch("ap1").unwrap();
        assert_eq!(shared.read().watchers("ap1"), 2);
        drop(first);
        assert!(!tick.has_changed().unwrap());
        drop(second);
        assert_eq!(*tick.borrow_and_update(), TICK_IDLE);
        assert_eq!(shared.read().watchers("ap1"), 0);
        assert!(shared.watch("ap9").is_none());
    }

    #[test]
    fn flow_watchers_drive_the_cadence_alone() {
        let shared = Shared::new(state(&["ap1"]));
        let reg = shared.write().connect("ap1", hello("ap1")).unwrap();
        let (mut cadence, mut tick) = (reg.cadence, reg.tick);
        assert_eq!(*cadence.borrow(), FLOWS_IDLE);
        let ap = shared.watch("ap1").unwrap();
        assert!(!cadence.has_changed().unwrap());
        let flows = shared.watch_flows("ap1").unwrap();
        assert_eq!(*cadence.borrow_and_update(), FLOWS_WATCHED);
        assert_eq!(*tick.borrow_and_update(), TICK_WATCHED);
        drop(flows);
        assert_eq!(*cadence.borrow_and_update(), FLOWS_IDLE);
        assert!(!tick.has_changed().unwrap());
        drop(ap);
        assert_eq!(*tick.borrow_and_update(), TICK_IDLE);
    }

    /// An address handed on within the hour is its newer holder's.
    #[test]
    fn an_address_is_the_client_seen_with_it_last() {
        let mut s = state(&["ap1"]);
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let t0 = SystemTime::now();
        for (last, secs) in [(3, 0), (9, 20), (1, 10)] {
            let seen = Addresses {
                ips: vec![ip],
                at: t0 + Duration::from_secs(secs),
            };
            s.addresses.insert([2, 0, 0, 0, 0, last], seen);
        }
        let holder = traffic::Look::client_at(&s, &ip).unwrap().0;
        assert_eq!(holder, [2, 0, 0, 0, 0, 9]);
    }

    fn result(id: u64) -> AgentMsg {
        AgentMsg::Result(CommandResult {
            id,
            ok: true,
            detail: "OK".into(),
        })
    }

    #[test]
    fn a_result_reaches_its_own_waiter_only() {
        let mut s = state(&["ap1", "ap2"]);
        let mut one = s.connect("ap1", hello("ap1")).unwrap();
        let two = s.connect("ap2", hello("ap2")).unwrap().id;
        let mac = [2, 0, 0, 0, 0, 1];
        let (tx, mut rx) = oneshot::channel();
        let id = s
            .command("ap1", CommandKind::Kick { mac }, Waiter::Reply(tx))
            .unwrap();
        let sent = one.outbox.try_recv().unwrap();
        let kind = CommandKind::Kick { mac };
        assert_eq!(sent, CtlMsg::Command(Command { id, kind }));
        // Another AP cannot answer it.
        s.apply("ap2", two, result(id)).unwrap();
        assert!(rx.try_recv().is_err());
        s.apply("ap1", one.id, result(id)).unwrap();
        assert_eq!(rx.try_recv().unwrap().detail, "OK");
        // A command to an AP that goes away is answered by its going.
        let (tx, mut rx) = oneshot::channel();
        s.command("ap1", CommandKind::Kick { mac }, Waiter::Reply(tx))
            .unwrap();
        s.disconnect("ap1", one.id);
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        // Why one is not sent: nobody is there, or nobody reads.
        let kick = |s: &mut State| {
            let (tx, _) = oneshot::channel();
            s.command("ap1", CommandKind::Kick { mac }, Waiter::Reply(tx))
        };
        assert_eq!(kick(&mut s), Err(Unsent::NotConnected));
        let _reg = s.connect("ap1", hello("ap1")).unwrap();
        for _ in 0..OUTBOX_CAP {
            kick(&mut s).unwrap();
        }
        assert_eq!(kick(&mut s), Err(Unsent::Behind));
    }

    #[test]
    fn the_sync_holds_the_policy_and_goes_to_the_session_only() {
        let mut s = state(&["ap1"]);
        let old = s.connect("ap1", hello("ap1")).unwrap().id;
        let new = s.connect("ap1", hello("ap1")).unwrap().id;
        s.blocked.insert([2, 0, 0, 0, 0, 2]);
        s.blocked.insert([2, 0, 0, 0, 0, 1]);
        assert_eq!(s.sync_blocks("ap1", old), None);
        let Some(CtlMsg::Command(c)) = s.sync_blocks("ap1", new) else {
            panic!("no sync");
        };
        let macs = vec![[2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]];
        assert_eq!(c.kind, CommandKind::SyncBlocks { macs });
        // Its result is taken without a waiter.
        s.apply("ap1", new, result(c.id)).unwrap();
        assert!(s.pending.is_empty());
    }

    fn flows(seq: u64, conns: u32, listed: usize) -> Flows {
        let flow = u6e_proto::msg::Flow {
            proto: 6,
            src: "192.0.2.10".parse().unwrap(),
            sport: 1,
            dst: "198.51.100.1".parse().unwrap(),
            dport: 2,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            offloaded: false,
            age_s: 0,
            client_is_src: true,
        };
        Flows {
            seq,
            complete: true,
            clients: vec![u6e_proto::msg::ClientFlows {
                mac: [2, 0, 0, 0, 0, 1],
                conns,
                offloaded: 0,
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
                top: vec![flow; listed],
            }],
        }
    }

    #[test]
    fn a_full_table_answers_its_requests_and_is_not_kept() {
        let mut s = state(&["ap1"]);
        let mut reg = s.connect("ap1", hello("ap1")).unwrap();
        let seq = |s: &State| s.ap("ap1").unwrap().flows.as_ref().map(|(f, _)| f.seq);
        s.apply("ap1", reg.id, AgentMsg::Flows(flows(1, 9, 6)))
            .unwrap();
        let t0 = Instant::now();
        let mut first = s.want_full("ap1", t0).unwrap();
        let mut second = s.want_full("ap1", t0 + Duration::from_secs(1)).unwrap();
        // Asked once for both.
        assert_eq!(
            reg.outbox.try_recv().unwrap(),
            CtlMsg::WantFlows { full: true }
        );
        assert!(reg.outbox.try_recv().is_err());
        // A summary on the way meanwhile is not the answer.
        s.apply("ap1", reg.id, AgentMsg::Flows(flows(2, 9, 6)))
            .unwrap();
        assert_eq!(seq(&s), Some(2));
        assert!(first.try_recv().is_err());
        s.apply("ap1", reg.id, AgentMsg::Flows(flows(3, 9, 9)))
            .unwrap();
        assert_eq!(
            (
                first.try_recv().unwrap().seq,
                second.try_recv().unwrap().seq
            ),
            (3, 3)
        );
        assert_eq!(seq(&s), Some(2));
        // With nobody asking, a table that lists everything is a summary.
        s.apply("ap1", reg.id, AgentMsg::Flows(flows(4, 2, 2)))
            .unwrap();
        assert_eq!(seq(&s), Some(4));

        // The next ask waits out the interval from the last.
        let at = |secs| t0 + Duration::from_secs(secs);
        assert_eq!(
            s.want_full("ap1", at(4)).err(),
            Some(Full::TooSoon(Duration::from_secs(6)))
        );
        assert!(reg.outbox.try_recv().is_err());
        let _third = s.want_full("ap1", at(10)).unwrap();
        assert_eq!(
            reg.outbox.try_recv().unwrap(),
            CtlMsg::WantFlows { full: true }
        );
        assert_eq!(
            s.want_full("ap9", at(60)).err(),
            Some(Full::Unsent(Unsent::NotConnected))
        );
    }

    #[test]
    fn a_service_change_reaches_the_ui_and_the_clients_timeline() {
        use crate::timeline::{ServiceChange, What};
        use u6e_proto::msg::{MdnsDevice, MdnsOffer, Services as Read, Withdrawn};
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        let mut rx = s.subscribe();
        let speaker = [2, 0, 0, 0, 0, 2];
        let offer = |missed_in_row| MdnsOffer {
            mac: speaker,
            instance: "Right._airplay._tcp.local".into(),
            service: "_airplay._tcp.local".into(),
            target: "Right.local".into(),
            port: 7000,
            txt: Vec::new(),
            first_ms: 0,
            ttl_s: 4500,
            announced_ms: 1000,
            withdrawn: None,
            answered: 0,
            missed: u32::from(missed_in_row),
            missed_in_row,
            answered_ms: None,
            missed_ms: Some(1000),
            missed_by: Some([2, 0, 0, 0, 0, 1]),
        };
        let device = MdnsDevice {
            mac: speaker,
            port: "wlan5.42".into(),
            vlan: 42,
            wifi: true,
            host: "Right.local".into(),
            addrs: Vec::new(),
            first_ms: 0,
            last_ms: 1000,
            queries: 0,
            responses: 1,
        };
        let read = |full, missed_in_row| Read {
            full,
            now_ms: 1000,
            devices: vec![device.clone()],
            offers: vec![offer(missed_in_row)],
            ..Read::default()
        };
        s.apply("ap1", id, AgentMsg::Services(read(true, 0)))
            .unwrap();
        s.apply("ap1", id, AgentMsg::Services(read(false, 3)))
            .unwrap();
        let got: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
        let [Change::Service(told)] = &got[..] else {
            panic!("{got:?}")
        };
        assert_eq!(
            (told.mac, told.turn.change),
            (speaker, ServiceChange::Silent)
        );
        let entries: Vec<_> = s.sessions.timeline.of(&speaker).collect();
        assert!(matches!(&entries[..], [e] if e.what == What::Service(told.turn.clone())));
        let events = crate::view::events(&s, None, false);
        assert_eq!(events.last().unwrap()["change"], "silent");
        // Its goodbye reads the same in the feed and on its timeline.
        let mut gone = offer(3);
        gone.withdrawn = Some(Withdrawn::Goodbye);
        let gone = Read {
            now_ms: 1_000_000,
            offers: vec![gone],
            ..Read::default()
        };
        s.apply("ap1", id, AgentMsg::Services(gone)).unwrap();
        let mut told = crate::view::events(&s, None, false).pop().unwrap();
        assert_eq!(
            (&told["change"], &told["goodbye"]),
            (&"gone".into(), &true.into())
        );
        let history = crate::view::history(&s, &speaker, false);
        told.as_object_mut().unwrap().remove("mac");
        assert_eq!(history["timeline"][0], told);
        // The session's end takes the AP's table; a new one starts afresh.
        s.disconnect("ap1", id);
        assert!(s.services.ap("ap1").is_none());
    }

    /// A sleep proxy's reports are no violations, its turns are on both
    /// devices' timelines once, and the owner announcing its address again
    /// makes the next report a violation.
    #[test]
    fn a_sleep_proxys_reports_are_shown_as_such_and_counted_apart() {
        use crate::timeline::What;
        use u6e_proto::msg::{MdnsAddr, MdnsDevice, MdnsOffer, Services as Read, Violation};
        let (proxy, owner) = ([2, 0, 0, 0, 0, 0x0e], [2, 0, 0, 0, 0, 0x01]);
        let ip: std::net::Ipv4Addr = "192.0.2.10".parse().unwrap();
        let mut s = state(&["ap1"]);
        let id = s.connect("ap1", hello("ap1")).unwrap().id;
        let bound = Binding {
            mac: owner,
            ip,
            expires_ms: None,
        };
        s.apply("ap1", id, AgentMsg::Bindings(vec![bound])).unwrap();
        // The AP's boot clock reads 1 000 000 now: the proxy answered for
        // the address 10 s ago, the owner last announced it 1000 s ago.
        let device = |mac, at_ms| MdnsDevice {
            mac,
            port: "wlan5.42".into(),
            vlan: 42,
            wifi: true,
            host: String::new(),
            addrs: vec![MdnsAddr {
                ip: ip.into(),
                ttl_s: 120,
                at_ms,
            }],
            first_ms: 0,
            last_ms: at_ms,
            queries: 0,
            responses: 1,
        };
        let offer = MdnsOffer {
            mac: proxy,
            instance: "70-35-60-63.1 Speaker._sleep-proxy._udp.local".into(),
            service: "_sleep-proxy._udp.local".into(),
            target: "Speaker.local".into(),
            port: 61_000,
            txt: Vec::new(),
            first_ms: 0,
            ttl_s: 4500,
            announced_ms: 990_000,
            withdrawn: None,
            answered: 0,
            missed: 0,
            missed_in_row: 0,
            answered_ms: None,
            missed_ms: None,
            missed_by: None,
        };
        let read = Read {
            full: true,
            now_ms: 1_000_000,
            devices: vec![device(proxy, 990_000), device(owner, 0)],
            offers: vec![offer],
            ..Read::default()
        };
        s.apply("ap1", id, AgentMsg::Services(read)).unwrap();
        let report = |s: &mut State| {
            let v = Violation {
                guard: Guard::Arp,
                mac: proxy,
                ifname: "wlan5.42".into(),
                vlan: 42,
                ip: Some(ip.into()),
                detail: "claims 192.0.2.10, bound to 02:00:00:00:00:01".into(),
                dropped: false,
                repeats: 2,
            };
            let at_ms = now_ms();
            let kind = EventKind::GuardViolation(v);
            s.apply("ap1", id, AgentMsg::Event(Event { at_ms, kind }))
                .unwrap();
        };
        let turns = |s: &State, mac| -> Vec<Option<bool>> {
            let entries = s.sessions.timeline.of(&mac);
            entries
                .map(|e| match e.what {
                    What::SleepProxy { answering, .. } => Some(answering),
                    _ => None,
                })
                .collect()
        };
        let metric = |s: &State, name: &str| -> Vec<String> {
            let text = crate::metrics::render(s);
            let lines = text.lines().filter(|l| l.starts_with(name));
            lines.map(str::to_owned).collect()
        };
        report(&mut s);
        report(&mut s);
        let ap = s.ap("ap1").unwrap();
        assert!(ap.violations.is_empty());
        assert_eq!(ap.sleep_proxied, 6);
        assert_eq!(turns(&s, proxy), [Some(true)]);
        assert_eq!(turns(&s, owner), [Some(true)]);
        let events = crate::view::events(&s, None, false);
        let e = events.last().unwrap();
        assert_eq!(
            (&e["kind"], &e["guard"], &e["sleep_proxy_for"]),
            (&"guard".into(), &"arp".into(), &"02:00:00:00:00:01".into())
        );
        let history = crate::view::history(&s, &proxy, false);
        assert_eq!(
            history["timeline"][0],
            serde_json::json!({
                "at": history["timeline"][0]["at"], "kind": "sleep-proxy", "ap": "ap1",
                "proxy": "02:00:00:00:00:0e", "owner": "02:00:00:00:00:01",
                "ip": "192.0.2.10", "answering": true,
            })
        );
        assert!(metric(&s, "wifi_guard_violations_total{").is_empty());
        assert_eq!(
            metric(&s, "wifi_guard_sleep_proxy_total{"),
            ["wifi_guard_sleep_proxy_total{ap=\"ap1\"} 6"]
        );
        // The owner wakes and announces its address: the next report is a
        // violation, the turn on both timelines, the report on the proxy's.
        let back = Read {
            now_ms: 1_000_000,
            devices: vec![device(owner, 999_000)],
            ..Read::default()
        };
        s.apply("ap1", id, AgentMsg::Services(back)).unwrap();
        report(&mut s);
        let ap = s.ap("ap1").unwrap();
        assert_eq!(ap.violations[&(Guard::Arp, 42)], 3);
        assert_eq!(ap.sleep_proxied, 6);
        assert_eq!(turns(&s, proxy), [Some(true), Some(false), None]);
        assert_eq!(turns(&s, owner), [Some(true), Some(false)]);
        let events = crate::view::events(&s, None, false);
        assert!(events.last().unwrap().get("sleep_proxy_for").is_none());
        assert_eq!(
            metric(&s, "wifi_guard_violations_total{"),
            ["wifi_guard_violations_total{ap=\"ap1\",guard=\"arp\",vlan=\"42\"} 3"]
        );
    }
}
