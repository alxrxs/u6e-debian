//! The controller against fake agents on loopback. Each test starts its own
//! controller (in-process, or the binary when only its log can show the
//! result) on ports of its own, and speaks the link to it with u6e-proto
//! alone: a blocking rustls client, the framing and the messages. Its local
//! socket is asked as root's commands ask it (`local`), and its images are
//! staged by a stand-in (`FakeStage`) that logs what it is asked to stage.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hasher};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use tokio_rustls::rustls::ClientConnection;
use tokio_rustls::rustls::pki_types::ServerName;
use tungstenite::client::IntoClientRequest;
use tungstenite::{HandshakeError, Message};
use u6e_controller::agents::Timing;
use u6e_controller::config::Config;
use u6e_controller::images::Kept;
use u6e_controller::local;
use u6e_controller::names::Resolve;
use u6e_controller::spectrum::Limits;
use u6e_controller::stage::{Log, Stage, Staged, Target};
use u6e_controller::state::{FLOWS_IDLE, FLOWS_WATCHED, TICK_IDLE, TICK_WATCHED, Waiter};
use u6e_controller::{Controller, start};
use u6e_proto::PROTOCOL;
use u6e_proto::config::{self, config_sha256};
use u6e_proto::frame::{decode_frame, frame_body, write_frame};
use u6e_proto::msg::{
    AgentMsg, BLOCKS_MAX, Band, BeaconMode, BeaconReport, Binding, Bss, ClientFlows, CommandKind,
    CommandResult, ConfigApplied, CtlMsg, Event, EventKind, FieldDelta, Flow, Flows, Guard,
    GuardConfig, HeardBss, Hello, MdnsAddr, MdnsDevice, MdnsOffer, MdnsQuery, Measure,
    MeasureReport, Measurement, Mechanism, Radio, RadioApplied, RadioConfig, RateMode, Services,
    SignedConfig, Snapshot, SnapshotDelta, SpectrumFrame, SpeedTestReport, Station, StationCaps,
    Temp, Violation,
};
use u6e_proto::speedtest::{CHUNK, Chunks};
use u6e_proto::tls::{self, Identity};
use u6e_proto::{mac, speedtest, version};

#[path = "common/bao.rs"]
mod bao;
#[path = "common/https.rs"]
mod https;
#[path = "common/keys.rs"]
mod keys;

use u6e_proto::testing::{HELLO_V0, TestDir};

use keys::{KEY_AP1, KEY_AP2, KEY_CONTROLLER, KEY_SIGNING};

// Throwaway, like the keys of `keys`: an AP that is not enrolled.
const KEY_STRANGER: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIIN98nA5U+8ay1kTe7TR4rEzYomCSC7d4p/BpYYuf1qw\n-----END PRIVATE KEY-----\n";

/// How long a test waits for something that should happen, before failing.
const WAIT: Duration = Duration::from_secs(20);

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

fn identity(pem: &str) -> Identity {
    Identity::from_pem(pem).unwrap()
}

/// The origin the UI is served at, in the tests' configurations.
const ORIGIN: &str = "https://wifi.example.org";
/// The headers of the UI's own page asking for an action.
const SAME_SITE: &str = "Content-Type: application/json\r\nOrigin: https://wifi.example.org\r\n";
/// The headers the sign-in proxy sets for an admin.
const ADMIN: &str =
    "X-Auth-Request-Groups: staff,wifi-admins\r\nX-Forwarded-Preferred-Username: alice\r\n";

/// A configuration on loopback ports of the system's choosing, admitting
/// `ap1` and, with `ap2`, `ap2`, each staged through 192.0.2.1, its policy, its
/// local socket, its signed configurations and its kept images in `dir`
/// (where the files it reads are written), each AP's gate `gate_secs` long.
fn config_text(key: &str, ap2: bool, dir: &Path, gate_secs: u64) -> String {
    let file = |name: &str, body: &str| {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        p.display().to_string()
    };
    let signing = file("signing-key.pem", KEY_SIGNING);
    let (root, password, hosts) = (
        file("ap-root-key", ""),
        file("ap-pw", "x"),
        file("ap-hosts", ""),
    );
    let ap = |name: &str, key: &str| {
        let k = mac::hex(&identity(key).public_key());
        format!("[aps.{name}]\npublic_key = \"{k}\"\naddress = \"192.0.2.1\"\n")
    };
    let mut text = format!(
        "listen_agents = \"127.0.0.1:0\"\nlisten_http = \"127.0.0.1:0\"\n\
         listen_metrics = \"127.0.0.1:0\"\nkey = \"{key}\"\n\
         public_origin = \"{ORIGIN}\"\npolicy_path = \"{}\"\nhistory_path = \"{}\"\n\
         traffic_path = \"{}\"\ncaptures_path = \"{}\"\n\
         socket = \"{}\"\n[configs]\nsigning_key = \"{signing}\"\nstate = \"{}\"\n\
         [rollouts]\nimages = \"{}\"\ngate_secs = {gate_secs}\nroot_key = \"{root}\"\n\
         stock_password = \"{password}\"\nknown_hosts = \"{hosts}\"\n{}",
        dir.join("policy.json").display(),
        dir.join("history").display(),
        dir.join("traffic").display(),
        dir.join("captures").display(),
        dir.join("sock").display(),
        dir.join("configs").display(),
        dir.join("images").display(),
        ap("ap1", KEY_AP1),
    );
    if ap2 {
        text.push_str(&ap("ap2", KEY_AP2));
    }
    text
}

/// The stand-in for the staging over SSH: it logs what it is asked to
/// stage, as `<ap> <image>`, and how long the AP had to answer; takes its
/// time for an image named `slow`, and fails one named `bad` part way, or
/// finds the AP down for `down`, or while `away` says it is rebooting (and
/// waits for it within its time).
#[derive(Default)]
struct FakeStage {
    staged: Mutex<Vec<String>>,
    waits: Mutex<Vec<Duration>>,
    away: Mutex<Option<Instant>>,
}

impl Stage for FakeStage {
    fn stage<'a>(
        &'a self,
        target: &'a Target,
        image: &'a Kept,
        wait: Duration,
        log: Log<'a>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Staged> + Send + 'a>> {
        Box::pin(async move {
            self.waits.lock().unwrap().push(wait);
            let away = *self.away.lock().unwrap();
            if let Some(back) = away.filter(|b| *b > Instant::now()) {
                let left = back - Instant::now();
                if left > wait {
                    tokio::time::sleep(wait).await;
                    return Staged::Untouched(format!(
                        "{} answers neither its image nor stock",
                        target.ap
                    ));
                }
                tokio::time::sleep(left).await;
            }
            if image.id.contains("down") {
                return Staged::Untouched(format!(
                    "{} answers neither its image nor stock",
                    target.ap
                ));
            }
            self.staged
                .lock()
                .unwrap()
                .push(format!("{} {}", target.ap, image.id));
            log(format!("staging {} on {}", image.id, target.hostname));
            if image.id.contains("slow") {
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            if image.id.contains("bad") {
                return Staged::Failed("go8.sh failed".into());
            }
            log("staged".into());
            Staged::Done
        })
    }
}

/// A resolver of the names it is given, which counts what it is asked.
#[derive(Default)]
struct FakeDns {
    names: Mutex<HashMap<IpAddr, String>>,
    asked: Mutex<Vec<IpAddr>>,
}

impl Resolve for FakeDns {
    fn reverse(&self, ip: IpAddr) -> Option<String> {
        self.asked.lock().unwrap().push(ip);
        self.names.lock().unwrap().get(&ip).cloned()
    }

    /// Every name it gives resolves back.
    fn forward(&self, name: &str) -> Vec<IpAddr> {
        let names = self.names.lock().unwrap();
        names
            .iter()
            .filter(|(_, n)| *n == name)
            .map(|(ip, _)| *ip)
            .collect()
    }
}

/// A controller in this process, alive as long as the runtime, its files
/// in a directory of its own unless it was given one.
struct Running {
    c: Controller,
    dns: Arc<FakeDns>,
    /// Where its files are.
    dir: PathBuf,
    _rt: Runtime,
    _dir: Option<TestDir>,
}

fn controller(timing: Timing) -> Running {
    let dir = TestDir::new();
    let mut r = controller_in(timing, dir.path());
    r._dir = Some(dir);
    r
}

fn controller_in(timing: Timing, dir: &Path) -> Running {
    managed(timing, dir, 420, Arc::new(FakeStage::default()))
}

/// A controller with its files in `dir`, its gates `gate_secs` long, its
/// images staged by `stage`.
fn managed(timing: Timing, dir: &Path, gate_secs: u64, stage: Arc<FakeStage>) -> Running {
    configured(timing, dir, gate_secs, stage, "")
}

/// The same, with `extra` at the end of its configuration.
fn configured(
    timing: Timing,
    dir: &Path,
    gate_secs: u64,
    stage: Arc<FakeStage>,
    extra: &str,
) -> Running {
    // Two workers are plenty, and a worker per core in every test of eight
    // test processes at once runs into the threads a cgroup allows.
    let rt = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let text = config_text("unused.pem", true, dir, gate_secs) + extra;
    let config = Config::parse(&text).unwrap();
    let dns = Arc::new(FakeDns::default());
    let resolver: Arc<dyn Resolve> = dns.clone();
    let stager: Arc<dyn Stage> = stage;
    let c = rt
        .block_on(start(
            &config,
            &identity(KEY_CONTROLLER),
            timing,
            resolver,
            Some(stager),
        ))
        .unwrap();
    Running {
        c,
        dns,
        dir: dir.to_owned(),
        _rt: rt,
        _dir: None,
    }
}

/// Polls `cond` until it holds.
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// The agent end of the link.
struct Agent {
    conn: ClientConnection,
    sock: TcpStream,
    buf: Vec<u8>,
    /// The blocks each sync the controller sent set, answered.
    syncs: Vec<Vec<[u8; 6]>>,
    /// The rate limits of each sync of them, in order, answered.
    limit_syncs: Vec<Vec<u6e_proto::msg::Limit>>,
    /// The client guards' modes and seeds the controller sent.
    guards: Vec<CtlMsg>,
}

impl Agent {
    /// Dials and completes the client side of the handshake; a refusal by
    /// the controller shows at the first read.
    fn dial(addr: SocketAddr, pem: &str) -> io::Result<Agent> {
        let config = tls::client_config(&identity(pem), identity(KEY_CONTROLLER).public_key());
        let mut sock = TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(WAIT))?;
        let name = ServerName::try_from("controller").unwrap();
        let mut conn = ClientConnection::new(config, name).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)?;
        }
        Ok(Agent {
            conn,
            sock,
            buf: Vec::new(),
            syncs: Vec::new(),
            limit_syncs: Vec::new(),
            guards: Vec::new(),
        })
    }

    /// Dials as an agent of `protocol`: its version frame sent, and the
    /// protocol the controller's states.
    fn versioned(addr: SocketAddr, pem: &str, protocol: u16) -> (Agent, u16) {
        let mut a = Agent::dial(addr, pem).unwrap();
        a.send_bytes(&version::frame(protocol)).unwrap();
        let theirs = version::decode(&a.recv_body().unwrap());
        (a, theirs)
    }

    /// An enrolled AP of this protocol that has said Hello.
    fn hello(addr: SocketAddr, pem: &str, ap: &str) -> Agent {
        Agent::running(addr, pem, ap, "image: test")
    }

    /// An enrolled AP of this protocol running the image of `manifest`,
    /// which has said Hello.
    fn running(addr: SocketAddr, pem: &str, ap: &str, manifest: &str) -> Agent {
        let (mut a, theirs) = Agent::versioned(addr, pem, PROTOCOL);
        assert_eq!(theirs, PROTOCOL);
        a.send(&AgentMsg::Hello(Hello {
            ap: ap.into(),
            manifest: manifest.into(),
            kernel: "6.12".into(),
            hostapd: "2.11".into(),
            agent: "1.0.0".into(),
        }))
        .unwrap();
        a
    }

    fn send(&mut self, msg: &AgentMsg) -> io::Result<()> {
        let mut out = Vec::new();
        write_frame(&mut out, msg)?;
        self.send_bytes(&out)
    }

    /// Asserts the agent is sent nothing but pings, syncs (of the blocks,
    /// of the limits) and the client guards' setup for `wait`.
    fn hears_nothing(&mut self, wait: Duration) {
        self.sock.set_read_timeout(Some(wait)).unwrap();
        let start = Instant::now();
        while start.elapsed() < wait {
            match self.recv() {
                Ok(CtlMsg::Ping(n)) => self.send(&AgentMsg::Pong(n)).unwrap(),
                Ok(CtlMsg::Command(u6e_proto::msg::Command {
                    id,
                    kind: CommandKind::SyncBlocks { .. },
                })) => self.reply(id, true, "synced"),
                Ok(CtlMsg::Command(u6e_proto::msg::Command {
                    id,
                    kind: CommandKind::SyncLimits { limits },
                })) => {
                    self.limit_syncs.push(limits);
                    self.reply(id, true, "synced");
                }
                Ok(msg @ (CtlMsg::Guards(_) | CtlMsg::SeedBindings(_))) => self.guards.push(msg),
                Ok(msg) => panic!("the agent was sent {msg:?}"),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        self.sock.set_read_timeout(Some(WAIT)).unwrap();
    }

    fn send_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(bytes)?;
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        Ok(())
    }

    /// What `take` makes of the frames received, once it makes something.
    fn next<T>(&mut self, take: impl Fn(&[u8]) -> io::Result<Option<(T, usize)>>) -> io::Result<T> {
        loop {
            // Ok: the controller closed, after what it sent with the close.
            let closed = match self.conn.reader().read_to_end(&mut self.buf) {
                Ok(_) => true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => return Err(e),
            };
            if let Some((v, n)) = take(&self.buf)? {
                self.buf.drain(..n);
                return Ok(v);
            }
            if closed || self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// The next message from the controller, pings included.
    fn recv(&mut self) -> io::Result<CtlMsg> {
        self.next(decode_frame)
    }

    /// The body of the next frame from the controller, undecoded.
    fn recv_body(&mut self) -> io::Result<Vec<u8>> {
        self.next(|buf| Ok(frame_body(buf)?.map(|(body, n)| (body.to_vec(), n))))
    }

    /// Asserts that the controller ends the session, and does not merely
    /// keep quiet (the client guards' setup aside, which follows the sync).
    fn ends(&mut self) {
        loop {
            match self.recv_body() {
                Err(e) => return assert_eq!(e.kind(), ErrorKind::UnexpectedEof, "{e}"),
                Ok(body) => match ctl_of(&body) {
                    Some(CtlMsg::Guards(_) | CtlMsg::SeedBindings(_)) => {}
                    Some(CtlMsg::Command(u6e_proto::msg::Command {
                        kind: CommandKind::SyncLimits { .. },
                        ..
                    })) => {}
                    _ => panic!("a frame of {} B, not the end", body.len()),
                },
            }
        }
    }

    /// The next message other than a ping or a sync of the blocks or the
    /// limits, which are answered (each sync's list kept in `syncs` or
    /// `limit_syncs`), or the client guards' setup (kept in `guards`).
    fn expect(&mut self) -> CtlMsg {
        let start = Instant::now();
        loop {
            // Answered pings would otherwise keep a missing message waited for.
            assert!(start.elapsed() < WAIT, "no message from the controller");
            match self.recv().unwrap() {
                CtlMsg::Ping(n) => self.send(&AgentMsg::Pong(n)).unwrap(),
                CtlMsg::Command(c) => match c.kind {
                    CommandKind::SyncBlocks { macs } => {
                        self.syncs.push(macs);
                        self.reply(c.id, true, "synced");
                    }
                    CommandKind::SyncLimits { limits } => {
                        self.limit_syncs.push(limits);
                        self.reply(c.id, true, "synced");
                    }
                    kind => return CtlMsg::Command(u6e_proto::msg::Command { id: c.id, kind }),
                },
                msg @ (CtlMsg::Guards(_) | CtlMsg::SeedBindings(_)) => self.guards.push(msg),
                msg => return msg,
            }
        }
    }

    /// The blocks of the next sync of the blocks.
    fn expect_sync(&mut self) -> Vec<[u8; 6]> {
        if !self.syncs.is_empty() {
            return self.syncs.remove(0);
        }
        loop {
            match self.recv().unwrap() {
                CtlMsg::Ping(n) => self.send(&AgentMsg::Pong(n)).unwrap(),
                CtlMsg::Command(u6e_proto::msg::Command {
                    id,
                    kind: CommandKind::SyncBlocks { macs },
                }) => {
                    self.reply(id, true, "synced");
                    return macs;
                }
                CtlMsg::Command(u6e_proto::msg::Command {
                    id,
                    kind: CommandKind::SyncLimits { limits },
                }) => {
                    self.limit_syncs.push(limits);
                    self.reply(id, true, "synced");
                }
                msg @ (CtlMsg::Guards(_) | CtlMsg::SeedBindings(_)) => self.guards.push(msg),
                other => panic!("{other:?} before the sync of the blocks"),
            }
        }
    }

    /// The next command, which must be `kind`; its id.
    fn expect_command(&mut self, kind: CommandKind) -> u64 {
        match self.expect() {
            CtlMsg::Command(c) if c.kind == kind => c.id,
            other => panic!("{other:?}, not {kind:?}"),
        }
    }

    fn reply(&mut self, id: u64, ok: bool, detail: &str) {
        let detail = detail.into();
        self.send(&AgentMsg::Result(CommandResult { id, ok, detail }))
            .unwrap();
    }
}

fn station(mac: [u8; 6], bss: u16, signal: i8) -> Station {
    Station {
        mac,
        bss,
        signal,
        signal_avg: signal,
        rx_bytes: 123_456,
        tx_bytes: 654_321,
        rx_packets: 100,
        tx_packets: 200,
        tx_retries: 3,
        tx_failed: 1,
        tx_rate_kbps: 72_200,
        rx_rate_kbps: 86_700,
        tx_mcs: 7,
        rx_mcs: 8,
        tx_mode: RateMode::Ht,
        rx_mode: RateMode::Ht,
        tx_airtime_us: 1000,
        rx_airtime_us: 2000,
        connected_s: 60,
        vlan: 42,
        ..Station::default()
    }
}

fn bss(ifname: &str, ssid: &str) -> Bss {
    Bss {
        ifname: ifname.into(),
        bssid: [0x02, 0, 0, 0, 0x10, 0x01],
        ssid: ssid.into(),
        phy: "phy0".into(),
        vlan: 42,
    }
}

fn snapshot(seq: u64, bsss: Vec<Bss>, stations: Vec<Station>) -> Snapshot {
    Snapshot {
        seq,
        uptime_s: 3600,
        load_milli: 250,
        mem_avail_kb: 200_000,
        nss_load_pct: 37,
        temps: vec![Temp {
            zone: "cpu".into(),
            milli_c: 47_500,
        }],
        radios: vec![Radio {
            phy: "phy0".into(),
            band: Band::B5,
            channel: 36,
            width_mhz: 80,
            txpower_mbm: 2300,
            noise_dbm: -95,
            active_ms: 10_000,
            busy_ms: 2500,
            rx_ms: 1000,
            tx_ms: 500,
            up: true,
            max_txpower_dbm: 0,
        }],
        bsss,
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

/// The seq of the AP's snapshot, if it has one.
fn seq_of(r: &Running, ap: &str) -> Option<u64> {
    let state = r.c.state.read();
    state.ap(ap).unwrap().snapshot.as_ref().map(|s| s.seq)
}

/// The body of a GET over HTTP/1.1.
fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        sock,
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    body.to_owned()
}

#[test]
fn controller_drops_delta_without_base() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    // No key frame yet: nothing to apply the delta to.
    a.send(&AgentMsg::Delta(delta(2, 1))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    assert_eq!(seq_of(&r, "ap1"), None);
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());

    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    // Deltas from a base the controller never saw: nothing applied, and one
    // request until the key frame comes.
    a.send(&AgentMsg::Delta(delta(4, 3))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    a.send(&AgentMsg::Delta(delta(5, 4))).unwrap();
    a.send(&AgentMsg::Key(snapshot(6, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("key frame 6", || seq_of(&r, "ap1") == Some(6));
    let _watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });

    // A delta on the key frame applies.
    a.send(&AgentMsg::Delta(delta(7, 6))).unwrap();
    wait_for("delta 7", || seq_of(&r, "ap1") == Some(7));

    // A key frame deltas could not build on is refused, and asked for again.
    let b = vec![bss("wlan0", "Guest")];
    let twice = vec![station(MAC, 0, -50), station(MAC, 0, -50)];
    a.send(&AgentMsg::Key(snapshot(8, b, twice))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    assert_eq!(seq_of(&r, "ap1"), Some(7));
}

#[test]
fn roam_moves_client() {
    let r = controller(Timing::default());
    // From ap2 to ap1, against the order the APs are listed in.
    let mut from = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let mut to = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let on = |ap: &str, bss: &str| {
        let clients = r.c.state.read().clients();
        clients.len() == 1 && clients[0].ap == ap && clients[0].bss == bss
    };
    let s1 = snapshot(
        1,
        vec![bss("wlan5.42", "Guest")],
        vec![station(MAC, 0, -54)],
    );
    from.send(&AgentMsg::Key(s1)).unwrap();
    wait_for("the client on ap2", || on("ap2", "wlan5.42"));

    // ap2 still lists it (its next tick has not come), ap1 has it now.
    let s2 = snapshot(
        1,
        vec![bss("wlan2", "Guest"), bss("wlan6", "Guest")],
        vec![station(MAC, 1, -60)],
    );
    to.send(&AgentMsg::Key(s2)).unwrap();
    wait_for("the client on ap1", || on("ap1", "wlan6"));
    assert_eq!(seq_of(&r, "ap2"), Some(1));

    let body = http_get(r.c.metrics, "/metrics");
    let series: Vec<_> = body
        .lines()
        .filter(|l| l.starts_with("wifi_client_signal_dbm{"))
        .collect();
    assert_eq!(
        series,
        ["wifi_client_signal_dbm{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} -60"]
    );
}

/// A child process killed when the test ends, however it ends.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The controller binary, its log lines, and the addresses it reported.
struct Binary {
    proc: Proc,
    log: Receiver<String>,
    agents: SocketAddr,
    http: SocketAddr,
    metrics: SocketAddr,
}

fn spawn_binary(dir: &TestDir) -> Binary {
    let key = dir.path().join("key.pem");
    fs::write(&key, KEY_CONTROLLER).unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        config_text(key.to_str().unwrap(), false, dir.path(), 420),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_u6e-controller"))
        .arg("--config")
        .arg(&config)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let proc = Proc(child);
    let (tx, log) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let line = wait_line(&log, |l| l.contains("agents on "));
    let addr = |after: &str| -> SocketAddr {
        let rest = line.split_once(after).unwrap().1;
        rest.split(',').next().unwrap().parse().unwrap()
    };
    Binary {
        proc,
        log,
        agents: addr("agents on "),
        http: addr("http on "),
        metrics: addr("metrics on "),
    }
}

/// The first log line that matches.
fn wait_line(log: &Receiver<String>, matches: impl Fn(&str) -> bool) -> String {
    let start = Instant::now();
    loop {
        let left = WAIT.saturating_sub(start.elapsed());
        let line = log.recv_timeout(left).expect("no such log line");
        if matches(&line) {
            return line;
        }
    }
}

/// The flows of `MAC`, each connection `(far end's last byte, bytes sent,
/// bytes received)`, a second old.
fn flows_of(seq: u64, conns: &[(u8, u64, u64)]) -> Flows {
    let top: Vec<Flow> = (conns.iter())
        .map(|&(last, tx, rx)| Flow {
            proto: 6,
            src: IpAddr::from([192, 0, 2, 10]),
            sport: 50_000 + u16::from(last),
            dst: IpAddr::from([198, 51, 100, last]),
            dport: 443,
            tx_bytes: tx,
            rx_bytes: rx,
            tx_packets: 1,
            rx_packets: 1,
            offloaded: true,
            age_s: 1,
            client_is_src: true,
        })
        .collect();
    Flows {
        seq,
        complete: true,
        clients: vec![ClientFlows {
            mac: MAC,
            conns: top.len() as u32,
            offloaded: top.len() as u32,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            top,
        }],
    }
}

/// Stopped (SIGTERM), the controller saves the clients' history and their
/// traffic before it exits, and started again it goes on from them.
#[test]
fn the_history_and_traffic_are_saved_when_the_controller_stops() {
    let dir = TestDir::new();
    let mut b = spawn_binary(&dir);
    let mut a = Agent::hello(b.agents, KEY_AP1, "ap1");
    let s = snapshot(1, vec![bss("wlan5", "Corp")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    let path = "/api/clients/02:00:00:00:00:01/history";
    let sessions = |http| {
        json_get(http, path)["sessions"]
            .as_array()
            .map_or(0, Vec::len)
    };
    wait_for("the client's session", || sessions(b.http) == 1);
    // Its traffic: the volume from the station's counters, its far ends
    // from the flows (the first summary of an AP only where they stand).
    let mut moved = station(MAC, 0, -54);
    (moved.rx_bytes, moved.tx_bytes) = (moved.rx_bytes + 3000, moved.tx_bytes + 90_000);
    a.send(&AgentMsg::Key(snapshot(
        2,
        vec![bss("wlan5", "Corp")],
        vec![moved],
    )))
    .unwrap();
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 100, 1000)])))
        .unwrap();
    a.send(&AgentMsg::Flows(flows_of(
        2,
        &[(1, 600, 61_000), (2, 50, 70)],
    )))
    .unwrap();
    let traffic = |http| {
        let (_, body) = http_request(http, "/api/clients/02:00:00:00:00:01/traffic", ADMIN);
        serde_json::from_str::<Value>(&body).unwrap()
    };
    wait_for("its traffic", || {
        traffic(b.http)["top"]
            .as_array()
            .is_some_and(|t| t.len() == 2)
    });
    let before = traffic(b.http);
    let day = &before["days"][0];
    assert_eq!(
        (day["up"].as_u64(), day["down"].as_u64()),
        (Some(3000), Some(90_000))
    );
    let top = &before["top"][0];
    assert_eq!(
        (top["ip"].as_str(), top["up"].as_u64(), top["down"].as_u64()),
        (Some("198.51.100.1"), Some(500), Some(60_000))
    );
    let pid = libc::pid_t::try_from(b.proc.0.id()).unwrap();
    // SAFETY: a signal to the child this test started and still holds.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    assert!(b.proc.0.wait().unwrap().success());
    for file in ["history", "traffic"] {
        let saved = fs::metadata(dir.path().join(file)).unwrap();
        assert_eq!(saved.permissions().mode() & 0o777, 0o600, "{file}");
    }
    let again = spawn_binary(&dir);
    assert_eq!(sessions(again.http), 1);
    assert_eq!(traffic(again.http), before);
}

#[test]
fn unknown_ap_not_listed() {
    let dir = TestDir::new();
    let b = spawn_binary(&dir);

    // TLS 1.3 completes the client's side first; the refusal shows at the read.
    let mut stranger = Agent::dial(b.agents, KEY_STRANGER).unwrap();
    let local = stranger.sock.local_addr().unwrap();
    let _ = stranger.send(&AgentMsg::Pong(0));
    assert!(stranger.recv().is_err());
    let refused = wait_line(&b.log, |l| {
        l.contains(&format!("{local}: handshake refused"))
    });
    let fp = tls::fingerprint(&identity(KEY_STRANGER).public_key());
    assert!(
        refused.contains(&format!("client key {fp} is not enrolled")),
        "{refused}"
    );

    let body = http_get(b.metrics, "/metrics");
    let up: Vec<_> = body
        .lines()
        .filter(|l| l.starts_with("wifi_ap_up"))
        .collect();
    assert_eq!(up, ["wifi_ap_up{ap=\"ap1\"} 0"]);

    // The enrolled AP is still served.
    let mut a = Agent::hello(b.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_line(&b.log, |l| l.contains("ap1 up from"));
    wait_for("ap1 up in the metrics", || {
        http_get(b.metrics, "/metrics").contains("wifi_ap_up{ap=\"ap1\"} 1\n")
    });
}

#[test]
fn watchers_set_tick() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("ap1 up", || r.c.state.read().ap("ap1").unwrap().is_up());

    let watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    // A second watcher changes nothing; the last one to leave does.
    let second = r.c.state.watch("ap1").unwrap();
    drop(watching);
    // A gap's WantKey comes next, not a tick for the watcher still there.
    a.send(&AgentMsg::Delta(delta(2, 1))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    drop(second);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });
    assert_eq!(r.c.state.read().watchers("ap1"), 0);

    // An AP that connects while watched hears so right after its Hello.
    let _watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut again = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(again.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
}

#[test]
fn second_connection_replaces_first() {
    let r = controller(Timing::default());
    let mut first = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    first
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("first key frame", || seq_of(&r, "ap1") == Some(1));
    assert!(first.expect_sync().is_empty());

    let mut second = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    // The first connection is closed, whatever it still sends.
    loop {
        match first.recv() {
            Ok(CtlMsg::Ping(_) | CtlMsg::Guards(_) | CtlMsg::SeedBindings(_)) => {}
            Ok(CtlMsg::Command(u6e_proto::msg::Command {
                kind: CommandKind::SyncLimits { .. },
                ..
            })) => {}
            Ok(other) => panic!("unexpected {other:?}"),
            Err(_) => break,
        }
    }
    assert_eq!(seq_of(&r, "ap1"), None, "the old snapshot is gone");
    second
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("second key frame", || seq_of(&r, "ap1") == Some(1));
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());
}

#[test]
fn silent_agent_dropped() {
    let timing = Timing {
        ping: Duration::from_millis(200),
        silence: Duration::from_millis(1500),
        ..Timing::default()
    };
    let r = controller(timing);
    let up = |ap: &str| r.c.state.read().ap(ap).unwrap().is_up();

    // ap2 answers every ping; ap1 never says a word after its Hello.
    let mut talker = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let mut mute = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("both up", || up("ap1") && up("ap2"));
    let start = Instant::now();
    let mut pings = 0;
    while start.elapsed() < Duration::from_secs(3) {
        match talker.recv().unwrap() {
            CtlMsg::Ping(n) => {
                pings += 1;
                talker.send(&AgentMsg::Pong(n)).unwrap();
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(pings >= 10, "{pings} pings in 3 s");
    assert!(up("ap2"));
    assert!(!up("ap1"));
    // The mute agent's connection was closed after its pings went unanswered.
    while let Ok(msg) = mute.recv() {
        assert!(matches!(msg, CtlMsg::Ping(_)), "{msg:?}");
    }
}

#[test]
fn metrics_exposition() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5.42", "Guest"), bss("wlan6", "say \"hi\" \\o/")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    let crash = EventKind::FwCrash { phy: "phy0".into() };
    a.send(&AgentMsg::Event(Event {
        at_ms: 5,
        kind: crash,
    }))
    .unwrap();
    wait_for("the crash", || {
        r.c.state.read().ap("ap1").unwrap().events.len() == 1
    });

    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_client_signal_dbm{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} -54",
        "wifi_client_rx_bytes_total{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} 123456",
        "wifi_client_tx_rate_bps{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} 72200000",
        "wifi_ap_up{ap=\"ap1\"} 1",
        "wifi_ap_up{ap=\"ap2\"} 0",
        "wifi_ap_uptime_seconds{ap=\"ap1\"} 3600",
        "wifi_ap_mem_available_bytes{ap=\"ap1\"} 204800000",
        "wifi_ap_nss_load_ratio{ap=\"ap1\"} 0.37",
        "wifi_temperature_celsius{ap=\"ap1\",zone=\"cpu\"} 47.5",
        "wifi_radio_up{ap=\"ap1\",phy=\"phy0\",band=\"5\"} 1",
        "wifi_radio_channel{ap=\"ap1\",phy=\"phy0\"} 36",
        "wifi_radio_txpower_dbm{ap=\"ap1\",phy=\"phy0\"} 23",
        "wifi_radio_noise_dbm{ap=\"ap1\",phy=\"phy0\"} -95",
        "wifi_radio_busy_seconds_total{ap=\"ap1\",phy=\"phy0\"} 2.5",
        "wifi_bss_stations{ap=\"ap1\",bss=\"wlan5.42\",ssid=\"Guest\"} 1",
        "wifi_bss_stations{ap=\"ap1\",bss=\"wlan6\",ssid=\"say \\\"hi\\\" \\\\o/\"} 0",
        "wifi_firmware_crashes_total{ap=\"ap1\",phy=\"phy0\"} 1",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(body.contains("\nwifi_agent_last_seen_timestamp_seconds{ap=\"ap1\"} 1"));
    for line in [
        format!("wifi_controller_protocol {PROTOCOL}"),
        format!("wifi_agent_protocol{{ap=\"ap1\"}} {PROTOCOL}"),
        "wifi_agent_compatible{ap=\"ap1\"} 1".to_owned(),
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    // ap2 has never dialed in: no protocol to tell.
    assert!(!body.contains("wifi_agent_protocol{ap=\"ap2\"}"), "{body}");
    assert!(promtool_accepts(&body));

    // A client that leaves takes its series with it.
    a.send(&AgentMsg::Delta(SnapshotDelta {
        removed: vec![MAC],
        ..delta(2, 1)
    }))
    .unwrap();
    wait_for("delta 2", || seq_of(&r, "ap1") == Some(2));
    let body = http_get(r.c.metrics, "/metrics");
    assert!(!body.contains("02:00:00:00:00:01"), "{body}");
    assert!(body.contains("wifi_bss_stations{ap=\"ap1\",bss=\"wlan5.42\",ssid=\"Guest\"} 0\n"));
    assert!(promtool_accepts(&body));
}

/// Whether `promtool check metrics` passes the exposition, lint included;
/// true with a note when promtool is not installed.
fn promtool_accepts(body: &str) -> bool {
    let child = Command::new("promtool")
        .args(["check", "metrics"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("note: promtool not installed; the exposition check is skipped");
            return true;
        }
        Err(e) => panic!("promtool: {e}"),
    };
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    if !out.status.success() {
        eprintln!(
            "promtool: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    out.status.success()
}

#[test]
fn rx_bytes_are_counted() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));
    let at_key = r.c.state.read().ap("ap1").unwrap().rx_bytes();
    // The handshake alone is over a kilobyte (ML-KEM's share).
    assert!(at_key > 1000, "{at_key}");
    a.send(&AgentMsg::Pong(1)).unwrap();
    wait_for("the pong's bytes", || {
        r.c.state.read().ap("ap1").unwrap().rx_bytes() > at_key
    });
}

/// A GET over HTTP/1.1 with extra header lines: the status line and headers
/// (lowercased), and the body.
fn http_request(addr: SocketAddr, path: &str, headers: &str) -> (String, String) {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        sock,
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{headers}\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    (head.to_lowercase(), body.to_owned())
}

fn json_get(addr: SocketAddr, path: &str) -> Value {
    serde_json::from_str(&http_get(addr, path)).unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(str::trim)
}

#[test]
fn api_aps_lists_connected() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "ssid-a")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));

    let aps = json_get(r.c.http, "/api/aps");
    let ap1 = &aps["ap1"];
    assert_eq!(ap1["up"], true);
    assert_eq!(ap1["image"], "test");
    assert_eq!(ap1["agent"], "1.0.0");
    assert_eq!(ap1["uptime"], 3600);
    assert_eq!(ap1["nss"], 37);
    assert_eq!(ap1["temps"]["cpu"], 47.5);
    let radio = &ap1["radios"]["phy0"];
    assert_eq!(radio["band"], "5");
    assert_eq!(
        (&radio["channel"], &radio["width"]),
        (&json!(36), &json!(80))
    );
    assert_eq!(radio["txpower"], 23.0);
    assert_eq!(radio["clients"], 1);
    assert_eq!(ap1["bsss"]["wlan5"]["ssid"], "ssid-a");
    // Known but never connected: only that it is down.
    assert_eq!(aps["ap2"], json!({"up": false}));

    let clients = json_get(r.c.http, "/api/clients");
    let c = &clients["02:00:00:00:00:01"];
    assert_eq!((&c["ap"], &c["ssid"]), (&json!("ap1"), &json!("ssid-a")));
    assert_eq!((&c["band"], &c["signal"]), (&json!("5"), &json!(-54)));
    assert_eq!(c["tx"], json!({"mbps": 72.2, "mode": "HT", "mcs": 7}));

    let at = now_ms();
    a.send(&AgentMsg::Event(Event {
        at_ms: at,
        kind: EventKind::Assoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    a.send(&AgentMsg::Event(Event {
        at_ms: at + 1,
        kind: EventKind::RadioUp { phy: "phy0".into() },
    }))
    .unwrap();
    wait_for("the events", || {
        r.c.state.read().ap("ap1").unwrap().events.len() == 2
    });
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let assoc = json!({"ap": "ap1", "at": at, "kind": "assoc", "mac": "02:00:00:00:00:01",
        "bss": "wlan5", "ssid": "ssid-a", "band": "5"});
    let up = json!({"ap": "ap1", "at": at + 1, "kind": "radio-up", "phy": "phy0", "band": "5"});
    assert_eq!(events, json!([assoc, up]));
    assert_eq!(json_get(r.c.http, "/api/events"), json!([assoc, up]));
    assert_eq!(json_get(r.c.http, "/api/events?ap=ap2"), json!([]));
    // Its link gone, its events still read as they did.
    drop(a);
    wait_for("ap1 down", || !r.c.state.read().ap("ap1").unwrap().is_up());
    assert_eq!(json_get(r.c.http, "/api/events"), json!([assoc, up]));
}

#[test]
fn assets_served_with_cache_headers() {
    let r = controller(Timing::default());
    let (head, page) = http_request(r.c.http, "/", "");
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    assert!(header(&head, "content-security-policy").is_some());
    let page_tag = header(&head, "etag").unwrap().to_owned();
    let (head, _) = http_request(r.c.http, "/", &format!("If-None-Match: {page_tag}\r\n"));
    assert!(head.starts_with("http/1.1 304"), "{head}");

    // The page points at the files under their version.
    let at = page.find("/assets/").unwrap() + "/assets/".len();
    let version = page[at..].split('/').next().unwrap();
    assert_eq!(version.len(), 12, "{page}");
    let app = include_bytes!("../ui/app.js");
    let mut h = DefaultHasher::new();
    h.write(app);
    let tag = format!("\"{:016x}\"", h.finish());

    let path = format!("/assets/{version}/app.js");
    let (head, body) = http_request(r.c.http, &path, "");
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert_eq!(body.as_bytes(), app);
    assert_eq!(header(&head, "etag"), Some(tag.as_str()));
    assert_eq!(
        header(&head, "content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        header(&head, "cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    let (head, body) = http_request(r.c.http, &path, &format!("If-None-Match: {tag}\r\n"));
    assert!(head.starts_with("http/1.1 304"), "{head}");
    assert!(body.is_empty());

    // Without the version, the same file is revalidated each time.
    let (head, _) = http_request(r.c.http, "/assets/app.js", "");
    assert_eq!(header(&head, "etag"), Some(tag.as_str()));
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    for missing in [
        "/assets/nope.js",
        "/assets/0123456789ab/app.js",
        "/assets/../Cargo.toml",
    ] {
        let (head, _) = http_request(r.c.http, missing, "");
        assert!(head.starts_with("http/1.1 404"), "{missing}: {head}");
    }
}

#[test]
fn the_operators_brand_and_theme_are_served_with_the_page() {
    let r = controller(Timing::default());
    let (_, page) = http_request(r.c.http, "/", "");
    assert!(page.contains("<span>Wi-Fi</span>"), "{page}");
    assert!(!page.contains("/theme/"), "{page}");
    let (head, _) = http_request(r.c.http, "/theme/theme.css", "");
    assert!(head.starts_with("http/1.1 404"), "{head}");

    let dir = TestDir::new();
    let theme = dir.path().join("theme");
    fs::create_dir_all(theme.join("fonts")).unwrap();
    fs::write(theme.join("theme.css"), ":root { --accent: #123456; }").unwrap();
    fs::write(theme.join("fonts/sans.woff2"), "wOF2").unwrap();
    let extra = format!(
        "[ui]\nbrand = \"Example <Org>\"\ntheme = \"{}\"\n",
        theme.display()
    );
    let r = configured(
        Timing::default(),
        dir.path(),
        420,
        Arc::new(FakeStage::default()),
        &extra,
    );
    let (head, page) = http_request(r.c.http, "/", "");
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(
        header(&head, "content-security-policy").is_some_and(|c| c.contains("font-src 'self'"))
    );
    assert!(
        page.contains("<title>Example &lt;Org&gt; Wi-Fi controller</title>"),
        "{page}"
    );
    assert!(page.contains("<span class=\"brand-name\">Example &lt;Org&gt;</span> Wi-Fi"));
    // After the built-in stylesheet, so its tokens win.
    let builtin = page.find("/style.css").unwrap();
    let themed = page.find("href=\"/theme/theme.css\"").unwrap();
    assert!(builtin < themed, "{page}");

    let (head, body) = http_request(r.c.http, "/theme/theme.css", "");
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert_eq!(
        header(&head, "content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    assert_eq!(body, ":root { --accent: #123456; }");
    let tag = header(&head, "etag").unwrap().to_owned();
    let (head, _) = http_request(
        r.c.http,
        "/theme/theme.css",
        &format!("If-None-Match: {tag}\r\n"),
    );
    assert!(head.starts_with("http/1.1 304"), "{head}");
    let (head, _) = http_request(r.c.http, "/theme/fonts/sans.woff2", "");
    assert_eq!(header(&head, "content-type"), Some("font/woff2"));
    for missing in [
        "/theme/../config.toml",
        "/theme/%2e%2e/theme/theme.css",
        "/theme/fonts",
        "/theme/nope.css",
    ] {
        let (head, _) = http_request(r.c.http, missing, "");
        assert!(head.starts_with("http/1.1 404"), "{missing}: {head}");
    }
}

/// The quoted import specifiers of a module (`from './x.js'`).
fn imports(module: &str) -> Vec<String> {
    let after = module.split("from '").skip(1);
    after
        .map(|s| s.split('\'').next().unwrap().to_owned())
        .collect()
}

/// `spec` relative to the directory `dir` of the module importing it.
fn resolve(dir: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').collect();
    for p in spec.split('/') {
        match p {
            "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// Every file under `dir`, by its path from `root`.
fn files_under(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap();
            out.insert(rel.to_str().unwrap().replace('\\', "/"));
        }
    }
}

/// Every file of the UI is served, reached as a browser reaches it: from the
/// page's links, then from each module's imports; and none is left out, so a
/// file added to `ui/` but not to the embedded list fails here.
#[test]
fn every_ui_file_is_served() {
    let r = controller(Timing::default());
    let (_, page) = http_request(r.c.http, "/", "");
    let links = page
        .split(['"', '\''])
        .filter(|s| s.starts_with("/assets/"));
    let mut todo: Vec<String> = links.map(str::to_owned).collect();
    assert!(!todo.is_empty(), "{page}");
    let mut served = BTreeSet::new();
    while let Some(path) = todo.pop() {
        if !served.insert(path.clone()) {
            continue;
        }
        let (head, body) = http_request(r.c.http, &path, "");
        assert!(head.starts_with("http/1.1 200"), "{path}: {head}");
        if path.ends_with(".js") {
            let dir = &path[..path.rfind('/').unwrap()];
            todo.extend(imports(&body).iter().map(|s| resolve(dir, s)));
        }
    }
    let version = page
        .split("/assets/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let prefix = format!("/assets/{version}/");
    let served: BTreeSet<String> = served
        .iter()
        .map(|p| p.strip_prefix(&prefix).unwrap_or(p).to_owned())
        .collect();
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut on_disk = BTreeSet::new();
    files_under(&ui, &ui, &mut on_disk);
    on_disk.remove("index.html");
    assert_eq!(served, on_disk);
}

/// A WebSocket client of the web listener.
struct Ui(tungstenite::WebSocket<TcpStream>);

impl Ui {
    fn open(addr: SocketAddr, headers: &[(&'static str, &str)]) -> Result<Ui, tungstenite::Error> {
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(WAIT)).unwrap();
        let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
        for (k, v) in headers {
            req.headers_mut().insert(*k, v.parse().unwrap());
        }
        match tungstenite::client(req, sock) {
            Ok((ws, _)) => Ok(Ui(ws)),
            Err(HandshakeError::Failure(e)) => Err(e),
            Err(HandshakeError::Interrupted(_)) => unreachable!("a blocking socket"),
        }
    }

    fn subscribe(addr: SocketAddr, aps: Value) -> Ui {
        let mut ui = Ui::open(addr, &[]).unwrap();
        ui.send(&json!({ "subscribe": aps }));
        ui
    }

    fn send(&mut self, v: &Value) {
        self.0.send(Message::text(v.to_string())).unwrap();
    }

    fn recv(&mut self) -> Value {
        loop {
            match self.0.read().unwrap() {
                Message::Text(t) => return serde_json::from_str(&t).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

#[test]
fn ws_subscribe_counts_watcher() {
    let r = controller(Timing::default());
    let watchers = |ap: &str| r.c.state.read().watchers(ap);
    let mut one = Ui::subscribe(r.c.http, json!(["ap1", "ap9"]));
    assert_eq!(one.recv()["key"]["aps"], json!({"ap1": {"up": false}}));
    assert_eq!((watchers("ap1"), watchers("ap2")), (1, 0));
    let mut all = Ui::subscribe(r.c.http, json!("*"));
    assert_eq!(all.recv()["key"]["aps"].as_object().unwrap().len(), 2);
    assert_eq!((watchers("ap1"), watchers("ap2")), (2, 1));

    // The agent hears it is watched as soon as it connects.
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    drop(one);
    wait_for("the first socket's watch to end", || watchers("ap1") == 1);
    drop(all);
    wait_for("every watch to end", || {
        watchers("ap1") + watchers("ap2") == 0
    });
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });

    // A socket that never says what it watches watches nothing.
    let _silent = Ui::open(r.c.http, &[]).unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(watchers("ap1"), 0);
}

#[test]
fn ws_sends_only_what_changed() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "ssid-a")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));

    let user = [("x-forwarded-preferred-username", "alice")];
    let mut ui = Ui::open(r.c.http, &user).unwrap();
    ui.send(&json!({"subscribe": ["ap1"]}));
    let key = ui.recv();
    assert_eq!(key["user"], "alice");
    let client = &key["key"]["clients"]["02:00:00:00:00:01"];
    assert_eq!(client["signal"], -54);
    // One snapshot: nothing to work rates out from yet.
    assert!(client.get("down").is_none(), "{client}");

    let uptime_up = || FieldDelta {
        mask: 1,
        vals: vec![1],
    };
    a.send(&AgentMsg::Delta(SnapshotDelta {
        scalars: uptime_up(),
        ..delta(2, 1)
    }))
    .unwrap();
    let patch = ui.recv();
    let p = &patch["patch"];
    assert_eq!(p["aps"]["ap1"]["uptime"], 3601, "{patch}");
    // The second snapshot gives the counters a base: rates appear.
    assert_eq!(p["clients"]["02:00:00:00:00:01"]["down"], 0, "{patch}");
    // The radio's survey clock stood still: no utilization to tell.
    assert!(p["aps"]["ap1"].get("radios").is_none(), "{patch}");

    // The same update again sends nothing: what comes next is the next change.
    a.send(&AgentMsg::Delta(delta(3, 2))).unwrap();
    wait_for("delta 3", || seq_of(&r, "ap1") == Some(3));
    a.send(&AgentMsg::Delta(SnapshotDelta {
        scalars: uptime_up(),
        ..delta(4, 3)
    }))
    .unwrap();
    assert_eq!(
        ui.recv(),
        json!({"patch": {"aps": {"ap1": {"uptime": 3602}}}})
    );

    // Events come as they happen; a client leaving is a null where it was.
    a.send(&AgentMsg::Event(Event {
        at_ms: 9,
        kind: EventKind::Disassoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    let ev = ui.recv();
    assert_eq!(
        (&ev["events"][0]["kind"], &ev["events"][0]["ssid"]),
        (&json!("disassoc"), &json!("ssid-a")),
        "{ev}"
    );
    a.send(&AgentMsg::Delta(SnapshotDelta {
        removed: vec![MAC],
        ..delta(5, 4)
    }))
    .unwrap();
    let patch = ui.recv();
    assert_eq!(
        patch["patch"]["clients"],
        json!({"02:00:00:00:00:01": null})
    );

    // An AP going down takes its radios with it and says when it was seen.
    drop(a);
    let patch = ui.recv();
    let ap1 = &patch["patch"]["aps"]["ap1"];
    assert_eq!(ap1["up"], false, "{patch}");
    assert_eq!(ap1["radios"], Value::Null, "{patch}");
    assert!(ap1["seen"].is_u64(), "{patch}");
}

#[test]
fn a_ui_socket_is_served_for_its_session_then_closed_to_connect_again() {
    let session = Duration::from_millis(500);
    let r = controller(Timing {
        ui_session: session,
        ..Timing::default()
    });
    let at = Instant::now();
    let mut ui = Ui::open(r.c.http, &ADMIN_PAGE).unwrap();
    ui.send(&json!({"subscribe": "*"}));
    assert!(ui.recv()["key"].is_object());
    let close = loop {
        match ui.0.read() {
            Ok(Message::Close(f)) => break f,
            Ok(_) => continue,
            Err(e) => panic!("no close: {e}"),
        }
    };
    assert_eq!(close.map(|f| u16::from(f.code)), Some(1001), "going away");
    assert!(at.elapsed() >= session);
    // The page connects again, its groups judged again.
    let mut again = Ui::open(r.c.http, &ADMIN_PAGE[..2]).unwrap();
    again.send(&json!({"subscribe": "*"}));
    assert!(again.recv()["key"].get("captures").is_none());
}

#[test]
fn ws_refuses_another_sites_page() {
    let r = controller(Timing::default());
    let refused = Ui::open(r.c.http, &[("origin", "https://elsewhere.example")]);
    match refused {
        Err(tungstenite::Error::Http(resp)) => assert_eq!(resp.status(), 403),
        other => panic!("{:?}", other.map(|_| ())),
    }
    let origin = format!("http://{}", r.c.http);
    let mut ok = Ui::open(r.c.http, &[("origin", &origin)]).unwrap();
    ok.send(&json!({"subscribe": "*"}));
    assert!(ok.recv()["key"].is_object());
}

/// The second frame of the agent whose first is [`HELLO_V0`]: a key frame
/// whose stations have no rate modes, as that agent wrote it.
const KEY_V0: &str = "640000000101901cfa01c09a0c25010363707598e605010470687930012450f823a1904ec413e807f403010105776c616e3002000000100105477565737404706879302a0102000000000100cacac0c407f1f72764c801030188b404aca5050708e807d00f003c2a";

/// What the log says of `ap` until it has been quiet for a while.
fn lines_of(log: &Receiver<String>, ap: &str) -> Vec<String> {
    let quiet = Duration::from_millis(500);
    std::iter::from_fn(|| log.recv_timeout(quiet).ok())
        .filter(|l| l.contains(ap))
        .collect()
}

#[test]
fn an_unversioned_agent_is_turned_away_once() {
    let dir = TestDir::new();
    let b = spawn_binary(&dir);
    let opening = [HELLO_V0, KEY_V0]
        .map(|h| mac::unhex_all(h).unwrap())
        .concat();
    // An old agent redials after each session; every one is turned away.
    for _ in 0..5 {
        let mut a = Agent::dial(b.agents, KEY_AP1).unwrap();
        a.send_bytes(&opening).unwrap();
        // The controller's version frame, which such an agent fails to read.
        assert_eq!(version::decode(&a.recv_body().unwrap()), PROTOCOL);
        a.ends();
    }
    let lines = lines_of(&b.log, "ap1");
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(
        lines[0].contains(&format!("protocol 0, this controller {PROTOCOL}")),
        "{}",
        lines[0]
    );

    let body = http_get(b.metrics, "/metrics");
    for line in [
        "wifi_ap_up{ap=\"ap1\"} 0".to_owned(),
        "wifi_agent_protocol{ap=\"ap1\"} 0".to_owned(),
        "wifi_agent_compatible{ap=\"ap1\"} 0".to_owned(),
        format!("wifi_controller_protocol {PROTOCOL}"),
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
    let ap1 = &json_get(b.http, "/api/aps")["ap1"];
    assert_eq!(ap1["up"], false);
    assert_eq!(ap1["mismatch"], json!({"ap": 0, "controller": PROTOCOL}));
}

/// An agent of protocol 1, from before flows and commands, would misread the
/// commands this controller sends: its version frame turns it away.
#[test]
fn a_protocol_1_agent_is_turned_away() {
    let r = controller(Timing::default());
    for _ in 0..3 {
        let (mut a, theirs) = Agent::versioned(r.c.agents, KEY_AP1, 1);
        assert_eq!(theirs, PROTOCOL);
        a.ends();
    }
    let ap1 = &json_get(r.c.http, "/api/aps")["ap1"];
    assert_eq!(ap1["up"], false);
    assert_eq!(ap1["mismatch"], json!({"ap": 1, "controller": PROTOCOL}));
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_agent_protocol{ap=\"ap1\"} 1",
        "wifi_agent_compatible{ap=\"ap1\"} 0",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
}

#[test]
fn an_agent_of_another_protocol_is_turned_away() {
    let r = controller(Timing::default());
    let up = |ap: &str| r.c.state.read().ap(ap).unwrap().is_up();
    let newer = PROTOCOL + 1;
    for _ in 0..3 {
        let (mut a, theirs) = Agent::versioned(r.c.agents, KEY_AP1, newer);
        assert_eq!(theirs, PROTOCOL);
        a.ends();
    }
    let ap1 = &json_get(r.c.http, "/api/aps")["ap1"];
    assert_eq!(ap1["up"], false);
    assert_eq!(
        ap1["mismatch"],
        json!({"ap": newer, "controller": PROTOCOL})
    );
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        format!("wifi_agent_protocol{{ap=\"ap1\"}} {newer}"),
        "wifi_agent_compatible{ap=\"ap1\"} 0".to_owned(),
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }

    // Updated to this protocol, it is served again.
    let _a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("ap1 up", || up("ap1"));
    let ap1 = &json_get(r.c.http, "/api/aps")["ap1"];
    assert!(ap1.get("mismatch").is_none(), "{ap1}");
    let body = http_get(r.c.metrics, "/metrics");
    assert!(
        body.contains("wifi_agent_compatible{ap=\"ap1\"} 1\n"),
        "{body}"
    );

    // An AP that comes back with another protocol ends the session it held.
    let mut old = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    wait_for("ap2 up", || up("ap2"));
    let (mut a, _) = Agent::versioned(r.c.agents, KEY_AP2, newer);
    a.ends();
    assert!(!up("ap2"));
    while let Ok(msg) = old.recv() {
        assert!(matches!(msg, CtlMsg::Ping(_)), "{msg:?}");
    }
}

/// A request over HTTP/1.1: the status line and headers (lowercased), and
/// the body.
fn http_send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> (String, String) {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        sock,
        "{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{headers}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    sock.read_to_string(&mut resp).unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    (head.to_lowercase(), body.to_owned())
}

/// The status and JSON body of an action.
fn post(addr: SocketAddr, path: &str, headers: &str, body: &str) -> (u16, Value) {
    let (head, body) = http_send(addr, "POST", path, headers, body);
    let status = head[9..12].parse().unwrap();
    (status, serde_json::from_str(&body).unwrap())
}

const CLIENT: &str = "/api/clients/02:00:00:00:00:01";

/// An AP of `name` up with `MAC` on its one BSS, its blocks synced (and
/// checked to be `blocked`).
fn ap_with_client(r: &Running, pem: &str, name: &str, blocked: &[[u8; 6]]) -> Agent {
    let mut a = Agent::hello(r.c.agents, pem, name);
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    assert_eq!(a.expect_sync(), blocked);
    a
}

/// The lines of the metrics that start with `prefix`.
fn metrics_of(r: &Running, prefix: &str) -> Vec<String> {
    let body = http_get(r.c.metrics, "/metrics");
    let lines = body.lines().filter(|l| l.starts_with(prefix));
    lines.map(str::to_owned).collect()
}

#[test]
fn actions_refuse_cross_site() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let kick = format!("{CLIENT}/kick");
    let origin = "Origin: https://wifi.example.org\r\n";
    let json = "Content-Type: application/json\r\n";
    for headers in [
        // A form or a plain-text body: what another site's page can send
        // without asking first.
        format!("{origin}Content-Type: text/plain\r\n"),
        format!("{origin}Content-Type: application/x-www-form-urlencoded\r\n"),
        origin.to_owned(),
        // Another site, or one that hides where it is.
        format!("{json}Origin: https://elsewhere.example\r\n"),
        format!("{json}Origin: null\r\n"),
        json.to_owned(),
    ] {
        let (status, body) = post(r.c.http, &kick, &format!("{headers}{ADMIN}"), "{}");
        assert_eq!(
            (status, body),
            (403, json!({"error": "cross-site"})),
            "{headers}"
        );
    }
    // Refused before the group is looked at.
    let (status, body) = post(r.c.http, &kick, "", "{}");
    assert_eq!((status, body), (403, json!({"error": "cross-site"})));

    // Nothing reached the AP: the next command is the one allowed.
    let t = thread::spawn(move || post(r.c.http, &kick, &format!("{SAME_SITE}{ADMIN}"), "{}"));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan5: OK");
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(r.c.state.read().actions.len(), 1);
}

#[test]
fn actions_require_wifi_admins() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let kick = format!("{CLIENT}/kick");
    let user = "X-Forwarded-Preferred-Username: bob\r\n";
    for groups in [
        // No groups at all: the proxy sends no header.
        "",
        "X-Auth-Request-Groups: staff,wifi-admins-old\r\n",
        "X-Auth-Request-Groups: \r\n",
        // Another proxy's spelling is never read.
        "X-Forwarded-Groups: wifi-admins\r\n",
    ] {
        let (status, body) = post(r.c.http, &kick, &format!("{SAME_SITE}{user}{groups}"), "{}");
        assert_eq!(
            (status, body),
            (403, json!({"error": "not an admin"})),
            "{groups}"
        );
    }
    for path in ["block", "unblock", "steer"] {
        let p = format!("{CLIENT}/{path}");
        let (status, _) = post(
            r.c.http,
            &p,
            SAME_SITE,
            "{\"target_bssid\":\"02:00:00:00:10:02\"}",
        );
        assert_eq!(status, 403, "{path}");
    }
    assert!(r.c.state.read().blocked.is_empty());
    assert!(r.c.state.read().actions.is_empty());
    let me = |headers: &str| {
        let (_, body) = http_send(r.c.http, "GET", "/api/me", headers, "");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    assert_eq!(me(user), json!({"user": "bob", "admin": false}));
    assert_eq!(me(ADMIN), json!({"user": "alice", "admin": true}));
    assert_eq!(me(""), json!({"user": null, "admin": false}));

    // An admin's kick reaches the AP the client is on, and is an event.
    let t = thread::spawn(move || post(r.c.http, &kick, &format!("{SAME_SITE}{ADMIN}"), "{}"));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan5: OK");
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ap": "ap1", "ok": true, "detail": "wlan5: OK"})
    );
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let ev = events.as_array().unwrap().last().unwrap().clone();
    let at = ev["at"].clone();
    assert!(at.is_u64(), "{ev}");
    assert_eq!(
        ev,
        json!({"at": at, "kind": "action", "action": "kick", "user": "alice",
            "mac": "02:00:00:00:00:01", "ap": "ap1", "ok": true, "detail": "wlan5: OK"})
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"kick\""),
        [
            "wifi_actions_total{action=\"kick\",result=\"ok\"} 1",
            "wifi_actions_total{action=\"kick\",result=\"failed\"} 0",
            "wifi_actions_total{action=\"kick\",result=\"timeout\"} 0",
        ]
    );

    // A client on no AP is refused, and that is an event too.
    let (status, body) = post(
        r.c.http,
        "/api/clients/02:00:00:00:00:99/kick",
        &format!("{SAME_SITE}{ADMIN}"),
        "{}",
    );
    assert_eq!((status, body), (404, json!({"error": "not associated"})));
    let (status, _) = post(
        r.c.http,
        "/api/clients/nope/kick",
        &format!("{SAME_SITE}{ADMIN}"),
        "",
    );
    assert_eq!(status, 400);
}

/// The limits an AP is given: each target and its rates.
fn given(limits: &[u6e_proto::msg::Limit]) -> Vec<(String, Option<u32>, Option<u32>)> {
    use u6e_proto::msg::LimitTarget;
    let name = |t: &LimitTarget| match t {
        LimitTarget::Client(m) => mac::format(*m),
        LimitTarget::Ssid(s) => format!("ssid:{s}"),
    };
    let one = |l: &u6e_proto::msg::Limit| (name(&l.target), l.rate.down_kbit, l.rate.up_kbit);
    limits.iter().map(one).collect()
}

#[test]
fn rate_limits_are_kept_given_to_every_ap_and_shown() {
    use u6e_proto::msg::{LimitState, LimitStatus, LimitTarget};
    let dir = TestDir::new();
    let site = "\n[limits]\nssids = [{ ssid = \"Guest\", down_kbit = 50000 }]\n";
    let r = configured(
        Timing::default(),
        dir.path(),
        420,
        Arc::new(FakeStage::default()),
        site,
    );
    let admin = format!("{SAME_SITE}{ADMIN}");
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    a.hears_nothing(Duration::from_millis(300));
    let guest = ("ssid:Guest".to_owned(), Some(50_000), None);
    assert_eq!(
        a.limit_syncs.iter().map(|l| given(l)).collect::<Vec<_>>(),
        [vec![guest.clone()]]
    );

    // A client's limit: saved, given to the AP, answered with its result.
    let limit = format!("{CLIENT}/limit");
    let t = {
        let (admin, limit) = (admin.clone(), limit.clone());
        thread::spawn(move || {
            post(
                r.c.http,
                &limit,
                &admin,
                r#"{"down_kbit": 20000, "up_kbit": null}"#,
            )
        })
    };
    wait_for("the AP given the new set", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 2
    });
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["ok"], true);
    let client = ("02:00:00:00:00:01".to_owned(), Some(20_000), None);
    assert_eq!(given(&a.limit_syncs[1]), [guest.clone(), client.clone()]);
    let saved: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("policy.json")).unwrap()).unwrap();
    assert_eq!(
        saved["limits"],
        json!({"clients": {"02:00:00:00:00:01": {"down_kbit": 20000, "up_kbit": null}}})
    );

    // How it stands on the AP, as the AP says.
    let state = LimitState {
        target: LimitTarget::Client(MAC),
        status: LimitStatus::Enforced,
        detail: "download on wlan5".into(),
        down_bytes: 1234,
        up_bytes: 0,
    };
    a.send(&AgentMsg::Limits(vec![state])).unwrap();
    wait_for("the AP's states", || {
        let v: Value = serde_json::from_str(&http_get(r.c.http, "/api/limits")).unwrap();
        v["states"]["ap1"]["02:00:00:00:00:01"]["status"] == "enforced"
    });
    let v: Value = serde_json::from_str(&http_get(r.c.http, "/api/limits")).unwrap();
    assert_eq!(
        v["site"],
        json!({"Guest": {"down_kbit": 50000, "up_kbit": null}})
    );
    assert!(
        metrics_of(&r, "wifi_limits{")
            .contains(&"wifi_limits{ap=\"ap1\",status=\"enforced\"} 1".to_owned())
    );

    // An admin's SSID limit overrides the site file's; cleared, it is back.
    let ssid = |body: &'static str| {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/ssids/limit", &admin, body))
    };
    let t = ssid(r#"{"ssid": "Guest", "down_kbit": 10000, "up_kbit": 2000}"#);
    wait_for("the override", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 3
    });
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(
        given(&a.limit_syncs[2])[0],
        ("ssid:Guest".to_owned(), Some(10_000), Some(2_000))
    );
    let t = ssid(r#"{"ssid": "Guest", "down_kbit": null, "up_kbit": null}"#);
    wait_for("the site's again", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 4
    });
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(given(&a.limit_syncs[3]), [guest, client]);

    // Refused: not an admin, from another site, a body that is no rate, a
    // rate out of range; none reaches the AP.
    let user = "X-Forwarded-Preferred-Username: bob\r\n";
    let cases = [
        (
            format!("{SAME_SITE}{user}"),
            r#"{"down_kbit": 100, "up_kbit": null}"#,
            403,
        ),
        (
            format!("Content-Type: application/json\r\n{ADMIN}"),
            r#"{"down_kbit": 100, "up_kbit": null}"#,
            403,
        ),
        (admin.clone(), r#"{"down": 100}"#, 400),
        (admin.clone(), r#"{"down_kbit": 10, "up_kbit": null}"#, 400),
    ];
    for (headers, body, want) in cases {
        assert_eq!(post(r.c.http, &limit, &headers, body).0, want, "{body}");
    }
    let (status, _) = post(
        r.c.http,
        "/api/clients/ff:ff:ff:ff:ff:ff/limit",
        &admin,
        r#"{"down_kbit": 100, "up_kbit": null}"#,
    );
    assert_eq!(status, 400);
    a.hears_nothing(Duration::from_millis(200));
    assert_eq!(a.limit_syncs.len(), 4);
    let ok = "wifi_actions_total{action=\"limit\",result=\"ok\"} 1";
    assert!(metrics_of(&r, "wifi_actions_total{action=\"limit\"").contains(&ok.to_owned()));
}

/// The headers and body of an HTTP GET.
fn http_get_full(addr: SocketAddr, path: &str, headers: &str) -> (String, Vec<u8>) {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    write!(sock, "GET {path} HTTP/1.0\r\nHost: x\r\n{headers}\r\n").unwrap();
    let mut all = Vec::new();
    sock.read_to_end(&mut all).unwrap();
    let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        String::from_utf8_lossy(&all[..at]).into_owned(),
        all[at + 4..].to_vec(),
    )
}

#[test]
fn a_capture_is_streamed_kept_and_downloaded_by_an_admin() {
    use u6e_proto::msg::{CaptureChunk, CaptureMechanism, CaptureState};
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 128, "filter": {"proto": "tcp", "port": 443, "host": null}}"#;
    let (status, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 202, "{started}");
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let CtlMsg::CaptureStart(req) = a.expect() else {
        panic!()
    };
    assert_eq!(
        (req.id, req.mac, req.secs, req.max_bytes, req.snaplen),
        (id, MAC, 60, 1_000_000, 128)
    );
    // One capture an AP at a time.
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 409);
    let state = |running, reason: &str| {
        AgentMsg::Capture(CaptureState {
            id,
            running,
            mechanism: Some(CaptureMechanism::OffOffload),
            bytes: 0,
            packets: 2,
            dropped: 0,
            reason: reason.into(),
        })
    };
    a.send(&state(true, "started")).unwrap();
    let data = [b"\x0a\x0d\x0d\x0ahead".to_vec(), b"packets".to_vec()];
    for (seq, d) in data.iter().enumerate() {
        let c = CaptureChunk {
            id,
            seq: seq as u64,
            data: d.clone(),
        };
        a.send(&AgentMsg::CaptureChunk(c)).unwrap();
        assert_eq!(
            a.expect(),
            CtlMsg::CaptureAck {
                id,
                seq: seq as u64
            }
        );
    }
    // Stopped by an admin: the AP is told, its end comes as it ends.
    let (status, _) = post(r.c.http, &format!("/api/captures/{id}/stop"), &admin, "");
    assert_eq!(status, 202);
    assert_eq!(a.expect(), CtlMsg::CaptureStop { id });
    a.send(&state(false, "stopped")).unwrap();
    let path = format!("/api/captures/{id}/file");
    wait_for("the capture's end", || {
        let s = r.c.state.read();
        s.captures.get(id).is_some_and(|c| !c.running)
    });
    let (head, bytes) = http_get_full(r.c.http, &path, ADMIN);
    assert!(head.starts_with("HTTP/1.0 200"), "{head}");
    assert!(
        head.to_lowercase()
            .contains("content-disposition: attachment; filename=\"ap1-020000000001-"),
        "{head}"
    );
    assert_eq!(bytes, data.concat());
    // Not an admin, or no such capture.
    let (head, _) = http_get_full(r.c.http, &path, "X-Forwarded-Preferred-Username: bob\r\n");
    assert!(head.starts_with("HTTP/1.0 403"), "{head}");
    let (head, _) = http_get_full(r.c.http, "/api/captures/1/file", ADMIN);
    assert!(head.starts_with("HTTP/1.0 404"), "{head}");
    // A file that is there and cannot be read is another matter.
    let file = {
        let captures = &r.c.state.read().captures;
        captures.path(captures.list[0].id).unwrap()
    };
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    let (head, _) = http_get_full(r.c.http, &path, ADMIN);
    assert!(head.starts_with("HTTP/1.0 500"), "{head}");
    // Its start, the stop asked and its end are events naming who.
    let events = json_get(r.c.http, "/api/events");
    let captures: Vec<&Value> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "capture")
        .collect();
    assert_eq!(captures.len(), 3, "{captures:?}");
    assert!(captures.iter().all(|e| e["user"] == "alice"));
    let ok = "wifi_actions_total{action=\"capture\",result=\"ok\"} 1";
    assert!(metrics_of(&r, "wifi_actions_total{action=\"capture\"").contains(&ok.to_owned()));
}

#[test]
fn the_captures_are_shown_to_admins_only() {
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#;
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 202);
    assert!(matches!(a.expect(), CtlMsg::CaptureStart(_)));
    let open = |headers: &[(&'static str, &str)]| {
        let mut ui = Ui::open(r.c.http, headers).unwrap();
        ui.send(&json!({"subscribe": "*"}));
        ui
    };
    let mut admins = open(&ADMIN_PAGE);
    let key = admins.recv();
    assert_eq!(
        key["key"]["captures"].as_array().map(Vec::len),
        Some(1),
        "{key}"
    );
    // Who captured whom, when and how is the admins' alone; the page's
    // other viewers are never sent it, in the key or in a patch.
    let mut viewers = open(&ADMIN_PAGE[..2]);
    let key = viewers.recv();
    assert!(
        key["key"].is_object() && key["key"].get("captures").is_none(),
        "{key}"
    );
}

#[test]
fn a_captures_record_is_everyones_and_its_detail_the_admins() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let open = |headers: &[(&'static str, &str)]| {
        let mut ui = Ui::open(r.c.http, headers).unwrap();
        ui.send(&json!({"subscribe": "*"}));
        assert!(ui.recv()["key"].is_object());
        ui
    };
    let mut admins = open(&ADMIN_PAGE);
    let mut viewers = open(&ADMIN_PAGE[..2]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": "tcp", "port": 443, "host": null}}"#;
    let (status, _) = post(
        r.c.http,
        &format!("{CLIENT}/capture"),
        &format!("{SAME_SITE}{ADMIN}"),
        body,
    );
    assert_eq!(status, 202);
    while !matches!(a.expect(), CtlMsg::CaptureStart(_)) {}
    let capture = |events: &Value| -> Value {
        let all = events.as_array().unwrap();
        all.iter()
            .find(|e| e["action"] == "capture")
            .cloned()
            .unwrap()
    };
    let live = |ui: &mut Ui| loop {
        let m = ui.recv();
        if let Some(ev) = m.get("events") {
            return capture(ev);
        }
    };
    let shown = |e: &Value| {
        e["detail"]
            .as_str()
            .unwrap()
            .contains("filter tcp port 443")
    };
    let hidden = |e: &Value| {
        // Who captured which client, on which AP and when stays plain.
        e["user"] == "alice"
            && e["mac"] == "02:00:00:00:00:01"
            && e["ap"] == "ap1"
            && e["at"].is_u64()
            && e["detail"] == "its details are the admins'"
    };
    let e = live(&mut admins);
    assert!(shown(&e), "{e}");
    let e = live(&mut viewers);
    assert!(hidden(&e), "{e}");
    let get = |path: &str, headers: &str| {
        let (head, body) = http_get_full(r.c.http, path, headers);
        assert!(head.starts_with("HTTP/1.0 200"), "{head}");
        serde_json::from_slice::<Value>(&body).unwrap()
    };
    let bob = "X-Forwarded-Preferred-Username: bob\r\n";
    let e = capture(&get("/api/events", ADMIN));
    assert!(shown(&e), "{e}");
    let e = capture(&get("/api/events", bob));
    assert!(hidden(&e), "{e}");
    let history = format!("{CLIENT}/history");
    let e = capture(&get(&history, ADMIN)["timeline"]);
    assert!(shown(&e), "{e}");
    let e = capture(&get(&history, bob)["timeline"]);
    assert!(
        e["user"] == "alice" && e["detail"] == "its details are the admins'",
        "{e}"
    );
}

#[test]
fn a_capture_chunk_out_of_place_stops_it_and_a_gone_link_ends_it() {
    use u6e_proto::msg::CaptureChunk;
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#;
    let (_, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let _ = a.expect();
    let c = CaptureChunk {
        id,
        seq: 3,
        data: vec![1, 2, 3],
    };
    a.send(&AgentMsg::CaptureChunk(c)).unwrap();
    assert_eq!(a.expect(), CtlMsg::CaptureStop { id });
    let reason = r.c.state.read().captures.get(id).unwrap().reason.clone();
    assert!(reason.contains("chunk 3 came where 0 was due"), "{reason}");
    // A refused request reaches no AP: a bad protocol, a size out of range.
    for bad in [
        r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": "sctp", "port": null, "host": null}}"#,
        r#"{"secs": 60, "max_mb": 51, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#,
        r#"{"secs": 601, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#,
        r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": "tcp"}"#,
    ] {
        assert_eq!(
            post(r.c.http, &format!("{CLIENT}/capture"), &admin, bad).0,
            400,
            "{bad}"
        );
    }
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), SAME_SITE, body);
    assert_eq!(status, 403);
    // Another capture, then the AP's link goes: it ends with it.
    let (_, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let _ = a.expect();
    drop(a);
    wait_for("the capture's end with its link", || {
        r.c.state
            .read()
            .captures
            .get(id)
            .is_some_and(|c| !c.running)
    });
    let reason = r.c.state.read().captures.get(id).unwrap().reason.clone();
    assert_eq!(reason, "the AP's link went");
}

/// A client blocked, and another unblocked, while its AP is
/// away is blocked (and let on) when the AP comes back, by the one sync that
/// makes the AP's blocks the policy's.
#[test]
fn block_resent_on_reconnect() {
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Blocked while ap1 is up: sent to it at once.
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/clients/02:00:00:00:00:02/block", &admin, ""))
    };
    let id = a.expect_command(CommandKind::Block { mac: other });
    a.reply(id, true, "wlan5: OK; kick: not associated here");
    assert_eq!(t.join().unwrap().0, 200);
    drop(a);
    wait_for("ap1 down", || !r.c.state.read().ap("ap1").unwrap().is_up());

    // Blocked and unblocked while no AP is connected: saved all the same.
    let (status, body) = post(r.c.http, &format!("{CLIENT}/block"), &admin, "");
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ok": true, "results": [{"ok": true, "detail": "saved; no AP is connected"}]})
    );
    let (status, _) = post(
        r.c.http,
        "/api/clients/02:00:00:00:00:02/unblock",
        &admin,
        "",
    );
    assert_eq!(status, 200);
    assert_eq!(
        metrics_of(&r, "wifi_blocked_clients"),
        ["wifi_blocked_clients 1"]
    );

    // Back: the AP's blocks are made exactly the policy's, which lets
    // `other` on there too; again on every connection.
    let a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);
    drop(a);
    let _a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);
    // ap2 dials in for the first time: the same.
    let _b = ap_with_client(&r, KEY_AP2, "ap2", &[MAC]);
}

/// An AP takes the blocks as one list, and refuses it whole for an address
/// that is no station's or for one too many: neither is blocked.
#[test]
fn a_block_that_would_cost_an_ap_all_of_them_is_refused() {
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let block = |mac: &str| post(r.c.http, &format!("/api/clients/{mac}/block"), &admin, "");
    for bad in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"] {
        assert_eq!(
            block(bad),
            (400, json!({"error": "not a station's MAC"})),
            "{bad}"
        );
    }
    assert!(r.c.state.read().blocked.is_empty());
    let many = (0..BLOCKS_MAX as u16).map(|i| {
        let [hi, lo] = i.to_be_bytes();
        [2, 0, 0, 1, hi, lo]
    });
    r.c.state.write().blocked = many.collect();
    let (status, body) = block("02:00:00:00:00:01");
    assert_eq!(status, 409, "{body}");
    // One blocked already is no more than there were.
    assert_eq!(block("02:00:00:01:00:00").0, 200);
    assert_eq!(r.c.state.read().blocked.len(), BLOCKS_MAX);
}

/// The policy is saved before an AP hears of it, and is what the next
/// controller starts with.
#[test]
fn policy_survives_restart() {
    let dir = TestDir::new();
    let admin = format!("{SAME_SITE}{ADMIN}");
    {
        let r = controller_in(Timing::default(), dir.path());
        let (status, _) = post(r.c.http, &format!("{CLIENT}/block"), &admin, "");
        assert_eq!(status, 200);
        let text = fs::read_to_string(dir.path().join("policy.json")).unwrap();
        let saved: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(saved, json!({"blocked": ["02:00:00:00:00:01"]}));
    }
    let r = controller_in(Timing::default(), dir.path());
    assert_eq!(r.c.state.read().blocked.len(), 1);
    let _a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);

    // A policy file that does not parse stops the controller from starting
    // rather than letting every blocked client back on.
    drop(r);
    fs::write(dir.path().join("policy.json"), "{\"blocked\": [\"02:00\"]}").unwrap();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let config = Config::parse(&config_text("unused.pem", true, dir.path(), 420)).unwrap();
    let resolver: Arc<dyn Resolve> = Arc::new(FakeDns::default());
    let started = rt.block_on(start(
        &config,
        &identity(KEY_CONTROLLER),
        Timing::default(),
        resolver,
        None,
    ));
    let e = started.err().expect("started on a bad policy");
    assert!(e.to_string().contains("policy.json"), "{e}");
}

/// The clients blocked are listed whether an AP holds them or not, so one
/// kept off every AP can still be unblocked; an associated one says so too.
#[test]
fn blocked_clients_listed() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    let key = ui.recv();
    assert_eq!(key["key"]["blocked"], json!([]));
    assert_eq!(key["key"]["clients"]["02:00:00:00:00:01"]["blocked"], false);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut block = |mac: [u8; 6]| {
        let (addr, path) = (r.c.http, format!("/api/clients/{}/block", mac::format(mac)));
        let t = thread::spawn(move || post(addr, &path, &format!("{SAME_SITE}{ADMIN}"), ""));
        let id = a.expect_command(CommandKind::Block { mac });
        a.reply(id, true, "OK");
        assert_eq!(t.join().unwrap().0, 200);
    };
    let blocked_patch = |ui: &mut Ui| loop {
        let m = ui.recv();
        if m["patch"].get("blocked").is_some() {
            return m["patch"].clone();
        }
    };

    // One no AP holds: listed, and nothing else changes.
    block([0x02, 0, 0, 0, 0, 0x09]);
    let patch = blocked_patch(&mut ui);
    assert_eq!(patch, json!({"blocked": ["02:00:00:00:00:09"]}));
    // One the AP still holds: listed, and its own entry says so.
    block(MAC);
    let patch = blocked_patch(&mut ui);
    let both = json!(["02:00:00:00:00:01", "02:00:00:00:00:09"]);
    assert_eq!(patch["blocked"], both);
    assert_eq!(patch["clients"]["02:00:00:00:00:01"]["blocked"], true);
    let clients = json_get(r.c.http, "/api/clients");
    assert_eq!(clients["02:00:00:00:00:01"]["blocked"], true);
}

#[test]
fn steer_routed_to_the_clients_ap() {
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    // ap1 carries another client, ap2 the one steered.
    let mut one = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(other, 0, -50)]);
    one.send(&AgentMsg::Key(s)).unwrap();
    assert!(one.expect_sync().is_empty());
    let mut two = ap_with_client(&r, KEY_AP2, "ap2", &[]);

    let target = [0x02, 0, 0, 0, 0x10, 0x09];
    let body = "{\"target_bssid\": \"02:00:00:00:10:09\"}";
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, &format!("{CLIENT}/steer"), &admin, body))
    };
    let id = two.expect_command(CommandKind::Steer {
        mac: MAC,
        target_bssid: target,
        force: false,
    });
    two.reply(id, false, "unknown target");
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ap": "ap2", "ok": false, "detail": "unknown target"})
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"steer\",result=\"failed\"}"),
        ["wifi_actions_total{action=\"steer\",result=\"failed\"} 1"]
    );

    // ap1 heard nothing of it: its next command is its own client's.
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/clients/02:00:00:00:00:02/kick", &admin, ""))
    };
    let id = one.expect_command(CommandKind::Kick { mac: other });
    one.reply(id, true, "wlan5: OK");
    assert_eq!(t.join().unwrap().0, 200);

    // Forced: a client that declines is disassociated, which is a success.
    let body = "{\"target_bssid\": \"02:00:00:00:10:09\", \"force\": true}";
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, &format!("{CLIENT}/steer"), &admin, body))
    };
    let id = two.expect_command(CommandKind::Steer {
        mac: MAC,
        target_bssid: target,
        force: true,
    });
    let declined = "wlan5: declined: no suitable candidates; disassociated in ~10 s";
    two.reply(id, true, declined);
    let (status, body) = t.join().unwrap();
    assert_eq!(
        (status, body),
        (200, json!({"ap": "ap2", "ok": true, "detail": declined}))
    );

    for bad in [
        "",
        "{}",
        "{\"target_bssid\": \"nope\"}",
        "{\"target_bssid\": \"02:00:00:00:10:09\", \"x\": 1}",
        "{\"target_bssid\": \"02:00:00:00:10:09\", \"force\": 1}",
    ] {
        let (status, _) = post(r.c.http, &format!("{CLIENT}/steer"), &admin, bad);
        assert_eq!(status, 400, "{bad}");
    }
}

/// The latest measurement as the live view shows it to an admin.
fn latest_measurement(r: &Running) -> Value {
    let state = r.c.state.read();
    u6e_controller::measure::view(&state)[0].clone()
}

#[test]
fn a_measurement_goes_to_the_clients_ap_and_its_report_is_shown() {
    let r = controller(Timing::default());
    let admin = format!("{SAME_SITE}{ADMIN}");
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let path = format!("{CLIENT}/measure");
    let t = {
        let (admin, path) = (admin.clone(), path.clone());
        let body = "{\"kind\": \"beacon\", \"mode\": \"active\"}";
        thread::spawn(move || post(r.c.http, &path, &admin, body))
    };
    let active = Measure::Beacon(BeaconMode::Active);
    let id = a.expect_command(CommandKind::Measure {
        mac: MAC,
        measure: active,
    });
    let sent = "wlan5: active beacon request 1 sent, acknowledged";
    a.reply(id, true, sent);
    let (status, body) = t.join().unwrap();
    assert_eq!(
        (status, body),
        (
            202,
            json!({"id": id.to_string(), "ap": "ap1", "detail": sent})
        )
    );
    assert_eq!(latest_measurement(&r)["status"], "sent");

    // One at a time, and not again so soon.
    let link = "{\"kind\": \"link\"}";
    let (status, body) = post(r.c.http, &path, &admin, link);
    assert_eq!(
        (status, body),
        (409, json!({"error": "a measurement of it runs"}))
    );

    let heard = HeardBss {
        bssid: [0x02, 0, 0, 0, 0x10, 0x01],
        op_class: 128,
        channel: 149,
        rcpi: 150,
        rsni: 255,
        ssid: Some("Guest".into()),
    };
    let report = MeasureReport::Beacon(BeaconReport {
        mode: BeaconMode::Active,
        heard: vec![heard],
        more: 0,
        unreadable: 0,
        declined: 0,
        last: true,
    });
    let kind = EventKind::Measured(Measurement {
        id,
        mac: MAC,
        bss: 0,
        report,
    });
    a.send(&AgentMsg::Event(Event { at_ms: 1, kind })).unwrap();
    wait_for("the report", || {
        latest_measurement(&r)["status"] == "reported"
    });
    let m = latest_measurement(&r);
    assert_eq!(
        (&m["ap"], &m["mac"], &m["user"], &m["bss"]),
        (
            &json!("ap1"),
            &json!("02:00:00:00:00:01"),
            &json!("alice"),
            &json!("wlan5")
        )
    );
    assert_eq!(m["beacon"]["heard"][0]["rcpi_dbm"], -35.0);
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let details: Vec<&Value> = (events.as_array().unwrap().iter())
        .filter(|e| e["action"] == "measure")
        .map(|e| &e["detail"])
        .collect();
    assert_eq!(
        details,
        [
            &json!(format!("active beacon: {sent}")),
            &json!("active beacon report: 1 BSS heard")
        ]
    );
    let (status, body) = post(r.c.http, &path, &admin, link);
    assert_eq!(
        (status, body),
        (429, json!({"error": "at most one measurement every 5 s"}))
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"measure\""),
        [
            "wifi_actions_total{action=\"measure\",result=\"ok\"} 1",
            "wifi_actions_total{action=\"measure\",result=\"failed\"} 2",
            "wifi_actions_total{action=\"measure\",result=\"timeout\"} 0",
        ]
    );

    for bad in [
        "",
        "{}",
        "{\"kind\": \"beacon\"}",
        "{\"kind\": \"link\", \"mode\": \"table\"}",
    ] {
        let (status, _) = post(r.c.http, &path, &admin, bad);
        assert_eq!(status, 400, "{bad}");
    }
    let (status, _) = post(r.c.http, &path, SAME_SITE, link);
    assert_eq!(status, 403);
}

#[test]
fn an_unanswered_command_times_out() {
    let timing = Timing {
        command: Duration::from_millis(300),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let admin = format!("{SAME_SITE}{ADMIN}");
    let t = thread::spawn(move || post(r.c.http, &format!("{CLIENT}/kick"), &admin, ""));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 504);
    assert_eq!(
        body,
        json!({"ap": "ap1", "ok": false, "detail": "no answer from the AP in 300ms"})
    );
    // Too late: dropped, and the session goes on.
    a.reply(id, true, "wlan5: OK");
    let s = r.c.state.read();
    let last = s.actions.back().unwrap();
    assert_eq!((last.action, last.ok), ("kick", false));
    drop(s);
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"kick\",result=\"timeout\"}"),
        ["wifi_actions_total{action=\"kick\",result=\"timeout\"} 1"]
    );
    a.send(&AgentMsg::Pong(0)).unwrap();
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());
}

fn flow(src: &str, dst: &str, bytes: u64, offloaded: bool) -> Flow {
    Flow {
        proto: 6,
        src: src.parse().unwrap(),
        sport: 50_000,
        dst: dst.parse().unwrap(),
        dport: 443,
        tx_bytes: bytes,
        rx_bytes: bytes * 10,
        tx_packets: 10,
        rx_packets: 20,
        offloaded,
        age_s: 30,
        client_is_src: true,
    }
}

fn flows(seq: u64, top: Vec<Flow>, conns: u32) -> Flows {
    let sum = |f: fn(&Flow) -> u64| top.iter().map(f).sum();
    Flows {
        seq,
        complete: true,
        clients: vec![ClientFlows {
            mac: MAC,
            conns,
            offloaded: top.iter().filter(|f| f.offloaded).count() as u32,
            tx_bytes: sum(|f| f.tx_bytes),
            rx_bytes: sum(|f| f.rx_bytes),
            tx_packets: sum(|f| f.tx_packets),
            rx_packets: sum(|f| f.rx_packets),
            top,
        }],
    }
}

#[test]
fn flows_api_shape() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let top = vec![
        flow("192.0.2.10", "198.51.100.1", 1000, true),
        flow("2001:db8::10", "2001:db8:1::1", 10, false),
    ];
    a.send(&AgentMsg::Flows(flows(1, top, 9))).unwrap();
    wait_for("the flows", || {
        r.c.state.read().ap("ap1").unwrap().flows.is_some()
    });

    let got = json_get(r.c.http, "/api/flows");
    let at = got["ap1"]["at"].clone();
    assert!(at.is_u64(), "{got}");
    let client = json!({
        "conns": 9, "offloaded": 1, "tx_bytes": 1010, "rx_bytes": 10100,
        "tx_packets": 20, "rx_packets": 40,
        "top": [
            {"proto": 6, "src": "192.0.2.10", "sport": 50000, "dst": "198.51.100.1",
             "dport": 443, "tx_bytes": 1000, "rx_bytes": 10000, "tx_packets": 10,
             "rx_packets": 20, "offloaded": true, "age": 30, "client_is_src": true, "opened": "client"},
            {"proto": 6, "src": "2001:db8::10", "sport": 50000, "dst": "2001:db8:1::1",
             "dport": 443, "tx_bytes": 10, "rx_bytes": 100, "tx_packets": 10,
             "rx_packets": 20, "offloaded": false, "age": 30, "client_is_src": true, "opened": "client"},
        ],
    });
    let want = json!({"ap1": {"at": at, "seq": 1, "complete": true,
        "clients": {"02:00:00:00:00:01": client}}});
    assert_eq!(got, want);
    assert_eq!(
        json_get(r.c.http, "/api/flows?ap=ap1&client=02:00:00:00:00:01"),
        want
    );
    assert_eq!(
        json_get(r.c.http, "/api/flows?client=02:00:00:00:00:99")["ap1"]["clients"],
        json!({})
    );
    assert_eq!(json_get(r.c.http, "/api/flows?ap=ap2"), json!({}));
    let (head, _) = http_request(r.c.http, "/api/flows?client=nope", "");
    assert!(head.starts_with("http/1.1 400"), "{head}");
    let labels = "{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"}";
    assert_eq!(
        metrics_of(&r, "wifi_client_conns{"),
        [format!("wifi_client_conns{labels} 9")]
    );
    assert_eq!(
        metrics_of(&r, "wifi_client_offloaded_conns{"),
        [format!("wifi_client_offloaded_conns{labels} 1")]
    );

    // The whole table answers its request only, and is not kept.
    let t = thread::spawn(move || http_send(r.c.http, "GET", "/api/flows/full?ap=ap1", "", ""));
    assert_eq!(a.expect(), CtlMsg::WantFlows { full: true });
    let every: Vec<Flow> = (1..=9)
        .map(|i| flow("192.0.2.10", &format!("198.51.100.{i}"), i, false))
        .collect();
    a.send(&AgentMsg::Flows(flows(2, every, 9))).unwrap();
    let (head, body) = t.join().unwrap();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let full: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(full["ap1"]["seq"], 2);
    assert_eq!(
        full["ap1"]["clients"]["02:00:00:00:00:01"]["top"]
            .as_array()
            .unwrap()
            .len(),
        9
    );
    assert_eq!(json_get(r.c.http, "/api/flows")["ap1"]["seq"], 1);
    let (head, _) = http_send(r.c.http, "GET", "/api/flows/full?ap=ap2", "", "");
    assert!(head.starts_with("http/1.1 404"), "{head}");
}

#[test]
fn a_full_table_is_asked_for_once_per_interval() {
    let timing = Timing {
        command: Duration::from_millis(300),
        ping: Duration::from_millis(200),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Two requests at once: one ask, unanswered, so both time out.
    let full = move || http_send(r.c.http, "GET", "/api/flows/full?ap=ap1", "", "");
    let (one, two) = (thread::spawn(full), thread::spawn(full));
    assert_eq!(a.expect(), CtlMsg::WantFlows { full: true });
    for t in [one, two] {
        let (head, _) = t.join().unwrap();
        assert!(head.starts_with("http/1.1 504"), "{head}");
    }
    // The AP was asked a moment ago: refused until the interval is out,
    // and the AP hears nothing; the next message it gets is its own ping.
    let (head, body) = full();
    assert!(head.starts_with("http/1.1 429"), "{head}");
    let wait: u64 = header(&head, "retry-after").unwrap().parse().unwrap();
    assert!((1..=10).contains(&wait), "{wait}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"error": "the AP was asked moments ago"})
    );
    a.send(&AgentMsg::Pong(0)).unwrap();
    assert!(matches!(a.recv().unwrap(), CtlMsg::Ping(_)));
}

#[test]
fn cadence_follows_watchers() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Watching the APs alone sets the tick, not the flows' cadence.
    let mut plain = Ui::subscribe(r.c.http, json!(["ap1"]));
    assert!(plain.recv()["key"].get("flows").is_none());
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut ui = Ui::open(r.c.http, &[]).unwrap();
    ui.send(&json!({"subscribe": ["ap1"], "flows": true}));
    assert_eq!(ui.recv()["key"]["flows"], json!({}));
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 1);

    // Flows reach the watching socket.
    let top = vec![flow("192.0.2.10", "198.51.100.1", 5, true)];
    a.send(&AgentMsg::Flows(flows(1, top, 1))).unwrap();
    let patch = ui.recv();
    assert_eq!(patch["patch"]["flows"]["ap1"]["seq"], 1, "{patch}");

    // An AP that connects while watched hears it at once.
    drop(a);
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    drop(ui);
    assert_eq!(a.expect(), CtlMsg::FlowCadence { secs: FLOWS_IDLE });
    drop(plain);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });
}

/// The page asks for the flows, and stops, on the socket it has open: the
/// AP's cadence follows, and the flows come and go in the patches.
#[test]
fn ws_flows_follow_the_page() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let mut ui = Ui::subscribe(r.c.http, json!(["ap1"]));
    assert!(ui.recv()["key"].get("flows").is_none());
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });

    ui.send(&json!({"flows": true}));
    assert_eq!(ui.recv(), json!({"patch": {"flows": {}}}));
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    // Said again, or something else said, it changes nothing.
    ui.send(&json!({"flows": true}));
    ui.send(&json!({"what": 1}));
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 1);

    ui.send(&json!({"flows": false}));
    assert_eq!(ui.recv(), json!({"patch": {"flows": null}}));
    assert_eq!(a.expect(), CtlMsg::FlowCadence { secs: FLOWS_IDLE });
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 0);
    // The socket still watches the AP itself.
    assert_eq!(r.c.state.read().watchers("ap1"), 1);
}

/// A client whose only connection was opened from outside is named by its
/// own address, never by the end that opened it.
#[test]
fn a_flow_opened_from_outside_names_the_client() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let (client, opener) = (
        "192.0.2.20".parse().unwrap(),
        "198.51.100.9".parse().unwrap(),
    );
    let mut names = r.dns.names.lock().unwrap();
    names.insert(client, "printer.lan.example".into());
    names.insert(opener, "scanner.elsewhere.example".into());
    drop(names);
    let inbound = Flow {
        client_is_src: false,
        ..flow("198.51.100.9", "192.0.2.20", 5, true)
    };
    a.send(&AgentMsg::Flows(flows(1, vec![inbound], 1)))
        .unwrap();
    wait_for("the client's name", || {
        r.c.state.read().identity(&MAC).name() == Some("printer.lan.example")
    });
    assert_eq!(*r.dns.asked.lock().unwrap(), [client]);
}

#[test]
fn names_resolved_from_the_flows_addresses() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let (v4, v6) = (
        "192.0.2.10".parse().unwrap(),
        "2001:db8::10".parse().unwrap(),
    );
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(v6, "tablet.lan.example".into());
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    assert!(
        ui.recv()["key"]["clients"]["02:00:00:00:00:01"]
            .get("name")
            .is_none()
    );
    let top = vec![
        flow("192.0.2.10", "198.51.100.1", 1000, true),
        flow("192.0.2.10", "198.51.100.2", 100, true),
        flow("2001:db8::10", "2001:db8:1::1", 10, false),
    ];
    for seq in 1..=3 {
        a.send(&AgentMsg::Flows(flows(seq, top.clone(), 3)))
            .unwrap();
    }
    // The v4 address has no name; the v6 one's is the client's.
    loop {
        let msg = ui.recv();
        if let Some(name) = msg["patch"]["clients"]["02:00:00:00:00:01"].get("name") {
            assert_eq!(name, "tablet.lan.example");
            break;
        }
    }
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    assert_eq!(c["name"], "tablet.lan.example");
    let f = json_get(r.c.http, "/api/flows");
    assert_eq!(
        f["ap1"]["clients"]["02:00:00:00:00:01"]["name"],
        "tablet.lan.example"
    );
    // Each address once, however many flows showed it.
    wait_for("both lookups", || r.dns.asked.lock().unwrap().len() >= 2);
    let mut asked = r.dns.asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, [v4, v6]);
}

/// The headers of the UI's own page, opened by an admin.
const ADMIN_PAGE: [(&str, &str); 3] = [
    ("host", "wifi.example.org"),
    ("origin", ORIGIN),
    ("x-auth-request-groups", "staff,wifi-admins"),
];

/// A socket of the UI's page watching ap1's clients, by an admin unless
/// `headers` say otherwise.
fn scan_page(r: &Running, headers: &[(&'static str, &str)]) -> Ui {
    let mut ui = Ui::open(r.c.http, headers).unwrap();
    ui.send(&json!({"subscribe": ["ap1"]}));
    assert!(ui.recv()["key"].is_object());
    ui
}

impl Ui {
    /// The next message about a scan.
    fn scan_state(&mut self) -> Value {
        loop {
            match self.0.read().unwrap() {
                Message::Text(t) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if let Some(s) = v.get("spectrum") {
                        return s.clone();
                    }
                }
                Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    /// The next message about a scan that `want` says yes to.
    fn scan_state_where(&mut self, want: impl Fn(&Value) -> bool) -> Value {
        loop {
            let s = self.scan_state();
            if want(&s) {
                return s;
            }
        }
    }

    /// The key and bins of the next frame, in the layout `spectrum` documents.
    fn frame(&mut self) -> (String, Vec<i8>) {
        loop {
            match self.0.read().unwrap() {
                Message::Binary(b) => {
                    assert_eq!(b[0], 1, "layout");
                    let n = usize::from(u16::from_le_bytes([b[6], b[7]]));
                    let k = usize::from(b[24]);
                    let key = String::from_utf8(b[25..25 + k].to_vec()).unwrap();
                    assert_eq!(b.len(), 25 + k + n);
                    return (key, b[25 + k..].iter().map(|&x| x as i8).collect());
                }
                Message::Text(_) | Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

impl Agent {
    /// The next message about a scan; the ticks and cadences the sockets
    /// set pass by.
    fn expect_scan(&mut self) -> CtlMsg {
        loop {
            match self.expect() {
                CtlMsg::SetTick { .. } | CtlMsg::FlowCadence { .. } => {}
                msg => return msg,
            }
        }
    }

    fn scanning(&mut self, radio: &str, running: bool) {
        let radio = radio.into();
        let reason = if running { "started" } else { "stopped" }.into();
        self.send(&AgentMsg::SpectrumState {
            radio,
            running,
            reason,
        })
        .unwrap();
    }

    fn spectrum(&mut self, radio: &str, bins: Vec<i8>) {
        self.send(&AgentMsg::Spectrum(SpectrumFrame {
            radio: radio.into(),
            at_ms: 1_000,
            center_mhz: 5210,
            width_mhz: 80,
            first_mhz_x10: 51_700,
            step_khz: 312,
            bins,
            noise_dbm: -95,
        }))
        .unwrap();
    }
}

fn scan_start(radio: &str) -> CtlMsg {
    CtlMsg::SpectrumStart {
        radio: radio.into(),
    }
}

fn scan_stop(radio: &str) -> CtlMsg {
    CtlMsg::SpectrumStop {
        radio: radio.into(),
    }
}

/// Starting a scan costs airtime: only an admin on the UI's own page starts
/// one, and nothing else reaches the AP.
#[test]
fn a_scan_needs_an_admin_on_the_uis_page() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let ask = |headers: &[(&'static str, &str)], key: &str| {
        let mut ui = scan_page(&r, headers);
        ui.send(&json!({ "spectrum": key }));
        ui.scan_state()
    };
    let error = |headers: &[(&'static str, &str)], key: &str| ask(headers, key)["error"].clone();
    let page = [("host", "wifi.example.org"), ("origin", ORIGIN)];
    assert_eq!(error(&page, "ap1/radio5"), "not an admin");
    let wrong_groups = [
        ("host", "wifi.example.org"),
        ("origin", ORIGIN),
        ("x-auth-request-groups", "staff,wifi-admins-old"),
        ("x-forwarded-groups", "wifi-admins"),
    ];
    assert_eq!(error(&wrong_groups, "ap1/radio5"), "not an admin");
    // Refused before the groups are looked at: no page, or another
    // scheme's (the socket itself is let in by its host alone).
    let groups = ("x-auth-request-groups", "wifi-admins");
    assert_eq!(error(&[groups], "ap1/radio5"), "cross-site");
    let http = [
        ("host", "wifi.example.org"),
        ("origin", "http://wifi.example.org"),
        groups,
    ];
    assert_eq!(error(&http, "ap1/radio5"), "cross-site");
    // An admin is told why a radio cannot scan.
    assert_eq!(error(&ADMIN_PAGE, "ap1/phy0"), "not a radio that scans");
    assert_eq!(
        error(&ADMIN_PAGE, "ap1/../radio5"),
        "not a radio that scans"
    );
    assert_eq!(error(&ADMIN_PAGE, "ap9/radio5"), "not a configured AP");
    assert_eq!(error(&ADMIN_PAGE, "ap2/radio5"), "the AP is not connected");

    let state = ask(&ADMIN_PAGE, "ap1/radio5");
    assert_eq!(
        (&state["key"], &state["scanning"], &state["limit"]),
        (&json!("ap1/radio5"), &json!(true), &json!(600)),
        "{state}"
    );
    assert!(state.get("error").is_none(), "{state}");
    // The first thing the AP hears of a scan is the admin's.
    assert_eq!(a.expect_scan(), scan_start("radio5"));
}

/// The scan stops 4 s after its last watcher closes the page,
/// and 4 s after one whose network went was last heard from, so the radio's
/// scan is off within 5 s.
#[test]
fn scan_stops_when_last_watcher_leaves() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let linger = Duration::from_secs(4);
    let scanning = || {
        let s = r.c.state.read();
        let scan = s.ap("ap1").and_then(|a| a.scans.get("radio5"));
        scan.is_some_and(|s| s.since().is_some())
    };

    let mut ui = scan_page(&r, &ADMIN_PAGE);
    ui.send(&json!({"spectrum": "ap1/radio5"}));
    assert_eq!(a.expect_scan(), scan_start("radio5"));
    a.scanning("radio5", true);
    drop(ui);
    let left = Instant::now();
    assert_eq!(a.expect_scan(), scan_stop("radio5"));
    let after = left.elapsed();
    assert!(
        after >= linger - Duration::from_millis(100) && after < linger + Duration::from_secs(1),
        "stopped {after:?} after the page closed"
    );
    assert!(!scanning());
    a.scanning("radio5", false);

    // A page whose network goes: it never answers the pings.
    let mut ui = scan_page(&r, &ADMIN_PAGE);
    ui.send(&json!({"spectrum": "ap1/radio5"}));
    let heard = Instant::now();
    assert_eq!(a.expect_scan(), scan_start("radio5"));
    a.scanning("radio5", true);
    a.spectrum("radio5", vec![-90; 64]);
    assert_eq!(a.expect_scan(), scan_stop("radio5"));
    let after = heard.elapsed();
    assert!(
        after >= linger - Duration::from_millis(100) && after < linger + Duration::from_secs(1),
        "stopped {after:?} after the page was last heard"
    );
    assert!(!scanning());
    drop(ui);
}

/// Two watchers of one radio and one of another make one scan
/// per radio, each frame reaches the watchers of its radio only, and each
/// radio stops when its own last watcher leaves.
#[test]
fn one_scan_per_radio_fanout() {
    let timing = Timing {
        spectrum: Limits {
            linger: Duration::from_millis(300),
            ..Limits::default()
        },
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let (mut one, mut two, mut other) = (
        scan_page(&r, &ADMIN_PAGE),
        scan_page(&r, &ADMIN_PAGE),
        scan_page(&r, &ADMIN_PAGE),
    );
    one.send(&json!({"spectrum": "ap1/radio5"}));
    assert_eq!(one.scan_state()["watchers"], 1);
    two.send(&json!({"spectrum": "ap1/radio5"}));
    assert_eq!(two.scan_state()["watchers"], 2);
    other.send(&json!({"spectrum": "ap1/radio24"}));
    assert_eq!(other.scan_state()["scanning"], true);
    assert_eq!(a.expect_scan(), scan_start("radio5"));
    assert_eq!(a.expect_scan(), scan_start("radio24"));

    a.scanning("radio5", true);
    a.scanning("radio24", true);
    for ui in [&mut one, &mut two] {
        let s = ui.scan_state_where(|s| s["running"] == true);
        assert_eq!(
            (&s["key"], &s["watchers"]),
            (&json!("ap1/radio5"), &json!(2))
        );
    }
    a.spectrum("radio5", vec![-60, -70, -80]);
    a.spectrum("radio24", vec![-50; 4]);
    let five = ("ap1/radio5".to_owned(), vec![-60, -70, -80]);
    assert_eq!(one.frame(), five);
    assert_eq!(two.frame(), five);
    assert_eq!(other.frame(), ("ap1/radio24".to_owned(), vec![-50; 4]));
    wait_for("the frames counted", || {
        metrics_of(&r, "wifi_spectrum_frames_total{")
            == [
                "wifi_spectrum_frames_total{ap=\"ap1\",radio=\"radio24\"} 1",
                "wifi_spectrum_frames_total{ap=\"ap1\",radio=\"radio5\"} 1",
            ]
    });
    assert_eq!(
        metrics_of(&r, "wifi_spectrum_scans_running{"),
        [
            "wifi_spectrum_scans_running{ap=\"ap1\",radio=\"radio24\"} 1",
            "wifi_spectrum_scans_running{ap=\"ap1\",radio=\"radio5\"} 1",
        ]
    );

    // radio24's watcher leaves: it stops, radio5 scans on.
    drop(other);
    assert_eq!(a.expect_scan(), scan_stop("radio24"));
    drop(one);
    thread::sleep(Duration::from_secs(1));
    a.spectrum("radio5", vec![-61; 3]);
    assert_eq!(two.frame(), ("ap1/radio5".to_owned(), vec![-61; 3]));
    drop(two);
    assert_eq!(a.expect_scan(), scan_stop("radio5"));
}

/// A scan stops after its limit, watched or not, and the watcher may start
/// it again; one whose AP's link went down ends with it, and does not start
/// again by itself.
#[test]
fn a_scan_stops_at_its_limit_and_with_its_link() {
    let timing = Timing {
        spectrum: Limits {
            limit: Duration::from_secs(1),
            ..Limits::default()
        },
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let mut ui = scan_page(&r, &ADMIN_PAGE);
    ui.send(&json!({"spectrum": "ap1/radio6"}));
    let asked = Instant::now();
    let s = ui.scan_state();
    assert_eq!((&s["scanning"], &s["limit"]), (&json!(true), &json!(1)));
    assert!(s["since"].is_u64(), "{s}");
    assert_eq!(a.expect_scan(), scan_start("radio6"));
    assert_eq!(a.expect_scan(), scan_stop("radio6"));
    let after = asked.elapsed();
    assert!(
        after >= Duration::from_millis(900),
        "stopped after {after:?}"
    );
    let s = ui.scan_state_where(|s| s.get("stopped").is_some());
    assert_eq!(
        (&s["scanning"], &s["stopped"]),
        (&json!(false), &json!("limit"))
    );

    // Asked again, it starts again.
    ui.send(&json!({"spectrum": "ap1/radio6"}));
    assert_eq!(ui.scan_state()["scanning"], true);
    assert_eq!(a.expect_scan(), scan_start("radio6"));
    a.scanning("radio6", true);
    ui.scan_state_where(|s| s["running"] == true);

    // The link goes: the agent stops the scan with it.
    drop(a);
    let s = ui.scan_state_where(|s| s["scanning"] == false);
    assert_eq!(
        (&s["scanning"], &s["stopped"]),
        (&json!(false), &json!("link"))
    );
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("ap1 back", || seq_of(&r, "ap1") == Some(1));
    let since = |r: &Running| r.c.state.read().ap("ap1").unwrap().scans["radio6"].since();
    assert_eq!(since(&r), None);
    // Until the page asks again.
    ui.send(&json!({"spectrum": "ap1/radio6"}));
    assert_eq!(a.expect_scan(), scan_start("radio6"));
    assert!(since(&r).is_some());
}

/// What the tests' configurations hold: a passphrase the controller must
/// never keep or show.
const SECRET: &str = "wpa_passphrase=never-shown-anywhere";

/// The public half of the key configurations are signed with.
fn signing_public() -> [u8; 32] {
    identity(KEY_SIGNING).public_key()
}

fn radios(dtim: u8) -> Vec<RadioConfig> {
    vec![RadioConfig {
        radio: Band::B5,
        text: format!("interface=wlan5\n{SECRET}\ndtim_period={dtim}\n"),
        txpower_dbm: 23,
    }]
}

/// The hash an image's own configuration is known by.
fn image_config(n: u8) -> [u8; 32] {
    config_sha256(&radios(100 + n))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// `local::apply` as root's command runs it, from a thread of its own: the
/// test's thread plays the AP meanwhile.
fn apply_in_thread(
    r: &Running,
    ap: &str,
    radios: Vec<RadioConfig>,
) -> thread::JoinHandle<Result<String, String>> {
    let (socket, ap) = (r.dir.join("sock"), ap.to_owned());
    thread::spawn(move || {
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(local::apply(&socket, &ap, radios))
    })
}

/// `local::apply` of a configuration no AP is asked to answer.
fn apply_now(r: &Running, ap: &str, radios: Vec<RadioConfig>) -> Result<String, String> {
    apply_in_thread(r, ap, radios).join().unwrap()
}

/// An AP as its agent judges a configuration (`config::verify`, then
/// `config::replayed` against the last one it applied and its image's build
/// time, and `config::expired`; one with a radio marked `# refused` stands
/// for one it finds wrong).
struct Judge {
    ap: &'static str,
    last: u64,
    built: u64,
}

impl Judge {
    /// Answers the next configuration the AP is sent: what it was, and why
    /// it was refused.
    fn answer(&mut self, a: &mut Agent) -> (SignedConfig, Result<(), String>) {
        let CtlMsg::ApplyConfig(c) = a.expect() else {
            panic!("no configuration");
        };
        let verdict = config::verify(&signing_public(), self.ap, &c).and_then(|()| {
            if c.radios.iter().any(|r| r.text.contains("# refused")) {
                return Err("a radio's file is wrong".into());
            }
            let replay = config::replayed(c.seq, self.last, "the last applied", Some(self.built));
            replay
                .or_else(|| config::expired(&c, Some(now_ms())))
                .map_or(Ok(()), Err)
        });
        if verdict.is_ok() {
            self.last = c.seq;
        }
        let detail = match &verdict {
            Ok(()) => "set in place".to_owned(),
            Err(why) => format!("refused: {why}"),
        };
        a.send(&AgentMsg::ConfigApplied(applied(
            c.sha256,
            verdict.is_ok(),
            &detail,
        )))
        .unwrap();
        (c, verdict)
    }
}

fn applied(sha256: [u8; 32], ok: bool, detail: &str) -> ConfigApplied {
    ConfigApplied {
        sha256,
        ok,
        radios: vec![RadioApplied {
            radio: Band::B5,
            mechanism: Mechanism::InPlace,
        }],
        detail: detail.into(),
    }
}

/// A key frame of `seq` reporting the configuration `installed`.
fn running_config(seq: u64, installed: [u8; 32]) -> Snapshot {
    Snapshot {
        config_sha256: Some(installed),
        clock_synced: true,
        ..snapshot(seq, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)])
    }
}

/// An AP up on `image` built at `built`, its first key frame reporting
/// `installed` and a client, and taken in; it is not checked for its blocks:
/// what comes next may be a configuration.
fn ap_on(r: &Running, pem: &str, ap: &str, image: &str, built: u64, installed: [u8; 32]) -> Agent {
    let manifest = format!("image:     {image}\nbuilt_ms:  {built}\n");
    let dialed = SystemTime::now();
    let mut a = Agent::running(r.c.agents, pem, ap, &manifest);
    a.send(&AgentMsg::Key(running_config(1, installed)))
        .unwrap();
    wait_for("the AP's session", || {
        let state = r.c.state.read();
        let entry = state.ap(ap).unwrap();
        entry.snapshot.is_some() && entry.connected_since.is_some_and(|t| t >= dialed)
    });
    a
}

/// A configuration is signed with the signing key (not the link's) for the
/// AP alone, sent, and the AP's answer is the local caller's; the controller
/// keeps its hash and sequence (on disk too), never its text but in the
/// latest's own file, its alone. What cannot go is refused before anything
/// is signed, one at a time; one not answered in time is answered by the
/// controller.
#[test]
fn a_configuration_is_signed_sent_and_kept_by_its_hash_alone() {
    let timing = Timing {
        ping: Duration::from_millis(100),
        apply: Duration::from_millis(500),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    assert_eq!(ap1.expect_sync(), Vec::<[u8; 6]>::new());

    let asked = apply_in_thread(&r, "ap1", radios(1));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(c.sha256, config_sha256(&radios(1)));
    assert!(c.seq + 60_000 > now_ms() && c.seq <= now_ms());
    assert_eq!(config::verify(&signing_public(), "ap1", &c), Ok(()));
    let link = identity(KEY_CONTROLLER).public_key();
    assert_eq!(
        config::verify(&link, "ap1", &c),
        Err("not signed by the configuration key".into())
    );
    assert_eq!(
        config::verify(&signing_public(), "ap2", &c),
        Err("for another AP (ap1)".into())
    );
    // One at a time: a second while the first is on its way is refused.
    assert_eq!(
        apply_now(&r, "ap1", radios(2)),
        Err("a configuration for ap1 is on its way already".into())
    );
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "set in place",
    )))
    .unwrap();
    let done = asked.join().unwrap().unwrap();
    assert_eq!(
        done,
        format!(
            "ap1: {} (5 GHz in place): set in place",
            mac::hex(&c.sha256)
        )
    );
    let hex = mac::hex(&c.sha256);
    let config = json_get(r.c.http, "/api/config");
    assert_eq!(config["ap1"]["acked"], json!({"sha256": hex, "seq": c.seq}));
    assert_eq!(
        config["ap1"]["latest"],
        json!({"sha256": hex, "seq": c.seq})
    );
    wait_for("the policy saved", || {
        fs::read_to_string(r.dir.join("policy.json")).is_ok_and(|p| p.contains(&hex))
    });
    let latest = r.dir.join("configs/latest-ap1");
    let mode = fs::metadata(&latest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Refused before anything is signed.
    assert_eq!(apply_now(&r, "ap9", radios(3)), Err("no AP ap9".into()));
    assert_eq!(
        apply_now(&r, "ap2", radios(3)),
        Err("ap2 is not connected".into())
    );
    assert_eq!(json_get(r.c.http, "/api/config")["ap2"], json!({}));

    // Not answered in time: the caller hears so; the late answer still
    // counts for what the AP acknowledged.
    let late = apply_in_thread(&r, "ap1", radios(4));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(
        late.join().unwrap(),
        Err("ap1: no answer from ap1 in 500ms".into())
    );
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "restarted",
    )))
    .unwrap();
    wait_for("the late answer", || {
        let state = r.c.state.read();
        state.ap("ap1").unwrap().acked.map(|a| a.seq) == Some(c.seq)
    });

    // Nothing the controller shows or keeps in its policy holds the text.
    for body in [
        http_get(r.c.http, "/api/config"),
        http_get(r.c.http, "/api/aps"),
        http_get(r.c.http, "/api/events"),
        http_get(r.c.metrics, "/metrics"),
        fs::read_to_string(r.dir.join("policy.json")).unwrap(),
    ] {
        assert!(!body.contains("never-shown"), "{body}");
    }
    assert_eq!(
        metrics_of(&r, "wifi_config_applies_total"),
        [
            "wifi_config_applies_total{result=\"ok\"} 2",
            "wifi_config_applies_total{result=\"failed\"} 0",
            "wifi_config_applies_total{result=\"timeout\"} 1",
        ]
    );
}

/// A hold keeps the latest configuration from an AP something else reboots
/// back onto an image built before it; when the hold ends, released or its
/// time up, the latest goes to it.
#[test]
fn a_hold_sends_what_it_held_off_when_it_ends() {
    let timing = Timing {
        ping: Duration::from_millis(100),
        ..Timing::default()
    };
    let r = controller(timing);
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();

    // Held, deploy.sh boots it onto its image again: nothing goes to it.
    hold(&r, "ap1", Some("wifi.yml boots it")).unwrap();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(r.c.state.read().ap("ap1").unwrap().drifts());
    // Released: the latest goes.
    hold(&r, "ap1", None).unwrap();
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (c, verdict) = judge.answer(&mut ap1);
    assert_eq!((c.sha256, verdict), (config_sha256(&radios(1)), Ok(())));

    // Again, the hold left to run out.
    hold(&r, "ap1", Some("wifi.yml boots it")).unwrap();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(400));
    let soon = now_ms() + 300;
    r.c.state.write().holds.get_mut("ap1").unwrap().until_ms = soon;
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (c, verdict) = judge.answer(&mut ap1);
    assert!(now_ms() >= soon);
    assert_eq!((c.sha256, verdict), (config_sha256(&radios(1)), Ok(())));
    assert!(r.c.state.read().holds.is_empty());
    let events = http_get(r.c.http, "/api/events");
    assert!(events.contains("hold ended, its time up"), "{events}");
}

/// A configuration waits while a channel switch or a power change to the
/// AP is unanswered, then goes: the two never interleave on a radio.
#[test]
fn a_configuration_waits_out_a_radio_command() {
    let r = controller(Timing::default());
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    assert_eq!(ap1.expect_sync(), Vec::<[u8; 6]>::new());
    let (tx, _rx) = tokio::sync::oneshot::channel();
    let power = CommandKind::TxPower {
        radio: Band::B5,
        dbm: 20,
    };
    let id =
        r.c.state
            .write()
            .command("ap1", power, Waiter::Reply(tx))
            .unwrap();
    let CtlMsg::Command(c) = ap1.expect() else {
        panic!("no command");
    };
    assert_eq!(c.id, id);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    ap1.hears_nothing(Duration::from_millis(400));
    ap1.send(&AgentMsg::Result(CommandResult {
        id,
        ok: true,
        detail: "wlan5: 20 dBm".into(),
    }))
    .unwrap();
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "set in place",
    )))
    .unwrap();
    assert!(asked.join().unwrap().is_ok());
}

/// No configuration is ever applied twice: after a reboot onto the same
/// image, the latest one is signed again under a newer sequence number;
/// after a reboot onto an image built since, what was signed before is a
/// replay to it (its build time is the floor), and nothing is signed again.
#[test]
fn configurations_are_never_replayed_not_even_across_a_reboot() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, verdict) = judge.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    asked.join().unwrap().unwrap();
    assert!(first.seq > built);
    // Sent again, it is a replay.
    assert!(config::replayed(first.seq, judge.last, "the last applied", Some(built)).is_some());

    // A reboot onto the same image: back on the image's configuration, the
    // latest is signed again, newer, and applies.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut rebooted = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > first.seq, "{} after {}", again.seq, first.seq);

    // A reboot onto an image built after it: the image's configuration is
    // the newer and stands; what was signed before is a replay to it.
    thread::sleep(Duration::from_millis(5));
    let rebuilt = now_ms();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-2-ap1", rebuilt, image_config(2));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(!r.c.state.read().ap("ap1").unwrap().drifts());
    assert_eq!(
        config::replayed(again.seq, 0, "the last applied", Some(rebuilt)),
        Some(format!(
            "replayed: sequence {} is not past {rebuilt}, this image's build time",
            again.seq
        ))
    );
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 0"]
    );
}

/// Signing a configuration again keeps when its radios were first signed: an
/// image built between the two carries a newer configuration of its own,
/// which stands. As when a rollback puts the AP back on its older image,
/// whose configuration is signed again, and the newer image then rolls out
/// once more.
#[test]
fn a_configuration_signed_again_never_overwrites_a_newer_image() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, verdict) = judge.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    asked.join().unwrap().unwrap();

    // The newer image is built; then the AP is back on the older one, and
    // the latest is signed again, after that build.
    thread::sleep(Duration::from_millis(5));
    let rebuilt = now_ms();
    thread::sleep(Duration::from_millis(5));
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut back = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (again, verdict) = back.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > rebuilt, "{} after {rebuilt}", again.seq);
    let latest = r.c.state.read().ap("ap1").unwrap().latest.unwrap();
    assert_eq!((latest.seq, latest.signed_ms), (again.seq, first.seq));

    // The newer image again: its own configuration stands.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-2-ap1", rebuilt, image_config(2));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(!r.c.state.read().ap("ap1").unwrap().drifts());
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 0"]
    );
}

/// Only the latest configuration signed for an AP is signed again, whatever
/// the AP acknowledged: one that refused the latest is offered it again,
/// never the older one it applied.
#[test]
fn the_latest_is_signed_again_never_an_older_one() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();
    let mut wrong = radios(2);
    wrong[0].text.push_str("# refused\n");
    let asked = apply_in_thread(&r, "ap1", wrong.clone());
    let (refused, _) = judge.answer(&mut ap1);
    assert_eq!(
        asked.join().unwrap(),
        Err("ap1: refused: a radio's file is wrong".into())
    );
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 1"]
    );

    // A reboot onto its image: the latest, the one it refused, comes again.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(c.sha256, config_sha256(&wrong));
    assert!(c.seq > refused.seq);
    let events = http_get(r.c.http, "/api/events");
    assert!(events.contains("not the latest"), "{events}");
}

/// The latest configuration outlives the controller: after a restart, an
/// AP back on its image's configuration is signed the latest again, newer.
#[test]
fn a_restarted_controller_still_signs_its_latest_again() {
    let dir = TestDir::new();
    let r = controller_in(Timing::default(), dir.path());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, _) = judge.answer(&mut ap1);
    asked.join().unwrap().unwrap();
    drop(ap1);
    drop(r);
    let r = controller_in(Timing::default(), dir.path());
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut rebooted = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > first.seq);
}

/// An AP's key decides which AP a session is: an agent that names itself by
/// another host name, in its Hello or later, is turned away and counted,
/// and nothing is sent to it. Here ap2's key claims ap1's host name while
/// ap1 is away.
#[test]
fn an_agent_naming_another_ap_is_turned_away() {
    let r = controller(Timing::default());
    let mut impostor = Agent::hello(r.c.agents, KEY_AP2, "ap1");
    impostor
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    impostor.ends();
    let state = r.c.state.read();
    assert!(!state.ap("ap1").unwrap().is_up());
    assert!(!state.ap("ap2").unwrap().is_up());
    drop(state);

    // ap1's configuration, with ap1 away: not sent to the impostor.
    assert_eq!(
        apply_now(&r, "ap1", radios(1)),
        Err("ap1 is not connected".into())
    );

    // ap2's own key, its own name first and another one later.
    let mut ap2 = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    ap2.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    ap2.expect_sync();
    wait_for("ap2", || r.c.state.read().ap("ap2").unwrap().is_up());
    ap2.send(&AgentMsg::Hello(Hello {
        ap: "ap1".into(),
        manifest: "image: test".into(),
        kernel: String::new(),
        hostapd: String::new(),
        agent: String::new(),
    }))
    .unwrap();
    ap2.ends();
    wait_for("ap2 turned away", || {
        !r.c.state.read().ap("ap2").unwrap().is_up()
    });
    assert_eq!(
        metrics_of(&r, "wifi_agent_identity_refused_total"),
        [
            "wifi_agent_identity_refused_total{ap=\"ap1\"} 0",
            "wifi_agent_identity_refused_total{ap=\"ap2\"} 2",
        ]
    );
}

/// An AP that came back before its clock was synchronized refuses the
/// latest configuration (it applies nothing until then): once it reports
/// its clock synchronized, the latest is signed again, once.
#[test]
fn an_ap_whose_clock_comes_is_signed_the_latest_again() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();

    let manifest = format!("image:     img-1-ap1\nbuilt_ms:  {built}\n");
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", &manifest);
    let unsynced = Snapshot {
        clock_synced: false,
        ..running_config(1, image_config(1))
    };
    ap1.send(&AgentMsg::Key(unsynced.clone())).unwrap();
    // Sent at its first key frame, and refused for its clock.
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    let why = config::expired(&c, None).unwrap();
    ap1.send(&AgentMsg::ConfigApplied(applied(c.sha256, false, &why)))
        .unwrap();
    // Still unsynchronized: nothing new.
    ap1.send(&AgentMsg::Key(Snapshot { seq: 2, ..unsynced }))
        .unwrap();
    ap1.hears_nothing(Duration::from_millis(300));
    // Synchronized: signed again, and only then.
    ap1.send(&AgentMsg::Key(running_config(3, image_config(1))))
        .unwrap();
    let mut rebooted = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    assert!(again.seq > c.seq);
    ap1.send(&AgentMsg::Key(running_config(4, again.sha256)))
        .unwrap();
    ap1.hears_nothing(Duration::from_millis(300));
}

/// An image as the build keeps it, `<dir>/<id>/`: its MANIFEST naming `ap`
/// and the four files it lists, each its name and the id.
fn build_image(dir: &Path, id: &str, ap: &str) -> PathBuf {
    let image = dir.join("build").join(id);
    fs::create_dir_all(&image).unwrap();
    let mut manifest = format!("ap:        {ap} (u6e-{ap}, 192.0.2.16/24)\nkernel:    x\n");
    for name in ["shim.bin", "u6e.dtb", "u6e.initrd", "Image"] {
        let body = format!("{name} of {id}");
        fs::write(image.join(name), &body).unwrap();
        let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body.as_bytes());
        manifest += &format!("{}  out/{name}\n", mac::hex(sha.as_ref()));
    }
    fs::write(image.join("MANIFEST"), manifest).unwrap();
    image
}

/// Hands the controller image `id` of `ap`, as root's `image add` does.
fn keep(r: &Running, id: &str, ap: &str) -> Result<String, String> {
    let image = build_image(&r.dir, id, ap);
    r._rt
        .block_on(local::add_image(&r.dir.join("sock"), &image))
}

fn kept(r: &Running, ap: &str) -> Vec<String> {
    let state = r.c.state.read();
    let kept = state.kept.as_ref().unwrap();
    kept.get(ap).cloned().unwrap_or_default()
}

/// An image is kept only whole and as its MANIFEST lists it, for an AP of
/// the configuration; the store keeps what each AP runs and its newest three.
#[test]
fn an_image_is_kept_whole_and_pruned_by_the_rule() {
    let r = controller(Timing::default());
    assert_eq!(
        keep(&r, "img-1-ap1", "ap1"),
        Ok("img-1-ap1 kept for ap1".into())
    );
    assert_eq!(
        keep(&r, "img-1-ap1", "ap1"),
        Ok("img-1-ap1 is kept already".into())
    );
    assert_eq!(
        keep(&r, "img-1-ap9", "ap9"),
        Err("the MANIFEST names ap9, which is no configured AP".into())
    );
    let bad = build_image(&r.dir, "img-2-ap1", "ap1");
    fs::write(bad.join("u6e.dtb"), "another dtb").unwrap();
    assert_eq!(
        r._rt.block_on(local::add_image(&r.dir.join("sock"), &bad)),
        Err("u6e.dtb is not the file the MANIFEST lists".into())
    );
    assert_eq!(kept(&r, "ap1"), ["img-1-ap1"]);
    assert!(!r.dir.join("images/img-2-ap1").exists());

    // ap1 runs its oldest: kept, with the newest three.
    let _ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    wait_for("ap1", || r.c.state.read().images.contains_key("ap1"));
    for id in ["img-3-ap1", "img-4-ap1", "img-5-ap1", "img-6-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    assert_eq!(
        kept(&r, "ap1"),
        ["img-1-ap1", "img-4-ap1", "img-5-ap1", "img-6-ap1"]
    );
    let events = http_get(r.c.http, "/api/events");
    assert!(events.contains("img-3-ap1 pruned"), "{events}");
    assert_eq!(
        metrics_of(&r, "wifi_images_kept"),
        ["wifi_images_kept{ap=\"ap1\"} 4"]
    );
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-1-ap1");
}

/// The rollout of `ap`'s newest image, as an admin asks for it: its status
/// and its body.
fn upgrade(r: &Running, ap: &str, image: &str) -> (u16, Value) {
    let admin = format!("{SAME_SITE}{ADMIN}");
    let body = format!("{{\"image_id\": \"{image}\"}}");
    post(r.c.http, &format!("/api/aps/{ap}/upgrade"), &admin, &body)
}

/// How rollout `id` ended, as `/api/rollouts` says.
fn result_of(r: &Running, id: u64) -> Value {
    json_get(r.c.http, "/api/rollouts")[id.to_string()]["result"].clone()
}

fn wait_result(r: &Running, id: u64) -> Value {
    wait_for("the rollout's end", || !result_of(r, id).is_null());
    result_of(r, id)
}

fn step_of(r: &Running, id: u64) -> Value {
    json_get(r.c.http, "/api/rollouts")[id.to_string()]["phase"]["step"].clone()
}

/// Waits until the policy file in `dir` holds the first rollout at its gate.
fn gate_kept(dir: &Path) {
    wait_for("the gate kept", || {
        let text = fs::read_to_string(dir.join("policy.json")).unwrap();
        let policy: Value = serde_json::from_str(&text).unwrap();
        policy["rollouts"][0]["phase"]["gate"].is_object()
    });
}

/// The Upgrade rolls out the AP's newest kept image, and only that: staged
/// once, then done once the AP is back with it, its radios up and its
/// clients back; the AP runs it from then on.
#[test]
fn an_upgrade_rolls_out_the_newest_image_and_its_gate_ends_it() {
    let stage = Arc::new(FakeStage::default());
    let dir = TestDir::new();
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let path = "/api/aps/ap1/upgrade";
    let body = r#"{"image_id": "img-2-ap1"}"#;
    assert_eq!(post(r.c.http, path, ADMIN, body).0, 403);
    assert_eq!(post(r.c.http, path, SAME_SITE, body).0, 403);
    assert_eq!(upgrade(&r, "ap1", "../x").0, 400);
    let (status, v) = upgrade(&r, "ap1", "img-1-ap1");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("only ap1's newest kept image, img-2-ap1, rolls out")
        )
    );
    let (status, v) = upgrade(&r, "ap1", "img-2-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the gate", || step_of(&r, id) == "gate");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    let (status, v) = upgrade(&r, "ap1", "img-2-ap1");
    assert_eq!(
        (status, &v["error"]),
        (409, &json!("the rollout of img-2-ap1 to ap1 is not over"))
    );
    // Kept on disk at the step it is at.
    gate_kept(dir.path());

    // Back with the image and its radio, but no client yet: not yet.
    let manifest = "image:     img-2-ap1\nbuilt_ms:  2\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    let s = running_config(1, image_config(2));
    ap1.send(&AgentMsg::Key(Snapshot {
        stations: Vec::new(),
        ..s.clone()
    }))
    .unwrap();
    ap1.expect_sync();
    thread::sleep(Duration::from_millis(400));
    assert!(result_of(&r, id).is_null());
    ap1.send(&AgentMsg::Key(Snapshot { seq: 2, ..s })).unwrap();
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "done", "detail": "back with img-2-ap1: 1 radios up, 1 clients on the site"})
    );
    let rollouts = json_get(r.c.http, "/api/rollouts");
    let log = &rollouts[id.to_string()]["log"];
    assert_eq!(log[0], "staging img-2-ap1 on ap1, as alice asked", "{log}");
    assert!(log.as_array().unwrap().contains(&json!("staged")), "{log}");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-2-ap1");
    assert!(
        metrics_of(&r, "wifi_rollouts_total")
            .contains(&"wifi_rollouts_total{outcome=\"done\"} 1".to_owned())
    );
}

/// An AP that does not come back healthy in the gate's time, or whose
/// staging fails, is rolled back to the image it ran; an image that is not
/// what its MANIFEST lists, or an AP that answers neither of its systems, is
/// refused before anything is done to it.
#[test]
fn a_rollout_that_fails_its_gate_is_rolled_back() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let started = |image: &str| {
        let (status, v) = upgrade(&r, "ap1", image);
        assert_eq!(status, 202, "{v}");
        v["id"].as_u64().unwrap()
    };
    let id = started("img-2-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "rolled_back", "detail": "no healthy gate in 1s; img-1-ap1 is staged again"})
    );
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-ap1", "ap1 img-1-ap1"]
    );

    keep(&r, "img-3-bad-ap1", "ap1").unwrap();
    let id = started("img-3-bad-ap1");
    assert_eq!(
        wait_result(&r, id)["detail"],
        "the staging failed: go8.sh failed; img-1-ap1 is staged again"
    );
    assert_eq!(
        stage.staged.lock().unwrap()[2..],
        ["ap1 img-3-bad-ap1", "ap1 img-1-ap1"]
    );

    keep(&r, "img-4-ap1", "ap1").unwrap();
    fs::write(dir.path().join("images/img-4-ap1/Image"), "another kernel").unwrap();
    let id = started("img-4-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "refused", "detail": "img-4-ap1/Image is not the file its MANIFEST lists"})
    );
    keep(&r, "img-5-down-ap1", "ap1").unwrap();
    let id = started("img-5-down-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "refused", "detail": "ap1 answers neither its image nor stock"})
    );
    assert_eq!(stage.staged.lock().unwrap().len(), 4);
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-1-ap1");
    let rolled = metrics_of(&r, "wifi_rollouts_total");
    assert!(rolled.contains(&"wifi_rollouts_total{outcome=\"rolled_back\"} 2".to_owned()));
    assert!(rolled.contains(&"wifi_rollouts_total{outcome=\"refused\"} 2".to_owned()));
    assert_eq!(
        metrics_of(&r, "wifi_rollout_last_failure_timestamp_seconds").len(),
        1
    );
    let events = http_get(r.c.http, "/api/events");
    assert!(
        events.contains("img-2-ap1: rolled back: no healthy gate in 1s"),
        "{events}"
    );
}

/// One rollout at a time, of any AP; and no configuration is sent to an AP
/// being rolled out to.
#[test]
fn rollouts_run_one_at_a_time() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    for (id, ap) in [
        ("img-1-ap1", "ap1"),
        ("img-2-slow-ap1", "ap1"),
        ("img-1-ap2", "ap2"),
        ("img-2-ap2", "ap2"),
    ] {
        keep(&r, id, ap).unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    let mut ap2 = ap_on(&r, KEY_AP2, "ap2", "img-1-ap2", 1, image_config(1));
    ap1.expect_sync();
    ap2.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    let (status, v) = upgrade(&r, "ap2", "img-2-ap2");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("the rollout of img-2-slow-ap1 to ap1 is not over")
        )
    );
    assert_eq!(
        apply_now(&r, "ap1", radios(1)),
        Err("ap1 is being rolled out to".into())
    );
    assert_eq!(wait_result(&r, id)["outcome"], "rolled_back");
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-slow-ap1", "ap1 img-1-ap1"]
    );
}

/// A rollout's step is taken only once the policy file keeps it, which a
/// restarted controller goes on from: one that cannot be saved ends the
/// rollout, failed, its gate never begun; an upgrade that cannot be saved
/// does nothing.
#[test]
fn a_step_that_cannot_be_saved_is_not_taken() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 60, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    // The file can no longer be replaced: a directory is in its place.
    let path = dir.path().join("policy.json");
    fs::remove_file(&path).unwrap();
    fs::create_dir_all(path.join("x")).unwrap();
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(
        result["detail"],
        "the policy file could not be saved, so the step \"gate\" was not taken"
    );
    assert!(step_of(&r, id) != "gate");
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("the policy file could not be saved, so nothing was done")
        )
    );
    assert_eq!(stage.staged.lock().unwrap().len(), 1);
    fs::remove_dir_all(&path).unwrap();
}

fn hold(r: &Running, ap: &str, reason: Option<&str>) -> Result<String, String> {
    let socket = r.dir.join("sock");
    r._rt.block_on(async {
        match reason {
            Some(reason) => local::hold(&socket, ap, reason).await,
            None => local::release(&socket, ap).await,
        }
    })
}

/// Root's hold, before something else reboots an AP: no rollout of any AP
/// starts and no configuration goes to the held one while it lasts, across
/// a restart too; it ends when released, or when its time is up. A hold is
/// refused while a rollout runs.
#[test]
fn a_held_ap_is_left_alone_and_a_rollout_refuses_a_hold() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    for (id, ap) in [
        ("img-1-ap1", "ap1"),
        ("img-2-slow-ap1", "ap1"),
        ("img-1-ap2", "ap2"),
        ("img-2-ap2", "ap2"),
    ] {
        keep(&r, id, ap).unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    let mut ap2 = ap_on(&r, KEY_AP2, "ap2", "img-1-ap2", 1, image_config(1));
    ap1.expect_sync();
    ap2.expect_sync();

    assert_eq!(
        hold(&r, "ap2", Some("wifi.yml boots it")),
        Ok("ap2 held for 30 min: wifi.yml boots it".into())
    );
    let refused = |r: &Running, ap| {
        let (status, v) = upgrade(
            r,
            ap,
            if ap == "ap1" {
                "img-2-slow-ap1"
            } else {
                "img-2-ap2"
            },
        );
        (status, v["error"].clone())
    };
    let held = json!("ap2 is held: wifi.yml boots it");
    assert_eq!(refused(&r, "ap1"), (409, held.clone()));
    assert_eq!(refused(&r, "ap2"), (409, held.clone()));
    assert_eq!(
        apply_now(&r, "ap2", radios(1)),
        Err("ap2 is held: wifi.yml boots it".into())
    );
    assert_eq!(hold(&r, "ap9", Some("x")), Err("no AP ap9".into()));
    assert!(hold(&r, "ap1", Some("")).is_err());

    // Kept across a restart.
    drop((ap1, ap2));
    drop(r);
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    assert_eq!(refused(&r, "ap1"), (409, held));
    assert_eq!(
        hold(&r, "ap2", None),
        Ok("ap2 released (wifi.yml boots it)".into())
    );

    // A rollout under way refuses a hold of any AP.
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    assert_eq!(
        hold(&r, "ap2", Some("wifi.yml boots it")),
        Err("a rollout of img-2-slow-ap1 to ap1 is under way".into())
    );
    wait_result(&r, id);
    drop(ap1);
    drop(r);

    // A hold past its time holds nothing.
    let path = dir.path().join("policy.json");
    let mut v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["holds"] = json!({"ap2": {"reason": "lost", "until_ms": 1}});
    fs::write(&path, serde_json::to_string(&v).unwrap()).unwrap();
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
}

/// A controller restarted during a rollout's gate goes on with it from the
/// policy file: the AP back healthy is done, never staged again nor rolled
/// back; one restarted during the staging stages again, the staging that
/// died with it having left the AP anywhere.
#[test]
fn a_restarted_controller_goes_on_with_the_rollout() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    gate_kept(dir.path());
    drop(ap1);
    drop(r);
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    let manifest = "image:     img-2-ap1\nbuilt_ms:  2\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    drop(ap1);
    drop(r);

    // During the staging.
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    keep(&r, "img-3-slow-ap1", "ap1").unwrap();
    let manifest = "image:     img-2-ap1\nbuilt_ms:  2\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-3-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 2);
    drop(ap1);
    drop(r);
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    wait_for("the staging again", || {
        stage.staged.lock().unwrap().len() == 3
    });
    wait_for("the gate", || step_of(&r, id) == "gate");
    let manifest = "image:     img-3-slow-ap1\nbuilt_ms:  3\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(3))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    let log = &json_get(r.c.http, "/api/rollouts")[id.to_string()]["log"];
    assert!(
        log.as_array().unwrap().contains(&json!(
            "the controller restarted during the staging: staging again, once the AP answers"
        )),
        "{log}"
    );
    assert_eq!(
        stage.staged.lock().unwrap()[1..],
        ["ap1 img-3-slow-ap1", "ap1 img-3-slow-ap1"]
    );
}

/// A controller restarted while the staging has the AP rebooting gives it
/// the gate's time to answer before it stages again; an AP that answers
/// neither system in that time is rolled back, given that time again, and a
/// rollout that cannot be undone either ends failed, its alert raised:
/// never "refused" with the AP left in stock.
#[test]
fn a_restart_during_the_aps_reboot_waits_for_it() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 2, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 1);
    drop(ap1);
    drop(r);

    // Back up within the gate's time: staged again, then done.
    *stage.away.lock().unwrap() = Some(Instant::now() + Duration::from_millis(800));
    let r = managed(Timing::default(), dir.path(), 2, Arc::clone(&stage));
    wait_for("the staging again", || {
        stage.staged.lock().unwrap().len() == 2
    });
    assert_eq!(stage.waits.lock().unwrap()[1], Duration::from_secs(2));
    let manifest = "image:     img-2-slow-ap1\nbuilt_ms:  2\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    drop(ap1);
    drop(r);

    // Away for longer than that, through the rollback too: failed, alerted.
    let r = managed(Timing::default(), dir.path(), 2, Arc::clone(&stage));
    keep(&r, "img-3-slow-ap1", "ap1").unwrap();
    let manifest = "image:     img-2-slow-ap1\nbuilt_ms:  2\n";
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-3-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 3);
    drop(ap1);
    drop(r);
    *stage.away.lock().unwrap() = Some(Instant::now() + Duration::from_secs(3600));
    let r = managed(Timing::default(), dir.path(), 2, Arc::clone(&stage));
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "failed", "{result}");
    let detail = result["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("the staging failed: ap1 answers neither"),
        "{detail}"
    );
    assert_eq!(
        stage.waits.lock().unwrap()[3..],
        [Duration::from_secs(2), Duration::from_secs(2)]
    );
    assert_eq!(
        metrics_of(&r, "wifi_rollout_last_failure_timestamp_seconds").len(),
        1
    );
}

/// A controller restarted during the gate gives the AP its resume time at
/// least, past the gate's own: an AP that never comes back is then rolled
/// back.
#[test]
fn a_gate_resumed_with_no_ap_back_is_rolled_back() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let timing = Timing {
        resume: Duration::from_millis(1500),
        ..Timing::default()
    };
    let r = managed(timing, dir.path(), 420, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    gate_kept(dir.path());
    drop(ap1);
    drop(r);
    // Its gate long past, as after a long time down.
    let path = dir.path().join("policy.json");
    let mut v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["rollouts"][0]["phase"]["gate"]["deadline_ms"] = json!(1);
    fs::write(&path, serde_json::to_string(&v).unwrap()).unwrap();
    let started = Instant::now();
    let r = managed(timing, dir.path(), 420, Arc::clone(&stage));
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "rolled_back",
               "detail": "no healthy gate in 1s since the restart; img-1-ap1 is staged again"})
    );
    assert!(started.elapsed() >= Duration::from_millis(1400));
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-ap1", "ap1 img-1-ap1"]
    );
}

/// The gate fails at once when the AP comes back with an agent this
/// controller turns away, which can never pass.
#[test]
fn an_unhealthy_gate_is_rolled_back_at_once() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 420, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    wait_for("the gate", || step_of(&r, id) == "gate");
    let (mut other, _) = Agent::versioned(r.c.agents, KEY_AP1, PROTOCOL + 1);
    other.ends();
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "rolled_back");
    let detail = result["detail"].as_str().unwrap();
    assert!(
        detail.starts_with(&format!(
            "unhealthy: its agent speaks protocol {}",
            PROTOCOL + 1
        )),
        "{detail}"
    );
}

/// An AP that comes back during a rollout on another configuration than
/// its latest is signed nothing while the rollout runs, and the latest once
/// it is over: here rolled back to the image it ran, built before that
/// configuration was signed.
#[test]
fn an_ap_back_during_a_rollout_gets_its_configuration_after_it() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, Arc::clone(&stage));
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (acked, _) = judge.answer(&mut ap1);
    asked.join().unwrap().unwrap();
    let id = upgrade(&r, "ap1", "img-2-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    // The AP reboots onto its image while the staging still runs.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(500));
    assert_eq!(wait_result(&r, id)["outcome"], "rolled_back");
    let mut rebooted = Judge {
        ap: "ap1",
        last: 0,
        built,
    };
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (acked.sha256, Ok(())));
}

/// Root's two local commands reach the running controller on its socket:
/// `apply` reads the rendered script on stdin and fails when the AP cannot
/// take it, `image add` hands over an image as the build keeps it.
#[test]
fn the_local_commands_reach_the_running_controller() {
    let dir = TestDir::new();
    let _b = spawn_binary(&dir);
    let config = dir.path().join("config.toml");
    let command = |args: &[&str], stdin: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_u6e-controller"))
            .args(args)
            .arg("--config")
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let script = include_str!("fixtures/u6e-wifi.sh");
    assert_eq!(
        command(&["apply", "ap1"], script),
        (
            false,
            String::new(),
            "u6e-controller: ap1 is not connected".into()
        )
    );
    let (ok, _, why) = command(&["apply", "ap1"], "#!/bin/sh\n");
    assert!(!ok && why.contains("no install_confs"), "{why}");
    let image = build_image(dir.path(), "img-1-ap1", "ap1");
    let image = image.to_str().unwrap();
    assert_eq!(
        command(&["image", "add", image], ""),
        (true, "img-1-ap1 kept for ap1".into(), String::new())
    );
    assert!(dir.path().join("images/img-1-ap1/MANIFEST").exists());
    let (ok, _, usage) = command(&["image"], "");
    assert!(!ok && usage.starts_with("usage:"), "{usage}");
}

/// The controller's message in a frame's body, if it is one.
fn ctl_of(body: &[u8]) -> Option<CtlMsg> {
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend(body);
    decode_frame::<CtlMsg>(&frame).ok()?.map(|(m, _)| m)
}

/// A node exporter on loopback that answers every scrape with `text`.
fn exporter(text: &'static str) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut ask = [0; 1024];
            let _ = s.read(&mut ask);
            let _ = write!(
                s,
                "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n{text}"
            );
        }
    });
    addr
}

/// A client is named by the DHCP server's device for it before its lease's
/// host name and its DNS name, and shows its addresses, lease and vendor.
#[test]
fn clients_are_named_by_their_leases() {
    let leases = exporter(
        "# TYPE kea_lease_expiry_timestamp_seconds gauge\n\
         kea_lease_expiry_timestamp_seconds{device=\"Kitchen tablet\",family=\"ipv4\",\
         hostname=\"tablet\",ip=\"192.0.2.10\",mac=\"02:00:00:00:00:01\",subnet_id=\"1\"} 4.1e+09\n\
         kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv4\",hostname=\"gone\",\
         ip=\"192.0.2.11\",mac=\"02:00:00:00:00:02\",subnet_id=\"1\"} 1e+09\n",
    );
    let dir = TestDir::new();
    let extra = format!("[leases]\nexporters = [\"{leases}\"]\n");
    let r = configured(Timing::default(), dir.path(), 420, Arc::default(), &extra);
    r.dns
        .names
        .lock()
        .unwrap()
        .insert("2001:db8::10".parse().unwrap(), "tab.lan.example".into());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let top = vec![flow("2001:db8::10", "2001:db8:1::1", 10, true)];
    a.send(&AgentMsg::Flows(flows(1, top, 1))).unwrap();
    wait_for("the lease and the DNS name", || {
        let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
        c.get("device").is_some() && c.get("dns").is_some()
    });
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    let keys = [
        "name",
        "device",
        "hostname",
        "dns",
        "dns_confirmed",
        "vendor",
        "addresses",
        "lease_expires",
    ];
    let identity: serde_json::Map<String, Value> = keys
        .iter()
        .map(|k| (k.to_string(), c[*k].clone()))
        .collect();
    assert_eq!(
        Value::Object(identity),
        json!({
            "name": "Kitchen tablet",
            "device": "Kitchen tablet",
            "hostname": "tablet",
            "dns": "tab.lan.example",
            "dns_confirmed": true,
            // A locally administered MAC, as the tests' are.
            "vendor": "Private address",
            // The leased address first, then what only the flows show.
            "addresses": ["192.0.2.10", "2001:db8::10"],
            "lease_expires": 4_100_000_000_000u64,
        })
    );
    let up = format!("wifi_leases_exporter_up{{exporter=\"{leases}\"}} 1");
    assert_eq!(metrics_of(&r, "wifi_leases_exporter_up"), [up]);
    // The expired lease is not counted.
    assert_eq!(
        metrics_of(&r, "wifi_leases_active "),
        ["wifi_leases_active 1"]
    );
    assert!(promtool_accepts(&http_get(r.c.metrics, "/metrics")));
}

/// The far ends of a client's flows are looked up only while a page shows
/// its AP's flows, and their names come with the flows.
#[test]
fn the_far_ends_of_watched_flows_are_named() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let remote: IpAddr = "198.51.100.7".parse().unwrap();
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(remote, "cdn.example.net".into());
    let top = vec![flow("192.0.2.10", "198.51.100.7", 10, true)];
    a.send(&AgentMsg::Flows(flows(1, top.clone(), 1))).unwrap();
    wait_for("the client's address looked up", || {
        r.dns.asked.lock().unwrap().len() == 1
    });
    assert!(!r.dns.asked.lock().unwrap().contains(&remote));
    let mut ui = Ui::subscribe(r.c.http, json!(["ap1"]));
    ui.recv();
    ui.send(&json!({"flows": true}));
    // The flows come with the patch that answers it: the page watches them.
    while ui.recv()["patch"].get("flows").is_none() {}
    a.send(&AgentMsg::Flows(flows(2, top, 1))).unwrap();
    loop {
        let msg = ui.recv();
        let client = &msg["patch"]["flows"]["ap1"]["clients"]["02:00:00:00:00:01"];
        if client["top"][0]["remote_name"] == "cdn.example.net" {
            break;
        }
    }
    assert!(r.dns.asked.lock().unwrap().contains(&remote));
}

/// After its first key frame an AP's client guards are seeded with the IPv4
/// leases and then given the mode the configuration sets; the seed goes
/// again when the leases change.
#[test]
fn the_guards_are_seeded_then_set_up() {
    let leases = exporter(
        "kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv4\",hostname=\"tablet\",\
         ip=\"192.0.2.10\",mac=\"02:00:00:00:00:01\",subnet_id=\"1\"} 4.1e+09\n\
         kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv6\",hostname=\"tablet\",\
         ip=\"2001:db8::10\",mac=\"02:00:00:00:00:01\",subnet_id=\"2\"} 4.1e+09\n",
    );
    let dir = TestDir::new();
    let extra = format!(
        "[leases]\nexporters = [\"{leases}\"]\n[guards]\nenforce = [42]\n\
         static = [{{ mac = \"02:00:00:00:00:09\", ip = \"192.0.2.9\" }}]\n\
         dhcp_servers = [\"192.0.2.53\"]\ndhcp_relays = [\"192.0.2.2\"]\n"
    );
    let r = configured(Timing::default(), dir.path(), 420, Arc::default(), &extra);
    wait_for("the leases read", || {
        metrics_of(&r, "wifi_leases_active ") == ["wifi_leases_active 1"]
    });
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the guards' setup", || {
        a.hears_nothing(Duration::from_millis(100));
        a.guards.len() >= 2
    });
    let leased = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: Some(4_100_000_000_000),
    };
    let mode = GuardConfig {
        enforce: vec![42],
        statics: vec![Binding {
            mac: [2, 0, 0, 0, 0, 9],
            ip: "192.0.2.9".parse().unwrap(),
            expires_ms: None,
        }],
        dhcp_servers: vec!["192.0.2.53".parse().unwrap()],
        dhcp_relays: vec!["192.0.2.2".parse().unwrap()],
    };
    assert_eq!(
        a.guards[..2],
        [CtlMsg::SeedBindings(vec![leased]), CtlMsg::Guards(mode)]
    );
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["guards"], json!({"enforce": [42], "statics": 1}));
}

/// A controller that has read no lease yet (its exporter does not answer,
/// as after a restart with the DHCP nodes away) seeds no AP with an empty
/// table: the AP is given the mode alone.
#[test]
fn no_seed_before_the_leases_are_read() {
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = gone.local_addr().unwrap();
    drop(gone);
    let dir = TestDir::new();
    let extra = format!("[leases]\nexporters = [\"{addr}\"]\n[guards]\nenforce = [42]\n");
    let r = configured(Timing::default(), dir.path(), 420, Arc::default(), &extra);
    wait_for("the failed read", || {
        metrics_of(&r, "wifi_leases_exporter_up")
            == [format!("wifi_leases_exporter_up{{exporter=\"{addr}\"}} 0")]
    });
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the mode", || {
        a.hears_nothing(Duration::from_millis(100));
        !a.guards.is_empty()
    });
    a.hears_nothing(Duration::from_millis(500));
    assert!(
        matches!(a.guards[..], [CtlMsg::Guards(_)]),
        "{:?}",
        a.guards
    );
}

/// Without the leases the guards are never told to enforce: a client that
/// roamed in would be unknown to its new AP.
#[test]
fn no_enforcing_without_the_leases() {
    let dir = TestDir::new();
    let extra = "[guards]\nenforce = [42]\n";
    let r = configured(Timing::default(), dir.path(), 420, Arc::default(), extra);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the mode", || {
        a.hears_nothing(Duration::from_millis(100));
        !a.guards.is_empty()
    });
    assert_eq!(a.guards, [CtlMsg::Guards(GuardConfig::default())]);
}

/// An AP's bindings show on its clients, and its guards' violations are
/// events and counted.
#[test]
fn violations_are_events_and_counted() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let bound = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: Some(4_100_000_000_000),
    };
    a.send(&AgentMsg::Bindings(vec![bound])).unwrap();
    a.send(&AgentMsg::GuardDrops(vec![
        (Guard::Arp, 7),
        (Guard::Tag, 1),
    ]))
    .unwrap();
    let v = Violation {
        guard: Guard::Arp,
        mac: MAC,
        ifname: "wlan5".into(),
        vlan: 42,
        ip: Some("192.0.2.66".parse().unwrap()),
        detail: "uses 192.0.2.66, bound to no client".into(),
        dropped: false,
        repeats: 2,
    };
    let at = now_ms();
    let ev = Event {
        at_ms: at,
        kind: EventKind::GuardViolation(v),
    };
    a.send(&AgentMsg::Event(ev)).unwrap();
    wait_for("the violation", || {
        let events = json_get(r.c.http, "/api/events");
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "guard")
    });
    let events = json_get(r.c.http, "/api/events");
    let e = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "guard")
        .unwrap();
    assert_eq!(
        *e,
        json!({
            "ap": "ap1", "at": at, "kind": "guard", "guard": "arp",
            "mac": "02:00:00:00:00:01", "bss": "wlan5", "vlan": 42, "ip": "192.0.2.66",
            "detail": "uses 192.0.2.66, bound to no client", "dropped": false, "repeats": 2,
        })
    );
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    assert_eq!(
        c["bound"],
        json!([{"ip": "192.0.2.10", "expires": 4_100_000_000_000u64}])
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_violations_total{"),
        ["wifi_guard_violations_total{ap=\"ap1\",guard=\"arp\",vlan=\"42\"} 3"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_dropped_total{"),
        [
            "wifi_guard_dropped_total{ap=\"ap1\",guard=\"arp\"} 7",
            "wifi_guard_dropped_total{ap=\"ap1\",guard=\"tag\"} 1"
        ]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_bindings{"),
        ["wifi_guard_bindings{ap=\"ap1\"} 1"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_sleep_proxy_total{"),
        [
            "wifi_guard_sleep_proxy_total{ap=\"ap1\"} 0",
            "wifi_guard_sleep_proxy_total{ap=\"ap2\"} 0"
        ]
    );
    assert!(promtool_accepts(&http_get(r.c.metrics, "/metrics")));
}

/// The live case: a speaker offering a sleep proxy answers for a laptop's
/// address while the laptop sleeps, still associated, and claims it in ARP.
/// The report is the proxy's, on the Events page and both timelines, and
/// counted apart from the violations.
#[test]
fn a_sleep_proxys_report_is_no_violation() {
    const SPEAKER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0e];
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let bound = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: None,
    };
    a.send(&AgentMsg::Bindings(vec![bound])).unwrap();
    let speaker = MdnsDevice {
        mac: SPEAKER,
        port: "wlan5.42".into(),
        vlan: 42,
        wifi: true,
        host: "Laptop.local".into(),
        addrs: vec![MdnsAddr {
            ip: "192.0.2.10".parse().unwrap(),
            ttl_s: 120,
            at_ms: 990_000,
        }],
        first_ms: 0,
        last_ms: 990_000,
        queries: 0,
        responses: 3,
    };
    let offer = MdnsOffer {
        mac: SPEAKER,
        instance: "70-35-60-63.1 Speaker._sleep-proxy._udp.local".into(),
        service: "_sleep-proxy._udp.local".into(),
        target: "Speaker.local".into(),
        port: 61_000,
        txt: Vec::new(),
        first_ms: 0,
        ttl_s: 4500,
        announced_ms: 900_000,
        withdrawn: None,
        answered: 1,
        missed: 0,
        missed_in_row: 0,
        answered_ms: Some(990_000),
        missed_ms: None,
        missed_by: None,
    };
    a.send(&AgentMsg::Services(Services {
        full: true,
        now_ms: 1_000_000,
        devices: vec![speaker],
        offers: vec![offer],
        ..Services::default()
    }))
    .unwrap();
    let v = Violation {
        guard: Guard::Arp,
        mac: SPEAKER,
        ifname: "wlan5".into(),
        vlan: 42,
        ip: Some("192.0.2.10".parse().unwrap()),
        detail: "claims 192.0.2.10, bound to 02:00:00:00:00:01".into(),
        dropped: false,
        repeats: 1,
    };
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ev = Event {
        at_ms,
        kind: EventKind::GuardViolation(v),
    };
    a.send(&AgentMsg::Event(ev)).unwrap();
    let guard = || {
        let events = json_get(r.c.http, "/api/events");
        let mut events = events.as_array().unwrap().iter();
        events.rfind(|e| e["kind"] == "guard").cloned()
    };
    wait_for("the report", || guard().is_some());
    let e = guard().unwrap();
    assert_eq!(
        (&e["mac"], &e["sleep_proxy_for"]),
        (&json!("02:00:00:00:00:0e"), &json!("02:00:00:00:00:01"))
    );
    assert!(metrics_of(&r, "wifi_guard_violations_total{").is_empty());
    assert_eq!(
        metrics_of(&r, "wifi_guard_sleep_proxy_total{"),
        [
            "wifi_guard_sleep_proxy_total{ap=\"ap1\"} 2",
            "wifi_guard_sleep_proxy_total{ap=\"ap2\"} 0"
        ]
    );
    let timeline = &json_get(r.c.http, &format!("{CLIENT}/history"))["timeline"];
    let turn = timeline
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "sleep-proxy");
    assert_eq!(turn.unwrap()["proxy"], "02:00:00:00:00:0e");
    assert!(promtool_accepts(&http_get(r.c.metrics, "/metrics")));
}

/// A stand-in for the Loki RADIUS's log is shipped to: every request gets
/// the lines `answer` holds now, which are counted.
fn fake_loki(answer: Arc<Mutex<String>>, asked: Arc<Mutex<u32>>) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut buf = [0; 8192];
            let _ = s.read(&mut buf);
            *asked.lock().unwrap() += 1;
            let body = answer.lock().unwrap().clone();
            let head = "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n";
            let _ = s.write_all(format!("{head}{body}").as_bytes());
        }
    });
    addr
}

/// Loki's answer of `lines`, each (milliseconds, text), from one node.
fn loki_lines(lines: &[(u64, String)]) -> String {
    let values: Vec<Value> = lines
        .iter()
        .map(|(ms, l)| json!([(ms * 1_000_000).to_string(), l]))
        .collect();
    let stream = json!({"stream": {"host": "radius1.example.org"}, "values": values});
    json!({"status": "success", "data": {"result": [stream]}}).to_string()
}

fn eap_tls(identity: &str) -> u6e_proto::msg::StationAuth {
    u6e_proto::msg::StationAuth {
        akm: 0x000f_ac05,
        auth_alg: 0,
        authorized: true,
        identity: identity.into(),
        eap_method: 13,
        reauth_s: 0,
    }
}

/// Who a client is and how it got on, joined from its AP and RADIUS's log:
/// its identity, method and certificate on the client and in its history,
/// its sessions and timeline, the client that failed with both sides'
/// reasons, and the identity's series.
#[test]
fn identity_sessions_timeline_and_auth_problems() {
    let dir = TestDir::new();
    let now = now_ms();
    let failing = [0x02, 0, 0, 0, 0, 0x02];
    let lines = vec![
        (
            now - 5000,
            "t|ACCEPT|host/pc1|02-00-00-00-00-01|ap1|192.0.2.16|eap|271231235959Z|host/pc1".to_owned(),
        ),
        (
            now - 3000,
            "t|REJECT|bob=40example.org|02-00-00-00-00-02|ap1|192.0.2.16|Not authorized for Wi-Fi||"
                .to_owned(),
        ),
    ];
    let answer = Arc::new(Mutex::new(loki_lines(&lines)));
    let asked = Arc::new(Mutex::new(0));
    let loki = fake_loki(Arc::clone(&answer), Arc::clone(&asked));
    let extra = format!("[radius]\nloki = \"{loki}\"\nselector = '{{job=\"radius-auth\"}}'\n");
    let r = configured(
        Timing::default(),
        dir.path(),
        420,
        Arc::new(FakeStage::default()),
        &extra,
    );
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "Corp")];
    let mut s = snapshot(1, bsss.clone(), vec![station(MAC, 0, -54)]);
    s.auth = vec![(MAC, eap_tls("host/pc1"))];
    a.send(&AgentMsg::Key(s)).unwrap();
    for (at_ms, kind) in [
        (
            now - 2000,
            EventKind::EapStart {
                mac: failing,
                bss: 0,
            },
        ),
        (
            now - 1000,
            EventKind::EapTimeout {
                mac: failing,
                bss: 0,
                server: false,
            },
        ),
    ] {
        a.send(&AgentMsg::Event(Event { at_ms, kind })).unwrap();
    }
    let history = || json_get(r.c.http, "/api/clients/02:00:00:00:00:01/history");
    wait_for("RADIUS's verdicts and the client's session", || {
        let h = history();
        h["timeline"].as_array().is_some_and(|t| t.len() == 2) && h["radius"] == "up"
    });
    let h = history();
    let id = &h["identity"];
    assert_eq!(
        (
            &id["method"],
            &id["identity"],
            &id["vlan"],
            &id["connected"]
        ),
        (
            &json!("EAP-TLS"),
            &json!("host/pc1"),
            &json!(42),
            &json!(true)
        )
    );
    assert_eq!(id["cert_expires"], json!(1_830_297_599_000u64));
    let kinds: Vec<&str> = h["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    // It associated a minute ago (its connected time), RADIUS answered since.
    assert_eq!(kinds, ["radius", "joined"], "newest first");
    let joined = &h["timeline"][1];
    assert_eq!(
        (&joined["identity"], &joined["authorized"]),
        (&json!("host/pc1"), &json!(true))
    );
    let c = json_get(r.c.http, "/api/clients");
    let auth = &c["02:00:00:00:00:01"]["auth"];
    assert_eq!(
        (&auth["method"], &auth["ft"]),
        (&json!("EAP-TLS"), &json!(false))
    );

    // RADIUS's reject comes from the log reader and the timeout from the
    // AP: the reject alone is one failed attempt, so wait for both.
    wait_for("the client's EAP timeout listed", || {
        let p = json_get(r.c.http, "/api/auth-problems");
        p["clients"].as_array().is_some_and(|c| {
            c.len() == 1
                && c[0]["mac"] == "02:00:00:00:00:02"
                && c[0]["attempts"] == 2
                && c[0]["ap_side"]["kind"] == "eap-timeout"
        })
    });
    let problems = json_get(r.c.http, "/api/auth-problems");
    let rows = problems["clients"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{problems}");
    let row = &rows[0];
    assert_eq!(row["mac"], "02:00:00:00:00:02");
    assert_eq!(row["attempts"], 2);
    // The User-Name RADIUS rejected is only what the client claimed.
    assert_eq!(row["radius"]["claimed"], "bob@example.org");
    assert_eq!(row.get("user"), None);
    assert_eq!(row["radius"]["detail"], "Not authorized for Wi-Fi");
    assert_eq!(
        (&row["ap_side"]["kind"], &row["ap_side"]["reached_radius"]),
        (&json!("eap-timeout"), &json!(true))
    );
    assert_eq!(row["connected"], false);
    // It associates again and is in EAP, not authorized: it has not got on.
    let mut s = snapshot(
        2,
        bsss.clone(),
        vec![station(MAC, 0, -54), station(failing, 0, -60)],
    );
    let mid_eap = u6e_proto::msg::StationAuth {
        authorized: false,
        ..eap_tls("bob@example.org")
    };
    s.auth = vec![(MAC, eap_tls("host/pc1")), (failing, mid_eap)];
    a.send(&AgentMsg::Key(s)).unwrap();
    wait_for("the client in EAP", || {
        r.c.state.read().sessions.open_of(&failing).is_some()
    });
    let row = &json_get(r.c.http, "/api/auth-problems")["clients"][0];
    assert_eq!(
        (&row["connected"], row.get("connected_since")),
        (&json!(false), None)
    );
    // Its timeline's join says the identity is only claimed.
    let path = "/api/clients/02:00:00:00:00:02/history";
    let joined = json_get(r.c.http, path)["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "joined" && e.get("identity").is_some())
        .cloned()
        .unwrap();
    assert_eq!(
        (&joined["identity"], &joined["authorized"]),
        (&json!("bob@example.org"), &json!(false))
    );

    // The client leaves: its session ends, and counts for its identity.
    let e = Event {
        at_ms: now_ms(),
        kind: EventKind::Disassoc { mac: MAC, bss: 0 },
    };
    a.send(&AgentMsg::Event(e)).unwrap();
    wait_for("the session's end", || {
        history()["sessions"][0]["why"] == "left"
    });
    assert_eq!(
        metrics_of(&r, "wifi_identity_sessions_total{"),
        ["wifi_identity_sessions_total{identity=\"host/pc1\"} 1"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_client_cert_expiry_timestamp_seconds{"),
        ["wifi_client_cert_expiry_timestamp_seconds{cn=\"host/pc1\"} 1830297599"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_radius_log_up "),
        ["wifi_radius_log_up 1"]
    );
    // The newest verdict read: the reject, 3 s before the start.
    let newest = (now - 3000) as f64 / 1000.0;
    assert_eq!(
        metrics_of(&r, "wifi_radius_last_verdict_timestamp_seconds "),
        [format!(
            "wifi_radius_last_verdict_timestamp_seconds {newest}"
        )]
    );
    assert!(promtool_accepts(&http_get(r.c.metrics, "/metrics")));
    // A MAC that is none is refused; one never seen has no history.
    let (head, _) = http_request(r.c.http, "/api/clients/nonsense/history", "");
    assert!(head.starts_with("http/1.1 400"), "{head}");
    let none = json_get(r.c.http, "/api/clients/02:00:00:00:00:09/history");
    assert_eq!(
        (&none["sessions"], &none["timeline"]),
        (&json!([]), &json!([]))
    );
    assert!(*asked.lock().unwrap() >= 1);
}

/// A Loki that answers nothing usable leaves RADIUS's side out and says
/// so; the APs' side is all there.
#[test]
fn without_loki_the_radius_side_is_left_out() {
    let dir = TestDir::new();
    let answer = Arc::new(Mutex::new("<html>".to_owned()));
    let loki = fake_loki(answer, Arc::new(Mutex::new(0)));
    let extra = format!("[radius]\nloki = \"{loki}\"\nselector = '{{job=\"x\"}}'\n");
    let r = configured(
        Timing::default(),
        dir.path(),
        420,
        Arc::new(FakeStage::default()),
        &extra,
    );
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(
        1,
        vec![bss("wlan5", "Corp")],
        Vec::new(),
    )))
    .unwrap();
    let e = Event {
        at_ms: now_ms(),
        kind: EventKind::EapFail { mac: MAC, bss: 0 },
    };
    a.send(&AgentMsg::Event(e)).unwrap();
    wait_for("the failure listed", || {
        let p = json_get(r.c.http, "/api/auth-problems");
        p["clients"].as_array().is_some_and(|c| c.len() == 1) && p["radius"] == "down"
    });
    let p = json_get(r.c.http, "/api/auth-problems");
    assert_eq!(p["clients"][0]["ap_side"]["kind"], "eap-failed");
    assert!(p["clients"][0].get("radius").is_none());
    assert_eq!(
        metrics_of(&r, "wifi_radius_log_up "),
        ["wifi_radius_log_up 0"]
    );
    // No verdict read yet: no time of one, which an alert could take for
    // the epoch.
    assert!(metrics_of(&r, "wifi_radius_last_verdict_timestamp_seconds ").is_empty());
}

/// What a pair's AP reads of mDNS, its boot clock at 1 000 000: the phone
/// browses for AirPlay, the left answers, the right has missed the last
/// `missed` browses.
fn pair_read(full: bool, missed: u16) -> Services {
    const LEFT: [u8; 6] = [2, 0, 0, 0, 0, 0x0a];
    const RIGHT: [u8; 6] = [2, 0, 0, 0, 0, 0x0b];
    let device = |mac| MdnsDevice {
        mac,
        port: "wlan5.42".into(),
        vlan: 42,
        wifi: true,
        host: String::new(),
        addrs: Vec::new(),
        first_ms: 0,
        last_ms: 1_000_000,
        queries: 1,
        responses: 1,
    };
    let offer = |mac, label: &str, leader: &str, missed_in_row: u16| MdnsOffer {
        mac,
        instance: format!("{label}._airplay._tcp.local"),
        service: "_airplay._tcp.local".into(),
        target: format!("{label}.local"),
        port: 7000,
        txt: vec![("gid".into(), "G1".into()), ("igl".into(), leader.into())],
        first_ms: 0,
        ttl_s: 4500,
        announced_ms: 990_000,
        withdrawn: None,
        answered: 1,
        missed: u32::from(missed_in_row),
        missed_in_row,
        answered_ms: Some(990_000),
        missed_ms: (missed_in_row > 0).then_some(999_000),
        missed_by: (missed_in_row > 0).then_some(MAC),
    };
    Services {
        full,
        now_ms: 1_000_000,
        devices: vec![device(MAC), device(LEFT), device(RIGHT)],
        offers: vec![
            offer(LEFT, "Left", "1", 0),
            offer(RIGHT, "Right", "0", missed),
        ],
        queries: vec![MdnsQuery {
            mac: MAC,
            name: "_airplay._tcp.local".into(),
            qtype: 12,
            unicast: false,
            count: 4,
            last_ms: 999_000,
            answered_by: vec![LEFT],
            missed_by: if missed > 0 { vec![RIGHT] } else { vec![] },
            known: vec![],
            unlisted: 0,
            unanswered: 0,
        }],
        packets: 12,
        limited: 3,
        ..Services::default()
    }
}

/// What an AP reads of mDNS reaches the API, the metrics and the events:
/// a stereo pair whose right speaker stops answering the phone's browses.
#[test]
fn services_reach_the_api_the_metrics_and_the_events() {
    const PHONE: &str = "02:00:00:00:00:01";
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    a.send(&AgentMsg::Services(pair_read(true, 0))).unwrap();
    a.send(&AgentMsg::Services(pair_read(false, 3))).unwrap();
    wait_for("the change", || r.c.state.read().services.events.len() == 1);

    let v = json_get(r.c.http, "/api/services");
    assert_eq!(v["devices"].as_array().unwrap().len(), 3);
    let phone = &v["devices"][0];
    assert_eq!(
        (phone["mac"].as_str(), phone["band"].as_str()),
        (Some(PHONE), Some("5"))
    );
    assert_eq!(phone["queries"][0]["missed_by"][0], "02:00:00:00:00:0b");
    let group = &v["groups"][0]["members"];
    assert_eq!(
        (group[0]["label"].as_str(), group[0]["leader"].as_bool()),
        (Some("Left"), Some(true))
    );
    assert_eq!(v["devices"][2]["offers"][0]["status"], "silent");
    let one = json_get(r.c.http, "/api/services?device=02:00:00:00:00:0b");
    assert_eq!(one["devices"].as_array().unwrap().len(), 2);
    let see = json_get(
        r.c.http,
        &format!("/api/services/see?from={PHONE}&to=02:00:00:00:00:0b"),
    );
    assert_eq!(see["verdicts"][0]["outcome"], "missed");
    let (head, _) = http_request(r.c.http, "/api/services/see?from=x&to=y", "");
    assert!(head.starts_with("http/1.1 400"), "{head}");

    let events = json_get(r.c.http, "/api/events");
    let change = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "service")
        .unwrap();
    assert_eq!(
        (change["change"].as_str(), change["by"].as_str()),
        (Some("silent"), Some(PHONE))
    );
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_mdns_devices{ap=\"ap1\"} 3",
        "wifi_mdns_offers{ap=\"ap1\"} 2",
        "wifi_mdns_offers_silent{ap=\"ap1\"} 1",
        "wifi_mdns_packets_total{ap=\"ap1\"} 12",
        "wifi_mdns_limited_total{ap=\"ap1\"} 3",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
}

/// A client's far ends are looked up once its traffic page shows them, not
/// before, and named at the page's next read.
#[test]
fn a_clients_destinations_are_named_once_a_page_shows_them() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let far: IpAddr = "198.51.100.1".parse().unwrap();
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(far, "one.example.org".into());
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 100, 1000)])))
        .unwrap();
    a.send(&AgentMsg::Flows(flows_of(2, &[(1, 200, 3000)])))
        .unwrap();
    wait_for("the client's address looked up", || {
        !r.dns.asked.lock().unwrap().is_empty()
    });
    assert!(!r.dns.asked.lock().unwrap().contains(&far));
    let path = "/api/clients/02:00:00:00:00:01/traffic";
    let traffic = || serde_json::from_str::<Value>(&http_request(r.c.http, path, ADMIN).1).unwrap();
    // A viewer sees its volumes alone, and looks nothing up.
    let viewer = json_get(r.c.http, path);
    assert_eq!(
        (
            viewer["destinations"].as_bool(),
            viewer["top"].as_array().map(Vec::len)
        ),
        (Some(false), Some(0))
    );
    assert!(!r.dns.asked.lock().unwrap().contains(&far));
    // The first summary's lookup can come before the second summary, the
    // one that counts the far end, is taken.
    let mut first = Value::Null;
    wait_for("the far end counted", || {
        first = traffic();
        first["top"][0]["ip"] == "198.51.100.1"
    });
    assert!(first["top"][0].get("name").is_none());
    wait_for("the far end named", || {
        traffic()["top"][0]["name"] == "one.example.org"
    });
    assert!(r.dns.asked.lock().unwrap().contains(&far));
}

/// A client's experience is in the state; its steer, roam and their
/// outcome reach `/api/roaming` and the metrics, every kind and answer of
/// every AP exported.
#[test]
fn roams_steering_and_experience_reach_the_api_and_the_metrics() {
    let r = controller(Timing::default());
    let mut ap1 = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let mut ap2 = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let he = StationCaps {
        mode: RateMode::He,
        nss: 2,
        mcs: 11,
        width_mhz: 160,
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let mut s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -74)]);
    s.caps = vec![(MAC, he)];
    ap1.send(&AgentMsg::Key(s.clone())).unwrap();
    // A tick on: frames sent, the radio busier.
    s.seq = 2;
    s.stations[0].tx_packets += 2000;
    s.stations[0].tx_rate_kbps = 648_500;
    let radio = &mut s.radios[0];
    (radio.active_ms, radio.busy_ms, radio.tx_ms) = (12_000, 2600, 550);
    ap1.send(&AgentMsg::Key(s)).unwrap();
    wait_for("the second snapshot", || seq_of(&r, "ap1") == Some(2));
    let clients = json_get(r.c.http, "/api/clients");
    let e = &clients["02:00:00:00:00:01"]["experience"];
    assert_eq!(e["parts"]["signal"], json!({"score": 30.0, "value": -74.0}));
    assert_eq!(e["parts"]["contention"]["value"], 2.5);
    assert_eq!(e["parts"]["rate"]["score"], 72.0);
    assert_eq!(
        (e["score"].as_u64(), e["failed_roams"].as_u64()),
        (Some(70), Some(0))
    );
    let aps = json_get(r.c.http, "/api/aps");
    assert_eq!(aps["ap1"]["experience"]["clients"], 1);
    assert_eq!(aps["ap1"]["experience"]["score"], 70);

    // ap2's BSSs name its events.
    ap2.send(&AgentMsg::Key(snapshot(
        1,
        vec![bss("wlan5", "Guest")],
        vec![],
    )))
    .unwrap();
    wait_for("ap2's snapshot", || seq_of(&r, "ap2") == Some(1));
    let target = [0x02, 0, 0, 0, 0x10, 0x02];
    let answer = EventKind::BtmResponse {
        mac: MAC,
        bss: 0,
        status: 0,
        target: Some(target),
    };
    ap1.send(&AgentMsg::Event(Event {
        at_ms: now(),
        kind: answer,
    }))
    .unwrap();
    let roaming = || json_get(r.c.http, "/api/roaming");
    let listed = |v: Value, key: &str| v[key].as_array().is_some_and(|l| !l.is_empty());
    wait_for("the steer", || listed(roaming(), "steering"));
    ap2.send(&AgentMsg::Event(Event {
        at_ms: now(),
        kind: EventKind::Assoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    wait_for("the roam", || listed(roaming(), "roams"));
    let v = roaming();
    let roam = &v["roams"][0];
    assert_eq!(
        (roam["from"]["ap"].as_str(), roam["to"]["ap"].as_str()),
        (Some("ap1"), Some("ap2"))
    );
    assert_eq!(
        (roam["before"].as_i64(), roam["pending"].as_bool()),
        (Some(-74), Some(true))
    );
    assert_eq!(roam["steered"]["origin"], "ap");
    let steer = &v["steering"][0];
    assert_eq!(
        (steer["status"].as_u64(), steer["target"].as_str()),
        (Some(0), Some("02:00:00:00:10:02"))
    );
    assert_eq!(steer["outcome"]["moved"]["ap"], "ap2");
    assert_eq!(v["aps"]["ap2"]["roams"], 1);
    assert_eq!(v["settings"]["sticky_dbm"], -72);
    let mine = json_get(r.c.http, "/api/roaming?client=02:00:00:00:00:01");
    assert_eq!(mine["client"]["roams"], 1);
    let (head, _) = http_request(r.c.http, "/api/roaming?client=nope", "");
    assert!(head.starts_with("http/1.1 400"), "{head}");

    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_steering_total{ap=\"ap1\",answer=\"accepted\"} 1",
        "wifi_steering_total{ap=\"ap2\",answer=\"none\"} 0",
        "wifi_steering_moved_total{ap=\"ap1\"} 1",
        "wifi_roams_total{ap=\"ap2\",kind=\"unknown\"} 0",
        "wifi_roams_total{ap=\"ap1\",kind=\"ft\"} 0",
        "wifi_clients_sticky{ap=\"ap2\"} 0",
        "wifi_sticky_seconds_total{ap=\"ap1\"} 0",
        "wifi_roam_failures_total{ap=\"ap2\"} 0",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    // A client without a name has no series of its own.
    assert!(!body.contains("wifi_client_experience{"), "{body}");
    assert!(promtool_accepts(&body));
}

/// What the AP speed tests of these tests take: a second each way, four
/// chunks at most.
fn quick_tests(open: Duration, run: Duration) -> Timing {
    let mut t = Timing::default();
    t.speedtest.ap = u6e_controller::speedtest::ap::Limits {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
        open,
        run,
    };
    t
}

impl Agent {
    /// A test connection of the AP `pem` opening test `id`, the protocols
    /// agreed.
    fn open_test(addr: SocketAddr, pem: &str, id: u64) -> Agent {
        let (mut t, theirs) = Agent::versioned(addr, pem, PROTOCOL);
        assert_eq!(theirs, PROTOCOL);
        t.send(&AgentMsg::SpeedTestOpen { id }).unwrap();
        t
    }

    /// Reads one direction's chunks to their end; their filler bytes.
    fn take_chunks(&mut self) -> io::Result<u64> {
        let mut c = Chunks::default();
        loop {
            let closed = match self.conn.reader().read_to_end(&mut self.buf) {
                Ok(_) => true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => return Err(e),
            };
            let used = c.take(&self.buf).map_err(io::Error::other)?;
            self.buf.drain(..used);
            if c.ended() {
                return Ok(c.bytes());
            }
            if closed || self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// Sends chunks of `lens` and the end.
    fn send_chunks(&mut self, lens: &[usize]) {
        let zeros = vec![0; CHUNK];
        for &len in lens {
            self.send_bytes(&speedtest::header(len)).unwrap();
            self.send_bytes(&zeros[..len]).unwrap();
        }
        self.send_bytes(&speedtest::header(0)).unwrap();
    }
}

/// An admin asks `ap` for a speed test, which `a` answers as started; the
/// test's id.
fn ask_test(r: &Running, a: &mut Agent, ap: &str) -> u64 {
    let http = r.c.http;
    let path = format!("/api/aps/{ap}/speedtest");
    let asked = thread::spawn(move || post(http, &path, &format!("{SAME_SITE}{ADMIN}"), "{}"));
    let kind = CommandKind::SpeedTest {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
    };
    let id = a.expect_command(kind);
    a.reply(id, true, "started");
    let (status, body) = asked.join().unwrap();
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["id"], id.to_string());
    id
}

fn test_status(r: &Running, id: u64) -> Option<&'static str> {
    let s = r.c.state.read();
    s.speedtests.ap_test(id).map(|t| t.status.name())
}

#[test]
fn an_ap_speed_test_runs_on_a_connection_of_its_own() {
    let r = controller(quick_tests(WAIT, WAIT));
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let id = ask_test(&r, &mut a, "ap1");
    assert_eq!(test_status(&r, id), Some("running"));
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    // The download: the four chunks the limits allow, well within its second.
    assert_eq!(t.take_chunks().unwrap(), 4 * CHUNK as u64);
    t.send_chunks(&[CHUNK, CHUNK, 7]);
    let report = SpeedTestReport {
        id,
        down_bytes: 4 * CHUNK as u64,
        down_us: 200_000,
        cpu_down: u6e_proto::msg::CpuUse {
            busy_permille: 615,
            thread_permille: 980,
        },
        cpu_up: u6e_proto::msg::CpuUse {
            busy_permille: 700,
            thread_permille: 990,
        },
    };
    t.send(&AgentMsg::SpeedTestReport(report)).unwrap();
    wait_for("the test's end", || test_status(&r, id) == Some("done"));
    let res =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .result
            .unwrap();
    assert_eq!(res.down.bytes, 4 * CHUNK as u64);
    assert_eq!(res.up.bytes, 2 * CHUNK as u64 + 7);
    // 262 144 B in 0.2 s, as the agent timed it.
    assert_eq!(res.down.bits_per_second().round(), 10_485_760.0);
    assert!(res.up.us > 0);
    let v = ws_speedtests(&r);
    assert_eq!(v[0]["status"], "done");
    assert_eq!(v[0]["cpu"]["down"]["busy"], 61.5);
    assert_eq!(v[0]["user"], "alice");
    let events = json_get(r.c.http, "/api/events");
    let ev = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "speedtest")
        .unwrap();
    assert_eq!(ev["ok"], true, "{ev}");
    let detail = ev["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("download 10.5 Mbit/s, upload ")
            && detail
                .ends_with("the AP's CPU 61 % and 70 %, the test's own 98 % and 99 % of a core"),
        "{detail}"
    );
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"ap\",result=\"ok\"} 1",
        "wifi_speedtests_total{kind=\"ap\",result=\"refused\"} 0",
        "wifi_ap_speedtest_bytes_per_second{ap=\"ap1\",direction=\"down\"} 1310720",
        "wifi_ap_speedtest_cpu_busy_ratio{ap=\"ap1\",direction=\"up\"} 0.7",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(metrics_of(&r, "wifi_ap_speedtest_timestamp_seconds{ap=\"ap1\"}").len() == 1);
    assert!(promtool_accepts(&body));
}

/// The live view's speed tests, as a WebSocket's first state has them.
fn ws_speedtests(r: &Running) -> Value {
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    ui.recv()["key"]["speedtests"]["aps"].clone()
}

#[test]
fn an_ap_speed_test_is_an_admins_and_one_at_a_time() {
    let r = controller(quick_tests(WAIT, WAIT));
    let mut a1 = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let path = "/api/aps/ap1/speedtest";
    let viewer = format!("{SAME_SITE}X-Forwarded-Preferred-Username: bob\r\n");
    assert_eq!(post(r.c.http, path, &viewer, "{}").0, 403);
    assert_eq!(post(r.c.http, path, ADMIN, "{}").0, 403, "cross-site");
    let admin = format!("{SAME_SITE}{ADMIN}");
    // ap2 is configured but not connected.
    let (status, body) = post(r.c.http, "/api/aps/ap2/speedtest", &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("ap2 is not connected"))
    );
    assert_eq!(
        post(r.c.http, "/api/aps/ap9/speedtest", &admin, "{}").0,
        404
    );
    // A held AP is not tested.
    r.c.state.write().hold("ap1", "maintenance").unwrap();
    let (status, body) = post(r.c.http, path, &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("ap1 is held: maintenance"))
    );
    r.c.state.write().release("ap1").unwrap();
    // Refused by the AP (one runs there already).
    let http = r.c.http;
    let asked = thread::spawn(move || post(http, path, &format!("{SAME_SITE}{ADMIN}"), "{}"));
    let kind = CommandKind::SpeedTest {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
    };
    let id = a1.expect_command(kind.clone());
    a1.reply(id, false, "a speed test runs already");
    let (status, body) = asked.join().unwrap();
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("a speed test runs already"))
    );
    assert_eq!(test_status(&r, id), Some("failed"));
    // While one runs, no other, and no configuration or radio command to its AP.
    let mut a2 = ap_with_client(&r, KEY_AP2, "ap2", &[]);
    let id = ask_test(&r, &mut a1, "ap1");
    let (status, body) = post(r.c.http, "/api/aps/ap2/speedtest", &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("a speed test of ap1 runs"))
    );
    let refused =
        r.c.state
            .write()
            .apply_config("ap1", Vec::new())
            .unwrap_err();
    assert_eq!(refused, "a speed test of ap1 runs");
    a2.hears_nothing(Duration::from_millis(100));
    let body = http_get(r.c.metrics, "/metrics");
    let refusals = "wifi_speedtests_total{kind=\"ap\",result=\"refused\"} 3";
    assert!(body.lines().any(|l| l == refusals), "{body}");
    drop(Agent::open_test(r.c.agents, KEY_AP1, id));
    wait_for("the test's end", || test_status(&r, id) == Some("failed"));
}

/// The page that asked for a test went away while its AP had not answered:
/// the test ends all the same, and holds up no later one.
#[test]
fn a_test_whose_page_went_away_still_ends() {
    let mut timing = quick_tests(WAIT, WAIT);
    timing.command = Duration::from_millis(500);
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let admin = format!("{SAME_SITE}{ADMIN}");
    let page = open_post(r.c.http, "/api/aps/ap1/speedtest", &admin, 0, &[]);
    let CtlMsg::Command(asked) = a.expect() else {
        panic!("not the test's command");
    };
    drop(page);
    wait_for("the test's end", || {
        test_status(&r, asked.id) == Some("failed")
    });
    a.reply(asked.id, true, "started");
    ask_test(&r, &mut a, "ap1");
}

#[test]
fn only_the_ap_a_test_was_asked_of_opens_it_once_and_in_time() {
    let r = controller(quick_tests(Duration::from_millis(600), WAIT));
    let mut a1 = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let _a2 = ap_with_client(&r, KEY_AP2, "ap2", &[]);
    let id = ask_test(&r, &mut a1, "ap1");
    // Another AP's key, or an id no test has: closed without a byte.
    for (pem, id) in [(KEY_AP2, id), (KEY_AP1, id + 100)] {
        let mut t = Agent::open_test(r.c.agents, pem, id);
        assert_eq!(
            t.take_chunks().unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    assert_eq!(test_status(&r, id), Some("running"));
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(t.take_chunks().unwrap(), 4 * CHUNK as u64);
    // A second opening of the same test is refused while the first runs.
    let mut again = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(
        again.take_chunks().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    drop(t);
    wait_for("the test's end", || test_status(&r, id) == Some("failed"));
    // A test its AP never opens fails once its time to open is up.
    let id = ask_test(&r, &mut a1, "ap1");
    wait_for("the unopened test's end", || {
        test_status(&r, id) == Some("failed")
    });
    let detail =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .detail
            .clone();
    assert_eq!(detail, "the AP did not open the test's connection in 600ms");
    let mut late = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(
        late.take_chunks().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn an_ap_that_stalls_its_test_fails_it_at_its_time() {
    let r = controller(quick_tests(WAIT, Duration::from_millis(1500)));
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let id = ask_test(&r, &mut a, "ap1");
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    t.take_chunks().unwrap();
    // No upload, no report.
    let start = Instant::now();
    wait_for("the stalled test's end", || {
        test_status(&r, id) == Some("failed")
    });
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    let detail =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .detail
            .clone();
    assert_eq!(detail, "not over in 1.5s");
    let events = json_get(r.c.http, "/api/events");
    let failed = events.as_array().unwrap().iter().any(|e| {
        e["action"] == "speedtest" && e["ok"] == false && e["detail"] == "not over in 1.5s"
    });
    assert!(failed, "{events}");
}

/// What the client speed tests of these tests take: a second each way,
/// 3 MiB at most.
fn quick_client_tests() -> Timing {
    let mut t = Timing::default();
    t.speedtest.client.secs = 1;
    t.speedtest.client.max_bytes = 3 << 20;
    t
}

/// The headers of the UI's own page of `user`, from `address` as the
/// sign-in proxy says it.
fn page_of(user: &str, address: &str) -> String {
    format!("{SAME_SITE}X-Forwarded-Preferred-Username: {user}\r\nX-Forwarded-For: {address}\r\n")
}

/// An AP with `MAC` on it, whose flows show it at 192.0.2.10.
fn ap_with_addressed_client(r: &Running) -> Agent {
    let mut a = ap_with_client(r, KEY_AP1, "ap1", &[]);
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 10, 10)])))
        .unwrap();
    let ip = IpAddr::from([192, 0, 2, 10]);
    wait_for("the client's address", || {
        r.c.state.read().identity(&MAC).addresses.contains(&ip)
    });
    a
}

#[test]
fn a_client_speed_test_is_timed_both_ways_and_attributed_by_its_address() {
    let r = controller(quick_client_tests());
    let _a = ap_with_addressed_client(&r);
    // The proxy's entry is the last; what the client sent before it is not.
    let page = page_of("alice", "192.0.2.99, 192.0.2.10");
    let (status, started) = post(r.c.http, "/api/speedtest", &page, "{}");
    assert_eq!(status, 200, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 32);
    // What the page is to keep to.
    let kept = (
        &started["secs"],
        &started["body_max"],
        &started["in_flight"],
    );
    assert_eq!(kept, (&json!(1), &json!(8 << 20), &json!(2)));
    assert_eq!(started["client"]["mac"], "02:00:00:00:00:01");
    assert_eq!(started["client"]["ap"], "ap1");
    assert_eq!(started["client"]["band"], "5");
    assert_eq!(started["client"]["signal"], -54);
    let alice = "X-Forwarded-Preferred-Username: alice\r\n";
    let (head, bytes) = http_get_full(r.c.http, &format!("/api/speedtest/{id}/down"), alice);
    assert!(head.starts_with("HTTP/1.0 200"), "{head}");
    // On loopback the bytes run out before the second does.
    assert_eq!(bytes.len(), 3 << 20);
    let (head, _) = http_get_full(r.c.http, &format!("/api/speedtest/{id}/down"), alice);
    assert!(head.starts_with("HTTP/1.0 409"), "once a test");
    let bytes_page = format!("Origin: {ORIGIN}\r\n{alice}");
    let body = "u".repeat(1 << 20);
    for _ in 0..2 {
        let (head, _) = http_send(
            r.c.http,
            "POST",
            &format!("/api/speedtest/{id}/up"),
            &bytes_page,
            &body,
        );
        assert!(head.starts_with("http/1.1 200"), "{head}");
    }
    // The browser claims more than was sent: it is held to what was.
    let (status, done) = post(
        r.c.http,
        &format!("/api/speedtest/{id}/done"),
        &page,
        r#"{"down_bytes": 9999999, "down_ms": 2000}"#,
    );
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["status"], "done");
    assert_eq!(done["down"]["bytes"], 3 << 20);
    assert_eq!(done["down"]["ms"], 2000);
    assert_eq!(done["up"]["bytes"], 2 << 20);
    assert!(done.get("moved").is_none(), "{done}");
    let events = json_get(r.c.http, "/api/events");
    let ev = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "speedtest")
        .unwrap();
    assert_eq!(
        (&ev["ok"], &ev["mac"], &ev["ap"]),
        (&json!(true), &json!("02:00:00:00:00:01"), &json!("ap1"))
    );
    let detail = ev["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("download 12.6 Mbit/s, upload "),
        "{detail}"
    );
    assert!(
        detail.contains("from 192.0.2.10 on 5 GHz at -54 dBm, rates "),
        "{detail}"
    );
    let mine = json_get_as(r.c.http, "/api/speedtest", alice);
    assert_eq!(mine["tests"].as_array().unwrap().len(), 1);
    let theirs = json_get_as(
        r.c.http,
        "/api/speedtest",
        "X-Forwarded-Preferred-Username: bob\r\n",
    );
    assert!(theirs["tests"].as_array().unwrap().is_empty());
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"client\",result=\"ok\"} 1",
        "wifi_client_speedtest_bytes_per_second{ap=\"ap1\",band=\"5\",direction=\"down\"} 1572864",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
}

fn json_get_as(addr: SocketAddr, path: &str, headers: &str) -> Value {
    serde_json::from_str(&http_request(addr, path, headers).1).unwrap()
}

#[test]
fn client_speed_tests_are_their_users_and_limited() {
    let mut timing = quick_client_tests();
    timing.speedtest.client.abandon = Duration::from_millis(300);
    let r = controller(timing);
    let start =
        |user: &str, address: &str| post(r.c.http, "/api/speedtest", &page_of(user, address), "{}");
    // An address no Wi-Fi client has: tested all the same, unattributed.
    let (status, a) = start("alice", "198.51.100.7");
    assert_eq!((status, &a["client"]), (200, &Value::Null));
    let (status, again) = start("alice", "198.51.100.7");
    assert_eq!(
        (status, again["error"].as_str()),
        (429, Some("a test of yours runs"))
    );
    let (status, b) = start("bob", "2001:db8::7");
    assert_eq!(status, 200, "{b}");
    let (status, c) = start("carol", "198.51.100.8");
    assert_eq!(
        (status, c["error"].as_str()),
        (429, Some("2 tests run already: try again in a minute"))
    );
    // Not from the UI's page, not signed in, or no address said.
    let no_origin = "Content-Type: application/json\r\nX-Forwarded-Preferred-Username: carol\r\nX-Forwarded-For: 198.51.100.8\r\n";
    assert_eq!(post(r.c.http, "/api/speedtest", no_origin, "{}").0, 403);
    let anon = format!("{SAME_SITE}X-Forwarded-For: 198.51.100.8\r\n");
    assert_eq!(post(r.c.http, "/api/speedtest", &anon, "{}").0, 403);
    let nowhere = format!("{SAME_SITE}X-Forwarded-Preferred-Username: carol\r\n");
    assert_eq!(post(r.c.http, "/api/speedtest", &nowhere, "{}").0, 400);
    // Another user's test is not found.
    let bob_id = b["id"].as_str().unwrap();
    let alice = "X-Forwarded-Preferred-Username: alice\r\n";
    let (head, _) = http_get_full(r.c.http, &format!("/api/speedtest/{bob_id}/down"), alice);
    assert!(head.starts_with("HTTP/1.0 404"), "{head}");
    // A body said to be past 8 MiB is refused before a byte of it is read.
    let a_id = a["id"].as_str().unwrap();
    let up = format!("/api/speedtest/{a_id}/up");
    let mut big = open_post(
        r.c.http,
        &up,
        &format!("Origin: {ORIGIN}\r\n{alice}"),
        (8 << 20) + 1,
        &[],
    );
    assert_eq!(status_on(&mut big), 413);
    // An upload from another site's page is refused.
    let (head, _) = http_send(r.c.http, "POST", &up, alice, "x");
    assert!(head.starts_with("http/1.1 403"), "{head}");
    // Unfinished, they are abandoned.
    thread::sleep(Duration::from_millis(400));
    u6e_controller::speedtest::client::expire(&mut r.c.state.write());
    let (status, _) = post(
        r.c.http,
        &format!("/api/speedtest/{a_id}/done"),
        &page_of("alice", "198.51.100.7"),
        r#"{"down_bytes": 1, "down_ms": 1}"#,
    );
    assert_eq!(status, 409);
    let events = json_get(r.c.http, "/api/events");
    let abandoned = events.as_array().unwrap().iter().filter(|e| {
        e["action"] == "speedtest"
            && e["ok"] == false
            && e["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("not finished in time"))
    });
    assert_eq!(abandoned.count(), 2, "{events}");
    let (status, _) = start("carol", "198.51.100.8");
    assert_eq!(status, 200);
    let body = http_get(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"client\",result=\"refused\"} 2",
        "wifi_speedtests_total{kind=\"client\",result=\"failed\"} 2",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
}

/// A POST to `path` with `headers` saying a body of `len` bytes, of which
/// only `part` is sent: the connection is left open, its answer unread.
fn open_post(addr: SocketAddr, path: &str, headers: &str, len: usize, part: &[u8]) -> TcpStream {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    write!(
        sock,
        "POST {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{headers}Content-Length: {len}\r\n\r\n"
    )
    .unwrap();
    sock.write_all(part).unwrap();
    sock
}

/// The status of the answer on `sock`.
fn status_on(sock: &mut TcpStream) -> u16 {
    let mut head = [0; 12];
    sock.read_exact(&mut head).unwrap();
    String::from_utf8_lossy(&head[9..12]).parse().unwrap()
}

/// A started client test of alice's, from an address no client has; its id.
fn alices_test(r: &Running) -> String {
    let (status, started) = post(
        r.c.http,
        "/api/speedtest",
        &page_of("alice", "198.51.100.7"),
        "{}",
    );
    assert_eq!(status, 200, "{started}");
    started["id"].as_str().unwrap().to_owned()
}

#[test]
fn a_client_test_reads_two_upload_bodies_at_once_and_holds_none() {
    let mut timing = quick_client_tests();
    timing.speedtest.client.secs = 10;
    let r = controller(timing);
    let id = alices_test(&r);
    let up = format!("/api/speedtest/{id}/up");
    let alice = format!("Origin: {ORIGIN}\r\nX-Forwarded-Preferred-Username: alice\r\n");
    // Two slow bodies of 8 MiB each hold their places; a third is refused.
    let one = open_post(r.c.http, &up, &alice, 8 << 20, &[7; 4096]);
    let two = open_post(r.c.http, &up, &alice, 8 << 20, &[7; 4096]);
    thread::sleep(Duration::from_millis(500));
    let (head, body) = http_send(r.c.http, "POST", &up, &alice, "x");
    assert!(head.starts_with("http/1.1 429"), "{head} {body}");
    // A body that broke off gives its place back.
    drop(one);
    drop(two);
    thread::sleep(Duration::from_millis(300));
    let (head, body) = http_send(r.c.http, "POST", &up, &alice, "x");
    assert!(head.starts_with("http/1.1 200"), "{head} {body}");
    // What came of the broken bodies counted, frame by frame: 8 KiB and 1.
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["bytes"], 8193);
}

#[test]
fn a_slow_upload_body_is_cut_at_the_uploads_time_and_none_counts_after_the_end() {
    let r = controller(quick_client_tests());
    let id = alices_test(&r);
    let up = format!("/api/speedtest/{id}/up");
    let alice = format!("Origin: {ORIGIN}\r\nX-Forwarded-Preferred-Username: alice\r\n");
    let start = Instant::now();
    let mut slow = open_post(r.c.http, &up, &alice, 1 << 20, &[7; 4096]);
    // Cut at the upload's second and its slack, not when the body ends.
    assert_eq!(status_on(&mut slow), 409);
    let took = start.elapsed();
    assert!(
        took >= Duration::from_secs(3) && took < Duration::from_secs(6),
        "{took:?}"
    );
    // Ended, a test takes no more bytes.
    let (h, _) = http_get_full(
        r.c.http,
        &format!("/api/speedtest/{id}/down"),
        "X-Forwarded-Preferred-Username: alice\r\n",
    );
    assert!(h.starts_with("HTTP/1.0 200"), "{h}");
    let mut late = open_post(r.c.http, &up, &alice, 1 << 20, &[]);
    // A time no browser measures counts as the longest there is.
    let (status, done) = post(
        r.c.http,
        &format!("/api/speedtest/{id}/done"),
        &page_of("alice", "198.51.100.7"),
        r#"{"down_bytes": 1, "down_ms": 18446744073709551615}"#,
    );
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["down"]["bits_per_second"], 0.0);
    assert_eq!(done["up"]["bytes"], 4096);
    late.write_all(&[7; 4096]).unwrap();
    assert_eq!(status_on(&mut late), 409);
    let mine = json_get_as(
        r.c.http,
        "/api/speedtest",
        "X-Forwarded-Preferred-Username: alice\r\n",
    );
    assert_eq!(mine["tests"][0]["up"]["bytes"], 4096);
}

#[test]
fn an_address_two_clients_claim_names_neither() {
    let r = controller(quick_client_tests());
    let _a = ap_with_addressed_client(&r);
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let mut b = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(other, 0, -60)]);
    b.send(&AgentMsg::Key(s)).unwrap();
    b.expect_sync();
    let mut f = flows_of(1, &[(1, 10, 10)]);
    f.clients[0].mac = other;
    b.send(&AgentMsg::Flows(f)).unwrap();
    let ip = IpAddr::from([192, 0, 2, 10]);
    wait_for("the second client's address", || {
        r.c.state.read().identity(&other).addresses.contains(&ip)
    });
    let (status, started) = post(
        r.c.http,
        "/api/speedtest",
        &page_of("alice", "192.0.2.10"),
        "{}",
    );
    assert_eq!(
        (status, &started["client"]),
        (200, &Value::Null),
        "{started}"
    );
}

/// A download nobody reads stalls the controller's writes; past its stall
/// time the connection is ended, rather than resumed when the page reads
/// again and run to the test's 10 s and gigabyte.
#[test]
fn a_download_nobody_reads_is_ended_at_its_stall_time() {
    let r = controller(Timing {
        ui_stall: Duration::from_secs(1),
        ..Timing::default()
    });
    let id = alices_test(&r);
    let mut sock = TcpStream::connect(r.c.http).unwrap();
    write!(
        sock,
        "GET /api/speedtest/{id}/down HTTP/1.0\r\nHost: x\r\nX-Forwarded-Preferred-Username: alice\r\n\r\n"
    )
    .unwrap();
    // The socket buffers fill, the writes stall, and the stall time passes.
    thread::sleep(Duration::from_secs(3));
    let start = Instant::now();
    let mut got = 0u64;
    let mut buf = vec![0; 1 << 16];
    loop {
        match sock.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n as u64,
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "still sending after {got} B"
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(got < 200 << 20, "{got} B: the download went on");
}

/// A controller whose admins edit the MAC authentication mapping in a
/// stand-in OpenBao holding `mapping` (none: no secret yet), the VLANs 42
/// and 43 to choose from and `iot` the MAC-authenticated SSID, each wait
/// short; the stand-in's store, and the runtime serving it.
fn with_mapping(mapping: Option<Value>) -> (Running, Arc<Mutex<bao::Store>>, Runtime) {
    let rt = Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let store = Arc::new(Mutex::new(bao::Store {
        token: "s.test".into(),
        ..bao::Store::default()
    }));
    if let Some(m) = mapping {
        let mut s = store.lock().unwrap();
        s.secrets
            .entry("mac-auth".into())
            .or_default()
            .versions
            .push(m);
    }
    let addr = rt.block_on(bao::serve(Arc::clone(&store))).unwrap();
    let dir = TestDir::new();
    fs::write(dir.path().join("bao-token"), "s.test\n").unwrap();
    let extra = format!(
        "[mac_auth]\nurl = \"https://127.0.0.1:{}\"\nca = \"{}/ca.pem\"\ntoken = \"{}\"\n\
         path = \"mac-auth\"\nvlans = [42, 43]\nssids = [\"iot\"]\n",
        addr.port(),
        https::TLS,
        dir.path().join("bao-token").display()
    );
    let timing = Timing {
        mac_auth: u6e_controller::macauth::Waits {
            read: Duration::from_millis(200),
            settle: Duration::from_millis(500),
            back: Duration::from_secs(5),
        },
        ..Timing::default()
    };
    let mut r = configured(
        timing,
        dir.path(),
        420,
        Arc::new(FakeStage::default()),
        &extra,
    );
    r._dir = Some(dir);
    (r, store, rt)
}

/// The site's mapping: `MAC` on VLAN 42, `02:..:02` on 43.
fn site_mapping() -> Value {
    json!({"vlans": {
        "common": {"id": 42, "devices": [{"mac": "02-00-00-00-00-01", "description": "laptop"}]},
        "iot": {"id": 43, "devices": [{"mac": "02-00-00-00-00-02", "description": "plug"}]},
    }})
}

/// An AP with `MAC` on the SSID `ssid`, on VLAN 42.
fn ap_with_mab_client(r: &Running, ssid: &str) -> Agent {
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let s = snapshot(1, vec![bss("wlan2", ssid)], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    assert!(a.expect_sync().is_empty());
    a
}

/// The writes the stand-in OpenBao took: each one's check-and-set version
/// and data.
fn writes(store: &Arc<Mutex<bao::Store>>) -> Vec<(u64, Value)> {
    let s = store.lock().unwrap();
    let posts = s.requests.iter().filter(|(r, _)| r.starts_with("POST "));
    posts
        .map(|(_, b)| {
            let b = b.clone().unwrap();
            (b["options"]["cas"].as_u64().unwrap(), b["data"].clone())
        })
        .collect()
}

fn set_vlan(r: &Running, headers: &str, body: &str) -> (u16, Value) {
    post(r.c.http, &format!("{CLIENT}/vlan"), headers, body)
}

/// The last action recorded.
fn last_action(r: &Running) -> (String, Option<String>, bool, String) {
    let s = r.c.state.read();
    let a = s.actions.back().unwrap();
    (a.action.into(), a.user.clone(), a.ok, a.detail.clone())
}

#[test]
fn a_move_is_written_over_the_version_read_and_the_device_kicked_once_into_it() {
    let (r, store, _rt) = with_mapping(Some(site_mapping()));
    let mut a = ap_with_mab_client(&r, "iot");
    wait_for("the mapping read", || {
        let v = json_get(r.c.http, "/api/mac-auth");
        v["entries"]["02:00:00:00:00:01"]["vlan"] == 42
    });
    let v = json_get(r.c.http, "/api/mac-auth");
    assert_eq!(v["version"], 1);
    assert_eq!(
        v["vlans"],
        json!([{"id": 42, "group": "common"}, {"id": 43, "group": "iot"}])
    );
    assert_eq!(v["ssids"], json!(["iot"]));

    let body = r#"{"vlan": 43, "expect": 42}"#;
    let (status, answer) = set_vlan(&r, &format!("{SAME_SITE}{ADMIN}"), body);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["detail"], "VLAN 42 → VLAN 43 (mapping version 2)");
    assert_eq!(answer["kick"], "once, in 0 s, to join again on VLAN 43");
    let w = writes(&store);
    assert_eq!(w.len(), 1);
    assert_eq!(w[0].0, 1, "written over the version read");
    assert_eq!(
        w[0].1,
        json!({"vlans": {
            "common": {"id": 42, "devices": []},
            "iot": {"id": 43, "devices": [
                {"mac": "02-00-00-00-00-02", "description": "plug"},
                {"mac": "02-00-00-00-00-01", "description": "laptop"},
            ]},
        }})
    );
    let recorded = last_action(&r);
    let want = (
        "vlan".into(),
        Some("alice".into()),
        true,
        "VLAN 42 → VLAN 43 (mapping version 2)".into(),
    );
    assert_eq!(recorded, want);
    let v = json_get(r.c.http, "/api/mac-auth");
    assert_eq!(v["entries"]["02:00:00:00:00:01"]["vlan"], 43);
    assert_eq!(v["follows"]["02:00:00:00:00:01"]["to"], 43);

    // The kick, after the settle time, by the admin.
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan2: OK");
    wait_for("the kick recorded", || last_action(&r).0 == "kick");
    let (_, user, ok, detail) = last_action(&r);
    assert_eq!((user.as_deref(), ok), (Some("alice"), true));
    assert!(detail.starts_with("to join again on VLAN 43: "), "{detail}");
    // It comes back on its new VLAN: a new association.
    thread::sleep(Duration::from_millis(1100));
    let mut back = station(MAC, 0, -54);
    back.connected_s = 0;
    back.vlan = 43;
    a.send(&AgentMsg::Key(snapshot(
        2,
        vec![bss("wlan2", "iot")],
        vec![back],
    )))
    .unwrap();
    wait_for("its return recorded", || {
        last_action(&r).3 == "back on VLAN 43"
    });
    assert!(last_action(&r).2);
    assert!(
        json_get(r.c.http, "/api/mac-auth")["follows"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    a.hears_nothing(Duration::from_millis(800));
    let m = metrics_of(&r, "wifi_mac_auth_");
    assert!(
        m.contains(&"wifi_mac_auth_changes_total{result=\"ok\"} 1".to_owned()),
        "{m:?}"
    );
    assert!(m.contains(&"wifi_mac_auth_read_up 1".to_owned()), "{m:?}");
    assert!(m.contains(&"wifi_mac_auth_version 2".to_owned()), "{m:?}");
}

#[test]
fn a_device_back_on_its_old_vlan_says_radius_had_not_taken_the_change() {
    let (r, _store, _rt) = with_mapping(Some(site_mapping()));
    let mut a = ap_with_mab_client(&r, "iot");
    let (status, _) = set_vlan(
        &r,
        &format!("{SAME_SITE}{ADMIN}"),
        r#"{"vlan": 43, "expect": 42}"#,
    );
    assert_eq!(status, 200);
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan2: OK");
    thread::sleep(Duration::from_millis(1100));
    let mut back = station(MAC, 0, -54);
    back.connected_s = 0;
    a.send(&AgentMsg::Key(snapshot(
        2,
        vec![bss("wlan2", "iot")],
        vec![back],
    )))
    .unwrap();
    wait_for("its return recorded", || {
        last_action(&r).3.starts_with("back on")
    });
    let (_, _, ok, detail) = last_action(&r);
    assert!(!ok);
    assert_eq!(
        detail,
        "back on VLAN 42, not 43: RADIUS had not taken the change"
    );
}

#[test]
fn another_writers_change_is_read_again_and_a_stale_confirmation_refused() {
    let (r, store, _rt) = with_mapping(Some(site_mapping()));
    // Another writer comes first once: the change is read and made again.
    store.lock().unwrap().races = 1;
    let body = r#"{"vlan": 43, "expect": 42, "description": "work laptop"}"#;
    let (status, answer) = set_vlan(&r, &format!("{SAME_SITE}{ADMIN}"), body);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["detail"], "VLAN 42 → VLAN 43 (mapping version 3)");
    let w = writes(&store);
    assert_eq!(w.iter().map(|w| w.0).collect::<Vec<_>>(), vec![1, 2]);
    let laptop = &w[1].1["vlans"]["iot"]["devices"][1];
    assert_eq!(
        laptop,
        &json!({"mac": "02-00-00-00-00-01", "description": "work laptop"})
    );
    // Not on a MAC-authenticated SSID now: nothing to kick.
    assert!(
        answer["kick"]
            .as_str()
            .unwrap()
            .starts_with("none: it is on no")
    );
    // What the admin saw is no longer so: refused, nothing written.
    let (status, answer) = set_vlan(
        &r,
        &format!("{SAME_SITE}{ADMIN}"),
        r#"{"vlan": null, "expect": 42}"#,
    );
    assert_eq!(status, 409);
    assert_eq!(answer["detail"], "changed meanwhile: it has VLAN 43 now");
    assert_eq!(writes(&store).len(), 2);
    // The same again: nothing to write.
    let body = r#"{"vlan": 43, "expect": 43, "description": "work laptop"}"#;
    let (status, answer) = set_vlan(&r, &format!("{SAME_SITE}{ADMIN}"), body);
    assert_eq!(
        (status, answer["result"].as_str()),
        (200, Some("unchanged"))
    );
    assert_eq!(writes(&store).len(), 2);
    // Removed: its group is left empty, nothing kicked.
    let (status, answer) = set_vlan(
        &r,
        &format!("{SAME_SITE}{ADMIN}"),
        r#"{"vlan": null, "expect": 43}"#,
    );
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["detail"], "VLAN 43 → no entry (mapping version 4)");
    assert!(
        answer["kick"]
            .as_str()
            .unwrap()
            .starts_with("none: a removed device")
    );
    let m = metrics_of(&r, "wifi_mac_auth_changes_total");
    for want in [
        "ok\"} 2",
        "conflict\"} 1",
        "unchanged\"} 1",
        "refused\"} 0",
        "failed\"} 0",
    ] {
        assert!(m.iter().any(|l| l.ends_with(want)), "{want}: {m:?}");
    }
}

#[test]
fn a_change_is_an_admins_from_the_uis_page_onto_a_vlan_the_site_allows() {
    let (r, store, _rt) = with_mapping(Some(site_mapping()));
    let body = r#"{"vlan": 43, "expect": 42}"#;
    let viewer = "X-Auth-Request-Groups: staff\r\nX-Forwarded-Preferred-Username: bob\r\n";
    assert_eq!(set_vlan(&r, &format!("{SAME_SITE}{viewer}"), body).0, 403);
    assert_eq!(set_vlan(&r, ADMIN, body).0, 403);
    let other =
        format!("Content-Type: application/json\r\nOrigin: https://elsewhere.example\r\n{ADMIN}");
    assert_eq!(set_vlan(&r, &other, body).0, 403);
    for bad in [
        r#"{"vlan": 44, "expect": 42}"#,
        r#"{"vlan": 43}"#,
        "{\"vlan\": 43, \"expect\": 42, \"description\": \"a\\nb\"}",
    ] {
        let (status, answer) = set_vlan(&r, &format!("{SAME_SITE}{ADMIN}"), bad);
        assert_eq!(status, 400, "{bad}: {answer}");
    }
    let (status, _) = post(
        r.c.http,
        "/api/clients/01:00:5e:00:00:01/vlan",
        &format!("{SAME_SITE}{ADMIN}"),
        body,
    );
    assert_eq!(status, 400);
    assert!(writes(&store).is_empty());
}

#[test]
fn a_newer_change_replaces_a_pending_kick() {
    let (r, _store, _rt) = with_mapping(Some(site_mapping()));
    let mut a = ap_with_mab_client(&r, "iot");
    let h = format!("{SAME_SITE}{ADMIN}");
    assert_eq!(set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#).0, 200);
    assert_eq!(set_vlan(&r, &h, r#"{"vlan": 42, "expect": 43}"#).0, 200);
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan2: OK");
    // Back on 42, the newer change's VLAN; one kick in all.
    thread::sleep(Duration::from_millis(1100));
    let mut back = station(MAC, 0, -54);
    back.connected_s = 0;
    a.send(&AgentMsg::Key(snapshot(
        2,
        vec![bss("wlan2", "iot")],
        vec![back],
    )))
    .unwrap();
    wait_for("its return recorded", || {
        last_action(&r).3.starts_with("back on")
    });
    assert_eq!(last_action(&r).3, "back on VLAN 42");
    a.hears_nothing(Duration::from_secs(1));
}

#[test]
fn a_mapping_radius_refuses_takes_no_change_until_it_is_fixed() {
    // VLAN 44 is not one the site lets a device be put in: every RADIUS
    // server refuses the mapping, and keeps its last good one.
    let mut m = site_mapping();
    m["vlans"]["guest"] = json!({"id": 44, "devices": []});
    let (r, store, _rt) = with_mapping(Some(m));
    wait_for("the mapping read", || {
        json_get(r.c.http, "/api/mac-auth")["version"] == 1
    });
    let v = json_get(r.c.http, "/api/mac-auth");
    assert_eq!(
        v["unread"],
        json!(["group guest: VLAN 44 is not one of the site's"])
    );
    let h = format!("{SAME_SITE}{ADMIN}");
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#);
    assert_eq!(status, 422, "{answer}");
    assert_eq!(
        answer["detail"],
        "RADIUS refuses the mapping as it is (group guest: VLAN 44 is not one of the site's)"
    );
    assert!(writes(&store).is_empty());
    // Fixed in OpenBao: the change is made.
    let mut fixed = site_mapping();
    fixed["vlans"]["guest"] = json!({"id": 42, "devices": []});
    store
        .lock()
        .unwrap()
        .secrets
        .get_mut("mac-auth")
        .unwrap()
        .versions
        .push(fixed);
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#);
    assert_eq!(status, 200, "{answer}");
    let m = metrics_of(&r, "wifi_mac_auth_changes_total");
    assert!(m.iter().any(|l| l.ends_with("refused\"} 1")), "{m:?}");
}

#[test]
fn a_write_whose_answer_is_lost_is_settled_by_reading_again() {
    let (r, store, _rt) = with_mapping(Some(site_mapping()));
    let mut a = ap_with_mab_client(&r, "iot");
    let h = format!("{SAME_SITE}{ADMIN}");
    // OpenBao took the write, and the answer never came: written, and
    // the device kicked into its new VLAN.
    store.lock().unwrap().lost_answers = 1;
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["detail"], "VLAN 42 → VLAN 43 (mapping version 2)");
    assert_eq!(answer["kick"], "once, in 0 s, to join again on VLAN 43");
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan2: OK");
    // The write itself lost: not written, and said so.
    store.lock().unwrap().lost_writes = 1;
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 42, "expect": 43}"#);
    assert_eq!(status, 502, "{answer}");
    let detail = answer["detail"].as_str().unwrap();
    assert!(detail.ends_with("; not written"), "{detail}");
    assert_eq!(writes(&store).len(), 2, "each write tried once");
    assert_eq!(store.lock().unwrap().secrets["mac-auth"].versions.len(), 2);
    // Taken, by an answer that does not say as which version: written too.
    store.lock().unwrap().mute_answers = 1;
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 42, "expect": 43}"#);
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["detail"], "VLAN 43 → VLAN 42 (mapping version 3)");
}

/// What the mapping as it is does not take is a conflict, not a failure of
/// OpenBao's: a mapping that is full, and other writers who always come
/// first.
#[test]
fn a_change_the_mapping_does_not_take_is_a_conflict() {
    let (r, store, _rt) = with_mapping(Some(site_mapping()));
    let h = format!("{SAME_SITE}{ADMIN}");
    let settings = |max| {
        let mut s = r.c.state.write();
        s.mac_auth.as_mut().unwrap().settings.entries_max = max;
    };
    settings(2);
    let add = |last: u8| {
        let path = format!("/api/clients/02:00:00:00:00:{last:02x}/vlan");
        post(r.c.http, &path, &h, r#"{"vlan": 43, "expect": null}"#)
    };
    let (status, answer) = add(9);
    assert_eq!(
        (status, answer["detail"].as_str()),
        (409, Some("the mapping holds 2 entries, the most it may"))
    );
    settings(3);
    store.lock().unwrap().races = 3;
    let (status, answer) = add(9);
    assert_eq!(
        (status, answer["detail"].as_str()),
        (409, Some("another writer came first each of 3 times"))
    );
    let m = metrics_of(&r, "wifi_mac_auth_changes_total");
    assert!(m.iter().any(|l| l.ends_with("conflict\"} 2")), "{m:?}");
}

#[test]
fn openbao_away_changes_nothing_and_says_so() {
    let (r, store, _rt) = with_mapping(None);
    // No secret yet: the first entry makes it.
    let h = format!("{SAME_SITE}{ADMIN}");
    let (status, answer) = set_vlan(
        &r,
        &h,
        r#"{"vlan": 42, "expect": null, "description": "tv"}"#,
    );
    assert_eq!(status, 200, "{answer}");
    assert_eq!(writes(&store)[0].0, 0, "created over no version");
    store.lock().unwrap().down = true;
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#);
    assert_eq!(status, 502);
    assert_eq!(answer["detail"], "OpenBao answered 503: Vault is sealed");
    let (_, _, ok, detail) = last_action(&r);
    assert!(!ok);
    assert_eq!(detail, "OpenBao answered 503: Vault is sealed");
    wait_for("the read failing", || {
        json_get(r.c.http, "/api/mac-auth")["error"] == "OpenBao answered 503: Vault is sealed"
    });
    // The mapping last read is kept, and said to be old.
    let v = json_get(r.c.http, "/api/mac-auth");
    assert_eq!(v["entries"]["02:00:00:00:00:01"]["vlan"], 42);
    assert!(
        metrics_of(&r, "wifi_mac_auth_read_up").contains(&"wifi_mac_auth_read_up 0".to_owned())
    );
    // A token OpenBao refuses: the same.
    let mut s = store.lock().unwrap();
    s.down = false;
    s.token = "s.other".into();
    drop(s);
    let (status, answer) = set_vlan(&r, &h, r#"{"vlan": 43, "expect": 42}"#);
    assert_eq!(
        (status, answer["detail"].as_str()),
        (502, Some("OpenBao answered 403: permission denied"))
    );
}
