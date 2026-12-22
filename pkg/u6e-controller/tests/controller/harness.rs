use super::*;

// Throwaway, like the keys of `keys`: an AP that is not enrolled.
pub const KEY_STRANGER: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIIN98nA5U+8ay1kTe7TR4rEzYomCSC7d4p/BpYYuf1qw\n-----END PRIVATE KEY-----\n";

/// The gate of a rollout no test waits out, in seconds: the default.
pub const GATE: u64 = 420;

/// How long a test waits for something that should happen, before failing.
pub const WAIT: Duration = Duration::from_secs(20);

pub const MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

pub fn identity(pem: &str) -> Identity {
    Identity::from_pem(pem).unwrap()
}

/// The origin the UI is served at, in the tests' configurations.
pub const ORIGIN: &str = "https://wifi.example.org";

/// A configuration on loopback ports of the system's choosing, admitting
/// `ap1` and, with `ap2`, `ap2`, each staged through 192.0.2.1, its policy, its
/// local socket, its signed configurations and its kept images in `dir`
/// (where the files it reads are written), each AP's gate `gate_secs` long.
pub fn config_text(key: &str, ap2: bool, dir: &Path, gate_secs: u64) -> String {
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
pub struct FakeStage {
    pub staged: Mutex<Vec<String>>,
    pub waits: Mutex<Vec<Duration>>,
    pub away: Mutex<Option<Instant>>,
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
pub struct FakeDns {
    pub names: Mutex<HashMap<IpAddr, String>>,
    pub asked: Mutex<Vec<IpAddr>>,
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
pub struct Running {
    pub c: Controller,
    pub dns: Arc<FakeDns>,
    /// Where its files are.
    pub dir: PathBuf,
    pub rt: Runtime,
    pub _dir: Option<TestDir>,
}

pub fn controller(timing: Timing) -> Running {
    let dir = TestDir::new();
    let mut r = controller_in(timing, dir.path());
    r._dir = Some(dir);
    r
}

/// A controller with its files in `dir`.
pub fn controller_in(timing: Timing, dir: &Path) -> Running {
    configured(timing, dir, "")
}

/// The same, with `extra` at the end of its configuration.
pub fn configured(timing: Timing, dir: &Path, extra: &str) -> Running {
    launch(timing, dir, GATE, Arc::default(), extra)
}

/// The same, its gates `gate_secs` long, its images staged by `stage`.
pub fn managed(timing: Timing, dir: &Path, gate_secs: u64, stage: &Arc<FakeStage>) -> Running {
    launch(timing, dir, gate_secs, Arc::clone(stage), "")
}

fn launch(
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
    let me = identity(KEY_CONTROLLER);
    let c = start(&config, &me, timing, resolver, Some(stage));
    let c = rt.block_on(c).unwrap();
    Running {
        c,
        dns,
        dir: dir.to_owned(),
        rt,
        _dir: None,
    }
}

/// A connection each read of which waits [`WAIT`] at most. A signal ends a read
/// that has a time limit, whatever its handler was set up with (signal(7)), and
/// every child process a test of this program started sends one as it ends: the
/// read goes on.
pub struct Sock(pub TcpStream);

impl Sock {
    pub fn connect(addr: SocketAddr) -> io::Result<Sock> {
        let sock = TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(WAIT))?;
        Ok(Sock(sock))
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                r => return r,
            }
        }
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Polls `cond` until it holds.
pub fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

pub fn station(mac: [u8; 6], bss: u16, signal: i8) -> Station {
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

pub fn bss(ifname: &str, ssid: &str) -> Bss {
    Bss {
        ifname: ifname.into(),
        bssid: [0x02, 0, 0, 0, 0x10, 0x01],
        ssid: ssid.into(),
        phy: "phy0".into(),
        vlan: 42,
    }
}

pub fn snapshot(seq: u64, bsss: Vec<Bss>, stations: Vec<Station>) -> Snapshot {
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

pub fn delta(seq: u64, base: u64) -> SnapshotDelta {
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
pub fn seq_of(r: &Running, ap: &str) -> Option<u64> {
    let state = r.c.state.read();
    state.ap(ap).unwrap().snapshot.as_ref().map(|s| s.seq)
}

/// The flows of `MAC`, each connection `(far end's last byte, bytes sent,
/// bytes received)`, a second old.
pub fn flows_of(seq: u64, conns: &[(u8, u64, u64)]) -> Flows {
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

/// Whether `promtool check metrics` passes the exposition, lint included;
/// true with a note when promtool is not installed.
pub fn promtool_accepts(body: &str) -> bool {
    let child = Command::new("promtool")
        .args(["check", "metrics"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("skipped: no promtool");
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

/// The lines of the metrics that start with `prefix`.
pub fn metrics_of(r: &Running, prefix: &str) -> Vec<String> {
    let body = body_of(r.c.metrics, "/metrics");
    let lines = body.lines().filter(|l| l.starts_with(prefix));
    lines.map(str::to_owned).collect()
}

pub fn flow(src: &str, dst: &str, bytes: u64, offloaded: bool) -> Flow {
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

pub fn flows(seq: u64, top: Vec<Flow>, conns: u32) -> Flows {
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

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A node exporter that answers every scrape with `text`.
pub fn exporter(text: &'static str) -> SocketAddr {
    plain::serve("text/plain", |_| text.to_owned()).unwrap()
}

/// The manifest of the image `image` built at `built`.
pub fn manifest_of(image: &str, built: u64) -> String {
    format!("image:     {image}\nbuilt_ms:  {built}\n")
}
