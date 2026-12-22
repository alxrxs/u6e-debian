//! The agent's root helper, for what the agent may not do or see: the
//! installed Wi-Fi configuration, which is root's alone (it holds the
//! passphrases and keys). It tells the agent how each radio would take a
//! proposed configuration (the agent never reads the installed one), installs
//! one and renders it for the running hostapd and sets the radios' new
//! transmit powers (nl80211 wants CAP_NET_ADMIN for that), or restarts
//! u6e-wifi with it, putting the previous one back when the radios do not
//! come up again; it puts back the previous one when the agent asks; it sets
//! a radio's transmit power the controller commands, as the radio runs (the
//! installed configuration keeps its own); and it publishes the hash of what
//! is installed for the agent to report.
//!
//! It takes only configurations signed for this AP by the configuration key
//! the image pins, newer
//! than the last it installed (the sequence number survives the agent, until
//! the next boot) and than the image's build time (`Hello::built_ms`, which
//! survives the boot), and still valid by its synchronized clock (each is
//! signed for ten minutes), whatever the agent checked: a compromised
//! controller or agent cannot install one of its own, nor replay an old one.
//! systemd starts one helper per connection on a socket only the agent's
//! group may open (`u6e-agent --config-helper`; see prep-rootfs.sh for the
//! units); a connection carries one request and its reply, the
//! configuration's bytes wiped after.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use u6e_proto::config::{self, config_sha256};
use u6e_proto::frame::{read_frame, write_frame};
use u6e_proto::local;
use u6e_proto::msg::{Band, RadioConfig, SignedConfig};

use crate::hostapd::{self, Hostapd};
use crate::wificonf::{self, Class};

/// The helper's socket.
pub const SOCKET: &str = "/run/u6e-wifi-helper/sock";
/// How long the radios may take to come up once u6e-wifi started.
const UP_WAIT: Duration = Duration::from_secs(30);
/// How long a radio may check its channel for radar (CAC) before it does: ten
/// minutes on the weather radar channels, a minute elsewhere.
const CAC_WAIT: Duration = Duration::from_secs(11 * 60);
/// How long `systemctl` may take to restart u6e-wifi: systemd's own limit on
/// its stop, and its unit's on its start (prep-rootfs.sh).
const RESTART_MAX: Duration = Duration::from_secs(90 + 180);
/// How long the agent waits for an answer: a restart, and one more to put
/// the previous configuration back. The helper's unit (its RuntimeMaxSec)
/// gives it longer.
const ANSWER_WAIT: Duration = RESTART_MAX.saturating_add(CAC_WAIT).saturating_mul(2);
/// The most power a radio may be set to: no regulatory domain allows more.
const DBM_MAX: i8 = 36;
/// Where the configuration an install replaced is kept, in the
/// configuration directory.
const PREVIOUS: &str = "previous";

/// What the agent asks.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    /// How each radio would take `config`.
    Classify(SignedConfig),
    /// Install `config` in place of `expect` (the configuration it was
    /// classified against), then render it for the running hostapd and set
    /// the new powers or, with `restart`, restart u6e-wifi with it.
    Install {
        config: SignedConfig,
        expect: [u8; 32],
        restart: bool,
    },
    /// Put back the configuration the last install replaced.
    Revert,
    /// Set the transmit power of the radio of `band` to `dbm`, as it runs.
    Power { band: Band, dbm: i8 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// The installed configuration's hash, and how each radio of the
    /// proposed one, in order, takes it.
    Classified {
        installed: [u8; 32],
        radios: Vec<(Band, Class)>,
    },
    Done(String),
    Failed(String),
}

/// The agent's end: one connection per request.
#[derive(Debug, Clone)]
pub struct Client {
    pub socket: PathBuf,
    pub wait: Duration,
}

impl Client {
    pub fn new() -> Self {
        Client {
            socket: SOCKET.into(),
            wait: ANSWER_WAIT,
        }
    }

    /// The helper's answer; its refusal or failure is the error.
    pub fn ask(&self, req: &Request) -> Result<Reply, String> {
        match local::ask(&self.socket, self.wait, req).map(|(_, reply)| reply) {
            Ok(Reply::Failed(why)) => Err(why),
            Ok(r) => Ok(r),
            Err(e) => Err(format!("the config helper: {e}")),
        }
    }
}

/// The root end and what it works on.
pub struct Server {
    /// The installed configurations ([`wificonf::DIR`]).
    pub dir: PathBuf,
    /// Where the hash of the installed one is published ([`wificonf::STATE`]).
    pub state: PathBuf,
    /// hostapd's control sockets.
    pub hostapd: PathBuf,
    /// Renders the installed configuration into hostapd's files.
    pub render: Vec<String>,
    /// Restarts u6e-wifi, returning once it started (or failed to).
    pub restart: Vec<String>,
    pub iw: String,
    /// How long the radios may take to come up after a restart.
    pub up_wait: Duration,
    /// How long a radio may run its radar check (CAC) after a restart.
    pub cac_wait: Duration,
    /// The configuration key's public half, as the image pins it; without
    /// one, no configuration is taken.
    pub signer: Option<[u8; 32]>,
    /// This AP's name, which a configuration must be signed for.
    pub ap: String,
    /// The image's build time: no sequence number at or below it applies.
    pub floor: Option<u64>,
    /// The time a configuration's validity is judged by
    /// ([`wificonf::synced_ms`]).
    pub now: fn() -> Option<u64>,
}

impl Server {
    /// The AP's helper.
    pub fn new(signer: Option<[u8; 32]>, ap: String, floor: Option<u64>) -> Self {
        Server {
            dir: wificonf::DIR.into(),
            state: wificonf::STATE.into(),
            hostapd: hostapd::DIR.into(),
            render: vec!["/usr/local/sbin/u6e-wifi".into(), "render".into()],
            restart: ["systemctl", "restart", "u6e-wifi.service"]
                .map(String::from)
                .to_vec(),
            iw: "iw".into(),
            up_wait: UP_WAIT,
            cac_wait: CAC_WAIT,
            signer,
            ap,
            floor,
            now: wificonf::synced_ms,
        }
    }

    /// Answers the one request of a connection.
    pub fn serve(&self, conn: &mut (impl Read + Write)) -> io::Result<()> {
        let req: Request = read_frame(conn)?;
        let reply = self.handle(req).unwrap_or_else(Reply::Failed);
        write_frame(conn, &reply)
    }

    fn handle(&self, req: Request) -> Result<Reply, String> {
        match req {
            Request::Classify(config) => {
                self.check(&config)?;
                let _lock = self.lock()?;
                let old = self.installed(&config)?;
                let radios = old
                    .iter()
                    .zip(&config.radios)
                    .map(|(o, n)| Ok((n.radio, wificonf::class(o, n)?)))
                    .collect::<Result<_, String>>()?;
                Ok(Reply::Classified {
                    installed: config_sha256(&old),
                    radios,
                })
            }
            Request::Install {
                config,
                expect,
                restart,
            } => {
                self.check(&config)?;
                let _lock = self.lock()?;
                self.install(&config, expect, restart).map(Reply::Done)
            }
            Request::Revert => {
                let _lock = self.lock()?;
                self.revert().map(Reply::Done)
            }
            Request::Power { band, dbm } => {
                in_range(band, dbm)?;
                let _lock = self.lock()?;
                self.set_power(band, dbm)?;
                self.publish_power(band, dbm);
                Ok(Reply::Done(format!("{}: {dbm} dBm", wificonf::iface(band))))
            }
        }
    }

    /// Whether `c` may be installed at all: signed by the configuration key
    /// for this AP, newer than the last installed, not expired, each file one
    /// that passes and each power in range. That its radios are the installed
    /// ones is [`Self::installed`]'s to check.
    fn check(&self, c: &SignedConfig) -> Result<(), String> {
        let signer = self
            .signer
            .ok_or("no configuration key in this image: live configuration is off")?;
        config::verify(&signer, &self.ap, c)?;
        let last = wificonf::read_seq(&self.dir)
            .map_err(|e| format!("the last sequence number installed: {e}"))?;
        if let Some(why) = config::replayed(c.seq, last, "the last installed", self.floor) {
            return Err(why);
        }
        if let Some(why) = config::expired(c, (self.now)()) {
            return Err(why);
        }
        for r in &c.radios {
            let name = wificonf::iface(r.radio);
            wificonf::parse(r.radio, &r.text).map_err(|e| format!("{name}: {e}"))?;
            in_range(r.radio, r.txpower_dbm)?;
        }
        Ok(())
    }

    /// The installed configuration, which must have the radios of `c`.
    fn installed(&self, c: &SignedConfig) -> Result<Vec<RadioConfig>, String> {
        let old =
            wificonf::read(&self.dir).map_err(|e| format!("the installed configuration: {e}"))?;
        let bands = |rs: &[RadioConfig]| rs.iter().map(|r| r.radio).collect::<Vec<_>>();
        if old.is_empty() || bands(&c.radios) != bands(&old) {
            return Err("the radios must be those installed, in order".into());
        }
        Ok(old)
    }

    fn install(&self, c: &SignedConfig, expect: [u8; 32], restart: bool) -> Result<String, String> {
        let old = self.installed(c)?;
        if config_sha256(&old) != expect {
            return Err("the installed configuration changed since it was classified".into());
        }
        let previous = self.dir.join(PREVIOUS);
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&previous)
            .and_then(|()| wificonf::stage(&previous, &old)?.commit())
            .map_err(|e| format!("keeping the previous configuration: {e}"))?;
        self.put(&c.radios)?;
        wificonf::write_seq(&self.dir, c.seq).map_err(|e| format!("the sequence number: {e}"))?;
        let Err(why) = self.take(&old, &c.radios, restart) else {
            let how = if restart { "restarted" } else { "rendered" };
            return Ok(format!("installed and {how}"));
        };
        let back = self.put(&old).map(|()| self.take(&c.radios, &old, restart));
        Err(match back {
            Ok(Ok(())) => format!("{why}; the previous configuration is back"),
            Ok(Err(e)) => {
                format!("{why}; the previous configuration is back but did not start: {e}")
            }
            Err(e) => format!("{why}; the previous configuration is not back: {e}"),
        })
    }

    fn revert(&self) -> Result<String, String> {
        let previous = wificonf::read(&self.dir.join(PREVIOUS))
            .map_err(|e| format!("the previous configuration: {e}"))?;
        if previous.is_empty() {
            return Err("no previous configuration".into());
        }
        let current =
            wificonf::read(&self.dir).map_err(|e| format!("the installed configuration: {e}"))?;
        self.put(&previous)?;
        self.take(&current, &previous, false)?;
        Ok("the previous configuration is back".into())
    }

    /// Has the radios take `new`, installed over `old`: rendered and its new
    /// powers set, or u6e-wifi restarted with it.
    fn take(&self, old: &[RadioConfig], new: &[RadioConfig], restart: bool) -> Result<(), String> {
        if restart {
            return self.restart_up(new);
        }
        run(&self.render.iter().map(String::as_str).collect::<Vec<_>>())?;
        for (o, n) in old.iter().zip(new) {
            if o.txpower_dbm != n.txpower_dbm {
                self.set_power(n.radio, n.txpower_dbm)?;
            }
        }
        Ok(())
    }

    fn set_power(&self, band: Band, dbm: i8) -> Result<(), String> {
        let (iface, mbm) = (wificonf::iface(band), (i32::from(dbm) * 100).to_string());
        run(&[&self.iw, "dev", iface, "set", "txpower", "fixed", &mbm])
    }

    /// Installs `radios` and publishes the hash of what is installed.
    fn put(&self, radios: &[RadioConfig]) -> Result<(), String> {
        let r = wificonf::stage(&self.dir, radios).and_then(wificonf::Staged::commit);
        publish(&self.dir, &self.state);
        r.map_err(|e| format!("installing: {e}"))
    }

    /// Publishes `dbm` as the power now asked of the radio of `band`.
    fn publish_power(&self, band: Band, dbm: i8) {
        let mut asked = wificonf::read_asked(&self.state);
        asked.retain(|(b, _)| *b != band);
        asked.push((band, dbm));
        asked.sort_by_key(|(b, _)| wificonf::BANDS.iter().position(|x| x == b));
        if let Err(e) = wificonf::write_asked(&self.state, &asked) {
            eprintln!("u6e-agent: config helper: publishing the powers: {e}");
        }
    }

    /// Restarts u6e-wifi and waits until every radio of `radios` serves; a
    /// radio checking for radar (CAC, `state=DFS`) is waited for longer.
    fn restart_up(&self, radios: &[RadioConfig]) -> Result<(), String> {
        run(&self.restart.iter().map(String::as_str).collect::<Vec<_>>())?;
        let mut h = Hostapd::bind(&self.dir, "helper", &self.hostapd)
            .map_err(|e| format!("hostapd's control sockets: {e}"))?;
        let start = Instant::now();
        let mut down: Vec<&str> = radios.iter().map(|r| wificonf::iface(r.radio)).collect();
        loop {
            let mut checking = false;
            down.retain(|i| {
                let status = h.request(i, "STATUS").unwrap_or_default();
                checking |= status.lines().any(|l| l == "state=DFS");
                !hostapd::enabled(&status)
            });
            if down.is_empty() {
                return Ok(());
            }
            let wait = if checking {
                self.cac_wait.max(self.up_wait)
            } else {
                self.up_wait
            };
            if start.elapsed() >= wait {
                let how = if checking {
                    " after its radar check"
                } else {
                    ""
                };
                return Err(format!("{} did not come up{how}", down.join(", ")));
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    /// Held while one helper works, so that two never interleave.
    fn lock(&self) -> Result<File, String> {
        let take = || {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(self.dir.join(".lock"))?;
            // SAFETY: flock on a descriptor this function owns.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(f)
        };
        take().map_err(|e: io::Error| format!("{}: {e}", self.dir.display()))
    }
}

/// Publishes for the agent what is installed in `dir`: its hash, and the power
/// it asks of each radio.
pub fn publish(dir: &Path, state: &Path) {
    let note = |what, e| eprintln!("u6e-agent: config helper: {what}: {e}");
    let installed = wificonf::read(dir).unwrap_or_else(|e| {
        note("the installed configuration", e);
        Vec::new()
    });
    let hash = (!installed.is_empty()).then(|| config_sha256(&installed));
    if let Err(e) = wificonf::write_hash(state, hash) {
        note("publishing its hash", e);
    }
    let asked: Vec<_> = installed.iter().map(|r| (r.radio, r.txpower_dbm)).collect();
    if let Err(e) = wificonf::write_asked(state, &asked) {
        note("publishing its powers", e);
    }
}

/// Refuses a transmit power no radio may be set to.
fn in_range(band: Band, dbm: i8) -> Result<(), String> {
    if (0..=DBM_MAX).contains(&dbm) {
        return Ok(());
    }
    let iface = wificonf::iface(band);
    Err(format!("{iface}: {dbm} dBm is out of range"))
}

/// Runs a command to its end; its failure says what it printed.
fn run(argv: &[&str]) -> Result<(), String> {
    let (cmd, args) = argv.split_first().ok_or("no command")?;
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    let said = said.lines().last().unwrap_or_default();
    Err(format!(
        "{} failed ({}): {said}",
        argv.join(" "),
        out.status
    ))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use u6e_proto::frame::write_secret_frame;

    use crate::hostapd::tests::fake;
    use crate::wificonf::tests::{WLAN5, edit, fixture};
    use u6e_proto::testing::TestDir;

    /// The test configuration key and its public half; and another key.
    pub fn signer() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap()
    }

    pub fn signer_public() -> [u8; 32] {
        signer().public_key().as_ref().try_into().unwrap()
    }

    pub fn stranger() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap()
    }

    /// `radios` signed by the test key for "ap1" under `seq`.
    pub fn signed(seq: u64, radios: Vec<RadioConfig>) -> SignedConfig {
        config::sign(&signer(), "ap1", seq, radios)
    }

    /// The fixture with wlan5's text `text` and power `dbm`.
    pub fn with5(text: &str, dbm: i8) -> Vec<RadioConfig> {
        let mut r = fixture();
        r[1].text = text.into();
        r[1].txpower_dbm = dbm;
        r
    }

    /// Fake hostapds over the three radios that serve unless a radio's
    /// installed configuration holds `dtim_period=7`; one on channel 100
    /// checks for radar until `cac-done` is in `ctrl`.
    fn hostapds(ctrl: &Path, dir: &Path) {
        let (dir, cac_done) = (dir.to_owned(), ctrl.join("cac-done"));
        fake(
            ctrl,
            &wificonf::BANDS.map(wificonf::iface),
            move |iface, _| {
                let text =
                    fs::read_to_string(dir.join(format!("{iface}.conf"))).unwrap_or_default();
                let state = if text.contains("dtim_period=7") {
                    "DISABLED"
                } else if text.contains("channel=100") && !cac_done.exists() {
                    "DFS"
                } else {
                    "ENABLED"
                };
                Some(format!("state={state}\n"))
            },
        );
    }

    /// A shell command that appends `what` and its arguments to `log`.
    pub fn logs(log: &Path, what: &str) -> Vec<String> {
        vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("echo {what} \"$@\" >> {}", log.display()),
            "sh".into(),
        ]
    }

    /// An `iw` in `dir` that appends its arguments to `log`
    /// (tests/fixtures/iw). Linked, never written: an executable a test
    /// wrote could still be open for writing in a child another test thread
    /// forked, and exec'ing it would fail (ETXTBSY).
    pub fn iw(dir: &Path, log: &Path) -> String {
        let iw = dir.join("iw");
        let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/iw");
        std::os::unix::fs::symlink(fixture, &iw).unwrap();
        fs::write(dir.join("iw.to"), log.as_os_str().as_encoded_bytes()).unwrap();
        iw.display().to_string()
    }

    /// A helper over a scratch tree holding the fixture, its commands
    /// logging what they ran.
    fn server(t: &TestDir) -> (Server, PathBuf) {
        let (dir, state, ctrl) = (
            t.path().join("wifi"),
            t.path().join("state"),
            t.path().join("hostapd"),
        );
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&state).unwrap();
        wificonf::stage(&dir, &fixture()).unwrap().commit().unwrap();
        hostapds(&ctrl, &dir);
        let log = t.path().join("log");
        let s = Server {
            dir,
            state,
            hostapd: ctrl,
            render: logs(&log, "render"),
            restart: logs(&log, "restart"),
            iw: iw(t.path(), &log),
            up_wait: Duration::from_secs(2),
            cac_wait: Duration::from_secs(5),
            signer: Some(signer_public()),
            ap: "ap1".into(),
            floor: Some(0),
            now: || Some(0),
        };
        (s, log)
    }

    /// The files of a directory, by name.
    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    struct Rig {
        t: TestDir,
        server: Server,
        log: PathBuf,
    }

    impl Rig {
        fn new() -> Self {
            let t = TestDir::new();
            let (server, log) = server(&t);
            Rig { t, server, log }
        }

        fn ask(&self, req: Request) -> Result<Reply, String> {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            write_secret_frame(&mut a, &req).unwrap();
            self.server.serve(&mut b).unwrap();
            match read_frame(&mut a).unwrap() {
                Reply::Failed(why) => Err(why),
                r => Ok(r),
            }
        }

        fn install(&self, c: SignedConfig, restart: bool) -> Result<Reply, String> {
            let expect = config_sha256(&self.installed());
            self.ask(Request::Install {
                config: c,
                expect,
                restart,
            })
        }

        fn log(&self) -> String {
            fs::read_to_string(&self.log).unwrap_or_default()
        }

        fn installed(&self) -> Vec<RadioConfig> {
            wificonf::read(&self.server.dir).unwrap()
        }
    }

    fn done(s: &str) -> Result<Reply, String> {
        Ok(Reply::Done(s.into()))
    }

    #[test]
    fn a_proposed_configuration_is_classified_against_the_installed_one() {
        let r = Rig::new();
        let dtim = edit(WLAN5, "dtim_period=3", "dtim_period=1");
        let Ok(Reply::Classified { installed, radios }) =
            r.ask(Request::Classify(signed(1, with5(&dtim, 23))))
        else {
            panic!("no classification");
        };
        assert_eq!(installed, config_sha256(&fixture()));
        let classes: Vec<_> = radios
            .iter()
            .map(|(b, c)| (*b, matches!(c, Class::InPlace(_))))
            .collect();
        assert_eq!(
            classes,
            [(Band::B24, false), (Band::B5, true), (Band::B6, false)]
        );
        assert_eq!(radios[0].1, Class::Unchanged);
        let Ok(Reply::Classified { radios, .. }) =
            r.ask(Request::Classify(signed(1, with5(WLAN5, 20))))
        else {
            panic!("no classification");
        };
        assert_eq!(radios[1].1, Class::Power);
        // Classifying installs nothing.
        assert_eq!((r.installed(), r.log()), (fixture(), String::new()));
    }

    /// The configuration files stay root's alone; the hash the agent reads is
    /// published for its group; the sequence number is kept.
    #[test]
    fn an_install_is_rendered_and_its_hash_published() {
        let r = Rig::new();
        let new = with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        assert_eq!(
            r.install(signed(5, new.clone()), false),
            done("installed and rendered")
        );
        assert_eq!(r.installed(), new);
        assert_eq!(r.log(), "render\n");
        assert_eq!(wificonf::read_seq(&r.server.dir).unwrap(), 5);
        assert_eq!(
            wificonf::read_hash(&r.server.state),
            Some(config_sha256(&new))
        );
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        for n in names(&r.server.dir) {
            let p = r.server.dir.join(&n);
            if p.is_file() {
                assert_eq!(mode(&p), 0o600, "{n}");
            }
        }
        assert_eq!(mode(&r.server.dir.join(PREVIOUS)), 0o700);
        for n in names(&r.server.dir.join(PREVIOUS)) {
            assert_eq!(mode(&r.server.dir.join(PREVIOUS).join(&n)), 0o600, "{n}");
        }
        assert_eq!(mode(&r.server.state.join(wificonf::HASH)), 0o640);
    }

    /// A power the controller commands is set through iw as the radio runs;
    /// the installed configuration keeps its own, and its hash stays. The
    /// power published as asked of the radio is the commanded one.
    #[test]
    fn a_commanded_power_is_set_and_installs_nothing() {
        let r = Rig::new();
        let before = r.installed();
        publish(&r.server.dir, &r.server.state);
        let asked = || wificonf::read_asked(&r.server.state);
        let installed: Vec<_> = before.iter().map(|c| (c.radio, c.txpower_dbm)).collect();
        assert_eq!(asked(), installed);
        let power = |dbm| Request::Power {
            band: Band::B5,
            dbm,
        };
        assert_eq!(r.ask(power(20)), done("wlan5: 20 dBm"));
        assert_eq!(r.log(), "iw dev wlan5 set txpower fixed 2000\n");
        let mut commanded = installed.clone();
        commanded[1].1 = 20;
        assert_eq!(asked(), commanded);
        let mode = fs::metadata(r.server.state.join(wificonf::ASKED))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o640);
        for dbm in [-1, DBM_MAX + 1] {
            assert_eq!(
                r.ask(power(dbm)),
                Err(format!("wlan5: {dbm} dBm is out of range"))
            );
        }
        assert_eq!(r.installed(), before);
    }

    /// Only the radios whose power changed are set, through iw.
    #[test]
    fn a_power_change_is_set_with_iw() {
        let r = Rig::new();
        let new = with5(WLAN5, 20);
        assert_eq!(
            r.install(signed(1, new.clone()), false),
            done("installed and rendered")
        );
        assert_eq!(r.log(), "render\niw dev wlan5 set txpower fixed 2000\n");
        assert_eq!(r.installed(), new);
    }

    #[test]
    fn an_install_with_a_restart_waits_for_the_radios() {
        let r = Rig::new();
        let new = with5(&edit(WLAN5, "ssid=", "ssid=other"), 23);
        assert_eq!(
            r.install(signed(1, new.clone()), true),
            done("installed and restarted")
        );
        assert_eq!(r.installed(), new);
        assert_eq!(r.log(), "restart\n");
    }

    /// A radio that checks for radar after the restart is waited for past
    /// the usual wait, up to the check's; one still checking then is down.
    #[test]
    fn a_radio_checking_for_radar_is_waited_for() {
        let r = Rig::new();
        let dfs = with5(&edit(WLAN5, "channel=149", "channel=100"), 23);
        let done_at = r.t.path().join("hostapd/cac-done");
        let check = thread::spawn(move || {
            thread::sleep(Duration::from_secs(3));
            fs::write(done_at, "").unwrap();
        });
        assert_eq!(
            r.install(signed(1, dfs.clone()), true),
            done("installed and restarted")
        );
        check.join().unwrap();
        assert_eq!(r.installed(), dfs);
        let r = Rig::new();
        assert_eq!(
            r.install(signed(1, dfs), true),
            Err(
                "wlan5 did not come up after its radar check; the previous configuration is back"
                    .into()
            )
        );
    }

    /// A configuration the radios do not come up with is replaced by the
    /// previous one, and u6e-wifi restarted again; the sequence number
    /// stays spent.
    #[test]
    fn a_restart_that_leaves_a_radio_down_puts_the_previous_configuration_back() {
        let r = Rig::new();
        let bad = with5(&edit(WLAN5, "dtim_period=3", "dtim_period=7"), 23);
        assert_eq!(
            r.install(signed(1, bad), true),
            Err("wlan5 did not come up; the previous configuration is back".into())
        );
        assert_eq!(r.installed(), fixture());
        assert_eq!(r.log(), "restart\nrestart\n");
        assert_eq!(wificonf::read_seq(&r.server.dir).unwrap(), 1);
        assert_eq!(
            wificonf::read_hash(&r.server.state),
            Some(config_sha256(&fixture()))
        );
    }

    #[test]
    fn a_failed_render_puts_the_previous_configuration_and_power_back() {
        let mut r = Rig::new();
        let marker = r.t.path().join("rendered-once");
        r.server.render = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "[ -e {m} ] || {{ touch {m}; echo no address >&2; exit 1; }}",
                m = marker.display()
            ),
        ];
        let err = r.install(signed(1, with5(WLAN5, 20)), false).unwrap_err();
        assert!(
            err.ends_with(
                "failed (exit status: 1): no address; the previous configuration is back"
            ),
            "{err}"
        );
        assert_eq!(r.installed(), fixture());
        // The render failed before the power was set; going back sets it
        // to what it was.
        assert_eq!(r.log(), "iw dev wlan5 set txpower fixed 2300\n");
    }

    #[test]
    fn a_revert_puts_back_what_the_last_install_replaced() {
        let r = Rig::new();
        assert_eq!(
            r.ask(Request::Revert),
            Err("no previous configuration".into())
        );
        let new = with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 20);
        r.install(signed(1, new), false).unwrap();
        assert_eq!(
            r.ask(Request::Revert),
            done("the previous configuration is back")
        );
        assert_eq!(r.installed(), fixture());
        assert_eq!(
            wificonf::read_hash(&r.server.state),
            Some(config_sha256(&fixture()))
        );
        assert_eq!(
            r.log(),
            "render\niw dev wlan5 set txpower fixed 2000\nrender\niw dev wlan5 set txpower fixed 2300\n"
        );
    }

    /// What the configuration key did not sign for this AP, a replay, or anything the
    /// helper would not install, leaves everything as it was, whatever the
    /// agent checked.
    #[test]
    fn what_the_helper_would_not_install_leaves_everything_as_it_was() {
        let r = Rig::new();
        r.install(signed(10, fixture()), false).unwrap();
        let before = (r.installed(), r.log());
        let new = || with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        let forged = config::sign(&stranger(), "ap1", 11, new());
        let other_ap = config::sign(&signer(), "ap2", 11, new());
        let mut unsigned = signed(11, new());
        unsigned.signature.clear();
        let mut altered = signed(11, fixture());
        altered.radios[1].text = new()[1].text.clone();
        let bad_file = signed(
            11,
            with5(&edit(WLAN5, "ctrl_interface=", "ctrl_interface=/etc"), 23),
        );
        for (c, why) in [
            (forged, "not signed by the configuration key"),
            (unsigned, "not signed by the configuration key"),
            (other_ap, "for another AP (ap2)"),
            (altered, "the configuration does not match its SHA-256"),
            (
                signed(10, new()),
                "replayed: sequence 10 is not past 10, the last installed",
            ),
            (
                signed(3, new()),
                "replayed: sequence 3 is not past 10, the last installed",
            ),
            (bad_file, "wlan5: line 26: ctrl_interface is not allowed so"),
            (
                signed(11, fixture()[..2].to_vec()),
                "the radios must be those installed, in order",
            ),
            (
                signed(11, with5(WLAN5, 40)),
                "wlan5: 40 dBm is out of range",
            ),
        ] {
            assert_eq!(r.ask(Request::Classify(c.clone())), Err(why.into()));
            assert_eq!(r.install(c, false), Err(why.into()));
        }
        let mut stale = Request::Install {
            config: signed(11, new()),
            expect: [0; 32],
            restart: false,
        };
        assert_eq!(
            r.ask(stale),
            Err("the installed configuration changed since it was classified".into())
        );
        stale = Request::Classify(signed(11, new()));
        let mut keyless = Rig::new();
        keyless.server.signer = None;
        assert_eq!(
            keyless.ask(stale),
            Err("no configuration key in this image: live configuration is off".into())
        );
        assert_eq!((r.installed(), r.log()), before);
        assert_eq!(wificonf::read_seq(&r.server.dir).unwrap(), 10);
    }

    /// A reboot forgets the last sequence number (it lives in /run), but not
    /// the image's build time: a configuration signed before the image was
    /// built is refused on it, before the first install and after a reboot.
    #[test]
    fn a_configuration_older_than_the_image_is_refused_across_a_reboot() {
        let mut r = Rig::new();
        r.server.floor = Some(1_000);
        let new = || with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        let why = "replayed: sequence 1000 is not past 1000, this image's build time";
        assert_eq!(r.install(signed(1_000, new()), false), Err(why.into()));
        assert!(r.install(signed(1_001, new()), false).is_ok());
        assert_eq!(wificonf::read_seq(&r.server.dir).unwrap(), 1_001);
        // The reboot: /run is gone, the image is the same.
        fs::remove_file(r.server.dir.join("seq")).unwrap();
        assert_eq!(wificonf::read_seq(&r.server.dir).unwrap(), 0);
        let why = "replayed: sequence 999 is not past 1000, this image's build time";
        assert_eq!(r.install(signed(999, fixture()), false), Err(why.into()));
        assert_eq!(r.installed(), new());
    }

    /// The helper judges validity by its own clock too: an expired
    /// configuration, or any while the clock is not synchronized, is not
    /// installed.
    #[test]
    fn an_expired_configuration_is_refused_and_none_without_a_clock() {
        let mut r = Rig::new();
        let new = || with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        r.server.now = || Some(u64::MAX);
        let why = "expired: valid until 600060, now 18446744073709551615";
        assert_eq!(r.install(signed(60, new()), false), Err(why.into()));
        r.server.now = || None;
        let why = "the clock is not synchronized, so no configuration applies";
        assert_eq!(r.install(signed(60, new()), false), Err(why.into()));
        assert_eq!(r.installed(), fixture());
    }

    /// The sequence number is what a replay is judged by: one that cannot be
    /// read is not none.
    #[test]
    fn nothing_is_installed_without_the_last_sequence_number() {
        let r = Rig::new();
        r.install(signed(10, fixture()), false).unwrap();
        fs::write(r.server.dir.join("seq"), "").unwrap();
        let why = r.install(signed(9, fixture()), false).unwrap_err();
        assert!(
            why.starts_with("the last sequence number installed: "),
            "{why}"
        );
    }

    /// When the previous configuration cannot be put back either, both
    /// failures are told.
    #[test]
    fn a_way_back_that_fails_does_not_hide_why() {
        let mut r = Rig::new();
        // The render fails, and leaves the directory's new files no room.
        r.server.render = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "mkdir -p {}/.wlan5.conf.new; echo no address >&2; exit 1",
                r.server.dir.display()
            ),
        ];
        let new = with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        let why = r.install(signed(1, new), false).unwrap_err();
        assert!(
            why.contains("no address; the previous configuration is not back"),
            "{why}"
        );
    }

    /// The agent's end, against a helper on a socket.
    #[test]
    fn the_client_carries_a_request_and_its_answer() {
        let r = Arc::new(Mutex::new(Rig::new()));
        let sock = r.lock().unwrap().t.path().join("sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let served = Arc::clone(&r);
        thread::spawn(move || {
            for mut conn in listener.incoming().flatten().take(1) {
                served.lock().unwrap().server.serve(&mut conn).unwrap();
            }
        });
        let client = Client {
            socket: sock,
            wait: Duration::from_secs(5),
        };
        assert_eq!(
            client.ask(&Request::Revert),
            Err("no previous configuration".into())
        );
        let gone = Client {
            socket: r.lock().unwrap().t.path().join("none"),
            wait: Duration::from_secs(1),
        };
        assert!(
            gone.ask(&Request::Revert)
                .unwrap_err()
                .starts_with("the config helper: ")
        );
    }
}
