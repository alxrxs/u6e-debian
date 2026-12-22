//! The guards' one thread: it waits with `poll` for a frame, a request of
//! the agent's or a signal to stop, and every few seconds looks at the ports
//! again and forgets what expired. Each mDNS message read goes to the
//! services table (`services`) as well. The agent is served one request per
//! connection (`u6e_proto::guard`), a member of its group only, each with a
//! second to say what it wants. Enforcement follows every change that bears
//! on it (bindings, the VLANs enforced on, the ports, the rogue advertisers)
//! before the next frame is read, its drop counts are read every
//! [`COUNTS_EVERY`] while it lasts, and on the way out nothing is left
//! dropping. What `tc` or the socket refused is tried again when the ports
//! are next looked at; until then nothing drops, and the violations say so.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use u6e_proto::frame::{read_frame, write_frame};
use u6e_proto::guard::{Reply, Request};
use u6e_proto::local::{self, poll, pollfd};
use u6e_proto::log::Failures;
use u6e_proto::msg::{Binding, Guard, GuardConfig};
use u6e_proto::packet::PacketSocket;

use crate::bindings::Clock;
use crate::capture::{self, MAX_PORTS, WHOLE};
use crate::enforce::{self, Enforcer};
use crate::frame;
use crate::mdns;
use crate::ports::{self, Port};
use crate::rules::Guards;
use crate::services::Table;

/// Frames read at once before the socket is looked at again.
const BURST: usize = 256;
/// The longest a client may take to send its request or read the answer.
const CLIENT_WAIT: Duration = Duration::from_secs(1);
/// Bindings a seed or a mode may carry at most.
const MAX_BINDINGS: usize = 16_384;
/// How often what tc and the socket dropped is read: while enforcing, a read
/// runs tc.
const COUNTS_EVERY: Duration = Duration::from_secs(30);

pub struct Config {
    /// The agent's group: only its members are served.
    pub gid: u32,
    /// Where the interfaces are listed (`/sys/class/net`).
    pub net: PathBuf,
    pub tc: PathBuf,
    /// How often the ports are looked at again.
    pub rescan: Duration,
}

/// What bears on enforcement, to tell when it must change.
#[derive(PartialEq, Eq)]
struct Shape {
    generation: u64,
    enforce: Vec<u16>,
    ports: Vec<Port>,
    ra: Vec<[u8; 6]>,
}

struct Server<'a> {
    cfg: &'a Config,
    socket: PacketSocket,
    guards: Guards,
    services: Table,
    ports: Vec<Port>,
    by_index: HashMap<i32, Port>,
    /// The VLANs the controller says to enforce on.
    enforce: Vec<u16>,
    enforcer: Enforcer,
    /// What `tc` was last asked for, and whether it refused.
    asked: Option<Shape>,
    refused: bool,
    started_ms: u64,
    /// Each guard's drops, as last read.
    dropped: Vec<(Guard, u64)>,
    /// The frames the socket had no room for, as last said.
    lost: u64,
    failed: HashMap<&'static str, Failures>,
}

/// Serves `listener` until `stop` is readable.
pub fn run(
    cfg: &Config,
    listener: UnixListener,
    socket: PacketSocket,
    stop: RawFd,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let mut s = Server::new(cfg, socket);
    let mut next_scan = Instant::now();
    let mut next_counts = Instant::now();
    let mut buf = vec![0u8; WHOLE as usize];
    loop {
        if Instant::now() >= next_scan {
            s.maintain();
            next_scan = Instant::now() + cfg.rescan;
        }
        if Instant::now() >= next_counts {
            s.read_counts();
            next_counts = Instant::now() + COUNTS_EVERY;
        }
        s.enforce();
        let wait = next_scan.saturating_duration_since(Instant::now());
        let mut fds =
            [s.socket.fd(), listener.as_raw_fd(), stop].map(|fd| pollfd(fd, libc::POLLIN));
        poll(&mut fds, wait)?;
        let [frames, asked, stopped] = fds.map(|fd| fd.revents != 0);
        if stopped {
            // The unit's last step clears too, however it ended.
            return enforce::clear(&cfg.tc);
        }
        if frames {
            s.read_frames(&mut buf);
        }
        if asked {
            while let Ok((sock, _)) = listener.accept() {
                s.serve(sock);
            }
        }
    }
}

impl<'a> Server<'a> {
    fn new(cfg: &'a Config, socket: PacketSocket) -> Self {
        Server {
            cfg,
            socket,
            guards: Guards::default(),
            services: Table::default(),
            ports: Vec::new(),
            by_index: HashMap::new(),
            enforce: Vec::new(),
            enforcer: Enforcer::new(cfg.tc.clone()),
            asked: None,
            refused: false,
            started_ms: Clock::now().wall_ms,
            dropped: Vec::new(),
            lost: 0,
            failed: HashMap::new(),
        }
    }

    /// Logs how `what` went, a failure that goes on once.
    fn note<T>(&mut self, what: &'static str, done: &io::Result<T>) {
        self.failed
            .entry(what)
            .or_insert_with(|| Failures::new(format!("u6e-guard: {what}")))
            .note(done.as_ref().err().map(ToString::to_string));
    }

    /// Looks at the ports again, the socket's program following them, and
    /// forgets what expired, of the guards and of the services.
    fn maintain(&mut self) {
        let scanned = ports::scan(&self.cfg.net).and_then(|ports| self.watch(ports));
        self.note("ports", &scanned);
        let now = Clock::now();
        self.guards.expire(now);
        self.services.expire(now.boot_ms);
        if self.refused {
            self.asked = None;
        }
    }

    /// Guards `ports` from now on, those past [`MAX_PORTS`] left alone. Only
    /// the ports whose frames are read are ever enforced on, so no frame is
    /// dropped that is not reported.
    fn watch(&mut self, mut ports: Vec<Port>) -> io::Result<()> {
        let found = ports.len();
        ports.truncate(MAX_PORTS);
        if ports != self.ports {
            self.socket.filter(&capture::program(&ports))?;
            self.by_index = ports.iter().map(|p| (p.ifindex, p.clone())).collect();
            self.ports = ports;
        }
        if found > MAX_PORTS {
            let why = format!("{found}, of which only the first {MAX_PORTS} are guarded");
            return Err(io::Error::other(why));
        }
        Ok(())
    }

    fn read_counts(&mut self) {
        let lost = self.socket.lost();
        if lost > self.lost {
            let n = lost - self.lost;
            eprintln!("u6e-guard: {n} frames came faster than they are read: not looked at");
            self.lost = lost;
        }
        let dropped = self.enforcer.dropped();
        self.note("drop counts", &dropped);
        if let Ok(d) = dropped
            && !d.is_empty()
        {
            self.dropped = d;
        }
    }

    fn read_frames(&mut self, buf: &mut [u8]) {
        let read = self.read_burst(buf);
        self.note("frames", &read);
    }

    fn read_burst(&mut self, buf: &mut [u8]) -> io::Result<()> {
        for _ in 0..BURST {
            let Some(r) = self.socket.recv(buf)? else {
                break;
            };
            let Some(port) = self.by_index.get(&r.ifindex) else {
                continue;
            };
            let bytes = &buf[..r.len];
            let now = Clock::now();
            if let Some(f) = frame::read(bytes, r.tag) {
                self.guards.take(port, &f, now);
            }
            if r.tag.is_none()
                && let (Some(m), Some(src)) = (mdns::payload(bytes), frame::mac_at(bytes, 6))
            {
                self.services
                    .take(port, src, m.payload, m.direct, now.boot_ms);
            }
        }
        Ok(())
    }

    fn serve(&mut self, sock: UnixStream) {
        let served = self.serve_one(sock);
        self.note("a request", &served);
    }

    /// Answers one connection's request, if it comes from the agent's group.
    fn serve_one(&mut self, mut sock: UnixStream) -> io::Result<()> {
        if !local::member(&sock, self.cfg.gid) {
            return Err(io::Error::other("a peer outside the agent's group"));
        }
        sock.set_nonblocking(false)?;
        sock.set_read_timeout(Some(CLIENT_WAIT))?;
        sock.set_write_timeout(Some(CLIENT_WAIT))?;
        match read_frame(&mut sock) {
            Ok(req) => write_frame(&mut sock, &self.answer(req)),
            Err(e) => {
                // Of another image's agent, say: it is told what is wrong.
                let _ = write_frame(&mut sock, &Reply::Refused(format!("not a request: {e}")));
                Err(e)
            }
        }
    }

    fn answer(&mut self, req: Request) -> Reply {
        let now = Clock::now();
        match req {
            Request::Bindings => Reply::Bindings {
                started_ms: self.started_ms,
                generation: self.guards.bindings.generation,
                bindings: self.guards.bindings.list(now),
                dropped: self.dropped.clone(),
            },
            Request::Violations { after } => Reply::Violations {
                events: self.guards.after(after),
            },
            Request::Services { since } => {
                // A generation of another start of the guards means nothing.
                let since = since.filter(|(s, _)| *s == self.started_ms).map(|(_, g)| g);
                let (generation, services) = self.services.read(since, now.boot_ms);
                Reply::Services {
                    started_ms: self.started_ms,
                    generation,
                    services,
                }
            }
            Request::Seed(leases) => match check(&leases) {
                Err(why) => Reply::Refused(why),
                Ok(()) => {
                    self.guards.bindings.seed(&leases, now);
                    Reply::Done
                }
            },
            Request::Mode(c) => match mode(&c) {
                Err(why) => Reply::Refused(why),
                Ok(()) => {
                    if c.enforce != self.enforce {
                        match c.enforce.as_slice() {
                            [] => eprintln!("u6e-guard: reporting only"),
                            v => eprintln!("u6e-guard: enforcing on VLANs {v:?}"),
                        }
                    }
                    self.enforce = c.enforce;
                    self.guards.dhcp_servers = c.dhcp_servers;
                    self.guards.dhcp_relays = c.dhcp_relays;
                    self.guards.bindings.statics(&c.statics, now);
                    Reply::Done
                }
            },
        }
    }

    /// Brings enforcement in line with what bears on it, if that changed.
    fn enforce(&mut self) {
        let shape = Shape {
            generation: self.guards.bindings.generation,
            enforce: self.enforce.clone(),
            ports: self.ports.clone(),
            ra: self.guards.ra_offenders.keys().copied().collect(),
        };
        if self.asked.as_ref() == Some(&shape) {
            return;
        }
        let bindings = self.guards.bindings.list(Clock::now());
        let synced = self
            .enforcer
            .sync(&shape.ports, &shape.enforce, &bindings, &shape.ra);
        self.note("enforcement", &synced);
        self.refused = synced.is_err();
        self.guards.enforce = match synced {
            Ok(()) => shape.enforce.clone(),
            Err(_) => Vec::new(),
        };
        self.asked = Some(shape);
    }
}

fn check(bindings: &[Binding]) -> Result<(), String> {
    if bindings.len() > MAX_BINDINGS {
        return Err(format!("{} bindings, past {MAX_BINDINGS}", bindings.len()));
    }
    Ok(())
}

fn mode(c: &GuardConfig) -> Result<(), String> {
    if let Some(v) = c.enforce.iter().find(|v| !(1..=4094).contains(*v)) {
        return Err(format!("VLAN {v} is no VLAN"));
    }
    check(&c.statics)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::thread;
    use u6e_proto::msg::EventKind;

    use crate::ports::tests::netdev;
    use u6e_proto::testing::TestDir;

    /// A guard serving `dir/sock` with no ports, until `stop` is written to.
    fn start(dir: &TestDir, gid: u32) -> (UnixDatagram, thread::JoinHandle<io::Result<()>>) {
        let sock = dir.path().join("sock");
        let listener = UnixListener::bind(&sock).unwrap();
        std::fs::create_dir(dir.path().join("net")).unwrap();
        let (stop_tx, stop_rx) = UnixDatagram::pair().unwrap();
        let cfg = Config { gid, ..config(dir) };
        let run = thread::spawn(move || run(&cfg, listener, silent(), stop_rx.as_raw_fd()));
        (stop_tx, run)
    }

    /// A packet socket that never has a frame.
    fn silent() -> PacketSocket {
        PacketSocket::over(UnixDatagram::unbound().unwrap().into())
    }

    fn ask(dir: &TestDir, req: &Request) -> io::Result<Reply> {
        let mut s = UnixStream::connect(dir.path().join("sock"))?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        write_frame(&mut s, req)?;
        read_frame(&mut s)
    }

    fn own_gid() -> u32 {
        // SAFETY: getgid cannot fail.
        unsafe { libc::getgid() }
    }

    #[test]
    fn the_agent_seeds_sets_the_mode_and_reads_back() {
        let dir = TestDir::new();
        let (stop, run) = start(&dir, own_gid());
        let leased = Binding {
            mac: [2, 0, 0, 0, 0, 1],
            ip: [192, 0, 2, 10].into(),
            expires_ms: Some(Clock::now().wall_ms + 600_000),
        };
        let fixed = Binding {
            mac: [2, 0, 0, 0, 0, 2],
            ip: [192, 0, 2, 20].into(),
            expires_ms: None,
        };
        assert_eq!(
            ask(&dir, &Request::Seed(vec![leased])).unwrap(),
            Reply::Done
        );
        let mode = GuardConfig {
            statics: vec![fixed],
            ..GuardConfig::default()
        };
        assert_eq!(ask(&dir, &Request::Mode(mode)).unwrap(), Reply::Done);
        let Reply::Bindings {
            generation,
            bindings,
            started_ms,
            ..
        } = ask(&dir, &Request::Bindings).unwrap()
        else {
            panic!()
        };
        assert_eq!((generation, bindings), (2, vec![leased, fixed]));
        assert!(started_ms > 0 && started_ms <= Clock::now().wall_ms);
        assert_eq!(
            ask(&dir, &Request::Violations { after: 0 }).unwrap(),
            Reply::Violations { events: vec![] }
        );
        // The services: whole without a place, or from another start; the
        // changes since a place of this one.
        let Reply::Services {
            started_ms,
            generation,
            services,
        } = ask(&dir, &Request::Services { since: None }).unwrap()
        else {
            panic!()
        };
        assert!(services.full && services.devices.is_empty());
        let since = Some((started_ms, generation));
        let Reply::Services { services, .. } = ask(&dir, &Request::Services { since }).unwrap()
        else {
            panic!()
        };
        assert!(!services.full);
        let since = Some((started_ms + 1, generation));
        let Reply::Services { services, .. } = ask(&dir, &Request::Services { since }).unwrap()
        else {
            panic!()
        };
        assert!(services.full);
        // What no VLAN is, or too much, is refused.
        let bad = GuardConfig {
            enforce: vec![4095],
            ..GuardConfig::default()
        };
        assert_eq!(
            ask(&dir, &Request::Mode(bad)).unwrap(),
            Reply::Refused("VLAN 4095 is no VLAN".into())
        );
        let many = vec![leased; MAX_BINDINGS + 1];
        assert!(matches!(
            ask(&dir, &Request::Seed(many)).unwrap(),
            Reply::Refused(_)
        ));
        stop.send(b"x").unwrap();
        run.join().unwrap().unwrap();
    }

    #[test]
    fn only_the_agents_group_is_served() {
        let dir = TestDir::new();
        let (stop, run) = start(&dir, own_gid().wrapping_add(54_321));
        assert!(ask(&dir, &Request::Bindings).is_err());
        stop.send(b"x").unwrap();
        run.join().unwrap().unwrap();
    }

    #[test]
    fn what_is_no_request_is_refused() {
        let dir = TestDir::new();
        let (stop, run) = start(&dir, own_gid());
        let mut s = UnixStream::connect(dir.path().join("sock")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write_frame(&mut s, &0xffu8).unwrap();
        let reply: Reply = read_frame(&mut s).unwrap();
        assert!(matches!(&reply, Reply::Refused(why) if why.starts_with("not a request: ")));
        stop.send(b"x").unwrap();
        run.join().unwrap().unwrap();
    }

    fn config(dir: &TestDir) -> Config {
        Config {
            gid: own_gid(),
            net: dir.path().join("net"),
            tc: crate::enforce::tests::fake_tc(dir.path(), ""),
            rescan: Duration::from_millis(50),
        }
    }

    /// A tagged frame on the interface `ifindex`; whether it was reported as
    /// dropped.
    fn reported(s: &mut Server, ifindex: i32, last: u8) -> bool {
        let f = frame::Frame {
            src: [2, 0, 0, 0, 0, last],
            what: frame::What::Tagged { vid: 0 },
        };
        let port = s.by_index[&ifindex].clone();
        s.guards.take(&port, &f, Clock::now());
        let (_, event) = s.guards.after(0).pop().unwrap();
        match event.kind {
            EventKind::GuardViolation(v) => v.dropped,
            k => panic!("{k:?}"),
        }
    }

    /// The stand-in for tc refuses what names `fail0`.
    #[test]
    fn a_frame_is_reported_as_dropped_only_while_tc_drops_it() {
        let dir = TestDir::new();
        let cfg = config(&dir);
        netdev(&cfg.net, "fail0", 10, Some("br42"), true);
        let mut s = Server::new(&cfg, silent());
        let runs = || std::fs::read_to_string(dir.path().join("log")).unwrap_or_default();
        s.enforce = vec![42];
        s.maintain();
        s.enforce();
        assert!(!reported(&mut s, 10, 1), "tc refused");
        // It is asked again at the next look at the ports, not at every wake.
        let once = runs();
        s.enforce();
        assert_eq!(runs(), once);
        s.maintain();
        s.enforce();
        assert_eq!(runs(), once.repeat(2));
        // The port in the way gone, the other is enforced on.
        std::fs::remove_dir_all(cfg.net.join("fail0")).unwrap();
        netdev(&cfg.net, "wlan5", 11, Some("br42"), true);
        s.maintain();
        s.enforce();
        assert!(reported(&mut s, 11, 2));
    }

    #[test]
    fn only_ports_whose_frames_are_read_are_enforced_on() {
        let dir = TestDir::new();
        let cfg = config(&dir);
        for i in 1..=MAX_PORTS as i32 + 3 {
            netdev(&cfg.net, &format!("w{i:03}"), i, Some("br42"), true);
        }
        // A socket that takes no program: no port is read, none enforced on.
        let file = std::fs::File::open("/dev/null").unwrap();
        let mut s = Server::new(&cfg, PacketSocket::over(file.into()));
        s.maintain();
        assert!(s.ports.is_empty() && s.by_index.is_empty());
        // One that does: as many as a program names, the rest said.
        s.socket = silent();
        s.enforce = vec![42];
        s.maintain();
        s.enforce();
        let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
        assert_eq!(log.matches("qdisc add dev w").count(), MAX_PORTS);
        assert_eq!(
            s.failed["ports"].last(),
            Some("163, of which only the first 160 are guarded")
        );
    }
}
