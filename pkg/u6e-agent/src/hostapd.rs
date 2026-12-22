//! hostapd's control interface, one socket per BSS in [`DIR`]: requests and
//! their answers ([`Hostapd`]), and what happens on a BSS once attached to it
//! ([`Hostapd::attach`]). One hostapd process serves every radio, so one that
//! does not answer for a BSS answers for no other either.

use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use u6e_proto::local::readable;

use crate::clientsock::ClientSocket;

pub const DIR: &str = "/run/hostapd";
/// How long hostapd has to answer a request. It answers from memory, so one
/// that takes longer is hung or far behind, and its caller has other duties.
const ANSWER_WAIT: Duration = Duration::from_secs(1);
/// hostapd's own bound on an answer.
const ANSWER_MAX: usize = 8192;
/// Past the longest event read, a beacon report's 255 bytes in hex.
pub const EVENT_MAX: usize = 4096;

/// The BSSs, by interface name: the control sockets in `dir`, sorted.
pub fn bss_order(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Whether a radio's STATUS says it is serving.
pub fn enabled(status: &str) -> bool {
    status.lines().any(|l| l == "state=ENABLED")
}

/// A client of hostapd's control sockets, bound at a socket path of its own.
pub struct Hostapd {
    sock: ClientSocket,
    dir: PathBuf,
    buf: Vec<u8>,
}

impl Hostapd {
    /// A client named after `what` in `run`, talking to the sockets in `dir`.
    pub fn bind(run: &Path, what: &str, dir: &Path) -> io::Result<Self> {
        Ok(Hostapd {
            sock: Self::ready(ClientSocket::bind(run, what)?)?,
            dir: dir.to_owned(),
            buf: vec![0; ANSWER_MAX],
        })
    }

    /// Never blocking: a hung hostapd stops reading, and once its queue is
    /// full a blocking send would wait for as long as it hangs.
    fn ready(sock: ClientSocket) -> io::Result<ClientSocket> {
        sock.set_nonblocking(true)?;
        Ok(sock)
    }

    /// The BSSs there are now.
    pub fn bsss(&self) -> Vec<String> {
        bss_order(&self.dir)
    }

    /// hostapd's answer to `cmd` on `iface`, whatever it says. `TimedOut` is
    /// a hostapd that does not answer (busy or hung); any other error, one
    /// that is not there. An answer left over from a request that timed out
    /// is discarded first.
    pub fn request(&mut self, iface: &str, cmd: &str) -> io::Result<String> {
        if !self.sock.reachable() {
            self.sock = self.sock.rebind().and_then(Self::ready)?;
        }
        while self.sock.recv(&mut self.buf).is_ok() {}
        let silent = || io::Error::new(ErrorKind::TimedOut, "no answer");
        let blocked = |e: io::Error| match e.kind() {
            ErrorKind::WouldBlock => silent(),
            _ => e,
        };
        self.sock
            .send_to(cmd.as_bytes(), self.dir.join(iface))
            .map_err(blocked)?;
        if !readable(&*self.sock, ANSWER_WAIT) {
            return Err(silent());
        }
        let n = self.sock.recv(&mut self.buf).map_err(blocked)?;
        Ok(String::from_utf8_lossy(&self.buf[..n]).into_owned())
    }

    /// Has hostapd do `cmd` on `iface`; an answer other than "OK" is the
    /// error.
    pub fn command(&mut self, iface: &str, cmd: &str) -> io::Result<()> {
        match self.request(iface, cmd)?.trim_end() {
            "OK" => Ok(()),
            other => Err(io::Error::other(other.to_owned())),
        }
    }

    /// Attaches to what happens on `iface`, by a socket named after `what`.
    pub fn attach(&self, iface: &str, what: &str) -> io::Result<Events> {
        let sock = self.sock.bind_beside(what)?;
        sock.connect(self.dir.join(iface))?;
        // A hostapd that stops reading would block a send for good.
        sock.set_write_timeout(Some(ANSWER_WAIT))?;
        let mut events = Events {
            sock,
            buf: vec![0; EVENT_MAX],
        };
        events.sock.send(b"ATTACH")?;
        let answer = events.next(Instant::now() + ANSWER_WAIT)?;
        match answer.as_deref().map(str::trim_end) {
            Some("OK") => Ok(events),
            Some(other) => Err(io::Error::other(other.to_owned())),
            None => Err(io::Error::new(ErrorKind::TimedOut, "no answer")),
        }
    }
}

/// What hostapd says of a BSS from the attachment on, until it is dropped.
pub struct Events {
    sock: ClientSocket,
    buf: Vec<u8>,
}

impl Events {
    /// The next message, or `None` once it is `until`.
    pub fn next(&mut self, until: Instant) -> io::Result<Option<String>> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.sock.set_read_timeout(Some(left))?;
            match self.sock.recv(&mut self.buf) {
                Ok(n) => return Ok(Some(String::from_utf8_lossy(&self.buf[..n]).into_owned())),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        let _ = self.sock.send(b"DETACH");
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use u6e_proto::testing::TestDir;

    /// Stand-ins for the hostapds of `bsss` in `dir`, which it makes: each
    /// request (its BSS and its text) gets `answer`'s answer, or none.
    pub fn fake(
        dir: &Path,
        bsss: &[&str],
        answer: impl FnMut(&str, &str) -> Option<String> + Send + 'static,
    ) {
        fake_with_events(dir, bsss, answer, |_| Vec::new());
    }

    /// [`fake`], whose attached clients are then sent `events` of the
    /// request.
    pub fn fake_with_events(
        dir: &Path,
        bsss: &[&str],
        answer: impl FnMut(&str, &str) -> Option<String> + Send + 'static,
        events: impl Fn(&str) -> Vec<String> + Send + Sync + 'static,
    ) {
        fs::create_dir_all(dir).unwrap();
        let (answer, events) = (Arc::new(Mutex::new(answer)), Arc::new(events));
        for bss in bsss {
            let server = UnixDatagram::bind(dir.join(bss)).unwrap();
            let bss = (*bss).to_owned();
            let (answer, events) = (Arc::clone(&answer), Arc::clone(&events));
            thread::spawn(move || {
                let (mut buf, mut attached) = ([0; EVENT_MAX], Vec::new());
                while let Ok((n, from)) = server.recv_from(&mut buf) {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let reply = answer.lock().unwrap()(&bss, &req);
                    let (Some(reply), Some(from)) = (reply, from.as_pathname()) else {
                        continue;
                    };
                    match req.as_str() {
                        "ATTACH" => attached.push(from.to_owned()),
                        "DETACH" => attached.retain(|p| p != from),
                        _ => {}
                    }
                    let _ = server.send_to(reply.as_bytes(), from);
                    for ev in events(&req) {
                        for to in &attached {
                            let _ = server.send_to(ev.as_bytes(), to);
                        }
                    }
                }
            });
        }
    }

    /// A hostapd of wlan5 that serves.
    fn serving(dir: &Path) {
        fake(dir, &["wlan5"], |_, _| Some("state=ENABLED\n".into()));
    }

    #[test]
    fn the_bsss_are_the_sorted_control_sockets() {
        let t = TestDir::new();
        let _socks: Vec<_> = ["wlan5-1", "wlan24", "wlan5"]
            .iter()
            .map(|n| UnixDatagram::bind(t.path().join(n)).unwrap())
            .collect();
        fs::write(t.path().join("not-a-socket"), "").unwrap();
        assert_eq!(bss_order(t.path()), ["wlan24", "wlan5", "wlan5-1"]);
        assert!(bss_order(&t.path().join("absent")).is_empty());
    }

    /// `u6e-agent --print-snapshot` beside the resident agent.
    #[test]
    fn a_second_client_does_not_deafen_the_first() {
        let t = TestDir::new();
        let dir = t.path().join("hostapd");
        serving(&dir);
        let mut resident = Hostapd::bind(t.path(), "collect", &dir).unwrap();
        assert!(enabled(&resident.request("wlan5", "STATUS").unwrap()));
        drop(Hostapd::bind(t.path(), "collect", &dir).unwrap());
        assert!(enabled(&resident.request("wlan5", "STATUS").unwrap()));
    }

    /// A hung hostapd stops reading its socket; once its queue is full, a
    /// blocking send would wait as long as it hangs.
    #[test]
    fn a_hostapd_that_reads_nothing_does_not_block_a_request() {
        let t = TestDir::new();
        let hung = UnixDatagram::bind(t.path().join("wlan5")).unwrap();
        // Senders until one cannot send at all: then the queue is full, not
        // just a sender's buffer.
        let mut fillers = Vec::new();
        loop {
            let f = UnixDatagram::unbound().unwrap();
            f.set_nonblocking(true).unwrap();
            if f.send_to(b"x", t.path().join("wlan5")).is_err() {
                break;
            }
            while f.send_to(b"x", t.path().join("wlan5")).is_ok() {}
            fillers.push(f);
        }
        let mut h = Hostapd::bind(&t.path().join("run"), "ctrl", t.path()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || tx.send(h.request("wlan5", "STATUS").is_err()));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(true));
        drop(hung);
    }

    #[test]
    fn a_silent_hostapd_is_told_from_one_that_is_gone_or_refuses() {
        let t = TestDir::new();
        let dir = t.path().join("hostapd");
        fake(&dir, &["wlan5", "wlan6"], |bss, _| {
            (bss == "wlan6").then(|| "FAIL\n".into())
        });
        let mut h = Hostapd::bind(t.path(), "ctrl", &dir).unwrap();
        let e = h.command("wlan5", "ENABLE").unwrap_err();
        assert_eq!(
            (e.kind(), e.to_string()),
            (ErrorKind::TimedOut, "no answer".into())
        );
        let e = h.command("wlan6", "ENABLE").unwrap_err();
        assert_eq!((e.kind(), e.to_string()), (ErrorKind::Other, "FAIL".into()));
        let e = h.command("wlan24", "ENABLE").unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound);
    }

    /// hostapd answers to the client's path; with the path gone (the run
    /// directory emptied by hand, say) the client binds a new one.
    #[test]
    fn a_client_whose_path_was_removed_binds_again() {
        let t = TestDir::new();
        let (run, dir) = (t.path().join("run"), t.path().join("hostapd"));
        serving(&dir);
        let mut h = Hostapd::bind(&run, "ctrl", &dir).unwrap();
        fs::remove_dir_all(&run).unwrap();
        assert!(h.request("wlan5", "STATUS").is_ok());
    }

    /// The events come from the attachment on, each within its time, and
    /// the attachment is given up when dropped.
    #[test]
    fn an_attachment_brings_events_until_it_is_dropped() {
        let t = TestDir::new();
        let dir = t.path().join("hostapd");
        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        let answer = move |bss: &str, req: &str| {
            log.lock().unwrap().push(req.to_owned());
            Some(if bss == "wlan5" { "OK\n" } else { "FAIL\n" }.into())
        };
        fake_with_events(&dir, &["wlan5", "wlan6"], answer, |req| {
            (req == "PING")
                .then(|| "<3>PONG".into())
                .into_iter()
                .collect()
        });
        let mut h = Hostapd::bind(t.path(), "ctrl", &dir).unwrap();
        assert_eq!(h.attach("wlan6", "ev").err().unwrap().to_string(), "FAIL");
        let mut events = h.attach("wlan5", "ev").unwrap();
        h.command("wlan5", "PING").unwrap();
        let soon = || Instant::now() + Duration::from_secs(5);
        assert_eq!(events.next(soon()).unwrap().as_deref(), Some("<3>PONG"));
        let start = Instant::now();
        let next = events.next(start + Duration::from_millis(100)).unwrap();
        assert!(next.is_none() && start.elapsed() >= Duration::from_millis(100));
        drop(events);
        let start = Instant::now();
        while asked.lock().unwrap().last().is_none_or(|r| r != "DETACH") {
            assert!(start.elapsed() < Duration::from_secs(5), "never detached");
            thread::sleep(Duration::from_millis(5));
        }
    }
}
