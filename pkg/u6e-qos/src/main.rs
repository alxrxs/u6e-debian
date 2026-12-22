//! The AP's Wi-Fi QoS Management helper: it applies the MSCS and SCS
//! classification hostapd agrees with each station (`render`), which needs
//! nftables and ECM's deceleration, and does nothing else, in a sandbox that
//! shows it only those (see prep-rootfs.sh for the units).
//!
//!   u6e-qos serve
//!
//! `serve` answers hostapd on the socket systemd passes, root's only, one
//! connection at a time in the order they arrive (the order hostapd made
//! them), until stopped: on each, one request line (`spec`), for which it
//! records the station's classification in its state, replaces the table
//! with every station's in one transaction, then decelerates the stations it
//! changed, so ECM accelerates their connections again as the new rules mark
//! them. It answers "ok", or "err <why>" with the table and the state as
//! they were, and closes the connection. The state lives in /run: a reboot
//! clears it, and hostapd flushes each BSS it starts.

mod render;
mod spec;

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;
use std::{env, process};

use u6e_proto::{cmd, ecm, file, local, mac, nft};

use spec::{Request, Sta};

/// The helper's directory: its state.
const DIR: &str = "/run/u6e-qos";
/// How long hostapd may take to send its request.
const REQUEST_WAIT: Duration = Duration::from_secs(2);
/// Stations the state holds at most, every BSS of the AP together.
const MAX_STAS: usize = 512;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args != ["serve"] {
        eprintln!("usage: u6e-qos serve");
        process::exit(2);
    }
    let served = local::listener().and_then(|l| serve(&l, Path::new(DIR), &mut System, 0));
    if let Err(e) = served {
        eprintln!("u6e-qos: {e}");
        process::exit(1);
    }
}

/// Answers the connections on `listener` one at a time, in the order the
/// kernel queued them, those of user `uid` alone.
fn serve<H: Host>(listener: &UnixListener, dir: &Path, h: &mut H, uid: u32) -> io::Result<()> {
    for conn in listener.incoming() {
        if let Err(e) = answer(h, dir, &conn?, uid) {
            eprintln!("u6e-qos: {e}");
        }
    }
    Ok(())
}

/// Answers the one request on `conn`; the connection closes when it is
/// dropped, which tells hostapd the helper is done with it.
fn answer<H: Host>(h: &mut H, dir: &Path, conn: &UnixStream, uid: u32) -> io::Result<()> {
    if local::peer_uid(conn) != Some(uid) {
        return Err(io::Error::other("a peer other than root"));
    }
    conn.set_read_timeout(Some(REQUEST_WAIT))?;
    let mut line = String::new();
    BufReader::new(conn.take(spec::MAX_LINE as u64 + 1)).read_line(&mut line)?;
    let reply = match Request::parse(&line) {
        Ok(req) => match handle(h, dir, req) {
            Ok(()) => "ok\n".to_owned(),
            Err(why) => format!("err {why}\n"),
        },
        Err(why) => format!("err {why}\n"),
    };
    if let Some(why) = reply.strip_prefix("err ") {
        eprint!("u6e-qos: {why}");
    }
    (&*conn).write_all(reply.as_bytes())
}

/// What the helper does to the AP, faked by the tests.
trait Host {
    fn nft(&mut self, script: &str) -> Result<(), String>;
    /// Decelerates the connections of the station `mac`.
    fn decelerate(&mut self, mac: [u8; 6]) -> Result<(), String>;
}

struct System;

impl Host for System {
    fn nft(&mut self, script: &str) -> Result<(), String> {
        nft::run(Path::new(cmd::NFT), script)
    }

    fn decelerate(&mut self, m: [u8; 6]) -> Result<(), String> {
        ecm::decelerate(ecm::DEFUNCT_BY_MAC, &mac::format(m))
    }
}

/// Applies `req`: the table and the state, then the deceleration of the
/// stations it changed. A deceleration that fails is only reported: the
/// classification is applied, and ECM's connections of the station follow it
/// once they end.
fn handle<H: Host>(h: &mut H, dir: &Path, req: Request) -> Result<(), String> {
    let path = dir.join("state");
    let mut stas = load(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let changed: Vec<[u8; 6]> = match req {
        Request::Set(sta) => {
            let m = sta.mac;
            stas.retain(|s| s.mac != m);
            if stas.len() == MAX_STAS {
                return Err(format!("more than {MAX_STAS} stations"));
            }
            stas.push(sta);
            vec![m]
        }
        Request::Del { bss, mac } => {
            let n = stas.len();
            stas.retain(|s| !(s.mac == mac && s.bss == bss));
            if stas.len() == n {
                return Ok(());
            }
            vec![mac]
        }
        Request::Flush { bss } => {
            let gone: Vec<[u8; 6]> = stas
                .iter()
                .filter(|s| s.bss == bss)
                .map(|s| s.mac)
                .collect();
            stas.retain(|s| s.bss != bss);
            gone
        }
    };
    // Written before the table changes and put in place after: a state that
    // cannot be written leaves both as they were.
    let lines: String = stas.iter().map(|s| format!("{s}\n")).collect();
    let failed = |e| format!("{}: {e}", path.display());
    file::write_new(&path, lines.as_bytes(), 0o600).map_err(failed)?;
    h.nft(&nft::replace(render::TABLE, &render::body(&stas)))?;
    fs::rename(file::temp_of(&path), &path).map_err(failed)?;
    for m in changed {
        if let Err(e) = h.decelerate(m) {
            eprintln!("u6e-qos: {e}");
        }
    }
    Ok(())
}

/// The state's stations, none when there is no state yet.
fn load(path: &Path) -> io::Result<Vec<Sta>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    text.lines()
        .map(|l| match Request::parse(l) {
            Ok(Request::Set(s)) => Ok(s),
            _ => Err(io::Error::other(format!("a bad line {l:?}"))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use u6e_proto::testing::TestDir;

    #[derive(Default)]
    struct Fake {
        scripts: Vec<String>,
        decelerated: Vec<[u8; 6]>,
        refuse: bool,
        no_ecm: bool,
    }

    impl Host for Fake {
        fn nft(&mut self, script: &str) -> Result<(), String> {
            if self.refuse {
                return Err("Error: refused".into());
            }
            self.scripts.push(script.to_owned());
            Ok(())
        }

        fn decelerate(&mut self, m: [u8; 6]) -> Result<(), String> {
            if self.no_ecm {
                return Err("defunct_by_mac: No such file or directory".into());
            }
            self.decelerated.push(m);
            Ok(())
        }
    }

    /// This process's user: the owner of the directory it made.
    fn uid(d: &TestDir) -> u32 {
        fs::metadata(d.path()).unwrap().uid()
    }

    const A: &str = "set wlan5-2 42 02:00:00:00:00:61 mscs=f0/7/1000/5f";
    const B: &str = "set wlan6 42 02:00:00:00:00:62 mscs=- scs=1/5/10/4/0.0.0.0/0.0.0.0/0/443/0/0";
    const MA: [u8; 6] = [2, 0, 0, 0, 0, 0x61];
    const MB: [u8; 6] = [2, 0, 0, 0, 0, 0x62];

    fn req(h: &mut Fake, d: &TestDir, line: &str) -> Result<(), String> {
        handle(h, d.path(), Request::parse(line).unwrap())
    }

    fn state(d: &TestDir) -> String {
        fs::read_to_string(d.path().join("state")).unwrap_or_default()
    }

    #[test]
    fn a_set_replaces_the_table_records_the_station_and_decelerates_it() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        req(&mut h, &d, A).unwrap();
        req(&mut h, &d, B).unwrap();
        assert_eq!(state(&d), format!("{A}\n{B}\n"));
        assert_eq!(h.decelerated, [MA, MB]);
        let last = h.scripts.last().unwrap();
        assert!(last.starts_with("table netdev u6e-qos\ndelete table netdev u6e-qos\n"));
        assert!(last.contains("02:00:00:00:00:61") && last.contains("th dport 443"));
        // A station's new classification replaces its old one.
        let a2 = A.replace("f0/7", "20/7");
        req(&mut h, &d, &a2).unwrap();
        assert_eq!(state(&d), format!("{B}\n{a2}\n"));
    }

    #[test]
    fn del_and_flush_remove_stations_and_the_table_with_the_last() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        req(&mut h, &d, A).unwrap();
        req(&mut h, &d, B).unwrap();
        // Another BSS's station of that address is not this one.
        req(&mut h, &d, "del wlan6 02:00:00:00:00:61").unwrap();
        assert_eq!(h.scripts.len(), 2);
        req(&mut h, &d, "del wlan5-2 02:00:00:00:00:61").unwrap();
        assert_eq!(state(&d), format!("{B}\n"));
        req(&mut h, &d, "flush wlan6").unwrap();
        assert_eq!(state(&d), "");
        assert_eq!(
            h.scripts.last().unwrap(),
            "table netdev u6e-qos\ndelete table netdev u6e-qos\n"
        );
        assert_eq!(h.decelerated, [MA, MB, MA, MB]);
    }

    #[test]
    fn connections_are_answered_one_at_a_time_in_the_order_they_came() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        let listener = UnixListener::bind(d.path().join("sock")).unwrap();
        let mut clients = Vec::new();
        for line in [A, B, "del wlan5-2 02:00:00:00:00:61", "bogus"] {
            let mut c = UnixStream::connect(d.path().join("sock")).unwrap();
            writeln!(c, "{line}").unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            clients.push(c);
        }
        // Once the four are answered, the next accept finds none.
        listener.set_nonblocking(true).unwrap();
        let end = serve(&listener, d.path(), &mut h, uid(&d)).unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(state(&d), format!("{B}\n"));
        assert_eq!(h.decelerated, [MA, MB, MA]);
        let replies: Vec<String> = clients
            .iter_mut()
            .map(|c| {
                let mut r = String::new();
                c.read_to_string(&mut r).unwrap();
                r
            })
            .collect();
        assert_eq!(
            replies,
            ["ok\n", "ok\n", "ok\n", "err an unknown request\n"]
        );
    }

    #[test]
    fn a_peer_of_another_user_gets_no_answer() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        let (a, mut b) = UnixStream::pair().unwrap();
        writeln!(b, "{A}").unwrap();
        assert!(answer(&mut h, d.path(), &a, uid(&d).wrapping_add(1)).is_err());
        drop(a);
        // Closed unread: an end of file, or a reset.
        let mut r = String::new();
        let _ = b.read_to_string(&mut r);
        assert_eq!(r, "");
        assert_eq!(state(&d), "");
    }

    #[test]
    fn a_failed_deceleration_still_applies_the_classification() {
        let (mut h, d) = (
            Fake {
                no_ecm: true,
                ..Fake::default()
            },
            TestDir::new(),
        );
        req(&mut h, &d, A).unwrap();
        assert_eq!(state(&d), format!("{A}\n"));
        assert_eq!(h.scripts.len(), 1);
    }

    #[test]
    fn a_refused_table_leaves_everything_as_it_was() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        req(&mut h, &d, A).unwrap();
        h.refuse = true;
        assert_eq!(req(&mut h, &d, B), Err("Error: refused".into()));
        assert_eq!(state(&d), format!("{A}\n"));
        assert_eq!(h.decelerated, [MA]);
    }

    #[test]
    fn a_state_that_cannot_be_written_leaves_everything_as_it_was() {
        let (mut h, d) = (Fake::default(), TestDir::new());
        req(&mut h, &d, A).unwrap();
        // What a full /run would do to the new state.
        fs::create_dir(file::temp_of(&d.path().join("state"))).unwrap();
        assert!(req(&mut h, &d, B).is_err());
        assert_eq!((h.scripts.len(), state(&d)), (1, format!("{A}\n")));
    }
}
