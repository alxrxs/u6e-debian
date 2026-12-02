//! The AP's Wi-Fi QoS Management helper: it applies the MSCS and SCS
//! classification hostapd agrees with each station (`render`), which needs
//! nftables and ECM's deceleration, and does nothing else, in a sandbox that
//! shows it only those (see prep-rootfs.sh for the units).
//!
//!   u6e-qos serve
//!
//! `serve` answers one request line (`spec`) on the connection systemd
//! passes as stdin, root's only (hostapd's): it records the station's
//! classification in its state, replaces the table with every station's in
//! one transaction, then decelerates the stations it changed, so ECM
//! accelerates their connections again as the new rules mark them. It answers
//! "ok", or "err <why>" with the table and the state as they were. The state
//! lives in /run: a reboot clears it, and hostapd flushes each BSS it starts.

mod render;
mod spec;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{env, process};

use u6e_proto::{ecm, local, mac, nft};

use spec::{Request, Sta};

/// The helper's directory: its lock and its state.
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
    if let Err(e) = serve(Path::new(DIR)) {
        eprintln!("u6e-qos: {e}");
        process::exit(1);
    }
}

fn serve(dir: &Path) -> io::Result<()> {
    // SAFETY: systemd passes the accepted connection as stdin, which nothing
    // else here uses.
    let mut conn = unsafe { UnixStream::from_raw_fd(0) };
    if local::peer_uid(&conn) != Some(0) {
        return Err(io::Error::other("a peer other than root"));
    }
    conn.set_read_timeout(Some(REQUEST_WAIT))?;
    let mut line = String::new();
    BufReader::new((&conn).take(spec::MAX_LINE as u64 + 1)).read_line(&mut line)?;
    let _lock = lock(dir)?;
    let reply = match Request::parse(&line) {
        Ok(req) => match handle(&mut System, dir, req) {
            Ok(()) => "ok\n".to_owned(),
            Err(why) => format!("err {why}\n"),
        },
        Err(why) => format!("err {why}\n"),
    };
    if let Some(why) = reply.strip_prefix("err ") {
        eprint!("u6e-qos: {why}");
    }
    conn.write_all(reply.as_bytes())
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
        nft::run(Path::new("/usr/sbin/nft"), script)
    }

    fn decelerate(&mut self, m: [u8; 6]) -> Result<(), String> {
        fs::write(ecm::DEFUNCT_BY_MAC, format!("{}\n", mac::format(m)))
            .map_err(|e| format!("{}: {e}", ecm::DEFUNCT_BY_MAC))
    }
}

/// Applies `req` with the helper's lock held: the table first, then the
/// state, then the deceleration of the stations it changed.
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
    h.nft(&nft::replace(render::TABLE, &render::body(&stas)))?;
    store(&path, &stas).map_err(|e| format!("{}: {e}", path.display()))?;
    for m in changed {
        h.decelerate(m)?;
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

/// Writes the state whole, replacing the old one only once it is written.
fn store(path: &Path, stas: &[Sta]) -> io::Result<()> {
    let tmp = path.with_extension("new");
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    for s in stas {
        writeln!(f, "{s}")?;
    }
    f.sync_all()?;
    fs::rename(&tmp, path)
}

/// Holds the helper's lock until dropped: one request at a time.
fn lock(dir: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(PathBuf::from(dir).join("lock"))?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Fake {
        scripts: Vec<String>,
        decelerated: Vec<[u8; 6]>,
        refuse: bool,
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
            self.decelerated.push(m);
            Ok(())
        }
    }

    const A: &str = "set wlan5-2 42 02:00:00:00:00:61 mscs=f0/7/1000/5f";
    const B: &str = "set wlan6 42 02:00:00:00:00:62 mscs=- scs=1/5/10/4/0.0.0.0/0.0.0.0/0/443/0/0";
    const MA: [u8; 6] = [2, 0, 0, 0, 0, 0x61];
    const MB: [u8; 6] = [2, 0, 0, 0, 0, 0x62];

    fn dir() -> PathBuf {
        let d = env::temp_dir().join(format!(
            "u6e-qos-{}-{:?}",
            process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn req(h: &mut Fake, d: &Path, line: &str) -> Result<(), String> {
        handle(h, d, Request::parse(line).unwrap())
    }

    fn state(d: &Path) -> String {
        fs::read_to_string(d.join("state")).unwrap_or_default()
    }

    #[test]
    fn a_set_replaces_the_table_records_the_station_and_decelerates_it() {
        let (mut h, d) = (Fake::default(), dir());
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
        let (mut h, d) = (Fake::default(), dir());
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
    fn a_refused_table_leaves_everything_as_it_was() {
        let (mut h, d) = (Fake::default(), dir());
        req(&mut h, &d, A).unwrap();
        h.refuse = true;
        assert_eq!(req(&mut h, &d, B), Err("Error: refused".into()));
        assert_eq!(state(&d), format!("{A}\n"));
        assert_eq!(h.decelerated, [MA]);
    }
}
