//! What happens between two snapshots: stations associating and leaving, EAP
//! starting, succeeding, failing or timing out, a passphrase that does not
//! match, a client asking for BSS transition candidates and answering a BSS
//! transition request, a radio going up or down (hostapd's event stream, one
//! attached control socket per BSS) and a Wi-Fi firmware crash (the kernel
//! log). One thread owns all the sockets; it re-attaches to a hostapd that
//! restarted and picks up BSSs that appear, so nothing has to restart it.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::fd::AsRawFd;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use u6e_proto::local::{poll, pollfd};
use u6e_proto::log::Failures;
use u6e_proto::mac;
use u6e_proto::msg::{Event, EventKind};

use crate::clientsock::ClientSocket;
use crate::collect::{self, Paths};
use crate::hostapd;
use crate::kmsg::{self, Kmsg};

/// How often the set of hostapd sockets and the kernel log are looked at when
/// nothing arrives.
const RESCAN: Duration = Duration::from_secs(1);
/// How long hostapd has to confirm an ATTACH. A BSS that does not is tried
/// again after a wait that doubles up to `RETRY_MAX`, so a hung hostapd's
/// queue does not fill with them; one that refuses, after `RETRY_MIN`.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(1);
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// How often each attached socket is checked for a hostapd that went away.
const PROBE_EVERY: Duration = Duration::from_secs(2);

/// Something that happened, and the name of the BSS it happened on, if on one.
/// The controller takes a BSS by its index in the last snapshot it has, which
/// only the link knows: it puts that in as the event leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Happened {
    pub event: Event,
    pub bss: Option<String>,
}

impl Happened {
    /// `kind`, now by the AP's clock.
    pub fn now(kind: EventKind, bss: Option<&str>) -> Self {
        let at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        Happened {
            event: Event { at_ms, kind },
            bss: bss.map(str::to_owned),
        }
    }
}

pub struct Events;

impl Events {
    /// Starts the thread; events go to `tx`, which the link empties at once
    /// (one it cannot take is dropped), and it ends when the receiver is gone.
    pub fn spawn(tx: SyncSender<Happened>) -> io::Result<()> {
        Self::spawn_with(tx, Paths::default())
    }

    pub fn spawn_with(tx: SyncSender<Happened>, paths: Paths) -> io::Result<()> {
        thread::Builder::new()
            .name("events".into())
            .spawn(move || run(&tx, &paths))?;
        Ok(())
    }
}

/// A control socket attached to one hostapd BSS socket; it is connected to
/// that very socket, not to the path, so a hostapd that restarted is noticed
/// even when its new socket file takes the old one's place.
struct Attached {
    sock: ClientSocket,
    /// When ATTACH was sent, until hostapd confirms it. The answer comes
    /// through the poll loop like any event, so one silent hostapd holds up
    /// nobody else's.
    pending: Option<Instant>,
}

/// A BSS that could not be attached to, and when it is tried again.
struct Retry {
    at: Instant,
    wait: Duration,
    failed: Failures,
}

impl Retry {
    /// Puts `bss` off, longer each time while hostapd is `silent`.
    fn put_off(all: &mut BTreeMap<String, Retry>, bss: &str, why: String, silent: bool) {
        let r = all.entry(bss.to_owned()).or_insert_with(|| Retry {
            at: Instant::now(),
            wait: Duration::ZERO,
            failed: Failures::new(format!("u6e-agent: events of {bss}")),
        });
        r.wait = if silent { r.wait * 2 } else { RETRY_MIN };
        r.wait = r.wait.clamp(RETRY_MIN, RETRY_MAX);
        r.at = Instant::now() + r.wait;
        r.failed.note(Some(why));
    }
}

impl Attached {
    /// Whether events still flow: the hostapd behind the socket is still
    /// there (a datagram to a closed peer is refused; hostapd answers the PING,
    /// and the answer is ignored), and so is the path it sends them to.
    fn alive(&self) -> bool {
        if !self.sock.reachable() {
            return false;
        }
        match self.sock.send(b"PING") {
            Ok(_) => true,
            Err(e) => e.kind() == io::ErrorKind::WouldBlock,
        }
    }
}

/// Sends ATTACH to the BSS socket `name`; hostapd's OK arrives later.
fn attach(paths: &Paths, name: &str) -> io::Result<Attached> {
    let sock = ClientSocket::bind(&paths.run, &format!("ev-{name}"))?;
    sock.set_nonblocking(true)?;
    sock.connect(paths.hostapd.join(name))?;
    sock.send(b"ATTACH")?;
    Ok(Attached {
        sock,
        pending: Some(Instant::now()),
    })
}

fn run(tx: &SyncSender<Happened>, paths: &Paths) {
    let mut kmsg = Kmsg::open(&paths.kmsg, true);
    let mut attached: BTreeMap<String, Attached> = BTreeMap::new();
    let mut retry: BTreeMap<String, Retry> = BTreeMap::new();
    let mut radios = HashMap::new();
    let mut buf = vec![0; hostapd::EVENT_MAX];
    let mut last_probe = Instant::now();
    loop {
        let order = hostapd::bss_order(&paths.hostapd);
        let now = Instant::now();
        let probe = now.duration_since(last_probe) >= PROBE_EVERY;
        if probe {
            last_probe = now;
        }
        attached.retain(|name, a| {
            let unconfirmed = a
                .pending
                .is_some_and(|sent| now.duration_since(sent) >= ATTACH_TIMEOUT);
            if unconfirmed {
                Retry::put_off(&mut retry, name, "no answer".into(), true);
            }
            let dead = probe && a.pending.is_none() && !a.alive();
            order.contains(name) && !unconfirmed && !dead
        });
        retry.retain(|name, _| order.contains(name));
        for name in &order {
            if attached.contains_key(name) || retry.get(name).is_some_and(|r| now < r.at) {
                continue;
            }
            match attach(paths, name) {
                Ok(a) => drop(attached.insert(name.clone(), a)),
                Err(e) => Retry::put_off(&mut retry, name, e.to_string(), false),
            }
        }

        let mut fds: Vec<libc::pollfd> = attached
            .values()
            .map(|a| pollfd(a.sock.as_raw_fd(), libc::POLLIN))
            .collect();
        let _ = poll(&mut fds, RESCAN);

        let mut events = Vec::new();
        for ((name, a), fd) in attached.iter_mut().zip(&fds) {
            if fd.revents == 0 {
                continue;
            }
            let phy = || collect::phy_of(&paths.sys(), name);
            while let Ok(n) = a.sock.recv(&mut buf) {
                if a.pending.is_some() {
                    if buf[..n].starts_with(b"OK") {
                        a.pending = None;
                        retry.remove(name);
                        // It may have come up before the attachment: its
                        // radio's next event is news either way.
                        phy().map(|phy| radios.remove(&phy));
                    }
                    continue;
                }
                let radio = || {
                    phy().or_else(|| {
                        eprintln!("u6e-agent: an event of {name}'s radio, which is gone, not sent");
                        None
                    })
                };
                let kind = parse(&String::from_utf8_lossy(&buf[..n]), radio);
                events.extend(kind.map(|k| Happened::now(k, Some(name))));
            }
        }
        events.retain(|h| changes_radio(&mut radios, &h.event.kind));
        for msg in kmsg.drain() {
            if kmsg::is_fw_crash(&msg) {
                match kmsg::crashed_phy(&paths.sys(), &msg) {
                    Some(phy) => events.push(Happened::now(EventKind::FwCrash { phy }, None)),
                    None => eprintln!("u6e-agent: a firmware crash of no radio found: {msg}"),
                }
            }
        }
        for h in events {
            if let Err(TrySendError::Disconnected(_)) = tx.try_send(h) {
                return;
            }
        }
    }
}

/// Whether `kind` is to be reported: anything but a radio event, and a radio
/// event that changes what was last reported of that radio. hostapd reports
/// AP-DISABLED from every BSS of a radio that stops.
fn changes_radio(last: &mut HashMap<String, bool>, kind: &EventKind) -> bool {
    let (phy, up) = match kind {
        EventKind::RadioUp { phy } => (phy, true),
        EventKind::RadioDown { phy } => (phy, false),
        _ => return true,
    };
    last.insert(phy.clone(), up) != Some(up)
}

/// A hostapd event message, "<3>NAME [MAC ...]", without its priority.
pub fn unprefixed(msg: &str) -> &str {
    msg.strip_prefix('<')
        .and_then(|m| m.split_once('>'))
        .map_or(msg, |(_, m)| m)
}

/// The event a hostapd message reports; none for what is not one of ours, nor
/// for one of a radio `phy`, which names the BSS's, does not find.
fn parse(msg: &str, phy: impl FnOnce() -> Option<String>) -> Option<EventKind> {
    // The link's to say ([`Happened`]).
    let bss = 0;
    let mut f = unprefixed(msg).split_whitespace();
    let name = f.next()?;
    let station = |f: &mut std::str::SplitWhitespace| mac::parse(f.next()?);
    Some(match name {
        "AP-STA-CONNECTED" => EventKind::Assoc {
            mac: station(&mut f)?,
            bss,
        },
        "AP-STA-DISCONNECTED" => EventKind::Disassoc {
            mac: station(&mut f)?,
            bss,
        },
        "CTRL-EVENT-EAP-STARTED" => EventKind::EapStart {
            mac: station(&mut f)?,
            bss,
        },
        // The 2 forms are hostapd relaying to a RADIUS server, the plain
        // ones its own EAP server.
        "CTRL-EVENT-EAP-SUCCESS" | "CTRL-EVENT-EAP-SUCCESS2" => EventKind::EapOk {
            mac: station(&mut f)?,
            bss,
        },
        "CTRL-EVENT-EAP-FAILURE" | "CTRL-EVENT-EAP-FAILURE2" => EventKind::EapFail {
            mac: station(&mut f)?,
            bss,
        },
        // Without the 2 the client stopped answering hostapd; with it, the
        // RADIUS server stopped answering hostapd's relay.
        "CTRL-EVENT-EAP-TIMEOUT-FAILURE" | "CTRL-EVENT-EAP-TIMEOUT-FAILURE2" => {
            EventKind::EapTimeout {
                mac: station(&mut f)?,
                bss,
                server: name.ends_with('2'),
            }
        }
        "AP-STA-POSSIBLE-PSK-MISMATCH" => EventKind::PskMismatch {
            mac: station(&mut f)?,
            bss,
        },
        "AP-ENABLED" => EventKind::RadioUp { phy: phy()? },
        "AP-DISABLED" => EventKind::RadioDown { phy: phy()? },
        "BSS-TM-QUERY" => EventKind::BtmQuery {
            mac: station(&mut f)?,
            bss,
            reason: f.find_map(|kv| kv.strip_prefix("reason="))?.parse().ok()?,
        },
        "BSS-TM-RESP" => {
            let (mac, status, target) = btm_response(msg)?;
            EventKind::BtmResponse {
                mac,
                bss,
                status,
                target,
            }
        }
        _ => return None,
    })
}

/// The station, the status and the target BSS of hostapd's `BSS-TM-RESP
/// <mac> status_code=<n> … [target_bssid=<mac>]`, if `msg` is one.
pub fn btm_response(msg: &str) -> Option<([u8; 6], u8, Option<[u8; 6]>)> {
    let mut f = unprefixed(msg).split_whitespace();
    if f.next()? != "BSS-TM-RESP" {
        return None;
    }
    let mac = mac::parse(f.next()?)?;
    let (mut status, mut target) = (None, None);
    for kv in f {
        if let Some(v) = kv.strip_prefix("status_code=") {
            status = v.parse().ok();
        } else if let Some(v) = kv.strip_prefix("target_bssid=") {
            target = mac::parse(v);
        }
    }
    Some((mac, status?, target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixDatagram;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{Receiver, sync_channel};
    use u6e_proto::testing::TestDir;

    const STA: [u8; 6] = [2, 0, 0, 0, 0, 8];
    const WAIT: Duration = Duration::from_secs(5);

    fn phy1() -> Option<String> {
        Some("phy1".into())
    }

    /// The next event, and the BSS it is of.
    fn next(rx: &Receiver<Happened>) -> (EventKind, Option<String>) {
        let h = rx.recv_timeout(WAIT).unwrap();
        (h.event.kind, h.bss)
    }

    fn on(bss: &str, kind: EventKind) -> (EventKind, Option<String>) {
        (kind, Some(bss.to_owned()))
    }

    #[test]
    fn parses_what_hostapd_reports() {
        let a = "02:00:00:00:00:08";
        assert_eq!(
            parse(&format!("<3>AP-STA-CONNECTED {a} auth_alg=open"), phy1),
            Some(EventKind::Assoc { mac: STA, bss: 0 })
        );
        assert_eq!(
            parse(&format!("AP-STA-DISCONNECTED {a}"), phy1),
            Some(EventKind::Disassoc { mac: STA, bss: 0 })
        );
        assert_eq!(
            parse(&format!("<3>CTRL-EVENT-EAP-SUCCESS {a}"), phy1),
            Some(EventKind::EapOk { mac: STA, bss: 0 })
        );
        assert_eq!(
            parse(&format!("<3>CTRL-EVENT-EAP-FAILURE {a}"), phy1),
            Some(EventKind::EapFail { mac: STA, bss: 0 })
        );
        assert_eq!(
            parse("<3>AP-ENABLED", phy1),
            Some(EventKind::RadioUp { phy: "phy1".into() })
        );
        assert_eq!(
            parse("<3>AP-DISABLED", phy1),
            Some(EventKind::RadioDown { phy: "phy1".into() })
        );
    }

    /// With an external RADIUS server hostapd only relays EAP, and reports
    /// its results with a 2 suffix; a timeout without it is the client's.
    #[test]
    fn reports_the_eap_steps_and_who_timed_out() {
        let a = "02:00:00:00:00:08";
        let (mac, bss) = (STA, 0);
        for (name, want) in [
            ("CTRL-EVENT-EAP-STARTED", EventKind::EapStart { mac, bss }),
            ("CTRL-EVENT-EAP-SUCCESS2", EventKind::EapOk { mac, bss }),
            ("CTRL-EVENT-EAP-FAILURE2", EventKind::EapFail { mac, bss }),
            ("CTRL-EVENT-EAP-FAILURE", EventKind::EapFail { mac, bss }),
            (
                "CTRL-EVENT-EAP-TIMEOUT-FAILURE",
                EventKind::EapTimeout {
                    mac,
                    bss,
                    server: false,
                },
            ),
            (
                "CTRL-EVENT-EAP-TIMEOUT-FAILURE2",
                EventKind::EapTimeout {
                    mac,
                    bss,
                    server: true,
                },
            ),
            (
                "AP-STA-POSSIBLE-PSK-MISMATCH",
                EventKind::PskMismatch { mac, bss },
            ),
        ] {
            assert_eq!(parse(&format!("<3>{name} {a}"), phy1), Some(want));
        }
    }

    /// hostapd says AP-DISABLED for every BSS of a radio that stops, and
    /// AP-ENABLED once; the radio's events are its changes of state.
    #[test]
    fn one_radio_stopping_is_one_event() {
        let up = |p: &str| EventKind::RadioUp { phy: p.into() };
        let down = |p: &str| EventKind::RadioDown { phy: p.into() };
        let assoc = EventKind::Assoc { mac: STA, bss: 0 };
        let mut radios = HashMap::new();
        let kept: Vec<bool> = [
            down("phy1"),
            down("phy1"),
            assoc.clone(),
            down("phy1"),
            down("phy2"),
            up("phy1"),
            up("phy1"),
            assoc,
            down("phy1"),
        ]
        .iter()
        .map(|k| changes_radio(&mut radios, k))
        .collect();
        assert_eq!(
            kept,
            [true, false, true, false, true, true, false, true, true]
        );
    }

    /// The events of one boot of a real AP, as hostapd logged them.
    #[test]
    fn parses_a_recorded_event_stream() {
        let mut got = Vec::new();
        for l in include_str!("../tests/fixtures/hostapd-events.txt").lines() {
            let Some((ifname, msg)) = l.split_once(' ').filter(|_| !l.starts_with('#')) else {
                continue;
            };
            got.extend(parse(msg, || Some(format!("phy-{ifname}"))));
        }
        let count = |f: fn(&EventKind) -> bool| got.iter().filter(|k| f(k)).count();
        assert_eq!(count(|k| matches!(k, EventKind::Assoc { .. })), 15);
        assert_eq!(count(|k| matches!(k, EventKind::Disassoc { .. })), 10);
        assert_eq!(count(|k| matches!(k, EventKind::RadioUp { .. })), 3);
        let sta = |n| [2, 0, 0, 0, 0, n];
        assert_eq!(count(|k| matches!(k, EventKind::EapStart { .. })), 5);
        let eap: Vec<_> = got
            .iter()
            .filter(|k| {
                matches!(
                    k,
                    EventKind::EapOk { .. }
                        | EventKind::EapFail { .. }
                        | EventKind::EapTimeout { .. }
                )
            })
            .cloned()
            .collect();
        // 02:..:02 stopped answering, then RADIUS did, then it got on.
        assert_eq!(
            eap,
            [
                EventKind::EapOk {
                    mac: sta(6),
                    bss: 0
                },
                EventKind::EapTimeout {
                    mac: sta(2),
                    bss: 0,
                    server: false
                },
                EventKind::EapTimeout {
                    mac: sta(2),
                    bss: 0,
                    server: true
                },
                EventKind::EapOk {
                    mac: sta(2),
                    bss: 0
                },
            ]
        );
        assert_eq!(got.len(), 15 + 10 + 3 + 5 + 4);
    }

    /// A client's answer to a BTM request, with the BSS it accepted to move
    /// to or without, and its query for candidates.
    #[test]
    fn steering_answers_and_queries_are_events() {
        let a = "02:00:00:00:00:08";
        let target = [2, 0, 0, 0, 0x10, 2];
        assert_eq!(
            parse(
                &format!(
                    "<3>BSS-TM-RESP {a} status_code=0 bss_termination_delay=0 \
                     target_bssid=02:00:00:00:10:02"
                ),
                phy1
            ),
            Some(EventKind::BtmResponse {
                mac: STA,
                bss: 0,
                status: 0,
                target: Some(target)
            })
        );
        assert_eq!(
            parse(
                &format!("<3>BSS-TM-RESP {a} status_code=7 bss_termination_delay=0"),
                phy1
            ),
            Some(EventKind::BtmResponse {
                mac: STA,
                bss: 0,
                status: 7,
                target: None
            })
        );
        assert_eq!(
            parse(
                &format!("<3>BSS-TM-QUERY {a} reason=16 neighbor=00ff"),
                phy1
            ),
            Some(EventKind::BtmQuery {
                mac: STA,
                bss: 0,
                reason: 16
            })
        );
        for junk in [
            format!("<3>BSS-TM-RESP {a}"),
            format!("<3>BSS-TM-RESP {a} status_code=256"),
            "<3>BSS-TM-RESP 02:00:00:00 status_code=0".to_owned(),
            format!("<3>BSS-TM-QUERY {a}"),
            format!("<3>BSS-TM-QUERY {a} reason=x"),
        ] {
            assert_eq!(parse(&junk, phy1), None, "{junk}");
        }
    }

    #[test]
    fn ignores_everything_else() {
        for m in [
            "<3>CTRL-EVENT-EAP-SUCCESSX 02:00:00:00:00:08",
            "<3>CTRL-EVENT-EAP-RETRANSMIT2 02:00:00:00:00:08",
            "<3>AP-STA-CONNECTED",
            "<3>AP-STA-CONNECTED 02:00:00:00:00",
            "<3>AP-STA-CONNECTED 02:00:00:00:00:08:09",
            "<3>WPS-PIN-NEEDED",
            "",
        ] {
            assert_eq!(parse(m, phy1), None, "{m}");
        }
    }

    /// A stand-in for hostapd's control socket: answers ATTACH and remembers
    /// who attached, so the test can push events to it.
    struct FakeHostapd {
        sock: UnixDatagram,
        client: Option<PathBuf>,
    }

    impl FakeHostapd {
        fn bind(path: &Path) -> Self {
            let sock = UnixDatagram::bind(path).unwrap();
            sock.set_read_timeout(Some(WAIT)).unwrap();
            FakeHostapd { sock, client: None }
        }

        fn wait_attach(&mut self) {
            let mut buf = [0; 64];
            let (mut n, mut from) = self.sock.recv_from(&mut buf).unwrap();
            // The liveness probes of an earlier attachment.
            while &buf[..n] == b"PING" {
                (n, from) = self.sock.recv_from(&mut buf).unwrap();
            }
            assert_eq!(&buf[..n], b"ATTACH");
            let client = from.as_pathname().unwrap().to_owned();
            self.sock.send_to(b"OK\n", &client).unwrap();
            self.client = Some(client);
        }

        fn event(&self, msg: &str) {
            self.sock
                .send_to(msg.as_bytes(), self.client.as_ref().unwrap())
                .unwrap();
        }
    }

    fn paths(t: &TestDir) -> Paths {
        let p = Paths {
            root: t.path().join("root"),
            hostapd: t.path().join("hostapd"),
            kmsg: t.path().join("kmsg"),
            run: t.path().join("run"),
            wifi: t.path().join("wifi"),
        };
        fs::create_dir_all(&p.hostapd).unwrap();
        fs::create_dir_all(p.sys().join("class/net/wlan6")).unwrap();
        symlink(
            "../../ieee80211/phy2",
            p.sys().join("class/net/wlan6/phy80211"),
        )
        .unwrap();
        p
    }

    /// A hostapd starting up or hung does not answer ATTACH; the BSSs of one
    /// that does are not held up by it.
    #[test]
    fn a_silent_hostapd_does_not_hold_up_the_others() {
        let t = TestDir::new();
        let paths = paths(&t);
        let _silent: Vec<_> = ["wlan24", "wlan24-1"]
            .map(|n| UnixDatagram::bind(paths.hostapd.join(n)).unwrap())
            .into();
        let mut h = FakeHostapd::bind(&paths.hostapd.join("wlan5"));
        let (tx, rx) = sync_channel(16);
        Events::spawn_with(tx, paths.clone()).unwrap();
        h.wait_attach();
        for _ in 0..6 {
            let sent = Instant::now();
            h.event("<3>AP-STA-CONNECTED 02:00:00:00:00:08");
            assert_eq!(
                next(&rx),
                on("wlan5", EventKind::Assoc { mac: STA, bss: 0 })
            );
            assert!(
                sent.elapsed() < Duration::from_millis(500),
                "{:?}",
                sent.elapsed()
            );
            thread::sleep(Duration::from_millis(400));
        }
    }

    #[test]
    fn a_radio_reported_down_twice_is_one_event() {
        let t = TestDir::new();
        let paths = paths(&t);
        let mut h = FakeHostapd::bind(&paths.hostapd.join("wlan6"));
        let (tx, rx) = sync_channel(16);
        Events::spawn_with(tx, paths.clone()).unwrap();
        h.wait_attach();
        h.event("<3>AP-DISABLED");
        h.event("<3>AP-DISABLED");
        h.event("<3>AP-STA-DISCONNECTED 02:00:00:00:00:08");
        let got = [next(&rx), next(&rx)];
        assert_eq!(
            got,
            [
                on("wlan6", EventKind::RadioDown { phy: "phy2".into() }),
                on("wlan6", EventKind::Disassoc { mac: STA, bss: 0 })
            ]
        );
        // A hostapd that restarted may have come up before it was attached
        // to: what it says next is news.
        let sock = paths.hostapd.join("wlan6");
        drop(h);
        fs::remove_file(&sock).unwrap();
        let mut h = FakeHostapd::bind(&sock);
        h.wait_attach();
        h.event("<3>AP-DISABLED");
        assert_eq!(
            next(&rx),
            on("wlan6", EventKind::RadioDown { phy: "phy2".into() })
        );
    }

    /// A silent hostapd is asked less and less often; one that is not there
    /// yet costs nothing to ask.
    #[test]
    fn an_unanswered_attach_is_tried_less_and_less_often() {
        let mut all = BTreeMap::new();
        let mut wait = |silent| {
            Retry::put_off(&mut all, "wlan5", "why".into(), silent);
            all["wlan5"].wait.as_secs()
        };
        let silent: Vec<u64> = (0..7).map(|_| wait(true)).collect();
        assert_eq!(silent, [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!([wait(false), wait(false)], [1, 1]);
    }

    /// hostapd sends events to the client's path: with it removed they are
    /// lost, so the thread attaches again from a new one.
    #[test]
    fn a_removed_client_path_attaches_again() {
        let t = TestDir::new();
        let paths = paths(&t);
        let mut h = FakeHostapd::bind(&paths.hostapd.join("wlan5"));
        let (tx, rx) = sync_channel(16);
        Events::spawn_with(tx, paths.clone()).unwrap();
        h.wait_attach();
        let first = h.client.clone().unwrap();
        fs::remove_file(&first).unwrap();
        h.wait_attach();
        assert_ne!(h.client.as_ref(), Some(&first));
        h.event("<3>AP-STA-CONNECTED 02:00:00:00:00:08");
        assert_eq!(
            next(&rx),
            on("wlan5", EventKind::Assoc { mac: STA, bss: 0 })
        );
    }

    #[test]
    fn hostapd_restart_reattaches() {
        let t = TestDir::new();
        let paths = paths(&t);
        let (sock5, sock6) = (paths.hostapd.join("wlan5"), paths.hostapd.join("wlan6"));
        let mut first = FakeHostapd::bind(&sock5);
        let mut other = FakeHostapd::bind(&sock6);
        let (tx, rx) = sync_channel(16);
        Events::spawn_with(tx, paths.clone()).unwrap();

        first.wait_attach();
        other.wait_attach();
        first.event("<3>AP-STA-CONNECTED 02:00:00:00:00:08");
        assert_eq!(
            next(&rx),
            on("wlan5", EventKind::Assoc { mac: STA, bss: 0 })
        );
        other.event("<3>AP-DISABLED");
        assert_eq!(
            next(&rx),
            on("wlan6", EventKind::RadioDown { phy: "phy2".into() })
        );

        // hostapd restarts: the socket disappears and a new one takes its place.
        drop(first);
        fs::remove_file(&sock5).unwrap();
        let mut second = FakeHostapd::bind(&sock5);
        second.wait_attach();
        second.event("<3>AP-STA-DISCONNECTED 02:00:00:00:00:08");
        assert_eq!(
            next(&rx),
            on("wlan5", EventKind::Disassoc { mac: STA, bss: 0 })
        );

        // A BSS that appears later is attached too.
        let mut early = FakeHostapd::bind(&paths.hostapd.join("wlan24"));
        early.wait_attach();
        early.event("<3>CTRL-EVENT-EAP-FAILURE 02:00:00:00:00:08");
        assert_eq!(
            next(&rx),
            on("wlan24", EventKind::EapFail { mac: STA, bss: 0 })
        );
        second.event("<3>CTRL-EVENT-EAP-SUCCESS 02:00:00:00:00:08");
        assert_eq!(
            next(&rx),
            on("wlan5", EventKind::EapOk { mac: STA, bss: 0 })
        );
    }

    #[test]
    fn a_firmware_crash_becomes_an_event() {
        let t = TestDir::new();
        let paths = paths(&t);
        let phy = paths.sys().join("class/ieee80211/phy1");
        fs::create_dir_all(&phy).unwrap();
        symlink("../../../0000:01:00.0", phy.join("device")).unwrap();
        fs::write(
            &paths.kmsg,
            "6,1,1,-;old line\n4,2,2,-;ath11k_pci 0000:01:00.0: firmware crashed: x\n",
        )
        .unwrap();
        let log = paths.kmsg.clone();
        let mut h = FakeHostapd::bind(&paths.hostapd.join("wlan6"));
        let (tx, rx) = sync_channel(16);
        Events::spawn_with(tx, paths).unwrap();
        // The thread opens the log before it attaches to anything.
        h.wait_attach();
        let mut f = fs::OpenOptions::new().append(true).open(log).unwrap();
        io::Write::write_all(
            &mut f,
            b"4,3,3,-;ath11k_pci 0000:01:00.0: firmware crashed: y\n",
        )
        .unwrap();
        assert_eq!(next(&rx), (EventKind::FwCrash { phy: "phy1".into() }, None));
        assert!(
            rx.recv_timeout(Duration::from_millis(1500)).is_err(),
            "the backlog is not replayed"
        );
    }
}
