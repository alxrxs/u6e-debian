//! The management network: from 3 minutes after boot, once a minute, the
//! gateway must resolve over ARP (not ICMP: a gateway may well drop pings).
//! The first time it does, a persistent image re-arms its boot
//! (u6e-arm.service); when it does not, u6e-fallback.service disarms it, keeps
//! the evidence in pstore and reboots into stock. The agent may start no unit
//! itself: it asks for each by a file in its run directory, which the unit's
//! path unit watches.

use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;
use std::time::Duration;
use std::{fs, io, thread};

use u6e_proto::log::Failures;

use crate::clientsock;

/// Past the slowest boot: the switch port, the address and the gateway.
const FIRST_CHECK_SECS: f64 = 180.0;
const INTERVAL: Duration = Duration::from_secs(60);
/// The kernel gives an address up after three ARP requests a second apart;
/// one that answers does so to the first.
const RESOLVE_WAIT: Duration = Duration::from_secs(2);
/// The discard port, where nothing listens.
const DISCARD: u16 = 9;

/// Whether /proc/net/arp holds a resolved entry (ATF_COM: REACHABLE, STALE,
/// DELAY or PROBE) for the gateway.
fn resolved(arp: &str, gw: Ipv4Addr) -> bool {
    let gw = gw.to_string();
    arp.lines().skip(1).any(|l| {
        let mut f = l.split_whitespace();
        f.next() == Some(gw.as_str())
            && f.nth(1)
                .and_then(|x| u32::from_str_radix(x.trim_start_matches("0x"), 16).ok())
                .is_some_and(|flags| flags & 0x2 != 0)
    })
}

/// Has the kernel confirm its entry for the gateway, or fail it, by a datagram
/// to it.
fn probe(gw: Ipv4Addr) -> io::Result<()> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    s.send_to(&[0], (gw, DISCARD)).map(drop)
}

/// Asks for `what` (u6e-<what>.service) by creating `<run>/<what>`.
fn ask(run: &Path, what: &str) -> io::Result<()> {
    fs::write(run.join(what), "")
}

fn uptime() -> f64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|u| u.split(' ').next()?.parse().ok())
        .unwrap_or(0.0)
}

pub fn run(gw: Ipv4Addr, arm: bool) {
    let wait = FIRST_CHECK_SECS - uptime();
    if wait > 0.0 {
        thread::sleep(Duration::from_secs_f64(wait));
    }
    let run = clientsock::run_dir();
    let mut armed = !arm;
    let mut unsent = Failures::new(format!("u6e-agent: the probe of the gateway {gw}"));
    let mut unasked = Failures::new("u6e-agent: the network check");
    loop {
        // One not sent says nothing of the gateway: the entry is judged as it
        // is.
        unsent.note(probe(gw).err().map(|e| e.to_string()));
        thread::sleep(RESOLVE_WAIT);
        let arp = fs::read_to_string("/proc/net/arp");
        if arp.is_ok_and(|a| resolved(&a, gw)) {
            if !armed {
                let asked = ask(&run, "arm");
                armed = asked.is_ok();
                unasked.note(asked.err().map(|e| format!("cannot arm the boot: {e}")));
            }
        } else {
            match ask(&run, "fallback") {
                Ok(()) => eprintln!("u6e-agent: no gateway at {gw}: back to stock"),
                Err(e) => unasked.note(Some(format!(
                    "no gateway at {gw}, and cannot go back to stock: {e}"
                ))),
            }
        }
        thread::sleep(INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str =
        "IP address       HW type     Flags       HW address            Mask     Device
192.0.2.1        0x1         0x2         02:00:00:00:00:01     *        vlan0
192.0.2.16       0x1         0x0         00:00:00:00:00:00     *        vlan0
";

    #[test]
    fn a_unit_is_asked_for_by_a_file_in_the_run_directory() {
        let t = u6e_proto::testing::TestDir::new();
        ask(t.path(), "arm").unwrap();
        assert!(t.path().join("arm").is_file());
        assert!(ask(&t.path().join("absent"), "fallback").is_err());
    }

    #[test]
    fn a_resolved_gateway_is_reachable() {
        assert!(resolved(ARP, Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[test]
    fn a_failed_or_missing_entry_is_not() {
        assert!(!resolved(ARP, Ipv4Addr::new(192, 0, 2, 16)));
        assert!(!resolved(ARP, Ipv4Addr::new(192, 0, 2, 2)));
        assert!(!resolved(ARP, Ipv4Addr::new(192, 0, 2, 11)));
    }
}
