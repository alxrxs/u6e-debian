//! What the agent asks is checked before anything runs: every netdev name
//! is one of the AP's own kinds (`u6e_proto::netdev`), each port belongs to
//! a BSS of its SSID, a BSS carries one SSID, every client is a station of
//! a listed SSID, each rate is in range, and the counts are bounded.

use std::collections::BTreeSet;

use u6e_proto::mac;
use u6e_proto::msg::{CLIENT_LIMITS_MAX, Rate, SSID_LIMITS_MAX, check_ssid};
use u6e_proto::netdev::{port_of, vap, vlan};
use u6e_proto::shaper::Spec;

/// The most VLAN netdevs, and ports of an SSID, a spec names: far more than
/// an AP has, to bound the ruleset and what is run for them.
const VLANS_MAX: usize = 64;
const PORTS_MAX: usize = 128;

/// `len` things of a kind, unless past `max`.
fn at_most(max: usize, len: usize, what: &str) -> Result<(), String> {
    if len > max {
        return Err(format!("{len} {what}, more than {max}"));
    }
    Ok(())
}

/// Why `spec` is refused, if it is.
pub fn check(spec: &Spec) -> Result<(), String> {
    at_most(SSID_LIMITS_MAX, spec.ssids.len(), "SSIDs")?;
    at_most(CLIENT_LIMITS_MAX, spec.clients.len(), "clients")?;
    at_most(VLANS_MAX, spec.vlans.len(), "VLANs")?;
    if let Some(v) = spec.vlans.iter().find(|v| !vlan(&v.name)) {
        return Err(format!("{:?} is no client VLAN's netdev", v.name));
    }
    let (mut names, mut vaps) = (BTreeSet::new(), BTreeSet::new());
    for s in &spec.ssids {
        let why = |e: &str| format!("{:?}: {e}", s.ssid);
        check_ssid(&s.ssid)?;
        if !names.insert(&s.ssid) {
            return Err(why("listed twice"));
        }
        // It may have no limit of its own (only its clients are limited).
        if s.rate != Rate::default() {
            s.rate.check().map_err(|e| why(&e))?;
        }
        if s.vaps.is_empty() {
            return Err(why("no BSS"));
        }
        at_most(PORTS_MAX, s.ports.len(), "ports").map_err(|e| why(&e))?;
        for v in &s.vaps {
            if !vap(&v.name) {
                return Err(why(&format!("{:?} is no BSS of the AP's", v.name)));
            }
            if !vaps.insert(&v.name) {
                return Err(why(&format!("{:?} is listed before", v.name)));
            }
        }
        let own = |p: &str| s.vaps.iter().any(|v| port_of(p, &v.name));
        if let Some(p) = s.ports.iter().find(|p| !own(&p.name)) {
            return Err(why(&format!("{:?} is no port of its BSSs", p.name)));
        }
    }
    let mut macs = BTreeSet::new();
    for c in &spec.clients {
        let why = |e: &str| format!("{}: {e}", mac::format(c.mac));
        if !mac::is_station(c.mac) {
            return Err(why("no station's address"));
        }
        if !macs.insert(c.mac) {
            return Err(why("listed twice"));
        }
        c.rate.check().map_err(|e| why(&e))?;
        if c.ssid >= spec.ssids.len() {
            return Err(why("on an SSID that is not listed"));
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use u6e_proto::shaper::{ClientSpec, Netdev, SsidSpec};

    pub fn nd(name: &str, ifindex: u32) -> Netdev {
        Netdev {
            name: name.into(),
            ifindex,
        }
    }

    pub fn rate(down: Option<u32>, up: Option<u32>) -> Rate {
        Rate {
            down_kbit: down,
            up_kbit: up,
        }
    }

    /// An SSID on wlan5 and wlan6 with their VLAN 42 netdevs, and one client.
    pub fn spec() -> Spec {
        Spec {
            ssids: vec![SsidSpec {
                ssid: "ssid-a".into(),
                rate: Rate::default(),
                vaps: vec![nd("wlan5", 10), nd("wlan6", 11)],
                ports: vec![nd("wlan5", 10), nd("wlan5.42", 20), nd("wlan6", 11)],
            }],
            clients: vec![ClientSpec {
                mac: [2, 0, 0, 0, 0, 1],
                rate: rate(Some(20_000), Some(5_000)),
                ssid: 0,
            }],
            vlans: vec![nd("vlan42", 30)],
        }
    }

    #[test]
    fn a_good_spec_passes_and_each_misuse_is_refused() {
        assert_eq!(check(&spec()), Ok(()));
        let mut empty = spec();
        empty.clients.clear();
        empty.ssids[0].rate = rate(Some(1_000), None);
        assert_eq!(check(&empty), Ok(()));
        type Misuse = Box<dyn Fn(&mut Spec)>;
        let cases: Vec<Misuse> = vec![
            Box::new(|s| s.vlans.push(nd("br42", 1))),
            Box::new(|s| s.ssids[0].vaps.push(nd("wlan5.42", 1))),
            Box::new(|s| s.ssids[0].ports.push(nd("wlan24.42", 1))),
            Box::new(|s| s.ssids[0].ports.push(nd("lan", 1))),
            Box::new(|s| s.ssids[0].vaps.clear()),
            Box::new(|s| s.ssids[0].ssid.clear()),
            Box::new(|s| s.ssids[0].rate = rate(Some(10), None)),
            Box::new(|s| {
                let mut twin = s.ssids[0].clone();
                twin.ssid = "ssid-b".into();
                s.ssids.push(twin);
            }),
            Box::new(|s| s.clients[0].mac = [0xff; 6]),
            Box::new(|s| s.clients[0].rate = rate(None, None)),
            Box::new(|s| s.clients[0].rate = rate(Some(0), None)),
            Box::new(|s| s.clients[0].ssid = 1),
            Box::new(|s| {
                let c = s.clients[0].clone();
                s.clients.push(c);
            }),
            Box::new(|s| {
                s.clients = (0..=CLIENT_LIMITS_MAX as u8)
                    .map(|i| ClientSpec {
                        mac: [2, 0, 0, 0, 1, i],
                        rate: rate(Some(100), None),
                        ssid: 0,
                    })
                    .collect();
            }),
        ];
        for (i, f) in cases.iter().enumerate() {
            let mut s = spec();
            f(&mut s);
            assert!(check(&s).is_err(), "case {i}");
        }
    }
}
