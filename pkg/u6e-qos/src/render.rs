//! The nftables table `netdev u6e-qos` that applies every station's
//! classification. The radio takes an offloaded frame's TID from the DSCP it
//! carries (its DSCP-to-TID table, the image's ath11k patch 0187), so a
//! downlink frame is given the user priority asked for by rewriting its DSCP
//! to the one that table maps to it, and marked (`u6e_proto::ecm::
//! REMARK_MARK`) so ECM has the NSS rewrite the rest of its connection alike.
//!
//! - **MSCS.** An uplink frame of the station whose UP is in its bitmap adds
//!   its stream, the fields its mask names with source and destination
//!   swapped, to the set of the mirrored UP (the UP, at most the limit), for
//!   the stream timeout from its last such frame; a downlink frame of a stream
//!   in a set gets that set's DSCP.
//! - **SCS.** A downlink frame matching a classifier gets its UP's DSCP; SCS
//!   comes after MSCS, so it decides for a frame both classify.
//!
//! The uplink frames are read where they enter, on the BSS's netdev, where
//! they still carry the 802.1Q tag whose PCP is their UP (the NSS sets it from
//! the received frame); the downlink ones as they come in from the uplink, on
//! the VLAN's netdev. The uplink frames of a classified stream carry the mark
//! too, so its connection opts in whichever side ECM sees first. The chains
//! run before u6e-capture's, whose mark keeps a captured client's flows on the
//! CPU, where these rules still rewrite each frame.

use std::collections::BTreeSet;
use std::fmt::Write;

use u6e_proto::ecm::REMARK_MARK;
use u6e_proto::{mac, nft};

use crate::spec::{
    MASK_DSCP, MASK_DST_IP, MASK_DST_PORT, MASK_PROTOCOL, MASK_SRC_IP, MASK_SRC_PORT, MASK_VERSION,
    Mscs, Scs, Sta,
};

pub const TABLE: &str = "netdev u6e-qos";
/// Before u6e-capture's chains (priority 0) and u6e-shaper's.
const PRIORITY: i32 = -10;
/// Streams one station's MSCS set of one DSCP and family holds. A station
/// opens streams at will and has up to 16 sets (a DSCP for each UP, both
/// families): at some 150 bytes an entry it fills no more than about 1 MB of
/// the kernel's memory. A stream past it keeps the priority it had.
const SET_SIZE: u32 = 512;

/// The DSCP the radio's DSCP-to-TID table (ath11k patch 0187, RFC 8325)
/// maps to each UP: CS0, CS1, 17, AF21, CS4, CS5, EF, CS6. No standard code
/// point maps to UP 2 there.
pub const DSCP_OF_UP: [u8; 8] = [0, 8, 17, 18, 32, 40, 46, 48];

#[derive(Clone, Copy)]
struct Family {
    /// `ip` or `ip6`, as nft names the header.
    ip: &'static str,
    /// The protocol field.
    protocol: &'static str,
    v6: bool,
}

const FAMILIES: [Family; 2] = [
    Family {
        ip: "ip",
        protocol: "ip protocol",
        v6: false,
    },
    Family {
        ip: "ip6",
        protocol: "ip6 nexthdr",
        v6: true,
    },
];

/// The table's body for `stas` (empty, so the table goes, without any).
pub fn body(stas: &[Sta]) -> String {
    if stas.is_empty() {
        return String::new();
    }
    let mut sets = String::new();
    let (mut up, mut down) = (String::new(), String::new());
    for sta in stas {
        let m = mac::format(sta.mac);
        if let Some(mscs) = &sta.mscs {
            for fam in FAMILIES {
                for (dscp, ups) in mirrored(mscs) {
                    let set = format!("mscs_{}_{}_{dscp}", mac::hex(&sta.mac), fam.ip);
                    let (down_key, up_key) = keys(fam, mscs.mask);
                    let _ = write!(
                        sets,
                        "\tset {set} {{\n\t\ttypeof {down_key}\n\t\tflags dynamic, timeout\n\
                         \t\ttimeout {}ms\n\t\tsize {SET_SIZE}\n\t}}\n",
                        mscs.timeout_ms
                    );
                    let _ = writeln!(
                        up,
                        "\t\tether saddr {m} vlan type {} vlan pcp {{ {} }} update @{set} {{ {up_key} }} {}",
                        fam.ip,
                        list(&ups),
                        mark()
                    );
                    let _ = writeln!(
                        down,
                        "\t\tether daddr {m} ether type {} {down_key} @{set} {} dscp set {dscp} {}",
                        fam.ip,
                        fam.ip,
                        mark()
                    );
                }
            }
        }
        for scs in &sta.scs {
            for fam in FAMILIES {
                if !applies(scs, fam) {
                    continue;
                }
                let (down_match, up_match) = classifier(scs, fam);
                let dscp = DSCP_OF_UP[usize::from(scs.up)];
                let _ = writeln!(
                    up,
                    "\t\tether saddr {m} vlan type {}{up_match} {}",
                    fam.ip,
                    mark()
                );
                let _ = writeln!(
                    down,
                    "\t\tether daddr {m} ether type {}{down_match} {} dscp set {dscp} {}",
                    fam.ip,
                    fam.ip,
                    mark()
                );
            }
        }
    }
    let bsss: BTreeSet<String> = stas.iter().map(|s| s.bss.clone()).collect();
    let vlans: BTreeSet<String> = stas.iter().map(|s| format!("vlan{}", s.vlan)).collect();
    let chain = |name, devs: BTreeSet<String>, rules: &str| {
        nft::chain(name, &devs.into_iter().collect::<Vec<_>>(), PRIORITY, rules)
    };
    format!(
        "{sets}{}{}",
        chain("up", bsss, &up),
        chain("down", vlans, &down)
    )
}

fn mark() -> String {
    format!("meta mark set {REMARK_MARK:#x}")
}

/// The mirrored UPs' DSCPs, each with the uplink UPs that give it.
fn mirrored(m: &Mscs) -> Vec<(u8, Vec<u8>)> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    for up in (0..8u8).filter(|u| m.up_bitmap & (1 << u) != 0) {
        let dscp = DSCP_OF_UP[usize::from(up.min(m.up_limit))];
        match out.iter_mut().find(|(d, _)| *d == dscp) {
            Some((_, ups)) => ups.push(up),
            None => out.push((dscp, vec![up])),
        }
    }
    out
}

fn list(v: &[u8]) -> String {
    v.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")
}

/// A stream's key as a downlink frame shows it and as the uplink frame that
/// adds it does: each field the mask names, the uplink's source and
/// destination swapped.
fn keys(fam: Family, mask: u8) -> (String, String) {
    let ip = fam.ip;
    let fields = [
        (MASK_DST_IP, format!("{ip} saddr"), format!("{ip} daddr")),
        (MASK_SRC_IP, format!("{ip} daddr"), format!("{ip} saddr")),
        (MASK_PROTOCOL, fam.protocol.into(), fam.protocol.into()),
        (MASK_DST_PORT, "th sport".into(), "th dport".into()),
        (MASK_SRC_PORT, "th dport".into(), "th sport".into()),
        (MASK_DSCP, format!("{ip} dscp"), format!("{ip} dscp")),
    ];
    let (down, up): (Vec<String>, Vec<String>) = fields
        .into_iter()
        .filter(|(bit, _, _)| mask & bit != 0)
        .map(|(_, d, u)| (d, u))
        .unzip();
    (down.join(" . "), up.join(" . "))
}

/// Whether an SCS classifier names frames of `fam`: its own version when it
/// names the version or an address, else both.
fn applies(s: &Scs, fam: Family) -> bool {
    s.mask & (MASK_VERSION | MASK_SRC_IP | MASK_DST_IP) == 0 || s.v6() == fam.v6
}

/// An SCS classifier's match on the downlink frames it names, and on the
/// uplink frames of the same streams (source and destination swapped, any
/// DSCP), each with a leading space.
fn classifier(s: &Scs, fam: Family) -> (String, String) {
    let ip = fam.ip;
    let (mut down, mut up) = (String::new(), String::new());
    if s.mask & MASK_SRC_IP != 0 {
        let _ = write!(down, " {ip} saddr {}", s.src);
        let _ = write!(up, " {ip} daddr {}", s.src);
    }
    if s.mask & MASK_DST_IP != 0 {
        let _ = write!(down, " {ip} daddr {}", s.dst);
        let _ = write!(up, " {ip} saddr {}", s.dst);
    }
    if s.mask & MASK_PROTOCOL != 0 {
        let _ = write!(down, " {} {}", fam.protocol, s.protocol);
        let _ = write!(up, " {} {}", fam.protocol, s.protocol);
    }
    if s.mask & MASK_SRC_PORT != 0 {
        let _ = write!(down, " th sport {}", s.sport);
        let _ = write!(up, " th dport {}", s.sport);
    }
    if s.mask & MASK_DST_PORT != 0 {
        let _ = write!(down, " th dport {}", s.dport);
        let _ = write!(up, " th sport {}", s.dport);
    }
    if s.mask & MASK_DSCP != 0 {
        let _ = write!(down, " {ip} dscp {}", s.dscp);
    }
    (down, up)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Request;

    fn sta(line: &str) -> Sta {
        match Request::parse(line).unwrap() {
            Request::Set(s) => s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_dscp_of_each_up_is_the_one_the_radio_maps_to_it() {
        // ath11k's dscp_tid_map (backports/patches/0187), row by row.
        let map: [u8; 64] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 2, 3, 2, 3, 2, 3, 2, 4, 3, 4, 3, 4,
            3, 4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 6, 5, 6, 5, 7, 6, 6, 6, 6, 6, 6, 6, 7, 7,
            7, 7, 7, 7, 7, 7,
        ];
        for (up, dscp) in DSCP_OF_UP.iter().enumerate() {
            assert_eq!(usize::from(map[usize::from(*dscp)]), up, "DSCP {dscp}");
        }
    }

    #[test]
    fn mscs_learns_from_the_uplink_and_rewrites_the_downlink() {
        let b = body(&[sta("set wlan5-2 42 02:00:00:00:00:61 mscs=f0/6/61440/5f")]);
        // UPs 4 and 5 are mirrored as they are, 6 and 7 at the limit, 6.
        assert!(b.contains(
            "\tset mscs_020000000061_ip_46 {\n\t\ttypeof ip saddr . ip daddr . ip protocol . th sport . th dport\n\
             \t\tflags dynamic, timeout\n\t\ttimeout 61440ms\n\t\tsize 512\n\t}\n"
        ), "{b}");
        assert!(b.contains(
            "\t\tether saddr 02:00:00:00:00:61 vlan type ip vlan pcp { 6, 7 } update @mscs_020000000061_ip_46 \
             { ip daddr . ip saddr . ip protocol . th dport . th sport } meta mark set 0x75370000\n"
        ), "{b}");
        assert!(b.contains(
            "\t\tether daddr 02:00:00:00:00:61 ether type ip ip saddr . ip daddr . ip protocol . th sport . th dport \
             @mscs_020000000061_ip_40 ip dscp set 40 meta mark set 0x75370000\n"
        ), "{b}");
        assert!(
            b.contains("vlan pcp { 4 } update @mscs_020000000061_ip_32"),
            "{b}"
        );
        assert!(b.contains(
            "ether type ip6 ip6 saddr . ip6 daddr . ip6 nexthdr . th sport . th dport @mscs_020000000061_ip6_46 ip6 dscp set 46"
        ), "{b}");
        assert!(b.contains(
            "\tchain up {\n\t\ttype filter hook ingress devices = { \"wlan5-2\" } priority -10; policy accept;\n"
        ));
        assert!(b.contains(
            "\tchain down {\n\t\ttype filter hook ingress devices = { \"vlan42\" } priority -10; policy accept;\n"
        ));
    }

    #[test]
    fn a_narrow_mask_keys_on_its_fields_alone() {
        let b = body(&[sta("set wlan6 42 02:00:00:00:00:61 mscs=20/7/1000/0a")]);
        assert!(b.contains("typeof ip daddr . th dport\n"), "{b}");
        assert!(
            b.contains("update @mscs_020000000061_ip_40 { ip saddr . th sport }"),
            "{b}"
        );
    }

    #[test]
    fn scs_matches_its_classifier_both_ways_after_mscs() {
        let b = body(&[sta("set wlan5-2 42 02:00:00:00:00:61 mscs=20/7/1000/5f \
             scs=1/6/5f/4/192.0.2.1/10.0.0.61/5320/5321/0/17")]);
        let down = "\t\tether daddr 02:00:00:00:00:61 ether type ip ip saddr 192.0.2.1 ip daddr 10.0.0.61 \
                    ip protocol 17 th sport 5320 th dport 5321 ip dscp set 46 meta mark set 0x75370000\n";
        let up = "\t\tether saddr 02:00:00:00:00:61 vlan type ip ip daddr 192.0.2.1 ip saddr 10.0.0.61 \
                  ip protocol 17 th dport 5320 th sport 5321 meta mark set 0x75370000\n";
        assert!(b.contains(down) && b.contains(up), "{b}");
        // SCS decides for a frame MSCS also classifies.
        assert!(b.find("@mscs_020000000061_ip_40 ip dscp").unwrap() < b.find(down).unwrap());
        assert!(!b.contains("ip6 saddr 192.0.2.1"));
    }

    #[test]
    fn a_classifier_without_version_or_address_names_both_families() {
        let b = body(&[sta(
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=3/1/10/4/0.0.0.0/0.0.0.0/0/443/0/0",
        )]);
        assert!(
            b.contains("ether type ip th dport 443 ip dscp set 8 "),
            "{b}"
        );
        assert!(
            b.contains("ether type ip6 th dport 443 ip6 dscp set 8 "),
            "{b}"
        );
        assert!(!b.contains("\tset "));
    }

    #[test]
    fn the_chains_hook_every_station_s_bss_and_vlan_once() {
        let b = body(&[
            sta("set wlan5-2 42 02:00:00:00:00:61 mscs=20/7/1000/5f"),
            sta("set wlan6-1 43 02:00:00:00:00:62 mscs=20/7/1000/5f"),
            sta("set wlan5-2 42 02:00:00:00:00:63 mscs=20/7/1000/5f"),
        ]);
        assert!(b.contains("devices = { \"wlan5-2\", \"wlan6-1\" }"));
        assert!(b.contains("devices = { \"vlan42\", \"vlan43\" }"));
        assert_eq!(body(&[]), "");
    }
}
