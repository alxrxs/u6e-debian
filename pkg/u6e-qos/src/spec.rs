//! hostapd's requests, one line each, and the state the helper keeps as the
//! same lines: a station's whole classification (`set`), its removal (`del`)
//! or a BSS's (`flush`). Parsing is strict: every value is in range and every
//! name is one of the AP's own kinds (`u6e_proto::netdev`), so what parses is
//! safe in an nftables ruleset as it is.
//!
//!   set <BSS> <VLAN ID> <STA> mscs=<UP bitmap>/<UP limit>/<timeout ms>/<mask>|mscs=-
//!       [scs=<SCSID>/<UP>/<mask>/<4|6>/<src IP>/<dst IP>/<sport>/<dport>/<DSCP>/<protocol>]...
//!   del <BSS> <STA>
//!   flush <BSS>
//!
//! The UP bitmap and the masks are two hex digits; the masks are of TCLAS
//! Frame Classifier Type 4 (bit 0 version, 1 source IP, 2 destination IP,
//! 3 source port, 4 destination port, 5 DSCP, 6 protocol).

use std::fmt;
use std::net::IpAddr;

use u6e_proto::msg::VLAN_IDS;
use u6e_proto::{mac, netdev};

/// The TCLAS Type 4 mask bits the classification applies.
pub const MASK_BITS: u8 = 0x7f;
pub const MASK_VERSION: u8 = 0x01;
pub const MASK_SRC_IP: u8 = 0x02;
pub const MASK_DST_IP: u8 = 0x04;
pub const MASK_SRC_PORT: u8 = 0x08;
pub const MASK_DST_PORT: u8 = 0x10;
pub const MASK_DSCP: u8 = 0x20;
pub const MASK_PROTOCOL: u8 = 0x40;
/// SCS classifiers one station may have: 8 streams of up to 4 each, as
/// hostapd keeps them.
pub const MAX_SCS: usize = 32;
/// The longest request line: twice what hostapd builds one in, 2048 bytes, so
/// that what it sends is never cut.
pub const MAX_LINE: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Set(Sta),
    Del { bss: String, mac: [u8; 6] },
    Flush { bss: String },
}

/// One station's classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sta {
    pub bss: String,
    pub vlan: u16,
    pub mac: [u8; 6],
    pub mscs: Option<Mscs>,
    pub scs: Vec<Scs>,
}

/// An MSCS session: the UPs of the uplink streams to mirror, the highest UP
/// mirrored, how long a stream is kept without uplink frames, and which of
/// its fields identify a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mscs {
    pub up_bitmap: u8,
    pub up_limit: u8,
    pub timeout_ms: u32,
    pub mask: u8,
}

/// One SCS classifier: the downlink frames it matches get its UP. Addresses
/// and ports are the downlink frame's, from the classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scs {
    pub id: u8,
    pub up: u8,
    pub mask: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub dscp: u8,
    pub protocol: u8,
}

impl Request {
    pub fn parse(line: &str) -> Result<Request, String> {
        let line = line.strip_suffix('\n').unwrap_or(line);
        if line.len() > MAX_LINE || line.contains(['\n', '\r', '\t']) {
            return Err("a malformed request".into());
        }
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["flush", bss] => Ok(Request::Flush {
                bss: bss_name(bss)?,
            }),
            ["del", bss, sta] => Ok(Request::Del {
                bss: bss_name(bss)?,
                mac: station(sta)?,
            }),
            ["set", bss, vlan, sta, ref rest @ ..] => {
                let mut s = Sta {
                    bss: bss_name(bss)?,
                    vlan: number(
                        vlan,
                        (*VLAN_IDS.start()).into(),
                        (*VLAN_IDS.end()).into(),
                        "VLAN ID",
                    )?,
                    mac: station(sta)?,
                    mscs: None,
                    scs: Vec::new(),
                };
                let Some((first, scs)) = rest.split_first() else {
                    return Err("no mscs=".into());
                };
                s.mscs = match first.strip_prefix("mscs=") {
                    Some("-") => None,
                    Some(v) => Some(Mscs::parse(v)?),
                    None => return Err("no mscs=".into()),
                };
                for w in scs {
                    let v = w
                        .strip_prefix("scs=")
                        .ok_or_else(|| format!("unknown {w:?}"))?;
                    s.scs.push(Scs::parse(v)?);
                }
                if s.scs.len() > MAX_SCS {
                    return Err(format!("more than {MAX_SCS} SCS classifiers"));
                }
                if s.mscs.is_none() && s.scs.is_empty() {
                    return Err("a station with nothing to classify".into());
                }
                Ok(Request::Set(s))
            }
            _ => Err("an unknown request".into()),
        }
    }
}

impl Mscs {
    fn parse(v: &str) -> Result<Mscs, String> {
        let f: Vec<&str> = v.split('/').collect();
        let [bitmap, limit, timeout, mask] = f[..] else {
            return Err(format!("mscs={v}: not 4 fields"));
        };
        let m = Mscs {
            up_bitmap: hex(bitmap)?,
            up_limit: number(limit, 0, 7, "UP limit")?,
            timeout_ms: number(timeout, 1, u32::MAX.into(), "stream timeout")?,
            mask: mask_of(mask)?,
        };
        if m.up_bitmap == 0 {
            return Err("an empty UP bitmap".into());
        }
        // A stream is told from others by at least one field besides the
        // version, or every uplink frame would be one stream.
        if m.mask & !MASK_VERSION == 0 {
            return Err("an MSCS mask with no field".into());
        }
        Ok(m)
    }
}

impl Scs {
    fn parse(v: &str) -> Result<Scs, String> {
        let f: Vec<&str> = v.split('/').collect();
        let [
            id,
            up,
            mask,
            version,
            src,
            dst,
            sport,
            dport,
            dscp,
            protocol,
        ] = f[..]
        else {
            return Err(format!("scs={v}: not 10 fields"));
        };
        let src: IpAddr = src.parse().map_err(|_| format!("source IP {src:?}"))?;
        let dst: IpAddr = dst.parse().map_err(|_| format!("destination IP {dst:?}"))?;
        let v6 = match version {
            "4" => false,
            "6" => true,
            _ => return Err(format!("IP version {version:?}")),
        };
        if src.is_ipv6() != v6 || dst.is_ipv6() != v6 {
            return Err(format!("scs={v}: addresses not of IP version {version}"));
        }
        Ok(Scs {
            id: number(id, 0, 255, "SCSID")?,
            up: number(up, 0, 7, "UP")?,
            mask: mask_of(mask)?,
            src,
            dst,
            sport: number(sport, 0, 65535, "source port")?,
            dport: number(dport, 0, 65535, "destination port")?,
            dscp: number(dscp, 0, 63, "DSCP")?,
            protocol: number(protocol, 0, 255, "protocol")?,
        })
    }

    pub fn v6(&self) -> bool {
        self.src.is_ipv6()
    }
}

impl fmt::Display for Sta {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "set {} {} {} ",
            self.bss,
            self.vlan,
            mac::format(self.mac)
        )?;
        match self.mscs {
            Some(m) => write!(
                f,
                "mscs={:02x}/{}/{}/{:02x}",
                m.up_bitmap, m.up_limit, m.timeout_ms, m.mask
            )?,
            None => write!(f, "mscs=-")?,
        }
        for s in &self.scs {
            write!(
                f,
                " scs={}/{}/{:02x}/{}/{}/{}/{}/{}/{}/{}",
                s.id,
                s.up,
                s.mask,
                if s.v6() { 6 } else { 4 },
                s.src,
                s.dst,
                s.sport,
                s.dport,
                s.dscp,
                s.protocol
            )?;
        }
        Ok(())
    }
}

fn bss_name(s: &str) -> Result<String, String> {
    netdev::vap(s)
        .then(|| s.to_owned())
        .ok_or_else(|| format!("{s:?} is no BSS"))
}

fn station(s: &str) -> Result<[u8; 6], String> {
    mac::parse(s)
        .filter(|m| mac::is_station(*m))
        .ok_or_else(|| format!("{s:?} is no station"))
}

/// A decimal number in `lo..=hi`, digits only.
fn number<T: TryFrom<u64>>(s: &str, lo: u64, hi: u64, what: &str) -> Result<T, String> {
    let digits = Some(s).filter(|s| s.bytes().all(|b| b.is_ascii_digit()));
    digits
        .and_then(|s| s.parse().ok())
        .filter(|n| (lo..=hi).contains(n))
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| format!("{what} {s:?}"))
}

fn hex(s: &str) -> Result<u8, String> {
    mac::unhex::<1>(s)
        .map(|[b]| b)
        .ok_or_else(|| format!("{s:?} is not two hex digits"))
}

fn mask_of(s: &str) -> Result<u8, String> {
    let m = hex(s)?;
    if m & !MASK_BITS != 0 {
        return Err(format!("mask {s} has bits the classification cannot apply"));
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SET: &str = "set wlan5-2 42 02:00:00:00:00:61 mscs=f0/6/61440/5f \
scs=1/5/5f/4/192.0.2.1/192.0.2.61/5320/5320/0/17 scs=2/4/1b/6/2001:db8::1/2001:db8::61/443/0/0/6";

    #[test]
    fn a_set_parses_and_writes_back_the_same() {
        let Request::Set(s) = Request::parse(&format!("{SET}\n")).unwrap() else {
            panic!("not a set");
        };
        assert_eq!((s.bss.as_str(), s.vlan), ("wlan5-2", 42));
        assert_eq!(
            s.mscs,
            Some(Mscs {
                up_bitmap: 0xf0,
                up_limit: 6,
                timeout_ms: 61440,
                mask: 0x5f
            })
        );
        assert_eq!(s.scs.len(), 2);
        assert_eq!((s.scs[0].id, s.scs[0].up, s.scs[0].sport), (1, 5, 5320));
        assert!(s.scs[1].v6());
        assert_eq!(s.to_string(), SET);
        let without =
            "set wlan6-1 4094 02:00:00:00:00:61 mscs=- scs=9/0/00/4/0.0.0.0/0.0.0.0/0/0/0/0";
        let Request::Set(s) = Request::parse(without).unwrap() else {
            panic!("not a set");
        };
        assert_eq!((s.mscs, s.to_string()), (None, without.to_owned()));
    }

    #[test]
    fn del_and_flush_parse() {
        assert_eq!(
            Request::parse("del wlan24-1 02:00:00:00:00:61\n"),
            Ok(Request::Del {
                bss: "wlan24-1".into(),
                mac: [2, 0, 0, 0, 0, 0x61]
            })
        );
        assert_eq!(
            Request::parse("flush wlan6\n"),
            Ok(Request::Flush {
                bss: "wlan6".into()
            })
        );
    }

    #[test]
    fn anything_else_is_refused() {
        let bad = [
            "",
            "flush",
            "flush lan",
            "flush wlan5 x",
            "flush wlan5;",
            "del wlan5 ff:ff:ff:ff:ff:ff",
            "del wlan5 00:00:00:00:00:00",
            "set wlan5 0 02:00:00:00:00:61 mscs=f0/6/1000/5f",
            "set wlan5 4095 02:00:00:00:00:61 mscs=f0/6/1000/5f",
            "set wlan5 42 02:00:00:00:00:61",
            "set wlan5 42 02:00:00:00:00:61 mscs=-",
            "set wlan5 42 02:00:00:00:00:61 mscs=00/6/1000/5f",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/8/1000/5f",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/6/0/5f",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/6/1000/01",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/6/1000/df",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/6/+1000/5f",
            "set wlan5 42 02:00:00:00:00:61 mscs=f0/6/1000/5f extra",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/8/5f/4/192.0.2.1/192.0.2.2/1/2/0/17",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/5/5f/6/192.0.2.1/192.0.2.2/1/2/0/17",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/5/5f/4/192.0.2.1/192.0.2.2/65536/2/0/17",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/5/5f/4/192.0.2.1/192.0.2.2/1/2/64/17",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/5/5f/4/192.0.2.1/192.0.2.2/1/2/0",
            "set wlan5 42 02:00:00:00:00:61 mscs=- scs=1/5/80/4/192.0.2.1/192.0.2.2/1/2/0/17",
            "set wlan5 42 02:00:00:00:00:61\tmscs=f0/6/1000/5f",
            "set wlan5  42 02:00:00:00:00:61 mscs=f0/6/1000/5f",
            "reset",
        ];
        for b in bad {
            assert!(Request::parse(b).is_err(), "{b:?}");
        }
        let many = format!(
            "set wlan5 42 02:00:00:00:00:61 mscs=-{}",
            " scs=1/5/04/4/0.0.0.0/192.0.2.1/0/0/0/0".repeat(MAX_SCS + 1)
        );
        assert!(Request::parse(&many).is_err());
        assert!(Request::parse(&"x".repeat(MAX_LINE + 1)).is_err());
    }
}
