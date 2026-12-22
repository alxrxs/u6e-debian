//! A minimal nl80211 client: generic netlink over one socket, enough to dump
//! the interfaces, the stations of an interface, the survey of a radio, a
//! radio's channels and capabilities and the regulatory rules it is under,
//! and a second socket that notices when the interfaces change. Dumps come
//! back as the kernel's raw bytes and the `parse_*` functions are pure over
//! them, so recorded replies test the parsing without an AP.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use u6e_proto::msg::{Band, RateMode, Station};

use crate::regdomain::{BandCaps, Channel, RegRule};

const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
pub const NLA_TYPE_MASK: u16 = 0x3fff;
/// How long a reply may take: a dump of the interfaces asks the firmware for
/// each one's transmit power, and may wait for the RTNL lock before.
const REPLY_WAIT: Duration = Duration::from_secs(2);
/// Past the largest piece the kernel cuts a dump into, 32 KiB.
const REPLY_MAX: usize = 64 << 10;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;
/// The multicast groups that announce new, removed and reconfigured
/// interfaces, APs starting and stopping, channel switches, and changes of
/// the regulatory rules.
const WATCHED_GROUPS: [&str; 3] = ["config", "mlme", "regulatory"];

const CMD_GET_WIPHY: u8 = 1;
const CMD_NEW_WIPHY: u8 = 3;
const CMD_DEL_WIPHY: u8 = 4;
const CMD_GET_INTERFACE: u8 = 5;
const CMD_SET_INTERFACE: u8 = 6;
const CMD_NEW_INTERFACE: u8 = 7;
const CMD_DEL_INTERFACE: u8 = 8;
const CMD_START_AP: u8 = 15;
const CMD_STOP_AP: u8 = 16;
const CMD_GET_STATION: u8 = 17;
const CMD_GET_REG: u8 = 31;
const CMD_REG_CHANGE: u8 = 36;
#[cfg(test)]
const CMD_NEW_STATION: u8 = 19;
#[cfg(test)]
const CMD_DEL_STATION: u8 = 20;
const CMD_GET_SURVEY: u8 = 50;
const CMD_CH_SWITCH_NOTIFY: u8 = 88;
const CMD_WIPHY_REG_CHANGE: u8 = 113;

const ATTR_WIPHY: u16 = 1;
const ATTR_IFINDEX: u16 = 3;
const ATTR_IFNAME: u16 = 4;
const ATTR_IFTYPE: u16 = 5;
pub const ATTR_MAC: u16 = 6;
const ATTR_STA_INFO: u16 = 21;
const ATTR_WIPHY_BANDS: u16 = 22;
const ATTR_REG_RULES: u16 = 34;
const ATTR_WIPHY_FREQ: u16 = 38;
pub const ATTR_SSID: u16 = 52;
const ATTR_SURVEY_INFO: u16 = 84;
const ATTR_WIPHY_TX_POWER_LEVEL: u16 = 98;
const ATTR_CHANNEL_WIDTH: u16 = 159;
const ATTR_CENTER_FREQ1: u16 = 160;
const ATTR_SPLIT_WIPHY_DUMP: u16 = 174;

const CHAN_WIDTH_20_NOHT: u32 = 0;
const CHAN_WIDTH_20: u32 = 1;
const CHAN_WIDTH_40: u32 = 2;
const CHAN_WIDTH_80: u32 = 3;
const CHAN_WIDTH_80P80: u32 = 4;
const CHAN_WIDTH_160: u32 = 5;
const CHAN_WIDTH_320: u32 = 13;

/// nl80211's numbers of the bands the radios use.
const BAND_2GHZ: u16 = 0;
const BAND_5GHZ: u16 = 1;
const BAND_6GHZ: u16 = 3;
const BAND_ATTR_FREQS: u16 = 1;
const BAND_ATTR_HT_CAPA: u16 = 4;
const BAND_ATTR_VHT_CAPA: u16 = 8;
const BAND_ATTR_IFTYPE_DATA: u16 = 9;
const BAND_IFTYPE_ATTR_IFTYPES: u16 = 1;
const BAND_IFTYPE_ATTR_HE_CAP_PHY: u16 = 3;
/// HT capabilities: 40 MHz supported.
const HT_CAP_40: u16 = 1 << 1;
/// VHT capabilities: the Supported Channel Width Set (160 MHz when set).
const VHT_CAP_WIDTHS: u32 = 3 << 2;
/// HE PHY capabilities, first byte (802.11ax-2021 9.4.2.248.3): 40 MHz in
/// 2.4 GHz; 40 and 80 MHz in 5 and 6 GHz; 160 MHz in 5 and 6 GHz.
const HE_PHY_40_24: u8 = 1 << 1;
const HE_PHY_80: u8 = 1 << 2;
const HE_PHY_160: u8 = 1 << 3;

const FREQ_ATTR_FREQ: u16 = 1;
const FREQ_ATTR_DISABLED: u16 = 2;
const FREQ_ATTR_NO_IR: u16 = 3;
const FREQ_ATTR_RADAR: u16 = 5;
const FREQ_ATTR_MAX_TX_POWER: u16 = 6;
const FREQ_ATTR_DFS_STATE: u16 = 7;
const FREQ_ATTR_NO_HT40_MINUS: u16 = 9;
const FREQ_ATTR_NO_HT40_PLUS: u16 = 10;
const FREQ_ATTR_NO_80MHZ: u16 = 11;
const FREQ_ATTR_NO_160MHZ: u16 = 12;
const DFS_AVAILABLE: u32 = 2;

const REG_RULE_FLAGS: u16 = 1;
const REG_FREQ_RANGE_START: u16 = 2;
const REG_FREQ_RANGE_END: u16 = 3;
const REG_FREQ_RANGE_MAX_BW: u16 = 4;
const REG_POWER_RULE_MAX_EIRP: u16 = 6;

pub const IFTYPE_AP: u32 = 3;
pub const IFTYPE_AP_VLAN: u32 = 4;

const STA_INACTIVE_TIME: u16 = 1;
const STA_RX_BYTES: u16 = 2;
const STA_TX_BYTES: u16 = 3;
const STA_SIGNAL: u16 = 7;
const STA_TX_BITRATE: u16 = 8;
const STA_RX_PACKETS: u16 = 9;
const STA_TX_PACKETS: u16 = 10;
const STA_TX_RETRIES: u16 = 11;
const STA_TX_FAILED: u16 = 12;
const STA_SIGNAL_AVG: u16 = 13;
const STA_RX_BITRATE: u16 = 14;
const STA_CONNECTED_TIME: u16 = 16;
const STA_RX_BYTES64: u16 = 23;
const STA_TX_BYTES64: u16 = 24;
const STA_RX_DURATION: u16 = 32;
const STA_TX_DURATION: u16 = 39;

const RATE_BITRATE: u16 = 1;
const RATE_MCS: u16 = 2;
const RATE_BITRATE32: u16 = 5;
const RATE_VHT_MCS: u16 = 6;
const RATE_VHT_NSS: u16 = 7;
const RATE_HE_MCS: u16 = 13;
const RATE_HE_NSS: u16 = 14;

const SURVEY_FREQUENCY: u16 = 1;
const SURVEY_NOISE: u16 = 2;
const SURVEY_IN_USE: u16 = 3;
const SURVEY_TIME: u16 = 4;
const SURVEY_TIME_BUSY: u16 = 5;
const SURVEY_TIME_RX: u16 = 7;
const SURVEY_TIME_TX: u16 = 8;

/// One interface of a wiphy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Iface {
    pub ifindex: u32,
    pub name: String,
    pub wiphy: u32,
    pub kind: u32,
    pub mac: [u8; 6],
    pub ssid: String,
    pub freq_mhz: u32,
    pub width_mhz: u16,
    /// The centre of the whole width.
    pub center_mhz: u32,
    pub txpower_mbm: i32,
}

/// One channel of a survey dump; the one in use carries the busy times.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Survey {
    pub freq_mhz: u32,
    pub noise_dbm: i8,
    pub in_use: bool,
    pub active_ms: u64,
    pub busy_ms: u64,
    pub rx_ms: u64,
    pub tx_ms: u64,
}

pub struct Nl80211 {
    fd: OwnedFd,
    family: u16,
    seq: u32,
    /// The receive buffer and the answer, kept across requests: allocating
    /// and zeroing 64 KiB per request cost more than the dumps themselves.
    buf: Vec<u8>,
    out: Vec<u8>,
    /// The ids of [`WATCHED_GROUPS`].
    groups: Vec<u32>,
}

impl Nl80211 {
    /// Opens the socket and resolves the nl80211 family id, once.
    pub fn open() -> io::Result<Self> {
        let fd = netlink_socket()?;
        let timeout = libc::timeval {
            tv_sec: REPLY_WAIT.as_secs() as _,
            tv_usec: 0,
        };
        // SAFETY: `timeout` is a valid timeval of the size passed.
        let set = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                mem::size_of_val(&timeout) as u32,
            )
        };
        if set < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut nl = Self::with_fd(fd, GENL_ID_CTRL);
        let mut name = Vec::new();
        put_attr(&mut name, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        let reply = nl.transact(GENL_ID_CTRL, 0, CTRL_CMD_GETFAMILY, &name)?;
        let family = parse_family_id(reply)
            .ok_or_else(|| io::Error::other("no nl80211 family in the reply"))?;
        nl.groups = parse_groups(reply, &WATCHED_GROUPS);
        nl.family = family;
        Ok(nl)
    }

    /// A socket that receives the notifications of [`WATCHED_GROUPS`].
    pub fn watch(&self) -> io::Result<Watch> {
        if self.groups.len() != WATCHED_GROUPS.len() {
            return Err(io::Error::other("nl80211 lacks a notification group"));
        }
        let fd = netlink_socket()?;
        for g in &self.groups {
            // SAFETY: `g` is a valid u32 of the size passed.
            let joined = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_NETLINK,
                    libc::NETLINK_ADD_MEMBERSHIP,
                    (&raw const *g).cast(),
                    mem::size_of_val(g) as u32,
                )
            };
            if joined < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Watch::with_fd(fd, self.family))
    }

    fn with_fd(fd: OwnedFd, family: u16) -> Self {
        Nl80211 {
            fd,
            family,
            seq: 0,
            buf: vec![0; REPLY_MAX],
            out: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// The raw replies to `GET_INTERFACE`: every interface of every wiphy.
    pub fn dump_interfaces(&mut self) -> io::Result<&[u8]> {
        self.dump(CMD_GET_INTERFACE, &[])
    }

    /// The raw replies to `GET_STATION` of one interface.
    pub fn dump_stations(&mut self, ifindex: u32) -> io::Result<&[u8]> {
        self.dump(CMD_GET_STATION, &ifindex_attr(ifindex))
    }

    /// The raw replies to `GET_SURVEY` of the wiphy of an interface.
    pub fn dump_survey(&mut self, ifindex: u32) -> io::Result<&[u8]> {
        self.dump(CMD_GET_SURVEY, &ifindex_attr(ifindex))
    }

    /// The raw replies to a split `GET_WIPHY` of one wiphy: its bands, each
    /// channel in a message of its own.
    pub fn dump_wiphy(&mut self, wiphy: u32) -> io::Result<&[u8]> {
        let mut a = Vec::new();
        put_attr(&mut a, ATTR_WIPHY, &wiphy.to_ne_bytes());
        put_attr(&mut a, ATTR_SPLIT_WIPHY_DUMP, &[]);
        self.dump(CMD_GET_WIPHY, &a)
    }

    /// The raw reply to `GET_REG` for a wiphy: its own regulatory domain, or
    /// the kernel's when it has none.
    pub fn get_reg(&mut self, wiphy: u32) -> io::Result<&[u8]> {
        let mut a = Vec::new();
        put_attr(&mut a, ATTR_WIPHY, &wiphy.to_ne_bytes());
        self.transact(self.family, 0, CMD_GET_REG, &a)
    }

    pub fn interfaces(&mut self) -> io::Result<Vec<Iface>> {
        Ok(parse_interfaces(self.dump_interfaces()?))
    }

    pub fn stations(&mut self, ifindex: u32) -> io::Result<Vec<Station>> {
        Ok(parse_stations(self.dump_stations(ifindex)?))
    }

    pub fn survey(&mut self, ifindex: u32) -> io::Result<Vec<Survey>> {
        Ok(parse_survey(self.dump_survey(ifindex)?))
    }

    fn dump(&mut self, cmd: u8, attrs: &[u8]) -> io::Result<&[u8]> {
        self.transact(self.family, NLM_F_DUMP, cmd, attrs)
    }

    /// Sends one request and returns the data messages of the answer, back
    /// to back: until the end of the dump, or the one reply of a plain
    /// request.
    fn transact(&mut self, family: u16, flags: u16, cmd: u8, attrs: &[u8]) -> io::Result<&[u8]> {
        self.seq = self.seq.wrapping_add(1);
        let msg = request(family, NLM_F_REQUEST | flags, self.seq, cmd, attrs);
        // SAFETY: `msg` is valid for its length.
        let sent = unsafe { libc::send(self.fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        self.out.clear();
        loop {
            let (buf, out) = (&mut self.buf, &mut self.out);
            // SAFETY: `buf` is valid for writes of its length.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            for (ty, seq, m) in messages(&buf[..n as usize]) {
                if seq != self.seq {
                    continue;
                }
                match ty {
                    // A dump that failed part-way says so here; what came
                    // before is not the whole list.
                    NLMSG_DONE => match m.get(16..20).map_or(0, i32_of) {
                        e if e < 0 => return Err(io::Error::from_raw_os_error(-e)),
                        _ => return Ok(&self.out),
                    },
                    NLMSG_ERROR => match m.get(16..20).map(i32_of) {
                        Some(0) => {}
                        Some(e) => return Err(io::Error::from_raw_os_error(-e)),
                        None => return Err(io::ErrorKind::InvalidData.into()),
                    },
                    _ => out.extend_from_slice(m),
                }
            }
            if flags & NLM_F_DUMP != NLM_F_DUMP && !out.is_empty() {
                return Ok(&self.out);
            }
        }
    }
}

/// nl80211's notifications, read without blocking: whether anything that
/// changes what a dump of the interfaces or of the rules says happened since
/// the last look.
pub struct Watch {
    fd: OwnedFd,
    family: u16,
}

impl Watch {
    fn with_fd(fd: OwnedFd, family: u16) -> Self {
        Watch { fd, family }
    }

    /// Reads every pending notification. Lost ones (a full socket buffer)
    /// count as a change too.
    pub fn reconfigured(&mut self) -> bool {
        // Each notification is one datagram; its header is all that counts,
        // and the rest of a longer one is dropped by the read.
        let mut head = [0u8; 20];
        let mut changed = false;
        loop {
            // SAFETY: `head` is valid for writes of its length.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    head.as_mut_ptr().cast(),
                    head.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::WouldBlock => return changed,
                    io::ErrorKind::Interrupted => continue,
                    _ => return true,
                }
            }
            let ours = n as usize == head.len() && u16_of(&head[4..6]) == self.family;
            changed |= ours
                && matches!(
                    head[16],
                    CMD_NEW_WIPHY
                        | CMD_DEL_WIPHY
                        | CMD_SET_INTERFACE
                        | CMD_NEW_INTERFACE
                        | CMD_DEL_INTERFACE
                        | CMD_START_AP
                        | CMD_STOP_AP
                        | CMD_CH_SWITCH_NOTIFY
                        | CMD_REG_CHANGE
                        | CMD_WIPHY_REG_CHANGE
                );
        }
    }
}

/// A bound generic netlink socket.
fn netlink_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket creation; the descriptor is owned below.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_GENERIC,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: a zeroed sockaddr_nl is a valid one.
    let mut addr: libc::sockaddr_nl = unsafe { mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: `addr` is a valid sockaddr_nl of the size passed.
    let bound = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            mem::size_of_val(&addr) as u32,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn ifindex_attr(ifindex: u32) -> Vec<u8> {
    let mut a = Vec::new();
    put_attr(&mut a, ATTR_IFINDEX, &ifindex.to_ne_bytes());
    a
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn put_attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    buf.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(align4(buf.len()), 0);
}

/// A netlink message with a generic netlink header (version 1) and attributes.
fn request(family: u16, flags: u16, seq: u32, cmd: u8, attrs: &[u8]) -> Vec<u8> {
    let len = 16 + 4 + attrs.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&family.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&[cmd, 1, 0, 0]);
    m.extend_from_slice(attrs);
    m
}

/// The messages of a buffer as (type, sequence number, whole message).
fn messages(mut buf: &[u8]) -> Vec<(u16, u32, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 16 {
        let len = u32_of(&buf[..4]) as usize;
        if len < 16 || len > buf.len() {
            break;
        }
        out.push((u16_of(&buf[4..6]), u32_of(&buf[8..12]), &buf[..len]));
        buf = &buf[align4(len).min(buf.len())..];
    }
    out
}

/// The attributes of a payload as (type without flags, data).
fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = usize::from(u16_of(&buf[..2]));
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((u16_of(&buf[2..4]) & NLA_TYPE_MASK, &buf[4..len]));
        buf = &buf[align4(len).min(buf.len())..];
    }
    out
}

/// The attributes of every data message of a reply, one list per message;
/// the generic netlink header (4 bytes) follows the netlink header.
fn records(raw: &[u8]) -> impl Iterator<Item = Vec<(u16, &[u8])>> {
    messages(raw)
        .into_iter()
        .filter(|(ty, ..)| *ty != NLMSG_DONE && *ty != NLMSG_ERROR)
        .map(|(.., m)| attrs(m.get(20..).unwrap_or_default()))
}

fn u16_of(d: &[u8]) -> u16 {
    d.try_into().map(u16::from_ne_bytes).unwrap_or(0)
}

fn u32_of(d: &[u8]) -> u32 {
    d.try_into().map(u32::from_ne_bytes).unwrap_or(0)
}

fn i32_of(d: &[u8]) -> i32 {
    u32_of(d) as i32
}

fn u64_of(d: &[u8]) -> u64 {
    d.try_into().map(u64::from_ne_bytes).unwrap_or(0)
}

fn mac_of(d: &[u8]) -> [u8; 6] {
    d.try_into().unwrap_or_default()
}

fn str_of(d: &[u8]) -> String {
    String::from_utf8_lossy(d.split(|&b| b == 0).next().unwrap_or_default()).into_owned()
}

/// The family id in the reply to `CTRL_CMD_GETFAMILY`.
pub fn parse_family_id(raw: &[u8]) -> Option<u16> {
    records(raw)
        .flatten()
        .find(|(ty, _)| *ty == CTRL_ATTR_FAMILY_ID)
        .map(|(_, d)| u16_of(d))
}

/// The ids of the multicast groups `names` in the reply to
/// `CTRL_CMD_GETFAMILY`, in the order found; a missing group is left out.
fn parse_groups(raw: &[u8], names: &[&str]) -> Vec<u32> {
    let mut ids = Vec::new();
    for (_, groups) in records(raw)
        .flatten()
        .filter(|(ty, _)| *ty == CTRL_ATTR_MCAST_GROUPS)
    {
        for (_, group) in attrs(groups) {
            let (mut name, mut id) = (String::new(), None);
            for (ty, d) in attrs(group) {
                match ty {
                    CTRL_ATTR_MCAST_GRP_NAME => name = str_of(d),
                    CTRL_ATTR_MCAST_GRP_ID => id = Some(u32_of(d)),
                    _ => {}
                }
            }
            ids.extend(id.filter(|_| names.contains(&name.as_str())));
        }
    }
    ids
}

/// The width in MHz of an nl80211 channel width, 80+80 as the 160 it makes;
/// 0 for one no radio here has.
fn width_mhz(w: u32) -> u16 {
    match w {
        CHAN_WIDTH_20_NOHT | CHAN_WIDTH_20 => 20,
        CHAN_WIDTH_40 => 40,
        CHAN_WIDTH_80 => 80,
        CHAN_WIDTH_80P80 | CHAN_WIDTH_160 => 160,
        CHAN_WIDTH_320 => 320,
        _ => 0,
    }
}

pub fn parse_interfaces(raw: &[u8]) -> Vec<Iface> {
    records(raw)
        .map(|a| {
            let mut i = Iface::default();
            for (ty, d) in a {
                match ty {
                    ATTR_IFINDEX => i.ifindex = u32_of(d),
                    ATTR_IFNAME => i.name = str_of(d),
                    ATTR_WIPHY => i.wiphy = u32_of(d),
                    ATTR_IFTYPE => i.kind = u32_of(d),
                    ATTR_MAC => i.mac = mac_of(d),
                    ATTR_SSID => i.ssid = String::from_utf8_lossy(d).into_owned(),
                    ATTR_WIPHY_FREQ => i.freq_mhz = u32_of(d),
                    ATTR_CHANNEL_WIDTH => i.width_mhz = width_mhz(u32_of(d)),
                    ATTR_CENTER_FREQ1 => i.center_mhz = u32_of(d),
                    ATTR_WIPHY_TX_POWER_LEVEL => i.txpower_mbm = i32_of(d),
                    _ => {}
                }
            }
            i
        })
        .collect()
}

/// A station's rate in one direction, that of its last frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rate {
    pub kbps: u32,
    /// Which MCS attribute was present; none is a legacy rate. ath11k sends
    /// no EHT rates.
    pub mode: RateMode,
    pub mcs: u8,
    /// Only VHT and HE rates carry a stream count.
    pub nss: u8,
}

impl Rate {
    pub fn tx(s: &Station) -> Rate {
        Rate {
            kbps: s.tx_rate_kbps,
            mode: s.tx_mode,
            mcs: s.tx_mcs,
            nss: s.tx_nss,
        }
    }

    pub fn rx(s: &Station) -> Rate {
        Rate {
            kbps: s.rx_rate_kbps,
            mode: s.rx_mode,
            mcs: s.rx_mcs,
            nss: s.rx_nss,
        }
    }

    pub fn set_tx(self, s: &mut Station) {
        (s.tx_rate_kbps, s.tx_mode, s.tx_mcs, s.tx_nss) =
            (self.kbps, self.mode, self.mcs, self.nss);
    }

    pub fn set_rx(self, s: &mut Station) {
        (s.rx_rate_kbps, s.rx_mode, s.rx_mcs, s.rx_nss) =
            (self.kbps, self.mode, self.mcs, self.nss);
    }
}

/// The rate of a rate nested attribute.
fn rate(d: &[u8]) -> Rate {
    let mut r = Rate::default();
    for (ty, d) in attrs(d) {
        let byte = d.first().copied().unwrap_or(0);
        match ty {
            RATE_BITRATE if r.kbps == 0 => r.kbps = u32::from(u16_of(d)) * 100,
            RATE_BITRATE32 => r.kbps = u32_of(d).saturating_mul(100),
            RATE_MCS => (r.mode, r.mcs) = (RateMode::Ht, byte),
            RATE_VHT_MCS => (r.mode, r.mcs) = (RateMode::Vht, byte),
            RATE_HE_MCS => (r.mode, r.mcs) = (RateMode::He, byte),
            RATE_VHT_NSS | RATE_HE_NSS => r.nss = byte,
            _ => {}
        }
    }
    r
}

/// The stations of one interface; `bss` and `vlan` are left for the caller,
/// who knows what the interface belongs to.
pub fn parse_stations(raw: &[u8]) -> Vec<Station> {
    let mut out = Vec::new();
    for a in records(raw) {
        let mut s = Station::default();
        for (ty, d) in a {
            match ty {
                ATTR_MAC => s.mac = mac_of(d),
                ATTR_STA_INFO => sta_info(&mut s, d),
                _ => {}
            }
        }
        out.push(s);
    }
    out
}

fn sta_info(s: &mut Station, info: &[u8]) {
    let (mut rx32, mut tx32) = (0, 0);
    let mut has64 = (false, false);
    for (ty, d) in attrs(info) {
        match ty {
            STA_INACTIVE_TIME => s.inactive_ms = u32_of(d),
            STA_RX_BYTES => rx32 = u64::from(u32_of(d)),
            STA_TX_BYTES => tx32 = u64::from(u32_of(d)),
            STA_RX_BYTES64 => (s.rx_bytes, has64.0) = (u64_of(d), true),
            STA_TX_BYTES64 => (s.tx_bytes, has64.1) = (u64_of(d), true),
            STA_SIGNAL => s.signal = d.first().map_or(0, |&b| b as i8),
            STA_SIGNAL_AVG => s.signal_avg = d.first().map_or(0, |&b| b as i8),
            STA_RX_PACKETS => s.rx_packets = u64::from(u32_of(d)),
            STA_TX_PACKETS => s.tx_packets = u64::from(u32_of(d)),
            STA_TX_RETRIES => s.tx_retries = u32_of(d),
            STA_TX_FAILED => s.tx_failed = u32_of(d),
            STA_TX_BITRATE => rate(d).set_tx(s),
            STA_RX_BITRATE => rate(d).set_rx(s),
            STA_CONNECTED_TIME => s.connected_s = u32_of(d),
            STA_RX_DURATION => s.rx_airtime_us = u64_of(d),
            STA_TX_DURATION => s.tx_airtime_us = u64_of(d),
            _ => {}
        }
    }
    if !has64.0 {
        s.rx_bytes = rx32;
    }
    if !has64.1 {
        s.tx_bytes = tx32;
    }
}

pub fn parse_survey(raw: &[u8]) -> Vec<Survey> {
    records(raw)
        .filter_map(|a| {
            let (_, info) = a.into_iter().find(|(ty, _)| *ty == ATTR_SURVEY_INFO)?;
            let mut s = Survey::default();
            for (ty, d) in attrs(info) {
                match ty {
                    SURVEY_FREQUENCY => s.freq_mhz = u32_of(d),
                    SURVEY_NOISE => s.noise_dbm = d.first().map_or(0, |&b| b as i8),
                    SURVEY_IN_USE => s.in_use = true,
                    SURVEY_TIME => s.active_ms = u64_of(d),
                    SURVEY_TIME_BUSY => s.busy_ms = u64_of(d),
                    SURVEY_TIME_RX => s.rx_ms = u64_of(d),
                    SURVEY_TIME_TX => s.tx_ms = u64_of(d),
                    _ => {}
                }
            }
            Some(s)
        })
        .collect()
}

/// A wiphy's channels and widest channel in `band`, from its split
/// `GET_WIPHY` dump: the band's capabilities come in one message, each of its
/// channels in another.
pub fn parse_band(raw: &[u8], band: Band) -> BandCaps {
    let ours = match band {
        Band::B24 => BAND_2GHZ,
        Band::B5 => BAND_5GHZ,
        Band::B6 => BAND_6GHZ,
    };
    let (mut ht, mut vht, mut he) = (0u16, None::<u32>, 0u8);
    let mut channels = Vec::new();
    for rec in records(raw) {
        for (_, bands) in rec.into_iter().filter(|(ty, _)| *ty == ATTR_WIPHY_BANDS) {
            for (_, b) in attrs(bands).into_iter().filter(|(ty, _)| *ty == ours) {
                for (ty, d) in attrs(b) {
                    match ty {
                        BAND_ATTR_FREQS => {
                            channels.extend(attrs(d).into_iter().map(|(_, c)| channel(c)))
                        }
                        BAND_ATTR_HT_CAPA => ht = u16_of(d),
                        BAND_ATTR_VHT_CAPA => vht = Some(u32_of(d)),
                        BAND_ATTR_IFTYPE_DATA => he |= he_phy_ap(d),
                        _ => {}
                    }
                }
            }
        }
    }
    let max_width_mhz = match band {
        Band::B24 if ht & HT_CAP_40 != 0 || he & HE_PHY_40_24 != 0 => 40,
        Band::B24 => 20,
        _ if he & HE_PHY_160 != 0 || vht.is_some_and(|v| v & VHT_CAP_WIDTHS != 0) => 160,
        _ if he & HE_PHY_80 != 0 || vht.is_some() => 80,
        Band::B5 if ht & HT_CAP_40 != 0 => 40,
        _ => 20,
    };
    channels.retain(|c: &Channel| c.freq_mhz != 0);
    BandCaps {
        channels,
        max_width_mhz,
    }
}

fn channel(d: &[u8]) -> Channel {
    let mut c = Channel::default();
    for (ty, v) in attrs(d) {
        match ty {
            FREQ_ATTR_FREQ => c.freq_mhz = u32_of(v),
            FREQ_ATTR_DISABLED => c.disabled = true,
            FREQ_ATTR_NO_IR => c.no_ir = true,
            FREQ_ATTR_RADAR => c.radar = true,
            FREQ_ATTR_MAX_TX_POWER => c.max_power_mbm = u32_of(v),
            FREQ_ATTR_DFS_STATE => c.dfs_available = u32_of(v) == DFS_AVAILABLE,
            FREQ_ATTR_NO_HT40_MINUS => c.no_ht40_minus = true,
            FREQ_ATTR_NO_HT40_PLUS => c.no_ht40_plus = true,
            FREQ_ATTR_NO_80MHZ => c.no_80mhz = true,
            FREQ_ATTR_NO_160MHZ => c.no_160mhz = true,
            _ => {}
        }
    }
    c
}

/// The first byte of the HE PHY capabilities an AP interface has, from a
/// band's per-interface-type data; 0 when none says.
fn he_phy_ap(d: &[u8]) -> u8 {
    attrs(d)
        .into_iter()
        .filter_map(|(_, entry)| {
            let a = attrs(entry);
            let types = a.iter().find(|(ty, _)| *ty == BAND_IFTYPE_ATTR_IFTYPES)?;
            let ap = attrs(types.1)
                .iter()
                .any(|(ty, _)| u32::from(*ty) == IFTYPE_AP);
            let phy = a
                .iter()
                .find(|(ty, _)| *ty == BAND_IFTYPE_ATTR_HE_CAP_PHY)?;
            ap.then(|| phy.1.first().copied()).flatten()
        })
        .fold(0, |acc, b| acc | b)
}

/// The rules of the regulatory domain in a `GET_REG` reply.
pub fn parse_reg(raw: &[u8]) -> Vec<RegRule> {
    records(raw)
        .flatten()
        .filter(|(ty, _)| *ty == ATTR_REG_RULES)
        .flat_map(|(_, rules)| attrs(rules))
        .map(|(_, rule)| {
            let mut r = RegRule::default();
            for (ty, d) in attrs(rule) {
                match ty {
                    REG_RULE_FLAGS => r.flags = u32_of(d),
                    REG_FREQ_RANGE_START => r.start_khz = u32_of(d),
                    REG_FREQ_RANGE_END => r.end_khz = u32_of(d),
                    REG_FREQ_RANGE_MAX_BW => r.max_bw_khz = u32_of(d),
                    REG_POWER_RULE_MAX_EIRP => r.max_eirp_mbm = u32_of(d),
                    _ => {}
                }
            }
            r
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regdomain::{RRF_AUTO_BW, RRF_NO_IR};
    use std::fs;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use u6e_proto::mac;

    const INTERFACES: &[u8] = include_bytes!("../tests/fixtures/interfaces.bin");
    const STATIONS: &[u8] = include_bytes!("../tests/fixtures/station-wlan5.42.bin");
    const NO_STATIONS: &[u8] = include_bytes!("../tests/fixtures/station-wlan5.bin");
    const SURVEY_24: &[u8] = include_bytes!("../tests/fixtures/survey-wiphy0.bin");
    const SURVEY_5: &[u8] = include_bytes!("../tests/fixtures/survey-wiphy1.bin");
    const SURVEY_6: &[u8] = include_bytes!("../tests/fixtures/survey-wiphy2.bin");

    /// The fixtures were recorded on real APs and are public: whatever names a
    /// site in them is a stand-in (examples/record.rs).
    #[test]
    fn the_fixtures_name_nobody() {
        let ours = |m: [u8; 6]| m[..4] == [2, 0, 0, 0] || m == [0; 6] || m == [0xff; 6];
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        let mut dirs = vec![PathBuf::from(dir)];
        let mut files = 0;
        while let Some(dir) = dirs.pop() {
            for path in fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                files += 1;
                let (name, raw) = (path.display(), fs::read(&path).unwrap());
                if path.extension().is_some_and(|e| e == "bin") {
                    for (ty, d) in records(&raw).flatten() {
                        assert!(ty != ATTR_MAC || ours(mac_of(d)), "{name}: a MAC");
                        assert!(
                            ty != ATTR_SSID || d.starts_with(b"ssid-"),
                            "{name}: an SSID"
                        );
                    }
                    continue;
                }
                let text = String::from_utf8(raw).unwrap();
                for w in text.split(|c: char| !c.is_ascii_hexdigit() && c != ':' && c != '.') {
                    assert!(mac::parse(w).is_none_or(ours), "{name}: a MAC");
                    let public = match w.parse::<IpAddr>() {
                        Ok(IpAddr::V4(a)) => a.octets()[..3] == [192, 0, 2],
                        Ok(IpAddr::V6(a)) => a.segments()[..2] == [0x2001, 0xdb8],
                        Err(_) => true,
                    };
                    assert!(public || w == "0.0.0.0" || w == "::", "{name}: an address");
                }
            }
        }
        assert!(files > 20, "{files} looked at");
    }

    fn iface<'a>(all: &'a [Iface], name: &str) -> &'a Iface {
        all.iter().find(|i| i.name == name).unwrap()
    }

    #[test]
    fn parses_the_interfaces_of_all_radios() {
        let all = parse_interfaces(INTERFACES);
        assert_eq!(all.len(), 15);
        let wlan5 = iface(&all, "wlan5");
        assert_eq!(
            (
                wlan5.ifindex,
                wlan5.wiphy,
                wlan5.kind,
                wlan5.mac,
                wlan5.ssid.as_str()
            ),
            (9, 1, IFTYPE_AP, [2, 0, 0, 0, 0, 5], "ssid-a")
        );
        assert_eq!(
            (wlan5.freq_mhz, wlan5.width_mhz, wlan5.txpower_mbm),
            (5745, 80, 2300)
        );
        let vlan = iface(&all, "wlan5.42");
        assert_eq!((vlan.kind, vlan.ssid.as_str()), (IFTYPE_AP_VLAN, ""));
        let six = iface(&all, "wlan6");
        assert_eq!(
            (six.freq_mhz, six.width_mhz, six.txpower_mbm),
            (6375, 160, 1900)
        );
        let two = iface(&all, "wlan24");
        assert_eq!(
            (two.freq_mhz, two.width_mhz, two.ssid.as_str()),
            (2472, 20, "ssid-b")
        );
    }

    #[test]
    fn parses_the_stations_of_a_dynamic_vlan() {
        let all = parse_stations(STATIONS);
        assert_eq!(all.len(), 3);
        let s = &all[0];
        assert_eq!(s.mac, [2, 0, 0, 0, 0, 8]);
        assert_eq!((s.signal, s.signal_avg), (-54, -55));
        assert_eq!(
            (s.tx_rate_kbps, s.tx_mode, s.tx_mcs, s.tx_nss),
            (72_200, RateMode::Ht, 7, 0)
        );
        assert_eq!(
            (s.rx_rate_kbps, s.rx_mode, s.rx_mcs, s.rx_nss),
            (72_200, RateMode::Ht, 7, 0)
        );
        assert_eq!((s.tx_retries, s.tx_failed), (1, 2));
        assert_eq!((s.rx_bytes, s.tx_bytes), (21_367_714, 47_912_043));
        assert_eq!((s.rx_packets, s.tx_packets), (149_286, 324_102));
        assert_eq!(
            (s.tx_airtime_us, s.inactive_ms, s.connected_s),
            (41_381_687, 48, 8754)
        );
        let vht = &all[2];
        assert_eq!((vht.signal, vht.tx_rate_kbps), (-83, 300_000));
        assert_eq!((vht.tx_mode, vht.tx_mcs, vht.tx_nss), (RateMode::Vht, 7, 2));
        assert_eq!(
            (vht.rx_rate_kbps, vht.rx_mode, vht.rx_mcs, vht.rx_nss),
            (130_000, RateMode::Vht, 3, 1)
        );
        assert!(parse_stations(NO_STATIONS).is_empty());
    }

    #[test]
    fn finds_the_channel_in_use_in_a_survey() {
        let in_use = |raw| parse_survey(raw).into_iter().find(|s| s.in_use).unwrap();
        assert_eq!(parse_survey(SURVEY_5).len(), 25);
        assert_eq!(
            in_use(SURVEY_5),
            Survey {
                freq_mhz: 5745,
                noise_dbm: -109,
                in_use: true,
                active_ms: 73_173_292,
                busy_ms: 5_242_301,
                rx_ms: 358_101,
                tx_ms: 3_555_556,
            }
        );
        assert_eq!(
            (in_use(SURVEY_24).freq_mhz, in_use(SURVEY_24).noise_dbm),
            (2472, -104)
        );
        assert_eq!(
            (in_use(SURVEY_6).freq_mhz, in_use(SURVEY_6).tx_ms),
            (6375, 768_401)
        );
    }

    #[test]
    fn reads_the_family_id_from_a_reply() {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, CTRL_ATTR_FAMILY_NAME, b"nl80211\0");
        put_attr(&mut attrs, CTRL_ATTR_FAMILY_ID, &27u16.to_ne_bytes());
        let reply = request(GENL_ID_CTRL, 0, 1, 1, &attrs);
        assert_eq!(parse_family_id(&reply), Some(27));
        assert_eq!(parse_family_id(&[]), None);
    }

    /// A client whose kernel is the other end of a socket pair: the test
    /// queues the kernel's datagrams on the returned end.
    fn fake_kernel() -> (Nl80211, OwnedFd) {
        let mut sv = [0; 2];
        // SAFETY: `sv` has room for the two descriptors.
        let r = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()) };
        assert_eq!(r, 0);
        // SAFETY: two fresh descriptors nothing else owns.
        let (ours, kernel) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
        (Nl80211::with_fd(ours, 28), kernel)
    }

    fn queue(kernel: &OwnedFd, datagram: &[u8]) {
        // SAFETY: the message is valid for its length.
        let sent = unsafe {
            libc::send(
                kernel.as_raw_fd(),
                datagram.as_ptr().cast(),
                datagram.len(),
                0,
            )
        };
        assert_eq!(sent as usize, datagram.len());
    }

    /// A station record of the dump with sequence number `seq`.
    fn station_msg(seq: u32, last: u8) -> Vec<u8> {
        let mut mac = Vec::new();
        put_attr(&mut mac, ATTR_MAC, &[2, 0, 0, 0, 0, last]);
        request(28, 2, seq, CMD_GET_STATION, &mac)
    }

    /// The end of a dump: NLMSG_DONE with the dump's status.
    fn done(seq: u32, status: i32) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&20u32.to_ne_bytes());
        m.extend_from_slice(&NLMSG_DONE.to_ne_bytes());
        m.extend_from_slice(&2u16.to_ne_bytes());
        m.extend_from_slice(&seq.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m.extend_from_slice(&status.to_ne_bytes());
        m
    }

    #[test]
    fn a_dump_is_joined_across_reads_and_skips_other_requests() {
        let (mut nl, kernel) = fake_kernel();
        // A late answer to an earlier request, then the dump in two reads.
        queue(&kernel, &station_msg(0, 9));
        queue(&kernel, &station_msg(1, 1));
        queue(&kernel, &[station_msg(1, 2), done(1, 0)].concat());
        let macs: Vec<u8> = nl.stations(9).unwrap().iter().map(|s| s.mac[5]).collect();
        assert_eq!(macs, [1, 2]);
    }

    #[test]
    fn a_dump_that_ends_in_an_error_is_not_a_complete_answer() {
        let (mut nl, kernel) = fake_kernel();
        queue(
            &kernel,
            &[station_msg(1, 1), done(1, -libc::ENODEV)].concat(),
        );
        let e = nl.stations(9).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENODEV));
    }

    #[test]
    fn an_error_reply_is_an_error() {
        let (mut nl, kernel) = fake_kernel();
        let mut err = request(NLMSG_ERROR, 0, 1, 0, &[]);
        err.truncate(16);
        err.extend_from_slice(&(-libc::EPERM).to_ne_bytes());
        err[..4].copy_from_slice(&20u32.to_ne_bytes());
        queue(&kernel, &err);
        assert_eq!(
            nl.stations(9).unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
    }

    #[test]
    fn reads_the_multicast_groups_from_a_reply() {
        let group = |name: &[u8], id: u32| {
            let mut g = Vec::new();
            put_attr(&mut g, CTRL_ATTR_MCAST_GRP_NAME, name);
            put_attr(&mut g, CTRL_ATTR_MCAST_GRP_ID, &id.to_ne_bytes());
            g
        };
        let mut groups = Vec::new();
        put_attr(&mut groups, 1, &group(b"config\0", 5));
        put_attr(&mut groups, 2, &group(b"scan\0", 6));
        put_attr(&mut groups, 3, &group(b"mlme\0", 8));
        let mut attrs = Vec::new();
        put_attr(&mut attrs, CTRL_ATTR_FAMILY_ID, &27u16.to_ne_bytes());
        put_attr(&mut attrs, CTRL_ATTR_MCAST_GROUPS, &groups);
        let reply = request(GENL_ID_CTRL, 0, 1, 1, &attrs);
        assert_eq!(parse_groups(&reply, &["config", "mlme"]), [5, 8]);
        assert!(parse_groups(&[], &["config"]).is_empty());
    }

    /// A notification of `cmd` as the kernel multicasts it.
    fn notification(cmd: u8) -> Vec<u8> {
        request(28, 0, 0, cmd, &ifindex_attr(9))
    }

    #[test]
    fn a_watch_sees_what_changes_an_interface_and_nothing_else() {
        let (nl, kernel) = fake_kernel();
        let mut w = Watch::with_fd(nl.fd, nl.family);
        assert!(!w.reconfigured());
        queue(&kernel, &notification(CMD_NEW_STATION));
        queue(&kernel, &notification(CMD_DEL_STATION));
        assert!(!w.reconfigured());
        for cmd in [
            CMD_NEW_INTERFACE,
            CMD_DEL_INTERFACE,
            CMD_SET_INTERFACE,
            CMD_NEW_WIPHY,
            CMD_DEL_WIPHY,
            CMD_START_AP,
            CMD_STOP_AP,
            CMD_CH_SWITCH_NOTIFY,
        ] {
            queue(&kernel, &notification(CMD_NEW_STATION));
            queue(&kernel, &notification(cmd));
            queue(&kernel, &notification(CMD_DEL_STATION));
            assert!(w.reconfigured(), "{cmd}");
            // Read once: the backlog is gone.
            assert!(!w.reconfigured(), "{cmd}");
        }
        // A larger notification is cut to its header, and still counts.
        let mut attrs = ifindex_attr(9);
        put_attr(&mut attrs, ATTR_SSID, &[0; 4000]);
        queue(&kernel, &request(28, 0, 0, CMD_CH_SWITCH_NOTIFY, &attrs));
        assert!(w.reconfigured());
    }

    #[test]
    fn a_rate_says_its_mode() {
        let mut he = Vec::new();
        put_attr(&mut he, RATE_BITRATE32, &12_010u32.to_ne_bytes());
        put_attr(&mut he, RATE_HE_MCS, &[11]);
        put_attr(&mut he, RATE_HE_NSS, &[2]);
        assert_eq!(
            rate(&he),
            Rate {
                kbps: 1_201_000,
                mode: RateMode::He,
                mcs: 11,
                nss: 2,
            }
        );
        let mut legacy = Vec::new();
        put_attr(&mut legacy, RATE_BITRATE, &60u16.to_ne_bytes());
        assert_eq!(
            rate(&legacy),
            Rate {
                kbps: 6000,
                mode: RateMode::Legacy,
                mcs: 0,
                nss: 0,
            }
        );
    }

    #[test]
    fn a_huge_rate_saturates() {
        let mut a = Vec::new();
        put_attr(&mut a, RATE_BITRATE32, &u32::MAX.to_ne_bytes());
        assert_eq!(rate(&a).kbps, u32::MAX);
    }

    #[test]
    fn damaged_replies_parse_to_what_is_intact() {
        assert!(parse_interfaces(&[]).is_empty());
        assert!(parse_interfaces(&[1, 2, 3]).is_empty());
        let cut = &STATIONS[..STATIONS.len() - 10];
        assert_eq!(parse_stations(cut).len(), 2);
        let mut bad_len = STATIONS.to_vec();
        bad_len[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_stations(&bad_len).is_empty());
        assert_eq!(
            parse_band(&[1, 2, 3], Band::B5),
            BandCaps {
                channels: Vec::new(),
                max_width_mhz: 20
            }
        );
        assert!(parse_reg(&[]).is_empty());
    }

    #[test]
    fn interfaces_say_the_centre_of_their_width() {
        let all = parse_interfaces(INTERFACES);
        assert_eq!(iface(&all, "wlan5").center_mhz, 5775);
        assert_eq!(iface(&all, "wlan6").center_mhz, 6345);
        assert_eq!(iface(&all, "wlan24").center_mhz, 2472);
    }

    fn nest(ty: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        let mut a = Vec::new();
        put_attr(&mut a, ty, &parts.concat());
        a
    }

    fn attr(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut a = Vec::new();
        put_attr(&mut a, ty, data);
        a
    }

    /// One channel's entry, at `idx` of the band's list.
    fn freq_entry(idx: u16, mhz: u32, flags: &[u16], extra: &[Vec<u8>]) -> Vec<u8> {
        let mut parts = vec![attr(FREQ_ATTR_FREQ, &mhz.to_ne_bytes())];
        parts.extend(flags.iter().map(|&f| attr(f, &[])));
        parts.extend_from_slice(extra);
        nest(idx, &parts)
    }

    /// A message of the split dump carrying `band_attrs` of band `band`.
    fn wiphy_msg(seq: u32, band: u16, band_attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut a = attr(ATTR_WIPHY, &1u32.to_ne_bytes());
        a.extend(nest(ATTR_WIPHY_BANDS, &[nest(band, band_attrs)]));
        request(28, 2, seq, CMD_NEW_WIPHY, &a)
    }

    /// A split `GET_WIPHY` dump laid out as the kernel's split dump sends it:
    /// each band's capabilities in a message, then each of its channels in
    /// one of its own, a 2.4 GHz band first. The 5 GHz band has HT, VHT and,
    /// for AP interfaces, HE with 160 MHz (`he_phy`); its channels are 36,
    /// 52 (DFS, no CAC), 100 (DFS, CAC done), 165 (20 MHz only) and 169
    /// (disabled).
    fn wiphy_dump(he_phy: u8) -> Vec<u8> {
        let power = |mbm: u32| attr(FREQ_ATTR_MAX_TX_POWER, &mbm.to_ne_bytes());
        let dfs = |state: u32| attr(FREQ_ATTR_DFS_STATE, &state.to_ne_bytes());
        let iftype = |types: &[u16], phy: u8| {
            let types: Vec<Vec<u8>> = types.iter().map(|&t| attr(t, &[])).collect();
            nest(
                0,
                &[
                    nest(BAND_IFTYPE_ATTR_IFTYPES, &types),
                    attr(BAND_IFTYPE_ATTR_HE_CAP_PHY, &[phy, 0x70, 0x0c, 0x80]),
                ],
            )
        };
        let mut msgs = vec![
            wiphy_msg(
                1,
                BAND_2GHZ,
                &[attr(BAND_ATTR_HT_CAPA, &0x19efu16.to_ne_bytes())],
            ),
            wiphy_msg(
                1,
                BAND_2GHZ,
                &[nest(
                    BAND_ATTR_FREQS,
                    &[freq_entry(0, 2412, &[], &[power(2000)])],
                )],
            ),
            wiphy_msg(
                1,
                BAND_5GHZ,
                &[
                    attr(BAND_ATTR_HT_CAPA, &0x19efu16.to_ne_bytes()),
                    attr(BAND_ATTR_VHT_CAPA, &0x339b_7930u32.to_ne_bytes()),
                    nest(
                        BAND_ATTR_IFTYPE_DATA,
                        &[
                            iftype(&[2], 0xff),
                            iftype(&[u16::try_from(IFTYPE_AP).unwrap()], he_phy),
                        ],
                    ),
                ],
            ),
        ];
        let channels = [
            freq_entry(0, 5180, &[], &[power(2300)]),
            freq_entry(
                1,
                5260,
                &[FREQ_ATTR_NO_IR, FREQ_ATTR_RADAR],
                &[power(2000), dfs(0)],
            ),
            freq_entry(
                2,
                5500,
                &[FREQ_ATTR_NO_IR, FREQ_ATTR_RADAR],
                &[power(2700), dfs(DFS_AVAILABLE)],
            ),
            freq_entry(
                3,
                5825,
                &[
                    FREQ_ATTR_NO_HT40_MINUS,
                    FREQ_ATTR_NO_HT40_PLUS,
                    FREQ_ATTR_NO_80MHZ,
                    FREQ_ATTR_NO_160MHZ,
                ],
                &[power(3000)],
            ),
            freq_entry(4, 5845, &[FREQ_ATTR_DISABLED], &[]),
        ];
        for c in channels {
            msgs.push(wiphy_msg(1, BAND_5GHZ, &[nest(BAND_ATTR_FREQS, &[c])]));
        }
        msgs.push(done(1, 0));
        msgs.concat()
    }

    #[test]
    fn a_split_wiphy_dump_gives_one_bands_channels_and_widest_channel() {
        let five = parse_band(&wiphy_dump(0x0c), Band::B5);
        assert_eq!(five.max_width_mhz, 160);
        let freqs: Vec<u32> = five.channels.iter().map(|c| c.freq_mhz).collect();
        assert_eq!(freqs, [5180, 5260, 5500, 5825, 5845]);
        assert_eq!(
            five.channels[1],
            Channel {
                freq_mhz: 5260,
                no_ir: true,
                radar: true,
                max_power_mbm: 2000,
                ..Channel::default()
            }
        );
        assert!(five.channels[2].dfs_available);
        let c165 = &five.channels[3];
        assert!(c165.no_ht40_minus && c165.no_ht40_plus && c165.no_80mhz && c165.no_160mhz);
        assert!(five.channels[4].disabled);
        // The non-AP interface type's 0xff says nothing of what an AP gets.
        assert_eq!(parse_band(&wiphy_dump(0x04), Band::B5).max_width_mhz, 80);
        let two = parse_band(&wiphy_dump(0x0c), Band::B24);
        assert_eq!((two.channels.len(), two.max_width_mhz), (1, 40));
        assert!(parse_band(&wiphy_dump(0x0c), Band::B6).channels.is_empty());
    }

    #[test]
    fn a_wiphy_dump_and_a_reg_reply_come_through_the_socket() {
        let (mut nl, kernel) = fake_kernel();
        queue(&kernel, &wiphy_dump(0x0c));
        let caps = parse_band(nl.dump_wiphy(1).unwrap(), Band::B5);
        assert_eq!(caps.channels.len(), 5);

        let rule = |lo: u32, hi: u32, bw: u32, eirp: u32, flags: u32| {
            nest(
                0,
                &[
                    attr(REG_RULE_FLAGS, &flags.to_ne_bytes()),
                    attr(REG_FREQ_RANGE_START, &lo.to_ne_bytes()),
                    attr(REG_FREQ_RANGE_END, &hi.to_ne_bytes()),
                    attr(REG_FREQ_RANGE_MAX_BW, &bw.to_ne_bytes()),
                    attr(REG_POWER_RULE_MAX_EIRP, &eirp.to_ne_bytes()),
                ],
            )
        };
        let rules = nest(
            ATTR_REG_RULES,
            &[
                rule(5_170_000, 5_250_000, 80_000, 2300, RRF_AUTO_BW),
                rule(5_490_000, 5_730_000, 160_000, 2700, RRF_NO_IR),
            ],
        );
        queue(&kernel, &request(28, 0, 2, CMD_GET_REG, &rules));
        let reg = parse_reg(nl.get_reg(1).unwrap());
        assert_eq!(
            reg,
            [
                RegRule {
                    start_khz: 5_170_000,
                    end_khz: 5_250_000,
                    max_bw_khz: 80_000,
                    max_eirp_mbm: 2300,
                    flags: RRF_AUTO_BW,
                },
                RegRule {
                    start_khz: 5_490_000,
                    end_khz: 5_730_000,
                    max_bw_khz: 160_000,
                    max_eirp_mbm: 2700,
                    flags: RRF_NO_IR,
                },
            ]
        );
    }
}
