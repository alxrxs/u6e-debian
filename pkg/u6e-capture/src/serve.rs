//! One capture, from the agent's request to its end. The request is
//! checked, the helper's one capture slot taken (its lock), the packet
//! sockets opened with their programs before the client's flows are taken
//! (nothing between is missed), and the flows taken (`offload`). Then the
//! packets become pcapng, cut into chunks of at most
//! [`u6e_proto::msg::CHUNK_MAX`] sent at least every second, the agent
//! reading them as the controller acknowledges them: at most two of the
//! largest wait here, and packets past them are dropped and counted rather
//! than held. The Wi-Fi ports are looked at again every two seconds, so a
//! client's new per-VLAN netdev is read within that, and, off the offload,
//! its frames marked there too.
//!
//! It ends at its deadline, at its size limit (no block is written past
//! it), when the agent shuts its side down (the last chunks and the state
//! still go), when the agent goes, or on a signal. The flows are given back
//! first, then the rest is sent. One thread, one `poll`.

use std::collections::BTreeMap;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use u6e_proto::capture::{FULL, STOPPED, TIME_UP};
use u6e_proto::frame::{read_frame, write_frame};
use u6e_proto::local::{poll, pollfd};
use u6e_proto::msg::{
    AgentMsg, CHUNK_MAX, CaptureChunk, CaptureMechanism, CaptureRequest, CaptureState,
};
use u6e_proto::netdev::wifi_port;
use u6e_proto::packet::{PacketSocket, Received};
use u6e_proto::{file, mac};

use crate::filter;
use crate::offload::{self, Devs, MIRROR, Paths};
use crate::pcapng::{self, Direction, ETHERNET, RAW};

/// A chunk is sent once the next block would take it past this; one block
/// (a packet of the longest snaplen) fits [`CHUNK_MAX`] whatever.
const CHUNK_TARGET: usize = 64 << 10;
/// What a chunk's frame takes beyond its data at most: the length before it,
/// the message's number, the capture's and the chunk's, the data's length.
const FRAME_ROOM: usize = 4 + 1 + 10 + 10 + 3;
/// What waits for the agent at most: the frames of two of the largest chunks.
const OUT_MAX: usize = 2 * (CHUNK_MAX + FRAME_ROOM);
const FLUSH_EVERY: Duration = Duration::from_secs(1);
const RESCAN_EVERY: Duration = Duration::from_secs(2);
/// What each packet socket is to hold for the helper: a burst while it
/// writes. An AP image's default is 1 MiB, and a plain SO_RCVBUF is capped at
/// twice net.core.rmem_max (about 416 KiB).
const RCVBUF: usize = 2 << 20;
/// How long the agent may take to send its request, and to take the last
/// frames once the capture ended.
const AGENT_WAIT: Duration = Duration::from_secs(5);
/// Packets read from a socket per wake, about 3 ms of a full gigabit: the
/// agent's side is served between.
const READS_MAX: usize = 256;

pub struct Config {
    pub paths: Paths,
    /// The AP's name, for the file's header.
    pub host: String,
}

/// The helper's lock: one capture at a time.
pub const LOCK: &str = "/run/u6e-capture/lock";

/// The netdevs of this network namespace, by name and index.
fn netdevs() -> Vec<(String, u32)> {
    let mut out = Vec::new();
    // SAFETY: if_nameindex returns an array ended by a zero index, freed
    // below; each name is a NUL-terminated string within it.
    unsafe {
        let list = libc::if_nameindex();
        if list.is_null() {
            return out;
        }
        let mut i = list;
        while (*i).if_index != 0 {
            let name = std::ffi::CStr::from_ptr((*i).if_name);
            out.push((name.to_string_lossy().into_owned(), (*i).if_index));
            i = i.add(1);
        }
        libc::if_freenameindex(list);
    }
    out
}

/// Serves the capture `conn` asks for; `stop` (a signalfd) ends it early.
pub fn run(cfg: &Config, mut conn: UnixStream, stop: RawFd) -> io::Result<()> {
    conn.set_read_timeout(Some(AGENT_WAIT))?;
    let req: CaptureRequest = read_frame(&mut conn)?;
    let refuse = |conn: &mut UnixStream, why: String| {
        eprintln!("u6e-capture: {} refused: {why}", mac::format(req.mac));
        let end = CaptureState::uncounted(req.id, 0, format!("refused: {why}"));
        write_frame(conn, &AgentMsg::Capture(end))
    };
    if let Err(why) = req.check() {
        return refuse(&mut conn, why);
    }
    let Some(_lock) = file::try_lock(&cfg.paths.at(LOCK))? else {
        return refuse(&mut conn, "another capture runs on this AP".into());
    };
    if let Err(why) = offload::restore_from(&cfg.paths) {
        return refuse(
            &mut conn,
            format!("an earlier capture's offload is not back: {why}"),
        );
    }
    let all = netdevs();
    let mirror_dev = all.iter().find(|(n, _)| n == MIRROR).map(|(_, i)| *i);
    let how = offload::mechanism(&cfg.paths, mirror_dev.is_some());
    let mut c = match Capture::open(cfg, &req, how, mirror_dev, &all, conn.try_clone()?) {
        Ok(c) => c,
        Err(e) => return refuse(&mut conn, format!("no packet socket: {e}")),
    };
    if let Err(why) = offload::take(&cfg.paths, how, req.mac, req.snaplen, &c.marked) {
        return refuse(&mut conn, why);
    }
    eprintln!(
        "u6e-capture: {} for {} s, at most {} B, {} B a packet, filter {}, {} KiB of socket: {}",
        mac::format(req.mac),
        req.secs,
        req.max_bytes,
        req.snaplen,
        req.filter,
        c.held >> 10,
        how_said(how)
    );
    let mut reason = c.serve(stop);
    if let Err(e) = offload::restore_from(&cfg.paths) {
        reason += &format!("; the offload is not back: {e}");
    }
    let end = c.state(false, reason);
    eprintln!(
        "u6e-capture: {}: {}; {} B, {} packets, {} dropped",
        mac::format(req.mac),
        end.reason,
        end.bytes,
        end.packets,
        end.dropped
    );
    c.finish(end)
}

fn devs(netdevs: &[(String, u32)]) -> Devs {
    Devs::of(netdevs.iter().map(|(n, _)| n.as_str()))
}

fn how_said(how: CaptureMechanism) -> &'static str {
    match how {
        CaptureMechanism::Mirror => "its flows stay offloaded and the NSS mirrors them",
        CaptureMechanism::OffOffload => {
            "its flows, and no other client's, are taken off the offload"
        }
    }
}

/// The per-VLAN netdevs among `ports`, each as its BSS's index and its VLAN.
fn vlans(ports: &BTreeMap<u32, String>) -> Vec<(u32, u16)> {
    let vlan = |name: &String| {
        let (bss, vid) = name.split_once('.')?;
        let (index, _) = ports.iter().find(|(_, n)| *n == bss)?;
        Some((*index, vid.parse().ok()?))
    };
    ports.values().filter_map(vlan).collect()
}

struct Capture {
    req: CaptureRequest,
    how: CaptureMechanism,
    paths: Paths,
    /// The netdevs the client's frames are marked on, off the offload.
    marked: Devs,
    conn: UnixStream,
    ports: PacketSocket,
    /// The bytes the kernel holds for `ports`.
    held: usize,
    mirror: Option<PacketSocket>,
    /// The Wi-Fi ports by index, as last looked at.
    names: BTreeMap<u32, String>,
    /// Each interface's description, by index and link type.
    ids: Vec<(u32, u16)>,
    chunk: Vec<u8>,
    out: Vec<u8>,
    seq: u64,
    bytes: u64,
    packets: u64,
    drops: u64,
    started: Instant,
}

/// A packet socket for the capture, and the bytes the kernel holds for it.
/// It is on every interface, its program picking the capture's: one on the
/// mirror netdev alone could not be read, as that is down until `u6e-pcc`
/// has a client, and comes up without a word to the sockets on it.
fn socket() -> io::Result<(PacketSocket, usize)> {
    let s = PacketSocket::open()?;
    s.timestamps()?;
    let held = s.hold(RCVBUF)?;
    Ok((s, held))
}

impl Capture {
    fn open(
        cfg: &Config,
        req: &CaptureRequest,
        how: CaptureMechanism,
        mirror_dev: Option<u32>,
        netdevs: &[(String, u32)],
        conn: UnixStream,
    ) -> io::Result<Self> {
        let (ports, held) = socket()?;
        let mirror = match (how, mirror_dev) {
            (CaptureMechanism::Mirror, Some(i)) => {
                let s = socket()?.0;
                s.filter(&filter::mirror(i, req.mac, &req.filter, req.snaplen))?;
                Some(s)
            }
            _ => None,
        };
        let mut c = Capture {
            req: req.clone(),
            how,
            paths: cfg.paths.clone(),
            marked: devs(netdevs),
            conn,
            ports,
            held,
            mirror,
            names: BTreeMap::new(),
            ids: Vec::new(),
            chunk: Vec::new(),
            out: Vec::new(),
            seq: 0,
            bytes: 0,
            packets: 0,
            drops: 0,
            started: Instant::now(),
        };
        c.read_from(netdevs)?;
        let comment = format!(
            "{}: client {}, {} s at most, filter {}; {}",
            cfg.host,
            mac::format(req.mac),
            req.secs,
            req.filter,
            how_said(how)
        );
        c.chunk = pcapng::section(&comment);
        c.bytes = c.chunk.len() as u64;
        Ok(c)
    }

    /// Looks at the netdevs again: off the offload, a change of the Wi-Fi
    /// ports or the VLANs' gets the client's marks.
    fn rescan(&mut self) -> io::Result<()> {
        let all = netdevs();
        let devs = devs(&all);
        if self.how == CaptureMechanism::OffOffload && devs != self.marked && !devs.ports.is_empty()
        {
            offload::follow(&self.paths, self.req.mac, &devs).map_err(io::Error::other)?;
            self.marked = devs;
        }
        self.read_from(&all)
    }

    /// Has the ports' program read the Wi-Fi ports among `netdevs`.
    fn read_from(&mut self, netdevs: &[(String, u32)]) -> io::Result<()> {
        let ports = netdevs.iter().filter(|(n, _)| wifi_port(n));
        let now: BTreeMap<u32, String> = ports.map(|(n, i)| (*i, n.clone())).collect();
        if now != self.names {
            let idx: Vec<u32> = now.keys().copied().collect();
            let (r, vlans) = (&self.req, vlans(&now));
            let prog = filter::ports(&idx, &vlans, r.mac, &r.filter, r.snaplen)
                .map_err(io::Error::other)?;
            self.ports.filter(&prog)?;
            self.names = now;
        }
        Ok(())
    }

    /// Runs until the capture ends; why it ended.
    fn serve(&mut self, stop: RawFd) -> String {
        let started = AgentMsg::Capture(self.state(true, "started".into()));
        let sent = write_frame(&mut self.conn, &started);
        if let Err(e) = sent.and_then(|()| self.conn.set_nonblocking(true)) {
            return format!("the agent went: {e}");
        }
        let deadline = self.started + Duration::from_secs(u64::from(self.req.secs));
        let (mut flushed, mut scanned) = (Instant::now(), Instant::now());
        let mut buf = vec![0u8; usize::from(self.req.snaplen)];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return TIME_UP.into();
            }
            if now >= scanned + RESCAN_EVERY {
                scanned = now;
                if let Err(e) = self.rescan() {
                    return format!("the ports could not be followed: {e}");
                }
            }
            if now >= flushed + FLUSH_EVERY {
                flushed = now;
                self.flush_chunk();
            }
            let wake = deadline
                .min(flushed + FLUSH_EVERY)
                .min(scanned + RESCAN_EVERY);
            let out = if self.out.is_empty() {
                0
            } else {
                libc::POLLOUT
            };
            let mirror = self.mirror.as_ref().map_or(-1, |m| m.fd());
            let mut fds = [
                pollfd(stop, libc::POLLIN),
                pollfd(self.conn.as_raw_fd(), libc::POLLIN | out),
                pollfd(self.ports.fd(), libc::POLLIN),
                pollfd(mirror, libc::POLLIN),
            ];
            if let Err(e) = poll(&mut fds, wake.saturating_duration_since(now)) {
                return format!("poll: {e}");
            }
            if fds[0].revents != 0 {
                return "the helper was stopped".into();
            }
            if fds[1].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                return "the agent went".into();
            }
            if fds[1].revents & libc::POLLIN != 0 {
                let mut b = [0u8; 16];
                match self.conn.read(&mut b) {
                    Ok(0) => return STOPPED.into(),
                    Ok(_) => return "the agent sent more than its request".into(),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return format!("the agent went: {e}"),
                }
            }
            if let Err(e) = self.write_out() {
                return format!("the agent went: {e}");
            }
            let read = self.read_ports(&mut buf);
            if let Err(why) = read.and_then(|()| self.read_mirror(&mut buf)) {
                return why;
            }
        }
    }

    /// Reads what waits of the Wi-Fi ports; why the capture ends, if it does.
    fn read_ports(&mut self, buf: &mut [u8]) -> Result<(), String> {
        for _ in 0..READS_MAX {
            let Some(r) = self.ports.recv(buf).map_err(unread)? else {
                return Ok(());
            };
            // One that went since the program was made.
            if !self.names.contains_key(&(r.ifindex as u32)) {
                continue;
            }
            let dir = if r.outgoing {
                Direction::Outbound
            } else {
                Direction::Inbound
            };
            self.add(&r, &buf[..r.len], ETHERNET, Some(dir))?;
        }
        Ok(())
    }

    /// Reads what waits of the mirror, if there is one.
    fn read_mirror(&mut self, buf: &mut [u8]) -> Result<(), String> {
        for _ in 0..READS_MAX {
            let Some(m) = &self.mirror else {
                return Ok(());
            };
            let Some(r) = m.recv(buf).map_err(unread)? else {
                return Ok(());
            };
            let data = &buf[..r.len];
            let (link, dir) = if !filter::is_frame(data, self.req.mac) {
                (RAW, None)
            } else if data[..6] == self.req.mac {
                (ETHERNET, Some(Direction::Outbound))
            } else {
                (ETHERNET, Some(Direction::Inbound))
            };
            self.add(&r, data, link, dir)?;
        }
        Ok(())
    }

    /// Writes the packet `r`, `data` its bytes, and its interface's
    /// description the first time; a packet there is no room for is dropped,
    /// not waited with. Fails at the size limit.
    fn add(
        &mut self,
        r: &Received,
        data: &[u8],
        link: u16,
        dir: Option<Direction>,
    ) -> Result<(), String> {
        let ifindex = r.ifindex as u32;
        let known = self.ids.iter().position(|k| *k == (ifindex, link));
        let id = known.unwrap_or(self.ids.len()) as u32;
        let mut block = Vec::new();
        if known.is_none() {
            let name = self.names.get(&ifindex).map_or(MIRROR, String::as_str);
            block = pcapng::interface(name, link, u32::from(self.req.snaplen));
        }
        block.extend(pcapng::packet(id, r.ts_ns, data, r.orig_len, dir));
        if self.bytes + block.len() as u64 > u64::from(self.req.max_bytes) {
            return Err(FULL.into());
        }
        if self.chunk.len() + block.len() > CHUNK_TARGET {
            // The agent takes what it can first; an error is the loop's to see.
            let _ = self.write_out();
            if !self.flush_chunk() {
                self.drops += 1;
                return Ok(());
            }
        }
        if known.is_none() {
            self.ids.push((ifindex, link));
        }
        self.bytes += block.len() as u64;
        self.chunk.extend(block);
        self.packets += 1;
        Ok(())
    }

    /// Moves the chunk to what waits for the agent, if there is room; false
    /// when there is not.
    fn flush_chunk(&mut self) -> bool {
        if self.chunk.is_empty() {
            return true;
        }
        if self.out.len() + self.chunk.len() + FRAME_ROOM > OUT_MAX {
            return false;
        }
        let chunk = AgentMsg::CaptureChunk(CaptureChunk {
            id: self.req.id,
            seq: self.seq,
            data: std::mem::take(&mut self.chunk),
        });
        write_frame(&mut self.out, &chunk).expect("a chunk fits a frame");
        self.seq += 1;
        true
    }

    /// Writes what the agent can take now.
    fn write_out(&mut self) -> io::Result<()> {
        while !self.out.is_empty() {
            match self.conn.write(&self.out) {
                Ok(n) => {
                    self.out.drain(..n);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn state(&self, running: bool, reason: String) -> CaptureState {
        CaptureState {
            id: self.req.id,
            running,
            mechanism: Some(self.how),
            bytes: self.bytes,
            packets: self.packets,
            dropped: self.drops + self.ports.lost() + self.mirror.as_ref().map_or(0, |m| m.lost()),
            reason,
        }
    }

    /// Sends what is left and the final state, waiting a little for the
    /// agent to take them.
    fn finish(mut self, end: CaptureState) -> io::Result<()> {
        self.conn.set_nonblocking(false)?;
        self.conn.set_write_timeout(Some(AGENT_WAIT))?;
        self.conn.write_all(&self.out)?;
        self.out.clear();
        self.flush_chunk();
        write_frame(&mut self.out, &AgentMsg::Capture(end))?;
        self.conn.write_all(&self.out)
    }
}

/// Why a capture ends that cannot read its socket.
fn unread(e: io::Error) -> String {
    format!("its packets could not be read: {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_chunk_takes_no_more_room_than_reckoned() {
        let chunk = AgentMsg::CaptureChunk(CaptureChunk {
            id: u64::MAX,
            seq: u64::MAX,
            data: vec![0; CHUNK_MAX],
        });
        let mut frame = Vec::new();
        write_frame(&mut frame, &chunk).unwrap();
        assert!(frame.len() <= CHUNK_MAX + FRAME_ROOM, "{}", frame.len());
    }
}
