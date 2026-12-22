//! The packet socket the AP's root helpers read frames from (the guards,
//! the capture), behind a program of `bpf`, and the numbers their programs
//! and parsers tell frames by.

use std::cell::Cell;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::bpf::RET;

// EtherTypes and IP protocols.
pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_8021Q: u16 = 0x8100;
pub const ETH_IPV6: u16 = 0x86dd;
pub const ETH_8021AD: u16 = 0x88a8;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMPV6: u8 = 58;

const EVERY_PROTOCOL: u16 = (libc::ETH_P_ALL as u16).to_be();
/// Room for the socket's two control messages: the auxiliary data (20
/// bytes) and the receive time (16), each after a 16-byte header.
const CONTROL_WORDS: usize = 16;

/// A frame read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// The bytes read into the buffer: the frame as the program cut it.
    pub len: usize,
    /// Its length before it was cut.
    pub orig_len: u32,
    pub ifindex: i32,
    pub outgoing: bool,
    /// The VLAN of the tag the kernel took off the frame, if it did.
    pub tag: Option<u16>,
    /// The kernel's receive time, in nanoseconds since the Unix epoch; 0
    /// without [`PacketSocket::timestamps`].
    pub ts_ns: u64,
}

pub struct PacketSocket {
    fd: OwnedFd,
    /// The kernel's own count starts over at each read of it.
    lost: Cell<u64>,
}

impl PacketSocket {
    /// A socket on the interface `ifindex`, or on every one; it keeps
    /// nothing until [`PacketSocket::filter`].
    pub fn open(ifindex: Option<i32>) -> io::Result<Self> {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: plain socket creation; the descriptor is owned at once.
        let fd = unsafe { libc::socket(libc::AF_PACKET, kind, i32::from(EVERY_PROTOCOL)) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor this process owns.
        let s = PacketSocket::over(unsafe { OwnedFd::from_raw_fd(fd) });
        s.option(libc::SOL_PACKET, libc::PACKET_AUXDATA, &1i32)?;
        s.filter(&[libc::sock_filter {
            code: RET,
            jt: 0,
            jf: 0,
            k: 0,
        }])?;
        if let Some(i) = ifindex {
            // SAFETY: a zeroed sockaddr_ll is valid, filled in below.
            let mut sa: libc::sockaddr_ll = unsafe { mem::zeroed() };
            sa.sll_family = libc::AF_PACKET as u16;
            sa.sll_protocol = EVERY_PROTOCOL;
            sa.sll_ifindex = i;
            let len = mem::size_of_val(&sa) as libc::socklen_t;
            // SAFETY: `sa` is a valid sockaddr_ll of the size passed.
            if unsafe { libc::bind(s.fd(), (&raw const sa).cast(), len) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        // What arrived before the filter was in place passed none.
        while s.recv(&mut [0; 64])?.is_some() {}
        Ok(s)
    }

    /// The socket `fd`, of whatever kind: a test's that never has a frame.
    pub fn over(fd: OwnedFd) -> Self {
        PacketSocket {
            fd,
            lost: Cell::new(0),
        }
    }

    /// Keeps what `prog` passes from now on.
    pub fn filter(&self, prog: &[libc::sock_filter]) -> io::Result<()> {
        let fprog = libc::sock_fprog {
            len: u16::try_from(prog.len()).map_err(io::Error::other)?,
            filter: prog.as_ptr().cast_mut(),
        };
        self.option(libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &fprog)
    }

    /// Reads only what comes in: what the host sends is not even copied.
    pub fn ignore_outgoing(&self) -> io::Result<()> {
        self.option(libc::SOL_PACKET, libc::PACKET_IGNORE_OUTGOING, &1i32)
    }

    /// Has the kernel time each frame. While such a socket is open it times
    /// every packet the host receives, so only a reader of the times asks.
    pub fn timestamps(&self) -> io::Result<()> {
        self.option(libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &1i32)
    }

    /// Has the socket hold at least `bytes`, the kernel's overhead in; what
    /// it holds. Past net.core.rmem_max only CAP_NET_ADMIN gets it; without,
    /// the socket keeps what it had rather than shrink to that cap.
    pub fn hold(&self, bytes: usize) -> io::Result<usize> {
        let held = self.rcvbuf()?;
        if held >= bytes {
            return Ok(held);
        }
        // The kernel doubles what it is asked.
        let half = (bytes / 2) as libc::c_int;
        let _ = self.option(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &half);
        self.rcvbuf()
    }

    fn rcvbuf(&self) -> io::Result<usize> {
        let mut v: libc::c_int = 0;
        self.read_option(libc::SOL_SOCKET, libc::SO_RCVBUF, &mut v)?;
        Ok(usize::try_from(v).unwrap_or(0))
    }

    /// The frames the kernel dropped for want of room since the socket was
    /// opened.
    pub fn lost(&self) -> u64 {
        let mut st = libc::tpacket_stats {
            tp_packets: 0,
            tp_drops: 0,
        };
        let read = self.read_option(libc::SOL_PACKET, libc::PACKET_STATISTICS, &mut st);
        if read.is_ok() {
            self.lost.set(self.lost.get() + u64::from(st.tp_drops));
        }
        self.lost.get()
    }

    /// The next frame into `buf`, if one is waiting.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Received>> {
        // SAFETY: zeroed sockaddr_ll and msghdr are valid for recvmsg to fill.
        let mut from: libc::sockaddr_ll = unsafe { mem::zeroed() };
        let mut control = [0u64; CONTROL_WORDS];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: as above.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_name = (&raw mut from).cast();
        msg.msg_namelen = mem::size_of_val(&from) as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&control) as _;
        // SAFETY: every buffer msg points at is valid for its stated length.
        let n = unsafe { libc::recvmsg(self.fd(), &raw mut msg, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.kind() {
                io::ErrorKind::WouldBlock => Ok(None),
                _ => Err(e),
            };
        }
        let mut r = Received {
            len: n as usize,
            orig_len: n as u32,
            ifindex: from.sll_ifindex,
            outgoing: from.sll_pkttype == libc::PACKET_OUTGOING,
            tag: None,
            ts_ns: 0,
        };
        // SAFETY: the kernel filled `msg` and its control buffer; the CMSG
        // macros walk only within them.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
            while !c.is_null() {
                let data = libc::CMSG_DATA(c);
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::SOL_PACKET, libc::PACKET_AUXDATA) => {
                        let aux: libc::tpacket_auxdata = std::ptr::read_unaligned(data.cast());
                        r.orig_len = aux.tp_len;
                        let tagged = aux.tp_status & libc::TP_STATUS_VLAN_VALID != 0;
                        r.tag = tagged.then_some(aux.tp_vlan_tci & 0x0fff);
                    }
                    (libc::SOL_SOCKET, libc::SCM_TIMESTAMPNS) => {
                        let t: libc::timespec = std::ptr::read_unaligned(data.cast());
                        r.ts_ns = t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64;
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&raw const msg, c);
            }
        }
        Ok(Some(r))
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn option<T>(&self, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
        let len = mem::size_of::<T>() as libc::socklen_t;
        // SAFETY: `value` is a valid T of the size passed.
        let r =
            unsafe { libc::setsockopt(self.fd(), level, name, (&raw const *value).cast(), len) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Reads an option into `value`, a plain C type any bytes make valid.
    fn read_option<T>(
        &self,
        level: libc::c_int,
        name: libc::c_int,
        value: &mut T,
    ) -> io::Result<()> {
        let mut len = mem::size_of::<T>() as libc::socklen_t;
        // SAFETY: `value` and `len` describe a buffer of the size the call takes.
        let r =
            unsafe { libc::getsockopt(self.fd(), level, name, (&raw mut *value).cast(), &mut len) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::readable;
    use crate::testing::{in_netns, ip, raw, send};
    use std::time::Duration;

    const KEEP: libc::sock_filter = libc::sock_filter {
        code: RET,
        jt: 0,
        jf: 0,
        k: 64,
    };

    /// On a real kernel (see `testing::in_netns`).
    #[test]
    fn frames_are_read_cut_and_what_there_was_no_room_for_is_counted() {
        in_netns(&[], || {
            ip("link add a0 type veth peer name b0");
            ip("link set a0 up");
            ip("link set b0 up");
            let s = PacketSocket::open(None).unwrap();
            s.ignore_outgoing().unwrap();
            let held = s.hold(0).unwrap();
            assert!(s.hold(held * 2).unwrap() >= held * 2);
            let out = raw("a0");
            let frame = [&[0xff; 12][..], &0x88b5u16.to_be_bytes(), &[7; 86]].concat();
            send(&out, &frame);
            let mut buf = [0; 128];
            assert_eq!(s.recv(&mut buf).unwrap(), None, "no program, no frame");
            s.filter(&[KEEP]).unwrap();
            while s.recv(&mut buf).unwrap().is_some() {}
            send(&out, &frame);
            let r = loop {
                assert!(readable(&s.fd(), Duration::from_secs(10)));
                let r = s.recv(&mut buf).unwrap().unwrap();
                if buf[12..14] == [0x88, 0xb5] {
                    break r;
                }
            };
            assert_eq!((r.len, r.orig_len, r.tag), (64, 100, None));
            assert!(!r.outgoing && r.ts_ns == 0);
            assert_eq!(s.lost(), 0);
            while s.lost() == 0 {
                send(&out, &frame);
            }
            let lost = s.lost();
            assert!(lost > 0 && s.lost() == lost, "a total, not since last read");
        });
    }
}
