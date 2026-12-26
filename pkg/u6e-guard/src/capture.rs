//! The frames the guards read: one packet socket on every interface,
//! receiving only (outgoing frames are not even copied), behind a classic
//! BPF program that lets through just the frames of interest. ARP, DHCP and
//! router advertisements never ride the NSS fast path, so they always reach
//! the host; a client's connections reach it only until the connection is
//! offloaded, which is when its first packets are seen. The socket taps the
//! ports before the bridge, and before any `tc` filter that drops a frame.
//!
//! From a Wi-Fi port it takes every VLAN-tagged frame (its tag in the data,
//! or taken off by the kernel before the tap, which the socket's auxiliary
//! data then holds), ARP, IPv4 TCP SYNs outside fragments and UDP datagrams
//! and fragments (DHCP whole, mDNS whole from its first fragment on, the
//! rest and later fragments their headers), DHCPv6 from
//! the servers' port, mDNS over IPv6 (whole), router advertisements, ICMPv6
//! whose type `tc` cannot read (type 0, or cut short) and IPv6 behind
//! extension headers (whole: an advertisement may hide there); from an
//! uplink port, DHCP servers' answers and mDNS over either IP (whole). mDNS
//! is multicast, which the NSS never offloads, so every message reaches the
//! host bridge. The program names the ports' interface indices, so it is
//! made again when they change.

use std::io;

use u6e_proto::bpf::{
    ABS, ALU, AND, B, H, IFINDEX, IND, Ins, JEQ, JGE, JMP, JSET, LD, LDX, LEN, MSH, RET, SUB,
    VLAN_TAG_PRESENT, X, assemble,
};
use u6e_proto::packet::{
    ETH_8021AD, ETH_8021Q, ETH_ARP, ETH_IPV4, ETH_IPV6, ICMPV6, PacketSocket, TCP, UDP,
};

use crate::ports::Port;
use crate::{dhcp, frame, mdns};

/// What a frame of interest keeps: the headers alone, or a DHCP or mDNS
/// message or router advertisement whole.
const SHORT: u32 = 96;
pub const WHOLE: u32 = 1600;

use Ins::{Jump, Label, Op};

/// The ports a program names at most, so its first jumps stay within the
/// 255 instructions a classic BPF jump can skip; an AP has a few dozen. No
/// port past them is guarded.
pub const MAX_PORTS: usize = 160;

/// The program for `ports`, at most [`MAX_PORTS`].
pub fn program(ports: &[Port]) -> Vec<libc::sock_filter> {
    let mut p: Vec<Ins<&str>> = vec![Op(LD | ABS, IFINDEX)];
    for port in ports {
        let to = if port.wifi { "wifi" } else { "uplink" };
        p.push(Jump(JMP | JEQ, port.ifindex as u32, to));
    }
    p.extend([
        Op(RET, 0),
        Label("wifi"),
        Op(LD | ABS, VLAN_TAG_PRESENT),
        Jump(JMP | JEQ, 1, "short"),
        Op(LD | H | ABS, 12),
        Jump(JMP | JEQ, ETH_8021Q.into(), "short"),
        Jump(JMP | JEQ, ETH_8021AD.into(), "short"),
        Jump(JMP | JEQ, ETH_ARP.into(), "short"),
        Jump(JMP | JEQ, ETH_IPV4.into(), "wifi4"),
        Jump(JMP | JEQ, ETH_IPV6.into(), "wifi6"),
        Op(RET, 0),
        Label("wifi4"),
        Op(LDX | B | MSH, 14),
        Op(LD | B | ABS, 23),
        Jump(JMP | JEQ, TCP.into(), "tcp"),
        Jump(JMP | JEQ, UDP.into(), "udp"),
        Op(RET, 0),
        // No fragment's flags, any fragment of a datagram (more fragments,
        // or an offset).
        Label("tcp"),
        Op(LD | H | ABS, 20),
        Jump(JMP | JSET, 0x3fff, "drop"),
        Op(LD | B | IND, 14 + 13),
        Op(ALU | AND, 0x12),
        Jump(JMP | JEQ, 0x02, "short"),
        Op(RET, 0),
        // A later fragment, its headers; mDNS whole from its first fragment
        // on (its ports are there); any other first fragment, its headers.
        Label("udp"),
        Op(LD | H | ABS, 20),
        Jump(JMP | JSET, 0x1fff, "short"),
        // Cut before its ports, its headers: `tc` knows it is UDP.
        Op(LD | LEN, 0),
        Op(ALU | SUB, 14 + 4),
        Jump(JMP | JGE | X, 0, "udp_ports"),
        Op(RET, SHORT),
        Label("udp_ports"),
        Op(LD | H | IND, 14),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(LD | H | IND, 16),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(LD | H | ABS, 20),
        Jump(JMP | JSET, 0x2000, "short"),
        Op(LD | H | IND, 14),
        Jump(JMP | JEQ, dhcp::SERVER.into(), "whole"),
        Jump(JMP | JEQ, dhcp::CLIENT.into(), "whole"),
        Op(RET, SHORT),
        Label("wifi6"),
        Op(LD | B | ABS, 20),
        Jump(JMP | JEQ, ICMPV6.into(), "icmp6"),
        Jump(JMP | JEQ, UDP.into(), "udp6"),
        Jump(JMP | JEQ, frame::HOP_BY_HOP.into(), "whole"),
        Jump(JMP | JEQ, frame::ROUTING.into(), "whole"),
        Jump(JMP | JEQ, frame::FRAGMENT.into(), "whole"),
        Jump(JMP | JEQ, frame::DESTINATION.into(), "whole"),
        Op(RET, 0),
        // Shorter than its 8-byte header, of type 0, or an advertisement.
        Label("icmp6"),
        Op(LD | LEN, 0),
        Jump(JMP | JGE, 14 + 40 + 8, "icmp6_type"),
        Op(RET, SHORT),
        Label("icmp6_type"),
        Op(LD | B | ABS, 54),
        Jump(JMP | JEQ, frame::ROUTER_ADVERTISEMENT.into(), "whole"),
        Jump(JMP | JEQ, 0, "short"),
        Op(RET, 0),
        Label("udp6"),
        Op(LD | H | ABS, 54),
        Jump(JMP | JEQ, dhcp::SERVER6.into(), "short"),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(LD | H | ABS, 56),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(RET, 0),
        Label("uplink"),
        Op(LD | H | ABS, 12),
        Jump(JMP | JEQ, ETH_IPV4.into(), "uplink4"),
        Jump(JMP | JEQ, ETH_IPV6.into(), "uplink6"),
        Op(RET, 0),
        Label("uplink4"),
        Op(LD | B | ABS, 23),
        Jump(JMP | JEQ, UDP.into(), "uplink_udp"),
        Op(RET, 0),
        Label("uplink_udp"),
        Op(LD | H | ABS, 20),
        Jump(JMP | JSET, 0x1fff, "drop"),
        Op(LDX | B | MSH, 14),
        Op(LD | H | IND, 14),
        Jump(JMP | JEQ, dhcp::SERVER.into(), "whole"),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(LD | H | IND, 16),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(RET, 0),
        Label("uplink6"),
        Op(LD | B | ABS, 20),
        Jump(JMP | JEQ, UDP.into(), "uplink_udp6"),
        Op(RET, 0),
        Label("uplink_udp6"),
        Op(LD | H | ABS, 54),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(LD | H | ABS, 56),
        Jump(JMP | JEQ, mdns::PORT.into(), "whole"),
        Op(RET, 0),
        Label("short"),
        Op(RET, SHORT),
        Label("whole"),
        Op(RET, WHOLE),
        Label("drop"),
        Op(RET, 0),
    ]);
    assemble(&p)
}

/// The guards' packet socket, on every interface; it keeps nothing until it
/// is given a [`program`].
pub fn open() -> io::Result<PacketSocket> {
    let s = PacketSocket::open()?;
    s.ignore_outgoing()?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::tests::*;
    use u6e_proto::bpf::Meta;

    /// Runs `prog` on `pkt` arriving on `ifindex`, as the kernel does: what
    /// it keeps of the frame (0: drops it).
    fn run(prog: &[libc::sock_filter], pkt: &[u8], ifindex: u32) -> u32 {
        run_tagged(prog, pkt, ifindex, false)
    }

    /// The same, `tagged` saying whether the kernel took a tag off the frame.
    fn run_tagged(prog: &[libc::sock_filter], pkt: &[u8], ifindex: u32, tagged: bool) -> u32 {
        let meta = Meta {
            ifindex,
            tag: tagged.then_some(42),
            pkttype: 0,
        };
        u6e_proto::bpf::run(prog, pkt, meta)
    }

    fn ports() -> Vec<Port> {
        let port = |ifindex, wifi| Port {
            ifindex,
            name: format!("if{ifindex}"),
            vlan: 42,
            wifi,
        };
        vec![port(10, true), port(21, true), port(7, false)]
    }

    #[test]
    fn the_program_keeps_the_frames_of_interest() {
        let prog = program(&ports());
        let dhcp = dhcp::tests::message(2, dhcp::ACK, [192, 0, 2, 10], Some(60));
        let ack = ipv4_frame(CLIENT, [192, 0, 2, 1], 17, &udp(67, 68, &dhcp));
        let ra = ipv6_frame(CLIENT, 58, &ra_body(0, &[]));
        let ns = ipv6_frame(CLIENT, 58, &[135, 0, 0, 0, 0, 0, 0, 0]);
        let mdns = [0; 12];
        let cases = [
            (arp_frame(CLIENT, CLIENT, [192, 0, 2, 10], 1), [SHORT, 0]),
            (
                ipv4_frame(CLIENT, [192, 0, 2, 10], 6, &tcp(0x02)),
                [SHORT, 0],
            ),
            (ipv4_frame(CLIENT, [192, 0, 2, 10], 6, &tcp(0x12)), [0, 0]),
            (ipv4_frame(CLIENT, [192, 0, 2, 10], 6, &tcp(0x18)), [0, 0]),
            (
                ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(5000, 53, &[])),
                [SHORT, 0],
            ),
            (
                ipv4_frame(CLIENT, [192, 0, 2, 10], 1, &[8, 0, 0, 0]),
                [0, 0],
            ),
            (ack, [WHOLE, WHOLE]),
            (ra, [WHOLE, 0]),
            (ns, [0, 0]),
            (ipv6_frame(CLIENT, 17, &udp(547, 546, &[7])), [SHORT, 0]),
            (ipv6_frame(CLIENT, 17, &udp(546, 547, &[1])), [0, 0]),
            // mDNS, to or from its port, over either IP.
            (
                ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(5353, 5353, &mdns)),
                [WHOLE, WHOLE],
            ),
            (
                ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(40_000, 5353, &mdns)),
                [WHOLE, WHOLE],
            ),
            (
                ipv6_frame(CLIENT, 17, &udp(5353, 5353, &mdns)),
                [WHOLE, WHOLE],
            ),
            (
                ipv6_frame(CLIENT, 17, &udp(5353, 40_000, &mdns)),
                [WHOLE, WHOLE],
            ),
            (ipv6_frame(CLIENT, 17, &udp(5354, 40_000, &mdns)), [0, 0]),
        ];
        for (i, (pkt, [wifi, uplink])) in cases.iter().enumerate() {
            assert_eq!(run(&prog, pkt, 21), *wifi, "case {i} on a Wi-Fi port");
            assert_eq!(run(&prog, pkt, 7), *uplink, "case {i} on the uplink");
            assert_eq!(run(&prog, pkt, 99), 0, "case {i} elsewhere");
        }
        // Tagged, in the data or taken off: whatever it carries.
        let mut tagged = arp_frame(CLIENT, CLIENT, [0; 4], 1);
        tagged.splice(12..12, [0x81, 0, 0, 0]);
        assert_eq!(
            (run(&prog, &tagged, 21), run(&prog, &tagged, 7)),
            (SHORT, 0)
        );
        let ns = ipv6_frame(CLIENT, 58, &[135, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(run_tagged(&prog, &ns, 21, true), SHORT);
        // Behind an extension header, whole.
        let (nh, payload) = behind(&[(0, 0)], 58, &ra_body(0, &[]));
        assert_eq!(run(&prog, &ipv6_frame(CLIENT, nh, &payload), 21), WHOLE);
        // Any fragment of a datagram, its headers; no TCP fragment.
        let mut fragment = ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(5000, 53, &[]));
        fragment[20] = 0x01;
        assert_eq!(run(&prog, &fragment, 10), SHORT);
        fragment[20] = 0x20;
        assert_eq!(run(&prog, &fragment, 10), SHORT);
        // A datagram cut before its ports.
        let cut = ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &[0xc3]);
        assert_eq!(run(&prog, &cut, 10), SHORT);
        // mDNS whole from its first fragment, then only headers.
        let mut mdns_first = ipv4_frame(CLIENT, [192, 0, 2, 10], 17, &udp(5353, 5353, &mdns));
        mdns_first[20] = 0x20;
        assert_eq!(run(&prog, &mdns_first, 10), WHOLE);
        mdns_first[21] = 0x10;
        assert_eq!(run(&prog, &mdns_first, 10), SHORT);
        let mut first = ipv4_frame(CLIENT, [192, 0, 2, 10], 6, &tcp(0x02));
        first[20] = 0x20;
        assert_eq!(run(&prog, &first, 10), 0);
        // ICMPv6 whose type tc cannot read: cut short, or of type 0.
        assert_eq!(run(&prog, &ipv6_frame(CLIENT, 58, &[134, 0]), 10), SHORT);
        assert_eq!(run(&prog, &ipv6_frame(CLIENT, 58, &[]), 10), SHORT);
        assert_eq!(run(&prog, &ipv6_frame(CLIENT, 58, &[0; 8]), 10), SHORT);
        // A header shorter than the program reads: dropped, as the kernel does.
        assert_eq!(
            run(&prog, &arp_frame(CLIENT, CLIENT, [0; 4], 1)[..13], 10),
            0
        );
    }

    #[test]
    fn as_many_ports_as_are_guarded_fit_the_jumps() {
        let many: Vec<Port> = (1..=MAX_PORTS as i32)
            .map(|i| Port {
                ifindex: i,
                name: format!("p{i}"),
                vlan: 42,
                wifi: true,
            })
            .collect();
        let arp = arp_frame(CLIENT, CLIENT, [0; 4], 1);
        let prog = program(&many);
        assert_eq!(run(&prog, &arp, 1), SHORT);
        assert_eq!(run(&prog, &arp, MAX_PORTS as u32), SHORT);
    }
}
