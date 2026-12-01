//! The wire format pinned: an instance of every message and every variant,
//! each field set (numbers too large for the next smaller type, each u8 above
//! 127 so that a widening to a varint shows), encoded and compared with
//! `golden/protocol-<PROTOCOL>.txt`, with the hash of a sample configuration
//! and the bytes the controller signs for it, which every end computes.
//! Bytes that differ while PROTOCOL did not fail the test, as does a variant
//! with no instance.
//!
//! After a change to the messages, bump [`PROTOCOL`] and write the new golden:
//!
//!   U6E_GOLDEN=write cargo test -p u6e-proto golden
//!
//! The write refuses to replace the golden of a protocol with other bytes.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::{env, fs};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::PROTOCOL;
use crate::config::{config_sha256, payload};
use crate::mac::hex;
use crate::msg::{
    AgentMsg, Band, BeaconMode, BeaconReport, Binding, Bss, CaptureChunk, CaptureFilter,
    CaptureMechanism, CaptureRequest, CaptureState, ClientFlows, Command, CommandKind,
    CommandResult, ConfigApplied, CpuUse, CtlMsg, Event, EventKind, FieldDelta, FilterProto, Flow,
    Flows, Guard, GuardConfig, HeardBss, Hello, Limit, LimitState, LimitStatus, LimitTarget,
    LinkReport, MdnsAddr, MdnsDevice, MdnsKey, MdnsOffer, MdnsQuery, Measure, MeasureReport,
    Measurement, Mechanism, PowerLimit, Radio, RadioApplied, RadioConfig, Rate, RateMode, RecDelta,
    Services, SignedConfig, Snapshot, SnapshotDelta, SpectrumFrame, SpeedTestReport, Station,
    StationAuth, StationCaps, Temp, Violation, Withdrawn,
};

const HOW: &str = "bump u6e_proto::PROTOCOL (pkg/u6e-proto/src/version.rs) and write the \
                   golden: U6E_GOLDEN=write cargo test -p u6e-proto golden";

/// Asserts that `values` hold every variant of `T`: their indices run from 0
/// with none left out, and the next index is no variant at all.
fn assert_every_variant<T: Serialize + DeserializeOwned>(what: &str, values: &[T]) {
    // Every enum here has fewer than 128 variants: the index is one byte.
    let seen: BTreeSet<u8> = values
        .iter()
        .map(|v| postcard::to_stdvec(v).unwrap()[0])
        .collect();
    let n = u8::try_from(seen.len()).unwrap();
    assert!(
        seen.iter().copied().eq(0..n),
        "{what}: a variant has no instance in `samples`, which holds {seen:?}"
    );
    assert_eq!(
        postcard::from_bytes::<T>(&[n]).err(),
        Some(postcard::Error::SerdeDeCustom),
        "{what}: variant {n} has no instance in `samples`"
    );
}

fn station(last: u8, mode: RateMode) -> Station {
    Station {
        mac: [0x02, 0, 0, 0, 0, last],
        bss: 300,
        signal: -54,
        signal_avg: -57,
        rx_bytes: 1 << 33,
        tx_bytes: (1 << 34) + 1,
        rx_packets: (1 << 35) + 2,
        tx_packets: (1 << 36) + 3,
        tx_retries: 70_001,
        tx_failed: 70_002,
        tx_rate_kbps: 1_201_000,
        rx_rate_kbps: 864_700,
        tx_mcs: 200,
        rx_mcs: 201,
        tx_mode: mode,
        rx_mode: RateMode::Vht,
        tx_nss: 202,
        rx_nss: 203,
        tx_airtime_us: (1 << 37) + 4,
        rx_airtime_us: (1 << 38) + 5,
        inactive_ms: 70_003,
        connected_s: 70_004,
        vlan: 4094,
    }
}

/// An 802.1X client's authentication, its identity past 127 bytes so that
/// its length takes two bytes of varint.
fn station_auth() -> StationAuth {
    StationAuth {
        akm: 0x000f_ac05,
        auth_alg: 300,
        authorized: true,
        identity: format!("host/{}", "a".repeat(130)),
        eap_method: 200,
        reauth_s: 70_011,
    }
}

fn station_caps() -> StationCaps {
    StationCaps {
        mode: RateMode::Vht,
        nss: 200,
        mcs: 201,
        width_mhz: 300,
    }
}

fn bss(ifname: &str, phy: &str) -> Bss {
    Bss {
        ifname: ifname.into(),
        bssid: [0x02, 0, 0, 0, 0x10, 0x01],
        ssid: "ssid-a".into(),
        phy: phy.into(),
        vlan: 300,
    }
}

fn radio(phy: &str, band: Band) -> Radio {
    Radio {
        phy: phy.into(),
        band,
        channel: 300,
        width_mhz: 320,
        txpower_mbm: -70_000,
        noise_dbm: -95,
        active_ms: 1 << 33,
        busy_ms: (1 << 33) + 1,
        rx_ms: (1 << 33) + 2,
        tx_ms: (1 << 33) + 3,
        up: true,
        max_txpower_dbm: -100,
    }
}

/// Messages, each with its name in the golden.
type Named<T> = Vec<(&'static str, T)>;

/// One of every message of each end, by name.
struct Samples {
    agent: Named<AgentMsg>,
    ctl: Named<CtlMsg>,
}

/// A configuration of every radio, each text past 127 bytes so that its
/// length takes two bytes of varint, each power negative.
fn radio_configs() -> Vec<RadioConfig> {
    [Band::B24, Band::B5, Band::B6]
        .into_iter()
        .map(|radio| RadioConfig {
            radio,
            text: format!("interface=wlan0\n{}\n", "#".repeat(130)),
            txpower_dbm: -100,
        })
        .collect()
}

/// A signed configuration, its signature a fixed stand-in (the golden pins
/// the layout; `config` tests the signing).
fn signed_config() -> SignedConfig {
    SignedConfig {
        ap: "ap1".into(),
        seq: (1 << 42) + 2,
        not_after: (1 << 42) + 3,
        sha256: [0x82; 32],
        radios: radio_configs(),
        signature: (0..64).map(|i| 0x80 + i).collect(),
    }
}

fn config_applied() -> ConfigApplied {
    let mechanisms = [
        Mechanism::Unchanged,
        Mechanism::InPlace,
        Mechanism::ChannelSwitch,
        Mechanism::Power,
        Mechanism::Restart,
    ];
    ConfigApplied {
        sha256: [0x80; 32],
        ok: true,
        radios: mechanisms
            .into_iter()
            .map(|mechanism| RadioApplied {
                radio: Band::B6,
                mechanism,
            })
            .collect(),
        detail: "wlan6: OK".into(),
    }
}

/// A static binding and a leased one.
fn bindings() -> Vec<Binding> {
    let mac = [0x02, 0, 0, 0, 0, 1];
    vec![
        Binding {
            mac,
            ip: Ipv4Addr::new(192, 0, 2, 1),
            expires_ms: None,
        },
        Binding {
            mac,
            ip: Ipv4Addr::new(192, 0, 2, 2),
            expires_ms: Some(1 << 41),
        },
    ]
}

fn violation(guard: Guard) -> Violation {
    Violation {
        guard,
        mac: [0x02, 0, 0, 0, 0, 1],
        ifname: "wlan5.300".into(),
        vlan: 300,
        ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))),
        detail: "192.0.2.3 is not bound to 02:00:00:00:00:01".into(),
        dropped: true,
        repeats: 70_009,
    }
}

fn samples() -> Samples {
    let snapshot = Snapshot {
        seq: 1 << 40,
        uptime_s: 70_005,
        load_milli: 70_006,
        mem_avail_kb: 70_007,
        nss_load_pct: 204,
        temps: vec![Temp {
            zone: "cpu".into(),
            milli_c: -70_008,
        }],
        radios: vec![
            radio("phy0", Band::B24),
            radio("phy1", Band::B5),
            radio("phy2", Band::B6),
        ],
        bsss: vec![bss("wlan0", "phy0"), bss("wlan1", "phy1")],
        stations: [RateMode::Legacy, RateMode::Ht, RateMode::Vht, RateMode::He]
            .into_iter()
            .zip(1..)
            .map(|(m, last)| station(last, m))
            .collect(),
        config_sha256: Some([0x81; 32]),
        clock_synced: true,
        power_limits: vec![PowerLimit {
            band: Band::B6,
            first: 300,
            last: 301,
            dbm: -100,
        }],
        auth: vec![([0x02, 0, 0, 0, 0, 1], station_auth())],
        caps: vec![([0x02, 0, 0, 0, 0, 1], station_caps())],
        offload_held: true,
    };
    let rec = |idx| RecDelta {
        idx,
        mask: 0x8000_0001,
        vals: vec![i64::MIN, -1, 1, i64::MAX],
    };
    let delta = SnapshotDelta {
        seq: (1 << 40) + 1,
        base: 1 << 40,
        scalars: FieldDelta {
            mask: 0x8000_0003,
            vals: vec![-70_000, 70_000],
        },
        radios: vec![rec(300)],
        stations: vec![rec(301)],
        removed: vec![[0x02, 0, 0, 0, 0, 9]],
        added: vec![station(10, RateMode::He)],
        bsss: Some(vec![bss("wlan2", "phy2")]),
        auth: vec![([0x02, 0, 0, 0, 0, 10], station_auth())],
        caps: vec![([0x02, 0, 0, 0, 0, 10], station_caps())],
    };
    let mac = [0x02, 0, 0, 0, 0, 1];
    let phy = || "phy1".to_owned();
    let mut events = vec![
        ("Assoc", EventKind::Assoc { mac, bss: 300 }),
        ("Disassoc", EventKind::Disassoc { mac, bss: 300 }),
        ("EapStart", EventKind::EapStart { mac, bss: 300 }),
        ("EapOk", EventKind::EapOk { mac, bss: 300 }),
        ("EapFail", EventKind::EapFail { mac, bss: 300 }),
        (
            "EapTimeout",
            EventKind::EapTimeout {
                mac,
                bss: 300,
                server: true,
            },
        ),
        ("PskMismatch", EventKind::PskMismatch { mac, bss: 300 }),
        ("RadioUp", EventKind::RadioUp { phy: phy() }),
        ("RadioDown", EventKind::RadioDown { phy: phy() }),
        ("FwCrash", EventKind::FwCrash { phy: phy() }),
        (
            "GuardViolationArp",
            EventKind::GuardViolation(violation(Guard::Arp)),
        ),
        (
            "GuardViolationDhcp",
            EventKind::GuardViolation(violation(Guard::Dhcp)),
        ),
        (
            "GuardViolationRa",
            EventKind::GuardViolation(violation(Guard::Ra)),
        ),
        (
            "GuardViolationSource",
            EventKind::GuardViolation(violation(Guard::Source)),
        ),
        (
            "GuardViolationTag",
            EventKind::GuardViolation(violation(Guard::Tag)),
        ),
        (
            "BtmQuery",
            EventKind::BtmQuery {
                mac,
                bss: 300,
                reason: 200,
            },
        ),
        (
            "BtmResponseAccept",
            EventKind::BtmResponse {
                mac,
                bss: 300,
                status: 0,
                target: Some([0x02, 0, 0, 0, 0x10, 0xff]),
            },
        ),
        (
            "BtmResponseReject",
            EventKind::BtmResponse {
                mac,
                bss: 300,
                status: 200,
                target: None,
            },
        ),
    ];
    let measured = |report| {
        EventKind::Measured(Measurement {
            id: 1 << 42,
            mac,
            bss: 300,
            report,
        })
    };
    for (name, mode, ssid) in [
        ("MeasuredBeaconPassive", BeaconMode::Passive, None),
        ("MeasuredBeaconActive", BeaconMode::Active, Some("ssid-a")),
        ("MeasuredBeaconTable", BeaconMode::Table, Some("")),
    ] {
        let heard = HeardBss {
            bssid: [0x02, 0, 0, 0, 0x30, 0xff],
            op_class: 200,
            channel: 201,
            rcpi: 202,
            rsni: 255,
            ssid: ssid.map(str::to_owned),
        };
        let report = BeaconReport {
            mode,
            heard: vec![heard.clone(), heard],
            more: 300,
            unreadable: 301,
            declined: 200,
            last: true,
        };
        events.push((name, measured(MeasureReport::Beacon(report))));
    }
    let link = LinkReport {
        tx_power_dbm: -100,
        link_margin_db: -101,
        rcpi: 200,
        rsni: 201,
    };
    events.push(("MeasuredLink", measured(MeasureReport::Link(link))));
    events.push(("MeasuredNoAnswer", measured(MeasureReport::NoAnswer)));
    let mut agent = vec![
        (
            "Hello",
            AgentMsg::Hello(Hello {
                ap: "ap1".into(),
                manifest: "image: test\nhostapd: 2.11".into(),
                kernel: "6.12.57".into(),
                hostapd: "2.11".into(),
                agent: "1.0.0".into(),
            }),
        ),
        ("Key", AgentMsg::Key(snapshot)),
        ("Delta", AgentMsg::Delta(delta)),
        ("Pong", AgentMsg::Pong(1 << 50)),
    ];
    for (name, kind) in events {
        let at_ms = 1 << 41;
        agent.push((name, AgentMsg::Event(Event { at_ms, kind })));
    }
    agent.push(("Flows", AgentMsg::Flows(flows())));
    agent.push((
        "Result",
        AgentMsg::Result(CommandResult {
            id: 1 << 42,
            ok: true,
            detail: "OK".into(),
        }),
    ));
    agent.push((
        "Spectrum",
        AgentMsg::Spectrum(SpectrumFrame {
            radio: "radio5".into(),
            at_ms: 1 << 41,
            center_mhz: 60_003,
            width_mhz: 320,
            first_mhz_x10: 70_012,
            step_khz: 70_013,
            bins: vec![-128, -95, 0, 127],
            noise_dbm: -96,
        }),
    ));
    agent.push((
        "SpectrumState",
        AgentMsg::SpectrumState {
            radio: "radio5".into(),
            running: true,
            reason: "started".into(),
        },
    ));
    agent.push(("ConfigApplied", AgentMsg::ConfigApplied(config_applied())));
    agent.push(("Bindings", AgentMsg::Bindings(bindings())));
    agent.push((
        "GuardDrops",
        AgentMsg::GuardDrops(vec![(Guard::Arp, 1 << 40), (Guard::Tag, 70_010)]),
    ));
    let limit_state = |target, status| LimitState {
        target,
        status,
        detail: "on wlan5 and lan".into(),
        down_bytes: 1 << 40,
        up_bytes: (1 << 40) + 1,
    };
    agent.push((
        "Limits",
        AgentMsg::Limits(vec![
            limit_state(LimitTarget::Client(mac), LimitStatus::Enforced),
            limit_state(LimitTarget::Ssid("ssid-a".into()), LimitStatus::Waiting),
            limit_state(LimitTarget::Client(mac), LimitStatus::Refused),
            limit_state(LimitTarget::Client(mac), LimitStatus::NotEnforced),
        ]),
    ));
    agent.push((
        "CaptureChunk",
        AgentMsg::CaptureChunk(CaptureChunk {
            id: 1 << 42,
            seq: (1 << 40) + 2,
            data: vec![0x0a, 0x0d, 0x0d, 0x0a, 200],
        }),
    ));
    for (name, mechanism) in [
        ("CaptureMirror", Some(CaptureMechanism::Mirror)),
        ("CaptureOffOffload", Some(CaptureMechanism::OffOffload)),
        ("CaptureRefused", None),
    ] {
        let state = CaptureState {
            id: 1 << 42,
            running: mechanism.is_some(),
            mechanism,
            bytes: (1 << 33) + 1,
            packets: (1 << 33) + 2,
            dropped: 70_014,
            reason: "started".into(),
        };
        agent.push((name, AgentMsg::Capture(state)));
    }
    agent.push(("Services", AgentMsg::Services(services())));
    agent.push(("SpeedTestOpen", AgentMsg::SpeedTestOpen { id: 1 << 42 }));
    agent.push((
        "SpeedTestReport",
        AgentMsg::SpeedTestReport(SpeedTestReport {
            id: 1 << 42,
            down_bytes: (1 << 33) + 3,
            down_us: (1 << 34) + 4,
            cpu_down: CpuUse {
                busy_permille: 60_016,
                thread_permille: 60_017,
            },
            cpu_up: CpuUse {
                busy_permille: 1000,
                thread_permille: 200,
            },
        }),
    ));
    let mut ctl = vec![
        ("SetTick", CtlMsg::SetTick { secs: 300 }),
        ("WantKey", CtlMsg::WantKey),
        ("Ping", CtlMsg::Ping(1 << 50)),
        ("WantFlows", CtlMsg::WantFlows { full: true }),
        ("FlowCadence", CtlMsg::FlowCadence { secs: 300 }),
    ];
    let target_bssid = [0x02, 0, 0, 0, 0x20, 0x01];
    let commands = [
        ("Kick", CommandKind::Kick { mac }),
        ("Block", CommandKind::Block { mac }),
        ("Unblock", CommandKind::Unblock { mac }),
        (
            "Steer",
            CommandKind::Steer {
                mac,
                target_bssid,
                force: true,
            },
        ),
        (
            "SyncBlocks",
            CommandKind::SyncBlocks {
                macs: vec![mac, target_bssid],
            },
        ),
        (
            "ChannelSwitch",
            CommandKind::ChannelSwitch {
                radio: Band::B6,
                channel: 300,
                width_mhz: 320,
                center1: 301,
            },
        ),
        (
            "TxPower",
            CommandKind::TxPower {
                radio: Band::B5,
                dbm: -100,
            },
        ),
        (
            "SyncLimits",
            CommandKind::SyncLimits {
                limits: vec![
                    Limit {
                        target: LimitTarget::Client(mac),
                        rate: Rate {
                            down_kbit: Some(2_000_000),
                            up_kbit: None,
                        },
                    },
                    Limit {
                        target: LimitTarget::Ssid("ssid-a".into()),
                        rate: Rate {
                            down_kbit: None,
                            up_kbit: Some(70_015),
                        },
                    },
                ],
            },
        ),
        (
            "SpeedTest",
            CommandKind::SpeedTest {
                secs: 200,
                max_bytes: (1 << 33) + 5,
            },
        ),
        (
            "MeasureBeaconPassive",
            CommandKind::Measure {
                mac,
                measure: Measure::Beacon(BeaconMode::Passive),
            },
        ),
        (
            "MeasureBeaconActive",
            CommandKind::Measure {
                mac,
                measure: Measure::Beacon(BeaconMode::Active),
            },
        ),
        (
            "MeasureBeaconTable",
            CommandKind::Measure {
                mac,
                measure: Measure::Beacon(BeaconMode::Table),
            },
        ),
        (
            "MeasureLink",
            CommandKind::Measure {
                mac,
                measure: Measure::Link,
            },
        ),
    ];
    for (name, kind) in commands {
        ctl.push((name, CtlMsg::Command(Command { id: 1 << 42, kind })));
    }
    let radio = || "radio5".to_owned();
    ctl.push(("SpectrumStart", CtlMsg::SpectrumStart { radio: radio() }));
    ctl.push(("SpectrumStop", CtlMsg::SpectrumStop { radio: radio() }));
    ctl.push(("ApplyConfig", CtlMsg::ApplyConfig(signed_config())));
    ctl.push((
        "Guards",
        CtlMsg::Guards(GuardConfig {
            enforce: vec![300, 4094],
            statics: bindings(),
            dhcp_servers: vec![Ipv4Addr::new(192, 0, 2, 53)],
            dhcp_relays: vec![Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(198, 51, 100, 2)],
        }),
    ));
    ctl.push(("SeedBindings", CtlMsg::SeedBindings(bindings())));
    let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x300));
    for (name, proto, port, host) in [
        ("CaptureStartTcp", FilterProto::Tcp, Some(60_003), Some(v6)),
        ("CaptureStartUdp", FilterProto::Udp, None, None),
        ("CaptureStartIcmp", FilterProto::Icmp, None, None),
        (
            "CaptureStartArp",
            FilterProto::Arp,
            None,
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200))),
        ),
    ] {
        let request = CaptureRequest {
            id: 1 << 42,
            mac,
            secs: 600,
            max_bytes: 50_000_000,
            snaplen: 65_535,
            filter: CaptureFilter {
                proto: Some(proto),
                port,
                host,
            },
        };
        ctl.push((name, CtlMsg::CaptureStart(request)));
    }
    ctl.push(("CaptureStop", CtlMsg::CaptureStop { id: 1 << 42 }));
    ctl.push((
        "CaptureAck",
        CtlMsg::CaptureAck {
            id: 1 << 42,
            seq: (1 << 40) + 2,
        },
    ));
    Samples { agent, ctl }
}

/// A client's flows, one of each address family.
fn flows() -> Flows {
    let flow = |src: IpAddr, dst: IpAddr| Flow {
        proto: 200,
        src,
        sport: 60_001,
        dst,
        dport: 60_002,
        tx_bytes: 1 << 33,
        rx_bytes: (1 << 34) + 1,
        tx_packets: (1 << 35) + 2,
        rx_packets: (1 << 36) + 3,
        offloaded: true,
        age_s: 70_009,
        client_is_src: true,
    };
    let v4 = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    let v6 = |last| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last));
    Flows {
        seq: (1 << 40) + 2,
        complete: true,
        clients: vec![ClientFlows {
            mac: [0x02, 0, 0, 0, 0, 1],
            conns: 70_010,
            offloaded: 70_011,
            tx_bytes: (1 << 37) + 4,
            rx_bytes: (1 << 38) + 5,
            tx_packets: (1 << 39) + 6,
            rx_packets: (1 << 40) + 7,
            top: vec![flow(v4(10), v4(200)), flow(v6(0x10), v6(0x200))],
        }],
    }
}

fn services() -> Services {
    let mac = [0x02, 0, 0, 0, 0, 0xc1];
    let other = [0x02, 0, 0, 0, 0, 0xc2];
    Services {
        full: true,
        now_ms: (1 << 40) + 1,
        devices: vec![MdnsDevice {
            mac,
            port: "wlan5.300".into(),
            vlan: 300,
            wifi: true,
            host: "Device-1.local".into(),
            addrs: vec![
                MdnsAddr {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)),
                    ttl_s: 70_026,
                    at_ms: (1 << 33) + 7,
                },
                MdnsAddr {
                    ip: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0xc1)),
                    ttl_s: 0,
                    at_ms: (1 << 33) + 8,
                },
            ],
            first_ms: 1 << 33,
            last_ms: (1 << 33) + 1,
            queries: 70_016,
            responses: 70_017,
        }],
        offers: [Withdrawn::Goodbye, Withdrawn::Unanswered]
            .into_iter()
            .map(|w| MdnsOffer {
                mac,
                instance: "Device 1._airplay._tcp.local".into(),
                service: "_airplay._tcp.local".into(),
                target: "Device-1.local".into(),
                port: 60_003,
                txt: vec![("model".into(), "Model1,1".into())],
                first_ms: (1 << 33) + 6,
                ttl_s: 70_018,
                announced_ms: (1 << 33) + 2,
                withdrawn: Some(w),
                answered: 70_019,
                missed: 70_020,
                missed_in_row: 300,
                answered_ms: Some((1 << 33) + 3),
                missed_ms: None,
                missed_by: Some(other),
            })
            .collect(),
        queries: vec![MdnsQuery {
            mac: other,
            name: "_airplay._tcp.local".into(),
            qtype: 300,
            unicast: true,
            count: 70_021,
            last_ms: (1 << 33) + 4,
            answered_by: vec![mac],
            missed_by: vec![mac, other],
            known: vec![],
            unlisted: 300,
            unanswered: 70_022,
        }],
        gone: vec![
            MdnsKey::Device(other),
            MdnsKey::Offer(other, "Device 2._raop._tcp.local".into()),
            MdnsKey::Query(other, "_raop._tcp.local".into(), 300),
        ],
        packets: (1 << 33) + 5,
        malformed: 70_023,
        evicted: 70_024,
        limited: 70_025,
    }
}

/// The golden text: one `<name> <hex>` line per message, then the hash of
/// the sample configuration and the bytes the controller signs for it, which
/// every end must compute alike too.
fn render() -> String {
    fn lines<T: Serialize>(named: &Named<T>) -> impl Iterator<Item = String> + '_ {
        named
            .iter()
            .map(|(n, m)| format!("{n} {}\n", hex(&postcard::to_stdvec(m).unwrap())))
    }
    let s = samples();
    let sha256 = config_sha256(&radio_configs());
    let hash = format!("ConfigSha256 {}\n", hex(&sha256));
    let signed = payload(PROTOCOL, "ap1", (1 << 42) + 2, (1 << 42) + 3, &sha256);
    let signed = format!("SignedPayload {}\n", hex(&signed));
    lines(&s.agent)
        .chain(lines(&s.ctl))
        .chain([hash, signed])
        .collect()
}

fn path(protocol: u16) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("golden/protocol-{protocol}.txt"))
}

#[test]
fn every_variant_has_an_instance() {
    fn values<T>(named: Named<T>) -> Vec<T> {
        named.into_iter().map(|(_, m)| m).collect()
    }
    let s = samples();
    let (agent, ctl) = (values(s.agent), values(s.ctl));
    let mut events = Vec::new();
    let (mut bands, mut modes, mut addrs) = (Vec::new(), Vec::new(), Vec::new());
    let mut mechanisms = Vec::new();
    let mut guards = Vec::new();
    let (mut targets, mut statuses, mut captures) = (Vec::new(), Vec::new(), Vec::new());
    let (mut keys, mut withdrawals) = (Vec::new(), Vec::new());
    let (mut beacon_modes, mut reports) = (Vec::new(), Vec::new());
    for m in &agent {
        match m {
            AgentMsg::Services(s) => {
                keys.extend(s.gone.iter().cloned());
                withdrawals.extend(s.offers.iter().filter_map(|o| o.withdrawn));
            }
            AgentMsg::Limits(l) => {
                targets.extend(l.iter().map(|s| s.target.clone()));
                statuses.extend(l.iter().map(|s| s.status));
            }
            AgentMsg::Capture(c) => captures.extend(c.mechanism),
            AgentMsg::Event(e) => {
                match &e.kind {
                    EventKind::GuardViolation(v) => guards.push(v.guard),
                    EventKind::Measured(m) => {
                        if let MeasureReport::Beacon(b) = &m.report {
                            beacon_modes.push(b.mode);
                        }
                        reports.push(m.report.clone());
                    }
                    _ => {}
                }
                events.push(e.kind.clone());
            }
            AgentMsg::Key(s) => {
                bands.extend(s.radios.iter().map(|r| r.band));
                modes.extend(s.stations.iter().map(|st| st.tx_mode));
            }
            AgentMsg::Flows(f) => {
                let flows = f.clients.iter().flat_map(|c| &c.top);
                addrs.extend(flows.flat_map(|f| [f.src, f.dst]));
            }
            AgentMsg::ConfigApplied(c) => mechanisms.extend(c.radios.iter().map(|r| r.mechanism)),
            _ => {}
        }
    }
    let commands: Vec<CommandKind> = ctl
        .iter()
        .filter_map(|m| match m {
            CtlMsg::Command(c) => Some(c.kind.clone()),
            _ => None,
        })
        .collect();
    assert_every_variant("AgentMsg", &agent);
    assert_every_variant("CtlMsg", &ctl);
    assert_every_variant("EventKind", &events);
    assert_every_variant("Band", &bands);
    assert_every_variant("RateMode", &modes);
    assert_every_variant("IpAddr", &addrs);
    assert_every_variant("CommandKind", &commands);
    let measures: Vec<Measure> = commands
        .iter()
        .filter_map(|c| match c {
            CommandKind::Measure { measure, .. } => Some(*measure),
            _ => None,
        })
        .collect();
    assert_every_variant("Measure", &measures);
    assert_every_variant("BeaconMode", &beacon_modes);
    assert_every_variant("MeasureReport", &reports);
    assert_every_variant("Mechanism", &mechanisms);
    assert_every_variant("Guard", &guards);
    let protos: Vec<FilterProto> = ctl
        .iter()
        .filter_map(|m| match m {
            CtlMsg::CaptureStart(r) => r.filter.proto,
            _ => None,
        })
        .collect();
    assert_every_variant("LimitTarget", &targets);
    assert_every_variant("LimitStatus", &statuses);
    assert_every_variant("CaptureMechanism", &captures);
    assert_every_variant("FilterProto", &protos);
    assert_every_variant("MdnsKey", &keys);
    assert_every_variant("Withdrawn", &withdrawals);
}

#[test]
fn golden_matches_the_wire_format() {
    let now = render();
    let golden = fs::read_to_string(path(PROTOCOL)).ok();
    if env::var_os("U6E_GOLDEN").is_some_and(|v| v == "write") {
        assert!(
            golden.as_ref().is_none_or(|g| *g == now),
            "protocol {PROTOCOL} already has a golden with other bytes: bump \
             u6e_proto::PROTOCOL first"
        );
        fs::write(path(PROTOCOL), &now).unwrap();
        return;
    }
    let Some(golden) = golden else {
        panic!(
            "no golden for protocol {PROTOCOL}: write it with U6E_GOLDEN=write cargo test -p u6e-proto golden"
        );
    };
    let changed: Vec<&str> = now
        .lines()
        .filter(|l| !golden.lines().any(|g| g == *l))
        .map(|l| l.split(' ').next().unwrap_or(l))
        .collect();
    assert!(
        now == golden,
        "the wire format changed (messages {changed:?}): {HOW}"
    );
}
