//! What an agent sends that a person reads (its image's manifest, SSIDs,
//! interface and radio names, identities, guards' details, hostapd's
//! answers, the names mDNS carries), cleaned of control and Unicode format
//! characters (`u6e_proto::text`) before it reaches the state, so no AP, and
//! no client through one, can reorder or hide text in the UI.

use u6e_proto::msg::{
    AgentMsg, Bss, EventKind, Hello, MdnsKey, MeasureReport, Services, Snapshot, StationAuth,
};
use u6e_proto::text::{clean_in_place as clean, clean_lines};

/// Cleans every string of `msg` a person reads.
pub fn agent_msg(msg: &mut AgentMsg) {
    match msg {
        AgentMsg::Hello(h) => hello(h),
        AgentMsg::Key(s) => snapshot(s),
        AgentMsg::Delta(d) => {
            d.bsss.iter_mut().flatten().for_each(bss);
            d.auth.iter_mut().for_each(|(_, a)| auth(a));
        }
        AgentMsg::Event(e) => match &mut e.kind {
            EventKind::RadioUp { phy }
            | EventKind::RadioDown { phy }
            | EventKind::FwCrash { phy } => clean(phy),
            EventKind::GuardViolation(v) => {
                clean(&mut v.ifname);
                clean(&mut v.detail);
            }
            EventKind::Measured(m) => {
                if let MeasureReport::Beacon(b) = &mut m.report {
                    b.heard.iter_mut().flat_map(|h| &mut h.ssid).for_each(clean);
                }
            }
            EventKind::Assoc { .. }
            | EventKind::Disassoc { .. }
            | EventKind::EapStart { .. }
            | EventKind::EapOk { .. }
            | EventKind::EapFail { .. }
            | EventKind::EapTimeout { .. }
            | EventKind::PskMismatch { .. }
            | EventKind::BtmQuery { .. }
            | EventKind::BtmResponse { .. } => {}
        },
        AgentMsg::Result(r) => clean(&mut r.detail),
        AgentMsg::Spectrum(f) => clean(&mut f.radio),
        AgentMsg::SpectrumState { radio, reason, .. } => {
            clean(radio);
            clean(reason);
        }
        AgentMsg::ConfigApplied(c) => clean(&mut c.detail),
        AgentMsg::Services(s) => services(s),
        // An SSID there is the controller's own, given back to be found by.
        AgentMsg::Limits(l) => l.iter_mut().for_each(|s| clean(&mut s.detail)),
        AgentMsg::Capture(c) => clean(&mut c.reason),
        AgentMsg::Pong(_)
        | AgentMsg::Flows(_)
        | AgentMsg::Bindings(_)
        | AgentMsg::GuardDrops(_)
        | AgentMsg::CaptureChunk(_)
        | AgentMsg::SpeedTestOpen { .. }
        | AgentMsg::SpeedTestReport(_) => {}
    }
}

/// Cleans the names a read of mDNS carries.
fn services(s: &mut Services) {
    for d in &mut s.devices {
        clean(&mut d.port);
        clean(&mut d.host);
    }
    for o in &mut s.offers {
        for t in [&mut o.instance, &mut o.service, &mut o.target] {
            clean(t);
        }
        for (k, v) in &mut o.txt {
            clean(k);
            clean(v);
        }
    }
    s.queries.iter_mut().for_each(|q| clean(&mut q.name));
    for k in &mut s.gone {
        match k {
            MdnsKey::Offer(_, name) | MdnsKey::Query(_, name, _) => clean(name),
            MdnsKey::Device(_) => {}
        }
    }
}

/// Cleans what an agent says it runs.
pub fn hello(h: &mut Hello) {
    for s in [&mut h.ap, &mut h.kernel, &mut h.hostapd, &mut h.agent] {
        clean(s);
    }
    clean_lines(&mut h.manifest);
}

fn snapshot(s: &mut Snapshot) {
    s.temps.iter_mut().for_each(|t| clean(&mut t.zone));
    s.radios.iter_mut().for_each(|r| clean(&mut r.phy));
    s.bsss.iter_mut().for_each(bss);
    s.auth.iter_mut().for_each(|(_, a)| auth(a));
}

fn bss(b: &mut Bss) {
    clean(&mut b.ifname);
    clean(&mut b.ssid);
    clean(&mut b.phy);
}

fn auth(a: &mut StationAuth) {
    clean(&mut a.identity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use u6e_proto::msg::{Event, Guard, Violation};

    #[test]
    fn what_limits_captures_and_reports_say_is_cleaned() {
        use u6e_proto::msg::{
            BeaconMode, BeaconReport, CaptureState, HeardBss, LimitState, LimitStatus, LimitTarget,
            Measurement,
        };
        let mac = [2, 0, 0, 0, 0, 1];
        let dirty = || "a\u{202e}b\u{7}".to_owned();
        let mut msgs = [
            AgentMsg::Limits(vec![LimitState {
                target: LimitTarget::Client(mac),
                status: LimitStatus::Refused,
                detail: dirty(),
                down_bytes: 0,
                up_bytes: 0,
            }]),
            AgentMsg::Capture(CaptureState {
                id: 1,
                running: false,
                mechanism: None,
                bytes: 0,
                packets: 0,
                dropped: 0,
                reason: dirty(),
            }),
            AgentMsg::Event(Event {
                at_ms: 0,
                kind: EventKind::Measured(Measurement {
                    id: 1,
                    mac,
                    bss: 0,
                    report: MeasureReport::Beacon(BeaconReport {
                        mode: BeaconMode::Table,
                        heard: vec![HeardBss {
                            bssid: mac,
                            op_class: 81,
                            channel: 1,
                            rcpi: 0,
                            rsni: 0,
                            ssid: Some(dirty()),
                        }],
                        more: 0,
                        unreadable: 0,
                        declined: 0,
                        last: true,
                    }),
                }),
            }),
        ];
        for m in &mut msgs {
            agent_msg(m);
            let shown = format!("{m:?}");
            assert!(shown.contains("\"ab\""), "{shown}");
        }
    }

    #[test]
    fn the_names_mdns_carries_are_cleaned() {
        use u6e_proto::msg::{MdnsDevice, MdnsOffer, MdnsQuery};
        let dirty = || "Living\u{202e} Room\u{7}".to_owned();
        let mut msg = AgentMsg::Services(Services {
            devices: vec![MdnsDevice {
                mac: [2, 0, 0, 0, 0, 1],
                port: dirty(),
                vlan: 1,
                wifi: true,
                host: dirty(),
                addrs: vec![],
                first_ms: 0,
                last_ms: 0,
                queries: 0,
                responses: 0,
            }],
            offers: vec![MdnsOffer {
                mac: [2, 0, 0, 0, 0, 1],
                instance: dirty(),
                service: dirty(),
                target: dirty(),
                port: 1,
                txt: vec![(dirty(), dirty())],
                first_ms: 0,
                ttl_s: 1,
                announced_ms: 0,
                withdrawn: None,
                answered: 0,
                missed: 0,
                missed_in_row: 0,
                answered_ms: None,
                missed_ms: None,
                missed_by: None,
            }],
            queries: vec![MdnsQuery {
                mac: [2, 0, 0, 0, 0, 1],
                name: dirty(),
                qtype: 12,
                unicast: false,
                count: 1,
                last_ms: 0,
                answered_by: vec![],
                missed_by: vec![],
                known: vec![],
                unlisted: 0,
                unanswered: 0,
            }],
            gone: vec![MdnsKey::Offer([2, 0, 0, 0, 0, 1], dirty())],
            ..Services::default()
        });
        agent_msg(&mut msg);
        let AgentMsg::Services(s) = msg else { panic!() };
        let d = &s.devices[0];
        let o = &s.offers[0];
        let all = [
            &d.port,
            &d.host,
            &o.instance,
            &o.service,
            &o.target,
            &o.txt[0].0,
            &o.txt[0].1,
            &s.queries[0].name,
        ];
        assert!(all.iter().all(|t| *t == "Living Room"), "{all:?}");
        assert_eq!(
            s.gone,
            [MdnsKey::Offer([2, 0, 0, 0, 0, 1], "Living Room".into())]
        );
    }

    #[test]
    fn what_a_person_reads_is_cleaned() {
        let mut hello = AgentMsg::Hello(Hello {
            ap: "ap1\u{202e}".into(),
            manifest: "image: x\u{200b}\nkernel: y".into(),
            kernel: "6.12".into(),
            hostapd: "2.11".into(),
            agent: "1.0".into(),
        });
        agent_msg(&mut hello);
        let AgentMsg::Hello(h) = hello else { panic!() };
        assert_eq!(
            (h.ap.as_str(), h.manifest.as_str()),
            ("ap1", "image: x\nkernel: y")
        );
        let v = Violation {
            guard: Guard::Arp,
            mac: [2, 0, 0, 0, 0, 1],
            ifname: "wlan5".into(),
            vlan: 10,
            ip: None,
            detail: "claims\u{2066} an\u{feff} address".into(),
            dropped: false,
            repeats: 0,
        };
        let mut ev = AgentMsg::Event(Event {
            at_ms: 0,
            kind: EventKind::GuardViolation(v),
        });
        agent_msg(&mut ev);
        let AgentMsg::Event(Event {
            kind: EventKind::GuardViolation(v),
            ..
        }) = ev
        else {
            panic!()
        };
        assert_eq!(v.detail, "claims an address");
    }
}
