use super::*;

/// A client is named by the DHCP server's device for it before its lease's
/// host name and its DNS name, and shows its addresses, lease and vendor.
#[test]
fn clients_are_named_by_their_leases() {
    let leases = exporter(
        "# TYPE kea_lease_expiry_timestamp_seconds gauge\n\
         kea_lease_expiry_timestamp_seconds{device=\"Kitchen tablet\",family=\"ipv4\",\
         hostname=\"tablet\",ip=\"192.0.2.10\",mac=\"02:00:00:00:00:01\",subnet_id=\"1\"} 4.1e+09\n\
         kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv4\",hostname=\"gone\",\
         ip=\"192.0.2.11\",mac=\"02:00:00:00:00:02\",subnet_id=\"1\"} 1e+09\n",
    );
    let dir = TestDir::new();
    let extra = format!("[leases]\nexporters = [\"{leases}\"]\n");
    let r = configured(Timing::default(), dir.path(), &extra);
    r.dns
        .names
        .lock()
        .unwrap()
        .insert("2001:db8::10".parse().unwrap(), "tab.lan.example".into());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let top = vec![flow("2001:db8::10", "2001:db8:1::1", 10, true)];
    a.send(&AgentMsg::Flows(flows(1, top, 1))).unwrap();
    wait_for("the lease and the DNS name", || {
        let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
        c.get("device").is_some() && c.get("dns").is_some()
    });
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    let keys = [
        "name",
        "device",
        "hostname",
        "dns",
        "dns_confirmed",
        "vendor",
        "addresses",
        "lease_expires",
    ];
    let identity: serde_json::Map<String, Value> = keys
        .iter()
        .map(|k| (k.to_string(), c[*k].clone()))
        .collect();
    assert_eq!(
        Value::Object(identity),
        json!({
            "name": "Kitchen tablet",
            "device": "Kitchen tablet",
            "hostname": "tablet",
            "dns": "tab.lan.example",
            "dns_confirmed": true,
            // A locally administered MAC, as the tests' are.
            "vendor": "Private address",
            // The leased address first, then what only the flows show.
            "addresses": ["192.0.2.10", "2001:db8::10"],
            "lease_expires": 4_100_000_000_000u64,
        })
    );
    let up = format!("wifi_leases_exporter_up{{exporter=\"{leases}\"}} 1");
    assert_eq!(metrics_of(&r, "wifi_leases_exporter_up"), [up]);
    // The expired lease is not counted.
    assert_eq!(
        metrics_of(&r, "wifi_leases_active "),
        ["wifi_leases_active 1"]
    );
    assert!(promtool_accepts(&body_of(r.c.metrics, "/metrics")));
}

/// After its first key frame an AP's client guards are seeded with the IPv4
/// leases and then given the mode the configuration sets; the seed goes
/// again when the leases change.
#[test]
fn the_guards_are_seeded_then_set_up() {
    let leases = exporter(
        "kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv4\",hostname=\"tablet\",\
         ip=\"192.0.2.10\",mac=\"02:00:00:00:00:01\",subnet_id=\"1\"} 4.1e+09\n\
         kea_lease_expiry_timestamp_seconds{device=\"\",family=\"ipv6\",hostname=\"tablet\",\
         ip=\"2001:db8::10\",mac=\"02:00:00:00:00:01\",subnet_id=\"2\"} 4.1e+09\n",
    );
    let dir = TestDir::new();
    let extra = format!(
        "[leases]\nexporters = [\"{leases}\"]\n[guards]\nenforce = [42]\n\
         static = [{{ mac = \"02:00:00:00:00:09\", ip = \"192.0.2.9\" }}]\n\
         dhcp_servers = [\"192.0.2.53\"]\ndhcp_relays = [\"192.0.2.2\"]\n"
    );
    let r = configured(Timing::default(), dir.path(), &extra);
    wait_for("the leases read", || {
        metrics_of(&r, "wifi_leases_active ") == ["wifi_leases_active 1"]
    });
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the guards' setup", || {
        a.hears_nothing(Duration::from_millis(100));
        a.guards.len() >= 2
    });
    let leased = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: Some(4_100_000_000_000),
    };
    let mode = GuardConfig {
        enforce: vec![42],
        statics: vec![Binding {
            mac: [2, 0, 0, 0, 0, 9],
            ip: "192.0.2.9".parse().unwrap(),
            expires_ms: None,
        }],
        dhcp_servers: vec!["192.0.2.53".parse().unwrap()],
        dhcp_relays: vec!["192.0.2.2".parse().unwrap()],
    };
    assert_eq!(
        a.guards[..2],
        [CtlMsg::SeedBindings(vec![leased]), CtlMsg::Guards(mode)]
    );
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["guards"], json!({"enforce": [42], "statics": 1}));
}

/// A controller that has read no lease yet (its exporter does not answer,
/// as after a restart with the DHCP nodes away) seeds no AP with an empty
/// table: the AP is given the mode alone.
#[test]
fn no_seed_before_the_leases_are_read() {
    // It hangs up on every read. A port let go of could be another test's by
    // the time it is read, and answer.
    let mute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = mute.local_addr().unwrap();
    thread::spawn(move || mute.incoming().for_each(drop));
    let dir = TestDir::new();
    let extra = format!("[leases]\nexporters = [\"{addr}\"]\n[guards]\nenforce = [42]\n");
    let r = configured(Timing::default(), dir.path(), &extra);
    wait_for("the failed read", || {
        metrics_of(&r, "wifi_leases_exporter_up")
            == [format!("wifi_leases_exporter_up{{exporter=\"{addr}\"}} 0")]
    });
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the mode", || {
        a.hears_nothing(Duration::from_millis(100));
        !a.guards.is_empty()
    });
    a.hears_nothing(Duration::from_millis(500));
    assert!(
        matches!(a.guards[..], [CtlMsg::Guards(_)]),
        "{:?}",
        a.guards
    );
}

/// Without the leases the guards are never told to enforce: a client that
/// roamed in would be unknown to its new AP.
#[test]
fn no_enforcing_without_the_leases() {
    let dir = TestDir::new();
    let extra = "[guards]\nenforce = [42]\n";
    let r = configured(Timing::default(), dir.path(), extra);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    wait_for("the mode", || {
        a.hears_nothing(Duration::from_millis(100));
        !a.guards.is_empty()
    });
    assert_eq!(a.guards, [CtlMsg::Guards(GuardConfig::default())]);
}

/// An AP's bindings show on its clients, and its guards' violations are
/// events and counted.
#[test]
fn violations_are_events_and_counted() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let bound = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: Some(4_100_000_000_000),
    };
    a.send(&AgentMsg::Bindings(vec![bound])).unwrap();
    a.send(&AgentMsg::GuardDrops(vec![
        (Guard::Arp, 7),
        (Guard::Tag, 1),
    ]))
    .unwrap();
    let v = Violation {
        guard: Guard::Arp,
        mac: MAC,
        ifname: "wlan5".into(),
        vlan: 42,
        ip: Some("192.0.2.66".parse().unwrap()),
        detail: "uses 192.0.2.66, bound to no client".into(),
        dropped: false,
        repeats: 2,
    };
    let at = now_ms();
    let ev = Event {
        at_ms: at,
        kind: EventKind::GuardViolation(v),
    };
    a.send(&AgentMsg::Event(ev)).unwrap();
    wait_for("the violation", || {
        let events = json_get(r.c.http, "/api/events");
        events
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "guard")
    });
    let events = json_get(r.c.http, "/api/events");
    let e = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "guard")
        .unwrap();
    assert_eq!(
        *e,
        json!({
            "ap": "ap1", "at": at, "kind": "guard", "guard": "arp",
            "mac": "02:00:00:00:00:01", "bss": "wlan5", "vlan": 42, "ip": "192.0.2.66",
            "detail": "uses 192.0.2.66, bound to no client", "dropped": false, "repeats": 2,
        })
    );
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    assert_eq!(
        c["bound"],
        json!([{"ip": "192.0.2.10", "expires": 4_100_000_000_000u64}])
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_violations_total{"),
        ["wifi_guard_violations_total{ap=\"ap1\",guard=\"arp\",vlan=\"42\"} 3"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_dropped_total{"),
        [
            "wifi_guard_dropped_total{ap=\"ap1\",guard=\"arp\"} 7",
            "wifi_guard_dropped_total{ap=\"ap1\",guard=\"tag\"} 1"
        ]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_bindings{"),
        ["wifi_guard_bindings{ap=\"ap1\"} 1"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_guard_sleep_proxy_total{"),
        [
            "wifi_guard_sleep_proxy_total{ap=\"ap1\"} 0",
            "wifi_guard_sleep_proxy_total{ap=\"ap2\"} 0"
        ]
    );
    assert!(promtool_accepts(&body_of(r.c.metrics, "/metrics")));
}

/// The live case: a speaker offering a sleep proxy answers for a laptop's
/// address while the laptop sleeps, still associated, and claims it in ARP.
/// The report is the proxy's, on the Events page and both timelines, and
/// counted apart from the violations.
#[test]
fn a_sleep_proxys_report_is_no_violation() {
    const SPEAKER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0e];
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let bound = Binding {
        mac: MAC,
        ip: "192.0.2.10".parse().unwrap(),
        expires_ms: None,
    };
    a.send(&AgentMsg::Bindings(vec![bound])).unwrap();
    let speaker = MdnsDevice {
        mac: SPEAKER,
        port: "wlan5.42".into(),
        vlan: 42,
        wifi: true,
        host: "Laptop.local".into(),
        addrs: vec![MdnsAddr {
            ip: "192.0.2.10".parse().unwrap(),
            ttl_s: 120,
            at_ms: 990_000,
        }],
        first_ms: 0,
        last_ms: 990_000,
        queries: 0,
        responses: 3,
    };
    let offer = MdnsOffer {
        mac: SPEAKER,
        instance: "70-35-60-63.1 Speaker._sleep-proxy._udp.local".into(),
        service: "_sleep-proxy._udp.local".into(),
        target: "Speaker.local".into(),
        port: 61_000,
        txt: Vec::new(),
        first_ms: 0,
        ttl_s: 4500,
        announced_ms: 900_000,
        withdrawn: None,
        answered: 1,
        missed: 0,
        missed_in_row: 0,
        answered_ms: Some(990_000),
        missed_ms: None,
        missed_by: None,
    };
    a.send(&AgentMsg::Services(Services {
        full: true,
        now_ms: 1_000_000,
        devices: vec![speaker],
        offers: vec![offer],
        ..Services::default()
    }))
    .unwrap();
    let v = Violation {
        guard: Guard::Arp,
        mac: SPEAKER,
        ifname: "wlan5".into(),
        vlan: 42,
        ip: Some("192.0.2.10".parse().unwrap()),
        detail: "claims 192.0.2.10, bound to 02:00:00:00:00:01".into(),
        dropped: false,
        repeats: 1,
    };
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ev = Event {
        at_ms,
        kind: EventKind::GuardViolation(v),
    };
    a.send(&AgentMsg::Event(ev)).unwrap();
    let guard = || {
        let events = json_get(r.c.http, "/api/events");
        let mut events = events.as_array().unwrap().iter();
        events.rfind(|e| e["kind"] == "guard").cloned()
    };
    wait_for("the report", || guard().is_some());
    let e = guard().unwrap();
    assert_eq!(
        (&e["mac"], &e["sleep_proxy_for"]),
        (&json!("02:00:00:00:00:0e"), &json!("02:00:00:00:00:01"))
    );
    assert!(metrics_of(&r, "wifi_guard_violations_total{").is_empty());
    assert_eq!(
        metrics_of(&r, "wifi_guard_sleep_proxy_total{"),
        [
            "wifi_guard_sleep_proxy_total{ap=\"ap1\"} 2",
            "wifi_guard_sleep_proxy_total{ap=\"ap2\"} 0"
        ]
    );
    let timeline = &json_get(r.c.http, &format!("{CLIENT}/history"))["timeline"];
    let turn = timeline
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "sleep-proxy");
    assert_eq!(turn.unwrap()["proxy"], "02:00:00:00:00:0e");
    assert!(promtool_accepts(&body_of(r.c.metrics, "/metrics")));
}

/// A stand-in for the Loki RADIUS's log is shipped to: every request gets
/// the lines `answer` holds now, which are counted.
fn fake_loki(answer: Arc<Mutex<String>>, asked: Arc<Mutex<u32>>) -> SocketAddr {
    let lines = move |_: &str| {
        *asked.lock().unwrap() += 1;
        answer.lock().unwrap().clone()
    };
    plain::serve("application/json", lines).unwrap()
}

/// Loki's answer of `lines`, each (milliseconds, text), from one node.
fn loki_lines(lines: &[(u64, String)]) -> String {
    let values: Vec<Value> = lines
        .iter()
        .map(|(ms, l)| json!([(ms * 1_000_000).to_string(), l]))
        .collect();
    let stream = json!({"stream": {"host": "radius1.example.org"}, "values": values});
    json!({"status": "success", "data": {"result": [stream]}}).to_string()
}

fn eap_tls(identity: &str) -> u6e_proto::msg::StationAuth {
    u6e_proto::msg::StationAuth {
        akm: 0x000f_ac05,
        auth_alg: 0,
        authorized: true,
        identity: identity.into(),
        eap_method: 13,
        reauth_s: 0,
    }
}

/// Who a client is and how it got on, joined from its AP and RADIUS's log:
/// its identity, method and certificate on the client and in its history,
/// its sessions and timeline, the client that failed with both sides'
/// reasons, and the identity's series.
#[test]
fn identity_sessions_timeline_and_auth_problems() {
    let dir = TestDir::new();
    let now = now_ms();
    let failing = [0x02, 0, 0, 0, 0, 0x02];
    let lines = vec![
        (
            now - 5000,
            "t|ACCEPT|host/pc1|02-00-00-00-00-01|ap1|192.0.2.16|eap|271231235959Z|host/pc1".to_owned(),
        ),
        (
            now - 3000,
            "t|REJECT|bob=40example.org|02-00-00-00-00-02|ap1|192.0.2.16|Not authorized for Wi-Fi||"
                .to_owned(),
        ),
    ];
    let answer = Arc::new(Mutex::new(loki_lines(&lines)));
    let asked = Arc::new(Mutex::new(0));
    let loki = fake_loki(Arc::clone(&answer), Arc::clone(&asked));
    let extra = format!("[radius]\nloki = \"{loki}\"\nselector = '{{job=\"radius-auth\"}}'\n");
    let r = configured(Timing::default(), dir.path(), &extra);
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "Corp")];
    let mut s = snapshot(1, bsss.clone(), vec![station(MAC, 0, -54)]);
    s.auth = vec![(MAC, eap_tls("host/pc1"))];
    a.send(&AgentMsg::Key(s)).unwrap();
    for (at_ms, kind) in [
        (
            now - 2000,
            EventKind::EapStart {
                mac: failing,
                bss: 0,
            },
        ),
        (
            now - 1000,
            EventKind::EapTimeout {
                mac: failing,
                bss: 0,
                server: false,
            },
        ),
    ] {
        a.send(&AgentMsg::Event(Event { at_ms, kind })).unwrap();
    }
    let history = || json_get(r.c.http, "/api/clients/02:00:00:00:00:01/history");
    wait_for("RADIUS's verdicts and the client's session", || {
        let h = history();
        h["timeline"].as_array().is_some_and(|t| t.len() == 2) && h["radius"] == "up"
    });
    let h = history();
    let id = &h["identity"];
    assert_eq!(
        (
            &id["method"],
            &id["identity"],
            &id["vlan"],
            &id["connected"]
        ),
        (
            &json!("EAP-TLS"),
            &json!("host/pc1"),
            &json!(42),
            &json!(true)
        )
    );
    assert_eq!(id["cert_expires"], json!(1_830_297_599_000u64));
    let kinds: Vec<&str> = h["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    // It associated a minute ago (its connected time), RADIUS answered since.
    assert_eq!(kinds, ["radius", "joined"], "newest first");
    let joined = &h["timeline"][1];
    assert_eq!(
        (&joined["identity"], &joined["authorized"]),
        (&json!("host/pc1"), &json!(true))
    );
    let c = json_get(r.c.http, "/api/clients");
    let auth = &c["02:00:00:00:00:01"]["auth"];
    assert_eq!(
        (&auth["method"], &auth["ft"]),
        (&json!("EAP-TLS"), &json!(false))
    );

    // RADIUS's reject comes from the log reader and the timeout from the
    // AP: the reject alone is one failed attempt, so wait for both.
    wait_for("the client's EAP timeout listed", || {
        let p = json_get(r.c.http, "/api/auth-problems");
        p["clients"].as_array().is_some_and(|c| {
            c.len() == 1
                && c[0]["mac"] == "02:00:00:00:00:02"
                && c[0]["attempts"] == 2
                && c[0]["ap_side"]["kind"] == "eap-timeout"
        })
    });
    let problems = json_get(r.c.http, "/api/auth-problems");
    let rows = problems["clients"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{problems}");
    let row = &rows[0];
    assert_eq!(row["mac"], "02:00:00:00:00:02");
    assert_eq!(row["attempts"], 2);
    // The User-Name RADIUS rejected is only what the client claimed.
    assert_eq!(row["radius"]["claimed"], "bob@example.org");
    assert_eq!(row.get("user"), None);
    assert_eq!(row["radius"]["detail"], "Not authorized for Wi-Fi");
    assert_eq!(
        (&row["ap_side"]["kind"], &row["ap_side"]["reached_radius"]),
        (&json!("eap-timeout"), &json!(true))
    );
    assert_eq!(row["connected"], false);
    // It associates again and is in EAP, not authorized: it has not got on.
    let mut s = snapshot(
        2,
        bsss.clone(),
        vec![station(MAC, 0, -54), station(failing, 0, -60)],
    );
    let mid_eap = u6e_proto::msg::StationAuth {
        authorized: false,
        ..eap_tls("bob@example.org")
    };
    s.auth = vec![(MAC, eap_tls("host/pc1")), (failing, mid_eap)];
    a.send(&AgentMsg::Key(s)).unwrap();
    wait_for("the client in EAP", || {
        r.c.state.read().sessions.open_of(&failing).is_some()
    });
    let row = &json_get(r.c.http, "/api/auth-problems")["clients"][0];
    assert_eq!(
        (&row["connected"], row.get("connected_since")),
        (&json!(false), None)
    );
    // Its timeline's join says the identity is only claimed.
    let path = "/api/clients/02:00:00:00:00:02/history";
    let joined = json_get(r.c.http, path)["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "joined" && e.get("identity").is_some())
        .cloned()
        .unwrap();
    assert_eq!(
        (&joined["identity"], &joined["authorized"]),
        (&json!("bob@example.org"), &json!(false))
    );

    // The client leaves: its session ends, and counts for its identity.
    let e = Event {
        at_ms: now_ms(),
        kind: EventKind::Disassoc { mac: MAC, bss: 0 },
    };
    a.send(&AgentMsg::Event(e)).unwrap();
    wait_for("the session's end", || {
        history()["sessions"][0]["why"] == "left"
    });
    assert_eq!(
        metrics_of(&r, "wifi_identity_sessions_total{"),
        ["wifi_identity_sessions_total{identity=\"host/pc1\"} 1"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_client_cert_expiry_timestamp_seconds{"),
        ["wifi_client_cert_expiry_timestamp_seconds{cn=\"host/pc1\"} 1830297599"]
    );
    assert_eq!(
        metrics_of(&r, "wifi_radius_log_up "),
        ["wifi_radius_log_up 1"]
    );
    // The newest verdict read: the reject, 3 s before the start.
    let newest = (now - 3000) as f64 / 1000.0;
    assert_eq!(
        metrics_of(&r, "wifi_radius_last_verdict_timestamp_seconds "),
        [format!(
            "wifi_radius_last_verdict_timestamp_seconds {newest}"
        )]
    );
    assert!(promtool_accepts(&body_of(r.c.metrics, "/metrics")));
    // A MAC that is none is refused; one never seen has no history.
    let (status, head, _) = get(r.c.http, "/api/clients/nonsense/history", "");
    assert_eq!(status, 400, "{head}");
    let none = json_get(r.c.http, "/api/clients/02:00:00:00:00:09/history");
    assert_eq!(
        (&none["sessions"], &none["timeline"]),
        (&json!([]), &json!([]))
    );
    assert!(*asked.lock().unwrap() >= 1);
}

/// A Loki that answers nothing usable leaves RADIUS's side out and says
/// so; the APs' side is all there.
#[test]
fn without_loki_the_radius_side_is_left_out() {
    let dir = TestDir::new();
    let answer = Arc::new(Mutex::new("<html>".to_owned()));
    let loki = fake_loki(answer, Arc::new(Mutex::new(0)));
    let extra = format!("[radius]\nloki = \"{loki}\"\nselector = '{{job=\"x\"}}'\n");
    let r = configured(Timing::default(), dir.path(), &extra);
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(
        1,
        vec![bss("wlan5", "Corp")],
        Vec::new(),
    )))
    .unwrap();
    let e = Event {
        at_ms: now_ms(),
        kind: EventKind::EapFail { mac: MAC, bss: 0 },
    };
    a.send(&AgentMsg::Event(e)).unwrap();
    wait_for("the failure listed", || {
        let p = json_get(r.c.http, "/api/auth-problems");
        p["clients"].as_array().is_some_and(|c| c.len() == 1) && p["radius"] == "down"
    });
    let p = json_get(r.c.http, "/api/auth-problems");
    assert_eq!(p["clients"][0]["ap_side"]["kind"], "eap-failed");
    assert!(p["clients"][0].get("radius").is_none());
    assert_eq!(
        metrics_of(&r, "wifi_radius_log_up "),
        ["wifi_radius_log_up 0"]
    );
    // No verdict read yet: no time of one, which an alert could take for
    // the epoch.
    assert!(metrics_of(&r, "wifi_radius_last_verdict_timestamp_seconds ").is_empty());
}

/// What a pair's AP reads of mDNS, its boot clock at 1 000 000: the phone
/// browses for AirPlay, the left answers, the right has missed the last
/// `missed` browses.
fn pair_read(full: bool, missed: u16) -> Services {
    const LEFT: [u8; 6] = [2, 0, 0, 0, 0, 0x0a];
    const RIGHT: [u8; 6] = [2, 0, 0, 0, 0, 0x0b];
    let device = |mac| MdnsDevice {
        mac,
        port: "wlan5.42".into(),
        vlan: 42,
        wifi: true,
        host: String::new(),
        addrs: Vec::new(),
        first_ms: 0,
        last_ms: 1_000_000,
        queries: 1,
        responses: 1,
    };
    let offer = |mac, label: &str, leader: &str, missed_in_row: u16| MdnsOffer {
        mac,
        instance: format!("{label}._airplay._tcp.local"),
        service: "_airplay._tcp.local".into(),
        target: format!("{label}.local"),
        port: 7000,
        txt: vec![("gid".into(), "G1".into()), ("igl".into(), leader.into())],
        first_ms: 0,
        ttl_s: 4500,
        announced_ms: 990_000,
        withdrawn: None,
        answered: 1,
        missed: u32::from(missed_in_row),
        missed_in_row,
        answered_ms: Some(990_000),
        missed_ms: (missed_in_row > 0).then_some(999_000),
        missed_by: (missed_in_row > 0).then_some(MAC),
    };
    Services {
        full,
        now_ms: 1_000_000,
        devices: vec![device(MAC), device(LEFT), device(RIGHT)],
        offers: vec![
            offer(LEFT, "Left", "1", 0),
            offer(RIGHT, "Right", "0", missed),
        ],
        queries: vec![MdnsQuery {
            mac: MAC,
            name: "_airplay._tcp.local".into(),
            qtype: 12,
            unicast: false,
            count: 4,
            last_ms: 999_000,
            answered_by: vec![LEFT],
            missed_by: if missed > 0 { vec![RIGHT] } else { vec![] },
            known: vec![],
            unlisted: 0,
            unanswered: 0,
        }],
        packets: 12,
        limited: 3,
        ..Services::default()
    }
}

/// What an AP reads of mDNS reaches the API, the metrics and the events:
/// a stereo pair whose right speaker stops answering the phone's browses.
#[test]
fn services_reach_the_api_the_metrics_and_the_events() {
    const PHONE: &str = "02:00:00:00:00:01";
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    a.send(&AgentMsg::Services(pair_read(true, 0))).unwrap();
    a.send(&AgentMsg::Services(pair_read(false, 3))).unwrap();
    wait_for("the change", || r.c.state.read().services.events.len() == 1);

    let v = json_get(r.c.http, "/api/services");
    assert_eq!(v["devices"].as_array().unwrap().len(), 3);
    let phone = &v["devices"][0];
    assert_eq!(
        (phone["mac"].as_str(), phone["band"].as_str()),
        (Some(PHONE), Some("5"))
    );
    assert_eq!(phone["queries"][0]["missed_by"][0], "02:00:00:00:00:0b");
    let group = &v["groups"][0]["members"];
    assert_eq!(
        (group[0]["label"].as_str(), group[0]["leader"].as_bool()),
        (Some("Left"), Some(true))
    );
    assert_eq!(v["devices"][2]["offers"][0]["status"], "silent");
    let one = json_get(r.c.http, "/api/services?device=02:00:00:00:00:0b");
    assert_eq!(one["devices"].as_array().unwrap().len(), 2);
    let see = json_get(
        r.c.http,
        &format!("/api/services/see?from={PHONE}&to=02:00:00:00:00:0b"),
    );
    assert_eq!(see["verdicts"][0]["outcome"], "missed");
    let (status, head, _) = get(r.c.http, "/api/services/see?from=x&to=y", "");
    assert_eq!(status, 400, "{head}");

    let events = json_get(r.c.http, "/api/events");
    let change = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "service")
        .unwrap();
    assert_eq!(
        (change["change"].as_str(), change["by"].as_str()),
        (Some("silent"), Some(PHONE))
    );
    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_mdns_devices{ap=\"ap1\"} 3",
        "wifi_mdns_offers{ap=\"ap1\"} 2",
        "wifi_mdns_offers_silent{ap=\"ap1\"} 1",
        "wifi_mdns_packets_total{ap=\"ap1\"} 12",
        "wifi_mdns_limited_total{ap=\"ap1\"} 3",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
}

/// A client's experience is in the state; its steer, roam and their
/// outcome reach `/api/roaming` and the metrics, every kind and answer of
/// every AP exported.
#[test]
fn roams_steering_and_experience_reach_the_api_and_the_metrics() {
    let r = controller(Timing::default());
    let mut ap1 = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let mut ap2 = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let he = StationCaps {
        mode: RateMode::He,
        nss: 2,
        mcs: 11,
        width_mhz: 160,
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let mut s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -74)]);
    s.caps = vec![(MAC, he)];
    ap1.send(&AgentMsg::Key(s.clone())).unwrap();
    // A tick on: frames sent, the radio busier.
    s.seq = 2;
    s.stations[0].tx_packets += 2000;
    s.stations[0].tx_rate_kbps = 648_500;
    let radio = &mut s.radios[0];
    (radio.active_ms, radio.busy_ms, radio.tx_ms) = (12_000, 2600, 550);
    ap1.send(&AgentMsg::Key(s)).unwrap();
    wait_for("the second snapshot", || seq_of(&r, "ap1") == Some(2));
    let clients = json_get(r.c.http, "/api/clients");
    let e = &clients["02:00:00:00:00:01"]["experience"];
    assert_eq!(e["parts"]["signal"], json!({"score": 30.0, "value": -74.0}));
    assert_eq!(e["parts"]["contention"]["value"], 2.5);
    assert_eq!(e["parts"]["rate"]["score"], 72.0);
    assert_eq!(
        (e["score"].as_u64(), e["failed_roams"].as_u64()),
        (Some(70), Some(0))
    );
    let aps = json_get(r.c.http, "/api/aps");
    assert_eq!(aps["ap1"]["experience"]["clients"], 1);
    assert_eq!(aps["ap1"]["experience"]["score"], 70);

    // ap2's BSSs name its events.
    ap2.send(&AgentMsg::Key(snapshot(
        1,
        vec![bss("wlan5", "Guest")],
        vec![],
    )))
    .unwrap();
    wait_for("ap2's snapshot", || seq_of(&r, "ap2") == Some(1));
    let target = [0x02, 0, 0, 0, 0x10, 0x02];
    let answer = EventKind::BtmResponse {
        mac: MAC,
        bss: 0,
        status: 0,
        target: Some(target),
    };
    ap1.send(&AgentMsg::Event(Event {
        at_ms: now(),
        kind: answer,
    }))
    .unwrap();
    let roaming = || json_get(r.c.http, "/api/roaming");
    let listed = |v: Value, key: &str| v[key].as_array().is_some_and(|l| !l.is_empty());
    wait_for("the steer", || listed(roaming(), "steering"));
    ap2.send(&AgentMsg::Event(Event {
        at_ms: now(),
        kind: EventKind::Assoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    wait_for("the roam", || listed(roaming(), "roams"));
    let v = roaming();
    let roam = &v["roams"][0];
    assert_eq!(
        (roam["from"]["ap"].as_str(), roam["to"]["ap"].as_str()),
        (Some("ap1"), Some("ap2"))
    );
    assert_eq!(
        (roam["before"].as_i64(), roam["pending"].as_bool()),
        (Some(-74), Some(true))
    );
    assert_eq!(roam["steered"]["origin"], "ap");
    let steer = &v["steering"][0];
    assert_eq!(
        (steer["status"].as_u64(), steer["target"].as_str()),
        (Some(0), Some("02:00:00:00:10:02"))
    );
    assert_eq!(steer["outcome"]["moved"]["ap"], "ap2");
    assert_eq!(v["aps"]["ap2"]["roams"], 1);
    assert_eq!(v["settings"]["sticky_dbm"], -72);
    let mine = json_get(r.c.http, "/api/roaming?client=02:00:00:00:00:01");
    assert_eq!(mine["client"]["roams"], 1);
    let (status, head, _) = get(r.c.http, "/api/roaming?client=nope", "");
    assert_eq!(status, 400, "{head}");

    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_steering_total{ap=\"ap1\",answer=\"accepted\"} 1",
        "wifi_steering_total{ap=\"ap2\",answer=\"none\"} 0",
        "wifi_steering_moved_total{ap=\"ap1\"} 1",
        "wifi_roams_total{ap=\"ap2\",kind=\"unknown\"} 0",
        "wifi_roams_total{ap=\"ap1\",kind=\"ft\"} 0",
        "wifi_clients_sticky{ap=\"ap2\"} 0",
        "wifi_sticky_seconds_total{ap=\"ap1\"} 0",
        "wifi_roam_failures_total{ap=\"ap2\"} 0",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    // A client without a name has no series of its own.
    assert!(!body.contains("wifi_client_experience{"), "{body}");
    assert!(promtool_accepts(&body));
}
