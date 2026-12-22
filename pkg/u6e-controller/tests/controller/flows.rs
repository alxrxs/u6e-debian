use super::*;

#[test]
fn flows_api_shape() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let top = vec![
        flow("192.0.2.10", "198.51.100.1", 1000, true),
        flow("2001:db8::10", "2001:db8:1::1", 10, false),
    ];
    a.send(&AgentMsg::Flows(flows(1, top, 9))).unwrap();
    wait_for("the flows", || {
        r.c.state.read().ap("ap1").unwrap().flows.is_some()
    });

    let got = json_get(r.c.http, "/api/flows");
    let at = got["ap1"]["at"].clone();
    assert!(at.is_u64(), "{got}");
    let client = json!({
        "conns": 9, "offloaded": 1, "tx_bytes": 1010, "rx_bytes": 10100,
        "tx_packets": 20, "rx_packets": 40,
        "top": [
            {"proto": 6, "src": "192.0.2.10", "sport": 50000, "dst": "198.51.100.1",
             "dport": 443, "tx_bytes": 1000, "rx_bytes": 10000, "tx_packets": 10,
             "rx_packets": 20, "offloaded": true, "age": 30, "client_is_src": true, "opened": "client"},
            {"proto": 6, "src": "2001:db8::10", "sport": 50000, "dst": "2001:db8:1::1",
             "dport": 443, "tx_bytes": 10, "rx_bytes": 100, "tx_packets": 10,
             "rx_packets": 20, "offloaded": false, "age": 30, "client_is_src": true, "opened": "client"},
        ],
    });
    let want = json!({"ap1": {"at": at, "seq": 1, "complete": true,
        "clients": {"02:00:00:00:00:01": client}}});
    assert_eq!(got, want);
    assert_eq!(
        json_get(r.c.http, "/api/flows?ap=ap1&client=02:00:00:00:00:01"),
        want
    );
    assert_eq!(
        json_get(r.c.http, "/api/flows?client=02:00:00:00:00:99")["ap1"]["clients"],
        json!({})
    );
    assert_eq!(json_get(r.c.http, "/api/flows?ap=ap2"), json!({}));
    let (status, head, _) = get(r.c.http, "/api/flows?client=nope", "");
    assert_eq!(status, 400, "{head}");
    let labels = "{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"}";
    assert_eq!(
        metrics_of(&r, "wifi_client_conns{"),
        [format!("wifi_client_conns{labels} 9")]
    );
    assert_eq!(
        metrics_of(&r, "wifi_client_offloaded_conns{"),
        [format!("wifi_client_offloaded_conns{labels} 1")]
    );

    // The whole table answers its request only, and is not kept.
    let t = thread::spawn(move || http(r.c.http, "GET", "/api/flows/full?ap=ap1", "", ""));
    assert_eq!(a.expect(), CtlMsg::WantFlows { full: true });
    let every: Vec<Flow> = (1..=9)
        .map(|i| flow("192.0.2.10", &format!("198.51.100.{i}"), i, false))
        .collect();
    a.send(&AgentMsg::Flows(flows(2, every, 9))).unwrap();
    let (status, head, body) = t.join().unwrap();
    assert_eq!(status, 200, "{head}");
    let full: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(full["ap1"]["seq"], 2);
    assert_eq!(
        full["ap1"]["clients"]["02:00:00:00:00:01"]["top"]
            .as_array()
            .unwrap()
            .len(),
        9
    );
    assert_eq!(json_get(r.c.http, "/api/flows")["ap1"]["seq"], 1);
    let (status, head, _) = http(r.c.http, "GET", "/api/flows/full?ap=ap2", "", "");
    assert_eq!(status, 404, "{head}");
}

#[test]
fn a_full_table_is_asked_for_once_per_interval() {
    let timing = Timing {
        command: Duration::from_millis(300),
        ping: Duration::from_millis(200),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Two requests at once: one ask, unanswered, so both time out.
    let full = move || http(r.c.http, "GET", "/api/flows/full?ap=ap1", "", "");
    let (one, two) = (thread::spawn(full), thread::spawn(full));
    assert_eq!(a.expect(), CtlMsg::WantFlows { full: true });
    for t in [one, two] {
        let (status, head, _) = t.join().unwrap();
        assert_eq!(status, 504, "{head}");
    }
    // The AP was asked a moment ago: refused until the interval is out,
    // and the AP hears nothing; the next message it gets is its own ping.
    let (status, head, body) = full();
    assert_eq!(status, 429, "{head}");
    let wait: u64 = header(&head, "retry-after").unwrap().parse().unwrap();
    assert!((1..=10).contains(&wait), "{wait}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"error": "the AP was asked moments ago"})
    );
    a.send(&AgentMsg::Pong(0)).unwrap();
    assert!(matches!(a.recv().unwrap(), CtlMsg::Ping(_)));
}

#[test]
fn cadence_follows_watchers() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Watching the APs alone sets the tick, not the flows' cadence.
    let mut plain = Ui::subscribe(r.c.http, json!(["ap1"]));
    assert!(plain.recv()["key"].get("flows").is_none());
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut ui = Ui::open(r.c.http, &[]).unwrap();
    ui.send(&json!({"subscribe": ["ap1"], "flows": true}));
    assert_eq!(ui.recv()["key"]["flows"], json!({}));
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 1);

    // Flows reach the watching socket.
    let top = vec![flow("192.0.2.10", "198.51.100.1", 5, true)];
    a.send(&AgentMsg::Flows(flows(1, top, 1))).unwrap();
    let patch = ui.recv();
    assert_eq!(patch["patch"]["flows"]["ap1"]["seq"], 1, "{patch}");

    // An AP that connects while watched hears it at once.
    drop(a);
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    drop(ui);
    assert_eq!(a.expect(), CtlMsg::FlowCadence { secs: FLOWS_IDLE });
    drop(plain);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });
}

/// The page asks for the flows, and stops, on the socket it has open: the
/// AP's cadence follows, and the flows come and go in the patches.
#[test]
fn ws_flows_follow_the_page() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let mut ui = Ui::subscribe(r.c.http, json!(["ap1"]));
    assert!(ui.recv()["key"].get("flows").is_none());
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });

    ui.send(&json!({"flows": true}));
    assert_eq!(ui.recv(), json!({"patch": {"flows": {}}}));
    assert_eq!(
        a.expect(),
        CtlMsg::FlowCadence {
            secs: FLOWS_WATCHED
        }
    );
    // Said again, or something else said, it changes nothing.
    ui.send(&json!({"flows": true}));
    ui.send(&json!({"what": 1}));
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 1);

    ui.send(&json!({"flows": false}));
    assert_eq!(ui.recv(), json!({"patch": {"flows": null}}));
    assert_eq!(a.expect(), CtlMsg::FlowCadence { secs: FLOWS_IDLE });
    assert_eq!(r.c.state.read().flow_watchers("ap1"), 0);
    // The socket still watches the AP itself.
    assert_eq!(r.c.state.read().watchers("ap1"), 1);
}

/// A client whose only connection was opened from outside is named by its
/// own address, never by the end that opened it.
#[test]
fn a_flow_opened_from_outside_names_the_client() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let (client, opener) = (
        "192.0.2.20".parse().unwrap(),
        "198.51.100.9".parse().unwrap(),
    );
    let mut names = r.dns.names.lock().unwrap();
    names.insert(client, "printer.lan.example".into());
    names.insert(opener, "scanner.elsewhere.example".into());
    drop(names);
    let inbound = Flow {
        client_is_src: false,
        ..flow("198.51.100.9", "192.0.2.20", 5, true)
    };
    a.send(&AgentMsg::Flows(flows(1, vec![inbound], 1)))
        .unwrap();
    wait_for("the client's name", || {
        r.c.state.read().identity(&MAC).name() == Some("printer.lan.example")
    });
    assert_eq!(*r.dns.asked.lock().unwrap(), [client]);
}

#[test]
fn names_resolved_from_the_flows_addresses() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let (v4, v6) = (
        "192.0.2.10".parse().unwrap(),
        "2001:db8::10".parse().unwrap(),
    );
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(v6, "tablet.lan.example".into());
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    assert!(
        ui.recv()["key"]["clients"]["02:00:00:00:00:01"]
            .get("name")
            .is_none()
    );
    let top = vec![
        flow("192.0.2.10", "198.51.100.1", 1000, true),
        flow("192.0.2.10", "198.51.100.2", 100, true),
        flow("2001:db8::10", "2001:db8:1::1", 10, false),
    ];
    for seq in 1..=3 {
        a.send(&AgentMsg::Flows(flows(seq, top.clone(), 3)))
            .unwrap();
    }
    // The v4 address has no name; the v6 one's is the client's.
    let client = |m: Value| m["patch"]["clients"].get("02:00:00:00:00:01").cloned();
    let name = ui.find(|m| client(m)?.get("name").cloned());
    assert_eq!(name, "tablet.lan.example");
    let c = &json_get(r.c.http, "/api/clients")["02:00:00:00:00:01"];
    assert_eq!(c["name"], "tablet.lan.example");
    let f = json_get(r.c.http, "/api/flows");
    assert_eq!(
        f["ap1"]["clients"]["02:00:00:00:00:01"]["name"],
        "tablet.lan.example"
    );
    // Each address once, however many flows showed it.
    wait_for("both lookups", || r.dns.asked.lock().unwrap().len() >= 2);
    let mut asked = r.dns.asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, [v4, v6]);
}

/// The far ends of a client's flows are looked up only while a page shows
/// its AP's flows, and their names come with the flows.
#[test]
fn the_far_ends_of_watched_flows_are_named() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let remote: IpAddr = "198.51.100.7".parse().unwrap();
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(remote, "cdn.example.net".into());
    let top = vec![flow("192.0.2.10", "198.51.100.7", 10, true)];
    a.send(&AgentMsg::Flows(flows(1, top.clone(), 1))).unwrap();
    wait_for("the client's address looked up", || {
        r.dns.asked.lock().unwrap().len() == 1
    });
    assert!(!r.dns.asked.lock().unwrap().contains(&remote));
    let mut ui = Ui::subscribe(r.c.http, json!(["ap1"]));
    ui.recv();
    ui.send(&json!({"flows": true}));
    // The flows come with the patch that answers it: the page watches them.
    ui.find(|m| m["patch"].get("flows").map(drop));
    a.send(&AgentMsg::Flows(flows(2, top, 1))).unwrap();
    ui.find(|m| {
        let client = &m["patch"]["flows"]["ap1"]["clients"]["02:00:00:00:00:01"];
        (client["top"][0]["remote_name"] == "cdn.example.net").then_some(())
    });
    assert!(r.dns.asked.lock().unwrap().contains(&remote));
}

/// A client's far ends are looked up once its traffic page shows them, not
/// before, and named at the page's next read.
#[test]
fn a_clients_destinations_are_named_once_a_page_shows_them() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let far: IpAddr = "198.51.100.1".parse().unwrap();
    r.dns
        .names
        .lock()
        .unwrap()
        .insert(far, "one.example.org".into());
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 100, 1000)])))
        .unwrap();
    a.send(&AgentMsg::Flows(flows_of(2, &[(1, 200, 3000)])))
        .unwrap();
    wait_for("the client's address looked up", || {
        !r.dns.asked.lock().unwrap().is_empty()
    });
    assert!(!r.dns.asked.lock().unwrap().contains(&far));
    let path = "/api/clients/02:00:00:00:00:01/traffic";
    let traffic = || serde_json::from_str::<Value>(&get(r.c.http, path, ADMIN).2).unwrap();
    // A viewer sees its volumes alone, and looks nothing up.
    let viewer = json_get(r.c.http, path);
    assert_eq!(
        (
            viewer["destinations"].as_bool(),
            viewer["top"].as_array().map(Vec::len)
        ),
        (Some(false), Some(0))
    );
    assert!(!r.dns.asked.lock().unwrap().contains(&far));
    // The first summary's lookup can come before the second summary, the
    // one that counts the far end, is taken.
    let mut first = Value::Null;
    wait_for("the far end counted", || {
        first = traffic();
        first["top"][0]["ip"] == "198.51.100.1"
    });
    assert!(first["top"][0].get("name").is_none());
    wait_for("the far end named", || {
        traffic()["top"][0]["name"] == "one.example.org"
    });
    assert!(r.dns.asked.lock().unwrap().contains(&far));
}
