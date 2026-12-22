use super::*;

#[test]
fn actions_refuse_cross_site() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let kick = format!("{CLIENT}/kick");
    let origin = "Origin: https://wifi.example.org\r\n";
    let json = "Content-Type: application/json\r\n";
    for headers in [
        // A form or a plain-text body: what another site's page can send
        // without asking first.
        format!("{origin}Content-Type: text/plain\r\n"),
        format!("{origin}Content-Type: application/x-www-form-urlencoded\r\n"),
        origin.to_owned(),
        // Another site, or one that hides where it is.
        format!("{json}Origin: https://elsewhere.example\r\n"),
        format!("{json}Origin: null\r\n"),
        json.to_owned(),
    ] {
        let (status, body) = post(r.c.http, &kick, &format!("{headers}{ADMIN}"), "{}");
        assert_eq!(
            (status, body),
            (403, json!({"error": "cross-site"})),
            "{headers}"
        );
    }
    // Refused before the group is looked at.
    let (status, body) = post(r.c.http, &kick, "", "{}");
    assert_eq!((status, body), (403, json!({"error": "cross-site"})));

    // Nothing reached the AP: the next command is the one allowed.
    let t = thread::spawn(move || post(r.c.http, &kick, &by_admin(), "{}"));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan5: OK");
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(r.c.state.read().actions.len(), 1);
}

#[test]
fn actions_require_wifi_admins() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let kick = format!("{CLIENT}/kick");
    let user = BOB;
    for groups in [
        // No groups at all: the proxy sends no header.
        "",
        "X-Auth-Request-Groups: staff,wifi-admins-old\r\n",
        "X-Auth-Request-Groups: \r\n",
        // Another proxy's spelling is never read.
        "X-Forwarded-Groups: wifi-admins\r\n",
    ] {
        let (status, body) = post(r.c.http, &kick, &format!("{SAME_SITE}{user}{groups}"), "{}");
        assert_eq!(
            (status, body),
            (403, json!({"error": "not an admin"})),
            "{groups}"
        );
    }
    for path in ["block", "unblock", "steer"] {
        let p = format!("{CLIENT}/{path}");
        let (status, _) = post(
            r.c.http,
            &p,
            SAME_SITE,
            "{\"target_bssid\":\"02:00:00:00:10:02\"}",
        );
        assert_eq!(status, 403, "{path}");
    }
    assert!(r.c.state.read().blocked.is_empty());
    assert!(r.c.state.read().actions.is_empty());
    let me = |headers: &str| {
        let (_, _, body) = http(r.c.http, "GET", "/api/me", headers, "");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    assert_eq!(me(user), json!({"user": "bob", "admin": false}));
    assert_eq!(me(ADMIN), json!({"user": "alice", "admin": true}));
    assert_eq!(me(""), json!({"user": null, "admin": false}));

    // An admin's kick reaches the AP the client is on, and is an event.
    let t = thread::spawn(move || post(r.c.http, &kick, &by_admin(), "{}"));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    a.reply(id, true, "wlan5: OK");
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ap": "ap1", "ok": true, "detail": "wlan5: OK"})
    );
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let ev = events.as_array().unwrap().last().unwrap().clone();
    let at = ev["at"].clone();
    assert!(at.is_u64(), "{ev}");
    assert_eq!(
        ev,
        json!({"at": at, "kind": "action", "action": "kick", "user": "alice",
            "mac": "02:00:00:00:00:01", "ap": "ap1", "ok": true, "detail": "wlan5: OK"})
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"kick\""),
        [
            "wifi_actions_total{action=\"kick\",result=\"ok\"} 1",
            "wifi_actions_total{action=\"kick\",result=\"failed\"} 0",
            "wifi_actions_total{action=\"kick\",result=\"timeout\"} 0",
        ]
    );

    // A client on no AP is refused, and that is an event too.
    let (status, body) = post(
        r.c.http,
        "/api/clients/02:00:00:00:00:99/kick",
        &by_admin(),
        "{}",
    );
    assert_eq!((status, body), (404, json!({"error": "not associated"})));
    let (status, _) = post(r.c.http, "/api/clients/nope/kick", &by_admin(), "");
    assert_eq!(status, 400);
}

/// The limits an AP is given: each target and its rates.
fn given(limits: &[u6e_proto::msg::Limit]) -> Vec<(String, Option<u32>, Option<u32>)> {
    use u6e_proto::msg::LimitTarget;
    let name = |t: &LimitTarget| match t {
        LimitTarget::Client(m) => mac::format(*m),
        LimitTarget::Ssid(s) => format!("ssid:{s}"),
    };
    let one = |l: &u6e_proto::msg::Limit| (name(&l.target), l.rate.down_kbit, l.rate.up_kbit);
    limits.iter().map(one).collect()
}

#[test]
fn rate_limits_are_kept_given_to_every_ap_and_shown() {
    use u6e_proto::msg::{LimitState, LimitStatus, LimitTarget};
    let dir = TestDir::new();
    let site = "\n[limits]\nssids = [{ ssid = \"Guest\", down_kbit = 50000 }]\n";
    let r = configured(Timing::default(), dir.path(), site);
    let admin = by_admin();
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    a.hears_nothing(Duration::from_millis(300));
    let guest = ("ssid:Guest".to_owned(), Some(50_000), None);
    assert_eq!(
        a.limit_syncs.iter().map(|l| given(l)).collect::<Vec<_>>(),
        [vec![guest.clone()]]
    );

    // A client's limit: saved, given to the AP, answered with its result.
    let limit = format!("{CLIENT}/limit");
    let t = {
        let (admin, limit) = (admin.clone(), limit.clone());
        thread::spawn(move || {
            post(
                r.c.http,
                &limit,
                &admin,
                r#"{"down_kbit": 20000, "up_kbit": null}"#,
            )
        })
    };
    wait_for("the AP given the new set", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 2
    });
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["ok"], true);
    let client = ("02:00:00:00:00:01".to_owned(), Some(20_000), None);
    assert_eq!(given(&a.limit_syncs[1]), [guest.clone(), client.clone()]);
    let saved: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("policy.json")).unwrap()).unwrap();
    assert_eq!(
        saved["limits"],
        json!({"clients": {"02:00:00:00:00:01": {"down_kbit": 20000, "up_kbit": null}}})
    );

    // How it stands on the AP, as the AP says.
    let state = LimitState {
        target: LimitTarget::Client(MAC),
        status: LimitStatus::Enforced,
        detail: "download on wlan5".into(),
        down_bytes: 1234,
        up_bytes: 0,
    };
    a.send(&AgentMsg::Limits(vec![state])).unwrap();
    wait_for("the AP's states", || {
        let v: Value = serde_json::from_str(&body_of(r.c.http, "/api/limits")).unwrap();
        v["states"]["ap1"]["02:00:00:00:00:01"]["status"] == "enforced"
    });
    let v: Value = serde_json::from_str(&body_of(r.c.http, "/api/limits")).unwrap();
    assert_eq!(
        v["site"],
        json!({"Guest": {"down_kbit": 50000, "up_kbit": null}})
    );
    assert!(
        metrics_of(&r, "wifi_limits{")
            .contains(&"wifi_limits{ap=\"ap1\",status=\"enforced\"} 1".to_owned())
    );

    // An admin's SSID limit overrides the site file's; cleared, it is back.
    let ssid = |body: &'static str| {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/ssids/limit", &admin, body))
    };
    let t = ssid(r#"{"ssid": "Guest", "down_kbit": 10000, "up_kbit": 2000}"#);
    wait_for("the override", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 3
    });
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(
        given(&a.limit_syncs[2])[0],
        ("ssid:Guest".to_owned(), Some(10_000), Some(2_000))
    );
    let t = ssid(r#"{"ssid": "Guest", "down_kbit": null, "up_kbit": null}"#);
    wait_for("the site's again", || {
        a.hears_nothing(Duration::from_millis(50));
        a.limit_syncs.len() == 4
    });
    assert_eq!(t.join().unwrap().0, 200);
    assert_eq!(given(&a.limit_syncs[3]), [guest, client]);

    // Refused: not an admin, from another site, a body that is no rate, a
    // rate out of range; none reaches the AP.
    let user = BOB;
    let cases = [
        (
            format!("{SAME_SITE}{user}"),
            r#"{"down_kbit": 100, "up_kbit": null}"#,
            403,
        ),
        (
            format!("Content-Type: application/json\r\n{ADMIN}"),
            r#"{"down_kbit": 100, "up_kbit": null}"#,
            403,
        ),
        (admin.clone(), r#"{"down": 100}"#, 400),
        (admin.clone(), r#"{"down_kbit": 10, "up_kbit": null}"#, 400),
    ];
    for (headers, body, want) in cases {
        assert_eq!(post(r.c.http, &limit, &headers, body).0, want, "{body}");
    }
    let (status, _) = post(
        r.c.http,
        "/api/clients/ff:ff:ff:ff:ff:ff/limit",
        &admin,
        r#"{"down_kbit": 100, "up_kbit": null}"#,
    );
    assert_eq!(status, 400);
    a.hears_nothing(Duration::from_millis(200));
    assert_eq!(a.limit_syncs.len(), 4);
    let ok = "wifi_actions_total{action=\"limit\",result=\"ok\"} 1";
    assert!(metrics_of(&r, "wifi_actions_total{action=\"limit\"").contains(&ok.to_owned()));
}

/// A client blocked, and another unblocked, while its AP is
/// away is blocked (and let on) when the AP comes back, by the one sync that
/// makes the AP's blocks the policy's.
#[test]
fn block_resent_on_reconnect() {
    let r = controller(Timing::default());
    let admin = by_admin();
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    // Blocked while ap1 is up: sent to it at once.
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/clients/02:00:00:00:00:02/block", &admin, ""))
    };
    let id = a.expect_command(CommandKind::Block { mac: other });
    a.reply(id, true, "wlan5: OK; kick: not associated here");
    assert_eq!(t.join().unwrap().0, 200);
    drop(a);
    wait_for("ap1 down", || !r.c.state.read().ap("ap1").unwrap().is_up());

    // Blocked and unblocked while no AP is connected: saved all the same.
    let (status, body) = post(r.c.http, &format!("{CLIENT}/block"), &admin, "");
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ok": true, "results": [{"ok": true, "detail": "saved; no AP is connected"}]})
    );
    let (status, _) = post(
        r.c.http,
        "/api/clients/02:00:00:00:00:02/unblock",
        &admin,
        "",
    );
    assert_eq!(status, 200);
    assert_eq!(
        metrics_of(&r, "wifi_blocked_clients"),
        ["wifi_blocked_clients 1"]
    );

    // Back: the AP's blocks are made exactly the policy's, which lets
    // `other` on there too; again on every connection.
    let a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);
    drop(a);
    let _a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);
    // ap2 dials in for the first time: the same.
    let _b = ap_with_client(&r, KEY_AP2, "ap2", &[MAC]);
}

/// An AP takes the blocks as one list, and refuses it whole for an address
/// that is no station's or for one too many: neither is blocked.
#[test]
fn a_block_that_would_cost_an_ap_all_of_them_is_refused() {
    let r = controller(Timing::default());
    let admin = by_admin();
    let block = |mac: &str| post(r.c.http, &format!("/api/clients/{mac}/block"), &admin, "");
    for bad in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"] {
        assert_eq!(
            block(bad),
            (400, json!({"error": "not a station's MAC"})),
            "{bad}"
        );
    }
    assert!(r.c.state.read().blocked.is_empty());
    let many = (0..BLOCKS_MAX as u16).map(|i| {
        let [hi, lo] = i.to_be_bytes();
        [2, 0, 0, 1, hi, lo]
    });
    r.c.state.write().blocked = many.collect();
    let (status, body) = block("02:00:00:00:00:01");
    assert_eq!(status, 409, "{body}");
    // One blocked already is no more than there were.
    assert_eq!(block("02:00:00:01:00:00").0, 200);
    assert_eq!(r.c.state.read().blocked.len(), BLOCKS_MAX);
}

/// The policy is saved before an AP hears of it, and is what the next
/// controller starts with.
#[test]
fn policy_survives_restart() {
    let dir = TestDir::new();
    let admin = by_admin();
    {
        let r = controller_in(Timing::default(), dir.path());
        let (status, _) = post(r.c.http, &format!("{CLIENT}/block"), &admin, "");
        assert_eq!(status, 200);
        let text = fs::read_to_string(dir.path().join("policy.json")).unwrap();
        let saved: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(saved, json!({"blocked": ["02:00:00:00:00:01"]}));
    }
    let r = controller_in(Timing::default(), dir.path());
    assert_eq!(r.c.state.read().blocked.len(), 1);
    let _a = ap_with_client(&r, KEY_AP1, "ap1", &[MAC]);

    // A policy file that does not parse stops the controller from starting
    // rather than letting every blocked client back on.
    drop(r);
    fs::write(dir.path().join("policy.json"), "{\"blocked\": [\"02:00\"]}").unwrap();
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let config = Config::parse(&config_text("unused.pem", true, dir.path(), 420)).unwrap();
    let resolver: Arc<dyn Resolve> = Arc::new(FakeDns::default());
    let started = rt.block_on(start(
        &config,
        &identity(KEY_CONTROLLER),
        Timing::default(),
        resolver,
        None,
    ));
    let e = started.err().expect("started on a bad policy");
    assert!(e.to_string().contains("policy.json"), "{e}");
}

/// The clients blocked are listed whether an AP holds them or not, so one
/// kept off every AP can still be unblocked; an associated one says so too.
#[test]
fn blocked_clients_listed() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    let key = ui.recv();
    assert_eq!(key["key"]["blocked"], json!([]));
    assert_eq!(key["key"]["clients"]["02:00:00:00:00:01"]["blocked"], false);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut block = |mac: [u8; 6]| {
        let (addr, path) = (r.c.http, format!("/api/clients/{}/block", mac::format(mac)));
        let t = thread::spawn(move || post(addr, &path, &by_admin(), ""));
        let id = a.expect_command(CommandKind::Block { mac });
        a.reply(id, true, "OK");
        assert_eq!(t.join().unwrap().0, 200);
    };
    let blocked_patch = |ui: &mut Ui| {
        ui.find(|m| {
            m["patch"].get("blocked")?;
            Some(m["patch"].clone())
        })
    };

    // One no AP holds: listed, and nothing else changes.
    block([0x02, 0, 0, 0, 0, 0x09]);
    let patch = blocked_patch(&mut ui);
    assert_eq!(patch, json!({"blocked": ["02:00:00:00:00:09"]}));
    // One the AP still holds: listed, and its own entry says so.
    block(MAC);
    let patch = blocked_patch(&mut ui);
    let both = json!(["02:00:00:00:00:01", "02:00:00:00:00:09"]);
    assert_eq!(patch["blocked"], both);
    assert_eq!(patch["clients"]["02:00:00:00:00:01"]["blocked"], true);
    let clients = json_get(r.c.http, "/api/clients");
    assert_eq!(clients["02:00:00:00:00:01"]["blocked"], true);
}

#[test]
fn steer_routed_to_the_clients_ap() {
    let r = controller(Timing::default());
    let admin = by_admin();
    // ap1 carries another client, ap2 the one steered.
    let mut one = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(other, 0, -50)]);
    one.send(&AgentMsg::Key(s)).unwrap();
    assert!(one.expect_sync().is_empty());
    let mut two = ap_with_client(&r, KEY_AP2, "ap2", &[]);

    let target = [0x02, 0, 0, 0, 0x10, 0x09];
    let body = "{\"target_bssid\": \"02:00:00:00:10:09\"}";
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, &format!("{CLIENT}/steer"), &admin, body))
    };
    let id = two.expect_command(CommandKind::Steer {
        mac: MAC,
        target_bssid: target,
        force: false,
    });
    two.reply(id, false, "unknown target");
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"ap": "ap2", "ok": false, "detail": "unknown target"})
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"steer\",result=\"failed\"}"),
        ["wifi_actions_total{action=\"steer\",result=\"failed\"} 1"]
    );

    // ap1 heard nothing of it: its next command is its own client's.
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, "/api/clients/02:00:00:00:00:02/kick", &admin, ""))
    };
    let id = one.expect_command(CommandKind::Kick { mac: other });
    one.reply(id, true, "wlan5: OK");
    assert_eq!(t.join().unwrap().0, 200);

    // Forced: a client that declines is disassociated, which is a success.
    let body = "{\"target_bssid\": \"02:00:00:00:10:09\", \"force\": true}";
    let t = {
        let admin = admin.clone();
        thread::spawn(move || post(r.c.http, &format!("{CLIENT}/steer"), &admin, body))
    };
    let id = two.expect_command(CommandKind::Steer {
        mac: MAC,
        target_bssid: target,
        force: true,
    });
    let declined = "wlan5: declined: no suitable candidates; disassociated in ~10 s";
    two.reply(id, true, declined);
    let (status, body) = t.join().unwrap();
    assert_eq!(
        (status, body),
        (200, json!({"ap": "ap2", "ok": true, "detail": declined}))
    );

    for bad in [
        "",
        "{}",
        "{\"target_bssid\": \"nope\"}",
        "{\"target_bssid\": \"02:00:00:00:10:09\", \"x\": 1}",
        "{\"target_bssid\": \"02:00:00:00:10:09\", \"force\": 1}",
    ] {
        let (status, _) = post(r.c.http, &format!("{CLIENT}/steer"), &admin, bad);
        assert_eq!(status, 400, "{bad}");
    }
}

/// The latest measurement as the live view shows it to an admin.
fn latest_measurement(r: &Running) -> Value {
    let state = r.c.state.read();
    u6e_controller::measure::view(&state)[0].clone()
}

#[test]
fn a_measurement_goes_to_the_clients_ap_and_its_report_is_shown() {
    let r = controller(Timing::default());
    let admin = by_admin();
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let path = format!("{CLIENT}/measure");
    let t = {
        let (admin, path) = (admin.clone(), path.clone());
        let body = "{\"kind\": \"beacon\", \"mode\": \"active\"}";
        thread::spawn(move || post(r.c.http, &path, &admin, body))
    };
    let active = Measure::Beacon(BeaconMode::Active);
    let id = a.expect_command(CommandKind::Measure {
        mac: MAC,
        measure: active,
    });
    let sent = "wlan5: active beacon request 1 sent, acknowledged";
    a.reply(id, true, sent);
    let (status, body) = t.join().unwrap();
    assert_eq!(
        (status, body),
        (
            202,
            json!({"id": id.to_string(), "ap": "ap1", "detail": sent})
        )
    );
    assert_eq!(latest_measurement(&r)["status"], "sent");

    // One at a time, and not again so soon.
    let link = "{\"kind\": \"link\"}";
    let (status, body) = post(r.c.http, &path, &admin, link);
    assert_eq!(
        (status, body),
        (409, json!({"error": "a measurement of it runs"}))
    );

    let heard = HeardBss {
        bssid: [0x02, 0, 0, 0, 0x10, 0x01],
        op_class: 128,
        channel: 149,
        rcpi: 150,
        rsni: 255,
        ssid: Some("Guest".into()),
    };
    let report = MeasureReport::Beacon(BeaconReport {
        mode: BeaconMode::Active,
        heard: vec![heard],
        more: 0,
        unreadable: 0,
        declined: 0,
        last: true,
    });
    let kind = EventKind::Measured(Measurement {
        id,
        mac: MAC,
        bss: 0,
        report,
    });
    a.send(&AgentMsg::Event(Event { at_ms: 1, kind })).unwrap();
    wait_for("the report", || {
        latest_measurement(&r)["status"] == "reported"
    });
    let m = latest_measurement(&r);
    assert_eq!(
        (&m["ap"], &m["mac"], &m["user"], &m["bss"]),
        (
            &json!("ap1"),
            &json!("02:00:00:00:00:01"),
            &json!("alice"),
            &json!("wlan5")
        )
    );
    assert_eq!(m["beacon"]["heard"][0]["rcpi_dbm"], -35.0);
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let details: Vec<&Value> = (events.as_array().unwrap().iter())
        .filter(|e| e["action"] == "measure")
        .map(|e| &e["detail"])
        .collect();
    assert_eq!(
        details,
        [
            &json!(format!("active beacon: {sent}")),
            &json!("active beacon report: 1 BSS heard")
        ]
    );
    let (status, body) = post(r.c.http, &path, &admin, link);
    assert_eq!(
        (status, body),
        (429, json!({"error": "at most one measurement every 5 s"}))
    );
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"measure\""),
        [
            "wifi_actions_total{action=\"measure\",result=\"ok\"} 1",
            "wifi_actions_total{action=\"measure\",result=\"failed\"} 2",
            "wifi_actions_total{action=\"measure\",result=\"timeout\"} 0",
        ]
    );

    for bad in [
        "",
        "{}",
        "{\"kind\": \"beacon\"}",
        "{\"kind\": \"link\", \"mode\": \"table\"}",
    ] {
        let (status, _) = post(r.c.http, &path, &admin, bad);
        assert_eq!(status, 400, "{bad}");
    }
    let (status, _) = post(r.c.http, &path, SAME_SITE, link);
    assert_eq!(status, 403);
}

#[test]
fn an_unanswered_command_times_out() {
    let timing = Timing {
        command: Duration::from_millis(300),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let admin = by_admin();
    let t = thread::spawn(move || post(r.c.http, &format!("{CLIENT}/kick"), &admin, ""));
    let id = a.expect_command(CommandKind::Kick { mac: MAC });
    let (status, body) = t.join().unwrap();
    assert_eq!(status, 504);
    assert_eq!(
        body,
        json!({"ap": "ap1", "ok": false, "detail": "no answer from the AP in 300ms"})
    );
    // Too late: dropped, and the session goes on.
    a.reply(id, true, "wlan5: OK");
    let s = r.c.state.read();
    let last = s.actions.back().unwrap();
    assert_eq!((last.action, last.ok), ("kick", false));
    drop(s);
    assert_eq!(
        metrics_of(&r, "wifi_actions_total{action=\"kick\",result=\"timeout\"}"),
        ["wifi_actions_total{action=\"kick\",result=\"timeout\"} 1"]
    );
    a.send(&AgentMsg::Pong(0)).unwrap();
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());
}
