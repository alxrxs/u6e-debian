use super::*;

#[test]
fn controller_drops_delta_without_base() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    // No key frame yet: nothing to apply the delta to.
    a.send(&AgentMsg::Delta(delta(2, 1))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    assert_eq!(seq_of(&r, "ap1"), None);
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());

    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    // Deltas from a base the controller never saw: nothing applied, and one
    // request until the key frame comes.
    a.send(&AgentMsg::Delta(delta(4, 3))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    a.send(&AgentMsg::Delta(delta(5, 4))).unwrap();
    a.send(&AgentMsg::Key(snapshot(6, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("key frame 6", || seq_of(&r, "ap1") == Some(6));
    let _watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });

    // A delta on the key frame applies.
    a.send(&AgentMsg::Delta(delta(7, 6))).unwrap();
    wait_for("delta 7", || seq_of(&r, "ap1") == Some(7));

    // A key frame deltas could not build on is refused, and asked for again.
    let b = vec![bss("wlan0", "Guest")];
    let twice = vec![station(MAC, 0, -50), station(MAC, 0, -50)];
    a.send(&AgentMsg::Key(snapshot(8, b, twice))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    assert_eq!(seq_of(&r, "ap1"), Some(7));
}

#[test]
fn roam_moves_client() {
    let r = controller(Timing::default());
    // From ap2 to ap1, against the order the APs are listed in.
    let mut from = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let mut to = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let on = |ap: &str, bss: &str| {
        let clients = r.c.state.read().clients();
        clients.len() == 1 && clients[0].ap == ap && clients[0].bss == bss
    };
    let s1 = snapshot(
        1,
        vec![bss("wlan5.42", "Guest")],
        vec![station(MAC, 0, -54)],
    );
    from.send(&AgentMsg::Key(s1)).unwrap();
    wait_for("the client on ap2", || on("ap2", "wlan5.42"));

    // ap2 still lists it (its next tick has not come), ap1 has it now.
    let s2 = snapshot(
        1,
        vec![bss("wlan2", "Guest"), bss("wlan6", "Guest")],
        vec![station(MAC, 1, -60)],
    );
    to.send(&AgentMsg::Key(s2)).unwrap();
    wait_for("the client on ap1", || on("ap1", "wlan6"));
    assert_eq!(seq_of(&r, "ap2"), Some(1));

    let body = body_of(r.c.metrics, "/metrics");
    let series: Vec<_> = body
        .lines()
        .filter(|l| l.starts_with("wifi_client_signal_dbm{"))
        .collect();
    assert_eq!(
        series,
        ["wifi_client_signal_dbm{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} -60"]
    );
}

/// A child process killed when the test ends, however it ends.
struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The controller binary, its log lines, and the addresses it reported.
pub struct Binary {
    proc: Proc,
    log: Receiver<String>,
    agents: SocketAddr,
    http: SocketAddr,
    metrics: SocketAddr,
}

pub fn spawn_binary(dir: &TestDir) -> Binary {
    let key = dir.path().join("key.pem");
    fs::write(&key, KEY_CONTROLLER).unwrap();
    let config = dir.path().join("config.toml");
    fs::write(
        &config,
        config_text(key.to_str().unwrap(), false, dir.path(), 420),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_u6e-controller"))
        .arg("--config")
        .arg(&config)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let proc = Proc(child);
    let (tx, log) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let line = wait_line(&log, |l| l.contains("agents on "));
    let addr = |after: &str| -> SocketAddr {
        let rest = line.split_once(after).unwrap().1;
        rest.split(',').next().unwrap().parse().unwrap()
    };
    Binary {
        proc,
        log,
        agents: addr("agents on "),
        http: addr("http on "),
        metrics: addr("metrics on "),
    }
}

/// The first log line that matches.
fn wait_line(log: &Receiver<String>, matches: impl Fn(&str) -> bool) -> String {
    let start = Instant::now();
    loop {
        let left = WAIT.saturating_sub(start.elapsed());
        let line = log.recv_timeout(left).expect("no such log line");
        if matches(&line) {
            return line;
        }
    }
}

/// Stopped (SIGTERM), the controller saves the clients' history and their
/// traffic before it exits, and started again it goes on from them.
#[test]
fn the_history_and_traffic_are_saved_when_the_controller_stops() {
    let dir = TestDir::new();
    let mut b = spawn_binary(&dir);
    let mut a = Agent::hello(b.agents, KEY_AP1, "ap1");
    let s = snapshot(1, vec![bss("wlan5", "Corp")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    let path = "/api/clients/02:00:00:00:00:01/history";
    let sessions = |http| {
        json_get(http, path)["sessions"]
            .as_array()
            .map_or(0, Vec::len)
    };
    wait_for("the client's session", || sessions(b.http) == 1);
    // Its traffic: the volume from the station's counters, its far ends
    // from the flows (the first summary of an AP only where they stand).
    let mut moved = station(MAC, 0, -54);
    (moved.rx_bytes, moved.tx_bytes) = (moved.rx_bytes + 3000, moved.tx_bytes + 90_000);
    a.send(&AgentMsg::Key(snapshot(
        2,
        vec![bss("wlan5", "Corp")],
        vec![moved],
    )))
    .unwrap();
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 100, 1000)])))
        .unwrap();
    a.send(&AgentMsg::Flows(flows_of(
        2,
        &[(1, 600, 61_000), (2, 50, 70)],
    )))
    .unwrap();
    let traffic = |http| {
        let (_, _, body) = get(http, "/api/clients/02:00:00:00:00:01/traffic", ADMIN);
        serde_json::from_str::<Value>(&body).unwrap()
    };
    wait_for("its traffic", || {
        traffic(b.http)["top"]
            .as_array()
            .is_some_and(|t| t.len() == 2)
    });
    let before = traffic(b.http);
    let day = &before["days"][0];
    assert_eq!(
        (day["up"].as_u64(), day["down"].as_u64()),
        (Some(3000), Some(90_000))
    );
    let top = &before["top"][0];
    assert_eq!(
        (top["ip"].as_str(), top["up"].as_u64(), top["down"].as_u64()),
        (Some("198.51.100.1"), Some(500), Some(60_000))
    );
    let pid = libc::pid_t::try_from(b.proc.0.id()).unwrap();
    // SAFETY: a signal to the child this test started and still holds.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    assert!(b.proc.0.wait().unwrap().success());
    for file in ["history", "traffic"] {
        let saved = fs::metadata(dir.path().join(file)).unwrap();
        assert_eq!(saved.permissions().mode() & 0o777, 0o600, "{file}");
    }
    let again = spawn_binary(&dir);
    assert_eq!(sessions(again.http), 1);
    assert_eq!(traffic(again.http), before);
}

#[test]
fn unknown_ap_not_listed() {
    let dir = TestDir::new();
    let b = spawn_binary(&dir);

    // TLS 1.3 completes the client's side first; the refusal shows at the read.
    let mut stranger = Agent::dial(b.agents, KEY_STRANGER).unwrap();
    let local = stranger.sock.0.local_addr().unwrap();
    let _ = stranger.send(&AgentMsg::Pong(0));
    assert!(stranger.recv().is_err());
    let refused = wait_line(&b.log, |l| {
        l.contains(&format!("{local}: handshake refused"))
    });
    let fp = tls::fingerprint(&identity(KEY_STRANGER).public_key());
    assert!(
        refused.contains(&format!("client key {fp} is not enrolled")),
        "{refused}"
    );

    let body = body_of(b.metrics, "/metrics");
    let up: Vec<_> = body
        .lines()
        .filter(|l| l.starts_with("wifi_ap_up"))
        .collect();
    assert_eq!(up, ["wifi_ap_up{ap=\"ap1\"} 0"]);

    // The enrolled AP is still served.
    let mut a = Agent::hello(b.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_line(&b.log, |l| l.contains("ap1 up from"));
    wait_for("ap1 up in the metrics", || {
        body_of(b.metrics, "/metrics").contains("wifi_ap_up{ap=\"ap1\"} 1\n")
    });
}

#[test]
fn watchers_set_tick() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("ap1 up", || r.c.state.read().ap("ap1").unwrap().is_up());

    let watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    // A second watcher changes nothing; the last one to leave does.
    let second = r.c.state.watch("ap1").unwrap();
    drop(watching);
    // A gap's WantKey comes next, not a tick for the watcher still there.
    a.send(&AgentMsg::Delta(delta(2, 1))).unwrap();
    assert_eq!(a.expect(), CtlMsg::WantKey);
    drop(second);
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });
    assert_eq!(r.c.state.read().watchers("ap1"), 0);

    // An AP that connects while watched hears so right after its Hello.
    let _watching = r.c.state.watch("ap1").unwrap();
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    let mut again = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(again.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
}

#[test]
fn second_connection_replaces_first() {
    let r = controller(Timing::default());
    let mut first = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    first
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("first key frame", || seq_of(&r, "ap1") == Some(1));
    assert!(first.expect_sync().is_empty());

    let mut second = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    // The first connection is closed, whatever it still sends.
    first.ends();
    assert_eq!(seq_of(&r, "ap1"), None, "the old snapshot is gone");
    second
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("second key frame", || seq_of(&r, "ap1") == Some(1));
    assert!(r.c.state.read().ap("ap1").unwrap().is_up());
}

#[test]
fn silent_agent_dropped() {
    let timing = Timing {
        ping: Duration::from_millis(200),
        silence: Duration::from_millis(1500),
        ..Timing::default()
    };
    let r = controller(timing);
    let up = |ap: &str| r.c.state.read().ap(ap).unwrap().is_up();

    // ap2 answers every ping; ap1 never says a word after its Hello.
    let mut talker = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let mut mute = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("both up", || up("ap1") && up("ap2"));
    let start = Instant::now();
    // Twice as many pings as fit in the silence that ends a session.
    for _ in 0..15 {
        match talker.recv().unwrap() {
            CtlMsg::Ping(n) => talker.send(&AgentMsg::Pong(n)).unwrap(),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(start.elapsed() >= timing.silence);
    wait_for("the mute one dropped", || !up("ap1"));
    assert!(up("ap2"));
    assert!(!up("ap1"));
    // The mute agent's connection was closed after its pings went unanswered.
    while let Ok(msg) = mute.recv() {
        assert!(matches!(msg, CtlMsg::Ping(_)), "{msg:?}");
    }
}

#[test]
fn metrics_exposition() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5.42", "Guest"), bss("wlan6", "say \"hi\" \\o/")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    let crash = EventKind::FwCrash { phy: "phy0".into() };
    a.send(&AgentMsg::Event(Event {
        at_ms: 5,
        kind: crash,
    }))
    .unwrap();
    wait_for("the crash", || {
        r.c.state.read().ap("ap1").unwrap().events.len() == 1
    });

    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_client_signal_dbm{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} -54",
        "wifi_client_rx_bytes_total{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} 123456",
        "wifi_client_tx_rate_bps{ap=\"ap1\",ssid=\"Guest\",mac=\"02:00:00:00:00:01\"} 72200000",
        "wifi_ap_up{ap=\"ap1\"} 1",
        "wifi_ap_up{ap=\"ap2\"} 0",
        "wifi_ap_uptime_seconds{ap=\"ap1\"} 3600",
        "wifi_ap_mem_available_bytes{ap=\"ap1\"} 204800000",
        "wifi_ap_nss_load_ratio{ap=\"ap1\"} 0.37",
        "wifi_temperature_celsius{ap=\"ap1\",zone=\"cpu\"} 47.5",
        "wifi_radio_up{ap=\"ap1\",phy=\"phy0\",band=\"5\"} 1",
        "wifi_radio_channel{ap=\"ap1\",phy=\"phy0\"} 36",
        "wifi_radio_txpower_dbm{ap=\"ap1\",phy=\"phy0\"} 23",
        "wifi_radio_noise_dbm{ap=\"ap1\",phy=\"phy0\"} -95",
        "wifi_radio_busy_seconds_total{ap=\"ap1\",phy=\"phy0\"} 2.5",
        "wifi_bss_stations{ap=\"ap1\",bss=\"wlan5.42\",ssid=\"Guest\"} 1",
        "wifi_bss_stations{ap=\"ap1\",bss=\"wlan6\",ssid=\"say \\\"hi\\\" \\\\o/\"} 0",
        "wifi_firmware_crashes_total{ap=\"ap1\",phy=\"phy0\"} 1",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    // In seconds, and a moment ago.
    let seen = metrics_of(&r, "wifi_agent_last_seen_timestamp_seconds{ap=\"ap1\"} ");
    let seen: f64 = seen[0].split(' ').nth(1).unwrap().parse().unwrap();
    let ago = now_ms() as f64 / 1000.0 - seen;
    assert!((0.0..WAIT.as_secs_f64()).contains(&ago), "{ago} s ago");
    for line in [
        format!("wifi_controller_protocol {PROTOCOL}"),
        format!("wifi_agent_protocol{{ap=\"ap1\"}} {PROTOCOL}"),
        "wifi_agent_compatible{ap=\"ap1\"} 1".to_owned(),
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    // ap2 has never dialed in: no protocol to tell.
    assert!(!body.contains("wifi_agent_protocol{ap=\"ap2\"}"), "{body}");
    assert!(promtool_accepts(&body));

    // A client that leaves takes its series with it.
    a.send(&AgentMsg::Delta(SnapshotDelta {
        removed: vec![MAC],
        ..delta(2, 1)
    }))
    .unwrap();
    wait_for("delta 2", || seq_of(&r, "ap1") == Some(2));
    let body = body_of(r.c.metrics, "/metrics");
    assert!(!body.contains("02:00:00:00:00:01"), "{body}");
    assert!(body.contains("wifi_bss_stations{ap=\"ap1\",bss=\"wlan5.42\",ssid=\"Guest\"} 0\n"));
    assert!(promtool_accepts(&body));
}

#[test]
fn rx_bytes_are_counted() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    a.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));
    let at_key = r.c.state.read().ap("ap1").unwrap().rx_bytes();
    // The handshake alone is over a kilobyte (ML-KEM's share).
    assert!(at_key > 1000, "{at_key}");
    a.send(&AgentMsg::Pong(1)).unwrap();
    wait_for("the pong's bytes", || {
        r.c.state.read().ap("ap1").unwrap().rx_bytes() > at_key
    });
}

/// The second frame of the agent whose first is [`HELLO_V0`]: a key frame
/// whose stations have no rate modes, as that agent wrote it.
const KEY_V0: &str = "640000000101901cfa01c09a0c25010363707598e605010470687930012450f823a1904ec413e807f403010105776c616e3002000000100105477565737404706879302a0102000000000100cacac0c407f1f72764c801030188b404aca5050708e807d00f003c2a";

/// What the log says of `ap` until it has been quiet for a while.
fn lines_of(log: &Receiver<String>, ap: &str) -> Vec<String> {
    let quiet = Duration::from_millis(500);
    std::iter::from_fn(|| log.recv_timeout(quiet).ok())
        .filter(|l| l.contains(ap))
        .collect()
}

#[test]
fn an_unversioned_agent_is_turned_away_once() {
    let dir = TestDir::new();
    let b = spawn_binary(&dir);
    let opening = [HELLO_V0, KEY_V0]
        .map(|h| mac::unhex_all(h).unwrap())
        .concat();
    // An old agent redials after each session; every one is turned away.
    for _ in 0..5 {
        let mut a = Agent::dial(b.agents, KEY_AP1).unwrap();
        a.send_bytes(&opening).unwrap();
        // The controller's version frame, which such an agent fails to read.
        assert_eq!(version::decode(&a.recv_body().unwrap()), PROTOCOL);
        a.ends();
    }
    let lines = lines_of(&b.log, "ap1");
    assert_eq!(lines.len(), 1, "{lines:#?}");
    assert!(
        lines[0].contains(&format!("protocol 0, this controller {PROTOCOL}")),
        "{}",
        lines[0]
    );

    let body = body_of(b.metrics, "/metrics");
    for line in [
        "wifi_ap_up{ap=\"ap1\"} 0".to_owned(),
        "wifi_agent_protocol{ap=\"ap1\"} 0".to_owned(),
        "wifi_agent_compatible{ap=\"ap1\"} 0".to_owned(),
        format!("wifi_controller_protocol {PROTOCOL}"),
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
    let ap1 = &json_get(b.http, "/api/aps")["ap1"];
    assert_eq!(ap1["up"], false);
    assert_eq!(ap1["mismatch"], json!({"ap": 0, "controller": PROTOCOL}));
}

/// An agent of protocol 1, from before flows and commands, would misread the
/// commands this controller sends, and one of a newer protocol says what this
/// controller cannot read: the version frame turns each away.
#[test]
fn an_agent_of_another_protocol_is_turned_away() {
    let r = controller(Timing::default());
    let up = |ap: &str| r.c.state.read().ap(ap).unwrap().is_up();
    let newer = PROTOCOL + 1;
    for theirs in [1, newer] {
        for _ in 0..3 {
            let (mut a, ours) = Agent::versioned(r.c.agents, KEY_AP1, theirs);
            assert_eq!(ours, PROTOCOL);
            a.ends();
        }
        let ap1 = &json_get(r.c.http, "/api/aps")["ap1"];
        assert_eq!(ap1["up"], false);
        let mismatch = json!({"ap": theirs, "controller": PROTOCOL});
        assert_eq!(ap1["mismatch"], mismatch);
        let body = body_of(r.c.metrics, "/metrics");
        for line in [
            format!("wifi_agent_protocol{{ap=\"ap1\"}} {theirs}"),
            "wifi_agent_compatible{ap=\"ap1\"} 0".to_owned(),
        ] {
            assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
        }
    }

    // Updated to this protocol, it is served again.
    let _a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    wait_for("ap1 up", || up("ap1"));
    let ap1 = &json_get(r.c.http, "/api/aps")["ap1"];
    assert!(ap1.get("mismatch").is_none(), "{ap1}");
    let body = body_of(r.c.metrics, "/metrics");
    let line = "wifi_agent_compatible{ap=\"ap1\"} 1";
    assert!(body.lines().any(|l| l == line), "{body}");

    // An AP that comes back with another protocol ends the session it held.
    let mut old = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    wait_for("ap2 up", || up("ap2"));
    let (mut a, _) = Agent::versioned(r.c.agents, KEY_AP2, newer);
    a.ends();
    assert!(!up("ap2"));
    old.ends();
}

/// An AP's key decides which AP a session is: an agent that names itself by
/// another host name, in its Hello or later, is turned away and counted,
/// and nothing is sent to it. Here ap2's key claims ap1's host name while
/// ap1 is away.
#[test]
fn an_agent_naming_another_ap_is_turned_away() {
    let r = controller(Timing::default());
    let mut impostor = Agent::hello(r.c.agents, KEY_AP2, "ap1");
    impostor
        .send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    impostor.ends();
    let state = r.c.state.read();
    assert!(!state.ap("ap1").unwrap().is_up());
    assert!(!state.ap("ap2").unwrap().is_up());
    drop(state);

    // ap1's configuration, with ap1 away: not sent to the impostor.
    assert_eq!(
        apply_now(&r, "ap1", radios(1)),
        Err("ap1 is not connected".into())
    );

    // ap2's own key, its own name first and another one later.
    let mut ap2 = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    ap2.send(&AgentMsg::Key(snapshot(1, Vec::new(), Vec::new())))
        .unwrap();
    ap2.expect_sync();
    wait_for("ap2", || r.c.state.read().ap("ap2").unwrap().is_up());
    ap2.send(&AgentMsg::Hello(Hello {
        ap: "ap1".into(),
        manifest: "image: test".into(),
        kernel: String::new(),
        hostapd: String::new(),
        agent: String::new(),
    }))
    .unwrap();
    ap2.ends();
    wait_for("ap2 turned away", || {
        !r.c.state.read().ap("ap2").unwrap().is_up()
    });
    assert_eq!(
        metrics_of(&r, "wifi_agent_identity_refused_total"),
        [
            "wifi_agent_identity_refused_total{ap=\"ap1\"} 0",
            "wifi_agent_identity_refused_total{ap=\"ap2\"} 2",
        ]
    );
}
