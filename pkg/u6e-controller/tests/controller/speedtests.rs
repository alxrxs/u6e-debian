use super::*;

/// What the AP speed tests of these tests take: a second each way, four
/// chunks at most.
fn quick_tests(open: Duration, run: Duration) -> Timing {
    let mut t = Timing::default();
    t.speedtest.ap = u6e_controller::speedtest::ap::Limits {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
        open,
        run,
    };
    t
}

impl Agent {
    /// A test connection of the AP `pem` opening test `id`, the protocols
    /// agreed.
    fn open_test(addr: SocketAddr, pem: &str, id: u64) -> Agent {
        let (mut t, theirs) = Agent::versioned(addr, pem, PROTOCOL);
        assert_eq!(theirs, PROTOCOL);
        t.send(&AgentMsg::SpeedTestOpen { id }).unwrap();
        t
    }

    /// Reads one direction's chunks to their end; their filler bytes.
    fn take_chunks(&mut self) -> io::Result<u64> {
        let mut c = Chunks::default();
        loop {
            let closed = match self.conn.reader().read_to_end(&mut self.buf) {
                Ok(_) => true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => return Err(e),
            };
            let used = c.take(&self.buf).map_err(io::Error::other)?;
            self.buf.drain(..used);
            if c.ended() {
                return Ok(c.bytes());
            }
            if closed || self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// Sends chunks of `lens` and the end.
    fn send_chunks(&mut self, lens: &[usize]) {
        let zeros = vec![0; CHUNK];
        for &len in lens {
            self.send_bytes(&speedtest::header(len)).unwrap();
            self.send_bytes(&zeros[..len]).unwrap();
        }
        self.send_bytes(&speedtest::header(0)).unwrap();
    }
}

/// An admin asks `ap` for a speed test, which `a` answers as started; the
/// test's id.
fn ask_test(r: &Running, a: &mut Agent, ap: &str) -> u64 {
    let http = r.c.http;
    let path = format!("/api/aps/{ap}/speedtest");
    let asked = thread::spawn(move || post(http, &path, &by_admin(), "{}"));
    let kind = CommandKind::SpeedTest {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
    };
    let id = a.expect_command(kind);
    a.reply(id, true, "started");
    let (status, body) = asked.join().unwrap();
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["id"], id.to_string());
    id
}

fn test_status(r: &Running, id: u64) -> Option<&'static str> {
    let s = r.c.state.read();
    s.speedtests.ap_test(id).map(|t| t.status.name())
}

#[test]
fn an_ap_speed_test_runs_on_a_connection_of_its_own() {
    let r = controller(quick_tests(WAIT, WAIT));
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let id = ask_test(&r, &mut a, "ap1");
    assert_eq!(test_status(&r, id), Some("running"));
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    // The download: the four chunks the limits allow, well within its second.
    assert_eq!(t.take_chunks().unwrap(), 4 * CHUNK as u64);
    t.send_chunks(&[CHUNK, CHUNK, 7]);
    let report = SpeedTestReport {
        id,
        down_bytes: 4 * CHUNK as u64,
        down_us: 200_000,
        cpu_down: u6e_proto::msg::CpuUse {
            busy_permille: 615,
            thread_permille: 980,
        },
        cpu_up: u6e_proto::msg::CpuUse {
            busy_permille: 700,
            thread_permille: 990,
        },
    };
    t.send(&AgentMsg::SpeedTestReport(report)).unwrap();
    wait_for("the test's end", || test_status(&r, id) == Some("done"));
    let res =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .result
            .unwrap();
    assert_eq!(res.down.bytes, 4 * CHUNK as u64);
    assert_eq!(res.up.bytes, 2 * CHUNK as u64 + 7);
    // 262 144 B in 0.2 s, as the agent timed it.
    assert_eq!(res.down.bits_per_second().round(), 10_485_760.0);
    assert!(res.up.us > 0);
    let v = ws_speedtests(&r);
    assert_eq!(v[0]["status"], "done");
    assert_eq!(v[0]["cpu"]["down"]["busy"], 61.5);
    assert_eq!(v[0]["user"], "alice");
    let events = json_get(r.c.http, "/api/events");
    let ev = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "speedtest")
        .unwrap();
    assert_eq!(ev["ok"], true, "{ev}");
    let detail = ev["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("download 10.5 Mbit/s, upload ")
            && detail
                .ends_with("the AP's CPU 61 % and 70 %, the test's own 98 % and 99 % of a core"),
        "{detail}"
    );
    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"ap\",result=\"ok\"} 1",
        "wifi_speedtests_total{kind=\"ap\",result=\"refused\"} 0",
        "wifi_ap_speedtest_bytes_per_second{ap=\"ap1\",direction=\"down\"} 1310720",
        "wifi_ap_speedtest_cpu_busy_ratio{ap=\"ap1\",direction=\"up\"} 0.7",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(metrics_of(&r, "wifi_ap_speedtest_timestamp_seconds{ap=\"ap1\"}").len() == 1);
    assert!(promtool_accepts(&body));
}

/// The live view's speed tests, as a WebSocket's first state has them.
fn ws_speedtests(r: &Running) -> Value {
    let mut ui = Ui::subscribe(r.c.http, json!("*"));
    ui.recv()["key"]["speedtests"]["aps"].clone()
}

#[test]
fn an_ap_speed_test_is_an_admins_and_one_at_a_time() {
    let r = controller(quick_tests(WAIT, WAIT));
    let mut a1 = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let path = "/api/aps/ap1/speedtest";
    let viewer = by_a_viewer();
    assert_eq!(post(r.c.http, path, &viewer, "{}").0, 403);
    assert_eq!(post(r.c.http, path, ADMIN, "{}").0, 403, "cross-site");
    let admin = by_admin();
    // ap2 is configured but not connected.
    let (status, body) = post(r.c.http, "/api/aps/ap2/speedtest", &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("ap2 is not connected"))
    );
    assert_eq!(
        post(r.c.http, "/api/aps/ap9/speedtest", &admin, "{}").0,
        404
    );
    // A held AP is not tested.
    r.c.state.write().hold("ap1", "maintenance").unwrap();
    let (status, body) = post(r.c.http, path, &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("ap1 is held: maintenance"))
    );
    r.c.state.write().release("ap1").unwrap();
    // Refused by the AP (one runs there already).
    let http = r.c.http;
    let asked = thread::spawn(move || post(http, path, &by_admin(), "{}"));
    let kind = CommandKind::SpeedTest {
        secs: 1,
        max_bytes: 4 * CHUNK as u64,
    };
    let id = a1.expect_command(kind.clone());
    a1.reply(id, false, "a speed test runs already");
    let (status, body) = asked.join().unwrap();
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("a speed test runs already"))
    );
    assert_eq!(test_status(&r, id), Some("failed"));
    // While one runs, no other, and no configuration or radio command to its AP.
    let mut a2 = ap_with_client(&r, KEY_AP2, "ap2", &[]);
    let id = ask_test(&r, &mut a1, "ap1");
    let (status, body) = post(r.c.http, "/api/aps/ap2/speedtest", &admin, "{}");
    assert_eq!(
        (status, body["error"].as_str()),
        (409, Some("a speed test of ap1 runs"))
    );
    let refused =
        r.c.state
            .write()
            .apply_config("ap1", Vec::new())
            .unwrap_err();
    assert_eq!(refused, "a speed test of ap1 runs");
    a2.hears_nothing(Duration::from_millis(100));
    let body = body_of(r.c.metrics, "/metrics");
    let refusals = "wifi_speedtests_total{kind=\"ap\",result=\"refused\"} 3";
    assert!(body.lines().any(|l| l == refusals), "{body}");
    drop(Agent::open_test(r.c.agents, KEY_AP1, id));
    wait_for("the test's end", || test_status(&r, id) == Some("failed"));
}

/// The page that asked for a test went away while its AP had not answered:
/// the test ends all the same, and holds up no later one.
#[test]
fn a_test_whose_page_went_away_still_ends() {
    let mut timing = quick_tests(WAIT, WAIT);
    timing.command = Duration::from_millis(500);
    let r = controller(timing);
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let admin = by_admin();
    let page = open(
        r.c.http,
        "POST /api/aps/ap1/speedtest HTTP/1.1",
        &admin,
        0,
        &[],
    );
    let CtlMsg::Command(asked) = a.expect() else {
        panic!("not the test's command");
    };
    drop(page);
    wait_for("the test's end", || {
        test_status(&r, asked.id) == Some("failed")
    });
    a.reply(asked.id, true, "started");
    ask_test(&r, &mut a, "ap1");
}

#[test]
fn only_the_ap_a_test_was_asked_of_opens_it_once_and_in_time() {
    let r = controller(quick_tests(Duration::from_millis(600), WAIT));
    let mut a1 = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let _a2 = ap_with_client(&r, KEY_AP2, "ap2", &[]);
    let id = ask_test(&r, &mut a1, "ap1");
    // Another AP's key, or an id no test has: closed without a byte.
    for (pem, id) in [(KEY_AP2, id), (KEY_AP1, id + 100)] {
        let mut t = Agent::open_test(r.c.agents, pem, id);
        assert_eq!(
            t.take_chunks().unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }
    assert_eq!(test_status(&r, id), Some("running"));
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(t.take_chunks().unwrap(), 4 * CHUNK as u64);
    // A second opening of the same test is refused while the first runs.
    let mut again = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(
        again.take_chunks().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    drop(t);
    wait_for("the test's end", || test_status(&r, id) == Some("failed"));
    // A test its AP never opens fails once its time to open is up.
    let id = ask_test(&r, &mut a1, "ap1");
    wait_for("the unopened test's end", || {
        test_status(&r, id) == Some("failed")
    });
    let detail =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .detail
            .clone();
    assert_eq!(detail, "the AP did not open the test's connection in 600ms");
    let mut late = Agent::open_test(r.c.agents, KEY_AP1, id);
    assert_eq!(
        late.take_chunks().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn an_ap_that_stalls_its_test_fails_it_at_its_time() {
    let r = controller(quick_tests(WAIT, Duration::from_millis(1500)));
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let id = ask_test(&r, &mut a, "ap1");
    let mut t = Agent::open_test(r.c.agents, KEY_AP1, id);
    t.take_chunks().unwrap();
    // No upload, no report.
    wait_for("the stalled test's end", || {
        test_status(&r, id) == Some("failed")
    });
    let detail =
        r.c.state
            .read()
            .speedtests
            .ap_test(id)
            .unwrap()
            .detail
            .clone();
    assert_eq!(detail, "not over in 1.5s");
    let events = json_get(r.c.http, "/api/events");
    let failed = events.as_array().unwrap().iter().any(|e| {
        e["action"] == "speedtest" && e["ok"] == false && e["detail"] == "not over in 1.5s"
    });
    assert!(failed, "{events}");
}

/// What the client speed tests of these tests take: a second each way,
/// 3 MiB at most.
fn quick_client_tests() -> Timing {
    let mut t = Timing::default();
    t.speedtest.client.secs = 1;
    t.speedtest.client.max_bytes = 3 << 20;
    t
}

/// The headers of the UI's own page of `user`, from `address` as the
/// sign-in proxy says it.
fn page_of(user: &str, address: &str) -> String {
    format!("{SAME_SITE}X-Forwarded-Preferred-Username: {user}\r\nX-Forwarded-For: {address}\r\n")
}

/// An AP with `MAC` on it, whose flows show it at 192.0.2.10.
fn ap_with_addressed_client(r: &Running) -> Agent {
    let mut a = ap_with_client(r, KEY_AP1, "ap1", &[]);
    a.send(&AgentMsg::Flows(flows_of(1, &[(1, 10, 10)])))
        .unwrap();
    let ip = IpAddr::from([192, 0, 2, 10]);
    wait_for("the client's address", || {
        r.c.state.read().identity(&MAC).addresses.contains(&ip)
    });
    a
}

#[test]
fn a_client_speed_test_is_timed_both_ways_and_attributed_by_its_address() {
    let r = controller(quick_client_tests());
    let _a = ap_with_addressed_client(&r);
    // The proxy's entry is the last; what the client sent before it is not.
    let page = page_of("alice", "192.0.2.99, 192.0.2.10");
    let (status, started) = post(r.c.http, "/api/speedtest", &page, "{}");
    assert_eq!(status, 200, "{started}");
    let id = started["id"].as_str().unwrap().to_owned();
    assert_eq!(id.len(), 32);
    // What the page is to keep to.
    let kept = (
        &started["secs"],
        &started["body_max"],
        &started["in_flight"],
    );
    assert_eq!(kept, (&json!(1), &json!(8 << 20), &json!(2)));
    assert_eq!(started["client"]["mac"], "02:00:00:00:00:01");
    assert_eq!(started["client"]["ap"], "ap1");
    assert_eq!(started["client"]["band"], "5");
    assert_eq!(started["client"]["signal"], -54);
    let alice = "X-Forwarded-Preferred-Username: alice\r\n";
    let (status, head, bytes) = get_file(r.c.http, &format!("/api/speedtest/{id}/down"), alice);
    assert_eq!(status, 200, "{head}");
    // On loopback the bytes run out before the second does.
    assert_eq!(bytes.len(), 3 << 20);
    let (status, _, _) = get_file(r.c.http, &format!("/api/speedtest/{id}/down"), alice);
    assert_eq!(status, 409, "once a test");
    let bytes_page = format!("Origin: {ORIGIN}\r\n{alice}");
    let body = "u".repeat(1 << 20);
    for _ in 0..2 {
        let (status, head, _) = http(
            r.c.http,
            "POST",
            &format!("/api/speedtest/{id}/up"),
            &bytes_page,
            &body,
        );
        assert_eq!(status, 200, "{head}");
    }
    // The browser claims more than was sent: it is held to what was.
    let (status, done) = post(
        r.c.http,
        &format!("/api/speedtest/{id}/done"),
        &page,
        r#"{"down_bytes": 9999999, "down_ms": 2000}"#,
    );
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["status"], "done");
    assert_eq!(done["down"]["bytes"], 3 << 20);
    assert_eq!(done["down"]["ms"], 2000);
    assert_eq!(done["up"]["bytes"], 2 << 20);
    assert!(done.get("moved").is_none(), "{done}");
    let events = json_get(r.c.http, "/api/events");
    let ev = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "speedtest")
        .unwrap();
    assert_eq!(
        (&ev["ok"], &ev["mac"], &ev["ap"]),
        (&json!(true), &json!("02:00:00:00:00:01"), &json!("ap1"))
    );
    let detail = ev["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("download 12.6 Mbit/s, upload "),
        "{detail}"
    );
    assert!(
        detail.contains("from 192.0.2.10 on 5 GHz at -54 dBm, rates "),
        "{detail}"
    );
    let mine = json_get_as(r.c.http, "/api/speedtest", alice);
    assert_eq!(mine["tests"].as_array().unwrap().len(), 1);
    let theirs = json_get_as(r.c.http, "/api/speedtest", BOB);
    assert!(theirs["tests"].as_array().unwrap().is_empty());
    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"client\",result=\"ok\"} 1",
        "wifi_client_speedtest_bytes_per_second{ap=\"ap1\",band=\"5\",direction=\"down\"} 1572864",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
    assert!(promtool_accepts(&body));
}

#[test]
fn client_speed_tests_are_their_users_and_limited() {
    let mut timing = quick_client_tests();
    timing.speedtest.client.abandon = Duration::from_millis(300);
    let r = controller(timing);
    let start =
        |user: &str, address: &str| post(r.c.http, "/api/speedtest", &page_of(user, address), "{}");
    // An address no Wi-Fi client has: tested all the same, unattributed.
    let (status, a) = start("alice", "198.51.100.7");
    assert_eq!((status, &a["client"]), (200, &Value::Null));
    let (status, again) = start("alice", "198.51.100.7");
    assert_eq!(
        (status, again["error"].as_str()),
        (429, Some("a test of yours runs"))
    );
    let (status, b) = start("bob", "2001:db8::7");
    assert_eq!(status, 200, "{b}");
    let (status, c) = start("carol", "198.51.100.8");
    assert_eq!(
        (status, c["error"].as_str()),
        (429, Some("2 tests run already: try again in a minute"))
    );
    // Not from the UI's page, not signed in, or no address said.
    let no_origin = "Content-Type: application/json\r\nX-Forwarded-Preferred-Username: carol\r\nX-Forwarded-For: 198.51.100.8\r\n";
    assert_eq!(post(r.c.http, "/api/speedtest", no_origin, "{}").0, 403);
    let anon = format!("{SAME_SITE}X-Forwarded-For: 198.51.100.8\r\n");
    assert_eq!(post(r.c.http, "/api/speedtest", &anon, "{}").0, 403);
    let nowhere = format!("{SAME_SITE}X-Forwarded-Preferred-Username: carol\r\n");
    assert_eq!(post(r.c.http, "/api/speedtest", &nowhere, "{}").0, 400);
    // Another user's test is not found.
    let bob_id = b["id"].as_str().unwrap();
    let alice = "X-Forwarded-Preferred-Username: alice\r\n";
    let (status, head, _) = get_file(r.c.http, &format!("/api/speedtest/{bob_id}/down"), alice);
    assert_eq!(status, 404, "{head}");
    // A body said to be past 8 MiB is refused before a byte of it is read.
    let a_id = a["id"].as_str().unwrap();
    let up = format!("/api/speedtest/{a_id}/up");
    let post_up = format!("POST {up} HTTP/1.1");
    let big = open(
        r.c.http,
        &post_up,
        &format!("Origin: {ORIGIN}\r\n{alice}"),
        (8 << 20) + 1,
        &[],
    );
    assert_eq!(answer(big).0, 413);
    // An upload from another site's page is refused.
    let (status, head, _) = http(r.c.http, "POST", &up, alice, "x");
    assert_eq!(status, 403, "{head}");
    // Unfinished, they are abandoned.
    thread::sleep(Duration::from_millis(400));
    u6e_controller::speedtest::client::expire(&mut r.c.state.write());
    let (status, _) = post(
        r.c.http,
        &format!("/api/speedtest/{a_id}/done"),
        &page_of("alice", "198.51.100.7"),
        r#"{"down_bytes": 1, "down_ms": 1}"#,
    );
    assert_eq!(status, 409);
    let events = json_get(r.c.http, "/api/events");
    let abandoned = events.as_array().unwrap().iter().filter(|e| {
        e["action"] == "speedtest"
            && e["ok"] == false
            && e["detail"]
                .as_str()
                .is_some_and(|d| d.starts_with("not finished in time"))
    });
    assert_eq!(abandoned.count(), 2, "{events}");
    let (status, _) = start("carol", "198.51.100.8");
    assert_eq!(status, 200);
    let body = body_of(r.c.metrics, "/metrics");
    for line in [
        "wifi_speedtests_total{kind=\"client\",result=\"refused\"} 2",
        "wifi_speedtests_total{kind=\"client\",result=\"failed\"} 2",
    ] {
        assert!(body.lines().any(|l| l == line), "missing {line}\n{body}");
    }
}

/// A started client test of alice's, from an address no client has; its id.
fn alices_test(r: &Running) -> String {
    let (status, started) = post(
        r.c.http,
        "/api/speedtest",
        &page_of("alice", "198.51.100.7"),
        "{}",
    );
    assert_eq!(status, 200, "{started}");
    started["id"].as_str().unwrap().to_owned()
}

#[test]
fn a_client_test_reads_two_upload_bodies_at_once_and_holds_none() {
    let mut timing = quick_client_tests();
    timing.speedtest.client.secs = 10;
    let r = controller(timing);
    let id = alices_test(&r);
    let up = format!("/api/speedtest/{id}/up");
    let post_up = format!("POST {up} HTTP/1.1");
    let alice = format!("Origin: {ORIGIN}\r\nX-Forwarded-Preferred-Username: alice\r\n");
    // Two slow bodies of 8 MiB each hold their places; a third is refused.
    let slow = || open(r.c.http, &post_up, &alice, 8 << 20, &[7; 4096]);
    let (one, two) = (slow(), slow());
    let reading = |n: u8| r.c.state.read().speedtests.clients[0].up_in_flight == n;
    wait_for("both bodies being read", || reading(2));
    let (status, head, body) = http(r.c.http, "POST", &up, &alice, "x");
    assert_eq!(status, 429, "{head} {body}");
    // A body that broke off gives its place back.
    drop(one);
    drop(two);
    wait_for("both places given back", || reading(0));
    let (status, head, body) = http(r.c.http, "POST", &up, &alice, "x");
    assert_eq!(status, 200, "{head} {body}");
    // What came of the broken bodies counted, frame by frame: 8 KiB and 1.
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["bytes"], 8193);
}

#[test]
fn a_slow_upload_body_is_cut_at_the_uploads_time_and_none_counts_after_the_end() {
    let r = controller(quick_client_tests());
    let id = alices_test(&r);
    let up = format!("/api/speedtest/{id}/up");
    let post_up = format!("POST {up} HTTP/1.1");
    let alice = format!("Origin: {ORIGIN}\r\nX-Forwarded-Preferred-Username: alice\r\n");
    let start = Instant::now();
    let slow = open(r.c.http, &post_up, &alice, 1 << 20, &[7; 4096]);
    // Cut at the upload's second and its slack, not when the body ends.
    assert_eq!(answer(slow).0, 409);
    let took = start.elapsed();
    assert!(took >= Duration::from_secs(3) && took < WAIT, "{took:?}");
    // Ended, a test takes no more bytes.
    let (status, head, _) = get_file(
        r.c.http,
        &format!("/api/speedtest/{id}/down"),
        "X-Forwarded-Preferred-Username: alice\r\n",
    );
    assert_eq!(status, 200, "{head}");
    let mut late = open(r.c.http, &post_up, &alice, 1 << 20, &[]);
    // A time no browser measures counts as the longest there is.
    let (status, done) = post(
        r.c.http,
        &format!("/api/speedtest/{id}/done"),
        &page_of("alice", "198.51.100.7"),
        r#"{"down_bytes": 1, "down_ms": 18446744073709551615}"#,
    );
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["down"]["bits_per_second"], 0.0);
    assert_eq!(done["up"]["bytes"], 4096);
    late.write_all(&[7; 4096]).unwrap();
    assert_eq!(answer(late).0, 409);
    let mine = json_get_as(
        r.c.http,
        "/api/speedtest",
        "X-Forwarded-Preferred-Username: alice\r\n",
    );
    assert_eq!(mine["tests"][0]["up"]["bytes"], 4096);
}

#[test]
fn an_address_two_clients_claim_names_neither() {
    let r = controller(quick_client_tests());
    let _a = ap_with_addressed_client(&r);
    let other = [0x02, 0, 0, 0, 0, 0x02];
    let mut b = Agent::hello(r.c.agents, KEY_AP2, "ap2");
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(other, 0, -60)]);
    b.send(&AgentMsg::Key(s)).unwrap();
    b.expect_sync();
    let mut f = flows_of(1, &[(1, 10, 10)]);
    f.clients[0].mac = other;
    b.send(&AgentMsg::Flows(f)).unwrap();
    let ip = IpAddr::from([192, 0, 2, 10]);
    wait_for("the second client's address", || {
        r.c.state.read().identity(&other).addresses.contains(&ip)
    });
    let (status, started) = post(
        r.c.http,
        "/api/speedtest",
        &page_of("alice", "192.0.2.10"),
        "{}",
    );
    assert_eq!(
        (status, &started["client"]),
        (200, &Value::Null),
        "{started}"
    );
}

/// A download nobody reads stalls the controller's writes; past its stall
/// time the connection is ended, rather than resumed when the page reads
/// again and run to the test's 10 s and gigabyte.
#[test]
fn a_download_nobody_reads_is_ended_at_its_stall_time() {
    let r = controller(Timing {
        ui_stall: Duration::from_secs(1),
        ..Timing::default()
    });
    let id = alices_test(&r);
    let mut sock = TcpStream::connect(r.c.http).unwrap();
    write!(
        sock,
        "GET /api/speedtest/{id}/down HTTP/1.0\r\nHost: x\r\nX-Forwarded-Preferred-Username: alice\r\n\r\n"
    )
    .unwrap();
    // The socket buffers fill, the writes stall, and the stall time passes.
    thread::sleep(Duration::from_secs(3));
    let start = Instant::now();
    let mut got = 0u64;
    let mut buf = vec![0; 1 << 16];
    loop {
        match sock.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n as u64,
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "still sending after {got} B"
        );
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert!(got < 200 << 20, "{got} B: the download went on");
}
