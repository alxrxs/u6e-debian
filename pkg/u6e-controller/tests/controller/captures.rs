use super::*;

#[test]
fn a_capture_is_streamed_kept_and_downloaded_by_an_admin() {
    use u6e_proto::msg::{CaptureChunk, CaptureMechanism, CaptureState};
    let r = controller(Timing::default());
    let admin = by_admin();
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 128, "filter": {"proto": "tcp", "port": 443, "host": null}}"#;
    let (status, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 202, "{started}");
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let CtlMsg::CaptureStart(req) = a.expect() else {
        panic!()
    };
    assert_eq!(
        (req.id, req.mac, req.secs, req.max_bytes, req.snaplen),
        (id, MAC, 60, 1_000_000, 128)
    );
    // One capture an AP at a time.
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 409);
    let state = |running, reason: &str| {
        AgentMsg::Capture(CaptureState {
            id,
            running,
            mechanism: Some(CaptureMechanism::OffOffload),
            bytes: 0,
            packets: 2,
            dropped: 0,
            reason: reason.into(),
        })
    };
    a.send(&state(true, "started")).unwrap();
    let data = [b"\x0a\x0d\x0d\x0ahead".to_vec(), b"packets".to_vec()];
    for (seq, d) in data.iter().enumerate() {
        let c = CaptureChunk {
            id,
            seq: seq as u64,
            data: d.clone(),
        };
        a.send(&AgentMsg::CaptureChunk(c)).unwrap();
        assert_eq!(
            a.expect(),
            CtlMsg::CaptureAck {
                id,
                seq: seq as u64
            }
        );
    }
    // Stopped by an admin: the AP is told, its end comes as it ends.
    let (status, _) = post(r.c.http, &format!("/api/captures/{id}/stop"), &admin, "");
    assert_eq!(status, 202);
    assert_eq!(a.expect(), CtlMsg::CaptureStop { id });
    a.send(&state(false, "stopped")).unwrap();
    let path = format!("/api/captures/{id}/file");
    wait_for("the capture's end", || {
        let s = r.c.state.read();
        s.captures.get(id).is_some_and(|c| !c.running)
    });
    let (status, head, bytes) = get_file(r.c.http, &path, ADMIN);
    assert_eq!(status, 200, "{head}");
    assert!(
        head.to_lowercase()
            .contains("content-disposition: attachment; filename=\"ap1-020000000001-"),
        "{head}"
    );
    assert_eq!(bytes, data.concat());
    // Not an admin, or no such capture.
    let (status, head, _) = get_file(r.c.http, &path, BOB);
    assert_eq!(status, 403, "{head}");
    let (status, head, _) = get_file(r.c.http, "/api/captures/1/file", ADMIN);
    assert_eq!(status, 404, "{head}");
    // A file that is there and cannot be read is another matter.
    let file = {
        let captures = &r.c.state.read().captures;
        captures.path(captures.list[0].id).unwrap()
    };
    fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();
    let (status, head, _) = get_file(r.c.http, &path, ADMIN);
    assert_eq!(status, 500, "{head}");
    // Its start, the stop asked and its end are events naming who.
    let events = json_get(r.c.http, "/api/events");
    let captures: Vec<&Value> = events
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "capture")
        .collect();
    assert_eq!(captures.len(), 3, "{captures:?}");
    assert!(captures.iter().all(|e| e["user"] == "alice"));
    let ok = "wifi_actions_total{action=\"capture\",result=\"ok\"} 1";
    assert!(metrics_of(&r, "wifi_actions_total{action=\"capture\"").contains(&ok.to_owned()));
}

#[test]
fn the_captures_are_shown_to_admins_only() {
    let r = controller(Timing::default());
    let admin = by_admin();
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#;
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    assert_eq!(status, 202);
    assert!(matches!(a.expect(), CtlMsg::CaptureStart(_)));
    let open = |headers: &[(&'static str, &str)]| {
        let mut ui = Ui::open(r.c.http, headers).unwrap();
        ui.send(&json!({"subscribe": "*"}));
        ui
    };
    let mut admins = open(&ADMIN_PAGE);
    let key = admins.recv();
    assert_eq!(
        key["key"]["captures"].as_array().map(Vec::len),
        Some(1),
        "{key}"
    );
    // Who captured whom, when and how is the admins' alone; the page's
    // other viewers are never sent it, in the key or in a patch.
    let mut viewers = open(&VIEWER_PAGE);
    let key = viewers.recv();
    assert!(
        key["key"].is_object() && key["key"].get("captures").is_none(),
        "{key}"
    );
}

#[test]
fn a_captures_record_is_everyones_and_its_detail_the_admins() {
    let r = controller(Timing::default());
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let open = |headers: &[(&'static str, &str)]| {
        let mut ui = Ui::open(r.c.http, headers).unwrap();
        ui.send(&json!({"subscribe": "*"}));
        assert!(ui.recv()["key"].is_object());
        ui
    };
    let mut admins = open(&ADMIN_PAGE);
    let mut viewers = open(&VIEWER_PAGE);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": "tcp", "port": 443, "host": null}}"#;
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), &by_admin(), body);
    assert_eq!(status, 202);
    while !matches!(a.expect(), CtlMsg::CaptureStart(_)) {}
    let capture = |events: &Value| -> Value {
        let all = events.as_array().unwrap();
        all.iter()
            .find(|e| e["action"] == "capture")
            .cloned()
            .unwrap()
    };
    let live = |ui: &mut Ui| ui.find(|m| m.get("events").map(capture));
    let shown = |e: &Value| {
        e["detail"]
            .as_str()
            .unwrap()
            .contains("filter tcp port 443")
    };
    let hidden = |e: &Value| {
        // Who captured which client, on which AP and when stays plain.
        e["user"] == "alice"
            && e["mac"] == "02:00:00:00:00:01"
            && e["ap"] == "ap1"
            && e["at"].is_u64()
            && e["detail"] == "its details are the admins'"
    };
    let e = live(&mut admins);
    assert!(shown(&e), "{e}");
    let e = live(&mut viewers);
    assert!(hidden(&e), "{e}");
    let get = |path: &str, headers: &str| {
        let (status, head, body) = get_file(r.c.http, path, headers);
        assert_eq!(status, 200, "{head}");
        serde_json::from_slice::<Value>(&body).unwrap()
    };
    let bob = BOB;
    let e = capture(&get("/api/events", ADMIN));
    assert!(shown(&e), "{e}");
    let e = capture(&get("/api/events", bob));
    assert!(hidden(&e), "{e}");
    let history = format!("{CLIENT}/history");
    let e = capture(&get(&history, ADMIN)["timeline"]);
    assert!(shown(&e), "{e}");
    let e = capture(&get(&history, bob)["timeline"]);
    assert!(
        e["user"] == "alice" && e["detail"] == "its details are the admins'",
        "{e}"
    );
}

#[test]
fn a_capture_chunk_out_of_place_stops_it_and_a_gone_link_ends_it() {
    use u6e_proto::msg::CaptureChunk;
    let r = controller(Timing::default());
    let admin = by_admin();
    let mut a = ap_with_client(&r, KEY_AP1, "ap1", &[]);
    let body = r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#;
    let (_, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let _ = a.expect();
    let c = CaptureChunk {
        id,
        seq: 3,
        data: vec![1, 2, 3],
    };
    a.send(&AgentMsg::CaptureChunk(c)).unwrap();
    assert_eq!(a.expect(), CtlMsg::CaptureStop { id });
    let reason = r.c.state.read().captures.get(id).unwrap().reason.clone();
    assert!(reason.contains("chunk 3 came where 0 was due"), "{reason}");
    // A refused request reaches no AP: a bad protocol, a size out of range.
    for bad in [
        r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": {"proto": "sctp", "port": null, "host": null}}"#,
        r#"{"secs": 60, "max_mb": 51, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#,
        r#"{"secs": 601, "max_mb": 1, "snaplen": 64, "filter": {"proto": null, "port": null, "host": null}}"#,
        r#"{"secs": 60, "max_mb": 1, "snaplen": 64, "filter": "tcp"}"#,
    ] {
        assert_eq!(
            post(r.c.http, &format!("{CLIENT}/capture"), &admin, bad).0,
            400,
            "{bad}"
        );
    }
    let (status, _) = post(r.c.http, &format!("{CLIENT}/capture"), SAME_SITE, body);
    assert_eq!(status, 403);
    // Another capture, then the AP's link goes: it ends with it.
    let (_, started) = post(r.c.http, &format!("{CLIENT}/capture"), &admin, body);
    let id: u64 = started["id"].as_str().unwrap().parse().unwrap();
    let _ = a.expect();
    drop(a);
    wait_for("the capture's end with its link", || {
        r.c.state
            .read()
            .captures
            .get(id)
            .is_some_and(|c| !c.running)
    });
    let reason = r.c.state.read().captures.get(id).unwrap().reason.clone();
    assert_eq!(reason, "the AP's link went");
}
