use super::*;

#[test]
fn api_aps_lists_connected() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "ssid-a")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));

    let aps = json_get(r.c.http, "/api/aps");
    let ap1 = &aps["ap1"];
    assert_eq!(ap1["up"], true);
    assert_eq!(ap1["image"], "test");
    assert_eq!(ap1["agent"], "1.0.0");
    assert_eq!(ap1["uptime"], 3600);
    assert_eq!(ap1["nss"], 37);
    assert_eq!(ap1["temps"]["cpu"], 47.5);
    let radio = &ap1["radios"]["phy0"];
    assert_eq!(radio["band"], "5");
    assert_eq!(
        (&radio["channel"], &radio["width"]),
        (&json!(36), &json!(80))
    );
    assert_eq!(radio["txpower"], 23.0);
    assert_eq!(radio["clients"], 1);
    assert_eq!(ap1["bsss"]["wlan5"]["ssid"], "ssid-a");
    // Known but never connected: only that it is down.
    assert_eq!(aps["ap2"], json!({"up": false}));

    let clients = json_get(r.c.http, "/api/clients");
    let c = &clients["02:00:00:00:00:01"];
    assert_eq!((&c["ap"], &c["ssid"]), (&json!("ap1"), &json!("ssid-a")));
    assert_eq!((&c["band"], &c["signal"]), (&json!("5"), &json!(-54)));
    assert_eq!(c["tx"], json!({"mbps": 72.2, "mode": "HT", "mcs": 7}));

    let at = now_ms();
    a.send(&AgentMsg::Event(Event {
        at_ms: at,
        kind: EventKind::Assoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    a.send(&AgentMsg::Event(Event {
        at_ms: at + 1,
        kind: EventKind::RadioUp { phy: "phy0".into() },
    }))
    .unwrap();
    wait_for("the events", || {
        r.c.state.read().ap("ap1").unwrap().events.len() == 2
    });
    let events = json_get(r.c.http, "/api/events?ap=ap1");
    let assoc = json!({"ap": "ap1", "at": at, "kind": "assoc", "mac": "02:00:00:00:00:01",
        "bss": "wlan5", "ssid": "ssid-a", "band": "5"});
    let up = json!({"ap": "ap1", "at": at + 1, "kind": "radio-up", "phy": "phy0", "band": "5"});
    assert_eq!(events, json!([assoc, up]));
    assert_eq!(json_get(r.c.http, "/api/events"), json!([assoc, up]));
    assert_eq!(json_get(r.c.http, "/api/events?ap=ap2"), json!([]));
    // Its link gone, its events still read as they did.
    drop(a);
    wait_for("ap1 down", || !r.c.state.read().ap("ap1").unwrap().is_up());
    assert_eq!(json_get(r.c.http, "/api/events"), json!([assoc, up]));
}

#[test]
fn assets_served_with_cache_headers() {
    let r = controller(Timing::default());
    let (status, head, page) = get(r.c.http, "/", "");
    assert_eq!(status, 200, "{head}");
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    assert!(header(&head, "content-security-policy").is_some());
    let page_tag = header(&head, "etag").unwrap().to_owned();
    let (status, head, _) = get(r.c.http, "/", &format!("If-None-Match: {page_tag}\r\n"));
    assert_eq!(status, 304, "{head}");

    // The page points at the files under their version.
    let at = page.find("/assets/").unwrap() + "/assets/".len();
    let version = page[at..].split('/').next().unwrap();
    let app = include_bytes!("../../ui/app.js");
    let path = format!("/assets/{version}/app.js");
    let (status, head, body) = get(r.c.http, &path, "");
    assert_eq!(status, 200, "{head}");
    assert_eq!(body.as_bytes(), app);
    let tag = header(&head, "etag").unwrap().to_owned();
    assert_eq!(
        header(&head, "content-type"),
        Some("text/javascript; charset=utf-8")
    );
    assert_eq!(
        header(&head, "cache-control"),
        Some("public, max-age=31536000, immutable")
    );
    let (status, head, body) = get(r.c.http, &path, &format!("If-None-Match: {tag}\r\n"));
    assert_eq!(status, 304, "{head}");
    assert!(body.is_empty());

    // Without the version, the same file is revalidated each time.
    let (_, head, _) = get(r.c.http, "/assets/app.js", "");
    assert_eq!(header(&head, "etag"), Some(tag.as_str()));
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    // Another file has a tag of its own.
    let (_, head, _) = get(r.c.http, "/assets/util.js", "");
    assert_ne!(header(&head, "etag"), Some(tag.as_str()));
    for missing in [
        "/assets/nope.js",
        "/assets/0123456789ab/app.js",
        "/assets/../Cargo.toml",
    ] {
        let (status, head, _) = get(r.c.http, missing, "");
        assert_eq!(status, 404, "{missing}: {head}");
    }
}

#[test]
fn the_operators_brand_and_theme_are_served_with_the_page() {
    let r = controller(Timing::default());
    let (_, _, page) = get(r.c.http, "/", "");
    assert!(page.contains("<span>Wi-Fi</span>"), "{page}");
    assert!(!page.contains("/theme/"), "{page}");
    let (status, head, _) = get(r.c.http, "/theme/theme.css", "");
    assert_eq!(status, 404, "{head}");

    let dir = TestDir::new();
    let theme = dir.path().join("theme");
    fs::create_dir_all(theme.join("fonts")).unwrap();
    fs::write(theme.join("theme.css"), ":root { --accent: #123456; }").unwrap();
    fs::write(theme.join("fonts/sans.woff2"), "wOF2").unwrap();
    let extra = format!(
        "[ui]\nbrand = \"Example <Org>\"\ntheme = \"{}\"\n",
        theme.display()
    );
    let r = configured(Timing::default(), dir.path(), &extra);
    let (status, head, page) = get(r.c.http, "/", "");
    assert_eq!(status, 200, "{head}");
    assert!(
        header(&head, "content-security-policy").is_some_and(|c| c.contains("font-src 'self'"))
    );
    assert!(
        page.contains("<title>Example &lt;Org&gt; Wi-Fi controller</title>"),
        "{page}"
    );
    assert!(page.contains("<span class=\"brand-name\">Example &lt;Org&gt;</span> Wi-Fi"));
    // After the built-in stylesheet, so its tokens win.
    let builtin = page.find("/style.css").unwrap();
    let themed = page.find("href=\"/theme/theme.css\"").unwrap();
    assert!(builtin < themed, "{page}");

    let (status, head, body) = get(r.c.http, "/theme/theme.css", "");
    assert_eq!(status, 200, "{head}");
    assert_eq!(
        header(&head, "content-type"),
        Some("text/css; charset=utf-8")
    );
    assert_eq!(header(&head, "cache-control"), Some("no-cache"));
    assert_eq!(body, ":root { --accent: #123456; }");
    let tag = header(&head, "etag").unwrap().to_owned();
    let (status, head, _) = get(
        r.c.http,
        "/theme/theme.css",
        &format!("If-None-Match: {tag}\r\n"),
    );
    assert_eq!(status, 304, "{head}");
    let (_, head, _) = get(r.c.http, "/theme/fonts/sans.woff2", "");
    assert_eq!(header(&head, "content-type"), Some("font/woff2"));
    for missing in [
        "/theme/../config.toml",
        "/theme/%2e%2e/theme/theme.css",
        "/theme/fonts",
        "/theme/nope.css",
    ] {
        let (status, head, _) = get(r.c.http, missing, "");
        assert_eq!(status, 404, "{missing}: {head}");
    }
}

/// The quoted import specifiers of a module (`from './x.js'`).
fn imports(module: &str) -> Vec<String> {
    let after = module.split("from '").skip(1);
    after
        .map(|s| s.split('\'').next().unwrap().to_owned())
        .collect()
}

/// `spec` relative to the directory `dir` of the module importing it.
fn resolve(dir: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = dir.split('/').collect();
    for p in spec.split('/') {
        match p {
            "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// Every file under `dir`, by its path from `root`.
fn files_under(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(root, &path, out);
        } else {
            let rel = path.strip_prefix(root).unwrap();
            out.insert(rel.to_str().unwrap().replace('\\', "/"));
        }
    }
}

/// Every file of the UI is served, reached as a browser reaches it: from the
/// page's links, then from each module's imports; and none is left out, so a
/// file added to `ui/` but not to the embedded list fails here.
#[test]
fn every_ui_file_is_served() {
    let r = controller(Timing::default());
    let (_, _, page) = get(r.c.http, "/", "");
    let links = page
        .split(['"', '\''])
        .filter(|s| s.starts_with("/assets/"));
    let mut todo: Vec<String> = links.map(str::to_owned).collect();
    assert!(!todo.is_empty(), "{page}");
    let mut served = BTreeSet::new();
    while let Some(path) = todo.pop() {
        if !served.insert(path.clone()) {
            continue;
        }
        let (status, head, body) = get(r.c.http, &path, "");
        assert_eq!(status, 200, "{path}: {head}");
        if path.ends_with(".js") {
            let dir = &path[..path.rfind('/').unwrap()];
            todo.extend(imports(&body).iter().map(|s| resolve(dir, s)));
        }
    }
    let version = page
        .split("/assets/")
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let prefix = format!("/assets/{version}/");
    let served: BTreeSet<String> = served
        .iter()
        .map(|p| p.strip_prefix(&prefix).unwrap_or(p).to_owned())
        .collect();
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut on_disk = BTreeSet::new();
    files_under(&ui, &ui, &mut on_disk);
    on_disk.remove("index.html");
    assert_eq!(served, on_disk);
}

#[test]
fn ws_subscribe_counts_watcher() {
    let r = controller(Timing::default());
    let watchers = |ap: &str| r.c.state.read().watchers(ap);
    let mut one = Ui::subscribe(r.c.http, json!(["ap1", "ap9"]));
    assert_eq!(one.recv()["key"]["aps"], json!({"ap1": {"up": false}}));
    assert_eq!((watchers("ap1"), watchers("ap2")), (1, 0));
    let mut all = Ui::subscribe(r.c.http, json!("*"));
    assert_eq!(all.recv()["key"]["aps"].as_object().unwrap().len(), 2);
    assert_eq!((watchers("ap1"), watchers("ap2")), (2, 1));

    // The agent hears it is watched as soon as it connects.
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_WATCHED });
    drop(one);
    wait_for("the first socket's watch to end", || watchers("ap1") == 1);
    drop(all);
    wait_for("every watch to end", || {
        watchers("ap1") + watchers("ap2") == 0
    });
    assert_eq!(a.expect(), CtlMsg::SetTick { secs: TICK_IDLE });

    // A socket that never says what it watches watches nothing.
    let _silent = Ui::open(r.c.http, &[]).unwrap();
    thread::sleep(Duration::from_millis(200));
    assert_eq!(watchers("ap1"), 0);
}

#[test]
fn ws_sends_only_what_changed() {
    let r = controller(Timing::default());
    let mut a = Agent::hello(r.c.agents, KEY_AP1, "ap1");
    let bsss = vec![bss("wlan5", "ssid-a")];
    a.send(&AgentMsg::Key(snapshot(
        1,
        bsss,
        vec![station(MAC, 0, -54)],
    )))
    .unwrap();
    wait_for("key frame", || seq_of(&r, "ap1") == Some(1));

    let user = [("x-forwarded-preferred-username", "alice")];
    let mut ui = Ui::open(r.c.http, &user).unwrap();
    ui.send(&json!({"subscribe": ["ap1"]}));
    let key = ui.recv();
    assert_eq!(key["user"], "alice");
    let client = &key["key"]["clients"]["02:00:00:00:00:01"];
    assert_eq!(client["signal"], -54);
    // One snapshot: nothing to work rates out from yet.
    assert!(client.get("down").is_none(), "{client}");

    let uptime_up = || FieldDelta {
        mask: 1,
        vals: vec![1],
    };
    a.send(&AgentMsg::Delta(SnapshotDelta {
        scalars: uptime_up(),
        ..delta(2, 1)
    }))
    .unwrap();
    let patch = ui.recv();
    let p = &patch["patch"];
    assert_eq!(p["aps"]["ap1"]["uptime"], 3601, "{patch}");
    // The second snapshot gives the counters a base: rates appear.
    assert_eq!(p["clients"]["02:00:00:00:00:01"]["down"], 0, "{patch}");
    // The radio's survey clock stood still: no utilization to tell.
    assert!(p["aps"]["ap1"].get("radios").is_none(), "{patch}");

    // The same update again sends nothing: what comes next is the next change.
    a.send(&AgentMsg::Delta(delta(3, 2))).unwrap();
    wait_for("delta 3", || seq_of(&r, "ap1") == Some(3));
    a.send(&AgentMsg::Delta(SnapshotDelta {
        scalars: uptime_up(),
        ..delta(4, 3)
    }))
    .unwrap();
    assert_eq!(
        ui.recv(),
        json!({"patch": {"aps": {"ap1": {"uptime": 3602}}}})
    );

    // Events come as they happen; a client leaving is a null where it was.
    a.send(&AgentMsg::Event(Event {
        at_ms: 9,
        kind: EventKind::Disassoc { mac: MAC, bss: 0 },
    }))
    .unwrap();
    let ev = ui.recv();
    assert_eq!(
        (&ev["events"][0]["kind"], &ev["events"][0]["ssid"]),
        (&json!("disassoc"), &json!("ssid-a")),
        "{ev}"
    );
    a.send(&AgentMsg::Delta(SnapshotDelta {
        removed: vec![MAC],
        ..delta(5, 4)
    }))
    .unwrap();
    let patch = ui.recv();
    assert_eq!(
        patch["patch"]["clients"],
        json!({"02:00:00:00:00:01": null})
    );

    // An AP going down takes its radios with it and says when it was seen.
    drop(a);
    let patch = ui.recv();
    let ap1 = &patch["patch"]["aps"]["ap1"];
    assert_eq!(ap1["up"], false, "{patch}");
    assert_eq!(ap1["radios"], Value::Null, "{patch}");
    assert!(ap1["seen"].is_u64(), "{patch}");
}

#[test]
fn a_ui_socket_is_served_for_its_session_then_closed_to_connect_again() {
    let session = Duration::from_millis(500);
    let r = controller(Timing {
        ui_session: session,
        ..Timing::default()
    });
    let at = Instant::now();
    let mut ui = Ui::open(r.c.http, &ADMIN_PAGE).unwrap();
    ui.send(&json!({"subscribe": "*"}));
    assert!(ui.recv()["key"].is_object());
    let close = ui.next(|m| match m {
        Message::Close(f) => Some(f),
        _ => None,
    });
    assert_eq!(close.map(|f| u16::from(f.code)), Some(1001), "going away");
    assert!(at.elapsed() >= session);
    // The page connects again, its groups judged again.
    let mut again = Ui::open(r.c.http, &VIEWER_PAGE).unwrap();
    again.send(&json!({"subscribe": "*"}));
    assert!(again.recv()["key"].get("captures").is_none());
}

#[test]
fn ws_refuses_another_sites_page() {
    let r = controller(Timing::default());
    let refused = Ui::open(r.c.http, &[("origin", "https://elsewhere.example")]);
    match refused {
        Err(tungstenite::Error::Http(resp)) => assert_eq!(resp.status(), 403),
        other => panic!("{:?}", other.map(|_| ())),
    }
    let origin = format!("http://{}", r.c.http);
    let mut ok = Ui::open(r.c.http, &[("origin", &origin)]).unwrap();
    ok.send(&json!({"subscribe": "*"}));
    assert!(ok.recv()["key"].is_object());
}
