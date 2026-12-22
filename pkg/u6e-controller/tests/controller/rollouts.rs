use super::link::spawn_binary;
use super::*;

/// An image as the build keeps it, `<dir>/<id>/`: its MANIFEST naming `ap`
/// and the four files it lists, each its name and the id.
fn build_image(dir: &Path, id: &str, ap: &str) -> PathBuf {
    let image = dir.join("build").join(id);
    fs::create_dir_all(&image).unwrap();
    let mut manifest = format!("ap:        {ap} (u6e-{ap}, 192.0.2.16/24)\nkernel:    x\n");
    for name in ["shim.bin", "u6e.dtb", "u6e.initrd", "Image"] {
        let body = format!("{name} of {id}");
        fs::write(image.join(name), &body).unwrap();
        let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body.as_bytes());
        manifest += &format!("{}  out/{name}\n", mac::hex(sha.as_ref()));
    }
    fs::write(image.join("MANIFEST"), manifest).unwrap();
    image
}

/// Hands the controller image `id` of `ap`, as root's `image add` does.
pub fn keep(r: &Running, id: &str, ap: &str) -> Result<String, String> {
    let image = build_image(&r.dir, id, ap);
    r.rt.block_on(local::add_image(&r.dir.join("sock"), &image))
}

fn kept(r: &Running, ap: &str) -> Vec<String> {
    let state = r.c.state.read();
    let kept = state.kept.as_ref().unwrap();
    kept.get(ap).cloned().unwrap_or_default()
}

/// An image is kept only whole and as its MANIFEST lists it, for an AP of
/// the configuration; the store keeps what each AP runs and its newest three.
#[test]
fn an_image_is_kept_whole_and_pruned_by_the_rule() {
    let r = controller(Timing::default());
    assert_eq!(
        keep(&r, "img-1-ap1", "ap1"),
        Ok("img-1-ap1 kept for ap1".into())
    );
    assert_eq!(
        keep(&r, "img-1-ap1", "ap1"),
        Ok("img-1-ap1 is kept already".into())
    );
    assert_eq!(
        keep(&r, "img-1-ap9", "ap9"),
        Err("the MANIFEST names ap9, which is no configured AP".into())
    );
    let bad = build_image(&r.dir, "img-2-ap1", "ap1");
    fs::write(bad.join("u6e.dtb"), "another dtb").unwrap();
    assert_eq!(
        r.rt.block_on(local::add_image(&r.dir.join("sock"), &bad)),
        Err("u6e.dtb is not the file the MANIFEST lists".into())
    );
    assert_eq!(kept(&r, "ap1"), ["img-1-ap1"]);
    assert!(!r.dir.join("images/img-2-ap1").exists());

    // ap1 runs its oldest: kept, with the newest three.
    let _ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    wait_for("ap1", || r.c.state.read().images.contains_key("ap1"));
    for id in ["img-3-ap1", "img-4-ap1", "img-5-ap1", "img-6-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    assert_eq!(
        kept(&r, "ap1"),
        ["img-1-ap1", "img-4-ap1", "img-5-ap1", "img-6-ap1"]
    );
    let events = body_of(r.c.http, "/api/events");
    assert!(events.contains("img-3-ap1 pruned"), "{events}");
    assert_eq!(
        metrics_of(&r, "wifi_images_kept"),
        ["wifi_images_kept{ap=\"ap1\"} 4"]
    );
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-1-ap1");
}

/// The rollout of `ap`'s newest image, as an admin asks for it: its status
/// and its body.
fn upgrade(r: &Running, ap: &str, image: &str) -> (u16, Value) {
    let admin = by_admin();
    let body = format!("{{\"image_id\": \"{image}\"}}");
    post(r.c.http, &format!("/api/aps/{ap}/upgrade"), &admin, &body)
}

/// How rollout `id` ended, as `/api/rollouts` says.
fn result_of(r: &Running, id: u64) -> Value {
    json_get(r.c.http, "/api/rollouts")[id.to_string()]["result"].clone()
}

fn wait_result(r: &Running, id: u64) -> Value {
    wait_for("the rollout's end", || !result_of(r, id).is_null());
    result_of(r, id)
}

fn step_of(r: &Running, id: u64) -> Value {
    json_get(r.c.http, "/api/rollouts")[id.to_string()]["phase"]["step"].clone()
}

/// Waits until the policy file in `dir` holds the first rollout at its gate.
fn gate_kept(dir: &Path) {
    wait_for("the gate kept", || {
        let text = fs::read_to_string(dir.join("policy.json")).unwrap();
        let policy: Value = serde_json::from_str(&text).unwrap();
        policy["rollouts"][0]["phase"]["gate"].is_object()
    });
}

/// The Upgrade rolls out the AP's newest kept image, and only that: staged
/// once, then done once the AP is back with it, its radios up and its
/// clients back; the AP runs it from then on.
#[test]
fn an_upgrade_rolls_out_the_newest_image_and_its_gate_ends_it() {
    let stage = Arc::new(FakeStage::default());
    let dir = TestDir::new();
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let path = "/api/aps/ap1/upgrade";
    let body = r#"{"image_id": "img-2-ap1"}"#;
    assert_eq!(post(r.c.http, path, ADMIN, body).0, 403);
    assert_eq!(post(r.c.http, path, SAME_SITE, body).0, 403);
    assert_eq!(upgrade(&r, "ap1", "../x").0, 400);
    let (status, v) = upgrade(&r, "ap1", "img-1-ap1");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("only ap1's newest kept image, img-2-ap1, rolls out")
        )
    );
    let (status, v) = upgrade(&r, "ap1", "img-2-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the gate", || step_of(&r, id) == "gate");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    let (status, v) = upgrade(&r, "ap1", "img-2-ap1");
    assert_eq!(
        (status, &v["error"]),
        (409, &json!("the rollout of img-2-ap1 to ap1 is not over"))
    );
    // Kept on disk at the step it is at.
    gate_kept(dir.path());

    // Back with the image and its radio, but no client yet: not yet.
    let manifest = &manifest_of("img-2-ap1", 2);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    let s = running_config(1, image_config(2));
    ap1.send(&AgentMsg::Key(Snapshot {
        stations: Vec::new(),
        ..s.clone()
    }))
    .unwrap();
    ap1.expect_sync();
    thread::sleep(Duration::from_millis(400));
    assert!(result_of(&r, id).is_null());
    ap1.send(&AgentMsg::Key(Snapshot { seq: 2, ..s })).unwrap();
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "done", "detail": "back with img-2-ap1: 1 radios up, 1 clients on the site"})
    );
    let rollouts = json_get(r.c.http, "/api/rollouts");
    let log = &rollouts[id.to_string()]["log"];
    assert_eq!(log[0], "staging img-2-ap1 on ap1, as alice asked", "{log}");
    assert!(log.as_array().unwrap().contains(&json!("staged")), "{log}");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-2-ap1");
    assert!(
        metrics_of(&r, "wifi_rollouts_total")
            .contains(&"wifi_rollouts_total{outcome=\"done\"} 1".to_owned())
    );
}

/// An AP that does not come back healthy in the gate's time, or whose
/// staging fails, is rolled back to the image it ran; an image that is not
/// what its MANIFEST lists, or an AP that answers neither of its systems, is
/// refused before anything is done to it.
#[test]
fn a_rollout_that_fails_its_gate_is_rolled_back() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let started = |image: &str| {
        let (status, v) = upgrade(&r, "ap1", image);
        assert_eq!(status, 202, "{v}");
        v["id"].as_u64().unwrap()
    };
    let id = started("img-2-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "rolled_back", "detail": "no healthy gate in 1s; img-1-ap1 is staged again"})
    );
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-ap1", "ap1 img-1-ap1"]
    );

    keep(&r, "img-3-bad-ap1", "ap1").unwrap();
    let id = started("img-3-bad-ap1");
    assert_eq!(
        wait_result(&r, id)["detail"],
        "the staging failed: go8.sh failed; img-1-ap1 is staged again"
    );
    assert_eq!(
        stage.staged.lock().unwrap()[2..],
        ["ap1 img-3-bad-ap1", "ap1 img-1-ap1"]
    );

    keep(&r, "img-4-ap1", "ap1").unwrap();
    fs::write(dir.path().join("images/img-4-ap1/Image"), "another kernel").unwrap();
    let id = started("img-4-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "refused", "detail": "img-4-ap1/Image is not the file its MANIFEST lists"})
    );
    keep(&r, "img-5-down-ap1", "ap1").unwrap();
    let id = started("img-5-down-ap1");
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "refused", "detail": "ap1 answers neither its image nor stock"})
    );
    assert_eq!(stage.staged.lock().unwrap().len(), 4);
    let manage = json_get(r.c.http, "/api/manage");
    assert_eq!(manage["images"]["ap1"]["running"], "img-1-ap1");
    let rolled = metrics_of(&r, "wifi_rollouts_total");
    assert!(rolled.contains(&"wifi_rollouts_total{outcome=\"rolled_back\"} 2".to_owned()));
    assert!(rolled.contains(&"wifi_rollouts_total{outcome=\"refused\"} 2".to_owned()));
    assert_eq!(
        metrics_of(&r, "wifi_rollout_last_failure_timestamp_seconds").len(),
        1
    );
    let events = body_of(r.c.http, "/api/events");
    assert!(
        events.contains("img-2-ap1: rolled back: no healthy gate in 1s"),
        "{events}"
    );
}

/// One rollout at a time, of any AP; and no configuration is sent to an AP
/// being rolled out to.
#[test]
fn rollouts_run_one_at_a_time() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    for (id, ap) in [
        ("img-1-ap1", "ap1"),
        ("img-2-slow-ap1", "ap1"),
        ("img-1-ap2", "ap2"),
        ("img-2-ap2", "ap2"),
    ] {
        keep(&r, id, ap).unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    let mut ap2 = ap_on(&r, KEY_AP2, "ap2", "img-1-ap2", 1, image_config(1));
    ap1.expect_sync();
    ap2.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    let (status, v) = upgrade(&r, "ap2", "img-2-ap2");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("the rollout of img-2-slow-ap1 to ap1 is not over")
        )
    );
    assert_eq!(
        apply_now(&r, "ap1", radios(1)),
        Err("ap1 is being rolled out to".into())
    );
    assert_eq!(wait_result(&r, id)["outcome"], "rolled_back");
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-slow-ap1", "ap1 img-1-ap1"]
    );
}

/// A rollout's step is taken only once the policy file keeps it, which a
/// restarted controller goes on from: one that cannot be saved ends the
/// rollout, failed, its gate never begun; an upgrade that cannot be saved
/// does nothing.
#[test]
fn a_step_that_cannot_be_saved_is_not_taken() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 60, &stage);
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    // The file can no longer be replaced: a directory is in its place.
    let path = dir.path().join("policy.json");
    fs::remove_file(&path).unwrap();
    fs::create_dir_all(path.join("x")).unwrap();
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "failed", "{result}");
    assert_eq!(
        result["detail"],
        "the policy file could not be saved, so the step \"gate\" was not taken"
    );
    assert!(step_of(&r, id) != "gate");
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(
        (status, &v["error"]),
        (
            409,
            &json!("the policy file could not be saved, so nothing was done")
        )
    );
    assert_eq!(stage.staged.lock().unwrap().len(), 1);
    fs::remove_dir_all(&path).unwrap();
}

/// Root's hold, before something else reboots an AP: no rollout of any AP
/// starts and no configuration goes to the held one while it lasts, across
/// a restart too; it ends when released, or when its time is up. A hold is
/// refused while a rollout runs.
#[test]
fn a_held_ap_is_left_alone_and_a_rollout_refuses_a_hold() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    for (id, ap) in [
        ("img-1-ap1", "ap1"),
        ("img-2-slow-ap1", "ap1"),
        ("img-1-ap2", "ap2"),
        ("img-2-ap2", "ap2"),
    ] {
        keep(&r, id, ap).unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    let mut ap2 = ap_on(&r, KEY_AP2, "ap2", "img-1-ap2", 1, image_config(1));
    ap1.expect_sync();
    ap2.expect_sync();

    assert_eq!(
        hold(&r, "ap2", Some("a script boots it")),
        Ok("ap2 held for 30 min: a script boots it".into())
    );
    let refused = |r: &Running, ap| {
        let (status, v) = upgrade(
            r,
            ap,
            if ap == "ap1" {
                "img-2-slow-ap1"
            } else {
                "img-2-ap2"
            },
        );
        (status, v["error"].clone())
    };
    let held = json!("ap2 is held: a script boots it");
    assert_eq!(refused(&r, "ap1"), (409, held.clone()));
    assert_eq!(refused(&r, "ap2"), (409, held.clone()));
    assert_eq!(
        apply_now(&r, "ap2", radios(1)),
        Err("ap2 is held: a script boots it".into())
    );
    assert_eq!(hold(&r, "ap9", Some("x")), Err("no AP ap9".into()));
    assert!(hold(&r, "ap1", Some("")).is_err());

    // Kept across a restart.
    drop((ap1, ap2));
    drop(r);
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    assert_eq!(refused(&r, "ap1"), (409, held));
    assert_eq!(
        hold(&r, "ap2", None),
        Ok("ap2 released (a script boots it)".into())
    );

    // A rollout under way refuses a hold of any AP.
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
    let id = v["id"].as_u64().unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    assert_eq!(
        hold(&r, "ap2", Some("a script boots it")),
        Err("a rollout of img-2-slow-ap1 to ap1 is under way".into())
    );
    wait_result(&r, id);
    drop(ap1);
    drop(r);

    // A hold past its time holds nothing.
    let path = dir.path().join("policy.json");
    let mut v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["holds"] = json!({"ap2": {"reason": "lost", "until_ms": 1}});
    fs::write(&path, serde_json::to_string(&v).unwrap()).unwrap();
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let (status, v) = upgrade(&r, "ap1", "img-2-slow-ap1");
    assert_eq!(status, 202, "{v}");
}

/// A controller restarted during a rollout's gate goes on with it from the
/// policy file: the AP back healthy is done, never staged again nor rolled
/// back; one restarted during the staging stages again, the staging that
/// died with it having left the AP anywhere.
#[test]
fn a_restarted_controller_goes_on_with_the_rollout() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    gate_kept(dir.path());
    drop(ap1);
    drop(r);
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    let manifest = &manifest_of("img-2-ap1", 2);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    assert_eq!(*stage.staged.lock().unwrap(), ["ap1 img-2-ap1"]);
    drop(ap1);
    drop(r);

    // During the staging.
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    keep(&r, "img-3-slow-ap1", "ap1").unwrap();
    let manifest = &manifest_of("img-2-ap1", 2);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-3-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 2);
    drop(ap1);
    drop(r);
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    wait_for("the staging again", || {
        stage.staged.lock().unwrap().len() == 3
    });
    wait_for("the gate", || step_of(&r, id) == "gate");
    let manifest = &manifest_of("img-3-slow-ap1", 3);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(3))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    let log = &json_get(r.c.http, "/api/rollouts")[id.to_string()]["log"];
    assert!(
        log.as_array().unwrap().contains(&json!(
            "the controller restarted during the staging: staging again, once the AP answers"
        )),
        "{log}"
    );
    assert_eq!(
        stage.staged.lock().unwrap()[1..],
        ["ap1 img-3-slow-ap1", "ap1 img-3-slow-ap1"]
    );
}

/// A controller restarted while the staging has the AP rebooting gives it
/// the gate's time to answer before it stages again; an AP that answers
/// neither system in that time is rolled back, given that time again, and a
/// rollout that cannot be undone either ends failed, its alert raised:
/// never "refused" with the AP left in stock.
#[test]
fn a_restart_during_the_aps_reboot_waits_for_it() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 2, &stage);
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 1);
    drop(ap1);
    drop(r);

    // Back up within the gate's time: staged again, then done.
    *stage.away.lock().unwrap() = Some(Instant::now() + Duration::from_millis(800));
    let r = managed(Timing::default(), dir.path(), 2, &stage);
    wait_for("the staging again", || {
        stage.staged.lock().unwrap().len() == 2
    });
    assert_eq!(stage.waits.lock().unwrap()[1], Duration::from_secs(2));
    let manifest = &manifest_of("img-2-slow-ap1", 2);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    assert_eq!(wait_result(&r, id)["outcome"], "done");
    drop(ap1);
    drop(r);

    // Away for longer than that, through the rollback too: failed, alerted.
    let r = managed(Timing::default(), dir.path(), 2, &stage);
    keep(&r, "img-3-slow-ap1", "ap1").unwrap();
    let manifest = &manifest_of("img-2-slow-ap1", 2);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", manifest);
    ap1.send(&AgentMsg::Key(running_config(1, image_config(2))))
        .unwrap();
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-3-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the staging", || stage.staged.lock().unwrap().len() == 3);
    drop(ap1);
    drop(r);
    *stage.away.lock().unwrap() = Some(Instant::now() + Duration::from_secs(3600));
    let r = managed(Timing::default(), dir.path(), 2, &stage);
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "failed", "{result}");
    let detail = result["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("the staging failed: ap1 answers neither"),
        "{detail}"
    );
    assert_eq!(
        stage.waits.lock().unwrap()[3..],
        [Duration::from_secs(2), Duration::from_secs(2)]
    );
    assert_eq!(
        metrics_of(&r, "wifi_rollout_last_failure_timestamp_seconds").len(),
        1
    );
}

/// A controller restarted during the gate gives the AP its resume time at
/// least, past the gate's own: an AP that never comes back is then rolled
/// back.
#[test]
fn a_gate_resumed_with_no_ap_back_is_rolled_back() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let timing = Timing {
        resume: Duration::from_millis(1500),
        ..Timing::default()
    };
    let r = managed(timing, dir.path(), GATE, &stage);
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    gate_kept(dir.path());
    drop(ap1);
    drop(r);
    // Its gate long past, as after a long time down.
    let path = dir.path().join("policy.json");
    let mut v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    v["rollouts"][0]["phase"]["gate"]["deadline_ms"] = json!(1);
    fs::write(&path, serde_json::to_string(&v).unwrap()).unwrap();
    let started = Instant::now();
    let r = managed(timing, dir.path(), GATE, &stage);
    assert_eq!(
        wait_result(&r, id),
        json!({"outcome": "rolled_back",
               "detail": "no healthy gate in 1s since the restart; img-1-ap1 is staged again"})
    );
    assert!(started.elapsed() >= Duration::from_millis(1400));
    assert_eq!(
        *stage.staged.lock().unwrap(),
        ["ap1 img-2-ap1", "ap1 img-1-ap1"]
    );
}

/// The gate fails at once when the AP comes back with an agent this
/// controller turns away, which can never pass.
#[test]
fn an_unhealthy_gate_is_rolled_back_at_once() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), GATE, &stage);
    for id in ["img-1-ap1", "img-2-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    ap1.expect_sync();
    let id = upgrade(&r, "ap1", "img-2-ap1").1["id"].as_u64().unwrap();
    wait_for("the gate", || step_of(&r, id) == "gate");
    let (mut other, _) = Agent::versioned(r.c.agents, KEY_AP1, PROTOCOL + 1);
    other.ends();
    let result = wait_result(&r, id);
    assert_eq!(result["outcome"], "rolled_back");
    let detail = result["detail"].as_str().unwrap();
    assert!(
        detail.starts_with(&format!(
            "unhealthy: its agent speaks protocol {}",
            PROTOCOL + 1
        )),
        "{detail}"
    );
}

/// An AP that comes back during a rollout on another configuration than
/// its latest is signed nothing while the rollout runs, and the latest once
/// it is over: here rolled back to the image it ran, built before that
/// configuration was signed.
#[test]
fn an_ap_back_during_a_rollout_gets_its_configuration_after_it() {
    let dir = TestDir::new();
    let stage = Arc::new(FakeStage::default());
    let r = managed(Timing::default(), dir.path(), 1, &stage);
    for id in ["img-1-ap1", "img-2-slow-ap1"] {
        keep(&r, id, "ap1").unwrap();
    }
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (acked, _) = judge.answer(&mut ap1);
    asked.join().unwrap().unwrap();
    let id = upgrade(&r, "ap1", "img-2-slow-ap1").1["id"]
        .as_u64()
        .unwrap();
    wait_for("the slow staging", || {
        stage.staged.lock().unwrap().len() == 1
    });
    // The AP reboots onto its image while the staging still runs.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(500));
    assert_eq!(wait_result(&r, id)["outcome"], "rolled_back");
    let mut rebooted = Judge::new(built);
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (acked.sha256, Ok(())));
}

/// Root's two local commands reach the running controller on its socket:
/// `apply` reads the rendered script on stdin and fails when the AP cannot
/// take it, `image add` hands over an image as the build keeps it.
#[test]
fn the_local_commands_reach_the_running_controller() {
    let dir = TestDir::new();
    let _b = spawn_binary(&dir);
    let config = dir.path().join("config.toml");
    let command = |args: &[&str], stdin: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_u6e-controller"))
            .args(args)
            .arg("--config")
            .arg(&config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
        (out.status.success(), text(&out.stdout), text(&out.stderr))
    };
    let script = include_str!("../fixtures/u6e-wifi.sh");
    assert_eq!(
        command(&["apply", "ap1"], script),
        (
            false,
            String::new(),
            "u6e-controller: ap1 is not connected".into()
        )
    );
    let (ok, _, why) = command(&["apply", "ap1"], "#!/bin/sh\n");
    assert!(!ok && why.contains("no install_confs"), "{why}");
    let image = build_image(dir.path(), "img-1-ap1", "ap1");
    let image = image.to_str().unwrap();
    assert_eq!(
        command(&["image", "add", image], ""),
        (true, "img-1-ap1 kept for ap1".into(), String::new())
    );
    assert!(dir.path().join("images/img-1-ap1/MANIFEST").exists());
    let (ok, _, usage) = command(&["image"], "");
    assert!(!ok && usage.starts_with("usage:"), "{usage}");
}
