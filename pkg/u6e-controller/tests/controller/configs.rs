use super::*;

/// What the tests' configurations hold: a passphrase the controller must
/// never keep or show.
pub const SECRET: &str = "wpa_passphrase=never-shown-anywhere";

/// The public half of the key configurations are signed with.
pub fn signing_public() -> [u8; 32] {
    identity(KEY_SIGNING).public_key()
}

pub fn radios(dtim: u8) -> Vec<RadioConfig> {
    vec![RadioConfig {
        radio: Band::B5,
        text: format!("interface=wlan5\n{SECRET}\ndtim_period={dtim}\n"),
        txpower_dbm: 23,
    }]
}

/// The hash an image's own configuration is known by.
pub fn image_config(n: u8) -> [u8; 32] {
    config_sha256(&radios(100 + n))
}

/// `local::apply` as root's command runs it, from a thread of its own: the
/// test's thread plays the AP meanwhile.
pub fn apply_in_thread(
    r: &Running,
    ap: &str,
    radios: Vec<RadioConfig>,
) -> thread::JoinHandle<Result<String, String>> {
    let (socket, ap) = (r.dir.join("sock"), ap.to_owned());
    thread::spawn(move || {
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(local::apply(&socket, &ap, radios))
    })
}

/// `local::apply` of a configuration no AP is asked to answer.
pub fn apply_now(r: &Running, ap: &str, radios: Vec<RadioConfig>) -> Result<String, String> {
    apply_in_thread(r, ap, radios).join().unwrap()
}

/// An AP as its agent judges a configuration (`config::verify`, then
/// `config::replayed` against the last one it applied and its image's build
/// time, and `config::expired`; one with a radio marked `# refused` stands
/// for one it finds wrong).
pub struct Judge {
    last: u64,
    built: u64,
}

impl Judge {
    /// ap1 on an image built at `built`, which has applied none yet.
    pub fn new(built: u64) -> Judge {
        Judge { last: 0, built }
    }

    /// Answers the next configuration the AP is sent: what it was, and why
    /// it was refused.
    pub fn answer(&mut self, a: &mut Agent) -> (SignedConfig, Result<(), String>) {
        let CtlMsg::ApplyConfig(c) = a.expect() else {
            panic!("no configuration");
        };
        let verdict = config::verify(&signing_public(), "ap1", &c).and_then(|()| {
            if c.radios.iter().any(|r| r.text.contains("# refused")) {
                return Err("a radio's file is wrong".into());
            }
            let replay = config::replayed(c.seq, self.last, "the last applied", Some(self.built));
            replay
                .or_else(|| config::expired(&c, Some(now_ms())))
                .map_or(Ok(()), Err)
        });
        if verdict.is_ok() {
            self.last = c.seq;
        }
        let detail = match &verdict {
            Ok(()) => "set in place".to_owned(),
            Err(why) => format!("refused: {why}"),
        };
        a.send(&AgentMsg::ConfigApplied(applied(
            c.sha256,
            verdict.is_ok(),
            &detail,
        )))
        .unwrap();
        (c, verdict)
    }
}

pub fn applied(sha256: [u8; 32], ok: bool, detail: &str) -> ConfigApplied {
    ConfigApplied {
        sha256,
        ok,
        radios: vec![RadioApplied {
            radio: Band::B5,
            mechanism: Mechanism::InPlace,
        }],
        detail: detail.into(),
    }
}

/// A key frame of `seq` reporting the configuration `installed`.
pub fn running_config(seq: u64, installed: [u8; 32]) -> Snapshot {
    Snapshot {
        config_sha256: Some(installed),
        clock_synced: true,
        ..snapshot(seq, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)])
    }
}

/// An AP up on `image` built at `built`, its first key frame reporting
/// `installed` and a client, and taken in; it is not checked for its blocks:
/// what comes next may be a configuration.
pub fn ap_on(
    r: &Running,
    pem: &str,
    ap: &str,
    image: &str,
    built: u64,
    installed: [u8; 32],
) -> Agent {
    let manifest = manifest_of(image, built);
    let dialed = SystemTime::now();
    let mut a = Agent::running(r.c.agents, pem, ap, &manifest);
    a.send(&AgentMsg::Key(running_config(1, installed)))
        .unwrap();
    wait_for("the AP's session", || {
        let state = r.c.state.read();
        let entry = state.ap(ap).unwrap();
        entry.snapshot.is_some() && entry.connected_since.is_some_and(|t| t >= dialed)
    });
    a
}

/// A configuration is signed with the signing key (not the link's) for the
/// AP alone, sent, and the AP's answer is the local caller's; the controller
/// keeps its hash and sequence (on disk too), never its text but in the
/// latest's own file, its alone. What cannot go is refused before anything
/// is signed, one at a time; one not answered in time is answered by the
/// controller.
#[test]
fn a_configuration_is_signed_sent_and_kept_by_its_hash_alone() {
    let timing = Timing {
        ping: Duration::from_millis(100),
        apply: Duration::from_millis(500),
        ..Timing::default()
    };
    let r = controller(timing);
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    assert_eq!(ap1.expect_sync(), Vec::<[u8; 6]>::new());

    let asked = apply_in_thread(&r, "ap1", radios(1));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(c.sha256, config_sha256(&radios(1)));
    assert!(c.seq + 60_000 > now_ms() && c.seq <= now_ms());
    assert_eq!(config::verify(&signing_public(), "ap1", &c), Ok(()));
    let link = identity(KEY_CONTROLLER).public_key();
    assert_eq!(
        config::verify(&link, "ap1", &c),
        Err("not signed by the configuration key".into())
    );
    assert_eq!(
        config::verify(&signing_public(), "ap2", &c),
        Err("for another AP (ap1)".into())
    );
    // One at a time: a second while the first is on its way is refused.
    assert_eq!(
        apply_now(&r, "ap1", radios(2)),
        Err("a configuration for ap1 is on its way already".into())
    );
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "set in place",
    )))
    .unwrap();
    let done = asked.join().unwrap().unwrap();
    assert_eq!(
        done,
        format!(
            "ap1: {} (5 GHz in place): set in place",
            mac::hex(&c.sha256)
        )
    );
    let hex = mac::hex(&c.sha256);
    let config = json_get(r.c.http, "/api/config");
    assert_eq!(config["ap1"]["acked"], json!({"sha256": hex, "seq": c.seq}));
    assert_eq!(
        config["ap1"]["latest"],
        json!({"sha256": hex, "seq": c.seq})
    );
    wait_for("the policy saved", || {
        fs::read_to_string(r.dir.join("policy.json")).is_ok_and(|p| p.contains(&hex))
    });
    let latest = r.dir.join("configs/latest-ap1");
    let mode = fs::metadata(&latest).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Refused before anything is signed.
    assert_eq!(apply_now(&r, "ap9", radios(3)), Err("no AP ap9".into()));
    assert_eq!(
        apply_now(&r, "ap2", radios(3)),
        Err("ap2 is not connected".into())
    );
    assert_eq!(json_get(r.c.http, "/api/config")["ap2"], json!({}));

    // Not answered in time: the caller hears so; the late answer still
    // counts for what the AP acknowledged.
    let late = apply_in_thread(&r, "ap1", radios(4));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(
        late.join().unwrap(),
        Err("ap1: no answer from ap1 in 500ms".into())
    );
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "restarted",
    )))
    .unwrap();
    wait_for("the late answer", || {
        let state = r.c.state.read();
        state.ap("ap1").unwrap().acked.map(|a| a.seq) == Some(c.seq)
    });

    // Nothing the controller shows or keeps in its policy holds the text.
    for body in [
        body_of(r.c.http, "/api/config"),
        body_of(r.c.http, "/api/aps"),
        body_of(r.c.http, "/api/events"),
        body_of(r.c.metrics, "/metrics"),
        fs::read_to_string(r.dir.join("policy.json")).unwrap(),
    ] {
        assert!(!body.contains("never-shown"), "{body}");
    }
    assert_eq!(
        metrics_of(&r, "wifi_config_applies_total"),
        [
            "wifi_config_applies_total{result=\"ok\"} 2",
            "wifi_config_applies_total{result=\"failed\"} 0",
            "wifi_config_applies_total{result=\"timeout\"} 1",
        ]
    );
}

/// A hold keeps the latest configuration from an AP something else reboots
/// back onto an image built before it; when the hold ends, released or its
/// time up, the latest goes to it.
#[test]
fn a_hold_sends_what_it_held_off_when_it_ends() {
    let timing = Timing {
        ping: Duration::from_millis(100),
        ..Timing::default()
    };
    let r = controller(timing);
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();

    // Held, deploy.sh boots it onto its image again: nothing goes to it.
    hold(&r, "ap1", Some("a script boots it")).unwrap();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(r.c.state.read().ap("ap1").unwrap().drifts());
    // Released: the latest goes.
    hold(&r, "ap1", None).unwrap();
    let mut judge = Judge::new(built);
    let (c, verdict) = judge.answer(&mut ap1);
    assert_eq!((c.sha256, verdict), (config_sha256(&radios(1)), Ok(())));

    // Again, the hold left to run out.
    hold(&r, "ap1", Some("a script boots it")).unwrap();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    ap1.hears_nothing(Duration::from_millis(400));
    let soon = now_ms() + 300;
    r.c.state.write().holds.get_mut("ap1").unwrap().until_ms = soon;
    let mut judge = Judge::new(built);
    let (c, verdict) = judge.answer(&mut ap1);
    assert!(now_ms() >= soon);
    assert_eq!((c.sha256, verdict), (config_sha256(&radios(1)), Ok(())));
    assert!(r.c.state.read().holds.is_empty());
    let events = body_of(r.c.http, "/api/events");
    assert!(events.contains("hold ended, its time up"), "{events}");
}

/// A configuration waits while a channel switch or a power change to the
/// AP is unanswered, then goes: the two never interleave on a radio.
#[test]
fn a_configuration_waits_out_a_radio_command() {
    let r = controller(Timing::default());
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", 1, image_config(1));
    assert_eq!(ap1.expect_sync(), Vec::<[u8; 6]>::new());
    let (tx, _rx) = tokio::sync::oneshot::channel();
    let power = CommandKind::TxPower {
        radio: Band::B5,
        dbm: 20,
    };
    let id =
        r.c.state
            .write()
            .command("ap1", power, Waiter::Reply(tx))
            .unwrap();
    let CtlMsg::Command(c) = ap1.expect() else {
        panic!("no command");
    };
    assert_eq!(c.id, id);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    ap1.hears_nothing(Duration::from_millis(400));
    ap1.send(&AgentMsg::Result(CommandResult {
        id,
        ok: true,
        detail: "wlan5: 20 dBm".into(),
    }))
    .unwrap();
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    ap1.send(&AgentMsg::ConfigApplied(applied(
        c.sha256,
        true,
        "set in place",
    )))
    .unwrap();
    assert!(asked.join().unwrap().is_ok());
}

/// No configuration is ever applied twice: after a reboot onto the same
/// image, the latest one is signed again under a newer sequence number;
/// after a reboot onto an image built since, what was signed before is a
/// replay to it (its build time is the floor), and nothing is signed again.
#[test]
fn configurations_are_never_replayed_not_even_across_a_reboot() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, verdict) = judge.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    asked.join().unwrap().unwrap();
    assert!(first.seq > built);
    // Sent again, it is a replay.
    assert!(config::replayed(first.seq, judge.last, "the last applied", Some(built)).is_some());

    // A reboot onto the same image: back on the image's configuration, the
    // latest is signed again, newer, and applies.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut rebooted = Judge::new(built);
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > first.seq, "{} after {}", again.seq, first.seq);

    // A reboot onto an image built after it: the image's configuration is
    // the newer and stands; what was signed before is a replay to it.
    thread::sleep(Duration::from_millis(5));
    let rebuilt = now_ms();
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-2-ap1", rebuilt, image_config(2));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(!r.c.state.read().ap("ap1").unwrap().drifts());
    assert_eq!(
        config::replayed(again.seq, 0, "the last applied", Some(rebuilt)),
        Some(format!(
            "replayed: sequence {} is not past {rebuilt}, this image's build time",
            again.seq
        ))
    );
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 0"]
    );
}

/// Signing a configuration again keeps when its radios were first signed: an
/// image built between the two carries a newer configuration of its own,
/// which stands. As when a rollback puts the AP back on its older image,
/// whose configuration is signed again, and the newer image then rolls out
/// once more.
#[test]
fn a_configuration_signed_again_never_overwrites_a_newer_image() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, verdict) = judge.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    asked.join().unwrap().unwrap();

    // The newer image is built; then the AP is back on the older one, and
    // the latest is signed again, after that build.
    thread::sleep(Duration::from_millis(5));
    let rebuilt = now_ms();
    thread::sleep(Duration::from_millis(5));
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut back = Judge::new(built);
    let (again, verdict) = back.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > rebuilt, "{} after {rebuilt}", again.seq);
    let latest = r.c.state.read().ap("ap1").unwrap().latest.unwrap();
    assert_eq!((latest.seq, latest.signed_ms), (again.seq, first.seq));

    // The newer image again: its own configuration stands.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-2-ap1", rebuilt, image_config(2));
    ap1.hears_nothing(Duration::from_millis(400));
    assert!(!r.c.state.read().ap("ap1").unwrap().drifts());
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 0"]
    );
}

/// Only the latest configuration signed for an AP is signed again, whatever
/// the AP acknowledged: one that refused the latest is offered it again,
/// never the older one it applied.
#[test]
fn the_latest_is_signed_again_never_an_older_one() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();
    let mut wrong = radios(2);
    wrong[0].text.push_str("# refused\n");
    let asked = apply_in_thread(&r, "ap1", wrong.clone());
    let (refused, _) = judge.answer(&mut ap1);
    assert_eq!(
        asked.join().unwrap(),
        Err("ap1: refused: a radio's file is wrong".into())
    );
    assert_eq!(
        metrics_of(&r, "wifi_config_drift"),
        ["wifi_config_drift{ap=\"ap1\"} 1"]
    );

    // A reboot onto its image: the latest, the one it refused, comes again.
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    assert_eq!(c.sha256, config_sha256(&wrong));
    assert!(c.seq > refused.seq);
    let events = body_of(r.c.http, "/api/events");
    assert!(events.contains("not the latest"), "{events}");
}

/// The latest configuration outlives the controller: after a restart, an
/// AP back on its image's configuration is signed the latest again, newer.
#[test]
fn a_restarted_controller_still_signs_its_latest_again() {
    let dir = TestDir::new();
    let r = controller_in(Timing::default(), dir.path());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    let (first, _) = judge.answer(&mut ap1);
    asked.join().unwrap().unwrap();
    drop(ap1);
    drop(r);
    let r = controller_in(Timing::default(), dir.path());
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut rebooted = Judge::new(built);
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!((again.sha256, verdict), (first.sha256, Ok(())));
    assert!(again.seq > first.seq);
}

/// An AP that came back before its clock was synchronized refuses the
/// latest configuration (it applies nothing until then): once it reports
/// its clock synchronized, the latest is signed again, once.
#[test]
fn an_ap_whose_clock_comes_is_signed_the_latest_again() {
    let r = controller(Timing::default());
    let built = now_ms() - 60_000;
    let mut ap1 = ap_on(&r, KEY_AP1, "ap1", "img-1-ap1", built, image_config(1));
    let mut judge = Judge::new(built);
    let asked = apply_in_thread(&r, "ap1", radios(1));
    assert_eq!(judge.answer(&mut ap1).1, Ok(()));
    asked.join().unwrap().unwrap();

    let manifest = manifest_of("img-1-ap1", built);
    let mut ap1 = Agent::running(r.c.agents, KEY_AP1, "ap1", &manifest);
    let unsynced = Snapshot {
        clock_synced: false,
        ..running_config(1, image_config(1))
    };
    ap1.send(&AgentMsg::Key(unsynced.clone())).unwrap();
    // Sent at its first key frame, and refused for its clock.
    let CtlMsg::ApplyConfig(c) = ap1.expect() else {
        panic!("no configuration");
    };
    let why = config::expired(&c, None).unwrap();
    ap1.send(&AgentMsg::ConfigApplied(applied(c.sha256, false, &why)))
        .unwrap();
    // Still unsynchronized: nothing new.
    ap1.send(&AgentMsg::Key(Snapshot { seq: 2, ..unsynced }))
        .unwrap();
    ap1.hears_nothing(Duration::from_millis(300));
    // Synchronized: signed again, and only then.
    ap1.send(&AgentMsg::Key(running_config(3, image_config(1))))
        .unwrap();
    let mut rebooted = Judge::new(built);
    let (again, verdict) = rebooted.answer(&mut ap1);
    assert_eq!(verdict, Ok(()));
    assert!(again.seq > c.seq);
    ap1.send(&AgentMsg::Key(running_config(4, again.sha256)))
        .unwrap();
    ap1.hears_nothing(Duration::from_millis(300));
}

pub fn hold(r: &Running, ap: &str, reason: Option<&str>) -> Result<String, String> {
    let socket = r.dir.join("sock");
    r.rt.block_on(async {
        match reason {
            Some(reason) => local::hold(&socket, ap, reason).await,
            None => local::release(&socket, ap).await,
        }
    })
}
