//! The operator's decisions that outlive the controller: the clients it
//! blocked, the rate limits admins set, the Wi-Fi configuration each AP last
//! acknowledged, by its hash and sequence number (never its text), the image
//! each AP runs, the recent rollouts and the holds.
//!
//! ```json
//! {"blocked": ["02:00:00:00:00:01"],
//!  "limits": {"clients": {"02:00:00:00:00:01": {"down_kbit": 20000, "up_kbit": null}},
//!             "ssids": {"guest": {"down_kbit": 50000, "up_kbit": 10000}}},
//!  "configs": {"ap1": {"sha256": "<64 hex>", "seq": 1792929600000, "signed_ms": 1792929600000}},
//!  "images": {"ap1": {"running": "<id>"}},
//!  "rollouts": [{"id": 7, ...}], "next_rollout": 7,
//!  "holds": {"ap2": {"reason": "...", "until_ms": 1792929600000}}}
//! ```
//!
//! Every key but `blocked` may be absent, for none. An AP keeps its blocks in
//! RAM only, and its limits until it restarts, so this file is what every AP
//! is given again when it connects. The image an AP runs is what a rollout of
//! it rolls back to; after one that failed part way, the other image it may
//! run is kept too. A rollout not over goes on from its step in a restarted
//! controller, and a failed one's time still raises its alert.
//!
//! A save replaces the whole file through `u6e_proto::file`: a crash at any
//! point leaves either the old file or the new one, never a part of either.
//! [`Store`] makes it one save at a time.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use u6e_proto::log::Failures;
use u6e_proto::msg::{Rate, check_limits};
use u6e_proto::{file, mac};

use crate::limits::RateLimits;
use crate::state::{Shared, State};
use crate::time;

/// The clients blocked, by MAC.
pub type Blocked = BTreeSet<[u8; 6]>;

/// A configuration as the controller signed it: its hash, its sequence
/// number, and when its radios were first signed (the same time, but for a
/// configuration signed again), which is what an image's build time is
/// compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigId {
    pub sha256: [u8; 32],
    pub seq: u64,
    pub signed_ms: u64,
}

/// Everything the file holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub blocked: Blocked,
    /// The rate limits admins set.
    pub limits: RateLimits,
    /// The configuration each AP last acknowledged, by AP.
    pub configs: BTreeMap<String, ConfigId>,
    /// The images each AP runs, by AP.
    pub images: BTreeMap<String, ApImages>,
    /// The recent rollouts, oldest first.
    pub rollouts: Vec<Rollout>,
    /// The id the last rollout was given.
    pub last_rollout: u64,
    /// The holds on APs, by AP.
    pub holds: BTreeMap<String, Hold>,
}

/// A hold on an AP (root's `hold`, before something else reboots it): no
/// rollout starts and no live configuration or radio command goes to it
/// while it lasts. Why, and until when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    pub reason: String,
    pub until_ms: u64,
}

/// The kept images an AP runs, as far as the controller knows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApImages {
    /// The image it ran last: what a rollout of it rolls back to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub running: Option<String>,
    /// The new image of a rollout that failed part way, which it may run
    /// instead, until it says which.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub either: Option<String>,
}

/// Where a rollout is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Phase {
    /// Checking the two images against their MANIFESTs.
    Checking,
    /// Staging the new image.
    Staging,
    /// Staged: the gate's verdict is awaited until `deadline_ms`.
    Gate { deadline_ms: u64 },
    /// Staging the image it ran before again, after `why`.
    RollingBack { why: String },
}

impl Phase {
    /// The step as the policy file, the API and a rollout's log name it.
    pub fn name(&self) -> &'static str {
        match self {
            Phase::Checking => "checking",
            Phase::Staging => "staging",
            Phase::Gate { .. } => "gate",
            Phase::RollingBack { .. } => "rolling_back",
        }
    }
}

/// One image rollout, from an admin's request to its end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollout {
    pub id: u64,
    pub ap: String,
    pub image_id: String,
    /// What the AP ran when it was asked, which a failed gate rolls back to.
    pub previous: String,
    pub user: String,
    #[serde(with = "time::ms")]
    pub at: SystemTime,
    /// The step it is at, or ended at.
    pub phase: Phase,
    /// The radios the AP had up and the clients on every AP when it was
    /// asked: the gate wants as many radios up, and the site's clients back
    /// (on any AP: those that roamed away during the reboot count).
    pub radios: usize,
    pub clients: usize,
    /// The gate's verdict, once it was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<Verdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Ended>,
    /// The AP's sessions numbered past this one are the AP coming back:
    /// every one, to a restarted controller.
    #[serde(skip)]
    pub after: u64,
    /// What this controller did of it.
    #[serde(skip)]
    pub log: VecDeque<String>,
}

impl Rollout {
    pub fn is_open(&self) -> bool {
        self.result.is_none()
    }
}

/// What a rollout's health gate found, and what it saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub healthy: bool,
    pub detail: String,
}

/// How a rollout ended, why, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    pub outcome: Outcome,
    pub detail: String,
    #[serde(with = "time::ms")]
    pub at: SystemTime,
}

/// How a rollout ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Never begun: an image was not what its MANIFEST lists, or the AP
    /// answered neither of its systems.
    Refused,
    /// The AP runs the image and passed the health gate.
    Done,
    /// The AP failed the health gate, or its staging failed, and runs its
    /// previous image again.
    RolledBack,
    /// Neither the image nor the way back could be staged; what another
    /// controller's file calls by a name not known here is taken for this.
    #[serde(other)]
    Failed,
}

impl Outcome {
    pub const ALL: [Outcome; 4] = [
        Outcome::Refused,
        Outcome::Done,
        Outcome::RolledBack,
        Outcome::Failed,
    ];

    /// Its name in the API, the metrics and the policy file.
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Refused => "refused",
            Outcome::Done => "done",
            Outcome::RolledBack => "rolled_back",
            Outcome::Failed => "failed",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    blocked: Vec<String>,
    #[serde(default, skip_serializing_if = "LimitsFile::is_empty")]
    limits: LimitsFile,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    configs: BTreeMap<String, ConfigFile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    images: BTreeMap<String, ApImages>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rollouts: Vec<Rollout>,
    #[serde(default, skip_serializing_if = "is_zero", rename = "next_rollout")]
    last_rollout: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    holds: BTreeMap<String, Hold>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsFile {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    clients: BTreeMap<String, Rate>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ssids: BTreeMap<String, Rate>,
}

impl LimitsFile {
    fn is_empty(&self) -> bool {
        self.clients.is_empty() && self.ssids.is_empty()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFile {
    sha256: String,
    seq: u64,
    /// Absent, it is `seq`.
    signed_ms: Option<u64>,
}

/// The file, saved one save at a time. The mark that the policy changed is
/// taken off and put back only while the file is held, so whoever holds it
/// and finds no mark knows the file has everything.
#[derive(Clone)]
pub struct Store(Arc<Mutex<Held>>);

struct Held {
    path: PathBuf,
    failures: Failures,
}

impl Store {
    pub fn new(path: PathBuf) -> Self {
        let what = format!(
            "u6e-controller: {}: the policy was not saved",
            path.display()
        );
        let failures = Failures::new(what);
        Store(Arc::new(Mutex::new(Held { path, failures })))
    }

    /// Does `work` with the file held, off the runtime's threads; it goes on
    /// to its end though the caller goes away.
    async fn held<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Held) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let mut held = Arc::clone(&self.0).lock_owned().await;
        tokio::task::spawn_blocking(move || work(&mut held))
            .await
            .map_err(io::Error::other)?
    }

    /// Saves the policy of `state` if it changed; whether the file has it.
    /// One that could not be saved stays marked, for the next save.
    pub async fn save(&self, state: &Shared) -> bool {
        let state = state.clone();
        let saved = self.held(move |held| {
            if !state.write().take_dirty() {
                return Ok(());
            }
            let policy = state.read().policy();
            let saved = save(&held.path, &policy);
            if saved.is_err() {
                state.write().mark_dirty();
            }
            held.failures
                .note(saved.as_ref().err().map(|e| e.to_string()));
            saved
        });
        saved.await.is_ok()
    }

    /// Has `change` made to the policy, saved if that changed anything, and
    /// taken into `state`; then what `then` makes of the state, or why
    /// `change` refused. What could not be saved is not taken.
    pub async fn change<T: Send + 'static>(
        &self,
        state: &Shared,
        change: impl FnOnce(&mut Policy) -> Result<bool, String> + Send + 'static,
        then: impl FnOnce(&State) -> T + Send + 'static,
    ) -> io::Result<Result<T, String>> {
        let state = state.clone();
        self.held(move |held| {
            let mut next = state.read().policy();
            match change(&mut next) {
                Ok(true) => save(&held.path, &next)?,
                Ok(false) => {}
                Err(why) => return Ok(Err(why)),
            }
            let mut state = state.write();
            state.blocked = next.blocked;
            state.limits = next.limits;
            Ok(Ok(then(&state)))
        })
        .await
    }
}

/// The decisions saved at `path`; none when there is no file yet. A file that
/// does not parse is an error, never an empty policy: starting without its
/// blocks would let every blocked client back on.
pub fn load(path: &Path) -> io::Result<Policy> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Policy::default()),
        Err(e) => return Err(e),
    };
    let invalid = |what: String| io::Error::new(ErrorKind::InvalidData, what);
    let file: PolicyFile = serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
    let mut blocked = Blocked::new();
    for m in &file.blocked {
        let mac = mac::parse(m).ok_or_else(|| invalid(format!("blocked: {m:?} is not a MAC")))?;
        // No client has a group address, and an AP takes no list with one.
        if mac::is_station(mac) {
            blocked.insert(mac);
        }
    }
    let clients = file
        .limits
        .clients
        .into_iter()
        .map(|(m, r)| {
            mac::parse_station(&m)
                .map(|m| (m, r))
                .ok_or_else(|| invalid("limits.clients: a key is no station's MAC".into()))
        })
        .collect::<io::Result<_>>()?;
    let limits = RateLimits {
        clients,
        ssids: file.limits.ssids,
    };
    check_limits(&limits.effective(&BTreeMap::new()))
        .map_err(|why| invalid(format!("limits: {why}")))?;
    let configs = file
        .configs
        .into_iter()
        .map(|(ap, c)| {
            let sha256 = mac::unhex(&c.sha256)
                .ok_or_else(|| invalid(format!("configs.{ap}.sha256 is not 64 hex digits")))?;
            let (seq, signed_ms) = (c.seq, c.signed_ms.unwrap_or(c.seq));
            Ok((
                ap,
                ConfigId {
                    sha256,
                    seq,
                    signed_ms,
                },
            ))
        })
        .collect::<io::Result<_>>()?;
    Ok(Policy {
        blocked,
        limits,
        configs,
        images: file.images,
        rollouts: file.rollouts,
        last_rollout: file.last_rollout,
        holds: file.holds,
    })
}

/// Replaces the decisions at `path` with `policy` (`u6e_proto::file`); 0600,
/// as it names people and their devices.
pub fn save(path: &Path, policy: &Policy) -> io::Result<()> {
    file::replace(path, &encode(policy)?, 0o600)
}

/// The file's text for `policy`.
fn encode(policy: &Policy) -> io::Result<Vec<u8>> {
    let configs = policy.configs.iter().map(|(ap, c)| {
        let file = ConfigFile {
            sha256: mac::hex(&c.sha256),
            seq: c.seq,
            signed_ms: Some(c.signed_ms),
        };
        (ap.clone(), file)
    });
    let limits = LimitsFile {
        clients: policy
            .limits
            .clients
            .iter()
            .map(|(m, r)| (mac::format(*m), *r))
            .collect(),
        ssids: policy.limits.ssids.clone(),
    };
    let file = PolicyFile {
        blocked: policy.blocked.iter().map(|m| mac::format(*m)).collect(),
        limits,
        configs: configs.collect(),
        images: policy.images.clone(),
        rollouts: policy.rollouts.clone(),
        last_rollout: policy.last_rollout,
        holds: policy.holds.clone(),
    };
    let mut body = serde_json::to_vec_pretty(&file).map_err(io::Error::other)?;
    body.push(b'\n');
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, UNIX_EPOCH};
    use u6e_proto::testing::TestDir;

    fn blocked(lasts: &[u8]) -> Policy {
        Policy {
            blocked: lasts.iter().map(|&l| [2, 0, 0, 0, 0, l]).collect(),
            ..Policy::default()
        }
    }

    #[test]
    fn saved_then_loaded() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        assert_eq!(load(&path).unwrap(), Policy::default());
        let mut p = blocked(&[2, 1]);
        let c = ConfigId {
            sha256: [0xab; 32],
            seq: 1_792_929_600_000,
            signed_ms: 1_792_929_500_000,
        };
        p.configs.insert("ap1".into(), c);
        let running = Some("20261024-120000-abc-def-ap1".into());
        let images = ApImages {
            running,
            either: None,
        };
        p.images.insert("ap1".into(), images);
        p.rollouts.push(Rollout {
            id: 7,
            ap: "ap1".into(),
            image_id: "20261025-120000-abc-def-ap1".into(),
            previous: "20261024-120000-abc-def-ap1".into(),
            user: "admin".into(),
            at: UNIX_EPOCH + Duration::from_millis(1_792_929_600_123),
            phase: Phase::Gate {
                deadline_ms: 1_792_929_700_000,
            },
            radios: 3,
            clients: 9,
            gate: Some(Verdict {
                healthy: true,
                detail: "back".into(),
            }),
            result: Some(Ended {
                outcome: Outcome::Done,
                detail: "back".into(),
                at: UNIX_EPOCH + Duration::from_millis(1_792_929_700_000),
            }),
            after: 0,
            log: VecDeque::new(),
        });
        p.last_rollout = 7;
        save(&path, &p).unwrap();
        assert_eq!(load(&path).unwrap(), p);
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let text = fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "blocked": ["02:00:00:00:00:01", "02:00:00:00:00:02"],
                "configs": {"ap1": {
                    "sha256": "ab".repeat(32),
                    "seq": 1_792_929_600_000u64,
                    "signed_ms": 1_792_929_500_000u64,
                }},
                "images": {"ap1": {"running": "20261024-120000-abc-def-ap1"}},
                "rollouts": [{
                    "id": 7,
                    "ap": "ap1",
                    "image_id": "20261025-120000-abc-def-ap1",
                    "previous": "20261024-120000-abc-def-ap1",
                    "user": "admin",
                    "at": 1_792_929_600_123u64,
                    "phase": {"gate": {"deadline_ms": 1_792_929_700_000u64}},
                    "radios": 3,
                    "clients": 9,
                    "gate": {"healthy": true, "detail": "back"},
                    "result": {"outcome": "done", "detail": "back", "at": 1_792_929_700_000u64},
                }],
                "next_rollout": 7,
            })
        );
        save(&path, &Policy::default()).unwrap();
        assert_eq!(load(&path).unwrap(), Policy::default());
    }

    #[test]
    fn an_outcome_is_spelled_one_way() {
        for o in Outcome::ALL {
            assert_eq!(serde_json::to_value(o).unwrap(), o.name());
            assert_eq!(
                serde_json::from_value::<Outcome>(o.name().into()).unwrap(),
                o
            );
        }
        let unknown = serde_json::from_value::<Outcome>("aborted".into());
        assert_eq!(unknown.unwrap(), Outcome::Failed);
    }

    /// A step's name is the policy file's: its value, or the key its values
    /// are under.
    #[test]
    fn a_step_is_spelled_one_way() {
        for p in [
            Phase::Checking,
            Phase::Staging,
            Phase::Gate { deadline_ms: 1 },
            Phase::RollingBack { why: "x".into() },
        ] {
            let v = serde_json::to_value(&p).unwrap();
            let key = v.as_object().and_then(|o| o.keys().next());
            assert_eq!(v.as_str().or(key.map(String::as_str)), Some(p.name()));
        }
    }

    #[test]
    fn limits_are_kept_and_a_bad_one_refused() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        let mut p = blocked(&[]);
        let rate = |down, up| Rate {
            down_kbit: down,
            up_kbit: up,
        };
        p.limits
            .clients
            .insert([2, 0, 0, 0, 0, 1], rate(Some(20_000), None));
        p.limits
            .ssids
            .insert("guest".into(), rate(None, Some(1_000)));
        save(&path, &p).unwrap();
        assert_eq!(load(&path).unwrap(), p);
        let v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            v["limits"],
            serde_json::json!({
                "clients": {"02:00:00:00:00:01": {"down_kbit": 20000, "up_kbit": null}},
                "ssids": {"guest": {"down_kbit": null, "up_kbit": 1000}},
            })
        );
        for bad in [
            r#"{"blocked": [], "limits": {"clients": {"ff:ff:ff:ff:ff:ff": {"down_kbit": 100, "up_kbit": null}}}}"#,
            r#"{"blocked": [], "limits": {"clients": {"02:00:00:00:00:01": {"down_kbit": null, "up_kbit": null}}}}"#,
            r#"{"blocked": [], "limits": {"ssids": {"guest": {"down_kbit": 1, "up_kbit": null}}}}"#,
            r#"{"blocked": [], "limits": {"other": {}}}"#,
        ] {
            fs::write(&path, bad).unwrap();
            assert_eq!(
                load(&path).unwrap_err().kind(),
                ErrorKind::InvalidData,
                "{bad}"
            );
        }
    }

    #[test]
    fn a_file_with_blocks_only_loads() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        fs::write(&path, r#"{"blocked": ["02:00:00:00:00:01"]}"#).unwrap();
        assert_eq!(load(&path).unwrap(), blocked(&[1]));
    }

    /// Without the time its radios were first signed, a configuration's is its
    /// sequence number.
    #[test]
    fn a_file_without_first_signing_times_loads() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        let sha = "ab".repeat(32);
        let text =
            format!(r#"{{"blocked": [], "configs": {{"ap1": {{"sha256": "{sha}", "seq": 7}}}}}}"#);
        fs::write(&path, text).unwrap();
        let c = load(&path).unwrap().configs["ap1"];
        assert_eq!((c.seq, c.signed_ms), (7, 7));
    }

    /// A policy that could not be saved stays to be saved, whoever tried;
    /// one saved already is not written again.
    #[tokio::test]
    async fn what_could_not_be_saved_is_saved_later() {
        let dir = TestDir::new();
        let path = dir.path().join("made/later/policy.json");
        let state = Shared::new(State::new([("ap1".to_owned(), "ap1".to_owned())]));
        let store = Store::new(path.clone());
        assert!(store.save(&state).await, "nothing to save");
        state.write().hold("ap1", "a test").unwrap();
        assert!(!store.save(&state).await);
        assert!(state.read().is_dirty());
        let block = |p: &mut Policy| Ok(p.blocked.insert([2, 0, 0, 0, 0, 1]));
        assert!(store.change(&state, block, |_| ()).await.is_err());
        assert!(state.read().blocked.is_empty(), "not saved, not taken");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        assert!(store.save(&state).await);
        assert!(!state.read().is_dirty());
        assert!(load(&path).unwrap().holds.contains_key("ap1"));
        assert_eq!(store.change(&state, block, |_| 7).await.unwrap(), Ok(7));
        assert_eq!(load(&path).unwrap().blocked, state.read().blocked);
        let refuse = |_: &mut Policy| Err("no".to_owned());
        let refused = store.change(&state, refuse, |_| ()).await.unwrap();
        assert_eq!(refused, Err("no".into()));
    }

    /// A group address blocks no client, and an AP refuses the whole list for
    /// it: the others are kept without it.
    #[test]
    fn a_block_of_no_station_is_left_out() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        let text = r#"{"blocked": ["ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01"]}"#;
        fs::write(&path, text).unwrap();
        assert_eq!(load(&path).unwrap(), blocked(&[1]));
    }

    /// A crash after the new file is written, before it is renamed: the old
    /// decisions stand, and the next save goes through.
    #[test]
    fn a_crash_before_the_rename_keeps_the_old_file() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        save(&path, &blocked(&[1])).unwrap();
        let temp = file::temp_of(&path);
        fs::write(&temp, encode(&blocked(&[1, 2, 3])).unwrap()).unwrap();
        assert_eq!(load(&path).unwrap(), blocked(&[1]));
        save(&path, &blocked(&[4])).unwrap();
        assert_eq!(load(&path).unwrap(), blocked(&[4]));
        assert!(!temp.exists());
    }

    #[test]
    fn a_bad_file_is_an_error() {
        let dir = TestDir::new();
        let path = dir.path().join("policy.json");
        for bad in [
            "",
            "{}",
            r#"{"blocked": ["02:00:00:00:00"]}"#,
            r#"{"blocked": [], "other": 1}"#,
            r#"{"blocked": [], "configs": {"ap1": {"sha256": "ab", "seq": 1}}}"#,
            r#"{"blocked": [], "configs": {"ap1": {"seq": 1}}}"#,
        ] {
            fs::write(&path, bad).unwrap();
            let e = load(&path).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidData, "{bad}: {e}");
        }
    }
}
