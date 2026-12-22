//! The speed tests: an admin's of an AP's throughput to the controller
//! (`ap`), and a signed-in viewer's of their own device through the UI
//! (`client`). Each is kept in RAM, for [`KEPT_FOR`] at most (the newest
//! [`APS_MAX`] AP tests and [`CLIENTS_MAX`] client tests), its result an
//! action on its AP or client (the events, the
//! journal and the client's timeline) and the last result of each AP, and of
//! each AP and band for the clients, in the metrics; the live view carries
//! the newest [`SHOWN`] AP tests, and each user fetches their own.

pub mod ap;
pub mod client;

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use u6e_proto::msg::CpuUse;
use u6e_proto::speedtest::bits_per_second;

use crate::time::unix_ms;
use crate::timeline;

/// How long a test is kept: as long as the clients' timelines beside it.
pub const KEPT_FOR: Duration = Duration::from_millis(timeline::KEEP_MS);
/// The AP tests and the client tests kept, at most: the last of every AP of
/// a large site, and a page of them for each of 25 users.
pub const APS_MAX: usize = 100;
pub const CLIENTS_MAX: usize = 500;
/// The AP tests the live view carries, newest first.
pub const SHOWN: usize = 20;
/// The tests' kinds and results, as the metrics count them; every pair is
/// exported.
pub const KINDS: [&str; 2] = ["ap", "client"];
pub const RESULTS: [&str; 3] = ["ok", "failed", "refused"];

/// Where a test is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Running,
    Done,
    Failed,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Running => "running",
            Status::Done => "done",
            Status::Failed => "failed",
        }
    }
}

/// What the kept tests have in common.
trait Test {
    fn status(&self) -> Status;
    fn at(&self) -> SystemTime;
}

/// Drops of `tests`, the newest last, what is past its keeping at `now`,
/// and the oldest beyond `max`; one that runs is never dropped.
fn prune(tests: &mut VecDeque<impl Test>, max: usize, now: SystemTime) {
    let runs = |t: &dyn Test| t.status() == Status::Running;
    tests.retain(|t| runs(t) || t.at() + KEPT_FOR >= now);
    while tests.len() > max
        && let Some(oldest) = tests.iter().position(|t| !runs(t))
    {
        tests.remove(oldest);
    }
}

/// One direction of a test as its receiver timed it: its filler bytes, and
/// the microseconds from their first byte to their end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measured {
    pub bytes: u64,
    pub us: u64,
}

impl Measured {
    pub fn bits_per_second(&self) -> f64 {
        bits_per_second(self.bytes, self.us)
    }

    pub fn bytes_per_second(&self) -> f64 {
        self.bits_per_second() / 8.0
    }

    fn json(&self) -> Value {
        json!({
            "bits_per_second": self.bits_per_second().round(),
            "bytes": self.bytes,
            "ms": self.us / 1000,
        })
    }
}

/// What an AP test measured: the download as the agent received it, the
/// upload as the controller did, and the AP's CPU over each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApResult {
    pub down: Measured,
    pub up: Measured,
    pub cpu_down: CpuUse,
    pub cpu_up: CpuUse,
}

/// One AP test: the command `id` asked it of `ap`.
#[derive(Debug, Clone, PartialEq)]
pub struct ApTest {
    pub id: u64,
    pub ap: String,
    pub user: Option<String>,
    pub at: SystemTime,
    pub status: Status,
    /// Its own connection came.
    pub opened: bool,
    pub result: Option<ApResult>,
    /// Why it failed.
    pub detail: String,
    pub ended: Option<SystemTime>,
}

impl Test for ApTest {
    fn status(&self) -> Status {
        self.status
    }

    fn at(&self) -> SystemTime {
        self.at
    }
}

impl ApTest {
    fn json(&self) -> Value {
        let mut v = json!({
            "id": self.id.to_string(),
            "ap": self.ap,
            "user": self.user,
            "at": unix_ms(self.at),
            "status": self.status.name(),
        });
        if let Some(r) = &self.result {
            let cpu = |c: &CpuUse| {
                json!({
                    "busy": f64::from(c.busy_permille) / 10.0,
                    "thread": f64::from(c.thread_permille) / 10.0,
                })
            };
            v["down"] = r.down.json();
            v["up"] = r.up.json();
            v["cpu"] = json!({ "down": cpu(&r.cpu_down), "up": cpu(&r.cpu_up) });
        }
        if !self.detail.is_empty() {
            v["detail"] = self.detail.clone().into();
        }
        if let Some(t) = self.ended {
            v["ended"] = unix_ms(t).into();
        }
        v
    }
}

/// What the tests take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub ap: ap::Limits,
    pub client: client::Limits,
}

/// Every test kept, and the counts of their ends.
#[derive(Debug, Default)]
pub struct SpeedTests {
    /// AP tests, newest last.
    pub aps: VecDeque<ApTest>,
    /// Client tests, newest last.
    pub clients: VecDeque<client::ClientTest>,
    /// Tests by kind and result.
    pub counts: BTreeMap<(&'static str, &'static str), u64>,
    /// What the tests take.
    pub limits: Limits,
}

impl SpeedTests {
    pub fn count(&mut self, kind: &'static str, result: &'static str) {
        *self.counts.entry((kind, result)).or_default() += 1;
    }

    /// Counts a test of `kind` that ended, `well` or not.
    fn count_end(&mut self, kind: &'static str, well: bool) {
        self.count(kind, if well { "ok" } else { "failed" });
    }

    /// The AP test running, on any AP.
    pub fn running_ap(&self) -> Option<&ApTest> {
        self.aps.iter().find(|t| t.status == Status::Running)
    }

    /// Whether a test of `ap` runs.
    pub fn ap_running(&self, ap: &str) -> bool {
        self.running_ap().is_some_and(|t| t.ap == ap)
    }

    /// The AP test of the command `id`.
    pub fn ap_test(&self, id: u64) -> Option<&ApTest> {
        self.aps.iter().find(|t| t.id == id)
    }

    fn ap_test_mut(&mut self, id: u64) -> Option<&mut ApTest> {
        self.aps.iter_mut().find(|t| t.id == id)
    }
}

/// The live view's tests: the newest [`SHOWN`] AP tests, newest first.
pub fn view(tests: &SpeedTests) -> Value {
    let aps: Vec<Value> = tests
        .aps
        .iter()
        .rev()
        .take(SHOWN)
        .map(ApTest::json)
        .collect();
    json!({ "aps": aps })
}

/// A rate as the events say it.
pub fn mbits(m: &Measured) -> String {
    let mbps = m.bits_per_second() / 1e6;
    if mbps >= 100.0 {
        format!("{mbps:.0} Mbit/s")
    } else {
        format!("{mbps:.1} Mbit/s")
    }
}
