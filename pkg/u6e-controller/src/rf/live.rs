//! The radios kept as the site file plans them: the controller's clone of
//! the site's repository (the one the planner commits to, fetched as the
//! planner fetches it and right after each of its pushes) says where each
//! radio should be, as the planner reads it, and a radio that runs
//! otherwise (back on its image's channel after a reboot, say, or a commit
//! just applied) is moved there live, by the agent's `ChannelSwitch` and
//! `TxPower`, which it checks against the radio and the regulatory domain.
//!
//! A radio is asked at most once per [`RETRY`], so one whose AP refuses
//! does not loop, and stays "not as planned" (the UI, the events and
//! `wifi_radio_not_as_planned_since_timestamp_seconds`), saying what its AP
//! answered or why it was not asked, until it runs as planned. Nothing is
//! asked of an AP being rolled out to or sent a configuration, nor while the
//! clone's last fetch failed or is old, nor of an AP signed a configuration
//! after the clone was fetched (that configuration may state a newer plan
//! than the clone); a way onto a DFS block is only reported, since a live
//! switch cannot run the radar check it needs: the next configuration push
//! takes the radio there.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::oneshot;
use tokio::time::{interval_at, timeout_at};
use u6e_proto::msg::CommandKind;

use super::plan::{POWER_SLACK, Proposal};
use super::{Planner, RADAR, channels, planned};
use crate::agents::Timing;
use crate::state::{Action, NotAsPlanned, Shared, Waiter};
use crate::time::unix_ms;

/// The least time between two asks of one radio: each switch moves its
/// clients.
pub const RETRY: Duration = Duration::from_secs(5 * 60);
/// How often the clone is fetched for this, whatever else fetched it: a
/// commit by hand is followed within that, at a fetch's cost to the server.
const REFRESH: Duration = Duration::from_secs(5 * 60);
/// The oldest the clone's last fetch may be to be acted on: one may fail
/// between.
const FRESH: Duration = Duration::from_secs(10 * 60);

/// What each radio asked came to, by its key.
pub type Asked = Vec<(String, Result<String, String>)>;

/// Keeps the radios as planned for the life of the process, looking every
/// `Timing::reconcile` and fetching every [`REFRESH`], each command's
/// result awaited `Timing::command`.
pub async fn supervise(state: Shared, planner: Arc<Planner>, timing: Timing) {
    let mut every = interval_at(
        tokio::time::Instant::now() + timing.reconcile,
        timing.reconcile,
    );
    let mut refreshed: Option<Instant> = None;
    let mut failing = None;
    loop {
        every.tick().await;
        if refreshed.is_none_or(|t| t.elapsed() >= REFRESH) {
            planner.refresh().await;
            refreshed = Some(Instant::now());
        }
        // A site file that cannot be read or planned is told of once.
        let failed = converge(&state, &planner, None, timing.command).await.err();
        if let Some(why) = failed.as_ref().filter(|_| failing != failed) {
            record(
                &state,
                None,
                false,
                format!("nothing is kept as planned: {why}"),
            );
        }
        failing = failed;
    }
}

/// Records what keeping the radios as planned did, on `ap` when it is of one.
fn record(state: &Shared, ap: Option<String>, ok: bool, detail: String) {
    state.write().record(Action {
        at: SystemTime::now(),
        user: None,
        action: "reconcile",
        mac: None,
        ap,
        ok,
        detail,
    });
}

/// The commands that bring `p`'s radio to what the site file plans.
fn commands(p: &Proposal) -> Vec<CommandKind> {
    let (Some(runs), want) = (p.runs, p.current) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if (runs.channel, runs.width) != (want.channel, want.width) {
        let centre =
            channels::block(p.band, want.channel, want.width).map(|b| channels::centre(&b));
        if let Some(center1) = centre {
            out.push(CommandKind::ChannelSwitch {
                radio: p.band,
                channel: want.channel,
                width_mhz: want.width,
                center1,
            });
        }
    }
    let power = p.planned_power.zip(runs.power);
    if let Some((want, _)) = power.filter(|(w, h)| (w - h).abs() >= POWER_SLACK)
        && let Ok(dbm) = i8::try_from(want)
    {
        out.push(CommandKind::TxPower { radio: p.band, dbm });
    }
    out
}

/// Brings the radios not as planned there, each at most once per [`RETRY`]:
/// those of `only` alone, when given, however lately they were asked. What
/// each asked radio came to, all within `wait`, and of `only` what each came
/// to that is not off its plan; why another is not asked is in the state's
/// `not_as_planned`. An error when the site file cannot be read or planned.
pub async fn converge(
    state: &Shared,
    planner: &Planner,
    only: Option<&[String]>,
    wait: Duration,
) -> Result<Asked, String> {
    let read = {
        let mut clone = planner.clone.lock().await;
        planner.read(&mut clone, false).await?
    };
    let fetched = read
        .fetched
        .filter(|t| read.error.is_none() && t.elapsed().is_ok_and(|e| e < FRESH));
    let (plan, _) = planned(&planner.settings, &state.read(), &read.text)?;
    let mut asked = Vec::new();
    {
        let mut s = state.write();
        let off: Vec<&Proposal> = plan.radios.iter().filter(|p| p.pending).collect();
        s.not_as_planned
            .retain(|k, _| off.iter().any(|p| p.key() == *k));
        for p in off {
            let key = p.key();
            let kept = p.kept.clone().unwrap_or_default();
            let kinds = commands(p);
            let newer = |t: &SystemTime| {
                let latest = s.ap(&p.ap).and_then(|a| a.latest);
                latest.is_some_and(|l| l.signed_ms > unix_ms(*t))
            };
            let hold = if p.radar {
                Some(RADAR.to_owned())
            } else if fetched.is_none() {
                Some("the site file could not be fetched lately".into())
            } else if fetched.as_ref().is_some_and(newer) {
                Some("it was sent a configuration since the site file was fetched".into())
            } else if kinds.is_empty() {
                Some("no channel switch or power takes it there".into())
            } else {
                s.sendable(&p.ap).err()
            };
            let entry = s.not_as_planned.entry(key.clone()).or_insert(NotAsPlanned {
                since: SystemTime::now(),
                detail: String::new(),
                tried: None,
            });
            let chosen = only.is_none_or(|o| o.contains(&key));
            let recent = entry.tried.is_some_and(|t| t.elapsed() < RETRY);
            if recent && !(only.is_some() && chosen) {
                // It says what its AP answered.
                continue;
            }
            entry.detail = match &hold {
                Some(why) => format!("{kept} · {why}"),
                None => kept,
            };
            if hold.is_some() || !chosen {
                continue;
            }
            entry.tried = Some(Instant::now());
            for kind in kinds {
                let (tx, rx) = oneshot::channel();
                match s.command(&p.ap, kind, Waiter::Reply(tx)) {
                    Ok(id) => asked.push((p.ap.clone(), key.clone(), id, rx)),
                    Err(why) => {
                        let entry = s.not_as_planned.get_mut(&key);
                        let why = why.why();
                        entry.expect("just made").detail = format!("not moved as planned: {why}");
                    }
                }
            }
        }
    }
    let deadline = tokio::time::Instant::now() + wait;
    let as_planned = |p: &&Proposal| !p.pending && only.is_some_and(|o| o.contains(&p.key()));
    let mut out: Asked = (plan.radios.iter().filter(as_planned))
        .map(|p| {
            let runs = p.runs.map(|r| (r.channel, r.width));
            let there = runs == Some((p.current.channel, p.current.width));
            let r = if there {
                Ok("runs so already".into())
            } else {
                Err(p.kept.clone().unwrap_or_default())
            };
            (p.key(), r)
        })
        .collect();
    for (ap, key, id, rx) in asked {
        let r = match timeout_at(deadline, rx).await {
            Ok(Ok(r)) if r.ok => Ok(r.detail),
            Ok(Ok(r)) => Err(r.detail),
            _ => {
                state.write().forget(id);
                Err(format!("no answer from {ap} in {wait:?}"))
            }
        };
        if let (Err(why), Some(e)) = (&r, state.write().not_as_planned.get_mut(&key)) {
            e.detail = format!("not moved as planned: {why}");
        }
        let (ok, detail) = match &r {
            Ok(d) => (true, format!("{key}: {d}")),
            Err(d) => (false, format!("{key}: {d}")),
        };
        record(state, Some(ap), ok, detail);
        out.push((key, r));
    }
    Ok(out)
}
