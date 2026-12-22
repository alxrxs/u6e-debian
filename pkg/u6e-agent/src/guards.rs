//! The agent's side of the client guards (`u6e-guard`, a helper on a socket
//! of the agent's group). Each tick reads their bindings and drop counts, sent
//! to the controller when they changed; the violations recorded since the
//! last read, sent as events; and what they read of mDNS, whole at first and
//! then what changed. A session starts with all of them.
//!
//! The seed of the leases and the mode the controller sends are handed on
//! until the guards took them, and again to guards that restarted, which
//! forget them.
//!
//! The violations are read across sessions, so those of an outage leave once
//! the link is back, as far as the guards kept them. The place reached is kept
//! in a file that outlives the agent (`cursor`), so a restarted agent sends
//! none twice. What the guards do not answer is logged once.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use u6e_proto::file;
use u6e_proto::frame::write_frame;
use u6e_proto::guard::{Reply, Request};
use u6e_proto::local;
use u6e_proto::log::Failures;
use u6e_proto::msg::{AgentMsg, Binding, Guard, GuardConfig, Services};

/// The longest a request may take: the guards answer from memory.
const WAIT: Duration = Duration::from_secs(2);
/// Where the place reached in the violations is kept: a directory of the
/// agent's that outlives it, until the AP reboots (prep-rootfs.sh).
pub const CURSOR: &str = "/run/u6e-agent-state/guards";

pub struct Guards {
    socket: PathBuf,
    cursor: PathBuf,
    /// The guards' start, as they last said it: another means they
    /// restarted.
    started: Option<u64>,
    /// The last violation read, of the guards started at `started`.
    after: u64,
    sent: Sent,
    /// The seed and the mode the controller sent, in this order.
    given: Vec<Given>,
    /// What fails, by what was asked.
    failed: HashMap<&'static str, Failures>,
}

/// What this session was sent last.
#[derive(Default)]
struct Sent {
    /// The guards' start and the generation of their bindings.
    bindings: Option<(u64, u64)>,
    drops: Option<Vec<(Guard, u64)>>,
    /// The guards' start and the generation of their mDNS table.
    services: Option<(u64, u64)>,
}

/// What the controller gave for the guards, and whether they have it.
struct Given {
    what: &'static str,
    req: Request,
    taken: bool,
}

/// The guards' start and the last violation read, as `cursor` keeps them.
fn load(cursor: &Path) -> Option<(u64, u64)> {
    let text = fs::read_to_string(cursor).ok()?;
    let (started, after) = text.trim().split_once(' ')?;
    Some((started.parse().ok()?, after.parse().ok()?))
}

fn unexpected(reply: &Reply) -> String {
    match reply {
        Reply::Refused(why) => format!("refused: {why}"),
        other => format!("unexpected answer {other:?}"),
    }
}

impl Guards {
    pub fn new(socket: PathBuf, cursor: PathBuf) -> Self {
        let kept = load(&cursor);
        Guards {
            socket,
            cursor,
            started: kept.map(|(s, _)| s),
            after: kept.map_or(0, |(_, a)| a),
            sent: Sent::default(),
            given: Vec::new(),
            failed: HashMap::new(),
        }
    }

    /// Logs how `what` came out, a failure once.
    fn note(&mut self, what: &'static str, failure: Option<String>) {
        let new = || Failures::new(format!("u6e-agent: client guards: {what}"));
        self.failed.entry(what).or_insert_with(new).note(failure);
    }

    /// Keeps the place reached, written whole or not at all.
    fn keep(&mut self) {
        let Some(started) = self.started else { return };
        let place = format!("{started} {}\n", self.after);
        let written = file::replace(&self.cursor, place.as_bytes(), 0o600);
        self.note("their place", written.err().map(|e| e.to_string()));
    }

    fn ask(&self, req: &Request) -> io::Result<Reply> {
        local::ask(&self.socket, WAIT, req).map(|(_, reply)| reply)
    }

    /// The mode the controller sent.
    pub fn configure(&mut self, config: GuardConfig) {
        self.give("mode", Request::Mode(config));
    }

    /// The leases the controller seeds.
    pub fn seed(&mut self, leases: Vec<Binding>) {
        self.give("seed", Request::Seed(leases));
    }

    fn give(&mut self, what: &'static str, req: Request) {
        self.given.retain(|g| g.what != what);
        let taken = false;
        self.given.push(Given { what, req, taken });
        self.given.sort_by_key(|g| g.what != "seed");
        self.hand_over();
    }

    /// Hands the guards what they have not taken: the seed first, and the mode
    /// only after it, so that no enforcing mode meets an empty table. What
    /// they refuse they would refuse again: it is not tried a second time.
    fn hand_over(&mut self) {
        for i in 0..self.given.len() {
            let Given { what, req, taken } = &self.given[i];
            if *taken {
                continue;
            }
            let (what, failure) = match self.ask(req) {
                Ok(Reply::Done) => (*what, None),
                Ok(other) => (*what, Some(unexpected(&other))),
                Err(e) => return self.note(what, Some(e.to_string())),
            };
            self.note(what, failure);
            self.given[i].taken = true;
        }
    }

    /// A new session: it is sent the bindings, the drop counts and the
    /// whole mDNS table at the next read.
    pub fn session(&mut self) {
        self.sent = Sent::default();
    }

    /// Appends to `out` the bindings and drop counts, if this session has
    /// not had them as they are, the violations since the last read and
    /// what changed of the mDNS table.
    pub fn read_into(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let (started, generation, bindings, dropped) = match self.ask(&Request::Bindings) {
            Ok(Reply::Bindings {
                started_ms,
                generation,
                bindings,
                dropped,
            }) => (started_ms, generation, bindings, dropped),
            other => {
                let why = other.map_or_else(|e| e.to_string(), |r| unexpected(&r));
                self.note("bindings", Some(why));
                return Ok(());
            }
        };
        self.note("bindings", None);
        if self.started != Some(started) {
            // Restarted guards number their violations afresh, and hold
            // neither the seed nor the mode.
            self.started = Some(started);
            self.after = 0;
            self.keep();
            self.given.iter_mut().for_each(|g| g.taken = false);
        }
        self.hand_over();
        if self.sent.bindings != Some((started, generation)) {
            write_frame(out, &AgentMsg::Bindings(bindings))?;
            self.sent.bindings = Some((started, generation));
        }
        if self.sent.drops.as_ref() != Some(&dropped) {
            write_frame(out, &AgentMsg::GuardDrops(dropped.clone()))?;
            self.sent.drops = Some(dropped);
        }
        self.violations_into(out)?;
        self.services_into(out)
    }

    fn violations_into(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let events = match self.ask(&Request::Violations { after: self.after }) {
            Ok(Reply::Violations { events }) => events,
            other => {
                let why = other.map_or_else(|e| e.to_string(), |r| unexpected(&r));
                self.note("violations", Some(why));
                return Ok(());
            }
        };
        self.note("violations", None);
        let Some((first, _)) = events.first() else {
            return Ok(());
        };
        let missed = first.saturating_sub(self.after + 1);
        if missed > 0 {
            eprintln!("u6e-agent: client guards: {missed} violations were not kept for the agent");
        }
        for (n, ev) in events {
            self.after = n;
            write_frame(out, &AgentMsg::Event(ev))?;
        }
        self.keep();
        Ok(())
    }

    fn services_into(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let since = self.sent.services;
        let failure = match self.ask(&Request::Services { since }) {
            Ok(Reply::Services {
                started_ms,
                generation,
                services,
            }) => {
                if services.full || !unchanged(&services) {
                    write_frame(out, &AgentMsg::Services(services))?;
                }
                self.sent.services = Some((started_ms, generation));
                None
            }
            other => Some(other.map_or_else(|e| e.to_string(), |r| unexpected(&r))),
        };
        self.note("mDNS table", failure);
        Ok(())
    }
}

/// Whether a read of the mDNS table holds no change.
fn unchanged(s: &Services) -> bool {
    s.devices.is_empty() && s.offers.is_empty() && s.queries.is_empty() && s.gone.is_empty()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use u6e_proto::frame::{decode_frame, read_frame};
    use u6e_proto::msg::{Event, EventKind, Violation};

    use u6e_proto::testing::TestDir;

    /// What the stand-in guards answer with.
    #[derive(Clone)]
    pub struct State {
        pub started_ms: u64,
        pub generation: u64,
        pub bindings: Vec<Binding>,
        pub dropped: Vec<(Guard, u64)>,
        pub violations: Vec<(u64, Event)>,
        /// The mDNS table's generation and what it answers with: whole to
        /// a read without a place, else as it is; refused when `refuse`.
        pub services_generation: u64,
        pub services: Services,
        pub refuse: bool,
        /// A seed is taken and not answered.
        pub hang: bool,
    }

    /// Stand-in guards on `dir/guard.sock`: they record what they are asked
    /// and answer from `state`.
    pub struct Fake {
        pub asked: Arc<Mutex<Vec<Request>>>,
        pub state: Arc<Mutex<State>>,
        pub socket: PathBuf,
    }

    impl Fake {
        pub fn start(dir: &TestDir) -> Self {
            let socket = dir.path().join("guard.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let state = Arc::new(Mutex::new(State {
                started_ms: 1,
                generation: 0,
                bindings: Vec::new(),
                dropped: Vec::new(),
                violations: Vec::new(),
                services_generation: 0,
                services: Services::default(),
                refuse: false,
                hang: false,
            }));
            let (a, s) = (Arc::clone(&asked), Arc::clone(&state));
            thread::spawn(move || {
                for mut sock in listener.incoming().flatten() {
                    let Ok(req) = read_frame::<_, Request>(&mut sock) else {
                        continue;
                    };
                    let st = s.lock().unwrap().clone();
                    let reply = match &req {
                        Request::Bindings => Reply::Bindings {
                            started_ms: st.started_ms,
                            generation: st.generation,
                            bindings: st.bindings,
                            dropped: st.dropped,
                        },
                        Request::Violations { after } => Reply::Violations {
                            events: st
                                .violations
                                .into_iter()
                                .filter(|(n, _)| n > after)
                                .collect(),
                        },
                        Request::Services { .. } if st.refuse => Reply::Refused("busy".into()),
                        Request::Services { since } => Reply::Services {
                            started_ms: st.started_ms,
                            generation: st.services_generation,
                            services: Services {
                                full: since.is_none_or(|(s, _)| s != st.started_ms),
                                ..st.services
                            },
                        },
                        Request::Seed(_) if st.hang => continue,
                        _ => Reply::Done,
                    };
                    a.lock().unwrap().push(req);
                    let _ = write_frame(&mut sock, &reply);
                }
            });
            Fake {
                asked,
                state,
                socket,
            }
        }
    }

    pub fn violation(n: u64) -> (u64, Event) {
        let v = Violation {
            guard: Guard::Arp,
            mac: [2, 0, 0, 0, 0, 1],
            ifname: "wlan5".into(),
            vlan: 42,
            ip: None,
            detail: format!("violation {n}"),
            dropped: false,
            repeats: 0,
        };
        let at_ms = n;
        (
            n,
            Event {
                at_ms,
                kind: EventKind::GuardViolation(v),
            },
        )
    }

    pub fn sent(out: &[u8]) -> Vec<AgentMsg> {
        let mut msgs = Vec::new();
        let mut at = 0;
        while let Some((m, n)) = decode_frame::<AgentMsg>(&out[at..]).unwrap() {
            msgs.push(m);
            at += n;
        }
        msgs
    }

    fn guards(fake: &Fake, dir: &TestDir) -> Guards {
        Guards::new(fake.socket.clone(), dir.path().join("cursor"))
    }

    /// What fails now.
    fn failing(g: &Guards) -> Vec<&'static str> {
        let failing = g.failed.iter().filter(|(_, f)| f.last().is_some());
        let mut what: Vec<_> = failing.map(|(what, _)| *what).collect();
        what.sort_unstable();
        what
    }

    /// The messages of `out` but the mDNS table's.
    fn but_services(out: &[u8]) -> Vec<AgentMsg> {
        let all = sent(out).into_iter();
        all.filter(|m| !matches!(m, AgentMsg::Services(_)))
            .collect()
    }

    #[test]
    fn bindings_and_drops_go_once_per_change_and_violations_once() {
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        let mut g = guards(&fake, &dir);
        let b = Binding {
            mac: [2, 0, 0, 0, 0, 1],
            ip: [192, 0, 2, 10].into(),
            expires_ms: None,
        };
        fake.state.lock().unwrap().bindings = vec![b];
        fake.state.lock().unwrap().violations = vec![violation(1), violation(2)];
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        assert_eq!(
            but_services(&out),
            [
                AgentMsg::Bindings(vec![b]),
                AgentMsg::GuardDrops(vec![]),
                AgentMsg::Event(violation(1).1),
                AgentMsg::Event(violation(2).1)
            ]
        );
        out.clear();
        g.read_into(&mut out).unwrap();
        assert_eq!(sent(&out), []);
        // A new session is sent both again; a change is sent.
        g.session();
        g.read_into(&mut out).unwrap();
        fake.state.lock().unwrap().generation = 1;
        fake.state.lock().unwrap().dropped = vec![(Guard::Arp, 3)];
        g.read_into(&mut out).unwrap();
        assert_eq!(
            but_services(&out),
            [
                AgentMsg::Bindings(vec![b]),
                AgentMsg::GuardDrops(vec![]),
                AgentMsg::Bindings(vec![b]),
                AgentMsg::GuardDrops(vec![(Guard::Arp, 3)]),
            ]
        );
    }

    #[test]
    fn a_restarted_agent_sends_no_violation_twice() {
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        fake.state.lock().unwrap().violations = vec![violation(1), violation(2)];
        let mut out = Vec::new();
        guards(&fake, &dir).read_into(&mut out).unwrap();
        // The agent restarts: the guards did not.
        out.clear();
        fake.state.lock().unwrap().violations.push(violation(3));
        guards(&fake, &dir).read_into(&mut out).unwrap();
        let events: Vec<_> = sent(&out)
            .into_iter()
            .filter(|m| matches!(m, AgentMsg::Event(_)))
            .collect();
        assert_eq!(events, [AgentMsg::Event(violation(3).1)]);
    }

    #[test]
    fn restarted_guards_get_the_seed_then_the_mode_again() {
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        let mut g = guards(&fake, &dir);
        let mode = GuardConfig {
            enforce: vec![42],
            ..GuardConfig::default()
        };
        g.configure(mode.clone());
        g.seed(vec![]);
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        fake.state.lock().unwrap().violations = vec![violation(1)];
        g.read_into(&mut out).unwrap();
        // They restart: their numbering starts again.
        fake.asked.lock().unwrap().clear();
        let mut st = fake.state.lock().unwrap().clone();
        st.started_ms = 2;
        *fake.state.lock().unwrap() = st;
        g.read_into(&mut out).unwrap();
        let asked = fake.asked.lock().unwrap().clone();
        let told: Vec<_> = asked
            .iter()
            .filter(|r| matches!(r, Request::Mode(_) | Request::Seed(_)))
            .collect();
        assert_eq!(told, [&Request::Seed(vec![]), &Request::Mode(mode)]);
        let events = sent(&out)
            .into_iter()
            .filter(|m| matches!(m, AgentMsg::Event(_)))
            .count();
        assert_eq!(events, 2);
    }

    /// Guards that did not take the seed are given it again, and the mode
    /// only once they have.
    #[test]
    fn a_seed_the_guards_missed_is_given_again_before_the_mode() {
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        fake.state.lock().unwrap().hang = true;
        let mut g = guards(&fake, &dir);
        let told = || -> Vec<&'static str> {
            let asked = std::mem::take(&mut *fake.asked.lock().unwrap());
            let each = asked.iter().filter_map(|r| match r {
                Request::Seed(_) => Some("seed"),
                Request::Mode(_) => Some("mode"),
                _ => None,
            });
            each.collect()
        };
        g.seed(vec![]);
        g.configure(GuardConfig::default());
        assert_eq!(told(), [""; 0]);
        assert_eq!(failing(&g), ["seed"]);
        fake.state.lock().unwrap().hang = false;
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        assert_eq!(told(), ["seed", "mode"]);
        g.read_into(&mut out).unwrap();
        assert_eq!((told(), failing(&g)), (vec![], vec![]));
    }

    #[test]
    fn the_mdns_table_goes_whole_then_its_changes() {
        use u6e_proto::msg::MdnsKey;
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        let mut g = guards(&fake, &dir);
        let services = |out: &[u8]| -> Vec<Services> {
            let all = sent(out).into_iter();
            all.filter_map(|m| match m {
                AgentMsg::Services(s) => Some(s),
                _ => None,
            })
            .collect()
        };
        let asked = |fake: &Fake| -> Vec<Option<(u64, u64)>> {
            let all = fake.asked.lock().unwrap().clone().into_iter();
            all.filter_map(|r| match r {
                Request::Services { since } => Some(since),
                _ => None,
            })
            .collect()
        };
        // The first read of a session asks with no place: the whole table,
        // empty or not.
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        assert_eq!(services(&out).len(), 1);
        assert!(services(&out)[0].full);
        // Then with the place reached; nothing changed sends nothing.
        fake.state.lock().unwrap().services_generation = 7;
        out.clear();
        g.read_into(&mut out).unwrap();
        g.read_into(&mut out).unwrap();
        assert_eq!(services(&out), []);
        // A change is sent.
        let gone = vec![MdnsKey::Device([2, 0, 0, 0, 0, 9])];
        fake.state.lock().unwrap().services.gone.clone_from(&gone);
        g.read_into(&mut out).unwrap();
        assert_eq!(services(&out)[0].gone, gone);
        assert!(!services(&out)[0].full);
        // A new session asks with no place again, and restarted guards
        // answer whole.
        g.session();
        g.read_into(&mut out).unwrap();
        fake.state.lock().unwrap().started_ms = 2;
        g.read_into(&mut out).unwrap();
        let fulls: Vec<bool> = services(&out).iter().map(|s| s.full).collect();
        assert_eq!(fulls, [false, true, true]);
        assert_eq!(
            asked(&fake),
            [
                None,
                Some((1, 0)),
                Some((1, 7)),
                Some((1, 7)),
                None,
                Some((1, 7))
            ]
        );
    }

    #[test]
    fn a_failed_read_of_the_mdns_table_is_logged_once() {
        let dir = TestDir::new();
        let fake = Fake::start(&dir);
        fake.state.lock().unwrap().refuse = true;
        let mut g = guards(&fake, &dir);
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        assert_eq!(failing(&g), ["mDNS table"]);
        // The other reads working leave it as it was, so it logs no more.
        g.read_into(&mut out).unwrap();
        assert_eq!(failing(&g), ["mDNS table"]);
        fake.state.lock().unwrap().refuse = false;
        g.read_into(&mut out).unwrap();
        assert_eq!(failing(&g), [""; 0]);
    }

    #[test]
    fn no_guards_cost_nothing_but_a_log_line() {
        let dir = TestDir::new();
        let mut g = Guards::new(dir.path().join("absent.sock"), dir.path().join("cursor"));
        let mut out = Vec::new();
        g.read_into(&mut out).unwrap();
        g.configure(GuardConfig::default());
        assert!(out.is_empty());
        assert_eq!(failing(&g), ["bindings", "mode"]);
    }
}
