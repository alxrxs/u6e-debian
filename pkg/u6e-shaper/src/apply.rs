//! A sync: the shaping in place made the spec's, one limit at a time, and
//! never half of one, in the order the README gives ("Applying a sync").
//!
//! A tree is built only where none is: an existing tree's classes change in
//! place, which leaves its other classes' traffic alone. A netdev made again
//! (a new index) has lost its tree, so it is built again.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use u6e_proto::ecm::{DEFUNCT_BY_IFACE, DEFUNCT_BY_MAC};
use u6e_proto::mac;
use u6e_proto::msg::LimitTarget;
use u6e_proto::netdev::vap;
use u6e_proto::shaper::{Netdev, Outcome, Spec};

use crate::check;
use crate::host::Host;
use crate::plan::{
    self, Class, DEFAULT, DOWN, LINE_KBIT, Slots, TOP, Tags, TargetPlan, Tree, UP, UPLINK, class_id,
};

/// What is in place, as the last sync left it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub spec: Spec,
    pub slots: Slots,
    pub trees: Vec<Tree>,
    pub classes: Vec<Class>,
    pub tags: Tags,
    pub outcomes: Vec<Outcome>,
}

/// What a sync came to: the state it left, and whether it built the
/// uplink's tree (which the agent then confirms, or the sync is undone: a
/// tree there carries the agent's own link).
#[derive(Debug)]
pub struct Synced {
    pub state: State,
    pub built: bool,
}

/// Why a limit waits when the agent has no controller to confirm with.
pub const UPLINK_WAITS: &str = "the uplink's tree waits for the controller's link";

/// The leaves' queues, with CoDel's own defaults (RFC 8289) for a target and
/// an interval, and tc's for a length.
const DEFAULT_LEAF: &str = "nssfq_codel target 5ms interval 100ms set_default accel_mode 0";
const LIMIT_LEAF: &str = "nsscodel target 5ms interval 100ms limit 1000 accel_mode 0";
/// A class's burst is 10 ms of its rate, within these: the slowest passes
/// two full frames at once, the fastest no more than 64 KiB.
const BURST_MIN: u64 = 4096;
const BURST_MAX: u64 = 65_536;

/// A class's rate arguments: rate and ceiling the same, a hard limit.
fn rate_args(kbit: u32) -> String {
    let burst = (u64::from(kbit) * 1000 / 8 / 100).clamp(BURST_MIN, BURST_MAX);
    format!("rate {kbit}kbit burst {burst} crate {kbit}kbit cburst {burst}")
}

/// The leaf's handle under class `minor` of tree `major`: the default's
/// `<major>fff:`, a limit's its minor.
fn leaf(major: u16, minor: u16) -> String {
    if minor == DEFAULT {
        format!("{major:x}fff:")
    } else {
        format!("{minor:x}:")
    }
}

/// `why` a step failed, with what taking back the ones before it left.
fn taken_back<T>(why: String, undone: Result<T, String>) -> String {
    match undone {
        Ok(_) => why,
        Err(e) => format!("{why}; taking back what was made: {e}"),
    }
}

/// Logs why `what` was left as it was, if it was.
fn logged(what: &str, done: Result<(), String>) {
    if let Err(e) = done {
        eprintln!("u6e-shaper: {what}: {e}");
    }
}

/// Makes a class under its tree's line-rate class, with its leaf; the
/// line-rate class itself is under the root, and holds classes, so no leaf.
fn add_class<H: Host>(h: &mut H, c: &Class) -> Result<(), String> {
    let (dev, id) = (&c.dev, class_id(c.major, c.minor));
    let parent = if c.minor == TOP {
        format!("{:x}:", c.major)
    } else {
        class_id(c.major, TOP)
    };
    let rate = rate_args(c.kbit);
    h.tc(&format!(
        "class add dev {dev} parent {parent} classid {id} nsshtb {rate}"
    ))?;
    let qdisc = match c.minor {
        TOP => return Ok(()),
        DEFAULT => DEFAULT_LEAF,
        _ => LIMIT_LEAF,
    };
    let handle = leaf(c.major, c.minor);
    h.tc(&format!(
        "qdisc add dev {dev} parent {id} handle {handle} {qdisc}"
    ))
    .map(drop)
    .map_err(|e| taken_back(e, h.tc(&format!("class del dev {dev} classid {id}"))))
}

fn del_class<H: Host>(h: &mut H, c: &Class) -> Result<(), String> {
    let (dev, id) = (&c.dev, class_id(c.major, c.minor));
    let handle = leaf(c.major, c.minor);
    let leaf = h.tc(&format!("qdisc del dev {dev} parent {id} handle {handle}"));
    // A leaf an earlier try took is no reason to keep the class.
    h.tc(&format!("class del dev {dev} classid {id}"))
        .map(drop)
        .map_err(|e| leaf.err().unwrap_or(e))
}

/// Deletes the classes `gone`. One the firmware will not let go stays in
/// `classes`, what is in place, and so is tried again by the next sync.
fn del_classes<H: Host>(h: &mut H, gone: Vec<Class>, classes: &mut Vec<Class>) {
    for c in gone {
        let done = del_class(h, &c);
        if done.is_err() {
            classes.push(c.clone());
        }
        logged(&format!("{} class {:x}", c.dev, c.minor), done);
    }
}

fn change_class<H: Host>(
    h: &mut H,
    dev: &str,
    major: u16,
    minor: u16,
    kbit: u32,
) -> Result<(), String> {
    let (top, id, rate) = (
        class_id(major, TOP),
        class_id(major, minor),
        rate_args(kbit),
    );
    h.tc(&format!(
        "class change dev {dev} parent {top} classid {id} nsshtb {rate}"
    ))
    .map(drop)
}

/// Gives the class `c`, which is in place, the rate `kbit`.
fn set_rate<H: Host>(h: &mut H, c: &mut Class, kbit: u32) -> Result<(), String> {
    if c.kbit != kbit {
        change_class(h, &c.dev, c.major, c.minor, kbit)
            .map_err(|e| format!("the NSS firmware refused a class on {}: {e}", c.dev))?;
        c.kbit = kbit;
    }
    Ok(())
}

/// Gives the default class of `t` the rate `kbit`.
fn set_default<H: Host>(h: &mut H, t: &mut Tree, kbit: u32) -> Result<(), String> {
    if t.default_kbit != kbit {
        let dev = &t.dev.name;
        change_class(h, dev, t.major, DEFAULT, kbit)
            .map_err(|e| format!("the NSS firmware refused {dev}'s default class: {e}"))?;
        t.default_kbit = kbit;
    }
    Ok(())
}

fn del_root<H: Host>(h: &mut H, dev: &str) -> Result<(), String> {
    h.tc(&format!("qdisc del dev {dev} root")).map(drop)
}

/// Whether `dev`'s root is an NSS qdisc.
fn nss_root<H: Host>(h: &mut H, dev: &str) -> bool {
    h.tc(&format!("qdisc show dev {dev} root"))
        .is_ok_and(|out| out.starts_with("qdisc nss"))
}

/// Builds the tree `major:` on `dev` whole: root, line-rate class, default
/// class and its leaf; nothing of it stays when a step is refused.
fn build<H: Host>(h: &mut H, dev: &Netdev, major: u16) -> Result<Tree, String> {
    if let Some(why) = h.held_off() {
        return Err(why.into());
    }
    let name = &dev.name;
    if nss_root(h, name) {
        // A tree no state knows of (the state's file was lost): made afresh.
        del_root(h, name)?;
    }
    h.tc(&format!(
        "qdisc add dev {name} root handle {major:x}: nsshtb accel_mode 0"
    ))
    .map_err(|e| {
        format!(
            "the NSS firmware took no shaper on {name} ({e}); it has one interface shaper \
             unless the image gives it memory for more (NSS_SHAPERS)"
        )
    })?;
    for minor in [TOP, DEFAULT] {
        let class = Class {
            dev: name.clone(),
            major,
            minor,
            kbit: LINE_KBIT,
        };
        if let Err(e) = add_class(h, &class) {
            let e = taken_back(e, del_root(h, name));
            return Err(format!("the NSS firmware refused {name}'s tree: {e}"));
        }
    }
    Ok(Tree {
        dev: dev.clone(),
        major,
        default_kbit: LINE_KBIT,
    })
}

/// The bytes `tc` counted for class `major:minor` of `dev`; 0 when it shows
/// none, which the agent then says is not enforced.
fn class_bytes<H: Host>(h: &mut H, dev: &str, major: u16, minor: u16) -> u64 {
    let id = class_id(major, minor);
    let out = h
        .tc(&format!("-s class show dev {dev} classid {id}"))
        .unwrap_or_else(|e| {
            eprintln!("u6e-shaper: {dev} class {id}: {e}");
            String::new()
        });
    let sent = out.split("Sent ").nth(1).and_then(|r| r.split(' ').next());
    sent.and_then(|n| n.parse().ok()).unwrap_or(0)
}

/// What a limit in place is shaped on, for its outcome.
fn where_(p: &TargetPlan) -> String {
    let devs = |major| {
        let d: Vec<&str> = p
            .trees
            .iter()
            .filter(|(_, m)| *m == major)
            .map(|(d, _)| d.name.as_str())
            .collect();
        d.join(", ")
    };
    let (down, up) = (devs(DOWN), devs(UP));
    match (down.is_empty(), up.is_empty()) {
        (false, false) => format!("download on {down}, upload on {up}"),
        (false, true) => format!("download on {down}"),
        _ => format!("upload on {up}"),
    }
}

/// The bytes the classes of a limit in place passed, per direction: a
/// client's own classes; an SSID's default classes (its clients without a
/// limit of their own) and its upload class.
fn counted<H: Host>(h: &mut H, p: &TargetPlan) -> (u64, u64) {
    let (mut down, mut up) = (0, 0);
    for (dev, _) in &p.defaults {
        down += class_bytes(h, dev, DOWN, DEFAULT);
    }
    for c in &p.classes {
        let n = class_bytes(h, &c.dev, c.major, c.minor);
        if c.major == DOWN { down += n } else { up += n }
    }
    (down, up)
}

/// Each limit's outcome, its bytes counted again.
pub fn counters<H: Host>(h: &mut H, state: &State) -> Vec<Outcome> {
    let plans = plan::targets(&state.spec, &state.slots, &uplink(&h.netdevs()));
    let mut out = state.outcomes.clone();
    for o in out.iter_mut().filter(|o| o.ok) {
        if let Some(p) = plans.iter().find(|p| p.target == o.target) {
            (o.down_bytes, o.up_bytes) = counted(h, p);
        }
    }
    out
}

/// The uplink among `devs`; without it, one no netdev is.
fn uplink(devs: &[Netdev]) -> Netdev {
    let found = devs.iter().find(|d| d.name == UPLINK).cloned();
    found.unwrap_or(Netdev {
        name: UPLINK.into(),
        ifindex: 0,
    })
}

fn same(a: &Class, b: &Class) -> bool {
    a.dev == b.dev && a.major == b.major && a.minor == b.minor
}

/// Whether the class `c` is one of the tree `t`'s.
fn on_tree(c: &Class, t: &Tree) -> bool {
    t.dev.name == c.dev && t.major == c.major
}

/// One limit's classes and default rates put in place, or none of them: what
/// the firmware will not take back stays in `classes` and `trees` as it is.
fn place<H: Host>(
    h: &mut H,
    p: &TargetPlan,
    classes: &mut Vec<Class>,
    trees: &mut [Tree],
) -> Result<(), String> {
    let before = classes.clone();
    let defaults: Vec<u32> = trees.iter().map(|t| t.default_kbit).collect();
    let placed = put(h, p, classes, trees);
    if placed.is_err() {
        let added = classes.split_off(before.len());
        for (c, was) in classes.iter_mut().zip(&before) {
            logged("putting a rate back", set_rate(h, c, was.kbit));
        }
        for (t, was) in trees.iter_mut().zip(defaults) {
            logged("putting a rate back", set_default(h, t, was));
        }
        del_classes(h, added, classes);
    }
    placed
}

/// [`place`] up to the first step refused.
fn put<H: Host>(
    h: &mut H,
    p: &TargetPlan,
    classes: &mut Vec<Class>,
    trees: &mut [Tree],
) -> Result<(), String> {
    for c in &p.classes {
        if let Some(x) = classes.iter_mut().find(|x| same(x, c)) {
            set_rate(h, x, c.kbit)?;
        } else {
            add_class(h, c)
                .map_err(|e| format!("the NSS firmware refused a class on {}: {e}", c.dev))?;
            classes.push(c.clone());
        }
    }
    for (dev, kbit) in &p.defaults {
        let mut on = trees.iter_mut().filter(|t| t.major == DOWN);
        if let Some(t) = on.find(|t| t.dev.name == *dev) {
            set_default(h, t, *kbit)?;
        }
    }
    Ok(())
}

/// The limits a sync refused so far, each with its first reason.
#[derive(Default)]
struct Refused(BTreeMap<LimitTarget, String>);

impl Refused {
    fn add(&mut self, p: &TargetPlan, why: &str) {
        self.0
            .entry(p.target.clone())
            .or_insert_with(|| why.to_owned());
    }

    /// Those of `plans` it does not hold.
    fn others<'a>(&self, plans: &'a [TargetPlan]) -> Vec<&'a TargetPlan> {
        let mut others = plans.iter().collect::<Vec<_>>();
        others.retain(|p| !self.0.contains_key(&p.target));
        others
    }
}

/// Makes the shaping `spec`'s, from `cur`; `away`, the agent has no
/// controller to confirm with, so the uplink's tree is not built (its limits
/// wait).
pub fn sync<H: Host>(h: &mut H, cur: &State, spec: &Spec, away: bool) -> Result<Synced, String> {
    check::check(spec)?;
    let devs = h.netdevs();
    let exists = |n: &Netdev| devs.contains(n);
    // Ports and VLANs that went since the agent looked are left out.
    let mut spec = spec.clone();
    for s in &mut spec.ssids {
        s.ports.retain(exists);
    }
    spec.vlans.retain(exists);
    let slots = cur.slots.assign(&spec);
    let plans = plan::targets(&spec, &slots, &uplink(&devs));
    let mut refused = Refused::default();
    for p in &plans {
        if let Some((d, _)) = p.trees.iter().find(|(d, _)| !exists(d)) {
            refused.add(p, &format!("{} is not on the AP", d.name));
        }
    }

    // The trees, those in place kept.
    let mut wanted: Vec<&(Netdev, u16)> = Vec::new();
    for t in refused.others(&plans).iter().flat_map(|p| &p.trees) {
        if !wanted.contains(&t) {
            wanted.push(t);
        }
    }
    let mut trees: Vec<Tree> = Vec::new();
    let mut built = false;
    for t in wanted {
        let (dev, major) = t;
        if let Some(there) = cur.trees.iter().find(|k| k.is(dev, *major)) {
            trees.push(there.clone());
            continue;
        }
        let made = if away && dev.name == UPLINK {
            Err(UPLINK_WAITS.into())
        } else {
            build(h, dev, *major)
        };
        match made {
            Ok(tree) => {
                built |= dev.name == UPLINK;
                trees.push(tree);
            }
            Err(why) => {
                for p in plans.iter().filter(|p| p.trees.contains(t)) {
                    refused.add(p, &why);
                }
            }
        }
    }

    // The classes of the trees kept; those no limit wants go first.
    let kept = |c: &&Class| {
        let mut on = trees.iter().filter(|t| on_tree(c, t));
        on.any(|t| cur.trees.contains(t))
    };
    let placed = refused.others(&plans);
    let want = |c: &Class| placed.iter().any(|p| p.classes.iter().any(|w| same(w, c)));
    let (mut classes, stale): (Vec<Class>, Vec<Class>) =
        cur.classes.iter().filter(kept).cloned().partition(want);
    del_classes(h, stale, &mut classes);
    for p in placed {
        if let Err(e) = place(h, p, &mut classes, &mut trees) {
            refused.add(p, &e);
        }
    }
    // A default class no SSID in place limits runs at the line's rate again.
    let placed = refused.others(&plans);
    for t in trees.iter_mut().filter(|t| t.major == DOWN) {
        let mut defaults = placed.iter().flat_map(|p| &p.defaults);
        if !defaults.any(|(dev, _)| *dev == t.dev.name) {
            logged("lifting a limit", set_default(h, t, LINE_KBIT));
        }
    }

    // The packets' tags.
    let mut tags = plan::tags(&spec, &slots, |t| !refused.0.contains_key(t));
    if tags != cur.tags
        && let Err(e) = h.nft(&plan::ruleset(&tags))
    {
        for p in &plans {
            refused.add(p, &format!("the tags were refused: {e}"));
        }
        tags = cur.tags.clone();
    }

    // Trees no limit in place uses go last, those of before that went too.
    let placed = refused.others(&plans);
    let used = |t: &Tree| {
        let mut on = placed.iter().flat_map(|p| &p.trees);
        on.any(|(dev, major)| t.is(dev, *major))
    };
    let (trees, unused): (Vec<Tree>, Vec<Tree>) = trees.into_iter().partition(used);
    let before = cur.trees.iter().filter(|t| {
        let mut now = trees.iter().chain(&unused);
        exists(&t.dev) && !now.any(|k| k.is(&t.dev, t.major))
    });
    for t in unused.iter().chain(before) {
        logged(&format!("{}'s tree", t.dev.name), del_root(h, &t.dev.name));
    }
    classes.retain(|c| trees.iter().any(|t| on_tree(c, t)));

    decelerate(h, &cur.tags, &tags);

    let outcome = |p: &TargetPlan| {
        let why = refused.0.get(&p.target);
        let (down_bytes, up_bytes) = why.map_or_else(|| counted(h, p), |_| (0, 0));
        Outcome {
            target: p.target.clone(),
            ok: why.is_none(),
            detail: why.map_or_else(|| where_(p), String::clone),
            down_bytes,
            up_bytes,
        }
    };
    let outcomes = plans.iter().map(outcome).collect();
    Ok(Synced {
        built: built && trees.iter().any(|t| t.dev.name == UPLINK),
        state: State {
            spec,
            slots,
            trees,
            classes,
            tags,
            outcomes,
        },
    })
}

/// Decelerates the connections whose tags changed from `old` to `new`: a
/// client's by its MAC, an SSID's by each of its ports.
fn decelerate<H: Host>(h: &mut H, old: &Tags, new: &Tags) {
    let mut macs: BTreeSet<[u8; 6]> = BTreeSet::new();
    let mut ports: BTreeSet<&String> = BTreeSet::new();
    for (these, others) in [(new, old), (old, new)] {
        let clients = these.clients.iter().filter(|c| !others.clients.contains(c));
        macs.extend(clients.map(|(m, ..)| *m));
        for (name, up, on) in &these.ssids {
            if !others.ssids.iter().any(|(n, u, _)| n == name && u == up) {
                ports.extend(on);
            }
        }
    }
    for m in macs {
        logged("a client", h.decelerate(DEFUNCT_BY_MAC, &mac::format(m)));
    }
    for p in ports {
        // A port that went has no connection left to decelerate.
        let _ = h.decelerate(DEFUNCT_BY_IFACE, p);
    }
}

/// Takes every shaper and tag down, whatever any state says: the NSS roots
/// of the uplink and of every BSS, and the table.
pub fn teardown<H: Host>(h: &mut H) {
    logged("the tags' table", h.nft(&plan::ruleset(&Tags::default())));
    let devs = h.netdevs();
    for d in devs.iter().filter(|d| d.name == UPLINK || vap(&d.name)) {
        if nss_root(h, &d.name) {
            logged(&format!("{}'s tree", d.name), del_root(h, &d.name));
        }
    }
}

/// Puts back the shaping of `prev` from nothing: every tree and the tags
/// are taken down, then `prev`'s spec is synced as on an empty AP, so what
/// a sync that was not confirmed, or that the helper died in, did is gone
/// whatever it was. Every limit lapses meanwhile, not only those that sync
/// changed, until the trees are built again. The uplink's is built only if
/// `prev` had it: nothing confirms an undoing.
pub fn revert<H: Host>(h: &mut H, prev: &State) -> State {
    teardown(h);
    let from = State {
        slots: prev.slots.clone(),
        ..State::default()
    };
    let away = !prev.trees.iter().any(|t| t.dev.name == UPLINK);
    match sync(h, &from, &prev.spec, away) {
        Ok(s) => s.state,
        Err(e) => {
            eprintln!("u6e-shaper: the shaping before could not be put back: {e}");
            State::default()
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::check::tests::{nd, rate, spec};
    use std::collections::BTreeSet;

    /// The AP as the tests see it: the netdevs, the trees and classes `tc`
    /// made, the table, and what was decelerated; `refuse` names what the
    /// firmware refuses (a root on a netdev, a class id).
    #[derive(Default)]
    pub struct Fake {
        pub devs: Vec<Netdev>,
        pub roots: BTreeSet<String>,
        /// Each qdisc's handle, on its netdev.
        pub handles: BTreeSet<(String, String)>,
        pub classes: BTreeSet<(String, String)>,
        pub table: Option<String>,
        pub decel: Vec<String>,
        pub refuse: Vec<String>,
        /// The class ids it does not let go.
        pub stuck: Vec<String>,
        pub log: Vec<String>,
        pub nft_fails: bool,
    }

    impl Fake {
        pub fn new() -> Self {
            let devs = ["lan", "wlan5", "wlan5.42", "wlan6", "vlan42"]
                .iter()
                .zip([2, 10, 20, 11, 30])
                .map(|(n, i)| nd(n, i))
                .collect();
            Fake {
                devs,
                ..Fake::default()
            }
        }

        /// The tree on `dev` goes, with all that is in it.
        fn lose(&mut self, dev: &str) {
            self.roots.remove(dev);
            self.classes.retain(|(d, _)| d != dev);
            self.handles.retain(|(d, _)| d != dev);
        }
    }

    impl Host for Fake {
        fn held_off(&self) -> Option<&'static str> {
            None
        }

        fn tc(&mut self, args: &str) -> Result<String, String> {
            self.log.push(args.to_owned());
            let s: Vec<&str> = args.split(' ').collect();
            match s[..] {
                ["qdisc", "show", "dev", d, "root"] => Ok(if self.roots.contains(d) {
                    "qdisc nsshtb 1: root refcnt 2 \n".to_owned()
                } else {
                    "qdisc noqueue 0: root refcnt 2 \n".into()
                }),
                ["qdisc", "add", "dev", d, "root", "handle", q, ..] => {
                    if self.refuse.iter().any(|r| r == d) || self.roots.contains(d) {
                        return Err("RTNETLINK answers: Invalid argument".into());
                    }
                    self.roots.insert(d.into());
                    self.handles.insert((d.into(), q.into()));
                    Ok(String::new())
                }
                ["qdisc", "del", "dev", d, "root"] => {
                    self.lose(d);
                    Ok(String::new())
                }
                // A handle is one qdisc's on its netdev, as the kernel has it.
                ["qdisc", "add", "dev", d, "parent", _, "handle", q, ..] => {
                    if !self.handles.insert((d.into(), q.into())) {
                        return Err("Error: Cannot move an existing qdisc.".into());
                    }
                    Ok(String::new())
                }
                ["qdisc", "del", "dev", d, "parent", _, "handle", q] => {
                    self.handles.remove(&(d.into(), q.into()));
                    Ok(String::new())
                }
                ["class", "add", "dev", d, "parent", _, "classid", c, ..] => {
                    if self.refuse.iter().any(|r| r == c) {
                        return Err("RTNETLINK answers: No space left on device".into());
                    }
                    assert!(self.roots.contains(d), "a class on {d} without a tree");
                    if !self.classes.insert((d.into(), c.into())) {
                        return Err("RTNETLINK answers: File exists".into());
                    }
                    Ok(String::new())
                }
                ["class", "del", "dev", _, "classid", c] if self.stuck.iter().any(|s| s == c) => {
                    Err("RTNETLINK answers: Device or resource busy".into())
                }
                ["class", "del", "dev", d, "classid", c] => {
                    self.classes.remove(&(d.into(), c.into()));
                    Ok(String::new())
                }
                ["class", "change", "dev", d, "parent", _, "classid", c, ..] => {
                    assert!(
                        self.classes.contains(&(d.into(), c.into())),
                        "change of no class"
                    );
                    Ok(String::new())
                }
                ["-s", "class", "show", "dev", d, "classid", c] => {
                    Ok(if self.classes.contains(&(d.into(), c.into())) {
                        format!(
                            "class nsshtb {c} root rate 1Kbit\n Sent 1234 bytes 9 pkt (dropped 0, overlimits 0 requeues 0)\n"
                        )
                    } else {
                        String::new()
                    })
                }
                _ => panic!("tc {s:?}"),
            }
        }

        fn nft(&mut self, script: &str) -> Result<(), String> {
            if self.nft_fails {
                return Err("Error: syntax error".into());
            }
            let body = script
                .split_once("delete table netdev u6e-shaper\n")
                .unwrap()
                .1;
            self.table = (!body.is_empty()).then(|| body.to_owned());
            Ok(())
        }

        fn decelerate(&mut self, file: &str, what: &str) -> Result<(), String> {
            let file = file.rsplit('/').next().unwrap();
            self.decel.push(format!("{file} {what}"));
            Ok(())
        }

        fn netdevs(&mut self) -> Vec<Netdev> {
            self.devs.clone()
        }
    }

    const C1: &str = "02:00:00:00:00:01";

    /// On an AP every limit is refused before anything runs: `tc` and `nft`
    /// here would fail with another reason.
    #[test]
    fn on_an_ap_every_limit_is_held_off() {
        let t = u6e_proto::testing::TestDir::new();
        let mut devs = Fake::new().devs;
        devs.sort();
        for d in &devs {
            let dir = t.path().join(&d.name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("ifindex"), format!("{}\n", d.ifindex)).unwrap();
        }
        let mut ap = crate::host::System {
            tc: "/nonexistent/tc".into(),
            nft: "/nonexistent/nft".into(),
            net: t.path().into(),
        };
        assert_eq!(ap.netdevs(), devs);
        for (down, up) in [(Some(1_000), None), (None, Some(1_000))] {
            let mut s = spec();
            s.clients[0].rate = rate(down, up);
            s.ssids[0].rate = rate(down, up);
            let out = sync(&mut ap, &State::default(), &s, false).unwrap();
            assert_eq!(out.state.outcomes.len(), 2);
            for o in &out.state.outcomes {
                assert!(!o.ok && o.detail.contains("held off"), "{o:?}");
            }
            assert!(!out.built && out.state.trees.is_empty());
        }
    }

    fn synced(h: &mut Fake, cur: &State, s: &Spec) -> Synced {
        sync(h, cur, s, false).unwrap()
    }

    #[test]
    fn a_client_limit_builds_its_trees_classes_and_tags() {
        let mut h = Fake::new();
        let out = synced(&mut h, &State::default(), &spec());
        assert!(out.built);
        assert_eq!(
            h.roots,
            BTreeSet::from(["lan".into(), "wlan5".into(), "wlan6".into()])
        );
        let classes: BTreeSet<_> = h.classes.iter().map(|(d, c)| format!("{d} {c}")).collect();
        let want = [
            "lan 2:1",
            "lan 2:ffff",
            "lan 2:1000",
            "wlan5 1:1",
            "wlan5 1:ffff",
            "wlan5 1:1000",
            "wlan6 1:1",
            "wlan6 1:ffff",
            "wlan6 1:1000",
        ];
        assert_eq!(classes, want.iter().map(|s| (*s).to_owned()).collect());
        let table = h.table.as_deref().unwrap();
        assert!(table.contains(&format!("ether saddr {C1} meta priority set 2:1000 accept")));
        assert!(table.contains(&format!("ether daddr {C1} meta priority set 1:1000 accept")));
        assert_eq!(h.decel, [format!("defunct_by_mac {C1}")]);
        let o = &out.state.outcomes[0];
        assert!(o.ok, "{o:?}");
        assert_eq!(o.detail, "download on wlan5, wlan6, upload on lan");
        assert_eq!((o.down_bytes, o.up_bytes), (2468, 1234));
        // The same spec again changes nothing.
        h.log.clear();
        h.decel.clear();
        let again = synced(&mut h, &out.state, &spec());
        assert!(!again.built);
        assert!(h.log.iter().all(|l| l.starts_with("-s ")), "{:?}", h.log);
        assert!(h.decel.is_empty());
        assert_eq!(again.state.trees, out.state.trees);
    }

    #[test]
    fn a_rate_change_changes_the_class_in_place() {
        let mut h = Fake::new();
        let first = synced(&mut h, &State::default(), &spec());
        let mut s = spec();
        s.clients[0].rate = rate(Some(30_000), Some(5_000));
        h.log.clear();
        let out = synced(&mut h, &first.state, &s);
        assert!(!out.built);
        let changes: Vec<&String> = h
            .log
            .iter()
            .filter(|l| l.starts_with("class change"))
            .collect();
        assert_eq!(changes.len(), 2, "{:?}", h.log);
        assert!(
            !h.log
                .iter()
                .any(|l| l.contains(" add ") || l.contains(" del "))
        );
        // Same tags: nothing to decelerate.
        assert_eq!(h.decel.len(), 1);
    }

    #[test]
    fn a_refused_uplink_tree_refuses_only_the_limits_that_need_it() {
        let mut h = Fake::new();
        h.refuse.push("lan".into());
        let mut s = spec();
        s.clients.push(u6e_proto::shaper::ClientSpec {
            mac: [2, 0, 0, 0, 0, 2],
            rate: rate(Some(1_000), None),
            ssid: 0,
        });
        let out = synced(&mut h, &State::default(), &s);
        let [both, down] = &out.state.outcomes[..] else {
            panic!()
        };
        assert!(!both.ok && both.detail.contains("NSS_SHAPERS"), "{both:?}");
        assert!(down.ok, "{down:?}");
        assert!(!h.roots.contains("lan"));
        // The refused client has no class and no tag.
        assert!(!h.classes.iter().any(|(_, c)| c == "1:1000"));
        let table = h.table.unwrap();
        assert!(!table.contains(C1) && table.contains("02:00:00:00:00:02"));
    }

    #[test]
    fn a_refused_class_takes_its_limits_other_classes_back() {
        let mut h = Fake::new();
        h.refuse.push("2:1000".into());
        let out = synced(&mut h, &State::default(), &spec());
        assert!(!out.state.outcomes[0].ok);
        assert!(
            h.classes.iter().all(|(_, c)| !c.ends_with(":1000")),
            "{:?}",
            h.classes
        );
        // No limit uses a tree: none stays.
        assert!(h.roots.is_empty(), "{:?}", h.roots);
        assert!(!out.built && out.state.trees.is_empty());
        assert_eq!(h.table, None);
    }

    #[test]
    fn a_class_the_firmware_keeps_stays_in_the_state_until_it_goes() {
        let mut h = Fake::new();
        let mut both = spec();
        both.clients.push(u6e_proto::shaper::ClientSpec {
            mac: [2, 0, 0, 0, 0, 2],
            rate: rate(Some(1_000), None),
            ssid: 0,
        });
        let first = synced(&mut h, &State::default(), &both);
        h.stuck.push("1:1001".into());
        let one = synced(&mut h, &first.state, &spec());
        // Limited again meanwhile, it is not made a second time.
        let again = synced(&mut h, &one.state, &both);
        assert!(again.state.outcomes.iter().all(|o| o.ok), "{again:?}");
        h.stuck.clear();
        synced(&mut h, &one.state, &spec());
        assert!(!h.classes.contains(&("wlan5".into(), "1:1001".into())));
    }

    #[test]
    fn a_netdev_made_again_gets_its_tree_again() {
        let mut h = Fake::new();
        let first = synced(&mut h, &State::default(), &spec());
        // wlan5 came back with a new index, without its tree.
        h.lose("wlan5");
        h.devs.retain(|d| d.name != "wlan5");
        h.devs.push(nd("wlan5", 40));
        let mut s = spec();
        s.ssids[0].vaps[0].ifindex = 40;
        s.ssids[0].ports[0].ifindex = 40;
        let out = synced(&mut h, &first.state, &s);
        // A BSS's tree carries no link of the agent's: nothing to confirm.
        assert!(!out.built && out.state.outcomes[0].ok);
        assert!(
            h.roots.contains("wlan5") && h.classes.contains(&("wlan5".into(), "1:1000".into()))
        );
    }

    #[test]
    fn away_no_uplink_tree_is_built_and_its_limits_wait() {
        let mut h = Fake::new();
        let out = sync(&mut h, &State::default(), &spec(), true).unwrap();
        assert!(!out.built && h.roots.is_empty(), "{:?}", h.roots);
        let o = &out.state.outcomes[0];
        assert!(!o.ok && o.detail == UPLINK_WAITS, "{o:?}");
        // A download limit needs none: it is made away too.
        let mut down = spec();
        down.clients[0].rate = rate(Some(30_000), None);
        let out = sync(&mut h, &out.state, &down, true).unwrap();
        assert!(!out.built && out.state.outcomes[0].ok);
        assert!(h.roots.contains("wlan5") && !h.roots.contains("lan"));
        // With the controller there, the uplink's is built, to be confirmed;
        // away again, the tree in place is kept and its classes changed.
        let out = synced(&mut h, &out.state, &spec());
        assert!(out.built && h.roots.contains("lan") && out.state.outcomes[0].ok);
        let mut slower = spec();
        slower.clients[0].rate = rate(Some(30_000), Some(1_000));
        let out = sync(&mut h, &out.state, &slower, true).unwrap();
        assert!(!out.built && out.state.outcomes[0].ok && h.roots.contains("lan"));
    }

    #[test]
    fn the_last_limit_gone_takes_everything_down() {
        let mut h = Fake::new();
        let first = synced(&mut h, &State::default(), &spec());
        h.decel.clear();
        let out = synced(&mut h, &first.state, &Spec::default());
        assert!(h.roots.is_empty() && h.classes.is_empty() && h.table.is_none());
        assert_eq!(h.decel, [format!("defunct_by_mac {C1}")]);
        assert_eq!(out.state.trees, Vec::new());
    }

    #[test]
    fn an_ssid_limit_sets_its_default_classes_and_tags_its_ports() {
        let mut h = Fake::new();
        let mut s = spec();
        s.clients.clear();
        s.ssids[0].rate = rate(Some(50_000), Some(10_000));
        let out = synced(&mut h, &State::default(), &s);
        assert!(out.state.outcomes[0].ok, "{:?}", out.state.outcomes);
        assert!(
            out.state
                .trees
                .iter()
                .filter(|t| t.major == DOWN)
                .all(|t| t.default_kbit == 50_000)
        );
        assert!(h.classes.contains(&("lan".into(), "2:100".into())));
        let table = h.table.clone().unwrap();
        assert!(
            table
                .contains("iifname { \"wlan5\", \"wlan5.42\", \"wlan6\" } meta priority set 2:100")
        );
        let mut ifaces: Vec<&String> = h.decel.iter().collect();
        ifaces.sort();
        assert_eq!(
            ifaces,
            [
                "defunct_by_iface wlan5",
                "defunct_by_iface wlan5.42",
                "defunct_by_iface wlan6"
            ]
        );
        // Its download limit dropped: the default classes run at the line's rate.
        s.ssids[0].rate = rate(None, Some(10_000));
        h.log.clear();
        let out = synced(&mut h, &out.state, &s);
        assert!(h.roots.contains("lan") && !h.roots.contains("wlan5"));
        assert!(out.state.trees.iter().all(|t| t.major == UP));
    }

    #[test]
    fn an_ssids_rate_changes_with_its_trees_in_place() {
        let mut h = Fake::new();
        let mut s = spec();
        s.ssids[0].rate = rate(Some(50_000), None);
        let mut state = synced(&mut h, &State::default(), &s).state;
        let (roots, classes) = (h.roots.clone(), h.classes.clone());
        // Another rate, then none while a client of its keeps its own.
        for (down, kbit) in [(Some(30_000), 30_000), (None, LINE_KBIT)] {
            s.ssids[0].rate = rate(down, None);
            state = synced(&mut h, &state, &s).state;
            assert_eq!((&h.roots, &h.classes), (&roots, &classes), "{down:?}");
            let mut downs = state.trees.iter().filter(|t| t.major == DOWN);
            assert!(downs.all(|t| t.default_kbit == kbit), "{:?}", state.trees);
        }
    }

    #[test]
    fn a_failed_table_refuses_and_keeps_the_old_tags() {
        let mut h = Fake::new();
        h.nft_fails = true;
        let out = synced(&mut h, &State::default(), &spec());
        assert!(
            out.state
                .outcomes
                .iter()
                .all(|o| !o.ok && o.detail.contains("the tags were refused"))
        );
        assert_eq!(out.state.tags, Tags::default());
        assert!(h.roots.is_empty(), "nothing is left that tags nothing");
    }

    #[test]
    fn a_vanished_port_is_left_out_and_a_vanished_bss_refuses() {
        let mut h = Fake::new();
        h.devs.retain(|d| d.name != "wlan5.42");
        let out = synced(&mut h, &State::default(), &spec());
        assert!(out.state.outcomes[0].ok);
        assert!(!h.table.clone().unwrap().contains("wlan5.42"));
        h.devs.retain(|d| d.name != "wlan6");
        let out = synced(&mut h, &State::default(), &spec());
        assert!(!out.state.outcomes[0].ok && out.state.outcomes[0].detail.contains("wlan6"));
    }

    #[test]
    fn revert_puts_back_the_state_before_from_nothing() {
        let mut h = Fake::new();
        let mut s = spec();
        s.clients[0].rate = rate(Some(20_000), None);
        let before = synced(&mut h, &State::default(), &s).state;
        let (roots, classes, table) = (h.roots.clone(), h.classes.clone(), h.table.clone());
        let after = synced(&mut h, &before, &spec());
        assert!(after.built && h.roots.contains("lan"));
        // A tree no state knows of is taken down too.
        h.roots.insert("wlan24".into());
        h.devs.push(nd("wlan24", 50));
        let back = revert(&mut h, &before);
        assert_eq!(
            (h.roots.clone(), h.classes.clone(), h.table.clone()),
            (roots, classes, table)
        );
        assert_eq!(back.slots, before.slots);
        assert_eq!(back.tags, before.tags);
    }

    #[test]
    fn revert_builds_no_uplink_tree_that_was_not_there() {
        let mut h = Fake::new();
        // Made away, so its upload waits; then the tree that is not confirmed.
        let away = sync(&mut h, &State::default(), &spec(), true).unwrap();
        assert!(synced(&mut h, &away.state, &spec()).built);
        let back = revert(&mut h, &away.state);
        assert!(!h.roots.contains("lan"), "{:?}", h.roots);
        assert_eq!(back.outcomes, away.state.outcomes);
    }

    #[test]
    fn a_bad_spec_runs_nothing() {
        let mut h = Fake::new();
        let mut s = spec();
        s.ssids[0].ports.push(nd("lan", 2));
        assert!(sync(&mut h, &State::default(), &s, false).is_err());
        assert!(h.log.is_empty() && h.decel.is_empty() && h.table.is_none());
    }
}
