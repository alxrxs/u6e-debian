//! A new Wi-Fi configuration the controller signed and sent (`ApplyConfig`),
//! applied the least disruptive way each radio allows. It is the only way the
//! radios' configuration changes, so the hash the snapshots carry always says
//! what runs.
//!
//! Nothing is installed before the whole request passes: its signature by the
//! configuration key the image pins, for this AP; its sequence number, past the
//! last one applied and the image's build time; its validity, by a synchronized
//! clock (no replay, not even after a reboot); its SHA-256; each radio's file;
//! and any new channel or power, which must be one the radio may take now
//! (nl80211's channels and rules).
//!
//! The installed configuration is the root helper's alone (it holds the
//! secrets), so the helper says how each radio takes the new one
//! (`wificonf::class`):
//!
//! - not at all;
//! - BSS settings hostapd rereads at each use, which the agent `SET`s on their
//!   BSS before rebuilding its radio's beacons;
//! - the channel or width alone, a channel switch announcement;
//! - the power alone, which the helper sets;
//! - anything else, and a move onto a DFS channel that needs a radar check
//!   (CAC) first, which hostapd runs as it starts: a restart of u6e-wifi by
//!   the helper, after every client that can be is asked to move to another
//!   AP.
//!
//! A step that fails is undone and the helper puts the previous configuration
//! back. hostapd's own reloads would not do: RELOAD re-reads no file and
//! deauthenticates every station of the radio; RELOAD_CONFIG re-reads it but
//! deauthenticates the stations of every BSS without an unchanged
//! `config_id`, keeps the old channel, and re-keys every BSS's group without
//! telling its stations, which breaks beacon protection (hostapd.c
//! `hostapd_reload_config`, wpa_auth.c `wpa_reconfig`).
//!
//! The configuration passes through the agent in memory only: it goes to the
//! helper's socket, nowhere else, is never shown (`RadioConfig`'s `Debug`
//! leaves the text out) and is wiped when dropped. Applies run on a thread
//! of their own ([`Worker`]): a restart takes the better part of a minute,
//! and the link goes on meanwhile.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use u6e_proto::config;
use u6e_proto::mac;
use u6e_proto::msg::{Band, ConfigApplied, Mechanism, RadioApplied, SignedConfig, Snapshot};

use crate::helper::{self, Reply, Request};
use crate::hostapd::Hostapd;
use crate::link::ConfigApplier;
use crate::neighbors::Target;
use crate::nl80211::{self, Nl80211};
use crate::regdomain::{self, RadioState, Switch};
use crate::steer;
use crate::wificonf::{self, Class, Conf, Set};

/// Beacons a channel switch is announced in before it happens: a client that
/// sleeps through some still hears one.
pub const CS_COUNT: u32 = 5;
/// How long a switch may take: [`CS_COUNT`] beacons and some.
const SWITCH_WAIT: Duration = Duration::from_secs(2);
/// How often a switch is looked for: a beacon interval, as each look dumps
/// the radio's interfaces and channels.
const SWITCH_POLL: Duration = Duration::from_millis(100);
/// Time the steered clients get to move before u6e-wifi restarts: a scan of
/// the candidate's channel and a reassociation.
const STEER_GRACE: Duration = Duration::from_secs(3);
/// The most an answer says: a line per radio of what failed and what undoing
/// it came to, which the controller keeps in its log of deployments.
const DETAIL_MAX: usize = 1000;

/// What reads a radio's channels, capabilities and rules.
pub trait Phy: Send {
    fn radio(&mut self, band: Band) -> Result<RadioState, String>;
}

/// [`Phy`] by nl80211; a socket that fails is opened afresh next time.
#[derive(Default)]
pub struct NlPhy {
    nl: Option<Nl80211>,
}

impl Phy for NlPhy {
    fn radio(&mut self, band: Band) -> Result<RadioState, String> {
        let r = self.read(band);
        if r.is_err() {
            self.nl = None;
        }
        r.map_err(|e| format!("{}: nl80211: {e}", wificonf::iface(band)))
    }
}

impl NlPhy {
    fn read(&mut self, band: Band) -> io::Result<RadioState> {
        let nl = match &mut self.nl {
            Some(nl) => nl,
            None => self.nl.insert(Nl80211::open()?),
        };
        let name = wificonf::iface(band);
        let iface = nl
            .interfaces()?
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| io::Error::other("no such interface"))?;
        let caps = nl80211::parse_band(nl.dump_wiphy(iface.wiphy)?, band);
        let rules = nl80211::parse_reg(nl.get_reg(iface.wiphy)?);
        Ok(RadioState {
            caps,
            rules,
            freq_mhz: iface.freq_mhz,
            width_mhz: iface.width_mhz,
            center_mhz: iface.center_mhz,
        })
    }
}

/// Switches the radio of `band` as `s` says, announced over [`CS_COUNT`]
/// beacons, and waits up to `wait` for it to operate there. The modes of
/// the switch are those the radio runs.
fn switch(
    h: &mut Hostapd,
    phy: &mut dyn Phy,
    band: Band,
    s: &Switch,
    wait: Duration,
) -> Result<(), String> {
    let iface = wificonf::iface(band);
    let status = h
        .request(iface, "STATUS")
        .map_err(|e| format!("{iface}: {e}"))?;
    let mut cmd = format!("CHAN_SWITCH {CS_COUNT} {}", s.freq_mhz);
    if s.width_mhz > 20 {
        cmd += &format!(
            " sec_channel_offset={} center_freq1={} bandwidth={}",
            s.sec_offset, s.center_mhz, s.width_mhz
        );
    }
    // 6 GHz is HE only.
    for (mode, flag) in [
        ("ieee80211n", "ht"),
        ("ieee80211ac", "vht"),
        ("ieee80211ax", "he"),
    ] {
        let on = status.lines().any(|l| l.strip_prefix(mode) == Some("=1"));
        if on && (band != Band::B6 || flag == "he") {
            cmd += " ";
            cmd += flag;
        }
    }
    ask(h, iface, &cmd)?;
    let end = Instant::now() + wait;
    loop {
        let why = match phy.radio(band) {
            Ok(now) if now.runs(s) => return Ok(()),
            Ok(_) => format!(
                "{iface}: not on {} MHz, {} MHz wide, after the switch",
                s.freq_mhz, s.width_mhz
            ),
            Err(e) => e,
        };
        if Instant::now() >= end {
            return Err(why);
        }
        thread::sleep(SWITCH_POLL);
    }
}

/// Has hostapd do `cmd` on `iface`; the error names both.
fn ask(h: &mut Hostapd, iface: &str, cmd: &str) -> Result<(), String> {
    h.command(iface, cmd)
        .map_err(|e| format!("{iface}: {cmd}: {e}"))
}

/// Rebuilds the beacons of a radio's BSSs, its own (the first) last: in a
/// Multiple BSSID set its beacon carries the others'.
fn update_beacons(h: &mut Hostapd, bsss: &[String]) -> Result<(), String> {
    let mut each = bsss.iter().rev();
    each.try_for_each(|b| ask(h, b, "UPDATE_BEACON"))
}

/// The controller's radio commands, as a radio runs: a channel switch,
/// announced to its clients, or a transmit power, which the root helper sets
/// (nl80211 wants CAP_NET_ADMIN). Each is checked first against what nl80211
/// says the radio and the regulatory domain allow now, as an apply's are; a
/// target that needs a radar check (CAC) first is refused, since a switch
/// cannot run one. Neither changes the installed configuration.
pub struct Radios {
    pub hostapd: Hostapd,
    pub helper: helper::Client,
    pub phy: Box<dyn Phy>,
    pub switch_wait: Duration,
}

impl Radios {
    /// The radios of the AP, by their sockets and nl80211.
    pub fn open(run: &std::path::Path, ctrl: &std::path::Path) -> io::Result<Radios> {
        Ok(Radios {
            hostapd: Hostapd::bind(run, "radio", ctrl)?,
            helper: helper::Client::new(),
            phy: Box::new(NlPhy::default()),
            switch_wait: SWITCH_WAIT,
        })
    }

    /// Moves the radio of `band` to `to`.
    pub fn switch(&mut self, band: Band, to: regdomain::Target) -> Result<String, String> {
        let name = wificonf::iface(band);
        let now = self.phy.radio(band)?;
        let s = regdomain::check_switch(band, &now, to).map_err(|e| format!("{name}: {e}"))?;
        if s.cac {
            return Err(format!(
                "{name}: channel {} needs a radar check (CAC) first, which a channel switch \
                 cannot run",
                to.channel
            ));
        }
        if now.runs(&s) {
            return Ok(format!("{name}: on {} MHz already", s.freq_mhz));
        }
        let phy = self.phy.as_mut();
        switch(&mut self.hostapd, phy, band, &s, self.switch_wait)?;
        Ok(format!("{name}: on {} MHz", s.freq_mhz))
    }

    /// Sets the transmit power of the radio of `band` to `dbm`, held to
    /// what its channel allows.
    pub fn power(&mut self, band: Band, dbm: i8) -> Result<String, String> {
        let name = wificonf::iface(band);
        let now = self.phy.radio(band)?;
        let (dbm, note) = regdomain::clamp_power(&now, dbm).map_err(|e| format!("{name}: {e}"))?;
        match self.helper.ask(&Request::Power { band, dbm })? {
            Reply::Done(d) => Ok(note.map_or(d.clone(), |n| format!("{d} ({n})"))),
            _ => Err("the config helper answered something else".into()),
        }
    }
}

/// One radio's part of an apply, checked.
struct Step {
    band: Band,
    /// The proposed configuration, parsed: its BSSs.
    new: Conf,
    class: Class,
    /// For a channel switch: the radio now, and the switch.
    switch: Option<(RadioState, Switch)>,
    /// That its power is above what its channel allows, which the driver
    /// holds it to.
    clamped: Option<String>,
}

/// What undoes a step that was taken, or that may have been: hostapd did not
/// answer in time.
enum Undo {
    Set(Set),
    /// The beacons of these BSSs are rebuilt, once the settings before it on
    /// the way back are.
    Beacons(Vec<String>),
    Switch(Band, Switch),
}

pub struct Apply {
    hostapd: Hostapd,
    helper: helper::Client,
    phy: Box<dyn Phy>,
    /// The other APs' BSSs, from the 802.11k rounds: where clients go.
    targets: Arc<Mutex<Vec<Target>>>,
    /// The configuration key's public half, as the image pins it; without
    /// one, no configuration is taken.
    signer: Option<[u8; 32]>,
    /// This AP's name, which a configuration must be signed for.
    ap: String,
    /// The last sequence number sent to the helper, whose own record (which
    /// outlasts the agent) is the one that counts.
    last_seq: u64,
    /// The image's build time: no sequence number at or below it applies.
    floor: Option<u64>,
    /// The time a configuration's validity is judged by
    /// ([`wificonf::synced_ms`]).
    now: fn() -> Option<u64>,
    steer_grace: Duration,
    switch_wait: Duration,
}

impl Apply {
    pub fn new(
        hostapd: Hostapd,
        helper: helper::Client,
        phy: Box<dyn Phy>,
        targets: Arc<Mutex<Vec<Target>>>,
        signer: Option<[u8; 32]>,
        ap: String,
        floor: Option<u64>,
    ) -> Self {
        Apply {
            hostapd,
            helper,
            phy,
            targets,
            signer,
            ap,
            last_seq: 0,
            floor,
            now: wificonf::synced_ms,
            steer_grace: STEER_GRACE,
            switch_wait: SWITCH_WAIT,
        }
    }

    /// Applies `c`, with `last` the snapshot the link sent last (the clients
    /// to steer before a restart).
    pub fn run(&mut self, c: SignedConfig, last: Option<&Snapshot>) -> ConfigApplied {
        let mut done = ConfigApplied {
            sha256: c.sha256,
            ok: false,
            radios: Vec::new(),
            detail: String::new(),
        };
        match self.check(&c) {
            Ok((installed, steps)) => {
                let clamped: Vec<String> = steps.iter().filter_map(|s| s.clamped.clone()).collect();
                self.carry_out(c, installed, steps, last, &mut done);
                if !clamped.is_empty() {
                    done.detail = format!("{} ({})", done.detail, clamped.join("; "));
                }
            }
            Err(why) => done.detail = format!("refused: {why}"),
        }
        let cut = done.detail.floor_char_boundary(DETAIL_MAX);
        done.detail.truncate(cut);
        done
    }

    /// The request checked whole, with the installed configuration's hash
    /// and each radio's step; the error says why it is refused.
    fn check(&mut self, c: &SignedConfig) -> Result<([u8; 32], Vec<Step>), String> {
        let signer = self
            .signer
            .ok_or("no configuration key in this image: live configuration is off")?;
        config::verify(&signer, &self.ap, c)?;
        let (last, floor) = (self.last_seq, self.floor);
        if let Some(why) = config::replayed(c.seq, last, "the last applied", floor) {
            return Err(why);
        }
        if let Some(why) = config::expired(c, (self.now)()) {
            return Err(why);
        }
        let bands: Vec<Band> = c.radios.iter().map(|r| r.radio).collect();
        if bands.is_empty() || !bands.windows(2).all(|w| (w[0] as u8) < (w[1] as u8)) {
            return Err("the radios must be listed once each, in band order".into());
        }
        let mut news = Vec::new();
        for r in &c.radios {
            let name = wificonf::iface(r.radio);
            news.push(wificonf::parse(r.radio, &r.text).map_err(|e| format!("{name}: {e}"))?);
        }
        let Reply::Classified { installed, radios } =
            self.helper.ask(&Request::Classify(c.clone()))?
        else {
            return Err("the config helper did not classify it".into());
        };
        if radios.iter().map(|(b, _)| *b).ne(bands.iter().copied()) {
            return Err("the config helper classified other radios".into());
        }
        let mut steps = Vec::new();
        for ((band, mut class), (new, r)) in radios.into_iter().zip(news.into_iter().zip(&c.radios))
        {
            let name = wificonf::iface(band);
            let goes = wificonf::target(band, &new.bsss[0]);
            let moves = match &class {
                Class::Channel => true,
                Class::Restart { moved, .. } => *moved && goes.is_some(),
                _ => false,
            };
            let (mut switch, mut clamped) = (None, None);
            if moves || matches!(class, Class::Power | Class::Restart { .. }) {
                let now = self.phy.radio(band)?;
                let mut there = now.clone();
                if moves {
                    let to = goes.ok_or(format!("{name}: the new channel cannot be told"))?;
                    let s = regdomain::check_switch(band, &now, to)
                        .map_err(|e| format!("{name}: {e}"))?;
                    // A channel switch cannot run a radar check; a restart's
                    // hostapd does, off the air for it.
                    if s.cac && class == Class::Channel {
                        let reason = format!(
                            "{name}: channel {} needs a radar check (CAC) first",
                            to.channel
                        );
                        class = Class::Restart {
                            reason,
                            moved: true,
                        };
                    }
                    (there.freq_mhz, there.center_mhz, there.width_mhz) =
                        (s.freq_mhz, s.center_mhz, s.width_mhz);
                    switch = Some((now, s));
                }
                let (_, note) = regdomain::clamp_power(&there, r.txpower_dbm)
                    .map_err(|e| format!("{name}: {e}"))?;
                clamped = note.map(|n| format!("{name}: {n}"));
            }
            steps.push(Step {
                band,
                new,
                class,
                switch,
                clamped,
            });
        }
        Ok((installed, steps))
    }

    fn carry_out(
        &mut self,
        c: SignedConfig,
        installed: [u8; 32],
        steps: Vec<Step>,
        last: Option<&Snapshot>,
        done: &mut ConfigApplied,
    ) {
        let each = |m| {
            steps
                .iter()
                .map(|s| RadioApplied {
                    radio: s.band,
                    mechanism: m,
                })
                .collect()
        };
        let restart = steps.iter().find_map(|s| match &s.class {
            Class::Restart { reason, .. } => Some(reason.clone()),
            _ => None,
        });
        let unchanged = steps.iter().all(|s| s.class == Class::Unchanged);
        if unchanged && installed == c.sha256 {
            done.ok = true;
            done.radios = each(Mechanism::Unchanged);
            done.detail = "unchanged".into();
            return;
        }
        let seq = c.seq;
        let install = Request::Install {
            config: c,
            expect: installed,
            restart: restart.is_some(),
        };
        if let Some(why) = restart {
            let steered = self.steer_all(last);
            if steered > 0 {
                thread::sleep(self.steer_grace);
            }
            self.last_seq = seq;
            done.radios = each(Mechanism::Restart);
            let (ok, said) = match self.helper.ask(&install) {
                Ok(Reply::Done(d)) => (true, d),
                Ok(_) => (false, "the config helper answered something else".into()),
                Err(d) => (false, d),
            };
            done.ok = ok;
            let clients = last.map_or(0, |s| s.stations.len());
            done.detail =
                format!("restart ({why}), {steered} of {clients} clients steered first: {said}");
            return;
        }
        self.last_seq = seq;
        if let Err(d) = self.helper.ask(&install) {
            done.detail = d;
            return;
        }
        drop(install);
        let mut undo = Vec::new();
        for s in &steps {
            let r = self.step(s, &mut undo);
            let mechanism = match (&r, &s.class) {
                (Ok(m), _) => *m,
                (Err(_), Class::Channel) => Mechanism::ChannelSwitch,
                (Err(_), _) => Mechanism::InPlace,
            };
            done.radios.push(RadioApplied {
                radio: s.band,
                mechanism,
            });
            if let Err(e) = r {
                done.detail = format!("{e}; {}", self.undo(undo));
                return;
            }
        }
        done.ok = true;
        done.detail = "installed".into();
    }

    /// Takes one radio's step; what it took goes on `undo`.
    fn step(&mut self, s: &Step, undo: &mut Vec<Undo>) -> Result<Mechanism, String> {
        match &s.class {
            Class::Unchanged | Class::Restart { .. } => Ok(Mechanism::Unchanged),
            // The helper set it.
            Class::Power => Ok(Mechanism::Power),
            Class::InPlace(sets) => {
                let bsss: Vec<String> = s.new.bsss.iter().map(|b| b.iface.clone()).collect();
                undo.push(Undo::Beacons(bsss.clone()));
                for set in sets {
                    let cmd = format!("SET {} {}", set.key, set.value);
                    let done = self.hostapd.command(&set.iface, &cmd);
                    let silent = |e: &io::Error| e.kind() == io::ErrorKind::TimedOut;
                    if done.is_ok() || done.as_ref().is_err_and(silent) {
                        undo.push(Undo::Set(set.clone()));
                    }
                    done.map_err(|e| format!("{}: {cmd}: {e}", set.iface))?;
                }
                update_beacons(&mut self.hostapd, &bsss)?;
                Ok(Mechanism::InPlace)
            }
            Class::Channel => {
                let Some((now, sw)) = &s.switch else {
                    return Err("no switch was checked".into());
                };
                if now.runs(sw) {
                    return Ok(Mechanism::Unchanged);
                }
                undo.push(Undo::Switch(s.band, now.here()));
                self.switch(s.band, sw)?;
                Ok(Mechanism::ChannelSwitch)
            }
        }
    }

    fn switch(&mut self, band: Band, to: &Switch) -> Result<(), String> {
        let phy = self.phy.as_mut();
        switch(&mut self.hostapd, phy, band, to, self.switch_wait)
    }

    /// Undoes what was taken, last first, and has the helper put the
    /// previous configuration back; says how that went.
    fn undo(&mut self, undo: Vec<Undo>) -> String {
        let mut failed = Vec::new();
        for u in undo.into_iter().rev() {
            let done = match u {
                Undo::Set(s) => {
                    let cmd = format!("SET {} {}", s.key, s.old);
                    ask(&mut self.hostapd, &s.iface, &cmd)
                }
                Undo::Beacons(bsss) => update_beacons(&mut self.hostapd, &bsss),
                // One that did not switch is where it was.
                Undo::Switch(band, back) => match self.phy.radio(band) {
                    Ok(now) if now.runs(&back) => Ok(()),
                    _ => self.switch(band, &back),
                },
            };
            failed.extend(done.err());
        }
        failed.extend(self.helper.ask(&Request::Revert).err());
        if failed.is_empty() {
            "undone, the previous configuration is back".into()
        } else {
            format!("undoing it failed too: {}", failed.join("; "))
        }
    }

    /// Asks every client of `last` that may be asked (`steer`) to move to
    /// another AP's BSS of its SSID, of its band if there is one: whichever of
    /// them it hears, which the agent cannot tell. The number asked.
    fn steer_all(&mut self, last: Option<&Snapshot>) -> usize {
        let Some(s) = last else { return 0 };
        let targets = crate::lock(&self.targets).clone();
        let ours: Vec<[u8; 6]> = s.bsss.iter().map(|b| b.bssid).collect();
        let mut asked = 0;
        for sta in &s.stations {
            let Some(bss) = s.bsss.get(usize::from(sta.bss)) else {
                continue;
            };
            let Some(own) = targets.iter().find(|t| t.nr.bssid == bss.bssid) else {
                continue;
            };
            let band = Band::of_class(own.nr.op_class);
            let sta_cmd = format!("STA {}", mac::format(sta.mac));
            let answer = self
                .hostapd
                .request(&bss.ifname, &sta_cmd)
                .unwrap_or_default();
            let Some(client) = steer::Client::read(&answer, sta.mac) else {
                continue;
            };
            let (near, far): (Vec<_>, Vec<_>) = targets
                .iter()
                .filter(|t| t.ssid == own.ssid && !ours.contains(&t.nr.bssid))
                .map(|t| t.nr)
                .partition(|nr| Band::of_class(nr.op_class) == band);
            let req = client.request(&near, true);
            if let Ok(req) = req.or_else(|_| client.request(&far, true)) {
                asked += usize::from(self.hostapd.command(&bss.ifname, &req).is_ok());
            }
        }
        asked
    }
}

/// What applies a configuration: an [`Apply`], or a test's.
pub trait Runner: FnMut(SignedConfig, Option<&Snapshot>) -> ConfigApplied + Send {}

impl<F: FnMut(SignedConfig, Option<&Snapshot>) -> ConfigApplied + Send> Runner for F {}

/// Runs each apply on a thread of its own, one at a time, so the link goes
/// on while a restart takes the better part of a minute; the answers wait
/// here, across sessions, until the link takes them.
pub struct Worker<R> {
    runner: Arc<Mutex<R>>,
    busy: Arc<AtomicBool>,
    done: Arc<Mutex<Vec<ConfigApplied>>>,
    wake_rx: UnixStream,
    wake_tx: Arc<UnixStream>,
}

impl<R: Runner + 'static> Worker<R> {
    pub fn new(runner: R) -> io::Result<Self> {
        let (wake_rx, wake_tx) = UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        Ok(Worker {
            runner: Arc::new(Mutex::new(runner)),
            busy: Arc::new(AtomicBool::new(false)),
            done: Arc::default(),
            wake_rx,
            wake_tx: Arc::new(wake_tx),
        })
    }
}

fn refusal(sha256: [u8; 32], why: &str) -> ConfigApplied {
    ConfigApplied {
        sha256,
        ok: false,
        radios: Vec::new(),
        detail: format!("refused: {why}"),
    }
}

impl<R: Runner + 'static> ConfigApplier for Worker<R> {
    fn submit(&mut self, c: SignedConfig, last: Option<&Snapshot>) -> Option<ConfigApplied> {
        if self.busy.swap(true, Ordering::AcqRel) {
            return Some(refusal(c.sha256, "another configuration is being applied"));
        }
        let sha256 = c.sha256;
        let (runner, busy) = (Arc::clone(&self.runner), Arc::clone(&self.busy));
        let (done, wake) = (Arc::clone(&self.done), Arc::clone(&self.wake_tx));
        let last = last.cloned();
        let spawned = thread::Builder::new().name("apply".into()).spawn(move || {
            let answer = {
                let mut run = crate::lock(&runner);
                (*run)(c, last.as_ref())
            };
            crate::lock(&done).push(answer);
            busy.store(false, Ordering::Release);
            // A full pipe already wakes the link.
            let _ = (&*wake).write(&[1]);
        });
        match spawned {
            Ok(_) => None,
            Err(e) => {
                self.busy.store(false, Ordering::Release);
                Some(refusal(sha256, &format!("no thread to apply it on: {e}")))
            }
        }
    }

    fn fd(&self) -> RawFd {
        self.wake_rx.as_raw_fd()
    }

    fn take(&mut self) -> Vec<ConfigApplied> {
        let mut buf = [0; 64];
        while matches!((&self.wake_rx).read(&mut buf), Ok(n) if n > 0) {}
        std::mem::take(&mut *crate::lock(&self.done))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::mpsc;

    use u6e_proto::config::config_sha256;
    use u6e_proto::msg::{Bss, RadioConfig, RateMode, Station};

    use crate::helper::Server;
    use crate::helper::tests::{iw, logs, signed, signer, signer_public, stranger, with5};
    use crate::hostapd::tests::fake;
    use crate::neighbors::Element;
    use crate::regdomain::tests::{radio5, radio6};
    use crate::regdomain::{BandCaps, Channel};
    use crate::wificonf::tests::{WLAN5, WLAN6, edit, fixture};
    use u6e_proto::testing::TestDir;

    const BSSS: [&str; 7] = [
        "wlan24", "wlan24-1", "wlan5", "wlan5-1", "wlan5-2", "wlan6", "wlan6-1",
    ];

    /// What the fake hostapds answer: a command that fails, what a client
    /// said when it associated, and where each radio operates.
    #[derive(Default)]
    struct Hostapds {
        fail: Option<String>,
        /// A command it does and does not answer.
        silent: Option<String>,
        /// Channel switches are taken and lead nowhere.
        stuck: bool,
        said: &'static str,
        /// Each radio's primary frequency, width and centre, MHz.
        at: HashMap<String, (u32, u16, u32)>,
        log: Vec<String>,
    }

    impl Hostapds {
        fn answer(&mut self, iface: &str, req: &str) -> Option<String> {
            let radio = iface.split('-').next().unwrap_or(iface).to_owned();
            if req == "STATUS" {
                return Some("state=ENABLED\nieee80211n=1\nieee80211ac=1\nieee80211ax=1\n".into());
            }
            if let Some(mac) = req.strip_prefix("STA ") {
                let flags = "[AUTH][ASSOC][AUTHORIZED]";
                return Some(format!("{mac}\nflags={flags}\n{}", self.said));
            }
            self.log.push(format!("{iface} {req}"));
            if self.fail.as_deref() == Some(req) {
                return Some("FAIL\n".into());
            }
            if req.starts_with("CHAN_SWITCH ") && !self.stuck {
                let word = |key: &str| {
                    let mut words = req.split(' ');
                    words.find_map(|w| w.strip_prefix(key)?.parse::<u32>().ok())
                };
                let freq = req.split(' ').nth(2).unwrap().parse().unwrap();
                let width = word("bandwidth=").unwrap_or(20) as u16;
                let centre = word("center_freq1=").unwrap_or(freq);
                self.at.insert(radio, (freq, width, centre));
            }
            (self.silent.as_deref() != Some(req)).then(|| "OK\n".into())
        }
    }

    /// The AP's three radios, where the hostapds have them; in the fixture
    /// 2.4 GHz is on 13, 5 GHz on 149 at 80 MHz, 6 GHz on 53 at 160.
    struct FakePhy(Arc<Mutex<Hostapds>>);

    impl Phy for FakePhy {
        fn radio(&mut self, band: Band) -> Result<RadioState, String> {
            let mut r = match band {
                Band::B24 => RadioState {
                    caps: BandCaps {
                        channels: (1..=13)
                            .map(|ch| Channel {
                                freq_mhz: u6e_proto::channel::mhz(Band::B24, ch),
                                max_power_mbm: 2000,
                                ..Channel::default()
                            })
                            .collect(),
                        max_width_mhz: 40,
                    },
                    rules: vec![regdomain::RegRule {
                        start_khz: 2_400_000,
                        end_khz: 2_483_500,
                        max_bw_khz: 40_000,
                        max_eirp_mbm: 2000,
                        flags: 0,
                    }],
                    freq_mhz: 2472,
                    width_mhz: 20,
                    center_mhz: 2472,
                },
                Band::B5 => radio5(),
                Band::B6 => radio6(),
            };
            let at = self
                .0
                .lock()
                .unwrap()
                .at
                .get(wificonf::iface(band))
                .copied();
            if let Some(at) = at {
                (r.freq_mhz, r.width_mhz, r.center_mhz) = at;
            }
            Ok(r)
        }
    }

    /// Fake hostapds on every BSS, the real helper behind a socket (its
    /// commands logging), and an apply for "ap1".
    struct Rig {
        _t: TestDir,
        conf: PathBuf,
        hostapds: Arc<Mutex<Hostapds>>,
        helper_log: PathBuf,
        apply: Apply,
    }

    impl Rig {
        fn new() -> Self {
            let t = TestDir::new();
            let ctrl = t.path().join("hostapd");
            let (conf, state) = (t.path().join("wifi"), t.path().join("state"));
            for d in [&conf, &state] {
                fs::create_dir_all(d).unwrap();
            }
            wificonf::stage(&conf, &fixture())
                .unwrap()
                .commit()
                .unwrap();
            let hostapds = Arc::new(Mutex::new(Hostapds {
                said: "ext_capab=0400080000400040000010\n",
                ..Hostapds::default()
            }));
            let answers = Arc::clone(&hostapds);
            fake(&ctrl, &BSSS, move |iface, req| {
                answers.lock().unwrap().answer(iface, req)
            });
            let helper_log = t.path().join("helper.log");
            let server = Server {
                dir: conf.clone(),
                state,
                hostapd: ctrl.clone(),
                render: logs(&helper_log, "render"),
                restart: logs(&helper_log, "restart"),
                iw: iw(t.path(), &helper_log),
                up_wait: Duration::from_secs(2),
                cac_wait: Duration::from_secs(2),
                signer: Some(signer_public()),
                ap: "ap1".into(),
                floor: Some(0),
                now: || Some(0),
            };
            let sock = t.path().join("sock");
            let listener = UnixListener::bind(&sock).unwrap();
            thread::spawn(move || {
                for mut conn in listener.incoming().flatten() {
                    let _ = server.serve(&mut conn);
                }
            });
            let targets = Arc::new(Mutex::new(vec![
                // This AP's wlan5 (02:..:15), and the other AP's BSSs of its
                // SSID on 5 GHz (op class 128) and 6 GHz (op class 134).
                target("73736964", "02000000001500000000809b0e"),
                target("73736964", "02000000002600000000869b0e"),
                target("73736964", "02000000002500000000809b0e"),
            ]));
            let apply = Apply {
                hostapd: Hostapd::bind(&t.path().join("run"), "apply", &ctrl).unwrap(),
                helper: helper::Client {
                    socket: sock,
                    wait: Duration::from_secs(10),
                },
                phy: Box::new(FakePhy(Arc::clone(&hostapds))),
                targets,
                signer: Some(signer_public()),
                ap: "ap1".into(),
                last_seq: 0,
                floor: Some(0),
                now: || Some(0),
                steer_grace: Duration::ZERO,
                switch_wait: Duration::from_secs(2),
            };
            Rig {
                _t: t,
                conf,
                hostapds,
                helper_log,
                apply,
            }
        }

        fn run(&mut self, c: SignedConfig) -> ConfigApplied {
            let snap = snapshot();
            self.apply.run(c, Some(&snap))
        }

        fn requests(&self) -> Vec<String> {
            self.hostapds.lock().unwrap().log.clone()
        }

        fn helper(&self) -> String {
            fs::read_to_string(&self.helper_log).unwrap_or_default()
        }

        fn installed(&self) -> Vec<RadioConfig> {
            wificonf::read(&self.conf).unwrap()
        }
    }

    fn target(ssid: &str, nr: &str) -> Target {
        Target {
            ssid: ssid.into(),
            nr: Element::parse(nr).unwrap(),
        }
    }

    /// A client on this AP's wlan5.
    fn snapshot() -> Snapshot {
        Snapshot {
            seq: 1,
            bsss: vec![Bss {
                ifname: "wlan5".into(),
                bssid: [0x02, 0, 0, 0, 0, 0x15],
                ssid: "ssid".into(),
                phy: "radio5".into(),
                vlan: 0,
            }],
            stations: vec![Station {
                mac: [0x02, 0, 0, 0, 0, 0x01],
                signal: -60,
                signal_avg: -60,
                tx_mode: RateMode::He,
                rx_mode: RateMode::He,
                ..Station::default()
            }],
            clock_synced: true,
            ..Snapshot::default()
        }
    }

    fn mechanisms(c: &ConfigApplied) -> Vec<Mechanism> {
        c.radios.iter().map(|r| r.mechanism).collect()
    }

    /// wlan5 moved to channel 36, 80 MHz.
    fn on36() -> String {
        let text = edit(WLAN5, "channel=149", "channel=36");
        let text = edit(
            &text,
            "vht_oper_centr_freq_seg0_idx=",
            "vht_oper_centr_freq_seg0_idx=42",
        );
        edit(
            &text,
            "he_oper_centr_freq_seg0_idx=",
            "he_oper_centr_freq_seg0_idx=42",
        )
    }

    use Mechanism::{ChannelSwitch, InPlace, Power, Restart, Unchanged};

    /// Whatever the configuration key did not sign for this AP, or signed
    /// for it before, is refused before the helper hears of it.
    #[test]
    fn a_configuration_not_signed_now_for_this_ap_is_refused() {
        let mut r = Rig::new();
        let new = || with5(&edit(WLAN5, "dtim_period=3", "dtim_period=1"), 23);
        let mut unsigned = signed(1, new());
        unsigned.signature.clear();
        let mut altered = signed(1, fixture());
        altered.radios[1].text = new()[1].text.clone();
        for (c, why) in [
            (
                config::sign(&stranger(), "ap1", 1, new()),
                "not signed by the configuration key",
            ),
            (unsigned, "not signed by the configuration key"),
            (
                config::sign(&signer(), "ap2", 1, new()),
                "for another AP (ap2)",
            ),
            (altered, "the configuration does not match its SHA-256"),
        ] {
            let sha = c.sha256;
            let done = r.run(c);
            assert_eq!(
                (done.ok, done.sha256, done.radios.len(), done.detail),
                (false, sha, 0, format!("refused: {why}"))
            );
        }
        assert!(r.requests().is_empty());
        assert_eq!((r.helper(), r.installed()), (String::new(), fixture()));

        // Applied, then the same again, or an older one: a replay.
        assert!(r.run(signed(5, new())).ok);
        for seq in [5, 4] {
            let done = r.run(signed(seq, fixture()));
            assert_eq!(
                done.detail,
                format!("refused: replayed: sequence {seq} is not past 5, the last applied")
            );
        }
        // An agent started afresh does not know; the helper does.
        r.apply.last_seq = 0;
        let done = r.run(signed(3, fixture()));
        assert_eq!(
            done.detail,
            "refused: replayed: sequence 3 is not past 5, the last installed"
        );
        assert_eq!(r.installed(), new());

        // An agent of an image built after the configuration was signed, as
        // after a reboot into a newer image: refused before the helper.
        let mut newer = Rig::new();
        newer.apply.floor = Some(100);
        let done = newer.run(signed(50, new()));
        assert_eq!(
            done.detail,
            "refused: replayed: sequence 50 is not past 100, this image's build time"
        );
        assert!(newer.requests().is_empty());
        assert_eq!(newer.helper(), String::new());

        // Past its validity, or with a clock not yet synchronized: refused
        // before the helper, which would refuse it too.
        for (now, why) in [
            (
                (|| Some(u64::MAX)) as fn() -> Option<u64>,
                "refused: expired: valid until 600060, now 18446744073709551615",
            ),
            (
                || None,
                "refused: the clock is not synchronized, so no configuration applies",
            ),
        ] {
            let mut late = Rig::new();
            late.apply.now = now;
            assert_eq!(late.run(signed(60, new())).detail, why);
            assert!(late.requests().is_empty());
            assert_eq!(late.helper(), String::new());
        }

        let mut keyless = Rig::new();
        keyless.apply.signer = None;
        let done = keyless.run(signed(1, new()));
        assert_eq!(
            done.detail,
            "refused: no configuration key in this image: live configuration is off"
        );
    }

    #[test]
    fn what_the_ap_could_not_take_is_refused_before_anything() {
        let mut r = Rig::new();
        let refused = |r: &mut Rig, radios: Vec<RadioConfig>| {
            let done = r.run(signed(1, radios));
            assert!(!done.ok);
            done.detail
        };
        assert_eq!(
            refused(&mut r, fixture()[..2].to_vec()),
            "refused: the radios must be those installed, in order"
        );
        let mut twice = fixture();
        twice[2] = twice[1].clone();
        assert_eq!(
            refused(&mut r, twice),
            "refused: the radios must be listed once each, in band order"
        );
        let bad = edit(WLAN5, "ctrl_interface=", "ctrl_interface=/etc");
        assert_eq!(
            refused(&mut r, with5(&bad, 23)),
            "refused: wlan5: line 26: ctrl_interface is not allowed so"
        );
        assert_eq!(
            refused(&mut r, with5(WLAN5, -1)),
            "refused: wlan5: -1 dBm is out of range"
        );
        assert!(r.requests().is_empty());
        assert_eq!((r.helper(), r.installed()), (String::new(), fixture()));
    }

    #[test]
    fn the_same_configuration_changes_nothing() {
        let mut r = Rig::new();
        let done = r.run(signed(1, fixture()));
        assert_eq!((done.ok, done.detail.as_str()), (true, "unchanged"));
        assert_eq!(mechanisms(&done), [Unchanged, Unchanged, Unchanged]);
        assert!(r.requests().is_empty());
        assert_eq!(r.helper(), "");
    }

    /// The live proof's change: settings hostapd rereads, set on the BSSs
    /// they changed on, the radio's beacons rebuilt; no reload, no restart.
    #[test]
    fn bss_settings_are_set_in_place_and_the_beacons_rebuilt() {
        let mut r = Rig::new();
        let text = WLAN5.replacen("bss_load_update_period=50", "bss_load_update_period=60", 2);
        let new = with5(&text, 23);
        let done = r.run(signed(1, new.clone()));
        assert_eq!((done.ok, done.detail.as_str()), (true, "installed"));
        assert_eq!(mechanisms(&done), [Unchanged, InPlace, Unchanged]);
        assert_eq!(
            r.requests(),
            [
                "wlan5 SET bss_load_update_period 60",
                "wlan5-1 SET bss_load_update_period 60",
                "wlan5-2 UPDATE_BEACON",
                "wlan5-1 UPDATE_BEACON",
                "wlan5 UPDATE_BEACON",
            ]
        );
        assert_eq!(r.helper(), "render\n");
        assert_eq!(r.installed(), new);
    }

    /// A power alone is set by the helper through nl80211, within what the
    /// radio's channel allows.
    #[test]
    fn a_power_change_alone_is_set() {
        let mut r = Rig::new();
        let new = with5(WLAN5, 20);
        let done = r.run(signed(1, new.clone()));
        assert!(done.ok, "{}", done.detail);
        assert_eq!(mechanisms(&done), [Unchanged, Power, Unchanged]);
        assert!(r.requests().is_empty());
        assert_eq!(r.helper(), "render\niw dev wlan5 set txpower fixed 2000\n");
        assert_eq!(r.installed(), new);
    }

    /// A power above what the radio's channel allows is no refusal: the
    /// configuration applies, the driver holds the radio to the limit, and
    /// the answer says so.
    #[test]
    fn a_power_above_the_channels_limit_is_clamped() {
        let mut r = Rig::new();
        let new = with5(WLAN5, 31);
        let done = r.run(signed(1, new.clone()));
        assert!(done.ok, "{}", done.detail);
        assert_eq!(
            done.detail,
            "installed (wlan5: 31 dBm clamped to 30 dBm, the most channel 149 allows)"
        );
        assert_eq!(mechanisms(&done), [Unchanged, Power, Unchanged]);
        assert_eq!(r.installed(), new);
    }

    /// A step hostapd refuses is undone with the steps before it, and the
    /// helper puts the previous configuration back.
    #[test]
    fn a_refused_step_is_undone() {
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().fail = Some("SET dtim_period 1".into());
        let text = edit(WLAN5, "dtim_period=3", "dtim_period=1");
        let text = text.replacen("bss_load_update_period=50", "bss_load_update_period=60", 1);
        let done = r.run(signed(1, with5(&text, 23)));
        assert!(!done.ok);
        assert_eq!(
            done.detail,
            "wlan5: SET dtim_period 1: FAIL; undone, the previous configuration is back"
        );
        assert_eq!(mechanisms(&done), [Unchanged, InPlace]);
        assert_eq!(
            r.requests(),
            [
                "wlan5 SET bss_load_update_period 60",
                "wlan5 SET dtim_period 1",
                "wlan5 SET bss_load_update_period 50",
                "wlan5-2 UPDATE_BEACON",
                "wlan5-1 UPDATE_BEACON",
                "wlan5 UPDATE_BEACON",
            ]
        );
        assert_eq!(r.installed(), fixture());
        assert_eq!(r.helper(), "render\nrender\n");
    }

    #[test]
    fn a_channel_change_is_announced_and_followed() {
        let mut r = Rig::new();
        let new = with5(&on36(), 23);
        let done = r.run(signed(1, new.clone()));
        assert_eq!((done.ok, done.detail.as_str()), (true, "installed"));
        assert_eq!(mechanisms(&done), [Unchanged, ChannelSwitch, Unchanged]);
        assert_eq!(
            r.requests(),
            [
                "wlan5 CHAN_SWITCH 5 5180 sec_channel_offset=1 center_freq1=5210 bandwidth=80 ht vht he"
            ]
        );
        assert_eq!(r.hostapds.lock().unwrap().at["wlan5"], (5180, 80, 5210));
        assert_eq!(r.installed(), new);
    }

    #[test]
    fn a_6ghz_switch_is_he_alone() {
        let mut r = Rig::new();
        let mut new = fixture();
        new[2].text = edit(WLAN6, "channel=", "channel=33");
        let done = r.run(signed(1, new));
        assert!(done.ok, "{}", done.detail);
        assert_eq!(
            r.requests(),
            ["wlan6 CHAN_SWITCH 5 6115 sec_channel_offset=1 center_freq1=6185 bandwidth=160 he"]
        );
    }

    /// A move onto a DFS channel needs a radar check (CAC) first, off the
    /// air, which no channel switch runs: u6e-wifi restarts onto it.
    #[test]
    fn a_move_that_needs_a_cac_restarts_the_wifi() {
        let mut r = Rig::new();
        let text = edit(WLAN5, "channel=149", "channel=100");
        let text = edit(
            &text,
            "vht_oper_centr_freq_seg0_idx=",
            "vht_oper_centr_freq_seg0_idx=106",
        );
        let text = edit(
            &text,
            "he_oper_centr_freq_seg0_idx=",
            "he_oper_centr_freq_seg0_idx=106",
        );
        let new = with5(&text, 23);
        let done = r.run(signed(1, new.clone()));
        assert!(done.ok, "{}", done.detail);
        assert_eq!(mechanisms(&done), [Restart, Restart, Restart]);
        assert!(
            done.detail
                .starts_with("restart (wlan5: channel 100 needs a radar check (CAC) first)"),
            "{}",
            done.detail
        );
        assert!(
            r.requests().iter().all(|q| !q.contains("CHAN_SWITCH")),
            "{:?}",
            r.requests()
        );
        assert_eq!(r.helper(), "restart\n");
        assert_eq!(r.installed(), new);
    }

    /// A radio already where the configuration puts it only has its
    /// configuration installed.
    #[test]
    fn a_radio_already_on_the_new_channel_is_left_alone() {
        let text = edit(WLAN5, "channel=149", "channel=157");
        let mut r = Rig::new();
        let on157 = (5785, 80, 5775);
        r.hostapds.lock().unwrap().at = [("wlan5".to_owned(), on157)].into();
        let done = r.run(signed(1, with5(&text, 23)));
        assert_eq!(mechanisms(&done), [Unchanged, Unchanged, Unchanged]);
        assert!(r.requests().is_empty());
        assert_eq!(r.installed(), with5(&text, 23));
    }

    /// A radio switched before another's step failed is switched back.
    #[test]
    fn a_switch_is_undone_when_a_later_radio_fails() {
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().fail = Some("SET dtim_period 1".into());
        let mut new = with5(&on36(), 23);
        new[2].text = edit(WLAN6, "dtim_period=3", "dtim_period=1");
        let done = r.run(signed(1, new));
        assert!(!done.ok);
        assert_eq!(mechanisms(&done), [Unchanged, ChannelSwitch, InPlace]);
        assert!(
            done.detail
                .ends_with("undone, the previous configuration is back"),
            "{}",
            done.detail
        );
        let switches: Vec<String> = r
            .requests()
            .into_iter()
            .filter(|q| q.contains("CHAN_SWITCH"))
            .collect();
        assert_eq!(
            switches,
            [
                "wlan5 CHAN_SWITCH 5 5180 sec_channel_offset=1 center_freq1=5210 bandwidth=80 ht vht he",
                "wlan5 CHAN_SWITCH 5 5745 sec_channel_offset=1 center_freq1=5775 bandwidth=80 ht vht he",
            ]
        );
        assert_eq!(r.hostapds.lock().unwrap().at["wlan5"], (5745, 80, 5775));
        assert_eq!(r.installed(), fixture());
    }

    /// A setting hostapd took without a word in time is undone with the rest.
    #[test]
    fn a_step_hostapd_did_not_answer_is_undone() {
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().silent = Some("SET dtim_period 1".into());
        let text = edit(WLAN5, "dtim_period=3", "dtim_period=1");
        let done = r.run(signed(1, with5(&text, 23)));
        assert_eq!(
            done.detail,
            "wlan5: SET dtim_period 1: no answer; undone, the previous configuration is back"
        );
        assert_eq!(r.requests()[1], "wlan5 SET dtim_period 3");
        assert_eq!(r.installed(), fixture());
    }

    /// A radio that keeps its primary channel and changes width has switched
    /// only once it runs the new width; one that never did is left alone by
    /// the undoing.
    #[test]
    fn a_change_of_width_is_waited_for() {
        let text = edit(WLAN5, "vht_oper_chwidth=", "vht_oper_chwidth=0");
        let text = edit(&text, "he_oper_chwidth=", "he_oper_chwidth=0");
        let mut r = Rig::new();
        let done = r.run(signed(1, with5(&text, 23)));
        assert_eq!((done.ok, done.detail.as_str()), (true, "installed"));
        assert_eq!(r.hostapds.lock().unwrap().at["wlan5"].1, 40);
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().stuck = true;
        let done = r.run(signed(1, with5(&text, 23)));
        assert_eq!(
            done.detail,
            "wlan5: not on 5745 MHz, 40 MHz wide, after the switch; undone, the previous \
             configuration is back"
        );
        assert_eq!(r.requests().len(), 1);
        assert_eq!(r.installed(), fixture());
    }

    /// Anything else restarts u6e-wifi, the clients first asked to move to
    /// one of the other APs' BSSs of their SSID and band.
    #[test]
    fn anything_else_restarts_after_steering_the_clients() {
        let mut r = Rig::new();
        let third = target("73736964", "02000000003500000000809b0e");
        r.apply.targets.lock().unwrap().push(third);
        let new = with5(&edit(WLAN5, "ssid=", "ssid=other"), 20);
        let done = r.run(signed(1, new.clone()));
        assert!(done.ok, "{}", done.detail);
        assert_eq!(mechanisms(&done), [Restart, Restart, Restart]);
        assert_eq!(
            done.detail,
            "restart (wlan5: ssid changed), 1 of 1 clients steered first: installed and restarted"
        );
        let reqs = r.requests();
        let asked: Vec<&str> = reqs[0]
            .split(' ')
            .take(5)
            .map(|w| &w[..w.len().min(26)])
            .collect();
        assert_eq!(
            asked,
            [
                "wlan5",
                "BSS_TM_REQ",
                "02:00:00:00:00:01",
                "neighbor=02:00:00:00:00:25",
                "neighbor=02:00:00:00:00:35"
            ]
        );
        assert_eq!(r.helper(), "restart\n");
        assert_eq!(r.installed(), new);
        assert_eq!(config_sha256(&r.installed()), done.sha256);
    }

    /// A client that cannot be asked to move gets no request, and the answer
    /// counts it.
    #[test]
    fn a_restart_steers_only_the_clients_it_may() {
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().said = "ext_capab=0000000001\n";
        let new = with5(&edit(WLAN5, "ssid=", "ssid=other"), 20);
        let done = r.run(signed(1, new));
        assert_eq!(
            done.detail,
            "restart (wlan5: ssid changed), 0 of 1 clients steered first: installed and restarted"
        );
        assert!(r.requests().is_empty(), "{:?}", r.requests());
    }

    /// A client that cannot operate on the other AP's channel of its band is
    /// asked to its BSS on another.
    #[test]
    fn a_restart_steers_a_client_where_it_can_operate() {
        let mut r = Rig::new();
        r.hostapds.lock().unwrap().said =
            "mbo_cell_capa=3\nnon_pref_chan[0]=128:0:0:155\next_capab=000008\n";
        let new = with5(&edit(WLAN5, "ssid=", "ssid=other"), 20);
        assert!(r.run(signed(1, new)).ok);
        let reqs = r.requests();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with("wlan5 BSS_TM_REQ 02:00:00:00:00:01 neighbor=02:00:00:00:00:26,"),
            "{reqs:?}"
        );
    }

    /// One apply at a time, each on its own thread; answers wait for the
    /// link.
    #[test]
    fn the_worker_runs_one_apply_at_a_time_off_the_link() {
        let (go, wait) = mpsc::channel::<()>();
        let wait = Mutex::new(wait);
        let mut w = Worker::new(move |c: SignedConfig, _: Option<&Snapshot>| {
            let _ = wait.lock().unwrap().recv();
            ConfigApplied {
                sha256: c.sha256,
                ok: true,
                radios: Vec::new(),
                detail: "done".into(),
            }
        })
        .unwrap();
        let first = signed(1, fixture());
        let sha = first.sha256;
        assert_eq!(w.submit(first, None), None);
        let busy = w.submit(signed(2, fixture()), None).unwrap();
        assert_eq!(
            (busy.ok, busy.detail.as_str()),
            (false, "refused: another configuration is being applied")
        );
        assert!(w.take().is_empty());
        go.send(()).unwrap();
        assert!(u6e_proto::local::readable(&w.fd(), Duration::from_secs(5)));
        let done = w.take();
        assert_eq!((done.len(), done[0].sha256, done[0].ok), (1, sha, true));
        assert!(w.take().is_empty());
        // Free again.
        assert_eq!(w.submit(signed(3, fixture()), None), None);
        go.send(()).unwrap();
    }

    /// The radio commands of the rig's AP.
    fn radios(r: &Rig) -> Radios {
        Radios {
            hostapd: Hostapd::bind(
                &r._t.path().join("run"),
                "radio",
                &r._t.path().join("hostapd"),
            )
            .unwrap(),
            helper: r.apply.helper.clone(),
            phy: Box::new(FakePhy(Arc::clone(&r.hostapds))),
            switch_wait: Duration::from_secs(2),
        }
    }

    fn to(channel: u16, width_mhz: u16, center_channel: u16) -> regdomain::Target {
        regdomain::Target {
            channel,
            width_mhz,
            center_channel,
        }
    }

    /// A commanded channel switch is checked against the radio and the
    /// regulatory domain, and announced through hostapd; one onto channels
    /// that need a radar check is refused, as is one onto no block. The
    /// installed configuration stays as it was.
    #[test]
    fn a_commanded_switch_is_checked_and_announced() {
        let r = Rig::new();
        let before = r.installed();
        let mut radios = radios(&r);
        assert_eq!(
            radios.switch(Band::B5, to(149, 80, 155)),
            Ok("wlan5: on 5745 MHz already".into())
        );
        assert_eq!(
            radios.switch(Band::B5, to(36, 80, 42)),
            Ok("wlan5: on 5180 MHz".into())
        );
        assert_eq!(
            r.requests(),
            [
                "wlan5 CHAN_SWITCH 5 5180 sec_channel_offset=1 center_freq1=5210 bandwidth=80 ht vht he"
            ]
        );
        assert_eq!(
            radios.switch(Band::B5, to(52, 80, 58)),
            Err(
                "wlan5: channel 52 needs a radar check (CAC) first, which a channel switch \
                 cannot run"
                    .into()
            )
        );
        assert_eq!(
            radios.switch(Band::B5, to(36, 80, 50)),
            Err("wlan5: channel 50 is not the centre of channel 36's 80 MHz block".into())
        );
        assert_eq!(r.requests().len(), 1);
        assert_eq!(r.installed(), before);
    }

    /// A commanded power is held to the radio's channel and set by the
    /// helper.
    #[test]
    fn a_commanded_power_is_checked_and_set_by_the_helper() {
        let r = Rig::new();
        let mut radios = radios(&r);
        assert_eq!(radios.power(Band::B5, 20), Ok("wlan5: 20 dBm".into()));
        assert_eq!(r.helper(), "iw dev wlan5 set txpower fixed 2000\n");
        assert_eq!(
            radios.power(Band::B5, 31),
            Ok("wlan5: 30 dBm (31 dBm clamped to 30 dBm, the most channel 149 allows)".into())
        );
        assert_eq!(
            r.helper(),
            "iw dev wlan5 set txpower fixed 2000\niw dev wlan5 set txpower fixed 3000\n"
        );
        let e = radios.power(Band::B5, -1).unwrap_err();
        assert_eq!(e, "wlan5: a transmit power below 0 dBm");
        assert_eq!(r.helper().lines().count(), 2);
    }
}
