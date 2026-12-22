//! Delta coding of snapshots: only the fields that changed since the previous
//! tick, as zigzag-varint differences under a change mask.
//!
//! A delta addresses stations by their index in the base, so both ends must
//! hold the same list in the same order. [`valid`] states what that takes;
//! [`diff`] declines and [`apply`] refuses whatever is not valid, so a broken
//! snapshot costs a key frame instead of misattributed counters. The
//! stations' authentications and capabilities travel whole, only those new
//! or changed, and leave with their stations.
//!
//! Which bit stands for which field is wire format too: a change to it bumps
//! [`crate::PROTOCOL`].

use std::collections::{HashMap, HashSet};

use crate::msg::{
    Band, FieldDelta, IDENTITY_MAX, Radio, RateMode, RecDelta, Snapshot, SnapshotDelta, Station,
};

/// The base of a delta is not the snapshot it is applied to, or the delta is
/// inconsistent with it: the receiver asks for a key frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap;

const SCALARS: usize = 4;
/// Scalars and temperatures share one 32-bit mask.
const MAX_TEMPS: usize = 32 - SCALARS;
/// Far above what an AP has (3 radios, 7 BSSs, tens of stations), and low
/// enough that a hostile peer cannot make each delta cost a megabyte's worth.
const MAX_RADIOS: usize = 8;
const MAX_BSSS: usize = 64;
const MAX_STATIONS: usize = 1024;
/// A band's channels each of another limit, three bands, with room.
const MAX_LIMITS: usize = 256;

/// Whether the delta coding can work on `s`: stations sorted by MAC with each
/// MAC once, each on a BSS of the list, every list within its cap, each
/// radio, BSS and temperature zone named once (the names key the
/// controller's metrics, where a duplicate would fail the whole scrape), the
/// authentications and the capabilities sorted by MAC, each a station's, and
/// each identity within [`IDENTITY_MAX`].
pub fn valid(s: &Snapshot) -> bool {
    s.temps.len() <= MAX_TEMPS
        && s.radios.len() <= MAX_RADIOS
        && s.bsss.len() <= MAX_BSSS
        && s.stations.len() <= MAX_STATIONS
        && s.power_limits.len() <= MAX_LIMITS
        && s.stations.windows(2).all(|w| w[0].mac < w[1].mac)
        && s.stations.iter().all(|t| usize::from(t.bss) < s.bsss.len())
        && unique(s.radios.iter().map(|r| &r.phy))
        && unique(s.bsss.iter().map(|b| &b.ifname))
        && unique(s.temps.iter().map(|t| &t.zone))
        && per_station(s, &s.auth)
        && per_station(s, &s.caps)
        && s.auth.iter().all(|(_, a)| a.identity.len() <= IDENTITY_MAX)
}

/// Whether `list` is sorted by MAC, each MAC a station's of `s`.
fn per_station<T>(s: &Snapshot, list: &[([u8; 6], T)]) -> bool {
    list.windows(2).all(|w| w[0].0 < w[1].0)
        && list
            .iter()
            .all(|(mac, _)| s.stations.binary_search_by_key(mac, |t| t.mac).is_ok())
}

fn unique<'a>(mut names: impl Iterator<Item = &'a String>) -> bool {
    let mut seen = HashSet::new();
    names.all(|n| seen.insert(n))
}

/// Whether a delta can express the change from `prev` to `next`: the same
/// temperature zones and the same radios, which do not change while a
/// connection lives, and the same configuration, clock state, power limits
/// and offload hold, which change so rarely that a key frame carries the new
/// ones.
fn same_shape(prev: &Snapshot, next: &Snapshot) -> bool {
    prev.config_sha256 == next.config_sha256
        && prev.clock_synced == next.clock_synced
        && prev.power_limits == next.power_limits
        && prev.offload_held == next.offload_held
        && prev.temps.len() == next.temps.len()
        && prev
            .temps
            .iter()
            .zip(&next.temps)
            .all(|(a, b)| a.zone == b.zone)
        && prev.radios.len() == next.radios.len()
        && prev
            .radios
            .iter()
            .zip(&next.radios)
            .all(|(a, b)| a.phy == b.phy)
}

/// The difference from `prev` to `next`, stations matched by MAC; `None` when
/// a delta cannot carry it (either is not [`valid`], the shape changed, or a
/// station that stays lost its authentication or capabilities) and the
/// sender sends `next` as a key frame.
pub fn diff(prev: &Snapshot, next: &Snapshot) -> Option<SnapshotDelta> {
    if !(valid(prev) && valid(next) && same_shape(prev, next)) {
        return None;
    }
    let auth = list_diff(&prev.auth, &next.auth, next)?;
    let caps = list_diff(&prev.caps, &next.caps, next)?;
    let (mask, vals) = diff_fields(&scalar_fields(prev), &scalar_fields(next));
    let radios = prev
        .radios
        .iter()
        .zip(&next.radios)
        .enumerate()
        .filter_map(|(i, (a, b))| rec_delta(i, &radio_fields(a), &radio_fields(b)))
        .collect();

    let next_by_mac: HashMap<_, _> = next.stations.iter().map(|s| (s.mac, s)).collect();
    let prev_macs: HashSet<_> = prev.stations.iter().map(|s| s.mac).collect();
    let stations = prev
        .stations
        .iter()
        .enumerate()
        .filter_map(|(i, a)| {
            rec_delta(
                i,
                &station_fields(a),
                &station_fields(next_by_mac.get(&a.mac)?),
            )
        })
        .collect();
    let removed = prev
        .stations
        .iter()
        .map(|s| s.mac)
        .filter(|m| !next_by_mac.contains_key(m))
        .collect();
    let added = next
        .stations
        .iter()
        .filter(|s| !prev_macs.contains(&s.mac))
        .cloned()
        .collect();

    Some(SnapshotDelta {
        seq: next.seq,
        base: prev.seq,
        scalars: FieldDelta { mask, vals },
        radios,
        stations,
        removed,
        added,
        bsss: (prev.bsss != next.bsss).then(|| next.bsss.clone()),
        auth,
        caps,
    })
}

/// One of a station's entries in a per-station list, by MAC.
fn entry<'a, T>(list: &'a [([u8; 6], T)], mac: &[u8; 6]) -> Option<&'a T> {
    let i = list.binary_search_by_key(mac, |(m, _)| *m).ok()?;
    Some(&list[i].1)
}

/// The entries of the per-station list `next` (of the snapshot `snap`)
/// that `prev` lacks or holds otherwise; `None` when one of `prev` is gone
/// while its station stays, which only a key frame says.
fn list_diff<T: Clone + PartialEq>(
    prev: &[([u8; 6], T)],
    next: &[([u8; 6], T)],
    snap: &Snapshot,
) -> Option<Vec<([u8; 6], T)>> {
    let staying = |mac: &[u8; 6]| snap.stations.binary_search_by_key(mac, |t| t.mac).is_ok();
    if prev
        .iter()
        .any(|(mac, _)| staying(mac) && entry(next, mac).is_none())
    {
        return None;
    }
    let changed = next.iter().filter(|(mac, v)| entry(prev, mac) != Some(v));
    Some(changed.cloned().collect())
}

/// Brings the per-station list `list` up to a delta: the entries of the
/// stations `removed` go, `changes` are set.
fn list_apply<T: Clone>(
    list: &mut Vec<([u8; 6], T)>,
    removed: &HashSet<&[u8; 6]>,
    changes: &[([u8; 6], T)],
) {
    list.retain(|(mac, _)| !removed.contains(mac));
    for (mac, v) in changes {
        match list.binary_search_by_key(mac, |(m, _)| *m) {
            Ok(i) => list[i].1 = v.clone(),
            Err(i) => list.insert(i, (*mac, v.clone())),
        }
    }
}

/// Rebuilds the snapshot `d` was made from, given the one it was made against;
/// both must be [`valid`].
pub fn apply(base: &Snapshot, d: &SnapshotDelta) -> Result<Snapshot, Gap> {
    if d.base != base.seq || !valid(base) {
        return Err(Gap);
    }
    let mut next = base.clone();
    next.seq = d.seq;

    let mut f = scalar_fields(base);
    apply_fields(&mut f, d.scalars.mask, &d.scalars.vals)?;
    next.uptime_s = f[0] as u32;
    next.load_milli = f[1] as u32;
    next.mem_avail_kb = f[2] as u32;
    next.nss_load_pct = f[3] as u8;
    for (t, &v) in next.temps.iter_mut().zip(&f[SCALARS..]) {
        t.milli_c = v as i32;
    }

    for r in &d.radios {
        let radio = next.radios.get_mut(usize::from(r.idx)).ok_or(Gap)?;
        let mut f = radio_fields(radio);
        apply_fields(&mut f, r.mask, &r.vals)?;
        *radio = radio_from(&radio.phy, &f)?;
    }
    if let Some(bsss) = &d.bsss {
        next.bsss.clone_from(bsss);
    }

    for r in &d.stations {
        let sta = next.stations.get_mut(usize::from(r.idx)).ok_or(Gap)?;
        let mut f = station_fields(sta);
        apply_fields(&mut f, r.mask, &r.vals)?;
        *sta = station_from(sta.mac, &f)?;
    }
    let removed: HashSet<_> = d.removed.iter().collect();
    let before = next.stations.len();
    next.stations.retain(|s| !removed.contains(&s.mac));
    if before - next.stations.len() != d.removed.len() {
        return Err(Gap);
    }
    next.stations.extend(d.added.iter().cloned());
    next.stations.sort_by_key(|s| s.mac);
    list_apply(&mut next.auth, &removed, &d.auth);
    list_apply(&mut next.caps, &removed, &d.caps);
    if !valid(&next) {
        return Err(Gap);
    }
    Ok(next)
}

/// The mask and differences of the fields that differ. Differences wrap, so
/// counters at the edge of their range and counters that restart round-trip.
fn diff_fields(a: &[i64], b: &[i64]) -> (u32, Vec<i64>) {
    let mut mask = 0;
    let mut vals = Vec::new();
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        if x != y {
            mask |= 1 << i;
            vals.push(y.wrapping_sub(*x));
        }
    }
    (mask, vals)
}

fn apply_fields(fields: &mut [i64], mask: u32, vals: &[i64]) -> Result<(), Gap> {
    // At most 32 fields: `valid` caps the temperatures.
    let in_range = fields.len() >= 32 || mask >> fields.len() == 0;
    if !in_range || mask.count_ones() as usize != vals.len() {
        return Err(Gap);
    }
    let set = (0..fields.len()).filter(|i| mask >> i & 1 == 1);
    for (i, v) in set.zip(vals) {
        fields[i] = fields[i].wrapping_add(*v);
    }
    Ok(())
}

fn rec_delta(idx: usize, a: &[i64], b: &[i64]) -> Option<RecDelta> {
    let (mask, vals) = diff_fields(a, b);
    (mask != 0).then_some(RecDelta {
        idx: idx as u16,
        mask,
        vals,
    })
}

fn scalar_fields(s: &Snapshot) -> Vec<i64> {
    let head = [
        s.uptime_s.into(),
        s.load_milli.into(),
        s.mem_avail_kb.into(),
        s.nss_load_pct.into(),
    ];
    head.into_iter()
        .chain(s.temps.iter().map(|t| t.milli_c.into()))
        .collect()
}

fn radio_fields(r: &Radio) -> [i64; 11] {
    [
        r.band as i64,
        r.channel.into(),
        r.width_mhz.into(),
        r.txpower_mbm.into(),
        r.noise_dbm.into(),
        r.active_ms as i64,
        r.busy_ms as i64,
        r.rx_ms as i64,
        r.tx_ms as i64,
        r.up.into(),
        r.max_txpower_dbm.into(),
    ]
}

/// The variant at index `i` of `all`, the order the fields code them in.
fn variant<T: Copy>(all: &[T], i: i64) -> Result<T, Gap> {
    all.get(usize::try_from(i).map_err(|_| Gap)?)
        .copied()
        .ok_or(Gap)
}

const MODES: [RateMode; 4] = [RateMode::Legacy, RateMode::Ht, RateMode::Vht, RateMode::He];

fn radio_from(phy: &str, f: &[i64; 11]) -> Result<Radio, Gap> {
    let band = variant(&[Band::B24, Band::B5, Band::B6], f[0])?;
    Ok(Radio {
        phy: phy.to_owned(),
        band,
        channel: f[1] as u16,
        width_mhz: f[2] as u16,
        txpower_mbm: f[3] as i32,
        noise_dbm: f[4] as i8,
        active_ms: f[5] as u64,
        busy_ms: f[6] as u64,
        rx_ms: f[7] as u64,
        tx_ms: f[8] as u64,
        up: f[9] != 0,
        max_txpower_dbm: f[10] as i8,
    })
}

fn station_fields(s: &Station) -> [i64; 22] {
    [
        s.bss.into(),
        s.signal.into(),
        s.signal_avg.into(),
        s.rx_bytes as i64,
        s.tx_bytes as i64,
        s.rx_packets as i64,
        s.tx_packets as i64,
        s.tx_retries.into(),
        s.tx_failed.into(),
        s.tx_rate_kbps.into(),
        s.rx_rate_kbps.into(),
        s.tx_mcs.into(),
        s.rx_mcs.into(),
        s.tx_mode as i64,
        s.rx_mode as i64,
        s.tx_nss.into(),
        s.rx_nss.into(),
        s.tx_airtime_us as i64,
        s.rx_airtime_us as i64,
        s.inactive_ms.into(),
        s.connected_s.into(),
        s.vlan.into(),
    ]
}

fn station_from(mac: [u8; 6], f: &[i64; 22]) -> Result<Station, Gap> {
    Ok(Station {
        mac,
        bss: f[0] as u16,
        signal: f[1] as i8,
        signal_avg: f[2] as i8,
        rx_bytes: f[3] as u64,
        tx_bytes: f[4] as u64,
        rx_packets: f[5] as u64,
        tx_packets: f[6] as u64,
        tx_retries: f[7] as u32,
        tx_failed: f[8] as u32,
        tx_rate_kbps: f[9] as u32,
        rx_rate_kbps: f[10] as u32,
        tx_mcs: f[11] as u8,
        rx_mcs: f[12] as u8,
        tx_mode: variant(&MODES, f[13])?,
        rx_mode: variant(&MODES, f[14])?,
        tx_nss: f[15] as u8,
        rx_nss: f[16] as u8,
        tx_airtime_us: f[17] as u64,
        rx_airtime_us: f[18] as u64,
        inactive_ms: f[19] as u32,
        connected_s: f[20] as u32,
        vlan: f[21] as u16,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{
        Band, Bss, PowerLimit, Radio, RateMode, Station, StationAuth, StationCaps, Temp,
    };

    struct Rng(u64);

    impl Rng {
        fn next(&mut self, m: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % m
        }
    }

    fn bsss() -> Vec<Bss> {
        (0..7)
            .map(|i| Bss {
                ifname: format!("wl{i}"),
                bssid: [0x02, 0, 0, 0, 0, i as u8],
                ssid: format!("net{}", i % 3),
                phy: format!("phy{}", i % 3),
                vlan: 10 + i as u16,
            })
            .collect()
    }

    /// 20 stations of three radios and seven BSSs, the measured sample (random
    /// counters, signals and rates) and the same stations 2 s later with three
    /// of them busy.
    fn fixture() -> (Snapshot, Snapshot) {
        let mut rng = Rng(0x1234_5678);
        let r = &mut |m| rng.next(m);
        let bsss = bsss();
        let mut a: Vec<Station> = (0..20)
            .map(|i| {
                let mac = [0x02, 0, 0, r(256) as u8, r(256) as u8, i as u8];
                let bss = r(7) as u16;
                Station {
                    mac,
                    bss,
                    signal: -40 - r(40) as i8,
                    signal_avg: -40 - r(40) as i8,
                    rx_bytes: 10_000_000 + r(5_000_000_000),
                    tx_bytes: 10_000_000 + r(20_000_000_000),
                    rx_packets: 100_000 + r(10_000_000),
                    tx_packets: 100_000 + r(20_000_000),
                    tx_retries: r(50_000) as u32,
                    tx_failed: r(500) as u32,
                    tx_rate_kbps: 72_200 + r(1_100_000) as u32,
                    rx_rate_kbps: 72_200 + r(1_100_000) as u32,
                    tx_mcs: r(12) as u8,
                    rx_mcs: r(12) as u8,
                    tx_mode: [RateMode::Ht, RateMode::Vht, RateMode::He][i % 3],
                    rx_mode: [RateMode::Legacy, RateMode::He][i % 2],
                    tx_nss: (i % 2 + 1) as u8,
                    rx_nss: 0,
                    tx_airtime_us: r(100_000_000_000),
                    rx_airtime_us: r(10_000_000_000),
                    inactive_ms: r(10_000) as u32,
                    connected_s: r(100_000) as u32,
                    vlan: bsss[bss as usize].vlan,
                }
            })
            .collect();
        let mut b: Vec<Station> = a
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let mut t = s.clone();
                let k = if i % 7 == 0 { 1000 } else { 1 };
                t.rx_bytes += r(20_000 * k);
                t.tx_bytes += r(60_000 * k);
                t.rx_packets += r(30 * k);
                t.tx_packets += r(60 * k);
                t.tx_airtime_us += r(5_000 * k);
                t.rx_airtime_us += r(2_000 * k);
                t.inactive_ms = r(2000) as u32;
                t.connected_s += 2;
                if i % 7 == 0 {
                    t.signal += r(3) as i8 - 1;
                    t.tx_retries += r(40) as u32;
                    t.tx_rate_kbps = 72_200 + r(1_100_000) as u32;
                }
                t
            })
            .collect();
        a.sort_by_key(|s| s.mac);
        b.sort_by_key(|s| s.mac);

        let radios = [
            ("phy0", Band::B24, 6, 20),
            ("phy1", Band::B5, 36, 80),
            ("phy2", Band::B6, 37, 160),
        ]
        .iter()
        .map(|&(phy, band, channel, width_mhz)| Radio {
            phy: phy.into(),
            band,
            channel,
            width_mhz,
            txpower_mbm: 2300,
            noise_dbm: -95,
            active_ms: 1_000_000_000 + r(1_000_000),
            busy_ms: 100_000_000 + r(1_000_000),
            rx_ms: 50_000_000 + r(1_000_000),
            tx_ms: 20_000_000 + r(1_000_000),
            up: true,
            max_txpower_dbm: 0,
        })
        .collect::<Vec<_>>();
        let temps = ["cpu", "nss", "phy0"].map(|z| Temp {
            zone: z.into(),
            milli_c: 55_000 + r(5_000) as i32,
        });
        let mut first = Snapshot {
            seq: 100,
            uptime_s: 86_400,
            load_milli: 120,
            mem_avail_kb: 700_000,
            nss_load_pct: 3,
            temps: temps.to_vec(),
            radios,
            bsss,
            stations: a,
            config_sha256: Some([0xab; 32]),
            clock_synced: true,
            power_limits: Vec::new(),
            auth: Vec::new(),
            caps: Vec::new(),
            offload_held: false,
        };
        // Every third station authenticated over 802.1X; every other one
        // said what it supports.
        first.auth = first
            .stations
            .iter()
            .step_by(3)
            .map(|t| (t.mac, auth(&format!("host/pc{}", t.mac[5]))))
            .collect();
        first.caps = first
            .stations
            .iter()
            .step_by(2)
            .map(|t| (t.mac, caps(t.mac[5] % 4)))
            .collect();
        let mut second = first.clone();
        second.seq += 1;
        second.uptime_s += 2;
        second.load_milli = 150;
        second.mem_avail_kb -= 12;
        second.temps[0].milli_c += 250;
        for rd in &mut second.radios {
            rd.active_ms += 2000;
            rd.busy_ms += 300 + r(200);
            rd.rx_ms += 100 + r(100);
            rd.tx_ms += 50 + r(100);
            rd.noise_dbm += r(3) as i8 - 1;
        }
        second.stations = b;
        (first, second)
    }

    fn auth(identity: &str) -> StationAuth {
        StationAuth {
            akm: 0x000f_ac05,
            auth_alg: 0,
            authorized: true,
            identity: identity.into(),
            eap_method: 13,
            reauth_s: 0,
        }
    }

    fn caps(nss: u8) -> StationCaps {
        StationCaps {
            mode: RateMode::He,
            nss,
            mcs: 11,
            width_mhz: 80,
        }
    }

    fn roundtrips(prev: &Snapshot, next: &Snapshot) {
        let d = diff(prev, next).unwrap();
        assert_eq!(&apply(prev, &d).unwrap(), next);
        let wire = postcard::to_stdvec(&d).unwrap();
        let d2: SnapshotDelta = postcard::from_bytes(&wire).unwrap();
        assert_eq!(&apply(prev, &d2).unwrap(), next);
    }

    /// Drops the authentications and capabilities of stations no longer
    /// there, as a collector does.
    fn settle(s: &mut Snapshot) {
        let stations: HashSet<_> = s.stations.iter().map(|t| t.mac).collect();
        s.auth.retain(|(m, _)| stations.contains(m));
        s.caps.retain(|(m, _)| stations.contains(m));
    }

    fn successor(prev: &Snapshot) -> Snapshot {
        let mut next = prev.clone();
        next.seq += 1;
        next
    }

    #[test]
    fn unchanged() {
        let (a, _) = fixture();
        roundtrips(&a, &successor(&a));
    }

    #[test]
    fn counters_moved() {
        let (a, b) = fixture();
        roundtrips(&a, &b);
    }

    #[test]
    fn counter_going_backwards_or_wrapping() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.stations[0].rx_bytes = 5;
        n.stations[1].tx_bytes = u64::MAX;
        n.stations[2].rx_bytes = 0;
        n.radios[0].busy_ms = 1;
        roundtrips(&a, &n);
    }

    #[test]
    fn station_added() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        let mut s = n.stations[3].clone();
        s.mac = [0x02, 0, 0, 0, 0, 0x99];
        n.stations.push(s);
        n.stations.sort_by_key(|s| s.mac);
        roundtrips(&a, &n);
    }

    #[test]
    fn station_removed() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.stations.remove(4);
        n.stations.remove(0);
        settle(&mut n);
        roundtrips(&a, &n);
    }

    #[test]
    fn station_roamed_to_another_bss() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.stations[5].bss = (n.stations[5].bss + 1) % 7;
        n.stations[5].vlan += 1;
        roundtrips(&a, &n);
    }

    #[test]
    fn radio_channel_changed() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.radios[1].channel = 149;
        n.radios[1].up = false;
        n.radios[2].band = Band::B5;
        roundtrips(&a, &n);
    }

    #[test]
    fn rate_mode_changed() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.stations[0].tx_mode = RateMode::Legacy;
        n.stations[0].tx_nss = 0;
        n.stations[1].rx_mode = RateMode::He;
        n.stations[1].rx_nss = 2;
        n.stations[1].rx_mcs = 11;
        roundtrips(&a, &n);
    }

    #[test]
    fn an_unknown_rate_mode_is_a_gap() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.stations[0].tx_mode = RateMode::Legacy;
        let mut d = diff(&a, &n).unwrap();
        // The mode's difference, pushed past the last mode.
        *d.stations[0].vals.last_mut().unwrap() += 10;
        assert_eq!(apply(&a, &d), Err(Gap));
    }

    #[test]
    fn bss_list_changed() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.bsss.pop();
        n.stations.retain(|s| usize::from(s.bss) < n.bsss.len());
        settle(&mut n);
        n.bsss[0].ssid = "other".into();
        roundtrips(&a, &n);
    }

    #[test]
    fn scalars_and_temps_changed() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.uptime_s += 1;
        n.nss_load_pct = 90;
        n.temps[2].milli_c -= 1000;
        roundtrips(&a, &n);
    }

    #[test]
    fn a_shape_change_is_a_key_frame() {
        let (a, _) = fixture();
        assert!(diff(&a, &successor(&a)).is_some());
        let mut n = successor(&a);
        n.temps.pop();
        assert_eq!(diff(&a, &n), None);
        let mut n = successor(&a);
        n.radios.pop();
        assert_eq!(diff(&a, &n), None);
        let mut n = successor(&a);
        n.radios[0].phy = "phy9".into();
        assert_eq!(diff(&a, &n), None);
        for hash in [None, Some([0xcd; 32])] {
            let mut n = successor(&a);
            n.config_sha256 = hash;
            assert_eq!(diff(&a, &n), None);
        }
        let mut n = successor(&a);
        n.clock_synced = false;
        assert_eq!(diff(&a, &n), None);
        let mut n = successor(&a);
        n.offload_held = true;
        assert_eq!(diff(&a, &n), None);
        let mut n = successor(&a);
        n.power_limits.push(PowerLimit {
            band: Band::B5,
            first: 36,
            last: 48,
            dbm: 23,
        });
        assert_eq!(diff(&a, &n), None);
    }

    #[test]
    fn gap_requests_key_frame() {
        let (a, b) = fixture();
        let mut d = diff(&a, &b).unwrap();
        d.base += 1;
        assert_eq!(apply(&a, &d), Err(Gap));
    }

    #[test]
    fn inconsistent_delta_is_a_gap() {
        let (a, b) = fixture();
        let mut d = diff(&a, &b).unwrap();
        d.stations[0].idx = 999;
        assert_eq!(apply(&a, &d), Err(Gap));
        let mut d = diff(&a, &b).unwrap();
        d.stations[0].vals.pop();
        assert_eq!(apply(&a, &d), Err(Gap));
        let mut d = diff(&a, &b).unwrap();
        d.removed.push([9; 6]);
        assert_eq!(apply(&a, &d), Err(Gap));
        let mut d = diff(&a, &b).unwrap();
        d.radios[0].mask = 1 << 31;
        assert_eq!(apply(&a, &d), Err(Gap));
    }

    fn sta(last: u8, bss: u16, rx_bytes: u64) -> Station {
        Station {
            mac: [0x02, 0, 0, 0, 0, last],
            bss,
            signal: -54,
            signal_avg: -57,
            rx_bytes,
            tx_bytes: 20_000,
            rx_packets: 30,
            tx_packets: 40,
            tx_retries: 5,
            tx_failed: 1,
            tx_rate_kbps: 864_700,
            rx_rate_kbps: 72_200,
            tx_mcs: 9,
            rx_mcs: 7,
            tx_mode: RateMode::Legacy,
            rx_mode: RateMode::Legacy,
            tx_nss: 2,
            rx_nss: 1,
            tx_airtime_us: 6_000,
            rx_airtime_us: 7_000,
            inactive_ms: 80,
            connected_s: 90,
            vlan: 10,
        }
    }

    /// Which bit stands for which field, and which number for which variant,
    /// is wire format: whoever has to change this test bumps
    /// [`crate::PROTOCOL`]. Every field moves by its place among the bits,
    /// but the enums, which move to their last variant.
    #[test]
    fn every_field_has_its_bit() {
        let a = snap(1, vec![sta(1, 0, 100)]);
        let (r, s) = (&a.radios[0], &a.stations[0]);
        let radio = Radio {
            phy: r.phy.clone(),
            band: Band::B6,
            channel: r.channel + 1,
            width_mhz: r.width_mhz + 2,
            txpower_mbm: r.txpower_mbm + 3,
            noise_dbm: r.noise_dbm + 4,
            active_ms: r.active_ms + 5,
            busy_ms: r.busy_ms + 6,
            rx_ms: r.rx_ms + 7,
            tx_ms: r.tx_ms + 8,
            up: !r.up,
            max_txpower_dbm: r.max_txpower_dbm + 10,
        };
        let station = Station {
            mac: s.mac,
            bss: s.bss + 1,
            signal: s.signal + 1,
            signal_avg: s.signal_avg + 2,
            rx_bytes: s.rx_bytes + 3,
            tx_bytes: s.tx_bytes + 4,
            rx_packets: s.rx_packets + 5,
            tx_packets: s.tx_packets + 6,
            tx_retries: s.tx_retries + 7,
            tx_failed: s.tx_failed + 8,
            tx_rate_kbps: s.tx_rate_kbps + 9,
            rx_rate_kbps: s.rx_rate_kbps + 10,
            tx_mcs: s.tx_mcs + 11,
            rx_mcs: s.rx_mcs + 12,
            tx_mode: RateMode::He,
            rx_mode: RateMode::He,
            tx_nss: s.tx_nss + 15,
            rx_nss: s.rx_nss + 16,
            tx_airtime_us: s.tx_airtime_us + 17,
            rx_airtime_us: s.rx_airtime_us + 18,
            inactive_ms: s.inactive_ms + 19,
            connected_s: s.connected_s + 20,
            vlan: s.vlan + 21,
        };
        let mut b = Snapshot {
            radios: vec![radio],
            stations: vec![station],
            uptime_s: a.uptime_s + 1,
            load_milli: a.load_milli + 2,
            mem_avail_kb: a.mem_avail_kb + 3,
            nss_load_pct: a.nss_load_pct + 4,
            ..successor(&a)
        };
        for (t, by) in b.temps.iter_mut().zip(5..) {
            t.milli_c += by;
        }
        let d = diff(&a, &b).unwrap();
        assert_eq!(
            (d.scalars.mask, &d.scalars.vals[..]),
            (0x7f, &[1, 2, 3, 4, 5, 6, 7][..])
        );
        let rec = |mask, vals: &[i64]| RecDelta {
            idx: 0,
            mask,
            vals: vals.to_vec(),
        };
        // `up` goes from 1 to 0.
        assert_eq!(d.radios, [rec(0x7ff, &[2, 1, 2, 3, 4, 5, 6, 7, 8, -1, 10])]);
        assert_eq!(
            d.stations,
            [rec(
                0x3f_ffff,
                &[
                    1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 3, 3, 15, 16, 17, 18, 19, 20, 21
                ]
            )]
        );
        roundtrips(&a, &b);
    }

    /// One radio, two BSSs and the given stations.
    fn snap(seq: u64, stations: Vec<Station>) -> Snapshot {
        let (mut s, _) = fixture();
        s.seq = seq;
        s.radios.truncate(1);
        s.bsss.truncate(2);
        s.stations = stations;
        settle(&mut s);
        s
    }

    /// A client roaming between two radios of the AP is listed by both BSSs
    /// for a moment. Such a snapshot goes out as a key frame: a delta would
    /// misalign the two ends' station lists.
    #[test]
    fn a_duplicate_station_is_a_key_frame() {
        let a = snap(1, vec![sta(1, 0, 100), sta(2, 0, 200), sta(3, 0, 300)]);
        let b = snap(
            2,
            vec![sta(1, 0, 100), sta(2, 0, 200), sta(2, 1, 0), sta(3, 0, 300)],
        );
        let c = snap(
            3,
            vec![
                sta(1, 0, 100),
                sta(2, 0, 200),
                sta(2, 1, 10),
                sta(3, 0, 300),
            ],
        );
        assert_eq!(diff(&a, &b), None);
        assert_eq!(diff(&b, &c), None);
        assert!(!valid(&b));
        // A controller holding such a base cannot apply to it.
        let d = SnapshotDelta {
            seq: 3,
            base: 2,
            scalars: FieldDelta::default(),
            radios: Vec::new(),
            stations: Vec::new(),
            removed: Vec::new(),
            added: Vec::new(),
            bsss: None,
            auth: Vec::new(),
            caps: Vec::new(),
        };
        assert_eq!(apply(&b, &d), Err(Gap));
    }

    #[test]
    fn unsorted_stations_are_a_key_frame() {
        let a = snap(1, vec![sta(2, 0, 200), sta(1, 0, 100)]);
        let b = snap(2, vec![sta(2, 0, 210), sta(1, 0, 110)]);
        assert_eq!(diff(&a, &b), None);
        let sorted = snap(1, vec![sta(1, 0, 100), sta(2, 0, 200)]);
        assert_eq!(diff(&sorted, &b), None);
        assert_eq!(diff(&b, &sorted), None);
    }

    #[test]
    fn a_station_past_the_bss_list_is_a_gap() {
        let a = snap(1, vec![sta(1, 0, 0)]);
        let mut d = diff(&a, &snap(2, vec![sta(1, 0, 0), sta(9, 1, 0)])).unwrap();
        d.added[0].bss = 7;
        assert_eq!(apply(&a, &d), Err(Gap));
        assert_eq!(diff(&a, &snap(2, vec![sta(1, 2, 0)])), None);
    }

    /// A base of more temperatures than a mask can address (from a hostile or
    /// broken key frame) is a gap, not a shift overflow.
    #[test]
    fn too_many_temperatures_are_a_gap() {
        let mut a = snap(1, Vec::new());
        a.temps = (0..40)
            .map(|i| Temp {
                zone: format!("z{i}"),
                milli_c: 0,
            })
            .collect();
        let d = SnapshotDelta {
            seq: 2,
            base: 1,
            scalars: FieldDelta {
                mask: 1,
                vals: vec![1],
            },
            radios: Vec::new(),
            stations: Vec::new(),
            removed: Vec::new(),
            added: Vec::new(),
            bsss: None,
            auth: Vec::new(),
            caps: Vec::new(),
        };
        assert_eq!(apply(&a, &d), Err(Gap));
        assert_eq!(diff(&a, &successor(&a)), None);
    }

    /// Lists past the caps are refused, so a hostile peer cannot make every
    /// delta cost what a megabyte of records costs.
    #[test]
    fn lists_past_their_caps_are_not_valid() {
        let many: Vec<Station> = (0..=MAX_STATIONS as u16)
            .map(|i| Station {
                mac: [0x02, 0, 0, 0, (i >> 8) as u8, i as u8],
                ..sta(0, 0, 0)
            })
            .collect();
        assert!(valid(&snap(1, many[..MAX_STATIONS].to_vec())));
        assert!(!valid(&snap(1, many)));
        let mut s = snap(1, Vec::new());
        s.bsss = (0..=MAX_BSSS)
            .map(|i| Bss {
                ifname: format!("wl{i}"),
                ..s.bsss[0].clone()
            })
            .collect();
        assert!(valid(&Snapshot {
            bsss: s.bsss[..MAX_BSSS].to_vec(),
            ..s.clone()
        }));
        assert!(!valid(&s));
        let mut s = snap(1, Vec::new());
        s.radios = (0..=MAX_RADIOS)
            .map(|i| Radio {
                phy: format!("phy{i}"),
                ..s.radios[0].clone()
            })
            .collect();
        assert!(valid(&Snapshot {
            radios: s.radios[..MAX_RADIOS].to_vec(),
            ..s.clone()
        }));
        assert!(!valid(&s));
    }

    /// Each name becomes a Prometheus label set, and a series written twice
    /// fails the whole scrape.
    #[test]
    fn duplicate_names_are_not_valid() {
        let (a, _) = fixture();
        assert!(valid(&a));
        let mut s = a.clone();
        s.radios[1].phy = s.radios[0].phy.clone();
        assert!(!valid(&s));
        let mut s = a.clone();
        s.bsss[3].ifname = s.bsss[0].ifname.clone();
        assert!(!valid(&s));
        let mut s = a.clone();
        s.temps[2].zone = s.temps[1].zone.clone();
        assert!(!valid(&s));
        // A duplicate name is a key frame, never a delta.
        assert_eq!(diff(&s, &successor(&s)), None);
    }

    /// Counters at and past 2^63 survive the i64 differences.
    #[test]
    fn counters_above_i63_round_trip() {
        let mut a = snap(1, vec![sta(1, 0, (1 << 63) - 1)]);
        a.radios[0].active_ms = u64::MAX - 1;
        let mut b = snap(2, vec![sta(1, 0, 1 << 63)]);
        b.radios[0].active_ms = 3;
        b.stations[0].tx_bytes = u64::MAX;
        b.stations[0].tx_retries = u32::MAX;
        roundtrips(&a, &b);
        let mut c = successor(&b);
        c.stations[0].tx_retries = 0;
        c.stations[0].signal = i8::MIN;
        roundtrips(&b, &c);
    }

    /// A station leaving and another joining in one tick, one reassociating
    /// on another BSS, and the BSS list reordered.
    #[test]
    fn readd_and_bss_change_round_trip() {
        let a = snap(1, vec![sta(1, 0, 5), sta(2, 1, 6)]);
        let mut b = snap(2, vec![sta(1, 1, 0), sta(3, 0, 1)]);
        b.bsss.reverse();
        roundtrips(&a, &b);
    }

    /// A station that associates is added with its authentication; one
    /// that hostapd authorizes since, or that roams in by FT, has its entry
    /// upserted; one that leaves takes its entry along.
    #[test]
    fn authentications_round_trip() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        let (unauthorized, roamed, gone) = (a.auth[0].0, a.auth[1].0, a.auth[2].0);
        let mut s = n.stations[3].clone();
        s.mac = [0x02, 0, 0, 0, 0, 0x99];
        n.stations.push(s);
        n.stations.sort_by_key(|s| s.mac);
        n.auth
            .push(([0x02, 0, 0, 0, 0, 0x99], auth("anonymous@example.org")));
        n.auth.sort_by_key(|(m, _)| *m);
        for (mac, a) in &mut n.auth {
            a.authorized &= *mac != unauthorized;
            if *mac == roamed {
                a.auth_alg = 2;
            }
        }
        n.stations.retain(|t| t.mac != gone);
        settle(&mut n);
        let d = diff(&a, &n).unwrap();
        assert_eq!(d.auth.len(), 3, "the new and the two changed only");
        roundtrips(&a, &n);
        // Unchanged, nothing travels.
        assert!(diff(&n, &successor(&n)).unwrap().auth.is_empty());
    }

    /// An authentication dropped while its station stays is no change a
    /// delta can carry.
    #[test]
    fn an_authentication_lost_by_a_staying_station_is_a_key_frame() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        n.auth.remove(0);
        assert_eq!(diff(&a, &n), None);
    }

    #[test]
    fn invalid_authentications_are_refused() {
        let (a, _) = fixture();
        assert!(valid(&a));
        let mut s = a.clone();
        s.auth.reverse();
        assert!(!valid(&s));
        let mut s = a.clone();
        s.auth.push(([0xff; 6], auth("x")));
        assert!(!valid(&s), "not a station's");
        let mut s = a.clone();
        s.auth[0].1.identity = "x".repeat(IDENTITY_MAX + 1);
        assert!(!valid(&s));
        // A delta that names a client that is no station is a gap.
        let mut d = diff(&a, &successor(&a)).unwrap();
        d.auth.push(([0xff; 6], auth("x")));
        assert_eq!(apply(&a, &d), Err(Gap));
    }

    /// Capabilities travel as authentications do: a new station's and a
    /// changed one's whole, a leaving station's with it, a lost one while
    /// its station stays only in a key frame, and none that is no
    /// station's.
    #[test]
    fn capabilities_round_trip() {
        let (a, _) = fixture();
        let mut n = successor(&a);
        let (changed, gone) = (a.caps[0].0, a.caps[1].0);
        let mut s = n.stations[3].clone();
        s.mac = [0x02, 0, 0, 0, 0, 0x99];
        n.stations.push(s);
        n.stations.sort_by_key(|s| s.mac);
        n.caps.push(([0x02, 0, 0, 0, 0, 0x99], caps(1)));
        n.caps.sort_by_key(|(m, _)| *m);
        for (mac, c) in &mut n.caps {
            if *mac == changed {
                c.width_mhz = 160;
            }
        }
        n.stations.retain(|t| t.mac != gone);
        settle(&mut n);
        let d = diff(&a, &n).unwrap();
        assert_eq!(d.caps.len(), 2, "the new and the changed only");
        roundtrips(&a, &n);
        assert!(diff(&n, &successor(&n)).unwrap().caps.is_empty());

        let mut lost = successor(&a);
        lost.caps.remove(0);
        assert_eq!(diff(&a, &lost), None);

        let mut s = a.clone();
        s.caps.reverse();
        assert!(!valid(&s));
        let mut s = a.clone();
        s.caps.push(([0xff; 6], caps(1)));
        assert!(!valid(&s), "not a station's");
        let mut d = diff(&a, &successor(&a)).unwrap();
        d.caps.push(([0xff; 6], caps(1)));
        assert_eq!(apply(&a, &d), Err(Gap));
    }

    fn wire_len(v: &impl serde::Serialize) -> usize {
        postcard::to_stdvec(v).unwrap().len()
    }

    /// The 20 stations alone keep to the measured prototype's budget (1125 B
    /// full, 426 B delta); the BSS list, radios, temperatures and each
    /// station's VLAN and rate modes come on top. The modes cost a key frame 4 B per
    /// station and a delta nothing while they hold; so do the
    /// authentications, about 24 B each in a key frame, and the
    /// capabilities, 11 B each.
    #[test]
    fn delta_is_small() {
        let (a, b) = fixture();
        let d = diff(&a, &b).unwrap();
        assert!(
            wire_len(&d.stations) <= 450,
            "station deltas {} B",
            wire_len(&d.stations)
        );
        assert!(
            wire_len(&a.stations) <= 1200,
            "stations {} B",
            wire_len(&a.stations)
        );
        assert!(wire_len(&d) <= 500, "delta {} B", wire_len(&d));
        assert!(wire_len(&a) <= 1800, "full {} B", wire_len(&a));
    }

    #[test]
    fn unchanged_is_tiny() {
        let (a, _) = fixture();
        let n = successor(&a);
        let size = postcard::to_stdvec(&diff(&a, &n).unwrap()).unwrap().len();
        assert!(size <= 16, "{size} B");
    }
}
