//! The replay's 802.11k measurements, as an AP's agent reports a client's
//! answers: a beacon report of every BSS of both APs whose radio is up,
//! heard a little weaker on another band and much weaker from the other
//! AP, and two networks of the neighbours'; a link report from the signal
//! the AP hears the client at. The answer takes as long as a laptop's
//! does. The thermostat advertises no measurement, so hostapd sends it
//! none.

use u6e_proto::msg::{BeaconMode, BeaconReport, HeardBss, LinkReport, Measure, MeasureReport};

/// The neighbours' networks: BSSID, operating class, channel, signal.
const NEIGHBORS: [([u8; 6], u8, u8, f64, &str); 2] = [
    ([0x02, 0, 0, 0x0b, 0, 1], 81, 6, -78.0, "neighbor-1"),
    ([0x02, 0, 0, 0x0b, 0, 2], 128, 44, -84.0, "neighbor-2"),
];

/// Seconds after the request that the client's report comes.
pub fn delay(m: Measure) -> f64 {
    match m {
        Measure::Beacon(BeaconMode::Active) => 4.3,
        Measure::Beacon(BeaconMode::Passive) => 8.2,
        Measure::Beacon(BeaconMode::Table) | Measure::Link => 0.1,
    }
}

/// The agent's answer to `m` of a client on `iface`, `capable` of it or
/// not: whether hostapd sent it, and the detail.
pub fn answer(capable: bool, m: Measure, iface: &str) -> (bool, String) {
    let what = m.name();
    if !capable {
        let why = format!(
            "{iface}: not sent (FAIL): the client does not advertise {what} reports, or is not \
             authorized"
        );
        return (false, why);
    }
    let acked = if matches!(m, Measure::Beacon(_)) {
        ", acknowledged"
    } else {
        ""
    };
    (true, format!("{iface}: {what} request 1 sent{acked}"))
}

/// The RCPI of a signal in dBm.
fn rcpi(dbm: f64) -> u8 {
    ((dbm + 110.0) * 2.0).round().clamp(0.0, 220.0) as u8
}

/// A BSS heard at `dbm`.
pub fn heard(bssid: [u8; 6], op_class: u8, channel: u8, dbm: f64, ssid: &str) -> HeardBss {
    HeardBss {
        bssid,
        op_class,
        channel,
        rcpi: rcpi(dbm),
        rsni: 255,
        ssid: Some(ssid.into()),
    }
}

/// The report of `m`: `ours`, the site's BSSs the client hears, and the
/// neighbours'; or how the client heard its AP at `signal`.
pub fn report(m: Measure, mut ours: Vec<HeardBss>, signal: f64) -> MeasureReport {
    match m {
        Measure::Beacon(mode) => {
            ours.extend(
                NEIGHBORS.map(|(bssid, class, channel, dbm, ssid)| {
                    heard(bssid, class, channel, dbm, ssid)
                }),
            );
            MeasureReport::Beacon(BeaconReport {
                mode,
                heard: ours,
                more: 0,
                unreadable: 0,
                declined: 0,
                last: true,
            })
        }
        Measure::Link => MeasureReport::Link(LinkReport {
            tx_power_dbm: 15,
            link_margin_db: (signal + 82.0).round() as i8,
            rcpi: rcpi(signal + 2.0),
            rsni: 255,
        }),
    }
}
