//! Asking a client to move to another BSS (an 802.11v BSS Transition
//! Management Request): whether it may be asked, by what it said when it
//! associated, and the request. Every steer goes through [`Client`], an
//! operator's (`command`) and the one before a Wi-Fi restart (`apply`).

use u6e_proto::mac;
use u6e_proto::msg::Band;

use crate::neighbors::Element;
use crate::stainfo::Answer;

/// TBTTs for which a steer's candidate list stays valid, and a forced
/// steer's client has before hostapd disassociates it: ~10 s at the default
/// beacon interval, time for a few scans and a reassociation. hostapd's
/// default validity, 1 TBTT, expires before a client's scan ends.
const STEER_TBTT: u16 = 100;
/// The seconds an Agile Multiband client that a steer forces off its BSS keeps
/// from coming back to it, from the request on: past the disassociation, with
/// time to join the target.
const RETRY_DELAY_S: u16 = 30;
/// The most candidates a request names: as many channels as a client can
/// look for before it is disassociated.
const CANDIDATES_MAX: usize = 8;

/// An associated client, and what it said about being steered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    mac: [u8; 6],
    /// It takes BSS Transition Management Requests.
    btm: bool,
    /// It is a Wi-Fi Agile Multiband client.
    mbo: bool,
    /// The channels it reported as ones it cannot operate on, each with its
    /// global operating class.
    non_operable: Vec<(u8, u8)>,
}

impl Client {
    /// The client `mac` by hostapd's answer to `STA`; `None` for an answer
    /// that is not about it.
    pub fn read(answer: &str, mac: [u8; 6]) -> Option<Self> {
        let a = Answer::read(answer, mac)?;
        // Extended Capabilities bit 19 (IEEE Std 802.11-2024, 9.4.2.25).
        let ext = a.bytes("ext_capab").unwrap_or_default();
        let btm = ext.get(2).is_some_and(|b| b & 0x08 != 0);
        // hostapd prints this of an MBO client alone: every one gives its
        // cellular capability when it associates (Agile Multiband 3.3).
        let mbo = a.get("mbo_cell_capa").is_some();
        let non_operable = (0..)
            .map_while(|i| a.get(&format!("non_pref_chan[{i}]")))
            .filter_map(non_operable)
            .flatten()
            .collect();
        Some(Client {
            mac,
            btm,
            mbo,
            non_operable,
        })
    }

    /// The request to move to one of `to`, the client's choice, or why it may
    /// not be asked.
    ///
    /// It names those of `to` the client can operate on as the candidates, all
    /// most preferred (their BSS Transition Candidate Preference subelement,
    /// 255), every other BSS excluded (abridged). No disassociation is
    /// imminent, so a client that declines stays, unless `force`: then hostapd
    /// disassociates it after [`STEER_TBTT`]. An MBO client is owed a
    /// transition reason, and with a disassociation the time it stays away
    /// (Agile Multiband 3.5.2). The reason is 0, unspecified: the agent is not
    /// told the operator's.
    pub fn request(&self, to: &[Element], force: bool) -> Result<String, String> {
        // An AP shall not send one unasked to any other (IEEE Std
        // 802.11-2024, 11.21.7.3).
        if !self.btm {
            return Err("the client does not support BSS transition management".into());
        }
        // Nor steer an MBO client to a channel it cannot operate on (Agile
        // Multiband 3.2).
        let can = |to: &&Element| !self.non_operable.iter().any(|&(c, ch)| covers(c, ch, to));
        let candidates: String = to
            .iter()
            .filter(can)
            .take(CANDIDATES_MAX)
            .map(|to| {
                format!(
                    " neighbor={},0x{:08x},{},{},{},0301ff",
                    mac::format(to.bssid),
                    to.bssid_info,
                    to.op_class,
                    to.channel,
                    to.phy_type,
                )
            })
            .collect();
        if candidates.is_empty() {
            return Err(to.first().map_or_else(
                || "there is no other BSS to move to".into(),
                |to| {
                    format!(
                        "the client reported that it cannot operate on channel {} \
                         (operating class {})",
                        to.channel, to.op_class
                    )
                },
            ));
        }
        let mut more = String::new();
        if force {
            more += &format!(" disassoc_imminent=1 disassoc_timer={STEER_TBTT}");
        }
        if self.mbo {
            more += &format!(" mbo=0:{}", if force { RETRY_DELAY_S } else { 0 });
        }
        Ok(format!(
            "BSS_TM_REQ {}{candidates} pref=1 abridged=1 valid_int={STEER_TBTT}{more}",
            mac::format(self.mac),
        ))
    }
}

/// The channels of a client's non-preferred channel report, as hostapd prints
/// it (`<operating class>:<preference>:<reason>:<channel>,...`), each with the
/// class, if it is one of channels it cannot operate on: of preference 0.
/// Any other preference only ranks them.
fn non_operable(report: &str) -> Option<Vec<(u8, u8)>> {
    let mut fields = report.split(':');
    let class = fields.next()?.parse().ok()?;
    if fields.next()? != "0" {
        return None;
    }
    let channels = fields.nth(1)?.split(',').filter_map(|c| c.parse().ok());
    Some(channels.map(|c| (class, c)).collect())
}

/// Whether `channel` of the operating class `class` is the one `to` is on. A
/// 20 MHz class is compared by the target's primary channel whatever its
/// width; a wider one with a target of that class, where some classes list the
/// channel by its centre, not its primary (IEEE Std 802.11-2024, Table E-4).
fn covers(class: u8, channel: u8, to: &Element) -> bool {
    let only_20_mhz = matches!(class, 81 | 82 | 115 | 118 | 121 | 124 | 125 | 131 | 136);
    // How far a primary channel can be from the centre listed.
    let reach = match class {
        132 => 2,
        128 | 133 => 6,
        129 | 134 => 14,
        _ => 0,
    };
    let comparable =
        class == to.op_class || only_20_mhz && Band::of_class(class) == Band::of_class(to.op_class);
    comparable && channel.abs_diff(to.channel) <= reach
}

#[cfg(test)]
mod tests {
    use super::*;

    const STA: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

    /// The client of an answer with these lines.
    fn client(lines: &str) -> Client {
        let answer = format!("02:00:00:00:00:01\nflags=[AUTH][ASSOC][AUTHORIZED]\n{lines}");
        Client::read(&answer, STA).unwrap()
    }

    /// A BSS on channel 149, 80 MHz.
    fn target() -> Element {
        Element::parse("02000000000aff5c000080950e0603029b00").unwrap()
    }

    /// Bit 19 of the Extended Capabilities, and nothing else, says that a
    /// client may be asked, politely or by force; without the element it
    /// did not say so.
    #[test]
    fn only_a_client_that_supports_bss_transition_is_asked() {
        for (lines, asked) in [
            ("ext_capab=000008\n", true),
            ("ext_capab=0400080000400040000010\n", true),
            ("ext_capab=fffff7ffffffffff\n", false),
            ("ext_capab=0000000001\n", false),
            ("ext_capab=0400\n", false),
            ("ext_capab=\n", false),
            ("ext_capab=xx\n", false),
            ("", false),
        ] {
            for force in [false, true] {
                let got = client(lines).request(&[target()], force);
                assert_eq!(got.is_ok(), asked, "{lines:?}: {got:?}");
            }
        }
        assert_eq!(
            client("").request(&[target()], false).unwrap_err(),
            "the client does not support BSS transition management"
        );
        assert_eq!(Client::read("FAIL\n", STA), None);
    }

    /// An MBO client gets a transition reason, and when it is forced a time to
    /// stay away that outlasts its association; any other client, neither.
    #[test]
    fn an_mbo_client_gets_the_attributes_it_is_owed() {
        let mbo = |lines: &str, force| {
            let req = client(lines).request(&[target()], force).unwrap();
            let attrs = req.split(' ').find_map(|w| w.strip_prefix("mbo="))?;
            let (reason, delay) = attrs.split_once(':')?;
            Some((reason.to_owned(), delay.parse::<u32>().unwrap()))
        };
        // Whatever its cellular capability is.
        for capa in 1..=3 {
            let lines = format!("mbo_cell_capa={capa}\next_capab=000008\n");
            // hostapd refuses a delay without a disassociation.
            assert_eq!(mbo(&lines, false), Some(("0".into(), 0)));
            let (reason, delay) = mbo(&lines, true).unwrap();
            assert_eq!(reason, "0");
            assert!(delay * 1000 > u32::from(STEER_TBTT) * 1024 / 10, "{delay}");
        }
        for force in [false, true] {
            assert_eq!(mbo("ext_capab=000008\n", force), None);
        }
    }

    /// Of several targets the client may take any it can operate on.
    #[test]
    fn a_request_names_every_target_the_client_can_take() {
        let on = |last, channel| Element {
            bssid: [2, 0, 0, 0, 0, last],
            channel,
            ..target()
        };
        let c = client("ext_capab=000008\nnon_pref_chan[0]=125:0:0:149\n");
        let named = |to: &[Element]| -> Vec<String> {
            let req = c.request(to, true).unwrap();
            let words = req.split(' ').filter_map(|w| w.strip_prefix("neighbor="));
            words.map(|w| w[..17].to_owned()).collect()
        };
        assert_eq!(
            named(&[on(1, 36), on(2, 149), on(3, 157)]),
            ["02:00:00:00:00:01", "02:00:00:00:00:03"]
        );
        assert_eq!(named(&vec![on(1, 36); 30]).len(), CANDIDATES_MAX);
        assert_eq!(
            c.request(&[], true).unwrap_err(),
            "there is no other BSS to move to"
        );
    }

    /// A target on a channel the client reported with preference 0 is
    /// refused, forced or not; one it only ranked low, or did not list, is
    /// not.
    #[test]
    fn a_client_is_not_steered_to_a_channel_it_cannot_operate_on() {
        let on = |op_class, channel| Element {
            op_class,
            channel,
            ..target()
        };
        let refused = |reports: &[&str], to: &Element| {
            let mut lines = String::from("mbo_cell_capa=1\n");
            for (i, r) in reports.iter().enumerate() {
                lines += &format!("non_pref_chan[{i}]={r}\n");
            }
            let c = client(&(lines + "ext_capab=000008\n"));
            let got =
                [false, true].map(|force| c.request(std::slice::from_ref(to), force).is_err());
            assert_eq!(got[0], got[1], "{reports:?}");
            got[0]
        };
        // (report, class and primary channel of the target, refused)
        for (report, (class, channel), no) in [
            // The primary channel, by its 20 MHz class.
            ("125:0:0:149", (128, 149), true),
            ("124:0:0:149,153", (128, 153), true),
            ("125:0:0:153,157", (128, 149), false),
            ("81:0:3:1,6,11", (81, 6), true),
            ("81:0:3:1,6", (83, 6), true),
            // The same number in another band is another channel.
            ("131:0:0:149", (128, 149), false),
            ("81:0:0:5", (133, 5), false),
            // A wide channel, by its centre.
            ("128:0:0:155", (128, 149), true),
            ("128:0:0:155", (128, 161), true),
            ("128:0:0:138", (128, 149), false),
            ("134:0:0:47", (134, 33), true),
            ("134:0:0:47", (134, 61), true),
            ("134:0:0:15", (134, 33), false),
            ("133:0:0:39", (133, 37), true),
            ("132:0:0:35", (132, 37), true),
            ("132:0:0:35", (132, 41), false),
            // A width it cannot use is no word on a narrower one.
            ("129:0:0:50", (128, 36), false),
            // Ranked, not ruled out.
            ("125:1:0:149", (128, 149), false),
            ("128:255:2:155", (128, 149), false),
            // What does not read rules nothing out.
            ("125:0:0:", (128, 149), false),
            ("125:0", (128, 149), false),
            ("x:0:0:149", (128, 149), false),
        ] {
            let got = refused(&[report], &on(class, channel));
            assert_eq!(got, no, "{report} and {class}:{channel}");
        }
        assert!(!refused(&[], &target()));
        // Any of several reports.
        assert!(refused(&["81:1:0:1", "125:0:0:149"], &target()));
        let c = client("ext_capab=000008\nnon_pref_chan[0]=125:0:0:149\n");
        assert_eq!(
            c.request(&[target()], false).unwrap_err(),
            "the client reported that it cannot operate on channel 149 (operating class 128)"
        );
    }
}
