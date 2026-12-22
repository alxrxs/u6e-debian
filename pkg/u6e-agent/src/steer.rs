//! Asking a client to move to another BSS (an 802.11v BSS Transition
//! Management Request): whether it may be asked, by what it said when it
//! associated, and the request. Every steer goes through [`Client`], an
//! operator's (`command`) and the one before a Wi-Fi restart (`apply`).

use u6e_proto::mac;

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

/// An associated client, and what it said about being steered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    mac: [u8; 6],
    /// It takes BSS Transition Management Requests.
    btm: bool,
    /// It is a Wi-Fi Agile Multiband client.
    mbo: bool,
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
        Some(Client { mac, btm, mbo })
    }

    /// The request to move to `to`, or why the client may not be asked.
    ///
    /// It names `to` as the one candidate, most preferred (its BSS Transition
    /// Candidate Preference subelement, 255), every other BSS excluded
    /// (abridged). No disassociation is imminent, so a client that declines
    /// stays, unless `force`: then hostapd disassociates it after
    /// [`STEER_TBTT`]. An MBO client is owed a transition reason, and with a
    /// disassociation the time it stays away (Agile Multiband 3.5.2). The
    /// reason is 0, unspecified: the agent is not told the operator's.
    pub fn request(&self, to: &Element, force: bool) -> Result<String, String> {
        // An AP shall not send one unasked to any other (IEEE Std
        // 802.11-2024, 11.21.7.3).
        if !self.btm {
            return Err("the client does not support BSS transition management".into());
        }
        let mut more = String::new();
        if force {
            more += &format!(" disassoc_imminent=1 disassoc_timer={STEER_TBTT}");
        }
        if self.mbo {
            more += &format!(" mbo=0:{}", if force { RETRY_DELAY_S } else { 0 });
        }
        Ok(format!(
            "BSS_TM_REQ {} neighbor={},0x{:08x},{},{},{},0301ff pref=1 abridged=1 \
             valid_int={STEER_TBTT}{more}",
            mac::format(self.mac),
            mac::format(to.bssid),
            to.bssid_info,
            to.op_class,
            to.channel,
            to.phy_type,
        ))
    }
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
                let got = client(lines).request(&target(), force);
                assert_eq!(got.is_ok(), asked, "{lines:?}: {got:?}");
            }
        }
        assert_eq!(
            client("").request(&target(), false).unwrap_err(),
            "the client does not support BSS transition management"
        );
        assert_eq!(Client::read("FAIL\n", STA), None);
    }

    /// An MBO client gets a transition reason, and when it is forced a time to
    /// stay away that outlasts its association; any other client, neither.
    #[test]
    fn an_mbo_client_gets_the_attributes_it_is_owed() {
        let mbo = |lines: &str, force| {
            let req = client(lines).request(&target(), force).unwrap();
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
}
