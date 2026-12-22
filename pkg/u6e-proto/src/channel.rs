//! The 20 MHz channels of the three bands and the blocks they make, by the
//! channel numbers of IEEE Std 802.11: what the controller plans by and an
//! access point checks a channel switch by.

use crate::msg::Band;

/// The widths a radio runs, MHz.
pub const WIDTHS: [u16; 4] = [20, 40, 80, 160];

/// Whether `ch` is a 20 MHz channel of `band`.
pub fn exists(band: Band, ch: u16) -> bool {
    match band {
        Band::B24 => (1..=13).contains(&ch),
        Band::B5 => {
            (ch.is_multiple_of(4) && ((36..=64).contains(&ch) || (100..=144).contains(&ch)))
                || (ch % 4 == 1 && (149..=177).contains(&ch))
        }
        Band::B6 => ch % 4 == 1 && (1..=233).contains(&ch),
    }
}

/// The centre frequency of a 20 MHz channel, MHz.
pub fn mhz(band: Band, ch: u16) -> u32 {
    let ch = u32::from(ch);
    match band {
        Band::B24 => 2407 + 5 * ch,
        Band::B5 => 5000 + 5 * ch,
        Band::B6 => 5950 + 5 * ch,
    }
}

/// The 20 MHz channels of the block of `width` MHz that holds `primary`,
/// lowest first, or `None` when there is no such block. 2.4 GHz has only 20
/// MHz blocks here: its 40 MHz channels overlap every other one.
pub fn block(band: Band, primary: u16, width: u16) -> Option<Vec<u16>> {
    if !exists(band, primary) || !WIDTHS.contains(&width) {
        return None;
    }
    let n = width / 20;
    let base = match band {
        Band::B24 if width == 20 => return Some(vec![primary]),
        Band::B24 => return None,
        Band::B5 if primary < 100 => 36,
        Band::B5 if primary < 149 => 100,
        Band::B5 => 149,
        Band::B6 => 1,
    };
    let start = base + (primary - base) / 4 / n * n * 4;
    let chans: Vec<u16> = (0..n).map(|i| start + 4 * i).collect();
    chans.iter().all(|&c| exists(band, c)).then_some(chans)
}

/// The channel number at the centre of a block (hostapd's
/// `*_oper_centr_freq_seg0_idx`).
pub fn centre(chans: &[u16]) -> u16 {
    (chans[0] + chans[chans.len() - 1]) / 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_follow_the_channel_plan() {
        assert_eq!(block(Band::B5, 44, 40), Some(vec![44, 48]));
        assert_eq!(block(Band::B5, 44, 80), Some(vec![36, 40, 44, 48]));
        assert_eq!(block(Band::B5, 153, 80), Some(vec![149, 153, 157, 161]));
        assert_eq!(block(Band::B5, 132, 80), Some(vec![132, 136, 140, 144]));
        assert_eq!(block(Band::B5, 165, 160).map(|b| b.len()), Some(8));
        // 132-160 is no block: 148 is no channel.
        assert_eq!(block(Band::B5, 132, 160), None);
        assert_eq!(block(Band::B5, 37, 20), None);
        assert_eq!(block(Band::B6, 37, 160).map(|b| centre(&b)), Some(47));
        assert_eq!(block(Band::B6, 85, 160).map(|b| centre(&b)), Some(79));
        assert_eq!(block(Band::B24, 13, 20), Some(vec![13]));
        assert_eq!(block(Band::B24, 1, 40), None);
        assert_eq!(block(Band::B24, 14, 20), None);
        assert_eq!(
            [(Band::B24, 13), (Band::B5, 165), (Band::B6, 233)].map(|(b, c)| mhz(b, c)),
            [2472, 5825, 7115]
        );
    }
}
