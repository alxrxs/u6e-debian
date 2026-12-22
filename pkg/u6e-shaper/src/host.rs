//! What the shaper does to the AP, behind one trait the tests fake: `tc` and
//! `nft` run by argument vector (never a shell), ECM's deceleration, and the
//! AP's netdevs as sysfs lists them.

use std::path::PathBuf;

use u6e_proto::shaper::Netdev;
use u6e_proto::{cmd, ecm, netdev, nft};

/// Why an AP is given no shaper tree, and so no limit: one hung while it was
/// given a limit on trees of this shape, and why is not known (README,
/// "Known issue"). To be `None` only once it is.
const HELD_OFF: Option<&str> =
    Some("rate limits are held off: the NSS shaper can hang the access point");

pub trait Host {
    /// Why no shaper tree may be built, if none may.
    fn held_off(&self) -> Option<&'static str>;
    /// Runs `tc` with `args`, one space between each two (no name it is given
    /// has one): what it printed, or the first line of its complaint.
    fn tc(&mut self, args: &str) -> Result<String, String>;
    /// Runs the nftables script `script` as one transaction.
    fn nft(&mut self, script: &str) -> Result<(), String>;
    /// Writes `what` to ECM's deceleration file `file`.
    fn decelerate(&mut self, file: &str, what: &str) -> Result<(), String>;
    /// The AP's netdevs now.
    fn netdevs(&mut self) -> Vec<Netdev>;
}

/// The AP.
pub struct System {
    pub tc: PathBuf,
    pub nft: PathBuf,
    pub net: PathBuf,
}

impl Default for System {
    fn default() -> Self {
        System {
            tc: cmd::TC.into(),
            nft: cmd::NFT.into(),
            net: "/sys/class/net".into(),
        }
    }
}

impl Host for System {
    fn held_off(&self) -> Option<&'static str> {
        HELD_OFF
    }

    fn tc(&mut self, args: &str) -> Result<String, String> {
        cmd::run(&self.tc, &args.split(' ').collect::<Vec<_>>(), "")
    }

    fn nft(&mut self, script: &str) -> Result<(), String> {
        nft::run(&self.nft, script)
    }

    fn decelerate(&mut self, file: &str, what: &str) -> Result<(), String> {
        ecm::decelerate(file, what)
    }

    fn netdevs(&mut self) -> Vec<Netdev> {
        netdev::list(&self.net, |_| true)
    }
}
