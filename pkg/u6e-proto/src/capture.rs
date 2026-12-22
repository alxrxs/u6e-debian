//! The AP's own socket between the agent and its capture helper
//! (`u6e-capture`), which only the agent's group may open: the agent sends
//! one [`crate::msg::CaptureRequest`] frame and reads back the
//! [`crate::msg::AgentMsg::Capture`] and
//! [`crate::msg::AgentMsg::CaptureChunk`] frames it forwards. Shutting its
//! writing side down stops the capture (its last frames still come);
//! closing the connection ends it at once. Both ends ship in one image, so
//! this is no part of [`crate::PROTOCOL`].

/// Where the helper listens.
pub const SOCKET: &str = "/run/u6e-capture/sock";

/// Why a capture ended, as the helper's last state gives it, when it ended
/// as captures do; any other reason says what went wrong.
pub const STOPPED: &str = "stopped";
pub const TIME_UP: &str = "its time is up";
pub const FULL: &str = "its size limit is reached";

/// Whether a capture that ended for `reason` ended as captures do.
pub fn ended_well(reason: &str) -> bool {
    [STOPPED, TIME_UP, FULL].contains(&reason)
}

/// What a capture changed, written before it changes anything and removed
/// once it is put back: while it exists the NSS offload is held back.
pub const RESTORE: &str = "/run/u6e-capture/restore";
