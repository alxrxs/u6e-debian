//! The wire protocol of the access point agent and the controller: the
//! messages (`msg`), the delta coding that keeps a 2 s snapshot of 20 clients
//! near 400 B (`delta`), the length-prefixed framing (`frame`), the frozen
//! frame each end opens with, so that ends of different protocols tell so
//! before either decodes a message (`version`), a speed test's own stream
//! (`speedtest`), (feature `digest`) a Wi-Fi configuration's hash and
//! signature (`config`), and (feature `tls`, which includes `digest`) the
//! post-quantum, key-pinned TLS of the link (`tls`). `guard`, `shaper` and
//! `capture` are the AP's own sockets between the agent and its root helpers.
//! The other modules are pieces two or more of the crates share; the README
//! lists them.

pub mod bpf;
pub mod capture;
pub mod channel;
pub mod cmd;
#[cfg(feature = "digest")]
pub mod config;
pub mod delta;
pub mod ecm;
pub mod file;
pub mod frame;
#[cfg(test)]
mod golden;
pub mod guard;
pub mod local;
pub mod log;
pub mod mac;
pub mod msg;
pub mod netdev;
pub mod nft;
pub mod packet;
pub mod shaper;
pub mod speedtest;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod text;
#[cfg(feature = "tls")]
pub mod tls;
pub mod version;

pub use version::PROTOCOL;
