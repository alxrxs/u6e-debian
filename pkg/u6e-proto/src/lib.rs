//! Wire protocol shared by the access point agent and the controller: the
//! messages, the delta coding that keeps a 2 s snapshot of 20 clients near
//! 400 B, the length-prefixed framing both ends speak over their TLS link,
//! the MAC and hex text they read and write, (feature `digest`) the hash a
//! Wi-Fi configuration is known by and the controller's signature over it,
//! and (feature `tls`, which includes `digest`) the post-quantum, key-pinned
//! TLS configuration of the link. `guard`, `shaper` and `capture` are the
//! AP's own sockets between the agent and its client guards, its rate-limit
//! helper and its capture helper; `local`, `bpf`, `cmd`, `ecm`, `netdev`,
//! `nft` and `packet` are what the AP's root helpers share; `text` cleans what a person reads of
//! it; `speedtest` is the chunked stream of a speed test's own connection.
//! Each end opens with the frozen version frame of `version`, so ends of
//! different protocols tell so before either decodes a message.

pub mod bpf;
pub mod capture;
pub mod cmd;
#[cfg(feature = "digest")]
pub mod config;
pub mod delta;
pub mod ecm;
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
