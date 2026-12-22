//! The way to the controller, for the link and for each speed test: TCP to
//! the first of its addresses that answers, the TLS of `u6e_proto::tls`, whose
//! client pins the controller's key, and the protocol both must speak.

use std::io::{self, ErrorKind};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use u6e_proto::PROTOCOL;

use crate::deadline::Deadline;

/// How long one address may take to answer: a round trip and two
/// retransmissions (after 1 and 3 s), so that a dead one leaves time for the
/// next.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Connects to `controller` (`host:port`), the handshake within `io`, and all
/// of it by `end` if there is one; only the lookup of its name has none but
/// the resolver's own.
pub fn dial(
    controller: &str,
    client: &Arc<ClientConfig>,
    io: Duration,
    end: Option<Instant>,
) -> io::Result<(ClientConnection, TcpStream)> {
    let by = |wait| {
        let at = Instant::now() + wait;
        end.map_or(at, |end| at.min(end))
    };
    let mut answer = Err(io::Error::new(ErrorKind::NotFound, "no address"));
    for addr in controller.to_socket_addrs()? {
        let left = by(CONNECT_TIMEOUT).saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "past its deadline"));
        }
        answer = TcpStream::connect_timeout(&addr, left);
        if answer.is_ok() {
            break;
        }
    }
    let sock = answer?;
    // The verifier pins the key; the name only has to be well formed.
    let host = controller.rsplit_once(':').map_or(controller, |(h, _)| h);
    let name = ServerName::try_from(host.trim_matches(['[', ']']).to_owned())
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    let mut conn = ClientConnection::new(Arc::clone(client), name).map_err(io::Error::other)?;
    let mut bounded = Deadline::new(&sock, by(io));
    while conn.is_handshaking() {
        conn.complete_io(&mut bounded)?;
    }
    Ok((conn, sock))
}

/// Refuses a controller that does not speak this agent's protocol.
pub fn same_protocol(theirs: u16) -> io::Result<()> {
    if theirs == PROTOCOL {
        return Ok(());
    }
    let e = format!("the controller speaks protocol {theirs}, this agent {PROTOCOL}");
    Err(io::Error::new(ErrorKind::InvalidData, e))
}
