//! The server's side of HTTPS, for the tests and the replay: the test
//! certificates (`tests/fixtures/tls`: a CA, `server` for 127.0.0.1,
//! `other-name` for another name, `other-ca` of another CA) and the reading
//! of a request.

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{ServerConfig, crypto, version};

/// The test certificates; what trusts them trusts `ca.pem`.
pub const TLS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");

/// The most read of a request: well over any the tests make.
const REQUEST_MAX: usize = 1 << 20;

/// Takes connections as the server of the certificate `cert`, over TLS 1.3.
pub fn acceptor(cert: &str) -> io::Result<TlsAcceptor> {
    let certs = CertificateDer::pem_file_iter(format!("{TLS}/{cert}.pem"))
        .map_err(io::Error::other)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    let key =
        PrivateKeyDer::from_pem_file(format!("{TLS}/{cert}.key")).map_err(io::Error::other)?;
    let config =
        ServerConfig::builder_with_provider(Arc::new(crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&version::TLS13])
            .map_err(io::Error::other)?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(io::Error::other)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// What the header `name` of a request's `head` says, however either is
/// spelled.
pub fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut lines = head.lines().filter_map(|l| l.split_once(':'));
    let (_, value) = lines.find(|(n, _)| n.eq_ignore_ascii_case(name))?;
    Some(value.trim())
}

/// A request's head and body, once its body of the length it says has come;
/// none when the connection ends first, or it is over [`REQUEST_MAX`].
pub async fn request(tls: &mut (impl AsyncRead + Unpin)) -> Option<(String, String)> {
    let mut got = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 || got.len() + n > REQUEST_MAX {
            return None;
        }
        got.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&got);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let len = header(head, "content-length").and_then(|v| v.parse().ok());
        let len = len.unwrap_or(0);
        if body.len() >= len {
            return Some((head.to_owned(), body.to_owned()));
        }
    }
}
