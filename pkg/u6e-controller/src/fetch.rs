//! One HTTP/1.0 request at a time, to what the site already runs: the DHCP
//! nodes' exporters and the RADIUS log's store (`leases`, `radius`), read
//! over plain HTTP, as what they say is published there already, or over
//! mutual TLS (`mtls`); and Home Assistant and OpenBao (`presence`,
//! `macauth`), over TLS with a token in a header. HTTP/1.0 has no chunks:
//! the answer ends with the connection. One past its cap or its time is
//! refused.
//!
//! TLS is 1.3 by rustls on aws-lc-rs, the hybrid post-quantum key exchange
//! first. The server's name and chain are verified against a PEM bundle read
//! at each connection, as a token is from its file, so that a new one counts
//! from the next request on, with no restart.

use std::fmt;
use std::io::{self, ErrorKind};
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::WantsClientCert;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::version::TLS13;
use tokio_rustls::rustls::{self, ClientConfig, ConfigBuilder, RootCertStore};
use u6e_proto::text;

use crate::secret::Secret;

/// The most of an answer's status line and headers read: some send cookies
/// and policies, none this much.
const HEAD_MAX: usize = 16 << 10;
/// The longest a DNS name is.
pub const NAME_MAX: usize = 253;

/// Whether `s` is spelled as a DNS name, or an IPv4 address: nothing in it a
/// header, or a command's option, could be made of.
pub fn is_name(s: &str) -> bool {
    let ok = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
    (1..=NAME_MAX).contains(&s.len()) && !s.starts_with('-') && s.chars().all(ok)
}

/// Where a request goes: a DNS name or an IP address, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    /// The server of `host:port`, an IPv6 address in brackets; without a
    /// port, `default`'s, if it may be left out.
    pub fn parse(s: &str, default: Option<u16>) -> Option<Server> {
        let (host, port) = match s.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
            _ => (s, default?),
        };
        let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.parse::<Ipv6Addr>().ok().map(|_| v6),
            None => Some(host).filter(|h| is_name(h)),
        };
        (port > 0).then_some(Server {
            host: host?.to_owned(),
            port,
        })
    }

    /// As a request names it (`Host`): the port only when it is not
    /// `usual`.
    fn authority(&self, usual: u16) -> String {
        let name = self.to_string();
        let port = format!(":{usual}");
        name.strip_suffix(&port).unwrap_or(&name).to_owned()
    }
}

/// `host:port`, as it is parsed.
impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host.parse::<Ipv6Addr>() {
            Ok(_) => write!(f, "[{}]:{}", self.host, self.port),
            Err(_) => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

/// One request: a GET of `target` (a path and query), or, with `json`, a
/// POST of it.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub target: &'a str,
    /// A header that carries a secret: its name and any scheme, then the
    /// secret.
    pub auth: Option<(&'a str, &'a Secret)>,
    pub json: Option<&'a str>,
    /// The most of the answer's body taken.
    pub max: usize,
    /// The longest it may take, connecting included.
    pub wait: Duration,
}

impl Request<'_> {
    /// The request's bytes, to a server named `host`.
    fn text(&self, host: &str) -> Secret {
        let method = if self.json.is_some() { "POST" } else { "GET" };
        let head = format!("{method} {} HTTP/1.0\r\nHost: {host}\r\n", self.target);
        let (name, secret, end) = match self.auth {
            Some((name, secret)) => (name, secret.as_str(), "\r\n"),
            None => ("", "", ""),
        };
        let body = self.json.unwrap_or_default();
        let kind = match self.json {
            Some(_) => format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ),
            None => String::new(),
        };
        Secret::concat(&[&head, name, secret, end, &kind, "\r\n", body])
    }
}

/// An answer: its status and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: String,
}

/// Why a request failed (never the secret it carried).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The host's own certificate, which it presents, could not be read or
    /// used.
    Certificate(String),
    /// TLS itself: the peer's certificate or ours refused, or a peer that
    /// speaks no TLS.
    Handshake(String),
    /// Anything else: connecting, the time, the HTTP answer.
    Other(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(e) => write!(f, "the monitoring certificate: {e}"),
            Self::Handshake(e) => write!(f, "TLS: {e}"),
            Self::Other(e) => f.write_str(e),
        }
    }
}

/// An I/O error, TLS's own when rustls raised it.
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        match e.get_ref() {
            Some(inner) if inner.is::<rustls::Error>() => Failure::Handshake(e.to_string()),
            _ => Failure::Other(e.to_string()),
        }
    }
}

/// The answer of `server` to `ask`, over TLS with `tls`, which verifies its
/// name.
pub async fn ask(
    server: &Server,
    tls: Option<Arc<ClientConfig>>,
    ask: Request<'_>,
) -> Result<Answer, Failure> {
    let answer = async {
        let sock = TcpStream::connect((server.host.as_str(), server.port)).await?;
        let Some(config) = tls else {
            return exchange(sock, ask, &server.authority(80)).await;
        };
        let name =
            ServerName::try_from(server.host.clone()).map_err(|e| Failure::Other(e.to_string()))?;
        let tls = TlsConnector::from(config).connect(name, sock).await?;
        exchange(tls, ask, &server.authority(443)).await
    };
    let late = |_| Failure::Other(format!("no answer in {} s", ask.wait.as_secs()));
    timeout(ask.wait, answer).await.map_err(late)?
}

/// Sends `ask` on `conn` to a server named `host` and reads its answer.
async fn exchange(
    mut conn: impl AsyncRead + AsyncWrite + Unpin,
    ask: Request<'_>,
    host: &str,
) -> Result<Answer, Failure> {
    conn.write_all(ask.text(host).as_str().as_bytes()).await?;
    conn.flush().await?;
    let mut answer = Vec::new();
    let most = (HEAD_MAX + 4 + ask.max + 1) as u64;
    let read = (&mut conn).take(most).read_to_end(&mut answer).await;
    // A server that ends without TLS's close_notify still said what it said;
    // one that refused our certificate (which TLS 1.3 tells the client after
    // its side of the handshake) says so here.
    match read {
        Err(e) if answer.is_empty() || e.kind() != ErrorKind::UnexpectedEof => Err(e.into()),
        _ => parse(&answer, ask.max).map_err(Failure::Other),
    }
}

/// The status and the body of an HTTP/1.0 answer, its body at most `max`
/// bytes and neither chunked nor compressed.
fn parse(answer: &[u8], max: usize) -> Result<Answer, String> {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .filter(|&e| e <= HEAD_MAX)
        .ok_or("no end of the headers")?;
    let head = String::from_utf8_lossy(&answer[..end]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("no HTTP answer")?;
    let encoded = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") || l.starts_with("content-encoding:")
    });
    if encoded {
        return Err("the body is encoded".into());
    }
    let body = &answer[end + 4..];
    if body.len() > max {
        return Err(format!("the answer is over {}", text::bytes(max as u64)));
    }
    let body = String::from_utf8(body.to_vec()).map_err(|_| "the answer is not UTF-8")?;
    Ok(Answer { status, body })
}

/// aws-lc-rs, which verifies every curve a site's CAs may use, offering
/// X25519MLKEM768 first and the classical groups after it for a peer without
/// it.
pub fn provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    let hybrid = kx_group::X25519MLKEM768;
    provider.kx_groups.retain(|g| g.name() != hybrid.name());
    provider.kx_groups.insert(0, hybrid);
    Arc::new(provider)
}

/// The certificates of the PEM file `path`, at least one.
pub fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs =
        CertificateDer::pem_file_iter(path).and_then(Iterator::collect::<Result<Vec<_>, _>>);
    match certs {
        Ok(certs) if certs.is_empty() => Err(format!("{}: no certificate", path.display())),
        Ok(certs) => Ok(certs),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The certificates of the PEM bundle `ca` as trust anchors; none of them
/// parsable is an error.
pub fn roots(ca: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certificates(ca)?);
    if added == 0 {
        return Err(format!("{}: no certificate to trust", ca.display()));
    }
    Ok(roots)
}

/// A TLS 1.3 client that trusts the certificates of the PEM bundle `ca`;
/// which certificate it presents is still to be said.
pub fn trusting(ca: &Path) -> Result<ConfigBuilder<ClientConfig, WantsClientCert>, String> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])
        .map_err(|e| e.to_string())?;
    Ok(config.with_root_certificates(roots(ca)?))
}

/// A TLS 1.3 client that trusts the certificates of the PEM bundle `ca` and
/// presents none.
pub fn tls_client(ca: &Path) -> Result<Arc<ClientConfig>, String> {
    Ok(Arc::new(trusting(ca)?.with_no_client_auth()))
}

/// The token in the file `path`, trimmed, and its hash; why not.
pub fn read_token(path: &Path) -> Result<(Secret, [u8; 32]), String> {
    let text = Secret::file(path)?;
    let token = Secret::concat(&[text.as_str().trim()]);
    let t = token.as_str();
    if t.is_empty() || t.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{}: no token", path.display()));
    }
    let hash = digest::digest(&digest::SHA256, t.as_bytes());
    let hash = hash.as_ref().try_into().expect("SHA-256 is 32 bytes");
    Ok((token, hash))
}

/// `s` as a URL's query value: every byte but the unreserved ones
/// percent-encoded (RFC 3986).
pub fn query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[path = "../tests/common/https.rs"]
pub(crate) mod https;

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use u6e_proto::testing::TestDir;

    use super::*;
    use crate::secret;

    #[test]
    fn an_answer_is_its_status_and_its_whole_body_or_refused() {
        let ok = parse(b"HTTP/1.0 200 OK\r\nContent-Type: a/b\r\n\r\n{\"x\":1}", 64);
        let ok = ok.unwrap();
        assert_eq!((ok.status, ok.body.as_str()), (200, "{\"x\":1}"));
        let not_found = parse(b"HTTP/1.1 404 Not Found\r\n\r\n", 64).unwrap();
        assert_eq!((not_found.status, not_found.body.as_str()), (404, ""));
        for (bad, why) in [
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab"[..],
                "encoded",
            ),
            (
                b"HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n\r\nxx",
                "encoded",
            ),
            (b"HTTP/1.0 200 OK\r\n\r\n12345", "over"),
            (b"HTTP/1.0 200 OK\r\n", "no end of the headers"),
            (b"garbage\r\n\r\n", "no HTTP answer"),
            (b"HTTP/1.0 200 OK\r\n\r\n\xff\xfe", "not UTF-8"),
        ] {
            let e = parse(bad, 4).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        let long = [
            &b"HTTP/1.0 200 OK\r\nX: "[..],
            &[b'a'; HEAD_MAX],
            b"\r\n\r\n",
        ]
        .concat();
        assert!(parse(&long, 4).is_err(), "headers past their cap");
    }

    #[test]
    fn a_server_is_a_host_and_a_port() {
        let host_port = |s: &str| Server::parse(s, None);
        for s in ["a.example.org:9100", "192.0.2.1:80", "[2001:db8::53]:9100"] {
            assert_eq!(host_port(s).unwrap().to_string(), s);
        }
        assert_eq!(host_port("[2001:db8::53]:1").unwrap().host, "2001:db8::53");
        for bad in [
            "",
            ":80",
            "a",
            "a:",
            "a:0",
            "a:65536",
            "a:x",
            "-a:80",
            "a b:80",
            "a/b:80",
            "2001:db8::53",
            "2001:db8::53:80",
            "[a]:80",
            "[2001:db8::53]",
            "a:1:2",
            "a@b:80",
        ] {
            assert_eq!(host_port(bad), None, "{bad}");
        }
        let https = |s: &str| Server::parse(s, Some(443)).map(|s| s.to_string());
        assert_eq!(https("a.example.org").as_deref(), Some("a.example.org:443"));
        assert_eq!(
            https("[2001:db8::53]").as_deref(),
            Some("[2001:db8::53]:443")
        );
        assert_eq!(https("a:8200").as_deref(), Some("a:8200"));
        assert_eq!(https("2001:db8::53"), None);
    }

    /// The header names the server as a URL does: an IPv6 address in
    /// brackets, a port that is not the usual one.
    #[test]
    fn a_request_names_its_server_and_carries_its_secret_and_body() {
        let token = Secret::concat(&["s.abc"]);
        let ask = Request {
            target: "/v1/x?y=z",
            auth: Some(("X-Vault-Token: ", &token)),
            json: Some("{}"),
            max: 64,
            wait: Duration::from_secs(1),
        };
        let to = |s: &str| Server::parse(s, Some(443)).unwrap().authority(443);
        assert_eq!(to("[2001:db8::8]"), "[2001:db8::8]");
        assert_eq!(to("a.example.org:8443"), "a.example.org:8443");
        assert_eq!(
            ask.text(&to("[2001:db8::8]:8200")).as_str(),
            "POST /v1/x?y=z HTTP/1.0\r\nHost: [2001:db8::8]:8200\r\nX-Vault-Token: s.abc\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        );
        let get = Request {
            auth: None,
            json: None,
            ..ask
        };
        assert_eq!(
            get.text("a").as_str(),
            "GET /v1/x?y=z HTTP/1.0\r\nHost: a\r\n\r\n"
        );
    }

    #[test]
    fn a_token_is_one_word_from_its_file() {
        let dir = u6e_proto::testing::TestDir::new();
        let p = dir.path().join("token");
        std::fs::write(&p, "  s.abc123\n").unwrap();
        assert_eq!(read_token(&p).unwrap().0.as_str(), "s.abc123");
        let long = "a".repeat(secret::FILE_MAX + 1);
        for bad in ["", "\n", "two words", "a\u{7}b", &long] {
            std::fs::write(&p, bad).unwrap();
            assert!(read_token(&p).is_err(), "{bad:?}");
        }
        assert!(read_token(&dir.path().join("none")).is_err());
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(
            query_value(r#"{job="x"} |~ "a|b""#),
            "%7Bjob%3D%22x%22%7D%20%7C~%20%22a%7Cb%22"
        );
        assert_eq!(query_value("a-Z_0.9~"), "a-Z_0.9~");
    }

    /// What a request to `port` comes to, trusting the test CA.
    async fn ask_tls(port: u16) -> Result<u16, String> {
        let server = Server {
            host: "127.0.0.1".into(),
            port,
        };
        let request = Request {
            target: "/x",
            auth: Some(("Authorization: Bearer ", &Secret::concat(&["tok"]))),
            json: Some("{}"),
            max: 64,
            wait: Duration::from_secs(5),
        };
        let tls = tls_client(format!("{}/ca.pem", https::TLS).as_ref()).unwrap();
        let answer = ask(&server, Some(tls), request).await;
        answer.map(|a| a.status).map_err(|e| e.to_string())
    }

    async fn post(cert: &str) -> Result<u16, String> {
        let acceptor = https::acceptor(cert).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (sock, _) = l.accept().await.unwrap();
            if let Ok(mut tls) = acceptor.accept(sock).await {
                https::request(&mut tls).await.unwrap();
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                let _ = tls.shutdown().await;
            }
        });
        ask_tls(port).await
    }

    #[tokio::test]
    async fn only_a_server_the_bundle_vouches_for_by_its_name_is_sent_to() {
        assert_eq!(post("server").await, Ok(200));
        let e = post("other-name").await.unwrap_err();
        assert!(
            e.contains("certificate not valid for name \"127.0.0.1\""),
            "{e}"
        );
        let e = post("other-ca").await.unwrap_err();
        assert!(e.contains("UnknownIssuer"), "{e}");
        // A server that speaks no TLS.
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = plain.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = plain.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        });
        let e = ask_tls(port).await.unwrap_err();
        assert!(e.starts_with("TLS: "), "{e}");
        // A bundle with nothing to trust.
        let dir = TestDir::new();
        std::fs::write(dir.path().join("empty.pem"), "").unwrap();
        let e = tls_client(&dir.path().join("empty.pem")).unwrap_err();
        assert!(e.ends_with("no certificate"), "{e}");
    }
}
