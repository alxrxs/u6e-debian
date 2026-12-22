//! A web server on loopback without TLS, for the tests and the replay: what
//! the controller reads of others (an exporter's metrics, Loki's lines).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::Duration;

/// How long a request may take to come: a connection that sends none holds up
/// the others no longer.
const REQUEST: Duration = Duration::from_secs(5);

/// Answers every request, for the life of the process, with what `answer`
/// makes of its first line, a body of the content type `kind`; the address.
pub fn serve(
    kind: &'static str,
    answer: impl Fn(&str) -> String + Send + 'static,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut ask = [0; 4096];
            let read = s.set_read_timeout(Some(REQUEST));
            let Ok(n) = read.and_then(|()| s.read(&mut ask)) else {
                continue;
            };
            let ask = String::from_utf8_lossy(&ask[..n]);
            let body = answer(ask.lines().next().unwrap_or_default());
            let head = format!("HTTP/1.0 200 OK\r\nContent-Type: {kind}\r\n\r\n");
            let _ = s.write_all((head + &body).as_bytes());
        }
    });
    Ok(addr)
}
