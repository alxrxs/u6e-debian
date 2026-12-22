//! The replay's Home Assistant: an HTTPS server with the tests' certificate
//! (`tests/fixtures/tls`, whose CA the controller's `[presence]` trusts),
//! which takes every `wifi_presence` event, says so, and answers 200; or,
//! failing, answers every one 503, as a Home Assistant restarting does.

use std::io;
use std::net::SocketAddr;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use crate::https::{acceptor, request};

/// Serves until the process ends, `failing` or not; its address.
pub async fn serve(failing: bool) -> io::Result<SocketAddr> {
    let acceptor = acceptor("server")?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Some((head, body)) = request(&mut tls).await else {
                    return;
                };
                let path = head.split_whitespace().nth(1).unwrap_or("");
                let took = if failing { "refused" } else { "took" };
                eprintln!("replay: Home Assistant {took} {path}: {body}");
                let answer: &[u8] = if failing {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                };
                let _ = tls.write_all(answer).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Ok(addr)
}
