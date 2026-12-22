//! The web listener as a browser's page, or anyone, asks it: over HTTP, and
//! over the live view's WebSocket.

use super::*;

/// The headers of the UI's own page asking for an action.
pub const SAME_SITE: &str =
    "Content-Type: application/json\r\nOrigin: https://wifi.example.org\r\n";
/// The headers the sign-in proxy sets for an admin, and for another user.
pub const ADMIN: &str =
    "X-Auth-Request-Groups: staff,wifi-admins\r\nX-Forwarded-Preferred-Username: alice\r\n";
pub const BOB: &str = "X-Forwarded-Preferred-Username: bob\r\n";

/// The headers of an admin on the UI's own page, and of another user there.
pub fn by_admin() -> String {
    format!("{SAME_SITE}{ADMIN}")
}

pub fn by_a_viewer() -> String {
    format!("{SAME_SITE}{BOB}")
}

/// Sends the request `ask` (its method, path and version) with the header lines `headers`, saying a body
/// of `len` bytes, of which `part` follows; the connection, unread.
pub fn open(addr: SocketAddr, ask: &str, headers: &str, len: usize, part: &[u8]) -> TcpStream {
    let mut sock = TcpStream::connect(addr).unwrap();
    sock.set_read_timeout(Some(WAIT)).unwrap();
    let head = format!(
        "{ask}\r\nHost: test\r\nConnection: close\r\n{headers}\
         Content-Length: {len}\r\n\r\n"
    );
    sock.write_all(&[head.as_bytes(), part].concat()).unwrap();
    sock
}

/// The answer on `sock`: its status, its status line and headers in lower
/// case, and its body.
pub fn answer(mut sock: TcpStream) -> (u16, String, Vec<u8>) {
    let mut all = Vec::new();
    sock.read_to_end(&mut all).unwrap();
    let at = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&all[..at]).to_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head, all.split_off(at + 4))
}

/// The answer to a request; its body as text.
pub fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &str,
    body: &str,
) -> (u16, String, String) {
    let ask = format!("{method} {path} HTTP/1.1");
    let (status, head, body) = answer(open(addr, &ask, headers, body.len(), body.as_bytes()));
    (status, head, String::from_utf8(body).unwrap())
}

/// The answer to a GET.
pub fn get(addr: SocketAddr, path: &str, headers: &str) -> (u16, String, String) {
    http(addr, "GET", path, headers, "")
}

/// The answer to a GET of a file, over HTTP/1.0, which has no chunks.
pub fn get_file(addr: SocketAddr, path: &str, headers: &str) -> (u16, String, Vec<u8>) {
    answer(open(addr, &format!("GET {path} HTTP/1.0"), headers, 0, &[]))
}

/// What a GET gives, which must be given.
pub fn body_of(addr: SocketAddr, path: &str) -> String {
    let (status, head, body) = get(addr, path, "");
    assert_eq!(status, 200, "{head}");
    body
}

pub fn json_get(addr: SocketAddr, path: &str) -> Value {
    serde_json::from_str(&body_of(addr, path)).unwrap()
}

pub fn json_get_as(addr: SocketAddr, path: &str, headers: &str) -> Value {
    serde_json::from_str(&get(addr, path, headers).2).unwrap()
}

/// The status and JSON body of an action.
pub fn post(addr: SocketAddr, path: &str, headers: &str, body: &str) -> (u16, Value) {
    let (status, _, body) = http(addr, "POST", path, headers, body);
    (status, serde_json::from_str(&body).unwrap())
}

/// The path of the client `MAC`.
pub const CLIENT: &str = "/api/clients/02:00:00:00:00:01";

/// The headers of the UI's own page opening its WebSocket, by an admin and by
/// a user who is none.
pub const ADMIN_PAGE: [(&str, &str); 3] = [
    ("host", "wifi.example.org"),
    ("origin", ORIGIN),
    ("x-auth-request-groups", "staff,wifi-admins"),
];
pub const VIEWER_PAGE: [(&str, &str); 2] = [("host", "wifi.example.org"), ("origin", ORIGIN)];

/// A WebSocket client of the web listener.
pub struct Ui(pub tungstenite::WebSocket<TcpStream>);

impl Ui {
    pub fn open(
        addr: SocketAddr,
        headers: &[(&'static str, &str)],
    ) -> Result<Ui, tungstenite::Error> {
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(WAIT)).unwrap();
        let mut req = format!("ws://{addr}/ws").into_client_request().unwrap();
        for (k, v) in headers {
            req.headers_mut().insert(*k, v.parse().unwrap());
        }
        match tungstenite::client(req, sock) {
            Ok((ws, _)) => Ok(Ui(ws)),
            Err(HandshakeError::Failure(e)) => Err(e),
            Err(HandshakeError::Interrupted(_)) => unreachable!("a blocking socket"),
        }
    }

    pub fn subscribe(addr: SocketAddr, aps: Value) -> Ui {
        let mut ui = Ui::open(addr, &[]).unwrap();
        ui.send(&json!({ "subscribe": aps }));
        ui
    }

    pub fn send(&mut self, v: &Value) {
        self.0.send(Message::text(v.to_string())).unwrap();
    }

    /// What `take` makes of the messages that come, once it makes something.
    /// Pings, which it does not see, keep no missing one waited for.
    pub fn next<T>(&mut self, mut take: impl FnMut(Message) -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < WAIT, "the message waited for never came");
            let msg = self.0.read().unwrap();
            if !matches!(msg, Message::Ping(_) | Message::Pong(_))
                && let Some(t) = take(msg)
            {
                return t;
            }
        }
    }

    /// What `take` makes of the live view's messages, a scan's frames aside.
    pub fn find<T>(&mut self, mut take: impl FnMut(Value) -> Option<T>) -> T {
        self.next(|m| match m {
            Message::Text(t) => take(serde_json::from_str(&t).unwrap()),
            Message::Binary(_) => None,
            other => panic!("unexpected {other:?}"),
        })
    }

    /// The next message of the live view.
    pub fn recv(&mut self) -> Value {
        self.find(Some)
    }
}
