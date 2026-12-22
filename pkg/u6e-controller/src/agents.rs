//! The agent listener: one task per connection. The handshake admits only the
//! keys of configured APs; the key then says which AP the peer is: an agent
//! that names itself by another host name than that AP's, in its Hello or
//! later, is turned away and counted. Each end then states its protocol in
//! the version frame, and an agent of another protocol is turned away,
//! recorded in the state for the metrics and the UI. The session then takes
//! the agent's Hello, applies its key frames, deltas, events, flows and
//! command and configuration results to the state, pings it, sets its tick
//! and flow cadence from the AP's watchers, and passes on what the state
//! queues for it (commands, requests for flows, signed configurations,
//! captures); a capture's chunks are written to its file as they come, each
//! then acknowledged (`captures`). A connection whose first message opens a
//! speed test instead of saying Hello is that test's (`speedtest::ap`).
//! After the first key frame of every connection it gives the AP the
//! policy's blocks, all of them, since the AP
//! keeps them in RAM only, the rate limits, all of them, which the AP keeps
//! only until it restarts, its client guards' mode and the leases they are
//! seeded with, and checks that it runs the latest configuration signed for
//! it.
//!
//! Received bytes collect in a buffer and are cut into frames only when whole,
//! so a read cancelled by another branch of the session's `select!` never
//! loses its place mid-frame. What a person reads of each message is cleaned
//! first (`clean`).

use std::convert::Infallible;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, interval_at, sleep, sleep_until, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use u6e_proto::config::INSTALL_MAX;
use u6e_proto::frame::{decode_frame, frame_body, write_frame, zeroize};
use u6e_proto::msg::{AgentMsg, CtlMsg, Hello, PING_EVERY, SILENCE};
use u6e_proto::tls::{self, AllowedKeys};
use u6e_proto::{PROTOCOL, version};

use crate::names::{self, Lookups};
use crate::policy::{self, Store};
use crate::spectrum::Limits;
use crate::state::{FLOWS_WATCHED, Registration, Shared, TICK_WATCHED};
use crate::{captures, clean, macauth, speedtest};

/// Longest a handshake, or a write to a stalled peer, may take.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// How often a session pings, how long it waits for any word from the peer
/// before dropping it (as long as the agent waits on its side), how long
/// an operator waits for a command's result and an apply for an AP's answer
/// to a configuration, when scans stop, how long a rollout's gate a
/// restarted controller goes on with waits at least for the AP, how often
/// the radios are compared with the site file's plan (`rf::live`), and what
/// the speed tests take.
#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub ping: Duration,
    pub silence: Duration,
    pub command: Duration,
    /// Longer than the longest install ([`INSTALL_MAX`]), so that the AP's
    /// own answer comes first: the clients are steered before it, and a link
    /// that went meanwhile is dialed again after it.
    pub apply: Duration,
    pub spectrum: Limits,
    /// Past the agent's longest redial (`msg::REDIAL_MAX`) and a boot's
    /// tail.
    pub resume: Duration,
    pub reconcile: Duration,
    /// The longest a UI WebSocket is served: the page then connects again,
    /// and its user's groups are judged again.
    pub ui_session: Duration,
    /// How long a write to a UI connection may make no progress before the
    /// connection is ended (`stall`).
    pub ui_stall: Duration,
    /// What the speed tests take.
    pub speedtest: speedtest::Limits,
    /// How often the MAC authentication mapping is read, and how long a
    /// device moved to another VLAN waits for its kick and then to come back.
    pub mac_auth: macauth::Waits,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            ping: PING_EVERY,
            silence: SILENCE,
            command: Duration::from_secs(5),
            apply: INSTALL_MAX + Duration::from_secs(120),
            spectrum: Limits::default(),
            resume: Duration::from_secs(120),
            reconcile: Duration::from_secs(30),
            ui_session: Duration::from_secs(3600),
            ui_stall: Duration::from_secs(30),
            speedtest: speedtest::Limits::default(),
            mac_auth: macauth::Waits::default(),
        }
    }
}

/// What every connection of the listener shares.
#[derive(Clone)]
pub struct Listener {
    pub acceptor: TlsAcceptor,
    /// The keys the handshake admits: every AP's.
    pub allowed: AllowedKeys,
    pub state: Shared,
    pub timing: Timing,
    pub lookups: Lookups,
    /// The policy file, saved when an AP's acknowledged configuration
    /// changes.
    pub store: Store,
}

/// Accepts agents for the life of the process.
pub async fn serve(listener: TcpListener, l: Listener) {
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                tokio::spawn(connection(l.clone(), sock, peer));
            }
            Err(e) => {
                // Out of descriptors, most likely: let sessions end first.
                eprintln!("u6e-controller: accept: {e}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves one connection from the handshake to its end.
async fn connection(l: Listener, sock: TcpStream, peer: SocketAddr) {
    // Each tick is one small record; Nagle would hold the answers back.
    let _ = sock.set_nodelay(true);
    let sock = Counted {
        sock,
        rx: Arc::new(AtomicU64::new(0)),
    };
    let tls = match timeout(IO_TIMEOUT, l.acceptor.accept(sock)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            eprintln!("u6e-controller: {peer}: handshake refused: {e}");
            return;
        }
        Err(_) => {
            eprintln!("u6e-controller: {peer}: handshake timed out");
            return;
        }
    };
    let Some(key) = tls::peer_key(tls.get_ref().1) else {
        return;
    };
    let conn = Conn {
        tls,
        peer,
        inbuf: Vec::new(),
        last_rx: Instant::now(),
        silence: l.timing.silence,
    };
    // The verifier admitted the key; None only if it left the map since.
    let Some(name) = l.allowed.read().ok().and_then(|m| m.get(&key).cloned()) else {
        eprintln!("u6e-controller: {peer}: key no longer enrolled");
        return;
    };
    let mut s = Session {
        conn,
        name,
        timing: l.timing,
        state: l.state,
        lookups: l.lookups,
        store: l.store,
        id: 0,
        awaiting_key: false,
        synced: false,
        pings: 0,
    };
    let r = match s.agree().await {
        Ok(true) => match s.first().await {
            Ok(First::Hello(hello)) => s.run(hello).await,
            Ok(First::SpeedTest(id)) => {
                let inbuf = std::mem::take(&mut s.conn.inbuf);
                speedtest::ap::serve(&s.state, &s.name, peer, id, &mut s.conn.tls, inbuf).await;
                s.conn.shutdown().await;
                return;
            }
            Err(e) => Err(e),
        },
        Ok(false) => {
            s.conn.shutdown().await;
            return;
        }
        Err(e) => Err(e),
    };
    let Err(e) = r;
    eprintln!("u6e-controller: {} ({peer}) down: {e}", s.name);
    s.state.write().disconnect(&s.name, s.id);
    s.conn.shutdown().await;
}

/// A connection after its handshake: the TLS stream, the decrypted bytes not
/// yet a whole frame, and when the peer was last heard.
struct Conn {
    tls: TlsStream<Counted>,
    peer: SocketAddr,
    inbuf: Vec<u8>,
    last_rx: Instant,
    silence: Duration,
}

impl Conn {
    /// When the peer, silent since it was last heard, is dropped.
    fn deadline(&self) -> Instant {
        self.last_rx + self.silence
    }

    /// Sends this controller's protocol and reads the peer's, before either
    /// end decodes a message.
    async fn versions(&mut self) -> io::Result<u16> {
        self.send_bytes(&version::frame(PROTOCOL)).await?;
        let read = |buf: &[u8]| Ok(frame_body(buf)?.map(|(b, n)| (version::decode(b), n)));
        self.wait_frame(read, "version frame").await
    }

    /// The next whole frame as `read` makes it out; `what` names it in the
    /// error of a peer that stays silent.
    async fn wait_frame<T>(
        &mut self,
        read: impl Fn(&[u8]) -> io::Result<Option<(T, usize)>>,
        what: &str,
    ) -> io::Result<T> {
        let mut chunk = [0; 4096];
        loop {
            if let Some((v, n)) = read(&self.inbuf)? {
                self.consume(n);
                self.last_rx = Instant::now();
                return Ok(v);
            }
            let n = tokio::time::timeout_at(self.deadline(), self.tls.read(&mut chunk))
                .await
                .map_err(|_| io::Error::new(ErrorKind::TimedOut, format!("no {what}")))??;
            self.take(&chunk[..n])?;
            zeroize(&mut chunk[..n]);
        }
    }

    fn take(&mut self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        self.inbuf.extend_from_slice(bytes);
        Ok(())
    }

    /// Drops the first `used` bytes, which frames were made of.
    fn consume(&mut self, used: usize) {
        self.inbuf.drain(..used);
    }

    async fn send(&mut self, msg: &impl Serialize) -> io::Result<()> {
        let mut out = Vec::new();
        write_frame(&mut out, msg)?;
        self.send_bytes(&out).await
    }

    /// Sends a message that holds secrets, its encoding wiped once sent.
    async fn send_secret(&mut self, msg: &impl Serialize) -> io::Result<()> {
        let mut out = Vec::new();
        write_frame(&mut out, msg)?;
        let r = self.send_bytes(&out).await;
        zeroize(&mut out);
        r
    }

    async fn send_bytes(&mut self, out: &[u8]) -> io::Result<()> {
        let write = async {
            self.tls.write_all(out).await?;
            self.tls.flush().await
        };
        timeout(IO_TIMEOUT, write)
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "peer not reading"))?
    }

    async fn shutdown(&mut self) {
        let _ = timeout(IO_TIMEOUT, self.tls.shutdown()).await;
    }
}

/// What a connection's first message opens.
enum First {
    /// The agent's session.
    Hello(Hello),
    /// The speed test of this id.
    SpeedTest(u64),
}

/// One agent's connection after the handshake.
struct Session {
    conn: Conn,
    /// The AP the key belongs to.
    name: String,
    timing: Timing,
    state: Shared,
    lookups: Lookups,
    store: Store,
    /// The state's id of this session, once it has said Hello.
    id: u64,
    /// A key frame was asked for and has not come yet.
    awaiting_key: bool,
    /// The policy's blocks were given to the AP, after its first key frame.
    synced: bool,
    pings: u64,
}

impl Session {
    /// Agrees on the protocol; false turns the agent away. The log tells of
    /// an AP's protocol when it changes, not at each redial of an old agent.
    async fn agree(&mut self) -> io::Result<bool> {
        let theirs = self.conn.versions().await?;
        if theirs == PROTOCOL {
            return Ok(true);
        }
        if self.state.write().refuse(&self.name, theirs) {
            eprintln!(
                "u6e-controller: {} ({}) speaks protocol {theirs}, this controller {PROTOCOL}: \
                 turned away until they match",
                self.name, self.conn.peer
            );
        }
        Ok(false)
    }

    /// Serves the session its agent's `hello` opened until it fails, goes
    /// silent or is replaced.
    async fn run(&mut self, hello: Hello) -> io::Result<Infallible> {
        self.state
            .write()
            .check_identity(&self.name, &hello.ap)
            .map_err(|why| io::Error::new(ErrorKind::PermissionDenied, why))?;
        let agent = hello.agent.clone();
        let Some(mut reg) = self.state.write().connect(&self.name, hello) else {
            return Err(io::Error::other("not a configured AP"));
        };
        self.id = reg.id;
        self.count_into(&reg);
        eprintln!(
            "u6e-controller: {} up from {} (agent {agent})",
            self.name, self.conn.peer
        );
        if *reg.tick.borrow_and_update() == TICK_WATCHED {
            self.send(&CtlMsg::SetTick { secs: TICK_WATCHED }).await?;
        }
        if *reg.cadence.borrow_and_update() == FLOWS_WATCHED {
            let secs = FLOWS_WATCHED;
            self.send(&CtlMsg::FlowCadence { secs }).await?;
        }
        // Frames that came in the Hello's record.
        self.process().await?;

        let start = Instant::now() + self.timing.ping;
        let mut ping = interval_at(start, self.timing.ping);
        let mut chunk = [0; 4096];
        loop {
            let deadline = self.conn.deadline();
            tokio::select! {
                r = self.conn.tls.read(&mut chunk) => {
                    self.conn.take(&chunk[..r?])?;
                    self.process().await?;
                }
                _ = ping.tick() => {
                    self.pings += 1;
                    self.send(&CtlMsg::Ping(self.pings)).await?;
                }
                r = reg.tick.changed() => {
                    r.map_err(io::Error::other)?;
                    let secs = *reg.tick.borrow_and_update();
                    self.send(&CtlMsg::SetTick { secs }).await?;
                }
                r = reg.cadence.changed() => {
                    r.map_err(io::Error::other)?;
                    let secs = *reg.cadence.borrow_and_update();
                    self.send(&CtlMsg::FlowCadence { secs }).await?;
                }
                // The state holds the sender while this session is the AP's.
                Some(msg) = reg.outbox.recv() => self.send(&msg).await?,
                _ = &mut reg.stop => {
                    return Err(io::Error::other("replaced by a newer connection"));
                }
                () = sleep_until(deadline) => {
                    return Err(io::Error::new(ErrorKind::TimedOut, "agent silent"));
                }
            }
        }
    }

    /// Waits for the agent's first message: its Hello, or the opening of a
    /// speed test.
    async fn first(&mut self) -> io::Result<First> {
        match self
            .conn
            .wait_frame(decode_frame::<AgentMsg>, "Hello")
            .await?
        {
            AgentMsg::Hello(mut h) => {
                clean::hello(&mut h);
                Ok(First::Hello(h))
            }
            AgentMsg::SpeedTestOpen { id } => Ok(First::SpeedTest(id)),
            _ => Err(io::Error::new(ErrorKind::InvalidData, "no Hello first")),
        }
    }

    /// Moves the connection's byte count to the AP's counter, which counts
    /// from here on.
    fn count_into(&mut self, reg: &Registration) {
        let sock = self.conn.tls.get_mut().0;
        reg.rx_bytes
            .fetch_add(sock.rx.load(Ordering::Relaxed), Ordering::Relaxed);
        sock.rx = Arc::clone(&reg.rx_bytes);
    }

    /// Applies every whole frame received so far; a delta that does not fit,
    /// or a key frame that is not valid, asks once for a key frame. The first
    /// key frame applied is followed by the policy's blocks and the check of
    /// the installed configuration, and flows by lookups of the names of the
    /// addresses they show. A change to the policy is saved.
    async fn process(&mut self) -> io::Result<()> {
        let mut used = 0;
        let mut want_key = false;
        let mut sync = Vec::new();
        let mut setup = Vec::new();
        let (mut chunks, mut stops) = (Vec::new(), Vec::new());
        let mut flows = false;
        while let Some((mut msg, n)) = decode_frame::<AgentMsg>(&self.conn.inbuf[used..])? {
            used += n;
            clean::agent_msg(&mut msg);
            self.conn.last_rx = Instant::now();
            let key = matches!(msg, AgentMsg::Key(_));
            if key {
                self.awaiting_key = false;
            }
            flows |= matches!(msg, AgentMsg::Flows(_));
            let mut state = self.state.write();
            // A capture's chunk is written once the state is let go.
            if let AgentMsg::CaptureChunk(c) = msg {
                match state.captures.chunk(&self.name, &c) {
                    Ok(path) => chunks.push((path, c)),
                    Err(why) => {
                        if let Some(cap) = state.captures.end(&self.name, c.id, &why) {
                            captures::record(&mut state, &cap, false);
                            state.captures_changed();
                        }
                        stops.push(CtlMsg::CaptureStop { id: c.id });
                    }
                }
                continue;
            }
            if let AgentMsg::Hello(h) = &msg {
                state
                    .check_identity(&self.name, &h.ap)
                    .map_err(|why| io::Error::new(ErrorKind::PermissionDenied, why))?;
            }
            let gap = state.apply(&self.name, self.id, msg).is_err();
            if key && !gap && !self.synced {
                self.synced = true;
                sync.extend(state.sync_blocks(&self.name, self.id));
                sync.extend(state.sync_limits(&self.name, self.id));
                setup = state.guard_setup(&self.name, self.id);
                state.check_installed(&self.name, self.id);
            }
            drop(state);
            if gap && !self.awaiting_key {
                self.awaiting_key = true;
                want_key = true;
            }
        }
        self.conn.inbuf.drain(..used);
        if self.state.write().take_dirty() {
            tokio::spawn(save_policy(self.store.clone(), self.state.clone()));
        }
        if want_key {
            self.send(&CtlMsg::WantKey).await?;
        }
        for msg in &sync {
            self.send(msg).await?;
        }
        for msg in &setup {
            self.send(msg).await?;
        }
        let written = captures::write(&self.state, &self.name, chunks).await;
        for msg in written.iter().chain(&stops) {
            self.send(msg).await?;
        }
        if flows {
            self.look_up_names();
        }
        Ok(())
    }

    /// Looks up the names now due, each in a task of its own.
    fn look_up_names(&self) {
        let due = self.state.write().names_due(std::time::Instant::now());
        names::look_up(&self.state, &self.lookups, due);
    }

    /// Sends `msg`; a configuration's frame is wiped once sent.
    async fn send(&mut self, msg: &CtlMsg) -> io::Result<()> {
        if matches!(msg, CtlMsg::ApplyConfig(_)) {
            self.conn.send_secret(msg).await
        } else {
            self.conn.send(msg).await
        }
    }
}

/// Saves the policy as the state holds it now, one save at a time; whether
/// it was saved.
pub(crate) async fn save_policy(store: Store, state: Shared) -> bool {
    let path = store.lock().await;
    let p = state.read().policy();
    let saved = policy::write(&path, p).await;
    if let Err(e) = &saved {
        eprintln!(
            "u6e-controller: {}: the policy was not saved: {e}",
            path.display()
        );
    }
    saved.is_ok()
}

/// A socket that counts what it receives, TLS records included: what the
/// link costs on the wire.
pub(crate) struct Counted {
    sock: TcpStream,
    rx: Arc<AtomicU64>,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.sock).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        self.rx.fetch_add(n as u64, Ordering::Relaxed);
        r
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.sock).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sock).poll_shutdown(cx)
    }
}
