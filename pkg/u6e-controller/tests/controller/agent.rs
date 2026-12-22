use super::*;

/// The agent end of the link.
pub struct Agent {
    pub conn: ClientConnection,
    pub sock: TcpStream,
    pub buf: Vec<u8>,
    /// The blocks each sync the controller sent set, answered.
    pub syncs: Vec<Vec<[u8; 6]>>,
    /// The rate limits of each sync of them, in order, answered.
    pub limit_syncs: Vec<Vec<u6e_proto::msg::Limit>>,
    /// The client guards' modes and seeds the controller sent.
    pub guards: Vec<CtlMsg>,
}

impl Agent {
    /// Dials and completes the client side of the handshake; a refusal by
    /// the controller shows at the first read.
    pub fn dial(addr: SocketAddr, pem: &str) -> io::Result<Agent> {
        let config = tls::client_config(&identity(pem), identity(KEY_CONTROLLER).public_key());
        let mut sock = TcpStream::connect(addr)?;
        sock.set_read_timeout(Some(WAIT))?;
        let name = ServerName::try_from("controller").unwrap();
        let mut conn = ClientConnection::new(config, name).map_err(io::Error::other)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)?;
        }
        Ok(Agent {
            conn,
            sock,
            buf: Vec::new(),
            syncs: Vec::new(),
            limit_syncs: Vec::new(),
            guards: Vec::new(),
        })
    }

    /// Dials as an agent of `protocol`: its version frame sent, and the
    /// protocol the controller's states.
    pub fn versioned(addr: SocketAddr, pem: &str, protocol: u16) -> (Agent, u16) {
        let mut a = Agent::dial(addr, pem).unwrap();
        a.send_bytes(&version::frame(protocol)).unwrap();
        let theirs = version::decode(&a.recv_body().unwrap());
        (a, theirs)
    }

    /// An enrolled AP of this protocol that has said Hello.
    pub fn hello(addr: SocketAddr, pem: &str, ap: &str) -> Agent {
        Agent::running(addr, pem, ap, "image: test")
    }

    /// An enrolled AP of this protocol running the image of `manifest`,
    /// which has said Hello.
    pub fn running(addr: SocketAddr, pem: &str, ap: &str, manifest: &str) -> Agent {
        let (mut a, theirs) = Agent::versioned(addr, pem, PROTOCOL);
        assert_eq!(theirs, PROTOCOL);
        a.send(&AgentMsg::Hello(Hello {
            ap: ap.into(),
            manifest: manifest.into(),
            kernel: "6.12".into(),
            hostapd: "2.11".into(),
            agent: "1.0.0".into(),
        }))
        .unwrap();
        a
    }

    pub fn send(&mut self, msg: &AgentMsg) -> io::Result<()> {
        let mut out = Vec::new();
        write_frame(&mut out, msg)?;
        self.send_bytes(&out)
    }

    /// Takes in `msg` if it is one the controller sends of its own accord: a
    /// ping or a sync of the blocks or the limits, each answered, or the client
    /// guards' setup; the syncs and the setups are kept. Any other comes back.
    fn background(&mut self, msg: CtlMsg) -> Option<CtlMsg> {
        let (id, kind) = match msg {
            CtlMsg::Ping(n) => {
                // A connection being closed may take no answer.
                let _ = self.send(&AgentMsg::Pong(n));
                return None;
            }
            CtlMsg::Guards(_) | CtlMsg::SeedBindings(_) => {
                self.guards.push(msg);
                return None;
            }
            CtlMsg::Command(c) => (c.id, c.kind),
            msg => return Some(msg),
        };
        match kind {
            CommandKind::SyncBlocks { macs } => self.syncs.push(macs),
            CommandKind::SyncLimits { limits } => self.limit_syncs.push(limits),
            kind => return Some(CtlMsg::Command(u6e_proto::msg::Command { id, kind })),
        }
        let detail = "synced".into();
        let _ = self.send(&AgentMsg::Result(CommandResult {
            id,
            ok: true,
            detail,
        }));
        None
    }

    /// Asserts the agent is sent nothing for `wait` but what the controller
    /// sends of its own accord.
    pub fn hears_nothing(&mut self, wait: Duration) {
        self.sock.set_read_timeout(Some(wait)).unwrap();
        let start = Instant::now();
        while start.elapsed() < wait {
            match self.recv() {
                Ok(msg) => {
                    if let Some(msg) = self.background(msg) {
                        panic!("the agent was sent {msg:?}");
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
        self.sock.set_read_timeout(Some(WAIT)).unwrap();
    }

    pub fn send_bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(bytes)?;
        while self.conn.wants_write() {
            self.conn.write_tls(&mut self.sock)?;
        }
        Ok(())
    }

    /// What `take` makes of the frames received, once it makes something.
    pub fn next<T>(
        &mut self,
        take: impl Fn(&[u8]) -> io::Result<Option<(T, usize)>>,
    ) -> io::Result<T> {
        loop {
            // Ok: the controller closed, after what it sent with the close.
            let closed = match self.conn.reader().read_to_end(&mut self.buf) {
                Ok(_) => true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => false,
                Err(e) => return Err(e),
            };
            if let Some((v, n)) = take(&self.buf)? {
                self.buf.drain(..n);
                return Ok(v);
            }
            if closed || self.conn.read_tls(&mut self.sock)? == 0 {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            self.conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    /// The next message from the controller, pings included.
    pub fn recv(&mut self) -> io::Result<CtlMsg> {
        self.next(decode_frame)
    }

    /// The body of the next frame from the controller, undecoded.
    pub fn recv_body(&mut self) -> io::Result<Vec<u8>> {
        self.next(|buf| Ok(frame_body(buf)?.map(|(body, n)| (body.to_vec(), n))))
    }

    /// Asserts that the controller ends the session, and does not merely keep
    /// quiet, sending nothing before but what it does of its own accord.
    pub fn ends(&mut self) {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < WAIT, "the session goes on");
            match self.recv() {
                Err(e) => return assert_eq!(e.kind(), ErrorKind::UnexpectedEof, "{e}"),
                Ok(msg) => {
                    if let Some(msg) = self.background(msg) {
                        panic!("{msg:?}, not the end");
                    }
                }
            }
        }
    }

    /// The next message the controller does not send of its own accord, or,
    /// with `until`, `None` once that is so.
    fn next_other(&mut self, until: impl Fn(&Self) -> bool) -> Option<CtlMsg> {
        let start = Instant::now();
        while !until(self) {
            // Answered pings would otherwise keep a missing message waited for.
            assert!(start.elapsed() < WAIT, "no message from the controller");
            let msg = self.recv().unwrap();
            if let Some(msg) = self.background(msg) {
                return Some(msg);
            }
        }
        None
    }

    /// The next message the controller does not send of its own accord.
    pub fn expect(&mut self) -> CtlMsg {
        self.next_other(|_| false).expect("only a message ends it")
    }

    /// The blocks of the next sync of the blocks.
    pub fn expect_sync(&mut self) -> Vec<[u8; 6]> {
        if let Some(other) = self.next_other(|a| !a.syncs.is_empty()) {
            panic!("{other:?} before the sync of the blocks");
        }
        self.syncs.remove(0)
    }

    /// The next command, which must be `kind`; its id.
    pub fn expect_command(&mut self, kind: CommandKind) -> u64 {
        match self.expect() {
            CtlMsg::Command(c) if c.kind == kind => c.id,
            other => panic!("{other:?}, not {kind:?}"),
        }
    }

    pub fn reply(&mut self, id: u64, ok: bool, detail: &str) {
        let detail = detail.into();
        self.send(&AgentMsg::Result(CommandResult { id, ok, detail }))
            .unwrap();
    }
}

/// An AP of `name` up with `MAC` on its one BSS, its blocks synced (and
/// checked to be `blocked`).
pub fn ap_with_client(r: &Running, pem: &str, name: &str, blocked: &[[u8; 6]]) -> Agent {
    let mut a = Agent::hello(r.c.agents, pem, name);
    let s = snapshot(1, vec![bss("wlan5", "Guest")], vec![station(MAC, 0, -54)]);
    a.send(&AgentMsg::Key(s)).unwrap();
    assert_eq!(a.expect_sync(), blocked);
    a
}
