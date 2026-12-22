//! The DHCP servers' leases, read where they already publish them: each
//! DHCP node's node_exporter (`[leases] exporters`), whose textfile carries
//! one `kea_lease_expiry_timestamp_seconds{family,ip,mac,hostname,device,
//! subnet_id}` sample per active lease, its value the lease's expiry. The
//! controller never speaks to the DHCP servers themselves.
//!
//! Every [`EVERY`] each exporter is read over HTTP/1.0, plain (`fetch`) or,
//! with `[leases] tls`, over mutual TLS by the name it is listed with
//! (`mtls`), and its leases replace the ones it gave last; one that does
//! not answer keeps its last ones until they expire. A client's addresses
//! are the union over the exporters, each address with its newest expiry,
//! and its host name and device those of its lease that expires last. The
//! APs' client guards are seeded from them (`state`), never before a read has
//! worked; the clients' timelines (`sessions`) take a lease new or renewed
//! since the last read.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::interval;
use u6e_proto::{mac, text};

use crate::fetch::Server;
use crate::mtls::{self, Endpoint};
use crate::names;
use crate::state::Shared;
use crate::time::unix;

/// The exporters, and the certificate they are read with over mutual TLS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub exporters: Vec<Server>,
    pub tls: Option<mtls::Files>,
}

/// The family that carries the leases.
pub const FAMILY: &str = "kea_lease_expiry_timestamp_seconds";
/// How often the exporters are read.
pub const EVERY: Duration = Duration::from_secs(60);
/// The longest a read of one exporter may take, connecting included.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The largest exposition taken: a node's whole exporter is a few hundred kB.
const BODY_MAX: usize = 16 << 20;
/// The first second of the year 10000: no lease expires later, and in
/// milliseconds it is still a number.
const EXPIRES_MAX: f64 = 253_402_300_800.0;
/// The longest device description kept: the DHCP server's free text.
const DEVICE_MAX: usize = 128;

/// One active lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub mac: [u8; 6],
    pub ip: IpAddr,
    /// The host name the client asked for, if it is one.
    pub hostname: Option<String>,
    /// The device the DHCP server knows the MAC as.
    pub device: Option<String>,
    /// When it expires, in Unix seconds.
    pub expires: u64,
}

/// What an exposition says of the leases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Read {
    pub leases: Vec<Lease>,
    /// The samples of [`FAMILY`] that name no station, no address or no time
    /// it could expire at.
    pub refused: usize,
}

/// The leases in an exposition: its samples of [`FAMILY`], every other line
/// ignored.
pub fn parse(text: &str) -> Read {
    let samples = text.lines().filter_map(|l| l.strip_prefix(FAMILY));
    let mut read = Read::default();
    for sample in samples.filter_map(|s| s.strip_prefix('{')) {
        match lease(sample) {
            Some(l) => read.leases.push(l),
            None => read.refused += 1,
        }
    }
    read
}

fn lease(sample: &str) -> Option<Lease> {
    let (labels, value) = labels(sample)?;
    let expires = value.split_whitespace().next()?.parse::<f64>().ok()?;
    if !(expires > 0.0 && expires < EXPIRES_MAX) {
        return None;
    }
    let get = |k: &str| labels.get(k).map(String::as_str);
    let hostname = get("hostname").and_then(names::clean);
    let device = get("device").map(tidy).filter(|d| !d.is_empty());
    Some(Lease {
        mac: mac::parse_station(get("mac")?)?,
        ip: get("ip")?.parse().ok()?,
        hostname,
        device,
        expires: expires as u64,
    })
}

/// The labels of a sample up to its closing brace, and what follows it.
fn labels(mut s: &str) -> Option<(HashMap<&str, String>, &str)> {
    let mut out = HashMap::new();
    loop {
        s = s.trim_start_matches(',');
        if let Some(rest) = s.strip_prefix('}') {
            return Some((out, rest));
        }
        let (name, rest) = s.split_once("=\"")?;
        let mut value = String::new();
        let mut chars = rest.char_indices();
        let end = loop {
            match chars.next()? {
                (i, '"') => break i,
                (_, '\\') => match chars.next()?.1 {
                    'n' => value.push('\n'),
                    c => value.push(c),
                },
                (_, c) => value.push(c),
            }
        };
        out.insert(name, value);
        s = &rest[end + 1..];
    }
}

/// `s` on one line, without control or format characters, at most
/// [`DEVICE_MAX`] bytes long.
fn tidy(s: &str) -> String {
    let words = s.split(|c: char| c.is_whitespace() || c.is_control());
    let line: Vec<&str> = words.filter(|w| !w.is_empty()).collect();
    text::clean_to(&line.join(" "), DEVICE_MAX)
}

/// What the leases say of one client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Leased {
    /// Its addresses with when each lease expires (Unix seconds), the one
    /// expiring last first.
    pub addresses: Vec<(IpAddr, u64)>,
    pub hostname: Option<String>,
    pub device: Option<String>,
}

impl Leased {
    /// When its last lease expires.
    pub fn expires(&self) -> Option<u64> {
        self.addresses.first().map(|&(_, e)| e)
    }

    /// The same, without the leases expired by `now` (Unix seconds); `None`
    /// when none is left.
    pub fn at(&self, now: u64) -> Option<Leased> {
        let addresses: Vec<_> = self
            .addresses
            .iter()
            .filter(|(_, e)| *e > now)
            .copied()
            .collect();
        (!addresses.is_empty()).then(|| Leased {
            addresses,
            ..self.clone()
        })
    }
}

/// How one exporter's last read went.
#[derive(Debug, Clone, Default)]
pub struct Exporter {
    /// What it last gave.
    pub read: Read,
    /// Whether the last read worked (`None` before the first), and when
    /// one last did.
    pub up: Option<bool>,
    pub last_ok: Option<SystemTime>,
}

/// The leases of every exporter, and their union by client.
#[derive(Debug, Default)]
pub struct Leases {
    pub exporters: BTreeMap<String, Exporter>,
    by_mac: BTreeMap<[u8; 6], Leased>,
}

impl Leases {
    /// The leases of `exporters`, each by its `host:port`, none read yet.
    pub fn new(exporters: &[Server]) -> Self {
        let exporters = exporters
            .iter()
            .map(|e| (e.to_string(), Exporter::default()));
        Leases {
            exporters: exporters.collect(),
            by_mac: BTreeMap::new(),
        }
    }

    /// Takes a read of `exporter`, or that there is none this time. True when
    /// the union changed.
    pub fn take(&mut self, exporter: &str, read: Result<Read, ()>, now: SystemTime) -> bool {
        let Some(e) = self.exporters.get_mut(exporter) else {
            return false;
        };
        match read {
            Ok(read) => {
                e.read = read;
                e.up = Some(true);
                e.last_ok = Some(now);
            }
            Err(()) => e.up = Some(false),
        }
        let union = union(self.exporters.values().flat_map(|e| &e.read.leases));
        let changed = union != self.by_mac;
        self.by_mac = union;
        changed
    }

    /// What the leases say of `mac` at `now`.
    pub fn of(&self, mac: &[u8; 6], now: SystemTime) -> Option<Leased> {
        self.by_mac.get(mac)?.at(unix(now).as_secs())
    }

    /// Every client with a lease at `now`, by MAC.
    pub fn all(&self, now: SystemTime) -> impl Iterator<Item = ([u8; 6], Leased)> + '_ {
        let now = unix(now).as_secs();
        self.by_mac
            .iter()
            .filter_map(move |(m, l)| Some((*m, l.at(now)?)))
    }
}

/// The leases by client: each address once, with its newest expiry; the
/// host name and device of the lease that expires last.
fn union<'a>(leases: impl Iterator<Item = &'a Lease>) -> BTreeMap<[u8; 6], Leased> {
    let mut newest: BTreeMap<([u8; 6], IpAddr), &Lease> = BTreeMap::new();
    for l in leases {
        let e = newest.entry((l.mac, l.ip)).or_insert(l);
        if l.expires > e.expires {
            *e = l;
        }
    }
    let mut by_mac: BTreeMap<[u8; 6], Vec<&Lease>> = BTreeMap::new();
    for l in newest.into_values() {
        by_mac.entry(l.mac).or_default().push(l);
    }
    let leased = by_mac.into_iter().map(|(m, mut ls)| {
        ls.sort_by(|a, b| b.expires.cmp(&a.expires).then(a.ip.cmp(&b.ip)));
        let named = |f: fn(&Lease) -> &Option<String>| ls.iter().find_map(|l| f(l).clone());
        let leased = Leased {
            addresses: ls.iter().map(|l| (l.ip, l.expires)).collect(),
            hostname: named(|l| &l.hostname),
            device: named(|l| &l.device),
        };
        (m, leased)
    });
    leased.collect()
}

/// Reads every exporter each [`EVERY`] for the life of the process, one
/// task per read so a slow exporter holds up no other; a change of an
/// exporter's state, or of how many of its samples are no lease, is logged
/// once, a failure of mutual TLS counted.
pub async fn supervise(state: Shared, settings: Settings) {
    let mut every = interval(EVERY);
    let tls = settings.tls.map(Arc::new);
    loop {
        every.tick().await;
        for server in &settings.exporters {
            let (state, server, tls) = (state.clone(), server.clone(), tls.clone());
            tokio::spawn(async move {
                let exporter = server.to_string();
                let read = read(&server, tls.as_deref()).await;
                if let Err(f) = &read {
                    state.write().tls_failures.count(Endpoint::Leases, f);
                }
                let read = read.map(|text| parse(&text));
                let was = state.read().leases.exporters.get(&exporter).cloned();
                let was = was.unwrap_or_default();
                let say =
                    |what: String| eprintln!("u6e-controller: leases from {exporter}: {what}");
                if was.up != Some(read.is_ok()) {
                    match &read {
                        Err(e) => say(e.to_string()),
                        Ok(r) => say(format!("{} active", r.leases.len())),
                    }
                }
                if let Ok(r) = &read
                    && r.refused != was.read.refused
                {
                    say(format!("{} samples that are no lease", r.refused));
                }
                let read = read.map_err(|_| ());
                state
                    .write()
                    .take_leases(&exporter, read, SystemTime::now());
            });
        }
    }
}

/// The exposition of the exporter `server`, over mutual TLS with `tls`.
pub async fn read(server: &Server, tls: Option<&mtls::Files>) -> Result<String, mtls::Failure> {
    mtls::get(tls, server, "/metrics", BODY_MAX, TIMEOUT).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The exporter's own spelling: labels sorted by name, the value in
    /// exponent form, a host name with its root dot.
    const EXPOSITION: &str = r#"# HELP kea_lease_expiry_timestamp_seconds When an active lease expires, with its device.
# TYPE kea_lease_expiry_timestamp_seconds gauge
kea_lease_expiry_timestamp_seconds{device="",family="ipv4",hostname="tablet",ip="192.0.2.55",mac="02:00:00:00:00:01",subnet_id="1"} 1.793572772e+09
kea_lease_expiry_timestamp_seconds{device="Kitchen \"esp\"\nsensor",family="ipv4",hostname="laptop.",ip="192.0.2.132",mac="02:00:00:00:00:02",subnet_id="1"} 1.793585123e+09
kea_lease_expiry_timestamp_seconds{device="",family="ipv6",hostname="<b>x</b>",ip="2001:db8::2",mac="02:00:00:00:00:02",subnet_id="7"} 1.7935e+09
kea_lease_expiry_timestamp_seconds{device="",family="ipv4",hostname="",ip="not-an-ip",mac="02:00:00:00:00:03",subnet_id="1"} 1.79e+09
kea_subnet_addresses{family="ipv4",kind="assigned",subnet="192.0.2.0/24",subnet_id="1"} 28
"#;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn server(s: &str) -> Server {
        Server::parse(s, None).unwrap()
    }

    fn mac(last: u8) -> [u8; 6] {
        [2, 0, 0, 0, 0, last]
    }

    #[test]
    fn the_leases_are_read_from_the_exporters_text() {
        let Read { leases, refused } = parse(EXPOSITION);
        assert_eq!((leases.len(), refused), (3, 1));
        assert_eq!(
            leases[0],
            Lease {
                mac: mac(1),
                ip: ip("192.0.2.55"),
                hostname: Some("tablet".into()),
                device: None,
                expires: 1_793_572_772,
            }
        );
        assert_eq!(leases[1].hostname.as_deref(), Some("laptop"));
        assert_eq!(leases[1].device.as_deref(), Some("Kitchen \"esp\" sensor"));
        // A host name that is not one is dropped, the lease kept.
        assert_eq!(
            (leases[2].ip, &leases[2].hostname),
            (ip("2001:db8::2"), &None)
        );
        let sta = "mac=\"02:00:00:00:00:01\"";
        for bad in [
            format!("{{{sta}}} 1"),
            "{ip=\"192.0.2.1\",mac=\"x\"} 1".into(),
            "{ip=\"192.0.2.1\",mac=\"01:00:5e:00:00:01\"} 1".into(),
            format!("{{ip=\"192.0.2.1\",{sta}}} NaN"),
            format!("{{ip=\"192.0.2.1\",{sta}}} +Inf"),
            // Past what milliseconds of it could be told in.
            format!("{{ip=\"192.0.2.1\",{sta}}} 1e18"),
            format!("{{ip=\"192.0.2.1\",{sta}"),
        ] {
            let none = Read {
                leases: Vec::new(),
                refused: 1,
            };
            assert_eq!(parse(&format!("{FAMILY}{bad}")), none, "{bad}");
        }
    }

    #[test]
    fn devices_are_one_short_line() {
        assert_eq!(tidy(" a\tb \n c "), "a b c");
        assert_eq!(tidy("a\u{202e}b"), "ab");
        assert_eq!(tidy(&"é".repeat(100)).len(), 128);
    }

    fn lease(last: u8, ip_: &str, host: Option<&str>, expires: u64) -> Lease {
        Lease {
            mac: mac(last),
            ip: ip(ip_),
            hostname: host.map(str::to_owned),
            device: None,
            expires,
        }
    }

    #[test]
    fn the_union_keeps_the_newest_expiry_of_each_address() {
        let t = UNIX_EPOCH + Duration::from_secs(1000);
        let mut l = Leases::new(&[server("a:9100"), server("b:9100")]);
        let gave = |leases| Ok(Read { leases, refused: 0 });
        let a = vec![
            lease(1, "192.0.2.1", Some("old"), 2000),
            lease(2, "192.0.2.2", None, 3000),
        ];
        assert!(l.take("a:9100", gave(a), t));
        let b = vec![
            lease(1, "192.0.2.1", Some("new"), 2500),
            lease(1, "2001:db8::1", None, 2200),
        ];
        assert!(l.take("b:9100", gave(b), t));
        let one = l.of(&mac(1), t).unwrap();
        assert_eq!(
            one.addresses,
            [(ip("192.0.2.1"), 2500), (ip("2001:db8::1"), 2200)]
        );
        assert_eq!(
            (one.hostname.as_deref(), one.expires()),
            (Some("new"), Some(2500))
        );
        // A failed read keeps the exporter's last leases, until they expire.
        assert!(!l.take("a:9100", Err(()), t));
        assert_eq!(
            (l.exporters["a:9100"].up, l.exporters["b:9100"].up),
            (Some(false), Some(true))
        );
        assert!(l.of(&mac(2), t).is_some());
        let later = UNIX_EPOCH + Duration::from_secs(2300);
        assert_eq!(
            l.of(&mac(1), later).unwrap().addresses,
            [(ip("192.0.2.1"), 2500)]
        );
        assert_eq!(l.all(later).count(), 2);
        assert_eq!(l.of(&mac(1), UNIX_EPOCH + Duration::from_secs(2500)), None);
        // Unknown exporters are not taken.
        assert!(!l.take("c:9100", gave(vec![lease(9, "192.0.2.9", None, 9000)]), t));
    }

    #[tokio::test]
    async fn an_exporter_is_read_over_http() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server(&listener.local_addr().unwrap().to_string());
        let serve = |answer: &'static str| {
            let listener = &listener;
            async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut ask = [0; 1024];
                let n = s.read(&mut ask).await.unwrap();
                assert!(ask[..n].starts_with(b"GET /metrics HTTP/1.0\r\n"));
                s.write_all(answer.as_bytes()).await.unwrap();
            }
        };
        let ok = format!("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n{EXPOSITION}");
        let (text, ()) = tokio::join!(read(&addr, None), serve(Box::leak(ok.into_boxed_str())));
        assert_eq!(parse(&text.unwrap()).leases.len(), 3);
        let (r, ()) = tokio::join!(read(&addr, None), serve("HTTP/1.0 503 Busy\r\n\r\n"));
        assert!(r.unwrap_err().to_string().contains("503"));
        let gz = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nxx";
        let (r, ()) = tokio::join!(read(&addr, None), serve(gz));
        assert_eq!(r.unwrap_err().to_string(), "the body is encoded");
        drop(listener);
        assert!(read(&addr, None).await.is_err());
    }

    /// With `tls` an exporter is read over mutual TLS by the name it is
    /// listed with, the controller's certificate presented; the
    /// certificate missing fails the read, counted as such.
    #[tokio::test]
    async fn an_exporter_is_read_over_mutual_tls() {
        use crate::mtls::testing::{self, files, leaf};
        use crate::state::State;
        let me = files("controller");
        let admitted = ["controller.example.org"];
        let (addr, seen) = testing::server("127.0.0.1", "server1", &admitted, EXPOSITION).await;
        let port = addr.rsplit_once(':').unwrap().1;
        let by_name = server(&format!("localhost:{port}"));
        let addr = server(&addr);
        let text = read(&by_name, Some(&me)).await.unwrap();
        assert_eq!(parse(&text).leases.len(), 3);
        assert_eq!(seen.lock().unwrap()[0], Ok(leaf("controller")));
        let missing = mtls::Files {
            cert: "/nonexistent/cert.pem".into(),
            ..me
        };
        let e = read(&addr, Some(&missing)).await.unwrap_err();
        assert!(matches!(e, mtls::Failure::Certificate(_)), "{e}");
        let state = Shared::new(State::new([]).with_tls([Endpoint::Leases]));
        let settings = Settings {
            exporters: vec![addr],
            tls: Some(missing),
        };
        tokio::spawn(supervise(state.clone(), settings));
        let counted = (Endpoint::Leases, mtls::Reason::Certificate);
        for _ in 0..100 {
            if state.read().tls_failures.counts.get(&counted) == Some(&1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(state.read().tls_failures.counts.get(&counted), Some(&1));
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "nothing reached the exporter"
        );
    }
}
