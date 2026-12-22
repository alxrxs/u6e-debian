//! The AP's resident agent: the neighbor report exchange between APs, the
//! management network check and the state line for the syslog collector, as
//! its own user, with no capabilities (see prep-rootfs.sh for the unit).
//!
//!   u6e-agent --listen <address> --port <port> --gateway <address> [--arm]
//!             [--peer <address>]...
//!             [--controller <host:port> --key <path> --controller-key <hex>
//!              [--config-key <hex>]]
//!   u6e-agent --print-snapshot
//!   u6e-agent --print-flows [--full]
//!   u6e-agent --config-helper [--config-key <hex>]
//!   u6e-agent --publish-config-hash
//!
//! With the three controller options it is also the controller's end on the AP
//! (see `link`), and with the public half of the controller's configuration
//! key too, it applies the Wi-Fi configurations signed with it (`apply`).
//!
//! `--print-snapshot` and `--print-flows` print what the link would send now,
//! the latter with what reading it cost. `--config-helper` is another process,
//! root's, which systemd starts for each request of the agent's (`helper`).
//! `--publish-config-hash` publishes what that does after each install, for
//! u6e-wifi to run at boot.

#![warn(clippy::undocumented_unsafe_blocks)]

mod apply;
mod capture;
mod clientsock;
mod collect;
mod command;
mod deadline;
mod dial;
mod ecm;
mod events;
mod guards;
mod helper;
mod hostapd;
mod kmsg;
mod limits;
mod link;
mod measure;
mod neighbors;
mod netcheck;
mod nl80211;
mod passed;
mod rates;
mod regdomain;
mod spectrum;
mod speedtest;
mod stainfo;
mod stats;
mod steer;
mod wificonf;

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use std::{env, process, thread};

use u6e_proto::frame::write_frame;
use u6e_proto::local::{self, cpu};
use u6e_proto::mac;
use u6e_proto::msg::AgentMsg;
use u6e_proto::tls::Identity;

/// The state line: first 2 minutes after start, then every 5.
const STATS_FIRST: Duration = Duration::from_secs(120);
const STATS_EVERY: Duration = Duration::from_secs(300);

/// Where and as whom the telemetry link connects, and whose configurations
/// it applies.
struct LinkArgs {
    controller: String,
    key: String,
    controller_key: [u8; 32],
    config_key: Option<[u8; 32]>,
}

struct Args {
    listen: IpAddr,
    port: u16,
    gateway: Ipv4Addr,
    arm: bool,
    peers: Vec<IpAddr>,
    link: Option<LinkArgs>,
}

fn args(mut a: impl Iterator<Item = String>) -> Option<Args> {
    let (mut listen, mut port, mut gateway, mut arm, mut peers) =
        (None, None, None, false, Vec::new());
    let (mut controller, mut key, mut controller_key) = (None, None, None);
    let mut config_key = None;
    while let Some(k) = a.next() {
        match k.as_str() {
            "--listen" => listen = Some(a.next()?.parse().ok()?),
            "--port" => port = Some(a.next()?.parse().ok()?),
            "--gateway" => gateway = Some(a.next()?.parse().ok()?),
            "--arm" => arm = true,
            "--peer" => peers.push(a.next()?.parse().ok()?),
            "--controller" => controller = Some(a.next()?),
            "--key" => key = Some(a.next()?),
            "--controller-key" => controller_key = Some(mac::unhex(&a.next()?)?),
            "--config-key" => config_key = Some(mac::unhex(&a.next()?)?),
            _ => return None,
        }
    }
    let link = match (controller, key, controller_key) {
        (Some(controller), Some(key), Some(controller_key)) => Some(LinkArgs {
            controller,
            key,
            controller_key,
            config_key,
        }),
        (None, None, None) if config_key.is_none() => None,
        _ => return None,
    };
    Some(Args {
        listen: listen?,
        port: port?,
        gateway: gateway?,
        arm,
        peers,
        link,
    })
}

/// Starts the telemetry link and the events thread that feeds it. The
/// agent's other duties do not depend on either, so a failure here is
/// logged and they carry on. Commands steer to `targets` and hold their
/// blocks in `blocks`.
fn start_link(
    l: LinkArgs,
    collector: &Arc<Mutex<collect::Collector>>,
    targets: &Arc<Mutex<Vec<neighbors::Target>>>,
    blocks: &Arc<command::Blocks>,
) {
    let identity = fs::read_to_string(&l.key)
        .map_err(|e| e.to_string())
        .and_then(|pem| Identity::from_pem(&pem).map_err(|e| e.to_string()));
    let identity = match identity {
        Ok(i) => i,
        Err(e) => {
            eprintln!("u6e-agent: {}: {e}; no link to the controller", l.key);
            return;
        }
    };
    let (run, ctrl) = (clientsock::run_dir(), Path::new(hostapd::DIR));
    // The events and the measurements' reports, which go out as events.
    let (tx, rx) = sync_channel(link::EVENTS_MAX);
    let commands = apply::Radios::open(&run, ctrl).and_then(|radios| {
        let (targets, blocks) = (Arc::clone(targets), Arc::clone(blocks));
        command::Commands::open(&run, ctrl, targets, blocks, radios, tx.clone())
    });
    let hello = link::local_hello();
    let worker = hostapd::Hostapd::bind(&run, "apply", ctrl).and_then(|h| {
        let mut a = apply::Apply::new(
            h,
            helper::Client::new(),
            Box::new(apply::NlPhy::default()),
            Arc::clone(targets),
            l.config_key,
            hello.ap.clone(),
            hello.built_ms(),
        );
        apply::Worker::new(move |c, last: Option<&_>| a.run(c, last))
    });
    let (mut commands, worker) = match (commands, worker) {
        (Ok(c), Ok(w)) => (c, w),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!(
                "u6e-agent: hostapd control socket for commands: {e}; no link to the controller"
            );
            return;
        }
    };
    if let Err(e) = events::Events::spawn(tx) {
        eprintln!("u6e-agent: events: {e}; the link carries snapshots only");
    }
    let cfg = link::Config::new(l.controller, identity, l.controller_key, hello);
    let (collector, flows) = (Arc::clone(collector), Arc::clone(collector));
    spawn_or_log("link", move || {
        let duties = link::Duties {
            snapshot: Box::new(move |seq| lock(&collector).snapshot(seq)),
            flows: Box::new(move |seq, stations, full| lock(&flows).flows(seq, stations, full)),
            command: Box::new(move |c, last| commands.run(c, last)),
            applier: Box::new(worker),
        };
        link::run(cfg, duties, rx)
    });
}

/// The root helper: one request on the connection systemd passes as stdin,
/// answered there, from a member of the agent's group only. It takes
/// configurations signed for this AP alone with the key whose public half is
/// `signer`.
fn config_helper(signer: Option<[u8; 32]>) -> ! {
    let mut conn = local::agent_connection().unwrap_or_else(|e| {
        eprintln!("u6e-agent: config helper: {e}");
        process::exit(1);
    });
    let hello = link::local_hello();
    let floor = hello.built_ms();
    let server = helper::Server::new(signer, hello.ap, floor);
    if let Err(e) = server.serve(&mut conn) {
        eprintln!("u6e-agent: config helper: {e}");
        process::exit(1);
    }
    process::exit(0);
}

/// Starts a thread for a duty the 802.11k exchange and the network check do
/// not depend on; if it cannot start (no threads left), that is logged and
/// they carry on.
fn spawn_or_log(name: &str, f: impl FnOnce() + Send + 'static) {
    if let Err(e) = thread::Builder::new().name(name.into()).spawn(f) {
        eprintln!("u6e-agent: {name}: {e}; carrying on without it");
    }
}

/// Prints the flows of this AP's stations as the link would send them, and
/// on stderr what the read of ECM's table cost.
fn print_flows(nss_load: Option<fs::File>, full: bool) {
    let mut c = collect::Collector::new(nss_load);
    let stations: Vec<_> = c.snapshot(0).stations.iter().map(|s| s.mac).collect();
    let (used, start) = (cpu(), Instant::now());
    let Some(table) = c.connections() else {
        // It has said why. Its client sockets go with it.
        drop(c);
        process::exit(1);
    };
    let flows = table.flows(1, &stations, full);
    let (used, wall) = (cpu() - used, start.elapsed());
    let mut frame = Vec::new();
    // Into a Vec: it cannot fail.
    let _ = write_frame(&mut frame, &AgentMsg::Flows(flows.clone()));
    println!("{flows:#?}");
    eprintln!(
        "{} connections (complete: {}, {} without slow path counts), {} of {} stations with some: {:.1} ms CPU, {:.1} ms wall, {} B framed",
        table.conns.len(),
        table.complete,
        table.without_slow_path,
        flows.clients.len(),
        stations.len(),
        used.as_secs_f64() * 1e3,
        wall.as_secs_f64() * 1e3,
        frame.len(),
    );
}

fn usage() -> ! {
    eprintln!(
        "usage: u6e-agent --listen <address> --port <port> --gateway <address> [--arm]
                 [--peer <address>]...
                 [--controller <host:port> --key <path> --controller-key <hex>
                  [--config-key <hex>]]
       u6e-agent --print-snapshot
       u6e-agent --print-flows [--full]
       u6e-agent --config-helper [--config-key <hex>]
       u6e-agent --publish-config-hash"
    );
    process::exit(2);
}

fn main() {
    let given: Vec<String> = env::args().skip(1).collect();
    let words: Vec<&str> = given.iter().map(String::as_str).collect();
    let nss_load = || passed::take(collect::NSS_LOAD_NAME);
    match words[..] {
        ["--config-helper"] => config_helper(None),
        ["--config-helper", "--config-key", hex] => match mac::unhex(hex) {
            Some(key) => config_helper(Some(key)),
            None => usage(),
        },
        ["--publish-config-hash"] => {
            helper::publish(Path::new(wificonf::DIR), Path::new(wificonf::STATE));
        }
        ["--print-flows"] => print_flows(nss_load(), false),
        ["--print-flows", "--full"] => print_flows(nss_load(), true),
        ["--print-snapshot"] => print_snapshot(nss_load()),
        _ => match args(given.into_iter()) {
            Some(a) => serve(a, nss_load()),
            None => usage(),
        },
    }
}

/// Prints the snapshot the agent would send now.
fn print_snapshot(nss_load: Option<fs::File>) {
    let mut c = collect::Collector::new(nss_load);
    println!("{:#?}", c.snapshot(0));
    let ok = c.has_nl80211();
    // Its client sockets go with it; exit would skip that.
    drop(c);
    if !ok {
        process::exit(1);
    }
}

/// The resident agent.
fn serve(a: Args, nss_load: Option<fs::File>) -> ! {
    let (run, dir) = (clientsock::run_dir(), Path::new(hostapd::DIR));
    let mut h = hostapd::Hostapd::bind(&run, "ctrl", dir).unwrap_or_else(|e| {
        eprintln!("u6e-agent: hostapd control socket: {e}");
        process::exit(1);
    });
    let collector = Arc::new(Mutex::new(collect::Collector::new(nss_load)));
    let peers = a
        .peers
        .iter()
        .map(|&ip| SocketAddr::new(ip, a.port))
        .collect();

    let own = Arc::new(Mutex::new(String::new()));
    let targets = Arc::new(Mutex::new(Vec::new()));
    let blocks = Arc::new(command::Blocks::default());
    let served = Arc::clone(&own);
    let listen = SocketAddr::new(a.listen, a.port);
    thread::spawn(move || neighbors::serve(listen, served));
    let (gateway, arm) = (a.gateway, a.arm);
    thread::spawn(move || netcheck::run(gateway, arm));
    if let Some(l) = a.link {
        start_link(l, &collector, &targets, &blocks);
    }

    let stations = Arc::new(Mutex::new(Vec::new()));
    let counted = Arc::clone(&stations);
    spawn_or_log("state line", move || {
        state_lines(&collector, &counted, STATS_FIRST, STATS_EVERY, |l| {
            println!("{l}");
        })
    });
    let mut neighbors = neighbors::Exchange::new(peers, own, targets);
    loop {
        if let Some(counts) = neighbors.round(&mut h) {
            *lock(&stations) = counts;
        }
        command::reassert(&mut h, &blocks);
        thread::sleep(neighbors::ROUND);
    }
}

/// Prints the state line, on a thread of its own: a snapshot can wait on the
/// collector (the link's, or a slow kernel), and the 802.11k rounds must not.
/// `stations` holds the latest round's stations per BSS.
fn state_lines(
    collector: &Mutex<collect::Collector>,
    stations: &Mutex<Vec<(String, u32)>>,
    first: Duration,
    every: Duration,
    mut emit: impl FnMut(String),
) -> ! {
    thread::sleep(first);
    loop {
        let line = {
            let mut c = lock(collector);
            let snap = c.snapshot(0);
            stats::line(&snap, c.fw_crashes(), &lock(stations))
        };
        emit(line);
        thread::sleep(every);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_line_counts_the_latest_round() {
        let t = u6e_proto::testing::TestDir::new();
        let paths = collect::Paths::under(t.path());
        let collector = Arc::new(Mutex::new(collect::Collector::with_paths(paths)));
        let stations = Arc::new(Mutex::new(vec![("wlan5".to_owned(), 3)]));
        let (tx, rx) = std::sync::mpsc::channel();
        let (c, s) = (Arc::clone(&collector), Arc::clone(&stations));
        let every = Duration::from_millis(20);
        thread::spawn(move || {
            state_lines(&c, &s, Duration::ZERO, every, |l| {
                // The thread outlives the test.
                let _ = tx.send(l);
            })
        });
        let wait = Duration::from_secs(5);
        assert!(rx.recv_timeout(wait).unwrap().contains("clients: wlan5=3 "));
        *stations.lock().unwrap() = vec![("wlan5".to_owned(), 4)];
        let start = Instant::now();
        while !rx.recv_timeout(wait).unwrap().contains("clients: wlan5=4 ") {
            assert!(start.elapsed() < wait, "the count stayed as it was");
        }
    }
}
