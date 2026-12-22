//! Reverse DNS, through the system resolver, of two kinds of addresses: a
//! client's own, as its flows show them, which name it when neither the DHCP
//! server's device nor the client's own host name does (a static client's
//! PTR, typically); and the far ends of the flows a UI watches, shown under
//! each address, and of the destinations a client's traffic page shows
//! (`traffic`). A name is confirmed (FCrDNS) when its own forward lookup
//! gives the address back; a client may set its PTR to anything.
//!
//! Each address is looked up at most once at a time, [`LOOKUPS`] at most at
//! once. A confirmed name is kept for [`FOUND_TTL`], one that is not, or the
//! lack of one, for [`MISSING_TTL`], as a resolver that failed says no more
//! than that; past that the next flows that show the address look it up
//! again, and the old name is shown until the answer comes. At most
//! [`CAPACITY`] addresses are known, the one whose answer goes stale first
//! forgotten for a new one; while every one known is being looked up, a new
//! one waits for the next flows.

use std::collections::{BTreeMap, HashMap};
use std::ffi::CStr;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use u6e_proto::msg::Flow;

use crate::fetch::NAME_MAX;
use crate::state::Shared;

pub const FOUND_TTL: Duration = Duration::from_secs(3600);
pub const MISSING_TTL: Duration = Duration::from_secs(600);
/// Lookups at once: a resolver that does not answer holds each for seconds.
pub const LOOKUPS: usize = 8;
/// The addresses known at once.
pub const CAPACITY: usize = 4096;
/// The largest name `getnameinfo` gives (`NI_MAXHOST` of `<netdb.h>`).
const HOST_MAX: usize = 1025;

/// Lookups that block, run off the async workers.
pub trait Resolve: Send + Sync + 'static {
    fn reverse(&self, ip: IpAddr) -> Option<String>;
    /// The addresses `name` resolves to.
    fn forward(&self, name: &str) -> Vec<IpAddr>;
}

/// An address's reverse name, and whether it is forward-confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    pub confirmed: bool,
}

/// The C library's resolver (`getnameinfo`): `/etc/hosts`, then the DNS
/// servers of `/etc/resolv.conf`.
pub struct System;

impl Resolve for System {
    fn reverse(&self, ip: IpAddr) -> Option<String> {
        // SAFETY: both are plain C structs, valid when zeroed.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match ip {
            IpAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.octets()),
                    },
                    // SAFETY: as above.
                    ..unsafe { std::mem::zeroed() }
                };
                // SAFETY: sockaddr_storage is larger than any sockaddr.
                unsafe { std::ptr::write((&raw mut storage).cast(), sa) };
                size_of::<libc::sockaddr_in>()
            }
            IpAddr::V6(v6) => {
                let sa = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.octets(),
                    },
                    // SAFETY: as above.
                    ..unsafe { std::mem::zeroed() }
                };
                // SAFETY: as above.
                unsafe { std::ptr::write((&raw mut storage).cast(), sa) };
                size_of::<libc::sockaddr_in6>()
            }
        };
        let mut host = [0 as libc::c_char; HOST_MAX];
        // SAFETY: the address is `len` initialized bytes, the buffer's length
        // is passed with it, and NI_NAMEREQD makes a missing name an error
        // rather than the address spelled out.
        let r = unsafe {
            libc::getnameinfo(
                (&raw const storage).cast(),
                len as libc::socklen_t,
                host.as_mut_ptr(),
                host.len() as libc::socklen_t,
                std::ptr::null_mut(),
                0,
                libc::NI_NAMEREQD,
            )
        };
        if r != 0 {
            return None;
        }
        // SAFETY: getnameinfo wrote a terminated string into the buffer.
        let name = unsafe { CStr::from_ptr(host.as_ptr()) };
        clean(name.to_str().ok()?)
    }

    fn forward(&self, name: &str) -> Vec<IpAddr> {
        // getaddrinfo, through the same hosts file and servers.
        (name, 0)
            .to_socket_addrs()
            .map(|a| a.map(|a| a.ip()).collect())
            .unwrap_or_default()
    }
}

/// `name` without its root dot, if it is a host name. A client may register
/// whatever it likes, so nothing else is shown.
pub(crate) fn clean(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    (!name.is_empty() && name.len() <= NAME_MAX && name.chars().all(ok)).then(|| name.to_owned())
}

/// What is known of one address.
struct Entry {
    /// The name last found; kept while a newer lookup is out.
    name: Option<Name>,
    /// When the answer is stale.
    until: Instant,
    pending: bool,
}

/// The names of the addresses seen.
#[derive(Default)]
pub struct Names {
    entries: HashMap<IpAddr, Entry>,
}

impl Names {
    /// The addresses of `wanted` to look up now, marked as in flight: those
    /// never looked up and those whose answer is stale, unless a lookup is
    /// out already.
    pub fn due(&mut self, wanted: impl IntoIterator<Item = IpAddr>, now: Instant) -> Vec<IpAddr> {
        let mut out = Vec::new();
        for ip in wanted {
            if !self.entries.contains_key(&ip) && self.entries.len() >= CAPACITY && !self.evict() {
                continue;
            }
            let e = self.entries.entry(ip).or_insert(Entry {
                name: None,
                until: now,
                pending: false,
            });
            if !e.pending && e.until <= now {
                e.pending = true;
                out.push(ip);
            }
        }
        out
    }

    /// Takes the answer of a lookup of `ip`; true when its name changed.
    pub fn answer(&mut self, ip: IpAddr, name: Option<Name>, now: Instant) -> bool {
        let ttl = if name.as_ref().is_some_and(|n| n.confirmed) {
            FOUND_TTL
        } else {
            MISSING_TTL
        };
        let e = self.entries.entry(ip).or_insert(Entry {
            name: None,
            until: now,
            pending: true,
        });
        e.pending = false;
        e.until = now + ttl;
        let changed = e.name != name;
        e.name = name;
        changed
    }

    /// Forgets the address whose answer goes stale first, of those not
    /// being looked up; false when every one is.
    fn evict(&mut self) -> bool {
        let idle = self.entries.iter().filter(|(_, e)| !e.pending);
        let Some(ip) = idle.min_by_key(|(_, e)| e.until).map(|(ip, _)| *ip) else {
            return false;
        };
        self.entries.remove(&ip);
        true
    }

    pub fn get(&self, ip: &IpAddr) -> Option<&Name> {
        self.entries.get(ip)?.name.as_ref()
    }

    /// Forgets the addresses no flow has shown for a while.
    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| e.pending || e.until + FOUND_TTL > now);
    }
}

/// Runs lookups, a few at a time, through one resolver.
#[derive(Clone)]
pub struct Lookups {
    pub resolver: Arc<dyn Resolve>,
    permits: Arc<Semaphore>,
}

impl Lookups {
    pub fn new(resolver: Arc<dyn Resolve>) -> Self {
        Lookups {
            resolver,
            permits: Arc::new(Semaphore::new(LOOKUPS)),
        }
    }

    /// The name of `ip` and whether it resolves back to `ip`, looked up on
    /// a blocking thread when a permit is free.
    pub async fn reverse(&self, ip: IpAddr) -> Option<Name> {
        let _permit = self.permits.acquire().await.ok()?;
        let resolver = Arc::clone(&self.resolver);
        tokio::task::spawn_blocking(move || {
            let name = resolver.reverse(ip)?;
            let confirmed = resolver.forward(&name).contains(&ip);
            Some(Name { name, confirmed })
        })
        .await
        .ok()
        .flatten()
    }
}

/// Looks each of `due` up in a task of its own, its answer into `state`.
pub fn look_up(state: &Shared, lookups: &Lookups, due: Vec<IpAddr>) {
    for ip in due {
        let (state, lookups) = (state.clone(), lookups.clone());
        tokio::spawn(async move {
            let name = lookups.reverse(ip).await;
            state.write().named(ip, name, Instant::now());
        });
    }
}

/// A client's own addresses as its flows show them (the end each flow says
/// is the client's), the one in most flows first.
pub fn addresses(flows: &[Flow]) -> Vec<IpAddr> {
    let mut seen: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for f in flows {
        *seen.entry(f.client().0).or_default() += 1;
    }
    let mut by_use: Vec<_> = seen.into_iter().collect();
    // Stable: equal counts keep the lowest address first.
    by_use.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    by_use.into_iter().map(|(ip, _)| ip).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn flow(src: &str, dst: &str, client_is_src: bool) -> Flow {
        Flow {
            proto: 6,
            src: ip(src),
            sport: 50000,
            dst: ip(dst),
            dport: 443,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            offloaded: false,
            age_s: 0,
            client_is_src,
        }
    }

    #[test]
    fn a_clients_addresses_are_its_own_ends() {
        let flows = [
            flow("192.0.2.10", "198.51.100.1", true),
            flow("2001:db8::10", "2001:db8:1::1", true),
            flow("192.0.2.10", "198.51.100.2", true),
            // Opened from outside: the client is the far end, never the opener.
            flow("198.51.100.3", "2001:db8::20", false),
            flow("198.51.100.3", "2001:db8::20", false),
            flow("198.51.100.3", "2001:db8::20", false),
        ];
        assert_eq!(
            addresses(&flows),
            [ip("2001:db8::20"), ip("192.0.2.10"), ip("2001:db8::10")]
        );
        assert_eq!(addresses(&[]), Vec::<IpAddr>::new());
    }

    fn nm(name: &str, confirmed: bool) -> Name {
        Name {
            name: name.into(),
            confirmed,
        }
    }

    fn name(n: &Names, ip: IpAddr) -> Option<&str> {
        n.get(&ip).map(|x| x.name.as_str())
    }

    #[test]
    fn lookups_are_one_at_a_time_and_cached() {
        let mut n = Names::default();
        let t0 = Instant::now();
        let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!(n.due([a, b], t0), [a, b]);
        // In flight: not asked again.
        assert!(n.due([a, b], t0).is_empty());
        assert!(n.answer(a, Some(nm("host-a.example", true)), t0));
        assert!(!n.answer(b, None, t0));
        assert_eq!((name(&n, a), name(&n, b)), (Some("host-a.example"), None));
        // The missing name is asked again after ten minutes, the found one
        // after an hour, and stays shown meanwhile.
        let later = |s| t0 + Duration::from_secs(s);
        assert!(n.due([a, b], later(599)).is_empty());
        assert_eq!(n.due([a, b], later(600)), [b]);
        assert!(n.due([a, b], later(3599)).is_empty());
        assert_eq!(n.due([a, b], later(3600)), [a]);
        assert_eq!(name(&n, a), Some("host-a.example"));
        assert!(!n.answer(a, Some(nm("host-a.example", true)), later(3600)));
        // A name that stops resolving back is a change too.
        assert!(n.answer(a, Some(nm("host-a.example", false)), later(3600)));
        // One not confirmed, for want of an answer maybe, is asked again as a
        // missing one is.
        assert!(n.due([a], later(4199)).is_empty());
        assert_eq!(n.due([a], later(4200)), [a]);
        assert!(n.answer(a, Some(nm("renamed.example", true)), later(3600)));
        // Not seen for a while: forgotten, unless a lookup is out (b's
        // since 600 s, c's).
        let c = ip("192.0.2.3");
        assert_eq!(n.due([c], later(9000)), [c]);
        n.prune(later(14400));
        assert_eq!(n.get(&a), None);
        let mut kept: Vec<_> = n.entries.keys().copied().collect();
        kept.sort();
        assert_eq!(kept, [b, c]);
    }

    #[test]
    fn the_cache_forgets_what_goes_stale_first() {
        let mut n = Names::default();
        let t0 = Instant::now();
        let v4 = |i: usize| IpAddr::from([10, (i >> 16) as u8, (i >> 8) as u8, i as u8]);
        let all: Vec<IpAddr> = (0..CAPACITY).map(v4).collect();
        assert_eq!(n.due(all.iter().copied(), t0).len(), CAPACITY);
        // Answered one second apart: the first answered goes stale first.
        for (i, ip) in all.iter().enumerate() {
            n.answer(*ip, None, t0 + Duration::from_secs(i as u64));
        }
        let new = ip("192.0.2.1");
        assert_eq!(n.due([new], t0), [new]);
        assert_eq!(n.entries.len(), CAPACITY);
        assert!(!n.entries.contains_key(&all[0]) && n.entries.contains_key(&all[1]));
        // Lookups out are never forgotten: with all of them out, a new
        // address waits, and the cache keeps its size.
        let mut busy = Names::default();
        busy.due(all.iter().copied(), t0);
        assert!(busy.due([new], t0).is_empty());
        assert_eq!(busy.entries.len(), CAPACITY);
        assert_eq!(busy.get(&new), None);
    }

    #[test]
    fn only_host_names_are_kept() {
        assert_eq!(clean("tab.lan.example."), Some("tab.lan.example".into()));
        assert_eq!(clean("esp_32-kitchen"), Some("esp_32-kitchen".into()));
        for bad in ["", ".", "a b", "<b>x</b>", "x\n", "é.example"] {
            assert_eq!(clean(bad), None, "{bad:?}");
        }
        assert_eq!(clean(&"a".repeat(254)), None);
    }

    #[test]
    fn the_system_resolver_reads_the_hosts_file() {
        // Every system names its loopback address in /etc/hosts.
        let name = System.reverse(ip("127.0.0.1"));
        assert!(name.is_some_and(|n| !n.is_empty()));
        assert!(System.forward("localhost").contains(&ip("127.0.0.1")));
    }

    /// Names 192.0.2.1 and .2; only .1's name resolves back to it.
    struct Ptr;

    impl Resolve for Ptr {
        fn reverse(&self, ip: IpAddr) -> Option<String> {
            Some(format!("host-{ip}.example"))
        }

        fn forward(&self, name: &str) -> Vec<IpAddr> {
            match name {
                "host-192.0.2.1.example" => vec![ip("192.0.2.1")],
                "host-192.0.2.2.example" => vec![ip("192.0.2.9")],
                _ => Vec::new(),
            }
        }
    }

    #[tokio::test]
    async fn a_name_is_confirmed_when_it_resolves_back() {
        let l = Lookups::new(Arc::new(Ptr));
        let one = l.reverse(ip("192.0.2.1")).await.unwrap();
        let two = l.reverse(ip("192.0.2.2")).await.unwrap();
        assert_eq!((one.confirmed, two.confirmed), (true, false));
        assert_eq!(two.name, "host-192.0.2.2.example");
    }
}
