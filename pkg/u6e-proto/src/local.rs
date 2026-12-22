//! What the agent and the AP's root helpers share of the system calls they
//! make: the agent's connection to a helper and its request there, the socket
//! or connection systemd passes a helper, the agent's group and the checks of
//! who a client is, the signals that end a process
//! gracefully, the wait on descriptors, and the CPU time used.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;
use std::{env, fs, io, mem, process, ptr};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::frame::{read_frame, write_secret_frame};

/// The agent's group, whose members alone the helpers serve; hostapd's
/// control sockets are its too.
pub const AGENT_GROUP: &str = "u6e-agent";
/// The groups of a peer looked at: an AP's image gives no user more than a
/// few. A peer of more is no member.
const GROUPS_MAX: usize = 64;

/// Connects to the helper listening at `path`. The connection may take `wait`,
/// and so may each read and write after: one that accepts nothing keeps a
/// caller waiting for room in its queue, for good without a bound.
pub fn connect(path: &Path, wait: Duration) -> io::Result<UnixStream> {
    let path = path.as_os_str().as_bytes();
    // SAFETY: a zeroed sockaddr_un is a valid one, filled in below.
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    // Its last byte stays zero.
    if path.len() >= addr.sun_path.len() {
        return Err(io::ErrorKind::InvalidFilename.into());
    }
    for (to, &b) in addr.sun_path.iter_mut().zip(path) {
        *to = b as libc::c_char;
    }
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
    // SAFETY: plain socket creation; the descriptor is owned at once.
    let fd = unsafe { libc::socket(libc::AF_UNIX, kind, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nothing else owns.
    let sock = unsafe { UnixStream::from_raw_fd(fd) };
    sock.set_read_timeout(Some(wait))?;
    // The connection's bound too (SO_SNDTIMEO).
    sock.set_write_timeout(Some(wait))?;
    let len = mem::size_of_val(&addr) as libc::socklen_t;
    // SAFETY: `addr` is a valid sockaddr_un of the size passed.
    if unsafe { libc::connect(fd, (&raw const addr).cast(), len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

/// Asks the helper at `path` for `req`, within `wait` each way: its answer, and
/// the connection, for one that goes on. The request's bytes are wiped, as it
/// may hold secrets.
pub fn ask<T: DeserializeOwned>(
    path: &Path,
    wait: Duration,
    req: &impl Serialize,
) -> io::Result<(UnixStream, T)> {
    let mut sock = connect(path, wait)?;
    write_secret_frame(&mut sock, req)?;
    let answer = read_frame(&mut sock)?;
    Ok((sock, answer))
}

/// The one socket systemd passes (`LISTEN_FDS`, from fd 3).
pub fn listener() -> io::Result<UnixListener> {
    let ours = env::var("LISTEN_PID").ok() == Some(process::id().to_string());
    if !ours || env::var("LISTEN_FDS").ok().as_deref() != Some("1") {
        return Err(io::Error::other("not started by its socket unit"));
    }
    // SAFETY: systemd passed fd 3, a listening socket, to this process alone.
    Ok(unsafe { UnixListener::from_raw_fd(3) })
}

/// The connection systemd passes a helper it starts for each one, as stdin,
/// when a member of the agent's group is at its other end.
pub fn agent_connection() -> io::Result<UnixStream> {
    let gid = agent_gid()?;
    // SAFETY: systemd passed the accepted connection as stdin to this
    // process, which reads it nowhere else.
    let conn = unsafe { UnixStream::from_raw_fd(0) };
    if !member(&conn, gid) {
        return Err(io::Error::other("a peer outside the agent's group"));
    }
    Ok(conn)
}

/// The id of the agent's group on this system.
pub fn agent_gid() -> io::Result<u32> {
    group_id(&fs::read_to_string("/etc/group")?, AGENT_GROUP)
        .ok_or_else(|| io::Error::other(format!("no group {AGENT_GROUP}")))
}

/// The id of group `name` in an /etc/group.
fn group_id(etc_group: &str, name: &str) -> Option<u32> {
    etc_group.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name)).then(|| f.nth(1)?.parse().ok())?
    })
}

/// The credentials of the process at the other end of `sock`.
fn peer(sock: &impl AsRawFd) -> Option<libc::ucred> {
    // SAFETY: a zeroed ucred is a valid one for getsockopt to fill.
    let mut cred: libc::ucred = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` describe a buffer of the size the call takes.
    let r = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    (r == 0).then_some(cred)
}

/// The user id of the process at the other end of `sock`.
pub fn peer_uid(sock: &impl AsRawFd) -> Option<u32> {
    peer(sock).map(|c| c.uid)
}

/// Whether the process at the other end of `sock` is a member of `gid`, as
/// its primary group or one of the others.
pub fn member(sock: &impl AsRawFd, gid: u32) -> bool {
    let fd = sock.as_raw_fd();
    let Some(cred) = peer(sock) else {
        return false;
    };
    if cred.gid == gid {
        return true;
    }
    let mut groups = [0 as libc::gid_t; GROUPS_MAX];
    let mut len = mem::size_of_val(&groups) as libc::socklen_t;
    // SAFETY: `groups` and `len` describe a buffer of the size the call takes.
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERGROUPS,
            groups.as_mut_ptr().cast(),
            &mut len,
        )
    };
    let n = len as usize / mem::size_of::<libc::gid_t>();
    r == 0 && groups[..n.min(groups.len())].contains(&gid)
}

/// A descriptor readable once SIGTERM, SIGINT or SIGHUP arrives; they no
/// longer end the process, so it can tidy up on the way out.
pub fn signals() -> io::Result<OwnedFd> {
    // SAFETY: a zeroed sigset_t is valid for sigemptyset to initialise, and
    // the calls are given valid pointers.
    unsafe {
        let mut set: libc::sigset_t = mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, s);
        }
        if libc::pthread_sigmask(libc::SIG_BLOCK, &set, ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// `fd` to wait on for `events` (`POLLIN`, `POLLOUT`); a negative one is
/// never ready.
pub fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Waits at most `wait`, rounded up to a millisecond, until one of `fds` is
/// ready, each then telling so in its `revents`. A signal ends the wait
/// early with none ready.
pub fn poll(fds: &mut [libc::pollfd], wait: Duration) -> io::Result<()> {
    let ms = i32::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
    // SAFETY: `fds` is a valid array of pollfds of that length.
    if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) } < 0 {
        // What the call left there says nothing.
        fds.iter_mut().for_each(|f| f.revents = 0);
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// Whether `fd` becomes readable (or its other end closes) within `wait`.
pub fn readable(fd: &impl AsRawFd, wait: Duration) -> bool {
    let mut p = [pollfd(fd.as_raw_fd(), libc::POLLIN)];
    poll(&mut p, wait).is_ok() && p[0].revents != 0
}

/// The CPU time this process has used, the kernel's on its behalf included
/// (the kernel splits the two by sampling, so only their sum is exact).
pub fn cpu() -> Duration {
    // SAFETY: a zeroed rusage is a valid one for getrusage to fill.
    let mut u: libc::rusage = unsafe { mem::zeroed() };
    // SAFETY: `u` is a valid rusage for the call.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut u) };
    let d = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    d(u.ru_utime) + d(u.ru_stime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDir;
    use std::io::Write;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn the_group_is_found_by_name() {
        let etc = "root:x:0:\nu6e-agentx:x:5:\nu6e-agent:x:988:\n";
        assert_eq!(group_id(etc, "u6e-agent"), Some(988));
        assert_eq!(group_id(etc, "u6e"), None);
        assert_eq!(group_id("u6e-agent:x:\n", "u6e-agent"), None);
    }

    #[test]
    fn a_peer_is_a_member_of_its_own_group_only() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: getgid cannot fail.
        let gid = unsafe { libc::getgid() };
        assert!(member(&a, gid));
        assert!(!member(&a, gid.wrapping_add(54_321)));
    }

    #[test]
    fn a_peer_is_known_by_its_user() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: getuid cannot fail.
        assert_eq!(peer_uid(&a), Some(unsafe { libc::getuid() }));
    }

    #[test]
    fn a_helper_is_asked_on_a_connection_of_its_own() {
        let dir = TestDir::new();
        let path = dir.path().join("sock");
        let l = UnixListener::bind(&path).unwrap();
        let helper = thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let n: u32 = read_frame(&mut c).unwrap();
            write_secret_frame(&mut c, &(n + 1)).unwrap();
            // A child another test forked may have the listener open still.
            // SAFETY: shutdown on a socket this thread owns.
            unsafe { libc::shutdown(l.as_raw_fd(), libc::SHUT_RDWR) };
        });
        let wait = Duration::from_secs(5);
        let (_, answer) = ask::<u32>(&path, wait, &41u32).unwrap();
        assert_eq!(answer, 42);
        helper.join().unwrap();
        // The listener is gone; then its socket.
        let e = connect(&path, wait).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        fs::remove_file(&path).unwrap();
        let e = connect(&path, wait).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        let long = dir.path().join("x".repeat(108));
        assert!(connect(&long, wait).is_err());
    }

    /// A helper that hangs accepts nothing: once its queue is full, a
    /// connection waits no longer than it may.
    #[test]
    fn a_helper_that_accepts_nothing_holds_no_caller() {
        let dir = TestDir::new();
        let path = dir.path().join("sock");
        let l = UnixListener::bind(&path).unwrap();
        // SAFETY: listen on a socket this test owns shortens its queue.
        assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 1) }, 0);
        let wait = Duration::from_millis(100);
        let start = Instant::now();
        let mut held = Vec::new();
        let e = loop {
            match connect(&path, wait) {
                Ok(c) => held.push(c),
                Err(e) => break e,
            }
            assert!(held.len() < 10, "its queue never filled");
        };
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_wait_ends_when_a_descriptor_is_ready_or_its_time_is_up() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let start = Instant::now();
        assert!(!readable(&a, Duration::from_millis(20)));
        assert!(start.elapsed() >= Duration::from_millis(20));
        b.write_all(b"x").unwrap();
        let mut fds = [
            pollfd(-1, libc::POLLIN),
            pollfd(a.as_raw_fd(), libc::POLLIN),
        ];
        poll(&mut fds, Duration::from_secs(60)).unwrap();
        assert_eq!((fds[0].revents, fds[1].revents), (0, libc::POLLIN));
        assert!(start.elapsed() < Duration::from_secs(60));
    }
}
