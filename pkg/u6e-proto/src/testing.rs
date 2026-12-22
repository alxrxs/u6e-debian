//! What the crates' tests share (feature `testing`, a dev-dependency's
//! alone): a scratch directory, a network namespace of the test's own with
//! raw sockets on its interfaces, and the opening of an agent too old to
//! state its protocol.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fs, mem, process, thread};

/// The first frame of an agent from before the version frame (protocol 0):
/// its Hello, as that agent wrote it, in hex.
pub const HELLO_V0: &str =
    "2100000000036170310b696d6167653a207465737404362e313204322e313105312e302e30";

/// A new directory, removed when dropped. It is under the system's temporary
/// directory, as a socket's path (108 bytes) may not fit a deep target
/// directory.
pub struct TestDir(PathBuf);

impl TestDir {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        // The time tells a killed run's leftovers from this one's, should
        // the process ID come again.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("u6e-test-{}-{n}-{nanos}", process::id()));
        fs::create_dir(&dir).unwrap();
        TestDir(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `test` in a new network namespace, on a thread of its own; where
/// this process may not make one, or `ip` or one of `tools` is missing, it
/// says so and passes.
pub fn in_netns(tools: &[&str], test: impl FnOnce() + Send + 'static) {
    for tool in tools.iter().chain(&["ip"]) {
        if Command::new(tool).arg("-V").output().is_err() {
            return eprintln!("skipped: no {tool}");
        }
    }
    let ran = thread::spawn(move || {
        // SAFETY: unshare affects this thread alone, which holds nothing else.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return eprintln!("skipped: no network namespace of its own");
        }
        test();
    });
    ran.join().expect("the test in the namespace failed");
}

/// Runs `ip` with `args`, split at the spaces.
pub fn ip(args: &str) {
    let ok = Command::new("ip")
        .args(args.split(' '))
        .status()
        .is_ok_and(|s| s.success());
    assert!(ok, "ip {args}");
}

/// The index of the interface `name` in this thread's namespace.
pub fn ifindex(name: &str) -> i32 {
    let c = CString::new(name).unwrap();
    // SAFETY: `c` is a NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    assert_ne!(i, 0, "{name}: {}", io::Error::last_os_error());
    i as i32
}

/// A raw socket on the interface `name`, to send from or to read what
/// reaches it.
pub fn raw(name: &str) -> OwnedFd {
    let every = (libc::ETH_P_ALL as u16).to_be();
    let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: plain socket creation; the descriptor is owned at once.
    let fd = unsafe { libc::socket(libc::AF_PACKET, kind, i32::from(every)) };
    assert!(fd >= 0, "{}", io::Error::last_os_error());
    // SAFETY: a fresh descriptor this test owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: a zeroed sockaddr_ll is valid, filled in below.
    let mut sa: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as u16;
    sa.sll_protocol = every;
    sa.sll_ifindex = ifindex(name);
    let len = mem::size_of_val(&sa) as libc::socklen_t;
    // SAFETY: `sa` is a valid sockaddr_ll of the size passed.
    let r = unsafe { libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), len) };
    assert_eq!(r, 0, "{}", io::Error::last_os_error());
    fd
}

/// Sends `frame` out of the interface `fd` ([`raw`]) is on.
pub fn send(fd: &OwnedFd, frame: &[u8]) {
    // SAFETY: `frame` is valid for its length.
    let n = unsafe { libc::send(fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
    assert_eq!(n, frame.len() as isize, "{}", io::Error::last_os_error());
}
