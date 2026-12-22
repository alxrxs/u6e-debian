//! The `git` command as the controller runs it on its clone of the site's
//! repository: over SSH with the clone's own key, the server checked against
//! a known_hosts of its own (the two go together), and each run bounded as
//! `u6e_proto::cmd` bounds one, so a stalled connection never holds the
//! caller for good. A failure keeps its cause: ssh's warnings (a key others
//! may read, a host key that does not match) as well as git's last word.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use u6e_proto::cmd::{self, Output};
use u6e_proto::text;

/// How ssh gives up on a server, well within the bound of a run: one that
/// takes no connection in 15 s, or says nothing for 45 s.
const SSH_BOUNDS: &str = "-o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3";
/// How git gives up on an HTTPS server: under 1000 B/s for 30 s.
const HTTP_BOUNDS: [(&str, &str); 2] = [
    ("GIT_HTTP_LOW_SPEED_LIMIT", "1000"),
    ("GIT_HTTP_LOW_SPEED_TIME", "30"),
];
/// The most of a failure's cause that is kept, in bytes: some of it is the
/// server's own text, and it goes to the log and the UI.
const CAUSE_MAX: usize = 1000;

/// Where a clone fetches from and pushes to, and how it reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub url: String,
    /// The private key ssh offers; none for a path or HTTPS remote, or to
    /// leave ssh to the user's own configuration.
    pub ssh_key: Option<PathBuf>,
    /// The server's host key, the only one ssh accepts; required with a key.
    pub known_hosts: Option<PathBuf>,
}

/// Why `p` may not go into ssh's command line as it is, if it may not: it
/// is to be absolute, and made of letters, digits, `/`, `.`, `_` and `-` alone.
pub fn check_path(p: &Path) -> Result<(), String> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "/._-".contains(c);
    if p.is_absolute() && p.to_str().is_some_and(|s| s.chars().all(ok)) {
        return Ok(());
    }
    Err(format!(
        "{} is not an absolute path of letters, digits and /._-",
        p.display()
    ))
}

/// Why the private key at `p` would not do: not a regular file, or one that
/// others than its owner have any right to (ssh refuses such a key).
pub fn check_key(p: &Path) -> Result<(), String> {
    let md = fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !md.is_file() {
        return Err(format!("{} is not a file", p.display()));
    }
    let mode = md.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} is mode {mode:o}: only its owner (uid {}) may have a right to it",
            p.display(),
            md.uid()
        ));
    }
    Ok(())
}

impl Remote {
    /// Why these settings would not do: a key without a known_hosts (or the
    /// other way round), or a path that is not plain.
    pub fn check(&self) -> Result<(), String> {
        match (&self.ssh_key, &self.known_hosts) {
            (None, None) => Ok(()),
            (Some(k), Some(h)) => check_path(k).and_then(|()| check_path(h)),
            _ => Err("ssh_key and known_hosts go together".into()),
        }
    }
}

/// How a clone runs git: as whom its commits are, and how long a run may
/// take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Git {
    pub remote: Remote,
    pub name: String,
    pub email: String,
    pub timeout: Duration,
}

/// Why a run that failed did: ssh's warnings and refusals and git's last
/// line, or how it ended when it said nothing.
pub fn cause(out: &Output) -> String {
    let telling = [
        "WARNING",
        "UNPROTECTED",
        "Permissions",
        "Permission denied",
        "verification failed",
    ];
    let said = || {
        let lines = out.stderr.lines().map(str::trim);
        lines.filter(|l| !l.is_empty())
    };
    let Some(last) = said().next_back() else {
        return out.status.to_string();
    };
    let mut lines: Vec<&str> = said()
        .filter(|l| telling.iter().any(|t| l.contains(t)))
        .collect();
    if !lines.contains(&last) {
        lines.push(last);
    }
    text::clean_to(&lines.join("; "), CAUSE_MAX)
}

/// The failure of `git <args>`, for `why`.
fn failed(args: &[&str], why: &str) -> String {
    format!("git {}: {why}", args.first().unwrap_or(&""))
}

impl Git {
    fn command(&self, dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.current_dir(dir)
            .args(["-c", &format!("user.name={}", self.name)])
            .args(["-c", &format!("user.email={}", self.email)])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .envs(HTTP_BOUNDS)
            .env("LC_ALL", "C");
        if let (Some(key), Some(hosts)) = (&self.remote.ssh_key, &self.remote.known_hosts) {
            // Plain paths alone (`run` checks): git hands this to a shell. No
            // configuration of the host's may add a key or a known host.
            let ssh = format!(
                "ssh -F /dev/null -i {} -o IdentitiesOnly=yes -o BatchMode=yes {SSH_BOUNDS} \
                 -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} \
                 -o GlobalKnownHostsFile=/dev/null",
                key.display(),
                hosts.display()
            );
            cmd.env("GIT_SSH_COMMAND", ssh);
        }
        cmd
    }

    /// Runs `git <args>` in `dir`, killed past the bound: how it ended, or why
    /// that is not known.
    pub fn run(&self, dir: &Path, args: &[&str]) -> Result<Output, String> {
        self.remote.check()?;
        cmd::output(self.command(dir, args), "", self.timeout).map_err(|e| failed(args, &e))
    }

    /// What `git <args>` in `dir` printed, or why it failed.
    pub fn ok(&self, dir: &Path, args: &[&str]) -> Result<String, String> {
        let out = self.run(dir, args)?;
        if out.status.success() {
            return Ok(out.stdout);
        }
        Err(failed(args, &cause(&out)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use u6e_proto::testing::TestDir;

    fn git(timeout: Duration) -> Git {
        Git {
            remote: Remote {
                url: String::new(),
                ssh_key: None,
                known_hosts: None,
            },
            name: "tester".into(),
            email: "tester@example.org".into(),
            timeout,
        }
    }

    #[test]
    fn a_run_past_its_bound_is_stopped() {
        let d = TestDir::new();
        let g = git(Duration::from_millis(300));
        g.ok(d.path(), &["init", "--quiet"]).unwrap();
        // An alias that never ends, as a stalled fetch would not.
        g.ok(d.path(), &["config", "alias.hang", "!sleep 30"])
            .unwrap();
        let e = g.run(d.path(), &["hang"]).unwrap_err();
        assert_eq!(e, "git hang: no end in 300ms, killed");
    }

    #[test]
    fn a_failure_says_why() {
        let d = TestDir::new();
        let g = git(Duration::from_secs(10));
        let e = g.ok(d.path(), &["rev-parse", "HEAD"]).unwrap_err();
        let why = "git rev-parse: fatal: not a git repository";
        assert!(e.starts_with(why), "{e}");
        let said = |stderr: &str| Output {
            status: ExitStatus::from_raw(1 << 8),
            stdout: String::new(),
            stderr: stderr.into(),
        };
        let refused = "@@@@@@\nWARNING: UNPROTECTED PRIVATE KEY FILE!\nPermissions 0644 for 'k' are too open.\n\
                       Load key \"k\": bad permissions\nfatal: Could not read from remote repository.\n";
        assert_eq!(
            cause(&said(refused)),
            "WARNING: UNPROTECTED PRIVATE KEY FILE!; Permissions 0644 for 'k' are too open.; \
             fatal: Could not read from remote repository."
        );
        assert_eq!(cause(&said("\n")), "exit status: 1");
        assert_eq!(cause(&said(&"x".repeat(5000))).len(), CAUSE_MAX);
    }

    #[test]
    fn ssh_goes_by_the_clones_key_and_known_hosts_alone() {
        let mut g = git(Duration::from_secs(10));
        g.remote.ssh_key = Some("/k".into());
        g.remote.known_hosts = Some("/h".into());
        let cmd = g.command(Path::new("/"), &["fetch"]);
        let mut envs = cmd.get_envs();
        let (_, ssh) = envs.find(|(k, _)| *k == "GIT_SSH_COMMAND").unwrap();
        let ssh = ssh.unwrap().to_str().unwrap();
        for part in [
            "ssh -F /dev/null -i /k ",
            "UserKnownHostsFile=/h ",
            "GlobalKnownHostsFile=/dev/null",
        ] {
            assert!(ssh.contains(part), "{ssh}");
        }
        // A path a shell would read otherwise runs nothing.
        g.remote.known_hosts = Some("/h;x".into());
        let e = g.run(Path::new("/"), &["fetch"]).unwrap_err();
        assert!(e.starts_with("/h;x is not an absolute path"), "{e}");
    }

    #[test]
    fn keys_and_paths_are_checked() {
        let d = TestDir::new();
        let key = d.path().join("key");
        fs::write(&key, "k").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(check_key(&key).unwrap_err().contains("mode 644"));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(check_key(&key), Ok(()));
        assert!(check_key(d.path()).unwrap_err().contains("is not a file"));
        assert_eq!(
            check_path(Path::new("/etc/wifi-controller/git-key")),
            Ok(())
        );
        for bad in ["relative/key", "/a b/key", "/a;b", "/a$(x)", "/é"] {
            assert!(check_path(Path::new(bad)).is_err(), "{bad}");
        }
        let remote = |k: Option<&str>, h: Option<&str>| Remote {
            url: "ssh://git@git.example.org/site.git".into(),
            ssh_key: k.map(PathBuf::from),
            known_hosts: h.map(PathBuf::from),
        };
        assert_eq!(remote(None, None).check(), Ok(()));
        assert_eq!(remote(Some("/k"), Some("/h")).check(), Ok(()));
        assert!(remote(Some("/k"), None).check().is_err());
        assert!(remote(None, Some("/h")).check().is_err());
        assert!(remote(Some("/k k"), Some("/h")).check().is_err());
    }
}
