//! Commands as the AP's root helpers run `tc` and `nft`, and the controller
//! `git`: from an argument vector, never through a shell, with a script on
//! standard input, what they print bounded, and ended with all they started
//! past their time, so a stuck one never holds its caller for good.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub const TC: &str = "/usr/sbin/tc";
pub const NFT: &str = "/usr/sbin/nft";

/// The longest `tc` or `nft` may take: far past the longest of them (the
/// filters of every binding in one `tc` batch take seconds), and short
/// enough that a helper stuck behind the kernel's lock says so.
const WAIT: Duration = Duration::from_secs(30);
/// The most a command may print on either output: far past a site's file
/// from `git` and all `tc` and `nft` say, and little for the AP's memory.
const OUTPUT_MAX: usize = 16 << 20;

/// What a command printed, and how it ended.
#[derive(Debug)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `program` with `args` and `script` on its standard input: what it
/// printed, or the first line of its complaint.
pub fn run(program: &Path, args: &[&str], script: &str) -> Result<String, String> {
    run_within(WAIT, program, args, script)
}

fn run_within(
    wait: Duration,
    program: &Path,
    args: &[&str],
    script: &str,
) -> Result<String, String> {
    let name = program.file_name().unwrap_or_default().to_string_lossy();
    let mut cmd = Command::new(program);
    cmd.args(args);
    let out = output(cmd, script, wait).map_err(|e| format!("{name}: {e}"))?;
    if !out.status.success() {
        let first = out.stderr.lines().map(str::trim).find(|l| !l.is_empty());
        let why = first.map_or_else(|| out.status.to_string(), str::to_owned);
        return Err(format!("{name}: {why}"));
    }
    Ok(out.stdout)
}

/// Runs `cmd` with `script` on its standard input, for `wait` at most: past
/// it, it is killed with every process it started that is still in its group.
pub fn output(mut cmd: Command, script: &str, wait: Duration) -> Result<Output, String> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().expect("piped");
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let script = script.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let stderr = thread::spawn(move || text(stderr.expect("piped")));
        let wrote = stdin.write_all(script.as_bytes());
        drop(stdin);
        let stdout = text(stdout.expect("piped"));
        let _ = tx.send((wrote, stdout, stderr.join().expect("no panic in it")));
    });
    let Ok((wrote, stdout, stderr)) = rx.recv_timeout(wait) else {
        // SAFETY: a signal to the group of a child that is not reaped yet.
        unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
        // Reaped on a thread: a child waiting on the kernel's lock dies only
        // once it has it.
        thread::spawn(move || child.wait());
        return Err(format!("no end in {wait:?}, killed"));
    };
    let status = child.wait().map_err(|e| e.to_string())?;
    let (stdout, stderr) = (stdout?, stderr?);
    // A command that refused its script may not have read all of it: its
    // complaint says more than the failed write.
    if status.success() {
        wrote.map_err(|e| e.to_string())?;
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// All of `r`, unless it is more than [`OUTPUT_MAX`].
fn text(r: impl Read) -> Result<String, String> {
    let mut out = Vec::new();
    let read = r.take(OUTPUT_MAX as u64 + 1).read_to_end(&mut out);
    read.map_err(|e| format!("its output: {e}"))?;
    if out.len() > OUTPUT_MAX {
        return Err(format!("it printed more than {} MiB", OUTPUT_MAX >> 20));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDir;
    use std::time::Instant;

    fn sh(wait: Duration, script: &str, stdin: &str) -> Result<String, String> {
        run_within(wait, Path::new("/bin/sh"), &["-c", script], stdin)
    }

    const LONG: Duration = Duration::from_secs(30);

    #[test]
    fn a_command_reads_its_script_and_its_output_is_returned() {
        assert_eq!(sh(LONG, "cat", "a\nb\n"), Ok("a\nb\n".into()));
        // More than a pipe holds, both ways.
        let much = "x".repeat(1 << 20);
        assert_eq!(sh(LONG, "in=$(cat); echo $in", &much), Ok(much + "\n"));
    }

    #[test]
    fn a_failure_says_why() {
        let e = run(Path::new("/nonexistent/nft"), &[], "").unwrap_err();
        assert!(e.starts_with("nft: "), "{e}");
        let said = sh(
            LONG,
            "echo >&2; echo Error: no >&2; echo more >&2; exit 1",
            "",
        );
        assert_eq!(said, Err("sh: Error: no".into()));
        assert_eq!(sh(LONG, "exit 3", ""), Err("sh: exit status: 3".into()));
    }

    /// One that exits before it read a script longer than the pipe holds:
    /// what it said, not the broken pipe.
    #[test]
    fn a_complaint_outlives_an_unread_script() {
        let script = "x\n".repeat(1 << 20);
        let e = sh(LONG, "exec <&-; echo Error: line 1 >&2; exit 1", &script);
        assert_eq!(e, Err("sh: Error: line 1".into()));
    }

    #[test]
    fn a_command_past_its_bound_is_killed() {
        let start = Instant::now();
        let e = sh(Duration::from_millis(200), "exec sleep 30", "").unwrap_err();
        assert_eq!(e, "sh: no end in 200ms, killed");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    /// What it started goes with it, also when it ended itself and only that
    /// holds its outputs open.
    #[test]
    fn nothing_a_command_started_outlives_its_bound() {
        let t = TestDir::new();
        for (i, end) in ["sleep 30", "exit 0"].iter().enumerate() {
            let late = t.path().join(i.to_string());
            let script = format!("(sleep 0.6; echo x > {}) & {end}", late.display());
            let e = sh(Duration::from_millis(200), &script, "").unwrap_err();
            assert_eq!(e, "sh: no end in 200ms, killed");
            thread::sleep(Duration::from_millis(800));
            assert!(!late.exists(), "{end}");
        }
    }

    #[test]
    fn a_command_that_prints_without_end_is_refused() {
        let e = sh(LONG, "exec cat /dev/zero", "").unwrap_err();
        assert_eq!(e, "sh: it printed more than 16 MiB");
    }
}
