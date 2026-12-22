//! `tc` and `nft` as the AP's root helpers run them: from an argument
//! vector, never through a shell, with a script on standard input, and
//! ended past [`WAIT`], so a stuck one never holds its helper for good.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub const TC: &str = "/usr/sbin/tc";
pub const NFT: &str = "/usr/sbin/nft";

/// The longest a command may take: far past the longest of them (the
/// filters of every binding in one `tc` batch take seconds), and short
/// enough that a helper stuck behind the kernel's lock says so.
const WAIT: Duration = Duration::from_secs(30);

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
    let failed = |why: &dyn std::fmt::Display| format!("{name}: {why}");
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(&e))?;
    let mut stdin = child.stdin.take().expect("piped");
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let script = script.to_owned();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let stderr = thread::spawn(move || text(stderr.expect("piped")));
        let wrote = stdin.write_all(script.as_bytes());
        drop(stdin);
        let stdout = text(stdout.expect("piped"));
        let _ = tx.send((wrote, stdout, stderr.join().unwrap_or_default()));
    });
    let Ok((wrote, stdout, stderr)) = rx.recv_timeout(wait) else {
        let _ = child.kill();
        // Reaped on a thread: a child waiting on the kernel's lock dies only
        // once it has it.
        thread::spawn(move || child.wait());
        return Err(failed(&format_args!("no end in {wait:?}, killed")));
    };
    let status = child.wait().map_err(|e| failed(&e))?;
    if !status.success() {
        // A command that refused its script may not have read all of it: its
        // complaint says more than the failed write.
        let first = stderr.lines().map(str::trim).find(|l| !l.is_empty());
        return Err(first.map_or_else(|| failed(&status), |l| failed(&l)));
    }
    wrote.map_err(|e| failed(&e))?;
    Ok(stdout)
}

fn text(mut r: impl Read) -> String {
    let mut out = Vec::new();
    let _ = r.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
