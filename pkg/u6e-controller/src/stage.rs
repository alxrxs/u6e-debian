//! Staging a kept image on an AP: what u6e-debian's `boot/stage.sh` does,
//! with `boot/go8.sh` and `boot/ext4map.py`, done by the controller itself,
//! as its own unprivileged user, over SSH with the credentials it holds
//! (`[rollouts]`): the image's root key and the stock firmware's password,
//! each host key checked against its own known_hosts (the image's under the
//! AP's host name, stock's, which answers on the same address, under
//! `<host name>-stock`, as `boot/lib.sh` checks them). Every command it runs
//! there is one of a fixed few, with only numbers and names it made itself
//! in it, and each may take so long and say so much, past which its process
//! group is killed.
//!
//! From the AP's image, it disarms the next boot and reboots into stock;
//! there, each of the image's four files becomes a file in stock's
//! `/tmp/log` (ext4 on the eMMC), of which only the 64 KiB chunks that differ
//! from what is there already are written, each run through stock's RAM, and
//! checked by their SHA-256 after; the file's extents (read from the ext4
//! structures on the partition) become U-Boot `mmc read`s, each payload
//! CRC-gated, and one `fw_setenv` arms a boot that disarms itself first.
//! Stock reboots into the image, and the staging ends once the image's SSH
//! answers. `Ssh` is that; a test stages through a `Stage` of its own. The
//! tests hold the env and the extents to what `go8.sh` and `ext4map.py`
//! make of the same inputs, so a change to either shows here.

use std::fmt;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::{sleep, timeout};
use u6e_proto::mac;

use crate::images::Kept;

/// An AP as a staging reaches it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub ap: String,
    /// The name both host keys are checked under.
    pub hostname: String,
    /// The address both of its systems answer SSH on.
    pub address: String,
}

/// How a staging ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Staged {
    Done,
    /// Nothing was done to the AP (it answered neither system): why.
    Untouched(String),
    /// It failed part way: the AP may be anywhere between its two systems.
    Failed(String),
}

/// Where a staging's lines go.
pub type Log<'a> = &'a (dyn Fn(String) + Send + Sync);

/// What stages an image on an AP. `wait` is how long the AP may take to
/// answer either of its systems first (a staging resumed by a restarted
/// controller finds it rebooting, say); with none it is looked at once.
pub trait Stage: Send + Sync {
    fn stage<'a>(
        &'a self,
        target: &'a Target,
        image: &'a Kept,
        wait: Duration,
        log: Log<'a>,
    ) -> Pin<Box<dyn Future<Output = Staged> + Send + 'a>>;
}

/// What an AP answers a login as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    As(System),
    PasswordRefused,
    Nothing,
}

/// The credentials a staging logs in with, each a file of the controller's
/// user alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The private key the images' root accepts.
    pub root_key: PathBuf,
    /// The stock firmware's user (its "device authentication" one).
    pub stock_user: String,
    /// A file holding that user's password, which `sshpass -f` reads.
    pub stock_password: PathBuf,
    /// The APs' host keys, as `boot/lib.sh` names them.
    pub known_hosts: PathBuf,
}

/// Where stock keeps the payloads, between stagings too.
const STAGE_DIR: &str = "/tmp/log/.u6e";
/// What is compared and written at a time: a changed DTB or script costs
/// 64 KiB, not more.
const CHUNK: usize = 65536;
/// The most chunks one write carries (through stock's RAM).
const RUN_MAX: usize = 256;
/// The names the payloads have on stock, each with its file of the image
/// and the address U-Boot loads it at: `boot/go8.sh` says why there, and a
/// test that they are the same.
pub const STAGED: [(&str, &str, u64); 4] = [
    ("u6e.zimg", "shim.bin", 0x4400_0000),
    ("u6e.dtb", "u6e.dtb", 0x47f0_0000),
    ("u6e.initrd", "u6e.initrd", 0x5220_0000),
    ("u6e.k64", "Image", 0x4100_0000),
];
/// Where U-Boot keeps each payload's CRC, 0x10 apart.
const CRC_SCRATCH: u64 = 0x4f00_0000;
/// The env names earlier staging schemes left behind, deleted by naming them.
const STALE: &str = "z8r0 z8r1 z8r2 z8r3 z8crc d8r0 d8r1 d8crc i8r0 i8r1 i8r2 i8r3 i8r4 i8r5 \
                     i8crc k8r0 k8r1 k8r2 k8r3 k8crc u8z u8d u8i u8k c8go c8ret";
/// The partition stock's /tmp/log is on.
const PARTITION: &str = "/dev/mmcblk0p5";
/// The longest value U-Boot's environment is given (`go8.sh`'s bound).
const ENV_VALUE_MAX: usize = 1000;

/// How long ssh may take to connect, and a command that only looks which
/// system answers.
const CONNECT: Duration = Duration::from_secs(5);
const LOOK: Duration = Duration::from_secs(10);
/// How long a small command may take, one that reboots the AP, one that
/// hashes a payload on it, and one that writes a run of chunks to the eMMC:
/// as long as `boot/lib.sh`, `stage.sh` and `go8.sh` give them, the hashes
/// twice as long.
const COMMAND: Duration = Duration::from_secs(60);
const REBOOT: Duration = Duration::from_secs(20);
const HASHES: Duration = Duration::from_secs(120);
const WRITE: Duration = Duration::from_secs(300);
/// The most read of what a command says: the hashes of the longest payload
/// an image may have are a quarter of it.
const OUTPUT_MAX: u64 = 1 << 20;
/// `sshpass`'s exit status when the password is refused.
const PASSWORD_REFUSED: i32 = 5;

/// How long the steps of a staging may take.
#[derive(Debug, Clone, Copy)]
pub struct Waits {
    /// After a reboot is asked for, before the AP is looked at again.
    pub settle: Duration,
    /// How long the AP may take to answer as stock, and as its image.
    pub stock: Duration,
    pub image: Duration,
    /// Between two looks.
    pub poll: Duration,
}

impl Waits {
    /// The access points': `boot/stage.sh` waits as long.
    pub const AP: Waits = Waits {
        settle: Duration::from_secs(30),
        stock: Duration::from_secs(400),
        image: Duration::from_secs(600),
        poll: Duration::from_secs(10),
    };

    /// The longest a staging waits for the AP to come back: from its image to
    /// stock, and from there to the image.
    pub const fn reboots(&self) -> Duration {
        self.settle
            .saturating_mul(2)
            .saturating_add(self.stock)
            .saturating_add(self.image)
    }
}

/// The AP's two systems, as they answer SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum System {
    /// The image, its root by key.
    Image,
    /// The stock firmware, by password.
    Stock,
}

/// The staging over SSH.
pub struct Ssh {
    creds: Credentials,
    waits: Waits,
    /// The programs it runs: OpenSSH's client, and `sshpass` around it for
    /// stock's password.
    ssh: PathBuf,
    sshpass: PathBuf,
}

impl Stage for Ssh {
    fn stage<'a>(
        &'a self,
        target: &'a Target,
        image: &'a Kept,
        wait: Duration,
        log: Log<'a>,
    ) -> Pin<Box<dyn Future<Output = Staged> + Send + 'a>> {
        Box::pin(self.staged(target, image, wait, log))
    }
}

impl Ssh {
    pub fn new(creds: Credentials, waits: Waits) -> Ssh {
        Ssh {
            creds,
            waits,
            ssh: "ssh".into(),
            sshpass: "sshpass".into(),
        }
    }

    async fn staged(&self, t: &Target, image: &Kept, wait: Duration, log: Log<'_>) -> Staged {
        let started = Instant::now();
        let now = loop {
            match self.answer(t).await {
                Answer::As(s) => break s,
                Answer::PasswordRefused => {
                    return Staged::Untouched(format!(
                        "{}: the stock firmware refused the password",
                        t.ap
                    ));
                }
                Answer::Nothing if started.elapsed() < wait => sleep(self.waits.poll).await,
                Answer::Nothing => {
                    let waited = if wait.is_zero() {
                        String::new()
                    } else {
                        format!(" in {} s", started.elapsed().as_secs())
                    };
                    return Staged::Untouched(format!(
                        "{} answers neither its image nor stock{waited}",
                        t.ap
                    ));
                }
            }
        };
        let r = async {
            if now == System::Image {
                let disarm = "/usr/local/sbin/u6e-arm disarm";
                self.run(t, System::Image, disarm, None, COMMAND)
                    .await
                    .map_err(|e| format!("{} was not disarmed: {e}", t.ap))?;
                // The session dies with the reboot, so its status says nothing.
                let _ = self
                    .run(t, System::Image, "systemctl reboot", None, REBOOT)
                    .await;
                log(format!("{}: disarmed, rebooting into stock", t.ap));
                sleep(self.waits.settle).await;
                self.wait_for(t, System::Stock, self.waits.stock, log)
                    .await?;
            }
            self.go8(t, image, log).await?;
            let _ = self.run(t, System::Stock, "reboot", None, REBOOT).await;
            log(format!("{}: rebooting into {}", t.ap, image.id));
            sleep(self.waits.settle).await;
            self.wait_for(t, System::Image, self.waits.image, log).await
        };
        match r.await {
            Ok(()) => Staged::Done,
            Err(why) => Staged::Failed(why),
        }
    }

    /// What the AP answers as: one of its systems, stock refusing the
    /// password, or nothing.
    async fn answer(&self, t: &Target) -> Answer {
        let look = |system| self.run(t, system, "true", None, LOOK);
        if look(System::Image).await.is_ok() {
            return Answer::As(System::Image);
        }
        match look(System::Stock).await {
            Ok(_) => Answer::As(System::Stock),
            Err(e) if e.code == Some(PASSWORD_REFUSED) => Answer::PasswordRefused,
            Err(_) => Answer::Nothing,
        }
    }

    async fn wait_for(
        &self,
        t: &Target,
        want: System,
        within: Duration,
        log: Log<'_>,
    ) -> Result<(), String> {
        let (started, what) = (
            Instant::now(),
            match want {
                System::Image => "its image",
                System::Stock => "stock",
            },
        );
        loop {
            match self.answer(t).await {
                Answer::As(s) if s == want => {
                    let s = started.elapsed().as_secs();
                    log(format!("{}: in {what} after {s} s", t.ap));
                    return Ok(());
                }
                // The vendor's own controller sets it, and has changed it
                // since this one was given it.
                Answer::PasswordRefused if want == System::Stock => {
                    return Err(format!("{}: the stock firmware refused the password", t.ap));
                }
                _ => {}
            }
            if started.elapsed() >= within {
                return Err(format!(
                    "{} not in {what} after {} s",
                    t.ap,
                    within.as_secs()
                ));
            }
            sleep(self.waits.poll).await;
        }
    }

    /// The ssh command of `system` on `t`, `cmd` run there.
    fn command(&self, t: &Target, system: System, cmd: &str) -> Command {
        let c = &self.creds;
        let mut ssh = match system {
            System::Image => Command::new(&self.ssh),
            System::Stock => {
                let mut s = Command::new(&self.sshpass);
                s.arg("-f").arg(&c.stock_password).arg(&self.ssh);
                s
            }
        };
        let mut opt = |o: String| {
            ssh.arg("-o").arg(o);
        };
        opt("LogLevel=ERROR".into());
        opt(format!("ConnectTimeout={}", CONNECT.as_secs()));
        opt("StrictHostKeyChecking=yes".into());
        opt(format!("UserKnownHostsFile={}", c.known_hosts.display()));
        opt("GlobalKnownHostsFile=/dev/null".into());
        let login = match system {
            System::Image => {
                opt(format!("HostKeyAlias={}", t.hostname));
                opt("BatchMode=yes".into());
                opt("IdentitiesOnly=yes".into());
                opt(format!("IdentityFile={}", c.root_key.display()));
                format!("root@{}", t.address)
            }
            System::Stock => {
                opt(format!("HostKeyAlias={}-stock", t.hostname));
                opt("PubkeyAuthentication=no".into());
                format!("{}@{}", c.stock_user, t.address)
            }
        };
        ssh.args(["-F", "/dev/null", "--", &login, cmd]);
        ssh
    }

    /// Runs `cmd` on `system`, `input` its stdin, within `within`; its
    /// stdout, or why it failed.
    async fn run(
        &self,
        t: &Target,
        system: System,
        cmd: &str,
        input: Option<Vec<u8>>,
        within: Duration,
    ) -> Result<Vec<u8>, Failed> {
        let mut c = self.command(t, system, cmd);
        c.process_group(0)
            .kill_on_drop(true)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run(c, input, within).await
    }

    /// Stages each payload and arms the boot (`go8.sh`), from stock.
    async fn go8(&self, t: &Target, image: &Kept, log: Log<'_>) -> Result<(), String> {
        let start = "cat /sys/block/mmcblk0/mmcblk0p5/start";
        let start = self.run(t, System::Stock, start, None, COMMAND).await?;
        // In sectors, which 32 bits count on any eMMC.
        let part_start: u32 = String::from_utf8_lossy(&start)
            .trim()
            .parse()
            .map_err(|_| "the partition's start is not a number")?;
        let mut loads = Vec::new();
        for (name, file, base) in STAGED {
            let path = image.file(file);
            let payload = tokio::task::spawn_blocking(move || Payload::read(&path)).await;
            let payload = payload.map_err(|e| e.to_string())??;
            loads.push(Load {
                base,
                size: payload.size,
                crc: payload.crc,
                extents: self
                    .payload(t, name, &payload, part_start.into(), log)
                    .await?,
            });
        }
        let env = Some(env(&loads)?.into_bytes());
        self.run(t, System::Stock, "fw_setenv -s -", env, COMMAND)
            .await?;
        let print = "fw_printenv bootcmd_real";
        let armed = self.run(t, System::Stock, print, None, COMMAND).await?;
        log(format!(
            "{}: armed {}",
            t.ap,
            String::from_utf8_lossy(&armed).trim()
        ));
        Ok(())
    }

    /// The SHA-256 of each of the first `chunks` chunks of `name` on stock.
    async fn staged_hashes(
        &self,
        t: &Target,
        name: &str,
        chunks: usize,
    ) -> Result<Vec<String>, String> {
        let cmd = format!(
            "for i in $(seq 0 {}); do dd if={STAGE_DIR}/{name} bs={CHUNK} skip=$i count=1 \
             2>/dev/null | sha256sum | cut -c1-64; done",
            chunks as i64 - 1
        );
        let out = self.run(t, System::Stock, &cmd, None, HASHES).await?;
        let text = String::from_utf8_lossy(&out);
        Ok(text.lines().map(str::to_owned).collect())
    }

    /// Makes `name` on stock `payload`, writing only the chunks that differ;
    /// its extents.
    async fn payload(
        &self,
        t: &Target,
        name: &str,
        payload: &Payload,
        part_start: u64,
        log: Log<'_>,
    ) -> Result<Vec<Extent>, String> {
        let (padded, want) = (&payload.padded, &payload.hashes);
        let chunks = want.len();
        let mkdir = format!("mkdir -p {STAGE_DIR}");
        self.run(t, System::Stock, &mkdir, None, COMMAND).await?;
        let have = self.staged_hashes(t, name, chunks).await?;
        let mut written = 0;
        for (start, len) in runs(want, &have) {
            let cmd = format!(
                "cat > /tmp/u6e-chunk && dd if=/tmp/u6e-chunk of={STAGE_DIR}/{name} bs={CHUNK} \
                 seek={start} conv=notrunc,fsync 2>/dev/null; rc=$?; rm -f /tmp/u6e-chunk; exit $rc"
            );
            let part = padded[start * CHUNK..(start + len) * CHUNK].to_vec();
            self.run(t, System::Stock, &cmd, Some(part), WRITE)
                .await
                .map_err(|e| format!("{name}: {e}"))?;
            written += len;
        }
        // A longer earlier payload is cut back: U-Boot reads every extent.
        let cut = format!(
            "dd if=/dev/null of={STAGE_DIR}/{name} bs={CHUNK} seek={chunks} 2>/dev/null && sync"
        );
        self.run(t, System::Stock, &cut, None, COMMAND).await?;
        if self.staged_hashes(t, name, chunks).await? != *want {
            return Err(format!("{name}: verify failed"));
        }
        let ls = format!("ls -i {STAGE_DIR}/{name}");
        let ls = self.run(t, System::Stock, &ls, None, COMMAND).await?;
        let ino: u32 = String::from_utf8_lossy(&ls)
            .split_whitespace()
            .next()
            .and_then(|i| i.parse().ok())
            .ok_or_else(|| format!("{name}: no inode"))?;
        let mut disk = StockDisk { ssh: self, t };
        let extents = map(&mut disk, part_start, ino)
            .await
            .map_err(|e| format!("{name}: {e}"))?;
        log(format!(
            "{name}: {} of {} KiB written, {} extent(s)",
            written * CHUNK / 1024,
            chunks * CHUNK / 1024,
            extents.len()
        ));
        Ok(extents)
    }
}

/// Why a command did not do what it was run for: its exit status and the last
/// line of its stderr, or what kept it from ending.
#[derive(Debug)]
struct Failed {
    /// The code it exited with, if it did.
    code: Option<i32>,
    why: String,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.why)
    }
}

impl From<Failed> for String {
    fn from(f: Failed) -> String {
        f.why
    }
}

/// Runs `c`, `input` its stdin, within `within`, killing its process group
/// when it does not end in that time or says too much; its stdout.
async fn run(mut c: Command, input: Option<Vec<u8>>, within: Duration) -> Result<Vec<u8>, Failed> {
    let failed = |why| Failed { code: None, why };
    let mut child = c.spawn().map_err(|e| failed(format!("ssh: {e}")))?;
    let group = child.id();
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let work = async {
        let feed = async {
            if let (Some(mut s), Some(bytes)) = (stdin, input) {
                // A command that ends early says why on stderr.
                let _ = s.write_all(&bytes).await;
            }
            io::Result::Ok(())
        };
        let ((), out, err) = tokio::try_join!(feed, said(stdout), said(stderr))?;
        Ok((child.wait().await?, out, err))
    };
    let ended = timeout(within, work).await.unwrap_or_else(|_| {
        let why = format!("no end in {within:?}");
        Err(io::Error::new(ErrorKind::TimedOut, why))
    });
    match ended {
        Ok((status, out, _)) if status.success() => Ok(out),
        Ok((status, _, err)) => {
            let err = String::from_utf8_lossy(&err);
            let last = err.lines().last().unwrap_or_default();
            Err(Failed {
                code: status.code(),
                why: format!("{status}: {last:.200}"),
            })
        }
        Err(e) => {
            if let Some(pid) = group.and_then(|p| i32::try_from(p).ok()) {
                // SAFETY: a signal to the command's own process group.
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            Err(failed(e.to_string()))
        }
    }
}

/// All a command says on `pipe`, at most [`OUTPUT_MAX`]: the stock firmware is
/// a peer like any other.
async fn said(pipe: Option<impl AsyncRead + Unpin>) -> io::Result<Vec<u8>> {
    let mut said = Vec::new();
    if let Some(p) = pipe {
        p.take(OUTPUT_MAX + 1).read_to_end(&mut said).await?;
    }
    if said.len() as u64 > OUTPUT_MAX {
        return Err(io::Error::other(format!("said over {OUTPUT_MAX} B")));
    }
    Ok(said)
}

/// A file of the image as it is staged.
struct Payload {
    /// The file, padded with zeros to whole chunks, and each chunk's SHA-256.
    padded: Vec<u8>,
    hashes: Vec<String>,
    /// The file's own length and CRC-32, which U-Boot checks.
    size: u64,
    crc: u32,
}

impl Payload {
    fn read(path: &Path) -> Result<Payload, String> {
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (size, crc) = (bytes.len() as u64, crc32(&bytes));
        let padded = pad(bytes);
        let sha256 = |c| mac::hex(digest::digest(&digest::SHA256, c).as_ref());
        Ok(Payload {
            hashes: padded.chunks(CHUNK).map(sha256).collect(),
            padded,
            size,
            crc,
        })
    }
}

/// `bytes`, padded with zeros to whole chunks.
fn pad(mut bytes: Vec<u8>) -> Vec<u8> {
    let len = bytes.len().div_ceil(CHUNK) * CHUNK;
    bytes.resize(len, 0);
    bytes
}

/// The runs of chunks whose hashes differ from those staged (`have`, which
/// may be short), each `(first, count)` and no longer than [`RUN_MAX`].
fn runs(want: &[String], have: &[String]) -> Vec<(usize, usize)> {
    let differs = |i: usize| have.get(i) != Some(&want[i]);
    let (mut out, mut i) = (Vec::new(), 0);
    while i < want.len() {
        if !differs(i) {
            i += 1;
            continue;
        }
        let s = i;
        while i < want.len() && i - s < RUN_MAX && differs(i) {
            i += 1;
        }
        out.push((s, i - s));
    }
    out
}

/// What a disk read takes: `n` bytes at `off`.
trait Disk {
    fn read(&mut self, off: u64, n: usize) -> impl Future<Output = Result<Vec<u8>, String>> + Send;
}

/// The partition as stock reads it, 512 B sectors at a time.
struct StockDisk<'a> {
    ssh: &'a Ssh,
    t: &'a Target,
}

impl Disk for StockDisk<'_> {
    async fn read(&mut self, off: u64, n: usize) -> Result<Vec<u8>, String> {
        let skip = off / 512;
        let count = (off + n as u64).div_ceil(512) - skip;
        let cmd = format!("dd if={PARTITION} bs=512 skip={skip} count={count} 2>/dev/null");
        let run = self.ssh.run(self.t, System::Stock, &cmd, None, COMMAND);
        let out = run.await?;
        let s = (off - skip * 512) as usize;
        out.get(s..s + n)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "a short read of the partition".into())
    }
}

/// One extent of a file, as U-Boot reads it from the eMMC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub disk_sector: u64,
    pub sectors: u64,
}

fn u16_at(b: &[u8], o: usize) -> u64 {
    u64::from(u16::from_le_bytes([b[o], b[o + 1]]))
}

fn u32_at(b: &[u8], o: usize) -> u64 {
    u64::from(u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]))
}

/// The largest block ext4 has, by its shift from 1 KiB: 64 KiB.
const BLOCK_SHIFT_MAX: u64 = 6;
/// No partition reaches this far: an eMMC holds a few dozen gigabytes.
const PARTITION_MAX: u64 = 1 << 40;
/// The blocks of a file's extent tree that are read, at most: one lists some
/// 340 extents, and the boot command has room for some thirty.
const TREE_MAX: usize = 64;

/// Where on the partition `off` in block `block` of `bsz` bytes is. What an AP
/// says may be anything: the numbers it gives are checked here.
fn on_partition(block: u64, bsz: u64, off: u64) -> Result<u64, String> {
    let at = block.checked_mul(bsz).and_then(|b| b.checked_add(off));
    at.filter(|at| *at < PARTITION_MAX)
        .ok_or_else(|| format!("block {block} is on no such partition"))
}

/// The extents of inode `ino` of the ext4 file system on the partition that
/// starts at sector `part_start` (`boot/ext4map.py`), in file order, with
/// no hole between them.
async fn map(disk: &mut impl Disk, part_start: u64, ino: u32) -> Result<Vec<Extent>, String> {
    let sb = disk.read(1024, 1024).await?;
    let shift = u32_at(&sb, 24);
    if u16_at(&sb, 0x38) != 0xEF53 || shift > BLOCK_SHIFT_MAX {
        return Err("not ext4".into());
    }
    let bsz = 1024u64 << shift;
    let (ipg, isz, fdb) = (u32_at(&sb, 40), u16_at(&sb, 88), u32_at(&sb, 20));
    let is64 = u32_at(&sb, 96) & 0x80 != 0;
    let dsz = if is64 { u16_at(&sb, 254) } else { 32 };
    if ipg == 0 || ino == 0 || !(0x28 + 60..=bsz).contains(&isz) || !(32..=bsz).contains(&dsz) {
        return Err("not an inode of this file system".into());
    }
    let (g, idx) = (u64::from(ino - 1) / ipg, u64::from(ino - 1) % ipg);
    let gd = disk.read(on_partition(fdb + 1, bsz, g * dsz)?, dsz as usize);
    let gd = gd.await?;
    let mut itab = u32_at(&gd, 8);
    if is64 && dsz >= 64 {
        itab |= u32_at(&gd, 0x28) << 32;
    }
    let inode = disk.read(on_partition(itab, bsz, idx * isz)?, isz as usize);
    let inode = inode.await?;
    if u32_at(&inode, 0x20) & 0x80000 == 0 {
        return Err("not extent-mapped".into());
    }
    let mut leaves: Vec<(u64, u64, u64)> = Vec::new();
    // Each node with the depth its parent says it has, the root's its own.
    let mut nodes = vec![(None, inode[0x28..0x28 + 60].to_vec())];
    let mut read = 0;
    while let Some((below, node)) = nodes.pop() {
        if node.len() < 12 || u16_at(&node, 0) != 0xF30A {
            return Err("not an extent node".into());
        }
        let (n, depth) = (u16_at(&node, 2) as usize, u16_at(&node, 6));
        if below.is_some_and(|d| d != depth) {
            return Err("an extent node at the wrong depth".into());
        }
        for i in 0..n {
            let e = node
                .get(12 + 12 * i..24 + 12 * i)
                .ok_or("an extent node longer than its block")?;
            if depth == 0 {
                let (lblk, len) = (u32_at(e, 0), u16_at(e, 4));
                if len > 32768 {
                    return Err("an unwritten extent".into());
                }
                leaves.push((lblk, (u16_at(e, 6) << 32) | u32_at(e, 8), len));
            } else {
                read += 1;
                if read > TREE_MAX {
                    return Err("too many extents".into());
                }
                let child = (u16_at(e, 8) << 32) | u32_at(e, 4);
                let child = disk
                    .read(on_partition(child, bsz, 0)?, bsz as usize)
                    .await?;
                nodes.push((Some(depth - 1), child));
            }
        }
    }
    leaves.sort();
    let mut next = 0;
    let mut out = Vec::new();
    for (lblk, pblk, len) in leaves {
        if lblk != next {
            return Err("a hole in the file".into());
        }
        next += len;
        out.push(Extent {
            disk_sector: part_start + on_partition(pblk, bsz, 0)? / 512,
            sectors: len * bsz / 512,
        });
    }
    Ok(out)
}

/// A payload as U-Boot loads it: where, how long it is, its CRC-32, and
/// its extents.
struct Load {
    base: u64,
    size: u64,
    crc: u32,
    extents: Vec<Extent>,
}

/// zlib's CRC-32, which U-Boot's `crc32` computes.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// The `fw_setenv -s` script that arms the boot of `loads` (`go8.sh`'s): each
/// payload read to consecutive RAM and CRC-checked, then, every check
/// passing, `bootz` of the first (the arm64 shim, which enters the Image),
/// else stock (`bootubnt`); `bootcmd_real` puts itself back to stock first,
/// so the boot happens once.
fn env(loads: &[Load]) -> Result<String, String> {
    let mut env: Vec<(String, String)> = Vec::new();
    let mut gates = Vec::new();
    for (i, l) in loads.iter().enumerate() {
        let slot = CRC_SCRATCH + 0x10 * i as u64;
        let mut addr = l.base;
        let mut cmds = Vec::new();
        for e in &l.extents {
            cmds.push(format!(
                "mmc read {addr:#x} {:#x} {:#x};",
                e.disk_sector, e.sectors
            ));
            addr += e.sectors * 512;
        }
        let cmd = format!(
            "{} crc32 {:#x} {:#x} {slot:#x}",
            cmds.join(" "),
            l.base,
            l.size
        );
        // crc32 stores big-endian; itest reads the slot as a native (LE) long.
        let want = l.crc.swap_bytes();
        gates.push(format!("itest *{slot:#x} == {want:#x}"));
        env.push((format!("u8{i}"), cmd));
    }
    let (za, da) = (loads[0].base, loads[1].base);
    let mut boot: String = gates.iter().map(|g| format!("if {g}; then ")).collect();
    boot += &format!("bootz {za:#x} - {da:#x}; ");
    boot += &"fi; ".repeat(gates.len());
    boot += "bootubnt";
    env.push(("u8b".into(), boot));
    let runs: String = (0..loads.len()).map(|i| format!("run u8{i}; ")).collect();
    env.push((
        "bootcmd_real".into(),
        format!("setenv bootcmd_real bootubnt; saveenv; {runs}run u8b"),
    ));
    let mut out = String::new();
    for k in STALE.split_whitespace() {
        if env.iter().all(|(n, _)| n != k) {
            out += &format!("{k}\n");
        }
    }
    for (k, v) in &env {
        if v.len() >= ENV_VALUE_MAX {
            return Err(format!("{k} too long ({})", v.len()));
        }
        out += &format!("{k} {v}\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command as Std;

    use u6e_proto::testing::TestDir;

    fn hashes(n: &[u8]) -> Vec<String> {
        n.iter().map(|b| format!("{b:064x}")).collect()
    }

    #[test]
    fn only_the_chunks_that_differ_are_written() {
        let want = hashes(&[1, 2, 3, 4, 5]);
        assert_eq!(runs(&want, &want), []);
        assert_eq!(runs(&want, &[]), [(0, 5)]);
        assert_eq!(runs(&want, &hashes(&[1, 9, 9, 4])), [(1, 2), (4, 1)]);
        let long = hashes(&[7; 300]);
        assert_eq!(runs(&long, &[]), [(0, 256), (256, 44)]);
        assert_eq!(pad(vec![1; CHUNK + 1]).len(), 2 * CHUNK);
        assert_eq!(pad(vec![1; CHUNK]).len(), CHUNK);
    }

    #[test]
    fn crc32_is_zlibs() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    /// A tool of the build host, or why the test cannot run.
    fn tool(name: &str) -> bool {
        let found = Std::new("sh")
            .args(["-c", &format!("command -v {name}")])
            .output()
            .is_ok_and(|o| o.status.success());
        if !found {
            eprintln!("{name} not found: the comparison with u6e-debian's own script is skipped");
        }
        found
    }

    /// The file at `path` of this repository.
    fn repository(path: &str) -> String {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        fs::read_to_string(root.join(path)).unwrap()
    }

    /// The address that follows `before` in the script `text`.
    fn address<'a>(text: &'a str, before: &str) -> &'a str {
        let at = text.find(before).expect(before) + before.len();
        let end = text[at..].find(|c: char| !c.is_ascii_alphanumeric());
        &text[at..][..end.unwrap()]
    }

    /// Where go8.sh loads the four payloads, as `STAGED` lists them, and
    /// keeps their CRCs.
    const GO8_ADDRESSES: [&str; 5] = [
        "\nZIMG_ADDR=",
        "\nDTB_ADDR=",
        "\nINITRD_ADDR=",
        "\nKERNEL64_ADDR=",
        "\nCRC_SCRATCH=",
    ];

    /// The layout is written in go8.sh, here, and, of the initrd and the
    /// kernel, in what the image itself is built with: an AP whose boot finds
    /// a payload elsewhere does not come up.
    #[test]
    fn the_addresses_are_the_ones_the_image_is_built_for() {
        let go8 = repository("boot/go8.sh");
        let [zimg, dtb, initrd, kernel, crc] = GO8_ADDRESSES.map(|a| address(&go8, a).to_owned());
        let ours = STAGED.map(|(_, _, base)| format!("{base:#x}"));
        assert_eq!(ours, [zimg, dtb, initrd.clone(), kernel.clone()]);
        assert_eq!(format!("{CRC_SCRATCH:#x}"), crc);
        let image = repository("prep-rootfs.sh");
        assert_eq!(address(&image, "\nINITRD_ADDR="), initrd);
        let shim = repository("shim/build.sh");
        assert_eq!(address(&shim, "KERNEL_ENTRY=\"${1:-"), kernel);
    }

    /// The env of go8.sh's own Python, for the same files and extents.
    fn go8_env(dir: &Path, files: &[PathBuf], maps: &[Vec<Extent>]) -> String {
        let go8 = repository("boot/go8.sh");
        let start = go8.find("<<'PY'\n").unwrap() + 7;
        let len = go8[start..].find("\nPY\n").unwrap();
        fs::write(dir.join("go8.py"), &go8[start..start + len]).unwrap();
        for ((name, _, _), extents) in STAGED.iter().zip(maps) {
            let mut text = format!("size=0 blocksize=4096 inode=12 extents={}\n", extents.len());
            for e in extents {
                text += &format!(
                    "EXT logical=0 phys_block=0 blocks=0 disk_sector={} sectors={}\n",
                    e.disk_sector, e.sectors
                );
            }
            fs::write(dir.join(format!("map_{name}")), text).unwrap();
        }
        let mut py = Std::new("python3");
        py.arg("-I").arg(dir.join("go8.py")).arg(dir).args(files);
        py.args(GO8_ADDRESSES.map(|a| address(&go8, a)));
        assert!(py.output().unwrap().status.success());
        fs::read_to_string(dir.join("env")).unwrap()
    }

    /// The env is go8.sh's, byte for byte.
    #[test]
    fn the_env_is_go8s() {
        if !tool("python3") {
            return;
        }
        let t = TestDir::new();
        let mut files = Vec::new();
        let mut loads = Vec::new();
        let mut maps = Vec::new();
        for (i, (_, file, base)) in STAGED.iter().enumerate() {
            let bytes: Vec<u8> = (0..(1000 + i * 70_000))
                .map(|n| (n * 7 + i) as u8)
                .collect();
            let path = t.path().join(file);
            fs::write(&path, &bytes).unwrap();
            let extents: Vec<Extent> = (0..=i as u64)
                .map(|k| Extent {
                    disk_sector: 0x1_0000 + 0x800 * k + i as u64,
                    sectors: 8 * (k + 1),
                })
                .collect();
            files.push(path);
            maps.push(extents.clone());
            loads.push(Load {
                base: *base,
                size: bytes.len() as u64,
                crc: crc32(&bytes),
                extents,
            });
        }
        let ours = env(&loads).unwrap();
        // The Python prints the env too, and writes it to `env`.
        assert_eq!(ours, go8_env(t.path(), &files, &maps));
        assert!(ours.contains("bootcmd_real setenv bootcmd_real bootubnt; saveenv; run u80;"));
    }

    /// An ext4 image of `size` in `dir` whose `u6e.initrd` holds `body`, made
    /// as the build host makes one; the image, and the file's inode.
    fn ext4(dir: &Path, size: &str, body: &[u8]) -> (PathBuf, u32) {
        let (root, img) = (dir.join("root"), dir.join("p5.img"));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("u6e.initrd"), body).unwrap();
        let mkfs = Std::new("mkfs.ext4")
            .args(["-q", "-F", "-b", "4096", "-d"])
            .args([&root, &img])
            .arg(size)
            .output()
            .unwrap();
        assert!(mkfs.status.success(), "{mkfs:?}");
        let stat = Std::new("debugfs")
            .args(["-R", "stat /u6e.initrd"])
            .arg(&img)
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&stat.stdout);
        let mut words = stat.split_whitespace().skip_while(|w| *w != "Inode:");
        (img, words.nth(1).unwrap().parse().unwrap())
    }

    /// A disk image's file as `Disk` reads it.
    struct Image(Vec<u8>);

    impl Disk for Image {
        async fn read(&mut self, off: u64, n: usize) -> Result<Vec<u8>, String> {
            let off = off as usize;
            self.0
                .get(off..off + n)
                .map(<[u8]>::to_vec)
                .ok_or("short".into())
        }
    }

    /// The extents of a file of a real ext4 image are those ext4map.py
    /// finds, read through a stand-in for stock's SSH.
    #[test]
    fn the_extents_are_ext4maps() {
        if !(tool("mkfs.ext4") && tool("debugfs") && tool("python3")) {
            return;
        }
        let t = TestDir::new();
        let body: Vec<u8> = (0..3_500_000u32).map(|n| (n % 251) as u8).collect();
        let (img, ino) = ext4(t.path(), "16M", &body);
        // The stand-in: the partition is the image, starting at sector 2048.
        let ssh = link_fixture(t.path(), "partition-ssh", "ssh");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../boot/ext4map.py");
        let py = Std::new("python3")
            .arg("-I")
            .arg(script)
            .arg(ino.to_string())
            .arg(&ssh)
            .output()
            .unwrap();
        assert!(py.status.success(), "{py:?}");
        let theirs: Vec<Extent> = String::from_utf8_lossy(&py.stdout)
            .lines()
            .filter(|l| l.starts_with("EXT"))
            .map(|l| {
                let field = |k: &str| {
                    l.split_whitespace()
                        .find_map(|w| w.strip_prefix(k)?.parse().ok())
                        .unwrap()
                };
                Extent {
                    disk_sector: field("disk_sector="),
                    sectors: field("sectors="),
                }
            })
            .collect();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut disk = Image(fs::read(&img).unwrap());
        let ours = rt.block_on(map(&mut disk, 2048, ino)).unwrap();
        assert!(!ours.is_empty());
        assert_eq!(ours, theirs);
        let sectors: u64 = ours.iter().map(|e| e.sectors).sum();
        assert_eq!(sectors * 512, (body.len() as u64).div_ceil(4096) * 4096);
        // What is not a file system's inode.
        assert!(rt.block_on(map(&mut Image(vec![0; 4096]), 0, ino)).is_err());
    }

    /// The least an ext4 partition can be: its superblock, the group's
    /// descriptor, inode 11 and, in block 5, a node of that file's extents.
    fn tiny_ext4() -> Vec<u8> {
        let mut d = vec![0u8; 8 * 4096];
        let mut put = |at: usize, b: &[u8]| d[at..at + b.len()].copy_from_slice(b);
        put(1024 + 0x38, &0xEF53u16.to_le_bytes());
        put(1024 + 24, &2u32.to_le_bytes()); // 4 KiB blocks
        put(1024 + 40, &8192u32.to_le_bytes()); // inodes a group
        put(1024 + 88, &256u16.to_le_bytes()); // an inode's size
        put(4096 + 8, &2u32.to_le_bytes()); // the inode table's block
        let inode = 2 * 4096 + 10 * 256;
        put(inode + 0x20, &0x80000u32.to_le_bytes());
        let node = |depth: u16, entry: [u32; 3]| {
            let head = [0xF30A, 1, 4, depth, 0, 0].map(u16::to_le_bytes).concat();
            [head, entry.map(u32::to_le_bytes).concat()].concat()
        };
        put(inode + 0x28, &node(1, [0, 5, 0]));
        put(5 * 4096, &node(0, [0, 3, 100])); // three blocks from block 100
        d
    }

    /// The stock firmware is not ours: whatever its partition says ends in an
    /// answer or an error, not in a panic or a walk without end.
    #[test]
    fn what_a_partition_says_is_checked() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let read = |change: &[(usize, &[u8])]| {
            let mut d = tiny_ext4();
            for (at, b) in change {
                d[*at..*at + b.len()].copy_from_slice(b);
            }
            rt.block_on(map(&mut Image(d), 2048, 11))
        };
        let extent = Extent {
            disk_sector: 2048 + 800,
            sectors: 24,
        };
        assert_eq!(read(&[]), Ok(vec![extent]));
        let at = |place: usize, bytes: &'static [u8]| (place, bytes);
        let is64 = at(1024 + 96, &[0x80]);
        let inode = 2 * 4096 + 10 * 256;
        for (what, change) in [
            ("no size of a descriptor", vec![is64]),
            ("a descriptor of 4 B", vec![is64, at(1024 + 254, &[4])]),
            ("blocks of 2^73 B", vec![at(1024 + 24, &[63])]),
            ("an inode of 64 KiB", vec![at(1024 + 88, &[255, 255])]),
            ("an inode table past the end", vec![at(4096 + 8, &[255; 4])]),
            ("a node past it", vec![at(inode + 0x28 + 20, &[255, 255])]),
            ("an extent past it", vec![at(5 * 4096 + 18, &[255, 255])]),
            // Block 5 says it is a node like the root, of itself.
            (
                "a tree that is a circle",
                vec![at(5 * 4096 + 6, &[1]), at(5 * 4096 + 16, &[5])],
            ),
        ] {
            assert!(read(&change).is_err(), "{what}");
        }
    }

    /// A command that says more than any should is stopped, and one that
    /// fails says its code.
    #[test]
    fn a_command_is_heard_out_only_so_far() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sh = |script: &str| {
            let mut c = Command::new("sh");
            c.args(["-c", script])
                .process_group(0)
                .kill_on_drop(true)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            rt.block_on(async { run(c, None, Duration::from_secs(20)).await })
        };
        assert_eq!(sh("echo hello").unwrap(), b"hello\n");
        let endless = sh("while :; do echo hello; done").unwrap_err();
        assert_eq!(endless.why, format!("said over {OUTPUT_MAX} B"));
        let refused = sh("echo first >&2; echo no >&2; exit 5").unwrap_err();
        assert_eq!(refused.code, Some(5));
        assert_eq!(refused.why, "exit status: 5: no");
    }

    /// The fixture `name` (tests/fixtures/stage) linked into `dir` as
    /// `as_name`. Linked, never written: an executable a test wrote could
    /// still be open for writing in a child another test thread forked, and
    /// exec'ing it would fail (ETXTBSY).
    fn link_fixture(dir: &Path, name: &str, as_name: &str) -> PathBuf {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/stage");
        let link = dir.join(as_name);
        std::os::unix::fs::symlink(fixture.join(name), &link).unwrap();
        link
    }

    /// A stand-in for an AP's two systems over SSH, in `dir`
    /// (tests/fixtures/stage/ap-ssh): `state` says which runs (`debian`,
    /// `stock`, or anything else for neither), the other refuses the login;
    /// stock's payload directory, its RAM file and its partition (an ext4
    /// image whose file `ino` every `ls -i` names) are files of `dir`. Every
    /// call is logged to `calls`.
    fn fake_ap(dir: &Path, ino: u32) -> (PathBuf, PathBuf) {
        fs::write(dir.join("ino"), ino.to_string()).unwrap();
        (
            link_fixture(dir, "ap-ssh", "ssh"),
            link_fixture(dir, "ap-sshpass", "sshpass"),
        )
    }

    /// The staging's steps against the stand-in: from the image into stock,
    /// each payload written (only the chunks that differ, the second time)
    /// and checked, the boot armed, and back into the image; an AP that
    /// answers neither system is left untouched.
    #[test]
    fn a_staging_takes_the_ap_through_stock_and_back() {
        if !(tool("mkfs.ext4") && tool("debugfs")) {
            return;
        }
        let t = TestDir::new();
        let (img, ino) = ext4(t.path(), "8M", &[7; 200_000]);
        let ap = t.path().join("ap");
        fs::create_dir_all(ap.join("stage")).unwrap();
        fs::copy(&img, ap.join("p5.img")).unwrap();
        fs::write(ap.join("state"), "debian\n").unwrap();
        let (ssh, sshpass) = fake_ap(&ap, ino);
        let image = t.path().join("img-1-ap1");
        fs::create_dir_all(&image).unwrap();
        let sizes = [208, 27_193, 300_000, 200_000];
        for ((_, file, _), size) in STAGED.iter().zip(sizes) {
            let body: Vec<u8> = (0..size).map(|n| (n % 253) as u8).collect();
            fs::write(image.join(file), body).unwrap();
        }
        let kept = Kept {
            id: "img-1-ap1".into(),
            dir: image.clone(),
            files: Vec::new(),
        };
        let waits = Waits {
            settle: Duration::ZERO,
            stock: Duration::from_secs(5),
            image: Duration::from_secs(5),
            poll: Duration::from_millis(50),
        };
        let creds = Credentials {
            root_key: t.path().join("key"),
            stock_user: "ubnt".into(),
            stock_password: t.path().join("pw"),
            known_hosts: t.path().join("hosts"),
        };
        let stager = Ssh {
            ssh,
            sshpass,
            ..Ssh::new(creds, waits)
        };
        let target = Target {
            ap: "ap1".into(),
            hostname: "u6e-ap1".into(),
            address: "192.0.2.16".into(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let lines = std::sync::Mutex::new(Vec::new());
        let log = |l: String| lines.lock().unwrap().push(l);
        assert_eq!(
            rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log)),
            Staged::Done
        );
        let read = |p: &str| fs::read_to_string(ap.join(p)).unwrap();
        assert_eq!(read("state"), "debian\n");
        for (name, file, _) in STAGED {
            let staged = fs::read(ap.join("stage").join(name)).unwrap();
            assert_eq!(staged, pad(fs::read(image.join(file)).unwrap()), "{name}");
        }
        assert!(read("env").contains("\nbootcmd_real setenv bootcmd_real bootubnt; saveenv;"));
        let seen = lines.lock().unwrap().clone();
        assert_eq!(seen[0], "ap1: disarmed, rebooting into stock");
        assert!(seen[1].starts_with("ap1: in stock after "), "{seen:?}");
        assert_eq!(seen[2], "u6e.zimg: 64 of 64 KiB written, 1 extent(s)");
        assert_eq!(seen[4], "u6e.initrd: 320 of 320 KiB written, 1 extent(s)");
        assert!(
            seen[6].starts_with("ap1: armed bootcmd_real=setenv"),
            "{seen:?}"
        );
        assert_eq!(seen[7], "ap1: rebooting into img-1-ap1");
        assert!(seen[8].starts_with("ap1: in its image after "), "{seen:?}");
        // Each host key checked under its own name.
        let calls = read("calls");
        assert!(calls.contains("image root@192.0.2.16 true"), "{calls}");
        assert!(
            calls.contains("stock ubnt@192.0.2.16 mkdir -p /tmp/log/.u6e"),
            "{calls}"
        );

        // Again, one chunk of the initrd changed: only that one is written.
        let mut initrd = fs::read(image.join("u6e.initrd")).unwrap();
        initrd[70_000] ^= 1;
        fs::write(image.join("u6e.initrd"), &initrd).unwrap();
        lines.lock().unwrap().clear();
        assert_eq!(
            rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log)),
            Staged::Done
        );
        let seen = lines.lock().unwrap().clone();
        assert_eq!(seen[2], "u6e.zimg: 0 of 64 KiB written, 1 extent(s)");
        assert_eq!(seen[4], "u6e.initrd: 64 of 320 KiB written, 1 extent(s)");
        assert_eq!(fs::read(ap.join("stage/u6e.initrd")).unwrap(), pad(initrd));

        // Neither system answers: nothing is done.
        fs::write(ap.join("state"), "down\n").unwrap();
        assert!(matches!(
            rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log)),
            Staged::Untouched(_)
        ));
        // Given time, an AP rebooting is waited for: past the time it is not,
        // once it answers it is staged.
        let r = rt.block_on(stager.stage(&target, &kept, Duration::from_millis(200), &log));
        assert_eq!(
            r,
            Staged::Untouched("ap1 answers neither its image nor stock in 0 s".into())
        );
        let state = ap.join("state");
        let up = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            fs::write(state, "debian\n").unwrap();
        });
        assert_eq!(
            rt.block_on(stager.stage(&target, &kept, Duration::from_secs(5), &log)),
            Staged::Done
        );
        up.join().unwrap();

        // An image that cannot be disarmed is not rebooted, and why is said.
        fs::write(ap.join("no-env"), "").unwrap();
        let r = rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log));
        let why = "ap1 was not disarmed: exit status: 1: Cannot access MTD device";
        assert_eq!(r, Staged::Failed(why.into()));
        assert_eq!(read("state"), "debian\n");
        fs::remove_file(ap.join("no-env")).unwrap();

        // Stock refusing the password says so, apart from an AP away.
        fs::write(ap.join("refuse"), "").unwrap();
        assert_eq!(
            rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log)),
            Staged::Failed("ap1: the stock firmware refused the password".into())
        );
        assert_eq!(
            rt.block_on(stager.stage(&target, &kept, Duration::ZERO, &log)),
            Staged::Untouched("ap1: the stock firmware refused the password".into())
        );
    }
}
