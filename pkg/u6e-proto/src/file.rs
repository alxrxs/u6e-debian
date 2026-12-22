//! Files replaced whole: a crash at any point leaves the old one or the new
//! one, never a part of either.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Where the new file of `path` is written first: beside it, as
/// `.<name>.new`.
pub fn temp_of(path: &Path) -> PathBuf {
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".new");
    path.with_file_name(name)
}

/// Writes `bytes` to the new file of `path` ([`temp_of`]), created with
/// `mode`, and syncs it; one a crash left there is overwritten.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(temp_of(path))?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Syncs the directory `path` is in, so that a rename there outlives a
/// crash.
pub fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
}

/// Makes `path` hold `bytes`, of `mode` if it is made.
pub fn replace(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_new(path, bytes, mode)?;
    fs::rename(temp_of(path), path)?;
    sync_dir(path)
}
