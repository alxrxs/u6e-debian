//! Files replaced whole: a crash at any point leaves the old one or the new
//! one, never a part of either. And the lock files that keep one helper at a
//! time at work.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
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

/// The lock file at `path`, held until this is dropped.
#[derive(Debug)]
pub struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Closing the file would leave the lock with a child forked
        // meanwhile, which shares it until it runs its program.
        let _ = self.0.unlock();
    }
}

fn lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
}

/// Locks the file at `path`, once whoever holds it is done.
pub fn lock(path: &Path) -> io::Result<Lock> {
    let f = lock_file(path)?;
    f.lock()?;
    Ok(Lock(f))
}

/// Locks the file at `path`, unless another holds it.
pub fn try_lock(path: &Path) -> io::Result<Option<Lock>> {
    let f = lock_file(path)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(Lock(f))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDir;

    #[test]
    fn a_dropped_lock_is_free_though_a_forked_child_still_has_its_file() {
        let t = TestDir::new();
        let path = t.path().join("lock");
        let held = lock(&path).unwrap();
        assert!(try_lock(&path).unwrap().is_none());
        // What a child has of it between its fork and its exec.
        let _childs = held.0.try_clone().unwrap();
        drop(held);
        assert!(try_lock(&path).unwrap().is_some());
    }
}
