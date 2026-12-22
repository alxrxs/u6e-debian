//! The controller's binary files. Each starts with a mark and the format of
//! what follows, is its owner's alone (0600), and is written whole beside the
//! old one and renamed over it (`u6e_proto::file`), so a crash leaves either.
//! One of another format, or that does not decode, is not read: it is set
//! aside as `<name>.corrupt-<ms>`, and the controller goes on without it.
//!
//! A [`StateFile`] is what the controller would rather not lose: the clients'
//! history, their traffic. A [`Store`] is what it keeps of the
//! configurations it signed, in a directory of its own (`[configs] state`,
//! 0700): the latest one for each AP, one frame (`u6e_proto::frame`) in a
//! file, which holds the site's secrets, so the bytes are wiped once used;
//! one set aside is told of until someone removes it.

use std::fs;
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use u6e_proto::file::{replace, sync_dir};
use u6e_proto::frame::{read_frame, write_frame, zeroize};

use crate::at;
use crate::time::now_ms;

/// What a file set aside is named after: `<name>.corrupt-<ms>`.
const ASIDE: &str = ".corrupt-";

/// What a file starts with: a mark, and the format of what follows, raised
/// with every change to what the file holds.
struct Head {
    mark: &'static [u8; 4],
    format: u16,
}

impl Head {
    /// The head, for the rest of the file to follow.
    fn bytes(&self) -> Vec<u8> {
        [&self.mark[..], &self.format.to_le_bytes()].concat()
    }

    /// What follows it in `bytes`, or why this is no such file.
    fn body<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8], String> {
        let format = self.format;
        match bytes.split_first_chunk::<6>() {
            Some((head, body)) if &head[..4] == self.mark => {
                match u16::from_le_bytes([head[4], head[5]]) {
                    f if f == format => Ok(body),
                    other => Err(format!("of format {other}, not {format}")),
                }
            }
            _ => Err(format!("not of format {format}")),
        }
    }
}

/// A file of the controller's state, saved whenever it changed and read at
/// the next start.
pub struct StateFile {
    /// What it holds, as the journal says it.
    what: &'static str,
    head: Head,
    /// The most read of one: what it may hold is bounded far below.
    max: u64,
}

impl StateFile {
    pub const fn new(what: &'static str, mark: &'static [u8; 4], format: u16, max: u64) -> Self {
        let head = Head { mark, format };
        StateFile { what, head, max }
    }

    /// What `path` holds; `None` when it holds nothing, or something else,
    /// which is set aside and told of. One that cannot be read at all is an
    /// error.
    pub fn load<T: DeserializeOwned>(&self, path: &Path) -> io::Result<Option<T>> {
        let mut bytes = Vec::new();
        match fs::File::open(path) {
            Ok(f) => f.take(self.max).read_to_end(&mut bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let body = self.head.body(&bytes);
        match body.and_then(|b| postcard::from_bytes(b).map_err(|e| e.to_string())) {
            Ok(v) => Ok(Some(v)),
            Err(why) => {
                let aside = set_aside(path)?;
                eprintln!(
                    "u6e-controller: {}: not {} this controller reads ({why}), set aside as {}",
                    path.display(),
                    self.what,
                    aside.display()
                );
                Ok(None)
            }
        }
    }

    /// Makes `path` hold `v`.
    pub fn write<T: Serialize>(&self, path: &Path, v: &T) -> io::Result<()> {
        let bytes = postcard::to_extend(v, self.head.bytes()).map_err(io::Error::other)?;
        replace(path, &bytes, 0o600)
    }

    /// Makes `path` hold `v`, which may be megabytes, off the runtime's own
    /// threads; whether it does, told of if not.
    pub async fn save<T: Serialize + Send + 'static>(&'static self, path: &Path, v: T) -> bool {
        let to = path.to_owned();
        let written = tokio::task::spawn_blocking(move || self.write(&to, &v)).await;
        let written = written.unwrap_or_else(|e| Err(io::Error::other(e)));
        if let Err(e) = &written {
            eprintln!(
                "u6e-controller: {}: {} could not be saved: {e}",
                path.display(),
                self.what
            );
        }
        written.is_ok()
    }
}

/// What the files of a [`Store`] start with.
const CONFIG: Head = Head {
    mark: b"U6CS",
    format: 2,
};

/// The directory.
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// The store in `dir`, made (0700) if it is not there.
    pub fn open(dir: &Path) -> io::Result<Store> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(at(dir))?;
        Ok(Store { dir: dir.into() })
    }

    /// What `name` holds; `None` when it holds nothing. A file of another
    /// format, or that does not decode, is [`Unreadable`].
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, Unreadable> {
        let path = self.dir.join(name);
        let mut bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Unreadable::Io(at(&path)(e))),
        };
        let body = CONFIG.body(&bytes);
        let v = body.and_then(|mut b| read_frame(&mut b).map_err(|e| e.to_string()));
        zeroize(&mut bytes);
        v.map(Some).map_err(Unreadable::Corrupt)
    }

    /// Moves `name` aside, as `<name>.corrupt-<ms>`; that name.
    pub fn set_aside(&self, name: &str) -> io::Result<String> {
        let aside = set_aside(&self.dir.join(name))?;
        let aside = aside.file_name().unwrap_or_default().to_string_lossy();
        Ok(aside.into_owned())
    }

    /// The files set aside, and when, oldest first.
    pub fn set_aside_files(&self) -> io::Result<Vec<(String, u64)>> {
        let mut files: Vec<(String, u64)> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| {
                let (_, ms) = n.rsplit_once(ASIDE)?;
                let ms = ms.parse().ok()?;
                Some((n, ms))
            })
            .collect();
        files.sort_by_key(|(n, ms)| (*ms, n.clone()));
        Ok(files)
    }

    /// Makes `name` hold `v`.
    pub fn save<T: Serialize>(&self, name: &str, v: &T) -> io::Result<()> {
        let mut bytes = CONFIG.bytes();
        let written =
            write_frame(&mut bytes, v).and_then(|()| replace(&self.dir.join(name), &bytes, 0o600));
        zeroize(&mut bytes);
        written
    }
}

/// Moves `path` aside, as `<path>.corrupt-<ms>`, and syncs its directory so
/// the move outlives a crash; that path.
fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!("{ASIDE}{}", now_ms()));
    let aside = PathBuf::from(aside);
    fs::rename(path, &aside)?;
    sync_dir(path)?;
    Ok(aside)
}

/// Why a file was not read.
#[derive(Debug)]
pub enum Unreadable {
    /// It could not be read at all: the controller cannot go on.
    Io(io::Error),
    /// It is of another format, or does not decode: why.
    Corrupt(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use u6e_proto::testing::TestDir;

    #[test]
    fn saved_and_loaded_owner_only() {
        let t = TestDir::new();
        let s = Store::open(&t.path().join("state")).unwrap();
        assert_eq!(s.load::<Vec<String>>("x").unwrap(), None);
        s.save("x", &vec!["secret".to_owned()]).unwrap();
        assert_eq!(
            s.load::<Vec<String>>("x").unwrap(),
            Some(vec!["secret".to_owned()])
        );
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(t.path().join("state")), 0o700);
        assert_eq!(mode(t.path().join("state/x")), 0o600);
    }

    /// A file of another format, or that does not decode, is not read, and
    /// can be set aside, which the store then lists.
    #[test]
    fn another_format_is_not_read() {
        let t = TestDir::new();
        let s = Store::open(&t.path().join("state")).unwrap();
        s.save("x", &vec!["kept".to_owned()]).unwrap();
        let path = t.path().join("state/x");
        let mut bytes = fs::read(&path).unwrap();
        bytes[4] = 9;
        fs::write(&path, &bytes).unwrap();
        let why = |s: &Store| match s.load::<Vec<String>>("x") {
            Err(Unreadable::Corrupt(why)) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(why(&s), "of format 9, not 2");
        fs::write(&path, b"garbage").unwrap();
        assert_eq!(why(&s), "not of format 2");
        // An older file of the same format whose frame no longer decodes.
        s.save("x", &7u8).unwrap();
        assert!(matches!(
            s.load::<Vec<String>>("x"),
            Err(Unreadable::Corrupt(_))
        ));
        let aside = s.set_aside("x").unwrap();
        assert!(aside.starts_with("x.corrupt-"));
        assert_eq!(s.load::<Vec<String>>("x").unwrap(), None);
        let listed = s.set_aside_files().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, aside);
    }

    /// Any other file in its place is kept, under another name, and the
    /// controller starts without it.
    #[test]
    fn a_state_file_is_read_back_or_set_aside() {
        const FILE: StateFile = StateFile::new("numbers", b"U6CX", 3, 64);
        let t = TestDir::new();
        let path = t.path().join("x");
        let load = || FILE.load::<Vec<u32>>(&path).unwrap();
        assert_eq!(load(), None);
        FILE.write(&path, &vec![7u32, 300]).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"U6CX\x03\x00\x02\x07\xac\x02");
        assert_eq!(load(), Some(vec![7, 300]));
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let too_long = [b"U6CX\x03\x00\x50".as_slice(), &[1; 0x50]].concat();
        let others: [&[u8]; 4] = [b"U6CX\x04\x00\x00", b"U6CX\x03\x00\x09", b"", &too_long];
        for other in others {
            fs::write(&path, other).unwrap();
            assert_eq!(load(), None, "{other:?}");
            assert!(!path.exists());
            let aside = fs::read_dir(t.path()).unwrap().next().unwrap().unwrap();
            assert!(
                aside
                    .file_name()
                    .to_string_lossy()
                    .starts_with("x.corrupt-")
            );
            assert_eq!(fs::read(aside.path()).unwrap(), other);
            fs::remove_file(aside.path()).unwrap();
        }
        assert!(FILE.load::<Vec<u32>>(t.path()).is_err(), "no file at all");
    }
}
