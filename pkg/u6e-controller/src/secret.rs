//! Text that is a secret (a key, a token, a rendered Wi-Fi script, a request
//! that carries one), its memory wiped when it is dropped: at every way out,
//! an error's and an abandoned request's too.

use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

use u6e_proto::frame::zeroize;

/// The largest key or token file read: a PEM key is a few hundred bytes.
pub const FILE_MAX: usize = 16 << 10;

pub struct Secret(String);

impl Secret {
    /// What `r` holds, refused past `max` bytes. The buffer never grows: a
    /// smaller one would be freed with what it held.
    pub fn read(r: impl Read, max: usize) -> io::Result<Secret> {
        // Past the end, a read still wants room to find nothing in.
        let mut bytes = Vec::with_capacity(max + 64);
        let read = r.take(max as u64 + 1).read_to_end(&mut bytes);
        let text = String::from_utf8(bytes).map_err(|e| zeroize(&mut e.into_bytes()));
        let text = text.map(Secret);
        read?;
        let invalid = |why: String| io::Error::new(ErrorKind::InvalidData, why);
        let text = text.map_err(|()| invalid("not text".into()))?;
        if text.0.len() > max {
            return Err(invalid(format!("over {max} bytes")));
        }
        Ok(text)
    }

    /// What the file `path` holds, at most [`FILE_MAX`]; the error names it.
    pub fn file(path: &Path) -> Result<Secret, String> {
        let read = File::open(path).and_then(|f| Secret::read(f, FILE_MAX));
        read.map_err(|e| format!("{}: {e}", path.display()))
    }

    /// `parts` one after another, copied once.
    pub fn concat(parts: &[&str]) -> Secret {
        Secret(parts.concat())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: zeros are valid UTF-8.
        zeroize(unsafe { self.0.as_mut_vec() });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_is_read_whole_or_refused() {
        assert_eq!(Secret::read(&b"abc"[..], 3).unwrap().as_str(), "abc");
        let long = Secret::read(&b"abcd"[..], 3).err().unwrap();
        assert_eq!(long.to_string(), "over 3 bytes");
        assert!(Secret::read(&b"\xff"[..], 3).is_err());
        let e = Secret::file(Path::new("/nonexistent/key")).err().unwrap();
        assert!(e.starts_with("/nonexistent/key: "), "{e}");
    }
}
