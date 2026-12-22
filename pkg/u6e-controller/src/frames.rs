//! u6e-proto's framing over tokio's streams, for the local socket: one frame
//! read whole, then decoded and wiped as `frame::read_frame` does; one
//! written from an encoding wiped once sent. Its frames can hold a Wi-Fi
//! configuration's secrets.

use std::io;

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use u6e_proto::frame::{body_len, decode_body, write_frame, zeroize};

pub async fn read<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let mut prefix = [0; 4];
    r.read_exact(&mut prefix).await?;
    let mut body = vec![0; body_len(prefix)?];
    if let Err(e) = r.read_exact(&mut body).await {
        zeroize(&mut body);
        return Err(e);
    }
    decode_body(&mut body)
}

pub async fn write<T: Serialize>(w: &mut (impl AsyncWrite + Unpin), msg: &T) -> io::Result<()> {
    let mut out = Vec::new();
    write_frame(&mut out, msg)?;
    let r = async {
        w.write_all(&out).await?;
        w.flush().await
    }
    .await;
    zeroize(&mut out);
    r
}
