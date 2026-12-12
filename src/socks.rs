use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{ensure, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::{
    session::{Client, HANDSHAKE_TIMEOUT},
    wire::Stream,
};

pub fn decode_target(data: &[u8]) -> Result<(String, u16)> {
    let (kind, bytes) = data.split_first().context("missing SOCKS target")?;
    let (host, port_bytes) = match kind {
        1 if bytes.len() == 6 => (
            Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string(),
            &bytes[4..],
        ),
        4 if bytes.len() == 18 => (
            Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[..16])?).to_string(),
            &bytes[16..],
        ),
        3 if bytes.len() >= 4 && usize::from(bytes[0]) + 3 == bytes.len() => {
            let end = bytes.len() - 2;
            let name = std::str::from_utf8(&bytes[1..end])?;
            ensure!(
                name.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
                "invalid target hostname"
            );
            (name.to_owned(), &bytes[end..])
        }
        _ => anyhow::bail!("invalid SOCKS target"),
    };
    let port = u16::from_be_bytes(port_bytes.try_into()?);
    ensure!(port != 0, "invalid target port");
    Ok((host, port))
}

async fn reply(socket: &mut Stream, code: u8) -> Result<()> {
    Ok(socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?)
}

async fn request(socket: &mut Stream) -> Result<Vec<u8>> {
    ensure!(socket.read_u8().await? == 5, "expected SOCKS5");
    let count = usize::from(socket.read_u8().await?);
    let mut methods = vec![0; count];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        socket.write_all(&[5, 255]).await?;
        anyhow::bail!("SOCKS5 requires no-auth method on loopback");
    }
    socket.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    socket.read_exact(&mut head).await?;
    ensure!(head[0] == 5 && head[2] == 0, "malformed SOCKS5 request");
    if head[1] != 1 {
        reply(socket, 7).await?;
        anyhow::bail!("only SOCKS5 CONNECT is supported");
    }
    let mut target = vec![head[3]];
    let length = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let length = socket.read_u8().await?;
            target.push(length);
            usize::from(length)
        }
        _ => {
            reply(socket, 8).await?;
            anyhow::bail!("unsupported SOCKS5 address kind");
        }
    };
    let offset = target.len();
    target.resize(offset + length + 2, 0);
    socket.read_exact(&mut target[offset..]).await?;
    decode_target(&target)?;
    Ok(target)
}

pub async fn serve(mut socket: Stream, client: Client) -> Result<()> {
    let target = timeout(HANDSHAKE_TIMEOUT, request(&mut socket)).await??;
    match client.connect(&target).await {
        Ok(tunnel) => {
            reply(&mut socket, 0).await?;
            tunnel.relay(socket).await
        }
        Err(error) => {
            reply(&mut socket, 1).await?;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_socks5_hostname_without_local_dns() {
        let (mut client, server) = tokio::io::duplex(128);
        let mut server: Stream = Box::new(server);
        let negotiate = async {
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut answer = [0; 2];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [5, 0]);
            client
                .write_all(b"\x05\x01\x00\x03\x09localhost\x01\xbb")
                .await
                .unwrap();
        };
        let ((), destination) = tokio::join!(negotiate, request(&mut server));
        assert_eq!(
            decode_target(&destination.unwrap()).unwrap(),
            ("localhost".into(), 443)
        );
    }
}
