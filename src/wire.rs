use std::io;

use anyhow::{anyhow, ensure, Context, Result};
use futures_util::{
    stream::{SplitSink, SplitStream},
    SinkExt, StreamExt,
};
use tokio::io::{self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream};
use tokio_tungstenite::{
    tungstenite::{protocol::WebSocketConfig, Message},
    WebSocketStream,
};

use crate::{crypto::Cipher, profile::Profile};

pub const MAX_RECORD: usize = 32_768;
const MAX_HEADERS: usize = 8192;

pub trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
pub type Stream = Box<dyn Socket>;
pub type Ws = WebSocketStream<Stream>;
pub type Http = BufStream<Stream>;

pub fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_RECORD))
        .max_frame_size(Some(MAX_RECORD))
}

pub async fn ws_read(
    ws: &mut (impl futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
              + Unpin),
) -> Result<Vec<u8>> {
    while let Some(message) = ws.next().await {
        match message? {
            Message::Binary(data) => return Ok(data.to_vec()),
            Message::Ping(_) | Message::Pong(_) => continue,
            _ => anyhow::bail!("unexpected WebSocket message"),
        }
    }
    anyhow::bail!("WebSocket disconnected")
}

pub struct Headers {
    pub line: String,
    pub fields: Vec<(String, String)>,
}

impl Headers {
    pub fn get(&self, name: &str) -> Option<&str> {
        let mut fields = self
            .fields
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let (_, value) = fields.next()?;
        fields.next().is_none().then_some(value.as_str())
    }

    pub fn chunked(&self) -> bool {
        self.get("transfer-encoding") == Some("chunked")
            && !self
                .fields
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("content-length"))
    }
}

pub async fn http_head(stream: &mut Http) -> Result<Headers> {
    let mut buffer = Vec::new();
    while !buffer.ends_with(b"\r\n\r\n") {
        ensure!(buffer.len() < MAX_HEADERS, "HTTP headers too large");
        buffer.push(stream.read_u8().await?);
    }
    let text = std::str::from_utf8(&buffer)?;
    let (line, header_block) = text.split_once("\r\n").context("missing HTTP start line")?;
    let mut raw = [httparse::EMPTY_HEADER; 32];
    let parsed = httparse::parse_headers(header_block.as_bytes(), &mut raw)?;
    let httparse::Status::Complete((_, parsed)) = parsed else {
        anyhow::bail!("incomplete HTTP headers")
    };
    let fields = parsed
        .iter()
        .map(|header| -> Result<_> {
            Ok((
                header.name.to_string(),
                std::str::from_utf8(header.value)?.trim().to_string(),
            ))
        })
        .collect::<Result<_>>()?;
    Ok(Headers {
        line: line.to_string(),
        fields,
    })
}

async fn read_chunk(stream: &mut async_io::ReadHalf<Http>) -> Result<Option<Vec<u8>>> {
    let mut header = Vec::new();
    let mut limited = stream.take(12);
    while !header.ends_with(b"\r\n") {
        header.push(limited.read_u8().await?);
    }
    let length = usize::from_str_radix(std::str::from_utf8(&header[..header.len() - 2])?, 16)?;
    ensure!(length <= MAX_RECORD, "oversized HTTP chunk");
    let mut data = vec![0; length];
    stream.read_exact(&mut data).await?;
    let mut crlf = [0; 2];
    stream.read_exact(&mut crlf).await?;
    ensure!(&crlf == b"\r\n", "malformed HTTP chunk");
    Ok((length != 0).then_some(data))
}

pub enum ReadWire {
    Ws(SplitStream<Ws>),
    Http(async_io::ReadHalf<Http>),
}
pub enum WriteWire {
    Ws(SplitSink<Ws, Message>),
    Http(async_io::WriteHalf<Http>),
}

pub fn websocket_parts(ws: Ws) -> (ReadWire, WriteWire) {
    let (sender, receiver) = ws.split();
    (ReadWire::Ws(receiver), WriteWire::Ws(sender))
}

pub fn http_parts(stream: Http) -> (ReadWire, WriteWire) {
    let (reader, writer) = async_io::split(stream);
    (ReadWire::Http(reader), WriteWire::Http(writer))
}

impl ReadWire {
    async fn raw(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Ws(reader) => ws_read(reader).await,
            Self::Http(reader) => read_chunk(reader)
                .await?
                .context("premature end of HTTP body"),
        }
    }

    pub async fn record(
        &mut self,
        profile: &Profile,
        cipher: &mut Cipher,
    ) -> Result<(u8, Vec<u8>)> {
        ensure!(
            self.raw().await? == profile.cover,
            "unexpected cover record"
        );
        let mut record = self.raw().await?;
        let (kind, data) = cipher.open(&mut record)?;
        ensure!(
            data.len() <= profile.block_size,
            "record exceeds negotiated size"
        );
        if kind == crate::crypto::FIN {
            if let Self::Http(reader) = self {
                ensure!(
                    read_chunk(reader).await?.is_none(),
                    "expected final HTTP chunk"
                );
            }
        }
        Ok((kind, data.to_vec()))
    }
}

impl WriteWire {
    async fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Ws(writer) => writer.send(Message::Binary(bytes.to_vec().into())).await?,
            Self::Http(writer) => {
                let header = format!("{:x}\r\n", bytes.len());
                writer.write_all(header.as_bytes()).await?;
                writer.write_all(bytes).await?;
                writer.write_all(b"\r\n").await?;
            }
        }
        Ok(())
    }

    pub async fn record(
        &mut self,
        profile: &Profile,
        cipher: &mut Cipher,
        kind: u8,
        data: &[u8],
    ) -> Result<()> {
        ensure!(
            data.len() <= profile.block_size,
            "record exceeds negotiated size"
        );
        self.raw(profile.cover).await?;
        self.raw(&cipher.seal(kind, data)?).await?;
        if let Self::Http(writer) = self {
            if kind == crate::crypto::FIN {
                writer.write_all(b"0\r\n\r\n").await?;
            }
            writer.flush().await?;
        }
        Ok(())
    }
}

pub async fn http_client(
    stream: Stream,
    authority: &str,
    profile: &Profile,
    id: &[u8],
) -> Result<Http> {
    let mut stream = BufStream::new(stream);
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {authority}\r\nAccept: {}\r\nCookie: sid={}\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        profile.path, profile.content_type, hex::encode(id),
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let head = http_head(&mut stream).await?;
    ensure!(
        head.line == "HTTP/1.1 200 OK" && head.chunked(),
        "HTTPS transport rejected"
    );
    Ok(stream)
}

pub async fn http_accept(stream: &mut Http) -> io::Result<()> {
    stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n").await?;
    stream.flush().await
}

pub fn session_id(head: &Headers) -> Result<[u8; 24]> {
    let cookie = head
        .get("cookie")
        .and_then(|v| v.strip_prefix("sid="))
        .ok_or_else(|| anyhow!("missing HTTPS session"))?;
    let mut id = [0; 24];
    hex::decode_to_slice(cookie, &mut id)?;
    Ok(id)
}
