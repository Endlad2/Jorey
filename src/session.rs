use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context, Result};
use futures_util::SinkExt;
use rustls::pki_types::ServerName;
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt, BufStream},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        Message,
    },
};

use crate::{
    crypto::{self, Cipher, Secret, CONNECT, DATA, FIN, READY, REJECT},
    profile::Profile,
    wire::{self, ReadWire, Stream, WriteWire},
};

const HELLO: [u8; 4] = *b"JRY1";
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

struct Keys {
    upstream: Secret,
    downstream: Secret,
}

impl Keys {
    fn new(secret: &Secret, server: &Secret, client: &Secret) -> Self {
        Self {
            upstream: crypto::derive(secret, b"client records", server, client),
            downstream: crypto::derive(secret, b"server records", server, client),
        }
    }
}

pub struct Tunnel {
    profile: Profile,
    reader: ReadWire,
    writer: WriteWire,
    receive: Cipher,
    send: Cipher,
    pub(crate) expiry: u64,
}

impl Tunnel {
    fn new(
        profile: Profile,
        (reader, writer): (ReadWire, WriteWire),
        keys: Keys,
        server: bool,
    ) -> Self {
        let (receive, send) = if server {
            (keys.upstream, keys.downstream)
        } else {
            (keys.downstream, keys.upstream)
        };
        let cipher = |key| Cipher::new(key, profile.magic, profile.padding);
        let (receive, send) = (cipher(receive), cipher(send));
        Self {
            profile,
            reader,
            writer,
            receive,
            send,
            expiry: 0,
        }
    }

    pub async fn read(&mut self) -> Result<(u8, Vec<u8>)> {
        self.reader.record(&self.profile, &mut self.receive).await
    }

    pub async fn write(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        self.writer
            .record(&self.profile, &mut self.send, kind, data)
            .await
    }

    pub async fn relay(self, socket: Stream) -> Result<()> {
        let Self {
            profile,
            mut reader,
            mut writer,
            mut receive,
            mut send,
            ..
        } = self;
        let (mut input, mut output) = io::split(socket);
        let upload = async {
            let mut buffer = vec![0; profile.block_size];
            loop {
                let length = input.read(&mut buffer).await?;
                if length == 0 {
                    return writer.record(&profile, &mut send, FIN, &[]).await;
                }
                writer
                    .record(&profile, &mut send, DATA, &buffer[..length])
                    .await?;
            }
        };
        let download = async {
            loop {
                let (kind, bytes) = reader.record(&profile, &mut receive).await?;
                match kind {
                    DATA if !bytes.is_empty() => output.write_all(&bytes).await?,
                    FIN if bytes.is_empty() => return Ok(output.shutdown().await?),
                    _ => anyhow::bail!("unexpected data record"),
                }
            }
        };
        tokio::try_join!(upload, download)?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct Client {
    pub wss: SocketAddr,
    pub https: SocketAddr,
    pub name: ServerName<'static>,
    pub tls: TlsConnector,
    pub secret: Secret,
    pub key_id: Option<[u8; 16]>,
    pub strategy: usize,
    pub profile: Profile,
}

impl Client {
    async fn tls_stream(&self, address: SocketAddr) -> Result<Stream> {
        let socket = TcpStream::connect(address).await?;
        socket.set_nodelay(true)?;
        Ok(Box::new(self.tls.connect(self.name.clone(), socket).await?))
    }

    pub async fn connect(&self, target: &[u8]) -> Result<Tunnel> {
        timeout(HANDSHAKE_TIMEOUT + HANDSHAKE_TIMEOUT, async {
            let ws_stream = self.tls_stream(self.wss).await?;
            let https = async {
                if self.profile.https {
                    Ok(Some(self.tls_stream(self.https).await?))
                } else {
                    Ok(None)
                }
            };
            let mut tunnel = client_handshake(
                ws_stream,
                self.wss,
                self.https,
                &self.secret,
                self.key_id,
                self.strategy,
                self.profile.clone(),
                https,
            )
            .await?;
            tunnel.write(CONNECT, target).await?;
            let (kind, reply) = tunnel.read().await?;
            ensure!(
                kind == READY && reply.is_empty(),
                "upstream connection rejected"
            );
            Ok(tunnel)
        })
        .await
        .context("connection handshake timed out")?
    }
}

async fn client_handshake(
    stream: Stream,
    authority: SocketAddr,
    https_authority: SocketAddr,
    secret: &Secret,
    key_id: Option<[u8; 16]>,
    strategy: usize,
    profile: Profile,
    https: impl std::future::Future<Output = Result<Option<Stream>>>,
) -> Result<Tunnel> {
    let url = format!("wss://{authority}/session");
    let (mut ws, _) = client_async_with_config(url, stream, Some(wire::config())).await?;
    let nonce = wire::ws_read(&mut ws).await?;
    let server = nonce
        .as_slice()
        .try_into()
        .context("invalid server nonce")?;
    let client = crypto::random()?;
    let mut tx = Cipher::new(
        crypto::derive(secret, b"client handshake", server, &client),
        HELLO,
        0,
    );
    let mut rx = Cipher::new(
        crypto::derive(secret, b"server handshake", server, &client),
        HELLO,
        0,
    );
    let mut request = key_id.map_or_else(Vec::new, |id| id.to_vec());
    request.extend(client);
    request.extend(tx.seal(0, &[strategy.try_into()?])?);
    ws.send(Message::Binary(request.into())).await?;
    let mut reply = wire::ws_read(&mut ws).await?;
    let (kind, token) = rx.open(&mut reply)?;
    ensure!(kind == 0, "server declined handshake");
    let keys = Keys::new(secret, server, &client);
    let wire = if profile.https {
        ensure!(token.len() == 24, "invalid HTTPS session token");
        let socket = https
            .await
            .context("HTTPS TLS connection failed")?
            .context("missing HTTPS stream")?;
        wire::http_parts(
            wire::http_client(socket, &https_authority.to_string(), &profile, token).await?,
        )
    } else {
        ensure!(token.is_empty(), "unexpected HTTPS session token");
        wire::websocket_parts(ws)
    };
    Ok(Tunnel::new(profile, wire, keys, false))
}

struct Pending {
    expires: Instant,
    profile: Profile,
    keys: Keys,
    credential_expiry: u64,
}

pub struct Server {
    secret: Secret,
    #[cfg(feature = "cli")]
    registry: Option<Arc<crate::registry::Registry>>,
    profiles: Vec<Profile>,
    pending: Mutex<HashMap<[u8; 24], Pending>>,
}

impl Server {
    pub fn new(secret: Secret, profiles: Vec<Profile>) -> Arc<Self> {
        Arc::new(Self {
            secret,
            #[cfg(feature = "cli")]
            registry: None,
            profiles,
            pending: Mutex::new(HashMap::new()),
        })
    }

    #[cfg(feature = "cli")]
    pub fn with_registry(
        secret: Secret,
        profiles: Vec<Profile>,
        registry: Arc<crate::registry::Registry>,
    ) -> Arc<Self> {
        Arc::new(Self {
            secret,
            profiles,
            registry: Some(registry),
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub async fn ws(&self, stream: Stream) -> Result<Option<Tunnel>> {
        let validate = |request: &Request, response: Response| {
            if request
                .uri()
                .path_and_query()
                .is_some_and(|path| path.as_str() == "/session")
            {
                Ok(response)
            } else {
                let mut rejected = ErrorResponse::new(None);
                *rejected.status_mut() =
                    tokio_tungstenite::tungstenite::http::StatusCode::NOT_FOUND;
                Err(rejected)
            }
        };
        let mut ws = accept_hdr_async_with_config(stream, validate, Some(wire::config())).await?;
        let server = crypto::random()?;
        ws.send(Message::Binary(server.to_vec().into())).await?;
        let mut request = wire::ws_read(&mut ws).await?;
        let (secret, credential_expiry) = match request.len() {
            56 => (self.secret, 0),
            #[cfg(feature = "cli")]
            72 => self
                .registry
                .as_ref()
                .and_then(|registry| registry.key(&request[..16]))
                .ok_or_else(|| anyhow!("unknown or expired Jorey client"))?,
            _ => anyhow::bail!("invalid handshake size"),
        };
        let offset = request.len() - 56;
        let (nonce, payload) = request[offset..].split_at_mut(32);
        let client: Secret = (&*nonce).try_into()?;
        let mut rx = Cipher::new(
            crypto::derive(&secret, b"client handshake", &server, &client),
            HELLO,
            0,
        );
        let mut tx = Cipher::new(
            crypto::derive(&secret, b"server handshake", &server, &client),
            HELLO,
            0,
        );
        let (kind, [index]) = rx.open(payload)? else {
            anyhow::bail!("invalid handshake request")
        };
        ensure!(kind == 0, "invalid handshake request");
        let profile = self
            .profiles
            .get(usize::from(*index))
            .context("unknown strategy")?
            .clone();
        let keys = Keys::new(&secret, &server, &client);
        if profile.https {
            let token = crypto::random()?;
            {
                let mut pending = self
                    .pending
                    .lock()
                    .map_err(|_| anyhow!("session table unavailable"))?;
                let now = Instant::now();
                pending.retain(|_, session| session.expires > now);
                ensure!(pending.len() < 256, "HTTPS session capacity reached");
                ensure!(!pending.contains_key(&token), "HTTPS session collision");
                pending.insert(
                    token,
                    Pending {
                        expires: now + HANDSHAKE_TIMEOUT,
                        profile,
                        keys,
                        credential_expiry,
                    },
                );
            }
            ws.send(Message::Binary(tx.seal(0, &token)?.into())).await?;
            Ok(None)
        } else {
            ws.send(Message::Binary(tx.seal(0, &[])?.into())).await?;
            let mut tunnel = Tunnel::new(profile, wire::websocket_parts(ws), keys, true);
            tunnel.expiry = credential_expiry;
            Ok(Some(tunnel))
        }
    }

    pub async fn https(&self, stream: Stream) -> Result<Tunnel> {
        let mut stream = BufStream::new(stream);
        let head = wire::http_head(&mut stream).await?;
        ensure!(head.chunked(), "expected chunked HTTPS body");
        let id = wire::session_id(&head)?;
        let session = self
            .pending
            .lock()
            .map_err(|_| anyhow!("session table unavailable"))?
            .remove(&id)
            .context("unknown HTTPS session")?;
        ensure!(session.expires > Instant::now(), "expired HTTPS session");
        let profile = session.profile;
        ensure!(
            head.line == format!("POST {} HTTP/1.1", profile.path)
                && head.get("accept") == Some(profile.content_type.as_str()),
            "wrong HTTPS profile"
        );
        wire::http_accept(&mut stream).await?;
        let mut tunnel = Tunnel::new(profile, wire::http_parts(stream), session.keys, true);
        tunnel.expiry = session.credential_expiry;
        Ok(tunnel)
    }
}

// Keep enough of the SOCKS handshake budget for another address if one
// family is advertised by DNS but unreachable from the server.
async fn connect_target(host: &str, port: u16) -> Result<TcpStream> {
    let addresses: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
    let (preferred, fallback): (Vec<_>, Vec<_>) = addresses
        .iter()
        .copied()
        .partition(|address| Some(address.is_ipv4()) == addresses.first().map(SocketAddr::is_ipv4));
    let connect = |addresses: Vec<SocketAddr>| async move {
        for address in addresses {
            if let Ok(Ok(stream)) =
                timeout(Duration::from_secs(3), TcpStream::connect(address)).await
            {
                return Ok(stream);
            }
        }
        anyhow::bail!("target connection failed")
    };
    if fallback.is_empty() {
        return connect(preferred).await;
    }
    let alternate = async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        connect(fallback).await
    };
    let first = connect(preferred);
    tokio::pin!(first, alternate);
    tokio::select! {
        result = &mut first => match result {
            Ok(stream) => Ok(stream),
            Err(_) => alternate.await,
        },
        result = &mut alternate => match result {
            Ok(stream) => Ok(stream),
            Err(_) => first.await,
        },
    }
}

pub async fn upstream(mut tunnel: Tunnel) -> Result<()> {
    let (kind, target) = timeout(HANDSHAKE_TIMEOUT, tunnel.read()).await??;
    ensure!(kind == CONNECT, "expected connection request");
    let (host, port) = crate::socks::decode_target(&target)?;
    let socket = match timeout(HANDSHAKE_TIMEOUT, connect_target(&host, port)).await {
        Ok(Ok(socket)) => socket,
        _ => {
            tunnel.write(REJECT, &[]).await?;
            anyhow::bail!("target connection failed");
        }
    };
    socket.set_nodelay(true)?;
    tunnel.write(READY, &[]).await?;
    tunnel.relay(Box::new(socket)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn tls_pair() -> (Stream, Stream) {
        use rustls::{
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
            ClientConfig, RootCertStore, ServerConfig,
        };
        use tokio_rustls::TlsAcceptor;
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], private)
                .unwrap(),
        ));
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let (client, server) = io::duplex(8192);
        let (client, server) = tokio::try_join!(
            connector.connect(ServerName::try_from("localhost").unwrap(), client),
            acceptor.accept(server),
        )
        .unwrap();
        (Box::new(client), Box::new(server))
    }

    async fn loopback_in_memory(index: usize, size: usize) -> Duration {
        let secret = [23; 32];
        let profiles = crate::profile::load_all().unwrap();
        let profile = profiles[index].clone();
        let server = Server::new(secret, profiles);
        let address = "127.0.0.1:4141".parse().unwrap();
        let (ws_client, ws_server) = tls_pair().await;
        let (http_client, http_server) = tls_pair().await;
        let client = async {
            let mut tunnel = client_handshake(
                ws_client,
                address,
                address,
                &secret,
                None,
                index,
                profile,
                async { Ok(Some(http_client)) },
            )
            .await?;
            tunnel.write(CONNECT, b"target").await?;
            assert_eq!(tunnel.read().await?, (READY, vec![]));
            let (mut app, conn) = io::duplex(64 * 1024);
            let task = tokio::spawn(tunnel.relay(Box::new(conn)));
            let payload = vec![index as u8; size];
            let start = Instant::now();
            app.write_all(&payload).await?;
            app.shutdown().await?;
            let mut reply = Vec::new();
            app.read_to_end(&mut reply).await?;
            assert_eq!(reply, payload);
            task.await??;
            Ok::<_, anyhow::Error>(start.elapsed())
        };
        let server = async {
            let mut tunnel = match server.ws(ws_server).await? {
                Some(tunnel) => tunnel,
                None => server.https(http_server).await?,
            };
            assert_eq!(tunnel.read().await?, (CONNECT, b"target".to_vec()));
            tunnel.write(READY, &[]).await?;
            let (mut app, conn) = io::duplex(64 * 1024);
            let task = tokio::spawn(tunnel.relay(Box::new(conn)));
            let mut received = Vec::new();
            app.read_to_end(&mut received).await?;
            app.write_all(&received).await?;
            app.shutdown().await?;
            task.await??;
            Ok::<_, anyhow::Error>(())
        };
        timeout(Duration::from_secs(30), async {
            tokio::try_join!(client, server)
        })
        .await
        .unwrap()
        .unwrap()
        .0
    }

    #[cfg(feature = "cli")]
    #[tokio::test]
    async fn authenticates_the_key_issued_to_one_client() {
        let path = std::env::temp_dir().join(format!(
            "jorey-handshake-{}.json",
            hex::encode(crypto::random::<16>().unwrap())
        ));
        let identity = [7; 16];
        let secret = [23; 32];
        let entry = serde_json::json!({ "psk": hex::encode(secret), "expiry": 0 });
        std::fs::write(
            &path,
            serde_json::json!({ hex::encode(identity): entry }).to_string(),
        )
        .unwrap();
        let registry =
            crate::registry::Registry::open(path.clone(), "test-admin-token-24-characters")
                .unwrap();
        std::fs::remove_file(path).unwrap();
        let profiles = crate::profile::load_all().unwrap();
        let index = 11;
        let profile = profiles[index].clone();
        let server = Server::with_registry([0; 32], profiles, registry);
        let (client, remote) = tls_pair().await;
        let address = "127.0.0.1:4141".parse().unwrap();
        let (client, server) = tokio::try_join!(
            client_handshake(
                client,
                address,
                address,
                &secret,
                Some(identity),
                index,
                profile,
                async { Ok(None) }
            ),
            server.ws(remote),
        )
        .unwrap();
        let mut server = server.unwrap();
        let send = async move {
            let mut client = client;
            client.write(CONNECT, b"target").await
        };
        let read = async move { server.read().await };
        let ((), data) = tokio::try_join!(send, read).unwrap();
        assert_eq!(data, (CONNECT, b"target".to_vec()));
    }

    #[tokio::test]
    async fn all_profiles_transfer_and_half_close() {
        for index in 0..crate::profile::COUNT {
            loopback_in_memory(index, 35_000).await;
        }
    }

    #[tokio::test]
    #[ignore = "benchmark"]
    async fn measure_memory_tls_throughput() {
        let size = 8 * 1024 * 1024;
        for (index, transport) in [(0, "HTTPS photo"), (11, "WSS video")] {
            let time = loopback_in_memory(index, size).await;
            let goodput = 2.0 * size as f64 * 8.0 / time.as_secs_f64() / 1e6;
            println!(
                "{transport}: {goodput:.2} Mbit/s combined upload and download (in-memory TLS)"
            );
        }
    }
}
