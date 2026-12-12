use std::{net::SocketAddr, sync::Arc};

use anyhow::{ensure, Context, Result};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{pem::PemObject, CertificateDer, ServerName};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
};
use tokio_rustls::TlsConnector;

use crate::{
    crypto, kcp,
    profile::{self, Profile},
    session, socks,
};

#[cfg_attr(feature = "ios-ffi", derive(serde::Deserialize))]
pub(crate) struct Options {
    pub socks: SocketAddr,
    pub kcp: SocketAddr,
    pub wss: SocketAddr,
    pub https: SocketAddr,
    pub tls_name: String,
    pub seed: String,
    #[cfg_attr(feature = "ios-ffi", serde(default))]
    pub key_id: Option<String>,
}

pub(crate) fn shared_key(hex_key: &str) -> Result<crypto::Secret> {
    let mut key = [0; 32];
    hex::decode_to_slice(hex_key.trim(), &mut key)
        .context("PSK must contain 64 hexadecimal digits")?;
    Ok(key)
}

pub(crate) struct Proxy {
    tcp: TcpListener,
    udp: UdpSocket,
    client: session::Client,
}

impl Proxy {
    pub async fn bind(
        options: Options,
        profiles: Vec<Profile>,
        pem: &[u8],
        psk: &str,
    ) -> Result<Self> {
        ensure!(
            options.socks.ip().is_loopback() && options.kcp.ip().is_loopback(),
            "local proxy listeners require loopback"
        );
        let strategy = profile::choose(&options.seed)?;
        let profile = profiles[strategy].clone();
        let mut trusted = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            trusted.add(cert?)?;
        }
        ensure!(!trusted.is_empty(), "empty certificate chain");
        let tls = ClientConfig::builder()
            .with_root_certificates(trusted)
            .with_no_client_auth();
        let client = session::Client {
            wss: options.wss,
            https: options.https,
            name: ServerName::try_from(options.tls_name)?,
            tls: TlsConnector::from(Arc::new(tls)),
            secret: shared_key(psk)?,
            key_id: options
                .key_id
                .map(|value| {
                    let mut id = [0; 16];
                    hex::decode_to_slice(value, &mut id).context("invalid client ID")?;
                    Ok::<_, anyhow::Error>(id)
                })
                .transpose()?,
            strategy,
            profile,
        };
        let tcp = TcpListener::bind(options.socks)
            .await
            .context("bind SOCKS listener")?;
        let udp = UdpSocket::bind(options.kcp)
            .await
            .context("bind KCP listener")?;
        eprintln!(
            "SOCKS5 {} | KCP {} | {}",
            tcp.local_addr()?,
            udp.local_addr()?,
            client.profile.name
        );
        Ok(Self { tcp, udp, client })
    }

    pub async fn run(self) -> Result<()> {
        tokio::try_join!(
            accept_socks(self.tcp, self.client.clone()),
            kcp::listen(self.udp, self.client)
        )?;
        Ok(())
    }
}

async fn accept_socks(listener: TcpListener, client: session::Client) -> Result<()> {
    let limit = Arc::new(Semaphore::new(256));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let client = client.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let _ = socket.set_nodelay(true);
            if let Err(error) = socks::serve(Box::new(socket), client).await {
                eprintln!("SOCKS session ended: {error:#}");
            }
        });
    }
}
