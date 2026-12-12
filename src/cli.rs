use crate::{client, crypto, profile, session};
use std::{
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rustls::ServerConfig;
use rustls_pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio::{net::TcpListener, sync::Semaphore, time::timeout};
use tokio_rustls::TlsAcceptor;

#[derive(Parser)]
#[command(version, about = "Jorey SOCKS5 proxy over authenticated HTTPS and WSS")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start a TLS-enabled upstream proxy.
    Server {
        #[arg(long, default_value = "127.0.0.1:4141")]
        wss: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:4142")]
        https: SocketAddr,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, env = "JOREY_PSK_FILE")]
        psk_file: PathBuf,
    },
    /// Start local TCP SOCKS5 and UDP KCP transports.
    Client {
        #[arg(long, default_value = "127.0.0.1:1080")]
        socks: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1081")]
        kcp: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:4141")]
        wss: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:4142")]
        https: SocketAddr,
        #[arg(long, default_value = "localhost")]
        tls_name: String,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long, env = "JOREY_PSK_FILE")]
        psk_file: PathBuf,
        #[arg(long, env = "JOREY_SEED")]
        seed: Option<String>,
    },
    /// List the 30 compiled LuaJIT strategies.
    Profiles,
    /// Print which profile the model assigns to a seed.
    Select { seed: String },
    /// Print a new 256-bit key. Save it to a private file.
    Keygen,
}

async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    upstream: Arc<session::Server>,
    https: bool,
) -> Result<()> {
    let limit = Arc::new(Semaphore::new(256));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let tls = tls.clone();
        let server = upstream.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let run = async {
                let handshake = async {
                    socket.set_nodelay(true)?;
                    let stream = Box::new(tls.accept(socket).await?);
                    if https {
                        Ok(Some(server.https(stream).await?))
                    } else {
                        server.ws(stream).await
                    }
                };
                if let Some(tunnel) = timeout(session::HANDSHAKE_TIMEOUT, handshake).await?? {
                    session::upstream(tunnel).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            if let Err(error) = run.await {
                eprintln!("session ended: {error:#}");
            }
        });
    }
}

#[tokio::main]
pub async fn run_cli() -> Result<()> {
    let profiles = profile::load_all()?;
    match Cli::parse().command {
        Command::Keygen => println!("{}", hex::encode(crypto::random::<32>()?)),
        Command::Profiles => {
            for (index, profile) in profiles.iter().enumerate() {
                let transport = if profile.https { "HTTPS" } else { "WSS" };
                println!(
                    "{index:02}  {:10}  {transport:5}  {}",
                    profile.name, profile.path
                );
            }
        }
        Command::Select { seed } => {
            let index = profile::choose(&seed)?;
            println!("{index:02} {}", profiles[index].name);
        }
        Command::Server {
            wss,
            https,
            cert,
            key,
            psk_file,
        } => {
            let tls = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?,
                    PrivateKeyDer::from_pem_file(key)?,
                )?;
            let tls = TlsAcceptor::from(Arc::new(tls));
            let upstream = session::Server::new(
                client::shared_key(&std::fs::read_to_string(&psk_file)?)?,
                profiles,
            );
            let wss = TcpListener::bind(wss).await.context("bind WSS listener")?;
            let https = TcpListener::bind(https)
                .await
                .context("bind HTTPS listener")?;
            eprintln!("WSS {} | HTTPS {}", wss.local_addr()?, https.local_addr()?);
            tokio::try_join!(
                serve(wss, tls.clone(), upstream.clone(), false),
                serve(https, tls, upstream, true)
            )?;
        }
        Command::Client {
            socks,
            kcp,
            wss,
            https,
            tls_name,
            ca,
            psk_file,
            seed,
        } => {
            let seed = match seed {
                Some(seed) => seed,
                None => {
                    eprint!("Seed: ");
                    io::stderr().flush()?;
                    let mut seed = String::new();
                    io::stdin().read_line(&mut seed)?;
                    seed.trim_end_matches(['\n', '\r']).to_owned()
                }
            };
            let options = client::Options {
                socks,
                kcp,
                wss,
                https,
                tls_name,
                seed,
            };
            let proxy = client::Proxy::bind(
                options,
                profiles,
                &std::fs::read(ca)?,
                &std::fs::read_to_string(psk_file)?,
            )
            .await?;
            proxy.run().await?;
        }
    }
    Ok(())
}
