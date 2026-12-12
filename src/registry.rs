use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{ensure, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::crypto::{self, Secret};

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    psk: String,
    expiry: u64,
}

pub(crate) struct Registry {
    records: Mutex<HashMap<String, Record>>,
    path: PathBuf,
    auth: hmac::Key,
    token_tag: hmac::Tag,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Registry {
    pub fn open(path: PathBuf, token: &str) -> Result<Arc<Self>> {
        ensure!(
            token.len() >= 24,
            "admin token must contain at least 24 characters"
        );
        let records = match fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => return Err(error.into()),
        };
        let auth = hmac::Key::new(hmac::HMAC_SHA256, &crypto::random::<32>()?);
        let token_tag = hmac::sign(&auth, format!("Bearer {token}").as_bytes());
        Ok(Arc::new(Self {
            records: Mutex::new(records),
            path,
            auth,
            token_tag,
        }))
    }

    fn issue(&self, expiry: u64) -> Result<Credentials> {
        let identity = hex::encode(crypto::random::<16>()?);
        let record = Record {
            psk: hex::encode(crypto::random::<32>()?),
            expiry,
        };
        let mut records = self
            .records
            .lock()
            .map_err(|_| anyhow::anyhow!("registry lock lost"))?;
        let mut next = records.clone();
        let issued = now();
        next.retain(|_, entry| entry.expiry == 0 || issued < entry.expiry);
        ensure!(
            next.len() < 10_000 && !next.contains_key(&identity),
            "client registry full"
        );
        next.insert(identity.clone(), record.clone());
        let temporary = self
            .path
            .with_extension(format!("{}.tmp", hex::encode(crypto::random::<16>()?)));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write = || -> Result<()> {
            let mut file = options.open(&temporary)?;
            file.write_all(&serde_json::to_vec(&next)?)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &self.path).context("replace registry")?;
            Ok(())
        };
        if let Err(error) = write() {
            let _ = fs::remove_file(temporary);
            return Err(error);
        }
        *records = next;
        Ok(Credentials {
            client_id: identity,
            psk: record.psk,
        })
    }

    pub fn key(&self, identity: &[u8]) -> Option<(Secret, u64)> {
        let records = self.records.lock().ok()?;
        let entry = records.get(&hex::encode(identity))?;
        if entry.expiry != 0 && entry.expiry <= now() {
            return None;
        }
        Some((crate::client::shared_key(&entry.psk).ok()?, entry.expiry))
    }
}

#[derive(Deserialize)]
struct IssueRequest {
    expiry: u64,
}

#[derive(Serialize)]
struct Credentials {
    client_id: String,
    psk: String,
}

async fn issue(
    State(registry): State<Arc<Registry>>,
    headers: HeaderMap,
    Json(request): Json<IssueRequest>,
) -> Result<Json<Credentials>, StatusCode> {
    let offered = headers
        .get("Authorization")
        .ok_or(StatusCode::UNAUTHORIZED)?;
    hmac::verify(
        &registry.auth,
        offered.as_bytes(),
        registry.token_tag.as_ref(),
    )
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if request.expiry != 0 && request.expiry <= now() {
        return Err(StatusCode::BAD_REQUEST);
    }
    tokio::task::spawn_blocking(move || registry.issue(request.expiry))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub(crate) async fn serve(listener: TcpListener, registry: Arc<Registry>) -> Result<()> {
    axum::serve(
        listener,
        Router::new()
            .route("/v1/clients", post(issue))
            .with_state(registry),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_credentials_survive_restart_and_expiry_is_checked() {
        let path = std::env::temp_dir().join(format!(
            "jorey-registry-{}.json",
            hex::encode(crypto::random::<16>().unwrap())
        ));
        let token = "admin-token-24-characters";
        let initial = Registry::open(path.clone(), token).unwrap();
        let permanent = initial.issue(0).unwrap();
        let expired = initial.issue(1).unwrap();
        assert_ne!(permanent.psk, expired.psk);
        let reopened = Registry::open(path.clone(), token).unwrap();
        assert_eq!(
            reopened
                .key(&hex::decode(permanent.client_id).unwrap())
                .map(|(key, expiry)| (hex::encode(key), expiry)),
            Some((permanent.psk, 0))
        );
        assert!(reopened
            .key(&hex::decode(expired.client_id).unwrap())
            .is_none());
        fs::remove_file(path).unwrap();
    }
}
