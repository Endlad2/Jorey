use std::{
    ffi::{c_char, CStr},
    ptr,
    sync::mpsc,
    thread,
};

use anyhow::{ensure, Result};
use tokio::sync::oneshot;

use crate::{
    client::{Options, Proxy},
    profile,
};

#[derive(serde::Deserialize)]
struct Configuration {
    #[serde(flatten)]
    endpoint: Options,
    ca_pem: String,
    psk: String,
}

pub struct JoreyClient {
    stop: oneshot::Sender<()>,
    worker: thread::JoinHandle<()>,
}

fn start(config: Configuration) -> Result<JoreyClient> {
    let (ready, listening) = mpsc::sync_channel(0);
    let (stop, closed) = oneshot::channel();
    let worker = thread::Builder::new()
        .name("jorey-proxy".into())
        .spawn(move || {
            let run = || -> Result<()> {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async move {
                    let proxy = Proxy::bind(
                        config.endpoint,
                        profile::load_all()?,
                        config.ca_pem.as_bytes(),
                        &config.psk,
                    )
                    .await?;
                    if ready.send(()).is_ok() {
                        tokio::select! {
                            result = proxy.run() => result?,
                            _ = closed => {},
                        }
                    }
                    Ok(())
                })
            };
            if let Err(error) = run() {
                eprintln!("Jorey client: {error:#}");
            }
        })?;
    if listening.recv().is_err() {
        let _ = worker.join();
        anyhow::bail!("Jorey client failed to start");
    }
    Ok(JoreyClient { stop, worker })
}

/// # Safety
/// `config_json` must point to a readable, NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn jorey_client_start(config_json: *const c_char) -> *mut JoreyClient {
    let result = std::panic::catch_unwind(|| -> Result<JoreyClient> {
        ensure!(!config_json.is_null(), "missing Jorey configuration");
        let config = unsafe { CStr::from_ptr(config_json) };
        let config = serde_json::from_slice(config.to_bytes())?;
        start(config)
    });
    match result {
        Ok(Ok(client)) => Box::into_raw(Box::new(client)),
        Ok(Err(error)) => {
            eprintln!("Jorey client: {error:#}");
            ptr::null_mut()
        }
        Err(_) => ptr::null_mut(),
    }
}

/// # Safety
/// `client` must be null or a live handle from `jorey_client_start`, consumed exactly once.
#[no_mangle]
pub unsafe extern "C" fn jorey_client_stop(client: *mut JoreyClient) {
    if !client.is_null() {
        let JoreyClient { stop, worker } = *unsafe { Box::from_raw(client) };
        let _ = stop.send(());
        let _ = worker.join();
    }
}
