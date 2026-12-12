#[cfg(feature = "cli")]
mod cli;
mod client;
mod crypto;
#[cfg(feature = "ios-ffi")]
mod ffi;
mod kcp;
mod profile;
#[cfg(feature = "cli")]
mod registry;
mod session;
mod socks;
mod wire;

#[cfg(feature = "cli")]
pub use cli::run_cli;
