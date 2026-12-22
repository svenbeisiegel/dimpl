#![cfg(any(feature = "aws-lc-rs", feature = "rust-crypto"))]

mod common;
mod cross_matrix;
#[cfg(feature = "rcgen")]
mod handshake;
#[path = "../ossl/mod.rs"]
mod ossl_helper;
mod rsa_peer;
mod send;
#[cfg(feature = "rcgen")]
mod server_fallback;
#[cfg(feature = "rcgen")]
#[path = "../common/mod.rs"]
mod shared;
#[cfg(not(windows))]
#[path = "../wolfssl/mod.rs"]
mod wolfssl_helper;
