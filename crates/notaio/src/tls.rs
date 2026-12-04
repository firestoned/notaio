// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Post-quantum key exchange for every TLS connection the controller opens (ADR-0031): to OpenBao
//! and to the Kubernetes API server. One crypto provider, `aws-lc-rs`, offering the hybrid group
//! `X25519MLKEM768` first, installed as the process default so `kube` uses it too.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Why a TLS probe gave no group.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("connecting to {0}: {1}")]
    Connect(String, std::io::Error),
    #[error("TLS handshake: {0}")]
    Handshake(std::io::Error),
    #[error("TLS configuration: {0}")]
    Config(String),
    #[error("the handshake completed without a key exchange group")]
    NoGroup,
}

/// Is `g` a post-quantum key exchange group: ML-KEM alone or hybrid with a curve? The curves alone
/// fall to a quantum attacker (the post-quantum rule).
pub fn is_post_quantum(g: NamedGroup) -> bool {
    matches!(
        g,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// The controller's crypto provider: `aws-lc-rs`, which offers `X25519MLKEM768` first. With
/// `require_pq`, only post-quantum groups are offered, so a server that has none fails the
/// handshake (ADR-0031, decision 3); without it, a classical group stays as a fallback for a
/// server that offers no post-quantum one (decision 2).
pub fn provider(require_pq: bool) -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        p.kx_groups.retain(|g| is_post_quantum(g.name()));
    }
    p
}

/// Install [`provider`] as the process default, before any TLS client is built: `kube` builds
/// its client config from the process default.
///
/// # Errors
/// `TlsError::Config` if a default is already installed: a second provider would mean a
/// connection could be built with the wrong one.
pub fn install(require_pq: bool) -> Result<(), TlsError> {
    provider(require_pq)
        .install_default()
        .map_err(|_| TlsError::Config("a crypto provider is already installed".to_string()))
}

/// The process default provider, or [`provider`] without the requirement if none is installed
/// (a test, or a tool that never called [`install`]).
pub fn current() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(provider(false)))
}

/// Open one TLS 1.3 handshake to `addr` (`host:port`) and return the key exchange group the
/// server chose. Used at startup to log what each server negotiates (ADR-0031, decision 2).
///
/// # Errors
/// `TlsError::Connect` when the address is unreachable, `TlsError::Handshake` when the handshake
/// fails (with `require_pq`, a server that offers no post-quantum group).
pub async fn negotiated_group(
    addr: &str,
    server_name: ServerName<'static>,
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
) -> Result<NamedGroup, TlsError> {
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| TlsError::Connect(addr.to_string(), e))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(TlsError::Handshake)?;
    let (_, conn) = tls.get_ref();
    conn.negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or(TlsError::NoGroup)
}

/// How long a startup probe may take before it is given up: it only logs.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The port of an `https` URI without one.
const HTTPS_PORT: u16 = 443;

/// [`negotiated_group`] for the server at `uri` (`https://host[:port]`), under [`PROBE_TIMEOUT`].
/// `server_name` overrides the name checked in the certificate, as `kube`'s `tls_server_name`
/// does.
///
/// # Errors
/// `TlsError::Config` for a URI without a host or a name that is not a DNS name or an IP, a
/// timeout as `TlsError::Connect`, and otherwise as [`negotiated_group`].
pub async fn probe_uri(
    uri: &http::Uri,
    server_name: Option<&str>,
    roots: RootCertStore,
    provider: Arc<CryptoProvider>,
) -> Result<NamedGroup, TlsError> {
    let host = uri
        .host()
        .ok_or_else(|| TlsError::Config(format!("{uri}: no host")))?;
    let port = uri.port_u16().unwrap_or(HTTPS_PORT);
    let addr = format!(
        "{}:{port}",
        host.trim_start_matches('[').trim_end_matches(']')
    );
    let name = server_name
        .unwrap_or(host.trim_start_matches('[').trim_end_matches(']'))
        .to_string();
    let name = ServerName::try_from(name).map_err(|e| TlsError::Config(e.to_string()))?;
    tokio::time::timeout(
        PROBE_TIMEOUT,
        negotiated_group(&addr, name, roots, provider),
    )
    .await
    .map_err(|_| {
        TlsError::Connect(
            addr.clone(),
            std::io::Error::new(std::io::ErrorKind::TimedOut, "probe timed out"),
        )
    })?
}

/// Log the group `server` negotiated: `info` for a post-quantum one, `warn` for a classical one or
/// a probe that failed. Never fatal: the connection itself enforces `require_pq`.
pub fn report(server: &str, result: &Result<NamedGroup, TlsError>) {
    match result {
        Ok(g) if is_post_quantum(*g) => {
            tracing::info!(server, group = ?g, "TLS key exchange is post-quantum (ADR-0031)");
        }
        Ok(g) => tracing::warn!(
            server,
            group = ?g,
            "TLS key exchange is classical: the server offers no post-quantum group (ADR-0031)"
        ),
        Err(e) => tracing::warn!(server, error = %e, "could not probe the TLS key exchange"),
    }
}

#[cfg(test)]
#[path = "tls_tests.rs"]
mod tls_tests;
