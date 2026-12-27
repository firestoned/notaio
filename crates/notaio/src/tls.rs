// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Post-quantum key exchange for every TLS connection the controller opens (ADR-0031): to OpenBao
//! and to the Kubernetes API server. One crypto provider, `aws-lc-rs`, offering the hybrid group
//! `X25519MLKEM768` first, installed as the process default so `kube` uses it too.
//!
//! The provider carries TLS 1.3 cipher suites only, so every client built from it speaks TLS 1.3
//! alone, `kube`'s included, which asks for the default protocol versions: rustls offers a
//! version only when the provider has a suite for it (ADR-0031, amended by ADR-0050).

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

/// The controller's crypto provider: `aws-lc-rs`, which offers `X25519MLKEM768` first, with its
/// TLS 1.3 cipher suites only, so no connection built from it settles on TLS 1.2. With
/// `require_pq`, only post-quantum groups are offered, so a server that has none fails the
/// handshake (ADR-0031, decision 3); without it, a classical group stays as a fallback for a
/// server that offers no post-quantum one (decision 2), still over TLS 1.3.
pub fn provider(require_pq: bool) -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.cipher_suites
        .retain(|s| s.version() == &rustls::version::TLS13);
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

/// The process default provider, or, if none is installed (a test, or a tool that never called
/// [`install`]), [`provider`] with the requirement: the fallback fails closed, offering only
/// post-quantum groups (ADR-0031, the post-quantum rule).
pub fn current() -> Arc<CryptoProvider> {
    or_fail_closed(CryptoProvider::get_default().cloned())
}

/// `installed`, or the post-quantum-only [`provider`] when there is none.
fn or_fail_closed(installed: Option<Arc<CryptoProvider>>) -> Arc<CryptoProvider> {
    installed.unwrap_or_else(|| Arc::new(provider(true)))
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

/// Why the controller refuses the Kubernetes client configuration it was given.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApiServerConfigError {
    /// `insecure-skip-tls-verify` (kube's `accept_invalid_certs`): any server could answer as the
    /// API server, and read the controller's token.
    #[error(
        "the Kubernetes client configuration sets insecure-skip-tls-verify: notaio refuses to talk \
         to an API server whose certificate it does not check; give the kubeconfig the cluster's \
         certificate-authority instead"
    )]
    InsecureSkipTlsVerify,
}

/// Check the Kubernetes client configuration before a client is built from it (ADR-0050): refuse
/// one that does not check the API server's certificate. Returns a warning for a plain `http`
/// URL (a local `kubectl proxy`), which carries no TLS at all.
///
/// # Errors
/// `ApiServerConfigError::InsecureSkipTlsVerify` when certificates are not checked.
pub fn check_api_server(
    accept_invalid_certs: bool,
    scheme: Option<&str>,
) -> Result<Option<&'static str>, ApiServerConfigError> {
    if accept_invalid_certs {
        return Err(ApiServerConfigError::InsecureSkipTlsVerify);
    }
    if scheme != Some("https") {
        return Ok(Some(
            "the Kubernetes API server URL is not https: the connection carries no TLS",
        ));
    }
    Ok(None)
}

/// How long a startup probe may take before it is given up: it only logs.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// How many times a startup probe is tried while it cannot connect. A network plugin that enforces
/// NetworkPolicy can refuse a new pod's connections until it has synced the pod's rules
/// (kube-router does), and the probe runs at startup, inside that window.
pub const PROBE_ATTEMPTS: u32 = 6;

/// The wait before the second attempt; it doubles before each one after. With
/// [`PROBE_ATTEMPTS`], the waits add up to 31 s.
pub const PROBE_FIRST_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);

/// The wait after failed attempt `n` (from 0): `first` doubled `n` times.
pub fn probe_backoff(first: std::time::Duration, n: u32) -> std::time::Duration {
    first.saturating_mul(1u32.checked_shl(n).unwrap_or(u32::MAX))
}

/// Run `probe` up to `attempts` times while it fails to connect, waiting [`probe_backoff`] between
/// tries. Only [`TlsError::Connect`] (refused, unreachable, timed out) is retried: a server that
/// answered and failed the handshake gives the same answer again, so that error returns at once.
///
/// # Errors
/// The last error, when every attempt failed to connect, or the first error that is not a
/// connection failure.
pub async fn retry_probe<F, Fut>(
    attempts: u32,
    first_backoff: std::time::Duration,
    mut probe: F,
) -> Result<NamedGroup, TlsError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<NamedGroup, TlsError>>,
{
    let mut n = 0;
    loop {
        let result = probe().await;
        let Err(TlsError::Connect(addr, e)) = &result else {
            return result;
        };
        n += 1;
        if n >= attempts {
            return result;
        }
        let wait = probe_backoff(first_backoff, n - 1);
        tracing::debug!(addr, error = %e, attempt = n, ?wait, "TLS probe could not connect, retrying");
        tokio::time::sleep(wait).await;
    }
}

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
