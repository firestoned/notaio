// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{NamedGroup, RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use super::*;

#[test]
fn the_default_provider_offers_x25519mlkem768_first() {
    let p = provider(false);
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    // And still a classical group, for a server that offers no post-quantum one (decision 2).
    assert!(p.kx_groups.iter().any(|g| !is_post_quantum(g.name())));
}

#[test]
fn requiring_pq_offers_only_post_quantum_groups() {
    let p = provider(true);
    assert!(!p.kx_groups.is_empty());
    assert!(p.kx_groups.iter().all(|g| is_post_quantum(g.name())));
}

/// With no provider installed, the fallback fails closed: only post-quantum groups, so a
/// connection built from it never settles on a classical key exchange (the post-quantum rule).
#[test]
fn with_no_provider_installed_the_fallback_offers_only_post_quantum_groups() {
    let p = or_fail_closed(None);
    assert!(!p.kx_groups.is_empty());
    assert!(p.kx_groups.iter().all(|g| is_post_quantum(g.name())));
}

/// An installed provider is used as it is: the fallback never overrides the operator's choice.
#[test]
fn an_installed_provider_is_returned_unchanged() {
    let installed = Arc::new(provider(false));
    let got = or_fail_closed(Some(installed.clone()));
    assert!(Arc::ptr_eq(&got, &installed));
}

#[test]
fn hybrid_and_pure_ml_kem_groups_are_post_quantum_and_curves_are_not() {
    for g in [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::MLKEM768,
        NamedGroup::MLKEM1024,
    ] {
        assert!(is_post_quantum(g), "{g:?}");
    }
    for g in [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
    ] {
        assert!(!is_post_quantum(g), "{g:?}");
    }
}

/// A TLS 1.3 server on loopback offering `groups`, answering one handshake. Returns its address
/// and the root store that trusts it.
async fn server(groups: &[NamedGroup]) -> (String, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups.retain(|g| groups.contains(&g.name()));
    let config = ServerConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    (addr, roots)
}

async fn probe(
    client: CryptoProvider,
    server_groups: &[NamedGroup],
) -> Result<NamedGroup, TlsError> {
    let (addr, roots) = server(server_groups).await;
    negotiated_group(
        &addr,
        ServerName::try_from("localhost").unwrap(),
        roots,
        Arc::new(client),
    )
    .await
}

#[tokio::test]
async fn a_post_quantum_server_negotiates_x25519mlkem768() {
    let g = probe(
        provider(false),
        &[NamedGroup::X25519MLKEM768, NamedGroup::X25519],
    )
    .await
    .unwrap();
    assert_eq!(g, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn a_classical_server_falls_back_to_a_classical_group() {
    let g = probe(provider(false), &[NamedGroup::X25519]).await.unwrap();
    assert_eq!(g, NamedGroup::X25519);
    assert!(!is_post_quantum(g));
}

#[tokio::test]
async fn requiring_pq_refuses_a_classical_server() {
    let err = probe(provider(true), &[NamedGroup::X25519]).await;
    assert!(matches!(err, Err(TlsError::Handshake(_))), "{err:?}");
}

#[tokio::test]
async fn requiring_pq_still_reaches_a_post_quantum_server() {
    let g = probe(provider(true), &[NamedGroup::X25519MLKEM768])
        .await
        .unwrap();
    assert_eq!(g, NamedGroup::X25519MLKEM768);
}

/// A probe that fails `failures` times with `err`, then negotiates `X25519MLKEM768`, counting calls.
fn flaky(
    failures: u32,
    err: fn() -> TlsError,
) -> (
    Arc<std::sync::atomic::AtomicU32>,
    impl FnMut() -> std::future::Ready<Result<NamedGroup, TlsError>>,
) {
    let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let seen = calls.clone();
    let probe = move || {
        let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::future::ready(if n < failures {
            Err(err())
        } else {
            Ok(NamedGroup::X25519MLKEM768)
        })
    };
    (calls, probe)
}

fn refused() -> TlsError {
    TlsError::Connect(
        "openbao.example.com:8200".to_string(),
        std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
    )
}

fn handshake_failed() -> TlsError {
    TlsError::Handshake(std::io::Error::other("no shared group"))
}

const NO_WAIT: std::time::Duration = std::time::Duration::ZERO;

#[tokio::test]
async fn a_probe_refused_while_the_network_policy_syncs_is_retried_until_it_connects() {
    // kube-router rejects a new pod's traffic until its NetworkPolicy chain is synced: the first
    // connections are refused, the later ones go through.
    let (calls, probe) = flaky(3, refused);
    let g = retry_probe(PROBE_ATTEMPTS, NO_WAIT, probe).await.unwrap();
    assert_eq!(g, NamedGroup::X25519MLKEM768);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_server_that_never_answers_is_given_up_after_the_last_attempt() {
    let (calls, probe) = flaky(u32::MAX, refused);
    let err = retry_probe(PROBE_ATTEMPTS, NO_WAIT, probe).await;
    assert!(matches!(err, Err(TlsError::Connect(..))), "{err:?}");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        PROBE_ATTEMPTS
    );
}

#[tokio::test]
async fn a_failed_handshake_is_not_retried() {
    // The server answered and the handshake failed (no shared group, a bad certificate): another
    // attempt gives the same answer, so report it at once.
    let (calls, probe) = flaky(u32::MAX, handshake_failed);
    let err = retry_probe(PROBE_ATTEMPTS, NO_WAIT, probe).await;
    assert!(matches!(err, Err(TlsError::Handshake(_))), "{err:?}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_probe_that_connects_first_time_is_tried_once() {
    let (calls, probe) = flaky(0, refused);
    retry_probe(PROBE_ATTEMPTS, NO_WAIT, probe).await.unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn the_backoff_doubles_and_the_retries_outlast_a_network_policy_sync() {
    assert_eq!(probe_backoff(PROBE_FIRST_BACKOFF, 0), PROBE_FIRST_BACKOFF);
    assert_eq!(
        probe_backoff(PROBE_FIRST_BACKOFF, 2),
        PROBE_FIRST_BACKOFF * 4
    );
    // The waits between attempts add up to tens of seconds: longer than a CNI takes to sync a
    // new pod's policy, short enough that the log line comes soon after startup.
    let total: std::time::Duration = (0..PROBE_ATTEMPTS - 1)
        .map(|n| probe_backoff(PROBE_FIRST_BACKOFF, n))
        .sum();
    assert!(total >= std::time::Duration::from_secs(20), "{total:?}");
    assert!(total <= std::time::Duration::from_secs(120), "{total:?}");
}

#[tokio::test]
async fn a_refused_connection_is_a_connect_error_so_it_is_retried() {
    // What retry_probe keys on: the real probe reports a closed port as Connect, not Handshake.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let uri: http::Uri = format!("https://127.0.0.1:{port}").parse().unwrap();
    let err = probe_uri(
        &uri,
        None,
        RootCertStore::empty(),
        Arc::new(provider(false)),
    )
    .await;
    assert!(matches!(err, Err(TlsError::Connect(..))), "{err:?}");
}

#[test]
fn the_provider_carries_tls13_suites_only() {
    for require_pq in [false, true] {
        let p = provider(require_pq);
        assert!(!p.cipher_suites.is_empty());
        assert!(
            p.cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13),
            "require_pq={require_pq}"
        );
    }
}

/// A TLS 1.2 only server on loopback, answering one handshake.
async fn tls12_server() -> (String, RootCertStore) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der.clone()], key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    (addr, roots)
}

/// `kube` builds its client with the default protocol versions, TLS 1.2 included, from the process
/// default provider. Without the post-quantum requirement, the provider alone must still keep that
/// client off TLS 1.2.
#[tokio::test]
async fn a_client_with_default_versions_refuses_a_tls12_server() {
    let (addr, roots) = tls12_server().await;
    let config = ClientConfig::builder_with_provider(Arc::new(provider(false)))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let out = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await;
    assert!(out.is_err(), "a TLS 1.2 handshake completed");
}

#[test]
fn insecure_skip_tls_verify_is_refused() {
    assert_eq!(
        check_api_server(true, Some("https")),
        Err(ApiServerConfigError::InsecureSkipTlsVerify)
    );
    assert_eq!(
        check_api_server(true, Some("http")),
        Err(ApiServerConfigError::InsecureSkipTlsVerify)
    );
}

#[test]
fn a_checked_https_api_server_passes_and_plain_http_warns() {
    assert_eq!(check_api_server(false, Some("https")), Ok(None));
    assert!(matches!(check_api_server(false, Some("http")), Ok(Some(_))));
    assert!(matches!(check_api_server(false, None), Ok(Some(_))));
}
