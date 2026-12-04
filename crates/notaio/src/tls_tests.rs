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
