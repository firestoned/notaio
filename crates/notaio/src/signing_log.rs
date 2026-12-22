// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The record of what notaio signs (ADR-0040): one `info` line for each bundle signed, with what an
//! auditor needs to match it against the signer's own audit log, and the object named on every
//! signing and reconcile failure.
//!
//! The line carries the SHA-256 of the exact bytes sent to the signer (the DSSE pre-authentication
//! encoding, the same bytes for both halves of the hybrid). OpenBao's audit device records the
//! `input` of each `transit/sign` request; with `input` listed in the mount's
//! `audit_non_hmac_request_keys`, a request with no matching line here is a signature notaio did
//! not ask for. `docs/src/guides/observability.md` shows the correlation.

use jiff::Timestamp;
use sandboxpolicy_bundle::Envelope;
use sha2::{Digest, Sha256};

/// The message of the record line, constant so a log query can select it.
pub const SIGNED: &str = "bundle signed for publishing";

/// The message of a signing failure line.
pub const SIGNING_FAILED: &str = "signing failed: nothing published";

/// The message of a reconcile failure line.
pub const RECONCILE_FAILED: &str = "reconcile failed, retrying";

/// The object a bundle is signed for.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    /// The Kubernetes kind: `SandboxPolicy`, `SandboxAudience`, `SandboxTrapCatalogue`.
    pub kind: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
    /// The object's uid, which tells a deleted and recreated object from the original.
    pub uid: &'a str,
}

/// What was signed for a [`Subject`].
#[derive(Debug, Clone, Copy)]
pub struct Signed<'a> {
    pub version: u64,
    /// The bundle's `contentDigest`, as published in its annotation.
    pub content_digest: &'a str,
    pub not_after: Timestamp,
    /// The envelope the signer returned, for its key ids.
    pub envelope: &'a Envelope,
    /// The bytes sent to the signer: the DSSE pre-authentication encoding of the payload.
    pub signed_bytes: &'a [u8],
}

/// `sha256:<64 lowercase hex>` of `bytes`, the form the bundle's own digests take.
pub fn sha256(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The envelope's key ids, in signature order, comma separated.
pub fn key_ids(envelope: &Envelope) -> String {
    envelope
        .signatures
        .iter()
        .map(|s| s.keyid.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

/// Log the record of one signature: one `info` line, emitted after the signer returned both halves
/// and before the bundle is written, so every signature notaio asked for has its line even when
/// the write then fails.
pub fn log_signed(subject: &Subject<'_>, signed: &Signed<'_>) {
    tracing::info!(
        kind = subject.kind,
        namespace = subject.namespace,
        name = subject.name,
        uid = subject.uid,
        version = signed.version,
        content_digest = signed.content_digest,
        not_after = %signed.not_after,
        key_ids = %key_ids(signed.envelope),
        signed_sha256 = %sha256(signed.signed_bytes),
        "{SIGNED}"
    );
}

/// Log a failed signing for `subject`. Nothing was published; the previous bundle stands.
pub fn log_signing_failed(subject: &Subject<'_>, error: &dyn std::fmt::Display) {
    tracing::warn!(
        kind = subject.kind,
        namespace = subject.namespace,
        name = subject.name,
        uid = subject.uid,
        error = %error,
        "{SIGNING_FAILED}"
    );
}

/// Log a failed reconcile of the `kind` object `namespace`/`name`, which will be retried.
pub fn log_reconcile_failed(
    kind: &str,
    namespace: Option<&str>,
    name: &str,
    error: &dyn std::fmt::Display,
) {
    tracing::warn!(
        kind,
        namespace = namespace.unwrap_or_default(),
        name,
        error = %error,
        "{RECONCILE_FAILED}"
    );
}

/// A span naming `subject`, entered around a call to the signer, so the signer's own lines (a
/// retried request) carry the object. The object's name is the field `object`: a span already has
/// a `name`, its own.
pub fn span(subject: &Subject<'_>) -> tracing::Span {
    tracing::info_span!(
        "sign",
        kind = subject.kind,
        namespace = subject.namespace,
        object = subject.name
    )
}

#[cfg(test)]
#[path = "signing_log_tests.rs"]
mod tests;
