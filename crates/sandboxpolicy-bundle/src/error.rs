// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BundleError {
    #[error("unexpected payload type {0:?}")]
    PayloadType(String),
    #[error("no signature from a trusted key verified")]
    NoValidSignature,
    /// Under `SignatureRequirement::Hybrid`, one algorithm has no valid signature from a trusted
    /// key (ADR-0030, decision 5): the half was stripped, forged, or signed by an untrusted key.
    #[error("hybrid signature incomplete: no valid {missing} signature from a trusted key")]
    HybridIncomplete { missing: String },
    #[error("payload is not valid base64 or JSON: {0}")]
    Malformed(String),
    #[error("unsupported schema {0:?}")]
    Schema(String),
    #[error("content digest does not match the content")]
    DigestMismatch,
    #[error("bundle expired at {0}")]
    Expired(String),
    #[error("bundle issued in the future: {0}")]
    NotYetValid(String),
    #[error("bundle version {got} is older than the required minimum {min}")]
    Downgrade { got: u64, min: u64 },
    #[error("signing failed: {0}")]
    Signing(String),
    #[error("invalid key material: {0}")]
    Key(String),
    #[error("content has no RFC 8785 canonical form: {0}")]
    NonCanonical(String),
    #[error("bundle is from an older incarnation of the policy (uid {uid}) than the one accepted")]
    StaleIncarnation { uid: String },
    /// The bundle is at the version the floor holds, with another content digest than the one
    /// accepted at that version (ADR-0054): one version names one content, so two signed contents
    /// at one version are never both acted on.
    #[error(
        "bundle version {version} carries other content than the bundle accepted at that version"
    )]
    ConflictingContent { version: u64 },
    #[error("version floor: {0}")]
    Floor(String),
    /// The signed content names another policy or audience than the one the consumer asked for
    /// (ADR-0008, decision 7): a valid bundle substituted in transit.
    #[error("bundle is for {got}, not {expected}")]
    WrongSubject { expected: String, got: String },
    /// `notAfter` is further from `issuedAt` than the consumer allows (ADR-0002, decision
    /// 5): a bundle signed to outlive the controller's own maximum.
    #[error("bundle lifetime of {lifetime_seconds}s exceeds the maximum of {max_seconds}s")]
    LifetimeTooLong {
        lifetime_seconds: i64,
        max_seconds: i64,
    },
    /// `meta.version` is above 2^53 - 1, which a JSON consumer cannot read exactly and a floor
    /// could never pass again (ADR-0005 decision 2 and ADR-0002 decision 5, as amended by
    /// ADR-0038).
    #[error("bundle version {version} is above the largest exact JSON integer {max}")]
    VersionOutOfRange { version: u64, max: u64 },
    /// `notAfter` is not after `issuedAt`: a window no bundle notaio signs has (ADR-0002 decision
    /// 5, as amended by ADR-0038).
    #[error("bundle notAfter {not_after} is not after its issuedAt {issued_at}")]
    InvertedWindow {
        issued_at: String,
        not_after: String,
    },
    /// The envelope carries more signature entries than [`crate::MAX_SIGNATURES`]: refused
    /// before any signature is decoded or checked, so the cost of one envelope is bounded
    /// whatever it holds (ADR-0002 decision 5, as amended by ADR-0044).
    #[error("the envelope carries {count} signatures, more than {max}")]
    TooManySignatures { count: usize, max: usize },
    /// The envelope is larger than [`crate::MAX_ENVELOPE_BYTES`]: refused before it is parsed
    /// ([`crate::Envelope::from_json`]) or, already parsed, before any of it is decoded or checked
    /// (ADR-0002 decision 5, as amended by ADR-0044).
    #[error("the envelope is {bytes} bytes, more than {max}")]
    EnvelopeTooLarge { bytes: usize, max: usize },
}
