// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The signed policy bundle, the signed audience bundle (ADR-0020) and the signed trap catalogue
//! bundle (ADR-0033): the contract between notaio (producer) and mediatore,
//! mediatore-guest and the gateway (consumers).
//!
//! Design rules, see ADR-0002:
//! - Content is canonicalised with RFC 8785 (ADR-0005): members sorted by UTF-16 code units, no
//!   insignificant whitespace, integers only and within the I-JSON safe range. Lists are sorted by
//!   the compiler. The digest is SHA-256 over those bytes, so any RFC 8785 implementation in any
//!   language can recompute it.
//! - The version is monotonic and bumps only when the content digest changes. Validity (`issuedAt`,
//!   `notAfter`) refreshes without a version bump.
//! - Bundles are wrapped in a DSSE envelope. A consumer verifies the signature, the schema, the
//!   content digest, the validity window and that the version never goes backwards. Anything else
//!   fails closed.
//! - This crate has no Kubernetes dependency, so `mediatore-guest` can verify a bundle without one.

mod audience;
pub mod conformance;
mod content;
mod dsse;
mod error;
pub mod floor;
pub mod jcs;
mod members;
mod traps;
mod verify;

pub use audience::{
    audience_envelope, audience_signing_input, ca_sha256_problem, sign_audience_bundle_with,
    verify_audience_bundle, AudienceBundleContent, AudienceBundlePayload, AudienceRef,
    AUDIENCE_PAYLOAD_TYPE, AUDIENCE_SCHEMA, AUDIENCE_SCHEMA_V2, AUDIENCE_SCHEMA_V3, SHA256_HEX_LEN,
};
pub use content::{
    BundleContent, BundleMeta, BundlePayload, PolicyRef, ProfileRef, SchemaVersion, SCHEMA,
    SCHEMA_V4, SCHEMA_V5,
};
pub use dsse::{
    envelope, sign_bundle_with, signing_input, Ed25519Signer, Envelope, MlDsa65Signer, Signature,
    Signer, SigningInput, PAYLOAD_TYPE, PAYLOAD_TYPE_V4, PAYLOAD_TYPE_V5,
};
pub use error::BundleError;
pub use members::{
    BundleAudience, BundleEgress, BundleTool, IncludeRef, Resources, Sources, Subjects,
};
pub use traps::{
    sign_trap_catalogue_bundle_with, trap_catalogue_envelope, trap_catalogue_signing_input,
    verify_trap_catalogue_bundle, TrapCatalogueBundlePayload, TrapCatalogueContent,
    TrapCatalogueRef, TRAP_CATALOGUE_PAYLOAD_TYPE, TRAP_CATALOGUE_SCHEMA,
};
// The one-signature helpers, deprecated since 0.14.0 and kept so consumers do not break: a
// one-signature envelope is refused by a consumer's default (ADR-0030).
#[allow(deprecated)]
pub use audience::sign_audience_bundle;
#[allow(deprecated)]
pub use dsse::sign_bundle;
#[allow(deprecated)]
pub use traps::sign_trap_catalogue_bundle;
pub use verify::{
    verify_bundle, SignatureAlgorithm, SignatureRequirement, TrustedKeys, VerifyOptions,
    ED25519_PUBLIC_KEY_LEN, MAX_BUNDLE_LIFETIME_SECONDS, MAX_ENVELOPE_BYTES, MAX_SIGNATURES,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
