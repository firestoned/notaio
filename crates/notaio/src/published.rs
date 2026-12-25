// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Which previous bundle version a published object may contribute (ADR-0038).
//!
//! The controller works the next version out from the previous one. Status is one source, and only
//! notaio writes it (ADR-0021). The published ConfigMap (for the trap catalogue, the Secret) is the
//! other, so a lost status cannot restart the series below what consumers hold; but its
//! annotations can be written by anyone who may write that object. So they are a hint: a version
//! is taken from the published object only when its envelope verifies under the controller's own
//! keys, both halves of the hybrid, names this object, and carries exactly the version and digest
//! the annotations state. Anything else is [`Ignored`], reported, and status stands.
//!
//! Everything here is a function of its inputs: the controller fetches the object and the keys.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use jiff::Timestamp;
use sandboxpolicy_bundle::{
    verify_audience_bundle, verify_bundle, verify_trap_catalogue_bundle, AudienceBundlePayload,
    BundleError, BundleMeta, BundlePayload, Envelope, TrapCatalogueBundlePayload, TrustedKeys,
    VerifyOptions,
};
use serde::Deserialize;

use crate::events::{fit, Note};

/// The reason of the Warning Event recorded when an annotation is ignored (ADR-0038, decision 6).
pub const REASON_VERSION_ANNOTATION_IGNORED: &str = "VersionAnnotationIgnored";

/// The kinds whose published object is checked, each a stable label value of
/// `notaio_version_annotation_ignored_total`.
pub const KIND_POLICY: &str = "SandboxPolicy";
pub const KIND_AUDIENCE: &str = "SandboxAudience";
pub const KIND_TRAP_CATALOGUE: &str = "SandboxTrapCatalogue";
pub const KINDS: [&str; 3] = [KIND_POLICY, KIND_AUDIENCE, KIND_TRAP_CATALOGUE];

/// The object a published envelope must name.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub namespace: &'a str,
    pub name: &'a str,
    pub uid: &'a str,
}

impl Subject<'_> {
    fn describe(&self) -> String {
        format!("{}/{} (uid {})", self.namespace, self.name, self.uid)
    }
}

/// What the published object's annotations claim.
#[derive(Debug, Clone, Copy)]
pub struct Annotated<'a> {
    pub version: u64,
    pub digest: Option<&'a str>,
}

/// Why the published object contributed no version. Each says what was wrong, never what a
/// signature or a key holds.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Ignored {
    #[error("the controller's public keys are not available: {0}")]
    NoKeys(String),
    #[error("the published object holds no envelope")]
    NoEnvelope,
    #[error("the published envelope is not a DSSE envelope: {0}")]
    NotAnEnvelope(String),
    #[error("the published envelope does not verify under the controller's keys: {0}")]
    NotVerified(BundleError),
    #[error("the published envelope is for {got}, not {expected}")]
    WrongSubject { expected: String, got: String },
    #[error(
        "the annotations state version {annotated_version} and digest {annotated_digest}, the \
         signed envelope version {signed_version} and digest {signed_digest}"
    )]
    Disagrees {
        annotated_version: u64,
        annotated_digest: String,
        signed_version: u64,
        signed_digest: String,
    },
}

/// Whether the published object must be checked at all (ADR-0038, decision 2): only when its
/// version annotation is above status's version, or status has none. Otherwise status stands and
/// the object is not read further.
pub fn needs_check(status_version: Option<u64>, annotated: Option<u64>) -> bool {
    match (status_version, annotated) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(s), Some(a)) => a > s,
    }
}

/// The policy bundle in `envelope`, when it backs `annotated` for `subject` under `keys`.
///
/// # Errors
/// [`Ignored`] naming the first check that failed.
pub fn backed_policy_version(
    envelope: Option<&str>,
    keys: &TrustedKeys,
    subject: Subject<'_>,
    annotated: Annotated<'_>,
) -> Result<BundlePayload, Ignored> {
    backed(envelope, keys, subject, annotated, verify_bundle)
}

/// The audience bundle in `envelope`, when it backs `annotated` for `subject` under `keys`. Its
/// `caSha256` and tripwire mark come with it, from the signed payload (ADR-0038, decision 9).
///
/// # Errors
/// As [`backed_policy_version`].
pub fn backed_audience_version(
    envelope: Option<&str>,
    keys: &TrustedKeys,
    subject: Subject<'_>,
    annotated: Annotated<'_>,
) -> Result<AudienceBundlePayload, Ignored> {
    backed(envelope, keys, subject, annotated, verify_audience_bundle)
}

/// The trap catalogue bundle in `envelope`, when it backs `annotated` for `subject` under `keys`.
///
/// # Errors
/// As [`backed_policy_version`].
pub fn backed_trap_catalogue_version(
    envelope: Option<&str>,
    keys: &TrustedKeys,
    subject: Subject<'_>,
    annotated: Annotated<'_>,
) -> Result<TrapCatalogueBundlePayload, Ignored> {
    backed(
        envelope,
        keys,
        subject,
        annotated,
        verify_trap_catalogue_bundle,
    )
}

/// The Warning Event for an ignored annotation of `annotated` on a `kind` (ADR-0038, decision 6).
pub fn ignored_note(kind: &str, annotated: u64, why: &Ignored) -> Note {
    Note {
        warning: true,
        reason: REASON_VERSION_ANNOTATION_IGNORED.to_string(),
        note: fit(&format!(
            "the published {kind} bundle's version annotation {annotated} is above status and is \
             ignored: {why}; the next version follows status"
        )),
    }
}

/// What every signed payload kind offers the check.
trait Signed {
    fn meta(&self) -> &BundleMeta;
    fn digest(&self) -> &str;
    /// Namespace, name and uid of the object the payload names.
    fn subject(&self) -> (&str, &str, &str);
}

impl Signed for BundlePayload {
    fn meta(&self) -> &BundleMeta {
        &self.meta
    }
    fn digest(&self) -> &str {
        &self.content_digest
    }
    fn subject(&self) -> (&str, &str, &str) {
        let p = &self.content.policy;
        (&p.namespace, &p.name, &p.uid)
    }
}

impl Signed for AudienceBundlePayload {
    fn meta(&self) -> &BundleMeta {
        &self.meta
    }
    fn digest(&self) -> &str {
        &self.content_digest
    }
    fn subject(&self) -> (&str, &str, &str) {
        let a = &self.content.audience;
        (&a.namespace, &a.name, &a.uid)
    }
}

impl Signed for TrapCatalogueBundlePayload {
    fn meta(&self) -> &BundleMeta {
        &self.meta
    }
    fn digest(&self) -> &str {
        &self.content_digest
    }
    fn subject(&self) -> (&str, &str, &str) {
        let c = &self.content.catalogue;
        (&c.namespace, &c.name, &c.uid)
    }
}

type Verify<P> = fn(&Envelope, &TrustedKeys, &VerifyOptions) -> Result<P, BundleError>;

fn backed<P: Signed>(
    envelope: Option<&str>,
    keys: &TrustedKeys,
    subject: Subject<'_>,
    annotated: Annotated<'_>,
    verify: Verify<P>,
) -> Result<P, Ignored> {
    let raw = envelope.ok_or(Ignored::NoEnvelope)?;
    let env: Envelope =
        serde_json::from_str(raw).map_err(|e| Ignored::NotAnEnvelope(e.to_string()))?;
    // Verified as of its own issuedAt: whether notaio signed it, not whether a consumer would take
    // it now, so an expired envelope still proves its version (ADR-0038, decision 3). Every other
    // check, both signatures among them, applies as the verifier's defaults make it.
    let at = claimed_issued_at(&env)?;
    let payload = verify(&env, keys, &VerifyOptions::at(at)).map_err(Ignored::NotVerified)?;
    let (ns, name, uid) = payload.subject();
    if (ns, name, uid) != (subject.namespace, subject.name, subject.uid) {
        return Err(Ignored::WrongSubject {
            expected: subject.describe(),
            got: format!("{ns}/{name} (uid {uid})"),
        });
    }
    let signed_version = payload.meta().version;
    if signed_version != annotated.version || Some(payload.digest()) != annotated.digest {
        return Err(Ignored::Disagrees {
            annotated_version: annotated.version,
            annotated_digest: annotated.digest.unwrap_or("(none)").to_string(),
            signed_version,
            signed_digest: payload.digest().to_string(),
        });
    }
    Ok(payload)
}

/// The `issuedAt` the payload claims, read before verification only to choose the instant to
/// verify at; nothing else is taken from it until it has verified.
fn claimed_issued_at(env: &Envelope) -> Result<Timestamp, Ignored> {
    #[derive(Deserialize)]
    struct MetaOnly {
        meta: BundleMeta,
    }
    let bytes = STANDARD
        .decode(&env.payload)
        .map_err(|e| Ignored::NotVerified(BundleError::Malformed(e.to_string())))?;
    let m: MetaOnly = serde_json::from_slice(&bytes)
        .map_err(|e| Ignored::NotVerified(BundleError::Malformed(e.to_string())))?;
    Ok(m.meta.issued_at)
}

#[cfg(test)]
#[path = "published_tests.rs"]
mod published_tests;
