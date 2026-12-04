#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
use super::*;
use sandboxpolicy_types::AudienceTraps;
use serde_json::json;

fn published() -> SandboxAudienceStatus {
    SandboxAudienceStatus {
        bundle_version: Some(3),
        bundle_digest: Some("sha256:ab".into()),
        ..Default::default()
    }
}

/// A merge patch leaves a field it does not mention alone, so a removed CA digest or tripwire
/// mark must be sent as `null` or the stale value stays and moves the version on every reconcile.
#[test]
fn merge_patch_clears_an_absent_ca_digest_and_mark() {
    let patch = published().merge_patch();
    assert_eq!(patch["status"]["bundleCaSha256"], json!(null));
    assert_eq!(patch["status"]["bundleTraps"], json!(null));
    assert!(patch["status"]
        .as_object()
        .unwrap()
        .contains_key("bundleCaSha256"));
    assert!(patch["status"]
        .as_object()
        .unwrap()
        .contains_key("bundleTraps"));
}

#[test]
fn merge_patch_carries_a_present_ca_digest_and_mark() {
    let mut s = published();
    s.bundle_ca_sha256 = Some("ab".repeat(32));
    s.bundle_traps = AudienceTraps::SKIP_BODY;
    let patch = s.merge_patch();
    assert_eq!(patch["status"]["bundleCaSha256"], json!("ab".repeat(32)));
    assert_eq!(patch["status"]["bundleTraps"], json!({ "body": "skip" }));
    assert_eq!(patch["status"]["bundleVersion"], json!(3));
}

#[test]
fn a_status_without_the_mark_reads_as_match() {
    let s: SandboxAudienceStatus =
        serde_json::from_value(json!({ "bundleVersion": 1, "bundleDigest": "sha256:ab" })).unwrap();
    assert!(s.bundle_traps.is_default());
}

#[test]
fn a_spec_without_traps_reads_as_match_and_serialises_without_it() {
    let spec: SandboxAudienceSpec = serde_json::from_value(json!({
        "credential": { "backend": "none", "placement": "gateway" },
        "endpoints": ["api.example.com:443"],
        "maxTtlSeconds": 900
    }))
    .unwrap();
    assert!(spec.traps.is_default());
    assert!(serde_json::to_value(&spec).unwrap().get("traps").is_none());
}

#[test]
fn a_spec_reads_traps_body_skip() {
    let spec: SandboxAudienceSpec = serde_json::from_value(json!({
        "credential": { "backend": "none", "placement": "gateway" },
        "endpoints": ["api.example.com:443"],
        "maxTtlSeconds": 900,
        "traps": { "body": "skip" }
    }))
    .unwrap();
    assert_eq!(spec.traps, AudienceTraps::SKIP_BODY);
}
