#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

//! A list page the API server can return, with one object the controller cannot decode, must not
//! cost it the others (ADR-0037).

use kube::api::DynamicObject;
use kube::core::ObjectList;
use notaio::decode::decode;
use sandboxpolicy_api::{KnobGrant, SandboxPolicy};
use serde_json::{json, Value};

fn list(items: Vec<Value>) -> Value {
    json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2",
        "kind": "SandboxPolicyList",
        "metadata": { "resourceVersion": "42" },
        "items": items,
    })
}

fn policy(name: &str, max_duration: Value) -> Value {
    json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "SandboxPolicy",
        "metadata": { "name": name, "namespace": "sandboxes" },
        "spec": {
            "profileRef": "hardened",
            "lease": { "maxDurationSeconds": max_duration, "maxConcurrent": 1 }
        },
    })
}

#[test]
fn one_undecodable_policy_does_not_block_the_list() {
    let body = list(vec![
        policy("good", json!(3600)),
        policy("too-long", json!(4_294_967_296_u64)),
    ]);

    // Decoded as a typed list, as kube's watcher does, the one bad item fails the page.
    assert!(serde_json::from_value::<ObjectList<SandboxPolicy>>(body.clone()).is_err());

    // Untyped, every item decodes; converted one at a time, only the bad one fails, by name.
    let page: ObjectList<DynamicObject> = serde_json::from_value(body).unwrap();
    let results: Vec<_> = page
        .items
        .into_iter()
        .map(decode::<SandboxPolicy>)
        .collect();
    assert_eq!(results.len(), 2);
    let good = results[0].as_ref().unwrap();
    assert_eq!(good.metadata.name.as_deref(), Some("good"));
    let bad = results[1].as_ref().unwrap_err();
    assert_eq!(bad.kind, "SandboxPolicy");
    assert_eq!(bad.namespace.as_deref(), Some("sandboxes"));
    assert_eq!(bad.name, "too-long");
}

#[test]
fn a_grant_with_a_timestamp_jiff_refuses_is_named() {
    let grant = |name: &str, expires: &str| {
        json!({
            "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "KnobGrant",
            "metadata": { "name": name, "namespace": "sandboxes" },
            "spec": { "policyRef": "p", "knob": "K2.3", "step": "R1", "owner": "o",
                      "reason": "r", "expiresAt": expires, "approvals": [] },
        })
    };
    let page: ObjectList<DynamicObject> = serde_json::from_value(list(vec![
        grant("ten-digits", "2027-01-01T00:00:00.1234567890Z"),
        grant("offset", "2027-01-01T00:00:00+99:00"),
        grant("fine", "2027-01-01T00:00:00Z"),
    ]))
    .unwrap();
    let results: Vec<_> = page.items.into_iter().map(decode::<KnobGrant>).collect();
    assert_eq!(results[0].as_ref().unwrap_err().name, "ten-digits");
    assert_eq!(results[1].as_ref().unwrap_err().name, "offset");
    assert!(results[2].is_ok());
}
