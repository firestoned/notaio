// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use sandboxpolicy_bundle::Signature;
use serde_json::Value;

use super::*;

/// A writer that keeps what the subscriber writes, for the test to read back.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every JSON line `f` logs, as the controller's `NOTAIO_LOG_JSON=1` subscriber writes them.
fn capture(f: impl FnOnce()) -> Vec<Value> {
    let out = Captured::default();
    let writer = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        // Another test may have hit a callsite first, with no subscriber, and cached it as
        // uninteresting: ask again now that this one is set.
        tracing::callsite::rebuild_interest_cache();
        f();
    });
    let bytes = out.0.lock().unwrap().clone();
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn subject() -> Subject<'static> {
    Subject {
        kind: "SandboxPolicy",
        namespace: "team-a",
        name: "agent",
        uid: "uid-1",
    }
}

fn envelope() -> Envelope {
    Envelope {
        payload_type: "application/example".into(),
        payload: String::new(),
        signatures: vec![
            Signature {
                keyid: "notaio:v3".into(),
                sig: String::new(),
            },
            Signature {
                keyid: "notaio-mldsa:v2".into(),
                sig: String::new(),
            },
        ],
    }
}

#[test]
fn a_publish_logs_kind_namespace_name_version_and_digest() {
    let env = envelope();
    let not_after: Timestamp = "2026-12-21T13:00:00Z".parse().unwrap();
    let lines = capture(|| {
        log_signed(
            &subject(),
            &Signed {
                version: 7,
                content_digest: "sha256:abc",
                not_after,
                envelope: &env,
                signed_bytes: b"DSSEv1 3 abc 2 hi",
            },
        )
    });
    assert_eq!(lines.len(), 1, "one line per signature: {lines:?}");
    let line = &lines[0];
    assert_eq!(line["level"], "INFO", "{line}");
    let f = &line["fields"];
    assert_eq!(f["message"], SIGNED);
    assert_eq!(f["kind"], "SandboxPolicy");
    assert_eq!(f["namespace"], "team-a");
    assert_eq!(f["name"], "agent");
    assert_eq!(f["uid"], "uid-1");
    assert_eq!(f["version"], 7);
    assert_eq!(f["content_digest"], "sha256:abc");
    assert_eq!(f["not_after"], "2026-12-21T13:00:00Z");
    assert_eq!(f["key_ids"], "notaio:v3,notaio-mldsa:v2");
    assert_eq!(f["signed_sha256"], sha256(b"DSSEv1 3 abc 2 hi"));
}

#[test]
fn the_digest_is_sha256_of_the_bytes_sent() {
    // FIPS 180-4 test vector "abc".
    assert_eq!(
        sha256(b"abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn a_signing_failure_names_the_object() {
    let lines = capture(|| log_signing_failed(&subject(), &"OpenBao answered 503"));
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["level"], "WARN");
    let f = &lines[0]["fields"];
    assert_eq!(f["message"], SIGNING_FAILED);
    assert_eq!(f["kind"], "SandboxPolicy");
    assert_eq!(f["namespace"], "team-a");
    assert_eq!(f["name"], "agent");
    assert_eq!(f["error"], "OpenBao answered 503");
}

#[test]
fn a_reconcile_failure_names_the_object() {
    let lines = capture(|| {
        log_reconcile_failed("SandboxAudience", Some("platform"), "git", &"conflict");
        log_reconcile_failed("SandboxProfile", None, "hardened", &"conflict");
    });
    assert_eq!(lines.len(), 2);
    let f = &lines[0]["fields"];
    assert_eq!(f["message"], RECONCILE_FAILED);
    assert_eq!(f["kind"], "SandboxAudience");
    assert_eq!(f["namespace"], "platform");
    assert_eq!(f["name"], "git");
    // A cluster-scoped kind has no namespace: the field is there, empty.
    assert_eq!(lines[1]["fields"]["namespace"], "");
    assert_eq!(lines[1]["fields"]["name"], "hardened");
}

#[test]
fn lines_inside_the_sign_span_carry_the_object() {
    let lines = capture(|| {
        let _entered = span(&subject()).entered();
        tracing::warn!(attempt = 1, "OpenBao signing failed, retrying");
    });
    assert_eq!(lines.len(), 1);
    let span = &lines[0]["span"];
    assert_eq!(span["name"], "sign", "{}", lines[0]);
    assert_eq!(span["kind"], "SandboxPolicy");
    assert_eq!(span["namespace"], "team-a");
    assert_eq!(span["object"], "agent");
}
