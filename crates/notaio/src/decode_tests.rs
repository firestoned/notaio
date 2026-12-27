// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use futures::StreamExt;
use kube::runtime::reflector;
use kube::runtime::WatchStreamExt;
use sandboxpolicy_api::SandboxPolicy;
use serde_json::{json, Value};

use super::*;

fn policy(name: &str, max_duration: Value) -> DynamicObject {
    serde_json::from_value(json!({
        "apiVersion": "sandbox.firestoned.io/v1alpha2", "kind": "SandboxPolicy",
        "metadata": { "name": name, "namespace": "sandboxes" },
        "spec": {
            "profileRef": "hardened",
            "lease": { "maxDurationSeconds": max_duration, "maxConcurrent": 1 }
        },
    }))
    .unwrap()
}

fn good(name: &str) -> DynamicObject {
    policy(name, json!(3600))
}

/// One more than `u32::MAX`: admitted by a CRD without a maximum, refused by serde.
fn bad(name: &str) -> DynamicObject {
    policy(name, json!(4_294_967_296_u64))
}

fn names(events: &[Event<SandboxPolicy>]) -> Vec<String> {
    events
        .iter()
        .map(|e| match e {
            Event::Init => "Init".to_string(),
            Event::InitDone => "InitDone".to_string(),
            Event::InitApply(p) => format!("InitApply({})", p.metadata.name.as_deref().unwrap()),
            Event::Apply(p) => format!("Apply({})", p.metadata.name.as_deref().unwrap()),
            Event::Delete(p) => format!("Delete({})", p.metadata.name.as_deref().unwrap()),
        })
        .collect()
}

fn undecodable_total(c: &Counters, kind: &str) -> String {
    let out = crate::metrics::render(
        c,
        &crate::metrics::Snapshot {
            policies: &[],
            profiles: &[],
            grants: &[],
            audiences: &[],
            trap_catalogues: &[],
            now: jiff::Timestamp::UNIX_EPOCH,
            bundle_lifetime: jiff::SignedDuration::from_hours(1),
        },
    );
    let prefix = format!("notaio_undecodable_objects_total{{kind=\"{kind}\"}} ");
    out.lines()
        .find_map(|l| l.strip_prefix(&prefix))
        .unwrap()
        .to_string()
}

async fn run(
    events: Vec<Event<DynamicObject>>,
    cache: Option<Store<SandboxPolicy>>,
    c: &Counters,
) -> Vec<Event<SandboxPolicy>> {
    let input = futures::stream::iter(events.into_iter().map(Ok));
    decode_events(input, cache, c.clone())
        .map(Result::unwrap)
        .collect()
        .await
}

#[test]
fn an_undecodable_object_is_named() {
    let err = decode::<SandboxPolicy>(bad("broken")).unwrap_err();
    assert_eq!(err.kind, "SandboxPolicy");
    assert_eq!(err.namespace.as_deref(), Some("sandboxes"));
    assert_eq!(err.name, "broken");
    assert!(
        err.to_string()
            .starts_with("SandboxPolicy sandboxes/broken: "),
        "{err}"
    );
}

#[test]
fn a_good_object_decodes() {
    let p = decode::<SandboxPolicy>(good("fine")).unwrap();
    assert_eq!(p.spec.lease.unwrap().max_duration_seconds, 3600);
}

#[tokio::test]
async fn one_undecodable_object_is_left_out_of_the_initial_list() {
    let c = Counters::default();
    let out = run(
        vec![
            Event::Init,
            Event::InitApply(good("a")),
            Event::InitApply(bad("broken")),
            Event::InitApply(good("b")),
            Event::InitDone,
        ],
        None,
        &c,
    )
    .await;
    assert_eq!(
        names(&out),
        ["Init", "InitApply(a)", "InitApply(b)", "InitDone"]
    );
    assert_eq!(undecodable_total(&c, "SandboxPolicy"), "1");
}

#[tokio::test]
async fn the_store_fills_and_is_ready_despite_an_undecodable_object() {
    let c = Counters::default();
    let (store, writer) = reflector::store::<SandboxPolicy>();
    let input = futures::stream::iter(
        [
            Event::Init,
            Event::InitApply(bad("broken")),
            Event::InitApply(good("a")),
            Event::InitDone,
        ]
        .into_iter()
        .map(Ok),
    );
    reflector::reflector(writer, decode_events(input, Some(store.clone()), c.clone()))
        .applied_objects()
        .for_each(|_| futures::future::ready(()))
        .await;
    store.wait_until_ready().await.unwrap();
    let names: Vec<_> = store
        .state()
        .iter()
        .map(|p| p.metadata.name.clone().unwrap())
        .collect();
    assert_eq!(names, ["a"]);
}

#[tokio::test]
async fn an_object_that_stops_decoding_leaves_the_cache() {
    let c = Counters::default();
    let (store, writer) = reflector::store::<SandboxPolicy>();
    let input = futures::stream::iter(
        [
            Event::Init,
            Event::InitApply(good("a")),
            Event::InitDone,
            Event::Apply(bad("a")),
        ]
        .into_iter()
        .map(Ok),
    );
    let seen: Vec<_> =
        reflector::reflector(writer, decode_events(input, Some(store.clone()), c.clone()))
            .map(Result::unwrap)
            .collect()
            .await;
    assert_eq!(
        names(&seen),
        ["Init", "InitApply(a)", "InitDone", "Delete(a)"],
        "the cached copy is deleted, never kept"
    );
    assert!(store.state().is_empty());
    assert_eq!(undecodable_total(&c, "SandboxPolicy"), "1");
}

#[tokio::test]
async fn an_undecodable_update_to_an_uncached_object_is_dropped() {
    let c = Counters::default();
    let out = run(
        vec![
            Event::Apply(bad("x")),
            Event::Delete(bad("y")),
            Event::Apply(good("z")),
        ],
        None,
        &c,
    )
    .await;
    assert_eq!(names(&out), ["Apply(z)"]);
    assert_eq!(undecodable_total(&c, "SandboxPolicy"), "2");
}

#[tokio::test]
async fn watch_errors_pass_through() {
    let input = futures::stream::iter([
        Err(watcher::Error::NoResourceVersion),
        Ok(Event::Apply(good("a"))),
    ]);
    let out: Vec<_> = decode_events::<SandboxPolicy, _>(input, None, Counters::default())
        .collect()
        .await;
    assert!(matches!(out[0], Err(watcher::Error::NoResourceVersion)));
    assert!(matches!(&out[1], Ok(Event::Apply(_))));
}

#[test]
fn list_items_are_decoded_one_at_a_time() {
    let c = Counters::default();
    let out: Vec<SandboxPolicy> = decode_items(vec![good("a"), bad("broken"), good("b")], &c);
    let names: Vec<_> = out
        .iter()
        .map(|p| p.metadata.name.clone().unwrap())
        .collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(undecodable_total(&c, "SandboxPolicy"), "1");
}
