// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn key(name: &str) -> Key {
    ("sandboxes".to_string(), name.to_string())
}

fn policy(name: &str) -> Target {
    Target {
        owner: Owner::Policy,
        name: name.to_string(),
    }
}

fn registered() -> Pace {
    let mut pace = Pace::default();
    pace.register(key("agent-bundle"), policy("agent"));
    pace
}

#[test]
fn an_object_notaio_did_not_publish_wakes_nothing() {
    let mut pace = registered();
    let now = Instant::now();
    assert_eq!(pace.touched(&key("other-bundle"), now), None);
    let elsewhere = ("default".to_string(), "agent-bundle".to_string());
    assert_eq!(pace.touched(&elsewhere, now), None);
    assert_eq!(pace.woken(&key("other-bundle"), now), None);
}

#[test]
fn an_event_wakes_its_owner_once_settled() {
    let mut pace = registered();
    let now = Instant::now();
    assert_eq!(pace.touched(&key("agent-bundle"), now), Some(now + SETTLE));
    assert_eq!(
        pace.woken(&key("agent-bundle"), now + SETTLE),
        Some(policy("agent"))
    );
}

#[test]
fn events_before_the_wake_are_part_of_it() {
    let mut pace = registered();
    let now = Instant::now();
    assert!(pace.touched(&key("agent-bundle"), now).is_some());
    assert_eq!(pace.touched(&key("agent-bundle"), now), None);
}

#[test]
fn an_object_edited_in_a_loop_wakes_its_owner_no_more_than_the_pace() {
    let mut pace = registered();
    let k = key("agent-bundle");
    let start = Instant::now();
    let mut now = start;
    let mut last: Option<Instant> = None;
    for _ in 0..5 {
        let due = pace.touched(&k, now).expect("a wake");
        if let Some(last) = last {
            assert!(due - last >= MIN_BETWEEN_WAKES, "{:?}", due - last);
        }
        assert!(pace.woken(&k, due).is_some());
        last = Some(due);
        // The next edit comes at once.
        now = due;
    }
}

#[test]
fn registering_again_keeps_the_pace() {
    let mut pace = registered();
    let k = key("agent-bundle");
    let now = Instant::now();
    pace.touched(&k, now);
    pace.woken(&k, now);
    pace.register(k.clone(), policy("agent"));
    assert_eq!(pace.touched(&k, now), Some(now + MIN_BETWEEN_WAKES));
}

#[test]
fn only_a_change_or_a_deletion_counts() {
    let cm = || ConfigMap {
        metadata: kube::api::ObjectMeta {
            name: Some("agent-bundle".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(changed(Event::Apply(cm())).as_deref(), Some("agent-bundle"));
    assert_eq!(
        changed(Event::Delete(cm())).as_deref(),
        Some("agent-bundle")
    );
    assert_eq!(changed(Event::InitApply(cm())), None);
    assert_eq!(changed::<ConfigMap>(Event::Init), None);
    assert_eq!(changed::<ConfigMap>(Event::InitDone), None);
}

fn shared() -> (Arc<Shared>, Wakes) {
    let (policies, policy_wakes) = unbounded();
    let (audiences, audience_wakes) = unbounded();
    let shared = Arc::new(Shared {
        state: Mutex::default(),
        policies,
        audiences,
    });
    let wakes = Wakes {
        policies: policy_wakes,
        audiences: audience_wakes,
    };
    (shared, wakes)
}

#[tokio::test(start_paused = true)]
async fn a_change_reaches_the_controller_of_the_owner_and_no_other() {
    let (shared, mut wakes) = shared();
    {
        let mut state = shared.state();
        state.pace.register(key("agent-bundle"), policy("agent"));
        state.pace.register(
            key("git-audience"),
            Target {
                owner: Owner::Audience,
                name: "git".into(),
            },
        );
    }
    let start = Instant::now();
    shared.touched(key("agent-bundle"));
    shared.touched(key("agent-bundle"));
    let woken = wakes.policies.next().await.expect("a wake");
    assert_eq!(woken, ObjectRef::new("agent").within("sandboxes"));
    assert!(start.elapsed() >= SETTLE);
    assert!(start.elapsed() < MIN_BETWEEN_WAKES);

    shared.touched(key("git-audience"));
    let woken = wakes.audiences.next().await.expect("a wake");
    assert_eq!(woken, ObjectRef::new("git").within("sandboxes"));

    // Two events, one wake.
    tokio::time::sleep(MIN_BETWEEN_WAKES * 2).await;
    assert!(wakes.policies.try_recv().is_err());
}
