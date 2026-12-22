// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::AtomicUsize;

use super::*;

fn now() -> Timestamp {
    "2026-10-26T12:00:00Z".parse().unwrap()
}

fn held_by(holder: Option<&str>, renewed_ago: Option<i64>) -> Held {
    Held {
        holder: holder.map(str::to_string),
        renewed: renewed_ago.map(|s| now() - SignedDuration::from_secs(s)),
        duration: SignedDuration::from_secs(LEASE_SECONDS),
    }
}

#[test]
fn no_lease_is_created() {
    assert_eq!(decide(None, "a", now()), Step::Create);
}

#[test]
fn the_holder_renews_even_when_late() {
    // Renewing an expired Lease we still hold is fine: nobody else has taken it.
    assert_eq!(
        decide(Some(&held_by(Some("a"), Some(1))), "a", now()),
        Step::Renew
    );
    assert_eq!(
        decide(Some(&held_by(Some("a"), Some(60))), "a", now()),
        Step::Renew
    );
}

#[test]
fn a_live_lease_held_by_another_is_waited_on() {
    assert_eq!(
        decide(Some(&held_by(Some("b"), Some(14))), "a", now()),
        Step::Wait { holder: "b".into() }
    );
}

#[test]
fn an_expired_lease_is_taken_over_at_exactly_its_end() {
    assert_eq!(
        decide(Some(&held_by(Some("b"), Some(LEASE_SECONDS))), "a", now()),
        Step::TakeOver
    );
    assert_eq!(
        decide(Some(&held_by(Some("b"), Some(600))), "a", now()),
        Step::TakeOver
    );
}

#[test]
fn a_released_or_never_renewed_lease_is_taken_over() {
    assert_eq!(
        decide(Some(&held_by(None, Some(1))), "a", now()),
        Step::TakeOver
    );
    assert_eq!(
        decide(Some(&held_by(Some(""), Some(1))), "a", now()),
        Step::TakeOver
    );
    assert_eq!(
        decide(Some(&held_by(Some("b"), None)), "a", now()),
        Step::TakeOver
    );
}

#[test]
fn the_leader_gives_up_before_its_lease_can_expire() {
    // ADR-0011, decision 3: a follower can only take over after LEASE_SECONDS, and the leader stops
    // at RENEW_DEADLINE, so on agreeing clocks the two never overlap.
    assert!(RENEW_DEADLINE < SignedDuration::from_secs(LEASE_SECONDS));
    assert!(SignedDuration::try_from(RENEW_EVERY).unwrap() * 2 <= RENEW_DEADLINE);
}

#[test]
fn a_lease_is_read_back_as_written() {
    let t = now();
    let lease = Lease {
        metadata: ObjectMeta::default(),
        spec: Some(LeaseSpec {
            holder_identity: Some("notaio-abc".into()),
            renew_time: Some(MicroTime(t)),
            lease_duration_seconds: Some(15),
            ..Default::default()
        }),
    };
    assert_eq!(
        held(&lease),
        Held {
            holder: Some("notaio-abc".into()),
            renewed: Some(now()),
            duration: SignedDuration::from_secs(15),
        }
    );
    // A Lease written by something else, with no duration, gets ours.
    let bare = Lease::default();
    assert_eq!(
        held(&bare).duration,
        SignedDuration::from_secs(LEASE_SECONDS)
    );
}

/// A stand-in for `Elector::hold` that counts its renewals and never loses the Lease.
async fn counting_hold(renewals: Arc<AtomicUsize>) -> String {
    loop {
        tokio::time::sleep(RENEW_EVERY).await;
        renewals.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn the_lease_is_renewed_while_the_audience_cache_waits() {
    // ADR-0037: a cache that never fills must not stop the renewals, and must not be waited on
    // forever.
    let renewals = Arc::new(AtomicUsize::new(0));
    let started = tokio::time::Instant::now();
    let never = futures::future::pending::<Result<(), ()>>();
    let out = while_holding(counting_hold(renewals.clone()), async {
        wait_for_cache("SandboxAudience", never, CACHE_FILL_TIMEOUT).await
    })
    .await;
    assert_eq!(
        out,
        Err(LeadError::CacheTimedOut {
            cache: "SandboxAudience",
            after: CACHE_FILL_TIMEOUT,
        })
    );
    assert_eq!(started.elapsed(), CACHE_FILL_TIMEOUT);
    let expected = usize::try_from(CACHE_FILL_TIMEOUT.as_secs() / RENEW_EVERY.as_secs()).unwrap();
    assert!(
        renewals.load(Ordering::SeqCst) + 1 >= expected,
        "{} renewals in {CACHE_FILL_TIMEOUT:?}",
        renewals.load(Ordering::SeqCst)
    );
}

#[tokio::test(start_paused = true)]
async fn a_cache_that_fills_lets_the_leader_work() {
    let renewals = Arc::new(AtomicUsize::new(0));
    let fills = async {
        tokio::time::sleep(RENEW_EVERY * 3).await;
        Ok::<(), ()>(())
    };
    let out = while_holding(counting_hold(renewals.clone()), async {
        wait_for_cache("SandboxAudience", fills, CACHE_FILL_TIMEOUT).await?;
        Ok("working")
    })
    .await;
    assert_eq!(out, Ok("working"));
    assert!(renewals.load(Ordering::SeqCst) >= 2);
}

#[tokio::test(start_paused = true)]
async fn losing_the_lease_while_waiting_stops_the_leader() {
    let lost = async {
        tokio::time::sleep(RENEW_EVERY).await;
        "another replica holds the Lease".to_string()
    };
    let out: Result<(), _> = while_holding(lost, async {
        wait_for_cache(
            "SandboxAudience",
            futures::future::pending::<Result<(), ()>>(),
            CACHE_FILL_TIMEOUT,
        )
        .await
    })
    .await;
    assert_eq!(
        out,
        Err(LeadError::Lost("another replica holds the Lease".into()))
    );
}

#[tokio::test]
async fn a_cache_whose_watch_stopped_is_named() {
    let out = wait_for_cache(
        "SandboxAudience",
        async { Err::<(), ()>(()) },
        CACHE_FILL_TIMEOUT,
    )
    .await;
    assert_eq!(
        out,
        Err(LeadError::CacheClosed {
            cache: "SandboxAudience"
        })
    );
}
