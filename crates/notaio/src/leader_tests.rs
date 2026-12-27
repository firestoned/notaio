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
        first_seen: None,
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
    assert!(RENEW_DEADLINE.as_secs() < LEASE_SECONDS.unsigned_abs());
    assert!(RENEW_EVERY * 2 <= RENEW_DEADLINE);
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
            first_seen: None,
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

/// The last time jiff can represent, late in year 9999.
fn far_future() -> Timestamp {
    Timestamp::MAX
}

#[test]
fn a_lease_renewed_in_year_9999_does_not_panic() {
    // A Lease anyone with `update` on it wrote: the last representable renew time and the longest
    // duration the field holds. Their sum is past the end of time.
    let forged = Held {
        holder: Some("forged".into()),
        renewed: Some(far_future()),
        duration: SignedDuration::from_secs(i64::from(i32::MAX)),
        first_seen: None,
    };
    // Nobody saw it change: no renewal to believe, so it is taken over at once.
    assert_eq!(decide(Some(&forged), "a", now()), Step::TakeOver);
    // Seen a moment ago: it counts from then, with our own duration, like a normal Lease.
    let seen = |ago: i64| Held {
        first_seen: Some(now() - SignedDuration::from_secs(ago)),
        ..forged.clone()
    };
    assert_eq!(
        decide(Some(&seen(1)), "a", now()),
        Step::Wait {
            holder: "forged".into()
        }
    );
    assert_eq!(
        decide(Some(&seen(LEASE_SECONDS)), "a", now()),
        Step::TakeOver
    );
    assert!(lease_problem(&forged, now()).is_some());
}

#[test]
fn a_renew_time_ahead_by_less_than_the_skew_allowance_is_taken_as_written() {
    let ahead = Held {
        renewed: Some(now() + MAX_RENEW_AHEAD),
        ..held_by(Some("b"), None)
    };
    assert_eq!(lease_problem(&ahead, now()), None);
    assert_eq!(
        decide(Some(&ahead), "a", now()),
        Step::Wait { holder: "b".into() }
    );
    let further = Held {
        renewed: Some(now() + MAX_RENEW_AHEAD + SignedDuration::from_secs(1)),
        ..ahead
    };
    assert_eq!(
        lease_problem(&further, now()),
        Some(LeaseProblem::RenewedAhead(
            now() + MAX_RENEW_AHEAD + SignedDuration::from_secs(1)
        ))
    );
    assert_eq!(decide(Some(&further), "a", now()), Step::TakeOver);
}

#[test]
fn an_absurd_lease_duration_is_capped() {
    // 68 years: counted as our own 15 seconds, so a Lease renewed 20 seconds ago has expired.
    let absurd = |renewed_ago: i64| Held {
        duration: SignedDuration::from_secs(i64::from(i32::MAX)),
        ..held_by(Some("b"), Some(renewed_ago))
    };
    assert_eq!(decide(Some(&absurd(20)), "a", now()), Step::TakeOver);
    assert_eq!(
        decide(Some(&absurd(5)), "a", now()),
        Step::Wait { holder: "b".into() }
    );
    assert_eq!(
        lease_problem(&absurd(5), now()),
        Some(LeaseProblem::Duration(SignedDuration::from_secs(
            i64::from(i32::MAX)
        )))
    );
    // Just past the maximum is capped too; the maximum itself is taken as written.
    let over = SignedDuration::from_secs(MAX_LEASE_SECONDS + 1);
    assert_eq!(
        effective_duration(over),
        SignedDuration::from_secs(LEASE_SECONDS)
    );
    let max = SignedDuration::from_secs(MAX_LEASE_SECONDS);
    assert_eq!(effective_duration(max), max);
    let long = Held {
        duration: max,
        ..held_by(Some("b"), Some(MAX_LEASE_SECONDS - 1))
    };
    assert_eq!(
        decide(Some(&long), "a", now()),
        Step::Wait { holder: "b".into() }
    );
}

#[test]
fn a_zero_or_negative_lease_duration_counts_as_ours() {
    // Otherwise a Lease could be made to look expired the moment it is renewed.
    for secs in [0, -1, i64::from(i32::MIN)] {
        let h = Held {
            duration: SignedDuration::from_secs(secs),
            ..held_by(Some("b"), Some(5))
        };
        assert_eq!(
            decide(Some(&h), "a", now()),
            Step::Wait { holder: "b".into() },
            "{secs}s"
        );
        assert!(lease_problem(&h, now()).is_some());
    }
}

#[test]
fn a_lease_with_extreme_fields_reads_back_without_panicking() {
    let lease = Lease {
        metadata: ObjectMeta::default(),
        spec: Some(LeaseSpec {
            holder_identity: Some("forged".into()),
            renew_time: Some(MicroTime(far_future())),
            lease_duration_seconds: Some(i32::MAX),
            lease_transitions: Some(i32::MAX),
            ..Default::default()
        }),
    };
    let h = held(&lease);
    assert_eq!(h.duration, SignedDuration::from_secs(i64::from(i32::MAX)));
    assert_eq!(decide(Some(&h), "a", now()), Step::TakeOver);
}

#[tokio::test(start_paused = true)]
async fn hold_gives_up_when_a_renew_request_hangs() {
    // The first renewal answers, the second never does: the leader stops leading by the deadline
    // counted from the last renewal that succeeded, before a follower can take the Lease over.
    let leading = AtomicBool::new(true);
    let calls = AtomicUsize::new(0);
    let since = tokio::time::Instant::now();
    let reason = keep_renewed(&leading, since, || {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                return Ok::<bool, String>(true);
            }
            futures::future::pending::<Result<bool, String>>().await
        }
    })
    .await;
    assert!(!leading.load(Ordering::SeqCst));
    assert!(reason.contains("did not answer"), "{reason}");
    let last_success = RENEW_EVERY;
    assert_eq!(since.elapsed(), last_success + RENEW_DEADLINE);
    assert!(
        since.elapsed() - last_success
            < std::time::Duration::from_secs(LEASE_SECONDS.unsigned_abs())
    );
}

#[tokio::test(start_paused = true)]
async fn the_deadline_counts_from_when_the_lease_was_won() {
    // A Lease won by a write sent long before `hold` starts is already part used: a renewal that
    // hangs is given up by the deadline counted from that write, not from the start of `hold`.
    let leading = AtomicBool::new(true);
    let won = tokio::time::Instant::now();
    tokio::time::sleep(RENEW_EVERY).await;
    let reason = keep_renewed(&leading, won, || {
        futures::future::pending::<Result<bool, String>>()
    })
    .await;
    assert!(!leading.load(Ordering::SeqCst), "{reason}");
    assert_eq!(won.elapsed(), RENEW_DEADLINE);
}

#[tokio::test(start_paused = true)]
async fn failing_renewals_give_up_at_the_deadline() {
    let leading = AtomicBool::new(true);
    let since = tokio::time::Instant::now();
    let reason = keep_renewed(&leading, since, || async {
        Err::<bool, String>("connection refused".into())
    })
    .await;
    assert!(!leading.load(Ordering::SeqCst));
    assert!(reason.contains("connection refused"), "{reason}");
    assert!(since.elapsed() >= RENEW_DEADLINE);
    assert!(since.elapsed() < std::time::Duration::from_secs(LEASE_SECONDS.unsigned_abs()));
}

#[tokio::test(start_paused = true)]
async fn another_holder_ends_the_hold_at_once() {
    let leading = AtomicBool::new(true);
    let since = tokio::time::Instant::now();
    let reason = keep_renewed(&leading, since, || async { Ok::<bool, String>(false) }).await;
    assert!(!leading.load(Ordering::SeqCst));
    assert_eq!(reason, "another replica holds the Lease");
    assert_eq!(since.elapsed(), RENEW_EVERY);
}
