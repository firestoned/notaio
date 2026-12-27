// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Leader election on a Kubernetes Lease (ADR-0011).
//!
//! Every replica serves health and metrics; only the one holding the Lease reconciles, signs and
//! publishes. Whether to create, renew, take over or wait is `decide`, a pure function of the
//! Lease, this replica's identity and `now`. Every write carries the Lease's `resourceVersion`, so
//! when two replicas race for an expired Lease, the API server lets exactly one win.
//!
//! Anyone who can write the Lease can write any value into it, so `decide` trusts no field it
//! cannot bound (ADR-0050): a duration out of range counts as the normal one, a renew time in the
//! future counts as the moment this replica first saw the Lease, and no arithmetic on them can
//! panic. Every request the elector sends is bounded in time, so a request that never answers
//! cannot keep a leader leading past its deadline.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::MicroTime;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, PostParams};
use kube::Client;

/// The Lease's name, in the controller's namespace.
pub const LEASE_NAME: &str = "notaio";
/// How long a Lease is valid without a renewal.
pub const LEASE_SECONDS: i64 = 15;
/// The longest Lease duration taken as written: ten times our own (ADR-0050). A Lease that says
/// more, or less than a second, counts as lasting [`LEASE_SECONDS`].
pub const MAX_LEASE_SECONDS: i64 = 10 * LEASE_SECONDS;
/// How far ahead of this replica's clock a renew time may be and still be taken as written: one
/// Lease duration of clock skew (ADR-0050). A renew time further ahead counts as the moment this
/// replica first saw the Lease in that form.
pub const MAX_RENEW_AHEAD: SignedDuration = SignedDuration::from_secs(LEASE_SECONDS);
/// How often the leader renews.
pub const RENEW_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
/// A leader that has not renewed for this long gives up, before its Lease can expire. Counted from
/// when the last successful renewal was sent, which is the renew time it wrote, and it bounds every
/// renewal request too: one that has not answered by then is given up (ADR-0050).
pub const RENEW_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
/// How often a follower checks whether the Lease is free.
pub const RETRY_EVERY: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a new leader waits for a cache's first full list before it gives the Lease up and
/// exits (ADR-0037). The audience list is small; a wait this long means the API server is
/// unreachable or refusing the list, and a restart is the answer to both.
pub const CACHE_FILL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Why a leader stopped leading.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LeadError {
    /// The Lease was lost (`Elector::hold` returned): another replica may already lead.
    #[error("stopped leading: {0}")]
    Lost(String),
    /// A cache had no full list within `CACHE_FILL_TIMEOUT` (ADR-0037).
    #[error("the {cache} cache had no full list after {after:?}")]
    CacheTimedOut {
        cache: &'static str,
        after: std::time::Duration,
    },
    /// A cache's writer went away before its first full list.
    #[error("the {cache} cache never filled: its watch stopped")]
    CacheClosed { cache: &'static str },
}

/// Waits for a cache's first full list (`ready`, a store's `wait_until_ready`), at most `limit`.
///
/// # Errors
/// `LeadError::CacheTimedOut` when `limit` passes first, `LeadError::CacheClosed` when `ready`
/// fails.
pub async fn wait_for_cache<E>(
    cache: &'static str,
    ready: impl std::future::Future<Output = Result<(), E>>,
    limit: std::time::Duration,
) -> Result<(), LeadError> {
    match tokio::time::timeout(limit, ready).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(LeadError::CacheClosed { cache }),
        Err(_) => Err(LeadError::CacheTimedOut {
            cache,
            after: limit,
        }),
    }
}

/// Runs a leader's `work` while `hold` (`Elector::hold`) keeps the Lease renewed; whichever ends
/// first decides. `hold` is polled from the start, so the Lease is renewed while `work` still waits
/// for its caches (ADR-0011 decision 3, ADR-0037).
///
/// # Errors
/// `LeadError::Lost` with `hold`'s reason when the Lease is lost first, or `work`'s own error.
pub async fn while_holding<T>(
    hold: impl std::future::Future<Output = String>,
    work: impl std::future::Future<Output = Result<T, LeadError>>,
) -> Result<T, LeadError> {
    tokio::select! {
        out = work => out,
        reason = hold => Err(LeadError::Lost(reason)),
    }
}

/// What a Lease says, as `decide` needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub holder: Option<String>,
    pub renewed: Option<Timestamp>,
    /// As written, unbounded: `decide` bounds it ([`effective_duration`]).
    pub duration: SignedDuration,
    /// When this replica first saw the Lease as it is now (same `resourceVersion`). It stands in
    /// for a renew time too far in the future to be believed. `None` when nobody watched it change,
    /// and then such a renew time counts as no renewal at all.
    pub first_seen: Option<Timestamp>,
}

/// Why a Lease's own fields are not taken as written (ADR-0050).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseProblem {
    /// A duration under a second or over [`MAX_LEASE_SECONDS`]: counted as [`LEASE_SECONDS`].
    Duration(SignedDuration),
    /// A renew time more than [`MAX_RENEW_AHEAD`] ahead of this replica's clock: counted as the
    /// moment this replica first saw the Lease.
    RenewedAhead(Timestamp),
}

impl std::fmt::Display for LeaseProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeaseProblem::Duration(d) => write!(
                f,
                "lease duration {d} is outside 1s..={MAX_LEASE_SECONDS}s; counted as {LEASE_SECONDS}s"
            ),
            LeaseProblem::RenewedAhead(t) => write!(
                f,
                "renew time {t} is more than {MAX_RENEW_AHEAD} ahead of this replica's clock; \
                 counted from when this replica first saw it"
            ),
        }
    }
}

/// The Lease's duration if it is within 1 second and [`MAX_LEASE_SECONDS`], otherwise ours.
pub fn effective_duration(written: SignedDuration) -> SignedDuration {
    let ours = SignedDuration::from_secs(LEASE_SECONDS);
    let max = SignedDuration::from_secs(MAX_LEASE_SECONDS);
    if written < SignedDuration::from_secs(1) || written > max {
        return ours;
    }
    written
}

/// The renew time `decide` believes: the written one, unless it is more than [`MAX_RENEW_AHEAD`]
/// ahead of `now`, and then `first_seen`.
fn effective_renewal(h: &Held, now: Timestamp) -> Option<Timestamp> {
    let written = h.renewed?;
    let latest = now.checked_add(MAX_RENEW_AHEAD).unwrap_or(now);
    if written <= latest {
        return Some(written);
    }
    h.first_seen
}

/// What in `h` is not taken as written at `now`, if anything; the first problem found.
pub fn lease_problem(h: &Held, now: Timestamp) -> Option<LeaseProblem> {
    if effective_duration(h.duration) != h.duration {
        return Some(LeaseProblem::Duration(h.duration));
    }
    let renewed = h.renewed?;
    let latest = now.checked_add(MAX_RENEW_AHEAD).unwrap_or(now);
    (renewed > latest).then_some(LeaseProblem::RenewedAhead(renewed))
}

/// What a replica does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// There is no Lease: create it, holding it.
    Create,
    /// This replica holds it: renew.
    Renew,
    /// Nobody holds it, or the holder let it expire: take it over.
    TakeOver,
    /// Another replica holds a live Lease.
    Wait { holder: String },
}

/// The next step for replica `me`, given the current Lease (None when there is none).
pub fn decide(current: Option<&Held>, me: &str, now: Timestamp) -> Step {
    let Some(h) = current else {
        return Step::Create;
    };
    match h.holder.as_deref() {
        Some(holder) if holder == me => Step::Renew,
        Some(holder) if !holder.is_empty() => {
            // A Lease with no renew time has never been renewed: treat it as expired. No field is
            // taken past its bound, and an end past the last representable time is no end: the
            // Lease is taken over rather than waited on forever (ADR-0050).
            let live = effective_renewal(h, now)
                .and_then(|r| r.checked_add(effective_duration(h.duration)).ok())
                .is_some_and(|end| now < end);
            if live {
                Step::Wait {
                    holder: holder.to_string(),
                }
            } else {
                Step::TakeOver
            }
        }
        _ => Step::TakeOver,
    }
}

/// The fields of `lease` that `decide` reads, as written; `first_seen` is the caller's to fill.
pub fn held(lease: &Lease) -> Held {
    let spec = lease.spec.clone().unwrap_or_default();
    Held {
        holder: spec.holder_identity,
        renewed: spec.renew_time.as_ref().map(|t| t.0),
        duration: spec
            .lease_duration_seconds
            .map_or(SignedDuration::from_secs(LEASE_SECONDS), |s| {
                SignedDuration::from_secs(i64::from(s))
            }),
        first_seen: None,
    }
}

/// Keeps a Lease renewed with `renew`, one round every [`RENEW_EVERY`], from `since`: when the
/// renewal that won the Lease was sent. Returns the reason once the Lease is lost, after clearing
/// `leading` (ADR-0011, decision 4).
///
/// Each round is bounded by what is left of [`RENEW_DEADLINE`] since the last renewal that
/// succeeded, counted from when it was sent: a renewal that does not answer in time loses the
/// Lease, before a follower can take it over (ADR-0050).
pub async fn keep_renewed<F, Fut, E>(
    leading: &AtomicBool,
    since: tokio::time::Instant,
    mut renew: F,
) -> String
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, E>>,
    E: std::fmt::Display,
{
    let mut last = since;
    loop {
        tokio::time::sleep(RENEW_EVERY).await;
        let sent = tokio::time::Instant::now();
        let left = RENEW_DEADLINE.saturating_sub(sent.duration_since(last));
        match tokio::time::timeout(left, renew()).await {
            Ok(Ok(true)) => last = sent,
            Ok(Ok(false)) => {
                leading.store(false, Ordering::Release);
                return "another replica holds the Lease".to_string();
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "Lease renewal failed");
                if last.elapsed() >= RENEW_DEADLINE {
                    leading.store(false, Ordering::Release);
                    return format!("could not renew the Lease for {RENEW_DEADLINE:?}: {e}");
                }
            }
            Err(_) => {
                leading.store(false, Ordering::Release);
                return format!(
                    "a Lease renewal did not answer before the {RENEW_DEADLINE:?} deadline"
                );
            }
        }
    }
}

fn is_conflict(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 409)
}

/// The Lease as this replica last saw it: for `Held::first_seen`, and to log a change once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    resource_version: Option<String>,
    holder: Option<String>,
    problem: bool,
    at: Timestamp,
}

/// Contends for, holds and releases the Lease for one replica.
pub struct Elector {
    api: Api<Lease>,
    me: String,
    leading: Arc<AtomicBool>,
    seen: Mutex<Option<Seen>>,
}

impl Elector {
    /// An elector for replica `me` (its pod name) on the Lease in `namespace`.
    pub fn new(client: Client, namespace: &str, me: &str) -> Self {
        Elector {
            api: Api::namespaced(client, namespace),
            me: me.to_string(),
            leading: Arc::new(AtomicBool::new(false)),
            seen: Mutex::new(None),
        }
    }

    /// True while this replica holds the Lease. Shared with the reconcilers and the metrics.
    pub fn leading(&self) -> Arc<AtomicBool> {
        self.leading.clone()
    }

    /// Waits until this replica holds the Lease. Returns when the winning write was sent, which is
    /// the renew time it wrote: [`Elector::hold`] counts its deadline from there. Each attempt is
    /// bounded by [`RENEW_DEADLINE`] (ADR-0050).
    pub async fn acquire(&self) -> tokio::time::Instant {
        loop {
            let sent = tokio::time::Instant::now();
            match tokio::time::timeout(RENEW_DEADLINE, self.try_once()).await {
                Ok(Ok(true)) => {
                    self.leading.store(true, Ordering::Release);
                    tracing::info!(identity = %self.me, "acquired the Lease: leading");
                    return sent;
                }
                Ok(Ok(false)) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "Lease check failed"),
                Err(_) => tracing::warn!(
                    "Lease check did not answer within {RENEW_DEADLINE:?}; trying again"
                ),
            }
            tokio::time::sleep(RETRY_EVERY).await;
        }
    }

    /// Keeps the Lease renewed from `since` ([`Elector::acquire`]'s answer). Returns only when it
    /// is lost, with the reason; the caller then stops leading (ADR-0011, decision 4).
    pub async fn hold(&self, since: tokio::time::Instant) -> String {
        keep_renewed(&self.leading, since, || self.try_once()).await
    }

    /// Gives the Lease up, so a follower takes over at once. Best effort, bounded by
    /// [`RENEW_DEADLINE`]: on failure the Lease simply expires.
    pub async fn release(&self) {
        self.leading.store(false, Ordering::Release);
        if tokio::time::timeout(RENEW_DEADLINE, self.give_up())
            .await
            .is_err()
        {
            tracing::warn!("releasing the Lease did not answer in time; it will expire");
        }
    }

    async fn give_up(&self) {
        let Ok(Some(mut lease)) = self.api.get_opt(LEASE_NAME).await else {
            return;
        };
        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        if spec.holder_identity.as_deref() != Some(self.me.as_str()) {
            return;
        }
        spec.holder_identity = None;
        if let Err(e) = self
            .api
            .replace(LEASE_NAME, &PostParams::default(), &lease)
            .await
        {
            tracing::warn!(error = %e, "could not release the Lease; it will expire");
        } else {
            tracing::info!("released the Lease");
        }
    }

    /// The Lease as read at `now`, with `first_seen` filled in from what this replica saw before.
    /// Logs a change of holder once, and a Lease whose fields are not taken as written once, at
    /// `warn`, naming the holder (ADR-0050).
    fn observe(&self, lease: &Lease, now: Timestamp) -> Held {
        let mut h = held(lease);
        let problem = lease_problem(&h, now);
        let mut guard = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let previous = guard.take();
        let same = previous.as_ref().filter(|s| {
            s.resource_version == lease.metadata.resource_version && s.holder == h.holder
        });
        let at = same.map_or(now, |s| s.at);
        h.first_seen = Some(at);
        let holder_changed = previous.as_ref().is_none_or(|s| s.holder != h.holder);
        let was_mine = previous
            .as_ref()
            .is_some_and(|s| s.holder.as_deref() == Some(self.me.as_str()));
        let theirs = h
            .holder
            .as_deref()
            .filter(|x| !x.is_empty() && *x != self.me);
        if let Some(p) = &problem {
            if holder_changed || previous.as_ref().is_none_or(|s| !s.problem) {
                tracing::warn!(
                    holder = ?h.holder,
                    problem = %p,
                    "the Lease carries values notaio does not take as written"
                );
            }
        } else if let (true, Some(holder)) = (holder_changed, theirs) {
            if was_mine {
                tracing::warn!(holder, identity = %self.me, "the Lease this replica held is now held by another identity");
            } else {
                tracing::info!(holder, identity = %self.me, "the Lease is held by another identity");
            }
        }
        *guard = Some(Seen {
            resource_version: lease.metadata.resource_version.clone(),
            holder: h.holder.clone(),
            problem: problem.is_some(),
            at,
        });
        h
    }

    /// One round of `decide` and its write. True when this replica holds the Lease after it.
    async fn try_once(&self) -> Result<bool, kube::Error> {
        let now = Timestamp::now();
        let current = self.api.get_opt(LEASE_NAME).await?;
        let observed = current.as_ref().map(|l| self.observe(l, now));
        let step = decide(observed.as_ref(), &self.me, now);
        let stamp = Some(MicroTime(now));
        let result = match (step, current) {
            (Step::Wait { .. }, _) => return Ok(false),
            (Step::Create, _) => {
                let lease = Lease {
                    metadata: ObjectMeta {
                        name: Some(LEASE_NAME.to_string()),
                        ..Default::default()
                    },
                    spec: Some(LeaseSpec {
                        holder_identity: Some(self.me.clone()),
                        acquire_time: stamp.clone(),
                        renew_time: stamp,
                        lease_duration_seconds: Some(LEASE_SECONDS as i32),
                        lease_transitions: Some(0),
                        ..Default::default()
                    }),
                };
                self.api.create(&PostParams::default(), &lease).await
            }
            (Step::Renew, Some(mut lease)) => {
                let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
                spec.renew_time = stamp;
                spec.lease_duration_seconds = Some(LEASE_SECONDS as i32);
                self.api
                    .replace(LEASE_NAME, &PostParams::default(), &lease)
                    .await
            }
            (Step::TakeOver, Some(mut lease)) => {
                let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
                if let Some(from) = spec.holder_identity.as_deref().filter(|h| !h.is_empty()) {
                    tracing::info!(from, identity = %self.me, "taking the Lease over");
                }
                spec.holder_identity = Some(self.me.clone());
                spec.acquire_time = stamp.clone();
                spec.renew_time = stamp;
                spec.lease_duration_seconds = Some(LEASE_SECONDS as i32);
                spec.lease_transitions =
                    Some(spec.lease_transitions.unwrap_or(0).saturating_add(1));
                self.api
                    .replace(LEASE_NAME, &PostParams::default(), &lease)
                    .await
            }
            // Renew or take over without a Lease cannot come out of `decide`.
            (_, None) => return Ok(false),
        };
        match result {
            Ok(_) => Ok(true),
            // Another replica wrote first: it won this round.
            Err(e) if is_conflict(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
#[path = "leader_tests.rs"]
mod tests;
