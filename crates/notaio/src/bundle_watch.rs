// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Watches the ConfigMaps notaio published, so one deleted or edited under it is written again in
//! seconds rather than at the minute check (ADR-0060, on top of ADR-0051).
//!
//! One metadata-only watch per namespace, started by the first reconcile that publishes there and
//! limited to objects with notaio's label. An event only wakes the reconcile of the policy or
//! audience whose bundle the object is; nothing in the object is read as input. Only names a
//! reconcile registered wake anything, and each at most once per [`MIN_BETWEEN_WAKES`], so whoever
//! edits a bundle in a loop buys no more signatures than that. Where the namespace's Role lacks
//! `list` and `watch`, the watch is refused, that is logged once, and the minute check stands.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
use futures::StreamExt;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::core::PartialObjectMeta;
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher::{self, watcher, Event};
use kube::runtime::WatchStreamExt;
use kube::{Api, Client, ResourceExt};
use sandboxpolicy_api::{SandboxAudience, SandboxPolicy};
use tokio::time::Instant;

use crate::adopt::{MANAGED_BY, MANAGED_BY_LABEL};

/// How long after an event the reconcile runs. notaio's own write is an event too, and the status
/// that records it is written just after: waiting lets the controller's cache see that status, so
/// the reconcile finds nothing to do instead of publishing twice.
pub const SETTLE: Duration = Duration::from_secs(2);

/// The least time between two wakes of one object. Each wake may cost a signature and a write.
pub const MIN_BETWEEN_WAKES: Duration = Duration::from_secs(10);

/// Whose bundle a ConfigMap holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Policy,
    Audience,
}

/// The object a ConfigMap's event wakes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    owner: Owner,
    name: String,
}

#[derive(Debug)]
struct Entry {
    target: Target,
    /// A wake is scheduled: further events until then are part of it.
    pending: bool,
    last_wake: Option<Instant>,
}

/// A published ConfigMap: its namespace and name.
type Key = (String, String);

/// Which objects wake what, and when each may next. Decisions only, no I/O.
#[derive(Debug, Default)]
struct Pace {
    entries: BTreeMap<Key, Entry>,
}

impl Pace {
    /// `key` is published for `target`. An entry already there keeps its pace.
    fn register(&mut self, key: Key, target: Target) {
        self.entries.entry(key).or_insert(Entry {
            target,
            pending: false,
            last_wake: None,
        });
    }

    /// An event on `key` at `now`: when its owner is to be woken, or `None` when the object is not
    /// one notaio published or a wake is already scheduled.
    fn touched(&mut self, key: &Key, now: Instant) -> Option<Instant> {
        let entry = self.entries.get_mut(key)?;
        if entry.pending {
            return None;
        }
        entry.pending = true;
        let settled = now + SETTLE;
        Some(
            entry
                .last_wake
                .map_or(settled, |last| settled.max(last + MIN_BETWEEN_WAKES)),
        )
    }

    /// The scheduled wake of `key` is due: who to wake. Events from now on schedule another.
    fn woken(&mut self, key: &Key, now: Instant) -> Option<Target> {
        let entry = self.entries.get_mut(key)?;
        entry.pending = false;
        entry.last_wake = Some(now);
        Some(entry.target.clone())
    }
}

#[derive(Default)]
struct State {
    pace: Pace,
    /// The namespaces with a watch.
    namespaces: BTreeSet<String>,
}

struct Shared {
    state: Mutex<State>,
    policies: UnboundedSender<ObjectRef<SandboxPolicy>>,
    audiences: UnboundedSender<ObjectRef<SandboxAudience>>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // Nothing panics while holding it, and a pace is safe to use whatever happened.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Schedule the wake an event on `key` calls for, if any.
    fn touched(self: &Arc<Self>, key: Key) {
        let Some(due) = self.state().pace.touched(&key, Instant::now()) else {
            return;
        };
        let shared = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(due).await;
            shared.wake(&key);
        });
    }

    fn wake(&self, key: &Key) {
        let Some(target) = self.state().pace.woken(key, Instant::now()) else {
            return;
        };
        // A send fails only when the controller has stopped, and then there is nothing to wake.
        let _ = match target.owner {
            Owner::Policy => self
                .policies
                .unbounded_send(ObjectRef::new(&target.name).within(&key.0))
                .is_ok(),
            Owner::Audience => self
                .audiences
                .unbounded_send(ObjectRef::new(&target.name).within(&key.0))
                .is_ok(),
        };
    }
}

/// The reconciles to run because a published object changed, one stream for each controller.
pub struct Wakes {
    pub policies: UnboundedReceiver<ObjectRef<SandboxPolicy>>,
    pub audiences: UnboundedReceiver<ObjectRef<SandboxAudience>>,
}

/// The watches on what notaio published.
#[derive(Clone)]
pub struct BundleWatch {
    client: Client,
    shared: Arc<Shared>,
}

impl BundleWatch {
    pub fn new(client: Client) -> (Self, Wakes) {
        let (policies, policy_wakes) = unbounded();
        let (audiences, audience_wakes) = unbounded();
        let watch = Self {
            client,
            shared: Arc::new(Shared {
                state: Mutex::default(),
                policies,
                audiences,
            }),
        };
        let wakes = Wakes {
            policies: policy_wakes,
            audiences: audience_wakes,
        };
        (watch, wakes)
    }

    /// ConfigMap `configmap` in `namespace` is where the bundle of `owner` `name` is published:
    /// wake it when that object changes. The first call for a namespace starts its watch, which
    /// lives as long as the process.
    pub fn published(&self, namespace: &str, configmap: &str, owner: Owner, name: &str) {
        let target = Target {
            owner,
            name: name.to_string(),
        };
        let first = {
            let mut state = self.shared.state();
            state
                .pace
                .register((namespace.to_string(), configmap.to_string()), target);
            state.namespaces.insert(namespace.to_string())
        };
        if first {
            tokio::spawn(watch_namespace(
                self.client.clone(),
                namespace.to_string(),
                self.shared.clone(),
            ));
        }
    }
}

/// The name of the object an event reports changed or gone. The objects of a first list are not
/// changes: one lost while the watch was down is the minute check's to find.
fn changed<K: ResourceExt>(event: Event<K>) -> Option<String> {
    match event {
        Event::Apply(o) | Event::Delete(o) => Some(o.name_any()),
        Event::Init | Event::InitApply(_) | Event::InitDone => None,
    }
}

/// Watch notaio's ConfigMaps in one namespace for as long as the process runs. Errors are retried
/// with backoff, so a Role applied later is picked up; only the first of a run is a warning.
async fn watch_namespace(client: Client, namespace: String, shared: Arc<Shared>) {
    // Metadata only: the API server never sends the bundle itself.
    let api: Api<PartialObjectMeta<ConfigMap>> = Api::namespaced(client, &namespace);
    let config = watcher::Config::default().labels(&format!("{MANAGED_BY_LABEL}={MANAGED_BY}"));
    let mut events = watcher(api, config).default_backoff().boxed();
    let mut failing = false;
    while let Some(event) = events.next().await {
        match event {
            Ok(event) => {
                if failing && matches!(event, Event::InitDone) {
                    failing = false;
                    tracing::info!(namespace = %namespace, "watching the published bundles again");
                }
                if let Some(name) = changed(event) {
                    shared.touched((namespace.clone(), name));
                }
            }
            Err(e) if failing => {
                tracing::debug!(error = %e, namespace = %namespace, "published bundle watch error");
            }
            Err(e) => {
                failing = true;
                tracing::warn!(error = %e, namespace = %namespace, "cannot watch the published bundles: a deleted one is found by the check every minute instead. If this is a 403, the namespace's notaio-bundles Role lacks list and watch on configmaps (ADR-0060)");
            }
        }
    }
}

#[cfg(test)]
#[path = "bundle_watch_tests.rs"]
mod tests;
