// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Watches that decode one object at a time (ADR-0037).
//!
//! kube's typed watcher decodes a whole list page into `Vec<K>`, so one object that does not decode
//! fails the page and the watch never fills. Here every watch lists and watches `DynamicObject`,
//! whose items always decode, and converts each object to its kind on its own. An object that does
//! not convert is skipped, logged with its kind, namespace and name, and counted in
//! `notaio_undecodable_objects_total{kind}`; the rest keep flowing.

use std::fmt;

use futures::{Stream, StreamExt};
use kube::api::{Api, ApiResource, DynamicObject, ListParams};
use kube::runtime::reflector::{ObjectRef, Store};
use kube::runtime::watcher::{self, watcher, Event};
use kube::{Client, Resource};
use serde::de::DeserializeOwned;

use crate::metrics::Counters;

/// An object that does not decode into its kind. The watch skips it and goes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undecodable {
    /// The kind it was decoded as, `SandboxPolicy` for example.
    pub kind: String,
    /// Its namespace; None for a cluster-scoped object.
    pub namespace: Option<String>,
    /// Its name.
    pub name: String,
    /// What serde refused.
    pub reason: String,
}

impl fmt::Display for Undecodable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.namespace {
            Some(ns) => write!(f, "{} {ns}/{}: {}", self.kind, self.name, self.reason),
            None => write!(f, "{} {}: {}", self.kind, self.name, self.reason),
        }
    }
}

impl std::error::Error for Undecodable {}

/// An `Api` over every `K` in the cluster, untyped, for [`watch`].
pub fn api_all<K>(client: Client) -> Api<DynamicObject>
where
    K: Resource<DynamicType = ()>,
{
    Api::all_with(client, &ApiResource::erase::<K>(&()))
}

/// An `Api` over the `K` in `namespace`, untyped, for [`watch`].
pub fn api_namespaced<K>(client: Client, namespace: &str) -> Api<DynamicObject>
where
    K: Resource<DynamicType = ()>,
{
    Api::namespaced_with(client, namespace, &ApiResource::erase::<K>(&()))
}

/// Decode one object into `K`.
///
/// # Errors
/// Returns [`Undecodable`], naming the object, when serde refuses it: a value out of range for
/// its field, a timestamp the parser refuses, a missing required field.
pub fn decode<K>(obj: DynamicObject) -> Result<K, Undecodable>
where
    K: Resource<DynamicType = ()> + DeserializeOwned,
{
    let namespace = obj.metadata.namespace.clone();
    let name = obj.metadata.name.clone().unwrap_or_default();
    obj.try_parse::<K>().map_err(|e| Undecodable {
        kind: K::kind(&()).into_owned(),
        namespace,
        name,
        reason: e.to_string(),
    })
}

/// The cached copy of `obj`, if `cache` has one.
fn cached<K>(cache: Option<&Store<K>>, obj: &DynamicObject) -> Option<K>
where
    K: Resource<DynamicType = ()> + Clone,
{
    let name = obj.metadata.name.as_deref()?;
    let mut key = ObjectRef::<K>::new(name);
    key.namespace = obj.metadata.namespace.clone();
    cache?.get(&key).map(|k| (*k).clone())
}

/// One watch event, decoded. Returns the event to pass on, if any, and the object that did not
/// decode, if any.
///
/// An undecodable object in the initial list is left out of it. An undecodable update to an object
/// `cache` holds becomes a delete of the cached copy, so nothing keeps acting on content the API
/// server no longer holds; one `cache` does not hold is dropped.
pub fn decode_event<K>(
    event: Event<DynamicObject>,
    cache: Option<&Store<K>>,
) -> (Option<Event<K>>, Option<Undecodable>)
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone,
{
    match event {
        Event::Init => (Some(Event::Init), None),
        Event::InitDone => (Some(Event::InitDone), None),
        Event::InitApply(obj) => match decode(obj) {
            Ok(k) => (Some(Event::InitApply(k)), None),
            Err(u) => (None, Some(u)),
        },
        Event::Apply(obj) => {
            let old = cached(cache, &obj);
            match decode(obj) {
                Ok(k) => (Some(Event::Apply(k)), None),
                Err(u) => (old.map(Event::Delete), Some(u)),
            }
        }
        Event::Delete(obj) => {
            let old = cached(cache, &obj);
            match decode(obj) {
                Ok(k) => (Some(Event::Delete(k)), None),
                Err(u) => (old.map(Event::Delete), Some(u)),
            }
        }
    }
}

/// Log and count an object that was skipped because it does not decode.
fn report(u: &Undecodable, counters: &Counters) {
    tracing::warn!(
        kind = %u.kind,
        namespace = u.namespace.as_deref().unwrap_or_default(),
        name = %u.name,
        reason = %u.reason,
        "skipped an object that does not decode: fix or delete it (ADR-0037)"
    );
    counters.undecodable(&u.kind);
}

/// Decode list items into `K` one at a time. An item that does not decode is left out, logged
/// and counted in `counters`; the others are returned in order.
pub fn decode_items<K>(items: Vec<DynamicObject>, counters: &Counters) -> Vec<K>
where
    K: Resource<DynamicType = ()> + DeserializeOwned,
{
    items
        .into_iter()
        .filter_map(|obj| match decode(obj) {
            Ok(k) => Some(k),
            Err(u) => {
                report(&u, counters);
                None
            }
        })
        .collect()
}

/// List every `K` `api` sees, decoding one object at a time (see [`decode_items`]). For the
/// reconcilers' own reads, so one undecodable object in a namespace does not stop every reconcile
/// there.
///
/// # Errors
/// The API server's error when the list itself fails.
pub async fn list<K>(api: &Api<DynamicObject>, counters: &Counters) -> Result<Vec<K>, kube::Error>
where
    K: Resource<DynamicType = ()> + DeserializeOwned,
{
    let page = api.list(&ListParams::default()).await?;
    Ok(decode_items(page.items, counters))
}

/// Decode a stream of untyped watch events into `K`, one object at a time (see [`decode_event`]).
/// A skipped object is logged at warning and counted in `counters`. Watch errors pass through.
pub fn decode_events<K, S>(
    events: S,
    cache: Option<Store<K>>,
    counters: Counters,
) -> impl Stream<Item = Result<Event<K>, watcher::Error>> + Send
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + Send + Sync + 'static,
    S: Stream<Item = Result<Event<DynamicObject>, watcher::Error>> + Send,
{
    events.filter_map(move |res| {
        let out = match res {
            Err(e) => Some(Err(e)),
            Ok(event) => {
                let (event, skipped) = decode_event(event, cache.as_ref());
                if let Some(u) = skipped {
                    report(&u, &counters);
                }
                event.map(Ok)
            }
        };
        futures::future::ready(out)
    })
}

/// A watch on `api` that yields `K`, decoding one object at a time. Pass the store this watch
/// fills as `cache`, so an object that stops decoding leaves it; pass None for a watch that only
/// triggers reconciles.
pub fn watch<K>(
    api: Api<DynamicObject>,
    config: watcher::Config,
    cache: Option<Store<K>>,
    counters: Counters,
) -> impl Stream<Item = Result<Event<K>, watcher::Error>> + Send
where
    K: Resource<DynamicType = ()> + DeserializeOwned + Clone + Send + Sync + 'static,
{
    decode_events(watcher(api, config), cache, counters)
}

#[cfg(test)]
#[path = "decode_tests.rs"]
mod tests;
