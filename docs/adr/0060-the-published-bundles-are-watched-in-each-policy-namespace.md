# ADR-0060: The published bundles are watched, in each policy namespace

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0051](0051-published-objects-are-checked-every-minute-and-the-alert-rules-ship.md)
  decision 1 (the per-namespace Role); builds on [ADR-0003](0003-bundle-distribution.md) (the
  ConfigMap is the transport). Threat model T5.4, T8.2.

Implemented with this ADR: `crates/notaio/src/bundle_watch.rs`, `reconcile.rs`, `audience.rs` and
`main.rs` (its use), `deploy/policy-namespace/notaio-bundles.yaml` (the Role) and the `rbac` and
`bundle` e2e suites. The CALM step is deferred: notaio has no CALM model yet, and
`docs/architecture.md` records the change.

## Context

ADR-0051 checks every published object once a minute, with the `get` a reconcile already makes. A
deleted bundle ConfigMap is therefore missing for up to a minute, and a consumer that looks it up in
that minute refuses. ADR-0051 named the alternative, a watch on the published objects, and left it
for its own decision because it widens the controller's RBAC. This is that decision: the outage is
worth closing, and the widening can be kept to the namespaces that opted in.

## Decision

1. **`list` and `watch` on ConfigMaps, in the per-namespace `notaio-bundles` Role only.** Never in
   the ClusterRole: a namespace without the Role stays out of the controller's reach. RBAC cannot
   narrow either verb to a label or a name pattern, so in a policy namespace the controller could
   now list every ConfigMap; it could already `get` any one it could name. `delete` and `update`
   stay out, and so does every Secret: the trap catalogue's Secret keeps the minute check.
2. **One watch per namespace, metadata only, limited to notaio's label.** The first reconcile that
   publishes in a namespace starts it, on the leader. The bundle itself is never read through it.
3. **An event only wakes a reconcile.** A change or deletion of a ConfigMap that notaio published
   runs the reconcile of its policy or audience, which decides as before (ADR-0051, decision 2) and
   trusts nothing it found. An object notaio did not publish wakes nothing, whatever its labels.
4. **Wakes are paced.** A wake comes 2 seconds after the event, so notaio's own write has its
   status recorded by then and is not published twice, and at least 10 seconds after the previous
   wake of the same object. Whoever edits a bundle in a loop causes at most six signatures a
   minute for it.
5. **The minute check stays.** It covers what a watch misses: an event lost while the watch was
   down, and a namespace whose Role predates this ADR. There the API server refuses the watch;
   the controller logs that once at `warn`, retries with backoff, and picks the Role up when it is
   applied. Nothing else depends on the watch.

## Consequences

- A deleted bundle ConfigMap is back in seconds instead of up to a minute, still logged, counted in
  `notaio_bundles_republished_total{kind}` and alerted on.
- **Upgrade:** apply the new `notaio-bundles` Role in every policy namespace. Not required: without
  it, everything works as in v0.17.0. A GitOps applier that applies the Role must hold `list` and
  `watch` on ConfigMaps itself, since RBAC grants only what the granter holds.
- A compromised controller can enumerate the ConfigMaps of a policy namespace. A policy namespace
  should hold no ConfigMap that is a secret; that was already the advice, and is now the reason.
- One long-lived watch per policy namespace, and one extra reconcile, with no write, after each
  publication.
