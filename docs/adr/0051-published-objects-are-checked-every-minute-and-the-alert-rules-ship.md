# ADR-0051: Published objects are checked every minute, and the alert rules ship

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-29 by [ADR-0060](0060-the-published-bundles-are-watched-in-each-policy-namespace.md) (Decision 1: ConfigMaps are also watched; the check stays)
- **Related:** Amends [ADR-0010](0010-health-metrics-and-events.md) decision 4 (metrics); builds
  on [ADR-0018](0018-tightening-latency.md) (an unchanged bundle is still re-signed at half its
  lifetime) and
  [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)
  (every reconcile reads the published object); uses [ADR-0003](0003-bundle-distribution.md) (the published object is the transport)
  and [ADR-0004](0004-signing-key-custody.md) (the development signer). Threat model T5.4, T8.2.

Implemented with this ADR: `crates/notaio/src/refresh.rs` (`needs_republish`,
`PUBLISHED_CHECK_EVERY`), `crates/notaio/src/reconcile.rs`, `audience.rs` and `traps.rs` (the
check), `crates/notaio/src/metrics.rs` (the new series), `deploy/monitoring/notaio-alerts.yaml`
and `crates/notaio/tests/monitoring.rs`. The CALM step is deferred: notaio has no CALM model yet,
and `docs/architecture.md` records the change.

## Context

The controller publishes each bundle as an object consumers read: a ConfigMap for a policy or an
audience, a Secret for the trap catalogue. It does not watch those objects. An unchanged object is
reconciled again when its bundle turns stale, half a lifetime after it was signed (ADR-0018), so a
bundle object deleted or edited in between stays gone until then: with the longest lifetime, half a
day. Meanwhile the expiry gauges, computed from status, report the bundle as healthy.

The metrics left other gaps. Only policies had an expiry gauge; an audience or trap catalogue
bundle could run out unseen. `notaio_signing_failures_total` did not say which kind failed. The
development signer, for local experiments only, announced itself in one `info` line at startup.
And the alert rules were a block of YAML in the observability guide, not something an operator
could apply, or a test could check against the metrics.

## Decision

1. **A published object is checked at least once a minute.** An unchanged object whose bundle is
   published is requeued after at most `PUBLISHED_CHECK_EVERY` (60 seconds), still sooner when it
   turns stale. Every reconcile already reads the published object by name (ADR-0038), so this adds
   reads, no new verb: the per-namespace Role keeps `get`, `create` and `patch` on ConfigMaps. A
   watch on the published objects would need `list` and `watch` there; that is not taken.
2. **A missing or changed object is written again.** When status records a published version and
   the object is gone, has no bundle, or carries a version or digest annotation other than status
   holds, the reconcile signs and writes it again (`needs_republish`), at the version the
   evaluator chooses as for any refresh. Nothing found in the object is trusted: it only decides
   whether to write. A foreign object of the bundle's name is still never written (ADR-0003). It
   is logged at `warn` and counted in `notaio_bundles_republished_total{kind}`.
3. **Expiry gauges for every published kind.**
   `notaio_audience_bundle_expires_in_seconds{namespace,audience}` and
   `notaio_trap_catalogue_bundle_expires_in_seconds{namespace,catalogue}`, from the listener's own
   caches, like the policy gauge. The trap catalogue gets a cache of its one named object, so every
   replica reports it.
4. **Signing failures by kind.** `notaio_signing_failures_total{kind}`, every kind present from 0.
   A query that sums it (the dashboard's) is unchanged.
5. **The signer is a series.** `notaio_signer_configured{kind}` is 1 for the configured kind
   (`openbao`, `development`, `none`) and 0 for the others. A development signer also logs a
   `warn` line at startup, not `info`.
6. **The alert rules ship.** `deploy/monitoring/notaio-alerts.yaml` is a Prometheus Operator
   `PrometheusRule` with the rules the guide recommended and alerts for the new series. It is
   optional and kept out of the install manifest and of the dashboard's kustomization, so a cluster
   without the operator installs notaio unchanged. `crates/notaio/tests/monitoring.rs` parses it in
   `make test` and fails when a rule reads a metric the controller does not serve, or when a
   must-alert series has no rule. The guide includes the file instead of copying it.

## Consequences

- A deleted or edited bundle object is back within about a minute, and an alert says it happened.
- **Load:** each published object costs one reconcile a minute while nothing changes: for a policy,
  a `get` of its profile, ceiling and ConfigMap and a `list` of its namespace's grants and
  policies, no write. For a few hundred policies that is a few requests a second. If that becomes
  a problem, a label-selected watch on the published objects, with `list` and `watch` added to the
  per-namespace Role, replaces it; that is an RBAC change and needs its own decision.
- The expiry gauges still read status. With the check above, status and the published object
  agree within a minute, so the gauge can be wrong for at most that long.
- **Metric change:** `notaio_signing_failures_total` gains the `kind` label. A query that matched
  the bare series without aggregating sees three series instead of one.
- **CALM step deferred:** `docs/architecture.md` records the change.
