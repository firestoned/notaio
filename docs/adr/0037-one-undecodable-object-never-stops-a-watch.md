# ADR-0037: One undecodable object never stops a watch; CRD integer and timestamp bounds

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Erick Bourgeois
- **Related:** [ADR-0010](0010-health-metrics-and-events.md) (readiness and metrics);
  [ADR-0011](0011-leader-election.md) decision 3 (the leader renews every 5 seconds);
  [ADR-0020](0020-sandbox-audience.md) (the audience cache both controllers read);
  [ADR-0006](0006-notaio-lint-cli.md) (`notaio lint` decodes with the same types, `I001`)

## Context

notaio decodes every object it watches into its Rust type, and the CRD schema the API server
validates against is generated from the same types by `crdgen`. The two disagreed in two places:

- **Unsigned integers.** schemars emits `format: uint32` (and `uint64`) with `minimum: 0` and no
  maximum. `crdgen` rewrites the format to `int64`, which the API server recognises, and added no
  maximum. The API server then admits `4294967296` in a `u32` field, which serde refuses.
- **Timestamps.** `jiff::Timestamp` fields are emitted as `format: date-time`. The API server's
  `date-time` accepts more than nine fractional digits, an offset hour above 23 (`+99:00`) and
  instants up to the end of year 9999. jiff refuses all three: it keeps nanoseconds, bounds offsets,
  and its range ends at `9999-12-30T22:00:00.999999999Z`.

The cost of one such object was out of all proportion to it. kube-runtime's watcher lists into
`ObjectList<K>`, whose items are a plain `Vec<K>`: one item that does not decode fails the whole
page, the watcher backs off and retries the same list forever, and nothing reaches the cache. Every
watch in notaio is cluster-wide. One undecodable SandboxPolicy stopped every policy from being
reconciled, so every bundle ran out at `notAfter`. One undecodable SandboxAudience kept the audience
cache empty, and the leader waited for that cache before it ever polled its Lease renewal, so it
stopped renewing, the other replica took over and parked the same way. One undecodable KnobGrant
kept `/readyz` at 503 on every replica. The warning logged named no object.

Both sides need fixing. Admission should refuse what the controller cannot decode, and the
controller should survive an object that is in the cluster anyway: one stored under an older CRD,
written by a status writer, or left by a schema change.

## Decision

1. **Every unsigned integer has a maximum.** When `crdgen` rewrites `uint32` to `int64` it adds
   `maximum: 4294967295` (`u32::MAX`). When it rewrites `uint64` it adds
   `maximum: 9223372036854774784`, the largest `f64` at or below `i64::MAX`: a CRD's `maximum` is a
   float64, `i64::MAX` itself rounds up to 2^63, and the API server stores integers as int64.
   `uint8` and `uint16` already carry their maximum from schemars. A unit test walks every
   generated CRD and fails on a non-negative integer without a maximum.

2. **Every timestamp has a pattern jiff accepts.** `crdgen` adds a `pattern` to every
   `format: date-time` schema: RFC 3339 with a year from `0000` to `9998`, an upper case `T`, one to
   nine fractional digits, and `Z` or an offset from `-23:59` to `+23:59`. That covers KnobGrant
   `spec.expiresAt` and every timestamp in a status (`lastTransitionTime`, `bundleNotAfter`,
   `nextGrantExpiry`), because a status writer can put a value in a watched object too. The year
   stops at 9998 so that no offset can carry an instant past jiff's range. The rule lives in
   `crdgen`, next to the format rewrite, rather than as an attribute on each field, so a timestamp
   field added later gets it without anyone remembering to. A pattern rather than a CEL rule: it
   costs nothing against the CEL budget and the API server names the field it refuses. Unit tests
   check that every string the pattern accepts parses with jiff, that each form jiff refuses does
   not match, and that what the controller itself writes does match.

3. **Watches decode one object at a time.** Every watch (policies, profiles, grants, exposure
   ceilings, audiences, the trap catalogue, and the listener's caches) lists and watches
   `DynamicObject`, whose items always decode, and converts each object to its type on its own.
   An object that does not convert is skipped: logged at warning with its kind, namespace, name and
   the decode error, and counted in `notaio_undecodable_objects_total{kind}`. Every other object
   keeps flowing. When an object already in a cache stops decoding, its cached copy is removed, as
   for a delete, so the controller never keeps acting on content the API server no longer holds: a
   policy in that state is not reconciled and its last bundle runs out at `notAfter`, as any
   unreconciled policy's does.

   The converted streams reach the controllers through `Controller::for_stream` and
   `Controller::watches_stream`. Those need kube's `unstable-runtime` feature, which is the cost of
   this choice. Two alternatives were weighed and refused. A wrapper type with a lenient
   `Deserialize` would change the type every reconciler, mapper and store sees. A client layer that
   rewrites list and watch bodies before kube decodes them would tie the HTTP layer to the types and
   hide the decision where no reader looks. The stream API is kube's documented way to hand a
   controller a stream of its own; if a kube release changes it, the build fails, not the
   controller.

4. **The Lease is renewed while the caches fill, and the wait is bounded.** The leader polls
   `hold()` from the moment it acquires the Lease, concurrently with the wait for the audience cache
   and then with the controllers. The wait is bounded by `CACHE_FILL_TIMEOUT` (120 seconds). When it
   runs out, the leader releases the Lease and exits with a named error, so the pod restarts and the
   other replica can try. ADR-0011 decision 3 is unchanged; this makes it hold during start-up too.

The CALM step is deferred (the model is not bootstrapped); `docs/architecture.md` records the change.

## Consequences

- Admission refuses what it admitted before: an unsigned integer above its type's maximum, a
  timestamp with more than nine fractional digits, an offset hour above 23, a lower case `t` or `z`,
  or a year of 9999. None of these could be decoded by the controller, so no object that worked
  stops working. An object stored with such a value can still be updated in its other fields where
  the API server ratchets validation (on by default since Kubernetes 1.30); changing the field
  itself needs a valid value.
- An object that does not decode gets no status and no Event: the controller never sees it as its
  type. The warning and the counter are the signal. The counter counts skips, once per watch that
  sees the object and again on every relist, so alert on its increase, not its value.
- Each watched event costs one more JSON round trip, from `DynamicObject` to the type.
- notaio depends on kube's unstable stream API. A kube upgrade that changes it is caught at compile
  time; the upgrade then adapts the call sites in `main.rs`.
- A leader whose audience cache cannot fill in 120 seconds restarts instead of waiting. With
  decision 3 that means the API server is unreachable or refusing the list, and a restart is the
  right answer to both.
