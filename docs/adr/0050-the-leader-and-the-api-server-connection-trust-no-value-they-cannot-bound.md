# ADR-0050: The leader and the API server connection trust no value they cannot bound

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0011](0011-leader-election.md) decisions 2 to 4 (how a Lease is read,
  how long a renewal may take, what is logged) and
  [ADR-0031](0031-post-quantum-key-exchange-for-the-controller.md) decision 1 (TLS 1.3 only, for
  every client); builds on [ADR-0037](0037-one-undecodable-object-never-stops-a-watch.md)
  (the leader renews while its caches fill). Threat model T8.2.

Implemented with this ADR: `crates/notaio/src/leader.rs` (`effective_duration`, `lease_problem`,
`keep_renewed`, `Elector::observe`), `crates/notaio/src/tls.rs` (`provider`, `check_api_server`),
`crates/notaio/src/main.rs` (the read timeout). The CALM step is deferred: notaio has no CALM
model yet, and `docs/architecture.md` records the change.

## Context

ADR-0011 made leader election a pure function of the Lease, the replica's identity and `now`, and
ADR-0037 made the leader renew while it waits for its caches. Three gaps were left in what the
elector believes and how long it waits:

- `decide` took the Lease's renew time and duration as written and added them. Anyone who can
  write the Lease can write the last representable renew time, or a duration of decades. The
  addition then either overflows, which panics every replica that reads it, or yields an end so
  far away that every replica waits on it. A write to the Lease already stops signing while it
  stands; it must not also take the controller down, or keep it parked after the writes stop.
- A renewal had no time bound of its own. The kube client sets no read timeout by default, so a
  request whose connection stalls is awaited for as long as the connection lives. The deadline
  check ran only after the request returned, so a leader could keep `leading` set well past the
  moment its Lease expired and a follower took over.
- A follower logged nothing about who held the Lease. A holder that is no replica of notaio left
  no trace beyond the absence of signing.

Separately, the controller's TLS stack (ADR-0031) restricted key exchange but not the protocol
version, so with the post-quantum requirement turned off, a connection to the API server could
settle on TLS 1.2. And a kubeconfig with `insecure-skip-tls-verify` was honoured silently, so the
controller would send its token to whatever answered at the API server's address.

## Decision

1. **A Lease's duration is bounded.** A duration under one second or above `MAX_LEASE_SECONDS`
   (ten times the controller's own 15 seconds) counts as 15 seconds. A Lease notaio writes always
   carries its own duration, so this changes nothing for a Lease notaio wrote.
2. **A Lease's renew time is bounded.** A renew time more than `MAX_RENEW_AHEAD` (one Lease
   duration of clock skew) ahead of the replica's clock is not believed: the replica counts the
   Lease from when it first saw it in that form (same `resourceVersion` and holder). A forged Lease
   that stops changing is therefore taken over after the normal duration. No arithmetic on Lease
   fields can panic: an end past the last representable time is treated as no end, and the Lease
   is taken over.
3. **Every Lease request is bounded in time.** The leader's renewal is bounded by what is left of
   `RENEW_DEADLINE` (10 seconds) since the last renewal that succeeded, counted from when that
   renewal was sent, which is the renew time it wrote. A renewal that has not answered by then
   loses the Lease, before a follower could take it over. The first renewal counts from when the
   winning write of `acquire` was sent. Each `acquire` attempt and the release on shutdown are
   bounded by the same 10 seconds.
4. **The kube client has a read timeout.** 300 seconds, above a watch's server-side timeout
   (290 seconds) and the watcher's own idle margin, so an idle watch is closed by the server or
   the watcher, never by this; the timer resets on each write, so time a pooled connection sat
   idle does not count. It bounds every other request a reconcile makes.
5. **Who holds the Lease is logged.** A replica logs a change of holder once: at `info` when it
   follows, at `warn` when the Lease it held is now held by another identity, naming that
   identity. A Lease whose fields are not taken as written (decisions 1 and 2) is logged at `warn`
   once, naming the holder and the field. A take-over logs the holder it replaced.
6. **TLS 1.3 only, for every client** (amends ADR-0031 decision 1). The crypto provider carries
   TLS 1.3 cipher suites only. rustls offers a protocol version only when the provider has a suite
   for it, so every client built from the process default speaks TLS 1.3 alone, the kube client
   included, with or without the post-quantum requirement.
7. **A client that does not check the API server's certificate is refused.** A kubeconfig with
   `insecure-skip-tls-verify` stops the controller at startup with an error naming the setting. A
   plain `http` API server URL (a local `kubectl proxy`) is allowed with a warning. In a cluster
   the controller uses its service account's CA and is not affected.

## Consequences

- A forged Lease costs one leader restart and about 15 seconds without signing, then a follower
  takes over; no replica panics and none waits on it for longer. A writer that keeps rewriting the
  Lease still holds signing off while it does, as before: the Lease is a write in the controller's
  own namespace, and RBAC and admission decide who can make it.
- A leader whose connection stalls stops leading by its deadline even if the request never
  returns, which keeps ADR-0011's no-overlap argument true on agreeing clocks.
- **Behaviour change:** running the controller outside a cluster with a kubeconfig that sets
  `insecure-skip-tls-verify` no longer works. Give the kubeconfig the cluster's CA.
- An API server that speaks only TLS 1.2 can no longer be reached. Every supported Kubernetes
  version speaks TLS 1.3.
- New unit tests: `leader_tests` (`a_lease_renewed_in_year_9999_does_not_panic`,
  `an_absurd_lease_duration_is_capped`, `hold_gives_up_when_a_renew_request_hangs` and others),
  `tls_tests` (`a_client_with_default_versions_refuses_a_tls12_server`,
  `insecure_skip_tls_verify_is_refused`). e2e: `e2e_leader::a_lease_with_values_out_of_range_is_taken_over`.
- **CALM step deferred:** `docs/architecture.md` records the change.
