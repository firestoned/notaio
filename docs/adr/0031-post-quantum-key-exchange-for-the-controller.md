# ADR-0031: Post-quantum key exchange for every TLS connection the controller opens

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-12-04 (the startup probe retries while it cannot connect); 2026-12-05
  (post-quantum key exchange required by default, decision 3); 2026-12-26 (decision 1: TLS 1.3
  only for every client, and a client that does not check the API server's certificate is refused,
  [ADR-0050](0050-the-leader-and-the-api-server-connection-trust-no-value-they-cannot-bound.md))
- **Related:** Roadmap 06 (decision 5); `.claude/rules/post-quantum-cryptography.md`; ADR-0004
  (notaio's TLS 1.3 connection to OpenBao), ADR-0010 (the controller's only listener, plain HTTP),
  ADR-0012 (image scanning). Threat model T8.2.

## Context

The controller opens two kinds of TLS connection: to OpenBao, to log in and request signatures
(`crates/notaio/src/openbao.rs`), and to the Kubernetes API server (through `kube`). Both use
rustls 0.23 with the `ring` crypto provider: `openbao.rs` builds its client with
`rustls::crypto::ring::default_provider()`, and `kube` 5.2 is built with its `ring` feature. The
`ring` provider offers X25519, P-256 and P-384 key exchange and no ML-KEM group. A recording of
today's traffic (the OpenBao login, its token, every API response) can be decrypted once a
quantum computer exists ("harvest now, decrypt later").

Facts checked 2026-12-03:

- rustls 0.23.48's `aws-lc-rs` provider implements `X25519MLKEM768`, and its
  `prefer-post-quantum` feature offers it first.
- `kube-client` 5.2 has an `aws-lc-rs` feature, the counterpart of the `ring` one it uses now.
- In a scratch copy, the switch builds on Linux, and `aws-lc-sys` 0.47 and `aws-lc-rs` 1.19 pass
  `deny.toml` (`licenses ok`). `aws-lc-sys` builds C.
- Servers: OpenBao 2.7 listeners accept `X25519MLKEM768` and can be made to require it
  (`tls_key_exchange_preferences`, openbao PR 3769). The Kubernetes API server negotiates it by
  default from Kubernetes 1.33, the first release built with Go 1.24.

## Decision

1. **One crypto provider for the controller, `aws-lc-rs`, with post-quantum key exchange
   preferred.** `rustls` takes `aws_lc_rs` and `prefer-post-quantum` in place of `ring`;
   `hyper-rustls` and `kube` take their `aws-lc-rs` features. The OpenBao client builds its
   config from the `aws-lc-rs` provider, TLS 1.3 only as before. The binary installs it as the
   process default before any client is built, so nothing falls back to another provider.
   *Amended 2026-12-26 (ADR-0050):* the provider carries TLS 1.3 cipher suites only, so every
   client built from it, the kube client included, speaks TLS 1.3 alone, with or without the
   post-quantum requirement.
2. **Preferred, not required, at first.** The client offers `X25519MLKEM768` first and still
   accepts a classical group, because the API server of a cluster older than 1.33, or an OpenBao
   older than 2.7, offers none. The negotiated group is logged at startup for each server.
3. **Required later, per server, by configuration.** `NOTAIO_TLS_REQUIRE_PQ` (default off): when
   set, the controller offers only post-quantum groups and fails to start if a server cannot
   negotiate one. Roadmap 06 turns it on by default once the supported OpenBao and Kubernetes
   versions all offer it.
   *Amended 2026-12-05: on by default.* Unset or empty, `NOTAIO_TLS_REQUIRE_PQ` is on;
   `false` or `0` allows the classical fallback of decision 2, and the controller then logs a
   `warn` at startup saying so.
4. **The bundle crate is untouched.** `sandboxpolicy-bundle` and `sandboxpolicy-types` have no TLS
   and no C (ADR-0014); `aws-lc-rs` is in the `notaio` binary only, and
   `make bundle-deps-check` keeps it so.
5. **The health and metrics listener stays plain HTTP** (ADR-0010). It is in-cluster, carries no
   secret and changes nothing; this ADR adds no TLS to it.

Implemented 2026-12-03 (`crates/notaio/src/tls.rs`; threat model pass done the same day). The
startup probe runs in the background with a five-second timeout and only logs.
Amended 2026-12-04: the probe retries a connection that is refused or times out, up to six
attempts over about 31 s, because a network plugin that enforces NetworkPolicy (kube-router) can
refuse a new pod's connections until it has synced the pod's rules, and the probe runs inside that
window. A failed handshake is not retried. Found on a k0s cluster, where every OpenBao probe was
refused at startup while signing, seconds later, went through.

Amended 2026-12-05: post-quantum key exchange is required by default (decision 3). Every
Kubernetes release still supported upstream (1.33 and later) is built with a Go that offers
`X25519MLKEM768` by default, as is OpenBao 2.7, and the test cluster has run with the requirement
on since 2026-12-04 with OpenBao 2.7 and its API server both negotiating it. A default that
prefers but accepts a classical group leaves the OpenBao login and token open to harvest now,
decrypt later wherever a server is silently downgraded; the post-quantum rule says a session must
not rest on a curve alone, and a verifier fails closed. The cost: a controller upgraded against
an API server older than 1.33, or an OpenBao older than 2.7, cannot reach it until the operator
sets `NOTAIO_TLS_REQUIRE_PQ=false` (the release notes and the install guide say so). The kind
clusters of the e2e suites move from Kubernetes 1.31 to 1.36 (kind 0.33.0), so every suite runs
with the default.

The CALM step is deferred: notaio has no CALM model yet, so `docs/architecture.md` takes the change
(ADD rule, step 2).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| Recorded controller traffic decrypted later by a quantum attacker | I | `X25519MLKEM768` negotiated where the server offers it (decision 1) |
| A flaw in ML-KEM | I | Hybrid group: X25519 must fall too |
| A classical-only server silently accepted | I | Refused by default (decision 3, amended 2026-12-05); with `NOTAIO_TLS_REQUIRE_PQ=false`, logged as a `warn` (decision 2) |
| A C provider widens the controller's attack surface | E | Confined to the binary (decision 4); the image is scanned (ADR-0012) |

## Consequences

- The controller image builds C (`aws-lc-sys`); the build needs a C compiler, which the build
  images already carry.
- One crypto provider instead of two in the binary.
- `make deny` keeps checking the new crates.

## Alternatives rejected

- **Keep `ring` and add a separate ML-KEM implementation.** rustls's `ring` provider has no
  hybrid group; plugging one in means maintaining a key exchange of our own.
- **Require post-quantum key exchange now.** Clusters before Kubernetes 1.33 and OpenBao before
  2.7 would stop the controller at startup.
