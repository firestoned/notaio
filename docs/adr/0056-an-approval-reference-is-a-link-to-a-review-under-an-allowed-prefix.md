# ADR-0056: An approval reference is a link to a review, under the prefixes the operator allows

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Erick Bourgeois
- **Amends:** [ADR-0007](0007-exposure-ceiling.md) decision 3 (the ceiling's Security approval
  carries a reference)
- **Related:** [ADR-0006](0006-notaio-lint-cli.md) (`notaio lint` runs the controller's checks);
  [ADR-0010](0010-health-metrics-and-events.md) (the controller's only listener);
  [ADR-0015](0015-signed-policy-delivery.md) (Security's signature on the ceilings); threat model
  knob register "approver per knob", T8.2

Implemented with this ADR: `crates/sandboxpolicy-core/src/lint.rs` (L048,
`approval_reference_problem`, `approval_prefix_problem`, `lint_approval_references`; L016 needs a
reference), `crates/sandboxpolicy-core/src/ceilings.rs` (`approval_reference_prefixes`),
`crates/sandboxpolicy-core/src/evaluate.rs`, `crates/notaio/src/guard.rs`, `crates/notaio/src/cli.rs`
(`NOTAIO_APPROVAL_REFERENCE_PREFIXES`, `notaio lint --approval-reference-prefix`). The CALM step is
deferred: notaio has no CALM model yet, and `docs/architecture.md` records the change.

## Context

A KnobGrant lists `approvals`, each a `role` and a `reference`, and the knob register names the
roles each knob needs (L013). An ExposureCeiling needs an approval from `Security` (L016). Both
are written by whoever writes the object. notaio checked:

- for a grant, that every required role appears with a reference that is not blank (L013);
- for a ceiling, that a `Security` approval appears, with any reference, an empty one included
  (L016).

Nothing checked what a reference is. `reference: ok` satisfied L013, and so would a link to an
unrelated change, or to another repository. An approval is the author's assertion that a review
took place, and the record of it should at least point somewhere a reviewer can follow.

Authenticating the approval itself (that the person who approved holds the role) needs the forge:
its API says who approved a pull request and whether they belong to the team the role maps to.
The controller cannot ask. Its network is the API server and OpenBao, its only listener is the
health and metrics one (ADR-0010), and adding a forge client would add a credential, an outbound
path and a dependency on a vendor's API to the component that signs policy. `notaio lint` runs
offline too, so the same rule holds in CI and in the controller (ADR-0006).

What notaio can check without the forge is the shape of the reference, and where it points.

## Decision

1. **L048: every approval reference is a link to a review.** On every approval of a KnobGrant and
   of an ExposureCeiling, whatever its role, the reference must be an `https://` URL that a
   reviewer can follow and that has one spelling:
   - at most 512 bytes, every byte from the URL character set (letters, digits and
     `-._~:/?#[]@!$&'()*+,;=`): no whitespace, no control character, no non-ASCII byte, no `%`
     escape, no backslash;
   - a host that is a lowercase name, never an IP literal or a wildcard, with no user
     information, and an optional port from 1 to 65535;
   - a path after the host that is not empty, with no empty, `.` or `..` segment.

   The `%` escape and the dot segments are refused so that a reference has one meaning under a
   prefix match (decision 2): `https://bar.foo.io/org/repo/../other/pull/1` starts with the
   prefix `https://bar.foo.io/org/repo/` and names another repository.
2. **The operator may name where approvals live.** `NOTAIO_APPROVAL_REFERENCE_PREFIXES` on the
   controller, and `--approval-reference-prefix` (repeatable) on `notaio lint`, list the prefixes
   a reference must start with, for example the pull request path of the policy repository. Each
   prefix is itself a reference under decision 1 and ends in `/`, so `https://bar.foo.io/org/`
   does not admit `https://bar.foo.io/org-other/`. A malformed prefix stops the controller at
   startup and `notaio lint` with an input error. Unset, any reference that passes decision 1 is
   accepted. A reference outside every prefix is L048.
3. **L016 needs a reference.** A ceiling's `Security` approval counts only with a reference that
   is not blank, as L013 already requires of a grant's approvals; L048 then checks its shape. The
   fail-open guard, independent of the evaluator, refuses to sign under a ceiling whose only
   `Security` approval has a blank reference.
4. **What stays an assertion.** notaio does not check that the reference names a review that
   exists, that it approved this change, or that its approver holds the role. A policy author can
   still cite any pull request under an allowed prefix. Those checks belong where the forge is
   reachable: the policy repository's CI, and its branch rules, which decide who may merge. For a
   ceiling, Security's own signature under signed delivery (ADR-0015) is the authenticated
   approval; the reference is its record.
5. **Severity and scope.** L048 is an error: a grant with it is `Rejected`, a policy whose ceiling
   has it publishes nothing, in the controller and in `notaio lint` alike. It is not a CRD
   validation: the reason must reach the author as a finding with a code, as every other rule does.

## Consequences

- A grant or ceiling whose reference is not a followable link stops applying on upgrade. The
  examples and guides already use pull request links; the upgrade note says to check with
  `notaio lint` first.
- With prefixes set, every reference points into one place an auditor can list (the pull requests
  of the policy repository), so the record of who approved what is checkable after the fact, by a
  person or by the policy repository's CI. Without them, it points somewhere followable.
- The rule never loosens L013 or L016: L013 still needs every required role with a reference, and
  L048 adds to it. A malformed reference on a role L013 does not require is refused too, so no
  approval in a signed object is free text.
- Nothing in the controller's network, RBAC or listener changes.
- A rule that the reference resolves to a merged, approved review in the forge remains outside
  notaio by design. A Security-signed grant, like a Security-signed ceiling, is the stronger
  answer for grants and would need its own ADR.
