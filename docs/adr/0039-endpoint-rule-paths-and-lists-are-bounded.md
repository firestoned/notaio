# ADR-0039: Endpoint rule paths and lists are bounded; coverage is matched in polynomial time

- **Status:** Accepted
- **Date:** 2026-12-21
- **Deciders:** Erick Bourgeois
- **Related:** Extends [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) (endpoint rules) and
  [ADR-0020](0020-sandbox-audience.md) (L028); mirrors mediatore's
  `EndpointRule::validate` (its ADR-0025). No threat model identifier: this is the availability
  of the policy pipeline.

## Context

L028 checks that every rule of a policy's audience grant is inside some rule of the audience's
definition. `glob_covers` in `crates/sandboxpolicy-core/src/audience.rs` decided that by
recursion: at each `**` it tried every split of the rest of the path. On a pattern with `k` `**`
segments and a path of `n` segments that is up to C(n + k, k) steps. Nothing bounded `k` or `n`:
`rule_problem` (L017) checked the shape of a path, not its size, and the CRDs had no `maxLength`
on a rule path and no `maxItems` on any list but `includes`.

The cost also grows with the lists. L028 compares each grant rule with each definition rule,
splitting both paths again for every pair, and neither list had a bound short of the API server's
object size limit. The other pairwise checks (a grant's endpoints against its definition's, a
definition's against the ceiling's, the policy's audiences against the ceiling's) have the same
shape.

The authors of these objects include teams: a team writes its own `SandboxAudience` and
`SandboxPolicy` (ADR-0020 decision 12). Every one of them is evaluated by the controller on every
refresh and by `notaio lint` in the policy repository's CI. The time one evaluation takes should be
bounded by a constant the project chose, not by what an author wrote.

mediatore already holds a rule's path to at most one `**` and 64 segments
(`EndpointRule::validate`, `MAX_PATH_SEGMENTS`), and matches a request in `O(pattern x path)`.
Its shadow-mode comparison of a definition with a grant uses the same backtracking `glob_covers`
notaio had.

## Decision

1. **A rule path is bounded, under L017.** `rule_problem` refuses a path of more than
   `MAX_RULE_PATH_BYTES` (1024) bytes, more than `MAX_RULE_PATH_SEGMENTS` (64) non-empty segments,
   or more than `MAX_RULE_DOUBLE_STARS` (1) `**` segment. 64 and 1 are mediatore's values, so a
   rule notaio signs is one its consumer accepts; 1024 bytes leaves room for 64 segments of a
   realistic length. The bound is part of "malformed" (L017, or L007 for a direct egress rule),
   not a new code: a consumer refuses such a rule as configuration, which is what L017 already
   means. A segment that merely contains `**` (`a**`) is a literal to the matcher and is not
   counted.

2. **Coverage is matched in `O(outer x inner)` time.** `glob_covers` keeps its semantics exactly
   (sound, not complete; a `*` or a literal never covers a `**`, a literal never covers a `*`)
   and computes them by dynamic programming over the two segment lists: one row per outer segment,
   taken from the last, each from the row below, a `**` in one pass from the end. A test compares
   it with the old recursion, kept in the test file as the oracle, on every pair of patterns up to
   four segments over `a`, `b`, `*`, `**`, and on 20,000 generated pairs.

3. **Every list an author writes is bounded, as `maxItems` and as L043.** In the CRDs, through
   schemars attributes on the Rust types, and again as lint rule L043 so `notaio lint` refuses
   first and the evaluator never iterates past a bound:

   | List | Bound |
   | --- | --- |
   | Rules: a policy grant's, an audience definition's, a direct egress entry's | 32 |
   | Endpoints: a policy grant's, an audience definition's, a ceiling audience's | 16 |
   | Scopes on a grant | 32 |
   | Fixed headers on an audience credential (`extraHeaders`) | 16 |
   | Audience grants on a policy | 32 |
   | Direct egress entries on a policy | 64 |
   | Tools on a policy | 64 |
   | Subject groups on a policy | 64 |
   | Approvals on a KnobGrant or an ExposureCeiling | 16 |
   | A ceiling's audiences, egress hosts and tools | five times the policy's (160, 320, 320) |

   The ceiling's lists are five times the policy's because a ceiling covers a composite's effective
   exposure: its own lists and up to `MAX_INCLUDES` (4) includes'. The trap catalogue's lists get
   the `maxItems` of the bounds L040 already enforces (64, 64, 32, 64). Status lists are written by
   the controller alone and stay unbounded: a bound there turns a long list into a failed status
   write. The bounds sit far above any policy written so far, and low enough that the worst L028 for one grant, 32 by 32 rules of 64 segments, is about four million
   cell updates.

4. **Each policy is bounded as written.** The evaluator checks L043 on the policy's own spec and on
   each include it names, prefixed `includes[<name>].`, before composing and before any check
   compares two lists; a finding stops evaluation with `Valid=False, InvalidPolicy`. Bounds are
   never checked on a composite's effective spec, which merges up to five policies' lists. A grant
   or ceiling list past its bound is refused by `lint_grant` and `lint_exposure` (L043) before any
   lookup into it, and `lint_grants` skips the rule comparison for a grant whose rules, or whose
   definition's, are past the bound, and leaves out a rule that fails L017 on either side (a
   malformed definition rule covers nothing, which fails closed).

5. **Definition rules are split once per grant**, not once per pair.

6. The canonical form of the bundle does not change. The bounds are new refusals on input; a bundle
   compiled from a policy inside them is byte for byte what it was.

The CALM step is deferred (the model is not bootstrapped); `docs/architecture.md` records the
change.

## Consequences

- An evaluation's cost is bounded by constants: no input an author can write makes the matcher
  exponential, and no list makes a pairwise check grow past the bounds above.
- A policy, audience, grant or ceiling past a bound that applied before this change is refused on
  the next evaluation: the API server refuses a new write past `maxItems`, and an object already
  stored keeps its last bundle until it expires and then publishes nothing until fixed. The
  examples in `examples/` are far inside every bound.
- A rule with two `**` was accepted by notaio and refused by mediatore's configuration check; it is
  now refused by both.
- The conformance kit's payload schemas, generated from the same types, now carry the `maxItems`
  and `maxLength` above. The bundle verifier does not enforce them: a consumer validating against
  the schema refuses what notaio no longer signs.
- Raising a bound is loosening a lint rule: `the_rule_path_and_list_bounds_are_the_adr_values`
  pins each value, and `crates/notaio/tests/crd_list_bounds.rs` fails when a list lands in a CRD
  without `maxItems`, unless it is a status list named there on purpose.
- mediatore's `claims/src/shadow.rs` carries the old backtracking `glob_covers`. Its inputs are
  signed bundles notaio now bounds, but the same rewrite belongs there.
