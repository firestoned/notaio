# ADR-0042: Read access is bounded to GET and HEAD, and the ceiling sees the methods

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Erick Bourgeois
- **Related:** Amends [ADR-0007](0007-exposure-ceiling.md) (decision 2: what a ceiling's `access`
  bounds); extends [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) (endpoint rules) and
  [ADR-0020](0020-sandbox-audience.md) (an empty grant `rules` is the definition's); threat model
  K5.2 (token scope, R0 read only), objective O3 (maximum exposure is computable)

## Context

An audience grant has an `access` of `Read` or `Write` and a list of `rules`, each a method and a
path the broker's proxy admits at the grant's endpoints. An empty `rules` means every method and
path, or, once audience definitions are configured, every rule of the definition (ADR-0020).

`access` was checked in three places, and only as a label: L006 refuses `Write` unless K5.2 is at
R1 or above, the exfiltration triangle counts a `Write` grant as an outbound channel, and the
ceiling check (L014) refuses an exposed `Write` under an approved `Read`. None of them looked at the
rules. A grant written `access: Read` with `DELETE /**` passed all three, on a profile whose K5.2 is
R0 ("read only"), under a ceiling Security approved as `Read`, and was signed. The consumer does
not read `access` either: it admits what the rules say. So `Read` bounded nothing a sandbox could
do, and `status.maxExposure` did not show the methods, so the approvers could not see it.

Which methods are reads: RFC 9110 calls GET, HEAD, OPTIONS and TRACE safe. GET and HEAD read a
resource. OPTIONS reads nothing an agent needs (it is a browser's preflight) and its handling is
the least uniform of the four across servers. TRACE echoes the request back, and the request the
upstream sees carries the credential the proxy injected: a sandbox that may send TRACE can read
its own audience's token. The registry rule (L037, ADR-0022) already allows GET and HEAD only.

One protocol reads over `POST`: git's smart HTTP fetch is `GET .../info/refs?service=git-upload-pack`
and then `POST .../git-upload-pack`, whose body is the fetch negotiation (the objects wanted and
had) and whose response is a pack. It writes nothing to the repository; a push goes to
`git-receive-pack`. Agents that clone or fetch repositories read-only need it, and refusing it
would push those grants to `Write`, which opens every method on their paths, the opposite of the
goal.

## Decision

1. **A new lint rule, L044: a grant with `access: Read` carries only rules that read.** A rule
   reads when its method is `GET` or `HEAD`, or when it is a git fetch: `POST` on a path whose last
   segment is exactly `git-upload-pack` (`is_read_rule`). The segment is compared literally, so a
   glob in it (`git-upload-pack*`, `*`, `**`) is not a fetch, and `git-receive-pack` is not either.
   Any other rule, `*` included, is refused. Methods compare without regard to case, as the
   consumer's matcher does.
2. **An empty `rules` on a `Read` grant is allowed only when it resolves to read rules.** With
   audience definitions configured, the grant's definition must list rules, every one a read
   under decision 1; a definition with no rules means every method and is refused. Without definitions an
   empty `rules` means every method and path, and is refused: a `Read` grant lists its rules. An
   unresolved definition is L027's and not repeated.
3. **Checked in `evaluate`,** so the controller and `notaio lint` refuse it with the same code,
   and an include's grant is attributed to the include, as the other policy findings are.
4. **The exposure carries the methods (ADR-0007, amended).** `status.maxExposure.audiences[]`
   gains `methods` and `readOnly`: the distinct methods the sandbox may call at that audience, upper case and
   sorted, taken from the grant's rules or, for an empty `rules`, from the definition's, and `*`
   when that is every method, and whether every one of those rules reads. The ceiling check reads
   both: an audience the ceiling approves as `Read` may expose `GET` and `HEAD`, and `POST` only
   when `readOnly` is true, or L014. This is the ceiling's own leg, independent of
   L044, so a `Read` approval bounds methods even if the grant rule is changed later.
5. **`Write` is unchanged.** A `Write` grant may carry any method its definition and ceiling allow;
   `Read` is what gets a meaning here.

## Consequences

- **Breaking for policies that relied on the label.** A `Read` grant with a write method, or with
  no rules, publishes nothing new after the upgrade (`Valid=False`, L044) until it lists `GET` and
  `HEAD` rules or becomes `Write` (which needs K5.2 at R1 and a `Write` ceiling). Run
  `notaio lint` from this release over a policy repository before upgrading the controller.
  Consumers keep the last good bundle until it expires.
- The git fetch is the only read sent as `POST`. Other protocols that read over `POST` (a GraphQL
  query, a search API) stay `Write`: their body decides what they do, and a path cannot tell a
  query from a mutation. A further exception is a change to this rule with the threat model to
  point to, not an author's choice.
- A `Read` grant with the git fetch lets the sandbox send a request body to that path. The body is
  fetch negotiation, which a server answers with objects the token can already read; it is not a
  write channel to the repository. It is an outbound channel of bounded shape to the same host,
  as every `GET` with a query string already is.
- The consumer still does not enforce `access`; it enforces the signed rules. Since every `Read`
  grant notaio signs now carries read rules only, the rules are what bounds the methods, and a
  consumer that reads `access` would find it consistent with them.
- `status.maxExposure` changes shape (one more field). Readers that ignore unknown fields are not
  affected. The CRD is regenerated.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
