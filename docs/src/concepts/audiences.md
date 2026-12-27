# SandboxAudience

A **SandboxAudience** is the definition of one audience: how the consumer obtains its credential,
where it places it, which endpoints it is bound to and the widest any grant of it may be. The other
two halves of an audience already live in notaio: the [ExposureCeiling](ceilings.md) says what
Security allows, and the [SandboxPolicy](policies.md) grants it to sandboxes. The definition sits
beside them, compiled and signed the same way.

Audience definitions are **off** until the controller's `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` is
set. While it is unset, notaio ignores `SandboxAudience` objects and checks policies exactly as
before.

## Platform and team audiences

The namespace decides, never a field:

| | Platform audience | Team audience |
| --- | --- | --- |
| Lives in | the platform audience namespace | any other namespace |
| Usable from | any namespace a signed grant reaches | its own namespace only |
| Granted by | any policy | a policy in its own namespace only (L027) |
| Backend | any: `sts`, `secret`, `delegated`, `entra-obo`, `none` | `secret` or `none` (L022) |
| Credential source | the platform's OpenBao, or a Secret in its namespace | a Secret in its own namespace, never OpenBao (L023) |
| Placement `proxy` | allowed | allowed, with a warning (L029) |

`secretRef` and `caRef` have no namespace field: a reference always resolves in the audience's own
namespace. notaio never reads the Secret; it signs the reference, and the consumer resolves it.

## What notaio checks

| Code | Rule |
| --- | --- |
| L017 | Each endpoint is an exact `host:port` with a lowercase name (no wildcard, no upper case, no trailing dot, no IP literal in any spelling), each rule a method and a path of at most one `**`, 64 segments and 1024 bytes |
| L043 | At most 16 endpoints, 32 rules and 16 `extraHeaders` |
| L022 | A team audience's backend is `secret` or `none` |
| L023 | A team audience never reads OpenBao |
| L024 | A team audience and a platform audience never share a name |
| L025 | Within what one namespace can see, an endpoint belongs to one audience |
| L026 | `header` and `extraHeaders` names are lowercase tokens and none of the reserved framing headers; `extraHeaders` values are printable ASCII with no line break |
| L037 | A registry audience (`role: registry`) lists its rules, and every one is `GET` or `HEAD` on a path under `/v2/` |
| L038 | `caSha256` is 64 lowercase hexadecimal characters and comes with a `caRef`; a `caRef` without it is a warning (it publishes, but no consumer routes it) |
| L039 | A registry audience is never marked `traps.body: skip` |
| L029 | A team audience in the proxy is a warning: its credential sits in the pool VM's memory |

And on every policy that grants an audience:

| Code | Rule |
| --- | --- |
| L027 | The audience has a definition the policy can see: a platform audience, or a team audience in the policy's own namespace |
| L028 | The grant's `endpoints` are a subset of the definition's (empty reaches nothing), its `rules` sit inside the definition's (empty means the definition's), its token lifetime is under `maxTtlSeconds` |
| L014 | The definition's endpoints and `maxTtlSeconds` are approved by the policy's ceiling, and so is a `traps.body: skip` mark, so an audience cannot open what Security did not approve |

**Collisions refuse the newcomer** (L024, L025). notaio reads each audience's standing from its
status: *new* (never published), *stable* (its published bundle is its current content) or
*changed* (published, then edited).

- A new audience always loses, and never refuses another. So a platform audience added later
  never breaks a team's working audience, and a refused audience left in place cannot block the
  next edit of the audience it collides with.
- A changed audience gives way to a stable one: an edit that moves an audience into a collision is
  refused, while its last bundle serves out its lifetime.
- Between two changed audiences, a platform audience is kept and the team audience refused; two of
  the same kind are both refused.

At least one side of every collision is refused, so two colliding definitions are never both
published. `notaio lint` sees no status, so in a pull request it reports every collision on both
sides.

`extraHeaders` values are published in the bundle as written. Never put a credential in one: that
is what `source` is for.

## A registry audience

An audience that is an image registry the sandbox's image is pulled from sets `role: registry`;
the default is `role: api`. The
marker is signed in the definition and the consumer serves the two apart: a registry is pulled
from, never called as an API. notaio signs and lints it (L037) and enforces nothing at pull time.
A team may define a registry audience. Granting one needs nothing new: L028 keeps the grant inside
the definition and L014 keeps the registry's hosts inside the ceiling.

```yaml
role: registry
rules:
  - { method: GET, path: /v2/** }
```

## A CA for a private PKI

An upstream whose certificate no public root vouches for names its CA with `caRef`: a key of a
ConfigMap in the audience's own namespace holding the PEM bundle. The reference is pinned by
`caSha256`, the SHA-256 of the exact bytes of that key's value,
so whoever may edit the
ConfigMap cannot choose the CA the credential is sent under. notaio never reads the ConfigMap: the
author computes the digest, notaio signs it beside the definition, and the consumer serves the CA
only when the bytes it reads match. Rotating the CA is an edit of the `SandboxAudience`, which
re-signs it at a new version. A `caRef` without `caSha256` is still published, with an L038
warning, but no consumer routes it: it is not attested. A malformed `caSha256`, or one without a
`caRef`, is an L038 error and is not published.

```sh
kubectl -n team-a get configmap internal-ca -o jsonpath='{.data.ca\.pem}' | sha256sum
```

```yaml
caRef:
  name: internal-ca
  key: ca.pem
caSha256: 3b7e72edbcf8ec2b7b3c2f1c4a0f4e3c1a1e6f2d9c8b7a6f5e4d3c2b1a0f9e8d
```

## Tripwire body checks on a model API

A consumer that lays tripwires (mediatore does) matches every request a sandbox sends for
bait values, the body included. A model API's requests carry the agent's own conversation, and an
honest agent that read a bait file and quotes it to its model would end its own run. Mark such an
audience so its bodies are not matched; headers, path and query still are:

```yaml
traps:
  body: skip        # match (the default) | skip
```

The mark widens what leaves the VM unchecked, so Security approves it: a policy that grants a
`skip` audience publishes only if its ceiling's entry for that audience says `traps: {body: skip}`
too (`L014`, see [ceilings](ceilings.md#tripwire-body-checks)). A registry audience carries no
conversation and may not skip (`L039`). notaio signs the mark beside the definition, as it signs
`caSha256`; adding or removing it re-signs the audience at a new version.

## Post-quantum key exchange to the upstream

By default the consumer offers the audience's endpoints the post-quantum hybrid key exchange
`X25519MLKEM768` first and the classical groups after it, so an upstream without ML-KEM still
gets a session. To refuse that fallback, so that nothing sent to this audience can be recorded now
and decrypted by a future quantum computer, mark the audience `hybrid-only`:

```yaml
keyExchange: hybrid-only    # hybrid-first (the default) | hybrid-only
```

An upstream that cannot negotiate `X25519MLKEM768` then fails the handshake. notaio signs the
setting inside the definition and never connects to the upstream itself. Any other value is
refused when the object is applied. The setting only narrows what the consumer accepts, so it
needs no ceiling approval. A `hybrid-only` audience is published under schema `audience-bundle/v3`
(below), which a consumer that does not know the setting refuses: the audience is unavailable there
until the consumer upgrades, and it is never reached with a classical handshake. Check which
connections your consumer can make `hybrid-only` before you set it: mediatore, for one, refuses it
on an audience whose credential is injected at the gateway.

## The signed audience bundle

Each valid `SandboxAudience` is compiled into its own DSSE envelope, payload type
`application/vnd.firestoned.sandboxaudience.bundle.v1+json`, schema
`sandbox.firestoned.io/audience-bundle/v1` (`v2` for a registry audience: the schema and the role must agree, so a consumer that predates `role` refuses it; `v3` for a `keyExchange: hybrid-only` audience of either role, so a consumer that predates the setting refuses it), signed with the policy bundles' key. A
`caSha256` and a `traps` mark are signed at the payload's top level, outside the content digest, so
a consumer that does not know them still verifies the bundle. Because DSSE signs
the payload type, a policy bundle never verifies as an audience bundle, nor the reverse. It is
published to the ConfigMap `<audience>-audience` in the audience's namespace, under
`audience.dsse.json`, with the same version and digest annotations as a policy bundle, and owned by
the `SandboxAudience`: deleting the audience deletes the bundle.

A finding publishes nothing new. The last valid bundle stays until its lifetime ends, as for a
policy. Consumers verify it with `verify_audience_bundle` and keep a version floor per audience
namespace and name with `floor::accept_audience`.

## Status

```sh
kubectl -n team-a get sandboxaudience artifactory
```

```text
NAME          BACKEND   PLACEMENT   VERSION   READY
artifactory   secret    gateway     3         True
```

`Valid` carries the findings with their codes, `Ready` says whether the bundle was published, and
`bundleVersion`, `bundleDigest` and `bundleNotAfter` describe what consumers hold, with
`bundleCaSha256` and `bundleTraps` when the bundle signs them.

## Next

- [Bring your own credential](../guides/bring-your-own-credential.md), for a team.
- [Set up platform audiences](../guides/platform-audiences.md), for the platform team.
