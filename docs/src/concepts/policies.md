# SandboxPolicy

A **SandboxPolicy** says who may claim a sandbox, under which [profile](profiles.md), and what the
sandbox may reach: the downstream audiences it can get tokens for, the hosts it can call, the tools
it can use, and how long and how many sandboxes it may run. It is namespaced, and it can only
narrow what its profile allows.

```yaml
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxPolicy
metadata:
  name: agent-default
  namespace: sandboxes
spec:
  profileRef: hardened
  subjects:
    groups: ["00000000-0000-0000-0000-000000000000"]
  audiences:
    - name: internal-git
      access: Read
      scopes: ["repo:read"]
      endpoints: ["git.foo.io:443"]
      rules:
        - { method: GET, path: "/repos/**" }
  egress: []
  tools: []
```

This is `examples/sandboxpolicy-hardened.yaml`.

## Fields

| Field | Meaning | Checked by |
| --- | --- | --- |
| `profileRef` | A cluster-scoped SandboxProfile. | missing: `Ready=False, ProfileNotFound` |
| `subjects.groups` | Identity provider group ids allowed to claim a sandbox. Empty means nobody can. | `L010` (a warning) |
| `audiences[]` | Each downstream service the sandbox may get a token for: `name`, `access` (`Read` or `Write`), `scopes`, and an optional `ttlSeconds` that defaults to the K5.1 ceiling. | `L005` (fits K5.3, no wildcard), `L006` (write needs K5.2, TTL within K5.1), `L044` (`Read` carries only rules that read: `GET`, `HEAD`, or `POST` to a path ending in `/git-upload-pack`, a git fetch; with no rules, its definition's must all read, and without definitions no rules is refused, since it means every method) |
| `audiences[].endpoints`, `.rules` | Where the audience is reached, exact `host:port` names, through mediatore's proxy, which injects the token. These are brokered calls, so any K4.1 step allows them. `rules` are `{ method, path }`: a method or `*`, a path glob starting with `/` in which `*` is one segment and `**` any, with at most one `**`, 64 segments and 1024 bytes; none means everything. At most 16 endpoints and 32 rules per audience. | `L017` (exact lowercase names, no wildcard or IP literal in any spelling, well-formed rules), `L018` (an endpoint in one place only), `L043` (list bounds) |
| `egress[]` | Direct egress, without the proxy or a token: `{ endpoint: "host:port", rules, keyExchange }`. None at K4.1 `R0`, rules from `R2`, wildcard hosts at `R3`, a lowercase name and never an IP literal (a host whose last label is a number, such as `127.1`, counts as one). The gateway admits an exact `host:port` only, so an entry with rules or a wildcard host is not served: a warning. `keyExchange: hybrid-only` makes the consumer offer the endpoint the post-quantum `X25519MLKEM768` alone and refuse a classical handshake; absent, it is `hybrid-first`. A bundle with a `hybrid-only` entry is schema v5, which an older consumer refuses. | `L007`, `L018`, `L019` |
| `tools[]` | A tool or MCP server by `name`, pinned by `manifestDigest` (`sha256:<hex>`). | `L008` (fits K1.3, pinned) |
| `lease` | `maxDurationSeconds` and `maxConcurrent`. Defaults to the K7.3 ceiling. | `L009` |
| `budgets` | `maxToolCalls`, `maxWallClockSeconds`, `maxEgressBytes`. Defaults from K7.3 and K4.3. | `L009` |

Every list has a bound, and a list past it is refused (`L043`) before anything else is checked:
at most 64 subject groups, 32 audiences, 32 scopes per audience, 64 egress entries with at most 32
rules each, and 64 tools. An included policy is held to the same bounds on its own lists.

"Effective" knobs below means the profile's steps with every active [grant](grants.md) applied.

## Status

| Field | Meaning |
| --- | --- |
| `conditions[Ready]` | `True` with reason `Published` once a signed bundle is out. Otherwise `False` with the reason: see below. |
| `conditions[Valid]`, `conditions[ProfileResolved]` | Whether the policy linted clean and its profile resolved. |
| `bundleVersion`, `bundleDigest` | The published bundle. The version only moves when the content digest moves, and never goes backwards. |
| `bundleNotAfter` | When the published bundle stops being valid. |
| `profileDigest` | The digest of the profile it was built on. |
| `maxExposure` | What a fully compromised sandbox under this policy could reach, computed from the content (objective O3). Reported even when nothing is published, so approvers can see what they are being asked to approve. |
| `activeGrants`, `nextGrantExpiry` | The grants applied now, and the soonest one to lapse. |
| `ceilingSerial` | The highest serial notaio has accepted on the policy's ceiling. A ceiling below it is refused. It only moves up. |

## Why a policy is not Ready

| `Ready` reason | Meaning |
| --- | --- |
| `ProfileNotFound`, `InvalidProfile` | The profile is missing or fails lint. |
| `InvalidPolicy` | The policy fails a lint rule against its effective knobs. |
| `NoApprovedCeiling` | No [ExposureCeiling](ceilings.md) of the same name exists. |
| `CeilingNotApproved` | The ceiling lacks a `Security` approval with a reference, an approval's reference is not a link to the review (`L048`), or its serial is malformed (`L045`). |
| `ExposureAboveCeiling` | The exposure, grants included, is wider than the ceiling. |
| `CeilingSerialBelowRecorded` | The ceiling's serial is below the one recorded in `ceilingSerial`, or it has none once one was recorded: an older ceiling was applied. |
| `NotCanonical` | The content has no exact canonical form, so it cannot be digested. |
| `NoSigner` | No signer is configured. Nothing is published unsigned. |
| `SigningFailed` | The signer refused or was unreachable. The previous bundle stays in place. |
| `FailOpenRefused` | The bundle failed a check the evaluator should already have made. A bug: report it. |

Every change of reason is also recorded as a Kubernetes Event on the policy.

## What gets published

When the policy is Ready, notaio publishes a ConfigMap named `<policy>-bundle` in the policy's
namespace, owned by the policy, holding the signed [bundle](bundle.md) under `bundle.dsse.json`. Its
annotations `sandbox.firestoned.io/bundle-version` and `sandbox.firestoned.io/bundle-digest`
mirror the status, and are a second record of the version, so losing status cannot reset it.
