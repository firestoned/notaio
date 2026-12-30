# Architecture

## Purpose

The AgentSandbox threat model says access is added by turning named knobs, each with a locked
default, a prerequisite, an approver and an expiry. This project makes that model executable: it is
where a knob setting is checked, where the exfiltration triangle is ruled out, and where a policy
becomes a signed artifact the rest of the platform can trust.

## Where notaio sits in AgentSandbox

AgentSandbox runs agent-generated code on a person's behalf, with that person's credentials, and
assumes the agent will eventually be steered by hostile content. The platform is therefore split
into small components that each own one boundary, and notaio owns the one that says what a sandbox
may do. It does not run sandboxes, mint tokens or filter traffic. It decides, signs, and leaves
enforcement to the components that sit on each path.

```mermaid
flowchart TB
    subgraph git["Git: reviewed changes only"]
        policy["SandboxProfile · SandboxPolicy · KnobGrant"]
    end

    subgraph mgmt["Management cluster: orchestration only"]
        direction LR
        gitops["GitOps reconciler<br/>the only writer,<br/>enforced by admission"]
        notaio["<b>notaio</b><br/>lint, compile, sign"]
        bundle[("signed bundle<br/>DSSE, versioned, expiring")]
        banlieue["banlieue<br/>pools and claims,<br/>one VM per identity"]
        mediatore["mediatore<br/>login, binding,<br/>short-lived tokens"]
        gitops --> notaio --> bundle
    end

    user(["person"])

    subgraph vm["Sandbox VM: outside any cluster, own vTPM, no inbound"]
        direction LR
        agent["agent (jailed)<br/>empty network namespace"]
        guest["mediatore-guest (root)<br/>jail, nftables, settings"]
        agent -- socket --> guest
    end

    gateway["egress gateway<br/>allowlist"]
    world(["allowed destinations"])

    policy --> gitops
    user -- login --> mediatore
    banlieue -- "creates, outside the cluster" --> vm
    guest == "outbound mTLS, the only way out" ==> mediatore
    guest -- "jailed traffic" --> gateway --> world

    bundle -. verified by .-> mediatore
    bundle -. verified by .-> guest
    bundle -. allowlist .-> gateway
```

Solid arrows are the only paths that exist. Dotted arrows are where the signed bundle is enforced.
Sandboxes take no inbound connections and have no route to any Kubernetes API server
([banlieue ADR-0081](https://github.com/firestoned/banlieue/blob/main/docs/adr/0081-kubernetes-orchestrates-vms-run-agents.md),
[ADR-0082](https://github.com/firestoned/banlieue/blob/main/docs/adr/0082-no-inbound-to-sandboxes.md)).

### The components

| Component | Runs | Relationship to notaio | Today |
| --- | --- | --- | --- |
| **notaio** | management cluster; policy repository CI | The only producer of bundles. `notaio controller` watches the policy kinds, writes their status and the bundle, and nothing else. `notaio lint` runs the same checks on the policy repository's files in every pull request ([ADR-0006](adr/0006-notaio-lint-cli.md)). | implemented; e2e on kind and k0s |
| Policy repository | Git | Where the six kinds are authored and reviewed; ceilings sit under a path its CODEOWNERS gives to the security approvers. A `KnobGrant`'s and an `ExposureCeiling`'s approvals each reference the reviewed change: an `https://` link, under the operator's allowed prefixes when `NOTAIO_APPROVAL_REFERENCE_PREFIXES` names them (L048, [ADR-0056](adr/0056-an-approval-reference-is-a-link-to-a-review-under-an-allowed-prefix.md); CALM step deferred, this row is the record). notaio checks where a reference points, not the review behind it. | by convention; the link's shape enforced |
| GitOps reconciler | management cluster | The only identity allowed to create, change or delete the six kinds (`deploy/admission/gitops-only.yaml`), with ExposureCeiling admitted from the ceilings' applier and the other kinds from the policies' applier, two identities where ceilings are signed separately ([ADR-0041](adr/0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md)); an applier it impersonates runs no Pod and is issued no token (`deploy/admission/gitops-appliers.yaml`, [ADR-0059](adr/0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md)). notaio itself cannot (`deploy/controller/10-rbac.yaml`). Admission proves the identity, not where a change came from: whoever can act as it (impersonation, its node, and a token for its ServiceAccount or a Pod as it where the appliers policy does not list it) is admitted like it; signed delivery's verification is the provenance ([ADR-0057](adr/0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md)). | implemented; `e2e_admission`, `e2e_rbac` |
| [banlieue](https://github.com/firestoned/banlieue) | management cluster | Creates one VM per identity, outside any cluster, and hands it out through a claim. Consumes the CRD types (`sandboxpolicy-api`): its admission checks claim eligibility with these objects as parameters, and the claim records the policy version. No policy logic lives in banlieue. | M3 |
| [mediatore](https://github.com/firestoned/mediatore) | management cluster | Binds a person's login to an attested VM and mints short-lived, one-audience tokens. Verifies the bundle, evaluates it at every mint, stamps the bundle version into the token and refuses a stale one. Never watches policy objects. | M3 |
| [mediatore-guest](https://github.com/firestoned/mediatore/tree/main/crates/mediatore-guest) | root, inside every sandbox VM | Renders the jail, the nftables ruleset and the agent's settings from the verified bundle, at M3; today it renders them from the broker's answer and verifies nothing itself (roadmap 00 phase 3). Depends on `sandboxpolicy-bundle` only, which has no Kubernetes dependency, so a root process in a hostile VM inherits no cluster client. Never evaluates policy for itself. | M3 |
| Egress gateway | sandbox network edge | The only place the jailed agent's traffic can go. Takes its allowlist from the same bundle. | M3 |

### The contracts

Everything that crosses a component boundary is one of these. Changing one is a cross-project
change, which is why they sit in small crates with their own ADR.

| Contract | Written by | Read by | Defined in | State |
| --- | --- | --- | --- | --- |
| `SandboxProfile`, `SandboxPolicy`, `KnobGrant`, `ExposureCeiling`, `SandboxAudience` (`sandbox.firestoned.io/v1alpha2`) | GitOps reconciler (spec), notaio (status only; the only status writer, by admission, ADR-0021) | notaio; banlieue admission (M3) | `crates/sandboxpolicy-api`, `deploy/crds/` | v1alpha2 |
| Signed bundle: a DSSE envelope over the compiled content, canonicalised with RFC 8785 | notaio, and only notaio | mediatore, mediatore-guest, gateway | `crates/sandboxpolicy-bundle`, [ADR-0002](adr/0002-bundle-contract.md), [ADR-0005](adr/0005-canonical-form-rfc-8785.md), [ADR-0026](adr/0026-bundle-schema-v4-and-its-rollout.md), [ADR-0034](adr/0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md) | implemented; schema v4 (the policy's groups, a composite's includes and each entry's origin signed), and v5, the same with `keyExchange: hybrid-only` on a direct egress entry, chosen by the content; a v3 bundle is refused by its payload type, and `NOTAIO_BUNDLE_SCHEMA` set to anything but `v4` stops the controller |
| Bundle location | notaio | mediatore through the API; guests through mediatore's relay | ConfigMap `<policy>-bundle` beside the policy, with version and digest annotations ([ADR-0003](adr/0003-bundle-distribution.md)) | published today; the relay is M3 |
| Signed audience bundle: one `SandboxAudience`'s definition, its own DSSE payload type and schema `audience-bundle/v1` (`v2` for a `role: registry` definition, [ADR-0022](adr/0022-a-registry-audience-marked-by-role.md); `v3` for a `keyExchange: hybrid-only` definition of either role, [ADR-0034](adr/0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md)), with the CA digest of a `caRef` signed beside the content as `caSha256` ([ADR-0027](adr/0027-a-signed-digest-for-the-ca-reference.md)) and the tripwire mark as `traps` ([ADR-0029](adr/0029-a-signed-mark-that-skips-tripwire-body-checks.md)), so it never verifies as a policy bundle | notaio, and only notaio, when the platform audience namespace is set | mediatore | `crates/sandboxpolicy-bundle/src/audience.rs`, [ADR-0020](adr/0020-sandbox-audience.md) | implemented; mediatore adopts it in its ADR-0055 |
| Audience bundle location | notaio | mediatore through the API | ConfigMap `<audience>-audience` beside the audience, key `audience.dsse.json`, the same annotations, owned by the `SandboxAudience` | implemented |
| `SandboxTrapCatalogue` (`sandbox.firestoned.io/v1alpha2`), the deployment's trap catalogue in the consumer's own spelling | GitOps reconciler (spec), notaio (status) | notaio, only the one named by `NOTAIO_TRAP_CATALOGUE` in its own namespace | `crates/sandboxpolicy-api/src/traps.rs`, `crates/sandboxpolicy-types/src/traps.rs`, [ADR-0033](adr/0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md) | implemented; off until named |
| Signed trap catalogue bundle: one catalogue, its own DSSE payload type and schema `trap-catalogue-bundle/v1`, the consumer's bounds checked at verification, so it never verifies as a policy or audience bundle | notaio, and only notaio | mediatore's broker alone (its ADR-0080, `tripwires.catalogue.source: bundle`) | `crates/sandboxpolicy-bundle/src/traps.rs`, [ADR-0033](adr/0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md) | implemented; the floor `traps/<name>` |
| Trap catalogue bundle location | notaio | mediatore's broker, through a Role with one `resourceNames` entry | **Secret** `<name>-traps` in notaio's own namespace, key `traps.dsse.json`, the same annotations, owned by the `SandboxTrapCatalogue` (`deploy/trap-catalogue/notaio-traps.yaml`) | implemented |
| Platform audience namespace: which namespace holds platform audiences; every other holds team audiences | the operator, on both sides | notaio (`NOTAIO_AUDIENCE_PLATFORM_NAMESPACE`), each consumer | [ADR-0020](adr/0020-sandbox-audience.md), decision 2 | implemented; no default |
| Consumer version floor: the highest version accepted per policy, keyed by namespace and name, with the incarnation's `uid` | each consumer, on its own disk | that consumer | `crates/sandboxpolicy-bundle/src/floor.rs`, [ADR-0008](adr/0008-consumer-version-floor.md) | implemented; consumers adopt it in M3 |
| Signing keys (Ed25519, ML-DSA-65) and their public halves | OpenBao transit, two non-exportable keys; notaio may only request signatures, and its policy denies configuration, rotation, export, backup and restore by name. Whoever can act as notaio's ServiceAccount can request signatures: a change to Deployment `notaio`, impersonation of a node that runs a replica or of the controllers the pod guard admits, a replica's token (node, `nodes/proxy`, `pods/exec`), a change to the admission policies, or OpenBao administration, each held by `cluster-admin` and every identity bound to it ([ADR-0057](adr/0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md), as amended by [ADR-0059](adr/0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md)). They stay out of a cluster administrator's reach only with a seal and storage outside it and no root token kept; `dev/openbao` keeps no root token but its `static` seal key is a Secret ([ADR-0052](adr/0052-openbao-custody-keeps-no-standing-root-token.md), CALM step deferred: this row is the record) | every consumer, configured out of band, each key id `<name>:v<N>` with its algorithm | [ADR-0004](adr/0004-signing-key-custody.md), [ADR-0030](adr/0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md), `deploy/signer/` | implemented, and the default |
| Policy status: `Ready`, version, digest, `maxExposure`, active grants | notaio | operators, reviewers, dashboards | `crates/sandboxpolicy-api` | implemented |

### The life of a change

```mermaid
sequenceDiagram
    autonumber
    actor Author
    participant Git as Policy repository
    participant GitOps as GitOps reconciler
    participant API as Kubernetes API<br/>(gitops-only admission)
    participant N as notaio
    participant CM as Bundle ConfigMap
    participant C as Consumers<br/>(mediatore, mediatore-guest, gateway)

    Author->>Git: pull request: policy, profile or KnobGrant
    Note over Git: review, and the approvals the knob register names
    Git->>GitOps: merge
    GitOps->>API: apply
    API-->>GitOps: admitted (any other writer is refused)
    API-->>N: watch event
    N->>N: lint, apply grants, compile, sign
    N->>API: status: Ready, version, digest, maxExposure
    N->>CM: signed envelope, version annotation
    C->>CM: mediatore watches (ADR-0003), relays to guests
    C->>C: verify signature, expiry, version floor
    Note over C: enforce, or refuse and keep the last good bundle
```

The bundle version moves only when the compiled content changes, so a consumer can treat "newer
version" as "different rules". Its `notAfter` is never later than the earliest active grant expiry,
so a relaxation ends on its own with nothing to revoke. A tightening is a new version at once, which a
watching consumer takes within seconds and its floor then holds (ADR-0003, ADR-0008). A policy that
turns invalid publishes nothing new, so its last bundle stays valid until `notAfter`: at most one
bundle lifetime, 15 minutes by default, bounded at 5 minutes to a day (ADR-0018).

### The life of a sandbox

How the pieces meet at runtime once the consumers are wired up. Steps marked M3 are the planned
consumer integration (`ROADMAPS.md`); the rest exists in banlieue and mediatore today.

```mermaid
sequenceDiagram
    autonumber
    actor P as Person
    participant M as mediatore
    participant B as banlieue
    participant G as mediatore-guest<br/>(root, in the VM)
    participant A as agent<br/>(jailed)
    participant GW as egress gateway

    P->>M: login
    M->>B: VirtualMachineClaim for this person
    Note over B: M3: admission checks eligibility<br/>against the SandboxPolicy
    B-->>M: bound to a warm, attested VM
    G->>M: outbound mTLS (the VM's only connection)
    Note over G: M3: render jail, nftables,<br/>settings from the verified bundle
    A->>G: request a token (local socket)
    G->>M: forward
    Note over M: M3: evaluate the bundle,<br/>stamp its version into the token
    M-->>G: short-lived, one-audience token
    G-->>A: token
    A->>G: outbound traffic (local socket)
    G->>GW: forward, to the gateway only
    Note over GW: M3: allowlist from the same bundle
```

### Who trusts what

- **Consumers trust the key, not the messenger.** A consumer accepts a bundle because it verifies
  against a trusted public key, never because of where it was read from. Anything that can write the
  bundle ConfigMap can withhold a bundle or replay an older one. It cannot loosen a sandbox: a forged
  bundle fails the signature, and an older one fails the version floor and expiry. The floor is
  persisted before a bundle is acted on, so a restart does not reopen the downgrade; a recreated
  policy is accepted because its bundle was issued later, and a replay from the old incarnation is
  refused ([ADR-0008](adr/0008-consumer-version-floor.md)). The floor records the content digest
  accepted at its version, so a second content signed at that version is refused
  (`ConflictingContent`), and a floor file written before it kept digests loads and learns them
  ([ADR-0054](adr/0054-the-floor-records-the-content-it-accepted-at-each-version.md)).
  `FileFloor` serialises writers on one file with a lock on its directory and re-reads under it, so
  a second instance on the same path never lowers or drops an entry (ADR-0008, decision 5, amended
  2026-12-26).
- **notaio trusts only the API server.** It takes no inbound connection that can influence what it
  signs: its one listener serves health and metrics, reads nothing from a request but its path, and
  admits only the monitoring namespace ([ADR-0010](adr/0010-health-metrics-and-events.md)). It
  holds no hypervisor credentials, and no agent traffic reaches it. Its RBAC is read on the five
  kinds, status writes, Events, its own leader Lease, bundle writes in named namespaces, and a
  named `get` of the two admission policies and their bindings
  ([ADR-0040](adr/0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)).
- **Duties are split on purpose.** banlieue holds the keys to the VMs, mediatore holds the power to
  mint tokens, and notaio holds the power to sign policy. The threat model requires that whoever
  holds the keys to the VMs does not also sign the policy (T8.2, scenario S6). In production
  both signing keys, Ed25519 and ML-DSA-65, sit in OpenBao transit, where they cannot be
  exported: notaio may only ask for signatures, and every request is audited outside the cluster
  ([ADR-0004](adr/0004-signing-key-custody.md), [ADR-0030](adr/0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md)).
  notaio logs one record per signature, with the SHA-256 of the bytes it sent, so the audit log
  can be matched against what notaio meant to sign
  ([ADR-0040](adr/0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)).
  Because notaio's ServiceAccount is its OpenBao credential, two shipped admission policies admit a
  Pod or ReplicaSet as that ServiceAccount in notaio's namespace only from Deployment `notaio`
  through the ReplicaSet and Deployment controllers, and refuse a change to a running notaio Pod's
  spec ([ADR-0041](adr/0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md)).
  A third issues a token for that ServiceAccount only to a kubelet, bound to a Pod of the
  Deployment, and refuses a legacy token Secret for it; a fourth, cluster-wide, refuses a Pod, a
  token or a token Secret for an applier Flux impersonates, so the ceilings' applier is acted as
  only by impersonation
  ([ADR-0059](adr/0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md)).
- **What notaio sends is post-quantum.** Every TLS connection the controller opens, to OpenBao
  and to the API server, offers only post-quantum key exchange groups, `X25519MLKEM768` first,
  from one `aws-lc-rs` provider, and a server that offers none is refused; the group each server
  negotiates is logged, and `NOTAIO_TLS_REQUIRE_PQ=false` allows a classical fallback for an
  older server
  ([ADR-0031](adr/0031-post-quantum-key-exchange-for-the-controller.md)). Every connection is TLS
  1.3 only, with or without that fallback, and a kubeconfig that does not check the API server's
  certificate (`insecure-skip-tls-verify`) stops the controller at startup
  ([ADR-0050](adr/0050-the-leader-and-the-api-server-connection-trust-no-value-they-cannot-bound.md)). Bundle signatures are
  hybrid, Ed25519 and ML-DSA-65 from two OpenBao transit keys: the controller does not start
  with an Ed25519 key alone, and the verifier requires both by default
  (`SignatureRequirement::Hybrid`), so a consumer accepts an Ed25519 signature alone only by
  asking for `Any` by name
  ([ADR-0030](adr/0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md), roadmap 06).
- **The guest decides nothing.** mediatore-guest renders what the bundle says. It never evaluates
  policy and never talks to a Kubernetes API server, so a compromised guest can at worst break its
  own sandbox, which the controls outside the guest (host and gateway) still contain.

## The kinds

**SandboxProfile** (cluster scoped). A named set of knob steps, `R0` to `R3`, plus a `dataScope`.
`dataScope: LabOnly` records that the profile holds no sensitive data, which is what lets Lab combine
untrusted content with an open outbound channel. Missing knobs mean `R0`. The four built-in profiles
are in `deploy/profiles/builtin.yaml`, generated from `sandboxpolicy-core/src/builtin.rs`.

**SandboxPolicy** (namespaced). Names a profile and adds the concrete audiences (with `Read` or
`Write` access and token TTL), egress allowlist entries, tools pinned by manifest digest, and
optionally lease and budget limits. It can only narrow what its profile allows.

**KnobGrant** (namespaced). A relaxation of one knob for one policy. It must be exactly one step
above the profile, carry an owner, a reason, an expiry inside the cap for its step (R1 90 days, R2 30,
R3 7) and an approval from every role the register names for that knob, each with a reference to the
reviewed change. The cap is counted from the grant's `creationTimestamp`, so a grant refused for
its lifetime stays refused as time passes, and a relaxation is renewed past its cap by a new grant
([ADR-0047](adr/0047-a-grant-lifetime-is-measured-from-its-creation.md)).

**ExposureCeiling** (namespaced, named after its policy). The approved maximum exposure of one
policy: the audiences it may expose (each with the most access and the longest token), its egress
hosts, its tools and its longest lease, plus an approval from the `Security` role
([ADR-0007](adr/0007-exposure-ceiling.md)). A policy without one, or whose exposure it does not
cover, publishes nothing new. Widening a policy therefore takes two approvals: the policy change
and the ceiling change. An audience approved as `Read` may expose `GET` and `HEAD`, and `POST` only for a git fetch
([ADR-0042](adr/0042-read-access-is-bounded-to-get-and-head.md)). A ceiling may carry a serial in
the annotation `sandbox.firestoned.io/ceiling-serial`; the controller records the highest it has
accepted in the policy's `status.ceilingSerial` and refuses a ceiling below it, so an older signed
ceiling cannot return through the registry
([ADR-0043](adr/0043-a-ceiling-serial-never-goes-backwards.md)). A ceiling names the profiles it
approves in `profiles`; a policy on another publishes nothing, and a ceiling that lists none
approves none (L046,
[ADR-0048](adr/0048-the-ceiling-names-the-profiles-it-approves.md)). The controller only reads
ceilings; the record is the policy's status, which it already writes.

**SandboxAudience** (namespaced). The definition of one audience: how the consumer obtains the
credential (`backend`), where it places it (`placement`), its format and headers, a reference to
its source (never the material), its endpoints, the widest rules any grant may have and the longest
token ([ADR-0020](adr/0020-sandbox-audience.md)). The namespace decides what it is: in the platform
audience namespace it is a platform audience, usable wherever a signed grant reaches; anywhere else
it is a team audience, usable and grantable only in its own namespace, with a `secret` or `none`
backend and a Secret in its own namespace as its source. It grants nothing: a policy grants it, and
the policy's ceiling must approve its endpoints and lifetime. Each valid one is signed into its own
bundle. Off until `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` is set; while it is unset, policies are
checked exactly as before. Once any `SandboxAudience` exists the controller refuses to start
without it, and `notaio_audience_catalog_enabled` reports the mode (ADR-0020 decision 2, amended).

**SandboxTrapCatalogue** (namespaced, read in notaio's own namespace only). The deployment's
trap catalogue for mediatore's VM tripwires: seed ports, host stems and suffixes, and variable
names each with a generator from a fixed set; never a value
([ADR-0033](adr/0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md)). Its
fields are spelled as the consumer's `TrapCatalogue`, and the consumer's bounds are its lint rules
(L040 to L042). The controller reads only the one named by `NOTAIO_TRAP_CATALOGUE`, signs it into a
bundle of its own type and publishes it to the **Secret** `<name>-traps` beside it, where the
built-in `view` role cannot read it; the broker reads that one Secret. Off until named.

## Evaluation

`sandboxpolicy_core::evaluate` is a pure function of the policy, its profile, its grants and `now`.

1. The profile must exist and lint clean (L001 to L004). Otherwise nothing compiles.
2. Grants are applied in name order. Each is checked alone (L011 to L013), then the knob set with the
   grant applied is linted again, so a grant that would complete the exfiltration triangle is
   rejected without disturbing the others. Expired grants are reported and ignored.
3. The policy is linted against the effective knobs (L005 to L010), and its endpoints and rules
   checked (L017, L018): each audience's endpoints are reached brokered, so any K4.1 step allows
   them, and an endpoint is reachable one way only
   ([ADR-0013](adr/0013-bundle-v3-routes-and-v1alpha2.md)). A host is a lowercase name with one
   spelling, and one whose last label is numeric is an IP literal (L007, L017,
   [ADR-0049](adr/0049-an-endpoint-host-has-one-spelling.md)). L005 counts every audience grant
   against K5.3 but a registry (`role: registry`, served to the image puller alone) whose credential,
   if any, is placed at the gateway, so none is in the pool VM; read from the audience definitions
   when they are on ([ADR-0028](adr/0028-a-pull-only-registry-is-outside-the-audience-set.md)).
   A `Read` grant carries only rules that read, `GET` and `HEAD` and a git fetch (`POST` to a path whose last segment is `git-upload-pack`),
   and with no rules passes only when its definition's rules all read (L044,
   [ADR-0042](adr/0042-read-access-is-bounded-to-get-and-head.md)).
4. The content is compiled with every list sorted, digested, and versioned: the version moves only
   when the digest moves.
5. Bundle validity is `now + lifetime`, clamped to the earliest active grant expiry, so a relaxation
   lapses on its own with no revocation mechanism.
6. `status.maxExposure` records what a fully compromised sandbox could reach (objective O3),
   with the methods of each audience.
7. The ceiling's serial is checked first: malformed is L045; below `status.ceilingSerial`, or
   absent once one is recorded, is `CeilingSerialBelowRecorded` and nothing else is compared;
   otherwise it raises the record ([ADR-0043](adr/0043-a-ceiling-serial-never-goes-backwards.md)).
   Then the exposure, grants included, must be covered by the policy's ExposureCeiling (L014 to
   L016), and the ceiling must approve the profile (L046, ADR-0048). If it is not, or there is none, no bundle is compiled, `Ready` is `False` with the
   reason, and `maxExposure` is still reported so the approvers can see what to approve.
8. With audiences on (ADR-0020), step 3 also resolves each granted audience to its definition (a
   platform audience, else a team audience in the policy's namespace; L027) and checks the grant
   sits inside it (L028), and step 7 also checks the definition's endpoints and lifetime against
   the ceiling (L014).

Every list an author writes is bounded, in the CRD (`maxItems`) and as L043, and a rule's path
is at most 1024 bytes, 64 segments and one `**` (L017)
([ADR-0039](adr/0039-endpoint-rule-paths-and-lists-are-bounded.md)). Before step 3 composes
anything, L043 is checked on the policy as written and on each include it names, and a finding
stops evaluation there; a ceiling past its bounds is refused by step 7 before any lookup into it.
Rule coverage (L028) is matched by dynamic programming in time proportional to the product of the
two paths' segment counts, so the cost of one evaluation is bounded by constants and not by what
an author wrote.

A `SandboxAudience` is evaluated on its own by `sandboxpolicy_core::evaluate_audience`, against
every other audience: L017 on its endpoints and rules, L043 on its lists, L022 to L026, L037 on a registry audience (`role: registry` may only `GET` or `HEAD` under `/v2/`, with its rules written out), and the L029 warning. A registry definition is published under schema `audience-bundle/v2` and an API one stays `v1`, so a consumer that predates `role` refuses a registry bundle at the schema check and never serves it as an API. A name
or endpoint collision (L024, L025) refuses the newcomer: an audience whose published bundle is its
current content keeps publishing, and the one that changed or arrived is refused. An audience that
was never published refuses nothing, and between two edited audiences the platform's is kept, so a
team namespace cannot withdraw a platform audience by leaving a colliding one in place.

### Composed policies

[ADR-0023](adr/0023-composed-policies.md) lets a policy include up to four others in its namespace
(`spec.includes`), so a sandbox that needs several policies' grants still names one policy and
reads one bundle. Before step 3, `sandboxpolicy_core::compose` adds each include's audiences,
egress entries and tools to the composite's own; everything sandbox-wide (profile, subjects,
lease, budgets, knobs and their grants) stays the composite's. Steps 3 to 8 then run on that
effective content, against the composite's profile and its own ExposureCeiling, so Security
approves the combination as a whole. An entry the composite declares replaces an included one with
the same key, its `keyExchange` included; two includes supplying the same key are refused (L031), as is an include that has
includes of its own (L032) or a composite whose subjects reach groups an include does not grant
(L033). A policy with `spec.publish: false` is linted but never compiled or signed, and exists
only to be included, and reports `Ready=True` with reason `NotPublished`. A missing include reports
`IncludeNotFound`. The controller watches policies for this: a change to an include, or its
deletion, re-evaluates every composite that includes it, and each include reports the composites
that include it in `status.includedBy`.

### The key exchange to an upstream

[ADR-0034](adr/0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md) lets a `SandboxAudience` and a direct egress
entry of a `SandboxPolicy` say how the consumer negotiates TLS with the upstream:
`keyExchange: hybrid-first` (the default, X25519MLKEM768 first and a classical fallback) or
`hybrid-only` (X25519MLKEM768 alone, the handshake refused otherwise). notaio signs the setting
inside the content and never dials the upstream itself. Only `hybrid-only` is written, so a bundle
without it keeps its bytes. With it, the bundle moves to a schema an older consumer refuses:
`audience-bundle/v3` for an audience and bundle schema v5 for a policy. An older consumer
therefore refuses the bundle instead of dialling with the fallback. Neither the ceiling nor a lint
rule governs it, because it only narrows what the consumer accepts. The CALM step of ADR-0034 is
this section, until the CALM model is bootstrapped.

The lint rules and their codes are documented at the top of
`crates/sandboxpolicy-core/src/lint.rs`.

## Checking a change before it merges

`notaio lint <paths>` runs the controller's checks on files: `lint_knobs` on every profile and
`evaluate` on every policy with its grants, under the default ceilings and the current time
([ADR-0006](adr/0006-notaio-lint-cli.md)). A policy the controller would reject fails its pull
request instead, with the same lint codes (every `L` code, the ceiling checks included) and input
codes for what only a set of files can get wrong (the `I` codes: an invalid object, a duplicate, a
missing profile, an orphaned or expired grant, a ceiling for no policy, a retired API version).
Both are listed in [Lint Rules](https://firestoned.github.io/notaio/reference/lint-rules/). Profiles come from the files first,
then the built-ins. `--format sarif`
feeds GitHub code scanning, so a reviewer sees the finding on the file. It exits 0 when clean, 1 on
an error finding and 2 on unreadable input.

## The controller

`notaio controller`: two reconcilers in one process, three with audiences on. The profile
reconciler lints and records a digest. The policy reconciler gathers the profile and grants, calls
`evaluate`, updates grant statuses, signs and publishes the bundle to a ConfigMap named
`<policy>-bundle` in the policy's namespace, and patches status. The audience reconciler (only when
`NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` is set) calls `evaluate_audience`, signs with the same key and
publishes `<audience>-audience` in the audience's namespace, owned by the audience so deleting it
deletes the bundle. Both read every audience from one cache, filled before either starts, so a
half-filled cache can never make a defined audience look undefined. A change to an audience
re-evaluates the policies that grant it and the audiences it collides with. A change to a policy,
or its deletion, re-evaluates the policies that include it and the ones it includes or last
included (ADR-0023, `include.rs`); the policy reconciler reads the namespace's policies from the
API to resolve includes and to write `status.includedBy`.

- **Idempotent.** It writes only when something other than the refresh timestamp changed, so its own
  status writes do not cause a reconcile loop.
- **Refreshes on time.** An unchanged policy is checked again after half the lifetime, or at the
  moment its bundle has half its lifetime left, whichever is first (`refresh.rs`), so a reconcile
  that happens just before that moment cannot push the refresh to `notAfter`.
- **Restores a published object.** While a bundle is published, its object is reconciled at least
  once a minute. One found missing, without its bundle, or with a version or digest annotation
  other than status records is signed and written again, logged at `warn` and counted in
  `notaio_bundles_republished_total{kind}`. This uses the `get` every reconcile already makes
  ([ADR-0051](adr/0051-published-objects-are-checked-every-minute-and-the-alert-rules-ship.md)).
  A bundle ConfigMap is also watched, metadata only, one watch per policy namespace, so it is back
  in seconds; that takes `list` and `watch` in the per-namespace Role, and without them the minute
  check stands alone
  ([ADR-0060](adr/0060-the-published-bundles-are-watched-in-each-policy-namespace.md)).
- **Fails closed.** No profile, an invalid profile or an invalid policy means no new bundle. With no
  signing key configured it validates and reports `Ready=False, NoSigner` and publishes nothing.
  Unsigned bundles are never published.
- **Monotonic version.** The previous version is status's, which only notaio writes. The published
  object (ConfigMap, or the trap catalogue's Secret) raises it only when its version annotation is
  above status and the envelope there verifies under notaio's own public keys (both halves), names
  the object by namespace, name and `uid`, and carries exactly the annotated version and digest; it
  is verified as of its own `issuedAt`, so an expired one still counts. The keys come from the
  signer: the development seeds, or a `read` of the two OpenBao transit keys (public halves only,
  kept five minutes). An annotation that no envelope backs is ignored, with a Warning Event
  `VersionAnnotationIgnored` and `notaio_version_annotation_ignored_total{kind}`. No version above
  2^53 - 1 is signed, kept or (by the verifier) accepted
  ([ADR-0038](adr/0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md)).
  A version that moves moves to at least the controller's clock in Unix seconds, so a series
  restored from older state (an etcd restore, a lost status) passes every consumer's floor at its
  first content change; an unchanged content keeps its version, and right after a restore it is
  re-signed below the floors until it changes, the case
  [ADR-0055](adr/0055-a-changed-bundles-version-is-never-below-the-clock.md) leaves open with its
  options. CALM step deferred: this section is the record.
- **Writes only its own ConfigMaps.** A ConfigMap that already holds a bundle's name without the
  `app.kubernetes.io/managed-by: notaio` label is left untouched: nothing is published and the
  policy or audience reports `Ready=False, BundleNameTaken`
  ([ADR-0003](adr/0003-bundle-distribution.md), decision 1).
- **Checks the bundle twice.** Before signing, a guard independent of the evaluator checks that a
  ceiling exists, the evaluation found no error, every relaxation in the bundle is unexpired, the
  bundle is not already past `notAfter` nor past any relaxation it applies (`grant-clamp`), and the
  ceiling covers the compiled content, recomputed from the content alone (`ceiling-coverage`:
  Security's approval, the profile, each audience's access, lifetime, endpoints, classification
  and read rules, egress hosts, tools, lease; ADR-0010 decision 4, amended). A failure publishes nothing, reports
  `Ready=False, FailOpenRefused`, and counts in `notaio_fail_open_total`, which must stay 0.
- **Observable.** `GET /healthz`, `/readyz` and `/metrics` on port 8080, and Events on transitions
  (a new bundle version, a failure, a grant lapsing, refused or applying again, a profile turning
  invalid). The
  metrics are computed at scrape time from the listener's own caches of profiles, policies and
  grants: policies by `Ready` reason, lint failures, relaxations by phase, age and time to expiry,
  bundle age, and two series that must be 0, `notaio_relaxations_past_expiry` and `notaio_fail_open_total`
  ([ADR-0010](adr/0010-health-metrics-and-events.md)). Audience and trap catalogue bundles have
  their own expiry gauges, signing failures and republished objects are counted by kind, and
  `notaio_signer_configured{kind}` says which signer is in use. The alert rules ship as an
  optional PrometheusRule, `deploy/monitoring/notaio-alerts.yaml`, which a test keeps in step with
  the metrics
  ([ADR-0051](adr/0051-published-objects-are-checked-every-minute-and-the-alert-rules-ship.md)).
- **Reports its admission policies.** At startup and every five minutes each replica reads the
  two admission policies and their bindings by name and sets `notaio_admission_installed{policy}`
  to 1 when they are installed, bound to `Deny` and match every policy kind, 0 with a warning
  otherwise. A report, never a gate: signing goes on without them. The policies ship with every
  release as a signed asset, and every kind e2e suite runs under them
  ([ADR-0040](adr/0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md)).
- **Verifies what it signs before publishing it.** Every envelope, from either signer and of every
  kind, is verified with its kind's verifier, both halves required, under the signer's own public
  keys, as of its own `issuedAt`. One that does not verify (a wrong key, an ML-DSA-65 key in
  another mode, a key id that does not resolve) is never published: the object reports
  `Ready=False, SigningFailed`, with the Event and `notaio_signing_failures_total`. The OpenBao
  keys are re-read once before such a refusal, so a key rotated within the five-minute cache is
  not refused, and the `read` on both transit keys is required
  ([ADR-0045](adr/0045-a-signed-envelope-is-verified-before-it-is-published.md)). CALM step
  deferred: this section is the record.
- **Records what it signs.** One `info` line per signature, before the bundle is written: kind,
  namespace, name and uid of the object, version, content digest, `notAfter`, key ids, and the
  SHA-256 of the DSSE pre-authentication encoding sent to the signer. Every signing and reconcile
  failure names its object.
- **One leader.** Two replicas run; the one holding the Lease `notaio` in its own namespace
  reconciles, signs and publishes, and the other waits with warm caches. A leader that cannot renew
  within 10 seconds, or finds another holder, exits; a clean shutdown releases the Lease at once. A
  brief overlap from clock skew can at worst republish an older bundle, which consumers' version
  floor refuses ([ADR-0011](adr/0011-leader-election.md)). The leader renews from the moment it
  acquires the Lease, also while it waits for the audience cache's first list; that wait is bounded
  by 120 seconds, after which it releases the Lease and exits
  ([ADR-0037](adr/0037-one-undecodable-object-never-stops-a-watch.md)). A Lease's duration and
  renew time are bounded before they are believed, so a Lease written with values out of range is
  taken over after the normal 15 seconds rather than waited on or crashed on; every Lease request
  is bounded by the 10 second deadline, and every other API request by a 300 second read timeout;
  a change of holder is logged
  ([ADR-0050](adr/0050-the-leader-and-the-api-server-connection-trust-no-value-they-cannot-bound.md)).
  CALM step deferred: this section is the record.
- **One object cannot stop a watch.** Every watch decodes objects one at a time. An object that does
  not decode into its type is skipped, logged with its kind, namespace and name, and counted in
  `notaio_undecodable_objects_total{kind}`; the others keep flowing, and a cached copy of an object
  that stopped decoding is dropped. The CRDs bound every unsigned integer by its type's maximum and
  give every timestamp a pattern the controller's parser accepts, so admission refuses such an
  object in the first place ([ADR-0037](adr/0037-one-undecodable-object-never-stops-a-watch.md)).
- **Scanned and accounted for.** Every published image is scanned with Grype against an SBOM that
  lists every Rust crate. A finding is suppressed only by an OpenVEX statement in `.vex/` backed
  by a fact about the binary, re-checked on every pull request; a fixable High or Critical fails
  the build ([ADR-0012](adr/0012-image-scanning-and-vex.md)).
- **Least privilege.** Read on the six kinds, `patch` on their status, `create/patch` on
  `events.k8s.io` Events, `get/update` on its own Lease, `get/create/patch` on ConfigMaps in named
  namespaces only, and, with the trap catalogue on, `get/patch` on the one Secret `<name>-traps`
  and `create` on Secrets in its own namespace (ADR-0033), and `get` on the admission policies
  and bindings named `sandbox-policy-gitops-only` and `sandbox-status-notaio-only` (ADR-0040). It cannot create, edit or delete a policy object, and it holds no hypervisor
  credentials. It never reads the Secrets or ConfigMaps an audience references. Its only inbound
  port is health and metrics.

## The bundle

Defined in `sandboxpolicy-bundle`, described in [ADR-0002](adr/0002-bundle-contract.md). A consumer
verifies the DSSE signature, the payload type, the schema, the content digest, the validity window
and that the version is not below the highest it has accepted, nor that version with another content
digest than the one accepted at it. Every failure is a refusal.

An audience bundle is checked the same way (`verify_audience_bundle`, `floor::accept_audience`),
under its own payload type and schema, with its own floor per audience namespace and name
([ADR-0020](adr/0020-sandbox-audience.md)). Its content digest is taken over the content as
signed, and content holding a member its schema does not model, or one written `null`, is
refused, through the same check as a policy bundle's (`check_content_as_signed`,
[ADR-0053](adr/0053-the-audience-verifier-checks-content-as-signed.md)). A consumer bounds the
lifetime it accepts with `VerifyOptions::with_max_lifetime`, best set to the lifetime its
controller signs. CALM step deferred for ADR-0053: this section is the record.

Before any of that, every verifier, for every bundle kind, refuses an envelope with more than
four signature entries (`TooManySignatures`) or more than 1 MiB of payload type, payload, key ids
and signatures (`EnvelopeTooLarge`), and nothing is decoded until both bounds hold;
`Envelope::from_json` refuses JSON over 1 MiB before parsing it. Signature checking stops once the
requirement is met (both halves under the default), a small-order Ed25519 key is never trusted,
and Ed25519 signatures are checked strictly
([ADR-0044](adr/0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md)). CALM step
deferred: this section is the record.

The conformance kit (`crates/sandboxpolicy-bundle/conformance/`) is the contract for a verifier
not written in Rust: signed vectors with their verdicts, and JSON Schemas that describe what the
verifier accepts rather than what its types read. Inside `content` every object is closed, a
member the signer always writes is required, a member left out has no `null` and no written
default; every integer has its maximum; `envelope.schema.json` carries the envelope bounds. The
schemas are generated from the deserialise and serialise contracts of the same types, so they
cannot drift from the verifier without `make conformance-check` failing. A payload that meets its
schema is necessary for acceptance, never sufficient
([ADR-0058](adr/0058-the-conformance-schemas-carry-the-verifiers-bounds.md)). CALM step
deferred: this section is the record.

## Building and publishing notaio

The bundle is only as trustworthy as the binary that signs it, so the Build workflow publishes
nothing before its gates ([ADR-0009](adr/0009-release-and-supply-chain.md),
[ADR-0046](adr/0046-nothing-is-published-before-its-gates.md)). A pull request runs every build
job unless all it touches is documentation. The image job needs lint, the tests, the audit and
cargo-deny, and pushes the image under `sha-<commit>` only; the scan and its gate run on that
digest, and only then does a `publish` job sign it and point `latest` or `vX.Y.Z` at it. The
release assets wait for `publish`. `make workflow-gates-check` reads the workflow and fails when a
job could publish ahead of a gate. Every build uses the one Rust release `rust-toolchain.toml`
names; `deny.toml` bans `ring`, OpenSSL and `native-tls`; an update to a crypto or TLS crate, or a
breaking 0.x update, waits for a maintainer even when Dependabot calls it minor. Semgrep fails a
pull request on an error-level result, and a stale VEX statement fails a release. The parsers that
read untrusted bytes have cargo-fuzz targets in `fuzz/`, run on every code pull request and every
night (`fuzz.yaml`, `make fuzz-smoke`). CALM step
deferred: this section is the record.

## What this project does not do

- It does not evaluate policy at mint time. Mediatore does, using the bundle.
- It does not create VMs or hold hypervisor credentials. Banlieue does.
- It does not deliver instructions to agents (`AgentTask`). That is a separate controller, still
  proposed in the threat model's ADR-0002.
- It does not enforce lease, budget, egress or tool limits. It compiles them, and the consumers
  enforce them.
- It does not check profile eligibility by group (K7.2). That is banlieue admission, using these
  objects as parameters.

## Known gaps in v0

- The controller, the admission policy and the deployment manifests have run on kind (`make kind-e2e`,
  in CI) and on a three-node k0s test cluster, where kube-router also enforced the NetworkPolicy and
  Flux is the admitted GitOps identity (roadmap 01). Not yet on a production cluster.
- The test OpenBao unseals itself with the `static` seal, whose key is in the cluster beside the
  storage it unwraps (ADR-0004, decision 6). A production signer needs a seal whose key is held
  elsewhere.
- Distribution is decided (ADR-0003: ConfigMap, read by mediatore, relayed to guests). mediatore
  reads, verifies and floors every bundle in shadow; enforcing it, and the guest's half, are
  roadmap 00 phases 2 to 4.
- A policy that becomes invalid leaves the previous bundle in place until it expires: up to one
  bundle lifetime, 15 minutes by default (ADR-0018). So does any consumer that does not watch,
  until it is handed a newer bundle.
- K2.4 (resource limits) is not checked: the model does not define the medium and large sizes.
