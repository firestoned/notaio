# notaio

**The policy controller for AgentSandbox.** You write down what an AI agent's sandbox may do.
notaio checks it, refuses anything too risky, and signs the rest with a post-quantum signature
that the enforcers check before they act.

*notaio* is Italian for *notary* ("noh-TAH-yoh").

[![Build](https://github.com/firestoned/notaio/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/firestoned/notaio/actions/workflows/build.yaml)
[![E2E](https://github.com/firestoned/notaio/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/firestoned/notaio/actions/workflows/e2e.yaml)
[![CodeQL](https://github.com/firestoned/notaio/actions/workflows/codeql.yaml/badge.svg?branch=main)](https://github.com/firestoned/notaio/actions/workflows/codeql.yaml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/firestoned/notaio/badge)](https://scorecard.dev/viewer/?uri=github.com/firestoned/notaio)
[![Release](https://img.shields.io/github/v/release/firestoned/notaio)](https://github.com/firestoned/notaio/releases)
[![Docs](https://img.shields.io/badge/docs-firestoned.github.io%2Fnotaio-informational?logo=materialformkdocs)](https://firestoned.github.io/notaio/)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

## How it works

```
  Git (reviewed)        notaio                       signed bundle            enforced by
 ┌──────────────┐    ┌──────────────────┐     ┌───────────────────┐     ┌──────────────────┐
 │ SandboxPolicy│ ─▶ │ 1. lint          │ ─▶  │ Ed25519 + ML-DSA  │ ─▶  │ mediatore        │
 │ KnobGrant    │    │ 2. apply grants  │     │ versioned         │     │ mediatore-guest  │
 │ ...          │    │ 3. check ceiling │     │ expires in 15 min │     │ egress gateway   │
 └──────────────┘    │ 4. sign          │     └───────────────────┘     └──────────────────┘
                     └──────────────────┘
```

1. **You write a policy** as a Kubernetes resource, reviewed in Git and applied by GitOps. Nothing
   else may write it: an admission policy turns away everyone else.
2. **notaio checks it** against the AgentSandbox threat model: lint rules, the profile's limits,
   any approved relaxation, and Security's ceiling on total exposure.
3. **notaio signs it** and publishes a versioned bundle. If anything fails, it publishes nothing.
4. **The enforcers act on the bundle, never on the policy.** A verifier refuses a bundle that is
   unsigned, expired, or older than the last one it accepted.

## Cryptography: post-quantum, hybrid

A quantum computer would break Ed25519, ECDSA and RSA. notaio does not rely on them alone.

| What | How |
| --- | --- |
| Bundle signature | **Hybrid: Ed25519 and ML-DSA-65** (FIPS 204), in a DSSE envelope. A consumer requires both by default; one alone is refused. |
| Signing keys | Two non-exportable keys in **OpenBao transit**. notaio can ask for a signature; it can never read a key. |
| TLS | **TLS 1.3 with `X25519MLKEM768`** (ML-KEM, FIPS 203) to the Kubernetes API and to OpenBao, required by default. |
| Digests | SHA-256. |
| Freshness | Every bundle has a version and an expiry (15 minutes by default). Consumers refuse an older or expired one. |

Still classical, because the upstreams offer nothing else yet: the Sigstore signatures on images
and releases (ECDSA P-256), and the ServiceAccount token notaio logs in to OpenBao with. Roadmap
[06](.github/community/06-post-quantum-cryptography.md) tracks them.

## Built to say no

- **Four profiles** (Fortress, Hardened, Standard, Lab) set every knob in the threat model.
- **A `KnobGrant`** relaxes one knob by one step, for a limited time, with an approval. Never more.
- **An `ExposureCeiling`** is Security's approved maximum for a policy. Over it, nothing is signed.
- **No signer, no bundle.** notaio never publishes an unsigned bundle.
- **The controller cannot edit policies.** Its access is read-only, plus writing status.

## The resources

| Kind | Scope | What it is |
| --- | --- | --- |
| `SandboxProfile` | cluster | A preset (Fortress, Hardened, Standard, Lab): a step for every knob. |
| `SandboxPolicy` | namespace | Which groups get which profile, and what they may reach: audiences, egress, tools. |
| `KnobGrant` | namespace | One approved, time-boxed, one-step relaxation of one knob. |
| `ExposureCeiling` | namespace | Security's approved maximum exposure for one policy. |
| `SandboxAudience` | namespace | A service a policy can grant: how its credential is obtained, and the endpoints it is bound to. Off unless enabled. |
| `SandboxTrapCatalogue` | notaio's | The deployment's tripwires, signed like everything else. |

A policy looks like this:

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

## Get started

- **Install:** [the install guide](https://firestoned.github.io/notaio/guides/install/).
- **Check a policy in CI**, with the same checks the controller runs:

  ```sh
  notaio lint policies/                  # exit 1 on any error
  notaio lint --format sarif policies/   # for GitHub code scanning
  ```

- **Consume a bundle:** link `sandboxpolicy-bundle` and follow
  [the consumer guide](https://firestoned.github.io/notaio/guides/consume-a-bundle/).

## Status

**v0.x, not in production yet.** notaio runs on a test cluster, signs every bundle hybrid, and
requires post-quantum TLS. mediatore verifies its bundles, with enforcement in shadow mode for
now. mediatore-guest does not verify them itself yet, and whether the egress gateway will is
still open. See [ROADMAPS.md](ROADMAPS.md).

## Where it fits

notaio is one piece of AgentSandbox, which runs agent code in its own VM, with no way in and
one way out. Each project owns one boundary:

| Project | Owns |
| --- | --- |
| [banlieue](https://github.com/firestoned/banlieue) | VMs: warm pools, each VM handed to exactly one person. |
| [mediatore](https://github.com/firestoned/mediatore) | Identity: binds a person's login to their VM and mints short-lived tokens. |
| [mediatore-guest](https://github.com/firestoned/mediatore/tree/main/crates/mediatore-guest) | Inside the VM: the jail, the firewall, the agent's settings. |
| egress gateway | The only way out: the allowlist. |
| **notaio** | **The rules all of them enforce, signed.** |

notaio is a separate project on purpose: whoever holds the keys to the VMs must not also sign
the policy ([ADR-0001](docs/adr/0001-separate-project.md)). The full picture is in
[the architecture](docs/architecture.md) and the
[threat model mapping](docs/threat-model-mapping.md).

## Code

| Crate | What |
| --- | --- |
| `sandboxpolicy-types` | Plain data types. No Kubernetes. |
| `sandboxpolicy-api` | The six CRDs. |
| `sandboxpolicy-bundle` | Bundle format, signing, verification. **The only crate a consumer needs.** |
| `sandboxpolicy-core` | Knobs, profiles, lint rules, ceilings. Pure logic, no I/O. |
| `notaio` | The controller and the `notaio` CLI. |

```sh
make help       # every target
make test       # unit and integration tests, offline
make lint       # rustfmt and clippy, warnings denied
make kind-e2e   # deploy to a local kind cluster and run the e2e suites
```

Rust 1.89 or newer. Every dependency is permissive (`deny.toml`).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report
security issues privately: [SECURITY.md](SECURITY.md). Release notes are on each
[release](https://github.com/firestoned/notaio/releases).

## Licence

[Apache-2.0](LICENSE).
