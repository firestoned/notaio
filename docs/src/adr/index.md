# Architecture Decision Records

notaio is built ADR first (Architecture Driven Development): a decision is recorded here before the
code that implements it, and every implemented ADR ends with a full pass over the
[Threat Model Mapping](../security/threat-model-mapping.md).

| ADR | Title |
| --- | --- |
| [ADR-0001](0001-separate-project.md) | notaio is a separate project |
| [ADR-0002](0002-bundle-contract.md) | The bundle contract |
| [ADR-0003](0003-bundle-distribution.md) | Bundle distribution through a ConfigMap, relayed to guests by mediatore |
| [ADR-0004](0004-signing-key-custody.md) | The production signing key lives in OpenBao transit |
| [ADR-0005](0005-canonical-form-rfc-8785.md) | The bundle content is canonicalised with RFC 8785 |
| [ADR-0006](0006-notaio-lint-cli.md) | `notaio lint`, the policy check for pull requests |
| [ADR-0007](0007-exposure-ceiling.md) | ExposureCeiling, the approved maximum exposure of a policy |
| [ADR-0008](0008-consumer-version-floor.md) | The consumer's persisted version floor |
| [ADR-0009](0009-release-and-supply-chain.md) | Release images and their supply chain |
| [ADR-0010](0010-health-metrics-and-events.md) | Health, metrics and Events |
| [ADR-0011](0011-leader-election.md) | Leader election and replicas |
| [ADR-0012](0012-image-scanning-and-vex.md) | Image scanning and VEX |
| [ADR-0013](0013-bundle-v3-routes-and-v1alpha2.md) | Bundle v3, routes per audience, and API v1alpha2 |
| [ADR-0014](0014-consumer-distribution.md) | How consumers get the bundle crates |
| [ADR-0015](0015-signed-policy-delivery.md) | Policies delivered as signed OCI artifacts |
| [ADR-0016](0016-source-in-the-bundle.md) | The source of a policy, recorded in its bundle |
| [ADR-0017](0017-audience-classification.md) | Audience classification, so Lab policies reach lab audiences only |
| [ADR-0018](0018-tightening-latency.md) | Tightening latency: a shorter, bounded bundle lifetime |
| [ADR-0019](0019-resource-sizes.md) | Resource sizes for K2.4 |
| [ADR-0020](0020-sandbox-audience.md) | SandboxAudience, an audience defined by the platform or by a team, signed like a policy |
| [ADR-0021](0021-status-written-only-by-notaio.md) | Status is written only by notaio |
| [ADR-0022](0022-a-registry-audience-marked-by-role.md) | A registry audience, marked by `role` on the definition |
| [ADR-0023](0023-composed-policies.md) | A policy composed of others, signed as one bundle |
| [ADR-0024](0024-subjects-in-the-signed-bundle.md) | The policy's subjects in the signed bundle, in schema v4 |
| [ADR-0025](0025-a-ceiling-shared-by-several-policies.md) | A ceiling shared by several policies, in a namespace of its own |
| [ADR-0026](0026-bundle-schema-v4-and-its-rollout.md) | Bundle schema v4 and its rollout: one migration, consumers first, three releases |
| [ADR-0027](0027-a-signed-digest-for-the-ca-reference.md) | A signed digest for an audience's CA reference |
| [ADR-0028](0028-a-pull-only-registry-is-outside-the-audience-set.md) | A pull-only registry is outside K5.3's audience set |
| [ADR-0029](0029-a-signed-mark-that-skips-tripwire-body-checks.md) | A signed mark that skips tripwire body checks on an audience |
| [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md) | Hybrid bundle signatures, Ed25519 and ML-DSA-65 |
| [ADR-0031](0031-post-quantum-key-exchange-for-the-controller.md) | Post-quantum key exchange for the controller |
| [ADR-0032](0032-sha-256-stays-for-digests.md) | SHA-256 stays for digests |
| [ADR-0033](0033-sandboxtrapcatalogue-a-signed-trap-catalogue-in-notaios-namespace.md) | SandboxTrapCatalogue, the deployment's trap catalogue signed and kept in notaio's namespace |
| [ADR-0034](0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md) | A signed key exchange setting, `hybrid-first` or `hybrid-only`, for the upstreams an audience or a direct egress entry names |
| [ADR-0035](0035-small-dependency-use-is-brought-into-the-repository.md) | A dependency notaio uses less than 500 lines of is written or copied into the repository instead |
| [ADR-0036](0036-a-signed-confinement-for-the-command-jail-its-ceiling-on-the-profile.md) | A signed confinement for the command jail, its ceiling on the profile (Proposed) |
| [ADR-0037](0037-one-undecodable-object-never-stops-a-watch.md) | One undecodable object never stops a watch; CRD integer and timestamp bounds |
| [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md) | A bundle version is taken only from a published envelope that verifies |
| [ADR-0039](0039-endpoint-rule-paths-and-lists-are-bounded.md) | Endpoint rule paths and lists are bounded; coverage is matched in polynomial time |
| [ADR-0040](0040-admission-policies-ship-with-every-release-and-every-publish-is-logged.md) | Admission policies ship with every release and their absence is reported; every publish is logged |
| [ADR-0041](0041-each-delivery-identity-admitted-for-its-own-kinds-and-notaios-identity-only-from-its-deployment.md) | Each delivery identity is admitted for its own kinds, and notaio's identity runs only from its Deployment |
| [ADR-0042](0042-read-access-is-bounded-to-get-and-head.md) | Read access is bounded to GET and HEAD, and the ceiling sees the methods |
| [ADR-0043](0043-a-ceiling-serial-never-goes-backwards.md) | A ceiling carries a serial, and notaio never lets it go backwards |
| [ADR-0044](0044-the-verifier-bounds-an-envelope-before-it-decodes-it.md) | The verifier bounds an envelope before it decodes it |
| [ADR-0045](0045-a-signed-envelope-is-verified-before-it-is-published.md) | A signed envelope is verified under the signer's own keys before it is published |
| [ADR-0046](0046-nothing-is-published-before-its-gates.md) | Nothing is published before its gates, and the inputs to a build are pinned |
| [ADR-0047](0047-a-grant-lifetime-is-measured-from-its-creation.md) | A grant's lifetime is measured from its creation, and its activation is an Event |
| [ADR-0048](0048-the-ceiling-names-the-profiles-it-approves.md) | The ceiling names the profiles it approves |
| [ADR-0049](0049-an-endpoint-host-has-one-spelling.md) | An endpoint host has one spelling, and a numeric one is an IP literal |
| [ADR-0050](0050-the-leader-and-the-api-server-connection-trust-no-value-they-cannot-bound.md) | The leader and the API server connection trust no value they cannot bound |
| [ADR-0051](0051-published-objects-are-checked-every-minute-and-the-alert-rules-ship.md) | Published objects are checked every minute, and the alert rules ship |
| [ADR-0052](0052-openbao-custody-keeps-no-standing-root-token.md) | OpenBao custody keeps no standing root token, and says what the seal gives |
| [ADR-0053](0053-the-audience-verifier-checks-content-as-signed.md) | The audience verifier checks content as signed, and a consumer bounds lifetime to what its controller signs |
| [ADR-0054](0054-the-floor-records-the-content-it-accepted-at-each-version.md) | The floor records the content it accepted at each version |
| [ADR-0055](0055-a-changed-bundles-version-is-never-below-the-clock.md) | A changed bundle's version is never below the clock |
| [ADR-0056](0056-an-approval-reference-is-a-link-to-a-review-under-an-allowed-prefix.md) | An approval reference is a link to a review, under the prefixes the operator allows |
| [ADR-0057](0057-the-signing-and-admission-bars-are-stated-as-the-permissions-that-reach-them.md) | The signing and admission bars are stated as the permissions that reach them |
| [ADR-0058](0058-the-conformance-schemas-carry-the-verifiers-bounds.md) | The conformance schemas carry the verifier's bounds |
| [ADR-0059](0059-a-token-for-notaio-only-to-its-pods-and-none-for-an-impersonated-applier.md) | A token for notaio is issued only to its Pods, and none for an impersonated applier |
| [ADR-0060](0060-the-published-bundles-are-watched-in-each-policy-namespace.md) | The published bundles are watched, in each policy namespace |

ADRs live in [`docs/adr/`](https://github.com/firestoned/notaio/tree/main/docs/adr) in the
repository and are never renumbered.
