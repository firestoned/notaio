# ADR-0033: SandboxTrapCatalogue, the deployment's trap catalogue signed and kept in notaio's namespace

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Erick Bourgeois
- **Related:** ADR-0002 (the bundle contract); ADR-0004 (signing key custody); ADR-0005 (RFC 8785);
  ADR-0008 (the consumer's version floor); ADR-0011 (leader election, the Role pattern in the
  controller's own namespace); ADR-0018 (bundle lifetime); ADR-0020 (a kind of its own under its
  own payload type); ADR-0030 (hybrid signatures). In mediatore: ADR-0069 (the VM tripwires and the
  catalogue's shape), ADR-0080 (the catalogue read by the broker alone, the consumer of this kind).

## Context

mediatore's tripwires draw decoys on each sandbox VM from built-in seeds, generated entries and a
**deployment catalogue**: extra seed ports, host stems and suffixes, and variable names each with a
generator from a fixed set (mediatore ADR-0069 decision 4). The catalogue is worth exactly as much
as an attacker has not read it. mediatore ADR-0080 therefore moved it out of the policy bundle
(whose ConfigMaps every reader of a tenant namespace, and Kubernetes' built-in `view` role, can
read) into an object of its own, read by the broker alone, and asked notaio for two things:

- a kind of its own, `SandboxTrapCatalogue`, linted for shape and signed with the policy bundles'
  envelope and keys, under a payload type of its own so that no policy or audience bundle verifies
  as a catalogue, nor the reverse;
- publication as a **Secret** `<name>-traps`, key `traps.dsse.json`, in **notaio's own namespace**,
  which the broker reads through a Role granting `get` on that one name. A Secret, because `view`
  grants ConfigMaps and not Secrets; notaio's namespace, because notaio must gain no write in the
  broker's namespace, where the broker's own keys live.

mediatore already ships the unsigned half (`tripwires.catalogue.source: file`) and refuses
`source: bundle` at start until notaio carries the kind. The catalogue's content is mediatore's
wire type `TrapCatalogue` (`crates/mediatore-proto/src/trip.rs`), which the guest validates and
draws from unchanged.

## Decision

1. **A sixth kind, `SandboxTrapCatalogue`** (`sandbox.firestoned.io/v1alpha2`, namespaced, short
   name `sbtraps`). Its `spec` is the consumer's `TrapCatalogue`, field for field and in the
   consumer's own spelling, so a catalogue moves between mediatore's `source: file` JSON and this
   kind with no renaming:

   ```yaml
   apiVersion: sandbox.firestoned.io/v1alpha2
   kind: SandboxTrapCatalogue
   metadata:
     name: deployment
     namespace: notaio-system
   spec:
     ports: [47311]
     host_stems: ["acme-artifacts"]
     host_suffixes: [".acme-corp.internal"]
     variables:
       - { name: ACME_DEPLOY_TOKEN, generator: jwt_secret_hex }
     counts:                      # optional, each range optional
       credentials: { min: 3, max: 4 }
   ```

   The type is `sandboxpolicy_types::TrapCatalogue` (`crates/sandboxpolicy-types/src/traps.rs`):
   `ports` (u16), `host_stems`, `host_suffixes`, `variables[{name, generator}]` with the generator
   from the fixed set of eighteen, snake_case as mediatore spells it, and `counts` with optional
   `ports`, `routes` and `credentials` ranges of `{min, max}`. It carries no literal value: the
   guest generates every value. Unknown fields are refused wherever the type is parsed (the
   bundle, `notaio lint`).

   This is the one kind whose fields are snake_case. The alternative, camelCase in the CRD and a
   mapping to the consumer's spelling in the bundle, puts a translation on the signed path that
   either side could get wrong; the content is the consumer's wire type and is written as such.

2. **The same bounds as the consumer, as lint rules.** `TrapCatalogue::validate` returns every
   fault, and each is a finding under a stable code (`crates/sandboxpolicy-core/src/traps.rs`):

   | Code | Meaning |
   | ---- | ------- |
   | L040 | A trap catalogue list longer than its bound: 64 ports, host stems or variables; 32 host suffixes |
   | L041 | A trap catalogue entry outside its shape: a port of zero, a host stem that is not an RFC 1123 label, a host suffix that is not a dot and labels of at most 128 bytes, a variable name that is not an upper-case letter then at most 63 of `A-Z`, `0-9` and `_` |
   | L042 | Trap catalogue counts outside the built-in ranges (ports 2 to 5, routes 1 to 3, credentials 3 to 6) or with `min` above `max` |

   The bounds are the consumer's constants (`MAX_CATALOGUE_ENTRIES`, `MAX_CATALOGUE_SUFFIXES`,
   `MAX_CATALOGUE_SUFFIX_BYTES`, `MAX_TRAP_VARIABLE_BYTES`, `PORT_COUNT`, `ROUTE_COUNT`,
   `CREDENTIAL_COUNT`), restated under the same names; a test pins each value. A finding names
   the field and the index, never the entry: a catalogue's entries are its secret, and a finding
   travels to `status`, Events and CI logs. A catalogue with a finding publishes no new version.
   `notaio lint` applies the same rules at pull request time.

3. **Reconciled in notaio's own namespace only, and only the one named.** The controller
   reconciles `SandboxTrapCatalogue` only when `NOTAIO_TRAP_CATALOGUE` names one, and only that
   object in the controller's own namespace (`NOTAIO_NAMESPACE`). Unset, nothing is watched and
   nothing is published (opt-in, as audiences are under ADR-0020 decision 2). A
   `SandboxTrapCatalogue` in any other namespace is never read: its readers would be that
   namespace's, which is the exposure mediatore ADR-0080 exists to remove. One name, because a
   broker reads one catalogue (mediatore ADR-0080 decision 1); a second deployment runs its own
   notaio or uses the consumer's `source: file`.

4. **A signed catalogue bundle under its own type.** The compiled catalogue is a DSSE envelope
   with payload type `application/vnd.firestoned.sandboxtrapcatalogue.bundle.v1+json`, schema
   `sandbox.firestoned.io/trap-catalogue-bundle/v1`, canonical form RFC 8785 (ADR-0005), signed
   by the same signer and custody as the policy bundles (ADR-0004), always with both halves of
   the hybrid, Ed25519 and ML-DSA-65 (ADR-0030, release N+1: the catalogue first ships in the
   release where the signer holds both keys and the verifier requires both by default, so no
   catalogue signed with Ed25519 alone has ever existed). DSSE signs the payload type, so a policy or audience bundle can never verify as a
   catalogue bundle, nor the reverse. The content is `{ catalogue: { namespace, name, uid },
   traps: <the spec> }`; the payload is the shared meta (a version that moves only with the
   content digest, `issuedAt`, `notAfter` on the policy bundle's lifetime, ADR-0018), the schema,
   the content and its digest (`crates/sandboxpolicy-bundle/src/traps.rs`). The verifier
   (`verify_trap_catalogue_bundle`) checks, failing closed in this order: payload type,
   signature, schema, that the content holds no member its type does not model, the digest, the
   catalogue's bounds (decision 2, so a consumer never acts on a catalogue notaio's lint would
   have refused), the validity window.

5. **The floor.** A consumer keeps one version floor per catalogue under the name
   `traps/<name>` (`trap_catalogue_floor_name`), in the catalogue's namespace, with the rule of
   ADR-0008 (`next_trap_catalogue_floor`, `accept_trap_catalogue`): a lower version of the same
   incarnation is refused, a replay from an older incarnation is refused, and the floor is stored
   before the payload is used. A Kubernetes name never holds `/`, so a catalogue's floor can never
   be a policy's, and the prefix differs from an audience's (`audience/`).

6. **Distribution: a Secret in notaio's namespace.** notaio publishes the envelope to the Secret
   `<name>-traps` (type `Opaque`, key `traps.dsse.json`) in its own namespace, with the version
   and the content digest as annotations and the managed-by label, owned by the
   `SandboxTrapCatalogue`, by server-side apply. A Secret of that name that is not notaio's is
   never written (ADR-0003, decision 1, amended). The Secret and the object are the only places
   the catalogue rests in the cluster; notaio never logs an entry, and its findings name none.

7. **RBAC: a Role in notaio's namespace, nothing cluster-wide.** `deploy/trap-catalogue/notaio-traps.yaml`
   (opt-in, applied with `NOTAIO_TRAP_CATALOGUE`) grants the controller, in `notaio-system`:
   `get`, `list` and `watch` on `sandboxtrapcatalogues`; `get` and `patch` on
   `sandboxtrapcatalogues/status` and `update` on `sandboxtrapcatalogues/finalizers` for the one
   catalogue it names; `get` and `patch` on the one Secret `<name>-traps`; and `create` on Secrets,
   which Kubernetes cannot restrict by name (the leader Lease's pattern, ADR-0011). So notaio can
   create a Secret in its own namespace and can rewrite only the catalogue's. The ClusterRole is
   unchanged: notaio still reads no Secret anywhere else and writes nothing in any consumer's
   namespace. The consumer's read is the consumer's Role (mediatore's
   `deploy/trap-catalogue/rbac.yaml`), one `resourceNames` entry, in this namespace.

8. **Status like an audience.** `Valid` with the findings, `Ready`, the published version, digest
   and `notAfter`; refreshed before half the lifetime is gone, as every bundle is (ADR-0018).
   Events on transitions (ADR-0010).

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A tenant, or anyone bound to `view`, reads the catalogue and avoids it | I | Decisions 3, 6 and 7: the object and its Secret live in notaio's namespace only; a Secret is outside `view`; a catalogue elsewhere is never read |
| A policy or audience bundle replayed as a catalogue, or the reverse | S/T | Decision 4: a distinct DSSE payload type; the signature covers it |
| A catalogue narrowed below the built-in bounds, or carrying a field the consumer does not model | T/D | Decisions 1, 2 and 4: the consumer's type and bounds, checked at lint, at publication and again at verification; unknown members refused |
| An older, leaked catalogue replayed after it was changed | T | Decision 5: the floor per catalogue, ADR-0008's rule |
| notaio's new Secret write used against another Secret in its namespace | T/E | Decision 7: `get` and `patch` on the one name; `create` cannot overwrite an existing Secret |
| An entry leaked through a finding, a status, an Event or a log | I | Decision 2: findings name the field and the index only; the controller logs counts and versions only |
| A catalogue changed in the cluster by someone who can write the object | T | As for every kind: signed delivery of the source (ADR-0015) and the namespace's admission (ADR-0020 decision 12); the consumer trusts the signature only |

## Consequences

- mediatore can turn on `tripwires.catalogue.source: bundle`, with review and a replay floor that
  `source: file` cannot give.
- notaio gains a kind, a payload type, a schema, three lint codes, one environment variable and an
  opt-in Role with a Secret write in its own namespace. The ClusterRole does not change.
- The catalogue is readable by notaio's namespace administrators and by the source repository's
  readers: the narrowest set that can review it (mediatore ADR-0080).
- A schema change to `TrapCatalogue` in mediatore is a schema change here first: a new
  `trap-catalogue-bundle/v2`, never a silent extension, since unknown members are refused.
- The CALM step is deferred, as for every ADR until the model is bootstrapped:
  `docs/architecture.md` carries this change.

## Alternatives rejected

- **The catalogue as a `traps` section of each policy bundle** (mediatore ADR-0069 decision 4 as
  first written): its readers are the policy namespace's (mediatore ADR-0080).
- **A ConfigMap, as every other bundle is published**: the `view` role reads ConfigMaps.
- **Publishing into the broker's namespace**: a Role there that can create Secrets could overwrite
  the broker's own keys (mediatore ADR-0080).
- **Catalogues in any namespace**, like audiences: each would be read by that namespace's readers.
- **camelCase in the CRD with a mapping in the bundle**: decision 1.

## What must be proven

- `sandboxpolicy-types`: every bound, at its edge, accepted and refused, and the constants equal
  to the consumer's.
- `sandboxpolicy-core`: `L040`, `L041`, `L042`, each with a passing and a failing case, and no
  finding that contains an entry.
- `sandboxpolicy-bundle`: canonical bytes pinned by a golden digest; a catalogue bundle refused
  under a policy or audience payload type and a policy or audience bundle refused as a catalogue;
  an untrusted key, a digest mismatch, an unknown member, an out-of-bounds catalogue, the floor.
- The controller: the compile and status decision as a pure function (`evaluate_trap_catalogue`);
  on a cluster, `e2e_traps` (`make kind-e2e-traps`): the Secret published, owned and verified, kept
  on a finding, deleted with its object, a catalogue elsewhere never read, the Role's reach asked of
  the API server; `e2e_rbac`: no Secret access without the Role.
- `notaio lint` covers the same rules.
