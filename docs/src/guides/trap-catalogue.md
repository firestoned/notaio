# Publish the trap catalogue

For the platform operator who runs mediatore's tripwires and wants the deployment's own decoys
signed, reviewed and replay-protected (ADR-0033; mediatore ADR-0080).

A trap catalogue adds seed ports, host stems and suffixes, and variable names to every sandbox's
draw of decoys. Its value is that an attacker has not read it, so notaio keeps it in its own
namespace only and publishes it as a **Secret**, which Kubernetes' built-in `view` role cannot
read. The broker reads that one Secret; nothing else does.

## 1. Write the catalogue

In a private repository, reviewed like a policy. The fields are spelled as mediatore spells them:

```yaml
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxTrapCatalogue
metadata:
  name: deployment
  namespace: notaio-system     # notaio's own namespace: a catalogue anywhere else is never read
spec:
  ports: [47311]
  host_stems: ["acme-artifacts"]
  host_suffixes: [".acme-corp.internal"]
  variables:
    - { name: ACME_DEPLOY_TOKEN, generator: jwt_secret_hex }
```

No value is ever written: each variable names a generator from a fixed set, and the sandbox VM
generates the value. Leave `counts` out unless you mean to narrow every claim's draw.

Check it in CI with `notaio lint` (rules `L040` to `L042`, the consumer's exact bounds). A finding
names the field and the index, never the entry, so a CI log does not leak the catalogue.

## 2. Turn it on

1. Apply `deploy/trap-catalogue/notaio-traps.yaml`, with every `deployment` changed to your
   catalogue's name. It gives notaio `get` and `patch` on the one Secret `<name>-traps` in its
   namespace, and `create`, which Kubernetes cannot restrict by name.
2. Set `NOTAIO_TRAP_CATALOGUE=<name>` on the controller (`deploy/controller/20-deployment.yaml`).
3. Deliver the `SandboxTrapCatalogue` through your GitOps reconciler; the admission policy refuses
   anyone else.

`kubectl -n notaio-system get sbtraps` shows the published version and `Ready`. The Secret
`<name>-traps` holds the signed envelope under `traps.dsse.json`, with the version and digest as
annotations.

## 3. Point mediatore at it

On mediatore's side (its `docs/guides/deploying.md`): `tripwires.catalogue.source: bundle`, with
`namespace: notaio-system` and `name: <name>`, its Role `deploy/trap-catalogue/rbac.yaml` applied
in notaio's namespace, and both of notaio's public keys, Ed25519 and ML-DSA-65, under `policy.trusted_keys` (a
catalogue is refused by a consumer that trusts one alone, ADR-0030). The broker keeps a
version floor `traps/<name>`, so an older catalogue is refused even after a restart.

## What notaio refuses

| Status | Why |
| --- | --- |
| `Valid=False, InvalidCatalogue` | A finding (`L040` to `L042`): no new version is published, the last one serves until it expires |
| `Ready=False, NoSigner` | No signing key: nothing is published |
| `Ready=False, BundleNameTaken` | A Secret `<name>-traps` exists and is not notaio's |
| `Ready=False, SigningFailed` | The signer failed: the previous bundle is still what the broker holds |
