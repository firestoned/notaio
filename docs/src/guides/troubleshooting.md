# Troubleshooting

Start from the policy's `Ready` condition: its reason says which gate stopped it.

```sh
kubectl -n <ns> get sandboxpolicy <name> \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
kubectl -n <ns> describe sandboxpolicy <name>     # the same, plus recent Events
```

A policy, audience or profile that publishes despite a lint warning says so in its `Valid`
condition: `True`, reason `Valid`, and a message naming each warning with its code and field
(`policy has no lint error, with warnings: L010 subjects.groups: ...`). Without warnings the
message is `passes every lint rule`. `notaio lint` reports the same warnings before you apply.

## By `Ready` reason

| Reason | What it means | What to do |
| --- | --- | --- |
| `Published` | Signed and published. | Nothing. If a consumer still has an older version, look at the consumer. |
| `ProfileNotFound` | `spec.profileRef` names no SandboxProfile. | Fix the name; `kubectl get sandboxprofiles` lists them. |
| `InvalidProfile` | The profile fails lint. | `kubectl describe sandboxprofile <name>`: its `Valid` condition has the findings. Fix the profile; every policy using it recovers. |
| `InvalidPolicy` | The policy breaks a rule against its effective knobs. | The message lists each finding with its code and field. Run `notaio lint` on the file. |
| `NoApprovedCeiling` | No ExposureCeiling with the policy's name and namespace. | Add one, approved by Security: [Approve an exposure ceiling](approve-a-ceiling.md). |
| `CeilingNotApproved` | The ceiling has no `Security` approval with a reference (`L016`), an approval's reference is not an `https://` link to the review or is outside the allowed prefixes (`L048`), or its `sandbox.firestoned.io/ceiling-serial` is not a decimal integer from 1 up (`L045`). | Add the approval, with a link to the pull request as its reference; write the serial as a plain number in quotes. |
| `CeilingSerialBelowRecorded` | The ceiling's serial is below the policy's `status.ceilingSerial`, or it has none once one was recorded: an older ceiling was applied. | Find out how: with signed delivery, whether the ceilings tag was moved to an older artifact. Restore the newest ceiling, or publish one with a serial at least as high. Never lower `status.ceilingSerial` to make it pass. |
| `ExposureAboveCeiling` | The policy, grants included, reaches more than its ceiling, or runs on a profile the ceiling's `profiles` does not list, an empty list included (`L046`). | Compare `status.maxExposure` and `profileRef` with the ceiling; narrow the policy, or widen the ceiling with Security. A new grant or a profile change is a common cause. |
| `NotCanonical` | The content has a number RFC 8785 cannot represent exactly. | Look for a value above 2^53 or a fraction; budgets are the usual place. |
| `NoSigner` | No signer is configured. | The Deployment has neither `NOTAIO_OPENBAO_ADDR` nor a development key. See [Install](install.md). |
| `SigningFailed` | OpenBao refused or could not be reached. The previous bundle stays. | See below. |
| `BundleNameTaken` | A ConfigMap named `<policy>-bundle` (or `<audience>-audience`) already exists and is not notaio's: it has no `app.kubernetes.io/managed-by: notaio` label. notaio leaves it untouched. | Rename the policy or audience, or remove that ConfigMap. |
| `FailOpenRefused` | The fail-open guard caught a bundle the evaluator should never have produced. | A bug in notaio: [report it](../security/index.md) with the policy, its grants and ceiling. |

## A grant is not applied

```sh
kubectl -n <ns> get knobgrants
kubectl -n <ns> describe knobgrant <name>     # the Applied condition has the findings
```

`Rejected` lists the codes: `L011` (not exactly one step, or the knob is already relaxed), `L012`
(expires too far out, counted from the grant's creation, so waiting does not fix it: shorten
`expiresAt`, or create a new grant), `L013` (an approval missing), `L048` (an approval's reference is not a link to the review), or `L003` (it would complete a toxic
combination). `Pending` usually means its `policyRef` names no policy in the namespace.

## Signing fails

The policy's `SigningFailed` message is the signer's error, also in the controller's log:

```sh
kubectl -n notaio-system logs deploy/notaio | grep -i openbao
```

| The message starts with | Likely cause |
| --- | --- |
| `cannot reach OpenBao` | The address, the NetworkPolicy egress rule to OpenBao, or TLS: ConfigMap `openbao-ca` must hold the CA that signed OpenBao's certificate. |
| `OpenBao answered 503` | OpenBao is sealed, usually after a restart. With a Shamir seal, unseal it; with an auto-unseal seal, its log says why it could not (for `static`: the key file missing, or `message authentication failed` for a wrong key). notaio recovers on its own once it is unsealed. See [unsealing](openbao-signer.md#unsealing-after-a-restart). |
| `OpenBao answered 403`, or `OpenBao refused the token` | The Kubernetes auth role does not match (ServiceAccount `notaio`, namespace `notaio-system`, audience `openbao`), or its policy does not allow `update` on `transit/sign/<key>`. The body says which. |
| `OpenBao answered 500: ... requested version for signing is higher than the latest key version` | `NOTAIO_OPENBAO_KEY_VERSION` (or `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION`) names a version the key does not have yet. An older version below the key's `min_encryption_version` is refused too. |
| `... but NOTAIO_OPENBAO_KEY_VERSION pins v<N>`, or `NOTAIO_OPENBAO_ML_DSA_KEY_VERSION` | OpenBao signed with another version than the pin. Nothing was published; check the key's configuration in OpenBao. |
| `signer configuration` | Usually the projected token file is missing: check the Deployment's `openbao-token` volume. |
| `unexpected response from OpenBao` | A key is not of its expected type (`notaio` must be `ed25519`, `notaio-mldsa` must be `mldsa-65`; a wrong type shows as `transit signature is <N> bytes, not <M>`), or a proxy rewrote the answer. |

## The pod does not start or is not ready

| Symptom | Cause |
| --- | --- |
| Stuck in `ContainerCreating`, `FailedMount` Events | ConfigMap `openbao-ca` is missing in `notaio-system`. |
| Exits at start: both signers configured | The Deployment has both `NOTAIO_OPENBAO_ADDR` and `NOTAIO_SIGNING_KEY_FILE`; notaio refuses to guess which key signs. |
| Exits at start: `signer configuration: NOTAIO_OPENBAO_ML_DSA_KEY is required: notaio signs hybrid, Ed25519 and ML-DSA-65, never with an Ed25519 key alone (ADR-0030)` | The OpenBao signer has no ML-DSA-65 key. Since v0.13 the controller refuses an Ed25519 key alone: create `notaio-mldsa` and set the variable ([Set up the OpenBao signer](openbao-signer.md#1-the-key)). |
| Exits at start: the same message naming `NOTAIO_SIGNING_ML_DSA_KEY_FILE` | The development signer has no ML-DSA-65 seed beside its Ed25519 one: add `mldsa-seed` to the signing Secret (`deploy/signer/development-patch.yaml`). |
| Exits at start: `NOTAIO_OPENBAO_ML_DSA_KEY names the Ed25519 key` | Both variables name the same transit key; a hybrid needs two. |
| Running, but `could not probe the TLS key exchange` with `TLS handshake: received fatal alert: HandshakeFailure` in its error, and signing or API calls fail | The server (OpenBao before 2.7, or a Kubernetes API server before 1.33) offers no post-quantum key exchange group, and the controller offers only those by default. Upgrade the server. Until then, set `NOTAIO_TLS_REQUIRE_PQ=false`: the controller falls back to a classical group and logs `TLS key exchange is classical: the server offers no post-quantum group (ADR-0031)` at `warn`. |
| Exits at start: binding the health and metrics listener | Port 8080 is taken, or `NOTAIO_HTTP_ADDR` is invalid. |
| Exits at start: `NOTAIO_POD_NAME is required` | The Deployment lost its downward API env; it is the replica's identity in leader election. |
| Restarts with `stopped leading` in the last log | The leader could not renew its Lease for 10 seconds (the API server was unreachable or slow, or a renewal did not answer in time), or found another holder. It restarts as a follower; one restart is normal after an API server outage. A warning `the Lease this replica held is now held by another identity` names the new holder. |
| Exits at start: `the Kubernetes client configuration sets insecure-skip-tls-verify` | The kubeconfig the controller was given does not check the API server's certificate, and the controller refuses it. Give the kubeconfig the cluster's `certificate-authority` instead. In a cluster the controller uses its service account's CA and never sees this. |
| Running, `signing bundles with a DEVELOPMENT key read from disk` at `warn` | The development signer is configured. It is for local experiments only; `notaio_signer_configured{kind="development"}` is 1, and the shipped `NotaioDevelopmentSigner` alert fires. Configure the OpenBao signer for anything else. |
| Restarts with `the SandboxAudience cache had no full list after 120s` in the last log | The new leader could not list SandboxAudience objects within two minutes. It gives the Lease up and restarts, so the other replica can try. Check its RBAC and the NetworkPolicy egress to the API server. |
| Running, `/readyz` 503 | The controller cannot list a kind: check its RBAC and the NetworkPolicy egress to the API server. |
| `ImagePullBackOff` | The image reference; install from a release manifest, which pins it by digest. |

## Nothing reconciles, though both pods are ready

Only the replica holding the Lease reconciles. See who holds it:

```sh
kubectl -n notaio-system get lease notaio -o jsonpath='{.spec.holderIdentity}{"\n"}'
kubectl -n notaio-system logs <pod> | grep -i lease
```

No holder, and `Lease check failed` in the logs, means neither replica can create or update it:
check the `notaio-leader` Role and RoleBinding in the controller's namespace.

A holder that is neither pod, with `the Lease carries values notaio does not take as written` at
`warn` in the logs, means something other than notaio wrote the Lease, with a renew time far in
the future or a duration out of range. The replicas count such a Lease as lasting the normal 15
seconds from when they first saw it, then take it over. Find out what wrote it: only notaio's
service account should be able to.

## An object is ignored, with `skipped an object that does not decode` in the logs

The object is in the cluster, but its content does not decode into its kind: a value out of range
for its field, or a timestamp the controller cannot parse. The CRDs refuse such values, so it was
stored under an older CRD or by something that bypasses validation. The controller skips it, keeps
reconciling everything else, and counts it in `notaio_undecodable_objects_total{kind}`. A policy in
this state is not reconciled, so its last bundle expires. The log line names the kind, namespace,
name and what was refused; fix the field or delete the object.

## A policy never gets a status, or keeps an old one

The controller can only write ConfigMaps in namespaces that have the `notaio-bundles` Role and
RoleBinding. Without them the publish fails before the status is written, so a new policy shows no
`Ready` condition at all, `notaio_reconcile_errors_total` rises, and the logs show a 403 on
`configmaps`. See [Install](install.md#5-allow-bundle-writes-and-lock-down-direct-edits).
