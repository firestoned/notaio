# Observe notaio

notaio serves `/healthz`, `/readyz` and `/metrics` on port 8080 and records Kubernetes Events on
transitions. Nothing else listens.

## Scraping

The NetworkPolicy admits port 8080 only from the namespace named in its ingress rule, `monitoring`
by default; change it to wherever Prometheus runs. There is no Service: scrape the pod directly.
With the Prometheus Operator (`honorLabels` keeps the `namespace` label notaio sets, the policy's
namespace; without it Prometheus replaces it with `notaio-system` and moves the policy's to
`exported_namespace`):

```yaml
apiVersion: monitoring.coreos.com/v1
kind: PodMonitor
metadata:
  name: notaio
  namespace: notaio-system
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: notaio
  podMetricsEndpoints:
    - port: http
      path: /metrics
      # notaio's `namespace` label is the policy's namespace; keep it over the pod's own.
      honorLabels: true
```

With plain Prometheus, a `kubernetes_sd_configs` job of role `pod` in namespace `notaio-system`,
keeping pods labelled `app.kubernetes.io/name=notaio` and port name `http`, does the same.

## The metrics

Every metric, its labels and its meaning are in the [Metrics reference](../reference/metrics.md),
generated from what notaio serves. Two must stay at 0: `notaio_relaxations_past_expiry` and
`notaio_fail_open_total`. One must stay at 1: `notaio_admission_installed`, for each of the two
admission policies. `notaio_signer_configured{kind}` is 1 for the signer in use (`openbao`,
`development` or `none`). `notaio_signing_failures_total` and `notaio_bundles_republished_total`
carry the `kind` of the object (`SandboxPolicy`, `SandboxAudience`, `SandboxTrapCatalogue`).
`notaio_audience_catalog_enabled` says whether audience definitions are checked (1) or not (0).
Gauges are computed at scrape time, so a deleted object leaves no stale
series. Counters reset when the pod restarts. The must-be-zero series exist at 0 from the start,
and the admission series at 0 until the first check finds the policies, so an alert compares a
value, not an absence.

### Admission policies

At startup, and every five minutes after, each replica reads the two admission policies of the
release's admission manifest (`sandbox-policy-gitops-only` and `sandbox-status-notaio-only`) and
their bindings, by name, and sets `notaio_admission_installed{policy}` to 1 when the policy and
its binding are installed, the binding denies (`validationActions` includes `Deny`) and selects
no subset of namespaces or objects, and the policy matches every policy kind it must. Anything
else, including a policy it cannot read, is 0 and a warning naming what is wrong:

```text
WARN admission policy not installed or not enforcing: ... policy="sandbox-policy-gitops-only"
     findings=["the policy does not match CREATE of sandboxtrapcatalogues", ...]
```

The check is a report. notaio keeps signing without the policies: they protect the objects notaio
reads, and refusing to sign would turn a missing policy into an outage for every consumer.
A copy of the policies from an older release, which predates a kind, shows here as a
`does not match` finding for that kind. Keep the shipped names: a policy installed
under another name is reported as missing.

`notaio_undecodable_objects_total{kind}` counts objects a watch skipped because they do not decode
into their kind. The controller keeps working without them, but such an object is never reconciled
and gets no status, so the log line `skipped an object that does not decode`, which names its kind,
namespace and name, is the only other place it shows. Every watch of a kind counts it, and again on
every relist, so alert on an increase rather than a value.

## Alert rules

`deploy/monitoring/notaio-alerts.yaml` ships these rules as a Prometheus Operator
`PrometheusRule`. It is optional and separate from the install manifest, so a cluster without the
operator installs notaio unchanged:

```sh
kubectl apply -f deploy/monitoring/notaio-alerts.yaml
```

kube-prometheus-stack selects rules by its Helm release's `release` label unless
`ruleSelectorNilUsesHelmValues` is false; add that label to the file's metadata if your
Prometheus needs it. Without the operator, copy `spec.groups` into a Prometheus rule file. A test
in the repository fails when a rule reads a metric notaio does not serve, so the rules move with
the metrics.

```yaml
--8<-- "deploy/monitoring/notaio-alerts.yaml"
```

`NotaioNoLeader` sums across replicas: exactly one should report 1. A take-over takes up to the
Lease's 15 seconds, so two minutes rules out a normal failover.

`NotaioBundleRepublished` fires when notaio found a published bundle object missing, or with a
version or digest other than the one it recorded, and wrote it again. notaio watches the
bundle ConfigMaps it publishes and also checks every published object at least once a minute, so a
deleted bundle is back within seconds, or within about a minute where the namespace's
`notaio-bundles` Role has no `list` and `watch`. Something outside notaio deleted or edited it: find
out what. `NotaioDevelopmentSigner` fires when the
controller signs with a development key read from disk, which is for local experiments only; the
controller also logs a warning at startup when it does.

The audience and trap catalogue bundles have their own expiry gauges and alerts, read the same
way as the policies'.

`NotaioRelaxationPastExpiry` waits five minutes because the gauge is briefly non-zero between an
expiry and the reconcile it schedules. A bundle normally refreshes at half its lifetime, so
`NotaioBundleNearExpiry`, under a quarter left, means a refresh was missed, whatever the lifetime
(`notaio_bundle_lifetime_seconds`). With the default 15 minutes it fires about four
minutes before the bundle expires; `NotaioSigningFailing` usually fires first.

## Dashboard

`deploy/monitoring/` holds a Grafana dashboard over these metrics, in four rows:

| Row | Shows |
| --- | --- |
| Health | replicas up, leaders (exactly one), fail-open refusals, signing failures, relaxations past expiry, reconcile errors |
| Policies | policies by `Ready` reason, objects failing lint by kind, bundles published over time |
| Bundles | each policy's time to `notAfter`, and its bundle's age (a sawtooth at half the lifetime is healthy) |
| Relaxations | knob grants by phase, and each active grant by time to expiry and by age |

With kube-prometheus-stack, Grafana's dashboard sidecar loads it from a ConfigMap labelled
`grafana_dashboard: "1"`. The ConfigMap is in `notaio-system`, so the sidecar must search there
(`grafana.sidecar.dashboards.searchNamespace: ALL`, the chart's default):

```sh
kubectl apply -k deploy/monitoring
```

Without the sidecar, import `deploy/monitoring/notaio-dashboard.json` in Grafana and pick the
Prometheus data source when asked.

## The signing record

Every bundle notaio signs, for a policy, an audience or the trap catalogue, logs one `info` line
after the signer returned both signatures and before the bundle is written:

```json
{"level":"INFO","fields":{"message":"bundle signed for publishing",
  "kind":"SandboxPolicy","namespace":"team-docs","name":"docs-agent",
  "uid":"5f0c...","version":12,"content_digest":"sha256:9b1e...",
  "not_after":"2026-12-21T13:15:00Z","key_ids":"notaio:v3,notaio-mldsa:v2",
  "signed_sha256":"sha256:41d7..."}}
```

`signed_sha256` is the SHA-256 of the exact bytes sent to the signer: the DSSE pre-authentication
encoding of the payload, which both halves of the hybrid sign. Set `NOTAIO_LOG_JSON=1` and ship
the controller's logs somewhere durable to keep the record.

A signing failure logs a warning with the same `kind`, `namespace`, `name` and `uid`, and a
reconcile that fails logs `reconcile failed, retrying` with the object's `kind`, `namespace` and
`name`. A retried OpenBao request logs inside a `sign` span that names the object.

### Matching the record against OpenBao's audit log

OpenBao's audit device records every `transit/sign` request, but by default it stores the
request's `input` as an HMAC. List `input` as a non-HMAC key on the transit mount, so the audit log
carries it as sent. It is the base64 of the bytes to sign, not a secret: those bytes are the
payload notaio publishes anyway.

```sh
bao secrets tune -audit-non-hmac-request-keys=input transit/
```

Then each `transit/sign/<key>` request in the audit log has a line in notaio's record with the same
digest, two requests per line (one per key of the hybrid):

```sh
# The digest of each signing request in the audit log.
jq -r 'select(.type == "request" and (.request.path | startswith("transit/sign/")))
       | .request.data.input' audit.log \
  | while read -r input; do printf '%s' "$input" | base64 -d | sha256sum | sed 's/^/sha256:/; s/ .*//'; done \
  | sort -u > signed-by-openbao.txt

# The digests notaio recorded.
jq -r 'select(.fields.message == "bundle signed for publishing") | .fields.signed_sha256' notaio.log \
  | sort -u > signed-by-notaio.txt

# Signatures OpenBao made that notaio has no record of.
comm -23 signed-by-openbao.txt signed-by-notaio.txt
```

Anything `comm` prints is a signature made with notaio's key that notaio did not ask for, or asked
for and logged nowhere you kept: investigate it as a use of the signing key outside notaio. A
request that failed is in the audit log with an error response and has no record line; filter the
audit log on responses without an error to leave those out.

### Who wrote a policy object, and who reached notaio's identity

GitOps-only admission admits a change by the username that makes it. It cannot tell your GitOps
reconciler from someone acting as it: through impersonation, a token minted for its
ServiceAccount, or root on its node. The API server's audit log can, because it records the
authenticated user of every request and, under impersonation, the identity impersonated. notaio
does not read it; record it yourself. A rule set for the kube-apiserver's audit policy:

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  # Every write to the six policy kinds.
  - level: Metadata
    verbs: ["create", "update", "patch", "delete", "deletecollection"]
    resources:
      - group: sandbox.firestoned.io
  # Every way to act as notaio's ServiceAccount or as an applier: a minted token, a changed
  # Deployment, an exec into a running Pod.
  - level: Metadata
    namespaces: ["notaio-system", "flux-system"]
    verbs: ["create", "update", "patch"]
    resources:
      - group: ""
        resources: ["serviceaccounts/token", "pods/exec", "pods/ephemeralcontainers"]
      - group: apps
        resources: ["deployments"]
  # A change to an admission policy or its binding.
  - level: Metadata
    verbs: ["create", "update", "patch", "delete"]
    resources:
      - group: admissionregistration.k8s.io
        resources: ["validatingadmissionpolicies", "validatingadmissionpolicybindings"]
```

Writes to the policy kinds that did not come from Flux's kustomize-controller, acting as itself or
impersonating a Kustomization's ServiceAccount, are the ones to investigate:

```sh
jq -c 'select(.stage == "ResponseComplete" and .objectRef.apiGroup == "sandbox.firestoned.io"
              and (.objectRef.subresource // "") == ""
              and (.verb | test("create|update|patch|delete"))
              and .user.username != "system:serviceaccount:flux-system:kustomize-controller")
       | {verb, user: .user.username, as: .impersonatedUser.username,
          resource: .objectRef.resource, namespace: .objectRef.namespace, name: .objectRef.name,
          code: .responseStatus.code}' kube-apiserver-audit.log
```

The filter leaves out the `status` subresource, which notaio writes under its own ServiceAccount.
A token request for an applier's or notaio's ServiceAccount from anyone but a kubelet
(`system:node:*`) is a credential minted outside its Pod. To tie a write to what notaio then
signed, join on namespace and name with the signing record above.

## Events

```sh
kubectl get events -A --field-selector reportingComponent=notaio
kubectl -n team-docs describe sandboxpolicy docs-agent    # Events at the bottom
```

| Object | Reason | Type | When |
| --- | --- | --- | --- |
| SandboxPolicy | `Published` | Normal | a new bundle version is published |
| SandboxPolicy | the `Ready` reason | Warning | `Ready` turns false, or its reason changes |
| KnobGrant | `Expired` | Normal | the grant lapses |
| KnobGrant | `Rejected` | Warning | the grant breaks a rule |
| KnobGrant | `Applied` | Normal | the grant applies again after it was rejected or lapsed |
| SandboxProfile | `Invalid` | Warning | the profile turns invalid, or its findings change |

A steady state records nothing, so Events are a log of changes, not a heartbeat. Events for
cluster-scoped profiles are in the `default` namespace.

## Health

`/healthz` is 200 while the process serves, and is the liveness probe. `/readyz` is 503 until the
controller has its first full list of profiles, policies and grants, then 200; it is the readiness
probe. Neither says anything about OpenBao: a sealed OpenBao shows as `SigningFailed`, not as an
unready pod, because restarting notaio would not help.
