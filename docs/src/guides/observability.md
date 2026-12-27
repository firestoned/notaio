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
admission policies. `notaio_audience_catalog_enabled` says whether audience definitions are
checked (1) or not (0). Gauges are computed at scrape time, so a deleted object leaves no stale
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

## Alerts to start from

```yaml
groups:
  - name: notaio
    rules:
      - alert: NotaioFailOpenRefused
        expr: increase(notaio_fail_open_total[1h]) > 0
        labels: { severity: critical }
        annotations:
          summary: "notaio refused to sign a bundle the evaluator produced ({{ $labels.check }}): a bug"
      - alert: NotaioRelaxationPastExpiry
        expr: notaio_relaxations_past_expiry > 0
        for: 5m
        labels: { severity: critical }
        annotations:
          summary: "An active relaxation is past its expiry"
      - alert: NotaioSigningFailing
        expr: increase(notaio_signing_failures_total[15m]) > 0
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "notaio cannot sign: is OpenBao sealed or unreachable?"
      - alert: NotaioBundleNearExpiry
        expr: >
          notaio_bundle_expires_in_seconds
            < on (pod) group_left () (0.25 * notaio_bundle_lifetime_seconds)
        for: 1m
        labels: { severity: warning }
        annotations:
          summary: "Bundle for {{ $labels.namespace }}/{{ $labels.policy }} has under a quarter of its lifetime left"
      - alert: NotaioPoliciesNotPublished
        expr: sum(notaio_policies{reason!="Published"}) > 0
        for: 30m
        labels: { severity: info }
      - alert: NotaioUndecodableObject
        expr: increase(notaio_undecodable_objects_total[15m]) > 0
        labels: { severity: warning }
        annotations:
          summary: "A {{ $labels.kind }} does not decode and is skipped: see the controller log for its name"
      - alert: NotaioNoLeader
        expr: sum(notaio_leader) != 1
        for: 2m
        labels: { severity: critical }
        annotations:
          summary: "notaio has {{ $value }} leaders: nothing is being signed, or two replicas both lead"
      - alert: NotaioAdmissionNotInstalled
        expr: min by (policy) (notaio_admission_installed) < 1
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "Admission policy {{ $labels.policy }} is not installed or not enforcing: policy objects or their status can be changed outside GitOps"
      - alert: NotaioDown
        expr: absent(up{job=~".*notaio.*"} == 1)
        for: 5m
        labels: { severity: warning }
```

`NotaioNoLeader` sums across replicas: exactly one should report 1. A take-over takes up to the
Lease's 15 seconds, so two minutes rules out a normal failover.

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
