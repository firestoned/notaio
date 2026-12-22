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
`notaio_fail_open_total`. Gauges are computed at scrape time, so a deleted object leaves no stale
series. Counters reset when the pod restarts. Both must-be-zero series exist at 0 from the start,
so an alert compares a value, not an absence.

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
| SandboxProfile | `Invalid` | Warning | the profile turns invalid, or its findings change |

A steady state records nothing, so Events are a log of changes, not a heartbeat. Events for
cluster-scoped profiles are in the `default` namespace.

## Health

`/healthz` is 200 while the process serves, and is the liveness probe. `/readyz` is 503 until the
controller has its first full list of profiles, policies and grants, then 200; it is the readiness
probe. Neither says anything about OpenBao: a sealed OpenBao shows as `SigningFailed`, not as an
unready pod, because restarting notaio would not help.
