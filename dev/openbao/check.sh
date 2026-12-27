#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
# Check that the test OpenBao (dev/openbao/openbao.yaml, set up by setup.sh) is what ADR-0004
# asks for, from the outside, the way the signer will use it. Exits non-zero on any surprise.
#
#   - OpenBao is initialised, unsealed by the static seal (roadmap 02), and its data is in
#     PostgreSQL
#   - transit key notaio is ed25519 and not exportable; notaio-mldsa is mldsa-65 and not
#     exportable (ADR-0030)
#   - notaio-system/notaio logs in (a token of audience openbao) and can sign. The probe pod runs
#     as another ServiceAccount, since the admission policies refuse any Pod as notaio outside its
#     Deployment (ADR-0041), and gets notaio's token the way the kubelet does: requested as the
#     node of a running notaio Pod, bound to that Pod, the one TokenRequest for notaio the
#     admission policies admit (ADR-0059). With no notaio Pod running, it asks the TokenRequest
#     API as the caller, which works only where those policies are not installed
#   - where they are installed, the caller's own TokenRequest for notaio is refused
#   - ...and cannot export, rotate or configure either key, use another key, encrypt, or list
#     policies
#   - no root token is kept (ADR-0052): init.json holds none, no token carries the root policy,
#     and the audit token setup.sh created can neither write notaio's policy nor configure a key
#   - another ServiceAccount cannot log in as role notaio
#   - a pod in another namespace cannot reach OpenBao at all
#   - the audit log records the signature request
#
# It creates what it needs (notaio-system and ServiceAccount notaio if absent, a probe
# namespace) and removes what it created.
#
#   check.sh <kubeconfig> <state dir>
set -euo pipefail

KUBECONFIG_PATH=${1:?kubeconfig}
STATE=${2:?state dir}
export KUBECONFIG=$KUBECONFIG_PATH
IMAGE=quay.io/openbao/openbao:2.7.1@sha256:6d2b93856e3fcf7b18ad855a0b51eaba474dc8b79cf554379ea32034797d2acf
OTHER_NS=openbao-check
FAILED=0
CREATED_NS=""
CREATED_SA=""
WORK=$(mktemp -d)

cleanup() {
  kubectl -n notaio-system delete pod openbao-check-notaio openbao-check-wrong-sa --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl -n notaio-system delete configmap openbao-check --ignore-not-found >/dev/null 2>&1 || true
  kubectl -n notaio-system delete secret openbao-check-token --ignore-not-found >/dev/null 2>&1 || true
  [ -n "$CREATED_SA" ] && kubectl -n notaio-system delete serviceaccount notaio --ignore-not-found >/dev/null 2>&1 || true
  [ -n "$CREATED_NS" ] && kubectl delete namespace notaio-system --ignore-not-found --wait=false >/dev/null 2>&1 || true
  kubectl delete namespace "$OTHER_NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

expect() { # description wanted got
  if [ "$2" = "$3" ]; then
    printf '  ok    %-44s %s\n' "$1" "$3"
  else
    printf '  FAIL  %-44s %s (wanted %s)\n' "$1" "$3" "$2"
    FAILED=1
  fi
}

K=(kubectl -n openbao)
# bao, bao_as, bao_as_stdin, root_tokens. No token is an argument of kubectl exec.
# shellcheck source=lib.sh
. "$(cd "$(dirname "$0")" && pwd)/lib.sh"

echo "openbao"
st=$(bao status -format=json 2>/dev/null || true)
expect "initialised" true "$(jq -r .initialized <<<"$st")"
expect "unsealed" false "$(jq -r .sealed <<<"$st")"
expect "seal type" static "$(jq -r .type <<<"$st")"
expect "recovery seal" true "$(jq -r .recovery_seal <<<"$st")"
expect "storage backend" postgresql "$(jq -r .storage_type <<<"$st")"
rows=$(kubectl -n openbao exec statefulset/openbao-postgres -- psql -U openbao -d openbao -Atc 'select count(*) > 0 from openbao_kv_store')
expect "data in PostgreSQL" t "$rows"

echo "root token"
expect "init.json holds no root token" absent \
  "$(jq -e 'has("root_token")' "$STATE/init.json" >/dev/null && echo present || echo absent)"
# The read-only token setup.sh creates (ADR-0052): it counts root tokens, and changes nothing.
AUDIT=$(jq -r '.audit_token // empty' "$STATE/init.json")
expect "an audit token in init.json" yes "$([ -n "$AUDIT" ] && echo yes || echo no)"
expect "root tokens kept" 0 "$( [ -n "$AUDIT" ] && root_tokens "$AUDIT" 2>/dev/null || echo unknown)"
# Writes back the policy exactly as it stands, so the probe changes nothing even if it were allowed.
expect "the audit token writes notaio's policy" denied \
  "$( [ -n "$AUDIT" ] && bao_as "$AUDIT" read -field=policy sys/policies/acl/notaio-sign \
      | bao_as_stdin "$AUDIT" policy write notaio-sign - >/dev/null 2>&1 && echo allowed || echo denied)"
expect "the audit token configures a key" denied \
  "$( [ -n "$AUDIT" ] && bao_as "$AUDIT" write transit/keys/notaio/config deletion_allowed=false >/dev/null 2>&1 && echo allowed || echo denied)"
unset AUDIT

if ! kubectl get namespace notaio-system >/dev/null 2>&1; then
  kubectl create namespace notaio-system >/dev/null
  kubectl label namespace notaio-system pod-security.kubernetes.io/enforce=restricted >/dev/null
  CREATED_NS=1
fi
if ! kubectl -n notaio-system get serviceaccount notaio >/dev/null 2>&1; then
  kubectl -n notaio-system create serviceaccount notaio >/dev/null
  CREATED_SA=1
fi
kubectl create namespace "$OTHER_NS" >/dev/null
kubectl label namespace "$OTHER_NS" pod-security.kubernetes.io/enforce=restricted >/dev/null

cat > "$WORK/as-notaio.sh" <<'S'
r() { if "$@" >/dev/null 2>&1; then echo allowed; else echo denied; fi; }
# A brand new pod may not be admitted by the NetworkPolicy yet (the CNI adds its address to the
# allowed set asynchronously), so the first connections can be dropped. Retry, as the signer must.
login() {
  i=0
  while [ $i -lt 30 ]; do
    i=$((i + 1))
    if t=$(bao write -field=token auth/kubernetes/login role=notaio jwt=@/var/run/secrets/openbao/token 2>/dev/null); then
      echo "$t" > /tmp/token
      echo "attempts=$i"
      return 0
    fi
    sleep 2
  done
  echo "attempts=$i"
  return 1
}
{
if login > /tmp/login; then
  BAO_TOKEN=$(cat /tmp/token)
  export BAO_TOKEN
  echo "login=ok"
  cat /tmp/login
  echo "sign=$(r bao write transit/sign/notaio input=aGVsbG8=)"
  echo "sign-mldsa=$(r bao write transit/sign/notaio-mldsa input=aGVsbG8=)"
  echo "type=$(bao read -field=type transit/keys/notaio 2>/dev/null)"
  echo "exportable=$(bao read -field=exportable transit/keys/notaio 2>/dev/null)"
  echo "type-mldsa=$(bao read -field=type transit/keys/notaio-mldsa 2>/dev/null)"
  echo "exportable-mldsa=$(bao read -field=exportable transit/keys/notaio-mldsa 2>/dev/null)"
  # deletion_allowed=false is the default, so the write would change nothing if it were allowed:
  # never try exportable=true here, which cannot be undone.
  echo "config=$(r bao write transit/keys/notaio/config deletion_allowed=false)"
  echo "config-mldsa=$(r bao write transit/keys/notaio-mldsa/config deletion_allowed=false)"
  echo "export-mldsa=$(r bao read transit/export/signing-key/notaio-mldsa)"
  echo "rotate-mldsa=$(r bao write -f transit/keys/notaio-mldsa/rotate)"
  echo "export=$(r bao read transit/export/signing-key/notaio)"
  echo "rotate=$(r bao write -f transit/keys/notaio/rotate)"
  echo "read-key=$(r bao read transit/keys/notaio)"
  echo "read-key-mldsa=$(r bao read transit/keys/notaio-mldsa)"
  echo "read-other-key=$(r bao read transit/keys/other)"
  echo "other-key=$(r bao write transit/sign/other input=aGVsbG8=)"
  echo "encrypt=$(r bao write transit/encrypt/notaio plaintext=aGVsbG8=)"
  echo "list-policies=$(r bao policy list)"
else
  echo "login=failed"
  cat /tmp/login
fi
} > /dev/termination-log
S
cat > "$WORK/wrong-sa.sh" <<'S'
{ if bao write -field=token auth/kubernetes/login role=notaio jwt=@/var/run/secrets/openbao/token >/dev/null 2>&1; then echo "login=ok"; else echo "login=denied"; fi; } > /dev/termination-log
S
cat > "$WORK/other-ns.sh" <<'S'
{ if wget -q -T 5 -O /dev/null --no-check-certificate https://openbao.openbao.svc:8200/v1/sys/health 2>/dev/null; then echo "reach=reachable"; else echo "reach=blocked"; fi; } > /dev/termination-log
S
CA=$(kubectl -n openbao get secret openbao-tls -o jsonpath='{.data.ca\.crt}' | base64 -d)
for ns in notaio-system "$OTHER_NS"; do
  kubectl -n "$ns" create configmap openbao-check --from-file="$WORK" --from-literal=ca.crt="$CA" >/dev/null
done

# notaio's token, of audience openbao, as the projected volume of its Deployment holds it. A token
# for notaio is issued only to the kubelet, bound to a Pod of notaio's Deployment (ADR-0059). The
# image is distroless, so the projected file cannot be read with kubectl exec, and an ephemeral
# container is refused (ADR-0041). So ask as the kubelet does: impersonating the node of a running
# notaio Pod, bound to that Pod. The Node authorizer and NodeRestriction admit only that, and the
# token stops working when the Pod goes. Impersonating a node is a cluster-admin-level permission.
# Short-lived, piped (never an argument), and deleted with the rest.
TOKEN_POLICY=notaio-tokens-only-for-its-pods
GUARDED=$(kubectl get validatingadmissionpolicy "$TOKEN_POLICY" -o name 2>/dev/null || true)
read -r POD POD_UID NODE <<<"$(kubectl -n notaio-system get pods -l app.kubernetes.io/name=notaio \
  --field-selector=status.phase=Running \
  -o jsonpath='{.items[0].metadata.name} {.items[0].metadata.uid} {.items[0].spec.nodeName}' 2>/dev/null || true)"
if [ -n "${NODE:-}" ]; then
  echo "notaio's token: requested as node $NODE, bound to Pod $POD"
  kubectl -n notaio-system create token notaio --audience openbao --duration 10m \
    --bound-object-kind Pod --bound-object-name "$POD" --bound-object-uid "$POD_UID" \
    --as "system:node:$NODE" --as-group system:nodes --as-group system:authenticated |
    kubectl -n notaio-system create secret generic openbao-check-token --from-file=token=/dev/stdin >/dev/null
elif [ -z "$GUARDED" ]; then
  echo "notaio's token: no notaio Pod runs; requested through the TokenRequest API"
  kubectl -n notaio-system create token notaio --audience openbao --duration 10m |
    kubectl -n notaio-system create secret generic openbao-check-token --from-file=token=/dev/stdin >/dev/null
else
  echo "check: no running notaio Pod in notaio-system, and $TOKEN_POLICY admits a token for notaio only to its Pods; deploy notaio first" >&2
  exit 1
fi

probe() { # name namespace serviceaccount script [secret holding the token]
  local token="projected: { sources: [ { serviceAccountToken: { audience: openbao, expirationSeconds: 600, path: token } } ] }"
  [ -n "${5:-}" ] && token="secret: { secretName: $5 }"
  kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: $1, namespace: $2 }
spec:
  serviceAccountName: $3
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 100, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: probe
      image: $IMAGE
      command: ["sh", "/probe/$4"]
      env:
        - { name: BAO_ADDR, value: "https://openbao.openbao.svc:8200" }
        - { name: BAO_CACERT, value: "/probe/ca.crt" }
        - { name: HOME, value: "/tmp" }
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
      volumeMounts:
        - { name: token, mountPath: /var/run/secrets/openbao, readOnly: true }
        - { name: probe, mountPath: /probe, readOnly: true }
        - { name: tmp, mountPath: /tmp }
  volumes:
    - name: token
      $token
    - name: probe
      configMap: { name: openbao-check }
    - name: tmp
      emptyDir: {}
YAML
}
result() { # name namespace
  local p
  for _ in $(seq 1 90); do
    p=$(kubectl -n "$2" get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null || true)
    [ "$p" = Succeeded ] || [ "$p" = Failed ] && break
    sleep 2
  done
  kubectl -n "$2" get pod "$1" -o jsonpath='{.status.containerStatuses[0].state.terminated.message}'
}
field() { sed -n "s/^$1=//p" <<<"$2"; }

probe openbao-check-notaio notaio-system default as-notaio.sh openbao-check-token
probe openbao-check-wrong-sa notaio-system default wrong-sa.sh
probe openbao-check-other "$OTHER_NS" default other-ns.sh

echo "notaio-system/notaio"
out=$(result openbao-check-notaio notaio-system)
expect "log in (role notaio)" ok "$(field login "$out")"
echo "        (logged in on attempt $(field attempts "$out"); a new pod waits for the NetworkPolicy)"
expect "sign with transit/notaio" allowed "$(field sign "$out")"
expect "sign with transit/notaio-mldsa" allowed "$(field sign-mldsa "$out")"
# Reading a key returns its public halves only; the controller verifies its own envelopes with
# them (ADR-0038).
expect "read the public keys of transit/notaio" allowed "$(field read-key "$out")"
expect "read the public keys of transit/notaio-mldsa" allowed "$(field read-key-mldsa "$out")"
expect "transit key notaio type" ed25519 "$(field type "$out")"
expect "transit key notaio exportable" false "$(field exportable "$out")"
expect "transit key notaio-mldsa type" mldsa-65 "$(field type-mldsa "$out")"
expect "transit key notaio-mldsa exportable" false "$(field exportable-mldsa "$out")"
for op in export rotate config read-other-key other-key encrypt list-policies export-mldsa rotate-mldsa config-mldsa; do
  expect "$op" denied "$(field "$op" "$out")"
done
if [ -n "$GUARDED" ]; then
  expect "a TokenRequest for notaio by this caller" denied \
    "$(kubectl -n notaio-system create token notaio --audience openbao --duration 10m >/dev/null 2>&1 && echo allowed || echo denied)"
fi
echo "other identities"
expect "log in as another ServiceAccount" denied "$(field login "$(result openbao-check-wrong-sa notaio-system)")"
expect "reach OpenBao from another namespace" blocked "$(field reach "$(result openbao-check-other "$OTHER_NS")")"
echo "audit"
audited=$(kubectl -n openbao logs deploy/openbao --since=10m | grep -c '"path":"transit/sign/notaio"' || true)
expect "signature request in the audit log" yes "$([ "$audited" -gt 0 ] && echo yes || echo no)"

[ "$FAILED" -eq 0 ] && echo "check: all as expected" || { echo "check: FAILED"; exit 1; }
