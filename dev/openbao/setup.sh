#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
# Bring dev/openbao/openbao.yaml to the state notaio's transit signer needs (ADR-0004).
# Idempotent: every step checks before it acts. OpenBao unseals itself (roadmap 02), so a
# restart needs nothing from here.
#
#   1. create Secret openbao-seal (a random static seal key) and Secret openbao-postgres (random
#      password and the sslmode=verify-full connection URL), each the first time only; apply the
#      manifests
#   2. wait for the certificates, PostgreSQL and OpenBao
#   3. initialise (one recovery share), or, for an instance initialised before roadmap 02 with a
#      Shamir key, migrate it to the static seal with that key, which becomes the recovery key
#   4. check the audit device (declared in openbao.hcl) is active: every signature request is
#      logged outside notaio
#   5. transit: a non-exportable ed25519 key `notaio`, and a non-exportable mldsa-65 key
#      `notaio-mldsa` for the second half of a hybrid (ADR-0030; OpenBao 2.7 or later)
#   6. Kubernetes auth: policy notaio-sign (update on transit/sign/notaio and
#      transit/sign/notaio-mldsa, read on transit/keys/notaio and transit/keys/notaio-mldsa for
#      their public keys, nothing else) and a role for notaio-system/notaio, audience
#      openbao, 15 minute tokens
#   7. print the public keys consumers trust (key ids notaio:v<N> and notaio-mldsa:v<N>)
#
# No root token is kept (ADR-0052). The one init returns configures steps 4 to 7 and is revoked
# when this script exits, whatever the outcome; so is one an earlier setup left in init.json, used
# once to bring that instance to this shape. That run also creates openbao-dev-audit, a periodic
# token that can read what this script and check.sh verify and change nothing. Every later run
# verifies with it and writes nothing: a change to a configured instance needs a root token, from
# the recovery key (docs/src/developer/index.md), or a new instance. No token or key is ever an
# argument of `kubectl exec`: they go on its stdin (lib.sh).
#
# The recovery key and the audit token are written to <state dir>/init.json, mode 600, on the
# machine that runs this. They never go into the repository or the cluster. The recovery key is
# the break-glass credential: whoever holds it can generate a root token. (For a migrated instance the file keeps its old shape:
# `unseal_keys_b64` holds what is now the recovery key.) The seal key lives only in Secret
# openbao-seal; it is never printed.
#
# Custody: this is a test instance. Its seal key is a Secret in the cluster, beside the PostgreSQL
# storage it unwraps and that storage's password, so a cluster administrator, or anyone who can
# read Secrets in namespace openbao, can bring up a copy of OpenBao and use the keys outside its
# audit device. The private keys stay out of the administrator's reach only with a seal and
# storage the cluster administrator cannot read (docs/src/guides/openbao-signer.md).
#
#   setup.sh <kubeconfig> <state dir>
set -euo pipefail

KUBECONFIG_PATH=${1:?kubeconfig}
STATE=${2:?state dir}
NS=openbao
HERE=$(cd "$(dirname "$0")" && pwd)
K=(kubectl --kubeconfig "$KUBECONFIG_PATH" -n "$NS")
umask 077
mkdir -p "$STATE"
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

# The seal key first: OpenBao will not start without it.
kubectl --kubeconfig "$KUBECONFIG_PATH" get namespace "$NS" >/dev/null 2>&1 \
  || kubectl --kubeconfig "$KUBECONFIG_PATH" create namespace "$NS" >/dev/null
if ! "${K[@]}" get secret openbao-seal >/dev/null 2>&1; then
  "${K[@]}" create secret generic openbao-seal \
    --from-literal=seal-1="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >/dev/null
  echo "openbao: generated the static seal key (Secret openbao-seal)"
fi
kubectl --kubeconfig "$KUBECONFIG_PATH" apply -f "$HERE/openbao.yaml" >/dev/null
echo "openbao: manifests applied"

if ! "${K[@]}" get secret openbao-postgres >/dev/null 2>&1; then
  PW=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  URL="postgres://openbao:${PW}@openbao-postgres.openbao.svc:5432/openbao?sslmode=verify-full&sslrootcert=/pg-ca/ca.crt"
  "${K[@]}" create secret generic openbao-postgres \
    --from-literal=password="$PW" --from-literal=connection-url="$URL" >/dev/null
  unset PW URL
  echo "openbao: generated the PostgreSQL password"
fi

"${K[@]}" wait --for=condition=Ready certificate/openbao-tls certificate/openbao-postgres-tls --timeout=180s >/dev/null
"${K[@]}" rollout status statefulset/openbao-postgres --timeout=300s >/dev/null
"${K[@]}" rollout status deployment/openbao --timeout=300s >/dev/null
echo "openbao: PostgreSQL and OpenBao are up"

# bao, bao_as, bao_as_stdin, recovery_key, revoke_token.
# shellcheck source=lib.sh
. "$HERE/lib.sh"
# `bao status` exits 2 while sealed and still prints its JSON; use the JSON when there is one.
status() {
  local out
  out=$(bao status -format=json 2>/dev/null) || true
  if [ -n "$out" ]; then echo "$out"; else echo '{"initialized":false,"sealed":true}'; fi
}

# A pod just rolled may still be reading its seal; give it the time the seal retries take.
for _ in $(seq 1 12); do
  s=$(status)
  [ "$(jq -r .initialized <<<"$s")" != "true" ] || [ "$(jq -r .sealed <<<"$s")" != "true" ] \
    || [ "$(jq -r '.migration // false' <<<"$s")" = "true" ] && break
  sleep 5
done
# The root token of this run, revoked on exit whatever happens (ADR-0052).
ROOT=""
trap 'revoke_token "$ROOT"' EXIT
if [ "$(status | jq -r .initialized)" != "true" ]; then
  INIT=$(bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json)
  ROOT=$(jq -r .root_token <<<"$INIT")
  jq 'del(.root_token)' <<<"$INIT" > "$STATE/init.json"
  unset INIT
  echo "openbao: initialised on the static seal (recovery key in $STATE/init.json; the root token is revoked when setup ends)"
fi
if [ "$(status | jq -r '.migration // false')" = "true" ]; then
  # Initialised before roadmap 02: its Shamir key unwraps it once more and becomes the recovery key.
  # The key goes on stdin, never into the exec request.
  recovery_key "$STATE" | "${K[@]}" exec -i deploy/openbao -- \
    sh -c 'IFS= read -r KEY; exec bao operator unseal -migrate "$KEY"' >/dev/null
  echo "openbao: migrated from Shamir to the static seal; the old unseal key is now the recovery key"
fi
if [ "$(status | jq -r .sealed)" = "true" ]; then
  echo "openbao: still sealed: the key in Secret openbao-seal does not open this OpenBao" >&2
  "${K[@]}" logs deploy/openbao --tail=3 >&2 || true
  exit 1
fi
[ "$(status | jq -r .type)" = "static" ] \
  || { echo "openbao: seal type is $(status | jq -r .type), not static" >&2; exit 1; }
echo "openbao: unsealed by the static seal"

# A root token is held only by the run that initialises OpenBao, or by the first run against an
# instance whose earlier setup kept one in init.json. That run configures everything, creates the
# read-only token openbao-dev-audit for later runs, and revokes the root token on exit. Every later
# run only verifies, with the audit token (ADR-0052).
if [ -z "$ROOT" ] && OLD=$(jq -er '.root_token // empty' "$STATE/init.json"); then
  ROOT=$OLD
  unset OLD
  echo "openbao: an earlier setup kept a root token in $STATE/init.json: using it once, then revoking it"
fi

# notaio may request signatures from its keys and read their public halves, nothing else.
NOTAIO_SIGN_POLICY=$(cat <<'HCL'
# notaio may request signatures from its keys and read their public halves, nothing else
# (ADR-0004, decision 2, as amended by ADR-0038).
path "transit/sign/notaio" { capabilities = ["update"] }
path "transit/sign/notaio-mldsa" { capabilities = ["update"] }
# The keys' public halves, so notaio can tell an envelope it signed (ADR-0038). A read returns
# public keys only, never the private part.
path "transit/keys/notaio" { capabilities = ["read"] }
path "transit/keys/notaio-mldsa" { capabilities = ["read"] }
# Refused by name as well, for every key, so that another policy attached to this role later
# cannot grant them: a deny in any policy wins (ADR-0052). Configuring a key could make it
# exportable, and that cannot be undone.
path "transit/keys/+/config" { capabilities = ["deny"] }
path "transit/keys/+/rotate" { capabilities = ["deny"] }
path "transit/export/*" { capabilities = ["deny"] }
path "transit/backup/*" { capabilities = ["deny"] }
path "transit/restore" { capabilities = ["deny"] }
path "transit/restore/*" { capabilities = ["deny"] }
HCL
)

# What later runs of this script and check.sh may do: read, never write (ADR-0052).
AUDIT_POLICY=$(cat <<'HCL'
# setup.sh and check.sh verify with this token; it changes nothing (ADR-0052).
path "sys/audit" { capabilities = ["read", "sudo"] }
path "sys/mounts" { capabilities = ["read"] }
path "sys/auth" { capabilities = ["read"] }
path "sys/policies/acl/notaio-sign" { capabilities = ["read"] }
path "auth/kubernetes/role/notaio" { capabilities = ["read"] }
path "transit/keys/notaio" { capabilities = ["read"] }
path "transit/keys/notaio-mldsa" { capabilities = ["read"] }
# To count root tokens: token accessors and their metadata, never a token.
path "auth/token/accessors" { capabilities = ["list", "sudo"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
HCL
)

BREAK_GLASS="changing a configured OpenBao needs a new instance, or a root token generated from the recovery key in $STATE/init.json (docs/src/developer/index.md, \"A test OpenBao for the signer\")"

if [ -n "$ROOT" ]; then
  as() { bao_as "$ROOT" "$@"; }
else
  AUDIT=$(jq -er '.audit_token // empty' "$STATE/init.json") \
    || { echo "openbao: no root token and no audit token in $STATE/init.json; $BREAK_GLASS" >&2; exit 1; }
  as() { bao_as "$AUDIT" "$@"; }
  as token renew >/dev/null \
    || { echo "openbao: the audit token in $STATE/init.json is no longer valid; $BREAK_GLASS" >&2; exit 1; }
fi

# Declared in openbao.hcl (OpenBao 2.x refuses API-created audit devices); check it is active.
as audit list -format=json | jq -e '."to-stdout/"' >/dev/null 2>&1 \
  || { echo "openbao: audit device to-stdout is not active; restart deploy/openbao to load the config" >&2; exit 1; }
echo "openbao: audit device on (stdout)"

if [ -n "$ROOT" ]; then
  as secrets list -format=json | jq -e '."transit/"' >/dev/null 2>&1 \
    || as secrets enable transit >/dev/null
  as read transit/keys/notaio >/dev/null 2>&1 \
    || as write -f transit/keys/notaio type=ed25519 exportable=false >/dev/null
  as read transit/keys/notaio-mldsa >/dev/null 2>&1 \
    || as write -f transit/keys/notaio-mldsa type=mldsa-65 exportable=false >/dev/null
  as auth list -format=json | jq -e '."kubernetes/"' >/dev/null 2>&1 \
    || as auth enable kubernetes >/dev/null
  # In-cluster: OpenBao reviews tokens with its own ServiceAccount (system:auth-delegator).
  as write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc:443 >/dev/null
  printf '%s\n' "$NOTAIO_SIGN_POLICY" | bao_as_stdin "$ROOT" policy write notaio-sign - >/dev/null
  as write auth/kubernetes/role/notaio \
    bound_service_account_names=notaio \
    bound_service_account_namespaces=notaio-system \
    audience=openbao \
    token_policies=notaio-sign \
    token_ttl=15m token_max_ttl=15m >/dev/null
  printf '%s\n' "$AUDIT_POLICY" | bao_as_stdin "$ROOT" policy write openbao-dev-audit - >/dev/null
  # Periodic: renewed by every run, so it lasts as long as the instance is in use.
  AUDIT=$(as token create -orphan -policy=openbao-dev-audit -period=720h \
    -display-name=openbao-dev-audit -field=token)
  jq --arg t "$AUDIT" '.audit_token = $t | del(.root_token)' "$STATE/init.json" > "$STATE/init.json.new"
  mv "$STATE/init.json.new" "$STATE/init.json"
  echo "openbao: configured; read-only token openbao-dev-audit in $STATE/init.json for later runs"
fi

as read -format=json transit/keys/notaio \
  | jq -e '.data.type == "ed25519" and .data.exportable == false' >/dev/null \
  || { echo "openbao: transit key notaio is not a non-exportable ed25519 key" >&2; exit 1; }
echo "openbao: transit key notaio (ed25519, not exportable)"
as read -format=json transit/keys/notaio-mldsa \
  | jq -e '.data.type == "mldsa-65" and .data.exportable == false' >/dev/null \
  || { echo "openbao: transit key notaio-mldsa is not a non-exportable mldsa-65 key" >&2; exit 1; }
echo "openbao: transit key notaio-mldsa (mldsa-65, not exportable; ADR-0030)"
[ "$(as read -field=policy sys/policies/acl/notaio-sign)" = "$NOTAIO_SIGN_POLICY" ] \
  || { echo "openbao: policy notaio-sign differs from the one this script writes; $BREAK_GLASS" >&2; exit 1; }
as read -format=json auth/kubernetes/role/notaio | jq -e '.data
  | .bound_service_account_names == ["notaio"] and .bound_service_account_namespaces == ["notaio-system"]
    and .audience == "openbao" and .token_policies == ["notaio-sign"]' >/dev/null \
  || { echo "openbao: role notaio differs from the one this script writes; $BREAK_GLASS" >&2; exit 1; }
echo "openbao: policy notaio-sign, Kubernetes auth role notaio for notaio-system/notaio (audience openbao)"

as read -format=json transit/keys/notaio \
  | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio:v\(.key) \(.value.public_key)"' \
  > "$STATE/notaio-public-key.txt"
echo "openbao: consumers trust key $(cut -d' ' -f1 "$STATE/notaio-public-key.txt"), public key in $STATE/notaio-public-key.txt"
as read -format=json transit/keys/notaio-mldsa \
  | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio-mldsa:v\(.key) \(.value.public_key)"' \
  > "$STATE/notaio-mldsa-public-key.txt"
echo "openbao: consumers trust ML-DSA-65 key $(cut -d' ' -f1 "$STATE/notaio-mldsa-public-key.txt"), public key in $STATE/notaio-mldsa-public-key.txt"
[ -z "$ROOT" ] || echo "openbao: revoking this run's root token"
