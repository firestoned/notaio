# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
# Shared by setup.sh and check.sh (ADR-0052). Source it after setting K, the kubectl command for
# namespace openbao, as an array: K=(kubectl --kubeconfig <file> -n openbao).
#
# Two rules hold for every function here:
#
#   - A token or a recovery key never goes into the arguments of `kubectl exec`. Those arguments
#     travel in the exec request URI, which the API server's audit log, a proxy's access log and
#     the operator machine's process table can all record. They go on the exec's stdin, and a
#     shell inside the OpenBao pod reads them.
#   - No root token is kept. setup.sh holds one only while it configures a new instance, and
#     revokes it on exit (revoke_token); later runs and check.sh use the read-only audit token.

# bao in the OpenBao pod, with no token: status and other unauthenticated calls.
bao() { "${K[@]}" exec deploy/openbao -- bao "$@"; }

# bao_as TOKEN ARGS...: bao in the OpenBao pod as TOKEN. The token is the first line of stdin.
bao_as() {
  local token=$1
  shift
  printf '%s\n' "$token" | "${K[@]}" exec -i deploy/openbao -- \
    sh -c 'IFS= read -r BAO_TOKEN; export BAO_TOKEN; exec bao "$@"' sh "$@"
}

# bao_as_stdin TOKEN ARGS...: bao_as, then the caller's stdin after the token line, for commands
# that read their input from `-` (policy write).
bao_as_stdin() {
  local token=$1
  shift
  { printf '%s\n' "$token"; cat; } | "${K[@]}" exec -i deploy/openbao -- \
    sh -c 'IFS= read -r BAO_TOKEN; export BAO_TOKEN; exec bao "$@"' sh "$@"
}

# recovery_key STATE: the recovery share from STATE/init.json. An instance initialised on the
# static seal records it under recovery_keys_b64. One migrated from Shamir keeps its old shape, and
# the first entry of its unseal_keys_b64 field serves as the recovery share.
recovery_key() {
  jq -er '(.recovery_keys_b64 // .unseal_keys_b64)[0]' "$1/init.json"
}

# revoke_token TOKEN: revoke TOKEN with itself. Quiet, and true when the token is already gone.
revoke_token() {
  [ -n "${1:-}" ] || return 0
  bao_as "$1" token revoke -self >/dev/null 2>&1 || true
}

# root_tokens TOKEN: how many tokens carry the root policy, counted with TOKEN (the audit token
# setup.sh creates: it may list accessors and look them up, never read a token). Run inside the
# pod, one lookup per accessor.
root_tokens() {
  printf '%s\n' "$1" | "${K[@]}" exec -i deploy/openbao -- sh -c '
    set -eu
    IFS= read -r BAO_TOKEN
    export BAO_TOKEN
    n=0
    for a in $(bao list -format=table auth/token/accessors | tail -n +3); do
      case "$(bao write -field=policies auth/token/lookup-accessor accessor="$a")" in
        *root*) n=$((n + 1)) ;;
      esac
    done
    echo "$n"
  '
}
