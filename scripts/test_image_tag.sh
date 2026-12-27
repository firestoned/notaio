#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
#
# Offline test of `make image-tag` (ADR-0046): a stand-in `docker` on PATH records each tag it is
# asked to create and answers every inspect with one digest. The Build workflow passes TAGS as
# docker/metadata-action prints it, one tag per line, both in the step's environment and on make's
# command line; a newline expanded into the recipe broke every Build run until it was read from
# the environment instead.
#
# Usage: scripts/test_image_tag.sh <path to the Makefile>
set -euo pipefail

makefile="${1:?usage: test_image_tag.sh <Makefile>}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

digest="sha256:0000000000000000000000000000000000000000000000000000000000000001"
other="sha256:0000000000000000000000000000000000000000000000000000000000000002"

mkdir "$tmp/bin"
cat > "$tmp/bin/docker" <<EOF
#!/bin/sh
case "\$*" in
  *"imagetools inspect"*) printf '{"digest":"%s"}\n' "$digest" ;;
  *"imagetools create"*) printf '%s\n' "\$5" >> "$tmp/created" ;;
  *) echo "unexpected docker call: \$*" >&2; exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH"

fail() { echo "image-tag-test: $*" >&2; exit 1; }

run() { # run <expected exit: 0 or 1> <IMAGE> <TAGS> [env]
  : > "$tmp/created"
  local rc=0
  if [ "${4:-}" = env ]; then
    TAGS="$3" make --no-print-directory -s -f "$makefile" image-tag IMAGE="$2" TAGS="$3" > "$tmp/out" 2>&1 || rc=$?
  else
    make --no-print-directory -s -f "$makefile" image-tag IMAGE="$2" TAGS="$3" > "$tmp/out" 2>&1 || rc=$?
  fi
  if [ "$1" = 0 ] && [ "$rc" != 0 ]; then cat "$tmp/out" >&2; fail "expected success for TAGS=$(printf %q "$3")"; fi
  if [ "$1" = 1 ] && [ "$rc" = 0 ]; then cat "$tmp/out" >&2; fail "expected a refusal for TAGS=$(printf %q "$3")"; fi
  return 0
}

created() { tr '\n' ' ' < "$tmp/created" | sed 's/ $//'; }

# As the Build workflow calls it on a release: two tags, one per line, in the environment and on
# the command line.
run 0 "r@$digest" $'r:v1.2.3\nr:v1.2' env
[ "$(created)" = "r:v1.2.3 r:v1.2" ] || fail "release tags created: '$(created)'"

# By hand: space-separated, command line only.
run 0 "r@$digest" "r:latest r:main-2026-01-01"
[ "$(created)" = "r:latest r:main-2026-01-01" ] || fail "space-separated tags created: '$(created)'"

# Nothing to tag is refused before docker is called.
run 1 "r@$digest" $'\n' env
[ -z "$(created)" ] || fail "docker called with no tags"

# A tag that reads back another digest is refused.
run 1 "r@$other" "r:v1"

# Tagging by tag, not digest, is refused.
run 1 "r:v1" "r:v1"
[ -z "$(created)" ] || fail "docker called for an IMAGE without a digest"

echo "image-tag-test: ok"
