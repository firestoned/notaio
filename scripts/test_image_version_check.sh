#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
#
# Offline test of `make image-version-check`: a stand-in `docker` on PATH answers
# `buildx imagetools inspect` with the image configs of a two-platform index. The v0.16.0 image
# said `sha-<commit>` where it should have said its release, and nothing read the label back.
#
# Usage: scripts/test_image_version_check.sh <path to the Makefile>
set -euo pipefail

makefile="${1:?usage: test_image_version_check.sh <Makefile>}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/bin"
cat > "$tmp/bin/docker" <<EOF
#!/bin/sh
cat "$tmp/image.json"
EOF
chmod +x "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH"

label() { printf '{"config":{"Labels":{"org.opencontainers.image.version":"%s"}}}' "$1"; }

check() { # check <ok|refused> <what> <image configs>
  printf '%s\n' "$3" > "$tmp/image.json"
  local got=ok
  make --no-print-directory -s -f "$makefile" image-version-check \
    IMAGE=r@sha256:abc VERSION=v1.2.3 > "$tmp/out" 2>&1 || got=refused
  [ "$got" = "$1" ] || { cat "$tmp/out" >&2; echo "image-version-check-test: $2: $got, expected $1" >&2; exit 1; }
}

check ok      "both platforms say the version" "{\"linux/amd64\":$(label v1.2.3),\"linux/arm64\":$(label v1.2.3)}"
grep -q 'image-version-check: .*v1.2.3' "$tmp/out" || { echo "image-version-check-test: the check did not run" >&2; exit 1; }
check refused "both say the build tag"         "{\"linux/amd64\":$(label sha-0000000),\"linux/arm64\":$(label sha-0000000)}"
check refused "one platform differs"           "{\"linux/amd64\":$(label v1.2.3),\"linux/arm64\":$(label sha-0000000)}"
check refused "no label"                       '{"linux/amd64":{"config":{}},"linux/arm64":{"config":{}}}'
check refused "no image"                       '{}'
check refused "nothing came back"              ''

echo "image-version-check-test: ok"
