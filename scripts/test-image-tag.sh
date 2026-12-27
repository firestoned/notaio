#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make image-tag` points every tag at the image and checks each one, with TAGS written the way
# the Build workflow passes it (docker/metadata-action: one tag per line) and the way a person types
# it (spaces), and that it fails when a tag resolves to another digest. `docker` is a stand-in that
# records each call and reports a digest; jq is the real one.
set -euo pipefail

WANT=sha256:1111111111111111111111111111111111111111111111111111111111111111
OTHER=sha256:2222222222222222222222222222222222222222222222222222222222222222
IMAGE=registry.internal:5000/notaio@$WANT

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
# docker buildx imagetools create --tag T IMAGE | docker buildx imagetools inspect T --format ...
echo "$*" >> "$DOCKER_LOG"
case "$3" in
  create) ;;
  inspect) printf '{"digest":"%s"}\n' "$DOCKER_DIGEST" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/docker"

run() {
  : > "$tmp/log"
  PATH="$tmp/bin:$PATH" DOCKER_LOG="$tmp/log" DOCKER_DIGEST="$1" \
    make --no-print-directory -s image-tag IMAGE="$IMAGE" TAGS="$2"
}

multiline=$'registry.internal:5000/notaio:main-2026-12-27\nregistry.internal:5000/notaio:latest'
run "$WANT" "$multiline" >/dev/null
for t in main-2026-12-27 latest; do
  grep -q "create --tag registry.internal:5000/notaio:$t $IMAGE" "$tmp/log" \
    || { echo "image-tag-test: multi-line TAGS did not tag $t"; cat "$tmp/log"; exit 1; }
done

run "$WANT" "registry.internal:5000/notaio:v1.2.3 registry.internal:5000/notaio:v1.2" >/dev/null
[ "$(grep -c ' create ' "$tmp/log")" = 2 ] \
  || { echo "image-tag-test: space-separated TAGS did not tag both"; cat "$tmp/log"; exit 1; }

if run "$OTHER" "registry.internal:5000/notaio:latest" >/dev/null 2>&1; then
  echo "image-tag-test: a tag resolving to another digest was accepted"
  exit 1
fi

echo "image-tag-test: ok"
