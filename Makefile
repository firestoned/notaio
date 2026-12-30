# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
.DEFAULT_GOAL := help
# This Makefile, by absolute path, for a recipe that runs make again from another directory
# (release-version-test runs the release path in a scratch copy of the workspace).
SELF := $(abspath $(firstword $(MAKEFILE_LIST)))

BINARY           ?= notaio
NAMESPACE        ?= notaio-system
REGISTRY         ?= ghcr.io
ORG              ?= firestoned
CONTAINER_TOOL   ?= docker
VERSION          ?= $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
GIT_SHA          ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
RUST_LOG         ?= info

.PHONY: help build test lint fmt fmt-check clippy deny manifests manifests-check air air-check \
        ci-code-changed kind-install kind-create kind-delete kind-kubeconfig kind-load \
        kind-deploy kind-e2e kind-e2e-ci kind-e2e-logs \
        kind-e2e-install kind-e2e-bundle kind-e2e-rbac kind-e2e-admission kind-e2e-leader kind-e2e-compose kind-e2e-schema-v4 kind-e2e-traps kind-e2e-openbao \
        kind-cert-manager kind-openbao cluster-deploy cluster-undeploy cluster-smoke openbao-e2e \
        docs docs-serve docs-clean docs-linkcheck docs-reference docs-reference-check policy-lint openbao-dev openbao-dev-check \
        license-check scripts-secret-argv-check bundle-deps-check conformance conformance-check cargo-auditable release-binary release-version sbom-check grype-install vexctl-install python-tools vex-evidence vex-evidence-test vex-assemble vex-review vex-review-test dependabot-classify dependabot-classify-test image-scan image-gate release-manifest release-manifest-sign release-manifest-test release-tests release-binary-assets release-binary-sign release-binary-assets-test set-version set-version-test release-version-test image-tag-test image-version-check image-version-check-test release-assets-check release-assets-check-test admission-manifest admission-manifest-test \
        ci-code-changed-test workflow-gates-check workflow-gates-test toolchain-pinned-check toolchain-pinned-test sast-gate sast-gate-test image-sign image-tag fuzz-smoke \
        fuzz-install fuzz-seeds fuzz-seeds-test

help: ## Show this help
	@echo 'Usage: make [target] [VAR=value ...]'
	@echo ''
	@echo 'Available targets:'
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_.-]+:.*## / {printf "  %-24s %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ''
	@echo 'Common variables:'
	@echo '  KIND_CLUSTER_NAME=<name>   (default: $(KIND_CLUSTER_NAME))'
	@echo '  KIND_NODE_IMAGE=<image>    (default: $(KIND_NODE_IMAGE))'
	@echo '  E2E_SUITE=<suite|all>      (kind-e2e-ci only; one of: $(E2E_SUITES))'

# ----- build, test, lint -----------------------------------------------------

build: ## Build every workspace crate
	cargo build --workspace

test: ## Run the workspace tests (the #[ignore]d e2e suites excluded)
	cargo test --workspace

fmt: ## Format every crate
	cargo fmt --all

fmt-check: ## Fail if any crate is not formatted
	cargo fmt --all -- --check

clippy: ## Clippy over every target, warnings are errors
	cargo clippy --workspace --all-targets -- -D warnings
	cargo clippy -p sandboxpolicy-bundle --all-targets --features schema -- -D warnings

lint: fmt-check clippy ## fmt-check + clippy

deny: ## cargo-deny: licences, advisories, sources (deny.toml)
	cargo deny check

# deploy/crds and deploy/profiles are generated, never hand edited.
manifests: ## Regenerate deploy/crds, deploy/profiles and docs/src/reference from the Rust types
	cargo run -q -p notaio --bin crdgen -- crds > deploy/crds/sandbox.firestoned.io.yaml
	cargo run -q -p notaio --bin crdgen -- profiles > deploy/profiles/builtin.yaml
	@$(MAKE) --no-print-directory docs-reference

docs-reference: ## Regenerate docs/src/reference/ from the code (lint rules, knobs, profiles, CRDs, metrics, CLI, environment)
	cargo run -q -p notaio --bin docgen -- docs/src/reference

docs-reference-check: ## Fail if a page in docs/src/reference/ drifted from the code
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cargo run -q -p notaio --bin docgen -- "$$tmp" && \
	  for f in "$$tmp"/*.md; do \
	    diff -u "docs/src/reference/$$(basename "$$f")" "$$f" || { echo "docs/src/reference is stale: run make docs-reference"; exit 1; }; \
	  done

manifests-check: ## Fail if deploy/crds or deploy/profiles drifted from the Rust types
	@cargo run -q -p notaio --bin crdgen -- crds | diff -u deploy/crds/sandbox.firestoned.io.yaml -
	@cargo run -q -p notaio --bin crdgen -- profiles | diff -u deploy/profiles/builtin.yaml -

# The examples carry fixed expiry dates, and a grant's lifetime is capped from `now` (L012), so
# against the real clock they go stale on a known day. Pin the clock to when they were written;
# a policy repository runs `notaio lint` without --now (ADR-0006, decision 5).
EXAMPLES_NOW ?= 2026-10-20T00:00:00Z
# The platform audience namespace examples/sandboxaudience-platform.yaml lives in (ADR-0020).
EXAMPLES_PLATFORM_NAMESPACE ?= sandbox-platform

policy-lint: ## Run `notaio lint` on examples/ and deploy/profiles/ (dogfooding ADR-0006), audiences on (ADR-0020)
	cargo run -q -p notaio --bin notaio -- lint --now $(EXAMPLES_NOW) \
	  --platform-audience-namespace $(EXAMPLES_PLATFORM_NAMESPACE) examples/ deploy/profiles/

# The scripts that read YAML import PyYAML, which a stock python3 may not have (macOS). Where
# python3 already has it (the build host, a GitHub runner) that python3 is used. Where it does
# not, `python-tools` creates a virtualenv under .tools/ from a hash-pinned file and the scripts
# run from it, so these targets work on any machine. Bump the pin by hand:
#   uv pip compile --generate-hashes --output-file=.github/requirements/scripts.txt .github/requirements/scripts.in
PY_VENV      ?= $(CURDIR)/.tools/venv
SCRIPTS_REQS  = .github/requirements/scripts.txt
HAVE_PYYAML  := $(shell python3 -c 'import yaml' 2>/dev/null && echo yes)
ifeq ($(HAVE_PYYAML),yes)
PYTHON       ?= python3
PY_TOOLS_DEP  =
else
PYTHON       ?= $(PY_VENV)/bin/python
PY_TOOLS_DEP  = $(PY_VENV)/.installed
endif

$(PY_VENV)/.installed: $(SCRIPTS_REQS)
	@python3 -m venv $(PY_VENV) || { echo "python3 -m venv failed: install the venv module (Debian and Ubuntu: python3-venv), or PyYAML for python3"; exit 1; }
	@$(PY_VENV)/bin/python -m pip install --quiet --disable-pip-version-check --require-hashes -r $(SCRIPTS_REQS)
	@touch $@

python-tools: $(PY_TOOLS_DEP) ## A python3 with PyYAML for scripts/: the system one if it has it, else .tools/venv (hash-pinned)

# docs/framework-mapping.md is generated from docs/air/*.yaml. Edit the YAML, then run `make air`.
air: python-tools ## Regenerate docs/framework-mapping.md from docs/air/*.yaml
	$(PYTHON) scripts/check_air_mapping.py

air-check: python-tools ## Fail if docs/framework-mapping.md drifted from docs/air/*.yaml
	$(PYTHON) scripts/check_air_mapping.py --check

# ----- docs ------------------------------------------------------------------
#
# MkDocs Material, built with Poetry from docs/pyproject.toml. The site pulls the
# canonical documents in with snippets (docs/README.md), so `make air` and
# `make manifests` must have run first for the published pages to be current.

POETRY_HINT = Poetry not found. Install: curl -sSL https://install.python-poetry.org | python3 -

docs: ## Build the documentation site into docs/site/ (strict)
	@command -v poetry >/dev/null 2>&1 || { echo "Error: $(POETRY_HINT)"; exit 1; }
	@cd docs && poetry install --no-interaction --quiet
	@cd docs && poetry run mkdocs build --strict
	@echo "✓ Documentation built at docs/site/index.html"

docs-serve: ## Serve the documentation with live reload at http://127.0.0.1:8000
	@command -v poetry >/dev/null 2>&1 || { echo "Error: $(POETRY_HINT)"; exit 1; }
	@cd docs && poetry install --no-interaction --quiet
	@cd docs && poetry run mkdocs serve --livereload

docs-linkcheck: ## Check docs/site/ for broken links (run `make docs` first)
	@npm --prefix .github/tools/linkinator ci --silent
	@# The site's own absolute URLs are canonical tags, which 404 for any page not yet deployed.
	@# Every relative link between pages is still checked, as is every external one.
	@.github/tools/linkinator/node_modules/.bin/linkinator docs/site/ --recurse --verbosity error \
		--skip '^https://firestoned\.github\.io/notaio/'

docs-clean: ## Remove docs/site/ and docs/.venv/
	@rm -rf docs/site/ docs/.venv/
	@echo "✓ Documentation artefacts cleaned"

# ----- test OpenBao ----------------------------------------------------------
#
# A single-node OpenBao with PostgreSQL storage, for developing the transit signer (ADR-0004)
# on a long-lived test cluster. Nothing defaults: name the cluster's kubeconfig and a state
# directory outside the repository, which receives the recovery key and root token (mode 600).
# It unseals itself after a restart (the static seal, roadmap 02); re-running migrates an instance
# that was set up before that.
OPENBAO_KUBECONFIG ?=
OPENBAO_STATE ?=

openbao-dev: ## Stand up, or migrate to the static seal, the test OpenBao (OPENBAO_KUBECONFIG=... OPENBAO_STATE=...)
	@test -n "$(OPENBAO_KUBECONFIG)" || { echo "set OPENBAO_KUBECONFIG to the test cluster's kubeconfig"; exit 1; }
	@test -n "$(OPENBAO_STATE)" || { echo "set OPENBAO_STATE to a directory outside the repository"; exit 1; }
	dev/openbao/setup.sh "$(OPENBAO_KUBECONFIG)" "$(OPENBAO_STATE)"

openbao-dev-check: ## Check the test OpenBao is what ADR-0004 asks for (OPENBAO_KUBECONFIG=... OPENBAO_STATE=...)
	@test -n "$(OPENBAO_KUBECONFIG)" || { echo "set OPENBAO_KUBECONFIG to the test cluster's kubeconfig"; exit 1; }
	@test -n "$(OPENBAO_STATE)" || { echo "set OPENBAO_STATE to the directory setup.sh wrote"; exit 1; }
	dev/openbao/check.sh "$(OPENBAO_KUBECONFIG)" "$(OPENBAO_STATE)"

# ----- release (ADR-0009) ------------------------------------------------------
#
# Tests first: each piece of release logic has a target that proves it on scratch
# copies, and the Build workflow runs them on every pull request, so the
# release-only path is not exercised for the first time on a release.

VERSION_FILE  ?= Cargo.toml
RELEASE_DIR   ?= $(CURDIR)/dist
IMAGE_DIGEST  ?=
RELEASE_IMAGE  = ghcr.io/$(ORG)/$(BINARY)

# What a consumer of sandboxpolicy-bundle compiles (ADR-0014). mediatore-guest will run it as root
# in every sandbox VM (roadmap 00 phase 3), and mediatore bans ring outright, so its own
# dependency tree stays free of Kubernetes, schema generation, async runtimes, networking and TLS.
BUNDLE_FORBIDDEN_DEPS = schemars schemars_derive kube kube-client kube-core kube-runtime k8s-openapi \
	tokio hyper hyper-util reqwest rustls ring openssl openssl-sys aws-lc-rs aws-lc-sys

bundle-deps-check: ## Fail if sandboxpolicy-bundle's own dependency tree pulls in BUNDLE_FORBIDDEN_DEPS
	@deps=$$(cargo tree -q -p sandboxpolicy-bundle -e normal --prefix none | sed 's/ v[0-9].*//' | sort -u); \
	  bad=""; for d in $(BUNDLE_FORBIDDEN_DEPS); do printf '%s\n' "$$deps" | grep -qx "$$d" && bad="$$bad $$d"; done; \
	  [ -z "$$bad" ] || { echo "sandboxpolicy-bundle pulls in:$$bad (ADR-0014)"; exit 1; }; \
	  echo "bundle-deps-check: $$(printf '%s\n' "$$deps" | wc -l | tr -d ' ') crates, none of $(words $(BUNDLE_FORBIDDEN_DEPS)) forbidden"

conformance: ## Regenerate the conformance kit: crates/sandboxpolicy-bundle/conformance/ (vectors, payload JSON Schema)
	cargo run -q -p sandboxpolicy-bundle --example conformance --features schema -- crates/sandboxpolicy-bundle/conformance

conformance-check: ## Fail if the checked-in conformance kit differs from what the generator writes
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cargo run -q -p sandboxpolicy-bundle --example conformance --features schema -- "$$tmp" && \
	  for f in "$$tmp"/*; do \
	    diff -u "crates/sandboxpolicy-bundle/conformance/$$(basename "$$f")" "$$f" || { echo "the conformance kit is stale: run make conformance"; exit 1; }; \
	  done; \
	  echo "conformance-check: $$(jq '.vectors | length' crates/sandboxpolicy-bundle/conformance/vectors.json) vectors and the payload schema are current"

# A token in the arguments of `kubectl exec` travels in the exec request URI, where audit and proxy
# logs record it (ADR-0052). The pattern is proved to match a bad line before it is trusted to find
# none in dev/ and scripts/.
SECRET_ARGV_PATTERN = exec .*(BAO|VAULT)_TOKEN=

scripts-secret-argv-check: ## Fail if a script under dev/ or scripts/ puts an OpenBao or Vault token in kubectl exec arguments
	@printf '%s\n' 'kubectl exec deploy/openbao -- env BAO_TOKEN="$$ROOT" bao status' \
	  | grep -qE '$(SECRET_ARGV_PATTERN)' || { echo "scripts-secret-argv-check: the pattern misses a known bad line"; exit 1; }
	@! grep -rnE '$(SECRET_ARGV_PATTERN)' dev/ scripts/ \
	  || { echo "scripts-secret-argv-check: a token in kubectl exec arguments; pass it on stdin (dev/openbao/lib.sh)"; exit 1; }
	@echo "scripts-secret-argv-check: no token in exec arguments under dev/ or scripts/"

license-check: ## Every tracked Rust, shell, Python, Makefile, Dockerfile and workflow file carries the SPDX header
	@scripts/check_license_headers.sh

# cargo-auditable embeds the dependency tree in the binary, so the image SBOM and any scanner see
# notaio's Rust crates, not only the base image's packages. Pinned; bump deliberately.
CARGO_AUDITABLE_VERSION ?= 0.7.7

cargo-auditable: ## Install cargo-auditable CARGO_AUDITABLE_VERSION, if it is not there already
	@cargo install --list | grep -q '^cargo-auditable v$(CARGO_AUDITABLE_VERSION):' || \
	  cargo install --locked cargo-auditable --version $(CARGO_AUDITABLE_VERSION)

release-binary: ## Release build of notaio for this host's architecture, with its dependency tree embedded (needs cargo-auditable)
	cargo auditable build --locked --release -p notaio --bin notaio

# ----- Image scanning and VEX (ADR-0012) ----------------------------------------
#
# Grype and vexctl, pinned by version AND by the SHA-256 of the linux/amd64 download, installed
# into $(TOOLS_BIN): no sudo, nothing unverified. Bump a version and its digest together.
TOOLS_BIN ?= $(CURDIR)/.tools/bin
# Every download of a pinned release asset. GitHub's release CDN fails transiently
# (an HTTP 618 failed an e2e job on 2026-12-01), so retry before giving up; the
# checksum each caller verifies still decides whether the bytes are used.
CURL ?= curl -sSLf --retry 3 --retry-all-errors --retry-delay 2
GRYPE_VERSION  ?= 0.118.0
GRYPE_SHA256   ?= 1d444c5e7360471815f7158f71935fcecc68a3c417d85c7344f770854300bba2
VEXCTL_VERSION ?= 0.4.1
VEXCTL_SHA256  ?= 51753968975448c521b693e91a52f7e30b7d427da668375218fa64392ffb93c5
# The merged VEX document, the scan's SARIF, and the image they are about.
VEX_OUT ?= notaio.vex.json
SARIF   ?= grype.sarif
# A scan of IMAGE with no VEX applied, which vex-review judges the statements against.
VEX_SCAN ?= grype.review.json
IMAGE   ?=

grype-install: ## Install Grype GRYPE_VERSION into TOOLS_BIN, checked against GRYPE_SHA256 (linux/amd64)
	@[ "$$($(TOOLS_BIN)/grype version 2>/dev/null | awk '/^Version:/{print $$2}')" = "$(GRYPE_VERSION)" ] || { \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  $(CURL) -o "$$tmp/grype.tgz" "https://github.com/anchore/grype/releases/download/v$(GRYPE_VERSION)/grype_$(GRYPE_VERSION)_linux_amd64.tar.gz" && \
	  echo "$(GRYPE_SHA256)  $$tmp/grype.tgz" | sha256sum -c --quiet - && \
	  tar -xzf "$$tmp/grype.tgz" -C "$$tmp" grype && mkdir -p $(TOOLS_BIN) && install -m 0755 "$$tmp/grype" $(TOOLS_BIN)/grype; }
	@$(TOOLS_BIN)/grype version | awk '/^Version:/{print "grype " $$2}'

vexctl-install: ## Install vexctl VEXCTL_VERSION into TOOLS_BIN, checked against VEXCTL_SHA256 (linux/amd64)
	@[ -x $(TOOLS_BIN)/vexctl ] && echo "$(VEXCTL_SHA256)  $(TOOLS_BIN)/vexctl" | sha256sum -c --quiet - 2>/dev/null || { \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  $(CURL) -o "$$tmp/vexctl" "https://github.com/openvex/vexctl/releases/download/v$(VEXCTL_VERSION)/vexctl-linux-amd64" && \
	  echo "$(VEXCTL_SHA256)  $$tmp/vexctl" | sha256sum -c --quiet - && \
	  mkdir -p $(TOOLS_BIN) && install -m 0755 "$$tmp/vexctl" $(TOOLS_BIN)/vexctl; }
	@echo "vexctl $(VEXCTL_VERSION)"

vex-evidence: ## Fail unless every .vex statement's evidence holds for BINARY (the release binary)
	@test -n "$(BINARY)" || { echo "set BINARY=<path to the release binary>"; exit 1; }
	@python3 scripts/check_vex_evidence.py "$(BINARY)"

vex-evidence-test: ## Tests for the evidence checker: each kind of evidence fails when its fact changes
	@cd scripts && python3 -m unittest -q test_check_vex_evidence

vex-assemble: vexctl-install ## Merge .vex/*.json into VEX_OUT, one OpenVEX document
	@$(TOOLS_BIN)/vexctl merge --id https://github.com/firestoned/notaio/vex --author notaio .vex/*.json > $(VEX_OUT)
	@echo "$(VEX_OUT): $$(jq '.statements | length' $(VEX_OUT)) statements"

# A statement is a standing claim (`.claude/rules/vex-review.md`): this names the ones no finding
# matches any more, and the ones covering a finding that now has a fix. Warnings, since a statement
# may wait on a rebuilt base. VEX_REVIEW_STRICT=stale fails on a stale statement only (what a
# release runs, ADR-0046); VEX_REVIEW_STRICT=1 fails on either.
vex-review: grype-install ## Compare .vex with a scan of IMAGE that applies no VEX: stale statements, and statements hiding a fix
	@test -n "$(IMAGE)" || { echo "set IMAGE=<image@digest>"; exit 1; }
	@$(TOOLS_BIN)/grype "$(IMAGE)" -o json --file $(VEX_SCAN)
	@python3 scripts/check_vex_review.py $(VEX_SCAN) $(if $(VEX_REVIEW_STRICT),$(if $(filter stale,$(VEX_REVIEW_STRICT)),--strict=stale,--strict))

vex-review-test: ## Tests for the VEX review: a stale statement and one hiding a fix are named, an unusable scan fails
	@cd scripts && python3 -m unittest -q test_check_vex_review

# Dependabot auto-merge (dependabot-auto-merge.yaml): an approval releases a held update only when
# the reviewer can write to the repository, since a pull_request_review event fires for a review
# from any GitHub account. The permission comes from the collaborators API; a failed lookup leaves
# it empty, which never counts as a writer. GH_TOKEN, GITHUB_REPOSITORY and the classify inputs
# (UPDATE_TYPE, NEW_VERSION, DIRECTORY, REVIEW_STATE, REVIEWER) come from the workflow.
dependabot-classify: ## Decide whether a Dependabot PR may merge itself; writes auto-merge and hold-reason
	@perm=""; \
	  if [ "$$REVIEW_STATE" = "approved" ] && [ -n "$$REVIEWER" ]; then \
	    perm=$$(gh api "repos/$$GITHUB_REPOSITORY/collaborators/$$REVIEWER/permission" --jq .permission 2>/dev/null || true); \
	  fi; \
	  REVIEWER_PERMISSION="$$perm" python3 scripts/dependabot_classify.py

dependabot-classify-test: ## Tests for the Dependabot classifier: only a writer's approval releases a held update
	@cd scripts && python3 -m unittest -q test_dependabot_classify

image-scan: grype-install ## Scan IMAGE with VEX_OUT applied; every finding to SARIF
	@test -n "$(IMAGE)" || { echo "set IMAGE=<image@digest>"; exit 1; }
	$(TOOLS_BIN)/grype "$(IMAGE)" --vex $(VEX_OUT) -o sarif --file $(SARIF)

image-gate: grype-install ## Fail on a High or Critical finding in IMAGE that has a fix, VEX_OUT applied
	@test -n "$(IMAGE)" || { echo "set IMAGE=<image@digest>"; exit 1; }
	$(TOOLS_BIN)/grype "$(IMAGE)" --vex $(VEX_OUT) --only-fixed --fail-on high -o table

# The Build workflow pushes an image under its `sha-<commit>` tag only. It signs it and gives it
# the tags people pull (`latest`, `vX.Y.Z`) only after the scan and the gate passed, in a job that
# needs them (ADR-0046), so a tag or a signature never names an image a gate refused.
image-sign: ## Cosign-sign IMAGE (<repo>@sha256:<digest>) keyless, by digest
	@case "$(IMAGE)" in *@sha256:*) ;; *) echo "set IMAGE=<repo>@sha256:<digest>: sign by digest, never by tag"; exit 1 ;; esac
	cosign sign --yes "$(IMAGE)"

# TAGS: <repo>:<tag> references separated by spaces or newlines (docker/metadata-action's `tags`
# output is one per line). The recipe reads TAGS from its environment and never expands it into the
# command: a newline in a make expansion ends the shell line in the middle of the loop, which failed
# every Build run from ADR-0046 until this fix (`make image-tag-test`). With one source and no
# annotations, `imagetools create` copies the index as it is, so the digest is unchanged; each tag
# is read back and the target fails if it names any other digest.
image-tag: export TAGS := $(TAGS)
image-tag: ## Point each of TAGS at IMAGE (<repo>@sha256:<digest>), and check each now resolves to that digest
	@case "$(IMAGE)" in *@sha256:*) ;; *) echo "set IMAGE=<repo>@sha256:<digest>"; exit 1 ;; esac
	@set -- $$TAGS; [ $$# -gt 0 ] || { echo "set TAGS=<repo>:<tag> ..."; exit 1; }
	@want="$(lastword $(subst @, ,$(IMAGE)))"; \
	  for t in $$TAGS; do \
	    docker buildx imagetools create --tag "$$t" "$(IMAGE)" || exit 1; \
	    got=$$(docker buildx imagetools inspect "$$t" --format '{{json .Manifest}}' | jq -r .digest); \
	    [ "$$got" = "$$want" ] || { echo "image-tag: $$t resolves to $$got, not $$want"; exit 1; }; \
	    echo "image-tag: $$t -> $$want"; \
	  done

# An image SBOM that does not list notaio's own crates hides most of what it ships. Each
# required name is a workspace crate or a direct dependency, so every release must contain it.
SBOM_REQUIRED_CRATES = notaio sandboxpolicy-bundle sandboxpolicy-core kube rustls tokio

sbom-check: ## Fail unless SBOM (a CycloneDX file) lists notaio's Rust crates
	@test -n "$(SBOM)" || { echo "set SBOM=<cyclonedx.json>"; exit 1; }
	@n=$$(jq '[.components[] | select((.purl // "") | startswith("pkg:cargo/"))] | length' "$(SBOM)"); \
	  [ "$$n" -ge 50 ] || { echo "$(SBOM): $$n Rust crates; was the binary built without cargo auditable?"; exit 1; }; \
	  for c in $(SBOM_REQUIRED_CRATES); do \
	    jq -e --arg c "$$c" 'any(.components[]; .name == $$c and ((.purl // "") | startswith("pkg:cargo/")))' "$(SBOM)" >/dev/null \
	      || { echo "$(SBOM): no Rust crate $$c"; exit 1; }; \
	  done; \
	  echo "sbom-check: $$n Rust crates, including $(SBOM_REQUIRED_CRATES)"

# VERSION reaches the recipes below as text, and in a release it comes from the tag's name, which
# may hold shell syntax. Every target that takes it runs this first. It reads VERSION from the
# environment (exported below), never by make's expansion, so the check itself cannot be injected.
export VERSION
check-version: ## Fail unless VERSION is a version: 1.2.3, with an optional -prerelease and +build
	@printf '%s' "$$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$$' \
	  || { echo "VERSION is not a version (for example 1.2.3 or 1.2.3-rc.1)"; exit 1; }

check-version-test: ## Prove check-version refuses shell syntax and anything else that is not a version
	@for bad in '1.2.3;id' '1.2.3|id' '1.2' 'v1.2.3' '1.2.3 x' '1.2.3&&id'; do \
	  if VERSION="$$bad" $(MAKE) --no-print-directory -s check-version >/dev/null 2>&1; then echo "check-version accepted '$$bad'"; exit 1; fi; \
	done; \
	for good in 1.2.3 0.7.0-rc.2 1.0.0-alpha.1+build.5; do \
	  VERSION="$$good" $(MAKE) --no-print-directory -s check-version || { echo "check-version refused $$good"; exit 1; }; \
	done; \
	echo "check-version-test: ok"

release-manifest: check-version ## Render RELEASE_DIR/notaio-VERSION-crds.yaml and notaio-VERSION.yaml (controller, profiles, image pinned to IMAGE_DIGEST)
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. 1.2.3"; exit 1; }
	@echo "$(IMAGE_DIGEST)" | grep -Eq '^sha256:[0-9a-f]{64}$$' || { echo "set IMAGE_DIGEST to sha256:<64 hex>, got '$(IMAGE_DIGEST)'"; exit 1; }
	@mkdir -p "$(RELEASE_DIR)"
	@# Two files, because kubectl maps every kind in a file before creating any: profiles in the
	@# same file as the CRDs that define them fail on a first install. Apply the CRDs, wait for
	@# them, then the rest (ADR-0009, amended).
	@crds="$(RELEASE_DIR)/notaio-$(VERSION)-crds.yaml"; \
	  { printf '# notaio %s: the CustomResourceDefinitions. Apply first, and wait for them to be Established.\n' "$(VERSION)"; \
	    for f in deploy/crds/*.yaml; do printf -- '---\n# Source: %s\n' "$$f"; cat "$$f"; done; \
	  } > "$$crds"; \
	  echo "✓ $$crds"
	@out="$(RELEASE_DIR)/notaio-$(VERSION).yaml"; \
	  { printf '# notaio %s: the controller and the built-in profiles, image pinned by digest (ADR-0009).\n' "$(VERSION)"; \
	    printf '# Apply after notaio-%s-crds.yaml, with notaio-%s-admission.yaml (the admission policies,\n' "$(VERSION)" "$(VERSION)"; \
	    printf '# ADR-0040). Not included: deploy/policy-namespace/, applied per policy namespace.\n'; \
	    printf '# Needs OpenBao and ConfigMap openbao-ca in notaio-system before the controller starts (ADR-0004).\n'; \
	    for f in deploy/controller/*.yaml deploy/profiles/*.yaml; do \
	      printf -- '---\n# Source: %s\n' "$$f"; cat "$$f"; \
	    done; \
	  } | sed -E 's#(image: )$(RELEASE_IMAGE):[^[:space:]]+#\1$(RELEASE_IMAGE)@$(IMAGE_DIGEST)#' > "$$out"; \
	  echo "✓ $$out ($(RELEASE_IMAGE)@$(IMAGE_DIGEST))"
	@# The admission policies ship with every release, signed like the rest (ADR-0040): both files of
	@# deploy/admission/, at their defaults. The header says how to name other identities (ADR-0041, ADR-0059).
	@adm="$(RELEASE_DIR)/notaio-$(VERSION)-admission.yaml"; \
	  { printf '# notaio %s: the admission policies. Apply after notaio-%s-crds.yaml (ADR-0021, ADR-0040, ADR-0041).\n' "$(VERSION)" "$(VERSION)"; \
	    printf '# sandbox-policy-gitops-only admits ExposureCeiling from one GitOps identity and the other policy\n'; \
	    printf '# kinds from another; both are %s here, one identity for both.\n' "$(ADMISSION_DEFAULT_USER)"; \
	    printf '# Where the ceilings have their own applier (signed delivery), name each: replace the username in\n'; \
	    printf '# each expression, or render this file from the source tree with make admission-manifest\n'; \
	    printf '# ADMISSION_GITOPS_USERS="<username> ..." ADMISSION_CEILINGS_USERS="<username> ...".\n'; \
	    printf '# notaio-pods-only-from-its-deployment and notaio-replicasets-only-from-its-deployment admit a\n'; \
	    printf '# workload as ServiceAccount notaio in %s only from Deployment notaio\n' "$(ADMISSION_DEFAULT_NAMESPACE)"; \
	    printf '# (another namespace: ADMISSION_NOTAIO_NAMESPACE=<namespace>), and notaio-tokens-only-for-its-pods\n'; \
	    printf '# issues a token for it only to the kubelet, for those Pods (ADR-0059).\n'; \
	    printf '# sandbox-gitops-appliers-only-impersonated refuses a Pod or a token as an impersonated applier.\n'; \
	    printf '# Here its list is empty: render it with the appliers named, as above (ADR-0059).\n'; \
	    printf '# The controller reports whether the first two are installed: notaio_admission_installed{policy}.\n'; \
	    for f in $(ADMISSION_MANIFESTS); do printf -- '---\n# Source: %s\n' "$$f"; cat "$$f"; done; \
	  } > "$$adm"; \
	  echo "✓ $$adm"

# The admission policies (deploy/admission/, ADR-0021, ADR-0040, ADR-0041 and ADR-0059): gitops-only.yaml,
# notaio-service-account.yaml, then gitops-appliers.yaml. gitops-only.yaml admits ExposureCeiling
# from one list of identities and the other kinds from another, both ADMISSION_DEFAULT_USER in the
# file; notaio-service-account.yaml and the status rule name notaio's namespace,
# ADMISSION_DEFAULT_NAMESPACE in the files; gitops-appliers.yaml names the appliers no Pod or token
# may act as, an empty list in the file.
# admission-manifest prints the files with the policies' identities from ADMISSION_GITOPS_USERS,
# the ceilings' from ADMISSION_CEILINGS_USERS (unset or empty: the same as ADMISSION_GITOPS_USERS,
# one identity for both, as before ADR-0041), notaio's namespace from ADMISSION_NOTAIO_NAMESPACE,
# and as the appliers every ServiceAccount username in the two lists that is not in
# ADMISSION_GITOPS_CONTROLLERS, the reconcilers that act as themselves and run as their own Pods
# (ADR-0059; set it empty to guard every ServiceAccount named).
# Read from the environment, never by make's expansion, like VERSION.
ADMISSION_MANIFEST          = deploy/admission/gitops-only.yaml
ADMISSION_APPLIERS_MANIFEST = deploy/admission/gitops-appliers.yaml
ADMISSION_MANIFESTS         = $(ADMISSION_MANIFEST) deploy/admission/notaio-service-account.yaml $(ADMISSION_APPLIERS_MANIFEST)
ADMISSION_DEFAULT_USER      = system:serviceaccount:flux-system:kustomize-controller
ADMISSION_DEFAULT_NAMESPACE = notaio-system
ADMISSION_GITOPS_USERS     ?= $(ADMISSION_DEFAULT_USER)
ADMISSION_CEILINGS_USERS   ?=
ADMISSION_NOTAIO_NAMESPACE ?= $(ADMISSION_DEFAULT_NAMESPACE)
ADMISSION_GITOPS_CONTROLLERS ?= $(ADMISSION_DEFAULT_USER) system:serviceaccount:argocd:argocd-application-controller
export ADMISSION_GITOPS_USERS ADMISSION_CEILINGS_USERS ADMISSION_NOTAIO_NAMESPACE ADMISSION_GITOPS_CONTROLLERS

# Shell: set `out` to the one-line CEL list of the usernames in the environment variable named
# $(1), each checked against [A-Za-z0-9:._@-] so nothing else reaches the expression. Exits non-zero
# on a bad or empty list.
admission-users = out=""; \
	  for u in $$$(1); do \
	    printf '%s' "$$u" | grep -Eq '^[A-Za-z0-9:._@-]+$$' || { echo "admission-manifest: not a username: '$$u'" >&2; exit 1; }; \
	    out="$$out$${out:+, }'$$u'"; \
	  done; \
	  test -n "$$out" || { echo "admission-manifest: $(1) is empty" >&2; exit 1; }

admission-manifest: ## Print the admission policies for ADMISSION_GITOPS_USERS, ADMISSION_CEILINGS_USERS (defaults to the former), ADMISSION_NOTAIO_NAMESPACE and ADMISSION_GITOPS_CONTROLLERS
	@set -f; test -n "$$ADMISSION_CEILINGS_USERS" || ADMISSION_CEILINGS_USERS="$$ADMISSION_GITOPS_USERS"; \
	  $(call admission-users,ADMISSION_GITOPS_USERS); policies="$$out"; \
	  $(call admission-users,ADMISSION_CEILINGS_USERS); ceilings="$$out"; \
	  for u in $$ADMISSION_GITOPS_CONTROLLERS; do \
	    printf '%s' "$$u" | grep -Eq '^[A-Za-z0-9:._@-]+$$' || { echo "admission-manifest: not a username: '$$u'" >&2; exit 1; }; \
	  done; \
	  appliers=""; seen=" "; \
	  for u in $$ADMISSION_GITOPS_USERS $$ADMISSION_CEILINGS_USERS; do \
	    case "$$u" in system:serviceaccount:?*:?*) ;; *) continue ;; esac; \
	    case "$$seen" in *" $$u "*) continue ;; esac; \
	    case " $$ADMISSION_GITOPS_CONTROLLERS " in *" $$u "*) continue ;; esac; \
	    seen="$$seen$$u "; appliers="$$appliers$${appliers:+, }'$$u'"; \
	  done; \
	  ns="$$ADMISSION_NOTAIO_NAMESPACE"; \
	  printf '%s' "$$ns" | grep -Eq '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$$' || { echo "admission-manifest: not a namespace: '$$ns'" >&2; exit 1; }; \
	  def="\['$(ADMISSION_DEFAULT_USER)'\]"; \
	  test "$$(grep -c "exposureceilings' || request.userInfo.username in $$def" "$(ADMISSION_MANIFEST)")" = 2 || \
	    { echo "admission-manifest: $(ADMISSION_MANIFEST) no longer names $(ADMISSION_DEFAULT_USER) once for the ceilings and once for the policies" >&2; exit 1; }; \
	  test "$$(grep -c '{ name: appliers, expression: "\[\]" }' "$(ADMISSION_APPLIERS_MANIFEST)")" = 1 || \
	    { echo "admission-manifest: $(ADMISSION_APPLIERS_MANIFEST) no longer holds one empty appliers list" >&2; exit 1; }; \
	  for f in $(ADMISSION_MANIFESTS); do \
	    test "$$f" = "$(ADMISSION_MANIFEST)" || echo "---"; \
	    sed -e "/resource != 'exposureceilings' ||/s#$$def#[$$ceilings]#" \
	        -e "/resource == 'exposureceilings' ||/s#$$def#[$$policies]#" \
	        -e "/{ name: appliers, expression: /s#\"\[\]\"#\"[$$appliers]\"#" \
	        -e "s#$(ADMISSION_DEFAULT_NAMESPACE)#$$ns#g" "$$f"; \
	  done

admission-manifest-test: ## Prove admission-manifest renders the default unchanged, two lists of identities, the appliers and a namespace, and refuses what is not a username or a namespace
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest > "$$tmp/default.yaml" || exit 1; \
	  for f in $(ADMISSION_MANIFESTS); do test "$$f" = "$(ADMISSION_MANIFEST)" || echo "---"; cat "$$f"; done > "$$tmp/files.yaml"; \
	  cmp -s "$$tmp/default.yaml" "$$tmp/files.yaml" || { echo "admission-manifest-test: the default render differs from $(ADMISSION_MANIFESTS)"; exit 1; }; \
	  ADMISSION_GITOPS_USERS="system:serviceaccount:argocd:argocd-application-controller kind-admin" \
	    $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest > "$$tmp/two.yaml" || exit 1; \
	  test "$$(grep -Fc "request.userInfo.username in ['system:serviceaccount:argocd:argocd-application-controller', 'kind-admin']" "$$tmp/two.yaml")" = 2 || \
	    { echo "admission-manifest-test: one list not rendered for both the ceilings and the policies"; exit 1; }; \
	  if grep -Fq "$(ADMISSION_DEFAULT_USER)" "$$tmp/two.yaml"; then echo "admission-manifest-test: the default identity survived"; exit 1; fi; \
	  grep -Fq '{ name: appliers, expression: "[]" }' "$$tmp/two.yaml" || \
	    { echo "admission-manifest-test: a reconciler's own identity or a user rendered as an applier"; exit 1; }; \
	  ADMISSION_GITOPS_USERS="system:serviceaccount:flux-system:flux-policies" \
	    ADMISSION_CEILINGS_USERS="system:serviceaccount:flux-system:flux-ceilings" ADMISSION_NOTAIO_NAMESPACE=signer \
	    $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest > "$$tmp/split.yaml" || exit 1; \
	  grep -Fq "resource != 'exposureceilings' || request.userInfo.username in ['system:serviceaccount:flux-system:flux-ceilings']" "$$tmp/split.yaml" || \
	    { echo "admission-manifest-test: the ceilings identity not rendered on the ceilings rule"; exit 1; }; \
	  grep -Fq "resource == 'exposureceilings' || request.userInfo.username in ['system:serviceaccount:flux-system:flux-policies']" "$$tmp/split.yaml" || \
	    { echo "admission-manifest-test: the policies identity not rendered on the policies rule"; exit 1; }; \
	  test "$$(grep -c 'kubernetes.io/metadata.name: signer$$' "$$tmp/split.yaml")" = 3 || \
	    { echo "admission-manifest-test: the namespace not rendered on the three service account policies"; exit 1; }; \
	  grep -Fq "'system:serviceaccount:signer:notaio'" "$$tmp/split.yaml" || \
	    { echo "admission-manifest-test: the namespace not rendered on the status rule"; exit 1; }; \
	  if grep -Fq "$(ADMISSION_DEFAULT_NAMESPACE)" "$$tmp/split.yaml"; then echo "admission-manifest-test: the default namespace survived"; exit 1; fi; \
	  grep -Fq "{ name: appliers, expression: \"['system:serviceaccount:flux-system:flux-policies', 'system:serviceaccount:flux-system:flux-ceilings']\" }" "$$tmp/split.yaml" || \
	    { echo "admission-manifest-test: the two appliers not rendered on the appliers policy"; exit 1; }; \
	  ADMISSION_GITOPS_CONTROLLERS= $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest > "$$tmp/no-controllers.yaml" || exit 1; \
	  grep -Fq "{ name: appliers, expression: \"['$(ADMISSION_DEFAULT_USER)']\" }" "$$tmp/no-controllers.yaml" || \
	    { echo "admission-manifest-test: with no reconciler exempt, the one identity not rendered once as an applier"; exit 1; }; \
	  if ADMISSION_GITOPS_CONTROLLERS="x'y" $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest >/dev/null 2>&1; then \
	    echo "admission-manifest-test: accepted controller 'x'y'"; exit 1; fi; \
	  for bad in "x'y" 'a]b' 'a;id' '*' ''; do \
	    if ADMISSION_GITOPS_USERS="$$bad" $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest >/dev/null 2>&1; then \
	      echo "admission-manifest-test: accepted '$$bad'"; exit 1; fi; \
	    if [ -n "$$bad" ] && ADMISSION_CEILINGS_USERS="$$bad" $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest >/dev/null 2>&1; then \
	      echo "admission-manifest-test: accepted ceilings '$$bad'"; exit 1; fi; \
	  done; \
	  for bad in 'Notaio' 'a#b' "x'y" '-ns' 'a b'; do \
	    if ADMISSION_NOTAIO_NAMESPACE="$$bad" $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest >/dev/null 2>&1; then \
	      echo "admission-manifest-test: accepted namespace '$$bad'"; exit 1; fi; \
	  done; \
	  echo "admission-manifest-test: ok"

# The workspace version in VERSION_FILE, as set-version writes it.
workspace-version = $$(awk -F'"' '/^\[workspace\.package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { print $$2; exit }' $(VERSION_FILE))

# A patch release does not bump Cargo.toml: main carries the major.minor line, and the tag stamps the
# patch in. Only a major or minor release needs a release-prep commit, so only a major.minor the tree
# does not say is worth a warning (ADR-0009, amended 2026-12-21). The comparison drops any
# -prerelease or +build first, and reads VERSION from the environment like check-version.

release-version: check-version ## A release's version from its tag: set-version and, when it moved, Cargo.lock's workspace entries; a GitHub warning when Cargo.toml has another major.minor
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. make release-version VERSION=1.2.3"; exit 1; }
	@was=$(workspace-version); \
	  if [ "$$was" = "$(VERSION)" ]; then echo "Cargo.toml and Cargo.lock: already $(VERSION)"; exit 0; fi; \
	  was_line=$$(printf '%s' "$$was" | sed -E 's/[-+].*//' | cut -d. -f1,2); \
	  new_line=$$(printf '%s' "$$VERSION" | sed -E 's/[-+].*//' | cut -d. -f1,2); \
	  if [ "$$was_line" = "$$new_line" ]; then \
	    echo "Cargo.toml says $$was, the same $$new_line line: stamping the patch release $(VERSION)"; \
	  else \
	    echo "::warning title=Released without release prep::Cargo.toml says $$was at this tag; the release is stamped $(VERSION). A major or minor release bumps Cargo.toml on main first."; \
	  fi; \
	  $(MAKE) --no-print-directory -f $(SELF) set-version VERSION=$(VERSION) && \
	  cargo update --workspace -q && \
	  cargo metadata --locked --format-version 1 >/dev/null && \
	  echo "Cargo.lock: workspace crates at $(VERSION)"

set-version: check-version ## Set [workspace.package] version in VERSION_FILE to VERSION; fails if the file does not then say so
	@test -n "$(VERSION)" || { echo "set VERSION, e.g. make set-version VERSION=1.2.3"; exit 1; }
	@perl -i -pe 's/^version = ".*"/version = "$(VERSION)"/ if /^\[workspace\.package\]/ ... /^\[/' $(VERSION_FILE)
	@got=$$(awk -F'"' '/^\[workspace\.package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { print $$2; exit }' $(VERSION_FILE)); \
	  if [ "$$got" != "$(VERSION)" ]; then echo "$(VERSION_FILE): workspace version is '$$got', expected '$(VERSION)'"; exit 1; fi; \
	  echo "$(VERSION_FILE): workspace version $(VERSION)"

# Everything the Build workflow tests about the release path that needs no cluster, image or
# registry. Run it after a change to deploy/, a CRD type or the release targets: `make test` does
# not cover these, and a failure here stops a release build before it publishes anything.
release-tests: release-manifest-test release-assets-check-test admission-manifest-test release-binary-assets-test check-version-test set-version-test release-version-test image-tag-test image-version-check-test ## Every offline test of the release path, as the Build workflow runs them

release-manifest-test: python-tools ## Prove release-manifest pins the image by digest, once, keeps every kind, and ships admission policies that match every CRD, split the ceilings' identity and guard notaio's and the appliers' ServiceAccounts
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  digest=sha256:$$(printf 'release-manifest-test' | shasum -a 256 | cut -d' ' -f1); \
	  $(MAKE) --no-print-directory -s release-manifest VERSION=0.0.0-test \
	    IMAGE_DIGEST=$$digest RELEASE_DIR="$$tmp" >/dev/null && \
	  out="$$tmp/notaio-0.0.0-test.yaml" && crds="$$tmp/notaio-0.0.0-test-crds.yaml" && \
	  adm="$$tmp/notaio-0.0.0-test-admission.yaml" && pinned="ghcr.io/$(ORG)/$(BINARY)@$$digest" && \
	  $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$adm" || exit 1; \
	  grep -v "sandboxtrapcatalogues" "$$adm" > "$$tmp/stale-admission.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/stale-admission.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies missing a CRD kind were accepted"; exit 1; fi; \
	  sed '/^# Source: deploy\/admission\/notaio-service-account.yaml/,$$d' "$$adm" > "$$tmp/no-pod-guard.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/no-pod-guard.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies without the service account policies were accepted"; exit 1; fi; \
	  sed 's/notaio-tokens-only-for-its-pods/notaio-tokens-renamed/' "$$adm" > "$$tmp/no-token-guard.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/no-token-guard.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies without the token policy were accepted"; exit 1; fi; \
	  sed '/^# Source: deploy\/admission\/gitops-appliers.yaml/,$$d' "$$adm" > "$$tmp/no-appliers-guard.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/no-appliers-guard.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies without the appliers policy were accepted"; exit 1; fi; \
	  sed '/resources: \["secrets"\]/d' "$$adm" > "$$tmp/no-secret-guard.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/no-secret-guard.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies that do not match token Secrets were accepted"; exit 1; fi; \
	  sed "s/resource != 'exposureceilings' || //" "$$adm" > "$$tmp/one-rule.yaml"; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/one-rule.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: admission policies admitting ExposureCeiling from the policies identity were accepted"; exit 1; fi; \
	  if $(PYTHON) scripts/check_release_manifest.py "$$out" "$$crds" "$$pinned" "$$tmp/no-such-admission.yaml" 2>/dev/null; then \
	    echo "release-manifest-test: a release without its admission policies was accepted"; exit 1; fi; \
	  echo "release-manifest-test: ok"

# Every asset a release must carry, each with its keyless signature bundle. The upload job runs this
# over what it is about to publish, so a release missing one, the admission policies included, fails
# before anything is uploaded (ADR-0040).
RELEASE_MANIFESTS = notaio-$(VERSION)-crds.yaml notaio-$(VERSION).yaml notaio-$(VERSION)-admission.yaml

release-assets-check: check-version ## Fail unless RELEASE_DIR holds the three manifests and each binary of RELEASE_ARCHES, each with its .sigstore.json
	@missing=0; \
	  for f in $(RELEASE_MANIFESTS) $(patsubst %,notaio-linux-%,$(RELEASE_ARCHES)); do \
	    for g in "$$f" "$$f.sigstore.json"; do \
	      test -s "$(RELEASE_DIR)/$$g" || { echo "release-assets-check: $(RELEASE_DIR)/$$g is missing or empty"; missing=1; }; \
	    done; \
	  done; \
	  test "$$missing" = 0 && echo "release-assets-check: every asset and signature present"

release-assets-check-test: ## Prove release-assets-check accepts a complete release and refuses one without the admission policies or a signature
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  for f in notaio-0.0.0-test-crds.yaml notaio-0.0.0-test.yaml notaio-0.0.0-test-admission.yaml $(patsubst %,notaio-linux-%,$(RELEASE_ARCHES)); do \
	    printf 'x' > "$$tmp/$$f"; printf 'x' > "$$tmp/$$f.sigstore.json"; \
	  done; \
	  $(MAKE) --no-print-directory -s -f $(SELF) release-assets-check VERSION=0.0.0-test RELEASE_DIR="$$tmp" >/dev/null || \
	    { echo "release-assets-check-test: a complete release was refused"; exit 1; }; \
	  for gone in notaio-0.0.0-test-admission.yaml notaio-0.0.0-test-admission.yaml.sigstore.json; do \
	    mv "$$tmp/$$gone" "$$tmp/$$gone.away"; \
	    if $(MAKE) --no-print-directory -s -f $(SELF) release-assets-check VERSION=0.0.0-test RELEASE_DIR="$$tmp" >/dev/null 2>&1; then \
	      echo "release-assets-check-test: a release without $$gone was accepted"; exit 1; fi; \
	    mv "$$tmp/$$gone.away" "$$tmp/$$gone"; \
	  done; \
	  echo "release-assets-check-test: ok"

set-version-test: ## Prove set-version changes the workspace version, and only it, and a release build's --locked still holds after the lock is matched
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cp Cargo.toml "$$tmp/Cargo.toml"; \
	  $(MAKE) --no-print-directory -s set-version VERSION=0.0.0-set-version-test VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  changed=$$(diff Cargo.toml "$$tmp/Cargo.toml" | grep -c '^>'); \
	  if [ "$$changed" != "1" ]; then echo "set-version changed $$changed lines, expected exactly 1"; exit 1; fi; \
	  grep -q '^version = "0.0.0-set-version-test"' "$$tmp/Cargo.toml" || { echo "set-version did not set the version"; exit 1; }; \
	  cp -R Cargo.toml Cargo.lock crates "$$tmp/" && \
	  $(MAKE) --no-print-directory -s set-version VERSION=9.8.7 VERSION_FILE="$$tmp/Cargo.toml" >/dev/null && \
	  ( cd "$$tmp" && cargo update --workspace -q 2>"$$tmp/metadata.err" \
	    && cargo metadata --locked --format-version 1 >/dev/null 2>>"$$tmp/metadata.err" ) || \
	    { cat "$$tmp/metadata.err"; echo "the release path fails at a new version: the lock is not matched, or an internal dependency pins one"; exit 1; }; \
	  echo "set-version-test: ok"

# The labels docker/metadata-action writes win over the Dockerfile's, and its version is the first
# tag it was given. The image is pushed under `sha-<commit>` only (ADR-0046), so without an explicit
# label the v0.16.0 image called itself `sha-5ce80e3`. Reads the label of every platform back from
# the registry; an attestation manifest has no image config, so it is not in the list.
image-version-check: ## Fail unless every platform of IMAGE carries VERSION in its org.opencontainers.image.version label
	@test -n "$(IMAGE)" && test -n "$(VERSION)" || { echo "set IMAGE=<repo>@sha256:<digest> VERSION=<version>"; exit 1; }
	@docker buildx imagetools inspect "$(IMAGE)" --format '{{json .Image}}' \
	  | jq -s -e --arg v "$(VERSION)" '(.[0] // {}) as $$i | ($$i | length > 0) and ([$$i[] | .config.Labels["org.opencontainers.image.version"] == $$v] | all)' >/dev/null \
	  || { echo "image-version-check: a platform of $(IMAGE) does not say version $(VERSION)"; exit 1; }
	@echo "image-version-check: every platform of $(IMAGE) says $(VERSION)"

image-version-check-test: ## Prove image-version-check refuses a build tag, one platform that differs, and a missing label or image
	@scripts/test_image_version_check.sh $(SELF)

image-tag-test: ## Prove image-tag takes one tag per line, as the Build workflow passes them, and refuses no tags, another digest or a tag in place of a digest
	@scripts/test_image_tag.sh $(SELF)

release-version-test: ## Prove release-version stamps a patch release without a warning, warns on a major or minor the tree does not say, and leaves a --locked build holding
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  cp -R Cargo.toml Cargo.lock crates "$$tmp/" && \
	  ( cd "$$tmp" && $(MAKE) --no-print-directory -s -f $(SELF) set-version VERSION=4.5.0 >/dev/null \
	    && cargo update --workspace -q ) || { echo "release-version-test: could not seed 4.5.0"; exit 1; }; \
	  check() { \
	    cp "$$tmp/Cargo.toml" "$$tmp/Cargo.toml.seed"; cp "$$tmp/Cargo.lock" "$$tmp/Cargo.lock.seed"; \
	    out=$$(cd "$$tmp" && $(MAKE) --no-print-directory -s -f $(SELF) release-version VERSION="$$1" 2>&1) \
	      || { echo "$$out"; echo "release-version failed at $$1"; exit 1; }; \
	    if printf '%s' "$$out" | grep -q '::warning'; then warned=yes; else warned=no; fi; \
	    [ "$$warned" = "$$2" ] || { echo "$$out"; echo "release-version at $$1 from 4.5.0: warning $$warned, expected $$2"; exit 1; }; \
	    ( cd "$$tmp" && cargo metadata --locked --format-version 1 >/dev/null ) \
	      || { echo "release-version at $$1: a --locked build no longer holds"; exit 1; }; \
	    grep -q "^version = \"$$1\"" "$$tmp/Cargo.toml" || { echo "release-version did not stamp $$1"; exit 1; }; \
	    mv "$$tmp/Cargo.toml.seed" "$$tmp/Cargo.toml"; mv "$$tmp/Cargo.lock.seed" "$$tmp/Cargo.lock"; \
	  }; \
	  check 4.5.1 no && check 4.5.7-rc.1 no && check 4.6.0 yes && check 5.0.0 yes && check 4.4.9 yes && \
	  echo "release-version-test: ok"

# ----- CI gating -------------------------------------------------------------
#
# The build workflow has no workflow-level `paths:` filter: a workflow that never
# triggers reports no status at all, so a required check would stay pending
# forever. The path filter lives here instead and the `changes` job applies it
# per job, so a docs-only PR skips the expensive jobs and still reports.
#
# The filter is an allowlist of what cannot change a build (ADR-0046): a pull request runs every
# job unless EVERY path it touches is documentation. A list of build paths missed `.cargo/`, the
# toolchain file and the other workflows, and a path nobody thought of is the one that matters.
# docs/air, docs/framework-mapping.md and docs/src/reference are checked by the test job, so
# they are not documentation here. Renames count both paths (`--no-renames`).
CI_DOCS_ONLY_RE   ?= ^(docs/|[^/]+\.md$$|\.claude/|\.wolf/|\.opencode/|\.github/community/|LICENSE$$)
CI_DOCS_EXCEPT_RE ?= ^docs/(air/|src/reference/|framework-mapping\.md$$)
# A shell function: needs_build "<newline-separated paths>" succeeds when one of them is not
# documentation. No paths at all needs no build.
CI_NEEDS_BUILD = needs_build() { \
	  paths=$$(printf '%s\n' "$$1" | grep -v '^$$'); \
	  [ -n "$$paths" ] || return 1; \
	  printf '%s\n' "$$paths" | grep -Evq '$(CI_DOCS_ONLY_RE)' && return 0; \
	  printf '%s\n' "$$paths" | grep -Eq '$(CI_DOCS_EXCEPT_RE)'; \
	}

ci-code-changed: ## Print true/false: does the diff against BASE_REF touch anything but documentation?
	@$(CI_NEEDS_BUILD); \
	base="$${BASE_REF:-origin/main}"; \
	if ! git rev-parse --verify --quiet "$$base" >/dev/null; then \
	  echo "true"; \
	  exit 0; \
	fi; \
	if ! changed="$$(git diff --no-renames --name-only "$$base...HEAD" 2>/dev/null)"; then \
	  echo "true"; \
	  exit 0; \
	fi; \
	if needs_build "$$changed"; then \
	  echo "true"; \
	else \
	  echo "false"; \
	fi

ci-code-changed-test: ## Tests for the CI path filter: a path that can change a build always runs the build jobs
	@$(CI_NEEDS_BUILD); fail=0; \
	  expect() { want=$$1; shift; got=false; \
	    if needs_build "$$(printf '%s\n' "$$@")"; then got=true; fi; \
	    [ "$$got" = "$$want" ] || { echo "ci-code-changed-test: [$$*] -> $$got, want $$want"; fail=1; }; }; \
	  expect true .cargo/config.toml; \
	  expect true rust-toolchain.toml; \
	  expect true rust-toolchain; \
	  expect true .github/workflows/sast.yaml; \
	  expect true .github/workflows/build.yaml; \
	  expect true .github/codeql/codeql-config.yml; \
	  expect true .github/requirements/scripts.txt; \
	  expect true .gitleaks.toml; \
	  expect true .gitleaksignore; \
	  expect true crates/notaio/src/main.rs; \
	  expect true crates/sandboxpolicy-bundle/README.md; \
	  expect true fuzz/Cargo.toml; \
	  expect true deny.toml; \
	  expect true docs/air/mapping.yaml; \
	  expect true docs/framework-mapping.md; \
	  expect true docs/src/reference/knobs.md; \
	  expect true README.md Cargo.lock; \
	  expect true docs/architecture.md examples/basic.yaml; \
	  expect false README.md; \
	  expect false docs/architecture.md; \
	  expect false docs/adr/0001-signed-bundles.md docs/src/adr/index.md; \
	  expect false .claude/CHANGELOG.md .wolf/anatomy.md; \
	  expect false .github/community/00-roadmap.md ROADMAPS.md; \
	  expect false; \
	  [ "$$fail" = 0 ] || exit 1; \
	  echo "ci-code-changed-test: ok"

# Every job of build.yaml that can publish (push, sign, attest, release) needs the lint, test,
# audit and cargo-deny jobs; a job that signs the image, tags it for people to pull or uploads a
# release also needs the image scan (ADR-0046). The check reads the workflow, so a later edit
# that drops a `needs:` fails here before it merges.
workflow-gates-check: python-tools ## Fail unless every publishing job in build.yaml needs the gates, and every signing or tagging one the scan
	@$(PYTHON) scripts/check_workflow_gates.py .github/workflows/build.yaml

workflow-gates-test: python-tools workflow-gates-check ## Tests for the workflow gate checker, then the check on build.yaml
	@cd scripts && $(PYTHON) -m unittest -q test_check_workflow_gates

# The Rust toolchain is one exact version (ADR-0046): rust-toolchain.toml names it, and every
# dtolnay/rust-toolchain step in a workflow installs that version, never `stable`.
toolchain-pinned-check: python-tools ## Fail unless rust-toolchain.toml pins an exact version and every workflow installs it
	@$(PYTHON) scripts/check_toolchain_pin.py rust-toolchain.toml .github/workflows

toolchain-pinned-test: python-tools toolchain-pinned-check ## Tests for the toolchain pin checker, then the check
	@cd scripts && $(PYTHON) -m unittest -q test_check_toolchain_pin

# Semgrep's SARIF (sast.yaml): fail on a result at SAST_FAIL_LEVEL that no `nosemgrep` comment
# suppresses. Only `error` blocks (ADR-0046): the registry rulesets move, and a new warning-level
# rule must not turn every pull request red with no code change. Every result still goes to
# Code Scanning.
SAST_SARIF      ?= semgrep.sarif
SAST_FAIL_LEVEL ?= error

sast-gate: ## Fail on an unsuppressed Semgrep result at SAST_FAIL_LEVEL in SAST_SARIF
	@python3 scripts/check_sarif_gate.py "$(SAST_SARIF)" --fail-level "$(SAST_FAIL_LEVEL)"

sast-gate-test: ## Tests for the SARIF gate: an error-level result fails, a warning or a suppressed result does not
	@cd scripts && python3 -m unittest -q test_check_sarif_gate

# ----- Fuzzing (ADR-0046) --------------------------------------------------------
#
# cargo-fuzz targets for what reads untrusted bytes: the envelope parser and verifier, the
# payload checks behind a valid signature, JCS, and the floor file. fuzz/ is its own crate,
# outside the workspace, and needs a nightly toolchain (libFuzzer's sanitizer flags) and
# cargo-fuzz, both at a pinned version: `make fuzz-install`. The Fuzz workflow runs the same target
# briefly on a pull request and longer every night.
FUZZ_TARGETS       ?= verify_envelope verify_signed_payload jcs_canonicalize floor_file
FUZZ_SECONDS       ?= 30
FUZZ_TOOLCHAIN     ?= nightly-2026-12-28
CARGO_FUZZ_VERSION ?= 0.13.2
# 1 keeps a crash's input out of the output. CI sets it: its logs are public, and a crash is a
# private report first (SECURITY.md).
FUZZ_QUIET         ?=

fuzz-install: ## Install the pinned nightly toolchain and cargo-fuzz for fuzz-smoke
	@rustup toolchain install $(FUZZ_TOOLCHAIN) --profile minimal --no-self-update
	@[ "$$(cargo fuzz --version 2>/dev/null)" = "cargo-fuzz $(CARGO_FUZZ_VERSION)" ] || \
	  cargo install cargo-fuzz --version $(CARGO_FUZZ_VERSION) --locked --force

fuzz-seeds: ## Write the seed corpora under fuzz/corpus from the conformance vectors
	@python3 scripts/fuzz_seeds.py crates/sandboxpolicy-bundle/conformance fuzz/corpus

fuzz-seeds-test: ## Tests for the seed writer: every target seeded, a whole hybrid envelope included
	@cd scripts && python3 -m unittest -q test_fuzz_seeds

# Builds with the workspace's own Cargo.lock, so what is fuzzed is what ships. The targets then run
# side by side, one core each, and every one runs its full time whatever the others find.
fuzz-smoke: fuzz-seeds ## Run every cargo-fuzz target for FUZZ_SECONDS, side by side (make fuzz-install first)
	@command -v cargo-fuzz >/dev/null || { echo "fuzz-smoke: make fuzz-install first"; exit 1; }
	@cp Cargo.lock fuzz/Cargo.lock
	@cd fuzz && for t in $(FUZZ_TARGETS); do cargo +$(FUZZ_TOOLCHAIN) fuzz build "$$t" || exit 1; done
	@mkdir -p fuzz/logs; cd fuzz; pids=""; \
	for t in $(FUZZ_TARGETS); do \
	  echo "fuzz-smoke: $$t for $(FUZZ_SECONDS)s"; \
	  cargo +$(FUZZ_TOOLCHAIN) fuzz run "$$t" -- -max_total_time=$(FUZZ_SECONDS) > "logs/$$t.log" 2>&1 & \
	  pids="$$pids $$t:$$!"; \
	done; \
	rc=0; \
	for p in $$pids; do \
	  t=$${p%%:*}; \
	  if wait "$${p##*:}"; then \
	    echo "fuzz-smoke: $$t ok, $$(grep -E '^Done [0-9]+ runs' "logs/$$t.log")"; \
	  else \
	    rc=1; \
	    echo "fuzz-smoke: $$t FAILED"; \
	    if [ -n "$(FUZZ_QUIET)" ]; then \
	      echo "  The input is not shown here: a crash is reported privately first (SECURITY.md)."; \
	      echo "  Reproduce it locally: make fuzz-install fuzz-smoke FUZZ_TARGETS=$$t FUZZ_SECONDS=600"; \
	    else \
	      tail -40 "logs/$$t.log"; \
	    fi; \
	  fi; \
	done; \
	exit $$rc

# ----- kind ------------------------------------------------------------------

KIND_VERSION       ?= 0.33.0
# The SHA-256 of each platform's download, pinned here rather than read from the same release
# page the binary comes from. Bump them with the version.
KIND_SHA256_linux_amd64  ?= aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
KIND_SHA256_linux_arm64  ?= 20022bee6cfcd5086cb7234d218e3454e6090022f2a8f55d1fa7fcf42c3867a2
KIND_SHA256_darwin_amd64 ?= 5a99f26f57246dc9319dd294803313197a0f34d33c525b3ea8b655db5916ece0
KIND_SHA256_darwin_arm64 ?= 0c8c7dbe5e23594a198b786c4bc13dacc101fa6196b0cb0b23a1ca44e61f4b4f
KIND_CLUSTER_NAME  ?= notaio-dev
KIND_NODE_IMAGE    ?= kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
KIND_IMAGE          = $(REGISTRY)/$(ORG)/$(BINARY):local-dev

# A kubeconfig scoped to the kind cluster, so nothing here depends on (or
# mutates) whichever context you have selected. Gitignored.
KIND_KUBECONFIG = $(CURDIR)/.kind-kubeconfig-$(KIND_CLUSTER_NAME)

# Every kind-targeting kubectl goes through this. Passing --kubeconfig
# explicitly is what keeps `kind create cluster` from writing its context into
# your own kubeconfig as a side effect of running the e2e.
KIND_KUBECTL = kubectl --kubeconfig $(KIND_KUBECONFIG) --context kind-$(KIND_CLUSTER_NAME)

kind-install: ## Install the kind CLI if missing (checked against the pinned KIND_SHA256_<os>_<arch>)
	@if command -v kind >/dev/null 2>&1; then \
		echo "✓ kind already installed: $$(kind version)"; \
	else \
		echo "Installing kind v$(KIND_VERSION)..."; \
		OS=$$(uname -s | tr '[:upper:]' '[:lower:]'); \
		ARCH=$$(uname -m); \
		case "$$ARCH" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; esac; \
		BIN="kind-$${OS}-$${ARCH}"; \
		BASE_URL="https://github.com/kubernetes-sigs/kind/releases/download/v$(KIND_VERSION)"; \
		TMP=$$(mktemp -d); \
		case "$$OS-$$ARCH" in \
		  linux-amd64) EXPECTED=$(KIND_SHA256_linux_amd64) ;; linux-arm64) EXPECTED=$(KIND_SHA256_linux_arm64) ;; \
		  darwin-amd64) EXPECTED=$(KIND_SHA256_darwin_amd64) ;; darwin-arm64) EXPECTED=$(KIND_SHA256_darwin_arm64) ;; \
		  *) echo "ERROR: no pinned kind checksum for $$OS-$$ARCH"; exit 1 ;; \
		esac; \
		$(CURL) -o $$TMP/$$BIN "$$BASE_URL/$$BIN"; \
		if command -v sha256sum >/dev/null 2>&1; then \
			ACTUAL=$$(sha256sum $$TMP/$$BIN | awk '{print $$1}'); \
		else \
			ACTUAL=$$(shasum -a 256 $$TMP/$$BIN | awk '{print $$1}'); \
		fi; \
		if [ "$$EXPECTED" != "$$ACTUAL" ]; then \
			echo "ERROR: kind checksum mismatch"; exit 1; \
		fi; \
		chmod +x $$TMP/$$BIN; \
		sudo mv $$TMP/$$BIN /usr/local/bin/kind; \
		rm -rf $$TMP; \
		echo "✓ kind v$(KIND_VERSION) installed"; \
	fi
	@command -v kubectl >/dev/null 2>&1 || { echo "ERROR: kubectl not found on PATH"; exit 1; }

kind-create: kind-install ## Create the kind cluster $(KIND_CLUSTER_NAME) if missing
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		echo "✓ kind cluster '$(KIND_CLUSTER_NAME)' already exists"; \
	else \
		echo "Creating kind cluster '$(KIND_CLUSTER_NAME)'..."; \
		KUBECONFIG=$(KIND_KUBECONFIG) kind create cluster --name $(KIND_CLUSTER_NAME) --image $(KIND_NODE_IMAGE) --wait 120s; \
	fi
	@kind get kubeconfig --name $(KIND_CLUSTER_NAME) > $(KIND_KUBECONFIG)
	@$(KIND_KUBECTL) cluster-info

kind-kubeconfig: kind-create ## Write a kind-scoped kubeconfig to $(KIND_KUBECONFIG)
	@kind get kubeconfig --name $(KIND_CLUSTER_NAME) > $(KIND_KUBECONFIG)
	@echo "✓ wrote $(KIND_KUBECONFIG)"

kind-delete: ## Delete the kind cluster $(KIND_CLUSTER_NAME)
	@if kind get clusters 2>/dev/null | grep -qx $(KIND_CLUSTER_NAME); then \
		kind delete cluster --name $(KIND_CLUSTER_NAME); \
	else \
		echo "✓ no cluster named '$(KIND_CLUSTER_NAME)', nothing to delete"; \
	fi

kind-load: kind-create ## Build the notaio image for the host arch and side-load it into kind
	@HOST_ARCH=$$(uname -m); \
	case "$$HOST_ARCH" in \
		arm64|aarch64) TRIPLE=aarch64-unknown-linux-gnu; ARCH=arm64; LINKER=aarch64-linux-gnu-gcc ;; \
		x86_64|amd64)  TRIPLE=x86_64-unknown-linux-gnu;  ARCH=amd64; LINKER=x86_64-linux-gnu-gcc ;; \
		*) echo "ERROR: unsupported host arch: $$HOST_ARCH"; exit 1 ;; \
	esac; \
	if [ "$$(uname -s)" = "Linux" ]; then \
		echo "Building $(BINARY) natively for $$TRIPLE..."; \
		cargo build --release --target $$TRIPLE -p $(BINARY); \
	else \
		if ! command -v $$LINKER >/dev/null 2>&1; then \
			echo "ERROR: cross-toolchain '$$LINKER' not found."; \
			echo "  macOS: brew tap messense/macos-cross-toolchains && brew install $$TRIPLE"; \
			exit 1; \
		fi; \
		echo "Cross-compiling $(BINARY) for $$TRIPLE..."; \
		rustup target add $$TRIPLE >/dev/null 2>&1 || true; \
		TRIPLE_ENV=$$(echo $$TRIPLE | tr 'a-z-' 'A-Z_'); \
		TRIPLE_US=$$(echo $$TRIPLE | tr '-' '_'); \
		env CARGO_TARGET_$${TRIPLE_ENV}_LINKER=$$LINKER \
			CC_$${TRIPLE_US}=$$LINKER \
			AR_$${TRIPLE_US}=$${LINKER%-gcc}-ar \
			cargo build --release --target $$TRIPLE -p $(BINARY); \
	fi; \
	mkdir -p binaries/$$ARCH; \
	cp target/$$TRIPLE/release/$(BINARY) binaries/$$ARCH/; \
	echo "Building image $(KIND_IMAGE) (linux/$$ARCH)..."; \
	$(CONTAINER_TOOL) build \
		--build-arg TARGETARCH=$$ARCH \
		--build-arg VERSION="$(VERSION)" \
		--build-arg GIT_SHA="$(GIT_SHA)" \
		-t $(KIND_IMAGE) -f Dockerfile .; \
	echo "Loading $(KIND_IMAGE) into kind cluster '$(KIND_CLUSTER_NAME)'..."; \
	kind load docker-image $(KIND_IMAGE) --name $(KIND_CLUSTER_NAME)

# Namespace that holds SandboxPolicy objects in the e2e; deploy/policy-namespace/ gives the
# controller its bundle writes there.
E2E_POLICY_NAMESPACE ?= sandboxes

# The two identities e2e_admission impersonates, each admitted for one side of gitops-only.yaml
# only (ADR-0041). The test names them too.
E2E_POLICIES_USER = notaio-e2e-policies
E2E_CEILINGS_USER = notaio-e2e-ceilings
# Two applier ServiceAccounts, one on each side, which gitops-appliers.yaml then guards: no Pod or
# token as either (ADR-0059). e2e_admission creates the namespace and names them too.
E2E_APPLIERS_NAMESPACE = notaio-e2e-appliers
E2E_POLICIES_APPLIER   = system:serviceaccount:$(E2E_APPLIERS_NAMESPACE):policies
E2E_CEILINGS_APPLIER   = system:serviceaccount:$(E2E_APPLIERS_NAMESPACE):ceilings

kind-deploy: kind-load kind-openbao ## Install CRDs, profiles and the controller from deploy/ into kind, signing with OpenBao
	@echo "Applying CRDs..."
	@$(KIND_KUBECTL) apply -f deploy/crds/
	@$(KIND_KUBECTL) wait --for=condition=Established --timeout=60s -f deploy/crds/
	@# Every suite runs under the admission policies (ADR-0040), installed before the controller
	@# starts so its check finds them, and before its Deployment so its rollout goes through the
	@# service account policies (ADR-0041). They admit the GitOps identity and the identity the
	@# suites run as, which sets up their fixtures, for every kind; e2e_admission edits as a third
	@# identity, refused, and as one policies-only and one ceilings-only identity, and finds one
	@# applier ServiceAccount of each kind guarded (ADR-0059).
	@me=$$($(KIND_KUBECTL) auth whoami -o jsonpath='{.status.userInfo.username}'); \
	  test -n "$$me" || { echo "ERROR: could not tell which user the suites run as (kubectl auth whoami)"; exit 1; }; \
	  echo "Applying the admission policies, admitting $(ADMISSION_DEFAULT_USER) and $$me..."; \
	  ADMISSION_GITOPS_USERS="$(ADMISSION_DEFAULT_USER) $$me $(E2E_POLICIES_USER) $(E2E_POLICIES_APPLIER)" \
	    ADMISSION_CEILINGS_USERS="$(ADMISSION_DEFAULT_USER) $$me $(E2E_CEILINGS_USER) $(E2E_CEILINGS_APPLIER)" \
	    ADMISSION_NOTAIO_NAMESPACE="$(NAMESPACE)" \
	    $(MAKE) --no-print-directory -s -f $(SELF) admission-manifest | $(KIND_KUBECTL) apply -f -
	@$(KIND_KUBECTL) apply -f deploy/controller/00-namespace.yaml
	@$(KIND_KUBECTL) create namespace $(E2E_POLICY_NAMESPACE) --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	@# The deployment signs with OpenBao (ADR-0004) and trusts only its CA, which
	@# must be in place before the pod can start.
	@dev/openbao/use-signer.sh $(KIND_KUBECONFIG) ca
	@echo "Applying controller manifests..."
	@$(KIND_KUBECTL) apply -f deploy/controller/
	@$(KIND_KUBECTL) -n $(E2E_POLICY_NAMESPACE) apply -f deploy/policy-namespace/
	@$(KIND_KUBECTL) -n $(NAMESPACE) set image deployment/notaio notaio=$(KIND_IMAGE)
	@$(KIND_KUBECTL) -n $(NAMESPACE) set env deployment/notaio RUST_LOG="$(RUST_LOG)"
	@# The image tag never changes, so on a cluster that already runs notaio the template is the
	@# same and nothing restarts: the pods would keep the previous build. Restart them.
	@$(KIND_KUBECTL) -n $(NAMESPACE) rollout restart deployment/notaio
	@$(KIND_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s
	@echo "Applying built-in profiles..."
	@$(KIND_KUBECTL) apply -f deploy/profiles/

# ----- e2e -------------------------------------------------------------------
#
# The suites run the controller from deploy/ (real image, real RBAC, real
# NetworkPolicy, restricted PSA) against a real API server, and assert on what
# a consumer would see. They prove what unit tests structurally cannot: that the
# apiserver ACCEPTS what notaio builds and that the deployed RBAC is exactly as
# narrow as the threat model says.
#
# Split into independent suites so a red CI job names the contract that broke,
# and so the suites run in parallel on separate clusters:
#
#   kind-e2e-install    CRDs established, controller up, built-in profiles Valid,
#                       examples/ accepted by server-side dry-run
#   kind-e2e-bundle     policy + grant in, signed bundle out, verified with the
#                       public key; version bumps on change and never goes back
#   kind-e2e-rbac       the controller's ServiceAccount can read and write status,
#                       and cannot create, edit or delete policy objects
#   kind-e2e-admission  deploy/admission/ refuses direct edits, an ExposureCeiling
#                       from the policies' identity and a Pod as notaio outside its
#                       Deployment
#                       and still lets the controller write status. kind-deploy
#                       installs it for every suite (ADR-0040)
#   kind-e2e-leader     two replicas, one leader by Lease; the other takes over
#                       when the leader's pod goes, and publishes
#   kind-e2e-openbao    bundles signed by the OpenBao transit key verify against
#                       its public key; without OpenBao nothing is published
#   kind-e2e-compose    a policy composed of others (ADR-0023): one bundle with
#                       its includes' grants under its own ceiling; an include
#                       widened past it or deleted stops the re-sign
#   kind-e2e-audience   audiences turned on (ADR-0020): a SandboxAudience is
#                       published, verified, kept on a finding and deleted with
#                       its object; an undefined grant publishes nothing (L027)
#   kind-e2e-traps      the trap catalogue turned on (ADR-0033): one Secret in the
#                       controller's namespace, signed, verified, kept on a
#                       finding, deleted with its object; the opt-in Role and
#                       nothing wider; a catalogue elsewhere never read
#   kind-e2e-schema-v4  the controller emits bundle schema v4 only (ADR-0026):
#                       a composite's includes and origins, a policy's groups
#                       sorted, every bundle under the v4 payload type

# Keep in sync with the matrix in .github/workflows/e2e.yaml. audience and
# openbao run last in `make kind-e2e`: each changes the controller's
# configuration and restores it afterwards.
E2E_SUITES = install bundle rbac admission leader compose schema-v4 audience traps openbao

# The platform audience namespace the audience suite turns on (ADR-0020).
E2E_PLATFORM_NAMESPACE ?= notaio-e2e-platform

# Every suite verifies bundles against OpenBao's two public keys, Ed25519 and ML-DSA-65
# (ADR-0030), the ones setup.sh printed.
E2E_ENV = KUBECONFIG=$(KIND_KUBECONFIG) \
	NOTAIO_E2E_NAMESPACE=$(NAMESPACE) \
	NOTAIO_E2E_POLICY_NAMESPACE=$(E2E_POLICY_NAMESPACE) \
	NOTAIO_E2E_OPENBAO_PUBLIC_KEY="$$(cat $(KIND_OPENBAO_STATE)/notaio-public-key.txt)" \
	NOTAIO_E2E_OPENBAO_ML_DSA_PUBLIC_KEY="$$(cat $(KIND_OPENBAO_STATE)/notaio-mldsa-public-key.txt)"

define run-e2e-suite
	@echo "Running $(1) against kind-$(KIND_CLUSTER_NAME)..."
	@$(E2E_ENV) \
	 cargo test -p notaio --test $(1) -- --ignored --nocapture --test-threads=1
	@echo "✓ $(1) passed"
endef

kind-e2e-install: kind-deploy ## e2e: install from deploy/, profiles Valid, examples accepted
	@echo "Validating examples/ against the live schema (server-side dry run)..."
	@$(KIND_KUBECTL) create namespace $(EXAMPLES_PLATFORM_NAMESPACE) --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	@$(KIND_KUBECTL) apply --dry-run=server -f examples/
	$(call run-e2e-suite,e2e_install)

kind-e2e-bundle: kind-deploy ## e2e: signed bundle published, verified, versioned
	$(call run-e2e-suite,e2e_bundle)

kind-e2e-rbac: kind-deploy ## e2e: controller RBAC is read plus status writes only
	$(call run-e2e-suite,e2e_rbac)

kind-e2e-leader: kind-deploy ## e2e: one leader by Lease; a follower takes over and publishes
	$(call run-e2e-suite,e2e_leader)

kind-e2e-compose: kind-deploy ## e2e: a composite of two policies, one bundle under its own ceiling; include widened or deleted
	$(call run-e2e-suite,e2e_compose)

kind-e2e-schema-v4: kind-deploy ## e2e: the controller emits bundle schema v4 only: a composite's includes and origins, groups sorted
	$(call run-e2e-suite,e2e_schema_v4)

kind-e2e-audience: kind-deploy ## e2e: SandboxAudience published, verified, kept on a finding, deleted with its object
	@$(KIND_KUBECTL) create namespace $(E2E_PLATFORM_NAMESPACE) --dry-run=client -o yaml | $(KIND_KUBECTL) apply -f -
	@$(KIND_KUBECTL) -n $(E2E_PLATFORM_NAMESPACE) apply -f deploy/policy-namespace/
	@$(KIND_KUBECTL) -n $(NAMESPACE) set env deployment/notaio NOTAIO_AUDIENCE_PLATFORM_NAMESPACE=$(E2E_PLATFORM_NAMESPACE)
	@$(KIND_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s
	@# Always turn audiences off again, pass or fail: with them on, every policy
	@# that grants an undefined audience stops publishing (L027), which would
	@# break any suite run after this one. Delete every SandboxAudience first:
	@# the controller refuses to start without the namespace while any exists.
	@$(E2E_ENV) \
	 cargo test -p notaio --test e2e_audience -- --ignored --nocapture --test-threads=1; \
	 rc=$$?; \
	 $(KIND_KUBECTL) delete sandboxaudiences --all --all-namespaces --wait=true; \
	 $(KIND_KUBECTL) -n $(NAMESPACE) set env deployment/notaio NOTAIO_AUDIENCE_PLATFORM_NAMESPACE-; \
	 $(KIND_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s; \
	 exit $$rc

# The catalogue name the traps suite turns on; the shipped Role names it (ADR-0033).
E2E_TRAP_CATALOGUE ?= deployment

kind-e2e-traps: kind-deploy ## e2e: SandboxTrapCatalogue published as a Secret, verified, kept on a finding, deleted; its Role and nothing wider
	@$(KIND_KUBECTL) apply -f deploy/trap-catalogue/notaio-traps.yaml
	@$(KIND_KUBECTL) -n $(NAMESPACE) set env deployment/notaio NOTAIO_TRAP_CATALOGUE=$(E2E_TRAP_CATALOGUE)
	@$(KIND_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s
	@# Always turn the catalogue off and remove its Role again, pass or fail: the rbac
	@# suite proves the controller holds no Secret access without them.
	@$(E2E_ENV) \
	 cargo test -p notaio --test e2e_traps -- --ignored --nocapture --test-threads=1; \
	 rc=$$?; \
	 $(KIND_KUBECTL) -n $(NAMESPACE) set env deployment/notaio NOTAIO_TRAP_CATALOGUE-; \
	 $(KIND_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s; \
	 $(KIND_KUBECTL) delete --ignore-not-found -f deploy/trap-catalogue/notaio-traps.yaml; \
	 exit $$rc

kind-e2e-admission: kind-deploy ## e2e: GitOps-only admission policy refuses direct edits
	@# kind-deploy has installed the policies, and they stay for every suite after this one.
	$(call run-e2e-suite,e2e_admission)

# ----- the OpenBao signer (ADR-0004) -------------------------------------------
#
# The default deployment signs with OpenBao, so every kind suite runs on
# cert-manager and dev/openbao (kind-deploy depends on kind-openbao). The openbao
# suite takes OpenBao away to prove the controller fails closed, so its recipe
# always unseals it again, pass or fail.
CERT_MANAGER_VERSION ?= v1.21.2
CERT_MANAGER_SHA256  ?= e03b668ec8675214af6b0a671699d088f2601fa3878e0dbe1b41d3feafd1879f
KIND_OPENBAO_STATE    = $(CURDIR)/.kind-openbao-$(KIND_CLUSTER_NAME)

kind-cert-manager: kind-create ## Install cert-manager $(CERT_MANAGER_VERSION) into kind (checksum verified)
	@TMP=$$(mktemp -d); \
	$(CURL) -o $$TMP/cert-manager.yaml https://github.com/cert-manager/cert-manager/releases/download/$(CERT_MANAGER_VERSION)/cert-manager.yaml \
		|| { echo "ERROR: could not download cert-manager $(CERT_MANAGER_VERSION)"; rm -rf $$TMP; exit 1; }; \
	if command -v sha256sum >/dev/null 2>&1; then GOT=$$(sha256sum $$TMP/cert-manager.yaml | cut -d' ' -f1); \
	else GOT=$$(shasum -a 256 $$TMP/cert-manager.yaml | cut -d' ' -f1); fi; \
	if [ "$$GOT" != "$(CERT_MANAGER_SHA256)" ]; then echo "ERROR: cert-manager checksum mismatch"; rm -rf $$TMP; exit 1; fi; \
	$(KIND_KUBECTL) apply -f $$TMP/cert-manager.yaml >/dev/null; rm -rf $$TMP
	@$(KIND_KUBECTL) -n cert-manager wait --for=condition=Available deployment --all --timeout=300s >/dev/null
	@# Available is not enough: the webhook refuses requests for a few seconds after
	@# it starts, and setup.sh's first Issuer would fail. Wait until it admits one.
	@for i in $$(seq 1 60); do \
		printf 'apiVersion: cert-manager.io/v1\nkind: Issuer\nmetadata: {name: webhook-probe, namespace: default}\nspec: {selfSigned: {}}\n' \
		| $(KIND_KUBECTL) apply --dry-run=server -f - >/dev/null 2>&1 && break; \
		[ $$i = 60 ] && { echo "ERROR: cert-manager webhook not ready"; exit 1; }; sleep 2; \
	done
	@echo "✓ cert-manager $(CERT_MANAGER_VERSION)"

kind-openbao: kind-cert-manager ## Stand up dev/openbao in kind (state in .kind-openbao-<cluster>)
	@dev/openbao/setup.sh $(KIND_KUBECONFIG) $(KIND_OPENBAO_STATE)

kind-e2e-openbao: kind-deploy ## e2e: bundles signed by the OpenBao transit key; nothing published without it; then openbao-dev-check
	@$(E2E_ENV) \
	 cargo test -p notaio --test e2e_openbao -- --ignored --nocapture --test-threads=1; \
	 rc=$$?; \
	 dev/openbao/setup.sh $(KIND_KUBECONFIG) $(KIND_OPENBAO_STATE) >/dev/null || true; \
	 [ $$rc -ne 0 ] || dev/openbao/check.sh $(KIND_KUBECONFIG) $(KIND_OPENBAO_STATE) || rc=$$?; \
	 exit $$rc
	@echo "✓ e2e_openbao passed"

# ----- an existing test cluster ------------------------------------------------
#
# The same deployment as kind-deploy, onto a cluster you name, from an image
# already pushed (pin it by digest). Nothing defaults: no cluster or registry
# is ever written into this file.
CLUSTER_KUBECONFIG ?=
NOTAIO_IMAGE       ?=
CLUSTER_KUBECTL     = kubectl --kubeconfig $(CLUSTER_KUBECONFIG)

cluster-deploy: ## Deploy notaio from deploy/ to CLUSTER_KUBECONFIG with NOTAIO_IMAGE (needs dev/openbao there)
	@test -n "$(CLUSTER_KUBECONFIG)" || { echo "set CLUSTER_KUBECONFIG"; exit 1; }
	@test -n "$(NOTAIO_IMAGE)" || { echo "set NOTAIO_IMAGE, pinned by digest"; exit 1; }
	@$(CLUSTER_KUBECTL) apply -f deploy/crds/ >/dev/null
	@$(CLUSTER_KUBECTL) wait --for=condition=Established --timeout=60s -f deploy/crds/ >/dev/null
	@$(CLUSTER_KUBECTL) apply -f deploy/controller/00-namespace.yaml >/dev/null
	@$(CLUSTER_KUBECTL) create namespace $(E2E_POLICY_NAMESPACE) --dry-run=client -o yaml | $(CLUSTER_KUBECTL) apply -f - >/dev/null
	@# Signs with the cluster's dev/openbao (ADR-0004): its CA first, or the pod cannot start.
	@dev/openbao/use-signer.sh $(CLUSTER_KUBECONFIG) ca
	@$(CLUSTER_KUBECTL) apply -f deploy/controller/ >/dev/null
	@$(CLUSTER_KUBECTL) -n $(E2E_POLICY_NAMESPACE) apply -f deploy/policy-namespace/ >/dev/null
	@$(CLUSTER_KUBECTL) -n $(NAMESPACE) set image deployment/notaio notaio=$(NOTAIO_IMAGE) >/dev/null
	@$(CLUSTER_KUBECTL) -n $(NAMESPACE) rollout status deployment/notaio --timeout=180s >/dev/null
	@$(CLUSTER_KUBECTL) apply -f deploy/profiles/ >/dev/null
	@echo "✓ notaio deployed ($(NOTAIO_IMAGE))"

release-manifest-sign: check-version ## Cosign-sign (keyless) the three release manifests in RELEASE_DIR, the admission policies included, a .sigstore.json bundle each (CI)
	@test -n "$(VERSION)" || { echo "set VERSION"; exit 1; }
	@for f in $(patsubst %,"$(RELEASE_DIR)/%",$(RELEASE_MANIFESTS)); do \
	  cosign sign-blob --yes --bundle "$$f.sigstore.json" "$$f" || exit 1; \
	done

# The CLI as release assets (ADR-0009 decision 4, amended 2026-11-05): `notaio lint` runs in CI of a policy repository
# whose runners have no docker, so the same binaries the image carries are attached, one per architecture, as plain
# executables a Makefile can fetch with curl and check against checksums.sha256.
RELEASE_ARCHES  ?= amd64 arm64
BINARY_ARTIFACTS ?= $(CURDIR)/artifacts

release-binary-assets: ## Gather BINARY_ARTIFACTS/notaio-linux-<arch>/notaio into RELEASE_DIR/notaio-linux-<arch>, executable, for each of RELEASE_ARCHES
	@mkdir -p "$(RELEASE_DIR)"
	@for arch in $(RELEASE_ARCHES); do \
	  src="$(BINARY_ARTIFACTS)/notaio-linux-$$arch/notaio"; \
	  test -s "$$src" || { echo "no binary at $$src"; exit 1; }; \
	  install -m 755 "$$src" "$(RELEASE_DIR)/notaio-linux-$$arch" || exit 1; \
	  if command -v objdump >/dev/null 2>&1; then \
	    echo "notaio-linux-$$arch needs glibc $$(objdump -T "$$src" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 | sed 's/GLIBC_//')"; \
	  fi; \
	done

release-binary-sign: ## Cosign-sign (keyless) each binary in RELEASE_DIR, a .sigstore.json bundle each (CI)
	@for arch in $(RELEASE_ARCHES); do \
	  f="$(RELEASE_DIR)/notaio-linux-$$arch"; \
	  cosign sign-blob --yes --bundle "$$f.sigstore.json" "$$f" || exit 1; \
	done

release-binary-assets-test: ## Prove release-binary-assets names, copies and marks executable each architecture's binary, and refuses a missing one
	@tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  for arch in $(RELEASE_ARCHES); do \
	    mkdir -p "$$tmp/in/notaio-linux-$$arch"; printf 'fake %s' "$$arch" > "$$tmp/in/notaio-linux-$$arch/notaio"; \
	  done; \
	  $(MAKE) --no-print-directory -s release-binary-assets BINARY_ARTIFACTS="$$tmp/in" RELEASE_DIR="$$tmp/out" >/dev/null || exit 1; \
	  for arch in $(RELEASE_ARCHES); do \
	    f="$$tmp/out/notaio-linux-$$arch"; \
	    test -x "$$f" || { echo "release-binary-assets-test: $$f is not executable"; exit 1; }; \
	    test "$$(cat "$$f")" = "fake $$arch" || { echo "release-binary-assets-test: $$f has the wrong content"; exit 1; }; \
	  done; \
	  rm -rf "$$tmp/in/notaio-linux-arm64"; \
	  if $(MAKE) --no-print-directory -s release-binary-assets BINARY_ARTIFACTS="$$tmp/in" RELEASE_DIR="$$tmp/out2" >/dev/null 2>&1; then \
	    echo "release-binary-assets-test: a missing arm64 binary was accepted"; exit 1; \
	  fi; \
	  echo "release-binary-assets-test: ok"

cluster-undeploy: ## Remove everything cluster-deploy created from CLUSTER_KUBECONFIG
	@test -n "$(CLUSTER_KUBECONFIG)" || { echo "set CLUSTER_KUBECONFIG"; exit 1; }
	-@$(CLUSTER_KUBECTL) delete --ignore-not-found -f deploy/admission/ >/dev/null 2>&1
	-@$(CLUSTER_KUBECTL) delete --ignore-not-found -f deploy/profiles/ >/dev/null 2>&1
	-@$(CLUSTER_KUBECTL) delete --ignore-not-found -f deploy/crds/ >/dev/null 2>&1
	-@$(CLUSTER_KUBECTL) delete --ignore-not-found -f deploy/controller/ --wait=false >/dev/null 2>&1
	-@$(CLUSTER_KUBECTL) delete namespace $(E2E_POLICY_NAMESPACE) $(NAMESPACE) --ignore-not-found --wait=true --timeout=120s >/dev/null 2>&1
	@echo "✓ notaio removed"

openbao-e2e: ## e2e_openbao on an existing test cluster with dev/openbao (CLUSTER_KUBECONFIG, OPENBAO_STATE, NOTAIO_IMAGE)
	@test -n "$(OPENBAO_STATE)" || { echo "set OPENBAO_STATE to the directory setup.sh wrote"; exit 1; }
	@$(MAKE) -s cluster-deploy
	@KUBECONFIG=$(CLUSTER_KUBECONFIG) \
	 NOTAIO_E2E_NAMESPACE=$(NAMESPACE) \
	 NOTAIO_E2E_POLICY_NAMESPACE=$(E2E_POLICY_NAMESPACE) \
	 NOTAIO_E2E_OPENBAO_PUBLIC_KEY="$$(cat $(OPENBAO_STATE)/notaio-public-key.txt)" \
	 NOTAIO_E2E_OPENBAO_ML_DSA_PUBLIC_KEY="$$(cat $(OPENBAO_STATE)/notaio-mldsa-public-key.txt)" \
	 cargo test -p notaio --test e2e_openbao -- --ignored --nocapture --test-threads=1; \
	 rc=$$?; \
	 dev/openbao/setup.sh $(CLUSTER_KUBECONFIG) $(OPENBAO_STATE) >/dev/null || true; \
	 $(MAKE) -s cluster-undeploy; \
	 exit $$rc

cluster-smoke: ## Read-only smoke test of an installed notaio on CLUSTER_KUBECONFIG; OPENBAO_PUBLIC_KEY is "notaio:v<N> <base64>", OPENBAO_ML_DSA_PUBLIC_KEY "notaio-mldsa:v<N> <base64>"
	@test -n "$(CLUSTER_KUBECONFIG)" || { echo "set CLUSTER_KUBECONFIG"; exit 1; }
	@test -n "$(OPENBAO_PUBLIC_KEY)" || { echo "set OPENBAO_PUBLIC_KEY to the signer's 'notaio:v<N> <base64 public key>'"; exit 1; }
	@test -n "$(OPENBAO_ML_DSA_PUBLIC_KEY)" || { echo "set OPENBAO_ML_DSA_PUBLIC_KEY to the signer's 'notaio-mldsa:v<N> <base64 public key>' (ADR-0030)"; exit 1; }
	@KUBECONFIG=$(CLUSTER_KUBECONFIG) \
	 NOTAIO_E2E_NAMESPACE=$(NAMESPACE) \
	 NOTAIO_E2E_OPENBAO_PUBLIC_KEY="$(OPENBAO_PUBLIC_KEY)" \
	 NOTAIO_E2E_OPENBAO_ML_DSA_PUBLIC_KEY="$(OPENBAO_ML_DSA_PUBLIC_KEY)" \
	 cargo test -p notaio --test e2e_smoke -- --ignored --nocapture --test-threads=1

kind-e2e: ## Run every e2e suite, in sequence, against one kind cluster
	@# From the recipe, not as prerequisites: the suites share one cluster and
	@# must not be parallelised by `make -j`.
	@set -e; for suite in $(E2E_SUITES); do $(MAKE) kind-e2e-$$suite; done
	@echo ""
	@echo "✓ all e2e suites passed ($(E2E_SUITES))"

kind-e2e-ci: ## Run e2e suite $(E2E_SUITE) in CI; dumps diagnostics on failure, always deletes the cluster
	@set -e; \
	case "$(E2E_SUITE)" in \
	  all) target=kind-e2e ;; \
	  "") echo "E2E_SUITE is required (one of: $(E2E_SUITES), all)"; exit 1 ;; \
	  *) target=kind-e2e-$(E2E_SUITE) ;; \
	esac; \
	if $(MAKE) $$target; then \
	  rc=0; \
	else \
	  rc=$$?; \
	  echo "::error::e2e suite '$(E2E_SUITE)' failed, dumping cluster state"; \
	  $(MAKE) kind-e2e-logs || true; \
	fi; \
	$(MAKE) kind-delete || true; \
	rm -f $(KIND_KUBECONFIG); \
	exit $$rc

kind-e2e-logs: ## Dump controller and policy state (run this when an e2e fails)
	@echo "── controller deployment ──"
	-@$(KIND_KUBECTL) -n $(NAMESPACE) describe deployment/notaio
	@echo "── controller logs ──"
	-@$(KIND_KUBECTL) -n $(NAMESPACE) logs deployment/notaio --tail=200
	@echo "── policy objects ──"
	-@$(KIND_KUBECTL) get sandboxprofiles,sandboxpolicies,knobgrants,exposureceilings -A -o yaml
	@echo "── bundles ──"
	-@$(KIND_KUBECTL) get configmaps -A -l app.kubernetes.io/managed-by=notaio -o yaml
	@echo "── events ──"
	-@$(KIND_KUBECTL) get events -A --sort-by=.lastTimestamp | tail -50
	@echo "── openbao (if installed) ──"
	-@$(KIND_KUBECTL) -n openbao get pods -o wide 2>/dev/null
	-@$(KIND_KUBECTL) -n openbao logs deploy/openbao --tail=200 2>/dev/null | grep -v '"type"' | tail -50

# ----- Secret scanning (gitleaks) ------------------------------------------------
#
# The same gate as bindy's: `make gitleaks` scans the whole git history (CI runs it on
# every pull request and push to main, .github/workflows/gitleaks.yaml), and
# `make install-git-hooks` makes every commit scan its staged changes first. gitleaks is
# pinned by version AND by the SHA-256 of each platform's download, installed into
# GITLEAKS_DIR: no sudo, nothing unverified. Bump the version and all four digests together
# (they are in the release's gitleaks_<version>_checksums.txt).
GITLEAKS_VERSION             ?= 8.30.1
GITLEAKS_SHA256_linux_x64    ?= 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
GITLEAKS_SHA256_linux_arm64  ?= e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
GITLEAKS_SHA256_darwin_x64   ?= dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709
GITLEAKS_SHA256_darwin_arm64 ?= b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5
GITLEAKS_DIR      ?= $(CURDIR)/target/tools
GITLEAKS_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')_$(patsubst x86_64,x64,$(patsubst aarch64,arm64,$(shell uname -m)))
GITLEAKS          ?= $(GITLEAKS_DIR)/gitleaks-$(GITLEAKS_VERSION)
# GITLEAKS_CONFIG_REF: take .gitleaks.toml and .gitleaksignore from this git ref instead of the
# working tree. The workflow sets it to a pull request's base (ADR-0046), so a pull request
# cannot allowlist its own finding; an allowlist change applies from the commit after it merges.
GITLEAKS_CONFIG_REF ?=
GITLEAKS_CONFIG_DIR  = $(GITLEAKS_DIR)/config
GITLEAKS_CONFIG      = $(if $(GITLEAKS_CONFIG_REF),$(GITLEAKS_CONFIG_DIR)/gitleaks.toml,.gitleaks.toml)
GITLEAKS_IGNORE      = $(if $(GITLEAKS_CONFIG_REF),$(GITLEAKS_CONFIG_DIR)/gitleaksignore,.gitleaksignore)
GITLEAKS_FLAGS    ?= --no-banner --redact --verbose --config $(GITLEAKS_CONFIG) --gitleaks-ignore-path $(GITLEAKS_IGNORE)

.PHONY: gitleaks gitleaks-install gitleaks-staged install-git-hooks

gitleaks-install: ## Install gitleaks GITLEAKS_VERSION into GITLEAKS_DIR, checked against its pinned SHA-256
	@[ -x "$(GITLEAKS)" ] || { \
	  sha="$(GITLEAKS_SHA256_$(GITLEAKS_PLATFORM))"; \
	  [ -n "$$sha" ] || { echo "gitleaks-install: no pinned digest for $(GITLEAKS_PLATFORM)" >&2; exit 1; }; \
	  tgz="gitleaks_$(GITLEAKS_VERSION)_$(GITLEAKS_PLATFORM).tar.gz"; \
	  tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	  curl -sSLf --retry 3 --retry-all-errors --retry-delay 2 -o "$$tmp/$$tgz" \
	    "https://github.com/gitleaks/gitleaks/releases/download/v$(GITLEAKS_VERSION)/$$tgz" && \
	  { command -v sha256sum >/dev/null && sum="sha256sum" || sum="shasum -a 256"; \
	    echo "$$sha  $$tmp/$$tgz" | $$sum -c - >/dev/null; } && \
	  tar -xzf "$$tmp/$$tgz" -C "$$tmp" gitleaks && \
	  mkdir -p "$(GITLEAKS_DIR)" && install -m 0755 "$$tmp/gitleaks" "$(GITLEAKS)" && \
	  echo "gitleaks $(GITLEAKS_VERSION) installed in $(GITLEAKS_DIR)"; }

gitleaks: gitleaks-install ## Scan the whole git history for secrets (.gitleaks.toml, .gitleaksignore; from GITLEAKS_CONFIG_REF when set)
	@if [ -n "$(GITLEAKS_CONFIG_REF)" ]; then \
	  mkdir -p "$(GITLEAKS_CONFIG_DIR)" && \
	  git show "$(GITLEAKS_CONFIG_REF):.gitleaks.toml" > "$(GITLEAKS_CONFIG)" && \
	  { git show "$(GITLEAKS_CONFIG_REF):.gitleaksignore" 2>/dev/null || true; } > "$(GITLEAKS_IGNORE)" && \
	  echo "gitleaks: configuration and ignore list from $(GITLEAKS_CONFIG_REF)" || exit 1; \
	fi
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) .

gitleaks-staged: gitleaks-install ## Scan only the staged changes for secrets (what the pre-commit hook runs)
	@$(GITLEAKS) git $(GITLEAKS_FLAGS) --pre-commit --staged .

install-git-hooks: ## Install the pre-commit hook that runs gitleaks on the staged changes
	@hooks=$$(git rev-parse --git-path hooks); \
	  top=$$(cd "$$(git rev-parse --git-common-dir)/.." && pwd); \
	  hook="$$hooks/pre-commit"; target="$$top/scripts/pre-commit-gitleaks.sh"; \
	  if [ -e "$$hook" ] && [ "$$(readlink "$$hook")" != "$$target" ]; then \
	    echo "install-git-hooks: $$hook already exists and is not this hook; not replacing it" >&2; exit 1; \
	  fi; \
	  mkdir -p "$$hooks" && ln -sf "$$target" "$$hook" && \
	  echo "pre-commit hook installed: $$hook -> scripts/pre-commit-gitleaks.sh (bypass: git commit --no-verify)"
