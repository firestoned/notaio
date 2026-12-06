---
description: learned preferences, project conventions, and Do-Not-Repeat rules
budget_tokens: 2000
---
# Cerebrum

> OpenWolf's learning memory. Updated automatically as the AI learns from interactions.
> Do not edit manually unless correcting an error.
> Last updated: 2026-09-30

## User Preferences

<!-- How the user likes things done. Code style, tools, patterns, communication. -->

- [2026-12-05] Commit subjects never carry the conventional-commit `!` breaking marker (`feat(bundle)!:`). Write `feat(bundle):` and say BREAKING in a body paragraph.

## Key Learnings

- **Project:** sicario
- **Description:** The policy compiler and validator for the AgentSandbox platform. It turns a small, reviewable

## Do-Not-Repeat

<!-- Mistakes made and corrected. Each entry prevents the same mistake recurring. -->
<!-- Format: [YYYY-MM-DD] Description of what went wrong and what to do instead. -->
- [2026-11-08] sandbox-policies ceilings: Security signed the currently applied digest (Flux REVISION column) instead of the new one. Always hand back sign-ceilings.sh with the full digest from the publish job summary or from Flux's "no matching signatures" message, and say not to copy the REVISION column.
- [2026-11-21] One changelog only: `.claude/CHANGELOG.md`. The root `CHANGELOG.md` was removed at the maintainer's request; never recreate it or add a Keep a Changelog file. Release notes are written per GitHub release from the `.claude/CHANGELOG.md` entries.
- [2026-11-07] (obsolete since 2026-11-21, the file is gone) CHANGELOG.md: searching for "### Added" after "## Unreleased" found the released [0.3.6] section's heading, so entries landed in a shipped release. Bound the search to the Unreleased section (up to the next "## ["), and create the heading there when it is missing.
- [2026-11-07] ROADMAPS.md is pulled into the docs site: link docs and ADRs from it with absolute URLs (GitHub or the Pages site), never repo-relative paths, or `make docs --strict` fails.

- [2026-12-03] Status is written with a JSON merge patch: an Option field with `skip_serializing_if` is never cleared by omitting it. Any status field that can go from Some to None must be sent as explicit `null` (see `SandboxAudienceStatus::merge_patch`).

- [2026-12-05] Guides and docs pages (docs/src guides, concepts, security/index, developer, glossary, index) never mention an ADR directly: no (ADR-NNNN), no adr/ links. State the reason or link a concept page. Records (ADRs, architecture.md, threat-model-mapping, roadmaps, changelog, code comments) keep citations. Rule: .claude/rules/documentation.md.
- [2026-12-05] Adding a variant to a public enum in sandboxpolicy-bundle (e.g. conformance::BundleKind) breaks a consumer's exhaustive match: mark it breaking in the changelog and check mediatore with a cargo `--config patch` build against the branch.

- [2026-12-06] Conformance schema files: editing a `schemars::Schema` through `serde_json::to_value` re-sorts every key and rewrites the whole file. Edit it in place (`schema.as_object_mut()`) so unchanged files stay byte for byte. A new `include_str!` kit file must exist (seed `{}`) before `make conformance` can compile.
- [2026-12-06] A field inside signed content is a schema change; a field a consumer must not ignore never goes at the audience payload's top level (ADR-0027 forward rule). Pattern since ADR-0022/0034: choose the schema from the content, so bundles without the field keep their bytes.

## Decision Log

<!-- Significant technical decisions with rationale. Why X was chosen over Y. -->
- [2026-11-22] `git commit -S` from the agent shell can fail with "gpg: signing failed: Timeout" when the key needs pinentry. Stage the files and hand Erick the exact commit command (or a script) instead of retrying.
- [2026-11-24] Composed policies (ADR-0022): an include contributes audiences, egress and tools only; knobs and KnobGrants stay the composite's. Built-in profiles allow one audience (K5.3 R1) except `lab`, so a multi-audience composite needs a K5.3 grant on the composite itself.
- [2026-11-24] notaio has no `delete` on ConfigMaps (deploy/policy-namespace/notaio-bundles.yaml: get, create, patch). A policy that stops publishing lets its bundle expire; never design a path that deletes a bundle ConfigMap without an RBAC/threat-model change.
