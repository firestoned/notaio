# VEX Review

> **A VEX statement is a standing claim, and what is available changes under
> it.** Each time the image's base or the statements change, check every
> statement in `.vex/` against what a scan finds now and what the base image
> offers now. A statement that hides a finding with a fix available is a
> reminder to take the fix, not a reason to skip it.

`make vex-evidence` (ADR-0012) proves each statement is still **true** of the
binary. It does not say whether the statement is still **needed**, or whether
the finding it covers can now be fixed. This rule covers those two questions.

## What CI does, and what it leaves to you

`make vex-review IMAGE=<image@digest>` scans the image with no VEX applied and
runs `scripts/check_vex_review.py`: it names every statement no finding
matches (stale) and every statement covering a finding that has a fix. The
Build workflow runs it on each image it publishes and shows both as warning
annotations on the run. On `main` it warns and does not fail, because a
statement may wait on a rebuilt base. On a release it runs with
`VEX_REVIEW_STRICT=stale` (ADR-0046): a stale statement fails the release,
since removing one waits on nobody, while a statement covering a fix still only
warns. `VEX_REVIEW_STRICT=1` fails on both, for a local run that must come out
clean.

CI cannot tell whether the base has moved, and it runs only when something is
pushed. The review below is still yours at each trigger: read the warnings of
the last Build run on `main`, and do step 1.

## When to run the review

- Release prep (`chore(release)`), before the tag.
- Any change to the `FROM` line of the `Dockerfile`, including a Dependabot
  base image bump: review before merging it, and again after.
- Any change under `.vex/`.
- Any `make image-gate` failure, before writing a new statement.

## The review

`IMAGE` is the image to check by digest: the one the Build workflow last
published from `main`, or a local build of the current tree.

```sh
# 1. Has the base moved? Compare with the digest on the Dockerfile's FROM line.
crane digest gcr.io/distroless/cc-debian13:nonroot
grep -n '^FROM .*@sha256' Dockerfile

# 2 to 4 in one command: make vex-review IMAGE="$IMAGE". By hand:
# 2. What does a scan find with no VEX applied, and which of it has a fix?
grype db update
grype "$IMAGE" -o json > /tmp/notaio-scan.json
jq -r '.matches[].vulnerability.id' /tmp/notaio-scan.json | sort -u > /tmp/notaio-found.txt
jq -r '.matches[] | select(.vulnerability.fix.state == "fixed") | .vulnerability.id' \
  /tmp/notaio-scan.json | sort -u > /tmp/notaio-fixable.txt
ls .vex/CVE-*.json | xargs -n1 basename | sed 's/\.json$//' | sort > /tmp/notaio-stated.txt

# 3. Statements hiding a finding that has a fix: take the fix.
comm -12 /tmp/notaio-stated.txt /tmp/notaio-fixable.txt

# 4. Statements no scan matches any more: remove them.
comm -23 /tmp/notaio-stated.txt /tmp/notaio-found.txt
```

A vulnerability database older than five days makes the scan meaningless:
Grype warns and may report nothing. Check `grype db status` says `valid`.

## What to do with the result

1. **The base tag resolves to a new digest** (step 1): bump the `FROM` digest
   in its own pull request, then run the review again against the new image.
2. **A statement covers a fixable finding** (step 3): the fix comes from a
   rebuilt base. If the base has moved, bump it. If it has not, the statement
   may stay, and the changelog entry that added it says it waits on the base.
   Never let such a statement stand in for the bump once the bump exists.
3. **A statement matches nothing** (step 4): the finding is gone from the
   image. Remove `.vex/<CVE>.json` and its entry in `.vex/.evidence.json`
   together (`make vex-evidence` fails when one exists without the other).
4. **A new fixable High or Critical** with no rebuilt base: a statement is
   allowed only with evidence `make vex-evidence` can check (a library not
   linked, symbols not imported). No evidence, no statement: the gate stays
   red until the base is bumped.
5. Record the review in `.claude/CHANGELOG.md` (with `**Author:**`): the image
   digest, the database date, and what was bumped, removed or left.

## Never

- **Never** write a statement to make the gate pass without checking step 1
  first. A base bump beats a statement every time.
- **Never** widen a statement to a package or a product. One file per CVE,
  each with its own evidence (ADR-0012).
- **Never** keep a statement "in case it comes back". A finding that returns
  fails the gate, which is the point.

## Checklist

- [ ] Base tag digest compared with the `Dockerfile`; bumped if it moved
- [ ] `make vex-review` run (or the last Build run's warnings read), database `valid`
- [ ] No statement left covering a finding whose fix is in a published base
- [ ] Statements that match nothing removed, with their evidence entries
- [ ] `make vex-evidence` holds; `make image-gate` passes
- [ ] The review recorded in `.claude/CHANGELOG.md`
