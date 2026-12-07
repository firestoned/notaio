# ADR-0035: A dependency notaio uses less than 500 lines of is brought into the repository

- **Status:** Accepted
- **Date:** 2026-12-07
- **Deciders:** Erick Bourgeois
- **Related:** ADR-0014 (what the bundle crate may link); ADR-0012 (the image's known
  vulnerabilities); `.claude/rules/rust-style.md` (Dependency Management);
  `.claude/rules/post-quantum-cryptography.md`.

## Context

Every crate in notaio's graph is code that runs in the controller, and through
`sandboxpolicy-bundle` some of it will run as root in every sandbox VM (ADR-0014). Each one is
also a maintainer, a release process and a publishing account notaio trusts, whether notaio
calls one function of it or a thousand. The dependency screen in `rust-style.md` asks whether a
crate is permissive, foundation friendly and maintained. It does not ask whether notaio needs it
at all.

Some dependencies are used for very little. An audit on 2026-12-07 found `hex` used for one
call, `hex::encode`, in `sandboxpolicy-core/src/compose.rs`, while the same crate's
`evaluate.rs`, and `sandboxpolicy-bundle/src/content.rs`, already wrote lowercase hex with a
one-line `format!`. The code reachable from that call in `hex` 0.4.3 is about 40 lines.

Bringing code in has costs as well. It stops getting upstream fixes, and cargo-audit and
cargo-deny no longer see it: a RustSec advisory against the original crate says nothing about
a copy. Code copied under a licence keeps that licence and its notice. And some code must not be
copied at all, because the reason to depend on it is that someone else reviewed it.

## Decision

1. **The threshold.** When the code notaio uses from a dependency is **under 500 lines**,
   notaio does not take the dependency: it writes the equivalent, or copies the code it uses
   into the repository. A line is a non-blank, non-comment line of the dependency's source,
   outside its tests, reachable from the items notaio calls, counted in the version
   `Cargo.lock` resolves. Feature-gated code that notaio's features do not enable does not
   count.
2. **It applies only when the crate leaves the graph.** If removing the direct dependency
   leaves the crate in the normal dependency graph of the same notaio crate (another dependency
   pulls it in, as `kube` pulls in `futures`, `bytes` and `http-body-util`), nothing is
   removed, and the dependency stays. `cargo tree -i <crate> -e normal` decides it.
3. **Exempt, whatever their size:**
   - **cryptography and TLS** (`sha2`, `ed25519-dalek`, `ml-dsa`, `rustls` and their
     families). A reviewed implementation is the point of the dependency, and the post-quantum
     rule governs those crates;
   - **types shared across a crate boundary** (`bytes::Bytes`, `http` types, `serde` traits),
     where a copy would be a different type;
   - **procedural macros** (`thiserror`, the `serde` and `clap` derives);
   - **dev-dependencies**, which do not ship.
4. **Brought-in code meets notaio's rules.** No `unsafe` (`unsafe_code = "forbid"`), no
   `unwrap` or `expect`, no magic numbers, tests in a `_tests.rs` file. Code that cannot be made
   to meet them stays a dependency.
5. **A copy carries its origin.** Code copied rather than rewritten is taken only from a crate
   under a licence `deny.toml` allows, keeps the original copyright line, and has a comment
   above it of the form
   `// Derived from <crate> <version> (<licence>), <path in the crate>.`
   `rg -n 'Derived from '` is the register of copied code. Code written from scratch carries no
   such line, but the commit that drops the dependency says what replaced it.
6. **Brought-in code is reviewed at release.** Release prep checks each `Derived from` crate
   and version against the RustSec advisory database, since cargo-audit no longer will.
7. **Past 500 lines, it goes back.** If notaio's use of brought-in code grows past the
   threshold, it is replaced by the dependency again.
8. **When it is checked.** At the screen of every new dependency (`rust-style.md`), and in an
   audit of the whole graph when this rule changes.

## Consequences

- `hex` is removed: `content_digest` in `compose.rs` writes lowercase hex itself, as
  `profile_digest` in the same crate already did, and a known-answer test pins the digest
  form. The crate is no longer in notaio's graph.
- The 2026-12-07 audit found nothing else that qualifies. `base64` is the closest: the
  `STANDARD` engine notaio uses is over 1,000 lines reachable, and `kube`, `pem` and
  `serde-saphyr` pull it in anyway. `futures`, `http-body-util`, `hyper-util`, `bytes`,
  `tokio-rustls` and `rustls-pki-types` stay in the graph through `kube`, `hyper` or `rustls`.
  `prometheus-client`'s text encoder alone is over 1,700 lines, and `anyhow` relies on `unsafe`
  that decision 4 forbids. The cryptography crates are exempt.
- cargo-audit does not cover copied code. Decision 6 is the substitute, and it is manual.
- The threshold is a judgement, not a measurement of risk. 500 lines is roughly what one
  reviewer can read and own in one sitting. Any number would be arbitrary at the edges, which
  is why decision 2 and the exemptions bound it.
- CALM step deferred: the CALM model is not bootstrapped. This decision changes no component,
  relationship or flow in `docs/architecture.md`.

## Alternatives rejected

- **No rule, keep screening licence and maintenance only.** It never asks whether a
  dependency is needed, which is how a one-call crate came to sit in the policy core.
- **Vendor whole crates (`cargo vendor`).** It pins the source but keeps all of it, and adds
  the update burden without reducing what notaio trusts.
- **Apply it to cryptography too.** A hand copy of a signature verifier loses the review that
  justified choosing it, which is the opposite of what this ADR is for.
