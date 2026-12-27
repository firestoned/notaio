# ADR-0008: The consumer's persisted version floor

- **Status:** Accepted
- **Date:** 2026-10-21
- **Deciders:** Erick Bourgeois
- **Amended:** 2026-11-01 (decision 5, `next_floor`); 2026-11-22 (decision 5, the temporary file;
  decision 6, the example's arguments; decision 7, new); 2026-12-05 (decision 4, the signature
  requirement, by ADR-0030); 2026-12-21 (Consequences: resetting a floor, by ADR-0038);
  2026-12-26 (decisions 1 and 2, the content digest, by ADR-0054; decision 5, writers on one file
  are serialised)
- **Related:** [ADR-0002](0002-bundle-contract.md) decision 5 (verification refuses a version below
  the highest accepted); threat model T5.4 (bundle downgrade); ROADMAP M1 ("example verifier for
  mediatore and mediatore-guest, with persisted highest version accepted")

Implemented with this ADR: `crates/sandboxpolicy-bundle/src/floor.rs`, the example in
`crates/sandboxpolicy-bundle/examples/verify_and_record.rs`, tests in
`crates/sandboxpolicy-bundle/tests/floor.rs`.

## Context

`verify_bundle` refuses a version below `min_version`, but the caller has to supply that number,
and it is only as good as the memory it comes from. A consumer that forgets its floor on restart
can be handed an older, looser bundle that is still signed and still inside its validity window:
exactly the downgrade T5.4 describes. Every consumer (mediatore, mediatore-guest, the gateway)
needs the same rule, so it belongs in the crate they share, not in each of them.

One detail decides the key. A policy that is deleted and recreated is a new object with a new
`uid`, and its versions restart at 1, because the old bundle ConfigMap is garbage collected with
the old policy. Keyed by namespace and name alone, the recreated policy's v1 would be refused
forever. Keyed by `uid` alone, a replayed bundle from the old incarnation, with its old `uid`,
would bypass the floor.

## Decision

1. **The floor is kept per policy namespace and name,** and records the `uid`, the highest
   version accepted and that bundle's `issuedAt`.

   *Amended 2026-12-26 by [ADR-0054](0054-the-floor-records-the-content-it-accepted-at-each-version.md):*
   and the content digest accepted at that version. An entry written before has none and still
   loads; the next bundle accepted records it.
2. **Same `uid`: the version must not go down.** A lower version is refused (`Downgrade`); the
   same version again is a re-delivery and is accepted.

   *Amended 2026-12-26 by [ADR-0054](0054-the-floor-records-the-content-it-accepted-at-each-version.md):*
   only with the content digest the floor recorded at that version. Another digest at the same
   version is refused (`ConflictingContent`).
3. **A different `uid` is a new incarnation,** accepted only if it was issued after the bundle
   the floor holds, which then resets the floor to it. A bundle from an older incarnation is older
   by construction, so a replay is refused (`StaleIncarnation`). This relies on notaio's clock
   moving forward, which the `issuedAt` check against the consumer's clock already bounds.
4. **Verify, then persist, then accept.** `accept` verifies the envelope, checks the floor,
   writes the new floor durably, and only then returns the payload. If the floor cannot be
   written, the bundle is refused: a consumer never acts on a bundle it could forget.

   *Amended 2026-12-05 by [ADR-0030](0030-hybrid-bundle-signatures-ed25519-and-ml-dsa-65.md):* `accept`, `accept_audience` and
   `accept_trap_catalogue` take no options and verify under `VerifyOptions::at`, so
   `SignatureRequirement::Hybrid`: both an Ed25519 and an ML-DSA-65 signature must verify.
   `accept_with`, `accept_audience_with` and `accept_trap_catalogue_with` take the consumer's
   `VerifyOptions`, the one way to ask for `Any` by name, as the rollback path.
5. **The crate provides it.** `sandboxpolicy-bundle` gains a `VersionFloor` trait, an in-memory
   implementation for tests and a file-backed one: one JSON file, written to a temporary file in
   the same directory, synced, then renamed over the old one, so a crash leaves either the old
   floor or the new one. A missing file is an empty floor; a file that does not parse is an
   error, never an empty floor. No new dependency, and still no Kubernetes dependency, so
   mediatore-guest can use it as is.

   *Amended 2026-11-01:* the decision of decisions 2 and 3 is also its own pure function,
   `next_floor(held, payload)`, which `accept` calls. A consumer whose floor is not a
   `VersionFloor` (mediatore keeps it in an async database, read and written in one transaction,
   mediatore ADR-0026) applies the same rule without re-implementing it. Decision 4 still holds:
   the entry is used only after it is stored.

   *Amended 2026-11-22:* the temporary file is created exclusively (`O_CREAT | O_EXCL`), which
   never opens an existing file and never follows a symlink, with mode `0600`. A leftover at the
   same path (a crashed process with the same pid, common for pid 1 in a container or a VM) is
   unlinked, never its target, and the create tried once more; anything that reappears in between
   fails the write, and so refuses the bundle. mediatore-guest runs as root: a write through a
   planted symlink would have overwritten any file on the VM. The directory must still be
   writable by the consumer alone, because whoever can replace the file can lower the floor.

   *Amended 2026-12-26:* writers on one file are serialised. `FileFloor` read the file once, at
   `open`, and wrote its whole in-memory map on every `set`, so two instances on one path (two
   processes, or two floors in one process) each overwrote the other's entries with what they had
   read: an entry could go back to a lower version, or disappear, and the next bundle below it was
   accepted. Each `set` now takes an exclusive advisory lock (`flock`, through `std::fs::File::lock`)
   on the floor's directory, reads the file again under it, keeps every entry it finds, and
   replaces only its own. When the entry it replaces is not the one this instance last read,
   another writer moved it in between, and the write is refused (`Floor`) with the fresh floor
   adopted, so the caller's retry applies the rule to what is on disk. The lock is on the
   directory, not a file: the floor file is replaced by a rename on every write, so a lock on it
   would be on an inode the next writer never opens, and a lock file would be one more path a
   planted symlink could redirect in a root process. Opening the directory read-only creates
   nothing. No new dependency: `File::lock` is in the standard library from Rust 1.89, the
   workspace's minimum. One writer per path is still the intended use; the lock makes a second
   one safe, not supported. A filesystem whose `flock` is not shared between hosts (some network
   filesystems) does not serialise writers on different hosts.
6. **A runnable example** shows the whole consumer loop: read an envelope, verify it against a
   trusted key, check and record the floor, report the result. *Amended 2026-11-22:* it takes the
   namespace and name of the policy asked for (decision 7).
7. **A bundle is accepted only for the policy the consumer asked for** (added 2026-11-22).
   `accept` and `accept_audience` take the namespace and name the consumer looked up and refuse a
   bundle whose signed content names any other (`WrongSubject`), after verification and before
   the floor is read, so neither floor moves. The ConfigMap is only how a bundle travels:
   whoever can write ConfigMaps in a namespace can put another policy's valid bundle there.
   Before this, `accept` keyed the floor by the signed name and left the comparison to the
   caller, which a caller could forget. `check_policy` and `check_audience` are the same check
   alone, for a consumer that applies `next_floor` itself. The conformance vectors gain
   `refused-wrong-policy` and `refused-wrong-audience`, and `run` asks for the suite's own
   policy. This changes the signatures of `accept` and `accept_audience`; no consumer called
   them when it landed (mediatore uses `next_floor`).

## Consequences

- Consumers link the crate rather than reimplementing persistence rules, which is where downgrade
  bugs come from.
- Recreating a policy needs no operator step: the new incarnation is accepted on its first bundle.
- A consumer whose floor file is lost (a wiped disk) starts empty and accepts the current bundle.
  That is the same position as a new consumer; the bundle's expiry still bounds what an attacker
  can replay. Mediatore-guest should keep its floor on the VM's own disk, which is per identity
  and never shared (platform ADR-0081).
- Deleting a policy leaves its floor entry behind. Entries are small; pruning them is left to the
  consumer.
- *Amended 2026-12-21 by [ADR-0038](0038-a-bundle-version-is-taken-only-from-a-published-envelope-that-verifies.md):*
  a floor can stand above what notaio publishes next: after a lost status whose published envelope
  no longer verifies, or a version above 2^53 - 1 accepted before the verifier refused one. The
  floor is never lowered by notaio. An operator resets it by recreating the object (a new
  incarnation, accepted on its first bundle) or by deleting the consumer's entry for it; the
  signing key rotation guide has the procedure. `floor::accept` cannot reach that state any more,
  since `verify_bundle` refuses such a version before the floor is read.
- **CALM step deferred:** notaio has no CALM model yet. `docs/architecture.md` records the change.
