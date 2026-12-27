// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The consumer's persisted version floor (ADR-0008): the highest bundle version accepted per
//! policy, remembered across restarts, so a consumer cannot be handed an older, looser bundle that
//! is still signed and still valid (threat model T5.4).
//!
//! The floor is kept per policy namespace and name, with the `uid` of the incarnation it holds.
//! A recreated policy has a new `uid` and starts a new version series: it is accepted if it was
//! issued after the bundle the floor holds, and a replay from the older incarnation is refused.
//!
//! The floor also records the content digest it accepted at its version (ADR-0054): one version
//! names one content, so a second content signed at the version the floor holds is refused.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    verify_audience_bundle, verify_bundle, verify_trap_catalogue_bundle, AudienceBundlePayload,
    BundleError, BundleMeta, BundlePayload, Envelope, TrapCatalogueBundlePayload, TrustedKeys,
    VerifyOptions,
};

/// Schema of the file a [`FileFloor`] writes.
const FILE_SCHEMA: &str = "sandbox.firestoned.io/floor/v1";

/// What the floor holds for one policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FloorEntry {
    /// The incarnation of the policy the floor belongs to.
    pub uid: String,
    /// The highest version accepted for that incarnation.
    pub version: u64,
    /// `issuedAt` of the latest bundle accepted, to order incarnations.
    pub issued_at: Timestamp,
    /// `contentDigest` of the bundle accepted at `version` (ADR-0054). A bundle at the same
    /// version with another digest is refused (`ConflictingContent`).
    ///
    /// `None` only for an entry recorded before the floor kept digests (a floor file written by
    /// an older consumer, which still loads): the next bundle accepted for the policy records its
    /// digest, and from then on the rule holds. An entry this crate writes always has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
}

/// Where a consumer keeps its floor.
pub trait VersionFloor {
    /// The floor for a policy, if one was ever recorded.
    fn get(&self, namespace: &str, name: &str) -> Option<FloorEntry>;

    /// Record a new floor durably.
    ///
    /// # Errors
    /// `BundleError::Floor` when it cannot be stored. [`accept`] then refuses the bundle.
    fn set(&mut self, namespace: &str, name: &str, entry: FloorEntry) -> Result<(), BundleError>;
}

fn key(namespace: &str, name: &str) -> String {
    format!("{namespace}/{name}")
}

/// A floor in memory, for tests and for consumers that persist it some other way.
#[derive(Debug, Default)]
pub struct MemoryFloor {
    entries: BTreeMap<String, FloorEntry>,
}

impl VersionFloor for MemoryFloor {
    fn get(&self, namespace: &str, name: &str) -> Option<FloorEntry> {
        self.entries.get(&key(namespace, name)).cloned()
    }

    fn set(&mut self, namespace: &str, name: &str, entry: FloorEntry) -> Result<(), BundleError> {
        self.entries.insert(key(namespace, name), entry);
        Ok(())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FloorFile {
    schema: String,
    entries: BTreeMap<String, FloorEntry>,
}

/// A floor in one JSON file. Each write goes to a temporary file in the same directory, is
/// synced, and is renamed over the old file, so a crash leaves either the old floor or the new one.
///
/// The temporary file is created exclusively, never through an existing path or symlink, and is
/// readable and writable by its owner only (ADR-0008, decision 5). Keep the floor in a directory
/// only the consumer can write: anyone who can replace the file can lower the floor.
///
/// Writers are serialised (ADR-0008, decision 5, amended 2026-12-26): each write holds an
/// exclusive lock on the floor's directory, reads the file again under it, keeps every entry
/// another writer recorded, and refuses the write (`BundleError::Floor`) when the entry it
/// replaces changed since this instance read it. Two instances on one path therefore never lower
/// an entry or drop each other's; the refused caller retries against the fresh floor. One writer
/// per path is still the intended use.
#[derive(Debug)]
pub struct FileFloor {
    path: PathBuf,
    entries: BTreeMap<String, FloorEntry>,
}

impl FileFloor {
    /// Opens the floor at `path`. A missing file is an empty floor.
    ///
    /// # Errors
    /// `BundleError::Floor` for a file that cannot be read or does not parse. A damaged floor is
    /// never treated as an empty one, which would accept any old bundle.
    pub fn open(path: &Path) -> Result<Self, BundleError> {
        Ok(FileFloor {
            path: path.to_path_buf(),
            entries: read_entries(path)?,
        })
    }

    /// The directory the floor file lives in, which the temporary file and the lock share.
    fn dir(&self) -> &Path {
        self.path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    fn write(&self, entries: &BTreeMap<String, FloorEntry>) -> Result<(), BundleError> {
        let file = FloorFile {
            schema: FILE_SCHEMA.to_string(),
            entries: entries.clone(),
        };
        let bytes =
            serde_json::to_vec_pretty(&file).map_err(|e| BundleError::Floor(e.to_string()))?;
        let dir = self.dir();
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
        let result = (|| {
            let mut f = create_exclusive(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.path)?;
            // Make the rename itself durable.
            std::fs::File::open(dir)?.sync_all()
        })();
        if let Err(e) = result {
            let _ = std::fs::remove_file(&tmp);
            return Err(floor_err(&self.path, &e));
        }
        Ok(())
    }
}

/// Mode of the floor's temporary file, and so of the floor: owner read and write only.
#[cfg(unix)]
const FLOOR_FILE_MODE: u32 = 0o600;

/// Creates `tmp` exclusively: `O_CREAT | O_EXCL`, which never opens an existing file and never
/// follows a symlink, even a dangling one. Whatever is already at `tmp`, a leftover from a crashed
/// process with the same pid or something planted there, is unlinked (the link itself, never its
/// target) and the create tried once more. If something reappears in between, the write fails and
/// the bundle is refused.
fn create_exclusive(tmp: &Path) -> std::io::Result<std::fs::File> {
    match exclusive_options().open(tmp) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(tmp)?;
            exclusive_options().open(tmp)
        }
        other => other,
    }
}

fn exclusive_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(FLOOR_FILE_MODE);
    }
    options
}

fn floor_err(path: &Path, e: &std::io::Error) -> BundleError {
    BundleError::Floor(format!("{}: {e}", path.display()))
}

/// The entries of the floor file at `path`. A missing file is an empty floor; a file that cannot
/// be read or does not parse is an error, never an empty floor, which would accept any old bundle.
/// An entry without `contentDigest`, as an older consumer wrote it, loads with `None`.
fn read_entries(path: &Path) -> Result<BTreeMap<String, FloorEntry>, BundleError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(floor_err(path, &e)),
    };
    let file: FloorFile = serde_json::from_str(&text)
        .map_err(|e| BundleError::Floor(format!("{}: {e}", path.display())))?;
    if file.schema != FILE_SCHEMA {
        return Err(BundleError::Floor(format!(
            "{}: unsupported schema {:?}",
            path.display(),
            file.schema
        )));
    }
    Ok(file.entries)
}

/// Takes an exclusive advisory lock on `dir`, blocking until any other writer releases it. The
/// lock is on the directory, not on a file in it: the floor file is replaced by a rename on every
/// write, so a lock on it would be on an inode the next writer no longer opens, and a separate
/// lock file would be one more path a planted symlink could redirect. Opening a directory
/// read-only creates nothing. The lock is released when the returned handle is dropped.
fn lock_dir(dir: &Path) -> std::io::Result<std::fs::File> {
    let handle = std::fs::File::open(dir)?;
    handle.lock()?;
    Ok(handle)
}

impl VersionFloor for FileFloor {
    fn get(&self, namespace: &str, name: &str) -> Option<FloorEntry> {
        self.entries.get(&key(namespace, name)).cloned()
    }

    /// Records `entry` under the directory lock, against the file as it is now (ADR-0008,
    /// decision 5): entries other writers recorded are kept, and when the entry being replaced is
    /// not the one this instance last read, another writer moved it in between and the write is
    /// refused. This instance then holds the fresh floor, so a retry applies the rule to it.
    fn set(&mut self, namespace: &str, name: &str, entry: FloorEntry) -> Result<(), BundleError> {
        let k = key(namespace, name);
        let _lock = lock_dir(self.dir()).map_err(|e| floor_err(&self.path, &e))?;
        let mut next = read_entries(&self.path)?;
        if next.get(&k) != self.entries.get(&k) {
            self.entries = next;
            return Err(BundleError::Floor(format!(
                "{}: the entry for {k} was changed by another writer since it was read; \
                 refused, retry against the current floor",
                self.path.display()
            )));
        }
        next.insert(k, entry);
        // Only adopt the new floor once it is on disk.
        self.write(&next)?;
        self.entries = next;
        Ok(())
    }
}

/// The floor decision alone (ADR-0008, decisions 2 and 3): given what the floor holds for the
/// payload's policy, the entry to record, or why the payload is refused. Pure, so a consumer whose
/// floor is not a [`VersionFloor`] (an async store, a database transaction that reads the held
/// row and writes the next one) applies exactly the rule [`accept`] applies.
///
/// `payload` must come from [`verify_bundle`]: this checks the floor, nothing else. Use the entry
/// only after it is stored durably (decision 4).
///
/// # Errors
/// - `BundleError::Downgrade` for a lower version of the incarnation the floor holds;
/// - `BundleError::ConflictingContent` for the version the floor holds with another content
///   digest than the one it recorded there (ADR-0054);
/// - `BundleError::StaleIncarnation` for a different incarnation issued no later than the one
///   the floor holds (a replay from before a recreation).
pub fn next_floor(
    held: Option<&FloorEntry>,
    payload: &BundlePayload,
) -> Result<FloorEntry, BundleError> {
    next_floor_for(
        held,
        &payload.content.policy.uid,
        &payload.meta,
        &payload.content_digest,
    )
}

/// [`next_floor`] for an audience bundle (ADR-0020, decision 9): the same rule, on the audience's
/// incarnation. `payload` must come from [`verify_audience_bundle`].
///
/// # Errors
/// As [`next_floor`].
pub fn next_audience_floor(
    held: Option<&FloorEntry>,
    payload: &AudienceBundlePayload,
) -> Result<FloorEntry, BundleError> {
    next_floor_for(
        held,
        &payload.content.audience.uid,
        &payload.meta,
        &payload.content_digest,
    )
}

/// [`next_floor`] for a trap catalogue bundle (ADR-0033, decision 5): the same rule, on the
/// catalogue's incarnation. `payload` must come from [`verify_trap_catalogue_bundle`].
///
/// # Errors
/// As [`next_floor`].
pub fn next_trap_catalogue_floor(
    held: Option<&FloorEntry>,
    payload: &TrapCatalogueBundlePayload,
) -> Result<FloorEntry, BundleError> {
    next_floor_for(
        held,
        &payload.content.catalogue.uid,
        &payload.meta,
        &payload.content_digest,
    )
}

/// The floor rule on an incarnation `uid`, a bundle's `meta` and its verified `digest`, whatever
/// the bundle kind.
fn next_floor_for(
    held: Option<&FloorEntry>,
    uid: &str,
    meta: &BundleMeta,
    digest: &str,
) -> Result<FloorEntry, BundleError> {
    let recorded = |version: u64, issued_at: Timestamp| FloorEntry {
        uid: uid.to_string(),
        version,
        issued_at,
        content_digest: Some(digest.to_string()),
    };
    let Some(held) = held else {
        return Ok(recorded(meta.version, meta.issued_at));
    };
    if held.uid != uid {
        if meta.issued_at <= held.issued_at {
            return Err(BundleError::StaleIncarnation {
                uid: uid.to_string(),
            });
        }
        return Ok(recorded(meta.version, meta.issued_at));
    }
    if meta.version < held.version {
        return Err(BundleError::Downgrade {
            got: meta.version,
            min: held.version,
        });
    }
    // One version, one content (ADR-0054). An entry an older consumer wrote has no digest; the
    // bundle accepted now records one.
    let conflicting = held.content_digest.as_deref().is_some_and(|d| d != digest);
    if meta.version == held.version && conflicting {
        return Err(BundleError::ConflictingContent {
            version: meta.version,
        });
    }
    Ok(recorded(meta.version, meta.issued_at.max(held.issued_at)))
}

/// Refuses a policy bundle whose signed content names another policy than `namespace`/`name`,
/// the one the consumer asked for (ADR-0008, decision 7). A bundle is whichever policy its signed
/// content names: whoever can write the ConfigMap a bundle travels in can put another policy's
/// valid bundle there. Pure, for consumers that apply [`next_floor`] themselves; [`accept`] calls
/// it.
///
/// # Errors
/// `BundleError::WrongSubject` on a mismatch.
pub fn check_policy(
    payload: &BundlePayload,
    namespace: &str,
    name: &str,
) -> Result<(), BundleError> {
    let policy = &payload.content.policy;
    check_subject(&policy.namespace, &policy.name, namespace, name)
}

/// [`check_policy`] for an audience bundle.
///
/// # Errors
/// `BundleError::WrongSubject` on a mismatch.
pub fn check_audience(
    payload: &AudienceBundlePayload,
    namespace: &str,
    name: &str,
) -> Result<(), BundleError> {
    let audience = &payload.content.audience;
    check_subject(&audience.namespace, &audience.name, namespace, name)
}

/// [`check_policy`] for a trap catalogue bundle.
///
/// # Errors
/// `BundleError::WrongSubject` on a mismatch.
pub fn check_trap_catalogue(
    payload: &TrapCatalogueBundlePayload,
    namespace: &str,
    name: &str,
) -> Result<(), BundleError> {
    let catalogue = &payload.content.catalogue;
    check_subject(&catalogue.namespace, &catalogue.name, namespace, name)
}

fn check_subject(
    got_namespace: &str,
    got_name: &str,
    namespace: &str,
    name: &str,
) -> Result<(), BundleError> {
    if got_namespace == namespace && got_name == name {
        return Ok(());
    }
    Err(BundleError::WrongSubject {
        expected: key(namespace, name),
        got: key(got_namespace, got_name),
    })
}

/// Verifies `env`, checks that it is the bundle of policy `namespace`/`name`, checks it against
/// the floor, records the new floor durably, and only then returns the payload (ADR-0008,
/// decisions 4 and 7).
///
/// # Errors
/// - any error from [`verify_bundle`]: the floor is not touched;
/// - `BundleError::WrongSubject` for another policy's bundle ([`check_policy`]): the floor is
///   not touched;
/// - any error from [`next_floor`];
/// - `BundleError::Floor` when the new floor cannot be stored, or (a [`FileFloor`]) another
///   writer moved the entry since it was read: the bundle is refused.
pub fn accept(
    env: &Envelope,
    keys: &TrustedKeys,
    now: Timestamp,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<BundlePayload, BundleError> {
    accept_with(env, keys, &VerifyOptions::at(now), namespace, name, floor)
}

/// [`accept`] under the consumer's own [`VerifyOptions`]: a lower lifetime bound, a minimum
/// version, or, for a signer that is not hybrid yet, `SignatureRequirement::Any` (ADR-0030).
///
/// # Errors
/// As [`accept`].
pub fn accept_with(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<BundlePayload, BundleError> {
    let payload = verify_bundle(env, keys, opts)?;
    check_policy(&payload, namespace, name)?;
    let policy = &payload.content.policy;
    let next = next_floor(
        floor.get(&policy.namespace, &policy.name).as_ref(),
        &payload,
    )?;
    floor.set(&policy.namespace, &policy.name, next)?;
    Ok(payload)
}

/// The floor name of an audience. A Kubernetes name never holds `/`, so an audience's entry can
/// never be a policy's, even when a consumer keeps both kinds in one store.
pub fn audience_floor_name(name: &str) -> String {
    format!("{AUDIENCE_FLOOR_PREFIX}{name}")
}

/// Prefix of an audience's name in a floor (see [`audience_floor_name`]).
const AUDIENCE_FLOOR_PREFIX: &str = "audience/";

/// [`accept`] for an audience bundle: verifies `env`, checks that it is the bundle of audience
/// `namespace`/`name` ([`check_audience`]), checks it against the audience's floor (per namespace
/// and name, ADR-0008), records the new floor durably, and only then returns the payload.
///
/// # Errors
/// As [`accept`], with [`verify_audience_bundle`] in place of [`verify_bundle`].
pub fn accept_audience(
    env: &Envelope,
    keys: &TrustedKeys,
    now: Timestamp,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<AudienceBundlePayload, BundleError> {
    accept_audience_with(env, keys, &VerifyOptions::at(now), namespace, name, floor)
}

/// [`accept_audience`] under the consumer's own [`VerifyOptions`], as [`accept_with`].
///
/// # Errors
/// As [`accept_audience`].
pub fn accept_audience_with(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<AudienceBundlePayload, BundleError> {
    let payload = verify_audience_bundle(env, keys, opts)?;
    check_audience(&payload, namespace, name)?;
    let audience = &payload.content.audience;
    let name = audience_floor_name(&audience.name);
    let next = next_audience_floor(floor.get(&audience.namespace, &name).as_ref(), &payload)?;
    floor.set(&audience.namespace, &name, next)?;
    Ok(payload)
}

/// The floor name of a trap catalogue (ADR-0033, decision 5). A Kubernetes name never holds `/`,
/// so a catalogue's entry can never be a policy's, and the prefix is not an audience's.
pub fn trap_catalogue_floor_name(name: &str) -> String {
    format!("{TRAP_CATALOGUE_FLOOR_PREFIX}{name}")
}

/// Prefix of a trap catalogue's name in a floor (see [`trap_catalogue_floor_name`]).
const TRAP_CATALOGUE_FLOOR_PREFIX: &str = "traps/";

/// [`accept`] for a trap catalogue bundle: verifies `env`, checks that it is the bundle of
/// catalogue `namespace`/`name` ([`check_trap_catalogue`]), checks it against the catalogue's
/// floor ([`trap_catalogue_floor_name`]), records the new floor durably, and only then returns the
/// payload.
///
/// # Errors
/// As [`accept`], with [`verify_trap_catalogue_bundle`] in place of [`verify_bundle`].
pub fn accept_trap_catalogue(
    env: &Envelope,
    keys: &TrustedKeys,
    now: Timestamp,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<TrapCatalogueBundlePayload, BundleError> {
    accept_trap_catalogue_with(env, keys, &VerifyOptions::at(now), namespace, name, floor)
}

/// [`accept_trap_catalogue`] under the consumer's own [`VerifyOptions`], as [`accept_with`]: the
/// rollback to `SignatureRequirement::Any`, asked for by name, goes through here (ADR-0030).
///
/// # Errors
/// As [`accept_trap_catalogue`].
pub fn accept_trap_catalogue_with(
    env: &Envelope,
    keys: &TrustedKeys,
    opts: &VerifyOptions,
    namespace: &str,
    name: &str,
    floor: &mut dyn VersionFloor,
) -> Result<TrapCatalogueBundlePayload, BundleError> {
    let payload = verify_trap_catalogue_bundle(env, keys, opts)?;
    check_trap_catalogue(&payload, namespace, name)?;
    let catalogue = &payload.content.catalogue;
    let name = trap_catalogue_floor_name(&catalogue.name);
    let next =
        next_trap_catalogue_floor(floor.get(&catalogue.namespace, &name).as_ref(), &payload)?;
    floor.set(&catalogue.namespace, &name, next)?;
    Ok(payload)
}
