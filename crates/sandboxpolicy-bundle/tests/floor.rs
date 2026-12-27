#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

//! The consumer's persisted version floor (ADR-0008).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_bundle::floor::{
    accept, check_policy, next_floor, FileFloor, FloorEntry, MemoryFloor, VersionFloor,
};
use sandboxpolicy_bundle::*;
use sandboxpolicy_types::{Access, AudienceGrant, Budgets, KnobId, Lease, Step};

/// A grant lifetime is counted in whole days; a timestamp only adds hours (jiff keeps calendar
/// days for zoned time).
const HOURS_PER_DAY: i64 = 24;

const NS: &str = "sandboxes";
const NAME: &str = "agent-default";

fn t(hour: u32) -> Timestamp {
    format!("2026-10-21T{hour:02}:00:00Z").parse().unwrap()
}

fn signer() -> Ed25519Signer {
    Ed25519Signer::from_seed("test-key", [7u8; 32])
}

/// The second half of the hybrid `accept` requires by default (ADR-0030).
fn ml_signer() -> MlDsa65Signer {
    MlDsa65Signer::from_seed("test-key-mldsa", [9u8; 32])
}

fn keys() -> TrustedKeys {
    let mut k = TrustedKeys::new();
    k.insert("test-key", signer().verifying_key_bytes())
        .unwrap();
    k.insert_ml_dsa_65("test-key-mldsa", &ml_signer().verifying_key_bytes())
        .unwrap();
    k
}

/// A signed bundle for incarnation `uid` at `version`, issued at `issued`, valid for a day.
fn bundle(uid: &str, version: u64, issued: Timestamp) -> Envelope {
    bundle_with(uid, version, issued, Step::R0)
}

/// [`bundle`] with knob K4.1 at `step`: another step is another content, so another digest.
fn bundle_with(uid: &str, version: u64, issued: Timestamp, step: Step) -> Envelope {
    let mut knobs = BTreeMap::new();
    knobs.insert(KnobId::new("K4.1"), step);
    let content = BundleContent {
        policy: PolicyRef {
            namespace: NS.into(),
            name: NAME.into(),
            uid: uid.into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs,
        audiences: vec![AudienceGrant {
            name: "internal-git".into(),
            access: Access::Read,
            scopes: vec!["repo:read".into()],
            ttl_seconds: Some(300),
            endpoints: vec!["git.internal.example:443".into()],
            rules: vec![],
        }
        .into()],
        egress: vec![],
        tools: vec![],
        lease: Lease {
            max_duration_seconds: 14_400,
            max_concurrent: 1,
        },
        budgets: Budgets {
            max_tool_calls: 500,
            max_wall_clock_seconds: 14_400,
            max_egress_bytes: 10 * 1024 * 1024,
        },
        subjects: Subjects { groups: vec![] },
        includes: vec![],
        resources: None,
        sources: None,
    };
    let meta = BundleMeta {
        version,
        issued_at: issued,
        not_after: issued + SignedDuration::from_hours(HOURS_PER_DAY),
    };
    sign_bundle_with(
        &BundlePayload::new(meta, content).unwrap(),
        &[&signer(), &ml_signer()],
    )
    .unwrap()
}

/// A fresh, empty directory under cargo's per-test temporary directory.
fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_first_bundle_is_accepted_and_recorded() {
    let mut floor = MemoryFloor::default();
    let p = accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    assert_eq!(p.meta.version, 3);
    let e = floor.get(NS, NAME).expect("recorded");
    assert_eq!((e.uid.as_str(), e.version, e.issued_at), ("uid-1", 3, t(1)));
}

#[test]
fn same_incarnation_lower_version_is_a_downgrade() {
    let mut floor = MemoryFloor::default();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let err = accept(
        &bundle("uid-1", 2, t(1)),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert_eq!(err, BundleError::Downgrade { got: 2, min: 3 });
    assert_eq!(
        floor.get(NS, NAME).unwrap().version,
        3,
        "the floor never goes down"
    );
}

#[test]
fn same_incarnation_same_version_is_a_redelivery() {
    let mut floor = MemoryFloor::default();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    accept(
        &bundle("uid-1", 3, t(2)),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    assert_eq!(floor.get(NS, NAME).unwrap().version, 3);
}

#[test]
fn same_incarnation_higher_version_raises_the_floor() {
    let mut floor = MemoryFloor::default();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    accept(
        &bundle("uid-1", 4, t(3)),
        &keys(),
        t(4),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let e = floor.get(NS, NAME).unwrap();
    assert_eq!((e.version, e.issued_at), (4, t(3)));
}

#[test]
fn a_newer_incarnation_resets_the_floor() {
    // The policy was deleted and recreated: new uid, versions restart at 1.
    let mut floor = MemoryFloor::default();
    accept(
        &bundle("uid-1", 7, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    accept(
        &bundle("uid-2", 1, t(3)),
        &keys(),
        t(4),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let e = floor.get(NS, NAME).unwrap();
    assert_eq!((e.uid.as_str(), e.version), ("uid-2", 1));
}

#[test]
fn an_older_incarnation_is_a_replay() {
    let mut floor = MemoryFloor::default();
    accept(
        &bundle("uid-2", 1, t(3)),
        &keys(),
        t(4),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    // Still signed and still inside its validity window, but from before the recreation.
    let err = accept(
        &bundle("uid-1", 7, t(1)),
        &keys(),
        t(4),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert!(
        matches!(err, BundleError::StaleIncarnation { .. }),
        "{err:?}"
    );
    assert_eq!(floor.get(NS, NAME).unwrap().uid, "uid-2");
}

#[test]
fn a_bundle_that_fails_verification_never_touches_the_floor() {
    let mut floor = MemoryFloor::default();
    let mut env = bundle("uid-1", 3, t(1));
    env.signatures[0].keyid = "someone-else".into();
    assert!(accept(&env, &keys(), t(2), NS, NAME, &mut floor).is_err());
    assert!(floor.get(NS, NAME).is_none());
}

#[test]
fn the_file_floor_survives_a_restart() {
    let path = dir("floor-restart").join("floor.json");
    {
        let mut floor = FileFloor::open(&path).unwrap();
        accept(
            &bundle("uid-1", 3, t(1)),
            &keys(),
            t(2),
            NS,
            NAME,
            &mut floor,
        )
        .unwrap();
    }
    // A new process: the floor comes back from disk and still refuses the downgrade.
    let mut floor = FileFloor::open(&path).unwrap();
    let err = accept(
        &bundle("uid-1", 2, t(1)),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert_eq!(err, BundleError::Downgrade { got: 2, min: 3 });
}

#[test]
fn a_missing_file_is_an_empty_floor() {
    let floor = FileFloor::open(&dir("floor-missing").join("floor.json")).unwrap();
    assert!(floor.get(NS, NAME).is_none());
}

#[test]
fn a_corrupt_file_is_an_error_not_an_empty_floor() {
    // Treating it as empty would accept any old bundle: fail closed.
    let path = dir("floor-corrupt").join("floor.json");
    std::fs::write(&path, "{ not json").unwrap();
    assert!(matches!(FileFloor::open(&path), Err(BundleError::Floor(_))));
}

#[test]
fn a_floor_that_cannot_be_written_refuses_the_bundle() {
    // Verify, then persist, then accept: a bundle it could forget is never handed back.
    let path = dir("floor-unwritable")
        .join("no-such-dir")
        .join("floor.json");
    let mut floor = FileFloor::open(&path).unwrap();
    let err = accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::Floor(_)), "{err:?}");
}

#[test]
fn the_write_is_atomic_and_leaves_no_temporary_file() {
    let d = dir("floor-atomic");
    let path = d.join("floor.json");
    let mut floor = FileFloor::open(&path).unwrap();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    accept(
        &bundle("uid-1", 4, t(2)),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let names: Vec<String> = std::fs::read_dir(&d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["floor.json"]);
    let reopened = FileFloor::open(&path).unwrap();
    assert_eq!(reopened.get(NS, NAME).unwrap().version, 4);
}

fn verified(uid: &str, version: u64, issued: Timestamp) -> BundlePayload {
    verify_bundle(
        &bundle(uid, version, issued),
        &keys(),
        &VerifyOptions::at(issued + SignedDuration::from_mins(1)),
    )
    .unwrap()
}

/// A floor entry as a consumer recorded it before the floor kept digests: no `contentDigest`.
fn entry(uid: &str, version: u64, issued: Timestamp) -> FloorEntry {
    FloorEntry {
        uid: uid.into(),
        version,
        issued_at: issued,
        content_digest: None,
    }
}

/// `held` with `digest` recorded at its version (ADR-0054).
fn with_digest(held: FloorEntry, digest: &str) -> FloorEntry {
    FloorEntry {
        content_digest: Some(digest.into()),
        ..held
    }
}

#[test]
fn next_floor_is_the_rule_accept_applies() {
    // Every case above, through the pure decision a consumer with its own storage calls.
    let p = verified("uid-1", 3, t(1));
    let d = p.content_digest.as_str();
    assert_eq!(
        next_floor(None, &p).unwrap(),
        with_digest(entry("uid-1", 3, t(1)), d)
    );
    assert_eq!(
        next_floor(Some(&entry("uid-1", 4, t(1))), &p).unwrap_err(),
        BundleError::Downgrade { got: 3, min: 4 }
    );
    assert_eq!(
        next_floor(Some(&with_digest(entry("uid-1", 3, t(2)), d)), &p).unwrap(),
        with_digest(entry("uid-1", 3, t(2)), d),
        "a re-delivery keeps the later issuedAt"
    );
    assert_eq!(
        next_floor(Some(&entry("uid-1", 2, t(0))), &p).unwrap(),
        with_digest(entry("uid-1", 3, t(1)), d)
    );
    assert_eq!(
        next_floor(Some(&entry("uid-0", 9, t(0))), &p).unwrap(),
        with_digest(entry("uid-1", 3, t(1)), d),
        "a newer incarnation resets the floor"
    );
    assert_eq!(
        next_floor(
            Some(&with_digest(entry("uid-1", 3, t(0)), "sha256:other")),
            &p
        )
        .unwrap_err(),
        BundleError::ConflictingContent { version: 3 },
        "the floor's version with another content is refused"
    );
    assert_eq!(
        next_floor(Some(&entry("uid-1", 3, t(0))), &p).unwrap(),
        with_digest(entry("uid-1", 3, t(1)), d),
        "an entry without a digest records the one accepted"
    );
    assert!(matches!(
        next_floor(Some(&entry("uid-2", 1, t(1))), &p),
        Err(BundleError::StaleIncarnation { .. })
    ));
}

#[test]
fn another_policys_bundle_is_refused_and_never_touches_the_floor() {
    // ADR-0008, decision 7: whoever can write the ConfigMap can put another policy's valid bundle
    // there. The consumer asked for `other`; the bundle is signed for NAME.
    let mut floor = MemoryFloor::default();
    let err = accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        "other",
        &mut floor,
    )
    .unwrap_err();
    assert_eq!(
        err,
        BundleError::WrongSubject {
            expected: format!("{NS}/other"),
            got: format!("{NS}/{NAME}"),
        }
    );
    assert!(floor.get(NS, "other").is_none());
    assert!(floor.get(NS, NAME).is_none());

    // Another namespace with the same name is another policy too.
    let err = accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        "elsewhere",
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert!(matches!(err, BundleError::WrongSubject { .. }), "{err:?}");
}

#[test]
fn check_policy_is_the_same_rule_for_consumers_that_keep_their_own_floor() {
    let p = verified("uid-1", 3, t(1));
    check_policy(&p, NS, NAME).unwrap();
    assert!(matches!(
        check_policy(&p, NS, "other"),
        Err(BundleError::WrongSubject { .. })
    ));
}

/// The temporary file a [`FileFloor`] write goes through, as `FileFloor` names it.
#[cfg(unix)]
fn tmp_path(dir: &Path) -> PathBuf {
    dir.join(format!(".floor.json.tmp-{}", std::process::id()))
}

#[cfg(unix)]
#[test]
fn a_symlink_planted_at_the_temporary_path_is_never_written_through() {
    // mediatore-guest runs as root: a write through a planted symlink would overwrite any file.
    let d = dir("floor-symlink");
    let path = d.join("floor.json");
    let target = d.join("victim");
    std::fs::write(&target, "untouched").unwrap();
    std::os::unix::fs::symlink(&target, tmp_path(&d)).unwrap();

    let mut floor = FileFloor::open(&path).unwrap();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();

    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    assert!(!std::fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        FileFloor::open(&path)
            .unwrap()
            .get(NS, NAME)
            .unwrap()
            .version,
        3
    );
}

#[cfg(unix)]
#[test]
fn a_leftover_temporary_file_from_a_crash_does_not_block_the_floor() {
    // A restarted consumer often has the same pid (pid 1 in a container or a VM's init).
    let d = dir("floor-leftover");
    let path = d.join("floor.json");
    std::fs::write(tmp_path(&d), "half a floor").unwrap();

    let mut floor = FileFloor::open(&path).unwrap();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    assert_eq!(
        FileFloor::open(&path)
            .unwrap()
            .get(NS, NAME)
            .unwrap()
            .version,
        3
    );
}

#[cfg(unix)]
#[test]
fn the_floor_file_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir("floor-mode").join("floor.json");
    let mut floor = FileFloor::open(&path).unwrap();
    accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
}

// ADR-0054: one version names one content.

#[test]
fn same_version_different_content_is_refused() {
    let mut floor = MemoryFloor::default();
    let first = accept(
        &bundle("uid-1", 3, t(1)),
        &keys(),
        t(2),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let held = floor.get(NS, NAME).unwrap();
    assert_eq!(
        held.content_digest.as_deref(),
        Some(first.content_digest.as_str())
    );

    // Validly signed, inside its window, at the version the floor holds, but another content.
    let err = accept(
        &bundle_with("uid-1", 3, t(2), Step::R1),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap_err();
    assert_eq!(err, BundleError::ConflictingContent { version: 3 });
    assert_eq!(
        floor.get(NS, NAME).unwrap(),
        held,
        "a refusal never moves the floor"
    );

    // The same content at a higher version moves on as before.
    accept(
        &bundle_with("uid-1", 4, t(3), Step::R1),
        &keys(),
        t(4),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    assert_eq!(floor.get(NS, NAME).unwrap().version, 4);
}

#[test]
fn a_floor_file_written_before_digests_still_loads_and_learns_the_digest() {
    // The file an older consumer wrote: the same schema, entries without contentDigest. It is
    // migrated in place, never reset: the version it holds still refuses a downgrade.
    let path = dir("floor-migrate").join("floor.json");
    std::fs::write(
        &path,
        format!(
            r#"{{"schema":"sandbox.firestoned.io/floor/v1","entries":{{"{NS}/{NAME}":{{"uid":"uid-1","version":3,"issuedAt":"2026-10-21T01:00:00Z"}}}}}}"#
        ),
    )
    .unwrap();
    let mut floor = FileFloor::open(&path).unwrap();
    assert_eq!(floor.get(NS, NAME).unwrap(), entry("uid-1", 3, t(1)));
    assert_eq!(
        accept(
            &bundle("uid-1", 2, t(1)),
            &keys(),
            t(2),
            NS,
            NAME,
            &mut floor
        )
        .unwrap_err(),
        BundleError::Downgrade { got: 2, min: 3 }
    );

    // The first bundle at the held version is accepted and its digest recorded on disk.
    let p = accept(
        &bundle("uid-1", 3, t(2)),
        &keys(),
        t(3),
        NS,
        NAME,
        &mut floor,
    )
    .unwrap();
    let mut reopened = FileFloor::open(&path).unwrap();
    assert_eq!(
        reopened.get(NS, NAME).unwrap().content_digest.as_deref(),
        Some(p.content_digest.as_str())
    );
    // From then on another content at that version is refused.
    assert_eq!(
        accept(
            &bundle_with("uid-1", 3, t(2), Step::R1),
            &keys(),
            t(3),
            NS,
            NAME,
            &mut reopened
        )
        .unwrap_err(),
        BundleError::ConflictingContent { version: 3 }
    );
}

// ADR-0008, decision 5 (amended 2026-12-26): writers on one path are serialised.

#[test]
fn two_file_floors_on_one_path_never_lower_an_entry() {
    let path = dir("floor-two-writers").join("floor.json");
    let mut a = FileFloor::open(&path).unwrap();
    let mut b = FileFloor::open(&path).unwrap();
    accept(&bundle("uid-1", 4, t(2)), &keys(), t(3), NS, NAME, &mut a).unwrap();

    // `b` read the floor before `a` wrote it: its write would put the entry back to version 3.
    let err = accept(&bundle("uid-1", 3, t(1)), &keys(), t(3), NS, NAME, &mut b).unwrap_err();
    assert!(matches!(err, BundleError::Floor(_)), "{err:?}");
    assert_eq!(
        FileFloor::open(&path)
            .unwrap()
            .get(NS, NAME)
            .unwrap()
            .version,
        4
    );

    // The refusal left `b` holding the fresh floor: a retry is a downgrade, refused as such.
    assert_eq!(
        accept(&bundle("uid-1", 3, t(1)), &keys(), t(3), NS, NAME, &mut b).unwrap_err(),
        BundleError::Downgrade { got: 3, min: 4 }
    );
    assert_eq!(
        FileFloor::open(&path)
            .unwrap()
            .get(NS, NAME)
            .unwrap()
            .version,
        4
    );
}

#[test]
fn two_file_floors_on_one_path_keep_each_others_entries() {
    // Each write starts from the file as it is now, not from what the instance read at open.
    let path = dir("floor-two-writers-keys").join("floor.json");
    let mut a = FileFloor::open(&path).unwrap();
    let mut b = FileFloor::open(&path).unwrap();
    let held = entry("uid-9", 9, t(1));
    a.set(NS, "first", held.clone()).unwrap();
    b.set(NS, "second", entry("uid-8", 8, t(1))).unwrap();

    let reopened = FileFloor::open(&path).unwrap();
    assert_eq!(reopened.get(NS, "first"), Some(held));
    assert_eq!(reopened.get(NS, "second").unwrap().version, 8);
}
