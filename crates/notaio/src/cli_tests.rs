// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

#[test]
fn unset_is_the_default_of_fifteen_minutes() {
    // ADR-0018, decision 1.
    assert_eq!(DEFAULT_BUNDLE_LIFETIME_SECONDS, 900);
    assert_eq!(bundle_lifetime_seconds(None).unwrap(), 900);
}

#[test]
fn a_value_within_the_bounds_is_used() {
    for (raw, want) in [
        ("300", 300),
        ("1800", 1800),
        ("3600", 3600),
        ("86400", 86400),
    ] {
        assert_eq!(bundle_lifetime_seconds(Some(raw)).unwrap(), want, "{raw}");
    }
}

#[test]
fn a_value_that_does_not_parse_or_is_out_of_bounds_is_an_error_naming_the_variable() {
    // ADR-0018, decision 2: never a silent fallback, never zero or negative.
    for raw in ["15m", "", "abc", "0", "-900", "299", "86401", "1e3"] {
        let err = bundle_lifetime_seconds(Some(raw))
            .expect_err(raw)
            .to_string();
        assert!(err.contains(ENV_BUNDLE_LIFETIME), "{raw}: {err}");
    }
}

#[test]
fn an_unset_or_empty_platform_audience_namespace_leaves_audiences_off() {
    // ADR-0020, decision 2: opt-in.
    assert_eq!(audience_platform_namespace(None).unwrap(), None);
    assert_eq!(audience_platform_namespace(Some("")).unwrap(), None);
    assert_eq!(audience_platform_namespace(Some("  ")).unwrap(), None);
}

#[test]
fn a_platform_audience_namespace_is_a_namespace_name() {
    assert_eq!(
        audience_platform_namespace(Some("sandbox-platform")).unwrap(),
        Some("sandbox-platform".to_string())
    );
    for raw in ["Sandbox", "-x", "x-", "a/b", "a.b", &"a".repeat(64)] {
        let err = audience_platform_namespace(Some(raw))
            .expect_err(raw)
            .to_string();
        assert!(
            err.contains(ENV_AUDIENCE_PLATFORM_NAMESPACE),
            "{raw}: {err}"
        );
    }
}

// NOTAIO_BUNDLE_SCHEMA, removed with v3 in release N+2 (ADR-0026 decision 9).

#[test]
fn an_unset_bundle_schema_starts_without_a_warning() {
    assert!(!removed_bundle_schema(None).unwrap());
}

#[test]
fn a_bundle_schema_of_v4_starts_and_asks_for_the_setting_to_be_deleted() {
    // v4 is the only schema, so `v4` changes nothing: start, and `main` warns.
    for v4 in ["v4", " v4 ", "v4\n"] {
        assert!(removed_bundle_schema(Some(v4)).unwrap(), "{v4:?}");
    }
}

#[test]
fn a_bundle_schema_of_v3_stops_the_controller() {
    // An operator still relying on the v3 rollback must not silently get v4.
    let e = removed_bundle_schema(Some("v3")).unwrap_err().to_string();
    assert!(e.contains(ENV_BUNDLE_SCHEMA), "{e}");
    assert!(e.contains("removed"), "{e}");
    assert!(e.contains("v3 is no longer signed"), "{e}");
    assert!(e.contains("ADR-0026"), "{e}");
}

#[test]
fn any_other_bundle_schema_stops_the_controller_naming_the_variable() {
    for bad in ["", "V4", "4", "v5", "bundle/v4", " v3 "] {
        let e = removed_bundle_schema(Some(bad)).unwrap_err().to_string();
        assert!(e.contains(ENV_BUNDLE_SCHEMA), "{bad:?}: {e}");
        assert!(e.contains("removed"), "{bad:?}: {e}");
    }
}

// ADR-0031, decision 3: requiring post-quantum key exchange is off unless asked for, and a value
// that is not a boolean stops the controller rather than being read as either.

#[test]
fn tls_require_pq_is_on_when_unset_or_empty() {
    // ADR-0031 as amended 2026-12-05: a classical key exchange is refused unless asked for.
    assert!(tls_require_pq(None).unwrap());
    assert!(tls_require_pq(Some("")).unwrap());
}

#[test]
fn tls_require_pq_reads_true_and_false() {
    for raw in ["1", "true"] {
        assert!(tls_require_pq(Some(raw)).unwrap(), "{raw}");
    }
    for raw in ["0", "false"] {
        assert!(!tls_require_pq(Some(raw)).unwrap(), "{raw}");
    }
}

#[test]
fn tls_require_pq_refuses_anything_else_naming_the_variable() {
    for raw in ["yes", "TRUE", "on", "2", " true"] {
        let err = tls_require_pq(Some(raw)).unwrap_err().to_string();
        assert!(err.contains(ENV_TLS_REQUIRE_PQ), "{raw}: {err}");
    }
}

#[test]
fn an_unset_trap_catalogue_leaves_catalogues_off_and_a_set_one_is_a_short_label() {
    // ADR-0033, decision 3: opt-in, one name.
    assert_eq!(trap_catalogue_name(None).unwrap(), None);
    assert_eq!(trap_catalogue_name(Some(" ")).unwrap(), None);
    assert_eq!(
        trap_catalogue_name(Some("deployment")).unwrap(),
        Some("deployment".to_string())
    );
    // `<name>-traps` must itself be a label: 57 is the longest name.
    assert!(trap_catalogue_name(Some(&"a".repeat(57))).is_ok());
    for raw in ["Deployment", "-x", "x-", "a/b", "a.b", &"a".repeat(58)] {
        let err = trap_catalogue_name(Some(raw)).expect_err(raw).to_string();
        assert!(err.contains(ENV_TRAP_CATALOGUE), "{raw}: {err}");
    }
}

#[test]
fn audiences_present_but_catalog_unset_is_refused() {
    let err = audience_catalog_check(None, true).unwrap_err().to_string();
    assert!(err.contains(ENV_AUDIENCE_PLATFORM_NAMESPACE), "{err}");
    assert!(err.contains("SandboxAudience"), "{err}");
    // Set, the catalog is on whatever exists; unset with none present, nothing is dropped.
    assert!(audience_catalog_check(Some("sandboxes"), true).is_ok());
    assert!(audience_catalog_check(Some("sandboxes"), false).is_ok());
    assert!(audience_catalog_check(None, false).is_ok());
}

// ADR-0056: the allowed approval reference prefixes.

#[test]
fn unset_or_empty_approval_reference_prefixes_check_the_shape_alone() {
    assert!(approval_reference_prefixes_from_env(None)
        .unwrap()
        .is_empty());
    assert!(approval_reference_prefixes_from_env(Some(" , "))
        .unwrap()
        .is_empty());
}

#[test]
fn approval_reference_prefixes_are_a_comma_separated_list() {
    let p = approval_reference_prefixes_from_env(Some(
        "https://bar.foo.io/org/policy-repo/pull/, https://baz.foo.io/org/b/",
    ))
    .unwrap();
    assert_eq!(
        p,
        [
            "https://bar.foo.io/org/policy-repo/pull/",
            "https://baz.foo.io/org/b/"
        ]
    );
}

#[test]
fn a_malformed_approval_reference_prefix_is_an_error_naming_it() {
    for raw in ["https://bar.foo.io/org", "http://bar.foo.io/org/", "org/"] {
        let e = approval_reference_prefixes_from_env(Some(raw))
            .unwrap_err()
            .to_string();
        assert!(e.contains(ENV_APPROVAL_REFERENCE_PREFIXES), "{e}");
        assert!(e.contains(raw), "{e}");
    }
    let e = approval_reference_prefixes(&["https://bar.foo.io/org".to_string()]).unwrap_err();
    assert!(e.contains("https://bar.foo.io/org"), "{e}");
}
