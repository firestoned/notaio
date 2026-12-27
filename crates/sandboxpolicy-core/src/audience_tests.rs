#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

use sandboxpolicy_api::{
    Approval, CeilingAudience, ExposureCeilingSpec, SandboxAudience, SandboxAudienceSpec,
    SandboxAudienceStatus,
};
use sandboxpolicy_types::{
    Access, AudienceCredential, AudienceDefinition, AudienceGrant, Backend, CredentialFormat,
    CredentialSource, EndpointRule, HeaderPair, OpenBaoSource, Placement, Role, SecretRef,
};

use super::*;
use crate::lint::{has_errors, Severity};

const PLATFORM: &str = "sandbox-platform";

fn rule(method: &str, path: &str) -> EndpointRule {
    EndpointRule {
        method: method.into(),
        path: path.into(),
    }
}

fn secret_ref() -> CredentialSource {
    CredentialSource::SecretRef(SecretRef {
        name: "svc".into(),
        token_key: "token".into(),
        username_key: None,
    })
}

fn openbao() -> CredentialSource {
    CredentialSource::Openbao(OpenBaoSource {
        mount: "kv-platform".into(),
        path: "mediatore/x".into(),
        key: "api-key".into(),
    })
}

fn def(endpoint: &str) -> AudienceDefinition {
    AudienceDefinition {
        role: Default::default(),
        credential: AudienceCredential {
            backend: Backend::Secret,
            placement: Placement::Gateway,
            format: CredentialFormat::Bearer,
            source: Some(secret_ref()),
            header: None,
            extra_headers: vec![],
            refresh: None,
        },
        endpoints: vec![endpoint.into()],
        rules: vec![rule("GET", "/v2/**")],
        max_ttl_seconds: 900,
        ca_ref: None,
        key_exchange: Default::default(),
    }
}

fn audience(ns: &str, name: &str, d: AudienceDefinition) -> SandboxAudience {
    let mut a = SandboxAudience::new(
        name,
        SandboxAudienceSpec {
            definition: d,
            ca_sha256: None,
            traps: Default::default(),
        },
    );
    a.metadata.namespace = Some(ns.into());
    a
}

fn team(name: &str, endpoint: &str) -> SandboxAudience {
    audience("team-a", name, def(endpoint))
}

fn platform(name: &str, endpoint: &str) -> SandboxAudience {
    let mut d = def(endpoint);
    d.credential.source = Some(openbao());
    audience(PLATFORM, name, d)
}

fn codes(f: &[Finding]) -> Vec<&'static str> {
    f.iter().map(|f| f.code).collect()
}

fn lint_one(a: &SandboxAudience, all: &[SandboxAudience]) -> Vec<Finding> {
    lint_audience(a, &AudienceCatalog::new(PLATFORM, all))
}

fn grant(name: &str) -> AudienceGrant {
    AudienceGrant {
        name: name.into(),
        access: Access::Read,
        scopes: vec![],
        ttl_seconds: Some(300),
        endpoints: vec![],
        rules: vec![],
    }
}

// A clean team and a clean platform audience lint clean: every rule below is a departure from these.

#[test]
fn a_clean_team_audience_has_no_findings() {
    let a = team("artifactory", "af.example.com:443");
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

#[test]
fn a_clean_platform_audience_has_no_findings() {
    let a = platform("anthropic", "api.example.com:443");
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

// L022

#[test]
fn a_team_audience_with_a_minting_backend_is_l022() {
    for backend in [Backend::Sts, Backend::Delegated, Backend::EntraObo] {
        let mut d = def("af.example.com:443");
        d.credential.backend = backend;
        d.credential.source = None;
        let a = audience("team-a", "x", d);
        assert_eq!(
            codes(&lint_one(&a, std::slice::from_ref(&a))),
            ["L022"],
            "{backend:?}"
        );
    }
}

#[test]
fn a_team_audience_with_backend_none_is_allowed() {
    let mut d = def("af.example.com:443");
    d.credential.backend = Backend::None;
    d.credential.source = None;
    let a = audience("team-a", "x", d);
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

#[test]
fn a_platform_audience_may_use_any_backend() {
    for backend in [Backend::Sts, Backend::Delegated, Backend::EntraObo] {
        let mut d = def("api.example.com:443");
        d.credential.backend = backend;
        d.credential.source = None;
        let a = audience(PLATFORM, "x", d);
        assert!(
            lint_one(&a, std::slice::from_ref(&a)).is_empty(),
            "{backend:?}"
        );
    }
}

// L023

#[test]
fn a_team_audience_reading_openbao_is_l023() {
    let mut d = def("af.example.com:443");
    d.credential.source = Some(openbao());
    let a = audience("team-a", "x", d);
    assert_eq!(codes(&lint_one(&a, std::slice::from_ref(&a))), ["L023"]);
}

#[test]
fn a_platform_audience_may_read_a_secret_in_its_namespace() {
    let a = audience(PLATFORM, "x", def("api.example.com:443"));
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

// L024 and L025 land on the newcomer (ADR-0020, decision 6): an object is stable when its
// published bundle is its current content, and a colliding object is refused unless it is stable
// and the other is not.

/// `a` as published: status carries the digest of its current content.
fn published(mut a: SandboxAudience) -> SandboxAudience {
    let digest = audience_content(&a).digest().unwrap();
    a.status = Some(SandboxAudienceStatus {
        bundle_version: Some(1),
        bundle_digest: Some(digest),
        ..Default::default()
    });
    a
}

#[test]
fn a_new_team_audience_named_like_a_published_platform_one_is_l024() {
    let p = published(platform("anthropic", "api.example.com:443"));
    let t = team("anthropic", "proxy.team-a.example.com:443");
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&t, &all)), ["L024"]);
    assert!(lint_one(&p, &all).is_empty());
}

#[test]
fn a_new_platform_audience_named_like_a_published_team_one_is_l024_on_the_platform() {
    let p = platform("artifactory", "af.platform.example.com:443");
    let t = published(team("artifactory", "af.example.com:443"));
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&p, &all)), ["L024"]);
    assert!(lint_one(&t, &all).is_empty());
}

#[test]
fn a_name_collision_with_neither_published_is_l024_on_both() {
    let p = platform("anthropic", "api.example.com:443");
    let t = team("anthropic", "proxy.team-a.example.com:443");
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&t, &all)), ["L024"]);
    assert_eq!(codes(&lint_one(&p, &all)), ["L024"]);
}

/// A published audience edited into a collision is no longer stable: the edit is refused, the
/// unchanged one keeps publishing.
#[test]
fn an_edit_into_a_collision_is_refused_and_the_unchanged_one_is_not() {
    let a = published(team("one", "af.example.com:443"));
    let mut b = published(team("two", "other.example.com:443"));
    b.spec.definition.endpoints = vec!["af.example.com:443".into()];
    let all = [a.clone(), b.clone()];
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
    assert!(lint_one(&a, &all).is_empty());
}

#[test]
fn both_published_and_unchanged_in_a_collision_are_both_refused() {
    let a = published(team("one", "af.example.com:443"));
    let b = published(team("two", "af.example.com:443"));
    let all = [a.clone(), b.clone()];
    assert_eq!(codes(&lint_one(&a, &all)), ["L025"]);
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
}

#[test]
fn the_same_team_name_in_two_namespaces_is_fine() {
    let a = team("git", "git.a.example.com:443");
    let b = audience("team-b", "git", def("git.b.example.com:443"));
    let all = [a.clone(), b.clone()];
    assert!(lint_one(&a, &all).is_empty());
    assert!(lint_one(&b, &all).is_empty());
}

#[test]
fn a_new_team_endpoint_held_by_a_published_platform_audience_is_l025() {
    let p = published(platform("anthropic", "api.example.com:443"));
    let t = team("mine", "api.example.com:443");
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&t, &all)), ["L025"]);
    assert!(lint_one(&p, &all).is_empty());
}

#[test]
fn a_new_platform_endpoint_held_by_a_published_team_audience_is_l025_on_the_platform() {
    let p = platform("shared", "af.example.com:443");
    let t = published(team("af", "af.example.com:443"));
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&p, &all)), ["L025"]);
    assert!(lint_one(&t, &all).is_empty());
}

#[test]
fn two_new_team_audiences_on_one_endpoint_are_both_l025() {
    let a = team("one", "af.example.com:443");
    let b = team("two", "af.example.com:443");
    let all = [a.clone(), b.clone()];
    assert_eq!(codes(&lint_one(&a, &all)), ["L025"]);
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
}

#[test]
fn one_endpoint_in_two_team_namespaces_is_fine() {
    let a = team("af", "af.example.com:443");
    let b = audience("team-b", "af", def("af.example.com:443"));
    let all = [a.clone(), b.clone()];
    assert!(lint_one(&a, &all).is_empty());
}

#[test]
fn two_new_platform_audiences_on_one_endpoint_are_both_l025() {
    let a = platform("one", "api.example.com:443");
    let b = platform("two", "api.example.com:443");
    let all = [a.clone(), b.clone()];
    assert_eq!(codes(&lint_one(&a, &all)), ["L025"]);
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
}

/// `a`, published and then edited: its status digest is no longer its content's.
fn changed(a: SandboxAudience) -> SandboxAudience {
    let mut a = published(a);
    a.spec.definition.max_ttl_seconds -= 1;
    a
}

/// A refused newcomer left in place must never turn the next edit of the audience it collides
/// with into a finding: an audience with a finding is no longer re-signed, so one team namespace
/// could withdraw a platform audience from every namespace (decision 6, amended).
#[test]
fn a_never_published_audience_refuses_nothing() {
    let p = changed(platform("anthropic", "api.example.com:443"));
    let by_endpoint = team("mine", "api.example.com:443");
    let all = [p.clone(), by_endpoint.clone()];
    assert!(lint_one(&p, &all).is_empty(), "L025 from a parked newcomer");
    assert_eq!(codes(&lint_one(&by_endpoint, &all)), ["L025"]);

    let by_name = team("anthropic", "other.example.com:443");
    let all = [p.clone(), by_name.clone()];
    assert!(lint_one(&p, &all).is_empty(), "L024 from a parked newcomer");
    assert_eq!(codes(&lint_one(&by_name, &all)), ["L024"]);
}

/// The same between two team audiences in one namespace: the working one's edit goes through.
#[test]
fn a_changed_team_audience_is_not_refused_by_a_new_one() {
    let a = changed(team("one", "af.example.com:443"));
    let b = team("two", "af.example.com:443");
    let all = [a.clone(), b.clone()];
    assert!(lint_one(&a, &all).is_empty());
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
}

/// Two changed audiences of different tenants: the namespace decides, the platform is kept.
#[test]
fn between_two_changed_audiences_the_platform_wins() {
    let p = changed(platform("anthropic", "api.example.com:443"));
    let t = changed(team("mine", "api.example.com:443"));
    let all = [p.clone(), t.clone()];
    assert!(lint_one(&p, &all).is_empty());
    assert_eq!(codes(&lint_one(&t, &all)), ["L025"]);
}

#[test]
fn two_changed_audiences_of_one_kind_are_both_refused() {
    let a = changed(team("one", "af.example.com:443"));
    let b = changed(team("two", "af.example.com:443"));
    let all = [a.clone(), b.clone()];
    assert_eq!(codes(&lint_one(&a, &all)), ["L025"]);
    assert_eq!(codes(&lint_one(&b, &all)), ["L025"]);
}

/// A stable team audience still holds its endpoint against a platform edit: first come stays.
#[test]
fn a_changed_platform_audience_is_refused_by_a_stable_team_one() {
    let p = changed(platform("anthropic", "api.example.com:443"));
    let t = published(team("mine", "api.example.com:443"));
    let all = [p.clone(), t.clone()];
    assert_eq!(codes(&lint_one(&p, &all)), ["L025"]);
    assert!(lint_one(&t, &all).is_empty());
}

/// Whatever the standings, at least one side of a collision is refused: two colliding
/// definitions are never both published.
#[test]
fn at_least_one_side_of_every_collision_is_refused() {
    type Make = fn(SandboxAudience) -> SandboxAudience;
    let standings: [(&str, Make); 3] =
        [("new", |a| a), ("stable", published), ("changed", changed)];
    for (ln, lf) in standings {
        for (rn, rf) in standings {
            for cross in [true, false] {
                let l = if cross {
                    lf(platform("one", "x.example.com:443"))
                } else {
                    lf(team("one", "x.example.com:443"))
                };
                let r = rf(team("two", "x.example.com:443"));
                let all = [l.clone(), r.clone()];
                let refused = !lint_one(&l, &all).is_empty() || !lint_one(&r, &all).is_empty();
                assert!(
                    refused,
                    "{ln} against {rn}, cross-tenant {cross}: neither refused"
                );
            }
        }
    }
}

// L026

#[test]
fn a_reserved_or_malformed_header_is_l026() {
    for bad in [
        "host",
        "Content-Length",
        "x api key",
        "",
        "transfer-encoding",
        "proxy-authorization",
    ] {
        let mut d = def("af.example.com:443");
        d.credential.header = Some(bad.into());
        let a = audience("team-a", "x", d);
        assert_eq!(
            codes(&lint_one(&a, std::slice::from_ref(&a))),
            ["L026"],
            "{bad:?}"
        );
    }
}

#[test]
fn a_reserved_extra_header_is_l026() {
    let mut d = def("af.example.com:443");
    d.credential.extra_headers = vec![HeaderPair {
        name: "connection".into(),
        value: "close".into(),
    }];
    let a = audience("team-a", "x", d);
    assert_eq!(codes(&lint_one(&a, std::slice::from_ref(&a))), ["L026"]);
}

/// A line break in a value would end the header and start another (decision 7, amended).
#[test]
fn a_header_value_with_a_control_character_is_l026() {
    for bad in [
        "v\r\nhost: evil.example.com",
        "v\nx",
        "v\0",
        "caf\u{e9}",
        " padded",
        "padded ",
        "",
    ] {
        let mut d = def("af.example.com:443");
        d.credential.extra_headers = vec![HeaderPair {
            name: "x-ok".into(),
            value: bad.into(),
        }];
        let a = audience("team-a", "x", d);
        let f = lint_one(&a, std::slice::from_ref(&a));
        assert_eq!(codes(&f), ["L026"], "{bad:?}");
        assert!(f[0].path.ends_with(".value"), "{}", f[0].path);
    }
}

#[test]
fn a_header_value_with_inner_spaces_and_tabs_passes() {
    let mut d = def("af.example.com:443");
    d.credential.extra_headers = vec![HeaderPair {
        name: "x-ok".into(),
        value: "a b\tc; q=0.5".into(),
    }];
    let a = audience("team-a", "x", d);
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

#[test]
fn ordinary_lowercase_headers_pass() {
    let mut d = def("af.example.com:443");
    d.credential.header = Some("x-api-key".into());
    d.credential.extra_headers = vec![HeaderPair {
        name: "anthropic-version".into(),
        value: "2023-06-01".into(),
    }];
    let a = audience("team-a", "x", d);
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

// L037 (ADR-0022 decision 2)

fn registry(ns: &str, rules: Vec<EndpointRule>) -> SandboxAudience {
    let mut d = def("registry.example.com:443");
    d.role = sandboxpolicy_types::AudienceRole::Registry;
    d.rules = rules;
    audience(ns, "reg", d)
}

#[test]
fn a_registry_that_only_reads_under_v2_passes_l037() {
    for ns in ["team-a", PLATFORM] {
        let a = registry(
            ns,
            vec![rule("GET", "/v2/**"), rule("HEAD", "/v2/*/manifests/*")],
        );
        assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty(), "{ns}");
    }
}

#[test]
fn a_registry_with_no_rules_is_l037() {
    for ns in ["team-a", PLATFORM] {
        let a = registry(ns, vec![]);
        assert_eq!(
            codes(&lint_one(&a, std::slice::from_ref(&a))),
            ["L037"],
            "{ns}"
        );
    }
}

#[test]
fn a_registry_rule_that_writes_or_leaves_v2_is_l037() {
    for r in [
        rule("PUT", "/v2/**"),
        rule("*", "/v2/**"),
        rule("DELETE", "/v2/x"),
        rule("GET", "/other/**"),
        rule("GET", "/v2"),
        rule("GET", "/**"),
    ] {
        let a = registry("team-a", vec![r.clone()]);
        assert_eq!(
            codes(&lint_one(&a, std::slice::from_ref(&a))),
            ["L037"],
            "{} {}",
            r.method,
            r.path
        );
    }
}

#[test]
fn a_malformed_registry_rule_is_l017_only() {
    let a = registry("team-a", vec![rule("GET", "/v2/../admin")]);
    assert_eq!(codes(&lint_one(&a, std::slice::from_ref(&a))), ["L017"]);
}

#[test]
fn an_api_audience_with_no_rules_is_not_l037() {
    let mut d = def("api.example.com:443");
    d.rules = vec![];
    let a = audience("team-a", "x", d);
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

#[test]
fn a_grant_of_a_registry_wider_than_its_definition_is_l028() {
    let a = registry("team-a", vec![rule("GET", "/v2/**")]);
    let cat = AudienceCatalog::new(PLATFORM, std::slice::from_ref(&a));
    let mut g = grant("reg");
    g.rules = vec![rule("PUT", "/v2/x")];
    assert_eq!(codes(&lint_grants(&[g], "team-a", &cat)), ["L028"]);
}

#[test]
fn a_registry_content_is_published_as_v2() {
    let a = registry("team-a", vec![rule("GET", "/v2/**")]);
    assert_eq!(
        audience_content(&a).schema(),
        sandboxpolicy_bundle::AUDIENCE_SCHEMA_V2
    );
}

#[test]
fn l037_is_in_the_rule_table() {
    assert!(crate::lint::RULES.iter().any(|(c, _)| *c == "L037"));
}

// L029

#[test]
fn a_team_audience_in_the_proxy_is_a_warning_l029() {
    let mut d = def("af.example.com:443");
    d.credential.placement = Placement::Proxy;
    let a = audience("team-a", "x", d);
    let f = lint_one(&a, std::slice::from_ref(&a));
    assert_eq!(codes(&f), ["L029"]);
    assert_eq!(f[0].severity, Severity::Warning);
    assert!(!has_errors(&f));
}

#[test]
fn a_platform_audience_in_the_proxy_is_not_warned() {
    let mut d = def("api.example.com:443");
    d.credential.placement = Placement::Proxy;
    let a = audience(PLATFORM, "x", d);
    assert!(lint_one(&a, std::slice::from_ref(&a)).is_empty());
}

// L017 on a definition

#[test]
fn a_definition_endpoint_that_is_a_wildcard_or_ip_is_l017() {
    for bad in ["*.example.com:443", "192.0.2.1:443", "no-port"] {
        let a = audience("team-a", "x", def(bad));
        assert_eq!(
            codes(&lint_one(&a, std::slice::from_ref(&a))),
            ["L017"],
            "{bad:?}"
        );
    }
}

// L027

#[test]
fn a_grant_resolves_a_platform_audience_from_any_namespace() {
    let all = [platform("anthropic", "api.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    assert!(lint_grants(&[grant("anthropic")], "team-z", &cat).is_empty());
}

#[test]
fn a_grant_with_no_definition_is_l027() {
    let all: [SandboxAudience; 0] = [];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    assert_eq!(
        codes(&lint_grants(&[grant("ghost")], "team-a", &cat)),
        ["L027"]
    );
}

#[test]
fn a_grant_of_another_namespaces_team_audience_is_l027() {
    let all = [team("artifactory", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    assert!(lint_grants(&[grant("artifactory")], "team-a", &cat).is_empty());
    let f = lint_grants(&[grant("artifactory")], "team-b", &cat);
    assert_eq!(codes(&f), ["L027"]);
    assert!(f[0].message.contains("team-a"), "{}", f[0].message);
}

#[test]
fn a_platform_audience_wins_over_a_team_audience_of_the_same_name() {
    let p = platform("anthropic", "api.example.com:443");
    let t = team("anthropic", "other.example.com:443");
    let all = [p, t];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let resolved = cat.resolve("team-a", "anthropic").unwrap();
    assert_eq!(resolved.metadata.namespace.as_deref(), Some(PLATFORM));
}

// L028

#[test]
fn a_grant_inside_its_definition_passes() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.endpoints = vec!["af.example.com:443".into()];
    g.rules = vec![
        rule("GET", "/v2/library/**"),
        rule("GET", "/v2/x/manifests/*"),
    ];
    assert!(lint_grants(&[g], "team-a", &cat).is_empty());
}

/// Empty grant endpoints reach nothing (fail closed, as mediatore's effective grant), and empty
/// grant rules are the definition's: neither is wider than the definition.
#[test]
fn empty_grant_endpoints_and_rules_are_never_wider() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    assert!(lint_grants(&[grant("af")], "team-a", &cat).is_empty());
}

#[test]
fn a_grant_endpoint_outside_the_definition_is_l028() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.endpoints = vec!["elsewhere.example.com:443".into()];
    assert_eq!(codes(&lint_grants(&[g], "team-a", &cat)), ["L028"]);
}

#[test]
fn a_grant_rule_wider_than_the_definition_is_l028() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    for wide in [
        rule("PUT", "/v2/x"),
        rule("*", "/v2/x"),
        rule("GET", "/**"),
        rule("GET", "/v3/x"),
    ] {
        let mut g = grant("af");
        g.rules = vec![wide.clone()];
        assert_eq!(
            codes(&lint_grants(&[g], "team-a", &cat)),
            ["L028"],
            "{wide:?}"
        );
    }
}

#[test]
fn a_grant_ttl_above_the_definition_is_l028() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.ttl_seconds = Some(901);
    assert_eq!(codes(&lint_grants(&[g], "team-a", &cat)), ["L028"]);
}

#[test]
fn a_definition_without_rules_bounds_nothing_by_rule() {
    let mut d = def("af.example.com:443");
    d.rules = vec![];
    let all = [audience("team-a", "af", d)];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.rules = vec![rule("*", "/**")];
    assert!(lint_grants(&[g], "team-a", &cat).is_empty());
}

// Rule containment, the heart of L028.

#[test]
fn rule_containment() {
    let yes = [
        ("GET", "/v2/**", "GET", "/v2/a/b"),
        ("GET", "/v2/**", "GET", "/v2"),
        ("GET", "/v2/**", "GET", "/v2/*/x/**"),
        ("*", "/v2/*", "HEAD", "/v2/a"),
        ("*", "/v2/*", "*", "/v2/*"),
        ("get", "/a", "GET", "/a"),
        ("GET", "/**", "GET", "/**"),
    ];
    for (dm, dp, gm, gp) in yes {
        assert!(
            rule_covers(&rule(dm, dp), &rule(gm, gp)),
            "{dm} {dp} should cover {gm} {gp}"
        );
    }
    let no = [
        ("GET", "/v2/*", "GET", "/v2/a/b"),
        ("GET", "/v2/*", "GET", "/v2/**"),
        ("GET", "/v2/a", "GET", "/v2/*"),
        ("GET", "/v2/**", "*", "/v2/a"),
        ("GET", "/v2/**", "GET", "/v20"),
    ];
    for (dm, dp, gm, gp) in no {
        assert!(
            !rule_covers(&rule(dm, dp), &rule(gm, gp)),
            "{dm} {dp} must not cover {gm} {gp}"
        );
    }
}

// L014 extended

fn ceiling(endpoints: &[&str], max_ttl: u32) -> ExposureCeilingSpec {
    ExposureCeilingSpec {
        audiences: vec![CeilingAudience {
            name: "af".into(),
            access: Access::Read,
            max_ttl_seconds: max_ttl,
            endpoints: endpoints.iter().map(|e| e.to_string()).collect(),
            data_scope: None,
            traps: Default::default(),
        }],
        egress_hosts: vec![],
        tools: vec![],
        profiles: vec![],
        max_lease_seconds: 3600,
        approvals: vec![Approval {
            role: Role::Security,
            reference: "r".into(),
        }],
    }
}

#[test]
fn a_definition_covered_by_the_ceiling_passes() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = ceiling(&["af.example.com:443"], 900);
    assert!(lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c)).is_empty());
}

#[test]
fn a_definition_endpoint_outside_the_ceiling_is_l014() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = ceiling(&["other.example.com:443"], 900);
    let f = lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c));
    assert_eq!(codes(&f), ["L014"]);
}

#[test]
fn a_definition_ttl_above_the_ceiling_is_l014() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = ceiling(&["af.example.com:443"], 600);
    let f = lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c));
    assert_eq!(codes(&f), ["L014"]);
}

/// The ceiling's own absence or missing audience is the existing L015 / L014, reported by
/// `lint_exposure`; this function does not report it twice.
#[test]
fn no_ceiling_or_no_ceiling_audience_is_left_to_lint_exposure() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    assert!(lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, None).is_empty());
    let mut c = ceiling(&[], 900);
    c.audiences.clear();
    assert!(lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c)).is_empty());
}

#[test]
fn every_new_code_is_in_rules() {
    for code in [
        "L022", "L023", "L024", "L025", "L026", "L027", "L028", "L029",
    ] {
        assert!(crate::lint::RULES.iter().any(|(c, _)| *c == code), "{code}");
    }
}

// evaluate_audience

fn now() -> jiff::Timestamp {
    "2026-11-20T12:00:00Z".parse().unwrap()
}

/// `now()` in Unix seconds: a changed content's version is at least this (ADR-0055).
fn clock() -> u64 {
    u64::try_from(now().as_second()).unwrap()
}

fn eval<'a>(
    a: &'a SandboxAudience,
    all: &'a [SandboxAudience],
    prev_version: Option<u64>,
    prev_digest: Option<&'a str>,
) -> AudienceEvalOutput {
    eval_ca(a, all, prev_version, prev_digest, None)
}

fn eval_ca<'a>(
    a: &'a SandboxAudience,
    all: &'a [SandboxAudience],
    prev_version: Option<u64>,
    prev_digest: Option<&'a str>,
    prev_ca_sha256: Option<&'a str>,
) -> AudienceEvalOutput {
    eval_signed(
        a,
        all,
        prev_version,
        prev_digest,
        prev_ca_sha256,
        AudienceTraps::default(),
    )
}

fn eval_signed<'a>(
    a: &'a SandboxAudience,
    all: &'a [SandboxAudience],
    prev_version: Option<u64>,
    prev_digest: Option<&'a str>,
    prev_ca_sha256: Option<&'a str>,
    prev_traps: AudienceTraps,
) -> AudienceEvalOutput {
    let cat = AudienceCatalog::new(PLATFORM, all);
    evaluate_audience(&AudienceEvalInput {
        now: now(),
        audience: a,
        catalog: &cat,
        prev_version,
        prev_digest,
        prev_ca_sha256,
        prev_traps,
        prev_conditions: &[],
        bundle_lifetime: jiff::SignedDuration::from_mins(15),
    })
}

fn ready(o: &AudienceEvalOutput) -> &sandboxpolicy_api::Condition {
    o.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
}

#[test]
fn a_valid_audience_compiles_at_the_clock() {
    let a = team("af", "af.example.com:443");
    let o = eval(&a, std::slice::from_ref(&a), None, None);
    let b = o.bundle.as_ref().expect("a bundle");
    assert_eq!(b.meta.version, clock());
    assert_eq!(
        b.meta.not_after,
        now() + jiff::SignedDuration::from_mins(15)
    );
    assert_eq!(b.content.audience.namespace, "team-a");
    assert_eq!(o.status.bundle_version, Some(clock()));
    assert_eq!(
        o.status.bundle_digest.as_deref(),
        Some(b.content_digest.as_str())
    );
    assert_eq!(ready(&o).status, "True");
}

#[test]
fn an_unchanged_audience_keeps_its_version() {
    let a = team("af", "af.example.com:443");
    let digest = audience_content(&a).digest().unwrap();
    let o = eval(&a, std::slice::from_ref(&a), Some(4), Some(&digest));
    assert_eq!(o.bundle.unwrap().meta.version, 4);
}

#[test]
fn a_changed_audience_bumps_its_version() {
    let a = team("af", "af.example.com:443");
    let o = eval(&a, std::slice::from_ref(&a), Some(4), Some("sha256:old"));
    assert_eq!(
        o.bundle.unwrap().meta.version,
        clock(),
        "to the clock, above 5"
    );
    let o = eval(
        &a,
        std::slice::from_ref(&a),
        Some(clock()),
        Some("sha256:old"),
    );
    assert_eq!(o.bundle.unwrap().meta.version, clock() + 1);
}

/// The order endpoints and rules are written in is not content.
#[test]
fn list_order_does_not_change_the_digest() {
    let mut a = team("af", "af.example.com:443");
    a.spec.definition.endpoints = vec!["b.example.com:443".into(), "a.example.com:443".into()];
    let mut b = a.clone();
    b.spec.definition.endpoints.reverse();
    assert_eq!(
        audience_content(&a).digest().unwrap(),
        audience_content(&b).digest().unwrap()
    );
}

/// A finding blocks a new version and keeps the last valid one's version and digest in status:
/// that bundle stays until its lifetime ends (decision 11).
#[test]
fn a_finding_publishes_nothing_and_keeps_the_last_version() {
    let mut d = def("af.example.com:443");
    d.credential.backend = Backend::Sts;
    let a = audience("team-a", "af", d);
    let o = eval(&a, std::slice::from_ref(&a), Some(3), Some("sha256:last"));
    assert!(o.bundle.is_none());
    assert_eq!(o.status.bundle_version, Some(3));
    assert_eq!(o.status.bundle_digest.as_deref(), Some("sha256:last"));
    assert_eq!(ready(&o).status, "False");
    let valid = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap();
    assert_eq!(valid.status, "False");
    assert!(valid.message.contains("L022"), "{}", valid.message);
}

#[test]
fn a_warning_still_publishes() {
    let mut d = def("af.example.com:443");
    d.credential.placement = Placement::Proxy;
    let a = audience("team-a", "af", d);
    let o = eval(&a, std::slice::from_ref(&a), None, None);
    assert!(o.bundle.is_some());
    assert_eq!(codes(&o.findings), ["L029"]);
    let valid = valid(&o);
    assert_eq!(
        (valid.status.as_str(), valid.reason.as_str()),
        ("True", "Valid")
    );
    assert!(valid.message.contains("L029"), "{}", valid.message);
}

fn valid(o: &AudienceEvalOutput) -> &sandboxpolicy_api::Condition {
    o.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap()
}

/// The previous version is never trusted to be small: at the largest safe integer nothing more is
/// issued, rather than a version consumers misread, or one that wraps to 0 and is refused as a
/// downgrade.
#[test]
fn a_version_at_the_safe_integer_limit_issues_nothing_and_keeps_status() {
    let a = team("af", "af.example.com:443");
    for prev in [(1u64 << 53) - 1, u64::MAX] {
        let o = eval(
            &a,
            std::slice::from_ref(&a),
            Some(prev),
            Some("sha256:other"),
        );
        assert!(o.bundle.is_none(), "{prev}");
        assert_eq!(o.status.bundle_version, Some(prev));
        assert_eq!(ready(&o).reason, "VersionExhausted");
    }
    let o = eval(
        &a,
        std::slice::from_ref(&a),
        Some((1 << 53) - 2),
        Some("sha256:other"),
    );
    assert_eq!(o.bundle.unwrap().meta.version, (1 << 53) - 1);
}

// ADR-0027: a CA reference pinned by a signed digest, beside the content.

const CA_SHA256: &str = "3b7e72edbcf8ec2b7b3c2f1c4a0f4e3c1a1e6f2d9c8b7a6f5e4d3c2b1a0f9e8d";

fn with_ca(mut a: SandboxAudience, sha256: Option<&str>) -> SandboxAudience {
    a.spec.definition.ca_ref = Some(sandboxpolicy_types::ConfigMapKeyRef {
        name: "af-ca".into(),
        key: "ca.pem".into(),
    });
    a.spec.ca_sha256 = sha256.map(str::to_string);
    a
}

fn l038(a: &SandboxAudience) -> Vec<Finding> {
    lint_audience(a, &AudienceCatalog::new(PLATFORM, std::slice::from_ref(a)))
        .into_iter()
        .filter(|f| f.code == "L038")
        .collect()
}

#[test]
fn a_pinned_ca_passes_l038() {
    assert!(l038(&with_ca(team("af", "af.example.com:443"), Some(CA_SHA256))).is_empty());
}

#[test]
fn an_unpinned_ca_is_an_l038_warning_and_still_publishes() {
    let a = with_ca(team("af", "af.example.com:443"), None);
    let f = l038(&a);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Warning);
    let o = eval(&a, std::slice::from_ref(&a), None, None);
    let b = o.bundle.as_ref().expect("a warning publishes");
    assert_eq!(b.ca_sha256, None);
    assert_eq!(o.status.bundle_ca_sha256, None);
    // The author sees it on the object, not only from `notaio lint`.
    let valid = valid(&o);
    assert_eq!(valid.status, "True");
    assert!(
        valid.message.contains("L038 spec.caSha256"),
        "{}",
        valid.message
    );
}

#[test]
fn a_malformed_ca_digest_is_an_l038_error() {
    for bad in [
        CA_SHA256.to_uppercase(),
        CA_SHA256[1..].to_string(),
        format!("sha256:{CA_SHA256}"),
    ] {
        let a = with_ca(team("af", "af.example.com:443"), Some(&bad));
        let f = l038(&a);
        assert_eq!(f.len(), 1, "{bad}");
        assert_eq!(f[0].severity, Severity::Error, "{bad}");
        assert!(eval(&a, std::slice::from_ref(&a), None, None)
            .bundle
            .is_none());
    }
}

#[test]
fn a_ca_digest_without_a_ca_reference_is_an_l038_error() {
    let mut a = team("af", "af.example.com:443");
    a.spec.ca_sha256 = Some(CA_SHA256.into());
    let f = l038(&a);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Error);
    assert!(eval(&a, std::slice::from_ref(&a), None, None)
        .bundle
        .is_none());
}

#[test]
fn the_ca_digest_is_signed_beside_the_content() {
    let unpinned = with_ca(team("af", "af.example.com:443"), None);
    let pinned = with_ca(team("af", "af.example.com:443"), Some(CA_SHA256));
    let u = eval(&unpinned, std::slice::from_ref(&unpinned), None, None)
        .bundle
        .unwrap();
    let p = eval(&pinned, std::slice::from_ref(&pinned), None, None)
        .bundle
        .unwrap();
    assert_eq!(p.ca_sha256.as_deref(), Some(CA_SHA256));
    assert_eq!(
        u.content_digest, p.content_digest,
        "the content is unchanged"
    );
    assert_eq!(u.schema, p.schema, "no new schema");
}

#[test]
fn pinning_or_rotating_the_ca_bumps_the_version() {
    let unpinned = with_ca(team("af", "af.example.com:443"), None);
    let first = eval(&unpinned, std::slice::from_ref(&unpinned), None, None);
    let digest = first.status.bundle_digest.clone().unwrap();
    let v1 = clock();
    assert_eq!(first.status.bundle_version, Some(v1));

    let pinned = with_ca(team("af", "af.example.com:443"), Some(CA_SHA256));
    let o = eval_ca(
        &pinned,
        std::slice::from_ref(&pinned),
        Some(v1),
        Some(&digest),
        None,
    );
    assert_eq!(o.status.bundle_version, Some(v1 + 1), "adding the digest");
    assert_eq!(o.status.bundle_digest.as_deref(), Some(digest.as_str()));
    assert_eq!(o.status.bundle_ca_sha256.as_deref(), Some(CA_SHA256));

    let same = eval_ca(
        &pinned,
        std::slice::from_ref(&pinned),
        Some(v1 + 1),
        Some(&digest),
        Some(CA_SHA256),
    );
    assert_eq!(same.status.bundle_version, Some(v1 + 1), "nothing changed");

    let rotated_sha = "0".repeat(64);
    let rotated = with_ca(team("af", "af.example.com:443"), Some(&rotated_sha));
    let o = eval_ca(
        &rotated,
        std::slice::from_ref(&rotated),
        Some(v1 + 1),
        Some(&digest),
        Some(CA_SHA256),
    );
    assert_eq!(o.status.bundle_version, Some(v1 + 2), "rotating the CA");

    let o = eval_ca(
        &unpinned,
        std::slice::from_ref(&unpinned),
        Some(v1 + 2),
        Some(&digest),
        Some(&rotated_sha),
    );
    assert_eq!(o.status.bundle_version, Some(v1 + 3), "removing the digest");
}

#[test]
fn an_unpinned_ca_keeps_its_version_across_the_upgrade() {
    let a = with_ca(team("af", "af.example.com:443"), None);
    let digest = eval(&a, std::slice::from_ref(&a), None, None)
        .status
        .bundle_digest
        .unwrap();
    let o = eval_ca(&a, std::slice::from_ref(&a), Some(7), Some(&digest), None);
    assert_eq!(o.status.bundle_version, Some(7));
}

#[test]
fn a_finding_keeps_the_last_signed_ca_digest_in_status() {
    let mut a = with_ca(team("af", "af.example.com:443"), Some(CA_SHA256));
    a.spec.ca_sha256 = Some("not-a-digest".into());
    let o = eval_ca(
        &a,
        std::slice::from_ref(&a),
        Some(2),
        Some("sha256:x"),
        Some(CA_SHA256),
    );
    assert!(o.bundle.is_none());
    assert_eq!(o.status.bundle_ca_sha256.as_deref(), Some(CA_SHA256));
}

#[test]
fn l038_is_in_the_rules_table() {
    assert!(crate::lint::RULES.iter().any(|(c, _)| *c == "L038"));
}

// ADR-0029: the tripwire body mark, signed beside the content and approved by the ceiling.

fn skipping(mut a: SandboxAudience) -> SandboxAudience {
    a.spec.traps = AudienceTraps::SKIP_BODY;
    a
}

fn l039(a: &SandboxAudience) -> Vec<Finding> {
    let all = std::slice::from_ref(a);
    lint_audience(a, &AudienceCatalog::new(PLATFORM, all))
        .into_iter()
        .filter(|f| f.code == "L039")
        .collect()
}

#[test]
fn a_skip_mark_on_an_api_audience_passes_l039() {
    assert!(l039(&skipping(team("af", "af.example.com:443"))).is_empty());
    assert!(l039(&skipping(platform("anthropic", "api.example.com:443"))).is_empty());
}

#[test]
fn a_skip_mark_on_a_registry_is_an_l039_error_and_publishes_nothing() {
    let a = skipping(registry("team-a", vec![rule("GET", "/v2/**")]));
    let f = l039(&a);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, Severity::Error);
    assert_eq!(f[0].path, "spec.traps.body");
    assert!(eval(&a, std::slice::from_ref(&a), None, None)
        .bundle
        .is_none());
}

#[test]
fn a_match_mark_on_a_registry_passes_l039() {
    assert!(l039(&registry("team-a", vec![rule("GET", "/v2/**")])).is_empty());
}

#[test]
fn the_skip_mark_is_signed_beside_the_content() {
    let plain = team("af", "af.example.com:443");
    let marked = skipping(team("af", "af.example.com:443"));
    let p = eval(&plain, std::slice::from_ref(&plain), None, None)
        .bundle
        .unwrap();
    let m = eval(&marked, std::slice::from_ref(&marked), None, None)
        .bundle
        .unwrap();
    assert_eq!(m.traps, AudienceTraps::SKIP_BODY);
    assert!(p.traps.is_default());
    assert_eq!(
        p.content_digest, m.content_digest,
        "the content is unchanged"
    );
    assert_eq!(p.schema, m.schema, "no new schema");
}

#[test]
fn adding_or_removing_the_skip_mark_bumps_the_version() {
    let plain = team("af", "af.example.com:443");
    let first = eval(&plain, std::slice::from_ref(&plain), None, None);
    let digest = first.status.bundle_digest.clone().unwrap();
    let v1 = clock();

    let marked = skipping(team("af", "af.example.com:443"));
    let o = eval(
        &marked,
        std::slice::from_ref(&marked),
        Some(v1),
        Some(&digest),
    );
    assert_eq!(o.status.bundle_version, Some(v1 + 1), "adding the mark");
    assert_eq!(o.status.bundle_traps, AudienceTraps::SKIP_BODY);

    let same = eval_signed(
        &marked,
        std::slice::from_ref(&marked),
        Some(v1 + 1),
        Some(&digest),
        None,
        AudienceTraps::SKIP_BODY,
    );
    assert_eq!(same.status.bundle_version, Some(v1 + 1), "nothing changed");

    let o = eval_signed(
        &plain,
        std::slice::from_ref(&plain),
        Some(v1 + 1),
        Some(&digest),
        None,
        AudienceTraps::SKIP_BODY,
    );
    assert_eq!(o.status.bundle_version, Some(v1 + 2), "removing the mark");
    assert!(o.status.bundle_traps.is_default());
}

#[test]
fn an_unmarked_audience_keeps_its_version_across_the_upgrade() {
    let a = team("af", "af.example.com:443");
    let digest = audience_content(&a).digest().unwrap();
    let o = eval(&a, std::slice::from_ref(&a), Some(7), Some(&digest));
    assert_eq!(o.status.bundle_version, Some(7));
}

#[test]
fn a_finding_keeps_the_last_signed_mark_in_status() {
    let mut a = skipping(team("af", "af.example.com:443"));
    a.spec.definition.credential.header = Some("Bad Header".into());
    let o = eval_signed(
        &a,
        std::slice::from_ref(&a),
        Some(2),
        Some("sha256:x"),
        None,
        AudienceTraps::SKIP_BODY,
    );
    assert!(o.bundle.is_none());
    assert_eq!(o.status.bundle_traps, AudienceTraps::SKIP_BODY);
}

fn skip_ceiling(traps: AudienceTraps) -> ExposureCeilingSpec {
    let mut c = ceiling(&["af.example.com:443"], 900);
    c.audiences[0].traps = traps;
    c
}

#[test]
fn a_skip_mark_the_ceiling_does_not_approve_is_l014() {
    let all = [skipping(team("af", "af.example.com:443"))];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = skip_ceiling(AudienceTraps::default());
    let f = lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c));
    assert_eq!(codes(&f), ["L014"]);
    assert_eq!(f[0].path, "audiences[af].definition.traps.body");
}

#[test]
fn a_skip_mark_the_ceiling_approves_passes() {
    let all = [skipping(team("af", "af.example.com:443"))];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = skip_ceiling(AudienceTraps::SKIP_BODY);
    assert!(lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c)).is_empty());
}

#[test]
fn a_ceiling_that_approves_skip_also_allows_match() {
    let all = [team("af", "af.example.com:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let c = skip_ceiling(AudienceTraps::SKIP_BODY);
    assert!(lint_definitions_against_ceiling(&[grant("af")], "team-a", &cat, Some(&c)).is_empty());
}

#[test]
fn a_platform_skip_mark_needs_the_ceiling_too() {
    let all = [skipping(platform("anthropic", "af.example.com:443"))];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut c = skip_ceiling(AudienceTraps::default());
    c.audiences[0].name = "anthropic".into();
    let f = lint_definitions_against_ceiling(&[grant("anthropic")], "team-a", &cat, Some(&c));
    assert_eq!(codes(&f), ["L014"]);
}

#[test]
fn l039_is_in_the_rules_table() {
    assert!(crate::lint::RULES.iter().any(|(c, _)| *c == "L039"));
}

// Coverage in polynomial time (ADR-0039). The matcher before it, kept as the oracle: the new one
// must answer exactly as it did, on every input it could finish.

fn old_glob_covers(outer: &[&str], inner: &[&str]) -> bool {
    match outer.split_first() {
        None => inner.is_empty(),
        Some((&"**", rest)) => (0..=inner.len()).any(|skip| old_glob_covers(rest, &inner[skip..])),
        Some((&"*", rest)) => inner
            .split_first()
            .is_some_and(|(head, tail)| *head != "**" && old_glob_covers(rest, tail)),
        Some((lit, rest)) => inner
            .split_first()
            .is_some_and(|(head, tail)| head == lit && old_glob_covers(rest, tail)),
    }
}

/// Every sequence of up to `max_len` segments over `alphabet`.
fn all_patterns<'a>(alphabet: &[&'a str], max_len: usize) -> Vec<Vec<&'a str>> {
    let mut out = vec![vec![]];
    let mut frontier = vec![vec![]];
    for _ in 0..max_len {
        let mut next = Vec::new();
        for p in &frontier {
            for s in alphabet {
                let mut q: Vec<&str> = p.clone();
                q.push(s);
                next.push(q);
            }
        }
        out.extend(next.iter().cloned());
        frontier = next;
    }
    out
}

#[test]
fn glob_covers_matches_the_old_matcher_on_every_small_pattern() {
    let patterns = all_patterns(&["a", "b", "*", "**"], 4);
    assert_eq!(patterns.len(), 341);
    let mut covered = 0;
    for outer in &patterns {
        for inner in &patterns {
            let want = old_glob_covers(outer, inner);
            assert_eq!(glob_covers(outer, inner), want, "{outer:?} over {inner:?}");
            covered += usize::from(want);
        }
    }
    // Both answers occur, so the comparison is not vacuous.
    assert!(covered > 0 && covered < patterns.len() * patterns.len());
}

/// A small linear congruential generator: deterministic, so a failure reproduces.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n as u64) as usize
    }
}

#[test]
fn glob_covers_matches_the_old_matcher_on_generated_patterns() {
    let alphabet = ["a", "b", "c", "*", "**"];
    let mut rng = Lcg(0x5eed);
    let mut gen = |max_len: usize, max_stars: usize| {
        let len = rng.below(max_len + 1);
        let mut stars = 0;
        let mut p = Vec::with_capacity(len);
        for _ in 0..len {
            let mut s = alphabet[rng.below(alphabet.len())];
            if s == "**" {
                stars += 1;
                if stars > max_stars {
                    s = "a";
                }
            }
            p.push(s);
        }
        p
    };
    let mut covered = 0;
    let cases = 20_000;
    for _ in 0..cases {
        // Up to three `**` in the outer pattern, which the oracle still finishes quickly on.
        let outer = gen(10, 3);
        let inner = gen(14, 3);
        let want = old_glob_covers(&outer, &inner);
        assert_eq!(
            glob_covers(&outer, &inner),
            want,
            "{outer:?} over {inner:?}"
        );
        covered += usize::from(want);
    }
    assert!(
        covered > 0 && covered < cases,
        "{covered} of {cases} covered"
    );
}

#[test]
fn glob_covers_is_polynomial() {
    // Fourteen `**` and a 40-segment literal path: C(54, 14) steps for a backtracking matcher.
    let outer = rule("GET", &format!("{}/zz", "/**".repeat(14)));
    let inner = rule("GET", &"/a".repeat(40));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let t = std::time::Instant::now();
        let covers = rule_covers(&outer, &inner);
        let _ = tx.send((covers, t.elapsed()));
    });
    let (covers, took) = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("rule_covers did not finish in 5 s");
    assert!(!covers);
    assert!(took < std::time::Duration::from_millis(50), "{took:?}");
}

#[test]
fn l028_at_the_bounds_is_cheap_even_when_nothing_covers() {
    // 32 definition rules of 64 segments, one `**` each, against 32 grant rules of 64 segments
    // that none covers: every pair is compared to the end.
    let def_path = format!("/**{}", "/*".repeat(62)) + "/zz";
    let mut d = def("af.foo.io:443");
    d.rules = (0..32).map(|_| rule("GET", &def_path)).collect();
    let all = [audience("team-a", "af", d)];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.rules = (0..32)
        .map(|i| rule("GET", &format!("{}/{i}", "/a".repeat(63))))
        .collect();
    let t = std::time::Instant::now();
    let f = lint_grants(&[g], "team-a", &cat);
    let took = t.elapsed();
    assert_eq!(f.len(), 32, "{f:?}");
    assert!(f.iter().all(|f| f.code == "L028"));
    assert!(took < std::time::Duration::from_secs(2), "{took:?}");
}

// L043 (ADR-0039) on an audience, and the coverage check skipped past the bound.

#[test]
fn l028_refuses_rule_lists_past_the_maximum() {
    let mut d = def("af.foo.io:443");
    d.rules = (0..33).map(|i| rule("GET", &format!("/v{i}/**"))).collect();
    let all = [audience("team-a", "af", d)];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.rules = vec![rule("GET", "/elsewhere")];
    let f = lint_grants(&[g], "team-a", &cat);
    assert_eq!(codes(&f), ["L043"], "{f:?}");
    assert_eq!(f[0].path, "audiences[af].definition.rules");

    let all = [team("af", "af.foo.io:443")];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.rules = (0..33).map(|i| rule("GET", &format!("/v2/{i}"))).collect();
    let f = lint_grants(&[g], "team-a", &cat);
    assert_eq!(codes(&f), ["L043"], "{f:?}");
    assert_eq!(f[0].path, "audiences[af].rules");
}

#[test]
fn l043_audience_lists_at_their_bound_pass_and_one_past_is_refused() {
    let header = |i: usize| HeaderPair {
        name: format!("x-h{i}"),
        value: "v".into(),
    };
    let mut at = def("af.foo.io:443");
    at.endpoints = (0..16).map(|i| format!("h{i}.foo.io:443")).collect();
    at.rules = (0..32).map(|i| rule("GET", &format!("/v2/{i}"))).collect();
    at.credential.extra_headers = (0..16).map(header).collect();
    let a = audience("team-a", "af", at.clone());
    let all = [a.clone()];
    assert!(
        !codes(&lint_one(&a, &all)).contains(&"L043"),
        "{:?}",
        lint_one(&a, &all)
    );

    let mut endpoints = at.clone();
    endpoints.endpoints.push("h16.foo.io:443".into());
    let mut rules = at.clone();
    rules.rules.push(rule("GET", "/v2/x"));
    let mut headers = at;
    headers.credential.extra_headers.push(header(16));
    for (d, path) in [
        (endpoints, "spec.endpoints"),
        (rules, "spec.rules"),
        (headers, "spec.credential.extraHeaders"),
    ] {
        let a = audience("team-a", "af", d);
        let all = [a.clone()];
        let f: Vec<_> = lint_one(&a, &all)
            .into_iter()
            .filter(|f| f.code == "L043")
            .collect();
        assert_eq!(f.len(), 1, "{path}: {f:?}");
        assert_eq!(f[0].path, path);
        assert_eq!(f[0].severity, Severity::Error);
    }
}

#[test]
fn l028_never_compares_a_rule_past_the_path_bounds() {
    // Neither path passes L017, so neither is split and compared; the definition's covers
    // nothing, which fails closed.
    let huge = "/a".repeat(100_000);
    let mut d = def("af.foo.io:443");
    d.rules = vec![rule("GET", &format!("/**{huge}/**"))];
    let all = [audience("team-a", "af", d)];
    let cat = AudienceCatalog::new(PLATFORM, &all);
    let mut g = grant("af");
    g.rules = vec![rule("GET", &huge), rule("GET", "/v2/x")];
    let t = std::time::Instant::now();
    let f = lint_grants(&[g], "team-a", &cat);
    assert!(
        t.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(codes(&f), ["L028"], "{f:?}");
    assert_eq!(f[0].path, "audiences[af].rules[1]");
}

/// Unchanged content keeps its version only up to the largest safe integer (ADR-0038, decision 7).
#[test]
fn a_matching_digest_never_keeps_a_version_above_max_safe() {
    let a = team("af", "af.example.com:443");
    let first = eval(&a, std::slice::from_ref(&a), None, None);
    let digest = first.status.bundle_digest.clone().unwrap();
    for prev in [1u64 << 53, u64::MAX] {
        let o = eval(&a, std::slice::from_ref(&a), Some(prev), Some(&digest));
        assert!(o.bundle.is_none(), "{prev}");
        assert_eq!(ready(&o).reason, "VersionExhausted");
    }
    let o = eval(
        &a,
        std::slice::from_ref(&a),
        Some((1 << 53) - 1),
        Some(&digest),
    );
    assert_eq!(o.bundle.unwrap().meta.version, (1 << 53) - 1);
}
