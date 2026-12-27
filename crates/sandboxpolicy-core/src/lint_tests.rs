// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::builtin;
use sandboxpolicy_api::Subjects;
use sandboxpolicy_types::AudienceGrant;

fn knobs(pairs: &[(&str, Step)]) -> BTreeMap<KnobId, Step> {
    pairs.iter().map(|(k, s)| (KnobId::new(k), *s)).collect()
}

fn codes(f: &[Finding]) -> Vec<&'static str> {
    f.iter().map(|f| f.code).collect()
}

#[test]
fn builtin_profiles_are_clean() {
    for (name, p) in builtin::all() {
        let f = lint_knobs(p.data_scope, &p.knobs);
        assert!(!has_errors(&f), "{name}: {f:?}");
    }
}

#[test]
fn triangle_fires_for_internal_profile() {
    let k = knobs(&[("K2.2", Step::R1), ("K1.1", Step::R2), ("K4.1", Step::R2)]);
    assert!(codes(&lint_knobs(DataScope::Internal, &k)).contains(&"L003"));
}

#[test]
fn any_two_legs_are_allowed() {
    let sens_out = knobs(&[("K2.2", Step::R1), ("K4.1", Step::R2)]);
    let sens_untrusted = knobs(&[("K2.2", Step::R1), ("K1.1", Step::R2)]);
    let untrusted_out = knobs(&[("K1.1", Step::R2), ("K4.1", Step::R2)]);
    for k in [sens_out, sens_untrusted, untrusted_out] {
        assert!(!codes(&lint_knobs(DataScope::Internal, &k)).contains(&"L003"));
    }
}

#[test]
fn write_scope_counts_as_an_outbound_channel() {
    let k = knobs(&[("K5.3", Step::R1), ("K1.1", Step::R2), ("K5.2", Step::R1)]);
    assert!(codes(&lint_knobs(DataScope::Internal, &k)).contains(&"L003"));
}

#[test]
fn lab_only_scope_clears_the_sensitive_leg() {
    let k = knobs(&[("K2.2", Step::R2), ("K1.1", Step::R3), ("K4.1", Step::R3)]);
    assert!(!codes(&lint_knobs(DataScope::LabOnly, &k)).contains(&"L003"));
    assert!(codes(&lint_knobs(DataScope::Internal, &k)).contains(&"L003"));
}

#[test]
fn lab_only_knobs_are_refused_elsewhere() {
    let k = knobs(&[("K6.3", Step::R1)]);
    assert!(codes(&lint_knobs(DataScope::Internal, &k)).contains(&"L004"));
    assert!(!has_errors(&lint_knobs(DataScope::LabOnly, &k)));
}

#[test]
fn unknown_and_over_max_knobs() {
    let k = knobs(&[("K9.9", Step::R1), ("K4.4", Step::R3)]);
    let c = codes(&lint_knobs(DataScope::Internal, &k));
    assert!(c.contains(&"L001") && c.contains(&"L002"));
}

fn ceiling_with(audiences: &[(&str, Option<DataScope>)]) -> ExposureCeilingSpec {
    ExposureCeilingSpec {
        audiences: audiences
            .iter()
            .map(|(name, scope)| sandboxpolicy_api::CeilingAudience {
                name: (*name).to_string(),
                access: Access::Read,
                max_ttl_seconds: 300,
                endpoints: vec![],
                data_scope: *scope,
                traps: Default::default(),
            })
            .collect(),
        egress_hosts: vec![],
        tools: vec![],
        profiles: vec![],
        max_lease_seconds: 3600,
        approvals: vec![],
    }
}

#[test]
fn l021_two_ceilings_classifying_one_audience_differently_warn_on_both() {
    // ADR-0017, Consequences: two ceilings can disagree; notaio lint, which sees both, says so.
    let lab = ceiling_with(&[("proof.example.com", Some(DataScope::LabOnly))]);
    let internal = ceiling_with(&[("proof.example.com", Some(DataScope::Internal))]);
    let f = lint_classifications(&[("a/lab", &lab), ("b/internal", &internal)]);
    assert_eq!(f.len(), 2, "{f:?}");
    for (i, finding) in &f {
        assert_eq!(finding.code, "L021");
        assert_eq!(finding.severity, Severity::Warning);
        assert_eq!(finding.path, "spec.audiences[0].dataScope");
        let other = if *i == 0 { "b/internal" } else { "a/lab" };
        assert!(finding.message.contains(other), "{}", finding.message);
    }
    let mut on: Vec<usize> = f.iter().map(|(i, _)| *i).collect();
    on.sort_unstable();
    assert_eq!(on, vec![0, 1]);
}

#[test]
fn l021_unset_counts_as_internal() {
    // ADR-0017, decision 2: no dataScope is Internal, so unset against LabOnly disagrees, and
    // unset against Internal does not.
    let lab = ceiling_with(&[("x.example.com", Some(DataScope::LabOnly))]);
    let unset = ceiling_with(&[("x.example.com", None)]);
    let internal = ceiling_with(&[("x.example.com", Some(DataScope::Internal))]);
    assert_eq!(lint_classifications(&[("a", &lab), ("b", &unset)]).len(), 2);
    assert!(lint_classifications(&[("b", &unset), ("c", &internal)]).is_empty());
}

#[test]
fn l021_agreeing_or_distinct_audiences_are_clean() {
    let a = ceiling_with(&[
        ("same.example.com", Some(DataScope::LabOnly)),
        ("only-a.example.com", Some(DataScope::LabOnly)),
    ]);
    let b = ceiling_with(&[
        ("same.example.com", Some(DataScope::LabOnly)),
        ("only-b.example.com", None),
    ]);
    assert!(lint_classifications(&[("a", &a), ("b", &b)]).is_empty());
    assert!(lint_classifications(&[("a", &a)]).is_empty());
    assert!(lint_classifications(&[]).is_empty());
}

#[test]
fn l021_points_at_the_audience_index_in_each_ceiling() {
    let a = ceiling_with(&[
        ("other.example.com", None),
        ("x.example.com", Some(DataScope::LabOnly)),
    ]);
    let b = ceiling_with(&[("x.example.com", None)]);
    let f = lint_classifications(&[("a", &a), ("b", &b)]);
    let path_of = |i: usize| {
        f.iter()
            .find(|(c, _)| *c == i)
            .map(|(_, f)| f.path.clone())
            .unwrap()
    };
    assert_eq!(path_of(0), "spec.audiences[1].dataScope");
    assert_eq!(path_of(1), "spec.audiences[0].dataScope");
}

#[test]
fn l021_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L021"));
}

fn path_rule(path: &str) -> EndpointRule {
    EndpointRule {
        method: "GET".into(),
        path: path.into(),
    }
}

/// A rule path is in the one spelling a consumer admits requests in (mediatore's
/// `path_is_canonical`): a path it would refuse can never match, yet reads as inside a wider rule
/// to a coverage check (L028).
#[test]
fn a_rule_path_no_request_could_have_is_refused() {
    for bad in [
        "/v2/../admin/**",
        "/v2/./x",
        "/v2//x",
        "/v2\\x",
        "/v2/%2e%2e/x",
        "/v2/%2Fx",
        "/v2/%5cx",
        "/v2/%00",
        "/v2/%7f",
        "/v2/%zz",
        "/v2/%2",
        "/v2/\u{7}",
        "v2/x",
    ] {
        assert!(rule_problem(&path_rule(bad)).is_some(), "{bad:?} passed");
    }
}

#[test]
fn ordinary_rule_paths_and_globs_pass() {
    for good in [
        "/",
        "/v1/messages",
        "/repos/**",
        "/firestoned/*/info/refs",
        "/v2/trailing/",
        "/a%20b/%2B",
        "/caf\u{e9}",
        "/.well-known/x",
        "/v2/...",
    ] {
        assert_eq!(rule_problem(&path_rule(good)), None, "{good:?}");
    }
}

// L034 (ADR-0024 decision 3): a group entry that is empty, padded, a pattern, or repeated.

/// A spec on `hardened` with no audiences, egress or tools, so only the subject rules can fire.
fn spec_with_groups(groups: &[&str]) -> SandboxPolicySpec {
    SandboxPolicySpec {
        profile_ref: "hardened".into(),
        subjects: Subjects {
            groups: groups.iter().map(|g| (*g).to_string()).collect(),
        },
        audiences: vec![],
        egress: vec![],
        tools: vec![],
        lease: None,
        budgets: None,
        includes: vec![],
        publish: true,
    }
}

fn subject_findings(groups: &[&str]) -> Vec<Finding> {
    let hardened = builtin::profile("hardened").unwrap();
    lint_policy(
        &hardened.knobs,
        &spec_with_groups(groups),
        &Ceilings::default(),
        &BTreeSet::new(),
    )
    .into_iter()
    .filter(|f| f.code == "L034" || f.code == "L010")
    .collect()
}

#[test]
fn l034_well_formed_groups_pass() {
    for groups in [
        &["00000000-0000-0000-0000-000000000000"][..],
        &["algo-devs", "platform:sre", "a b"][..],
    ] {
        assert!(subject_findings(groups).is_empty(), "{groups:?}");
    }
}

#[test]
fn l034_refuses_each_malformed_entry_at_its_index() {
    for (bad, why) in [
        ("", "empty"),
        (" algo-devs", "whitespace"),
        ("algo-devs\t", "whitespace"),
        ("algo-*", "pattern"),
        ("algo-?", "pattern"),
        ("[ab]", "pattern"),
        ("{a,b}", "pattern"),
    ] {
        let f = subject_findings(&["ok", bad]);
        assert_eq!(codes(&f), ["L034"], "{bad:?}");
        assert_eq!(f[0].severity, Severity::Error, "{bad:?}");
        assert_eq!(f[0].path, "subjects.groups[1]", "{bad:?}");
        assert!(f[0].message.contains(why), "{bad:?}: {}", f[0].message);
    }
}

#[test]
fn l034_a_repeated_group_is_refused_on_the_repeat_naming_the_first() {
    let f = subject_findings(&["algo-devs", "sre", "algo-devs"]);
    assert_eq!(codes(&f), ["L034"]);
    assert_eq!(f[0].path, "subjects.groups[2]");
    assert!(
        f[0].message.contains("subjects.groups[0]"),
        "{}",
        f[0].message
    );
}

#[test]
fn l034_matching_is_exact_so_case_and_prefix_variants_are_not_repeats() {
    assert!(subject_findings(&["Algo-Devs", "algo-devs", "corp/algo-devs"]).is_empty());
}

#[test]
fn l034_an_empty_list_is_l010_not_l034() {
    assert_eq!(codes(&subject_findings(&[])), ["L010"]);
}

#[test]
fn l034_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L034"));
}

// The Valid=True message: an author sees a warning in status, not only from `notaio lint`.

#[test]
fn valid_message_without_warnings_is_unchanged() {
    assert_eq!(
        valid_message("policy", &[]),
        "policy passes every lint rule"
    );
}

#[test]
fn valid_message_names_each_warning_with_its_code_and_path() {
    let f = [
        Finding::warn("L010", "subjects.groups", "no groups bound"),
        Finding::warn("L019", "egress[0]", "not served"),
    ];
    assert_eq!(
        valid_message("policy", &f),
        "policy has no lint error, with warnings: L010 subjects.groups: no groups bound; L019 egress[0]: not served"
    );
}

#[test]
fn valid_message_names_warnings_only() {
    // Errors make Valid=False with `summarize`; they never reach this message.
    let f = [
        Finding::err("L007", "egress[0]", "an error"),
        Finding::warn("L019", "egress[0]", "a warning"),
    ];
    let msg = valid_message("audience", &f);
    assert!(msg.contains("L019"), "{msg}");
    assert!(!msg.contains("L007"), "{msg}");
}

// Rule path bounds, part of L017 (ADR-0039): one `**`, 64 segments, 1024 bytes.

fn stars(n: usize) -> String {
    format!("{}/zz", "/**".repeat(n))
}

#[test]
fn a_rule_with_two_double_stars_is_refused() {
    assert_eq!(rule_problem(&path_rule(&stars(1))), None);
    for bad in [stars(2), stars(14), "/a/**/b/**".to_string()] {
        let why = rule_problem(&path_rule(&bad)).expect("two `**` passed");
        assert!(why.contains("`**`"), "{bad}: {why}");
    }
    // A segment that only contains `**` is a literal to the matcher, so it is not counted.
    assert_eq!(rule_problem(&path_rule("/a**/**/b**")), None);
}

#[test]
fn a_rule_path_past_the_segment_bound_is_refused() {
    let at = "/a".repeat(64);
    assert_eq!(rule_problem(&path_rule(&at)), None);
    assert_eq!(rule_problem(&path_rule(&format!("{at}/"))), None);
    let past = "/a".repeat(65);
    let why = rule_problem(&path_rule(&past)).expect("65 segments passed");
    assert!(why.contains("64 segments"), "{why}");
}

#[test]
fn a_rule_path_past_the_byte_bound_is_refused() {
    let at = format!("/{}", "a".repeat(1023));
    assert_eq!(at.len(), 1024);
    assert_eq!(rule_problem(&path_rule(&at)), None);
    let past = format!("/{}", "a".repeat(1024));
    let why = rule_problem(&path_rule(&past)).expect("1025 bytes passed");
    assert!(why.contains("1024 bytes"), "{why}");
}

/// Raising a bound is loosening a lint rule: this pins each value to ADR-0039.
#[test]
fn the_rule_path_and_list_bounds_are_the_adr_values() {
    use sandboxpolicy_api::{MAX_CEILING_AUDIENCES, MAX_CEILING_EGRESS_HOSTS, MAX_CEILING_TOOLS};
    use sandboxpolicy_types::{
        MAX_APPROVALS, MAX_AUDIENCES, MAX_EGRESS, MAX_ENDPOINTS, MAX_EXTRA_HEADERS, MAX_GROUPS,
        MAX_RULES, MAX_RULE_DOUBLE_STARS, MAX_RULE_PATH_BYTES, MAX_RULE_PATH_SEGMENTS, MAX_SCOPES,
        MAX_TOOLS,
    };
    assert_eq!(
        (
            MAX_RULE_PATH_BYTES,
            MAX_RULE_PATH_SEGMENTS,
            MAX_RULE_DOUBLE_STARS
        ),
        (1024, 64, 1)
    );
    assert_eq!(
        (
            MAX_RULES,
            MAX_ENDPOINTS,
            MAX_SCOPES,
            MAX_EXTRA_HEADERS,
            MAX_AUDIENCES,
            MAX_EGRESS,
            MAX_TOOLS,
            MAX_GROUPS,
            MAX_APPROVALS
        ),
        (32, 16, 32, 16, 32, 64, 64, 64, 16)
    );
    assert_eq!(
        (
            MAX_CEILING_AUDIENCES,
            MAX_CEILING_EGRESS_HOSTS,
            MAX_CEILING_TOOLS
        ),
        (160, 320, 320)
    );
}

#[test]
fn a_policy_grant_rule_with_two_double_stars_is_l017() {
    let mut spec = spec_with_groups(&["devs"]);
    spec.audiences = vec![AudienceGrant {
        name: "api".into(),
        access: Access::Read,
        scopes: vec![],
        ttl_seconds: None,
        endpoints: vec!["api.foo.io:443".into()],
        rules: vec![path_rule("/**/x/**")],
    }];
    let standard = builtin::profile("standard").unwrap();
    let f = lint_policy(
        &standard.knobs,
        &spec,
        &Ceilings::default(),
        &BTreeSet::new(),
    );
    let l017: Vec<_> = f.iter().filter(|f| f.code == "L017").collect();
    assert_eq!(l017.len(), 1, "{f:?}");
    assert_eq!(l017[0].path, "audiences[api].rules[0]");
}

// L043 (ADR-0039): a list longer than its bound.

fn l043(f: &[Finding]) -> Vec<String> {
    f.iter()
        .filter(|f| f.code == "L043")
        .inspect(|f| assert_eq!(f.severity, Severity::Error))
        .map(|f| f.path.clone())
        .collect()
}

fn grant_with(n_scopes: usize, n_endpoints: usize, n_rules: usize) -> AudienceGrant {
    AudienceGrant {
        name: "api".into(),
        access: Access::Read,
        scopes: (0..n_scopes).map(|i| format!("s{i}")).collect(),
        ttl_seconds: None,
        endpoints: (0..n_endpoints)
            .map(|i| format!("h{i}.foo.io:443"))
            .collect(),
        rules: (0..n_rules)
            .map(|i| path_rule(&format!("/r/{i}")))
            .collect(),
    }
}

fn egress_with(i: usize, n_rules: usize) -> sandboxpolicy_types::EgressRule {
    sandboxpolicy_types::EgressRule {
        endpoint: format!("e{i}.foo.io:443"),
        rules: (0..n_rules)
            .map(|j| path_rule(&format!("/r/{j}")))
            .collect(),
        key_exchange: Default::default(),
    }
}

fn tools(n: usize) -> Vec<sandboxpolicy_types::ToolRef> {
    (0..n)
        .map(|i| sandboxpolicy_types::ToolRef {
            name: format!("t{i}"),
            manifest_digest: format!("sha256:{}", "a".repeat(64)),
        })
        .collect()
}

#[test]
fn l043_every_policy_list_at_its_bound_passes() {
    let groups: Vec<String> = (0..64).map(|i| format!("g{i}")).collect();
    let mut spec = spec_with_groups(&groups.iter().map(String::as_str).collect::<Vec<_>>());
    spec.audiences = (0..32)
        .map(|i| AudienceGrant {
            name: format!("a{i}"),
            ..grant_with(32, 16, 32)
        })
        .collect();
    spec.egress = (0..64).map(|i| egress_with(i, 32)).collect();
    spec.tools = tools(64);
    assert!(lint_policy_bounds(&spec).is_empty());
}

#[test]
fn l043_each_policy_list_one_past_its_bound_is_refused_at_its_path() {
    let groups: Vec<String> = (0..65).map(|i| format!("g{i}")).collect();
    let spec = spec_with_groups(&groups.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(l043(&lint_policy_bounds(&spec)), ["subjects.groups"]);

    let mut spec = spec_with_groups(&["devs"]);
    spec.audiences = (0..33)
        .map(|i| AudienceGrant {
            name: format!("a{i}"),
            ..grant_with(0, 0, 0)
        })
        .collect();
    assert_eq!(l043(&lint_policy_bounds(&spec)), ["audiences"]);

    for (g, path) in [
        (grant_with(33, 0, 0), "audiences[api].scopes"),
        (grant_with(0, 17, 0), "audiences[api].endpoints"),
        (grant_with(0, 0, 33), "audiences[api].rules"),
    ] {
        spec.audiences = vec![g];
        assert_eq!(l043(&lint_policy_bounds(&spec)), [path]);
    }
    spec.audiences = vec![];

    spec.egress = (0..65).map(|i| egress_with(i, 0)).collect();
    assert_eq!(l043(&lint_policy_bounds(&spec)), ["egress"]);
    spec.egress = vec![egress_with(0, 33)];
    assert_eq!(l043(&lint_policy_bounds(&spec)), ["egress[0].rules"]);
    spec.egress = vec![];

    spec.tools = tools(65);
    let f = lint_policy_bounds(&spec);
    assert_eq!(l043(&f), ["tools"]);
    assert!(f[0].message.contains("at most 64"), "{}", f[0].message);
}

#[test]
fn l043_a_grant_with_too_many_approvals_is_refused() {
    let spec = KnobGrantSpec {
        policy_ref: "p".into(),
        knob: KnobId::new("K4.1"),
        step: Step::R1,
        owner: "o".into(),
        reason: "r".into(),
        expires_at: "2026-12-22T00:00:00Z".parse().unwrap(),
        approvals: (0..17)
            .map(|_| sandboxpolicy_api::Approval {
                role: Role::Security,
                reference: "https://example.com/pr/1".into(),
            })
            .collect(),
    };
    let hardened = builtin::profile("hardened").unwrap();
    let now = "2026-12-21T00:00:00Z".parse().unwrap();
    assert_eq!(
        l043(&lint_grant(&hardened.knobs, &spec, now)),
        ["approvals"]
    );
    let mut at = spec;
    at.approvals.truncate(16);
    assert!(l043(&lint_grant(&hardened.knobs, &at, now)).is_empty());
}

#[test]
fn l043_a_ceiling_list_past_its_bound_is_refused_before_any_lookup() {
    let ceiling = |audiences: usize, endpoints: usize, hosts: usize, tools: usize, approvals| {
        ExposureCeilingSpec {
            audiences: (0..audiences)
                .map(|i| CeilingAudience {
                    name: format!("a{i}"),
                    access: Access::Read,
                    max_ttl_seconds: 300,
                    endpoints: (0..endpoints).map(|j| format!("h{j}.foo.io:443")).collect(),
                    data_scope: None,
                    traps: Default::default(),
                })
                .collect(),
            egress_hosts: (0..hosts).map(|i| format!("e{i}.foo.io:443")).collect(),
            tools: (0..tools).map(|i| format!("t{i}")).collect(),
            profiles: vec![],
            max_lease_seconds: 3600,
            approvals: (0..approvals)
                .map(|_| sandboxpolicy_api::Approval {
                    role: Role::Security,
                    reference: "https://example.com/pr/2".into(),
                })
                .collect(),
        }
    };
    let exposure = MaxExposure::default();
    let at = ceiling(160, 16, 320, 320, 16);
    assert!(l043(&lint_exposure(&exposure, Some(&at), DataScope::Internal)).is_empty());
    for (c, path) in [
        (ceiling(161, 0, 0, 0, 1), "audiences"),
        (ceiling(1, 17, 0, 0, 1), "audiences[a0].endpoints"),
        (ceiling(0, 0, 321, 0, 1), "egressHosts"),
        (ceiling(0, 0, 0, 321, 1), "tools"),
        (ceiling(0, 0, 0, 0, 17), "approvals"),
    ] {
        let f = lint_exposure(&exposure, Some(&c), DataScope::Internal);
        assert_eq!(l043(&f), [path]);
        assert_eq!(f.len(), 1, "nothing else is looked at: {f:?}");
    }
}

#[test]
fn l043_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L043"));
}

// L044 (ADR-0042): `access: Read` bounds methods to GET and HEAD.

fn read_grant(rules: &[(&str, &str)]) -> AudienceGrant {
    AudienceGrant {
        name: "internal-api".into(),
        access: Access::Read,
        scopes: vec![],
        ttl_seconds: None,
        endpoints: vec!["api.foo.io:443".into()],
        rules: rules
            .iter()
            .map(|(m, p)| EndpointRule {
                method: (*m).into(),
                path: (*p).into(),
            })
            .collect(),
    }
}

fn rules(pairs: &[(&str, &str)]) -> Vec<EndpointRule> {
    read_grant(pairs).rules
}

fn l044(f: &[Finding]) -> Vec<&str> {
    f.iter()
        .filter(|f| f.code == "L044")
        .map(|f| f.path.as_str())
        .collect()
}

#[test]
fn read_access_with_a_write_method_is_refused() {
    for method in [
        "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "*", "post",
    ] {
        let g = read_grant(&[("GET", "/repos/**"), (method, "/repos/**")]);
        let f = lint_read_access("audiences[0]", &g, None);
        assert_eq!(l044(&f), ["audiences[0].rules[1]"], "{method}");
        assert!(has_errors(&f), "{method} is an error, not a warning");
    }
}

#[test]
fn read_access_with_get_and_head_passes_in_any_case() {
    let g = read_grant(&[
        ("GET", "/a/**"),
        ("HEAD", "/a/**"),
        ("get", "/b"),
        ("Head", "/b"),
    ]);
    assert!(lint_read_access("audiences[0]", &g, None).is_empty());
}

#[test]
fn write_access_is_not_bounded_by_l044() {
    let mut g = read_grant(&[("DELETE", "/**")]);
    g.access = Access::Write;
    assert!(lint_read_access("audiences[0]", &g, None).is_empty());
    g.rules.clear();
    assert!(lint_read_access("audiences[0]", &g, None).is_empty());
}

#[test]
fn read_access_with_empty_rules_over_a_writable_definition_is_refused() {
    let g = read_grant(&[]);
    for def in [
        rules(&[("GET", "/**"), ("POST", "/v1/messages")]),
        rules(&[("*", "/**")]),
        // A definition with no rules means every method and path.
        vec![],
    ] {
        let f = lint_read_access("audiences[0]", &g, Some(&def));
        assert_eq!(l044(&f), ["audiences[0].rules"], "{def:?}");
    }
}

#[test]
fn read_access_with_empty_rules_and_no_definition_is_refused() {
    // Without definitions, an empty `rules` is every method and path.
    let f = lint_read_access("audiences[0]", &read_grant(&[]), None);
    assert_eq!(l044(&f), ["audiences[0].rules"]);
}

#[test]
fn read_access_with_empty_rules_over_a_read_only_definition_passes() {
    let def = rules(&[("GET", "/v2/**"), ("HEAD", "/v2/**")]);
    assert!(lint_read_access("audiences[0]", &read_grant(&[]), Some(&def)).is_empty());
}

#[test]
fn read_access_allows_a_git_fetch() {
    // git's smart-HTTP fetch is a POST to `.../git-upload-pack`: a read sent as POST.
    for (m, p) in [
        ("POST", "/firestoned/*/git-upload-pack"),
        ("post", "/org/repo.git/git-upload-pack"),
        ("POST", "/**/git-upload-pack"),
    ] {
        let g = read_grant(&[("GET", "/firestoned/*/info/refs"), (m, p)]);
        let f = lint_read_access("audiences[0]", &g, None);
        assert!(f.is_empty(), "{m} {p}: {f:?}");
    }
}

#[test]
fn read_access_refuses_what_only_looks_like_a_git_fetch() {
    for (m, p) in [
        // A push is a write.
        ("POST", "/org/repo/git-receive-pack"),
        // The last segment must be exactly `git-upload-pack`, never a glob that covers more.
        ("POST", "/org/repo/git-upload-pack/more"),
        ("POST", "/org/repo/git-upload-pack*"),
        ("POST", "/org/repo/*"),
        ("POST", "/org/**"),
        ("POST", "/org/repo/git-upload-packs"),
        ("POST", "/org/repo/x-git-upload-pack"),
        ("POST", "git-upload-pack"),
        // Only POST: other write methods never get the exception.
        ("PUT", "/org/repo/git-upload-pack"),
        ("*", "/org/repo/git-upload-pack"),
    ] {
        let g = read_grant(&[(m, p)]);
        let f = lint_read_access("audiences[0]", &g, None);
        assert_eq!(l044(&f), ["audiences[0].rules[0]"], "{m} {p}");
    }
}

#[test]
fn read_access_with_empty_rules_over_a_fetch_only_definition_passes() {
    let def = rules(&[
        ("GET", "/org/*/info/refs"),
        ("POST", "/org/*/git-upload-pack"),
    ]);
    assert!(lint_read_access("audiences[0]", &read_grant(&[]), Some(&def)).is_empty());
}

#[test]
fn exposed_read_only_is_true_only_when_every_rule_reads() {
    let fetch = rules(&[
        ("GET", "/org/*/info/refs"),
        ("POST", "/org/*/git-upload-pack"),
    ]);
    assert!(exposed_read_only(&fetch, None));
    assert!(exposed_read_only(&[], Some(&fetch)));
    assert!(!exposed_read_only(
        &rules(&[("POST", "/org/*/git-receive-pack")]),
        None
    ));
    assert!(!exposed_read_only(
        &rules(&[("GET", "/"), ("*", "/")]),
        None
    ));
    // Empty all the way down is every method.
    assert!(!exposed_read_only(&[], None));
    assert!(!exposed_read_only(&[], Some(&[])));
}

#[test]
fn a_read_ceiling_allows_a_git_fetch_and_nothing_else_as_post() {
    let c = read_ceiling();
    let f = lint_exposure(
        &exposing_read_only(&["GET", "POST"], true),
        Some(&c),
        DataScope::Internal,
    );
    assert!(!has_errors(&f), "{f:?}");
    // POST from anything but a git fetch is refused, and read_only never lets other methods by.
    for (methods, read_only) in [
        (&["GET", "POST"][..], false),
        (&["GET", "DELETE"][..], true),
    ] {
        let f = lint_exposure(
            &exposing_read_only(methods, read_only),
            Some(&c),
            DataScope::Internal,
        );
        assert!(
            f.iter()
                .any(|f| f.code == "L014" && f.path == "audiences[internal-api].methods"),
            "{methods:?} {read_only}: {f:?}"
        );
    }
}

#[test]
fn exposed_methods_come_from_the_grant_then_the_definition() {
    let grant = rules(&[("get", "/a"), ("HEAD", "/a"), ("GET", "/b")]);
    assert_eq!(exposed_methods(&grant, None), ["GET", "HEAD"]);
    let def = rules(&[("POST", "/x"), ("GET", "/y")]);
    assert_eq!(exposed_methods(&[], Some(&def)), ["GET", "POST"]);
    // Empty all the way down is every method.
    assert_eq!(exposed_methods(&[], None), ["*"]);
    assert_eq!(exposed_methods(&[], Some(&[])), ["*"]);
    // A `*` rule is every method, whatever else is listed.
    assert_eq!(
        exposed_methods(&rules(&[("GET", "/"), ("*", "/")]), None),
        ["*"]
    );
}

fn read_ceiling() -> ExposureCeilingSpec {
    ExposureCeilingSpec {
        audiences: vec![CeilingAudience {
            name: "internal-api".into(),
            access: Access::Read,
            max_ttl_seconds: 300,
            endpoints: vec!["api.foo.io:443".into()],
            data_scope: None,
            traps: Default::default(),
        }],
        egress_hosts: vec![],
        tools: vec![],
        profiles: vec![],
        max_lease_seconds: 3600,
        approvals: vec![sandboxpolicy_api::Approval {
            role: Role::Security,
            reference: "https://example.com/pr/2".into(),
        }],
    }
}

fn exposing(methods: &[&str]) -> MaxExposure {
    exposing_read_only(methods, false)
}

fn exposing_read_only(methods: &[&str], read_only: bool) -> MaxExposure {
    MaxExposure {
        audiences: vec![sandboxpolicy_api::ExposedAudience {
            name: "internal-api".into(),
            access: Access::Read,
            ttl_seconds: 300,
            endpoints: vec!["api.foo.io:443".into()],
            methods: methods.iter().map(|m| (*m).to_string()).collect(),
            read_only,
        }],
        ..MaxExposure::default()
    }
}

#[test]
fn a_read_ceiling_refuses_an_exposed_write_method() {
    let c = read_ceiling();
    let ok = lint_exposure(&exposing(&["GET", "HEAD"]), Some(&c), DataScope::Internal);
    assert!(!has_errors(&ok), "{ok:?}");
    for m in ["POST", "*", "DELETE"] {
        let f = lint_exposure(&exposing(&["GET", m]), Some(&c), DataScope::Internal);
        assert!(
            f.iter()
                .any(|f| f.code == "L014" && f.path == "audiences[internal-api].methods"),
            "{m}: {f:?}"
        );
    }
}

#[test]
fn a_write_ceiling_allows_any_exposed_method() {
    let mut c = read_ceiling();
    c.audiences[0].access = Access::Write;
    let f = lint_exposure(&exposing(&["*"]), Some(&c), DataScope::Internal);
    assert!(!has_errors(&f), "{f:?}");
}

#[test]
fn l044_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L044"));
}

// L045 (ADR-0043): a ceiling's serial is a decimal integer from 1 to 2^53 - 1.

fn ceiling_with_serial(serial: Option<&str>) -> sandboxpolicy_api::ExposureCeiling {
    let mut c = sandboxpolicy_api::ExposureCeiling::new("agent", read_ceiling());
    if let Some(s) = serial {
        c.metadata.annotations = Some(BTreeMap::from([(
            sandboxpolicy_api::ANN_CEILING_SERIAL.to_string(),
            s.to_string(),
        )]));
    }
    c
}

#[test]
fn a_ceiling_serial_is_read_from_its_annotation() {
    assert_eq!(ceiling_serial(&ceiling_with_serial(None)), Ok(None));
    assert_eq!(ceiling_serial(&ceiling_with_serial(Some("1"))), Ok(Some(1)));
    assert_eq!(
        ceiling_serial(&ceiling_with_serial(Some("9007199254740991"))),
        Ok(Some(9_007_199_254_740_991))
    );
}

#[test]
fn a_malformed_ceiling_serial_is_refused() {
    for bad in [
        "",
        "0",
        "-1",
        "+1",
        " 1",
        "1 ",
        "01",
        "1.0",
        "0x10",
        "one",
        "9007199254740992",
        "18446744073709551616",
    ] {
        let Err(f) = ceiling_serial(&ceiling_with_serial(Some(bad))) else {
            panic!("{bad:?} was accepted");
        };
        assert_eq!(f.code, "L045", "{bad:?}");
        assert_eq!(f.severity, Severity::Error, "{bad:?}");
    }
}

#[test]
fn l045_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L045"));
}

// ADR-0049: an endpoint host has one spelling, and a numeric one is an IP literal.

/// A policy with `endpoint` as its one direct egress entry, on a K4.1 step that allows names.
fn egress_spec(endpoint: &str) -> SandboxPolicySpec {
    let mut spec = spec_with_groups(&["devs"]);
    spec.egress = vec![sandboxpolicy_types::EgressRule {
        endpoint: endpoint.to_string(),
        rules: vec![],
        key_exchange: Default::default(),
    }];
    spec
}

fn l007(endpoint: &str) -> Vec<Finding> {
    let effective = knobs(&[("K4.1", Step::R1)]);
    lint_policy(
        &effective,
        &egress_spec(endpoint),
        &Ceilings::default(),
        &BTreeSet::new(),
    )
    .into_iter()
    .filter(|f| f.code == "L007")
    .collect()
}

#[test]
fn inet_aton_shorthand_is_an_ip_literal() {
    for host in [
        "2130706433",
        "127.1",
        "0x7f.0.0.1",
        "0177.0.0.1",
        "169.254.43518",
        "0x7f000001",
        "1.2.3.0x4",
        "10.0.0.1",
    ] {
        let endpoint = format!("{host}:443");
        assert_eq!(
            endpoint_problem(&endpoint),
            Some("an audience endpoint is a name, never an IP literal"),
            "{endpoint} passed L017 as a name"
        );
        assert!(
            l007(&endpoint)
                .iter()
                .any(|f| f.message.contains("direct-IP")),
            "{endpoint} passed L007 as a name"
        );
    }
}

#[test]
fn a_name_with_a_numeric_label_that_is_not_the_last_is_a_name() {
    for endpoint in [
        "0xdead.example.com:443",
        "1.example.com:443",
        "api-2.example_internal.io:8443",
    ] {
        assert_eq!(endpoint_problem(endpoint), None, "{endpoint}");
        assert!(
            l007(endpoint).is_empty(),
            "{endpoint}: {:?}",
            l007(endpoint)
        );
    }
}

#[test]
fn an_endpoint_with_a_control_character_is_refused() {
    let long_label = "a".repeat(64);
    let long_host = vec!["abcdefghi"; 26].join(".");
    let cases = [
        "api\n::error::forged.example:443".to_string(),
        "api\u{1b}[31m.example:443".to_string(),
        "api\t.example:443".to_string(),
        "api example.com:443".to_string(),
        "API.example.com:443".to_string(),
        "api.example.com.:443".to_string(),
        ".api.example.com:443".to_string(),
        "api..example.com:443".to_string(),
        "caf\u{e9}.example:443".to_string(),
        format!("{long_label}.example:443"),
        format!("{long_host}:443"),
    ];
    for endpoint in &cases {
        assert!(
            endpoint_problem(endpoint).is_some(),
            "{endpoint:?} passed L017"
        );
        assert!(!l007(endpoint).is_empty(), "{endpoint:?} passed L007");
    }
    // The bounds themselves pass: a 63-byte label, a 253-byte name.
    let label = "a".repeat(63);
    assert_eq!(endpoint_problem(&format!("{label}.example:443")), None);
    let at_bound = format!("{}.io", vec!["abcdefghi"; 25].join("."));
    assert_eq!(at_bound.len(), 252);
    assert_eq!(endpoint_problem(&format!("{at_bound}o:443")), None);
}

#[test]
fn l007_and_l017_name_the_lowercase_rule() {
    assert!(RULES
        .iter()
        .any(|(c, m)| *c == "L017" && m.contains("lowercase name")));
    assert!(RULES
        .iter()
        .any(|(c, m)| *c == "L007" && m.contains("lowercase name")));
}

// ADR-0048: the ceiling names the profiles it approves (L046).

fn ceiling_listing(profiles: &[&str]) -> ExposureCeilingSpec {
    ExposureCeilingSpec {
        profiles: profiles.iter().map(|p| p.to_string()).collect(),
        ..ceiling_with(&[])
    }
}

#[test]
fn l046_a_listed_profile_passes() {
    let c = ceiling_listing(&["standard", "hardened"]);
    assert!(lint_ceiling_profile(Some(&c), "standard", DataScope::Internal).is_empty());
    let lab = ceiling_listing(&["lab"]);
    assert!(lint_ceiling_profile(Some(&lab), "lab", DataScope::LabOnly).is_empty());
}

#[test]
fn l046_a_profile_the_ceiling_does_not_list_is_refused() {
    let c = ceiling_listing(&["standard"]);
    for (profile, scope) in [("lab", DataScope::LabOnly), ("loose", DataScope::Internal)] {
        let f = lint_ceiling_profile(Some(&c), profile, scope);
        assert_eq!(codes(&f), ["L046"], "{profile}");
        assert_eq!(f[0].severity, Severity::Error, "{profile}");
    }
}

#[test]
fn l046_with_none_listed_a_lab_profile_is_refused_and_any_other_warns() {
    let c = ceiling_listing(&[]);
    let lab = lint_ceiling_profile(Some(&c), "lab", DataScope::LabOnly);
    assert_eq!(codes(&lab), ["L046"]);
    assert_eq!(lab[0].severity, Severity::Error);
    let standard = lint_ceiling_profile(Some(&c), "standard", DataScope::Internal);
    assert_eq!(codes(&standard), ["L046"]);
    assert_eq!(standard[0].severity, Severity::Warning);
}

#[test]
fn l046_no_ceiling_is_left_to_l015() {
    assert!(lint_ceiling_profile(None, "lab", DataScope::LabOnly).is_empty());
}

#[test]
fn l043_a_ceiling_with_too_many_profiles_is_refused() {
    let names: Vec<String> = (0..=MAX_CEILING_PROFILES)
        .map(|i| format!("p{i}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let f = lint_exposure(
        &MaxExposure::default(),
        Some(&ceiling_listing(&refs)),
        DataScope::Internal,
    );
    assert_eq!(l043(&f), ["profiles"]);
    let at = &refs[..MAX_CEILING_PROFILES];
    assert!(l043(&lint_exposure(
        &MaxExposure::default(),
        Some(&ceiling_listing(at)),
        DataScope::Internal
    ))
    .is_empty());
}

#[test]
fn l046_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L046"));
}

// ADR-0047: L012 is measured from the grant's creation.

#[test]
fn l012_is_measured_from_the_issued_instant_not_from_the_check() {
    let hardened = builtin::profile("hardened").unwrap();
    let issued: Timestamp = "2026-09-30T12:00:00Z".parse().unwrap();
    let spec = KnobGrantSpec {
        policy_ref: "p".into(),
        knob: KnobId::new("K2.3"),
        step: Step::R1,
        owner: "o".into(),
        reason: "r".into(),
        // R1 grants may last 90 days; this one asks for 100.
        expires_at: issued + SignedDuration::from_hours(HOURS_PER_DAY * 100),
        approvals: vec![sandboxpolicy_api::Approval {
            role: Role::PlatformOwner,
            reference: "x".into(),
        }],
    };
    assert_eq!(codes(&lint_grant(&hardened.knobs, &spec, issued)), ["L012"]);
    // Eleven days on, the grant is no shorter: issued is still the same instant.
    let later_issued = issued + SignedDuration::from_hours(HOURS_PER_DAY * 11);
    assert!(lint_grant(&hardened.knobs, &spec, later_issued).is_empty());
}

// ADR-0056: an approval reference is a link to a review, under the prefixes the operator allows.

fn approval(role: Role, reference: &str) -> sandboxpolicy_api::Approval {
    sandboxpolicy_api::Approval {
        role,
        reference: reference.into(),
    }
}

fn l048(approvals: &[sandboxpolicy_api::Approval], prefixes: &[&str]) -> Vec<Finding> {
    let prefixes: Vec<String> = prefixes.iter().map(|p| (*p).to_string()).collect();
    lint_approval_references(approvals, &prefixes)
}

#[test]
fn l048_accepts_review_links() {
    for r in [
        "https://bar.foo.io/org/policy-repo/pull/45",
        "https://bar.foo.io/org/policy-repo/pull/45#pullrequestreview-7",
        "https://bar.foo.io:8443/c/policy/+/123",
        "https://bar.foo.io/group/repo/-/merge_requests/9?tab=approvals",
    ] {
        assert_eq!(approval_reference_problem(r), None, "{r}");
        assert!(l048(&[approval(Role::Security, r)], &[]).is_empty(), "{r}");
    }
}

#[test]
fn l048_refuses_a_reference_that_is_not_a_followable_https_link() {
    let long = format!(
        "https://bar.foo.io/{}",
        "a".repeat(MAX_APPROVAL_REFERENCE_BYTES)
    );
    for r in [
        "",
        "ok",
        "PR 45",
        "http://bar.foo.io/org/repo/pull/1",
        "HTTPS://bar.foo.io/org/repo/pull/1",
        "https://",
        "https://bar.foo.io",
        "https://bar.foo.io/",
        "https://Bar.foo.io/org/repo/pull/1",
        "https://user@bar.foo.io/org/repo/pull/1",
        "https://bar.foo.io:0/org/repo/pull/1",
        "https://bar.foo.io:70000/org/repo/pull/1",
        "https://bar.foo.io:/org/repo/pull/1",
        "https://192.0.2.10/org/repo/pull/1",
        "https://127.1/org/repo/pull/1",
        "https://[2001:db8::1]/org/repo/pull/1",
        "https://*.foo.io/org/repo/pull/1",
        "https://bar.foo.io/org/repo/../other/pull/1",
        "https://bar.foo.io/org/./repo/pull/1",
        "https://bar.foo.io/org//repo/pull/1",
        "https://bar.foo.io/org/repo/pull/1/..",
        "https://bar.foo.io/org/%2e%2e/other/pull/1",
        "https://bar.foo.io/org/repo/pull/1 approved",
        "https://bar.foo.io/org/repo/pull/1\n",
        "https://bar.foo.io/org\\repo/pull/1",
        "https://bar.foo.io/org/repo/pull/\u{e9}",
        long.as_str(),
    ] {
        assert!(approval_reference_problem(r).is_some(), "{r:?} accepted");
        let f = l048(&[approval(Role::PlatformOwner, r)], &[]);
        assert_eq!(codes(&f), ["L048"], "{r:?}: {f:?}");
        assert_eq!(f[0].path, "approvals[0].reference");
        assert_eq!(f[0].severity, Severity::Error);
    }
}

#[test]
fn l048_checks_every_approval_whatever_its_role() {
    let f = l048(
        &[
            approval(Role::Security, "https://bar.foo.io/org/repo/pull/1"),
            approval(Role::PlatformOwner, "looks good"),
        ],
        &[],
    );
    assert_eq!(codes(&f), ["L048"]);
    assert_eq!(f[0].path, "approvals[1].reference");
}

#[test]
fn l048_with_prefixes_refuses_a_reference_outside_them() {
    let prefixes = ["https://bar.foo.io/org/policy-repo/pull/"];
    assert!(l048(
        &[approval(
            Role::Security,
            "https://bar.foo.io/org/policy-repo/pull/45"
        )],
        &prefixes
    )
    .is_empty());
    for r in [
        "https://bar.foo.io/org/other-repo/pull/45",
        "https://bar.foo.io/org/policy-repo-fork/pull/45",
        "https://baz.foo.io/org/policy-repo/pull/45",
        "https://bar.foo.io/org/policy-repo/issues/45",
    ] {
        assert_eq!(
            codes(&l048(&[approval(Role::Security, r)], &prefixes)),
            ["L048"],
            "{r}"
        );
    }
    // Two prefixes: either one admits.
    let two = [
        "https://bar.foo.io/org/a/pull/",
        "https://baz.foo.io/org/b/",
    ];
    assert!(l048(
        &[approval(Role::Security, "https://baz.foo.io/org/b/pull/2")],
        &two
    )
    .is_empty());
}

#[test]
fn a_prefix_is_a_reference_that_ends_in_a_slash() {
    assert_eq!(
        approval_prefix_problem("https://bar.foo.io/org/policy-repo/pull/"),
        None
    );
    assert_eq!(approval_prefix_problem("https://bar.foo.io/"), None);
    for p in [
        "",
        "https://bar.foo.io",
        "https://bar.foo.io/org",
        "http://bar.foo.io/org/",
        "https://bar.foo.io/org/../",
        "https://Bar.foo.io/org/",
    ] {
        assert!(approval_prefix_problem(p).is_some(), "{p:?} accepted");
    }
}

#[test]
fn l016_needs_a_security_approval_with_a_reference() {
    let exposure = MaxExposure::default();
    let mut c = ceiling_with(&[]);
    c.approvals = vec![approval(Role::Security, "  ")];
    assert!(codes(&lint_exposure(&exposure, Some(&c), DataScope::Internal)).contains(&"L016"));
    c.approvals = vec![approval(
        Role::Security,
        "https://bar.foo.io/org/repo/pull/1",
    )];
    assert!(!codes(&lint_exposure(&exposure, Some(&c), DataScope::Internal)).contains(&"L016"));
}

#[test]
fn l048_is_in_the_rule_table() {
    assert!(RULES.iter().any(|(c, _)| *c == "L048"));
}
