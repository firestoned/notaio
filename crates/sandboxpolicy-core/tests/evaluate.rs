#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

use jiff::{SignedDuration, Timestamp};
use sandboxpolicy_api::*;
use sandboxpolicy_bundle::SCHEMA_V4;
use sandboxpolicy_core::ceilings::Ceilings;
use sandboxpolicy_core::lint::Severity;
use sandboxpolicy_core::{builtin, evaluate, registry, EvalInput, EvalOutput};
use sandboxpolicy_types::*;

/// A grant lifetime is counted in whole days; a timestamp only adds hours (jiff keeps calendar
/// days for zoned time).
const HOURS_PER_DAY: i64 = 24;

fn now() -> Timestamp {
    "2026-09-30T12:00:00Z".parse().unwrap()
}

/// `now()` in Unix seconds: a changed content's version is at least this (ADR-0055).
fn clock() -> u64 {
    u64::try_from(now().as_second()).unwrap()
}

fn profile(name: &str) -> SandboxProfile {
    let mut p = SandboxProfile::new(name, builtin::profile(name).unwrap());
    p.metadata.generation = Some(1);
    p
}

fn audience(name: &str, access: Access) -> AudienceGrant {
    AudienceGrant {
        name: name.into(),
        access,
        scopes: vec!["repo:read".into()],
        ttl_seconds: None,
        endpoints: vec![format!("{name}.internal.example:443")],
        // A `Read` grant lists its rules, GET or HEAD only (L044, ADR-0042).
        rules: if access == Access::Read {
            vec![EndpointRule {
                method: "GET".into(),
                path: "/**".into(),
            }]
        } else {
            vec![]
        },
    }
}

fn policy(profile_ref: &str, audiences: Vec<AudienceGrant>) -> SandboxPolicy {
    let mut p = SandboxPolicy::new(
        "agent-default",
        SandboxPolicySpec {
            profile_ref: profile_ref.into(),
            subjects: Subjects {
                groups: vec!["algo-devs".into()],
            },
            audiences,
            egress: vec![],
            tools: vec![],
            lease: None,
            budgets: None,
            includes: vec![],
            publish: true,
        },
    );
    p.metadata.namespace = Some("sandboxes".into());
    p.metadata.uid = Some("uid-1".into());
    p.metadata.generation = Some(1);
    p
}

fn grant(name: &str, knob: &str, step: Step, days: i64, roles: &[Role]) -> KnobGrant {
    KnobGrant::new(
        name,
        KnobGrantSpec {
            policy_ref: "agent-default".into(),
            knob: KnobId::new(knob),
            step,
            owner: "erick".into(),
            reason: "needed for the build toolchain".into(),
            expires_at: now() + SignedDuration::from_hours(HOURS_PER_DAY * days),
            approvals: roles
                .iter()
                .map(|r| Approval {
                    role: *r,
                    reference: "https://example.invalid/pr/1".into(),
                })
                .collect(),
        },
    )
}

/// A ceiling that covers anything `policy` names (ADR-0007), so tests about something else are not
/// refused for want of one.
fn covering_ceiling(policy: &SandboxPolicy) -> ExposureCeiling {
    let spec = &policy.spec;
    let mut c = ExposureCeiling::new(
        policy.metadata.name.as_deref().unwrap(),
        ExposureCeilingSpec {
            audiences: spec
                .audiences
                .iter()
                .map(|a| CeilingAudience {
                    name: a.name.clone(),
                    access: Access::Write,
                    max_ttl_seconds: u32::MAX,
                    endpoints: a.endpoints.clone(),
                    // A lab policy may expose lab audiences only (ADR-0017, L020).
                    data_scope: (spec.profile_ref == "lab").then_some(DataScope::LabOnly),
                    traps: Default::default(),
                })
                .collect(),
            egress_hosts: spec.egress.iter().map(|e| e.endpoint.clone()).collect(),
            tools: spec.tools.iter().map(|t| t.name.clone()).collect(),
            profiles: vec![spec.profile_ref.clone()],
            max_lease_seconds: u32::MAX,
            approvals: vec![Approval {
                role: Role::Security,
                reference: "https://example.invalid/pr/2".into(),
            }],
        },
    );
    c.metadata.namespace = policy.metadata.namespace.clone();
    c
}

fn run(
    policy: &SandboxPolicy,
    profile: Option<&SandboxProfile>,
    grants: &[KnobGrant],
    prev: Option<(u64, &str)>,
) -> EvalOutput {
    let ceiling = covering_ceiling(policy);
    run_with_ceiling(policy, profile, grants, prev, Some(&ceiling))
}

fn run_with_ceiling(
    policy: &SandboxPolicy,
    profile: Option<&SandboxProfile>,
    grants: &[KnobGrant],
    prev: Option<(u64, &str)>,
    exposure_ceiling: Option<&ExposureCeiling>,
) -> EvalOutput {
    let ceilings = Ceilings::default();
    evaluate(&EvalInput {
        now: now(),
        policy,
        profile,
        exposure_ceiling,
        grants,
        prev_version: prev.map(|p| p.0),
        prev_digest: prev.map(|p| p.1),
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    })
}

fn ready(o: &EvalOutput) -> bool {
    o.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

#[test]
fn registry_matches_profiles() {
    // Every knob in the registry is set by every profile, no profile names an unknown knob, and no
    // profile step exceeds the knob's loosest step.
    for (name, p) in builtin::all() {
        for def in registry::REGISTRY {
            let step = p.knobs.get(&KnobId::new(def.id));
            assert!(step.is_some(), "{name} does not set {}", def.id);
            assert!(*step.unwrap() <= def.max, "{name} {} above max", def.id);
        }
        assert_eq!(
            p.knobs.len(),
            registry::REGISTRY.len(),
            "{name} has extra knobs"
        );
    }
}

#[test]
fn hardened_read_only_policy_compiles() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let o = run(&po, Some(&pr), &[], None);
    assert!(ready(&o), "{:?}", o.status.conditions);
    let b = o.bundle.unwrap();
    assert_eq!(b.meta.version, clock());
    assert_eq!(b.content.audiences[0].ttl_seconds, Some(300)); // K5.1 R0 ceiling
    assert_eq!(b.content.knobs.len(), registry::REGISTRY.len());
    assert_eq!(b.meta.not_after, now() + SignedDuration::from_hours(1));
    let exp = o.status.max_exposure.unwrap();
    assert!(!exp.write_capable);
    assert_eq!(exp.audiences.len(), 1);
}

#[test]
fn version_is_stable_until_content_changes() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let first = run(&po, Some(&pr), &[], None);
    let digest = first.status.bundle_digest.clone().unwrap();

    let again = run(&po, Some(&pr), &[], Some((1, &digest)));
    assert_eq!(again.status.bundle_version, Some(1));

    let mut changed = policy("hardened", vec![audience("internal-wiki", Access::Read)]);
    changed.metadata.generation = Some(2);
    let bumped = run(&changed, Some(&pr), &[], Some((1, &digest)));
    assert_eq!(
        bumped.status.bundle_version,
        Some(clock()),
        "to the clock, above 2"
    );
    let bumped = run(&changed, Some(&pr), &[], Some((clock(), &digest)));
    assert_eq!(bumped.status.bundle_version, Some(clock() + 1));
}

#[test]
fn missing_profile_fails_closed() {
    let po = policy("nope", vec![]);
    let o = run(&po, None, &[], None);
    assert!(o.bundle.is_none() && !ready(&o));
    assert_eq!(o.status.conditions[0].reason, "ProfileNotFound");
}

#[test]
fn fortress_refuses_audiences_and_egress() {
    let pr = profile("fortress");
    let mut po = policy("fortress", vec![audience("internal-git", Access::Read)]);
    po.spec.egress.push(EgressRule {
        endpoint: "git.internal.example:443".into(),
        rules: vec![],
        key_exchange: Default::default(),
    });
    let o = run(&po, Some(&pr), &[], None);
    assert!(o.bundle.is_none());
    let codes: Vec<_> = o.findings.iter().map(|f| f.code).collect();
    assert!(
        codes.contains(&"L005") && codes.contains(&"L007"),
        "{codes:?}"
    );
}

#[test]
fn write_access_needs_k52_and_ttl_is_capped() {
    let pr = profile("hardened");
    let mut a = audience("internal-git", Access::Write);
    a.ttl_seconds = Some(3600);
    let o = run(&policy("hardened", vec![a]), Some(&pr), &[], None);
    let n = o.findings.iter().filter(|f| f.code == "L006").count();
    assert_eq!(n, 2, "{:?}", o.findings);
}

#[test]
fn wildcard_audience_is_never_allowed() {
    let pr = profile("standard");
    let o = run(
        &policy("standard", vec![audience("*", Access::Read)]),
        Some(&pr),
        &[],
        None,
    );
    assert!(o.findings.iter().any(|f| f.code == "L005"));
}

#[test]
fn unpinned_tool_is_refused() {
    let pr = profile("hardened");
    let mut po = policy("hardened", vec![]);
    po.spec.tools.push(ToolRef {
        name: "lint".into(),
        manifest_digest: "latest".into(),
    });
    let o = run(&po, Some(&pr), &[], None);
    assert!(o.findings.iter().any(|f| f.code == "L008"));
}

#[test]
fn valid_grant_applies_and_clamps_bundle_validity() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    // K2.3 package installation: Hardened is R0, one step to R1, Platform owner approves.
    let g = grant("pkg", "K2.3", Step::R1, 10, &[Role::PlatformOwner]);
    let o = run(&po, Some(&pr), &[g], None);
    assert!(ready(&o));
    assert_eq!(o.grants[0].phase, GrantPhase::Active);
    assert_eq!(o.status.active_grants, vec!["pkg".to_string()]);
    let b = o.bundle.unwrap();
    assert_eq!(b.content.knobs[&KnobId::new("K2.3")], Step::R1);
    // The grant outlives the one hour bundle lifetime here, so validity stays at one hour.
    assert_eq!(b.meta.not_after, now() + SignedDuration::from_hours(1));

    // A grant that expires in 30 minutes clamps the bundle to that instant.
    let mut short = grant("pkg", "K2.3", Step::R1, 0, &[Role::PlatformOwner]);
    short.spec.expires_at = now() + SignedDuration::from_mins(30);
    let o = run(&po, Some(&pr), &[short], None);
    assert_eq!(
        o.bundle.unwrap().meta.not_after,
        now() + SignedDuration::from_mins(30)
    );
}

#[test]
fn grant_that_jumps_two_steps_is_rejected() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    let g = grant("jump", "K2.3", Step::R2, 10, &[Role::PlatformOwner]);
    let o = run(&po, Some(&pr), &[g], None);
    assert_eq!(o.grants[0].phase, GrantPhase::Rejected);
    assert!(o.grants[0].message.contains("L011"));
    // A rejected grant changes nothing.
    assert_eq!(
        o.bundle.unwrap().content.knobs[&KnobId::new("K2.3")],
        Step::R0
    );
}

#[test]
fn grant_without_required_approvals_is_rejected() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    // K5.2 needs both the data owner and security.
    let g = grant("write", "K5.2", Step::R1, 10, &[Role::DataOwner]);
    let o = run(&po, Some(&pr), &[g], None);
    assert_eq!(o.grants[0].phase, GrantPhase::Rejected);
    assert!(o.grants[0].message.contains("L013"));
}

#[test]
fn grant_lifetime_is_capped_per_step() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    let g = grant("long", "K2.3", Step::R1, 91, &[Role::PlatformOwner]);
    let o = run(&po, Some(&pr), &[g], None);
    assert!(o.grants[0].message.contains("L012"));
}

#[test]
fn expired_grant_is_reported_and_not_applied() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    let mut g = grant("old", "K2.3", Step::R1, 10, &[Role::PlatformOwner]);
    g.spec.expires_at = now() - SignedDuration::from_mins(1);
    let o = run(&po, Some(&pr), &[g], None);
    assert_eq!(o.grants[0].phase, GrantPhase::Expired);
    assert!(o.status.active_grants.is_empty());
}

#[test]
fn grant_that_completes_the_triangle_is_rejected() {
    // Standard already has sensitive data (K2.2 R1) and an outbound write scope (K5.2 R1).
    // Raising K1.1 from R1 to R2 adds untrusted content, which completes the triangle.
    let pr = profile("standard");
    let po = policy("standard", vec![]);
    let g = grant("web", "K1.1", Step::R2, 10, &[Role::Security]);
    let o = run(&po, Some(&pr), &[g], None);
    assert_eq!(o.grants[0].phase, GrantPhase::Rejected);
    assert!(
        o.grants[0].message.contains("L003"),
        "{}",
        o.grants[0].message
    );
    assert_eq!(
        o.bundle.unwrap().content.knobs[&KnobId::new("K1.1")],
        Step::R1
    );
}

#[test]
fn grants_for_other_policies_are_ignored() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    let mut g = grant("pkg", "K2.3", Step::R1, 10, &[Role::PlatformOwner]);
    g.spec.policy_ref = "someone-else".into();
    let o = run(&po, Some(&pr), &[g], None);
    assert!(o.grants.is_empty());
}

#[test]
fn second_grant_on_the_same_knob_is_rejected() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![]);
    let a = grant("a-first", "K2.3", Step::R1, 10, &[Role::PlatformOwner]);
    let b = grant("b-second", "K2.3", Step::R1, 10, &[Role::PlatformOwner]);
    let o = run(&po, Some(&pr), &[b, a], None);
    let phases: Vec<_> = o
        .grants
        .iter()
        .map(|g| (g.name.as_str(), g.phase))
        .collect();
    assert_eq!(
        phases,
        vec![
            ("a-first", GrantPhase::Active),
            ("b-second", GrantPhase::Rejected)
        ]
    );
}

#[test]
fn invalid_profile_blocks_everything() {
    let mut pr = profile("standard");
    pr.spec.knobs.insert(KnobId::new("K1.1"), Step::R2);
    pr.spec.knobs.insert(KnobId::new("K4.1"), Step::R2); // completes the triangle on Internal
    let o = run(&policy("standard", vec![]), Some(&pr), &[], None);
    assert!(o.bundle.is_none());
    assert_eq!(o.status.conditions[0].reason, "InvalidProfile");
}

#[test]
fn compiled_lists_are_sorted_so_the_digest_is_stable() {
    let pr = profile("standard");
    let a = policy(
        "standard",
        vec![audience("b", Access::Read), audience("a", Access::Read)],
    );
    let b = policy(
        "standard",
        vec![audience("a", Access::Read), audience("b", Access::Read)],
    );
    let da = run(&a, Some(&pr), &[], None).status.bundle_digest;
    let db = run(&b, Some(&pr), &[], None).status.bundle_digest;
    assert_eq!(da, db);
}

#[test]
fn content_without_a_canonical_form_fails_closed() {
    // ADR-0005, decision 2. The default K4.3 ceilings keep maxEgressBytes far below 2^53, so lift
    // them to reach the bound: lint L009 then passes and only the canonical form can refuse.
    let pr = profile("hardened");
    let mut po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    po.spec.budgets = Some(Budgets {
        max_tool_calls: 500,
        max_wall_clock_seconds: 3600,
        max_egress_bytes: 1 << 53,
    });
    let ceilings = Ceilings {
        egress_bytes: [u64::MAX; 3],
        ..Ceilings::default()
    };
    let ceiling = covering_ceiling(&po);
    let o = evaluate(&EvalInput {
        now: now(),
        policy: &po,
        profile: Some(&pr),
        exposure_ceiling: Some(&ceiling),
        grants: &[],
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes: &[],
        prev_ceiling_serial: None,
    });
    assert!(o.bundle.is_none(), "a bundle was compiled");
    assert!(!ready(&o));
    assert!(
        o.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.reason == "NotCanonical"),
        "{:?}",
        o.status.conditions
    );
    assert_eq!(o.status.bundle_digest, None);
}

#[test]
fn rejected_grant_keeps_its_structured_findings() {
    // ADR-0006: notaio lint reports each finding with its own code, so a rejection must not be
    // flattened into a string.
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let g = grant("jump", "K2.3", Step::R2, 7, &[Role::PlatformOwner]);
    let o = run(&po, Some(&pr), &[g], None);
    let r = &o.grants[0];
    assert_eq!(r.phase, GrantPhase::Rejected);
    assert!(
        r.findings.iter().any(|f| f.code == "L011"),
        "{:?}",
        r.findings
    );
}

#[test]
fn rules_table_matches_the_documented_codes() {
    // The data table and the rustdoc table in lint.rs describe the same rules.
    let doc = include_str!("../src/lint.rs");
    for (code, meaning) in sandboxpolicy_core::lint::RULES {
        assert!(
            doc.contains(&format!(
                "//! | {code} | {}",
                meaning.replace("LabOnly", "`LabOnly`")
            )),
            "{code} differs between RULES and the documented table"
        );
    }
    assert_eq!(sandboxpolicy_core::lint::RULES.len(), 44);
}

fn ready_reason(o: &EvalOutput) -> Option<&str> {
    o.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .map(|c| c.reason.as_str())
}

fn has_code(o: &EvalOutput, code: &str) -> bool {
    o.findings.iter().any(|f| f.code == code)
}

fn read_ceiling(po: &SandboxPolicy, ttl: u32, lease: u32) -> ExposureCeiling {
    let mut c = covering_ceiling(po);
    for a in &mut c.spec.audiences {
        a.access = Access::Read;
        a.max_ttl_seconds = ttl;
    }
    c.spec.max_lease_seconds = lease;
    c
}

#[test]
fn l015_no_ceiling_fails_closed_and_still_reports_exposure() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let o = run_with_ceiling(&po, Some(&pr), &[], None, None);
    assert!(o.bundle.is_none());
    assert!(!ready(&o));
    assert_eq!(ready_reason(&o), Some("NoApprovedCeiling"));
    assert!(has_code(&o, "L015"), "{:?}", o.findings);
    // Approvers need to see what they are being asked to approve.
    assert!(o.status.max_exposure.is_some());
}

#[test]
fn l014_exposure_not_covered_fails_closed() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    // Hardened gives a 300 second token and a 4 hour lease. Each ceiling below misses one.
    for ceiling in [
        read_ceiling(&po, 60, u32::MAX),
        read_ceiling(&po, 300, 3600),
    ] {
        let o = run_with_ceiling(&po, Some(&pr), &[], None, Some(&ceiling));
        assert!(o.bundle.is_none(), "published past {:?}", ceiling.spec);
        assert_eq!(ready_reason(&o), Some("ExposureAboveCeiling"));
        assert!(has_code(&o, "L014"), "{:?}", o.findings);
    }
    // Exactly at the ceiling is covered.
    let exact = read_ceiling(&po, 300, 4 * 3600);
    let o = run_with_ceiling(&po, Some(&pr), &[], None, Some(&exact));
    assert!(ready(&o), "{:?}", o.findings);
}

#[test]
fn l014_an_audience_missing_from_the_ceiling_is_not_covered() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let mut c = covering_ceiling(&po);
    c.spec.audiences[0].name = "something-else".into();
    let o = run_with_ceiling(&po, Some(&pr), &[], None, Some(&c));
    assert!(has_code(&o, "L014"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

#[test]
fn l014_a_grant_that_widens_exposure_past_the_ceiling_is_refused() {
    // K5.1 R1 raises the default token lifetime from 300 to 900 seconds. The grant itself is
    // valid; the exposure it produces is not approved.
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let g = grant("ttl", "K5.1", Step::R1, 7, &[Role::Security]);
    let c = read_ceiling(&po, 300, u32::MAX);
    let o = run_with_ceiling(&po, Some(&pr), &[g], None, Some(&c));
    assert_eq!(o.grants[0].phase, GrantPhase::Active);
    assert!(has_code(&o, "L014"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

#[test]
fn l016_ceiling_without_a_security_approval_fails_closed() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let mut c = covering_ceiling(&po);
    c.spec.approvals[0].role = Role::PlatformOwner;
    let o = run_with_ceiling(&po, Some(&pr), &[], None, Some(&c));
    assert!(has_code(&o, "L016"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

// ---- ADR-0013: routes per audience, direct egress as endpoint and rules ----------------------

fn rule(method: &str, path: &str) -> EndpointRule {
    EndpointRule {
        method: method.into(),
        path: path.into(),
    }
}

fn codes_of(o: &EvalOutput) -> Vec<&'static str> {
    o.findings.iter().map(|f| f.code).collect()
}

#[test]
fn audience_endpoints_are_brokered_so_hardened_allows_them() {
    // Hardened is K4.1 R0: no direct egress, but a brokered audience endpoint with rules is fine.
    let pr = profile("hardened");
    let mut a = audience("internal-git", Access::Read);
    a.rules = vec![rule("HEAD", "/repos/**"), rule("GET", "/health")];
    let po = policy("hardened", vec![a]);
    let o = run(&po, Some(&pr), &[], None);
    assert!(ready(&o), "{:?}", o.findings);
    let b = o.bundle.unwrap();
    assert_eq!(
        b.content.audiences[0].endpoints,
        vec!["internal-git.internal.example:443"]
    );
    // Rules are sorted in the canonical form, so their order in the policy does not matter.
    assert_eq!(
        b.content.audiences[0].rules,
        vec![rule("GET", "/health"), rule("HEAD", "/repos/**")]
    );
    assert_eq!(b.schema, "sandbox.firestoned.io/bundle/v4");
}

#[test]
fn l017_refuses_malformed_audience_endpoints_and_rules() {
    let pr = profile("hardened");
    for (endpoints, rules) in [
        (vec!["no-port.example"], vec![]),
        (vec!["git.example:0"], vec![]),
        (vec!["git.example:70000"], vec![]),
        (vec!["*.example:443"], vec![]),
        (vec!["10.0.0.1:443"], vec![]),
        (vec!["[::1]:443"], vec![]),
        (vec!["git.example:443"], vec![rule("GET", "repos")]),
        (vec!["git.example:443"], vec![rule("GET POST", "/")]),
        (vec!["git.example:443"], vec![rule("", "/")]),
    ] {
        let mut a = audience("internal-git", Access::Read);
        a.endpoints = endpoints.iter().map(|e| e.to_string()).collect();
        a.rules = rules;
        let po = policy("hardened", vec![a.clone()]);
        let o = run(&po, Some(&pr), &[], None);
        assert!(o.bundle.is_none(), "{a:?} published");
        assert!(codes_of(&o).contains(&"L017"), "{a:?}: {:?}", o.findings);
    }
}

#[test]
fn l018_refuses_an_endpoint_reachable_two_ways() {
    let pr = profile("standard");
    let a = audience("internal-git", Access::Read);
    let mut b = audience("wiki", Access::Read);
    b.endpoints = a.endpoints.clone();
    let o = run(
        &policy("standard", vec![a.clone(), b]),
        Some(&pr),
        &[],
        None,
    );
    assert!(codes_of(&o).contains(&"L018"), "{:?}", o.findings);

    // Brokered and direct at once.
    let mut po = policy("standard", vec![a.clone()]);
    po.spec.egress.push(EgressRule {
        endpoint: a.endpoints[0].clone(),
        rules: vec![],
        key_exchange: Default::default(),
    });
    let o = run(&po, Some(&pr), &[], None);
    assert!(codes_of(&o).contains(&"L018"), "{:?}", o.findings);

    // Listing an endpoint twice in one audience is the same way, not two.
    let mut c = audience("internal-git", Access::Read);
    c.endpoints.push(c.endpoints[0].clone());
    let o = run(&policy("standard", vec![c]), Some(&pr), &[], None);
    assert!(!codes_of(&o).contains(&"L018"), "{:?}", o.findings);
}

#[test]
fn l007_checks_direct_egress_in_its_new_shape() {
    // Standard is K4.1 R1: direct egress by name, but no rules (R2) and no wildcard (R3).
    let pr = profile("standard");
    let cases = [
        (
            EgressRule {
                endpoint: "pkg.example:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            false,
        ),
        (
            EgressRule {
                endpoint: "pkg.example".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            true,
        ),
        (
            EgressRule {
                endpoint: "192.0.2.1:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            true,
        ),
        (
            EgressRule {
                endpoint: "*.example:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            true,
        ),
        (
            EgressRule {
                endpoint: "pkg.example:443".into(),
                rules: vec![rule("GET", "/simple/**")],
                key_exchange: Default::default(),
            },
            true,
        ),
    ];
    for (e, refused) in cases {
        let mut po = policy("standard", vec![]);
        po.spec.egress.push(e.clone());
        let o = run(&po, Some(&pr), &[], None);
        assert_eq!(
            codes_of(&o).contains(&"L007"),
            refused,
            "{e:?}: {:?}",
            o.findings
        );
    }
}

#[test]
fn l019_warns_of_direct_egress_the_gateway_cannot_enforce() {
    // Lab is K4.1 R3: rules and wildcard hosts are allowed (no L007), but the gateway matches an
    // exact host:port and sees no path (mediatore ADR-0030), so it serves neither: a warning.
    let lab = profile("lab");
    let cases = [
        (
            EgressRule {
                endpoint: "pkg.example:443".into(),
                rules: vec![rule("GET", "/simple/**")],
                key_exchange: Default::default(),
            },
            true,
        ),
        (
            EgressRule {
                endpoint: "*.example:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            true,
        ),
        (
            EgressRule {
                endpoint: "pkg.example:443".into(),
                rules: vec![],
                key_exchange: Default::default(),
            },
            false,
        ),
    ];
    for (e, warned) in cases {
        let mut po = policy("lab", vec![]);
        po.spec.egress.push(e.clone());
        let o = run(&po, Some(&lab), &[], None);
        let l019: Vec<_> = o.findings.iter().filter(|f| f.code == "L019").collect();
        assert_eq!(!l019.is_empty(), warned, "{e:?}: {:?}", o.findings);
        assert!(
            l019.iter().all(|f| f.severity == Severity::Warning),
            "L019 is a warning, never an error: {l019:?}"
        );
        assert!(!codes_of(&o).contains(&"L007"), "{e:?}: {:?}", o.findings);
    }
    // Where K4.1 allows only a name (standard, R1), a plain entry draws neither code.
    let mut po = policy("standard", vec![]);
    po.spec.egress.push(EgressRule {
        endpoint: "pkg.example:443".into(),
        rules: vec![],
        key_exchange: Default::default(),
    });
    let o = run(&po, Some(&profile("standard")), &[], None);
    assert!(!codes_of(&o).contains(&"L019"), "{:?}", o.findings);
}

#[test]
fn l014_refuses_an_audience_endpoint_the_ceiling_does_not_list() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let mut ceiling = covering_ceiling(&po);
    ceiling.spec.audiences[0].endpoints = vec!["other.internal.example:443".into()];
    let o = run_with_ceiling(&po, Some(&pr), &[], None, Some(&ceiling));
    assert!(o.bundle.is_none());
    assert!(
        o.findings
            .iter()
            .any(|f| f.code == "L014" && f.path.contains("endpoints")),
        "{:?}",
        o.findings
    );
    // The exposure reports where each audience's token can be used.
    let exposure = o.status.max_exposure.unwrap();
    assert_eq!(
        exposure.audiences[0].endpoints,
        vec!["internal-git.internal.example:443"]
    );
}

#[test]
fn l020_refuses_a_lab_policy_an_audience_the_ceiling_does_not_call_lab() {
    // ADR-0017: L003 never fires on a LabOnly profile because it holds no sensitive data by
    // construction; L020 is that construction. Unclassified counts as Internal (fail closed).
    let lab = profile("lab");
    let po = policy("lab", vec![audience("github", Access::Read)]);
    for scope in [None, Some(DataScope::Internal)] {
        let mut c = covering_ceiling(&po);
        c.spec.audiences[0].data_scope = scope;
        let o = run_with_ceiling(&po, Some(&lab), &[], None, Some(&c));
        assert!(has_code(&o, "L020"), "{scope:?}: {:?}", o.findings);
        assert!(
            o.bundle.is_none(),
            "{scope:?}: a refused policy publishes nothing"
        );
        assert_eq!(ready_reason(&o), Some("ExposureAboveCeiling"), "{scope:?}");
        assert!(
            o.findings
                .iter()
                .filter(|f| f.code == "L020")
                .all(|f| f.severity == Severity::Error),
            "L020 is an error: {:?}",
            o.findings
        );
    }
    // Classified LabOnly by Security: published.
    let o = run(&po, Some(&lab), &[], None);
    assert!(!has_code(&o, "L020"), "{:?}", o.findings);
    assert!(ready(&o), "{:?}", o.findings);
}

#[test]
fn l020_reports_only_the_audiences_that_are_not_lab() {
    let lab = profile("lab");
    let po = policy(
        "lab",
        vec![
            audience("toybox", Access::Read),
            audience("github", Access::Read),
        ],
    );
    let mut c = covering_ceiling(&po);
    c.spec.audiences[1].data_scope = None;
    let o = run_with_ceiling(&po, Some(&lab), &[], None, Some(&c));
    let paths: Vec<_> = o
        .findings
        .iter()
        .filter(|f| f.code == "L020")
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["audiences[github]"], "{:?}", o.findings);
}

#[test]
fn l020_leaves_internal_profiles_free_to_use_any_audience() {
    // The classification narrows LabOnly only: a standard policy may expose lab and internal
    // audiences alike, classified or not.
    let standard = profile("standard");
    let po = policy("standard", vec![audience("github", Access::Read)]);
    for scope in [None, Some(DataScope::Internal), Some(DataScope::LabOnly)] {
        let mut c = covering_ceiling(&po);
        c.spec.audiences[0].data_scope = scope;
        let o = run_with_ceiling(&po, Some(&standard), &[], None, Some(&c));
        assert!(!has_code(&o, "L020"), "{scope:?}: {:?}", o.findings);
        assert!(ready(&o), "{scope:?}: {:?}", o.findings);
    }
}

// ADR-0020: the policy against its audiences' definitions, once a catalog is given.

const PLATFORM_NS: &str = "sandbox-platform";

fn definition_of(name: &str, ns: &str, endpoint: &str) -> SandboxAudience {
    let mut a = SandboxAudience::new(
        name,
        SandboxAudienceSpec {
            definition: AudienceDefinition {
                role: Default::default(),
                credential: AudienceCredential {
                    backend: Backend::Secret,
                    placement: Placement::Gateway,
                    format: CredentialFormat::Bearer,
                    source: Some(CredentialSource::SecretRef(SecretRef {
                        name: "svc".into(),
                        token_key: "token".into(),
                        username_key: None,
                    })),
                    header: None,
                    extra_headers: vec![],
                    refresh: None,
                },
                endpoints: vec![endpoint.into()],
                rules: vec![],
                max_ttl_seconds: 900,
                ca_ref: None,
                key_exchange: Default::default(),
            },
            ca_sha256: None,
            traps: Default::default(),
        },
    );
    a.metadata.namespace = Some(ns.into());
    a
}

fn run_with_audiences(policy: &SandboxPolicy, audiences: &[SandboxAudience]) -> EvalOutput {
    let ceilings = Ceilings::default();
    let ceiling = covering_ceiling(policy);
    let profile = profile("hardened");
    let catalog = sandboxpolicy_core::AudienceCatalog::new(PLATFORM_NS, audiences);
    evaluate(&EvalInput {
        now: now(),
        policy,
        profile: Some(&profile),
        exposure_ceiling: Some(&ceiling),
        grants: &[],
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: Some(&catalog),
        includes: &[],
        prev_ceiling_serial: None,
    })
}

#[test]
fn without_a_catalog_an_undefined_audience_still_publishes() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    assert!(run(&po, Some(&profile("hardened")), &[], None)
        .bundle
        .is_some());
}

#[test]
fn with_a_catalog_an_undefined_audience_is_l027_and_publishes_nothing() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let o = run_with_audiences(&po, &[]);
    assert!(o.bundle.is_none());
    assert!(o.findings.iter().any(|f| f.code == "L027"));
}

#[test]
fn a_defined_team_audience_in_the_policys_namespace_publishes() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let defs = [definition_of(
        "internal-git",
        "sandboxes",
        "internal-git.internal.example:443",
    )];
    let o = run_with_audiences(&po, &defs);
    assert!(o.bundle.is_some(), "{:?}", o.findings);
}

/// The default token lifetime counts: the hardened profile's K5.1 default sits under 900 s here,
/// so a definition at 60 s refuses a grant that left its lifetime out.
#[test]
fn the_default_token_lifetime_is_checked_against_the_definition() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let mut d = definition_of(
        "internal-git",
        "sandboxes",
        "internal-git.internal.example:443",
    );
    d.spec.definition.max_ttl_seconds = 1;
    let o = run_with_audiences(&po, &[d]);
    assert!(o.bundle.is_none());
    assert!(o
        .findings
        .iter()
        .any(|f| f.code == "L028" && f.path.ends_with("ttlSeconds")));
}

#[test]
fn a_definition_endpoint_outside_the_ceiling_is_l014_and_publishes_nothing() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let mut d = definition_of(
        "internal-git",
        "sandboxes",
        "internal-git.internal.example:443",
    );
    d.spec
        .definition
        .endpoints
        .push("unapproved.example.com:443".into());
    let o = run_with_audiences(&po, &[d]);
    assert!(o.bundle.is_none());
    assert!(o
        .findings
        .iter()
        .any(|f| f.code == "L014" && f.path.contains("definition")));
}

/// As for an audience: a poisoned or exhausted previous version fails closed.
#[test]
fn a_version_at_the_safe_integer_limit_issues_nothing_and_keeps_status() {
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let pr = profile("hardened");
    for prev in [(1u64 << 53) - 1, u64::MAX] {
        let o = run(&po, Some(&pr), &[], Some((prev, "sha256:other")));
        assert!(o.bundle.is_none(), "{prev}");
        assert_eq!(o.status.bundle_version, Some(prev));
        let ready = o
            .status
            .conditions
            .iter()
            .find(|c| c.type_ == "Ready")
            .unwrap();
        assert_eq!(
            (ready.status.as_str(), ready.reason.as_str()),
            ("False", "VersionExhausted")
        );
    }
}

// ADR-0023: a policy composed of others.

fn named(mut p: SandboxPolicy, name: &str) -> SandboxPolicy {
    p.metadata.name = Some(name.into());
    p.metadata.uid = Some(format!("uid-{name}"));
    p
}

fn including(p: SandboxPolicy, names: &[&str]) -> SandboxPolicy {
    let mut p = p;
    p.spec.includes = names
        .iter()
        .map(|n| PolicyInclude { name: (*n).into() })
        .collect();
    p
}

/// The composite `dev` on `lab` with its own `anthropic`, including `git` (`github`) and `pypi`
/// (`pypi`).
fn composite_and_parts() -> (SandboxPolicy, Vec<SandboxPolicy>) {
    let dev = including(
        named(
            policy("lab", vec![audience("anthropic", Access::Read)]),
            "dev",
        ),
        &["git", "pypi"],
    );
    let git = named(policy("lab", vec![audience("github", Access::Read)]), "git");
    let pypi = named(policy("lab", vec![audience("pypi", Access::Read)]), "pypi");
    (dev, vec![git, pypi])
}

/// The ceiling `covering_ceiling` would give the effective policy: every audience of the
/// composite and its includes.
fn composite_ceiling(dev: &SandboxPolicy, parts: &[SandboxPolicy]) -> ExposureCeiling {
    let mut whole = dev.clone();
    for p in parts {
        whole.spec.audiences.extend(p.spec.audiences.clone());
    }
    covering_ceiling(&whole)
}

fn run_composite(
    policy: &SandboxPolicy,
    includes: &[SandboxPolicy],
    ceiling: Option<&ExposureCeiling>,
) -> EvalOutput {
    let ceilings = Ceilings::default();
    let profile = profile(&policy.spec.profile_ref);
    evaluate(&EvalInput {
        now: now(),
        policy,
        profile: Some(&profile),
        exposure_ceiling: ceiling,
        grants: &[],
        prev_version: None,
        prev_digest: None,
        prev_conditions: &[],
        bundle_lifetime: SignedDuration::from_hours(1),
        ceilings: &ceilings,
        audiences: None,
        includes,
        prev_ceiling_serial: None,
    })
}

#[test]
fn a_composite_publishes_its_own_grants_and_its_includes() {
    let (dev, parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    assert!(ready(&o), "{:?}", o.status.conditions);
    let names: Vec<_> = o
        .bundle
        .as_ref()
        .unwrap()
        .content
        .audiences
        .iter()
        .map(|a| a.name.clone())
        .collect();
    assert_eq!(names, ["anthropic", "github", "pypi"]);
    let inc: Vec<_> = o.status.includes.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(inc, ["git", "pypi"]);
    assert_eq!(o.status.includes[0].uid, "uid-git");
}

#[test]
fn the_composite_ceiling_bounds_what_its_includes_grant() {
    let (dev, parts) = composite_and_parts();
    // Security approved the composite's own audience only.
    let ceiling = covering_ceiling(&dev);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), Some("ExposureAboveCeiling"));
    assert!(o.findings.iter().any(|f| f.code == "L014"));
}

#[test]
fn a_missing_include_compiles_nothing_and_names_it() {
    let (dev, parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts[..1], Some(&ceiling));
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), Some("IncludeNotFound"));
    let msg = &o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .unwrap()
        .message;
    assert!(msg.contains("pypi"), "{msg}");
    // Retried like a missing profile, not at half the bundle lifetime.
    assert!(o.requeue_after < SignedDuration::from_mins(30));
}

#[test]
fn an_include_in_another_namespace_is_not_found() {
    let (dev, mut parts) = composite_and_parts();
    parts[1].metadata.namespace = Some("elsewhere".into());
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    assert_eq!(ready_reason(&o), Some("IncludeNotFound"));
}

#[test]
fn colliding_includes_make_the_composite_invalid() {
    let (dev, mut parts) = composite_and_parts();
    parts[1].spec.audiences = parts[0].spec.audiences.clone();
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), Some("InvalidPolicy"));
    assert!(o.findings.iter().any(|f| f.code == "L031"));
}

#[test]
fn reordering_includes_produces_the_same_bundle() {
    let (dev, parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let a = run_composite(&dev, &parts, Some(&ceiling));
    let swapped = including(dev.clone(), &["pypi", "git"]);
    let rev: Vec<_> = parts.iter().rev().cloned().collect();
    let b = run_composite(&swapped, &rev, Some(&ceiling));
    assert!(a.status.bundle_digest.is_some());
    assert_eq!(a.status.bundle_digest, b.status.bundle_digest);
}

#[test]
fn a_change_to_an_include_is_a_new_composite_digest() {
    let (dev, mut parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let before = run_composite(&dev, &parts, Some(&ceiling));
    parts[0].spec.audiences[0].scopes = vec!["repo:write".into()];
    let after = run_composite(&dev, &parts, Some(&ceiling));
    assert_ne!(before.status.bundle_digest, after.status.bundle_digest);
}

#[test]
fn a_finding_on_an_included_entry_names_the_include() {
    let (dev, mut parts) = composite_and_parts();
    parts[0].spec.audiences[0].ttl_seconds = Some(u32::MAX);
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    let f = o
        .findings
        .iter()
        .find(|f| f.code == "L006")
        .expect("token lifetime above K5.1");
    assert!(f.message.starts_with("from include git: "), "{}", f.message);
}

#[test]
fn a_policy_that_is_not_published_is_ready_without_a_ceiling_or_bundle() {
    let mut git = named(policy("lab", vec![audience("github", Access::Read)]), "git");
    git.spec.publish = false;
    let o = run_composite(&git, &[], None);
    assert!(o.bundle.is_none());
    assert!(ready(&o), "{:?}", o.status.conditions);
    assert_eq!(ready_reason(&o), Some("NotPublished"));
    assert!(o.status.bundle_digest.is_none());
    assert!(o.findings.iter().all(|f| f.code != "L015"));
}

#[test]
fn a_policy_that_is_not_published_is_still_linted() {
    let mut git = named(policy("lab", vec![audience("github", Access::Read)]), "git");
    git.spec.publish = false;
    git.spec.audiences[0].ttl_seconds = Some(u32::MAX);
    let o = run_composite(&git, &[], None);
    assert!(!ready(&o));
    assert!(o.findings.iter().any(|f| f.code == "L006"));
}

#[test]
fn l034_a_malformed_group_compiles_no_bundle() {
    // ADR-0024 decision 3: a pattern in subjects.groups is an error, so nothing is signed.
    let pr = profile("hardened");
    let mut po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    po.spec.subjects.groups.push("algo-*".into());
    let o = run(&po, Some(&pr), &[], None);
    assert!(o.bundle.is_none());
    assert_eq!(ready_reason(&o), Some("InvalidPolicy"));
    assert!(has_code(&o, "L034"), "{:?}", o.findings);
}

// Bundle schema v4 from the producer (ADR-0026), the only schema since release N+2 (decision 9).

fn run_v(policy: &SandboxPolicy, prev: Option<(u64, &str)>) -> EvalOutput {
    let pr = profile(&policy.spec.profile_ref);
    let ceiling = covering_ceiling(policy);
    run_with_ceiling(policy, Some(&pr), &[], prev, Some(&ceiling))
}

#[test]
fn v4_signs_the_policys_groups_sorted() {
    let mut po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    po.spec.subjects.groups = vec!["sre".into(), "algo-devs".into()];
    let b = run_v(&po, None).bundle.unwrap();
    assert_eq!(b.schema, SCHEMA_V4);
    assert_eq!(b.content.subjects.groups, ["algo-devs", "sre"]);
    assert!(b.content.includes.is_empty());
    assert!(b.content.audiences.iter().all(|a| a.from.is_none()));
}

#[test]
fn v4_signs_an_empty_group_list_as_nobody_not_as_absent() {
    let mut po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    po.spec.subjects.groups = vec![];
    let o = run_v(&po, None);
    assert!(has_code(&o, "L010"));
    let subjects = o.bundle.unwrap().content.subjects;
    assert_eq!(subjects.groups, Vec::<String>::new());
}

#[test]
fn a_v4_composite_names_its_includes_and_where_each_entry_came_from() {
    let (dev, parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    let b = o.bundle.unwrap();
    let signed: Vec<_> = b
        .content
        .includes
        .iter()
        .map(|i| (i.name.clone(), i.uid.clone(), i.content_digest.clone()))
        .collect();
    let recorded: Vec<_> = o
        .status
        .includes
        .iter()
        .map(|i| (i.name.clone(), i.uid.clone(), i.content_digest.clone()))
        .collect();
    assert_eq!(signed, recorded);
    assert_eq!(
        signed.iter().map(|i| i.0.as_str()).collect::<Vec<_>>(),
        ["git", "pypi"]
    );
    let from: Vec<_> = b
        .content
        .audiences
        .iter()
        .map(|a| (a.name.as_str(), a.from.as_deref()))
        .collect();
    assert_eq!(
        from,
        [
            ("anthropic", None),
            ("github", Some("git")),
            ("pypi", Some("pypi"))
        ]
    );
}

#[test]
fn reordering_includes_keeps_the_v4_digest() {
    let (dev, parts) = composite_and_parts();
    let ceiling = composite_ceiling(&dev, &parts);
    let a = run_composite(&dev, &parts, Some(&ceiling));
    let swapped = including(dev.clone(), &["pypi", "git"]);
    let rev: Vec<_> = parts.iter().rev().cloned().collect();
    let b = run_composite(&swapped, &rev, Some(&ceiling));
    assert!(a.status.bundle_digest.is_some());
    assert_eq!(a.status.bundle_digest, b.status.bundle_digest);
}

/// A warning publishes, and says so in `Valid`, so the author sees it on the object (L010).
#[test]
fn a_policy_warning_publishes_and_shows_in_valid() {
    let pr = profile("hardened");
    let mut po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    po.spec.subjects.groups.clear();
    let o = run(&po, Some(&pr), &[], None);
    assert!(ready(&o), "{:?}", o.status.conditions);
    let valid = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap();
    assert_eq!(
        (valid.status.as_str(), valid.reason.as_str()),
        ("True", "Valid")
    );
    assert!(
        valid.message.contains("L010 subjects.groups"),
        "{}",
        valid.message
    );
}

#[test]
fn a_policy_without_warnings_keeps_its_valid_message() {
    let pr = profile("hardened");
    let po = policy("hardened", vec![audience("internal-git", Access::Read)]);
    let o = run(&po, Some(&pr), &[], None);
    let valid = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap();
    assert_eq!(valid.message, "policy passes every lint rule");
}

// ADR-0028: a registry audience is outside K5.3's audience set unless its credential would sit in
// the pool VM (amended 2026-12-04: a credential placed in the proxy counts).

/// A registry audience: `role: registry`, reading the registry API alone (L037), with or without a
/// credential, placed in the proxy.
fn mirror_definition(backend: Backend) -> SandboxAudience {
    let mut d = definition_of("mirror", PLATFORM_NS, "mirror.internal.example:443");
    let def = &mut d.spec.definition;
    def.role = AudienceRole::Registry;
    def.credential.backend = backend;
    def.credential.placement = Placement::Proxy;
    if backend == Backend::None {
        def.credential.source = None;
    }
    def.rules = vec![rule("GET", "/v2/**"), rule("HEAD", "/v2/**")];
    d
}

fn mirror_grant() -> AudienceGrant {
    let mut g = audience("mirror", Access::Read);
    g.endpoints = vec!["mirror.internal.example:443".into()];
    g.rules = vec![rule("GET", "/v2/**"), rule("HEAD", "/v2/**")];
    g
}

/// hardened is K5.3 `R1`: one audience. The API audience fills it.
fn one_api_audience_and_the_mirror() -> (SandboxPolicy, SandboxAudience) {
    let po = policy(
        "hardened",
        vec![audience("internal-git", Access::Read), mirror_grant()],
    );
    let git = definition_of(
        "internal-git",
        "sandboxes",
        "internal-git.internal.example:443",
    );
    (po, git)
}

#[test]
fn a_pull_only_registry_is_not_counted_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let o = run_with_audiences(&po, &[git, mirror_definition(Backend::None)]);
    assert!(!has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_some(), "{:?}", o.findings);
    // Both grants are still signed: leaving the mirror out of the count changes nothing else.
    let names: Vec<&str> = o
        .bundle
        .as_ref()
        .unwrap()
        .content
        .audiences
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    assert_eq!(names, ["internal-git", "mirror"]);
}

/// A private registry needs a pull credential. Placed at the gateway, the pool VM never holds it
/// (mediatore ADR-0043), so the registry is as far from the sandbox as an anonymous mirror.
#[test]
fn a_registry_whose_credential_is_placed_at_the_gateway_is_not_counted_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let mut placed = mirror_definition(Backend::Secret);
    placed.spec.definition.credential.placement = Placement::Gateway;
    let o = run_with_audiences(&po, &[git, placed]);
    assert!(!has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_some(), "{:?}", o.findings);
}

/// Placed in the proxy, the credential sits in the pool VM's memory (L029), where root on the VM
/// can read it: the sandbox holds a token for that registry, so it is in the audience set
/// (ADR-0028, amended 2026-12-04).
#[test]
fn a_registry_whose_credential_is_placed_in_the_proxy_counts_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let o = run_with_audiences(&po, &[git, mirror_definition(Backend::Secret)]);
    assert!(has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

/// A team that builds its sandbox harness in its own private registry defines it in its own
/// namespace, with its own pull secret (ADR-0020 team audience). At the gateway it is not counted.
#[test]
fn a_teams_private_registry_at_the_gateway_is_not_counted_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let mut team = mirror_definition(Backend::Secret);
    team.metadata.namespace = Some("sandboxes".into());
    team.spec.definition.credential.placement = Placement::Gateway;
    let o = run_with_audiences(&po, &[git, team]);
    assert!(!has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_some(), "{:?}", o.findings);
}

/// The same team registry in the proxy: its pull secret in the pool VM (L029 warns), so it counts.
#[test]
fn a_teams_private_registry_in_the_proxy_counts_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let mut team = mirror_definition(Backend::Secret);
    team.metadata.namespace = Some("sandboxes".into());
    let o = run_with_audiences(&po, &[git, team]);
    assert!(has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

/// A registry with no credential places nothing, wherever its placement says: not counted.
#[test]
fn a_registry_with_no_credential_is_not_counted_against_k53_at_either_placement() {
    for placement in [Placement::Proxy, Placement::Gateway] {
        let (po, git) = one_api_audience_and_the_mirror();
        let mut mirror = mirror_definition(Backend::None);
        mirror.spec.definition.credential.placement = placement;
        let o = run_with_audiences(&po, &[git, mirror]);
        assert!(!has_code(&o, "L005"), "{placement:?}: {:?}", o.findings);
    }
}

#[test]
fn without_a_catalog_every_grant_counts_against_k53() {
    let (po, _) = one_api_audience_and_the_mirror();
    let o = run(&po, Some(&profile("hardened")), &[], None);
    assert!(has_code(&o, "L005"), "{:?}", o.findings);
    assert!(o.bundle.is_none());
}

#[test]
fn an_api_audience_named_like_a_registry_still_counts_against_k53() {
    let (po, git) = one_api_audience_and_the_mirror();
    let mut api = mirror_definition(Backend::None);
    api.spec.definition.role = AudienceRole::Api;
    let o = run_with_audiences(&po, &[git, api]);
    assert!(has_code(&o, "L005"), "{:?}", o.findings);
}

// List bounds (ADR-0039): checked on the policy's own lists and each include's, before anything
// compares one list with another.

fn valid_reason(o: &EvalOutput) -> (String, String) {
    let c = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .unwrap();
    (c.status.clone(), c.reason.clone())
}

#[test]
fn a_policy_list_past_its_bound_is_invalid_and_never_compiled() {
    let mut a = audience("github", Access::Read);
    a.rules = (0..33)
        .map(|i| EndpointRule {
            method: "GET".into(),
            path: format!("/repos/{i}"),
        })
        .collect();
    let p = policy("standard", vec![a]);
    let o = run(&p, Some(&profile("standard")), &[], None);
    assert!(o.bundle.is_none());
    assert_eq!(
        valid_reason(&o),
        ("False".to_string(), "InvalidPolicy".to_string())
    );
    let l043: Vec<_> = o.findings.iter().filter(|f| f.code == "L043").collect();
    assert_eq!(l043.len(), 1, "{:?}", o.findings);
    assert_eq!(l043[0].path, "audiences[github].rules");
    assert_eq!(l043[0].severity, Severity::Error);
}

#[test]
fn an_include_list_past_its_bound_makes_the_composite_invalid() {
    let (dev, mut parts) = composite_and_parts();
    parts[0].spec.audiences[0].rules = (0..33)
        .map(|i| EndpointRule {
            method: "GET".into(),
            path: format!("/repos/{i}"),
        })
        .collect();
    let ceiling = composite_ceiling(&dev, &parts);
    let o = run_composite(&dev, &parts, Some(&ceiling));
    assert!(o.bundle.is_none());
    let l043: Vec<_> = o.findings.iter().filter(|f| f.code == "L043").collect();
    assert_eq!(l043.len(), 1, "{:?}", o.findings);
    assert_eq!(l043[0].path, "includes[git].audiences[github].rules");
}

/// The policy and ceiling of a "read only" approval: `hardened` (K5.2 R0) and a ceiling that
/// approves `Read` (ADR-0042). `rules` are the grant's.
fn read_only_approval(rules: &[(&str, &str)]) -> (SandboxPolicy, ExposureCeiling) {
    let mut a = audience("internal-api", Access::Read);
    a.rules = rules
        .iter()
        .map(|(m, p)| EndpointRule {
            method: (*m).into(),
            path: (*p).into(),
        })
        .collect();
    let p = policy("hardened", vec![a]);
    let mut c = covering_ceiling(&p);
    c.spec.audiences[0].access = Access::Read;
    (p, c)
}

#[test]
fn a_read_ceiling_never_signs_a_write_rule() {
    let pr = profile("hardened");
    for rules in [
        vec![("DELETE", "/**"), ("PUT", "/**"), ("POST", "/**")],
        vec![("GET", "/**"), ("PATCH", "/items/*")],
        vec![("*", "/**")],
        // No rules is every method and path.
        vec![],
    ] {
        let (p, c) = read_only_approval(&rules);
        let o = run_with_ceiling(&p, Some(&pr), &[], None, Some(&c));
        let signed: Vec<String> = o
            .bundle
            .as_ref()
            .map(|b| {
                b.content.audiences[0]
                    .grant
                    .rules
                    .iter()
                    .map(|r| format!("{} {}", r.method, r.path))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            o.bundle.is_none(),
            "a Read approval on hardened signed {signed:?}"
        );
        assert!(
            o.findings.iter().any(|f| f.code == "L044"),
            "{rules:?}: {:?}",
            o.findings
        );
    }
}

#[test]
fn a_read_ceiling_signs_get_and_head_and_reports_the_methods() {
    let pr = profile("hardened");
    let (p, c) = read_only_approval(&[("GET", "/repos/**"), ("head", "/repos/**")]);
    let o = run_with_ceiling(&p, Some(&pr), &[], None, Some(&c));
    assert!(ready(&o), "{:?}", o.status.conditions);
    let exposed = o.status.max_exposure.unwrap();
    assert_eq!(exposed.audiences[0].methods, ["GET", "HEAD"]);
}

#[test]
fn a_read_ceiling_signs_a_git_fetch_and_never_a_push() {
    let pr = profile("hardened");
    let fetch = [
        ("GET", "/org/*/info/refs"),
        ("POST", "/org/*/git-upload-pack"),
    ];
    let (p, c) = read_only_approval(&fetch);
    let o = run_with_ceiling(&p, Some(&pr), &[], None, Some(&c));
    assert!(ready(&o), "{:?}", o.status.conditions);
    let exposed = o.status.max_exposure.unwrap();
    assert_eq!(exposed.audiences[0].methods, ["GET", "POST"]);
    assert!(exposed.audiences[0].read_only);

    let (p, c) = read_only_approval(&[("POST", "/org/*/git-receive-pack")]);
    let o = run_with_ceiling(&p, Some(&pr), &[], None, Some(&c));
    assert!(o.bundle.is_none());
    assert!(
        o.findings.iter().any(|f| f.code == "L044"),
        "{:?}",
        o.findings
    );
}

#[test]
fn a_read_ceiling_refuses_a_write_grant_whatever_its_rules() {
    // The access rank still decides a `Write` grant under a `Read` ceiling.
    let pr = profile("standard");
    let mut p = policy("standard", vec![audience("internal-api", Access::Write)]);
    p.spec.audiences[0].rules = vec![EndpointRule {
        method: "GET".into(),
        path: "/**".into(),
    }];
    let mut c = covering_ceiling(&p);
    c.spec.audiences[0].access = Access::Read;
    let o = run_with_ceiling(&p, Some(&pr), &[], None, Some(&c));
    assert!(o.bundle.is_none());
    assert!(
        o.findings.iter().any(|f| f.code == "L014"),
        "{:?}",
        o.findings
    );
}

// ADR-0048: the ceiling names the profiles it approves (L046).

#[test]
fn a_profile_the_ceiling_does_not_list_publishes_nothing() {
    // The ceiling covers everything the policy exposes, and approves `standard` only.
    let po = policy("lab", vec![]);
    let mut c = covering_ceiling(&po);
    c.spec.profiles = vec!["standard".into()];
    let o = run_with_ceiling(&po, Some(&profile("lab")), &[], None, Some(&c));
    assert!(
        o.bundle.is_none(),
        "a profile the ceiling does not list was signed"
    );
    assert!(codes_of(&o).contains(&"L046"), "{:?}", o.findings);
    assert_eq!(ready_reason(&o), Some("ExposureAboveCeiling"));

    // The same policy on the listed profile publishes.
    let po = policy("standard", vec![]);
    let mut c = covering_ceiling(&po);
    c.spec.profiles = vec!["standard".into()];
    let o = run_with_ceiling(&po, Some(&profile("standard")), &[], None, Some(&c));
    assert!(o.bundle.is_some(), "{:?}", o.findings);
    assert!(!codes_of(&o).contains(&"L046"), "{:?}", o.findings);
}

#[test]
fn a_lab_profile_under_a_ceiling_that_lists_none_publishes_nothing() {
    // A lab policy with no audience passes L020; the ceiling must still name the profile.
    let po = policy("lab", vec![]);
    let mut c = covering_ceiling(&po);
    c.spec.profiles = vec![];
    let o = run_with_ceiling(&po, Some(&profile("lab")), &[], None, Some(&c));
    assert!(
        o.bundle.is_none(),
        "a lab profile was signed under a ceiling naming none"
    );
    assert!(codes_of(&o).contains(&"L046"), "{:?}", o.findings);
}

#[test]
fn a_ceiling_that_lists_no_profiles_publishes_with_a_warning() {
    let po = policy("standard", vec![]);
    let mut c = covering_ceiling(&po);
    c.spec.profiles = vec![];
    let o = run_with_ceiling(&po, Some(&profile("standard")), &[], None, Some(&c));
    assert!(o.bundle.is_some(), "{:?}", o.findings);
    let l046: Vec<_> = o.findings.iter().filter(|f| f.code == "L046").collect();
    assert_eq!(l046.len(), 1, "{:?}", o.findings);
    assert_eq!(l046[0].severity, Severity::Warning);
    let valid = o
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Valid")
        .expect("Valid");
    assert!(valid.message.contains("L046"), "{}", valid.message);
}
