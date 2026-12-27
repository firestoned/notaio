#![allow(clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0

//! The shipped alert rules (`deploy/monitoring/notaio-alerts.yaml`, ADR-0051) parse as a
//! PrometheusRule, and every metric they read is one the controller serves. A rule over a metric
//! that was renamed or removed never fires; this is the test that says so.

use std::collections::BTreeSet;

use serde_json::Value;

const RULES: &str = "deploy/monitoring/notaio-alerts.yaml";

fn rules() -> Value {
    let p = format!("{}/../../{RULES}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    serde_saphyr::from_str(&text).expect("the alert rules are YAML")
}

/// Every metric name `/metrics` serves, counters with their `_total`: the metrics reference page,
/// which is generated from what the controller renders for a snapshot with one object of each kind,
/// so families that are empty without objects are listed too.
fn served() -> BTreeSet<String> {
    let (_, page) = notaio::reference::pages()
        .into_iter()
        .find(|(name, _)| *name == "metrics.md")
        .expect("the metrics reference page");
    page.lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(name, _)| name.to_string())
        .filter(|name| name.starts_with("notaio_"))
        .collect()
}

/// The `notaio_*` names an expression reads.
fn metrics_in(expr: &str) -> BTreeSet<String> {
    let re = regex::Regex::new(r"\bnotaio_[a-z_]+\b").unwrap();
    re.find_iter(expr).map(|m| m.as_str().to_string()).collect()
}

fn alerts(v: &Value) -> Vec<&Value> {
    v["spec"]["groups"]
        .as_array()
        .expect("spec.groups")
        .iter()
        .flat_map(|g| g["rules"].as_array().expect("each group has rules"))
        .collect()
}

#[test]
fn the_alert_rules_are_a_prometheus_rule() {
    let v = rules();
    assert_eq!(v["apiVersion"], "monitoring.coreos.com/v1");
    assert_eq!(v["kind"], "PrometheusRule");
    assert_eq!(v["metadata"]["namespace"], "notaio-system");
    let mut names = BTreeSet::new();
    for rule in alerts(&v) {
        let name = rule["alert"].as_str().expect("every rule is an alert");
        assert!(names.insert(name.to_string()), "{name} appears twice");
        assert!(
            rule["expr"].as_str().is_some_and(|e| !e.trim().is_empty()),
            "{name} has no expr"
        );
        assert!(
            ["critical", "warning", "info"]
                .contains(&rule["labels"]["severity"].as_str().unwrap_or_default()),
            "{name} has no known severity"
        );
        assert!(
            rule["annotations"]["summary"].as_str().is_some(),
            "{name} has no summary"
        );
    }
}

#[test]
fn every_metric_an_alert_reads_is_served() {
    let served = served();
    for rule in alerts(&rules()) {
        let name = rule["alert"].as_str().unwrap();
        let expr = rule["expr"].as_str().unwrap();
        for metric in metrics_in(expr) {
            assert!(
                served.contains(&metric),
                "{name} reads {metric}, which notaio does not serve"
            );
        }
    }
}

#[test]
fn the_monitoring_signals_each_have_an_alert() {
    // The series whose whole point is an alert: each is read by at least one rule.
    let read: BTreeSet<String> = alerts(&rules())
        .iter()
        .flat_map(|r| metrics_in(r["expr"].as_str().unwrap()))
        .collect();
    for metric in [
        "notaio_fail_open_total",
        "notaio_relaxations_past_expiry",
        "notaio_signing_failures_total",
        "notaio_bundle_expires_in_seconds",
        "notaio_audience_bundle_expires_in_seconds",
        "notaio_trap_catalogue_bundle_expires_in_seconds",
        "notaio_bundles_republished_total",
        "notaio_undecodable_objects_total",
        "notaio_version_annotation_ignored_total",
        "notaio_leader",
        "notaio_admission_installed",
        "notaio_signer_configured",
    ] {
        assert!(read.contains(metric), "no alert reads {metric}");
    }
}
