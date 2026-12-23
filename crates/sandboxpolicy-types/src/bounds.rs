// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Bounds on the lists and rule paths of the policy kinds (ADR-0039).
//!
//! Each bound is enforced twice: as `maxItems` or `maxLength` in the CRD schema, so the API
//! server refuses an object past it, and as a lint rule (L017 for a rule path, L043 for a list),
//! so `notaio lint` refuses it first and the evaluator never iterates past it. Every bound sits
//! far above what a real policy writes, and low enough that the pairwise checks (rule coverage,
//! L028; endpoint and audience lookups, L014, L018, L025) stay cheap.

/// The most bytes of a rule's path glob. A request path an API names is far shorter, and the
/// bound keeps a rule's segment split and escape scan proportional to a small constant.
pub const MAX_RULE_PATH_BYTES: usize = 1024;

/// The most segments of a rule's path glob: mediatore's `MAX_PATH_SEGMENTS`, the most a request
/// path may have and still be matched, so a longer pattern without a `**` could match nothing.
pub const MAX_RULE_PATH_SEGMENTS: usize = 64;

/// The most `**` segments in a rule's path glob, as mediatore's `EndpointRule::validate`: a second
/// says nothing the first does not, and each one widens the coverage check.
pub const MAX_RULE_DOUBLE_STARS: usize = 1;

/// The most rules in one list: a policy grant's, an audience definition's, a direct egress
/// entry's. Coverage (L028) compares each grant rule with each definition rule.
pub const MAX_RULES: usize = 32;

/// The most endpoints in one list: a policy grant's, an audience definition's, a ceiling
/// audience's.
pub const MAX_ENDPOINTS: usize = 16;

/// The most scopes on one policy grant.
pub const MAX_SCOPES: usize = 32;

/// The most fixed headers on one audience credential.
pub const MAX_EXTRA_HEADERS: usize = 16;

/// The most audience grants on one policy.
pub const MAX_AUDIENCES: usize = 32;

/// The most direct egress entries on one policy.
pub const MAX_EGRESS: usize = 64;

/// The most tool entries on one policy.
pub const MAX_TOOLS: usize = 64;

/// The most subject groups on one policy.
pub const MAX_GROUPS: usize = 64;

/// The most approvals on a grant or a ceiling: there are six roles, so one each with room for a
/// second reference per role.
pub const MAX_APPROVALS: usize = 16;
