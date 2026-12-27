// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! CRD types for the SandboxPolicy API, `sandbox.firestoned.io/v1alpha2`.
//!
//! Consumers (banlieue admission, notaio controller, tooling) depend on this crate. Nothing
//! that runs inside a sandbox VM should: use `sandboxpolicy-bundle` there instead.

mod audience;
mod ceiling;
mod grant;
mod policy;
mod profile;
mod status;
mod traps;

pub use audience::{SandboxAudience, SandboxAudienceSpec, SandboxAudienceStatus};
pub use ceiling::{
    CeilingAudience, ExposureCeiling, ExposureCeilingSpec, ANN_CEILING_SERIAL,
    MAX_CEILING_AUDIENCES, MAX_CEILING_EGRESS_HOSTS, MAX_CEILING_PROFILES, MAX_CEILING_TOOLS,
};
pub use grant::{Approval, GrantPhase, KnobGrant, KnobGrantSpec, KnobGrantStatus};
pub use policy::{
    ExposedAudience, IncludeStatus, MaxExposure, PolicyInclude, SandboxPolicy, SandboxPolicySpec,
    SandboxPolicyStatus, Subjects, MAX_INCLUDES,
};
pub use profile::{SandboxProfile, SandboxProfileSpec, SandboxProfileStatus};
pub use status::Condition;
pub use traps::{SandboxTrapCatalogue, SandboxTrapCatalogueSpec, SandboxTrapCatalogueStatus};

/// API group of every kind in this crate. One constant so a rename is a one-line change.
pub const GROUP: &str = "sandbox.firestoned.io";
pub const VERSION: &str = "v1alpha2";
