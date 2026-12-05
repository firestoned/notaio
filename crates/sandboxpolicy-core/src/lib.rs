// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Pure policy logic: the knob register, the built-in profiles, the lint rules, the ceilings and the
//! compiler that turns a policy plus its profile plus its grants into a bundle.
//!
//! No I/O lives here. The controller fetches objects and calls [`evaluate`]; everything that decides
//! anything is a function of its inputs, which is what makes it testable without a cluster.

pub mod audience;
pub mod builtin;
pub mod ceilings;
pub mod compose;
pub mod evaluate;
pub mod lint;
pub mod registry;
pub mod traps;

pub use audience::{evaluate_audience, AudienceCatalog, AudienceEvalInput, AudienceEvalOutput};
pub use compose::{compose, ComposeError, EffectivePolicy, Included};
pub use evaluate::{evaluate, EvalInput, EvalOutput, GrantResult};
pub use lint::{Finding, Severity};
pub use traps::{
    evaluate_trap_catalogue, lint_trap_catalogue, TrapCatalogueEvalInput, TrapCatalogueEvalOutput,
};
