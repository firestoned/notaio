// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! Pure data types shared by the SandboxPolicy CRDs, the compiler and the signed bundle.
//!
//! This crate deliberately has no Kubernetes dependency. `mediatore-guest` runs as root in every
//! sandbox VM and must be able to verify and read a bundle without pulling in a cluster client.

mod audience;
mod bounds;
mod key_exchange;
mod knob;
mod parts;
mod traps;

pub use audience::{
    AudienceCredential, AudienceDefinition, AudienceRole, AudienceTraps, Backend, ConfigMapKeyRef,
    CredentialFormat, CredentialSource, DelegatedRefresh, HeaderPair, OpenBaoSource, Placement,
    SecretRef, TrapsBody,
};

pub use bounds::{
    MAX_APPROVALS, MAX_AUDIENCES, MAX_EGRESS, MAX_ENDPOINTS, MAX_EXTRA_HEADERS, MAX_GROUPS,
    MAX_RULES, MAX_RULE_DOUBLE_STARS, MAX_RULE_PATH_BYTES, MAX_RULE_PATH_SEGMENTS, MAX_SCOPES,
    MAX_TOOLS,
};
pub use key_exchange::KeyExchange;
pub use knob::{KnobId, Role, Step};
pub use parts::{
    Access, AudienceGrant, Budgets, DataScope, EgressRule, EndpointRule, Lease, ToolRef,
};
pub use traps::{
    CountRange, TrapCatalogue, TrapCounts, TrapFault, TrapFaultKind, TrapGenerator, TrapVariable,
    CREDENTIAL_COUNT, MAX_CATALOGUE_ENTRIES, MAX_CATALOGUE_SUFFIXES, MAX_CATALOGUE_SUFFIX_BYTES,
    MAX_TRAP_VARIABLE_BYTES, PORT_COUNT, ROUTE_COUNT,
};
