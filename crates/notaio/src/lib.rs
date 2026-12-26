// Copyright (c) 2026 Erick Bourgeois, notaio
// SPDX-License-Identifier: Apache-2.0
//! The parts of notaio that are a library, so they can be tested: the command line and the
//! `notaio lint` engine (ADR-0006), the signer client (ADR-0004), and the health, metrics, Events
//! and fail-open guard (ADR-0010), the generated reference pages, and how loudly controller errors
//! are logged, the watches that decode one object at a time (ADR-0037), and which previous
//! version a published object may contribute (ADR-0038). The controller itself lives in the binary.

pub mod adopt;
pub mod cli;
pub mod decode;
pub mod events;
pub mod guard;
pub mod http;
pub mod include;
pub mod leader;
pub mod lint;
pub mod metrics;
pub mod openbao;
pub mod published;
pub mod reference;
pub mod refresh;
pub mod tls;
pub mod watch;
