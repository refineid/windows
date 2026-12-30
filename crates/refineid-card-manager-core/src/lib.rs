// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Windows entry points for the shared Core card management operations.
//! Raw Windows pointers stay in the settings FFI.

#![forbid(unsafe_code)]

pub mod card_pin;
pub mod scs;
pub mod service;
pub mod travel;
