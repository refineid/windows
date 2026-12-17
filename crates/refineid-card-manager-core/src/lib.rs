// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Safe Rust service behind the native Windows card-management UI.
//!
//! The service owns PC/SC, card classification, session binding, retry
//! floors, activation, PIN changes, and PUK recovery. The C ABI lives
//! in a separate crate so raw pointers cannot spread into this layer.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod card_pin;
pub(crate) mod reader_pick;
pub mod service;

#[cfg(test)]
pub mod test_util {
    //! Small assertion helpers shared by imported card-management tests.

    use core::error::Error;

    /// Result shape used by card-management unit tests.
    pub type TestResult = Result<(), Box<dyn Error>>;

    /// Return an assertion failure as an error instead of panicking.
    ///
    /// # Errors
    ///
    /// Returns `label` as an owned error when `condition` is false.
    pub fn check_true(condition: bool, label: &str) -> TestResult {
        if condition {
            Ok(())
        } else {
            Err(label.to_owned().into())
        }
    }
}
