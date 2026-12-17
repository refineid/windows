// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Expose the build stamp to the GUI as `REFINEID_FULL_VERSION`; parsing
//! lives in `src/version.rs`.

use refineid_stamp::{Stamp, StampError};

fn main() -> Result<(), StampError> {
    let stamp = Stamp::from_build_environment()?;
    println!("cargo:rustc-env=REFINEID_FULL_VERSION={stamp}");
    Ok(())
}
