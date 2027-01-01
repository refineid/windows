// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Per-user Web eID native messaging host. One browser exchange per process.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod phone;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    const RELEASE: &str = concat!(
        "https://refineid.fi/releases/windows/",
        env!("REFINEID_HOST_VERSION")
    );
    if !browser::browser_channel() {
        return ExitCode::FAILURE;
    }
    let Ok(desktop) = desktop::Desktop::new() else {
        return ExitCode::FAILURE;
    };
    if refineid_web_eid_host::serve(
        std::io::stdin().lock(),
        std::io::stdout(),
        RELEASE,
        &desktop,
    )
    .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(any(windows, test)))]
fn main() {}
