// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! After MSI commits, take over only from a displaced, installed watcher
//! in this user's session. Browsers keep their loaded module until exit.
#![expect(unsafe_code, reason = "Windows process token boundary")]

use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr::null_mut;

use refineid_agent_pipe::identity::{ProcessIdentity, installed_agent_image};
use refineid_agent_pipe::is_same_image;
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Only the installed, non-elevated watcher may request a handoff.
/// No previous watcher means no new session.
pub fn take_over() -> bool {
    let (Ok(me), Some(installed)) = (ProcessIdentity::current(), installed_agent_image()) else {
        return false;
    };
    me.session != 0
        && is_same_image(&me.image, &installed)
        && ordinary_user()
        && refineid_agent_pipe::client::request_handoff().unwrap_or(false)
}

fn ordinary_user() -> bool {
    let mut raw = null_mut();
    // SAFETY: current process pseudo-handle, writable token output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut raw) } == 0 {
        return false;
    }
    // SAFETY: the successful call returned a new token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut bytes = 0;
    // SAFETY: the token is live and the buffer matches the selected type.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or_default(),
            &raw mut bytes,
        )
    };
    ok != 0 && elevation.TokenIsElevated == 0
}
