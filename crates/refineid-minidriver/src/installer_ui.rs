// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Interactive installs need only elevation and actual errors. Leave
//! the UI level of explicit basic and silent deployments alone.

use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    INSTALLMESSAGE_ERROR, INSTALLMESSAGE_FATALEXIT, INSTALLMESSAGE_FILESINUSE,
    INSTALLMESSAGE_RMFILESINUSE, INSTALLUILEVEL_FULL, INSTALLUILEVEL_NONE, INSTALLUILEVEL_UACONLY,
    MsiFormatRecordW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDIGNORE, IDOK, MB_DEFMASK, MB_ICONERROR, MB_TYPEMASK, MessageBoxW,
};
use windows_sys::core::w;

static ELEVATION_ONLY: AtomicBool = AtomicBool::new(false);
const MESSAGE_KIND: u32 = 0xff00_0000;
const USE_INSTALLER_UI: i32 = 0;
const ERROR_CAPACITY: u32 = 4096;

fn installer_level(requested: u32) -> u32 {
    if requested == INSTALLUILEVEL_FULL.cast_unsigned() {
        (INSTALLUILEVEL_NONE | INSTALLUILEVEL_UACONLY).cast_unsigned()
    } else {
        requested
    }
}

/// # Safety
/// MSI supplies a writable pointer to its internal UI level.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeEmbeddedUI(_: u32, _: *const u16, level: *mut u32) -> u32 {
    // SAFETY: the installer owns this DWORD during the callback.
    if let Some(level) = unsafe { level.as_mut() } {
        let selected = installer_level(*level);
        ELEVATION_ONLY.store(selected != *level, Ordering::Relaxed);
        *level = selected;
    }
    0
}

fn show_error(record: u32, message: u32) -> i32 {
    let mut buffer = [0u16; ERROR_CAPACITY as usize];
    let mut length = ERROR_CAPACITY;
    // SAFETY: MSI supplies a live record. The capacity is in UTF-16 units.
    let status = unsafe { MsiFormatRecordW(0, record, buffer.as_mut_ptr(), &raw mut length) };
    let text = if status == 0 && length > 0 && length < ERROR_CAPACITY {
        buffer.as_ptr()
    } else {
        w!("RefineID installation failed.")
    };
    // SAFETY: both strings are terminated and live until the call returns.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text,
            w!("RefineID"),
            MB_ICONERROR | (message & (MB_TYPEMASK | MB_DEFMASK)),
        )
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn EmbeddedUIHandler(message: u32, record: u32) -> i32 {
    match (message & MESSAGE_KIND).cast_signed() {
        // Embedded UI acknowledges the legacy notification with IDOK.
        // On a Restart Manager request IDOK would close applications.
        INSTALLMESSAGE_FILESINUSE => IDOK,
        INSTALLMESSAGE_RMFILESINUSE => IDIGNORE,
        INSTALLMESSAGE_ERROR | INSTALLMESSAGE_FATALEXIT
            if ELEVATION_ONLY.load(Ordering::Relaxed) =>
        {
            show_error(record, message)
        }
        _ => USE_INSTALLER_UI,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn ShutdownEmbeddedUI() -> u32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        INSTALLMESSAGE_PROGRESS, INSTALLUILEVEL_BASIC,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::MB_ABORTRETRYIGNORE;

    #[test]
    fn only_interactive_installs_switch_to_elevation_only() {
        assert_eq!(
            installer_level(INSTALLUILEVEL_FULL.cast_unsigned()),
            (INSTALLUILEVEL_NONE | INSTALLUILEVEL_UACONLY).cast_unsigned()
        );
        for level in [INSTALLUILEVEL_NONE, INSTALLUILEVEL_BASIC] {
            assert_eq!(
                installer_level(level.cast_unsigned()),
                level.cast_unsigned()
            );
        }
    }

    #[test]
    fn only_keep_applications_open_for_file_locks() {
        assert_eq!(
            EmbeddedUIHandler(
                INSTALLMESSAGE_FILESINUSE.cast_unsigned() | MB_ABORTRETRYIGNORE,
                0
            ),
            IDOK
        );
        assert_eq!(
            EmbeddedUIHandler(INSTALLMESSAGE_RMFILESINUSE.cast_unsigned(), 0),
            IDIGNORE
        );
        assert_eq!(
            EmbeddedUIHandler(INSTALLMESSAGE_PROGRESS.cast_unsigned(), 0),
            USE_INSTALLER_UI
        );
    }
}
