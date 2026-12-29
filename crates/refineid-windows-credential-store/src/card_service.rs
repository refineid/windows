// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Non-starting service observations for the Windows card watcher.

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_SHUTDOWN, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
};
use windows_sys::core::w;

/// Whether the watcher can open a fresh PC/SC context. Opening one can
/// itself start the resource manager, including during MSI `StopServices`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconnect {
    /// Running, or ordinary demand start outside an installation.
    Connect,
    /// Observe through SCM only until the service transition finishes.
    Defer,
    /// No running resource manager or readable installer status.
    Unconfirmed,
}

impl Reconnect {
    /// Inspect service status without opening a PC/SC connection.
    #[must_use]
    pub fn observe() -> Self {
        let resource = status(w!("SCardSvr")).map(|state| state.dwCurrentState);
        decide(resource, installer_controls())
    }
}

fn installer_controls() -> Option<u32> {
    status(w!("msiserver")).map(|state| state.dwControlsAccepted)
}

/// A setup hint needs positive evidence that Windows Installer is idle.
#[must_use]
pub fn installer_idle() -> bool {
    installer() == Installer::Idle
}

/// Whether Windows Installer can be replacing the card bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Installer {
    /// An execute sequence is in progress.
    Active,
    /// Windows reports no execute sequence.
    Idle,
    /// The caller could not establish the installer state.
    Unknown,
}

/// Inspect MSI without opening PC/SC.
#[must_use]
pub fn installer() -> Installer {
    match decide(None, installer_controls()) {
        Reconnect::Connect => Installer::Idle,
        Reconnect::Defer => Installer::Active,
        Reconnect::Unconfirmed => Installer::Unknown,
    }
}

// Microsoft Learn, "_MSIExecute Mutex": an executing installer accepts
// shutdown alone. Its process can remain resident and stoppable when idle.
// Check this last, even if the resource manager initially appeared ready.
const fn decide(resource: Option<u32>, installer: Option<u32>) -> Reconnect {
    match (resource, installer) {
        (_, Some(SERVICE_ACCEPT_SHUTDOWN)) => Reconnect::Defer,
        (Some(SERVICE_STOPPED) | None, None) => Reconnect::Unconfirmed,
        (Some(SERVICE_RUNNING), _) | (Some(SERVICE_STOPPED) | None, Some(_)) => Reconnect::Connect,
        _ => Reconnect::Defer,
    }
}

pub(crate) fn propagation_status() -> Option<SERVICE_STATUS_PROCESS> {
    status(w!("CertPropSvc"))
}

fn status(name: windows_sys::core::PCWSTR) -> Option<SERVICE_STATUS_PROCESS> {
    // SAFETY: query only. Each successful open has one close and status
    // remains writable through the call. Never start or restart the service.
    unsafe {
        let manager = OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let service = OpenServiceW(manager, name, SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        if service.is_null() {
            return None;
        }
        let mut state = SERVICE_STATUS_PROCESS::default();
        let size = u32::try_from(size_of_val(&state)).unwrap_or_default();
        let mut needed = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&raw mut state).cast(),
            size,
            &raw mut needed,
        );
        CloseServiceHandle(service);
        (ok != 0).then_some(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Services::{
        SERVICE_ACCEPT_STOP, SERVICE_START_PENDING, SERVICE_STOP_PENDING,
    };

    #[test]
    fn upgrade_yields_even_if_resource_manager_is_already_running() {
        let busy = Some(SERVICE_ACCEPT_SHUTDOWN);
        for state in [
            SERVICE_RUNNING,
            SERVICE_STOP_PENDING,
            SERVICE_STOPPED,
            SERVICE_START_PENDING,
        ] {
            assert_eq!(decide(Some(state), busy), Reconnect::Defer);
        }
        assert_eq!(decide(None, busy), Reconnect::Defer);
    }

    #[test]
    fn idle_installer_allows_recovery_after_restart_or_rollback() {
        for idle in [Some(0), Some(SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)] {
            assert_eq!(decide(Some(SERVICE_STOPPED), idle), Reconnect::Connect);
            assert_eq!(decide(Some(SERVICE_RUNNING), idle), Reconnect::Connect);
            assert_eq!(decide(Some(SERVICE_STOP_PENDING), idle), Reconnect::Defer);
            assert_eq!(decide(Some(SERVICE_START_PENDING), idle), Reconnect::Defer);
        }
    }

    #[test]
    fn restricted_access_distinguishes_uncertainty_from_a_known_stop() {
        assert_eq!(decide(None, None), Reconnect::Unconfirmed);
        assert_eq!(decide(Some(SERVICE_STOP_PENDING), None), Reconnect::Defer);
        assert_eq!(decide(Some(SERVICE_STOPPED), None), Reconnect::Unconfirmed);
        assert_eq!(decide(Some(SERVICE_RUNNING), None), Reconnect::Connect);
    }
}
