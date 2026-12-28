// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Read-only first-run check for the optional Windows Card Module.
//! Registration and physical readers tell the app when to offer setup.
//! Card readiness belongs to Core's document model. This check never
//! connects to a card or sends an APDU.

use std::num::NonZeroUsize;

#[cfg(windows)]
use refineid_pcsc::{PcscBackend, ReaderBackend as _};

#[cfg(windows)]
mod calais;

#[cfg(windows)]
pub use calais::RegistrationWatch;

/// Local integration observed by the app. A failed probe is inconclusive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalCardSupport {
    /// The `RefineID` Card Module is registered and physical slots exist.
    Ready {
        /// Physical slots, including empty ones.
        reader_count: NonZeroUsize,
    },
    /// No Calais registration binds a card to `RefineID`.
    DriverNotInstalled,
    /// The module is registered and the reader inventory is empty.
    NoReader,
    /// Windows could not report registration or reader state.
    Unknown,
}

/// Inspect physical slots only after confirming a `RefineID` registration.
#[cfg(windows)]
#[must_use]
pub fn detect() -> LocalCardSupport {
    use refineid_windows_credential_store::card_service::{Reconnect, installer_idle};

    // An MSI can remove bindings before the scan and finish immediately
    // afterwards. Bracket the scan before offering setup or opening PC/SC.
    let registration = probe_while_idle(installer_idle, calais::registration, || {
        Reconnect::observe() == Reconnect::Connect
    });
    support(registration, || {
        PcscBackend.enumerate().ok().map(|slots| slots.len())
    })
}

#[cfg(any(windows, test))]
fn probe_while_idle(
    idle: impl FnOnce() -> bool,
    scan: impl FnOnce() -> Registration,
    can_connect: impl FnOnce() -> bool,
) -> Registration {
    if !idle() {
        return Registration::Unknown;
    }
    let registration = scan();
    if can_connect() {
        registration
    } else {
        Registration::Unknown
    }
}

/// The Windows Card Module cannot be queried on other hosts.
#[cfg(not(windows))]
#[must_use]
pub const fn detect() -> LocalCardSupport {
    LocalCardSupport::Unknown
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Registration {
    Installed,
    Missing,
    Unknown,
}

#[cfg(any(windows, test))]
fn support(
    registration: Registration,
    readers: impl FnOnce() -> Option<usize>,
) -> LocalCardSupport {
    match registration {
        Registration::Missing => LocalCardSupport::DriverNotInstalled,
        Registration::Unknown => LocalCardSupport::Unknown,
        Registration::Installed => readers().map_or(LocalCardSupport::Unknown, |count| {
            NonZeroUsize::new(count).map_or(LocalCardSupport::NoReader, |reader_count| {
                LocalCardSupport::Ready { reader_count }
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{LocalCardSupport, NonZeroUsize, Registration, probe_while_idle, support};

    #[test]
    fn installation_overlapping_either_end_of_a_scan_suppresses_setup() {
        for (idle, connect) in [(false, true), (true, false)] {
            let registration = probe_while_idle(|| idle, || Registration::Missing, || connect);
            assert_eq!(registration, Registration::Unknown);
        }
    }

    #[test]
    fn only_a_registered_driver_needs_a_reader_inventory() {
        for (registration, expected) in [
            (Registration::Missing, LocalCardSupport::DriverNotInstalled),
            (Registration::Unknown, LocalCardSupport::Unknown),
        ] {
            let mut queried = false;
            let observed = support(registration, || {
                queried = true;
                None
            });
            assert_eq!(observed, expected);
            assert!(!queried);
        }
    }

    #[test]
    fn empty_inventory_and_failed_inventory_are_distinct() {
        assert_eq!(
            support(Registration::Installed, || None),
            LocalCardSupport::Unknown
        );
        assert_eq!(
            support(Registration::Installed, || Some(0)),
            LocalCardSupport::NoReader
        );
        assert_eq!(
            support(Registration::Installed, || Some(1)),
            LocalCardSupport::Ready {
                reader_count: NonZeroUsize::MIN
            }
        );
    }
}
