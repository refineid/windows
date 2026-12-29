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
use refineid_windows_credential_store::card_service::{Installer, installer};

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
    let registration = probe_while_idle(
        installer_idle,
        || calais::registration(None),
        || Reconnect::observe() == Reconnect::Connect,
    );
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

/// A stable Calais observation. Only a confirmed miss permits cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registration {
    /// A matching card type names the `RefineID` module.
    Installed,
    /// No matching registration.
    Missing,
    /// The inventory changed, was unreadable or is being replaced.
    Unknown,
}

/// Inspect the registry without allowing Windows to probe an unregistered
/// card. Core decides which card families can supply a local identity.
#[cfg(windows)]
#[must_use]
pub fn card_module(
    card: &refineid_windows_credential_store::card_certificates::AnswerToReset,
) -> Registration {
    use refineid_atr::fineid::{CardType, FineidCardModel};
    use refineid_windows_credential_store::card_certificates::AnswerToReset;

    let response = match card {
        AnswerToReset::Reported(atr) => atr,
        AnswerToReset::Missing => return Registration::Missing,
        AnswerToReset::Malformed => return Registration::Unknown,
    };
    if !FineidCardModel::from_atr(response)
        .is_ok_and(|model| model.card_type() != CardType::TravelDocument)
    {
        return Registration::Missing;
    }
    binding(|| calais::registration(Some(response)), installer)
}

// The scan itself is passive even if MSI starts after the first observation.
// Restricted SCM access permits a proven binding, never a withdrawal.
#[cfg(windows)]
fn binding(
    mut scan: impl FnMut() -> Registration,
    mut observe: impl FnMut() -> Installer,
) -> Registration {
    let before = observe();
    if before == Installer::Active {
        return Registration::Unknown;
    }
    let first = scan();
    let after = observe();
    match (first, before, after) {
        (_, _, Installer::Active) => Registration::Unknown,
        (Registration::Installed, _, _) => Registration::Installed,
        (Registration::Missing, Installer::Idle, Installer::Idle) => {
            let confirmed = scan();
            if observe() == Installer::Idle {
                confirmed
            } else {
                Registration::Unknown
            }
        }
        _ => Registration::Unknown,
    }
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

    #[cfg(windows)]
    #[test]
    fn only_a_stable_miss_across_idle_observations_can_withdraw_a_card() {
        use super::{
            Installer::{Active, Idle, Unknown},
            Registration::{Installed, Missing},
            binding,
        };
        let deferred = Registration::Unknown;
        for (states, results, expected) in [
            (&[Active][..], &[][..], deferred),
            (&[Idle, Active], &[Installed], deferred),
            (&[Idle, Active], &[Missing], deferred),
            (&[Idle, Idle, Active], &[Missing, Missing], deferred),
            (&[Unknown, Unknown], &[Installed], Installed),
            (&[Unknown, Idle], &[Missing], deferred),
            (&[Idle, Unknown], &[Missing], deferred),
            (&[Idle, Idle, Idle], &[Missing, deferred], deferred),
            (&[Idle, Idle, Idle], &[Missing, Installed], Installed),
            (&[Idle, Idle, Idle], &[Missing, Missing], Missing),
        ] {
            let mut observed = states.iter().copied();
            let mut scans = results.iter().copied();
            assert_eq!(
                binding(
                    || scans.next().expect("unexpected scan"),
                    || observed.next().expect("unexpected observation")
                ),
                expected
            );
            assert!(scans.next().is_none());
        }
    }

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
