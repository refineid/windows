// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Translate Windows reader observations to Core discovery tickets.
//!
//! No application selection, card connection or APDU is needed. A changed
//! empty-slot counter also ends the old route (insertion between samples).

use crate::ProtectedPairingStore;
use refineid_card_ops::document::{DocumentRegistry, RemoteScan};
use refineid_pcsc::{PcscBackend, ReaderBackend as _, ReaderInfo};
use refineid_rapp_core::engine::{Requester, Session, Withdrawal};
use refineid_rapp_core::identity::ReportedCard;
use refineid_rapp_core::message::CloseReason;
use refineid_rapp_core::store::{PairingRecord, PairingState, PairingStore as _};
use refineid_rapp_core::transport::FrameTransport;
use std::sync::Mutex;

/// Preserve the original inventory when Windows Plug and Play is unavailable.
///
/// # Errors
/// Returns the supplied PC/SC error unchanged.
#[cfg(not(windows))]
pub const fn inventory_result<T>(
    result: Result<Vec<T>, refineid_pcsc::PcscError>,
) -> Result<Vec<T>, refineid_pcsc::PcscError> {
    result
}

#[cfg(windows)]
/// Accept an empty inventory only after a second, independent observation.
///
/// # Errors
/// Preserve the original error unless Plug and Play confirms no reader.
pub fn inventory_result<T>(
    result: Result<Vec<T>, refineid_pcsc::PcscError>,
) -> Result<Vec<T>, refineid_pcsc::PcscError> {
    match result {
        Err(refineid_pcsc::PcscError::Pcsc(error)) if readerless(error) => Ok(Vec::new()),
        result => result,
    }
}

/// A missing service alone says nothing about a card. Never infer absence
/// from a service transition during an upgrade, or a failed device query.
#[cfg(windows)]
#[must_use]
pub fn readerless(error: pcsc::Error) -> bool {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        CM_GETIDLIST_FILTER_CLASS, CM_GETIDLIST_FILTER_PRESENT, CM_Get_Device_ID_ListW, CR_SUCCESS,
    };
    use windows_sys::core::w;
    if error != pcsc::Error::NoService || !crate::card_service::installer_idle() {
        return false;
    }
    // GUID_DEVCLASS_SMARTCARDREADER. Only the empty MULTI_SZ can fit.
    // CR_BUFFER_SMALL, like every other failure, keeps the route suspended.
    // An empty list is just its sentinel. Any device ID needs room
    // for at least one character as well as a terminator.
    let mut sentinel = u16::MAX;
    // SAFETY: the class string is terminated, the buffer is writable for
    // exactly the supplied number of UTF-16 code units. Nothing is retained.
    let status = unsafe {
        CM_Get_Device_ID_ListW(
            w!("{50DD5230-BA8A-11D1-BF5D-0000F805F530}"),
            &raw mut sentinel,
            1,
            CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT,
        )
    };
    empty_inventory(status == CR_SUCCESS, sentinel)
}

#[cfg(windows)]
const fn empty_inventory(success: bool, sentinel: u16) -> bool {
    success && sentinel == 0
}

/// Consequence of one inventory, including recovery from a missed event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    /// Local card present or observation failed.
    Suspended,
    /// Remote work may start, but cannot reuse an old selection.
    New,
    /// An existing remote ticket survived the observation.
    Current,
}

/// Tracks only local eligibility. This never installs a document, guesses
/// readiness from the ATR or chooses a different source for an operation.
#[derive(Default)]
pub struct Inventory {
    registry: DocumentRegistry,
    ticket: Option<RemoteScan>,
}

impl core::fmt::Debug for Inventory {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Inventory").finish_non_exhaustive()
    }
}

impl Inventory {
    /// Observe the same filtered PC/SC inventory used for local discovery.
    #[must_use]
    pub fn observe(&mut self, readers: Option<&[ReaderInfo]>) -> Route {
        let Some(readers) = readers else {
            *self = Self::default();
            return Route::Suspended;
        };
        let _ = self.registry.observe(readers);
        let continuous = self
            .ticket
            .take()
            .is_some_and(|scan| self.registry.finish_remote(scan, None));
        self.ticket = self.registry.begin_remote();
        match self.ticket {
            None => Route::Suspended,
            Some(_) if continuous => Route::Current,
            Some(_) => Route::New,
        }
    }

    fn refresh(&mut self) -> Route {
        #[cfg(windows)]
        if crate::card_service::Reconnect::observe() == crate::card_service::Reconnect::Defer {
            return self.observe(None);
        }
        self.observe(inventory_result(PcscBackend.enumerate()).ok().as_deref())
    }
}

/// Can a fresh remote operation start? A failed inventory cannot establish it.
#[must_use]
pub fn phone_available() -> bool {
    Inventory::default().refresh() == Route::New
}

/// A single uninterrupted window for clients without the agent's PC/SC
/// event loop.
///
/// This does not open a card or hold a resource manager handle
/// across network waits. An interrupted operation can never resume.
#[must_use]
pub fn phone_window(cancelled: impl Fn() -> bool + Send + Sync + 'static) -> Withdrawal {
    let mut inventory = Inventory::default();
    scope(move || {
        if cancelled() {
            Route::Suspended
        } else {
            inventory.refresh()
        }
    })
}

fn scope(observe: impl FnMut() -> Route + Send + 'static) -> Withdrawal {
    let status = Mutex::new((observe, Route::New));
    Withdrawal::while_available(move || {
        status.lock().is_ok_and(|mut status| {
            let expected = status.1;
            status.1 = Route::Current;
            (status.0)() == expected
        })
    })
}

/// Why the live session can no longer be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionChange {
    /// A local route or cancellation closed the session. Keep the saved pairing.
    Suspended,
    /// The peer explicitly revoked the pairing.
    Revoked,
    /// A forgotten, replaced or unavailable pairing.
    Unavailable,
}

/// Follow the current serving record before using a live session.
///
/// # Errors
///
/// Closes a session whose pairing was withdrawn, replaced or lost.
pub fn check_session(
    requester: &mut Requester<ProtectedPairingStore>,
    session: &mut Session<impl FrameTransport>,
) -> Result<(), SessionChange> {
    let pair = session.pair_id();
    if requester.withdrawn() || requester.store_mut().follow().is_err() {
        requester.disconnect(session, CloseReason::ServiceWithdrawn);
        return Err(SessionChange::Suspended);
    }
    if requester
        .store()
        .usable_pairing()
        .is_some_and(|record| record.pair_id() == pair)
    {
        // A live report from this connection cannot overrule a newer
        // sighting of another document in a different process.
        if ReportedCard::current(session).is_some_and(|card| {
            !card.stands(requester.store(), refineid_rapp_core::clock::unix_time_ms())
        }) {
            requester.disconnect(session, CloseReason::ServiceWithdrawn);
            return Err(SessionChange::Suspended);
        }
        return Ok(());
    }
    match requester.store().get(pair).ok().map(PairingRecord::state) {
        None => {
            let _ = requester.forget_pairing_in_session(session);
            Err(SessionChange::Unavailable)
        }
        Some(state) => {
            requester.disconnect(session, CloseReason::UserDisconnect);
            Err(if state == (PairingState::Revoked { by_peer: true }) {
                SessionChange::Revoked
            } else {
                SessionChange::Unavailable
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn only_a_confirmed_empty_inventory_permits_the_phone() {
        assert!(empty_inventory(true, 0));
        assert!(!empty_inventory(false, 0));
        assert!(!empty_inventory(true, u16::MAX));
        assert!(!readerless(pcsc::Error::ServiceStopped));
        assert!(!readerless(pcsc::Error::NoSmartcard));
    }
    use refineid_pcsc::ReaderId;

    #[test]
    fn only_a_continuously_clear_inventory_retains_the_remote_window() {
        let mut inventory = Inventory::default();
        let slot = |present, events| ReaderInfo {
            id: ReaderId::new("contact".to_owned()),
            card_present: present,
            card_mute: present,
            card_events: events,
        };
        let initial = 0;
        let inserted = initial + 1;
        let removed = inserted + 1;
        let missed_round_trip = removed + (removed - initial);
        assert_eq!(inventory.observe(None), Route::Suspended);
        assert_eq!(inventory.observe(Some(&[])), Route::New);
        assert_eq!(
            inventory.observe(Some(&[slot(false, initial)])),
            Route::Current
        );
        assert_eq!(
            inventory.observe(Some(&[slot(true, inserted)])),
            Route::Suspended
        );
        assert_eq!(inventory.observe(Some(&[slot(false, removed)])), Route::New);
        assert_eq!(
            inventory.observe(Some(&[slot(false, removed)])),
            Route::Current
        );
        assert_eq!(
            inventory.observe(Some(&[slot(false, missed_round_trip)])),
            Route::New
        );
        assert_eq!(inventory.observe(None), Route::Suspended);
        assert_eq!(inventory.observe(Some(&[])), Route::New);
    }

    #[test]
    fn a_terminal_withdrawal_cannot_be_undone_by_another_clear_inventory() {
        let mut state = [Route::New, Route::Current, Route::New, Route::Current].into_iter();
        let route = scope(move || state.next().expect("bounded observations"));
        assert!(!route.is_raised());
        assert!(!route.is_raised());
        assert!(route.is_raised());
        assert!(route.is_raised());
    }
}
