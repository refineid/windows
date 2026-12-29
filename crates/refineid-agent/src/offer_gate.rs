// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Serialize Personal-store changes with a PC/SC transition or MSI handoff.
//! Network calls and waiting for the close echo stay outside this lock.

use refineid_pcsc::ReaderInfo;
use refineid_rapp_core::engine::Withdrawal;
use refineid_windows_credential_store::routing::{Inventory, Route};
use std::sync::{Mutex, PoisonError};

#[derive(Debug, Default)]
struct State {
    inventory: Inventory,
    current: Option<Withdrawal>,
    closed: bool,
}

#[derive(Debug, Default)]
pub struct OfferGate(Mutex<State>);

impl OfferGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn permission(&self) -> Option<Withdrawal> {
        self.0.lock().ok()?.current.clone()
    }

    /// The calling thread supplies the already-decoded reader events.
    /// Tell the session thread only when its work has changed.
    pub fn observe(&self, inventory: Option<&[ReaderInfo]>, remove: impl FnOnce()) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return false;
        }
        let route = state.inventory.observe(inventory);
        if route == Route::Current {
            return false;
        }
        let previous = state.current.take();
        if let Some(active) = &previous {
            active.raise();
            remove();
        }
        if route == Route::New {
            state.current = Some(Withdrawal::new());
        }
        previous.is_some() || state.current.is_some()
    }

    pub fn change<T>(&self, change: impl FnOnce() -> T) -> Option<T> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return None;
        }
        let changed = change();
        drop(state);
        Some(changed)
    }

    pub fn close(&self, remove: impl FnOnce()) -> Option<Withdrawal> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        let old = state.current.take();
        if let Some(active) = &old {
            active.raise();
        }
        remove();
        drop(state);
        old
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::OfferGate;
    use refineid_pcsc::{ReaderId, ReaderInfo};

    fn slot(occupied: bool, events: u32) -> ReaderInfo {
        ReaderInfo {
            id: ReaderId::new("contact".to_owned()),
            card_present: occupied,
            card_events: events,
            card_mute: false,
        }
    }

    #[test]
    fn arrival_withdraws_before_probe_and_only_a_new_ticket_survives_removal() {
        let gate = OfferGate::new();
        let initial = 0;
        let inserted = initial + 1;
        let removed = inserted + 1;
        let missed_round_trip = removed + (removed - initial);
        let mut withdrawals = Vec::new();
        assert!(gate.permission().is_none());
        assert!(gate.observe(Some(&[slot(false, initial)]), || {
            withdrawals.push("unexpected")
        }));
        let reading = gate.permission().expect("empty reader");
        assert!(!gate.observe(Some(&[slot(false, initial)]), || {
            withdrawals.push("unexpected")
        }));
        assert!(!reading.is_raised());
        assert!(gate.observe(Some(&[slot(true, inserted)]), || {
            withdrawals.push("inserted")
        }));
        assert!(reading.is_raised());
        assert!(gate.permission().is_none());
        assert!(gate.observe(Some(&[slot(false, removed)]), || {
            withdrawals.push("unexpected")
        }));
        assert!(reading.is_raised());
        let next = gate.permission().expect("removed");
        assert!(!next.is_raised());
        assert!(gate.observe(Some(&[slot(false, missed_round_trip)]), || {
            withdrawals.push("missed")
        }));
        assert!(next.is_raised());
        let last = gate.permission().expect("clear again");
        assert!(gate.observe(None, || withdrawals.push("unknown")));
        assert!(last.is_raised());
        assert!(gate.permission().is_none());
        assert_eq!(withdrawals, ["inserted", "missed", "unknown"]);
    }

    #[test]
    fn a_change_after_the_close_does_nothing() {
        let gate = OfferGate::new();
        let _ = gate.close(|| {});
        assert!(!gate.observe(Some(&[]), || {}));
        assert!(gate.permission().is_none());
        assert_eq!(gate.change(|| "installed"), None);
    }

    #[test]
    fn a_change_before_the_close_runs() {
        let gate = OfferGate::new();
        assert_eq!(gate.change(|| "installed"), Some("installed"));
    }

    #[test]
    fn the_close_removes_after_an_install_under_way() {
        let gate = Arc::new(OfferGate::new());
        let events = Arc::new(Mutex::new(Vec::new()));
        let (entered, install_entered) = channel();
        let (release, install_released) = channel::<()>();

        let installing = {
            let gate = Arc::clone(&gate);
            let events = Arc::clone(&events);
            thread::spawn(move || {
                gate.change(|| {
                    entered.send(()).expect("the test waits for the install");
                    install_released
                        .recv()
                        .expect("the test releases the install");
                    events.lock().expect("events").push("install");
                })
            })
        };
        install_entered.recv().expect("the install holds the gate");

        let closing = {
            let gate = Arc::clone(&gate);
            let events = Arc::clone(&events);
            thread::spawn(move || gate.close(|| events.lock().expect("events").push("remove")))
        };
        assert!(!closing.is_finished());
        assert!(events.lock().expect("events").is_empty());

        release.send(()).expect("the install waits for its release");
        assert_eq!(installing.join().expect("install"), Some(()));
        let _ = closing.join().expect("close");
        assert_eq!(*events.lock().expect("events"), ["install", "remove"]);
        assert_eq!(gate.change(|| "installed"), None);
    }
}
