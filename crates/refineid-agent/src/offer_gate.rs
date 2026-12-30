// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Serialize Personal-store changes with a PC/SC transition or MSI handoff.
//! Network calls and waiting for the close echo stay outside this lock.

use refineid_pcsc::ReaderInfo;
use refineid_rapp_core::engine::Withdrawal;
use refineid_rapp_core::identity::ReportedCard;
use refineid_rapp_core::ids::PairId;
use refineid_windows_credential_store::routing::{Inventory, Route};
use std::sync::{Mutex, PoisonError};

#[derive(Debug, Default)]
struct State {
    inventory: Inventory,
    current: Option<Withdrawal>,
    serving: Option<PairId>,
    closed: bool,
    queue: Withdrawal,
    published: Option<ReportedCard>,
    cleanup_pending: bool,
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

    /// A queued signature belongs to the offer visible at submission,
    /// even if the same card subsequently returns to this phone.
    pub fn job(&self, matches: impl FnOnce(ReportedCard) -> bool) -> Option<Withdrawal> {
        let state = self.0.lock().ok()?;
        matches(state.published?).then(|| state.queue.clone())
    }

    pub fn expire_jobs(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut state.queue).raise();
    }

    pub fn published(&self) -> Option<ReportedCard> {
        self.0.lock().ok()?.published
    }

    /// The caller rechecks before retrying local propagation. Even when
    /// the first removal failed the old ticket is permanently withdrawn.
    pub fn cleaned(&self) -> bool {
        self.0.lock().is_ok_and(|state| !state.cleanup_pending)
    }

    pub fn observe(&self, inventory: Option<&[ReaderInfo]>, remove: impl FnOnce() -> bool) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return false;
        }
        let route = state.inventory.observe(inventory);
        if route == Route::Current && !state.cleanup_pending {
            return false;
        }
        state.serving = None;
        let previous = state.current.take();
        if let Some(active) = &previous {
            active.raise();
        }
        if previous.is_some() || state.cleanup_pending {
            state.remove(remove);
        }
        if route != Route::Suspended && !state.cleanup_pending {
            state.current = Some(Withdrawal::new());
        }
        previous.is_some() || state.current.is_some()
    }

    /// Only successful publication creates an offer. The publication and
    /// registration are atomic with respect to local arrival and shutdown.
    pub fn change<T>(&self, change: impl FnOnce(&mut Option<ReportedCard>) -> T) -> Option<T> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed || state.cleanup_pending {
            return None;
        }
        let changed = change(&mut state.published);
        drop(state);
        Some(changed)
    }

    pub fn withdraw(&self, remove: impl FnOnce() -> bool) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.closed {
            state.remove(remove);
        }
    }

    /// The snapshot is taken under the same lock as publication. Nothing
    /// learned earlier by a delayed file notification can cancel a new link.
    pub fn bind(&self, pair: PairId, valid: impl FnOnce() -> bool) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.current.is_none() || !valid() {
            return false;
        }
        state.serving = Some(pair);
        true
    }

    /// Check active searches too, including a search without a published leaf.
    pub fn reconcile(
        &self,
        inspect: impl FnOnce(Option<ReportedCard>) -> (Option<PairId>, bool),
        remove: impl FnOnce() -> bool,
    ) -> bool {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return false;
        }
        let (serving, retain) = inspect(state.published);
        let replaced = state.serving.is_some() && state.serving != serving;
        if replaced {
            state.serving = None;
            if let Some(old) = &mut state.current {
                std::mem::take(old).raise();
            }
        }
        if replaced || state.cleanup_pending || (state.published.is_some() && !retain) {
            state.remove(remove);
            drop(state);
            return true;
        }
        false
    }

    pub fn close(&self, remove: impl FnOnce() -> bool) -> Option<Withdrawal> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        let old = state.current.take();
        if let Some(active) = &old {
            active.raise();
        }
        state.remove(remove);
        drop(state);
        old
    }
}

impl State {
    fn remove(&mut self, remove: impl FnOnce() -> bool) {
        self.published = None;
        std::mem::take(&mut self.queue).raise();
        self.cleanup_pending = !remove();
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
            withdrawals.push("unexpected");
            true
        }));
        let reading = gate.permission().expect("empty reader");
        assert!(!gate.observe(Some(&[slot(false, initial)]), || {
            withdrawals.push("unexpected");
            true
        }));
        assert!(!reading.is_raised());
        assert!(gate.observe(Some(&[slot(true, inserted)]), || {
            withdrawals.push("inserted");
            true
        }));
        assert!(reading.is_raised());
        assert!(gate.permission().is_none());
        assert!(gate.observe(Some(&[slot(false, removed)]), || {
            withdrawals.push("unexpected");
            true
        }));
        assert!(reading.is_raised());
        let next = gate.permission().expect("removed");
        assert!(!next.is_raised());
        assert!(gate.observe(Some(&[slot(false, missed_round_trip)]), || {
            withdrawals.push("missed");
            true
        }));
        assert!(next.is_raised());
        let last = gate.permission().expect("clear again");
        assert!(gate.observe(None, || {
            withdrawals.push("unknown");
            true
        }));
        assert!(last.is_raised());
        assert!(gate.permission().is_none());
        assert_eq!(withdrawals, ["inserted", "missed", "unknown"]);
    }

    #[test]
    fn no_job_can_be_queued_before_publication() {
        let gate = OfferGate::new();
        assert!(gate.observe(Some(&[]), || true));
        assert!(gate.published().is_none());
        assert!(gate.job(|_| true).is_none());
        gate.withdraw(|| true);
        assert!(gate.cleaned());
    }

    #[test]
    fn a_failed_cleanup_retries_on_an_unchanged_occupied_inventory() {
        let gate = OfferGate::new();
        assert!(gate.observe(Some(&[]), || true));
        let old = gate.permission().expect("clear readers");
        assert!(gate.observe(Some(&[slot(true, 1)]), || false));
        assert!(old.is_raised());
        assert!(!gate.cleaned());
        assert!(gate.permission().is_none());
        assert!(!gate.observe(Some(&[slot(true, 1)]), || true));
        assert!(gate.cleaned());
        assert!(gate.permission().is_none());
        assert!(gate.observe(Some(&[]), || true));
        assert!(gate.permission().is_some());
        assert!(old.is_raised());
    }

    #[test]
    fn a_returning_identity_cannot_run_a_job_queued_before_the_swap() {
        let gate = OfferGate::new();
        assert!(gate.observe(Some(&[]), || true));
        let old = gate.0.lock().expect("queue").queue.clone();
        gate.expire_jobs();
        gate.expire_jobs();
        assert!(old.is_raised());
        assert!(!gate.0.lock().expect("queue").queue.is_raised());
        assert!(!gate.permission().expect("clear readers").is_raised());
    }

    #[test]
    fn forgetting_a_phone_interrupts_discovery_even_without_a_published_certificate() {
        let gate = OfferGate::new();
        assert!(gate.observe(Some(&[]), || true));
        let searching = gate.permission().expect("clear readers");
        let pair = super::PairId::from_array(*b"synthetic pair 1");
        assert!(gate.bind(pair, || true));
        assert!(!gate.reconcile(|_| (Some(pair), true), || true));
        assert!(!searching.is_raised());
        assert!(gate.reconcile(|_| (None, false), || true));
        assert!(searching.is_raised());
        assert!(!gate.permission().expect("new search").is_raised());
    }

    #[test]
    fn a_change_after_the_close_does_nothing() {
        let gate = OfferGate::new();
        let _ = gate.close(|| true);
        assert!(!gate.observe(Some(&[]), || true));
        assert!(gate.permission().is_none());
        assert_eq!(gate.change(|_| "installed"), None);
    }

    #[test]
    fn a_change_before_the_close_runs() {
        let gate = OfferGate::new();
        assert_eq!(gate.change(|_| "installed"), Some("installed"));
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
                gate.change(|_| {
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
            thread::spawn(move || {
                gate.close(|| {
                    events.lock().expect("events").push("remove");
                    true
                })
            })
        };
        assert!(!closing.is_finished());
        assert!(events.lock().expect("events").is_empty());

        release.send(()).expect("the install waits for its release");
        assert_eq!(installing.join().expect("install"), Some(()));
        let _ = closing.join().expect("close");
        assert_eq!(*events.lock().expect("events"), ["install", "remove"]);
        assert_eq!(gate.change(|_| "installed"), None);
    }
}
