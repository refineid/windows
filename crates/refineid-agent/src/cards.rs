// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The agent's card watch (Windows STPA W-R-22): a FINEID card's propagated
//! entries stand in `CurrentUser\My` only while the card is in a reader of
//! this computer. At the agent's start and whenever a card arrives or leaves,
//! it removes every FINEID entry whose card is not in a reader. It touches no
//! card that the Card Module does not serve, and reads the ones it serves
//! through a read-only readiness probe and the silent Smart Card Key Storage Provider. After every pass
//! it brings the user's CA store in line with the cards in readers
//! (W-R-26, `card_cas`).

use std::ffi::CString;
use std::thread::sleep;
use std::time::{Duration, Instant};

use pcsc::{Context, Error as PcscError, PNP_NOTIFICATION, ReaderState, Scope, State};
use refineid_card_ops::document::{
    AuthenticationFile, AuthenticationReadiness, LocalAuthentication,
};
use refineid_dev_errors::insertion::{Stage, mark};
use refineid_pcsc::{
    DocumentSession as _, PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId, ReaderStatus,
};
use refineid_windows_credential_store::card_certificates::{
    AnswerToReset, CardRead, CardReaders, Pass, PersonalCardEntries, ReaderName, ReaderReading,
    ReadersReading, remove_entries_of_absent_cards,
};
use refineid_windows_credential_store::card_reading::{
    read_card, read_ready_card, served_by_card_module,
};

/// How long the watcher waits before judging again after a pass that
/// left the decision to a later one, unless a card arrives or leaves
/// first.
const RETRY_PAUSE: Duration = Duration::from_secs(10);
/// How long it waits before asking again for a smart card service that
/// is not running. Windows runs the service only while a reader is
/// attached.
const SERVICE_PAUSE: Duration = Duration::from_secs(5);
/// The least time between two readings of the readers while it waits,
/// so a reader that reports a change and then the same state again
/// cannot keep it busy.
const READING_INTERVAL: Duration = Duration::from_millis(500);

/// Windows takes a DWORD millisecond timeout. Split long issuer lifetimes
/// into finite waits and let the next pass recompute the wall-clock expiry.
const MAX_STATUS_WAIT: Duration = Duration::from_hours(24);

/// Registration changes are independent of PC/SC insertion events.
const REGISTRATION_REFRESH: Duration = Duration::from_mins(5);

/// Retry a busy insertion promptly once. Bound subsequent retries so that a
/// setup-only or persistently inaccessible card does not keep the reader busy.
#[derive(Default)]
struct Retry(Option<ReadersReading>);

impl Retry {
    fn pause(&mut self, seen: &ReadersReading) -> Duration {
        if self.0.as_ref() == Some(seen) {
            RETRY_PAUSE
        } else {
            self.0 = Some(seen.clone());
            READING_INTERVAL
        }
    }
}

#[test]
fn retry_is_prompt_only_once_per_insertion() {
    let mut retry = Retry::default();
    let first = ReadersReading::default();
    assert_eq!(retry.pause(&first), READING_INTERVAL);
    assert_eq!(retry.pause(&first), RETRY_PAUSE);
    let next = ReadersReading::new(vec![ReaderReading {
        name: ReaderName::try_from("contact".to_owned()).expect("reader"),
        card: Some(AnswerToReset::Reported(
            refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("fixture ATR"),
        )),
        card_events: 1,
    }]);
    assert_eq!(retry.pause(&next), READING_INTERVAL);
}

/// Check the empty store promptly and once more for delayed propagation.
/// Each wait is interruptible by an insertion.
#[derive(Default)]
enum EmptyChecks {
    #[default]
    Prompt,
    Delayed,
    Done,
}

impl EmptyChecks {
    const fn next_pause(&mut self) -> Option<Duration> {
        match self {
            Self::Prompt => {
                *self = Self::Delayed;
                Some(READING_INTERVAL)
            }
            Self::Delayed => {
                *self = Self::Done;
                Some(RETRY_PAUSE)
            }
            Self::Done => None,
        }
    }
}

#[test]
fn empty_checks_are_prompt_then_delayed_then_idle() {
    let mut checks = EmptyChecks::default();
    assert_eq!(checks.next_pause(), Some(READING_INTERVAL));
    assert_eq!(checks.next_pause(), Some(RETRY_PAUSE));
    assert_eq!(checks.next_pause(), None);
}

/// Removes the entries of absent cards now, and again after every
/// change of the readers.
pub fn watch() {
    let mut readers = PcscReaders::default();
    let mut presentations = crate::card_cas::Presentations::default();
    let mut retry = Retry::default();
    let mut empty_checks = EmptyChecks::default();
    loop {
        mark(Stage::Scan);
        readers.observed = None;
        let judged = pass(&mut readers);
        let observed = readers.observed.take();
        mark(Stage::Judged);
        let gaps = match &judged {
            Some(Pass::Judged { gaps, .. }) => gaps.as_slice(),
            _ => &[],
        };
        if let Some(seen) = judged.as_ref().and_then(Pass::readers)
            && presentations.present(seen, gaps, observed.as_ref(), || {
                readers.reading().as_ref() == Some(seen)
            }) == crate::card_cas::Publication::Retry
        {
            wait_for_change_or(seen, retry.pause(seen));
            continue;
        }
        match judged {
            Some(Pass::Judged { readers: seen, .. }) => {
                retry = Retry::default();
                if seen.readers().iter().any(|reader| reader.card.is_some()) {
                    empty_checks = EmptyChecks::default();
                    let delay = presentations
                        .refresh_after()
                        .map_or(REGISTRATION_REFRESH, |expiry| {
                            expiry.min(REGISTRATION_REFRESH)
                        });
                    wait_for_change_or(&seen, delay);
                } else {
                    let deadline = empty_checks
                        .next_pause()
                        .map(|delay| Instant::now() + delay);
                    if let Some(slot) = wait_until(&seen, deadline) {
                        empty_checks = EmptyChecks::default();
                        on_arrival(&slot, presentations.returning.as_ref());
                    }
                }
            }
            Some(Pass::Deferred {
                readers: Some(seen),
            }) => wait_for_change_or(&seen, retry.pause(&seen)),
            Some(Pass::Deferred { readers: None }) | None => sleep(RETRY_PAUSE),
        }
    }
}

/// Give Windows and the browser the reader. Any removal interrupts this
/// wait. Failed or unavailable notifications get only the settling delay.
fn on_arrival(
    slot: &ReaderReading,
    route: Option<&refineid_windows_credential_store::card_reading::ReturningCard>,
) {
    let pause = route
        .and_then(|candidate| {
            // Establish the context only after the notification. Every check
            // reads all slots afresh, including the insertion counters.
            let mut context = None;
            candidate.arrive(slot, || {
                let current = context
                    .get_or_insert_with(|| Context::establish(Scope::User).ok())
                    .as_ref()
                    .and_then(read_states)
                    .is_some_and(|(reading, _)| single_card(&reading) == Some(slot));
                mark(if current {
                    Stage::InventoryChecked
                } else {
                    Stage::InsertionChanged
                });
                current
            })
        })
        .map_or(READING_INTERVAL, |remaining| remaining.min(RETRY_PAUSE));
    if let Some(current) = inventory()
        && single_card(&current) == Some(slot)
    {
        wait_for_change_or(&current, pause);
    }
}

/// One pass over the user's Personal store; `None` when the store did
/// not open or failed.
fn pass(readers: &mut PcscReaders) -> Option<Pass> {
    let mut entries = match PersonalCardEntries::open() {
        Ok(entries) => entries,
        Err(error) => {
            refineid_dev_errors::report!(Agent, "personal store not opened", error);
            return None;
        }
    };
    match remove_entries_of_absent_cards(readers, &mut entries) {
        Ok(pass) => Some(pass),
        Err(error) => {
            refineid_dev_errors::report!(Agent, "card certificates not removed", error);
            None
        }
    }
}

/// Waits until the readers differ from `seen`, or `pause` passed.
fn wait_for_change_or(seen: &ReadersReading, pause: Duration) {
    let _ = wait_until(seen, Some(Instant::now() + pause));
}

/// Waits until the readers differ from `seen`, or `deadline` passed.
/// Every return follows a reading of the readers that differs from
/// `seen`, or the deadline, so a change between the pass's reading and
/// this wait is never missed: the card events count it.
fn wait_until(seen: &ReadersReading, deadline: Option<Instant>) -> Option<ReaderReading> {
    loop {
        let remaining = match deadline {
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(remaining) if !remaining.is_zero() => Some(remaining.min(MAX_STATUS_WAIT)),
                _ => return None,
            },
            None => None,
        };
        let Ok(context) = Context::establish(Scope::User) else {
            if *seen != ReadersReading::default() {
                return None;
            }
            sleep(remaining.map_or(SERVICE_PAUSE, |rest| rest.min(SERVICE_PAUSE)));
            continue;
        };
        // Subscribe to changes in the set of readers before enumerating.
        // Otherwise an attached reader can fall between the two baselines.
        let mut pnp = ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE);
        let _baseline = context.get_status_change(Duration::ZERO, core::slice::from_mut(&mut pnp));
        let (reading, mut states) = read_states(&context)?;
        if reading != *seen {
            return arrival(seen, &reading);
        }
        states.push(pnp);
        for state in &mut states {
            state.sync_current_state();
        }
        // A change, a timeout and a stopped service all end the wait
        // alike: the next reading says what happened.
        mark(Stage::Waiting);
        let _wake = context.get_status_change(remaining, &mut states);
        mark(Stage::Wake);
        // The wait array only describes previously known slots. A newly
        // attached reader may already contain the only card in the system.
        let (current, _) = read_states(&context)?;
        if current != *seen {
            return arrival(seen, &current);
        }
        // Throttle only duplicate notifications.
        let pause = deadline.map_or(READING_INTERVAL, |end| {
            end.saturating_duration_since(Instant::now())
                .min(READING_INTERVAL)
        });
        sleep(pause);
    }
}

/// An inventory change is only a reason to listen. The current service
/// must still confirm the live document before anything is published.
fn arrival(seen: &ReadersReading, current: &ReadersReading) -> Option<ReaderReading> {
    let candidate = newly_occupied(seen, current)?;
    (served_by_card_module(candidate.card.as_ref()?) == Some(true)).then(|| candidate.clone())
}

fn newly_occupied<'a>(
    seen: &ReadersReading,
    current: &'a ReadersReading,
) -> Option<&'a ReaderReading> {
    if seen.readers().iter().any(|reader| reader.card.is_some()) {
        return None;
    }
    single_card(current)
}

#[test]
fn arrival_uses_the_new_inventory_even_for_an_already_occupied_usb_reader() {
    let none = ReadersReading::default();
    let occupied = ReaderReading {
        name: ReaderName::try_from("contact".to_owned()).expect("reader"),
        card: Some(AnswerToReset::Reported(
            refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("fixture ATR"),
        )),
        card_events: 1,
    };
    let empty = ReadersReading::new(vec![ReaderReading {
        card: None,
        ..occupied.clone()
    }]);
    let attached = ReadersReading::new(vec![occupied.clone()]);
    assert_eq!(newly_occupied(&none, &attached), Some(&occupied));
    assert_eq!(newly_occupied(&empty, &attached), Some(&occupied));
    assert_eq!(newly_occupied(&none, &empty), None);
    assert_eq!(newly_occupied(&attached, &none), None);
    assert_eq!(newly_occupied(&attached, &attached), None);
    let replacement = ReadersReading::new(vec![ReaderReading {
        name: ReaderName::try_from("another".to_owned()).expect("reader"),
        ..occupied
    }]);
    assert_eq!(newly_occupied(&attached, &replacement), None);
}

/// The readers of this computer, read through PC/SC, and their cards,
/// read through the Smart Card Key Storage Provider.
#[derive(Default)]
struct PcscReaders {
    before: Option<ReadersReading>,
    observed: Option<(
        ReaderReading,
        refineid_windows_credential_store::card_certificates::ProviderPair,
    )>,
}

fn single_card(readers: &ReadersReading) -> Option<&ReaderReading> {
    let mut occupied = readers.readers().iter().filter(|r| r.card.is_some());
    let reader = occupied.next()?;
    reader.name.as_str()?;
    let Some(AnswerToReset::Reported(_)) = reader.card else {
        return None;
    };
    (reader.card_events != 0 && occupied.next().is_none()).then_some(reader)
}

#[test]
fn only_one_occupied_slot_with_an_event_count_can_use_an_early_read() {
    let slot = |name: &str, card_events| ReaderReading {
        name: ReaderName::try_from(name.to_owned()).expect("reader"),
        card: Some(AnswerToReset::Reported(
            refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("fixture ATR"),
        )),
        card_events,
    };
    let a = slot("A", 1);
    let b = slot("B", 1);
    assert_eq!(single_card(&ReadersReading::default()), None);
    assert_eq!(single_card(&ReadersReading::new(vec![slot("A", 0)])), None);
    assert_eq!(
        single_card(&ReadersReading::new(vec![a.clone(), b.clone()])),
        None
    );
    for response in [AnswerToReset::Missing, AnswerToReset::Malformed] {
        let other = ReaderReading {
            card: Some(response),
            ..b.clone()
        };
        assert_eq!(single_card(&ReadersReading::new(vec![other.clone()])), None);
        assert_eq!(
            single_card(&ReadersReading::new(vec![a.clone(), other])),
            None
        );
    }
    let empty = ReaderReading { card: None, ..b };
    assert_eq!(
        single_card(&ReadersReading::new(vec![a.clone(), empty])),
        Some(&a)
    );
}

fn inventory() -> Option<ReadersReading> {
    match Context::establish(Scope::User) {
        Ok(context) => read_states(&context).map(|(reading, _)| reading),
        Err(PcscError::NoService | PcscError::ServiceStopped) => Some(ReadersReading::default()),
        Err(_) => None,
    }
}

impl CardReaders for PcscReaders {
    fn reading(&mut self) -> Option<ReadersReading> {
        self.before = inventory();
        self.before.clone()
    }

    fn certificates(&mut self, reader: &ReaderName, card: &AnswerToReset) -> CardRead {
        // An empty KSP result alone is ambiguous. A factory observation
        // from the named reader can positively explain why it has no
        // publishable containers. The pass rechecks the full inventory
        // before removing anything, including the per-slot event counts.
        if served_by_card_module(card) == Some(true)
            && let Some(local) = local_authentication(reader)
        {
            if local.readiness() == AuthenticationReadiness::AwaitingActivation {
                return CardRead::AwaitingActivation;
            }
            if let Some(offer) = local.into_offer() {
                mark(Stage::Ready);
                if let Some(before) = &self.before
                    && let Some(slot) = single_card(before)
                    && slot.name == *reader
                    && slot.card.as_ref() == Some(card)
                {
                    let result = read_ready_card(reader, card, &offer);
                    if let CardRead::Linked(pair) = &result {
                        self.observed = Some((slot.clone(), pair.clone()));
                    }
                    return result;
                }
                return read_ready_card(reader, card, &offer);
            }
        }
        read_card(reader, card)
    }
}

/// Time only Core's public read channel. The channel rejects credentials.
/// No command, response, size or status is passed to the tracer.
struct TimedRead<'a>(refineid_pcsc::PcscReadCard<'a>);

impl refineid_apdu::CardTransport for TimedRead<'_> {
    type Error = refineid_pcsc::PcscError;

    fn transmit(
        &mut self,
        command: &refineid_apdu::CommandApdu,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        mark(Stage::Exchange);
        let result = self.0.transmit(command);
        mark(Stage::Response);
        result
    }

    fn transmit_credential(
        &mut self,
        command: refineid_apdu::CredentialCommand,
    ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
        self.0.transmit_credential(command)
    }
}

fn local_authentication(reader: &ReaderName) -> Option<LocalAuthentication> {
    mark(Stage::Readiness);
    let reader_id = ReaderId::new(reader.as_str()?.to_owned());
    let channel = PcscBackend
        .open_session(&reader_id, ReaderAccessCap::Read)
        .ok()?;
    mark(Stage::Connected);
    let read = channel.read_document(|tx| {
        mark(Stage::Channel);
        let result =
            LocalAuthentication::read(&mut TimedRead(tx), AuthenticationFile::Primary).ok();
        mark(Stage::ReadDone);
        result
    });
    match read {
        Ok(local) => local,
        Err(refineid_pcsc::PcscError::Pcsc(PcscError::ResetCard)) => {
            mark(Stage::Reset);
            None
        }
        Err(_) => {
            mark(Stage::SessionError);
            None
        }
    }
}

/// Every reader's state now, touching no card, with the states it was
/// read from; `None` when a reader's state is not known.
fn read_states(context: &Context) -> Option<(ReadersReading, Vec<ReaderState>)> {
    mark(Stage::Inventory);
    let names: Vec<CString> = match context.list_readers_owned() {
        Ok(names) => names,
        Err(PcscError::NoReadersAvailable | PcscError::NoService | PcscError::ServiceStopped) => {
            Vec::new()
        }
        Err(_) => return None,
    };
    let mut states: Vec<ReaderState> = names
        .into_iter()
        .map(|name| ReaderState::new(name, State::UNAWARE))
        .collect();
    // A zero wait that timed out leaves a state Windows did not report as
    // the caller passed it, without `CHANGED`.
    let mut answered = true;
    if !states.is_empty() {
        match context.get_status_change(Duration::ZERO, &mut states) {
            Ok(()) => {}
            Err(PcscError::Timeout) => answered = false,
            Err(_) => return None,
        }
    }
    // Keep every native state in the PC/SC wait set. Only Core's physical
    // slots belong to the inventory used for selection and reconciliation.
    let mut readers = Vec::with_capacity(states.len());
    for state in &states {
        let Some(slot) = ReaderStatus::from_pcsc(state, answered).ok()? else {
            continue;
        };
        let card = if slot.card_present() {
            Some(match state.atr() {
                [] => AnswerToReset::Missing,
                wire => refineid_atr::Atr::new(wire)
                    .map_or(AnswerToReset::Malformed, AnswerToReset::Reported),
            })
        } else {
            None
        };
        readers.push(ReaderReading {
            name: ReaderName::from_pcsc(state.name()),
            card_events: slot.card_events(),
            card,
        });
    }
    Some((ReadersReading::new(readers), states))
}
