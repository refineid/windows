// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! The agent's card watch (Windows STPA W-R-22): a FINEID card's propagated
//! entries stand in `CurrentUser\My` only while the card is in a reader of
//! this computer. At the agent's start and whenever a card arrives or leaves,
//! it removes every FINEID entry whose card is not in a reader. It touches no
//! card that the Card Module does not serve, and reads the ones it serves
//! through one Core publication snapshot. Only an authentication gap needs
//! a silent query of the reader-qualified KSP key. After every pass
//! it brings the user's CA store in line with the cards in readers
//! (W-R-26, `card_cas`).

use std::ffi::CString;
use std::thread::sleep;
use std::time::{Duration, Instant};

use pcsc::{Context, Error as PcscError, PNP_NOTIFICATION, ReaderState, Scope, State};
use refineid_card_ops::document::{
    AuthenticationFile, AuthenticationReadiness, IdentityDocument, LocalAuthentication,
    LocalDocumentReader,
};
use refineid_dev_errors::insertion::{Stage, mark};
use refineid_pcsc::{
    DocumentSession as _, PcscBackend, ReaderAccessCap, ReaderBackend as _, ReaderId, ReaderInfo,
    ReaderStatus,
};
use refineid_windows_credential_store::card_certificates::{
    AnswerToReset, CardCertificate, CardRead, CardReaders, Pass, PersonalCardEntries, ReaderName,
    ReaderReading, ReadersReading, SigningRead, remove_entries_of_absent_cards,
};
use refineid_windows_credential_store::card_service::{Installer, Reconnect, installer};
use refineid_windows_driver_probe::{Registration, RegistrationWatch, card_module};

/// How long the watcher waits before judging again after a pass that
/// left the decision to a later one, unless a card arrives or leaves
/// first.
const RETRY_PAUSE: Duration = Duration::from_secs(10);
/// Back off after a failed ordinary demand start (e.g. no readers).
const SERVICE_PAUSE: Duration = Duration::from_secs(5);
/// The least time between two readings of the readers while it waits,
/// so a reader that reports a change and then the same state again
/// cannot keep it busy.
const READING_INTERVAL: Duration = Duration::from_millis(500);

/// Windows takes a DWORD millisecond timeout. Split long issuer lifetimes
/// into finite waits and let the next pass recompute the wall-clock expiry.
const MAX_STATUS_WAIT: Duration = Duration::from_hours(24);

/// Full refresh fallback if Windows cannot report registration changes.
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
    loop {
        if may_connect(Reconnect::observe, sleep) {
            let context = match Context::establish(Scope::User) {
                Ok(context) => context,
                Err(error) => {
                    let absent = refineid_windows_credential_store::routing::readerless(error);
                    crate::session::readers(absent.then_some(&[]));
                    sleep(SERVICE_PAUSE);
                    continue;
                }
            };
            let Err(Interrupted) = watch_connected(&context);
            crate::session::readers(None);
        } else {
            crate::session::readers(None);
        }
        // No context, certificate store or reader handle survives this wait.
        sleep(READING_INTERVAL);
    }
}

/// A restricted SCM must neither trigger an immediate demand start nor
/// permanently disable recovery. After normal service backoff, check again.
/// A known transition or active installer always takes precedence.
fn may_connect(mut observe: impl FnMut() -> Reconnect, wait: impl FnOnce(Duration)) -> bool {
    match observe() {
        Reconnect::Connect => true,
        Reconnect::Defer => false,
        Reconnect::Unconfirmed => {
            wait(SERVICE_PAUSE);
            observe() != Reconnect::Defer
        }
    }
}

#[test]
fn restricted_status_backs_off_and_rechecks_before_demand_start() {
    for (second, allowed) in [
        (Reconnect::Defer, false),
        (Reconnect::Connect, true),
        (Reconnect::Unconfirmed, true),
    ] {
        let mut observations = [Reconnect::Unconfirmed, second].into_iter();
        let mut waited = None;
        assert_eq!(
            may_connect(
                || observations.next().expect("two observations"),
                |delay| waited = Some(delay)
            ),
            allowed
        );
        assert_eq!(waited, Some(SERVICE_PAUSE));
    }
}

/// End this inventory lifetime before trying a new connection.
struct Interrupted;

/// A reader event count is meaningful only within one resource manager
/// lifetime. Lose the context and we must rediscover every insertion and
/// provider binding, even if the reader name, ATR and count all recur.
fn watch_connected(context: &Context) -> Result<core::convert::Infallible, Interrupted> {
    let mut presentations = crate::card_cas::Presentations::default();
    let mut signers = Vec::new();
    let mut retry = Retry::default();
    let mut empty_checks = EmptyChecks::default();
    loop {
        context.is_valid().map_err(|_| Interrupted)?;
        mark(Stage::Scan);
        let Some(snapshot) = inventory(context) else {
            signers.clear();
            sleep(RETRY_PAUSE);
            continue;
        };
        signers.retain(|proof: &VerifiedSigner| snapshot.readers().contains(&proof.insertion));
        presentations.observe(&snapshot);
        let Some(mut readers) = PcscReaders::discover(context, &snapshot, &mut signers) else {
            wait_for_change_or(context, &snapshot, retry.pause(&snapshot))?;
            continue;
        };
        let judged = pass(&mut readers);
        mark(Stage::Judged);
        context.is_valid().map_err(|_| Interrupted)?;
        let gaps = match &judged {
            Some(Pass::Judged { gaps, .. } | Pass::Deferred { gaps, .. }) => gaps.as_slice(),
            _ => &[],
        };
        if !readers.bindings_current() {
            wait_for_change_or(context, &snapshot, retry.pause(&snapshot))?;
            continue;
        }
        if let Some(seen) = judged.as_ref().and_then(Pass::readers)
            && presentations.present(
                seen,
                gaps,
                readers.discovery.registry(),
                &readers.bindings,
                || inventory(context).as_ref() == Some(seen) && readers.bindings_current(),
            ) == crate::card_cas::Publication::Retry
        {
            wait_for_change_or(context, seen, retry.pause(seen))?;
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
                    wait_until(
                        context,
                        &seen,
                        Some(Instant::now() + delay),
                        readers.registrations.as_ref(),
                    )?;
                } else {
                    let deadline = empty_checks
                        .next_pause()
                        .map(|delay| Instant::now() + delay);
                    if let Some(slot) = wait_until(context, &seen, deadline, None)? {
                        empty_checks = EmptyChecks::default();
                        on_arrival(context, &slot, presentations.returning.as_ref())?;
                    }
                }
            }
            Some(Pass::Deferred {
                readers: Some(seen),
                ..
            }) => wait_for_change_or(context, &seen, retry.pause(&seen))?,
            Some(Pass::Deferred { readers: None, .. }) | None => {
                wait_for_change_or(context, &snapshot, retry.pause(&snapshot))?;
            }
        }
    }
}

/// Give Windows and the browser the reader. Any removal interrupts this
/// wait. Failed or unavailable notifications get only the settling delay.
fn on_arrival(
    context: &Context,
    slot: &ReaderReading,
    route: Option<&refineid_windows_credential_store::card_reading::ReturningCard>,
) -> Result<(), Interrupted> {
    let pause = route
        .and_then(|candidate| {
            candidate.arrive(slot, |atr| {
                let current = read_states(context)
                    .is_some_and(|(reading, _)| single_card(&reading) == Some(slot));
                mark(if current {
                    Stage::InventoryChecked
                } else {
                    Stage::InsertionChanged
                });
                current && card_module(atr) == Registration::Installed
            })
        })
        .map_or(READING_INTERVAL, |remaining| remaining.min(RETRY_PAUSE));
    if let Some(current) = inventory(context)
        && single_card(&current) == Some(slot)
    {
        wait_for_change_or(context, &current, pause)?;
    }
    Ok(())
}

/// One pass over the user's Personal store; `None` when the store did
/// not open or failed.
fn pass(readers: &mut PcscReaders<'_>) -> Option<Pass> {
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

/// A timeout leaves the context usable. Losing the service does not.
const fn check_wait(wake: Result<(), PcscError>) -> Result<(), Interrupted> {
    match wake {
        Ok(()) | Err(PcscError::Timeout) => Ok(()),
        Err(_) => Err(Interrupted),
    }
}

/// Waits until the readers differ from `seen`, or `pause` passed.
fn wait_for_change_or(
    context: &Context,
    seen: &ReadersReading,
    pause: Duration,
) -> Result<(), Interrupted> {
    wait_until(context, seen, Some(Instant::now() + pause), None)?;
    Ok(())
}

/// Waits until the readers differ from `seen`, or `deadline` passed.
/// A failed wait ends the connection before any further reader calls.
fn wait_until(
    context: &Context,
    seen: &ReadersReading,
    deadline: Option<Instant>,
    registrations: Option<&RegistrationWatch>,
) -> Result<Option<ReaderReading>, Interrupted> {
    loop {
        // Subscribe to changes in the set of readers before enumerating.
        // Otherwise an attached reader can fall between the two baselines.
        let mut pnp = ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE);
        check_wait(context.get_status_change(Duration::ZERO, core::slice::from_mut(&mut pnp)))?;
        let (reading, mut states) = read_states(context).ok_or(Interrupted)?;
        if reading != *seen {
            return Ok(arrival(seen, &reading));
        }
        states.push(pnp);
        for state in &mut states {
            state.sync_current_state();
        }
        mark(Stage::Waiting);
        // PC/SC cannot wait on a registry event. With a card seated, check
        // the latched event at the existing retry interval without scanning
        // the card. Reader changes still interrupt each wait immediately.
        let wake = loop {
            if registrations.is_some_and(|watch| !watch.unchanged()) {
                return Ok(None);
            }
            let limit = if registrations.is_some() {
                RETRY_PAUSE
            } else {
                MAX_STATUS_WAIT
            };
            let remaining =
                deadline.map(|end| end.saturating_duration_since(Instant::now()).min(limit));
            if remaining == Some(Duration::ZERO) {
                return Ok(None);
            }
            match context.get_status_change(remaining, &mut states) {
                Err(PcscError::Timeout) => {}
                result => break result,
            }
        };
        mark(Stage::Wake);
        check_wait(wake)?;
        // The wait array only describes previously known slots. A newly
        // attached reader may already contain the only card in the system.
        let (current, _) = read_states(context).ok_or(Interrupted)?;
        if current != *seen {
            return Ok(arrival(seen, &current));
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
    (card_module(candidate.card.as_ref()?) == Registration::Installed).then(|| candidate.clone())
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

/// Public evidence for cleanup alone. Discard on insertion change or PC/SC loss.
struct VerifiedSigner {
    insertion: ReaderReading,
    authentication: CardCertificate,
    signing: CardCertificate,
}

/// An unreadable provider must not hide a different reader's document.
#[derive(Default, PartialEq, Eq)]
pub struct Bindings<'a> {
    pub(super) registered: Vec<(&'a str, &'a refineid_atr::Atr)>,
    pub(super) uncertain: Vec<&'a ReaderName>,
}

impl<'a> Bindings<'a> {
    fn current(&self, snapshot: &'a ReadersReading, watch: Option<&RegistrationWatch>) -> bool {
        watch.map_or_else(
            // Restricted registry access must not turn a failed subscription
            // into proof that the bindings used for discovery still hold.
            || Self::read(snapshot, card_module) == *self,
            RegistrationWatch::unchanged,
        )
    }

    pub(super) fn unread(&self, name: &ReaderName) -> bool {
        self.uncertain.contains(&name)
    }

    fn read(
        snapshot: &'a ReadersReading,
        mut lookup: impl FnMut(&AnswerToReset) -> Registration,
    ) -> Self {
        let mut bindings = Self::default();
        for reader in snapshot.readers() {
            if let Some(atr @ AnswerToReset::Reported(response)) = &reader.card {
                match (lookup(atr), reader.name.as_str()) {
                    (Registration::Installed, Some(name)) => {
                        bindings.registered.push((name, response));
                    }
                    (Registration::Missing, _) => {}
                    _ => bindings.uncertain.push(&reader.name),
                }
            }
        }
        bindings
    }
}

#[test]
fn an_unreadable_provider_does_not_hide_another_slot() {
    let slots = ReadersReading::new(
        ["A", "B"]
            .map(|name| ReaderReading {
                name: ReaderName::try_from(name.to_owned()).expect("reader"),
                card: Some(AnswerToReset::Reported(
                    refineid_atr::Atr::new(refineid_atr::MINIMAL_DIRECT_ATR).expect("fixture ATR"),
                )),
                card_events: 1,
            })
            .into(),
    );
    let mut answers = [Registration::Unknown, Registration::Installed].into_iter();
    let bindings = Bindings::read(&slots, |_| answers.next().expect("two readers"));
    assert!(bindings.unread(&slots.readers()[0].name));
    assert!(!bindings.unread(&slots.readers()[1].name));
    assert_eq!(bindings.registered.len(), 1);
    assert_eq!(bindings.registered[0].0, "B");
}

/// One Core publication snapshot, bound to the PC/SC inventory used to
/// admit its sources. Never reuse it across insertion events.
struct PcscReaders<'a> {
    context: &'a Context,
    registrations: Option<RegistrationWatch>,
    bindings: Bindings<'a>,
    snapshot: &'a ReadersReading,
    signers: &'a mut Vec<VerifiedSigner>,
    discovery: LocalDocumentReader<PcscBackend>,
}

impl<'a> PcscReaders<'a> {
    fn bindings_current(&self) -> bool {
        self.bindings
            .current(self.snapshot, self.registrations.as_ref())
    }

    fn discover(
        context: &'a Context,
        snapshot: &'a ReadersReading,
        signers: &'a mut Vec<VerifiedSigner>,
    ) -> Option<Self> {
        let registrations = RegistrationWatch::observe();
        let mut discovery = LocalDocumentReader::new(PcscBackend);
        let bindings = Bindings::read(snapshot, card_module);
        let registered = &bindings.registered;
        if !registered.is_empty() {
            mark(Stage::Discovery);
            discovery
                .refresh_bundles_with_can(
                    |id| {
                        // Core calls this after its inventory, immediately before
                        // opening each reader. Do not start a public selection
                        // on evidence superseded during enumeration.
                        registered.iter().any(|(name, _)| *name == id.as_str())
                            && installer() != Installer::Active
                            && bindings.current(snapshot, registrations.as_ref())
                    },
                    |id, card| {
                        registered.iter().any(|(name, atr)| {
                            *name == id.as_str()
                                && card.atr().is_ok_and(|observed| *atr == &observed)
                        })
                    },
                    |profile| {
                        refineid_windows_credential_store::read_can(&profile.pcsc_atr())
                            .ok()
                            .flatten()
                    },
                )
                .ok()?;
            mark(Stage::Discovered);
        }
        Some(Self {
            context,
            registrations,
            bindings,
            snapshot,
            signers,
            discovery,
        })
    }
}

pub fn single_card(readers: &ReadersReading) -> Option<&ReaderReading> {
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

fn inventory(context: &Context) -> Option<ReadersReading> {
    read_states(context).map(|(reading, _)| reading)
}

impl CardReaders for PcscReaders<'_> {
    fn reading(&mut self) -> Option<ReadersReading> {
        inventory(self.context).filter(|live| live == self.snapshot && self.bindings_current())
    }

    fn certificates(&mut self, reader: &ReaderName, card: &AnswerToReset) -> CardRead {
        if self.bindings.unread(reader) {
            return CardRead::Unread;
        }
        match card {
            AnswerToReset::Malformed => return CardRead::Unread,
            AnswerToReset::Reported(atr)
                if self
                    .bindings
                    .registered
                    .iter()
                    .any(|(name, response)| Some(*name) == reader.as_str() && *response == atr) => {
            }
            _ => return CardRead::NotServed,
        }
        let registry = self.discovery.registry();
        let Some(source) = registry
            .documents()
            .iter()
            .flat_map(IdentityDocument::sources)
            .find(|source| Some(source.insertion().reader().as_str()) == reader.as_str())
        else {
            return CardRead::Unread;
        };
        if let Some(bundle) = registry.eligible_bundle(source.insertion()) {
            mark(Stage::Ready);
            return CardRead::Authentication(bundle.certificate().clone());
        }
        // In-place activation need not bump the PC/SC counter. Reconfirm
        // setup on a fresh channel before authorising any deletion.
        if source.authentication() == AuthenticationReadiness::AwaitingActivation
            && read_local(reader, |local, _| Some(local.readiness()))
                == Some(AuthenticationReadiness::AwaitingActivation)
        {
            return CardRead::AwaitingActivation;
        }
        CardRead::Unread
    }

    fn signing_for_cleanup(&mut self, reader: &ReaderName, auth: &CardCertificate) -> SigningRead {
        let Some(insertion) = self.snapshot.readers().iter().find(|r| &r.name == reader) else {
            return SigningRead::Unread;
        };
        if let Some(proof) = self
            .signers
            .iter()
            .find(|proof| &proof.insertion == insertion && &proof.authentication == auth)
        {
            return SigningRead::Present(proof.signing.clone());
        }
        self.signers.retain(|proof| proof.insertion.name != *reader);
        let result = read_local(reader, |local, channel| {
            if local.certificate() != auth || local.readiness() != AuthenticationReadiness::Ready {
                return None;
            }
            mark(Stage::QualifiedRead);
            let signing = local.read_qualified(channel).ok()?;
            mark(Stage::QualifiedReady);
            Some(signing.map_or(SigningRead::Absent, SigningRead::Present))
        })
        .unwrap_or(SigningRead::Unread);
        if let SigningRead::Present(signing) = &result {
            self.signers.push(VerifiedSigner {
                insertion: insertion.clone(),
                authentication: auth.clone(),
                signing: signing.clone(),
            });
        }
        result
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

fn read_local<T>(
    reader: &ReaderName,
    inspect: impl FnOnce(LocalAuthentication, &mut TimedRead<'_>) -> Option<T>,
) -> Option<T> {
    mark(Stage::Readiness);
    let reader_id = ReaderId::new(reader.as_str()?.to_owned());
    let channel = PcscBackend
        .open_session(&reader_id, ReaderAccessCap::Read)
        .ok()?;
    mark(Stage::Connected);
    let read = channel.read_document(|tx| {
        mark(Stage::Channel);
        let mut channel = TimedRead(tx);
        let result = LocalAuthentication::read(&mut channel, AuthenticationFile::Primary)
            .ok()
            .and_then(|local| inspect(local, &mut channel));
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

/// A stopped resource manager cannot attest that a reader left.
fn reader_names(result: Result<Vec<CString>, PcscError>) -> Option<Vec<CString>> {
    match result {
        Ok(names) => Some(names),
        Err(PcscError::NoReadersAvailable) => Some(Vec::new()),
        Err(_) => None,
    }
}

#[test]
fn service_loss_interrupts_the_wait_without_reporting_departure() {
    for error in [PcscError::NoService, PcscError::ServiceStopped] {
        assert!(check_wait(Err(error)).is_err());
        assert_eq!(reader_names(Err(error)), None);
    }
    assert!(check_wait(Err(PcscError::Timeout)).is_ok());
    assert_eq!(
        reader_names(Err(PcscError::NoReadersAvailable)),
        Some(Vec::new())
    );
}

/// Every reader's state now, touching no card, with the states it was
/// read from; `None` when a reader's state is not known.
fn read_states(context: &Context) -> Option<(ReadersReading, Vec<ReaderState>)> {
    let snapshot = read_inventory(context);
    if snapshot.is_none() {
        crate::session::readers(None);
    }
    snapshot
}

fn read_inventory(context: &Context) -> Option<(ReadersReading, Vec<ReaderState>)> {
    mark(Stage::Inventory);
    let names = reader_names(context.list_readers_owned())?;
    let mut states: Vec<ReaderState> = names
        .into_iter()
        .filter(|name| !name.to_str().is_ok_and(ReaderStatus::is_internal_slot))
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
    // Keep the remaining states in the PC/SC wait set. Only Core's physical
    // slots belong to the inventory used for selection and reconciliation.
    let mut readers = Vec::with_capacity(states.len());
    let mut slots = Vec::with_capacity(states.len());
    for state in &states {
        let Some(slot) = ReaderStatus::from_pcsc(state, answered).ok()? else {
            continue;
        };
        slots.push(ReaderInfo {
            id: ReaderId::new(state.name().to_str().ok()?.to_owned()),
            card_present: slot.card_present(),
            card_mute: state.event_state().contains(State::MUTE),
            card_events: slot.card_events(),
        });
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
    // Give local cards precedence even before a returning-card fast path
    // touches the Personal store. No second PC/SC call or card connection.
    if !crate::session::readers(Some(&slots)) {
        return None;
    }
    Some((ReadersReading::new(readers), states))
}
