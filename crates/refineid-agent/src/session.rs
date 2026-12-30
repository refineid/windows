// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Coordinate the agent pipe, phone session, reader inventory and pairing notifications.

use std::process::ExitCode;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::thread;
use std::time::{Duration, Instant};

use refineid_agent_pipe::identity::computer_name;
use refineid_agent_pipe::server::{AgentLock, PipeServer};
use refineid_agent_pipe::wire::{SignAnswer, SignRequest};
use refineid_agent_pipe::{
    OPERATION_LIFETIME, PipeError, REACH_WINDOW, SIGNATURE_DEADLINE, program_label,
    requester_context,
};
use refineid_card_ops::document::SessionCertificate;
use refineid_rapp::RequesterSessionEnd;
use refineid_rapp_ble::phone::{self, ReachError};
use refineid_rapp_core::clock::unix_time_ms;
use refineid_rapp_core::engine::{
    Observation, OperationOutcome, Requester, RequesterConfig, Session, SessionError, Withdrawal,
    stored_peer_label,
};
use refineid_rapp_core::identity::{ConfirmedIdentity, ReportedCard};
use refineid_rapp_core::ids::PairId;
use refineid_rapp_core::message::{CertificateFingerprint, CloseReason, ResultError};
use refineid_rapp_core::operations::{CardOperation, CardOperationResult};
use refineid_rapp_core::store::{PairingRecord, PairingStore};
use refineid_rapp_core::stream::DialCause;
use refineid_rapp_core::transport::FrameTransport;
use refineid_windows_credential_store::card_cas::present_phone_cas;
use refineid_windows_credential_store::phone_issuers::PhoneIssuers;
use refineid_windows_credential_store::{
    BrowserLink, PairingChanges, ProtectedPairingStore, install_browser_certificate,
    remove_browser_certificates,
};

use crate::offer_gate::OfferGate;
use crate::{cards, console};

/// How long the agent waits before looking for the phone again after a
/// search found nothing, unless a signature request arrives first.
const SEARCH_PAUSE: Duration = Duration::from_secs(5);
/// How long the agent waits before reading the pairing store again when it
/// holds no usable pairing.
const STORE_PAUSE: Duration = Duration::from_secs(10);
/// How long a failed pipe waits before it is served again.
const PIPE_PAUSE: Duration = Duration::from_secs(1);
/// How often an open session reads the pairing store again, so a pairing
/// the user forgot meanwhile is closed with its `pairing_revoked` close.
const STORE_CHECK_INTERVAL: Duration = Duration::from_secs(10);
/// The operation lifetime sent on the wire, in milliseconds.
const OPERATION_LIFETIME_MS: u64 = OPERATION_LIFETIME.as_secs() * 1_000;
/// How long a quitting agent waits for its `service_withdrawn` closes to be
/// written before it exits (RAPP v26.11.8 section 4.5 item 8).
const QUIT_WITHDRAWAL_BOUND: Duration =
    Duration::from_millis(refineid_rapp::QUIT_WITHDRAWAL_BOUND_MS);

/// Only the agent writes browser entries. All PC/SC, session and installer
/// transitions use this gate. A reader change wakes even an idle retry.
static OFFER_GATE: std::sync::LazyLock<OfferGate> = std::sync::LazyLock::new(OfferGate::new);
static WAKE: std::sync::OnceLock<Sender<Work>> = std::sync::OnceLock::new();

pub fn readers(inventory: Option<&[refineid_pcsc::ReaderInfo]>) -> bool {
    if OFFER_GATE.observe(inventory, remove_offer) {
        wake();
    }
    OFFER_GATE.cleaned()
}

fn wake() {
    if let Some(sender) = WAKE.get() {
        let _ = sender.send(Work::ReadersChanged);
    }
}

enum Work {
    ReadersChanged,
    Sign(Job),
}

impl Work {
    fn job(self) -> Option<Job> {
        match self {
            Self::Sign(job) => Some(job),
            Self::ReadersChanged => None,
        }
    }
}

/// A signature request waiting for the phone, and since when.
struct Waiting {
    job: Job,
    since: Instant,
}

impl Waiting {
    fn from_now(job: Job) -> Self {
        Self {
            job,
            since: Instant::now(),
        }
    }
}

/// The agent is the single publisher. A confirmed leaf may outlive a
/// session for enumeration, but cannot authorize signing.
#[derive(Default)]
struct Offer {
    learned: Option<ConfirmedIdentity>,
    /// Request a handoff only once per observed card. A failed identity
    /// read must not drag the idle display into a reconnect loop.
    checked: Option<CertificateFingerprint>,
    issuers: PhoneIssuers,
    published: Option<(ReportedCard, SessionCertificate)>,
}

impl Offer {
    /// A shared sighting can request one turn on the radio. Only the
    /// agent's own authenticated read can create a browser link.
    fn dial_cause(&mut self, waiting: bool, seen: Option<CertificateFingerprint>) -> DialCause {
        if self.checked != seen {
            self.checked = None;
        }
        if waiting {
            DialCause::ConsumerRequest
        } else if seen.is_some() && self.checked.is_none() && self.learned.is_none() {
            DialCause::RefreshIdentity
        } else {
            DialCause::Holding
        }
    }
}

/// One signature request on its way from the pipe to the session.
struct Job {
    queued: Instant,
    permit: Withdrawal,
    request: SignRequest,
    /// The asking party the operation context carries (W-R-10).
    requester: String,
    reply: Sender<SignAnswer>,
}

impl Job {
    fn answer(self, answer: SignAnswer) {
        // The pipe side may have given up waiting; nothing is owed then.
        let _ = self.reply.send(answer);
    }
}

/// Reports a pipe failure in a development build, by the Windows error it
/// carries where it carries one.
macro_rules! report_pipe {
    ($event:literal, $error:expr) => {
        match $error {
            PipeError::Identity(code) | PipeError::Pipe(code) => {
                refineid_dev_errors::report!(Agent, $event, status code);
            }
            other => refineid_dev_errors::report!(Agent, $event, other),
        }
    };
}

pub enum Start {
    Normal,
    Replacement,
}

impl Start {
    fn lock(self) -> Result<AgentLock, PipeError> {
        const EXIT_BOUND: Duration = Duration::from_secs(10);
        const RETRY: Duration = Duration::from_millis(50);
        let started = Instant::now();
        loop {
            match AgentLock::acquire() {
                Err(PipeError::AgentRunning)
                    if matches!(self, Self::Replacement) && started.elapsed() < EXIT_BOUND =>
                {
                    thread::sleep(RETRY);
                }
                result => return result,
            }
        }
    }
}

/// Serves the pipe until the process ends.
pub fn run(start: Start) -> ExitCode {
    let lock = match start.lock() {
        Ok(lock) => lock,
        Err(error) => {
            report_pipe!("agent not started", error);
            return ExitCode::FAILURE;
        }
    };
    let mut server = match PipeServer::bind(&lock) {
        Ok(server) => server,
        Err(error) => {
            report_pipe!("agent pipe not created", error);
            return ExitCode::FAILURE;
        }
    };
    if console::attach()
        && let Err(code) = console::on_quit(quit)
    {
        refineid_dev_errors::report!(Agent, "quit not handled", status code);
    }
    // Purge an earlier agent's entries before accepting any inventory.
    OFFER_GATE.withdraw(remove_offer);
    let (jobs, inbox) = channel();
    let _ = WAKE.set(jobs.clone());
    thread::spawn(cards::watch);
    thread::spawn(watch_pairings);
    thread::spawn(move || serve_phone(&inbox));
    let computer = computer_name();
    loop {
        let mut client = match server.accept() {
            Ok(client) => client,
            Err(error) => {
                report_pipe!("agent pipe client refused", error);
                if error != PipeError::Stranger {
                    thread::sleep(PIPE_PAUSE);
                }
                continue;
            }
        };
        // A replacement queues behind an active request. Keep the sole
        // pipe instance occupied until withdrawal completes.
        if client.accept_handoff() {
            quit();
            return ExitCode::SUCCESS;
        }
        let program = program_label(&client.identity().image);
        let answer = match client.request() {
            Ok(request) => program.map_or_else(
                || {
                    refineid_dev_errors::report!(
                        Agent,
                        "signature request refused",
                        "the client's image names no file"
                    );
                    SignAnswer::Failed
                },
                |program| relay(&jobs, request, requester_context(&program, &computer)),
            ),
            Err(error) => {
                report_pipe!("signature request refused", error);
                SignAnswer::Failed
            }
        };
        if !matches!(answer, SignAnswer::Signature(_)) {
            refineid_dev_errors::report!(Agent, "signature not made", answer);
        }
        if let Err(error) = client.answer(&answer) {
            report_pipe!("signature answer not delivered", error);
        }
    }
}

/// Hands one request to the phone's thread and waits for its answer.
fn relay(jobs: &Sender<Work>, request: SignRequest, requester: String) -> SignAnswer {
    let Some(permit) = OFFER_GATE.job(|card| request.targets(card.pair(), card.fingerprint()))
    else {
        return SignAnswer::NoPhone;
    };
    let (reply, answered) = channel();
    let job = Job {
        queued: Instant::now(),
        permit,
        request,
        requester,
        reply,
    };
    if jobs.send(Work::Sign(job)).is_err() {
        return SignAnswer::Failed;
    }
    match answered.recv_timeout(SIGNATURE_DEADLINE) {
        Ok(answer) => answer,
        Err(RecvTimeoutError::Timeout) => SignAnswer::Cancelled,
        Err(RecvTimeoutError::Disconnected) => SignAnswer::Failed,
    }
}

/// The requester engine over this user's protected pairing store.
type AgentRequester = Requester<ProtectedPairingStore>;

/// The stored pairing the agent serves.
struct Pairing {
    requester: AgentRequester,
    pair_id: PairId,
}

/// Freeze publication before waiting for a bounded service-withdrawn close.
fn quit() {
    if let Some(withdrawal) = OFFER_GATE.close(remove_offer)
        && !withdrawal.raise_and_wait(QUIT_WITHDRAWAL_BOUND)
    {
        refineid_dev_errors::report!(Agent, "withdrawal not delivered", "the quit bound passed");
    }
}

fn requester_over(store: ProtectedPairingStore, withdrawal: &Withdrawal) -> AgentRequester {
    Requester::new(RequesterConfig::this_computer(), store).following(withdrawal.clone())
}

/// Loads the pairing store over a fresh requester; `None` when the store
/// cannot be read.
fn load_requester(withdrawal: &Withdrawal) -> Option<AgentRequester> {
    let store = match ProtectedPairingStore::load() {
        Ok(store) => store,
        Err(error) => {
            refineid_dev_errors::report!(Agent, "pairing store not loaded", error);
            return None;
        }
    };
    Some(requester_over(store, withdrawal))
}

/// Use only the current serving record.
fn load_pairing(withdrawal: &Withdrawal) -> Option<Pairing> {
    let requester = load_requester(withdrawal)?;
    let record = requester.store().usable_pairing()?;
    let pair_id = record.pair_id();
    record.serving_record()?;
    Some(Pairing { requester, pair_id })
}

/// Reconcile the pairing's browser identity against its bounded sighting.
/// A collision is not a successful link. Issuers follow only a linked leaf.
fn sync_offer(requester: &mut AgentRequester, pair_id: PairId, offered: &mut Offer) {
    if requester.withdrawn() {
        return;
    }
    if offered.published.is_some() && OFFER_GATE.published().is_none() {
        // The store observer withdrew this link while the session was busy.
        *offered = Offer::default();
        return;
    }
    let Some(learned) = offered.learned.as_ref().filter(|identity| {
        identity.report().pair() == pair_id && identity.stands(requester.store(), unix_time_ms())
    }) else {
        if offered.published.is_some() || offered.learned.is_some() {
            withdraw_certificates(offered);
        }
        return;
    };
    let wanted = learned.report();
    let certificate = learned.certificate();
    if offered
        .published
        .as_ref()
        .is_some_and(|(previous, _)| *previous != wanted)
    {
        OFFER_GATE.withdraw(remove_offer);
        offered.published = None;
    }
    let linked = offered.issuers.resolve(certificate.clone());
    if offered
        .published
        .as_ref()
        .is_some_and(|(_, published)| published == &linked)
    {
        return;
    }
    let result = OFFER_GATE.change(|published| {
        if requester.withdrawn()
            || requester.store_mut().follow().is_err()
            || requester
                .store()
                .usable_pairing()
                .map(PairingRecord::pair_id)
                != Some(pair_id)
            || !wanted.stands(requester.store(), unix_time_ms())
        {
            return Ok(BrowserLink::Occupied);
        }
        let link = install_browser_certificate(certificate, pair_id)?;
        if link == BrowserLink::Linked {
            present_phone_cas(Some(&linked))?;
            *published = Some(wanted);
        }
        Ok::<_, refineid_windows_credential_store::CredentialStoreError>(link)
    });
    match result {
        Some(Ok(BrowserLink::Linked)) => offered.published = Some((wanted, linked)),
        Some(Ok(BrowserLink::Occupied)) => {
            // Local cleanup may still be removing its own key. Retry only
            // while this live session still confirms the same leaf.
            if offered.published.take().is_some() {
                OFFER_GATE.withdraw(remove_offer);
            }
        }
        None => *offered = Offer::default(),
        Some(Err(error)) => {
            refineid_dev_errors::report!(Agent, "certificate not offered to browsers", error);
            withdraw_certificates(offered);
        }
    }
}

/// How long the standing offer has until it lapses, when one is offered: no
/// step between sessions may last longer, so the withdrawal lands when the
/// grace ends and never before (RAPP v26.11.2 section 8.4 item 3).
fn until_offer_lapses(
    requester: &AgentRequester,
    pair_id: PairId,
    offered: &Offer,
) -> Option<Duration> {
    offered.published.as_ref()?;
    let lapses_at = requester
        .store()
        .card_sighting(pair_id)?
        .offer_lapses_at_ms();
    Some(Duration::from_millis(
        lapses_at.saturating_sub(unix_time_ms()),
    ))
}

/// At most `step`, and no longer than the standing offer has left.
fn bounded_by_offer(step: Duration, until_lapse: Option<Duration>) -> Duration {
    until_lapse.map_or(step, |left| step.min(left))
}

/// Withdraws the offer to browsers and forgets the learned certificate.
fn withdraw_certificates(offered: &mut Offer) {
    OFFER_GATE.withdraw(remove_offer);
    *offered = Offer::default();
}

/// Removes every certificate offered to browsers.
fn remove_offer() -> bool {
    let issuers = present_phone_cas(None);
    let entries = remove_browser_certificates();
    if let Err(error) = &issuers {
        refineid_dev_errors::report!(Agent, "phone issuers not withdrawn", error);
    }
    if let Err(error) = &entries {
        refineid_dev_errors::report!(Agent, "offered certificates not withdrawn", error);
    }
    entries.is_ok() && issuers.is_ok()
}

/// A slow discovery, handshake or consent dialog must never hold a
/// forgotten identity in Personal. The notification thread may withdraw
/// an existing link, but only the live session can publish one.
fn watch_pairings() {
    let mut store = None;
    let mut notifications = PairingChanges::arm();
    loop {
        if store.is_none() {
            store = ProtectedPairingStore::load().ok();
        }
        let mut until_lapse = None;
        let mut changed = false;
        let removed = OFFER_GATE.reconcile(
            |report| {
                let Some(current) = store.as_mut() else {
                    return (None, false);
                };
                changed = current.pairing_changed();
                if current.follow().is_err() {
                    store = None;
                    return (None, false);
                }
                let serving = current.usable_pairing().map(PairingRecord::pair_id);
                let Some(report) = report else {
                    return (serving, true);
                };
                let now = unix_time_ms();
                if serving != Some(report.pair()) || !report.stands(current, now) {
                    return (serving, false);
                }
                until_lapse = current.card_sighting(report.pair()).map(|seen| {
                    Duration::from_millis(seen.offer_lapses_at_ms().saturating_sub(now))
                });
                (serving, true)
            },
            remove_offer,
        );
        if removed || changed {
            wake();
        }
        let wait = if OFFER_GATE.cleaned() {
            bounded_by_offer(STORE_PAUSE, until_lapse)
        } else {
            PIPE_PAUSE
        };
        if let Some(watch) = notifications.as_mut() {
            if watch.wait(wait).is_err() {
                notifications = None;
            }
        } else {
            thread::sleep(wait);
            notifications = PairingChanges::arm();
        }
    }
}

/// Start every clear interval with a fresh session and no cached offer.
/// While suspended the thread waits for reader events, without dialing.
fn serve_phone(inbox: &Receiver<Work>) {
    loop {
        if let Some(permit) = OFFER_GATE.permission() {
            serve_available(inbox, &permit);
            if !permit.is_raised() {
                return;
            }
        } else {
            match inbox.recv() {
                Ok(Work::ReadersChanged) => {}
                Ok(Work::Sign(job)) => job.answer(SignAnswer::NoPhone),
                Err(_) => return,
            }
        }
    }
}

fn serve_available(inbox: &Receiver<Work>, withdrawal: &Withdrawal) {
    let mut offered = Offer::default();
    let mut pending: Option<Waiting> = None;
    while !withdrawal.is_raised() {
        let Some(mut pairing) = load_pairing(withdrawal) else {
            if offered.learned.is_some() {
                withdraw_certificates(&mut offered);
            }
            if let Some(waiting) = pending.take() {
                waiting.job.answer(SignAnswer::Failed);
            }
            match inbox.recv_timeout(STORE_PAUSE) {
                Ok(Work::Sign(job)) => job.answer(SignAnswer::Failed),
                Ok(Work::ReadersChanged) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            continue;
        };
        if !OFFER_GATE.bind(pairing.pair_id, || {
            !withdrawal.is_raised() && !pairing.requester.store().pairing_changed()
        }) {
            continue;
        }
        sync_offer(&mut pairing.requester, pairing.pair_id, &mut offered);
        // A waiting request searches for what is left of its window; no
        // search outlasts the standing offer, which is judged again after.
        let until_lapse = until_offer_lapses(&pairing.requester, pairing.pair_id, &offered);
        let search = pending.as_ref().map_or(REACH_WINDOW, |waiting| {
            REACH_WINDOW.saturating_sub(waiting.since.elapsed())
        });
        let seen = pairing
            .requester
            .store()
            .card_sighting(pairing.pair_id)
            .filter(|sighting| !sighting.lapsed_at(unix_time_ms()))
            .map(|sighting| sighting.fingerprint());
        let cause = offered.dial_cause(pending.is_some(), seen);
        let budget = bounded_by_offer(search, until_lapse);
        match reach_and_serve(
            &mut pairing,
            budget,
            cause,
            &mut offered,
            &mut pending,
            inbox,
        ) {
            Ok(true) => {}
            Ok(false) => return,
            Err(_) if pairing.requester.withdrawn() => {}
            Err(error) => {
                if matches!(
                    after_failed_search(&error, &pairing, &mut offered, &mut pending, inbox),
                    AfterSearch::Stop
                ) {
                    return;
                }
            }
        }
        if withdrawal.is_raised() {
            pairing
                .requester
                .store_mut()
                .drop_card_sighting(pairing.pair_id);
        }
    }
}

fn reach_and_serve(
    pairing: &mut Pairing,
    budget: Duration,
    cause: DialCause,
    offered: &mut Offer,
    pending: &mut Option<Waiting>,
    inbox: &Receiver<Work>,
) -> Result<bool, ReachError> {
    match phone::connect(&mut pairing.requester, pairing.pair_id, budget, cause) {
        Ok(session) => Ok(serve_session(pairing, session, offered, pending, inbox)),
        Err(ReachError::Withdrawn) => {
            withdraw_certificates(offered);
            Err(ReachError::Withdrawn)
        }
        Err(error) => Err(error),
    }
}

fn serve_session(
    pairing: &mut Pairing,
    mut session: Session<impl FrameTransport>,
    offered: &mut Offer,
    pending: &mut Option<Waiting>,
    inbox: &Receiver<Work>,
) -> bool {
    // A waiting request runs only once the phone has said which card it
    // holds and the offer follows it (RAPP v26.11.2 section 8.4).
    let _ = pairing.requester.await_card_report(&mut session);
    close_if_forgotten(pairing, &mut session, offered);
    let mut card_checked = None;
    follow_card(pairing, &mut session, offered, &mut card_checked);
    if let Some(waiting) = pending.take() {
        if session.end().is_some() {
            waiting.job.answer(SignAnswer::NoPhone);
        } else {
            sign(pairing, &mut session, waiting.job);
        }
    }
    if !hold_session(pairing, &mut session, offered, inbox, card_checked) {
        return false;
    }
    // A revocation, a withdrawal or `card_unavailable` withdraws the
    // identity at once, without the grace (RAPP v26.11.2 section 4.5
    // item 6).
    if session
        .treatment()
        .is_some_and(RequesterSessionEnd::withdraws_identity_at_once)
    {
        withdraw_certificates(offered);
    }
    true
}

/// What a failed search leaves the agent to do.
enum AfterSearch {
    /// Search for the phone again.
    Again,
    /// The pipe is gone; the agent stops.
    Stop,
}

/// After a search that found no session: a waiting request searches on for
/// what is left of its window, or is answered with every request queued
/// behind it; then the agent pauses, never past the moment the standing
/// offer lapses (RAPP v26.11.2 section 8.4 item 3).
fn after_failed_search(
    error: &ReachError,
    pairing: &Pairing,
    offered: &mut Offer,
    pending: &mut Option<Waiting>,
    inbox: &Receiver<Work>,
) -> AfterSearch {
    if matches!(
        error,
        ReachError::Pairing(SessionError::ClosedByPeer(CloseReason::PairingRevoked))
    ) {
        withdraw_certificates(offered);
    }
    if pending.is_none() {
        *pending = inbox
            .try_recv()
            .ok()
            .and_then(Work::job)
            .map(Waiting::from_now);
    }
    let search_over = !matches!(error, ReachError::NotReached);
    match pending.take() {
        Some(waiting) if !search_over && waiting.since.elapsed() < REACH_WINDOW => {
            *pending = Some(waiting);
            return AfterSearch::Again;
        }
        Some(waiting) => {
            // Every request that arrived during the search waited for it.
            let peer = stored_peer_label(pairing.requester.store(), pairing.pair_id);
            for job in core::iter::once(waiting.job).chain(inbox.try_iter().filter_map(Work::job)) {
                refineid_dev_errors::report!(
                    Agent,
                    "no phone for a signature request",
                    error,
                    peer.as_str(),
                    "network or Bluetooth"
                );
                job.answer(SignAnswer::NoPhone);
            }
        }
        None => {}
    }
    let until_lapse = until_offer_lapses(&pairing.requester, pairing.pair_id, offered);
    match inbox.recv_timeout(bounded_by_offer(SEARCH_PAUSE, until_lapse)) {
        Ok(work) => *pending = work.job().map(Waiting::from_now),
        Err(RecvTimeoutError::Timeout) => {}
        Err(RecvTimeoutError::Disconnected) => return AfterSearch::Stop,
    }
    AfterSearch::Again
}

/// A changed report invalidates the last card immediately, even when
/// reading its replacement fails. Absence alone permits browser grace.
fn follow_card(
    pairing: &mut Pairing,
    session: &mut Session<impl FrameTransport>,
    offered: &mut Offer,
    card_checked: &mut Option<Observation>,
) {
    let report = ReportedCard::current(session);
    if session.card_status().is_some() {
        offered.checked = report.map(ReportedCard::fingerprint);
    }
    let observed = session.observation();
    if observed != *card_checked {
        if card_checked.is_some() {
            OFFER_GATE.expire_jobs();
        }
        *card_checked = observed;
        if let Some(current) = report {
            if offered
                .learned
                .as_ref()
                .is_some_and(|identity| identity.report() != current)
            {
                withdraw_certificates(offered);
            }
            let confirmed = pairing
                .requester
                .confirm_authentication(session, OPERATION_LIFETIME_MS);
            if session.observation() != observed {
                // A request queued before A -> absent -> A belongs to the old
                // insertion even if both certificate fingerprints are equal.
                OFFER_GATE.expire_jobs();
                *card_checked = None;
            }
            close_if_forgotten(pairing, session, offered);
            if *card_checked == observed
                && !pairing.requester.withdrawn()
                && let Some(confirmed) = confirmed
            {
                offered.learned = Some(confirmed);
            }
        }
    }
    sync_offer(&mut pairing.requester, pairing.pair_id, offered);
}

/// Holds an open session: runs every job that arrives, keeps the session
/// alive in between (RAPP v26.11.8 section 8.3), reads the certificate
/// when the phone reports a card on the session
/// (section 8.4 item 2), keeps the offer in line with what the session
/// hears (section 8.4 item 3), and closes with `pairing_revoked` when the
/// user forgot the pairing meanwhile (section 4.6). Returns false when the
/// pipe is gone and the agent stops.
fn hold_session(
    pairing: &mut Pairing,
    session: &mut Session<impl FrameTransport>,
    offered: &mut Offer,
    inbox: &Receiver<Work>,
    mut card_checked: Option<Observation>,
) -> bool {
    let mut store_checked = Instant::now();
    while session.end().is_none() {
        match inbox.try_recv() {
            Ok(Work::ReadersChanged) => {
                if pairing.requester.withdrawn() {
                    pairing
                        .requester
                        .disconnect(session, CloseReason::ServiceWithdrawn);
                }
            }
            Ok(Work::Sign(job)) => {
                // A pairing the user forgot meanwhile signs nothing (RAPP
                // v26.11.8 section 4.6).
                store_checked = Instant::now();
                close_if_forgotten(pairing, session, offered);
                if session.end().is_some() {
                    job.answer(SignAnswer::Failed);
                } else {
                    sign(pairing, session, job);
                }
            }
            Err(TryRecvError::Empty) => {
                if pairing.requester.yield_idle_link(session) {
                    break;
                }
                // An ended session is noticed by the loop.
                let _ = pairing.requester.keep_alive(session);
            }
            Err(TryRecvError::Disconnected) => {
                pairing
                    .requester
                    .disconnect(session, CloseReason::UserDisconnect);
                return false;
            }
        }
        if pairing.requester.store().pairing_changed()
            || store_checked.elapsed() >= STORE_CHECK_INTERVAL
        {
            store_checked = Instant::now();
            // The refresh boundary doubles as a retry after a transient read
            // failure. Never start overlapping requests or spin on refusal.
            if offered.learned.is_none() {
                card_checked = None;
            }
            close_if_forgotten(pairing, session, offered);
        }
        follow_card(pairing, session, offered, &mut card_checked);
    }
    true
}

/// Refresh before use as well as during idle sessions.
fn close_if_forgotten(
    pairing: &mut Pairing,
    session: &mut Session<impl FrameTransport>,
    offered: &mut Offer,
) {
    if refineid_windows_credential_store::routing::check_session(&mut pairing.requester, session)
        .is_err()
    {
        withdraw_certificates(offered);
    }
}

/// Runs one job as a `browser_authenticate` and answers it.
fn sign(pairing: &mut Pairing, session: &mut Session<impl FrameTransport>, job: Job) {
    let (Some(card), Some(selected)) = (ReportedCard::current(session), session.observation())
    else {
        job.answer(SignAnswer::NoPhone);
        return;
    };
    if job.queued.elapsed() >= REACH_WINDOW
        || job.permit.is_raised()
        || !job.request.targets(card.pair(), card.fingerprint())
        || pairing.requester.withdrawn()
    {
        job.answer(SignAnswer::Failed);
        return;
    }
    let operation = CardOperation::BrowserAuthenticate {
        origin: refineid_agent_pipe::sanitize_display_text(&job.requester),
        key_profile: job.request.key_profile(),
        algorithm: job.request.algorithm(),
        digest: job.request.digest().to_vec(),
    };
    // The engine reports a request it did not admit.
    let answer = pairing
        .requester
        .execute_selected(
            session,
            selected,
            &operation,
            OPERATION_LIFETIME_MS,
            &mut |_| {},
        )
        .map_or(SignAnswer::Failed, answer_for);
    if refineid_windows_credential_store::routing::check_session(&mut pairing.requester, session)
        .is_err()
        || job.permit.is_raised()
        || ReportedCard::current(session) != Some(card)
    {
        job.answer(SignAnswer::Lost);
    } else {
        job.answer(answer);
    }
}

/// The pipe answer for an operation's outcome.
fn answer_for(outcome: OperationOutcome) -> SignAnswer {
    match outcome {
        OperationOutcome::Completed(CardOperationResult::Signature(signature)) => {
            SignAnswer::Signature(signature)
        }
        OperationOutcome::Completed(_) => SignAnswer::Failed,
        OperationOutcome::Rejected(ResultError::UserCancelled) => SignAnswer::Denied,
        OperationOutcome::Refused(ResultError::Busy) => SignAnswer::Busy,
        OperationOutcome::Rejected(_) | OperationOutcome::Refused(_) => SignAnswer::Rejected,
        OperationOutcome::Cancelled(_) => SignAnswer::Cancelled,
        OperationOutcome::Lost => SignAnswer::Lost,
    }
}

#[cfg(test)]
mod tests {
    use super::{CertificateFingerprint, DialCause, Offer};

    #[test]
    fn browser_publication_gets_one_turn_per_live_identity_without_overriding_the_redial_gate() {
        let first = CertificateFingerprint::of_certificate(b"first");
        let second = CertificateFingerprint::of_certificate(b"second");
        let mut offer = Offer::default();
        assert_eq!(offer.dial_cause(false, None), DialCause::Holding);
        assert_eq!(
            offer.dial_cause(false, Some(first)),
            DialCause::RefreshIdentity
        );
        offer.checked = Some(first);
        assert_eq!(offer.dial_cause(false, Some(first)), DialCause::Holding);
        assert_eq!(
            offer.dial_cause(true, Some(first)),
            DialCause::ConsumerRequest
        );
        assert_eq!(
            offer.dial_cause(false, Some(second)),
            DialCause::RefreshIdentity
        );
        offer.checked = Some(second);
        assert_eq!(offer.dial_cause(false, None), DialCause::Holding);
        assert_eq!(
            offer.dial_cause(false, Some(second)),
            DialCause::RefreshIdentity
        );
        assert!(offer.learned.is_none());
        assert!(offer.published.is_none());
    }
}
